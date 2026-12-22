use crate::{
    io::{
        compression::CompressionLevel,
        counting_reader::{AsyncCountingReader, CountingReader},
        counting_writer::CountingWriter,
    },
    server::filesystem::{
        archive::ArchiveFormat,
        cap::{CapFilesystem, FileType, WalkDir},
        virtualfs::IsIgnoredFn,
    },
};
use std::{
    io::{Seek, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::io::AsyncRead;

mod itaf;
mod pxar;
mod seven_zip;
mod tar;
mod zip;

pub use itaf::*;
pub use pxar::*;
pub use seven_zip::*;
pub use tar::*;
pub use zip::*;

#[allow(clippy::too_many_arguments)]
pub async fn create_archive<W: Write + Seek + Send + 'static>(
    format: ArchiveFormat,
    filesystem: CapFilesystem,
    destination: W,
    base: &Path,
    sources: Vec<impl AsRef<Path> + Send + 'static>,
    progress: ArchiveProgress,
    is_ignored: IsIgnoredFn,
    compression_level: CompressionLevel,
    threads: usize,
) -> Result<W, anyhow::Error> {
    match format {
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarLzip
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarLz4
        | ArchiveFormat::TarZstd => {
            create_tar(
                filesystem,
                destination,
                base,
                sources,
                progress,
                is_ignored,
                CreateTarOptions {
                    compression_type: format.compression_format(),
                    compression_level,
                    threads,
                },
            )
            .await
        }
        ArchiveFormat::Zip => {
            create_zip(
                filesystem,
                destination,
                base,
                sources,
                progress,
                is_ignored,
                CreateZipOptions {
                    compression_level,
                    threads,
                },
            )
            .await
        }
        ArchiveFormat::SevenZip => {
            create_7z(
                filesystem,
                destination,
                base,
                sources,
                progress,
                is_ignored,
                Create7zOptions {
                    compression_level,
                    threads,
                },
            )
            .await
        }
    }
}

/// Zip and 7z entry names are separated by forward slashes on every platform.
fn entry_name(path: &Path) -> String {
    let name = path.to_string_lossy();

    #[cfg(windows)]
    return name.replace('\\', "/");
    #[cfg(not(windows))]
    name.into_owned()
}

struct ResolvedSource {
    relative: PathBuf,
    path: PathBuf,
    metadata: cap_std::fs::Metadata,
    kept: bool,
    is_ignored: IsIgnoredFn,
}

impl ResolvedSource {
    fn resolve(
        filesystem: &CapFilesystem,
        base: &Path,
        source: &Path,
        is_ignored: &IsIgnoredFn,
    ) -> Option<Self> {
        let requested = filesystem.relative_path(&base.join(source));
        let Ok(relative) = requested.strip_prefix(base) else {
            tracing::debug!(path = %requested.display(), "skipping source while creating archive, not under the archive root");
            return None;
        };

        let resolved = if relative.as_os_str().is_empty() {
            filesystem.canonicalize(&requested)
        } else {
            filesystem.try_canonicalize_parent(&requested)
        };
        let (path, metadata) = match resolved
            .and_then(|path| Ok((filesystem.symlink_metadata(&path)?, path)))
        {
            Ok((metadata, path)) => (path, metadata),
            Err(err) => {
                tracing::debug!(path = %requested.display(), "skipping source while creating archive, failed to read metadata: {err:#}");
                return None;
            }
        };

        let is_ignored = if path == requested {
            is_ignored.clone()
        } else {
            is_ignored
                .clone()
                .merge(is_ignored.clone().remapped(path.clone(), requested.clone()))
        };

        let file_type: FileType = metadata.file_type().into();
        let verdict = (is_ignored)(file_type, path);
        let kept = verdict.is_kept();

        Some(Self {
            relative: relative.to_path_buf(),
            path: verdict.reachable(file_type)?,
            metadata,
            kept,
            is_ignored,
        })
    }

    fn walk(&self, filesystem: &CapFilesystem) -> Result<WalkDir, std::io::Error> {
        let (walker, resolved) = filesystem.walk_dir_resolved(&self.path)?;
        if resolved != self.path {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        }

        Ok(walker.with_is_ignored(self.is_ignored.clone()))
    }

    /// The name an entry walked from this source gets in the archive.
    fn entry_relative(&self, path: &Path) -> Option<PathBuf> {
        Some(self.relative.join(path.strip_prefix(&self.path).ok()?))
    }
}

fn walk_sources(
    filesystem: &CapFilesystem,
    base: &Path,
    sources: impl IntoIterator<Item = impl AsRef<Path>>,
    is_ignored: &IsIgnoredFn,
    mut visit: impl FnMut(&Path, &Path, &cap_std::fs::Metadata) -> Result<(), anyhow::Error>,
) -> Result<(), anyhow::Error> {
    for source in sources {
        let Some(source) = ResolvedSource::resolve(filesystem, base, source.as_ref(), is_ignored)
        else {
            continue;
        };

        if source.kept && !source.relative.as_os_str().is_empty() {
            visit(&source.relative, &source.path, &source.metadata)?;
        }

        if !source.metadata.is_dir() {
            continue;
        }

        let mut walker = source.walk(filesystem)?;

        while let Some(entry) = walker.next_entry() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    tracing::warn!(
                        "failed to read directory entry while creating archive: {err:#}"
                    );
                    continue;
                }
            };

            let Some(relative) = source.entry_relative(&entry.path) else {
                continue;
            };

            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(err) => {
                    tracing::debug!(path = %entry.path.display(), "skipping entry while creating archive, failed to read metadata: {err:#}");
                    continue;
                }
            };

            visit(&relative, &entry.path, &metadata)?;
        }
    }

    Ok(())
}

#[derive(Clone, Default)]
pub struct ArchiveProgress {
    bytes_processed: Option<Arc<AtomicU64>>,
    files_processed: Option<Arc<AtomicU64>>,
}

impl ArchiveProgress {
    #[inline]
    pub fn new(bytes_processed: Arc<AtomicU64>, files_processed: Arc<AtomicU64>) -> Self {
        Self {
            bytes_processed: Some(bytes_processed),
            files_processed: Some(files_processed),
        }
    }

    #[inline]
    pub fn increment_bytes(&self, bytes: u64) {
        if let Some(bytes_processed) = &self.bytes_processed {
            bytes_processed.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn store_bytes(&self, bytes: u64) {
        if let Some(bytes_processed) = &self.bytes_processed {
            bytes_processed.store(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn increment_files(&self) {
        if let Some(files_processed) = &self.files_processed {
            files_processed.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn store_files(&self, files: u64) {
        if let Some(files_processed) = &self.files_processed {
            files_processed.store(files, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn without_bytes(&self) -> Self {
        Self {
            bytes_processed: None,
            files_processed: self.files_processed.clone(),
        }
    }

    #[inline]
    pub fn clone_bytes(&self) -> Option<Arc<AtomicU64>> {
        self.bytes_processed.clone()
    }

    #[inline]
    pub fn clone_files(&self) -> Option<Arc<AtomicU64>> {
        self.files_processed.clone()
    }

    #[inline]
    pub fn counting_reader<R: std::io::Read>(&self, reader: R) -> CountingReader<R> {
        let counter = self
            .bytes_processed
            .clone()
            .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));

        CountingReader::new_with_bytes_read(reader, counter)
    }

    #[inline]
    pub fn counting_writer<W: std::io::Write>(&self, writer: W) -> CountingWriter<W> {
        let counter = self
            .bytes_processed
            .clone()
            .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));

        CountingWriter::new_with_bytes_written(writer, counter)
    }

    #[inline]
    pub fn async_counting_reader<R: AsyncRead + Unpin>(&self, reader: R) -> AsyncCountingReader<R> {
        let counter = self
            .bytes_processed
            .clone()
            .unwrap_or_else(|| Arc::new(AtomicU64::new(0)));

        AsyncCountingReader::new_with_bytes_read(reader, counter)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{io::compression::CompressionType, server::filesystem::ignore_list::IgnoreList};
    use std::io::Cursor;

    const FORMATS: [&str; 6] = ["tar", "zip", "zip streaming", "7z", "itaf", "pxar"];

    /// The bytes to search for entry names, every format but 7z stores them verbatim.
    async fn archive_names(
        format: &str,
        filesystem: CapFilesystem,
        base: &str,
        source: &'static str,
        is_ignored: IsIgnoredFn,
    ) -> Result<Vec<u8>, anyhow::Error> {
        let destination = Cursor::new(Vec::new());
        let base = Path::new(base);
        let sources = vec![source];
        let progress = ArchiveProgress::default();
        let compression_level = CompressionLevel::BestSpeed;
        let zip_options = CreateZipOptions {
            compression_level,
            threads: 1,
        };

        let bytes = match format {
            "tar" => {
                let options = CreateTarOptions {
                    compression_type: CompressionType::None,
                    compression_level,
                    threads: 1,
                };
                create_tar(
                    filesystem,
                    destination,
                    base,
                    sources,
                    progress,
                    is_ignored,
                    options,
                )
                .await?
            }
            "zip" => {
                create_zip(
                    filesystem,
                    destination,
                    base,
                    sources,
                    progress,
                    is_ignored,
                    zip_options,
                )
                .await?
            }
            "zip streaming" => {
                create_zip_streaming(
                    filesystem,
                    destination,
                    base,
                    sources,
                    progress,
                    is_ignored,
                    zip_options,
                )
                .await?
            }
            "7z" => {
                let options = Create7zOptions {
                    compression_level,
                    threads: 1,
                };
                let mut archive = create_7z(
                    filesystem,
                    destination,
                    base,
                    sources,
                    progress,
                    is_ignored,
                    options,
                )
                .await?;
                archive.set_position(0);
                let archive =
                    sevenz_rust2::Archive::read(&mut archive, &sevenz_rust2::Password::empty())?;
                let names: Vec<&str> = archive.files.iter().map(|file| file.name()).collect();

                return Ok(names.join("\n").into_bytes());
            }
            "itaf" => {
                let options = CreateItafOptions {
                    compression_type: CompressionType::None,
                    compression_level,
                    threads: 1,
                    crc_enabled: false,
                };
                create_itaf(
                    filesystem,
                    destination,
                    base,
                    sources,
                    progress,
                    is_ignored,
                    options,
                )
                .await?
            }
            "pxar" => {
                let options = CreatePxarOptions {
                    catalog_archive_name: "root.pxar.didx".to_string(),
                };
                create_pxar(
                    filesystem,
                    destination,
                    base,
                    sources,
                    progress,
                    is_ignored,
                    options,
                )
                .await?
                .0
            }
            _ => anyhow::bail!("unknown format {format}"),
        };

        Ok(bytes.into_inner())
    }

    fn contains(bytes: &[u8], needle: &str) -> bool {
        bytes
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
    }

    // create_tar, create_zip, create_zip_streaming, create_7z, create_itaf, create_pxar
    #[test]
    fn denied_sources_are_left_out_however_they_are_named() -> Result<(), anyhow::Error> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        for dir in ["secret/hidden", "secret/mixed", "x"] {
            std::fs::create_dir_all(root.join(dir))?;
        }
        for file in [
            "secret/denied.txt",
            "secret/hidden/denied.txt",
            "secret/mixed/denied.txt",
            "secret/mixed/allowed.txt",
        ] {
            std::fs::write(root.join(file), "contents")?;
        }
        std::os::unix::fs::symlink("secret", root.join("peek"))?;

        let is_ignored = IsIgnoredFn::from(IgnoreList::from_lines([
            "/secret/denied.txt",
            "/secret/hidden",
            "/secret/mixed/denied.txt",
        ])?);

        tokio_test::block_on(async {
            let filesystem = CapFilesystem::new(root).await?;

            for format in FORMATS {
                for (base, source) in [
                    ("", "peek/denied.txt"),
                    ("", "peek/hidden"),
                    ("", "peek/hidden/denied.txt"),
                    ("", "x/../secret/denied.txt"),
                    ("", "secret//denied.txt"),
                    ("", "secret/./denied.txt"),
                    ("peek", "denied.txt"),
                ] {
                    let names =
                        archive_names(format, filesystem.clone(), base, source, is_ignored.clone())
                            .await?;
                    assert!(
                        !contains(&names, "denied.txt"),
                        "{format}: {source} in {base:?}"
                    );
                }

                for (base, source, requested) in
                    [("", "peek/mixed", "peek"), ("peek", "mixed", "mixed")]
                {
                    let names =
                        archive_names(format, filesystem.clone(), base, source, is_ignored.clone())
                            .await?;
                    assert!(!contains(&names, "denied.txt"), "{format}: {source}");
                    assert!(contains(&names, "allowed.txt"), "{format}: {source}");
                    assert!(contains(&names, requested), "{format}: {source}");
                }
            }

            Ok(())
        })
    }
}
