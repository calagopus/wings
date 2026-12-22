use super::ArchiveProgress;
use crate::{
    io::{
        SafeSliceExt,
        abort::{AbortGuard, AbortWriter},
        fixed_reader::FixedReader,
    },
    server::filesystem::virtualfs::IsIgnoredFn,
    utils::PortablePermissions,
};
use pbs_client::{
    catalog::CatalogWriter,
    osstr::os_str_as_bytes,
    pxar::{
        Metadata,
        encoder::Encoder,
        format::{mode::IFLNK, validate_encodable_filename},
    },
};
use std::{
    ffi::{OsStr, OsString},
    io::{Read, Write},
    path::Path,
    time::Duration,
};

pub struct CreatePxarOptions {
    pub catalog_archive_name: String,
}

struct PxarMeta {
    mode: u32,
    mtime: u64,
}

fn pxar_meta(metadata: &cap_std::fs::Metadata) -> PxarMeta {
    PxarMeta {
        mode: PortablePermissions::from(metadata.permissions()).mode() as u32,
        mtime: metadata
            .modified()
            .map(|t| {
                t.into_std()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
            })
            .unwrap_or_default()
            .as_secs(),
    }
}

fn perm_bits(mode: u32) -> u64 {
    u64::from(mode & 0o7777)
}

struct PxarBuilder<W: Write> {
    encoder: Encoder<W>,
    catalog: CatalogWriter<Vec<u8>>,
}

impl<W: Write> PxarBuilder<W> {
    fn new(destination: W, archive_name: &str) -> std::io::Result<Self> {
        let encoder = Encoder::from_std(destination, &Metadata::dir_builder(0o755).build())?;
        let mut catalog = CatalogWriter::new(Vec::new())?;
        catalog.start_directory(archive_name.as_bytes());

        Ok(Self { encoder, catalog })
    }

    fn enter_dir(&mut self, name: &OsStr, meta: &PxarMeta) -> std::io::Result<()> {
        let name = os_str_as_bytes(name);
        let metadata = Metadata::dir_builder(perm_bits(meta.mode))
            .mtime_unix(Duration::from_secs(meta.mtime))
            .build();
        self.encoder.create_directory(&name, &metadata)?;
        self.catalog.start_directory(&name);
        Ok(())
    }

    fn exit_dir(&mut self) -> std::io::Result<()> {
        self.encoder.finish()?;
        self.catalog.end_directory()?;
        Ok(())
    }

    fn add_file(
        &mut self,
        name: &OsStr,
        meta: &PxarMeta,
        size: u64,
        content: &mut dyn Read,
    ) -> std::io::Result<()> {
        let name = os_str_as_bytes(name);
        let metadata = Metadata::file_builder(perm_bits(meta.mode))
            .mtime_unix(Duration::from_secs(meta.mtime))
            .build();
        self.encoder.add_file(&metadata, &name, size, content)?;
        self.catalog.add_file(&name, size, meta.mtime as i64)?;
        Ok(())
    }

    fn add_symlink(&mut self, name: &OsStr, target: &Path, meta: &PxarMeta) -> std::io::Result<()> {
        let name = os_str_as_bytes(name);
        let metadata = Metadata::builder(IFLNK | perm_bits(meta.mode))
            .mtime_unix(Duration::from_secs(meta.mtime))
            .build();
        self.encoder.add_symlink(&metadata, &name, target)?;
        self.catalog.add_symlink(&name)?;
        Ok(())
    }

    fn finish(mut self) -> std::io::Result<Vec<u8>> {
        self.encoder.finish()?;
        self.encoder.close()?;
        self.catalog.end_directory()?;
        self.catalog.finish()
    }
}

pub async fn create_pxar<W: Write + Send + 'static>(
    filesystem: crate::server::filesystem::cap::CapFilesystem,
    mut destination: W,
    base: &Path,
    sources: Vec<impl AsRef<Path> + Send + 'static>,
    progress: ArchiveProgress,
    is_ignored: IsIgnoredFn,
    options: CreatePxarOptions,
) -> Result<(W, Vec<u8>), anyhow::Error> {
    let base = filesystem.relative_path(base);
    let (_guard, listener) = AbortGuard::new();

    tokio::task::spawn_blocking(move || {
        let writer = AbortWriter::new(&mut destination, listener);
        let mut archive = PxarBuilder::new(writer, &options.catalog_archive_name)?;

        for source in sources {
            let Some(source) =
                super::ResolvedSource::resolve(&filesystem, &base, source.as_ref(), &is_ignored)
            else {
                continue;
            };
            let relative = source.relative.as_path();
            let source_metadata = &source.metadata;

            if !is_encodable(relative) {
                tracing::warn!(path = %source.path.display(), "skipping source while creating pxar archive, file name is too long");
                continue;
            }

            let meta = pxar_meta(source_metadata);

            if source_metadata.is_dir() {
                let components = path_components(relative);
                enter_path_components(&mut archive, &components, &meta)?;

                let mut walker = source.walk(&filesystem)?;

                let mut dir_stack = components
                    .into_iter()
                    .map(OsStr::to_os_string)
                    .collect::<Vec<_>>();

                while let Some(entry) = walker.next_entry() {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(err) => {
                            tracing::warn!("failed to read directory entry while creating pxar archive: {err:#}");
                            continue;
                        }
                    };

                    let path = &entry.path;

                    let Some(rel) = source.entry_relative(path) else {
                        continue;
                    };

                    if !is_encodable(&rel) {
                        tracing::warn!(path = %path.display(), "skipping entry while creating pxar archive, file name is too long");
                        continue;
                    }

                    let metadata = match entry.metadata() {
                        Ok(m) => m,
                        Err(err) => {
                            tracing::debug!(path = %path.display(), "skipping entry while creating pxar archive, failed to read metadata: {err:#}");
                            continue;
                        }
                    };

                    let entry_components = path_components(&rel);
                    let entry_dirs =
                        entry_components.get_slice(..entry_components.len().saturating_sub(1))?;
                    let entry_name = match entry_components.last() {
                        Some(n) => *n,
                        None => continue,
                    };

                    sync_dir_stack(&mut archive, &mut dir_stack, entry_dirs)?;

                    let entry_meta = pxar_meta(&metadata);

                    if metadata.is_dir() {
                        archive.enter_dir(entry_name, &entry_meta)?;
                        dir_stack.push(entry_name.to_os_string());

                        progress.increment_bytes(metadata.len());
                    } else if metadata.is_file() {
                        let file = filesystem.open_resolved(path)?;
                        let reader = progress.counting_reader(file);
                        let mut reader =
                            FixedReader::new_with_fixed_bytes(reader, metadata.len() as usize);

                        archive.add_file(entry_name, &entry_meta, metadata.len(), &mut reader)?;
                        progress.increment_files();
                    } else if let Ok(target) = filesystem.read_link_contents(path) {
                        archive.add_symlink(entry_name, &target, &entry_meta)?;

                        progress.increment_bytes(metadata.len());
                        progress.increment_files();
                    }
                }

                while dir_stack.pop().is_some() {
                    archive.exit_dir()?;
                }

                progress.increment_bytes(source_metadata.len());
            } else if source_metadata.is_file() {
                let components = path_components(relative);
                let name = match components.last() {
                    Some(n) => *n,
                    None => continue,
                };
                let enclosing = components.get_slice(..components.len().saturating_sub(1))?;

                enter_path_components(&mut archive, enclosing, &meta)?;

                let file = filesystem.open_resolved(&source.path)?;
                let reader = progress.counting_reader(file);
                let mut reader =
                    FixedReader::new_with_fixed_bytes(reader, source_metadata.len() as usize);

                archive.add_file(name, &meta, source_metadata.len(), &mut reader)?;
                progress.increment_files();

                exit_path_components(&mut archive, enclosing.len())?;
            } else if let Ok(target) = filesystem.read_link_contents(&source.path) {
                let components = path_components(relative);
                let name = match components.last() {
                    Some(n) => *n,
                    None => continue,
                };
                let enclosing = components.get_slice(..components.len().saturating_sub(1))?;

                enter_path_components(&mut archive, enclosing, &meta)?;
                archive.add_symlink(name, &target, &meta)?;
                exit_path_components(&mut archive, enclosing.len())?;

                progress.increment_bytes(source_metadata.len());
                progress.increment_files();
            }
        }

        let catalog = archive.finish()?;
        Ok((destination, catalog))
    })
    .await?
}

fn is_encodable(path: &Path) -> bool {
    path.components().all(|c| match c {
        std::path::Component::Normal(s) => validate_encodable_filename(&os_str_as_bytes(s)).is_ok(),
        _ => true,
    })
}

fn path_components(path: &Path) -> Vec<&OsStr> {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect()
}

fn enter_path_components<W: Write>(
    archive: &mut PxarBuilder<W>,
    components: &[&OsStr],
    meta: &PxarMeta,
) -> Result<(), std::io::Error> {
    for component in components {
        archive.enter_dir(component, meta)?;
    }
    Ok(())
}

fn exit_path_components<W: Write>(
    archive: &mut PxarBuilder<W>,
    count: usize,
) -> Result<(), std::io::Error> {
    for _ in 0..count {
        archive.exit_dir()?;
    }
    Ok(())
}

fn sync_dir_stack<W: Write>(
    archive: &mut PxarBuilder<W>,
    dir_stack: &mut Vec<OsString>,
    target: &[&OsStr],
) -> Result<(), std::io::Error> {
    let shared = dir_stack
        .iter()
        .zip(target.iter())
        .take_while(|(a, b)| a == b)
        .count();
    while dir_stack.len() > shared {
        archive.exit_dir()?;
        dir_stack.pop();
    }

    for component in target.get_slice(shared..)? {
        archive.enter_dir(
            component,
            &PxarMeta {
                mode: 0o755,
                mtime: 0,
            },
        )?;
        dir_stack.push(component.to_os_string());
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::server::filesystem::cap::CapFilesystem;
    use pbs_client::{
        catalog::parse_catalog,
        pxar::{
            EntryKind,
            decoder::{AsyncDecoder, Decoder},
        },
    };
    use std::{collections::BTreeMap, io::Cursor, os::unix::ffi::OsStrExt, path::PathBuf};
    use tokio::io::AsyncReadExt;

    type Tree = BTreeMap<PathBuf, Option<Vec<u8>>>;

    fn decode(bytes: &[u8]) -> Result<Tree, anyhow::Error> {
        let mut decoder = Decoder::from_std(Cursor::new(bytes.to_vec()))?;
        let mut tree = Tree::new();

        while let Some(entry) = decoder.next() {
            let entry = entry?;
            let mut file = None;
            if matches!(entry.kind(), EntryKind::File { .. })
                && let Some(mut contents) = decoder.contents()?
            {
                contents.read_to_end(file.insert(Vec::new()))?;
            }

            assert!(tree.insert(entry.path().to_path_buf(), file).is_none());
        }

        Ok(tree)
    }

    async fn decode_async(bytes: &[u8]) -> Result<Tree, anyhow::Error> {
        let mut decoder = AsyncDecoder::from_tokio(Cursor::new(bytes.to_vec()))?;
        let mut tree = Tree::new();

        while let Some(entry) = decoder.next().await {
            let entry = entry?;
            let mut file = None;
            if matches!(entry.kind(), EntryKind::File { .. })
                && let Some(contents) = decoder.contents()?
            {
                std::pin::pin!(contents)
                    .read_to_end(file.insert(Vec::new()))
                    .await?;
            }

            assert!(tree.insert(entry.path().to_path_buf(), file).is_none());
        }

        Ok(tree)
    }

    // create_pxar
    #[test]
    fn invalid_utf8_names_are_archived_raw() -> Result<(), anyhow::Error> {
        let temp = tempfile::tempdir()?;
        let long_name = [0xff; 255];
        let long_name = OsStr::from_bytes(&long_name);

        let mut expected = Tree::new();
        for directory in [
            PathBuf::from("dir"),
            Path::new("dir").join(long_name),
            PathBuf::from("file"),
            PathBuf::from("pair"),
        ] {
            std::fs::create_dir(temp.path().join(&directory))?;
            expected.insert(directory, None);
        }
        for (path, contents) in [
            (Path::new("dir").join(long_name).join("inner.txt"), "inner"),
            (Path::new("file").join(long_name), "long"),
            (
                Path::new("pair").join(OsStr::from_bytes(b"\xff.txt")),
                "first",
            ),
            (
                Path::new("pair").join(OsStr::from_bytes(b"\xfe.txt")),
                "second",
            ),
        ] {
            std::fs::write(temp.path().join(&path), contents)?;
            expected.insert(path, Some(contents.as_bytes().to_vec()));
        }

        tokio_test::block_on(async {
            let filesystem = CapFilesystem::new(temp.path()).await?;
            let (archive, catalog) = create_pxar(
                filesystem,
                Cursor::new(Vec::new()),
                Path::new(""),
                vec!["dir", "file", "pair"],
                ArchiveProgress::default(),
                IsIgnoredFn::default(),
                CreatePxarOptions {
                    catalog_archive_name: "root.pxar.didx".to_string(),
                },
            )
            .await?;
            let archive = archive.into_inner();

            let mut catalog_paths: Vec<PathBuf> = parse_catalog(&catalog)?
                .into_iter()
                .map(|entry| entry.path)
                .collect();
            catalog_paths.sort_unstable();
            assert!(catalog_paths.iter().eq(expected.keys()));

            let mut expected: Tree = expected
                .into_iter()
                .map(|(path, contents)| (Path::new("/").join(path), contents))
                .collect();
            expected.insert(PathBuf::from("/"), None);
            assert_eq!(decode(&archive)?, expected);
            assert_eq!(decode_async(&archive).await?, expected);

            Ok(())
        })
    }
}
