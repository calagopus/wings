use super::ArchiveProgress;
use crate::{
    io::{
        abort::{AbortGuard, AbortWriter},
        compression::CompressionLevel,
        fixed_reader::FixedReader,
    },
    server::filesystem::{
        archive::{Archive, seven_zip_attributes},
        cap::FileType,
        virtualfs::IsIgnoredFn,
    },
    utils::PortablePermissions,
};
use sevenz_rust2::{
    EncoderConfiguration, EncoderMethod, NtTime,
    encoder_options::{EncoderOptions, Lzma2Options},
};
use std::{
    io::{Seek, Write},
    path::Path,
};

pub struct Create7zOptions {
    pub compression_level: CompressionLevel,
    pub threads: usize,
}

fn content_methods(level: u32, threads: u32, size: u64) -> Vec<EncoderConfiguration> {
    let options = if size < u64::from(lzma_rust2::LzmaOptions::with_preset(level).dict_size) {
        let mut options = Lzma2Options::from_level(level);
        options.set_dictionary_size((size as u32).next_power_of_two());

        options
    } else {
        Lzma2Options::from_level_mt(level, threads, 16 * 1024)
    };

    vec![
        EncoderConfiguration::new(EncoderMethod::LZMA2)
            .with_options(EncoderOptions::Lzma2(options)),
    ]
}

pub async fn create_7z<W: Write + Seek + Send + 'static>(
    filesystem: crate::server::filesystem::cap::CapFilesystem,
    destination: W,
    base: &Path,
    sources: Vec<impl AsRef<Path> + Send + 'static>,
    progress: ArchiveProgress,
    is_ignored: IsIgnoredFn,
    options: Create7zOptions,
) -> Result<W, anyhow::Error> {
    let base = filesystem.relative_path(base);
    let (_guard, listener) = AbortGuard::new();

    tokio::task::spawn_blocking(move || {
        let writer = std::io::BufWriter::with_capacity(crate::FILE_STREAM_BUFFER_SIZE, destination);
        let writer = AbortWriter::new(writer, listener);
        let mut archive = sevenz_rust2::ArchiveWriter::new(writer)?;
        let level = options.compression_level.to_lzma2_level();
        let threads = crate::threading::resolve_threads(options.threads) as u32;

        let mut directory_entries = chunked_vec::ChunkedVec::new();

        super::walk_sources(
            &filesystem,
            &base,
            sources,
            &is_ignored,
            |relative, path, metadata| {
                let mtime = metadata
                    .modified()
                    .map_or(None, |mtime| NtTime::try_from(mtime.into_std()).ok());
                let ctime = metadata
                    .created()
                    .map_or(None, |ctime| NtTime::try_from(ctime.into_std()).ok());
                let mode = PortablePermissions::from(metadata.permissions()).mode();

                if metadata.is_dir() {
                    if directory_entries.len() < Archive::MAX_DIRECTORY_MTIME_ENTRIES {
                        directory_entries.push((relative.to_path_buf(), mtime, ctime, mode));
                    }
                    progress.increment_bytes(metadata.len());
                } else if metadata.is_file() {
                    let file = filesystem.open_resolved(path)?;
                    let reader = progress.counting_reader(file);
                    let reader = FixedReader::new_with_fixed_bytes(reader, metadata.len() as usize);

                    let mut entry =
                        sevenz_rust2::ArchiveEntry::new_file(&super::entry_name(relative));
                    if let Some(mtime) = mtime {
                        entry.has_last_modified_date = true;
                        entry.last_modified_date = mtime;
                    }
                    if let Some(ctime) = ctime {
                        entry.has_creation_date = true;
                        entry.creation_date = ctime;
                    }
                    entry.has_windows_attributes = true;
                    entry.windows_attributes = seven_zip_attributes(FileType::File, mode);
                    entry.size = metadata.len();

                    archive.set_content_methods(content_methods(level, threads, entry.size));
                    archive.push_archive_entry(entry, Some(reader))?;
                    progress.increment_files();
                } else if let Ok(link_target) = filesystem.read_link_contents(path) {
                    let target = link_target.to_string_lossy();

                    let mut entry =
                        sevenz_rust2::ArchiveEntry::new_file(&super::entry_name(relative));
                    if let Some(mtime) = mtime {
                        entry.has_last_modified_date = true;
                        entry.last_modified_date = mtime;
                    }
                    if let Some(ctime) = ctime {
                        entry.has_creation_date = true;
                        entry.creation_date = ctime;
                    }
                    entry.has_windows_attributes = true;
                    entry.windows_attributes = seven_zip_attributes(FileType::Symlink, mode);
                    entry.size = target.len() as u64;

                    archive.set_content_methods(content_methods(level, threads, entry.size));
                    archive.push_archive_entry(entry, Some(target.as_bytes()))?;
                    progress.increment_bytes(metadata.len());
                    progress.increment_files();
                }

                Ok(())
            },
        )?;

        for (source_path, mtime, ctime, mode) in directory_entries {
            let mut entry =
                sevenz_rust2::ArchiveEntry::new_directory(&super::entry_name(&source_path));
            if let Some(mtime) = mtime {
                entry.has_last_modified_date = true;
                entry.last_modified_date = mtime;
            }
            if let Some(ctime) = ctime {
                entry.has_creation_date = true;
                entry.creation_date = ctime;
            }
            entry.has_windows_attributes = true;
            entry.windows_attributes = seven_zip_attributes(FileType::Dir, mode);

            archive.push_archive_entry(entry, None::<&[u8]>)?;
        }

        let mut inner = archive
            .finish()?
            .into_inner()
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)?;
        inner.flush()?;

        Ok(inner)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::filesystem::cap::CapFilesystem;
    use std::{collections::BTreeSet, io::Cursor};

    // create_7z
    #[test]
    fn entry_names_use_forward_slashes_for_files_and_directories() -> Result<(), anyhow::Error> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        std::fs::create_dir_all(root.join("tree").join("plugins").join("nested"))?;
        std::fs::write(
            root.join("tree")
                .join("plugins")
                .join("nested")
                .join("config.yml"),
            b"key: value\n",
        )?;
        std::fs::write(root.join("tree").join("top.txt"), b"top")?;

        let bytes = tokio_test::block_on(async {
            let filesystem = CapFilesystem::new(root).await?;
            let archive = create_7z(
                filesystem,
                Cursor::new(Vec::new()),
                Path::new(""),
                vec!["tree"],
                ArchiveProgress::default(),
                IsIgnoredFn::default(),
                Create7zOptions {
                    compression_level: CompressionLevel::BestSpeed,
                    threads: 1,
                },
            )
            .await?;
            Ok::<_, anyhow::Error>(archive.into_inner())
        })?;

        let archive =
            sevenz_rust2::Archive::read(&mut Cursor::new(bytes), &sevenz_rust2::Password::empty())?;
        let names: Vec<String> = archive.files.iter().map(|f| f.name().to_string()).collect();

        assert!(names.iter().all(|name| !name.contains('\\')), "{names:?}");

        let actual: BTreeSet<&str> = names
            .iter()
            .map(|name| name.trim_end_matches('/'))
            .collect();
        let expected: BTreeSet<&str> = [
            "tree",
            "tree/plugins",
            "tree/plugins/nested",
            "tree/plugins/nested/config.yml",
            "tree/top.txt",
        ]
        .into_iter()
        .collect();
        assert_eq!(actual, expected);

        Ok(())
    }
}
