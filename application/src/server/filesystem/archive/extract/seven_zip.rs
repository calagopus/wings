use super::super::{
    Archive, ExtractOptions, ZIP_SYMLINK_MAX_BYTES, create::ArchiveProgress,
    seven_zip_entry_is_symlink, seven_zip_unix_mode, zip_entry_read_symlink_target,
};
use crate::{
    io::abort::{AbortGuard, AbortReader},
    server::filesystem::{cap::FileType, virtualfs::VirtualWritableFilesystem},
    utils::PortablePermissions,
};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

pub async fn extract_seven_zip(
    archive: Archive,
    destination: PathBuf,
    destination_filesystem: Arc<dyn VirtualWritableFilesystem>,
    progress: ArchiveProgress,
    total: Option<Arc<AtomicU64>>,
    options: ExtractOptions,
) -> Result<(), anyhow::Error> {
    let Archive { server, source, .. } = archive;

    let source = source.seekable()?;
    let (guard, listener) = AbortGuard::new();

    tokio::task::spawn_blocking(move || -> Result<(), anyhow::Error> {
        let reader = super::super::multi_reader::MultiReader::from_seekable(source)?;
        let reader = AbortReader::new(reader, listener);
        let password = sevenz_rust2::Password::empty();
        let archive = sevenz_rust2::Archive::read(&mut reader.clone(), &password)?;

        if let Some(total) = total {
            total.store(
                archive.files.iter().map(|f| f.size).sum(),
                Ordering::Relaxed,
            );
        }

        let pool = crate::threading::build_pool(options.threads(&server))?;

        let error = Arc::new(crate::threading::SharedError::new());
        let block_index = AtomicUsize::new(0);

        pool.in_place_scope(|scope| {
            let archive = &archive;
            let reader = &reader;
            let block_index = &block_index;
            let progress = &progress;
            let destination = &destination;
            let destination_filesystem = &destination_filesystem;
            let error = &error;
            let options = &options;

            scope.spawn_broadcast(move |_, _| {
                let mut reader = reader.clone();
                let mut read_buffer = crate::io::mem_buffer(crate::BUFFER_SIZE);
                let password = sevenz_rust2::Password::empty();
                // entries of a block share one decoder, so a skipped entry still has
                // to be read for the next one to start at the right offset
                let skip = |reader: &mut dyn Read| {
                    std::io::copy(reader, &mut std::io::sink())
                        .map(|_| true)
                        .map_err(|err| sevenz_rust2::Error::Other(err.to_string().into()))
                };

                loop {
                    if error.stopped() {
                        return;
                    }

                    let block = block_index.fetch_add(1, Ordering::SeqCst);
                    if block >= archive.blocks.len() {
                        return;
                    }

                    let folder =
                        sevenz_rust2::BlockDecoder::new(1, block, archive, &password, &mut reader);
                    let mut last_parent = None;

                    if let Err(err) = folder.for_each_entries(&mut |entry, reader| {
                        let path = entry.name();
                        if path.starts_with('/') || path.starts_with('\\') {
                            return skip(reader);
                        }

                        let Some(destination_path) = options.resolve(destination, Path::new(path))
                        else {
                            return skip(reader);
                        };

                        if destination_filesystem.is_ignored(
                            &destination_path,
                            FileType::from_is_dir(entry.is_directory()),
                        ) {
                            return skip(reader);
                        }

                        let mode = seven_zip_unix_mode(entry).map(|(_, mode)| mode);

                        if entry.is_directory() {
                            if let Err(err) = destination_filesystem.create_dir_all(
                                &destination_path,
                                mode.map(PortablePermissions::from_mode_dir),
                            ) {
                                return Err(sevenz_rust2::Error::Other(err.to_string().into()));
                            }
                        } else {
                            options.on_file(&destination_path);

                            if let Some(parent) = destination_path.parent()
                                && last_parent.as_deref() != Some(parent)
                            {
                                if let Err(err) =
                                    destination_filesystem.create_dir_all(&parent, None)
                                {
                                    return Err(sevenz_rust2::Error::Other(err.to_string().into()));
                                }
                                last_parent = Some(parent.to_path_buf());
                            }

                            let modified_time = if entry.has_last_modified_date {
                                Some(entry.last_modified_date.into())
                            } else {
                                None
                            };

                            if seven_zip_entry_is_symlink(entry) {
                                if !(1..=ZIP_SYMLINK_MAX_BYTES).contains(&entry.size()) {
                                    return skip(reader);
                                }

                                let link = zip_entry_read_symlink_target(&mut *reader)?;
                                skip(reader)?;

                                if let Err(err) = destination_filesystem
                                    .create_symlink_with_metadata(
                                        &link,
                                        &destination_path,
                                        modified_time,
                                    )
                                {
                                    tracing::debug!(
                                        path = %destination_path.display(),
                                        "failed to create symlink from archive: {:#?}",
                                        err
                                    );
                                }

                                progress.increment_files();
                                return Ok(true);
                            }

                            let mut writer = destination_filesystem
                                .create_file_with_metadata(
                                    &destination_path,
                                    mode.map(PortablePermissions::from_mode_file),
                                    modified_time,
                                )
                                .map_err(|e| std::io::Error::other(e.to_string()))?;

                            let mut reader = progress.counting_reader(reader);

                            crate::io::copy_shared(&mut read_buffer, &mut reader, &mut writer)?;
                            writer.flush()?;
                            drop(writer);

                            progress.increment_files();
                        }

                        Ok(true)
                    }) {
                        error.fail(err);
                    }
                }
            });
        });

        if let Some(err) = error.take() {
            Err(err.into())
        } else {
            for (index, entry) in archive.files.iter().enumerate() {
                let directory = entry.is_directory();
                let stream_less = archive
                    .stream_map
                    .file_block_index
                    .get(index)
                    .is_some_and(Option::is_none);
                if !directory && (!stream_less || entry.is_anti_item()) {
                    continue;
                }

                let path = entry.name();
                if path.starts_with('/') || path.starts_with('\\') {
                    continue;
                }

                let Some(destination_path) = options.resolve(&destination, Path::new(path)) else {
                    continue;
                };

                if destination_filesystem
                    .is_ignored(&destination_path, FileType::from_is_dir(directory))
                {
                    continue;
                }

                let unix_mode = seven_zip_unix_mode(entry);
                let modified_time = entry
                    .has_last_modified_date
                    .then(|| entry.last_modified_date.into());

                if directory {
                    destination_filesystem.create_dir_all(
                        &destination_path,
                        unix_mode.map(|(_, mode)| PortablePermissions::from_mode_dir(mode)),
                    )?;

                    if let Some(modified_time) = modified_time {
                        destination_filesystem.set_times(
                            &destination_path,
                            FileType::Dir,
                            modified_time,
                            None,
                        )?;
                    }

                    continue;
                }

                if seven_zip_entry_is_symlink(entry) {
                    continue;
                }

                options.on_file(&destination_path);

                if let Some(parent) = destination_path.parent() {
                    destination_filesystem.create_dir_all(&parent, None)?;
                }

                destination_filesystem.create_file_with_metadata(
                    &destination_path,
                    unix_mode.map(|(_, mode)| PortablePermissions::from_mode_file(mode)),
                    modified_time,
                )?;
                progress.increment_files();
            }

            Ok(())
        }
    })
    .await??;

    drop(guard);

    Ok(())
}
