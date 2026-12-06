use crate::{
    io::{
        SafeDigestExt,
        abort::{AbortGuard, AbortReader},
        compression::{CompressionLevel, writer::CompressionWriter},
        fixed_reader::FixedReader,
    },
    remote::backups::RawServerBackup,
    response::ApiResponse,
    server::{
        backup::{
            Backup, BackupCleanExt, BackupCreateExt, BackupExt, BackupFindExt, BackupStream,
            BackupStreamCreateExt, BackupStreamExt, BackupTestExt, DumpSource,
        },
        filesystem::{
            archive::StreamableArchiveFormat,
            cap::{CapFilesystem, FileType, WalkEntry},
            virtualfs::{
                ByteRange, IgnoreVerdict, IsIgnoredFn, VirtualReadableFilesystem,
                archive::ddup_bak::VirtualDdupBakArchive,
            },
        },
    },
    utils::PortablePermissions,
};
use ddup_bak::archive::entries::Entry;
use ignore::WalkBuilder;
use itaf::encoder::{EncoderOptions, ItafEncoder, Metadata};
use sha2::Digest;
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};
use tokio::{io::AsyncReadExt, sync::RwLock};

const FILES_IN_FLIGHT: usize = 256;

static REPOSITORY: RwLock<Option<Arc<ddup_bak::repository::Repository>>> = RwLock::const_new(None);

pub async fn get_repository(
    config: &crate::config::Config,
) -> Result<Arc<ddup_bak::repository::Repository>, anyhow::Error> {
    if let Some(repository) = REPOSITORY.read().await.as_ref() {
        return Ok(Arc::clone(repository));
    }

    let path = config.resolve_as_path(|cfg| &cfg.system.backup_directory);
    if tokio::fs::metadata(path.join(".ddup-bak")).await.is_ok() {
        let repository = Arc::new(
            tokio::task::spawn_blocking(move || {
                ddup_bak::repository::Repository::open_or_rebuild(
                    &path,
                    1024 * 1024,
                    0,
                    None,
                    None,
                    None,
                )
            })
            .await??,
        );
        *REPOSITORY.write().await = Some(Arc::clone(&repository));

        Ok(repository)
    } else {
        let repository = Arc::new(
            tokio::task::spawn_blocking(move || {
                ddup_bak::repository::Repository::new_with_hash(
                    &path,
                    1024 * 1024,
                    0,
                    ddup_bak::chunks::HashAlgorithm::Blake3,
                    None,
                )
            })
            .await??,
        );
        repository.save()?;
        *REPOSITORY.write().await = Some(Arc::clone(&repository));

        Ok(repository)
    }
}

struct CapWalkEntry {
    entry: WalkEntry,
    filesystem: CapFilesystem,
}

impl ddup_bak::walk::WalkEntry for CapWalkEntry {
    fn path(&self) -> &Path {
        &self.entry.path
    }

    fn metadata(&self) -> std::io::Result<ddup_bak::walk::EntryMetadata> {
        let metadata = self.entry.metadata()?;
        let file_type = metadata.file_type();

        Ok(ddup_bak::walk::EntryMetadata {
            kind: if file_type.is_file() {
                ddup_bak::walk::EntryKind::File
            } else if file_type.is_dir() {
                ddup_bak::walk::EntryKind::Directory
            } else if file_type.is_symlink() {
                ddup_bak::walk::EntryKind::Symlink
            } else {
                ddup_bak::walk::EntryKind::Other
            },
            mode: crate::server::filesystem::raw_mode(&metadata).into(),
            #[cfg(unix)]
            owner: {
                use cap_std::fs::MetadataExt;

                (metadata.uid(), metadata.gid())
            },
            #[cfg(not(unix))]
            owner: (0, 0),
            mtime: metadata
                .modified()
                .map_or(SystemTime::UNIX_EPOCH, |modified| modified.into_std()),
        })
    }

    fn open(&self) -> std::io::Result<std::fs::File> {
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;

            options.custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            );
        }

        self.entry.open_with(options)
    }

    fn read_link(&self) -> std::io::Result<PathBuf> {
        self.filesystem.read_link_contents(&self.entry.path)
    }

    fn target_is_dir(&self) -> bool {
        self.filesystem
            .metadata(&self.entry.path)
            .is_ok_and(|metadata| metadata.is_dir())
    }
}

fn walk_entries(
    filesystem: &CapFilesystem,
    ignore: crate::server::filesystem::ignore_list::IgnoreList,
) -> Result<impl Iterator<Item = std::io::Result<CapWalkEntry>> + use<>, std::io::Error> {
    let mut walker = filesystem
        .walk_dir(Path::new(""))?
        .with_is_ignored(IsIgnoredFn::from(move |file_type, path| {
            ignore
                .verdict(file_type, path)
                .reachable(file_type)
                .map_or(IgnoreVerdict::Skip, IgnoreVerdict::Keep)
        }));
    let filesystem = filesystem.clone();

    Ok(
        std::iter::from_fn(move || walker.next_entry()).map(move |entry| {
            entry.map(|entry| CapWalkEntry {
                entry,
                filesystem: filesystem.clone(),
            })
        }),
    )
}

fn calculate_entry_size(total_size: &mut u64, total_files: &mut u64, entry: &Entry) {
    let mut stack = vec![entry];

    while let Some(entry) = stack.pop() {
        match entry {
            Entry::File(file) => {
                *total_size += file.size_real;
                *total_files += 1;
            }
            Entry::Directory(directory) => stack.extend(directory.entries.iter()),
            Entry::Symlink(_) => {
                *total_files += 1;
            }
        }
    }
}

pub struct DdupBakBackup {
    uuid: uuid::Uuid,
    archive: Arc<ddup_bak::archive::Archive>,
}

impl DdupBakBackup {
    fn get_dump_staging_path(config: &crate::config::Config, uuid: uuid::Uuid) -> PathBuf {
        config
            .resolve_as_path(|cfg| &cfg.system.backup_directory)
            .join(".ddup-bak-dumps")
            .join(uuid.to_string())
    }

    fn dump_entry(&self) -> Option<&Entry> {
        self.archive
            .entries()
            .iter()
            .find(|entry| matches!(entry, Entry::File(_)))
    }

    fn tar_convert_entries(
        entry: &Entry,
        repository: &ddup_bak::repository::Repository,
        archive: &mut tar::Builder<impl Write + 'static>,
        parent_path: &Path,
    ) -> Result<(), anyhow::Error> {
        let mut stack: Vec<(PathBuf, &Entry)> = vec![(parent_path.to_path_buf(), entry)];

        while let Some((parent_path, entry)) = stack.pop() {
            let mut entry_header = tar::Header::new_gnu();
            entry_header.set_size(0);
            entry_header.set_mode(entry.mode().bits());
            entry_header.set_mtime(
                entry
                    .mtime()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs(),
            );

            let path = parent_path.join(entry.name());

            match entry {
                Entry::Directory(dir) => {
                    entry_header.set_entry_type(tar::EntryType::Directory);

                    archive.append_data(&mut entry_header, &path, std::io::empty())?;

                    for child in dir.entries.iter().rev() {
                        stack.push((path.clone(), child));
                    }
                }
                Entry::File(file) => {
                    entry_header.set_entry_type(tar::EntryType::Regular);
                    entry_header.set_size(file.size_real);

                    let reader = FixedReader::new_with_fixed_bytes(
                        Box::new(repository.entry_reader(Entry::File(file.clone()))?),
                        file.size_real as usize,
                    );

                    archive.append_data(&mut entry_header, &path, reader)?;
                }
                Entry::Symlink(link) => {
                    entry_header.set_entry_type(tar::EntryType::Symlink);

                    archive.append_link(&mut entry_header, &path, &link.target)?;
                }
            }
        }

        Ok(())
    }

    fn zip_convert_entries(
        entry: &Entry,
        repository: &ddup_bak::repository::Repository,
        zip: &mut zip::ZipWriter<zip::write::StreamWriter<crate::io::pipe::SyncPipeWriter>>,
        compression_level: CompressionLevel,
        parent_path: &Path,
    ) -> Result<(), anyhow::Error> {
        let mut stack: Vec<(PathBuf, &Entry)> = vec![(parent_path.to_path_buf(), entry)];

        while let Some((parent_path, entry)) = stack.pop() {
            let size = match entry {
                Entry::File(file) => file.size,
                _ => 0,
            };

            let mut options: zip::write::FileOptions<'_, '_, ()> =
                zip::write::FileOptions::default()
                    .compression_level(Some(compression_level.to_deflate_level() as i64))
                    .unix_permissions(entry.mode().bits())
                    .large_file(size >= u32::MAX as u64);
            {
                let mtime = entry.mtime();

                options = options.last_modified_time(
                    crate::server::filesystem::archive::zip_datetime(mtime).unwrap_or_default(),
                );
            }

            let path = parent_path.join(entry.name());

            match entry {
                Entry::Directory(dir) => {
                    zip.add_directory(path.to_string_lossy(), options)?;

                    for child in dir.entries.iter().rev() {
                        stack.push((path.clone(), child));
                    }
                }
                Entry::File(file) => {
                    let mut reader = FixedReader::new_with_fixed_bytes(
                        Box::new(repository.entry_reader(Entry::File(file.clone()))?),
                        file.size_real as usize,
                    );

                    zip.start_file(path.to_string_lossy(), options)?;
                    crate::io::copy(&mut reader, zip)?;
                }
                Entry::Symlink(link) => {
                    zip.add_symlink(&link.name, &link.target, options)?;
                }
            }
        }

        Ok(())
    }

    fn itaf_convert_entries<W: std::io::Write>(
        entry: &Entry,
        repository: &ddup_bak::repository::Repository,
        itaf_enc: &mut ItafEncoder<W>,
        parent_path: &Path,
    ) -> Result<(), anyhow::Error> {
        enum Work<'a> {
            Visit {
                parent_path: PathBuf,
                entry: &'a Entry,
            },
            ExitDir,
        }

        let mut stack: Vec<Work> = vec![Work::Visit {
            parent_path: parent_path.to_path_buf(),
            entry,
        }];

        while let Some(work) = stack.pop() {
            let (parent_path, entry) = match work {
                Work::ExitDir => {
                    itaf_enc.exit_dir()?;
                    continue;
                }
                Work::Visit { parent_path, entry } => (parent_path, entry),
            };

            let path = parent_path.join(entry.name());

            let mtime = entry
                .mtime()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let meta = Metadata {
                uid: 0,
                gid: 0,
                mode: entry.mode().bits(),
                modified: std::time::UNIX_EPOCH + mtime,
            };
            let name: compact_str::CompactString = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into();

            match entry {
                Entry::Directory(dir) => {
                    if itaf::spec::validate_name(&name).is_ok() {
                        itaf_enc.enter_dir(&name, &meta)?;
                        stack.push(Work::ExitDir);
                        for child in dir.entries.iter().rev() {
                            stack.push(Work::Visit {
                                parent_path: path.clone(),
                                entry: child,
                            });
                        }
                    }
                }
                Entry::File(file) => {
                    if itaf::spec::validate_name(&name).is_ok() {
                        let mut reader = FixedReader::new_with_fixed_bytes(
                            Box::new(repository.entry_reader(Entry::File(file.clone()))?),
                            file.size_real as usize,
                        );
                        itaf_enc.add_file(&name, &meta, file.size_real, &mut reader)?;
                    }
                }
                Entry::Symlink(link) => {
                    if itaf::spec::validate_name(&name).is_ok() {
                        itaf_enc.add_symlink(&name, &link.target, false, &meta)?;
                    }
                }
            }
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl BackupFindExt for DdupBakBackup {
    async fn find(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
    ) -> Result<Option<Backup>, anyhow::Error> {
        let repository = get_repository(&state.config).await?;

        if let Ok(archive) =
            tokio::task::spawn_blocking(move || repository.get_archive(&uuid.to_string())).await?
        {
            Ok(Some(Backup::DdupBak(DdupBakBackup {
                uuid,
                archive: Arc::new(archive),
            })))
        } else {
            Ok(None)
        }
    }
}

#[async_trait::async_trait]
impl BackupCreateExt for DdupBakBackup {
    async fn create(
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        progress: crate::server::filesystem::archive::create::ArchiveProgress,
        total: Arc<AtomicU64>,
        ignore: crate::server::filesystem::ignore_list::IgnoreList,
        _ignore_raw: compact_str::CompactString,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let repository = get_repository(&server.app_state.config).await?;
        let path = repository.archive_path(&uuid.to_string())?;
        let (_guard, listener) = AbortGuard::new();

        let total_task = {
            let filesystem = server.filesystem.clone();
            let total = Arc::clone(&total);
            let ignore = ignore.clone();
            let listener = listener.clone();

            async move {
                tokio::task::spawn_blocking(move || {
                    let mut walker = filesystem
                        .walk_dir(Path::new(""))?
                        .with_is_ignored(ignore.into());
                    while let Some(Ok(entry)) = walker.next_entry() {
                        if listener.is_aborted() {
                            break;
                        }

                        let metadata = match entry.metadata() {
                            Ok(metadata) => metadata,
                            Err(_) => continue,
                        };

                        total.fetch_add(metadata.len(), Ordering::Relaxed);
                    }

                    Ok::<_, anyhow::Error>(())
                })
                .await?
            }
        };

        let server = server.clone();
        let archive_task =
            tokio::task::spawn_blocking(move || -> Result<(u64, u64), anyhow::Error> {
                let archive = repository.create_archive_from_walker(
                    &uuid.to_string(),
                    walk_entries(&server.filesystem, ignore)?,
                    None,
                    Some({
                        let compression_format = server
                            .app_state
                            .config
                            .load()
                            .system
                            .backups
                            .ddup_bak
                            .compression_format;

                        Arc::new(move |_, metadata| {
                            progress.increment_bytes(metadata.len());
                            progress.increment_files();

                            match compression_format {
                                crate::config::SystemBackupsDdupBakCompressionFormat::None => {
                                    ddup_bak::archive::CompressionFormat::None
                                }
                                crate::config::SystemBackupsDdupBakCompressionFormat::Deflate => {
                                    ddup_bak::archive::CompressionFormat::Deflate
                                }
                                crate::config::SystemBackupsDdupBakCompressionFormat::Gzip => {
                                    ddup_bak::archive::CompressionFormat::Gzip
                                }
                                crate::config::SystemBackupsDdupBakCompressionFormat::Brotli => {
                                    ddup_bak::archive::CompressionFormat::Brotli
                                }
                                crate::config::SystemBackupsDdupBakCompressionFormat::Zstd => {
                                    ddup_bak::archive::CompressionFormat::Zstd
                                }
                            }
                        })
                    }),
                    Some(Arc::new(move || listener.is_aborted())),
                    server
                        .app_state
                        .config
                        .load()
                        .system
                        .backups
                        .ddup_bak
                        .create_threads,
                )?;

                repository.save()?;

                let mut total_size = 0;
                let mut total_files = 0;

                for entry in archive.entries.into_iter() {
                    calculate_entry_size(&mut total_size, &mut total_files, &entry);
                }

                Ok((total_size, total_files))
            });

        let (total_size, total_files) = match tokio::join!(total_task, archive_task) {
            (Ok(()), Ok(Ok(size))) => size,
            (Err(err), _) => return Err(err),
            (_, Err(err)) => return Err(err.into()),
            (_, Ok(Err(err))) => return Err(err),
        };

        let mut hasher = sha2::Sha256::new();
        let mut file = tokio::fs::File::open(path).await?;

        let mut buffer = crate::io::mem_buffer(crate::BUFFER_SIZE);
        loop {
            let bytes_read = file.read(&mut buffer).await?;
            if bytes_read == 0 {
                break;
            }

            hasher.safe_update(&buffer, bytes_read)?;
        }

        Ok(RawServerBackup {
            checksum: format!(
                "{}-{}",
                file.metadata().await?.len(),
                hex::encode(hasher.finalize())
            ),
            checksum_type: "ddup-sha256".into(),
            size: total_size,
            files: total_files,
            successful: true,
            browsable: true,
            streaming: true,
            parts: vec![],
        })
    }
}

#[async_trait::async_trait]
impl BackupStreamCreateExt for DdupBakBackup {
    async fn create_from_stream(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
        extension: &str,
        _compression: crate::io::compression::CompressionType,
        source: DumpSource,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let repository = get_repository(&state.config).await?;
        let path = repository.archive_path(&uuid.to_string())?;

        let staging_dir = Self::get_dump_staging_path(&state.config, uuid);
        tokio::fs::create_dir_all(&staging_dir).await?;
        let staged_file = staging_dir.join(format!("{uuid}.{extension}"));
        let (_guard, listener) = AbortGuard::new();

        let result = async {
            let mut reader = source.await?;
            let mut file = tokio::fs::File::create(&staged_file).await?;
            crate::io::async_copy(&mut reader, &mut file).await?;
            file.sync_all().await?;
            drop(file);

            let compression_format = state
                .config
                .load()
                .system
                .backups
                .ddup_bak
                .compression_format;
            let create_threads = state.config.load().system.backups.ddup_bak.create_threads;
            let repository = Arc::clone(&repository);
            let staging_dir = staging_dir.clone();

            tokio::task::spawn_blocking(move || -> Result<u64, anyhow::Error> {
                let archive = repository.create_archive_with_abort(
                    &uuid.to_string(),
                    Some(
                        WalkBuilder::new(&staging_dir)
                            .ignore(false)
                            .git_ignore(false)
                            .follow_links(false)
                            .git_global(false)
                            .hidden(false)
                            .build(),
                    ),
                    Some(&staging_dir),
                    None,
                    Some(Arc::new(move |_, _| match compression_format {
                        crate::config::SystemBackupsDdupBakCompressionFormat::None => {
                            ddup_bak::archive::CompressionFormat::None
                        }
                        crate::config::SystemBackupsDdupBakCompressionFormat::Deflate => {
                            ddup_bak::archive::CompressionFormat::Deflate
                        }
                        crate::config::SystemBackupsDdupBakCompressionFormat::Gzip => {
                            ddup_bak::archive::CompressionFormat::Gzip
                        }
                        crate::config::SystemBackupsDdupBakCompressionFormat::Brotli => {
                            ddup_bak::archive::CompressionFormat::Brotli
                        }
                        crate::config::SystemBackupsDdupBakCompressionFormat::Zstd => {
                            ddup_bak::archive::CompressionFormat::Zstd
                        }
                    })),
                    Some(Arc::new(move || listener.is_aborted())),
                    create_threads,
                )?;

                repository.save()?;

                let mut total_size = 0;
                let mut total_files = 0;

                for entry in archive.entries.iter() {
                    calculate_entry_size(&mut total_size, &mut total_files, entry);
                }

                Ok(total_size)
            })
            .await?
        }
        .await;

        if let Err(err) = tokio::fs::remove_dir_all(&staging_dir).await {
            tracing::warn!(backup = %uuid, "failed to remove ddup-bak dump staging directory: {:?}", err);
        }

        let total_size = result?;

        let mut hasher = sha2::Sha256::new();
        let mut file = tokio::fs::File::open(path).await?;

        let mut buffer = crate::io::mem_buffer(crate::BUFFER_SIZE);
        loop {
            let bytes_read = file.read(&mut buffer).await?;
            if bytes_read == 0 {
                break;
            }

            hasher.safe_update(&buffer, bytes_read)?;
        }

        Ok(RawServerBackup {
            checksum: format!(
                "{}-{}",
                file.metadata().await?.len(),
                hex::encode(hasher.finalize())
            ),
            checksum_type: "ddup-sha256".into(),
            size: total_size,
            files: 0,
            successful: true,
            browsable: false,
            streaming: false,
            parts: vec![],
        })
    }
}

#[async_trait::async_trait]
impl BackupStreamExt for DdupBakBackup {
    async fn read_stream(
        &self,
        state: &crate::routes::State,
        _download_url: Option<compact_str::CompactString>,
    ) -> Result<BackupStream, anyhow::Error> {
        let repository = get_repository(&state.config).await?;

        let Some(Entry::File(file)) = self.dump_entry() else {
            return Err(anyhow::anyhow!(
                "ddup-bak archive does not contain a database dump"
            ));
        };

        let reader = repository.entry_reader(Entry::File(file.clone()))?;

        Ok(BackupStream {
            reader: Box::new(crate::io::compression::reader::AsyncCompressionReader::new(
                reader,
                crate::io::compression::CompressionType::None,
            )),
            size: Some(file.size_real),
            file_name: file.name.as_str().into(),
        })
    }
}

#[async_trait::async_trait]
impl BackupExt for DdupBakBackup {
    #[inline]
    fn uuid(&self) -> uuid::Uuid {
        self.uuid
    }

    async fn download(
        &self,
        state: &crate::routes::State,
        archive_format: StreamableArchiveFormat,
        _range: Option<ByteRange>,
    ) -> Result<ApiResponse, anyhow::Error> {
        let repository = get_repository(&state.config).await?;

        let archive = self.archive.clone();
        let compression_level = state.config.load().system.backups.compression_level;
        let (reader, writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
        let (reader, signal) = crate::io::fallible_reader::FallibleReader::new_with_eof(reader);

        match archive_format {
            StreamableArchiveFormat::Zip => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let writer = writer.into_sync();
                    let mut zip = zip::ZipWriter::new_stream(writer);

                    for entry in archive.entries.iter() {
                        DdupBakBackup::zip_convert_entries(
                            entry,
                            &repository,
                            &mut zip,
                            compression_level,
                            Path::new(""),
                        )?;
                    }

                    let mut inner = zip.finish()?.into_inner();
                    inner.flush()?;
                    inner.shutdown()?;

                    Ok(())
                });
            }
            f if f.is_tar() => {
                let writer = CompressionWriter::new(
                    writer.into_sync(),
                    f.compression_format(),
                    compression_level,
                    state.config.load().api.file_compression_threads,
                )?;

                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let mut tar = tar::Builder::new(writer);
                    tar.mode(tar::HeaderMode::Complete);

                    for entry in archive.entries.iter() {
                        DdupBakBackup::tar_convert_entries(
                            entry,
                            &repository,
                            &mut tar,
                            Path::new(""),
                        )?;
                    }

                    tar.finish()?;
                    let mut inner = tar.into_inner()?.finish()?;
                    inner.flush()?;
                    inner.shutdown()?;

                    Ok(())
                });
            }
            f if f.is_itaf() => {
                let writer = CompressionWriter::new(
                    writer.into_sync(),
                    f.compression_format(),
                    compression_level,
                    state.config.load().api.file_compression_threads,
                )?;

                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let mut itaf_enc = ItafEncoder::new(
                        writer,
                        EncoderOptions {
                            base_timestamp: None,
                            crc_enabled: true,
                        },
                    )?;

                    for entry in archive.entries.iter() {
                        DdupBakBackup::itaf_convert_entries(
                            entry,
                            &repository,
                            &mut itaf_enc,
                            Path::new(""),
                        )?;
                    }

                    let mut inner = itaf_enc.finish()?.finish()?;
                    inner.flush()?;
                    inner.shutdown()?;

                    Ok(())
                });
            }
            _ => {
                tracing::error!(
                    "unsupported archive format for ddup_bak backup download: {}",
                    archive_format.extension()
                );
            }
        }

        Ok(ApiResponse::new_stream(reader)
            .with_header(
                "Content-Disposition",
                &format!(
                    "attachment; filename={}.{}",
                    self.uuid,
                    archive_format.extension()
                ),
            )
            .with_header("Content-Type", archive_format.mime_type()))
    }

    async fn restore(
        &self,
        server: &crate::server::Server,
        progress: crate::server::filesystem::archive::create::ArchiveProgress,
        total: Arc<AtomicU64>,
        _download_url: Option<compact_str::CompactString>,
    ) -> Result<(), anyhow::Error> {
        let repository = get_repository(&server.app_state.config).await?;

        let archive = self.archive.clone();
        let threads = server
            .app_state
            .config
            .load()
            .system
            .backups
            .ddup_bak
            .restore_threads;

        let server = server.clone();
        let (_guard, listener) = AbortGuard::new();
        tokio::task::spawn_blocking(move || -> Result<(), anyhow::Error> {
            let mut total_size = 0;

            for entry in archive.entries.iter() {
                calculate_entry_size(&mut total_size, &mut 0, entry);
            }

            total.store(total_size, Ordering::SeqCst);

            enum Step<'a> {
                Enter(Arc<Path>, &'a Entry),
                Leave(PathBuf, std::time::SystemTime),
            }

            let pool = crate::threading::build_pool(threads)?;
            let in_flight = crate::threading::InFlightLimit::new(FILES_IN_FLIGHT);
            let error = Arc::new(crate::threading::SharedError::new());

            pool.in_place_scope(|scope| {
                let walk = || -> Result<(), anyhow::Error> {
                    let root: Arc<Path> = Arc::from(Path::new("."));
                    let mut steps: Vec<Step> = archive
                        .entries()
                        .iter()
                        .rev()
                        .map(|entry| Step::Enter(Arc::clone(&root), entry))
                        .collect();

                    while let Some(step) = steps.pop() {
                        let (parent, entry) = match step {
                            Step::Enter(parent, entry) => (parent, entry),
                            Step::Leave(path, mtime) => {
                                server.filesystem.set_times(&path, mtime, None)?;
                                continue;
                            }
                        };

                        if error.stopped() || listener.is_aborted() {
                            break;
                        }

                        let path = parent.join(entry.name());

                        if server
                            .filesystem
                            .is_ignored(&path, FileType::from_is_dir(entry.is_directory()))
                        {
                            continue;
                        }

                        match entry {
                            Entry::File(file) => {
                                super::log_restoring(&server, &path);

                                let permit = in_flight.acquire();
                                let mut writer = crate::server::filesystem::file::ServerFile::new(
                                    server.clone(),
                                    &path,
                                    Some(PortablePermissions::from_mode_file(file.mode.bits())),
                                    Some(file.mtime),
                                )?;

                                let repository = &repository;
                                let progress = progress.clone();
                                let error = Arc::clone(&error);
                                let listener = listener.clone();
                                scope.spawn(move |_| {
                                    let _permit = permit;
                                    if error.stopped() || listener.is_aborted() {
                                        return;
                                    }

                                    let run = || -> Result<(), anyhow::Error> {
                                        let reader = AbortReader::new(
                                            repository.entry_reader(Entry::File(file.clone()))?,
                                            listener,
                                        );
                                        let mut reader = progress.counting_reader(reader);

                                        crate::io::copy(&mut reader, &mut writer)?;
                                        writer.flush()?;

                                        progress.increment_files();

                                        Ok(())
                                    };

                                    if let Err(err) = run() {
                                        error.fail(err);
                                    }
                                });
                            }
                            Entry::Directory(directory) => {
                                server.filesystem.create_chowned_dir_all(
                                    &path,
                                    Some(PortablePermissions::from_mode_dir(directory.mode.bits())),
                                )?;

                                let parent: Arc<Path> = Arc::from(path.as_path());
                                steps.push(Step::Leave(path, directory.mtime));
                                steps.extend(
                                    directory
                                        .entries
                                        .iter()
                                        .rev()
                                        .map(|child| Step::Enter(Arc::clone(&parent), child)),
                                );
                            }
                            Entry::Symlink(symlink) => {
                                if let Err(err) = server.filesystem.symlink_with_modified(
                                    &symlink.target,
                                    &path,
                                    Some(symlink.mtime),
                                ) {
                                    tracing::debug!(
                                        path = %path.display(),
                                        "failed to create symlink from backup: {:?}",
                                        err
                                    );
                                } else {
                                    progress.increment_files();
                                }
                            }
                        }
                    }

                    Ok(())
                };

                if let Err(err) = walk() {
                    error.fail(err);
                }
            });

            if let Some(err) = error.take() {
                return Err(err);
            }

            Ok(())
        })
        .await??;

        Ok(())
    }

    async fn delete(&self, state: &crate::routes::State) -> Result<(), anyhow::Error> {
        let repository = get_repository(&state.config).await?;

        let uuid = self.uuid;
        tokio::task::spawn_blocking(move || -> Result<(), anyhow::Error> {
            repository.delete_archive(&uuid.to_string(), None)?;
            repository.save()?;

            Ok(())
        })
        .await??;

        state
            .backup_manager
            .invalidate_cached_browse(self.uuid)
            .await;

        Ok(())
    }

    async fn browse(
        &self,
        server: &crate::server::Server,
    ) -> Result<Arc<dyn VirtualReadableFilesystem>, anyhow::Error> {
        let repository = get_repository(&server.app_state.config).await?;
        let path = repository.archive_path(&self.uuid.to_string())?;

        let metadata = tokio::fs::metadata(&path).await?;

        Ok(Arc::new(VirtualDdupBakArchive::new(
            server.clone(),
            self.archive.clone(),
            metadata.created().map_or_else(
                |_| Default::default(),
                |dt| jiff::Timestamp::try_from(dt).unwrap_or_default(),
            ),
            Some(get_repository(&server.app_state.config).await?),
        )))
    }
}

#[async_trait::async_trait]
impl BackupTestExt for DdupBakBackup {
    type Configuration = ();

    async fn test(
        state: &crate::routes::State,
        _configuration: Option<Self::Configuration>,
    ) -> Result<(), anyhow::Error> {
        super::probe_backup_directory(&state.config).await
    }
}

#[async_trait::async_trait]
impl BackupCleanExt for DdupBakBackup {
    async fn clean(server: &crate::server::Server, uuid: uuid::Uuid) -> Result<(), anyhow::Error> {
        let repository = get_repository(&server.app_state.config).await?;

        tokio::task::spawn_blocking(move || -> Result<(), anyhow::Error> {
            match repository.delete_archive(&uuid.to_string(), None) {
                Ok(()) => repository.save()?,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }

            Ok(())
        })
        .await??;

        match tokio::fs::remove_dir_all(Self::get_dump_staging_path(&server.app_state.config, uuid))
            .await
        {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::filesystem::ignore_list::IgnoreList;
    use ddup_bak::{repository::Repository, walk::WalkEntry as _};

    struct Sandbox {
        dir: tempfile::TempDir,
        filesystem: CapFilesystem,
        repository: Repository,
    }

    impl Sandbox {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("server")).unwrap();
            std::fs::create_dir_all(dir.path().join("outside")).unwrap();
            let filesystem = CapFilesystem::new_blocking(&dir.path().join("server")).unwrap();
            let repository = Repository::new(&dir.path().join("repo"), 4096, 0, None).unwrap();

            Self {
                dir,
                filesystem,
                repository,
            }
        }

        fn server(&self) -> PathBuf {
            self.dir.path().join("server")
        }

        fn outside(&self) -> PathBuf {
            self.dir.path().join("outside")
        }

        fn backup(
            &self,
            entries: impl IntoIterator<Item = std::io::Result<CapWalkEntry>>,
        ) -> std::io::Result<PathBuf> {
            self.repository
                .create_archive_from_walker("backup", entries, None, None, None, 2)?;
            let restored = self.dir.path().join("restored");
            self.repository
                .restore_archive_to("backup", &restored, None, None, 2)?;

            Ok(restored)
        }
    }

    fn take_until(
        entries: &mut impl Iterator<Item = std::io::Result<CapWalkEntry>>,
        path: &str,
    ) -> (Vec<std::io::Result<CapWalkEntry>>, CapWalkEntry) {
        let mut taken = Vec::new();
        for entry in entries.by_ref() {
            let entry = entry.unwrap();
            if entry.entry.path == Path::new(path) {
                return (taken, entry);
            }
            taken.push(Ok(entry));
        }

        panic!("walk never yielded {path}");
    }

    fn relative_paths(root: &Path, dir: &Path, paths: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            paths.push(path.strip_prefix(root).unwrap().to_path_buf());
            if path.is_dir() {
                relative_paths(root, &path, paths);
            }
        }
    }

    // walk_entries
    #[cfg(unix)]
    #[test]
    fn a_parent_swapped_for_a_symlink_after_listing_never_archives_host_files() {
        let sandbox = Sandbox::new();
        std::fs::create_dir(sandbox.server().join("a")).unwrap();
        std::fs::write(sandbox.server().join("a/x"), "tenant").unwrap();
        std::fs::write(sandbox.outside().join("x"), "host secret").unwrap();

        let mut entries = walk_entries(&sandbox.filesystem, IgnoreList::empty()).unwrap();
        let (mut taken, target) = take_until(&mut entries, "a/x");
        std::fs::rename(sandbox.server().join("a"), sandbox.server().join("moved")).unwrap();
        std::os::unix::fs::symlink(sandbox.outside(), sandbox.server().join("a")).unwrap();
        taken.push(Ok(target));

        if let Ok(restored) = sandbox.backup(taken.into_iter().chain(entries)) {
            assert_eq!(
                std::fs::read_to_string(restored.join("a/x")).unwrap(),
                "tenant"
            );
        }
    }

    #[test]
    fn reincluded_children_keep_their_parent_and_nothing_else() {
        let sandbox = Sandbox::new();
        std::fs::create_dir(sandbox.server().join("keep")).unwrap();
        std::fs::write(sandbox.server().join("keep/file"), "kept").unwrap();
        std::fs::write(sandbox.server().join("keep/other"), "dropped").unwrap();
        std::fs::write(sandbox.server().join("drop"), "dropped").unwrap();

        let ignore = IgnoreList::from_lines(["/*", "!/keep/file"]).unwrap();
        let restored = sandbox
            .backup(walk_entries(&sandbox.filesystem, ignore).unwrap())
            .unwrap();

        let mut paths = Vec::new();
        relative_paths(&restored, &restored, &mut paths);
        paths.sort();
        assert_eq!(paths, [PathBuf::from("keep"), PathBuf::from("keep/file")]);
    }

    // CapWalkEntry
    #[cfg(unix)]
    #[test]
    fn open_refuses_a_file_swapped_for_an_outside_symlink() {
        let sandbox = Sandbox::new();
        std::fs::write(sandbox.server().join("f"), "tenant").unwrap();
        std::fs::write(sandbox.outside().join("secret"), "host secret").unwrap();

        let mut entries = walk_entries(&sandbox.filesystem, IgnoreList::empty()).unwrap();
        let (_, entry) = take_until(&mut entries, "f");
        std::fs::remove_file(sandbox.server().join("f")).unwrap();
        std::os::unix::fs::symlink(sandbox.outside().join("secret"), sandbox.server().join("f"))
            .unwrap();

        assert!(entry.open().is_err());
    }
}
