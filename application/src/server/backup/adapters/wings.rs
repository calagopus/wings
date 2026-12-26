use crate::{
    io::{
        SafeDigestExt,
        compression::{CompressionType, reader::AsyncCompressionReader, writer::CompressionWriter},
        hash_writer::HashWriter,
        limited_reader::LimitedReader,
        limited_writer::LimitedWriter,
        range_reader::AsyncRangeReader,
    },
    remote::backups::RawServerBackup,
    response::ApiResponse,
    server::{
        backup::{
            Backup, BackupCleanExt, BackupCreateExt, BackupExt, BackupFindExt, BackupStream,
            BackupStreamCreateExt, BackupStreamExt, BackupTestExt, DumpSource,
        },
        filesystem::{
            archive::{
                Archive, ArchiveFormat, ExtractOptions, StreamableArchiveFormat,
                multi_reader::MultiReader,
            },
            virtualfs::{
                ByteRange, VirtualReadableFilesystem,
                archive::{seven_zip::VirtualSevenZipArchive, zip::VirtualZipArchive},
            },
        },
    },
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use compact_str::ToCompactString;
use sha2::Digest;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::io::AsyncReadExt;

pub enum WingsBackupFile {
    Archive(ArchiveFormat),
    Dump {
        extension: compact_str::CompactString,
        compression: CompressionType,
    },
}

impl WingsBackupFile {
    #[inline]
    pub fn compression_suffix(compression: CompressionType) -> &'static str {
        match compression {
            CompressionType::None => "",
            CompressionType::Gz => ".gz",
            CompressionType::Xz => ".xz",
            CompressionType::Lzip => ".lz",
            CompressionType::Bz2 => ".bz2",
            CompressionType::Lz4 => ".lz4",
            CompressionType::Zstd => ".zst",
        }
    }

    #[inline]
    pub fn extension(&self) -> compact_str::CompactString {
        match self {
            Self::Archive(format) => format.extension().into(),
            Self::Dump {
                extension,
                compression,
            } => compact_str::format_compact!(
                "{extension}{}",
                Self::compression_suffix(*compression)
            ),
        }
    }

    #[inline]
    pub fn mime_type(&self) -> &'static str {
        match self {
            Self::Archive(format) => format.mime_type(),
            Self::Dump { compression, .. } => match compression {
                CompressionType::None => "application/octet-stream",
                CompressionType::Gz => "application/gzip",
                CompressionType::Xz => "application/x-xz",
                CompressionType::Lzip => "application/x-lzip",
                CompressionType::Bz2 => "application/x-bzip2",
                CompressionType::Lz4 => "application/x-lz4",
                CompressionType::Zstd => "application/zstd",
            },
        }
    }

    #[inline]
    pub fn archive_format(&self) -> Option<ArchiveFormat> {
        match self {
            Self::Archive(format) => Some(*format),
            Self::Dump { .. } => None,
        }
    }

    pub fn parse_dump(rest: &str) -> Option<Self> {
        if rest.is_empty() || rest.ends_with(".part") || rest.contains(".s3.") {
            return None;
        }

        let (extension, compression) = crate::server::backup::parse_dump_extension(rest).ok()?;

        Some(Self::Dump {
            extension: extension.into(),
            compression,
        })
    }
}

pub struct WingsBackup {
    uuid: uuid::Uuid,
    pub format: WingsBackupFile,

    pub path: PathBuf,
}

impl WingsBackup {
    #[inline]
    fn get_dump_file_name(
        config: &crate::config::Config,
        uuid: uuid::Uuid,
        extension: &str,
        compression: CompressionType,
    ) -> PathBuf {
        config
            .resolve_as_path(|cfg| &cfg.system.backup_directory)
            .join(format!(
                "{uuid}.{extension}{}",
                WingsBackupFile::compression_suffix(compression)
            ))
    }

    /// Keeps the source encoding when it already matches the target or when no
    /// compression is configured, so dumps are never compressed twice.
    #[inline]
    fn dump_stored_compression(
        source: CompressionType,
        target: CompressionType,
    ) -> CompressionType {
        if target == CompressionType::None {
            source
        } else {
            target
        }
    }

    async fn find_dump_file(
        config: &crate::config::Config,
        uuid: uuid::Uuid,
    ) -> Option<(WingsBackupFile, PathBuf)> {
        let mut futures = Vec::new();
        futures.reserve_exact(
            super::super::DATABASE_DUMP_EXTENSIONS.len() * CompressionType::variants().len(),
        );
        for extension in super::super::DATABASE_DUMP_EXTENSIONS {
            for compression in CompressionType::variants() {
                let file_name = Self::get_dump_file_name(config, uuid, extension, *compression);
                futures.push(async move {
                    (
                        tokio::fs::metadata(&file_name).await.is_ok(),
                        *extension,
                        *compression,
                        file_name,
                    )
                });
            }
        }

        let results = futures::future::join_all(futures).await;
        for (found, extension, compression, file_name) in results {
            if found {
                return Some((
                    WingsBackupFile::Dump {
                        extension: extension.into(),
                        compression,
                    },
                    file_name,
                ));
            }
        }

        None
    }

    /// Pelican Wings stores archives as `<server uuid>/<backup uuid>.tar.gz`.
    async fn find_pelican_file(
        config: &crate::config::Config,
        uuid: uuid::Uuid,
    ) -> Result<Option<PathBuf>, anyhow::Error> {
        let backup_directory = config.resolve_as_path(|cfg| &cfg.system.backup_directory);
        let file_name = format!("{uuid}.{}", ArchiveFormat::TarGz.extension());

        tokio::task::spawn_blocking(move || {
            let entries = match std::fs::read_dir(backup_directory) {
                Ok(entries) => entries,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(err.into()),
            };

            for entry in entries {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_str()
                    .is_none_or(|name| uuid::Uuid::try_parse(name).is_err())
                {
                    continue;
                }

                let path = entry.path().join(&file_name);
                if std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file()) {
                    return Ok(Some(path));
                }
            }

            Ok(None)
        })
        .await?
    }

    async fn file_checksum(
        path: &Path,
    ) -> Result<sha2::digest::Output<sha2::Sha256>, anyhow::Error> {
        let mut checksum_writer = sha2::Sha256::new();
        let mut file = tokio::fs::File::open(path).await?;
        let mut buffer = crate::io::mem_buffer(crate::FILE_STREAM_BUFFER_SIZE);

        loop {
            match file.read(&mut buffer).await? {
                0 => break,
                bytes_read => checksum_writer.safe_update(&buffer, bytes_read)?,
            }
        }

        Ok(checksum_writer.finalize())
    }

    #[inline]
    fn get_format_file_name(
        config: &crate::config::Config,
        uuid: uuid::Uuid,
        format: ArchiveFormat,
    ) -> PathBuf {
        config
            .resolve_as_path(|cfg| &cfg.system.backup_directory)
            .join(format!("{uuid}.{}", format.extension()))
    }

    #[inline]
    fn get_file_name(config: &crate::config::Config, uuid: uuid::Uuid) -> PathBuf {
        Self::get_format_file_name(
            config,
            uuid,
            config.load().system.backups.wings.archive_format,
        )
    }

    #[inline]
    pub async fn get_first_file_name(
        config: &crate::config::Config,
        uuid: uuid::Uuid,
    ) -> Result<(WingsBackupFile, PathBuf), anyhow::Error> {
        let mut futures = Vec::new();
        futures.reserve_exact(ArchiveFormat::variants().len());
        for format in ArchiveFormat::variants() {
            let file_name = Self::get_format_file_name(config, uuid, *format);
            futures.push(async move {
                (
                    tokio::fs::metadata(&file_name).await.is_ok(),
                    *format,
                    file_name,
                )
            });
        }

        let results = futures::future::join_all(futures).await;
        for (found, format, file_name) in results {
            if found {
                return Ok((WingsBackupFile::Archive(format), file_name));
            }
        }

        if let Some(found) = Self::find_dump_file(config, uuid).await {
            return Ok(found);
        }

        if let Some(file_name) = Self::find_pelican_file(config, uuid)
            .await
            .inspect_err(|err| tracing::error!("failed to search for backup {uuid}: {err}"))?
        {
            return Ok((WingsBackupFile::Archive(ArchiveFormat::TarGz), file_name));
        }

        Err(anyhow::anyhow!("no backup file found for backup {}", uuid))
    }
}

#[async_trait::async_trait]
impl BackupStreamCreateExt for WingsBackup {
    async fn create_from_stream(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
        extension: &str,
        source_compression: CompressionType,
        source: DumpSource,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let reader = source.await?;
        let config = state.config.load();
        let target_compression = config
            .system
            .backups
            .wings
            .archive_format
            .compression_format();
        let compression_level = config.system.backups.compression_level;
        let threads = config.system.backups.wings.create_threads;
        let write_limit = config.system.backups.write_limit.as_bytes();
        drop(config);

        let compression = Self::dump_stored_compression(source_compression, target_compression);
        let (reader, write_compression) = if compression == source_compression {
            (reader, CompressionType::None)
        } else {
            (
                super::decompress_dump(reader, source_compression),
                compression,
            )
        };

        let file_name = Self::get_dump_file_name(&state.config, uuid, extension, compression);
        let part_file_name = file_name.with_extension(format!(
            "{}.part",
            file_name
                .extension()
                .and_then(|extension| extension.to_str())
                .unwrap_or_default()
        ));

        let file = tokio::fs::File::create(&part_file_name)
            .await?
            .into_std()
            .await;

        let write_result = tokio::task::spawn_blocking(move || -> Result<_, anyhow::Error> {
            let writer = LimitedWriter::new_with_bytes_per_second(
                HashWriter::new_with_hasher(file, sha2::Sha256::new()),
                write_limit,
            );
            let mut writer =
                CompressionWriter::new(writer, write_compression, compression_level, threads)?;
            let mut reader = tokio_util::io::SyncIoBridge::new(reader);

            crate::io::copy(&mut reader, &mut writer)?;
            let (file, checksum) = writer.finish()?.into_inner().finish();
            file.sync_all()?;

            Ok(checksum)
        })
        .await?;

        let checksum = match write_result {
            Ok(checksum) => checksum,
            Err(err) => {
                tokio::fs::remove_file(&part_file_name).await.ok();

                return Err(err);
            }
        };

        tokio::fs::rename(&part_file_name, &file_name).await?;

        let checksum = match checksum {
            Some(checksum) => checksum,
            None => Self::file_checksum(&file_name).await?,
        };

        let size = tokio::fs::metadata(&file_name).await?.len();

        if size == 0 {
            tokio::fs::remove_file(&file_name).await.ok();

            return Err(anyhow::anyhow!("database dump is 0 bytes"));
        }

        Ok(RawServerBackup {
            checksum: hex::encode(checksum),
            checksum_type: "sha256".into(),
            size,
            files: 0,
            successful: true,
            browsable: false,
            streaming: false,
            parts: vec![],
        })
    }
}

#[async_trait::async_trait]
impl BackupStreamExt for WingsBackup {
    async fn read_stream(
        &self,
        _state: &crate::routes::State,
        _download_url: Option<compact_str::CompactString>,
    ) -> Result<BackupStream, anyhow::Error> {
        let (extension, compression) = match &self.format {
            WingsBackupFile::Dump {
                extension,
                compression,
            } => (extension.as_str(), compression),
            WingsBackupFile::Archive(ArchiveFormat::Zip) => ("zip", &CompressionType::None),
            WingsBackupFile::Archive(_) => {
                return Err(anyhow::anyhow!("backup is not a database dump"));
            }
        };

        let file = tokio::fs::File::open(&self.path).await?;
        let file_name = compact_str::format_compact!("{}.{extension}", self.uuid);

        Ok(match compression {
            CompressionType::None => BackupStream {
                size: Some(file.metadata().await?.len()),
                reader: Box::new(file),
                file_name,
            },
            compression => BackupStream {
                size: None,
                reader: Box::new(AsyncCompressionReader::new(
                    file.into_std().await,
                    *compression,
                )),
                file_name,
            },
        })
    }
}

#[async_trait::async_trait]
impl BackupFindExt for WingsBackup {
    async fn find(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
    ) -> Result<Option<Backup>, anyhow::Error> {
        if let Ok((format, path)) = Self::get_first_file_name(&state.config, uuid).await {
            Ok(Some(Backup::Wings(Self { uuid, format, path })))
        } else {
            Ok(None)
        }
    }
}

#[async_trait::async_trait]
impl BackupCreateExt for WingsBackup {
    async fn create(
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        progress: crate::server::filesystem::archive::create::ArchiveProgress,
        total: Arc<AtomicU64>,
        ignore: crate::server::filesystem::ignore_list::IgnoreList,
        _ignore_raw: compact_str::CompactString,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let file_name = Self::get_file_name(&server.app_state.config, uuid);
        let file = tokio::fs::File::create(&file_name).await?.into_std().await;

        let total_task = {
            let filesystem = server.filesystem.clone();
            let ignore = ignore.clone();
            let total = Arc::clone(&total);

            async move {
                tokio::task::spawn_blocking(move || {
                    let mut walker = filesystem
                        .walk_dir(Path::new(""))?
                        .with_is_ignored(ignore.into());
                    while let Some(Ok(entry)) = walker.next_entry() {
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

        let archive_task = {
            let progress = progress.clone();
            async move {
                let sources = server.filesystem.async_read_dir_all(Path::new("")).await?;
                let writer = LimitedWriter::new_with_bytes_per_second(
                    HashWriter::new_with_hasher(file, sha2::Sha256::new()),
                    server
                        .app_state
                        .config
                        .load()
                        .system
                        .backups
                        .write_limit
                        .as_bytes(),
                );

                let writer = crate::server::filesystem::archive::create::create_archive(
                    server
                        .app_state
                        .config
                        .load()
                        .system
                        .backups
                        .wings
                        .archive_format,
                    server.filesystem.clone(),
                    writer,
                    Path::new(""),
                    sources,
                    progress.clone(),
                    ignore.into(),
                    server
                        .app_state
                        .config
                        .load()
                        .system
                        .backups
                        .compression_level,
                    server
                        .app_state
                        .config
                        .load()
                        .system
                        .backups
                        .wings
                        .create_threads,
                )
                .await?;

                let (file, checksum) = writer.into_inner().finish();
                tokio::task::spawn_blocking(move || file.sync_all()).await??;

                Ok(checksum)
            }
        };

        let ((), checksum) = tokio::try_join!(total_task, archive_task)?;

        let checksum = match checksum {
            Some(checksum) => checksum,
            None => Self::file_checksum(&file_name).await?,
        };

        let size = tokio::fs::metadata(file_name).await?.len();

        if size == 0 {
            return Err(anyhow::anyhow!(
                "backup file is 0 bytes, this should not be possible"
            ));
        }

        Ok(RawServerBackup {
            checksum: hex::encode(checksum),
            checksum_type: "sha256".into(),
            size,
            files: progress
                .clone_files()
                .map_or(0, |files| files.load(Ordering::Relaxed)),
            successful: true,
            browsable: matches!(
                server
                    .app_state
                    .config
                    .load()
                    .system
                    .backups
                    .wings
                    .archive_format,
                ArchiveFormat::Zip | ArchiveFormat::SevenZip
            ),
            streaming: false,
            parts: vec![],
        })
    }
}

#[async_trait::async_trait]
impl BackupExt for WingsBackup {
    #[inline]
    fn uuid(&self) -> uuid::Uuid {
        self.uuid
    }

    async fn download_info(
        &self,
    ) -> Result<crate::server::backup::BackupDownloadInfo, anyhow::Error> {
        let size = tokio::fs::metadata(&self.path)
            .await
            .ok()
            .map(|metadata| metadata.len());

        Ok(crate::server::backup::BackupDownloadInfo {
            archive_format: self.format.archive_format(),
            size,
        })
    }

    async fn download(
        &self,
        _state: &crate::routes::State,
        _archive_format: StreamableArchiveFormat,
        range: Option<ByteRange>,
        file_name: Option<&str>,
    ) -> Result<ApiResponse, anyhow::Error> {
        let file = tokio::fs::File::open(&self.path).await?;
        let metadata = file.metadata().await?;

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::CONTENT_DISPOSITION,
            HeaderValue::try_from(crate::utils::encode_content_disposition(
                &crate::utils::download_file_name(
                    file_name,
                    &self.uuid.to_compact_string(),
                    &self.format.extension(),
                ),
            ))?,
        );
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static(self.format.mime_type()),
        );
        headers.insert(axum::http::header::ACCEPT_RANGES, "bytes".parse()?);

        Ok(if let Some(range) = range {
            let reader = AsyncRangeReader::new(file, range, metadata.len()).await?;

            headers.insert(axum::http::header::CONTENT_LENGTH, reader.len().into());
            headers.insert(
                axum::http::header::CONTENT_RANGE,
                range.get_header_value(metadata.len()),
            );

            ApiResponse::new_stream_with_capacity(reader, crate::FILE_STREAM_BUFFER_SIZE)
                .with_headers(headers)
                .with_status(StatusCode::PARTIAL_CONTENT)
        } else {
            headers.insert(axum::http::header::CONTENT_LENGTH, metadata.len().into());

            ApiResponse::new_stream_with_capacity(file, crate::FILE_STREAM_BUFFER_SIZE)
                .with_headers(headers)
        })
    }

    async fn restore(
        &self,
        server: &crate::server::Server,
        progress: crate::server::filesystem::archive::create::ArchiveProgress,
        total: Arc<AtomicU64>,
        _download_url: Option<compact_str::CompactString>,
    ) -> Result<(), anyhow::Error> {
        let WingsBackupFile::Archive(format) = &self.format else {
            return Err(anyhow::anyhow!(
                "database dumps cannot be restored to server files"
            ));
        };
        let format = *format;

        let file = tokio::fs::File::open(&self.path).await?;
        let size = file.metadata().await?.len();
        let file = file.into_std().await;

        let config = server.app_state.config.load();
        let read_limit = config.system.backups.read_limit.as_bytes();
        let threads = match format {
            ArchiveFormat::Zip | ArchiveFormat::SevenZip => {
                Some(config.system.backups.wings.restore_threads)
            }
            _ => None,
        };
        drop(config);

        // an unlimited file keeps lock-free positioned reads instead of seeking
        // under the shared reader's lock
        let archive = if read_limit == 0 {
            Archive::from_file(
                server.clone(),
                format.compression_format(),
                format.archive_type(),
                file,
                self.path.clone(),
                Some(size),
            )
        } else {
            Archive::from_seekable(
                server.clone(),
                format.compression_format(),
                format.archive_type(),
                LimitedReader::new_with_bytes_per_second(file, read_limit),
                Some(size),
            )
        };

        let (destination, destination_filesystem) =
            server.filesystem.resolve_writable_fs(server, "").await;

        archive
            .extract(
                destination,
                destination_filesystem,
                progress,
                Some(total),
                ExtractOptions {
                    threads,
                    on_file: Some(Arc::new({
                        let server = server.clone();

                        move |path| super::log_restoring(&server, path)
                    })),
                    ..Default::default()
                },
            )
            .await
    }

    async fn delete(&self, state: &crate::routes::State) -> Result<(), anyhow::Error> {
        tokio::fs::remove_file(&self.path).await?;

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
        match &self.format {
            WingsBackupFile::Archive(ArchiveFormat::Zip) => {
                let reader = Arc::new(tokio::fs::File::open(&self.path).await?.into_std().await);
                let archive = tokio::task::spawn_blocking(move || {
                    crate::server::filesystem::archive::open_zip(MultiReader::new(reader)?)
                })
                .await??;

                let metadata = tokio::fs::metadata(&self.path).await?;

                Ok(Arc::new(VirtualZipArchive::new(
                    server.clone(),
                    archive,
                    metadata.created().map_or_else(
                        |_| Default::default(),
                        |dt| jiff::Timestamp::try_from(dt).unwrap_or_default(),
                    ),
                )))
            }
            WingsBackupFile::Archive(ArchiveFormat::SevenZip) => {
                let reader = Arc::new(tokio::fs::File::open(&self.path).await?.into_std().await);
                let password = sevenz_rust2::Password::empty();
                let (reader, archive) = tokio::task::spawn_blocking(move || {
                    let mut reader = MultiReader::new(reader)?;

                    Ok::<_, sevenz_rust2::Error>((
                        reader.clone(),
                        sevenz_rust2::Archive::read(&mut reader, &password)?,
                    ))
                })
                .await??;

                let metadata = tokio::fs::metadata(&self.path).await?;

                Ok(Arc::new(VirtualSevenZipArchive::new(
                    server.clone(),
                    Arc::new(archive),
                    metadata.created().map_or_else(
                        |_| Default::default(),
                        |dt| jiff::Timestamp::try_from(dt).unwrap_or_default(),
                    ),
                    reader,
                )))
            }
            _ => Err(anyhow::anyhow!(
                "this backup adapter does not support browsing files"
            )),
        }
    }
}

#[async_trait::async_trait]
impl BackupTestExt for WingsBackup {
    type Configuration = ();

    async fn test(
        state: &crate::routes::State,
        _configuration: Option<Self::Configuration>,
    ) -> Result<(), anyhow::Error> {
        super::probe_backup_directory(&state.config).await
    }
}

#[async_trait::async_trait]
impl BackupCleanExt for WingsBackup {
    async fn clean(server: &crate::server::Server, uuid: uuid::Uuid) -> Result<(), anyhow::Error> {
        let file_name = Self::get_file_name(&server.app_state.config, uuid);
        if tokio::fs::metadata(&file_name).await.is_ok() {
            tokio::fs::remove_file(&file_name).await?;
        }

        let prefix = format!("{uuid}.");
        let mut entries = tokio::fs::read_dir(
            server
                .app_state
                .config
                .resolve_as_path(|cfg| &cfg.system.backup_directory),
        )
        .await?;

        while let Some(entry) = entries.next_entry().await? {
            let file_name = entry.file_name();
            let Some(rest) = file_name
                .to_str()
                .and_then(|name| name.strip_prefix(&prefix))
            else {
                continue;
            };

            if rest.contains(".s3.") {
                continue;
            }

            if rest.ends_with(".part") || WingsBackupFile::parse_dump(rest).is_some() {
                tokio::fs::remove_file(entry.path()).await?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // WingsBackup::dump_stored_compression
    #[test]
    fn dump_stored_compression_never_double_compresses() {
        assert_eq!(
            WingsBackup::dump_stored_compression(CompressionType::Gz, CompressionType::None),
            CompressionType::Gz
        );
        assert_eq!(
            WingsBackup::dump_stored_compression(CompressionType::None, CompressionType::None),
            CompressionType::None
        );
        assert_eq!(
            WingsBackup::dump_stored_compression(CompressionType::Zstd, CompressionType::Zstd),
            CompressionType::Zstd
        );
        assert_eq!(
            WingsBackup::dump_stored_compression(CompressionType::Gz, CompressionType::Zstd),
            CompressionType::Zstd
        );
        assert_eq!(
            WingsBackup::dump_stored_compression(CompressionType::None, CompressionType::Xz),
            CompressionType::Xz
        );
    }

    fn mock_state(backup_directory: &std::path::Path) -> crate::routes::State {
        let state = crate::routes::AppState::mock();
        state
            .config
            .mutate_in_place_for_testing()
            .system
            .backup_directory =
            crate::config::SystemPath::new(backup_directory.to_string_lossy().into_owned());

        state
    }

    // WingsBackup::get_first_file_name
    #[tokio::test(flavor = "multi_thread")]
    async fn pelican_backups_are_found_and_deleted_alone() {
        let temp = tempfile::tempdir().unwrap();
        let state = mock_state(temp.path());
        let uuid = uuid::Uuid::new_v4();

        let servers: Vec<_> = (0..3)
            .map(|_| temp.path().join(uuid::Uuid::new_v4().to_string()))
            .collect();
        let mut others = vec![temp.path().join(format!("{}.tar.gz", uuid::Uuid::new_v4()))];
        for server in &servers {
            std::fs::create_dir(server).unwrap();
            others.push(server.join(format!("{}.tar.gz", uuid::Uuid::new_v4())));
        }
        for other in &others {
            std::fs::write(other, "other").unwrap();
        }
        let path = servers[1].join(format!("{uuid}.tar.gz"));
        std::fs::write(&path, "backup").unwrap();

        let backup = WingsBackup::find(&state, uuid).await.unwrap().unwrap();
        let Backup::Wings(wings) = &backup else {
            panic!("expected a wings backup");
        };
        assert_eq!(wings.path, path);
        assert!(matches!(
            wings.format,
            WingsBackupFile::Archive(ArchiveFormat::TarGz)
        ));

        backup.delete(&state).await.unwrap();

        assert!(!path.exists());
        for other in &others {
            assert!(other.exists());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn flat_backups_win_over_pelican_backups() {
        let temp = tempfile::tempdir().unwrap();
        let state = mock_state(temp.path());
        let uuid = uuid::Uuid::new_v4();

        let server = temp.path().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&server).unwrap();
        std::fs::write(server.join(format!("{uuid}.tar.gz")), "pelican").unwrap();
        let flat = temp.path().join(format!("{uuid}.tar.gz"));
        std::fs::write(&flat, "flat").unwrap();

        let (_, path) = WingsBackup::get_first_file_name(&state.config, uuid)
            .await
            .unwrap();

        assert_eq!(path, flat);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unrelated_entries_are_not_found_as_backups() {
        let temp = tempfile::tempdir().unwrap();
        let backups = temp.path().join("backups");
        let state = mock_state(&backups);

        let missing = uuid::Uuid::new_v4();
        assert!(
            WingsBackup::get_first_file_name(&state.config, missing)
                .await
                .is_err()
        );

        let server = backups.join(uuid::Uuid::new_v4().to_string());
        let not_a_server = backups.join("not-a-uuid");
        std::fs::create_dir_all(&server).unwrap();
        std::fs::create_dir_all(&not_a_server).unwrap();
        std::fs::write(
            server.join(format!("{}.tar.gz", uuid::Uuid::new_v4())),
            "other",
        )
        .unwrap();

        let misplaced = uuid::Uuid::new_v4();
        std::fs::write(not_a_server.join(format!("{misplaced}.tar.gz")), "backup").unwrap();

        let directory = uuid::Uuid::new_v4();
        std::fs::create_dir(server.join(format!("{directory}.tar.gz"))).unwrap();

        for uuid in [missing, misplaced, directory] {
            assert!(
                WingsBackup::get_first_file_name(&state.config, uuid)
                    .await
                    .is_err()
            );
        }

        #[cfg(unix)]
        {
            let symlink = uuid::Uuid::new_v4();
            let target = temp.path().join("target.tar.gz");
            std::fs::write(&target, "target").unwrap();
            std::os::unix::fs::symlink(&target, server.join(format!("{symlink}.tar.gz"))).unwrap();

            assert!(
                WingsBackup::get_first_file_name(&state.config, symlink)
                    .await
                    .is_err()
            );
        }
    }
}
