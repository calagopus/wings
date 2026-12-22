use super::tree::{FileMeta, TreeEntry, TreeNode, TreeWalk};
use crate::{
    io::{
        SafeSliceExt,
        compression::{CompressionLevel, writer::CompressionWriter},
        fixed_reader::FixedReader,
        limited_reader::AsyncLimitedReader,
        limited_writer::LimitedWriter,
    },
    models::{DirectoryEntry, DirectorySortingMode},
    remote::backups::{PbsBackupConfiguration, PbsRepositoryConfiguration, RawServerBackup},
    response::ApiResponse,
    server::{
        backup::{
            Backup, BackupCleanExt, BackupCreateExt, BackupExt, BackupFindExt, BackupStream,
            BackupStreamCreateExt, BackupStreamExt, BackupTestExt, DumpSource,
        },
        filesystem::{
            archive::{Archive, StreamableArchiveFormat, create::CreatePxarOptions},
            cap::FileType,
            file::AsyncServerFile,
            virtualfs::{
                AsyncDirectoryStreamWalk, AsyncFileRead, AsyncReadableFileStream, ByteRange,
                DirectoryListing, DirectoryWalk, FileMetadata, FileRead, IsIgnoredFn,
                VirtualReadableFilesystem,
            },
        },
    },
    utils::{CmpExt, PortablePermissions},
};
use compact_str::ToCompactString;
use itaf::encoder::{EncoderOptions, ItafEncoder, Metadata as ItafMetadata};
use pbs_client::{
    accessor::{ArchiveEntry, ArchiveEntryKind, PbsArchive},
    config::PbsConfig,
    crypt::CryptConfig,
    error::PbsError,
    manifest::BackupManifest,
    pxar::{
        EntryKind,
        decoder::{AsyncDecoder, Decoder},
    },
    reader::PbsBackupReader,
    rest::PbsClient,
    writer::{ARCHIVE_NAME, META_BLOB_NAME, PbsBackupWriter},
};
use std::{
    borrow::Cow,
    collections::HashMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::io::AsyncWriteExt;
use tokio_util::io::SyncIoBridge;

const DUMP_ARCHIVE_NAME: &str = "dump.didx";
const CLEAN_ATTEMPTS: u32 = 5;
const CLEAN_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(3);

type GroupLockKey = (
    compact_str::CompactString,
    compact_str::CompactString,
    Option<compact_str::CompactString>,
    compact_str::CompactString,
);
static GROUP_LOCKS: LazyLock<crate::utils::KeyedLocks<GroupLockKey>> =
    LazyLock::new(crate::utils::KeyedLocks::new);

pub struct PbsBackup {
    uuid: uuid::Uuid,
    config: PbsConfig,
    backup_id: compact_str::CompactString,
    backup_time: i64,
}

impl PbsBackup {
    fn group_lock(config: &PbsConfig, backup_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = (
            config.base_url().into(),
            config.datastore.clone(),
            config.namespace.clone().filter(|ns| !ns.is_empty()),
            backup_id.into(),
        );

        GROUP_LOCKS.get(key)
    }

    async fn load_crypt_config(
        key: Option<&str>,
        password: Option<&str>,
    ) -> Result<Option<Arc<CryptConfig>>, anyhow::Error> {
        let Some(key) = key else {
            return Ok(None);
        };

        let key = key.to_string();
        let password = password.map(str::to_string);
        let crypt_config = tokio::task::spawn_blocking(move || {
            CryptConfig::from_key_file(&key, password.as_deref())
        })
        .await??;

        Ok(Some(Arc::new(crypt_config)))
    }

    fn build_config(
        remote: PbsBackupConfiguration,
        crypt_config: Option<Arc<CryptConfig>>,
    ) -> PbsConfig {
        let fingerprint = remote.fingerprint().map(Into::into);

        PbsConfig {
            url: remote.url.into(),
            datastore: remote.datastore.into(),
            namespace: remote.namespace.map(Into::into),
            token_id: remote.token_id.into(),
            token_secret: remote.token_secret.into(),
            fingerprint,
            backup_id_prefix: remote.backup_id_prefix.map(Into::into),
            crypt_config,
        }
    }

    async fn load_config(remote: PbsBackupConfiguration) -> Result<PbsConfig, anyhow::Error> {
        let crypt_config =
            Self::load_crypt_config(remote.encryption_key(), remote.encryption_password()).await?;

        Ok(Self::build_config(remote, crypt_config))
    }

    async fn locate_backup_id(
        config: &PbsConfig,
        uuid: uuid::Uuid,
        backup_time: i64,
    ) -> Result<compact_str::CompactString, anyhow::Error> {
        let candidates = PbsClient::new(config.clone())?
            .snapshot_ids_at(pbs_client::naming::BACKUP_TYPE, backup_time)
            .await?;

        for backup_id in candidates {
            if !pbs_client::naming::is_calagopus_id(config.id_prefix(), &backup_id) {
                continue;
            }

            let reader = PbsBackupReader::connect(config, &backup_id, backup_time).await?;
            let meta = reader.download_blob(META_BLOB_NAME).await;
            reader.close().await;

            let Ok(meta) = meta else {
                continue;
            };
            let backup_uuid = serde_json::from_slice::<serde_json::Value>(&meta)
                .ok()
                .and_then(|meta| {
                    meta.get("backup_uuid")
                        .and_then(|backup_uuid| backup_uuid.as_str())
                        .and_then(|backup_uuid| uuid::Uuid::parse_str(backup_uuid).ok())
                });

            if backup_uuid == Some(uuid) {
                return Ok(backup_id);
            }
        }

        Err(anyhow::anyhow!(
            "no proxmox backup server snapshot at backup-time {backup_time} holds backup {uuid}"
        ))
    }
}

#[async_trait::async_trait]
impl BackupFindExt for PbsBackup {
    async fn find(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
    ) -> Result<Option<Backup>, anyhow::Error> {
        let remote = match state.config.client.backup_pbs_configuration(uuid).await {
            Ok(remote) => remote,
            Err(err) if super::is_configuration_missing(&err) => return Ok(None),
            Err(err) => {
                return Err(err.context("failed to get proxmox backup server backup configuration"));
            }
        };

        let backup_time = remote.backup_created.as_second();
        let group_id = remote.group_id();

        let config = Self::load_config(remote).await?;
        let backup_id = match group_id {
            Some(group_id) => pbs_client::naming::backup_id(config.id_prefix(), &group_id),
            // the panel forgets the server once it is deleted or the backup detached
            None => Self::locate_backup_id(&config, uuid, backup_time).await?,
        };

        Ok(Some(Backup::ProxmoxBackupServer(PbsBackup {
            uuid,
            config,
            backup_id,
            backup_time,
        })))
    }
}

#[async_trait::async_trait]
impl BackupCreateExt for PbsBackup {
    async fn create(
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        progress: crate::server::filesystem::archive::create::ArchiveProgress,
        total: Arc<AtomicU64>,
        ignore: crate::server::filesystem::ignore_list::IgnoreList,
        _ignore_raw: compact_str::CompactString,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let remote = server
            .app_state
            .config
            .client
            .backup_pbs_configuration(uuid)
            .await?;
        let backup_time = remote.backup_created.as_second();
        let group_id = remote.group_id().ok_or_else(|| {
            anyhow::anyhow!("panel did not return a backup group for pbs backup {uuid}")
        })?;
        let config = Self::load_config(remote).await?;
        config.validate().map_err(|err| anyhow::anyhow!("{err}"))?;

        let backup_id = pbs_client::naming::backup_id(config.id_prefix(), &group_id);

        let group_lock = Self::group_lock(&config, &backup_id);
        let _group_guard = group_lock.lock().await;

        let (archive_reader, archive_writer) = crate::io::pipe::pipe(crate::TRANSFER_BUFFER_SIZE);

        let total_task = {
            let filesystem = server.filesystem.clone();
            let total = Arc::clone(&total);
            let ignore = ignore.clone();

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

        let (catalog_tx, catalog_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

        let archive_task = {
            let server = server.clone();
            let ignore = ignore.clone();
            let progress = progress.clone();

            async move {
                let sources = server.filesystem.async_read_dir_all(Path::new("")).await?;
                let writer = std::io::BufWriter::with_capacity(
                    crate::BUFFER_SIZE,
                    LimitedWriter::new_with_bytes_per_second(
                        archive_writer.into_sync(),
                        server
                            .app_state
                            .config
                            .load()
                            .system
                            .backups
                            .write_limit
                            .as_bytes(),
                    ),
                );

                let (writer, catalog) = crate::server::filesystem::archive::create::create_pxar(
                    server.filesystem.clone(),
                    writer,
                    Path::new(""),
                    sources,
                    progress.clone(),
                    ignore.into(),
                    CreatePxarOptions {
                        catalog_archive_name: pbs_client::writer::ARCHIVE_PXAR_NAME.to_string(),
                    },
                )
                .await?;

                writer
                    .into_inner()
                    .map_err(std::io::IntoInnerError::into_error)?
                    .into_inner()
                    .into_inner()
                    .shutdown()
                    .await?;

                let _ = catalog_tx.send(catalog);

                Ok::<_, anyhow::Error>(())
            }
        };

        let pbs_task = {
            let config = config.clone();
            let backup_id = backup_id.clone();
            let server_uuid = server.uuid;
            let compression_threads = server
                .app_state
                .config
                .load()
                .system
                .backups
                .pbs
                .create_threads;

            async move {
                let mut writer = PbsBackupWriter::connect(&config, &backup_id, backup_time).await?;

                let result = async {
                    let known_chunks = match writer.previous_archive_digests(ARCHIVE_NAME).await {
                    Ok(digests) => digests,
                    Err(err) => {
                        tracing::debug!(
                            "no reusable chunks from previous PBS snapshot, uploading full archive: {:?}",
                            err
                        );
                        Default::default()
                    }
                };

                let archive = writer
                    .upload_archive(archive_reader, known_chunks, compression_threads)
                    .await?;

                let catalog = catalog_rx
                    .await
                    .map_err(|_| anyhow::anyhow!("catalog was not produced"))?;
                let catalog_file = writer
                    .upload_archive_named(
                        pbs_client::catalog::CATALOG_NAME,
                        std::io::Cursor::new(catalog),
                        Default::default(),
                        compression_threads,
                    )
                    .await?;

                let metadata = serde_json::json!({
                    "backup_uuid": uuid,
                    "server_uuid": server_uuid,
                    "backup_id": backup_id,
                    "backup_time": backup_time,
                    "archive": ARCHIVE_NAME,
                    "catalog": pbs_client::catalog::CATALOG_NAME,
                    "wings_version": env!("CARGO_PKG_VERSION"),
                });
                let meta_file = writer
                    .upload_blob(META_BLOB_NAME, &serde_json::to_vec(&metadata)?)
                    .await?;

                let mut manifest = BackupManifest::new(
                    pbs_client::naming::BACKUP_TYPE,
                    backup_id.as_str(),
                    backup_time,
                );
                let checksum = archive.file.csum.clone();
                manifest.add_file(archive.file);
                manifest.add_file(catalog_file.file);
                manifest.add_file(meta_file);
                    writer.finish(&manifest).await?;

                    Ok::<_, anyhow::Error>((archive.size, checksum))
                }
                .await;

                writer.close().await;
                result
            }
        };

        let (_, _, (size, checksum)) = tokio::try_join!(total_task, archive_task, pbs_task)?;

        Ok(RawServerBackup {
            checksum,
            checksum_type: "sha256".into(),
            size,
            files: progress
                .clone_files()
                .map_or(0, |files| files.load(Ordering::Relaxed)),
            successful: true,
            browsable: true,
            streaming: true,
            parts: vec![],
        })
    }
}

#[async_trait::async_trait]
impl BackupStreamCreateExt for PbsBackup {
    async fn create_from_stream(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
        extension: &str,
        _compression: crate::io::compression::CompressionType,
        source: DumpSource,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let remote = state.config.client.backup_pbs_configuration(uuid).await?;
        let Some(group_id) = remote.group_id() else {
            return Err(anyhow::anyhow!(
                "panel did not return a backup group for pbs database backup {uuid}"
            ));
        };
        let backup_time = remote.backup_created.as_second();
        let server_uuid = remote.server_uuid;
        let config = Self::load_config(remote).await?;
        config.validate().map_err(|err| anyhow::anyhow!("{err}"))?;

        let backup_id = pbs_client::naming::backup_id(config.id_prefix(), &group_id);
        let compression_threads = state.config.load().system.backups.pbs.create_threads;

        let group_lock = Self::group_lock(&config, &backup_id);
        let _group_guard = group_lock.lock().await;

        let mut writer = PbsBackupWriter::connect(&config, &backup_id, backup_time).await?;

        let result = async {
            let archive = writer
                .upload_archive_named(
                    DUMP_ARCHIVE_NAME,
                    source.await?,
                    Default::default(),
                    compression_threads,
                )
                .await?;

            let metadata = serde_json::json!({
                "backup_uuid": uuid,
                "server_uuid": server_uuid,
                "backup_id": backup_id,
                "backup_time": backup_time,
                "archive": DUMP_ARCHIVE_NAME,
                "dump_file_name": format!("{uuid}.{extension}"),
                "wings_version": env!("CARGO_PKG_VERSION"),
            });
            let meta_file = writer
                .upload_blob(META_BLOB_NAME, &serde_json::to_vec(&metadata)?)
                .await?;

            let mut manifest = BackupManifest::new(
                pbs_client::naming::BACKUP_TYPE,
                backup_id.as_str(),
                backup_time,
            );
            let checksum = archive.file.csum.clone();
            manifest.add_file(archive.file);
            manifest.add_file(meta_file);
            writer.finish(&manifest).await?;

            Ok::<_, anyhow::Error>((archive.size, checksum))
        }
        .await;

        writer.close().await;
        let (size, checksum) = result?;

        Ok(RawServerBackup {
            checksum,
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
impl BackupStreamExt for PbsBackup {
    async fn read_stream(
        &self,
        state: &crate::routes::State,
        _download_url: Option<compact_str::CompactString>,
    ) -> Result<BackupStream, anyhow::Error> {
        let reader =
            PbsBackupReader::connect(&self.config, &self.backup_id, self.backup_time).await?;

        let meta = reader.download_blob(META_BLOB_NAME).await?;
        let meta: serde_json::Value = serde_json::from_slice(&meta)?;
        let file_name = meta
            .get("dump_file_name")
            .and_then(|name| name.as_str())
            .map(compact_str::CompactString::from)
            .ok_or_else(|| anyhow::anyhow!("pbs snapshot does not contain a database dump"))?;
        let size = reader.manifest().await?.file(DUMP_ARCHIVE_NAME)?.size;

        let (dump_reader, mut dump_writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
        let (dump_reader, signal) =
            crate::io::fallible_reader::FallibleReader::new_with_eof(dump_reader);
        let download_concurrency = state.config.load().system.backups.pbs.download_concurrency;
        let uuid = self.uuid;

        tokio::spawn(async move {
            if let Err(err) = reader
                .reassemble_archive_named(
                    DUMP_ARCHIVE_NAME,
                    &mut dump_writer,
                    None,
                    download_concurrency,
                )
                .await
            {
                tracing::error!(backup = %uuid, "failed to read pbs database dump: {:#?}", err);
                signal.fail(err);

                return;
            }

            match dump_writer.shutdown().await {
                Ok(()) => signal.succeed(),
                Err(err) => signal.fail(err),
            }
        });

        Ok(BackupStream {
            reader: Box::new(dump_reader),
            size: Some(size),
            file_name,
        })
    }
}

fn relative_archive_path(path: &Path) -> Option<PathBuf> {
    match path.strip_prefix("/") {
        Ok(relative) if !relative.as_os_str().is_empty() => Some(relative.to_path_buf()),
        _ => None,
    }
}

#[async_trait::async_trait]
impl BackupExt for PbsBackup {
    #[inline]
    fn uuid(&self) -> uuid::Uuid {
        self.uuid
    }

    async fn download(
        &self,
        state: &crate::routes::State,
        archive_format: StreamableArchiveFormat,
        _range: Option<ByteRange>,
        file_name: Option<&str>,
    ) -> Result<ApiResponse, anyhow::Error> {
        let session =
            PbsBackupReader::connect(&self.config, &self.backup_id, self.backup_time).await?;
        session.manifest().await?;

        let (pxar_reader, mut pxar_writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
        let (reader, writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
        let (reader, signal) = crate::io::fallible_reader::FallibleReader::new_with_eof(reader);

        let download_concurrency = state.config.load().system.backups.pbs.download_concurrency;
        tokio::spawn(async move {
            if let Err(err) = session
                .reassemble_archive(&mut pxar_writer, None, download_concurrency)
                .await
            {
                tracing::error!("failed to reassemble PBS archive for download: {:?}", err);
            }
            let _ = pxar_writer.shutdown().await;
        });

        let compression_level = state.config.load().system.backups.compression_level;
        let threads = state.config.load().api.file_compression_threads;

        match archive_format {
            StreamableArchiveFormat::Zip => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let mut zip = zip::ZipWriter::new_stream(writer.into_sync());
                    let mut decoder = Decoder::from_std(SyncIoBridge::new(pxar_reader))?;
                    let mut read_buffer = crate::io::mem_buffer(crate::BUFFER_SIZE);

                    while let Some(entry) = decoder.next() {
                        let entry = entry?;
                        let Some(path) = relative_archive_path(entry.path()) else {
                            continue;
                        };
                        let stat = entry.metadata().stat;

                        let mut options: zip::write::FileOptions<'_, '_, ()> =
                            zip::write::FileOptions::default()
                                .compression_level(
                                    Some(compression_level.to_deflate_level() as i64),
                                )
                                .unix_permissions((stat.mode & 0o7777) as u32)
                                .large_file(true);
                        if let Some(mtime) = jiff::Timestamp::new(stat.mtime.secs, 0).ok()
                            && let Some(mtime) =
                                crate::server::filesystem::archive::zip_datetime(mtime)
                        {
                            options = options.last_modified_time(mtime);
                        }

                        match entry.kind() {
                            EntryKind::Directory => {
                                zip.add_directory(path.to_string_lossy(), options)?;
                            }
                            EntryKind::File { .. } => {
                                zip.start_file(path.to_string_lossy(), options)?;
                                if let Some(mut contents) = decoder.contents()? {
                                    crate::io::copy_shared(
                                        &mut read_buffer,
                                        &mut contents,
                                        &mut zip,
                                    )?;
                                }
                            }
                            EntryKind::Symlink(target) => {
                                zip.add_symlink(
                                    path.to_string_lossy(),
                                    target.as_os_str().to_string_lossy(),
                                    options,
                                )?;
                            }
                        }
                    }

                    let mut inner = zip.finish()?.into_inner();
                    inner.flush()?;
                    inner.shutdown()?;
                    Ok(())
                });
            }
            f if f.is_tar() => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let writer = CompressionWriter::new(
                        writer.into_sync(),
                        f.compression_format(),
                        compression_level,
                        threads,
                    )?;
                    let mut tar = tar::Builder::new(writer);
                    let mut decoder = Decoder::from_std(SyncIoBridge::new(pxar_reader))?;

                    while let Some(entry) = decoder.next() {
                        let entry = entry?;
                        let Some(path) = relative_archive_path(entry.path()) else {
                            continue;
                        };
                        let stat = entry.metadata().stat;

                        let mut header = tar::Header::new_gnu();
                        header.set_mode((stat.mode & 0o7777) as u32);
                        header.set_mtime(stat.mtime.secs.max(0) as u64);
                        header.set_uid(0);
                        header.set_gid(0);

                        match entry.kind() {
                            EntryKind::Directory => {
                                header.set_entry_type(tar::EntryType::Directory);
                                header.set_size(0);
                                tar.append_data(&mut header, path.join(""), std::io::empty())?;
                            }
                            EntryKind::File { size, .. } => {
                                header.set_entry_type(tar::EntryType::Regular);
                                header.set_size(*size);
                                match decoder.contents()? {
                                    Some(mut contents) => {
                                        tar.append_data(&mut header, &path, &mut contents)?
                                    }
                                    None => {
                                        tar.append_data(&mut header, &path, std::io::empty())?
                                    }
                                }
                            }
                            EntryKind::Symlink(target) => {
                                header.set_entry_type(tar::EntryType::Symlink);
                                header.set_size(0);
                                tar.append_link(&mut header, &path, target.as_os_str())?;
                            }
                        }
                    }

                    tar.finish()?;
                    let mut inner = tar.into_inner()?.finish()?;
                    inner.flush()?;
                    inner.shutdown()?;
                    Ok(())
                });
            }
            f if f.is_itaf() => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let writer = CompressionWriter::new(
                        writer.into_sync(),
                        f.compression_format(),
                        compression_level,
                        threads,
                    )?;
                    let mut encoder = ItafEncoder::new(
                        writer,
                        EncoderOptions {
                            base_timestamp: None,
                            crc_enabled: true,
                        },
                    )?;
                    let mut decoder = Decoder::from_std(SyncIoBridge::new(pxar_reader))?;
                    let mut dir_stack: Vec<compact_str::CompactString> = Vec::new();

                    while let Some(entry) = decoder.next() {
                        let entry = entry?;
                        let Some(path) = relative_archive_path(entry.path()) else {
                            continue;
                        };
                        let stat = entry.metadata().stat;

                        let components: Vec<_> = path
                            .components()
                            .filter_map(|c| match c {
                                std::path::Component::Normal(s) => Some(s.to_string_lossy()),
                                _ => None,
                            })
                            .collect();
                        let Some(name) = components.last().cloned() else {
                            continue;
                        };
                        let parent = components.get_slice(..components.len() - 1)?;

                        let meta = ItafMetadata {
                            uid: 0,
                            gid: 0,
                            mode: (stat.mode & 0o7777) as u32,
                            modified: std::time::UNIX_EPOCH
                                + std::time::Duration::from_secs(stat.mtime.secs.max(0) as u64),
                        };

                        let shared = dir_stack
                            .iter()
                            .zip(parent.iter())
                            .take_while(|(a, b)| a == b)
                            .count();
                        while dir_stack.len() > shared {
                            encoder.exit_dir()?;
                            dir_stack.pop();
                        }
                        for component in parent.get_slice(shared..)? {
                            encoder.enter_dir(
                                component,
                                &ItafMetadata {
                                    uid: 0,
                                    gid: 0,
                                    mode: 0o755,
                                    modified: std::time::SystemTime::now(),
                                },
                            )?;
                            dir_stack.push(component.to_compact_string());
                        }

                        match entry.kind() {
                            EntryKind::Directory => {
                                encoder.enter_dir(&name, &meta)?;
                                dir_stack.push(name.to_compact_string());
                            }
                            EntryKind::File { size, .. } => {
                                let size = *size;
                                match decoder.contents()? {
                                    Some(mut contents) => {
                                        encoder.add_file(&name, &meta, size, &mut contents)?
                                    }
                                    None => encoder.add_file(
                                        &name,
                                        &meta,
                                        size,
                                        &mut std::io::empty(),
                                    )?,
                                }
                            }
                            EntryKind::Symlink(target) => {
                                let target = target.as_os_str().to_string_lossy();
                                if itaf::spec::validate_name(&name).is_ok() {
                                    encoder.add_symlink(&name, &target, false, &meta)?;
                                }
                            }
                        }
                    }

                    while dir_stack.pop().is_some() {
                        encoder.exit_dir()?;
                    }

                    let mut inner = encoder.finish()?.finish()?;
                    inner.flush()?;
                    inner.shutdown()?;
                    Ok(())
                });
            }
            _ => {
                tracing::error!(
                    "unsupported archive format for PBS backup download: {}",
                    archive_format.extension()
                );
            }
        }

        Ok(ApiResponse::new_stream(reader)
            .with_header(
                "Content-Disposition",
                &crate::utils::encode_content_disposition(&crate::utils::download_file_name(
                    file_name,
                    &self.uuid.to_compact_string(),
                    archive_format.extension(),
                )),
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
        let reader =
            PbsBackupReader::connect(&self.config, &self.backup_id, self.backup_time).await?;

        total.store(
            reader.manifest().await?.file(ARCHIVE_NAME)?.size,
            Ordering::SeqCst,
        );

        let (pxar_reader, pxar_writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);

        let fetch_task = async {
            let mut pxar_writer = pxar_writer;
            reader
                .reassemble_archive(
                    &mut pxar_writer,
                    progress.clone_bytes(),
                    server
                        .app_state
                        .config
                        .load()
                        .system
                        .backups
                        .pbs
                        .download_concurrency,
                )
                .await?;
            pxar_writer.shutdown().await?;

            Ok::<_, anyhow::Error>(())
        };

        let extract_task = async {
            let reader = AsyncLimitedReader::new_with_bytes_per_second(
                pxar_reader,
                server
                    .app_state
                    .config
                    .load()
                    .system
                    .backups
                    .read_limit
                    .as_bytes(),
            );
            let reader = tokio::io::BufReader::with_capacity(crate::TRANSFER_BUFFER_SIZE, reader);

            let mut decoder = AsyncDecoder::from_tokio(reader)?;
            let mut directory_entries = chunked_vec::ChunkedVec::new();
            let mut last_parent = None;

            while let Some(entry) = decoder.next().await {
                let entry = entry?;
                let Some(path) = relative_archive_path(entry.path()) else {
                    continue;
                };

                let stat = entry.metadata().stat;
                let mode = (stat.mode & 0o7777) as u32;
                let mtime = std::time::UNIX_EPOCH
                    + std::time::Duration::from_secs(stat.mtime.secs.max(0) as u64);

                match entry.kind() {
                    EntryKind::Directory => {
                        server
                            .filesystem
                            .async_create_chowned_dir_all(
                                path.as_path(),
                                Some(PortablePermissions::from_mode_dir(mode)),
                            )
                            .await?;

                        if directory_entries.len() < Archive::MAX_DIRECTORY_MTIME_ENTRIES {
                            directory_entries.push((path, mtime));
                        }
                    }
                    EntryKind::File { .. } => {
                        super::log_restoring(server, &path);

                        if let Some(parent) = path.parent()
                            && last_parent.as_deref() != Some(parent)
                        {
                            server
                                .filesystem
                                .async_create_chowned_dir_all(parent, None)
                                .await?;
                            last_parent = Some(parent.to_path_buf());
                        }

                        let mut writer = AsyncServerFile::new(
                            server.clone(),
                            &path,
                            Some(PortablePermissions::from_mode_file(mode)),
                            Some(mtime),
                        )
                        .await?;

                        if let Some(mut contents) = decoder.contents()? {
                            crate::io::async_copy(&mut contents, &mut writer).await?;
                        }
                        writer.flush().await?;

                        progress.increment_files();
                    }
                    EntryKind::Symlink(target) => {
                        if let Err(err) = server
                            .filesystem
                            .async_symlink_with_modified(
                                target.as_os_str(),
                                path.as_path(),
                                Some(mtime),
                            )
                            .await
                        {
                            tracing::debug!(path = %path.display(), "failed to create symlink from PBS backup: {:?}", err);
                        }

                        progress.increment_files();
                    }
                }
            }

            let server = server.clone();
            tokio::task::spawn_blocking(move || {
                for (destination_path, modified_time) in directory_entries {
                    server
                        .filesystem
                        .set_times(&destination_path, modified_time, None)?;
                }

                Ok::<(), std::io::Error>(())
            })
            .await??;

            Ok(())
        };

        tokio::try_join!(fetch_task, extract_task)?;

        server.filesystem.rerun_disk_checker();

        Ok(())
    }

    async fn delete(&self, state: &crate::routes::State) -> Result<(), anyhow::Error> {
        if !pbs_client::naming::is_calagopus_id(self.config.id_prefix(), &self.backup_id) {
            return Err(anyhow::anyhow!(
                "refusing to delete PBS snapshot with non-Calagopus backup-id '{}'",
                self.backup_id
            ));
        }

        state
            .backup_manager
            .invalidate_cached_browse(self.uuid)
            .await;

        let group_lock = Self::group_lock(&self.config, &self.backup_id);
        let _group_guard = group_lock.lock().await;

        let client = PbsClient::new(self.config.clone())?;
        match client
            .delete_snapshot(
                pbs_client::naming::BACKUP_TYPE,
                &self.backup_id,
                self.backup_time,
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(err @ PbsError::SnapshotNotFound { .. }) => {
                tracing::debug!(backup = %self.uuid, "{err}, treating as deleted");
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    async fn browse(
        &self,
        server: &crate::server::Server,
    ) -> Result<Arc<dyn VirtualReadableFilesystem>, anyhow::Error> {
        let archive =
            Arc::new(PbsArchive::connect(&self.config, &self.backup_id, self.backup_time).await?);
        let catalog = archive.read_catalog().await?;
        let entries =
            tokio::task::spawn_blocking(move || pbs_client::catalog::parse_catalog(&catalog))
                .await??;

        let (tree, raw_paths) = build_tree(entries);

        Ok(Arc::new(PbsVirtualFilesystem {
            server: server.clone(),
            archive,
            tree: Arc::new(tree),
            raw_paths: Arc::new(raw_paths),
        }))
    }
}

type PbsTreeNode = TreeNode<Option<PathBuf>>;
type PbsFileMeta = FileMeta<Option<PathBuf>>;

/// Tree names are UTF-8, so the archive paths of files that are not are returned by their lossy path.
fn build_tree(entries: Vec<ArchiveEntry>) -> (PbsTreeNode, HashMap<PathBuf, PathBuf>) {
    let mut root = TreeNode::default();
    let mut raw_paths = HashMap::new();

    for entry in entries {
        let lossy_path = entry.path.to_string_lossy();
        let components: Vec<&str> = Path::new(lossy_path.as_ref())
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect();
        let mtime = jiff::Timestamp::new(entry.mtime, 0)
            .ok()
            .unwrap_or_default();

        let tree_entry = match entry.kind {
            ArchiveEntryKind::Directory => TreeEntry::Dir {
                mode: entry.mode,
                mtime,
            },
            ArchiveEntryKind::File | ArchiveEntryKind::Symlink => TreeEntry::File(FileMeta {
                file_type: match entry.kind {
                    ArchiveEntryKind::Symlink => FileType::Symlink,
                    _ => FileType::File,
                },
                mode: entry.mode,
                size: entry.size,
                mtime,
                symlink: entry.symlink,
            }),
        };

        root.insert(&components, tree_entry);

        if entry.kind != ArchiveEntryKind::Directory {
            match lossy_path {
                Cow::Owned(lossy_path) => {
                    raw_paths.insert(PathBuf::from(lossy_path), entry.path);
                }
                Cow::Borrowed(path) => {
                    raw_paths.remove(Path::new(path));
                }
            }
        }
    }

    (root.finish(), raw_paths)
}

struct SubtreeEntry {
    relative: PathBuf,
    archive_path: PathBuf,
    file_type: FileType,
    mode: u32,
    mtime: jiff::Timestamp,
    size: u64,
    symlink: Option<PathBuf>,
}

struct PbsVirtualFilesystem {
    server: crate::server::Server,
    archive: Arc<PbsArchive>,
    tree: Arc<PbsTreeNode>,
    raw_paths: Arc<HashMap<PathBuf, PathBuf>>,
}

fn mtime_to_system_time(mtime: jiff::Timestamp) -> std::time::SystemTime {
    std::time::SystemTime::try_from(mtime).unwrap_or(std::time::SystemTime::UNIX_EPOCH)
}

fn resolve_range(
    range: Option<ByteRange>,
    total: u64,
) -> (Option<(u64, u64)>, u64, Option<ByteRange>) {
    let Some(range) = range else {
        return (None, total, None);
    };

    let (start, len) = match (range.get_start(), range.get_end()) {
        (Some(start), Some(end)) => {
            let start = start.min(total);
            let end = end.saturating_add(1).min(total);
            (start, end.saturating_sub(start))
        }
        (Some(start), None) => {
            let start = start.min(total);
            (start, total.saturating_sub(start))
        }
        (None, Some(suffix)) => {
            let len = suffix.min(total);
            (total.saturating_sub(len), len)
        }
        (None, None) => (0, total),
    };

    (Some((start, len)), len, Some(range))
}

impl PbsVirtualFilesystem {
    fn archive_path<'a>(&'a self, path: &'a Path) -> &'a Path {
        self.raw_paths.get(path).map_or(path, PathBuf::as_path)
    }

    fn collect_subtree(
        node: &PbsTreeNode,
        archive_dir: &Path,
        relative_dir: &Path,
        is_ignored: &IsIgnoredFn,
        out: &mut Vec<SubtreeEntry>,
    ) {
        for (name, meta) in node.files.iter() {
            let archive_path = archive_dir.join(name.as_str());
            let Some(archive_path) = (is_ignored)(meta.file_type, archive_path).keep() else {
                continue;
            };
            out.push(SubtreeEntry {
                relative: relative_dir.join(name.as_str()),
                archive_path,
                file_type: meta.file_type,
                mode: meta.mode,
                mtime: meta.mtime,
                size: meta.size,
                symlink: meta.symlink.clone(),
            });
        }

        for (name, child) in node.dirs.iter() {
            let archive_path = archive_dir.join(name.as_str());
            let Some(archive_path) = (is_ignored)(FileType::Dir, archive_path).keep() else {
                continue;
            };
            let relative = relative_dir.join(name.as_str());
            let mode = if child.mode != 0 { child.mode } else { 0o755 };
            out.push(SubtreeEntry {
                relative: relative.clone(),
                archive_path: archive_path.clone(),
                file_type: FileType::Dir,
                mode,
                mtime: child.mtime,
                size: 0,
                symlink: None,
            });
            Self::collect_subtree(child, &archive_path, &relative, is_ignored, out);
        }
    }
}

#[async_trait::async_trait]
impl VirtualReadableFilesystem for PbsVirtualFilesystem {
    fn backing_server(&self) -> &crate::server::Server {
        &self.server
    }

    fn metadata(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<FileMetadata, anyhow::Error> {
        self.tree.metadata(path.as_ref())
    }
    async fn async_metadata(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<FileMetadata, anyhow::Error> {
        self.metadata(path)
    }

    fn symlink_metadata(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<FileMetadata, anyhow::Error> {
        self.metadata(path)
    }
    async fn async_symlink_metadata(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<FileMetadata, anyhow::Error> {
        self.metadata(path)
    }

    async fn async_directory_entry(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<DirectoryEntry, anyhow::Error> {
        self.tree.lookup_entry(path.as_ref(), None)
    }

    fn directory_entry_buffer(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        buffer: &[u8],
    ) -> Result<DirectoryEntry, anyhow::Error> {
        self.tree.lookup_entry(path.as_ref(), Some(buffer))
    }
    async fn async_directory_entry_buffer(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        buffer: &[u8],
    ) -> Result<DirectoryEntry, anyhow::Error> {
        self.directory_entry_buffer(path, buffer)
    }

    async fn async_read_dir(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        per_page: Option<usize>,
        page: usize,
        is_ignored: IsIgnoredFn,
        sort: DirectorySortingMode,
    ) -> Result<DirectoryListing, anyhow::Error> {
        use DirectorySortingMode::*;

        let path = path.as_ref().to_path_buf();
        let node = match self.tree.lookup_dir(&path) {
            Some(node) => node,
            None => {
                return Ok(DirectoryListing {
                    total_entries: 0,
                    entries: Vec::new(),
                });
            }
        };

        enum Child<'a> {
            Dir(&'a compact_str::CompactString, &'a PbsTreeNode),
            File(&'a compact_str::CompactString, &'a PbsFileMeta),
        }

        let mut dir_children: Vec<Child<'_>> = Vec::with_capacity(node.dirs.len());
        let mut file_children: Vec<Child<'_>> = Vec::with_capacity(node.files.len());
        let mut scratch = PathBuf::new();

        for (name, child_node) in node.dirs.iter() {
            scratch.clear();
            scratch.push(&path);
            scratch.push(name.as_str());
            match is_ignored
                .call_async(FileType::Dir, std::mem::take(&mut scratch))
                .await
                .keep()
            {
                Some(kept) => scratch = kept,
                None => continue,
            }
            dir_children.push(Child::Dir(name, child_node));
        }
        for (name, meta) in node.files.iter() {
            scratch.clear();
            scratch.push(&path);
            scratch.push(name.as_str());
            match is_ignored
                .call_async(meta.file_type, std::mem::take(&mut scratch))
                .await
                .keep()
            {
                Some(kept) => scratch = kept,
                None => continue,
            }
            file_children.push(Child::File(name, meta));
        }

        let cmp = |a: &Child<'_>, b: &Child<'_>| -> std::cmp::Ordering {
            let (a_name, a_size, a_mtime) = match a {
                Child::Dir(name, node) => (name.as_str(), node.size, node.mtime),
                Child::File(name, meta) => (name.as_str(), meta.size, meta.mtime),
            };
            let (b_name, b_size, b_mtime) = match b {
                Child::Dir(name, node) => (name.as_str(), node.size, node.mtime),
                Child::File(name, meta) => (name.as_str(), meta.size, meta.mtime),
            };

            match sort {
                NameAsc => a_name.cmp_ascii_case_insensitive(b_name),
                NameDesc => b_name.cmp_ascii_case_insensitive(a_name),
                SizeAsc | PhysicalSizeAsc => a_size.cmp(&b_size),
                SizeDesc | PhysicalSizeDesc => b_size.cmp(&a_size),
                ModifiedAsc | CreatedAsc => a_mtime.cmp(&b_mtime),
                ModifiedDesc | CreatedDesc => b_mtime.cmp(&a_mtime),
            }
        };

        dir_children.sort_unstable_by(&cmp);
        file_children.sort_unstable_by(&cmp);

        let total_entries = dir_children.len() + file_children.len();
        let merged = dir_children.into_iter().chain(file_children);

        let target: Vec<Child<'_>> = if let Some(per_page) = per_page {
            let start = page.saturating_sub(1).saturating_mul(per_page);
            merged.skip(start).take(per_page).collect()
        } else {
            merged.collect()
        };

        let mut entries = Vec::with_capacity(target.len());
        for child in target {
            match child {
                Child::Dir(name, node) => {
                    let child_path = path.join(name.as_str());
                    entries.push(node.to_directory_entry(&child_path));
                }
                Child::File(name, meta) => {
                    let child_path = path.join(name.as_str());
                    entries.push(meta.to_directory_entry(&child_path, None));
                }
            }
        }

        Ok(DirectoryListing {
            total_entries,
            entries,
        })
    }

    fn walk_dir<'a>(
        &'a self,
        path: &(dyn AsRef<Path> + Send + Sync),
        is_ignored: IsIgnoredFn,
    ) -> Result<Box<dyn DirectoryWalk + Send + Sync + 'a>, anyhow::Error> {
        Ok(Box::new(TreeWalk::new(
            self.tree.walk(path.as_ref(), &is_ignored),
        )))
    }
    async fn async_walk_dir_stream<'a>(
        &'a self,
        path: &(dyn AsRef<Path> + Send + Sync),
        is_ignored: IsIgnoredFn,
    ) -> Result<Box<dyn AsyncDirectoryStreamWalk + Send + Sync + 'a>, anyhow::Error> {
        struct PbsDirStreamWalk {
            entry_wanted_notifier: Arc<tokio::sync::Notify>,
            entry_channel_rx: tokio::sync::mpsc::Receiver<
                Result<(FileType, PathBuf, AsyncReadableFileStream), anyhow::Error>,
            >,
        }

        #[async_trait::async_trait]
        impl AsyncDirectoryStreamWalk for PbsDirStreamWalk {
            fn supports_multithreading(&self) -> bool {
                false
            }

            async fn next_entry(
                &mut self,
            ) -> Option<Result<(FileType, PathBuf, AsyncReadableFileStream), anyhow::Error>>
            {
                self.entry_wanted_notifier.notify_one();
                self.entry_channel_rx.recv().await
            }
        }

        let flat = self.tree.walk(path.as_ref(), &is_ignored);

        let entry_wanted_notifier = Arc::new(tokio::sync::Notify::new());
        let (entry_channel_tx, entry_channel_rx) = tokio::sync::mpsc::channel(1);

        crate::spawn_handled({
            let entry_wanted_notifier = Arc::clone(&entry_wanted_notifier);
            let archive = Arc::clone(&self.archive);
            let raw_paths = Arc::clone(&self.raw_paths);

            async move {
                for (file_type, entry_path) in flat {
                    entry_wanted_notifier.notified().await;

                    if file_type.is_file() {
                        let reader = archive
                            .open_reader(raw_paths.get(&entry_path).unwrap_or(&entry_path), None)
                            .await?;
                        entry_channel_tx
                            .send(Ok((
                                file_type,
                                entry_path,
                                Box::new(reader) as AsyncReadableFileStream,
                            )))
                            .await?;
                    } else {
                        entry_channel_tx
                            .send(Ok((
                                file_type,
                                entry_path,
                                Box::new(tokio::io::empty()) as AsyncReadableFileStream,
                            )))
                            .await?;
                    }
                }

                entry_wanted_notifier.notify_one();
                Ok::<_, anyhow::Error>(())
            }
        });

        entry_wanted_notifier.notify_one();

        Ok(Box::new(PbsDirStreamWalk {
            entry_wanted_notifier,
            entry_channel_rx,
        }))
    }

    fn read_file(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        range: Option<ByteRange>,
    ) -> Result<FileRead, anyhow::Error> {
        let meta = self.metadata(path)?;
        if !meta.file_type.is_file() {
            return Err(anyhow::anyhow!(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "File not found"
            )));
        }

        let (window, size, reader_range) = resolve_range(range, meta.size);
        let reader = self
            .archive
            .open_reader_blocking(self.archive_path(path.as_ref()), window)?;

        Ok(FileRead {
            size,
            total_size: meta.size,
            reader_range,
            reader: Box::new(reader),
        })
    }
    async fn async_read_file(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        range: Option<ByteRange>,
    ) -> Result<AsyncFileRead, anyhow::Error> {
        let meta = self.metadata(path)?;
        if !meta.file_type.is_file() {
            return Err(anyhow::anyhow!(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "File not found"
            )));
        }

        let (window, size, reader_range) = resolve_range(range, meta.size);
        let reader = self
            .archive
            .open_reader(self.archive_path(path.as_ref()), window)
            .await?;

        Ok(AsyncFileRead {
            size,
            total_size: meta.size,
            reader_range,
            reader: Box::new(reader),
        })
    }

    fn read_symlink(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<PathBuf, anyhow::Error> {
        let path = path.as_ref();
        match self.tree.lookup_file(path) {
            Some(meta) if meta.file_type.is_symlink() => match &meta.symlink {
                Some(target) => Ok(target.clone()),
                None => Ok(self.archive.read_link_blocking(self.archive_path(path))?),
            },
            _ => Err(anyhow::anyhow!(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Symlink not found"
            ))),
        }
    }
    async fn async_read_symlink(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<PathBuf, anyhow::Error> {
        let path = path.as_ref().to_path_buf();
        match self.tree.lookup_file(&path) {
            Some(meta) if meta.file_type.is_symlink() => match &meta.symlink {
                Some(target) => Ok(target.clone()),
                None => Ok(self.archive.read_link(self.archive_path(&path)).await?),
            },
            _ => Err(anyhow::anyhow!(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "Symlink not found"
            ))),
        }
    }

    async fn async_read_dir_archive(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        archive_format: StreamableArchiveFormat,
        compression_level: CompressionLevel,
        progress: crate::server::filesystem::archive::create::ArchiveProgress,
        is_ignored: IsIgnoredFn,
    ) -> Result<crate::io::fallible_reader::FalliblePipeReader, anyhow::Error> {
        let base_path = path.as_ref().to_path_buf();
        let node = match self.tree.lookup_dir(&base_path) {
            Some(node) => node,
            None => {
                return Err(anyhow::anyhow!(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "File not found"
                )));
            }
        };

        let mut entries = Vec::new();
        Self::collect_subtree(node, &base_path, Path::new(""), &is_ignored, &mut entries);
        for entry in &mut entries {
            if let Some(raw_path) = self.raw_paths.get(&entry.archive_path) {
                entry.archive_path.clone_from(raw_path);
            }
        }

        let archive = Arc::clone(&self.archive);
        let threads = self
            .server
            .app_state
            .config
            .load()
            .api
            .file_compression_threads;
        let (reader, writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
        let (reader, signal) = crate::io::fallible_reader::FallibleReader::new(reader);

        match archive_format {
            StreamableArchiveFormat::Zip => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let writer = writer.into_sync();
                    let mut zip = zip::ZipWriter::new_stream(writer);

                    for entry in entries {
                        let name = entry.relative.to_string_lossy();
                        let mut options: zip::write::FileOptions<'_, '_, ()> =
                            zip::write::FileOptions::default()
                                .compression_level(
                                    Some(compression_level.to_deflate_level() as i64),
                                )
                                .unix_permissions(entry.mode)
                                .large_file(entry.size >= u32::MAX as u64);

                        if let Some(mtime) = jiff::Timestamp::new(entry.mtime.as_second(), 0).ok()
                            && let Some(dt) =
                                crate::server::filesystem::archive::zip_datetime(mtime)
                        {
                            options = options.last_modified_time(dt);
                        }

                        match entry.file_type {
                            FileType::Dir => {
                                zip.add_directory(name, options)?;
                            }
                            FileType::File => {
                                zip.start_file(name, options)?;
                                progress.increment_files();
                                let mut reader =
                                    archive.open_reader_blocking(&entry.archive_path, None)?;
                                let mut buffer = crate::io::mem_buffer(crate::BUFFER_SIZE);
                                loop {
                                    let read = reader.read(&mut buffer)?;
                                    if read == 0 {
                                        break;
                                    }
                                    let chunk = buffer.get(..read).unwrap_or_default();
                                    zip.write_all(chunk)?;
                                    progress.increment_bytes(read as u64);
                                }
                            }
                            _ => {}
                        }
                    }

                    let mut inner = zip.finish()?.into_inner();
                    inner.flush()?;
                    inner.shutdown()?;
                    Ok(())
                });
            }
            f if f.is_tar() => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let writer = CompressionWriter::new(
                        writer.into_sync(),
                        f.compression_format(),
                        compression_level,
                        threads,
                    )?;
                    let mut tar = tar::Builder::new(writer);

                    for entry in entries {
                        let mut header = tar::Header::new_gnu();
                        header.set_mode(entry.mode);
                        header.set_mtime(entry.mtime.as_second().max(0) as u64);
                        header.set_uid(0);
                        header.set_gid(0);

                        match entry.file_type {
                            FileType::Dir => {
                                header.set_entry_type(tar::EntryType::Directory);
                                header.set_size(0);
                                tar.append_data(&mut header, &entry.relative, std::io::empty())?;
                            }
                            FileType::File => {
                                header.set_entry_type(tar::EntryType::Regular);
                                header.set_size(entry.size);
                                let reader =
                                    archive.open_reader_blocking(&entry.archive_path, None)?;
                                let reader = progress.counting_reader(reader);
                                let mut reader =
                                    FixedReader::new_with_fixed_bytes(reader, entry.size as usize);
                                tar.append_data(&mut header, &entry.relative, &mut reader)?;
                                progress.increment_files();
                            }
                            FileType::Symlink => {
                                header.set_entry_type(tar::EntryType::Symlink);
                                header.set_size(0);
                                if let Some(target) = &entry.symlink {
                                    tar.append_link(&mut header, &entry.relative, target)?;
                                    progress.increment_files();
                                }
                            }
                            _ => {}
                        }
                    }

                    tar.finish()?;
                    let mut inner = tar.into_inner()?.finish()?;
                    inner.flush()?;
                    inner.shutdown()?;
                    Ok(())
                });
            }
            f if f.is_itaf() => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let writer = CompressionWriter::new(
                        writer.into_sync(),
                        f.compression_format(),
                        compression_level,
                        threads,
                    )?;
                    let mut itaf_enc = ItafEncoder::new(
                        writer,
                        EncoderOptions {
                            base_timestamp: None,
                            crc_enabled: true,
                        },
                    )?;

                    let mut dir_stack: Vec<compact_str::CompactString> = Vec::new();
                    for entry in entries {
                        let components: Vec<compact_str::CompactString> = entry
                            .relative
                            .components()
                            .filter_map(|c| match c {
                                std::path::Component::Normal(s) => {
                                    Some(s.to_string_lossy().to_compact_string())
                                }
                                _ => None,
                            })
                            .collect();
                        let Some((name, parents)) = components.split_last() else {
                            continue;
                        };

                        let meta = ItafMetadata {
                            uid: 0,
                            gid: 0,
                            mode: entry.mode,
                            modified: mtime_to_system_time(entry.mtime),
                        };

                        let shared = dir_stack
                            .iter()
                            .zip(parents.iter())
                            .take_while(|(a, b)| a == b)
                            .count();
                        while dir_stack.len() > shared {
                            itaf_enc.exit_dir()?;
                            dir_stack.pop();
                        }
                        for component in parents.get(shared..).unwrap_or_default() {
                            itaf_enc.enter_dir(
                                component,
                                &ItafMetadata {
                                    uid: 0,
                                    gid: 0,
                                    mode: 0o755,
                                    modified: std::time::SystemTime::now(),
                                },
                            )?;
                            dir_stack.push(component.clone());
                        }

                        match entry.file_type {
                            FileType::Dir => {
                                itaf_enc.enter_dir(name, &meta)?;
                                dir_stack.push(name.clone());
                            }
                            FileType::File => {
                                let reader =
                                    archive.open_reader_blocking(&entry.archive_path, None)?;
                                let reader = progress.counting_reader(reader);
                                let mut reader =
                                    FixedReader::new_with_fixed_bytes(reader, entry.size as usize);
                                itaf_enc.add_file(name, &meta, entry.size, &mut reader)?;
                                progress.increment_files();
                            }
                            FileType::Symlink => {
                                if let Some(target) = &entry.symlink
                                    && itaf::spec::validate_name(name).is_ok()
                                {
                                    let target = target.to_string_lossy();
                                    itaf_enc.add_symlink(name, &target, false, &meta)?;
                                    progress.increment_files();
                                }
                            }
                            _ => {}
                        }
                    }

                    while !dir_stack.is_empty() {
                        itaf_enc.exit_dir()?;
                        dir_stack.pop();
                    }

                    let mut inner = itaf_enc.finish()?.finish()?;
                    inner.flush()?;
                    inner.shutdown()?;
                    Ok(())
                });
            }
            _ => {
                return Err(anyhow::anyhow!(
                    "unsupported archive format for PBS backups: {}",
                    archive_format.extension()
                ));
            }
        }

        Ok(reader)
    }

    async fn close(&self) -> Result<(), anyhow::Error> {
        self.archive.close().await;
        Ok(())
    }
}

#[async_trait::async_trait]
impl BackupTestExt for PbsBackup {
    type Configuration = PbsRepositoryConfiguration;

    async fn test(
        _state: &crate::routes::State,
        configuration: Option<Self::Configuration>,
    ) -> Result<(), anyhow::Error> {
        let remote = configuration.ok_or_else(|| {
            anyhow::anyhow!("no proxmox backup server configuration was provided")
        })?;
        let fingerprint = remote.fingerprint().map(Into::into);
        Self::load_crypt_config(remote.encryption_key(), remote.encryption_password()).await?;

        let client = PbsClient::new(PbsConfig {
            url: remote.url.into(),
            datastore: remote.datastore.into(),
            namespace: remote.namespace.map(Into::into),
            token_id: remote.token_id.into(),
            token_secret: remote.token_secret.into(),
            fingerprint,
            backup_id_prefix: None,
            crypt_config: None,
        })?;
        client.check_access().await?;

        Ok(())
    }
}

#[async_trait::async_trait]
impl BackupCleanExt for PbsBackup {
    async fn clean(server: &crate::server::Server, uuid: uuid::Uuid) -> Result<(), anyhow::Error> {
        let remote = server
            .app_state
            .config
            .client
            .backup_pbs_configuration(uuid)
            .await?;
        let backup_time = remote.backup_created.as_second();
        let Some(group_id) = remote.group_id() else {
            return Ok(());
        };
        let config = Self::build_config(remote, None);
        let backup_id = pbs_client::naming::backup_id(config.id_prefix(), &group_id);

        tokio::spawn(async move {
            for attempt in 1..=CLEAN_ATTEMPTS {
                let result = async {
                    let group_lock = Self::group_lock(&config, &backup_id);
                    let _group_guard = group_lock.lock().await;

                    PbsClient::new(config.clone())?
                        .delete_snapshot(pbs_client::naming::BACKUP_TYPE, &backup_id, backup_time)
                        .await
                }
                .await;

                match result {
                    Ok(()) | Err(PbsError::SnapshotNotFound { .. }) => return,
                    Err(err) if attempt == CLEAN_ATTEMPTS => {
                        tracing::warn!(
                            backup = %uuid,
                            "failed to remove unfinished PBS snapshot: {err}"
                        );
                        return;
                    }
                    Err(_) => tokio::time::sleep(CLEAN_RETRY_DELAY).await,
                }
            }
        });

        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    fn raw(path: &[u8]) -> PathBuf {
        PathBuf::from(OsStr::from_bytes(path))
    }

    // build_tree
    #[test]
    fn invalid_utf8_entries_keep_their_place_in_the_tree() {
        let entries = [
            (raw(b"dir"), ArchiveEntryKind::Directory),
            (raw(b"dir/\xff"), ArchiveEntryKind::File),
            (raw(b"\xff"), ArchiveEntryKind::Directory),
            (raw(b"\xff/config.yml"), ArchiveEntryKind::File),
        ]
        .into_iter()
        .map(|(path, kind)| ArchiveEntry {
            path,
            kind,
            size: 0,
            mode: 0o644,
            mtime: 0,
            symlink: None,
        })
        .collect();

        let (tree, raw_paths) = build_tree(entries);

        assert!(tree.files.is_empty());
        assert_eq!(tree.dirs.len(), 2);
        assert!(tree.lookup_dir(Path::new("dir")).is_some());

        for (lossy, raw_path) in [
            ("dir/\u{fffd}", raw(b"dir/\xff")),
            ("\u{fffd}/config.yml", raw(b"\xff/config.yml")),
        ] {
            assert!(tree.lookup_file(Path::new(lossy)).is_some(), "{lossy}");
            assert_eq!(raw_paths.get(Path::new(lossy)), Some(&raw_path));
        }
    }
}
