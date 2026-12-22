use crate::{
    io::{
        abort::{AbortListener, AbortReader},
        counting_reader::AsyncCountingReader,
        fallible_reader::{FalliblePipeReader, FallibleReader},
        hash_reader::{AsyncHashReader, HashReader},
        limited_reader::LimitedReader,
    },
    server::{
        backup::adapters::wings::WingsBackupFile,
        filesystem::archive::{ArchiveFormat, StreamableArchiveFormat},
        transfer::DdupBakHashAlgorithm,
    },
};
use futures::{FutureExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use sha1::Digest;
use std::{
    collections::{BTreeMap, HashSet},
    io::Write,
    pin::Pin,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::Mutex;

const MAX_CHECKSUM_LEN: usize = 1024;
const MAX_IGNORE_LEN: usize = 64 * 1024;
pub const MAX_DDUP_BAK_CHUNKS: usize = 16 * 1024;

#[derive(Clone)]
pub struct TransferDestination {
    pub client: reqwest::Client,
    pub url: String,
    pub token: String,
}

impl TransferDestination {
    async fn existing_ddup_bak_chunks(
        &self,
        backup: uuid::Uuid,
        chunks: &[ddup_bak::chunks::ChunkHash],
    ) -> Result<Vec<ddup_bak::chunks::ChunkHash>, anyhow::Error> {
        #[derive(Serialize)]
        struct Request {
            backup: uuid::Uuid,
            chunks: Vec<String>,
        }

        #[derive(Deserialize)]
        struct Response {
            chunks: Vec<compact_str::CompactString>,
        }

        let mut url = reqwest::Url::parse(&self.url)?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("transfer url cannot be a base"))?
            .pop_if_empty()
            .extend(["ddup-bak", "chunks"]);

        let response: Response = self
            .client
            .post(url)
            .header("Authorization", &self.token)
            .header("Accept", "application/json")
            .json(&Request {
                backup,
                chunks: chunks.iter().map(hex::encode).collect(),
            })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let mut existing = Vec::with_capacity(response.chunks.len());
        for chunk in response.chunks {
            let mut hash = [0; 32];
            hex::decode_to_slice(chunk.as_bytes(), &mut hash)?;
            existing.push(hash);
        }

        Ok(existing)
    }

    async fn open_ddup_bak_export(
        self,
        repository: Arc<ddup_bak::repository::Repository>,
        backup: uuid::Uuid,
        exports: Arc<parking_lot::Mutex<DdupBakExports>>,
    ) -> Result<FalliblePipeReader, anyhow::Error> {
        let chunks = tokio::task::spawn_blocking({
            let repository = Arc::clone(&repository);

            move || repository.archive_chunks(&backup.to_string())
        })
        .await??;

        // Chunks an earlier backup of this transfer carries are present by the time this one is
        // imported, since the destination imports in order and fails the transfer otherwise.
        let mut remote: HashSet<_> = {
            let exports = exports.lock();
            chunks
                .iter()
                .filter(|chunk| exports.chunks.contains(*chunk))
                .copied()
                .collect()
        };

        let carried = remote.len();
        let unknown: Vec<_> = chunks
            .iter()
            .filter(|chunk| !remote.contains(*chunk))
            .copied()
            .collect();

        let mut batches = unknown.chunks(MAX_DDUP_BAK_CHUNKS).peekable();
        if batches.peek().is_none() {
            self.existing_ddup_bak_chunks(backup, &[]).await?;
        }
        for batch in batches {
            remote.extend(self.existing_ddup_bak_chunks(backup, batch).await?);
        }

        tracing::debug!(
            backup = %backup,
            "destination holds {} of {} ddup-bak chunks, {carried} of them from earlier backups in this transfer",
            remote.len(),
            chunks.len()
        );

        let mut export = tokio::task::spawn_blocking(move || {
            repository.export_archive(&backup.to_string(), &remote)
        })
        .await??;

        let (reader, writer) = crate::io::pipe::pipe(crate::TRANSFER_BUFFER_SIZE);
        let (reader, signal) = FallibleReader::new_with_eof(reader);

        let mut exports = exports.lock();
        exports.chunks.extend(chunks);
        exports.tasks.push(tokio::task::spawn_blocking(move || {
            match crate::io::pipe::copy_and_shutdown(&mut export, &mut writer.into_sync()) {
                Ok(true) => signal.succeed(),
                Ok(false) => signal.fail("destination stopped reading"),
                Err(err) => {
                    tracing::error!(backup = %backup, "failed to export ddup-bak backup: {err}");
                    signal.fail(err);
                }
            }
        }));

        Ok(reader)
    }
}

#[derive(Default)]
struct DdupBakExports {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    chunks: HashSet<ddup_bak::chunks::ChunkHash>,
}

pub struct BackupSender {
    state: crate::routes::State,
    capabilities: Option<crate::server::transfer::TransferCapabilities>,
    bytes_archived: Arc<AtomicU64>,
    bytes_sent: Arc<AtomicU64>,
    bytes_total: Arc<AtomicU64>,

    destination: TransferDestination,

    btrfs_parent: Option<std::path::PathBuf>,
    btrfs_cleanup_dirs: Vec<std::path::PathBuf>,
    ddup_bak_exports: Arc<parking_lot::Mutex<DdupBakExports>>,

    sent: Vec<uuid::Uuid>,
}

impl BackupSender {
    pub fn new(
        state: &crate::routes::State,
        capabilities: Option<&crate::server::transfer::TransferCapabilities>,
        bytes_archived: &Arc<AtomicU64>,
        bytes_sent: &Arc<AtomicU64>,
        bytes_total: &Arc<AtomicU64>,
        destination: TransferDestination,
    ) -> Self {
        Self {
            state: Arc::clone(state),
            capabilities: capabilities.copied(),
            bytes_archived: Arc::clone(bytes_archived),
            bytes_sent: Arc::clone(bytes_sent),
            bytes_total: Arc::clone(bytes_total),
            destination,
            btrfs_parent: None,
            btrfs_cleanup_dirs: Vec::new(),
            ddup_bak_exports: Arc::default(),
            sent: Vec::new(),
        }
    }

    #[inline]
    pub fn sent(&self) -> &[uuid::Uuid] {
        &self.sent
    }

    pub async fn finish(self) {
        let exports = std::mem::take(&mut self.ddup_bak_exports.lock().tasks);
        for export in exports {
            export.await.ok();
        }

        for dir in self.btrfs_cleanup_dirs {
            crate::server::backup::adapters::btrfs::BtrfsBackup::cleanup_send_dir(&dir).await;
        }
    }

    pub async fn append_part(
        &mut self,
        form: reqwest::multipart::Form,
        uuid: uuid::Uuid,
    ) -> reqwest::multipart::Form {
        let backup = match self.state.backup_manager.find(&self.state, uuid).await {
            Ok(Some(backup)) => backup,
            Ok(None) => {
                tracing::warn!(backup = %uuid, "requested backup does not exist");
                return form;
            }
            Err(err) => {
                tracing::error!(backup = %uuid, "failed to find backup: {err:#?}");
                return form;
            }
        };

        struct TransferPart {
            reader: Pin<Box<dyn tokio::io::AsyncRead + Send>>,
            file_name: String,
            content_type: &'static str,
            ignore: Option<String>,
        }

        let part = match &*backup {
            super::Backup::Wings(backup) => {
                let file = match tokio::fs::File::open(&backup.path).await {
                    Ok(file) => file,
                    Err(err) => {
                        tracing::error!(
                            backup = %uuid,
                            "failed to open backup file {}: {err}",
                            backup.path.display()
                        );
                        return form;
                    }
                };

                self.bytes_total.fetch_add(
                    file.metadata().await.map(|m| m.len()).unwrap_or(0),
                    Ordering::Relaxed,
                );

                TransferPart {
                    reader: Box::pin(file),
                    file_name: format!("{}.{}", uuid, backup.format.extension()),
                    content_type: match backup.format {
                        WingsBackupFile::Archive(_) => "backup/wings",
                        WingsBackupFile::Dump { .. } => "backup/wings-dump",
                    },
                    ignore: None,
                }
            }
            super::Backup::Btrfs(backup) => {
                let Some(capabilities) = self.capabilities else {
                    tracing::warn!(
                        backup = %uuid,
                        "destination capabilities unknown, cannot convert btrfs backup, skipping"
                    );
                    return form;
                };

                let native_stream = if capabilities.disk_limiter_mode.is_btrfs_subvolume() {
                    match backup
                        .open_send_stream(&self.state, self.btrfs_parent.as_deref())
                        .await
                    {
                        Ok(stream) => Some(stream),
                        Err(err) => {
                            tracing::warn!(
                                backup = %uuid,
                                "native btrfs send unavailable, falling back to archive conversion: {err}"
                            );
                            None
                        }
                    }
                } else {
                    None
                };

                if let Some(stream) = native_stream {
                    self.btrfs_parent = Some(stream.snapshot_path);
                    self.btrfs_cleanup_dirs.push(stream.send_dir);

                    let ignore = tokio::fs::read_to_string(
                        super::adapters::btrfs::BtrfsBackup::get_ignore_path(
                            &self.state.config,
                            uuid,
                        ),
                    )
                    .await
                    .unwrap_or_default();

                    TransferPart {
                        reader: Box::pin(stream.stdout),
                        file_name: format!("{uuid}.btrfs"),
                        content_type: "backup/btrfs",
                        ignore: Some(ignore),
                    }
                } else {
                    let archive_format = match capabilities.wings_archive_format {
                        ArchiveFormat::Tar => StreamableArchiveFormat::Tar,
                        ArchiveFormat::TarGz => StreamableArchiveFormat::TarGz,
                        ArchiveFormat::TarXz => StreamableArchiveFormat::TarXz,
                        ArchiveFormat::TarLzip => StreamableArchiveFormat::TarLzip,
                        ArchiveFormat::TarBz2 => StreamableArchiveFormat::TarBz2,
                        ArchiveFormat::TarLz4 => StreamableArchiveFormat::TarLz4,
                        ArchiveFormat::TarZstd => StreamableArchiveFormat::TarZstd,
                        ArchiveFormat::Zip => StreamableArchiveFormat::Zip,
                        ArchiveFormat::SevenZip => {
                            tracing::warn!(
                                backup = %uuid,
                                "cannot convert btrfs backup to 7z format as it is not streamable, skipping"
                            );
                            return form;
                        }
                    };

                    let reader = match backup
                        .open_archive_stream(
                            &self.state,
                            archive_format,
                            capabilities.wings_archive_compression_level,
                        )
                        .await
                    {
                        Ok(reader) => reader,
                        Err(err) => {
                            tracing::error!(
                                backup = %uuid,
                                "failed to convert btrfs backup for transfer: {err}"
                            );
                            return form;
                        }
                    };

                    TransferPart {
                        reader: Box::pin(reader),
                        file_name: format!("{uuid}.{}", archive_format.extension()),
                        content_type: "backup/wings",
                        ignore: None,
                    }
                }
            }
            super::Backup::DdupBak(_) => {
                let Some(hash_algorithm) = self
                    .capabilities
                    .and_then(|capabilities| capabilities.ddup_bak_hash_algorithm)
                else {
                    tracing::warn!(
                        backup = %uuid,
                        "destination does not accept ddup-bak backups, skipping"
                    );
                    return form;
                };

                let repository =
                    match super::adapters::ddup_bak::get_repository(&self.state.config).await {
                        Ok(repository) => repository,
                        Err(err) => {
                            tracing::error!(
                                backup = %uuid,
                                "failed to open ddup-bak repository: {err:#}"
                            );
                            return form;
                        }
                    };

                if DdupBakHashAlgorithm::from(repository.hash_algorithm()) != hash_algorithm {
                    tracing::warn!(
                        backup = %uuid,
                        "destination ddup-bak repository uses a different hash algorithm, skipping"
                    );
                    return form;
                }

                if let Ok(path) = repository.archive_path(&uuid.to_string())
                    && let Ok(metadata) = tokio::fs::metadata(path).await
                {
                    self.bytes_total
                        .fetch_add(metadata.len(), Ordering::Relaxed);
                }

                let open = self.destination.clone().open_ddup_bak_export(
                    repository,
                    uuid,
                    Arc::clone(&self.ddup_bak_exports),
                );
                let stream = futures::stream::once(async move {
                    open.await
                        .map(|reader| {
                            tokio_util::io::ReaderStream::with_capacity(
                                reader,
                                crate::TRANSFER_BUFFER_SIZE,
                            )
                        })
                        .map_err(|err| {
                            tracing::error!(
                                backup = %uuid,
                                "failed to open ddup-bak backup for transfer: {err:#}"
                            );
                            std::io::Error::other(err.to_string())
                        })
                })
                .try_flatten();

                TransferPart {
                    reader: Box::pin(tokio_util::io::StreamReader::new(stream)),
                    file_name: format!("{uuid}.ddup"),
                    content_type: "backup/ddup-bak",
                    ignore: None,
                }
            }
            _ => {
                tracing::warn!(
                    backup = %uuid,
                    "backup uses an adapter that cannot be transferred, skipping"
                );
                return form;
            }
        };

        let hasher = Arc::new(Mutex::new(sha2::Sha256::new()));
        let reader =
            AsyncCountingReader::new_with_bytes_read(part.reader, Arc::clone(&self.bytes_archived));
        let reader = AsyncCountingReader::new_with_bytes_read(reader, Arc::clone(&self.bytes_sent));
        let reader = AsyncHashReader::new_with_hasher(reader, Arc::clone(&hasher)).await;

        let (checksum_sender, checksum_receiver) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            checksum_sender
                .send(hex::encode(hasher.lock().await.finalize_reset()))
                .ok();
        });

        let mut form = form
            .part(
                format!("backup-{uuid}"),
                reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                    tokio_util::io::ReaderStream::with_capacity(
                        reader,
                        crate::TRANSFER_BUFFER_SIZE,
                    ),
                ))
                .file_name(part.file_name)
                .mime_str(part.content_type)
                .expect("failed to set mime type for archive"),
            )
            .part(
                format!("backup-checksum-{uuid}"),
                reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                    checksum_receiver.into_stream(),
                ))
                .file_name(format!("backup-checksum-{uuid}"))
                .mime_str("text/plain")
                .expect("failed to set mime type for checksum"),
            );
        if let Some(ignore) = part.ignore {
            form = form.part(
                format!("backup-ignore-{uuid}"),
                reqwest::multipart::Part::text(ignore)
                    .file_name(format!("backup-ignore-{uuid}"))
                    .mime_str("text/plain")
                    .expect("failed to set mime type for ignore"),
            );
        }

        self.sent.push(uuid);

        form
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BackupMigration {
    pub checksum: String,
    pub checksum_type: compact_str::CompactString,
    pub browsable: bool,
    pub streaming: bool,
    pub adapter: super::adapters::BackupAdapter,
}

#[derive(Debug, Default)]
pub struct ReceivedBackups {
    pub uuids: Vec<uuid::Uuid>,
    pub migrations: BTreeMap<uuid::Uuid, BackupMigration>,
}

pub struct BackupReceiver {
    state: crate::routes::State,
    listener: AbortListener,
    allowed: HashSet<uuid::Uuid>,
    database: HashSet<uuid::Uuid>,

    received: ReceivedBackups,
    btrfs_subvolumes: super::adapters::btrfs_stream::ReceivedSubvolumes,
    checksum: Option<String>,
}

impl BackupReceiver {
    #[inline]
    pub fn new(
        state: crate::routes::State,
        listener: AbortListener,
        allowed: HashSet<uuid::Uuid>,
        database: HashSet<uuid::Uuid>,
    ) -> Self {
        Self {
            state,
            listener,
            allowed,
            database,
            received: ReceivedBackups::default(),
            btrfs_subvolumes: Default::default(),
            checksum: None,
        }
    }

    pub fn into_received(self) -> Result<ReceivedBackups, anyhow::Error> {
        if self.checksum.is_some() {
            return Err(anyhow::anyhow!(
                "a transferred backup was not followed by a checksum, cannot verify integrity"
            ));
        }

        Ok(self.received)
    }

    pub fn handle_field(
        &mut self,
        runtime: &tokio::runtime::Handle,
        mut field: axum::extract::multipart::Field<'_>,
    ) -> Result<(), anyhow::Error> {
        tracing::debug!(
            "processing backup field: {}",
            field.name().unwrap_or("unknown")
        );

        let uuid = field
            .name()
            .and_then(|n| n.strip_prefix("backup-"))
            .and_then(|n| uuid::Uuid::from_str(n).ok());

        let uuid = match uuid {
            Some(uuid) => uuid,
            None => {
                let name = field.name().unwrap_or("");

                if name.contains("checksum") {
                    let checksum = match self.checksum.take() {
                        Some(checksum) => checksum,
                        None => {
                            return Err(anyhow::anyhow!(
                                "backup checksum does not match multipart checksum, None to be found"
                            ));
                        }
                    };
                    let expected = runtime.block_on(crate::utils::read_limited_multipart_field(
                        &mut field,
                        MAX_CHECKSUM_LEN,
                    ))?;

                    if checksum != expected {
                        return Err(anyhow::anyhow!(
                            "backup checksum does not match multipart checksum, {expected} != {checksum}"
                        ));
                    }

                    return Ok(());
                }

                if let Some(uuid) = name
                    .strip_prefix("backup-ignore-")
                    .and_then(|n| uuid::Uuid::from_str(n).ok())
                {
                    if !self.allowed.contains(&uuid) {
                        return Err(anyhow::anyhow!(
                            "transfer contains an ignore file for backup {uuid}, which does not belong to the server"
                        ));
                    }

                    let backup_path =
                        crate::server::backup::adapters::btrfs::BtrfsBackup::get_backup_path(
                            &self.state.config,
                            uuid,
                        );
                    let ignore_path =
                        crate::server::backup::adapters::btrfs::BtrfsBackup::get_ignore_path(
                            &self.state.config,
                            uuid,
                        );
                    let contents = runtime.block_on(crate::utils::read_limited_multipart_field(
                        &mut field,
                        MAX_IGNORE_LEN,
                    ))?;

                    if let Err(err) = std::fs::create_dir_all(&backup_path).and_then(|_| {
                        std::fs::remove_file(&ignore_path).ok();
                        std::fs::File::create_new(&ignore_path)?.write_all(contents.as_bytes())
                    }) {
                        tracing::error!(
                            "failed to write ignore file {}: {err:#?}",
                            ignore_path.display()
                        );
                    }

                    return Ok(());
                }

                tracing::warn!("invalid backup field name: {name}");
                return Ok(());
            }
        };

        if !self.allowed.contains(&uuid) {
            return Err(anyhow::anyhow!(
                "transfer contains backup {uuid}, which does not belong to the server"
            ));
        }

        let file_name = match field.file_name() {
            Some(name) => name.to_string(),
            None => {
                tracing::warn!("backup field without file name found in transfer archive");
                return Ok(());
            }
        };

        match field.content_type() {
            Some(content_type @ ("backup/wings" | "backup/wings-dump")) => {
                if file_name.contains("..") || file_name.contains('/') || file_name.contains('\\') {
                    tracing::warn!("invalid backup file name: {file_name}");
                    return Ok(());
                }

                let format = if content_type == "backup/wings-dump" {
                    let Some(format) = file_name
                        .strip_prefix(&format!("{uuid}."))
                        .and_then(WingsBackupFile::parse_dump)
                    else {
                        tracing::warn!("invalid database dump file name: {file_name}");
                        return Ok(());
                    };

                    format
                } else {
                    let Ok(archive_format) = ArchiveFormat::from_str(&file_name) else {
                        tracing::warn!("invalid backup file format: {file_name}");
                        return Ok(());
                    };

                    WingsBackupFile::Archive(archive_format)
                };

                let file_name = self
                    .state
                    .config
                    .resolve_as_path(|cfg| &cfg.system.backup_directory)
                    .join(format!("{uuid}.{}", format.extension()));
                let reader =
                    tokio_util::io::StreamReader::new(field.into_stream().map_err(|err| {
                        std::io::Error::other(format!("failed to read multipart field: {err}"))
                    }));
                let reader = tokio_util::io::SyncIoBridge::new(reader);
                let reader = AbortReader::new(reader, self.listener.clone());
                let reader = LimitedReader::new_with_bytes_per_second(
                    reader,
                    self.state
                        .config
                        .load()
                        .system
                        .transfers
                        .download_limit
                        .as_bytes(),
                );
                let mut reader = HashReader::new_with_hasher(reader, sha2::Sha256::new());

                let mut file = match std::fs::File::create(&file_name) {
                    Ok(file) => file,
                    Err(err) => {
                        tracing::error!(
                            "failed to create backup file {}: {err:#?}",
                            file_name.display()
                        );
                        return Ok(());
                    }
                };

                if let Err(err) = crate::io::copy(&mut reader, &mut file) {
                    tracing::error!(
                        "failed to copy backup file {}: {err:#?}",
                        file_name.display()
                    );
                    return Ok(());
                }

                if let Err(err) = file.sync_all() {
                    tracing::error!(
                        "failed to sync backup file {}: {err:#?}",
                        file_name.display()
                    );
                    return Ok(());
                }

                let checksum = hex::encode(reader.finish());

                self.received.uuids.push(uuid);
                self.received.migrations.insert(
                    uuid,
                    BackupMigration {
                        checksum: checksum.clone(),
                        checksum_type: "sha256".into(),
                        browsable: matches!(
                            format.archive_format(),
                            Some(ArchiveFormat::Zip | ArchiveFormat::SevenZip)
                        ),
                        streaming: false,
                        adapter: crate::server::backup::adapters::BackupAdapter::Wings,
                    },
                );
                self.checksum = Some(checksum);

                tracing::debug!(
                    "backup file {} transferred successfully",
                    file_name.display()
                );
            }
            Some("backup/btrfs") => {
                use crate::server::backup::adapters::btrfs::BtrfsBackup;

                if !self
                    .state
                    .config
                    .load()
                    .system
                    .disk_limiter_mode
                    .is_btrfs_subvolume()
                {
                    return Err(anyhow::anyhow!(
                        "transfer contains btrfs backup {uuid}, but this node does not use btrfs subvolumes"
                    ));
                }

                let backup_path = BtrfsBackup::get_backup_path(&self.state.config, uuid);
                let subvolume_path = BtrfsBackup::get_subvolume_path(&self.state.config, uuid);

                BtrfsBackup::remove_received(&backup_path);

                if let Err(err) = backup_path
                    .parent()
                    .map_or(Ok(()), std::fs::create_dir_all)
                    .and_then(|_| std::fs::create_dir(&backup_path))
                {
                    tracing::error!(
                        "failed to create btrfs backup directory {}: {err:#?}",
                        backup_path.display()
                    );
                    return Ok(());
                }

                let reader =
                    tokio_util::io::StreamReader::new(field.into_stream().map_err(|err| {
                        std::io::Error::other(format!("failed to read multipart field: {err}"))
                    }));
                let reader = tokio_util::io::SyncIoBridge::new(reader);
                let reader = AbortReader::new(reader, self.listener.clone());
                let reader = LimitedReader::new_with_bytes_per_second(
                    reader,
                    self.state
                        .config
                        .load()
                        .system
                        .transfers
                        .download_limit
                        .as_bytes(),
                );
                let mut reader = HashReader::new_with_hasher(reader, sha2::Sha256::new());

                let mut command = std::process::Command::new("btrfs");
                command.args(["receive", "--chroot"]);
                if let Some(mount_point) = BtrfsBackup::filesystem_mount_point(&backup_path) {
                    command.arg("-m").arg(mount_point);
                }

                // a stream can create device nodes and write through them, chroot or not
                // SAFETY: the hook only issues a prctl, and neither allocates nor takes locks
                // between fork and exec.
                #[cfg(target_os = "linux")]
                unsafe {
                    use std::os::unix::process::CommandExt;

                    command.pre_exec(|| {
                        rustix::thread::remove_capability_from_bounding_set(
                            rustix::thread::CapabilitySet::MKNOD,
                        )
                        .map_err(Into::into)
                    });
                }

                let mut child = match command
                    .arg(&backup_path)
                    .stdin(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                {
                    Ok(child) => child,
                    Err(err) => {
                        tracing::error!("failed to spawn btrfs receive: {err:#?}");
                        return Ok(());
                    }
                };

                let mut stdin = child.stdin.take().expect("btrfs receive stdin");
                let stderr = child.stderr.take().expect("btrfs receive stderr");
                let stderr_handle = std::thread::spawn(move || {
                    let mut buffer = Vec::new();
                    std::io::Read::read_to_end(&mut std::io::BufReader::new(stderr), &mut buffer)
                        .ok();
                    buffer
                });

                let copy_result = self.btrfs_subvolumes.copy_stream(&mut reader, &mut stdin);
                drop(stdin);

                if copy_result.is_err() {
                    child.kill().ok();
                }

                let status = child.wait();
                let stderr =
                    String::from_utf8_lossy(&stderr_handle.join().unwrap_or_default()).into_owned();

                let (identity, copy_result) = match copy_result {
                    Ok(identity) => (Some(identity), Ok(())),
                    Err(err) => (None, Err(err)),
                };
                let received = identity.is_some() && status.as_ref().is_ok_and(|s| s.success());
                let intact = received && BtrfsBackup::is_only_subvolume(&backup_path);
                let synced = intact
                    && std::process::Command::new("btrfs")
                        .args(["filesystem", "sync"])
                        .arg(&subvolume_path)
                        .output()
                        .is_ok_and(|output| output.status.success());

                if synced {
                    if let Some(identity) = identity
                        && let Err(err) = self.btrfs_subvolumes.insert(identity, &subvolume_path)
                    {
                        tracing::warn!(
                            "failed to open received btrfs backup {uuid}, later backups cannot build on it: {err}"
                        );
                    }

                    self.received.uuids.push(uuid);
                    self.checksum = Some(hex::encode(reader.finish()));

                    let mut generation = None;
                    let mut subvolume_uuid = None;
                    if let Ok(output) = std::process::Command::new("btrfs")
                        .args(["subvolume", "show"])
                        .arg(&subvolume_path)
                        .output()
                        && output.status.success()
                    {
                        let output = String::from_utf8_lossy(&output.stdout);
                        for line in output.lines() {
                            let mut whitespace = line.split_whitespace();
                            match whitespace.next() {
                                Some("Generation:") => {
                                    generation =
                                        whitespace.next().and_then(|v| v.parse::<u64>().ok())
                                }
                                Some("UUID:") => {
                                    subvolume_uuid = whitespace
                                        .next()
                                        .and_then(|v| uuid::Uuid::parse_str(v).ok())
                                }
                                _ => {}
                            }
                        }
                    }

                    self.received.migrations.insert(
                        uuid,
                        BackupMigration {
                            checksum: format!(
                                "{}-{}",
                                generation.unwrap_or_default(),
                                subvolume_uuid.unwrap_or_default()
                            ),
                            checksum_type: "btrfs-subvolume".into(),
                            browsable: true,
                            streaming: true,
                            adapter: crate::server::backup::adapters::BackupAdapter::Btrfs,
                        },
                    );

                    tracing::debug!("btrfs backup {uuid} received successfully");
                } else {
                    tracing::error!(
                        "failed to receive btrfs backup {uuid}: copy={copy_result:?}, status={status:?}, intact={intact}, synced={synced}, stderr={stderr}"
                    );

                    BtrfsBackup::remove_received(&backup_path);
                }
            }
            Some("backup/ddup-bak") => {
                use crate::server::backup::adapters::ddup_bak::{DdupBakBackup, get_repository};

                let repository = match runtime.block_on(get_repository(&self.state.config)) {
                    Ok(repository) => repository,
                    Err(err) => {
                        tracing::error!("failed to open ddup-bak repository: {err:#?}");
                        return Ok(());
                    }
                };

                let reader =
                    tokio_util::io::StreamReader::new(field.into_stream().map_err(|err| {
                        std::io::Error::other(format!("failed to read multipart field: {err}"))
                    }));
                let reader = tokio_util::io::SyncIoBridge::new(reader);
                let reader = AbortReader::new(reader, self.listener.clone());
                let reader = LimitedReader::new_with_bytes_per_second(
                    reader,
                    self.state
                        .config
                        .load()
                        .system
                        .transfers
                        .download_limit
                        .as_bytes(),
                );
                let reader = HashReader::new_with_hasher(reader, sha2::Sha256::new());
                let mut reader = std::io::BufReader::with_capacity(crate::BUFFER_SIZE, reader);

                if let Err(err) = std::io::BufRead::fill_buf(&mut reader) {
                    tracing::error!("failed to read ddup-bak backup {uuid}: {err:#?}");
                    return Ok(());
                }

                let listener = self.listener.clone();
                if let Err(err) = repository.import_archive(
                    &uuid.to_string(),
                    &mut reader,
                    Some(Arc::new(move || listener.is_aborted())),
                ) {
                    tracing::error!("failed to import ddup-bak backup {uuid}: {err:#?}");
                    return Ok(());
                }

                let archive_checksum = match repository
                    .archive_path(&uuid.to_string())
                    .map_err(anyhow::Error::from)
                    .and_then(|path| runtime.block_on(DdupBakBackup::archive_checksum(&path)))
                {
                    Ok(checksum) => checksum,
                    Err(err) => {
                        tracing::error!(
                            "failed to checksum imported ddup-bak backup {uuid}: {err:#?}"
                        );
                        return Ok(());
                    }
                };

                let is_dump = self.database.contains(&uuid);

                self.received.uuids.push(uuid);
                self.received.migrations.insert(
                    uuid,
                    BackupMigration {
                        checksum: archive_checksum,
                        checksum_type: "ddup-sha256".into(),
                        browsable: !is_dump,
                        streaming: !is_dump,
                        adapter: crate::server::backup::adapters::BackupAdapter::DdupBak,
                    },
                );
                self.checksum = Some(hex::encode(reader.into_inner().finish()));

                tracing::debug!("ddup-bak backup {uuid} received successfully");
            }
            _ => {
                tracing::warn!(
                    "invalid content type for backup field: {:?}",
                    field.content_type()
                );
            }
        }

        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::server::{
        backup::adapters::btrfs::BtrfsBackup, filesystem::limiter::DiskLimiterMode,
    };
    use axum::extract::FromRequest;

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

    async fn receive_field(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
        name: String,
        content_type: &str,
        body: &str,
    ) -> Result<(), anyhow::Error> {
        let request = axum::http::Request::builder()
            .header("Content-Type", "multipart/form-data; boundary=B")
            .body(axum::body::Body::from(format!(
                "--B\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"f\"\r\nContent-Type: {content_type}\r\n\r\n{body}\r\n--B--\r\n"
            )))
            .unwrap();
        let mut multipart = axum::extract::Multipart::from_request(request, &())
            .await
            .unwrap();
        let runtime = tokio::runtime::Handle::current();
        let state = state.clone();

        tokio::task::spawn_blocking(move || {
            let (_guard, listener) = crate::io::abort::AbortGuard::new();
            let mut receiver =
                BackupReceiver::new(state, listener, HashSet::from([uuid]), HashSet::new());
            let field = runtime.block_on(multipart.next_field()).unwrap().unwrap();

            receiver.handle_field(&runtime, field)
        })
        .await
        .unwrap()
    }

    // BackupReceiver
    #[tokio::test(flavor = "multi_thread")]
    async fn btrfs_streams_are_refused_without_the_btrfs_disk_limiter() {
        let temp = tempfile::tempdir().unwrap();
        let state = mock_state(temp.path());
        let uuid = uuid::Uuid::new_v4();

        let result = receive_field(
            &state,
            uuid,
            format!("backup-{uuid}"),
            "backup/btrfs",
            "stream",
        )
        .await;

        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ignore_files_replace_a_planted_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let state = mock_state(&temp.path().join("backups"));
        state
            .config
            .mutate_in_place_for_testing()
            .system
            .disk_limiter_mode = DiskLimiterMode::BtrfsSubvolume;

        let uuid = uuid::Uuid::new_v4();
        let victim = temp.path().join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        let ignore_path = BtrfsBackup::get_ignore_path(&state.config, uuid);
        std::fs::create_dir_all(ignore_path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &ignore_path).unwrap();

        receive_field(
            &state,
            uuid,
            format!("backup-ignore-{uuid}"),
            "text/plain",
            "logs\n*.tmp",
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(ignore_path.symlink_metadata().unwrap().is_file());
        assert_eq!(
            std::fs::read_to_string(&ignore_path).unwrap(),
            "logs\n*.tmp"
        );
    }
}
