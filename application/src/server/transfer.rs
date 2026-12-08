use crate::{
    io::{
        SafeAsyncWriteExt, SafeDigestExt,
        compression::{CompressionLevel, CompressionType},
        counting_reader::AsyncCountingReader,
    },
    server::filesystem::archive::{ArchiveType, StreamableArchiveFormat},
};
use futures::FutureExt;
use human_bytes::human_bytes;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::{
    borrow::Cow,
    collections::VecDeque,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::{AbortHandle, JoinHandle},
};
use utoipa::ToSchema;

pub const MAX_MULTIPLEX_STREAMS: usize = 16;

#[derive(Clone, Copy, ToSchema, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
#[schema(rename_all = "snake_case")]
pub enum TransferArchiveFormat {
    Tar,
    #[default]
    TarGz,
    TarXz,
    TarLzip,
    TarBz2,
    TarLz4,
    TarZstd,

    Itaf,
    ItafGz,
    ItafXz,
    ItafLzip,
    ItafBz2,
    ItafLz4,
    ItafZstd,
}

impl TransferArchiveFormat {
    #[inline]
    pub fn compression_format(self) -> CompressionType {
        match self {
            TransferArchiveFormat::Tar | TransferArchiveFormat::Itaf => CompressionType::None,
            TransferArchiveFormat::TarGz | TransferArchiveFormat::ItafGz => CompressionType::Gz,
            TransferArchiveFormat::TarXz | TransferArchiveFormat::ItafXz => CompressionType::Xz,
            TransferArchiveFormat::TarLzip | TransferArchiveFormat::ItafLzip => {
                CompressionType::Lzip
            }
            TransferArchiveFormat::TarBz2 | TransferArchiveFormat::ItafBz2 => CompressionType::Bz2,
            TransferArchiveFormat::TarLz4 | TransferArchiveFormat::ItafLz4 => CompressionType::Lz4,
            TransferArchiveFormat::TarZstd | TransferArchiveFormat::ItafZstd => {
                CompressionType::Zstd
            }
        }
    }

    pub fn extension(&self) -> &'static str {
        match self {
            TransferArchiveFormat::Tar => "tar",
            TransferArchiveFormat::TarGz => "tar.gz",
            TransferArchiveFormat::TarXz => "tar.xz",
            TransferArchiveFormat::TarLzip => "tar.lz",
            TransferArchiveFormat::TarBz2 => "tar.bz2",
            TransferArchiveFormat::TarLz4 => "tar.lz4",
            TransferArchiveFormat::TarZstd => "tar.zst",
            TransferArchiveFormat::Itaf => "itaf",
            TransferArchiveFormat::ItafGz => "itaf.gz",
            TransferArchiveFormat::ItafXz => "itaf.xz",
            TransferArchiveFormat::ItafLzip => "itaf.lz",
            TransferArchiveFormat::ItafBz2 => "itaf.bz2",
            TransferArchiveFormat::ItafLz4 => "itaf.lz4",
            TransferArchiveFormat::ItafZstd => "itaf.zst",
        }
    }

    #[inline]
    pub const fn is_tar(self) -> bool {
        matches!(
            self,
            TransferArchiveFormat::Tar
                | TransferArchiveFormat::TarGz
                | TransferArchiveFormat::TarXz
                | TransferArchiveFormat::TarLzip
                | TransferArchiveFormat::TarBz2
                | TransferArchiveFormat::TarLz4
                | TransferArchiveFormat::TarZstd
        )
    }

    #[inline]
    pub const fn archive_type(self) -> ArchiveType {
        if self.is_itaf() {
            ArchiveType::Itaf
        } else {
            ArchiveType::Tar
        }
    }

    #[inline]
    pub const fn is_itaf(self) -> bool {
        matches!(
            self,
            TransferArchiveFormat::Itaf
                | TransferArchiveFormat::ItafGz
                | TransferArchiveFormat::ItafXz
                | TransferArchiveFormat::ItafLzip
                | TransferArchiveFormat::ItafBz2
                | TransferArchiveFormat::ItafLz4
                | TransferArchiveFormat::ItafZstd
        )
    }
}

impl From<TransferArchiveFormat> for StreamableArchiveFormat {
    fn from(format: TransferArchiveFormat) -> Self {
        match format {
            TransferArchiveFormat::Tar => StreamableArchiveFormat::Tar,
            TransferArchiveFormat::TarGz => StreamableArchiveFormat::TarGz,
            TransferArchiveFormat::TarXz => StreamableArchiveFormat::TarXz,
            TransferArchiveFormat::TarLzip => StreamableArchiveFormat::TarLzip,
            TransferArchiveFormat::TarBz2 => StreamableArchiveFormat::TarBz2,
            TransferArchiveFormat::TarLz4 => StreamableArchiveFormat::TarLz4,
            TransferArchiveFormat::TarZstd => StreamableArchiveFormat::TarZstd,
            TransferArchiveFormat::Itaf => StreamableArchiveFormat::Itaf,
            TransferArchiveFormat::ItafGz => StreamableArchiveFormat::ItafGz,
            TransferArchiveFormat::ItafXz => StreamableArchiveFormat::ItafXz,
            TransferArchiveFormat::ItafLzip => StreamableArchiveFormat::ItafLzip,
            TransferArchiveFormat::ItafBz2 => StreamableArchiveFormat::ItafBz2,
            TransferArchiveFormat::ItafLz4 => StreamableArchiveFormat::ItafLz4,
            TransferArchiveFormat::ItafZstd => StreamableArchiveFormat::ItafZstd,
        }
    }
}

impl std::str::FromStr for TransferArchiveFormat {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.ends_with(".tar") {
            Ok(TransferArchiveFormat::Tar)
        } else if s.ends_with(".tar.gz") {
            Ok(TransferArchiveFormat::TarGz)
        } else if s.ends_with(".tar.xz") {
            Ok(TransferArchiveFormat::TarXz)
        } else if s.ends_with(".tar.lz") {
            Ok(TransferArchiveFormat::TarLzip)
        } else if s.ends_with(".tar.bz2") {
            Ok(TransferArchiveFormat::TarBz2)
        } else if s.ends_with(".tar.lz4") {
            Ok(TransferArchiveFormat::TarLz4)
        } else if s.ends_with(".tar.zst") {
            Ok(TransferArchiveFormat::TarZstd)
        } else if s.ends_with(".itaf") {
            Ok(TransferArchiveFormat::Itaf)
        } else if s.ends_with(".itaf.gz") {
            Ok(TransferArchiveFormat::ItafGz)
        } else if s.ends_with(".itaf.xz") {
            Ok(TransferArchiveFormat::ItafXz)
        } else if s.ends_with(".itaf.lz") {
            Ok(TransferArchiveFormat::ItafLzip)
        } else if s.ends_with(".itaf.bz2") {
            Ok(TransferArchiveFormat::ItafBz2)
        } else if s.ends_with(".itaf.lz4") {
            Ok(TransferArchiveFormat::ItafLz4)
        } else if s.ends_with(".itaf.zst") {
            Ok(TransferArchiveFormat::ItafZstd)
        } else {
            Err("Invalid archive format")
        }
    }
}

#[derive(ToSchema, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DdupBakHashAlgorithm {
    Blake2b256,
    Blake3,
}

impl From<ddup_bak::chunks::HashAlgorithm> for DdupBakHashAlgorithm {
    fn from(algorithm: ddup_bak::chunks::HashAlgorithm) -> Self {
        match algorithm {
            ddup_bak::chunks::HashAlgorithm::Blake2b256 => Self::Blake2b256,
            ddup_bak::chunks::HashAlgorithm::Blake3 => Self::Blake3,
        }
    }
}

#[derive(ToSchema, Deserialize, Serialize, Clone, Copy)]
pub struct TransferCapabilities {
    pub wings_archive_format: super::filesystem::archive::ArchiveFormat,
    pub wings_archive_compression_level: CompressionLevel,
    pub disk_limiter_mode: super::filesystem::limiter::DiskLimiterMode,
    /// Set only by destinations that accept ddup-bak backups, to the hash their repository uses.
    #[serde(default)]
    pub ddup_bak_hash_algorithm: Option<DdupBakHashAlgorithm>,
}

impl TransferCapabilities {
    pub fn from_config(config: &crate::config::InnerConfig) -> Self {
        Self {
            wings_archive_format: config.system.backups.wings.archive_format,
            wings_archive_compression_level: config.system.backups.compression_level,
            disk_limiter_mode: config.system.disk_limiter_mode,
            ddup_bak_hash_algorithm: None,
        }
    }
}

pub struct OutgoingServerTransfer {
    pub bytes_archived: Arc<AtomicU64>,
    pub bytes_sent: Arc<AtomicU64>,
    pub bytes_total: Arc<AtomicU64>,
    pub files_archived: Arc<AtomicU64>,

    server: super::Server,
    archive_format: TransferArchiveFormat,
    compression_level: CompressionLevel,
    pub task: Option<tokio::task::JoinHandle<()>>,
}

impl OutgoingServerTransfer {
    pub fn new(
        server: &super::Server,
        archive_format: TransferArchiveFormat,
        compression_level: CompressionLevel,
    ) -> Self {
        Self {
            bytes_archived: Arc::new(AtomicU64::new(0)),
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_total: Arc::new(AtomicU64::new(0)),
            files_archived: Arc::new(AtomicU64::new(0)),
            server: server.clone(),
            archive_format,
            compression_level,
            task: None,
        }
    }

    fn log(server: &super::Server, message: &str) {
        let prelude = nu_ansi_term::Color::Yellow.bold().paint(format!(
            "{} [Transfer System] [Source Node]:",
            jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S")
        ));

        server
            .websocket
            .send(
                super::websocket::WebsocketMessage::builder(
                    super::websocket::WebsocketEvent::ServerTransferLogs,
                )
                .arg(compact_str::format_compact!("{prelude} {message}"))
                .build(),
            )
            .ok();
    }

    async fn transfer_failure(server: &super::Server) {
        server
            .app_state
            .config
            .client
            .set_server_transfer(server.uuid, false, &Default::default())
            .await
            .ok();
        server.outgoing_transfer.write().await.take();

        server.set_transferring(false).await;
        server
            .websocket
            .send(
                super::websocket::WebsocketMessage::builder(
                    super::websocket::WebsocketEvent::ServerTransferStatus,
                )
                .arg("failure")
                .build(),
            )
            .ok();
    }

    fn destination_client(proxy: Option<&crate::net::CongestionControlProxy>) -> reqwest::Client {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(15))
            .tcp_keepalive(Some(std::time::Duration::from_secs(30)))
            .http1_only();

        if let Some(proxy) = proxy {
            match reqwest::Proxy::https(proxy.url()) {
                Ok(proxy) => builder = builder.proxy(proxy),
                Err(err) => {
                    tracing::debug!("failed to construct transfer proxy definition: {}", err);
                }
            }
        }

        builder.build().expect("failed to build HTTP client")
    }

    async fn query_destination_capabilities(
        client: reqwest::Client,
        url: &str,
        token: &str,
    ) -> Result<TransferCapabilities, anyhow::Error> {
        let mut query_url = reqwest::Url::parse(url)?;
        query_url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("transfer url cannot be a base"))?
            .pop_if_empty()
            .push("query");

        let capabilities = client
            .get(query_url)
            .header("Authorization", token)
            .header("Accept", "application/json")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(capabilities)
    }

    pub fn start(
        &mut self,
        backup_manager: &Arc<super::backup::manager::BackupManager>,
        url: String,
        token: String,
        backups: Vec<uuid::Uuid>,
        delete_backups: bool,
        multiplex_streams: usize,
    ) -> Result<(), anyhow::Error> {
        let backup_manager = Arc::clone(backup_manager);
        let bytes_archived = Arc::clone(&self.bytes_archived);
        let bytes_sent = Arc::clone(&self.bytes_sent);
        let bytes_total = Arc::clone(&self.bytes_total);
        let files_archived = Arc::clone(&self.files_archived);
        let archive_format = self.archive_format;
        let compression_level = self.compression_level;
        let server = self.server.clone();

        tracing::info!(
            server = %server.uuid,
            "starting outgoing server transfer"
        );

        let old_task = self.task.replace(tokio::spawn(async move {
            if server.state.get_state() != super::state::ServerState::Offline
                && let Err(err) = server
                    .stop_with_kill_timeout(None, std::time::Duration::from_secs(15), true)
                    .await
            {
                tracing::error!(
                    server = %server.uuid,
                    "failed to stop server: {:#?}",
                    err
                );

                Self::transfer_failure(&server).await;
                return;
            }

            if server.state.get_state() != super::state::ServerState::Offline {
                tracing::error!(
                    server = %server.uuid,
                    "server is not offline after stopping, refusing to transfer"
                );

                Self::transfer_failure(&server).await;
                return;
            }

            Self::log(&server, "Preparing to stream server data to destination...");
            server
                .websocket
                .send(
                    super::websocket::WebsocketMessage::builder(
                        super::websocket::WebsocketEvent::ServerTransferStatus,
                    )
                    .arg("processing")
                    .build(),
                )
                .ok();

            let (files_sender, files_receiver) = async_channel::bounded(512 * (1 + multiplex_streams));
            let (walk_complete_sender, walk_complete) = tokio::sync::watch::channel(false);

            let (checksum_sender, checksum_receiver) = tokio::sync::oneshot::channel();
            let (checksummed_reader, checksummed_writer) = crate::io::pipe::pipe(crate::TRANSFER_BUFFER_SIZE);
            let (reader, mut writer) = crate::io::pipe::pipe(crate::TRANSFER_BUFFER_SIZE);

            fn get_tar_archive_task(
                files_receiver: async_channel::Receiver<crate::server::filesystem::cap::WalkEntry>,
                bytes_archived: Arc<AtomicU64>,
                files_archived: Arc<AtomicU64>,
                server: super::Server,
                writer: crate::io::pipe::SyncPipeWriter,
                options: crate::server::filesystem::archive::create::CreateTarOptions
            ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send>> {
                Box::pin(async move {
                    let writer = crate::server::filesystem::archive::create::create_tar_distributed(
                        server.filesystem.clone(),
                        writer,
                        files_receiver,
                        crate::server::filesystem::archive::create::ArchiveProgress::new(bytes_archived, files_archived),
                        options,
                    )
                    .await?;

                    writer.into_inner().shutdown().await?;

                    Ok(())
                })
            }

            fn get_itaf_archive_task(
                files_receiver: async_channel::Receiver<crate::server::filesystem::cap::WalkEntry>,
                bytes_archived: Arc<AtomicU64>,
                files_archived: Arc<AtomicU64>,
                server: super::Server,
                writer: crate::io::pipe::SyncPipeWriter,
                options: crate::server::filesystem::archive::create::CreateItafOptions
            ) -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send>> {
                Box::pin(async move {
                    let writer = crate::server::filesystem::archive::create::create_itaf_distributed(
                        server.filesystem.clone(),
                        writer,
                        files_receiver,
                        crate::server::filesystem::archive::create::ArchiveProgress::new(bytes_archived, files_archived),
                        options,
                    )
                    .await?;

                    writer.into_inner().shutdown().await?;

                    Ok(())
                })
            }

            let get_archive_task = |writer: crate::io::pipe::SyncPipeWriter,
                                    signal: crate::io::fallible_reader::FallibleSignal|
             -> Pin<Box<dyn Future<Output = Result<(), anyhow::Error>> + Send>> {
                let archive_task = if archive_format.is_tar() {
                    get_tar_archive_task(
                        files_receiver.clone(),
                        Arc::clone(&bytes_archived),
                        Arc::clone(&files_archived),
                        server.clone(),
                        writer,
                        crate::server::filesystem::archive::create::CreateTarOptions {
                            compression_type: archive_format.compression_format(),
                            compression_level,
                            threads: server.app_state.config.load().api.file_compression_threads,
                        },
                    )
                } else {
                    get_itaf_archive_task(
                        files_receiver.clone(),
                        Arc::clone(&bytes_archived),
                        Arc::clone(&files_archived),
                        server.clone(),
                        writer,
                        crate::server::filesystem::archive::create::CreateItafOptions {
                            compression_type: archive_format.compression_format(),
                            compression_level,
                            threads: server.app_state.config.load().api.file_compression_threads,
                            crc_enabled: false,
                        },
                    )
                };

                let mut walk_complete = walk_complete.clone();

                Box::pin(async move {
                    let result = async {
                        archive_task.await?;
                        walk_complete
                            .wait_for(|complete| *complete)
                            .await
                            .map_err(|_| anyhow::anyhow!("file collection ended before every file was archived"))?;

                        Ok::<_, anyhow::Error>(())
                    }
                    .await;

                    match &result {
                        Ok(()) => signal.succeed(),
                        Err(err) => signal.fail(format!("{err:#}")),
                    }

                    result
                })
            };

            let (mut checksummed_reader, archive_signal) =
                crate::io::fallible_reader::FallibleReader::new_with_eof(checksummed_reader);
            let archive_task = get_archive_task(checksummed_writer.into_sync(), archive_signal);

            let checksum_task = Box::pin({
                let bytes_sent = Arc::clone(&bytes_sent);

                async move {
                    let mut hasher = sha2::Sha256::new();

                    let mut buffer = crate::io::mem_buffer(crate::TRANSFER_BUFFER_SIZE);
                    loop {
                        let bytes_read = checksummed_reader.read(&mut buffer).await?;
                        if crate::unlikely(bytes_read == 0) {
                            break;
                        }

                        hasher.safe_update(&buffer, bytes_read)?;
                        writer.safe_write_all(&buffer, bytes_read).await?;
                        bytes_sent.fetch_add(bytes_read as u64, Ordering::Relaxed);
                    }

                    checksum_sender
                        .send(hex::encode(hasher.finalize()))
                        .ok();
                    writer.shutdown().await?;

                    Ok::<_, anyhow::Error>(())
                }
            });

            let file_collector_task = Box::pin({
                let server = server.clone();

                async move {
                    let mut walker = server.filesystem.async_walk_dir("").await?;
                    while let Some(entry) = walker.next_entry().await {
                        let entry = match entry {
                            Ok(entry) => entry,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(err) => {
                                return Err(anyhow::anyhow!(
                                    "failed to read directory entry while transferring server: {err}"
                                ));
                            }
                        };

                        files_sender.send(entry).await?;
                    }

                    walk_complete_sender.send_replace(true);

                    Ok::<_, anyhow::Error>(())
                }
            });

            let mut form = reqwest::multipart::Form::new()
                .part(
                    "archive",
                    reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                        tokio_util::io::ReaderStream::with_capacity(reader, crate::TRANSFER_BUFFER_SIZE),
                    ))
                    .file_name(format!("archive.{}", archive_format.extension()))
                    .mime_str("application/x-tar")
                    .expect("failed to set mime type for archive"),
                )
                .part(
                    "checksum",
                    reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                        checksum_receiver.into_stream()
                    ))
                    .file_name("checksum")
                    .mime_str("text/plain")
                    .expect("failed to set mime type for checksum"),
                );

            bytes_total.store(server.filesystem.get_logical_cached_size(), Ordering::Relaxed);

            if let Ok(install_logs) = crate::server::installation::ServerInstaller::get_install_logs(&server).await {
                bytes_total.fetch_add(install_logs.metadata().await.map(|m| m.len()).unwrap_or(0), Ordering::Relaxed);

                form = form.part(
                    "install-logs",
                    reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                        tokio_util::io::ReaderStream::with_capacity(
                            AsyncCountingReader::new_with_bytes_read(
                                install_logs,
                                Arc::clone(&bytes_archived),
                            ),
                            crate::TRANSFER_BUFFER_SIZE,
                        ),
                    ))
                    .file_name("install.log")
                    .mime_str("text/plain")
                    .expect("failed to set mime type for install logs"),
                );
            }

            match server.diff.export_snapshot().await {
                Ok(Some(diff_db)) => {
                    bytes_total.fetch_add(diff_db.metadata().await.map(|m| m.len()).unwrap_or(0), Ordering::Relaxed);

                    form = form.part(
                        "diff-db",
                        reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                            tokio_util::io::ReaderStream::with_capacity(
                                AsyncCountingReader::new_with_bytes_read(
                                    diff_db,
                                    Arc::clone(&bytes_archived),
                                ),
                                crate::TRANSFER_BUFFER_SIZE,
                            ),
                        ))
                        .file_name("diffs.db")
                        .mime_str("application/octet-stream")
                        .expect("failed to set mime type for diff db"),
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        server = %server.uuid,
                        "failed to export file history for transfer: {err:#}"
                    );
                }
            }

            match server
                .app_state
                .resource_history
                .export(server.uuid)
                .await
            {
                Ok(Some(history)) => {
                    bytes_total.fetch_add(history.metadata().await.map(|m| m.len()).unwrap_or(0), Ordering::Relaxed);

                    form = form.part(
                        "resource-history",
                        reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                            tokio_util::io::ReaderStream::with_capacity(
                                AsyncCountingReader::new_with_bytes_read(
                                    history,
                                    Arc::clone(&bytes_archived),
                                ),
                                crate::TRANSFER_BUFFER_SIZE,
                            ),
                        ))
                        .file_name("resource_history.db")
                        .mime_str("application/octet-stream")
                        .expect("failed to set mime type for resource history"),
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        server = %server.uuid,
                        "failed to export resource history for transfer: {err:#}"
                    );
                }
            }

            match server
                .app_state
                .crash_history
                .export(server.uuid)
                .await
            {
                Ok(Some(history)) => {
                    bytes_total.fetch_add(history.metadata().await.map(|m| m.len()).unwrap_or(0), Ordering::Relaxed);

                    form = form.part(
                        "crash-history",
                        reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                            tokio_util::io::ReaderStream::with_capacity(
                                AsyncCountingReader::new_with_bytes_read(
                                    history,
                                    Arc::clone(&bytes_archived),
                                ),
                                crate::TRANSFER_BUFFER_SIZE,
                            ),
                        ))
                        .file_name("crash_history.db")
                        .mime_str("application/octet-stream")
                        .expect("failed to set mime type for crash history"),
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        server = %server.uuid,
                        "failed to export crash history for transfer: {err:#}"
                    );
                }
            }

            let proxy = match reqwest::Url::parse(&url) {
                Ok(parsed) if parsed.scheme() != "https" => None,
                Ok(parsed) => match (parsed.host_str(), parsed.port_or_known_default()) {
                    (Some(host), Some(port)) => {
                        crate::net::CongestionControlProxy::start(
                            &server.app_state.config,
                            host.to_string(),
                            port,
                        )
                        .await
                    }
                    _ => None,
                },
                Err(_) => None,
            };

            let destination_capabilities = if backups.is_empty() {
                None
            } else {
                match Self::query_destination_capabilities(
                    Self::destination_client(proxy.as_ref()),
                    &url,
                    &token,
                )
                .await
                {
                    Ok(capabilities) => Some(capabilities),
                    Err(err) => {
                        tracing::warn!(
                            server = %server.uuid,
                            "failed to query destination transfer capabilities, falling back to local config: {err:#}"
                        );
                        Self::log(
                            &server,
                            "Could not query destination capabilities, using local backup format for conversions.",
                        );

                        Some(TransferCapabilities::from_config(
                            &server.app_state.config.load(),
                        ))
                    }
                }
            };

            let mut backup_sender = crate::server::backup::transfer::BackupSender::new(
                &server.app_state,
                destination_capabilities.as_ref(),
                &bytes_archived,
                &bytes_sent,
                &bytes_total,
                crate::server::backup::transfer::TransferDestination {
                    client: Self::destination_client(proxy.as_ref()),
                    url: url.clone(),
                    token: token.clone(),
                },
            );
            for backup in &backups {
                form = backup_sender.append_part(form, *backup).await;
            }

            let skipped_backups = backups.len().saturating_sub(backup_sender.sent().len());
            if skipped_backups > 0 {
                tracing::warn!(
                    server = %server.uuid,
                    "{skipped_backups} of {} backups could not be included in the transfer",
                    backups.len()
                );

                Self::log(
                    &server,
                    &format!(
                        "Warning: {skipped_backups} of {} backups could not be included in this transfer and will be left on this node.",
                        backups.len()
                    ),
                );
            }

            let progress_task = Box::pin({
                let bytes_archived = Arc::clone(&bytes_archived);
                let bytes_sent = Arc::clone(&bytes_sent);
                let files_archived = Arc::clone(&files_archived);
                let bytes_total = bytes_total.load(Ordering::Relaxed);
                let server = server.clone();

                async move {
                    let mut last_bytes_archived = 0;
                    let mut last_bytes_sent = 0;
                    let mut last_update_time = Instant::now();
                    let start_time = Instant::now();
                    let mut history = VecDeque::new();

                    loop {
                        let now = Instant::now();
                        let elapsed_secs = now.duration_since(last_update_time).as_secs_f64();
                        let total_elapsed_secs = now.duration_since(start_time).as_secs_f64();
                        last_update_time = now;

                        let current_bytes_archived = bytes_archived.load(Ordering::SeqCst);
                        let current_bytes_sent = bytes_sent.load(Ordering::SeqCst);
                        let current_files_archived = files_archived.load(Ordering::SeqCst);

                        history.push_back((now, current_bytes_archived));
                        while let Some(&(t, _)) = history.front() {
                            if now.duration_since(t).as_secs_f64() > 30.0 {
                                history.pop_front();
                            } else {
                                break;
                            }
                        }

                        let archive_rate = if elapsed_secs > 0.0 {
                            (current_bytes_archived.saturating_sub(last_bytes_archived)) as f64 / elapsed_secs
                        } else {
                            0.0
                        };

                        let network_rate = if elapsed_secs > 0.0 {
                            (current_bytes_sent.saturating_sub(last_bytes_sent)) as f64 / elapsed_secs
                        } else {
                            0.0
                        };

                        last_bytes_archived = current_bytes_archived;
                        last_bytes_sent = current_bytes_sent;

                        let bytes_total = bytes_total.max(current_bytes_archived);

                        let formatted_bytes_archived = human_bytes(current_bytes_archived as f64);
                        let formatted_bytes_total = human_bytes(bytes_total as f64);
                        let formatted_archive_rate = human_bytes(archive_rate);
                        let formatted_bytes_sent = human_bytes(current_bytes_sent as f64);
                        let formatted_network_rate = human_bytes(network_rate);

                        let archive_percentage = (current_bytes_archived as f64 / bytes_total as f64) * 100.0;
                        let formatted_archive_percentage = format!("{:.2}%", archive_percentage);

                        let time_estimate = if current_bytes_archived >= bytes_total {
                            Cow::Borrowed("0s")
                        } else if let (Some(&(oldest_time, oldest_progress)), Some(&(newest_time, newest_progress))) =
                            (history.front(), history.back())
                            && history.len() > 1
                        {
                            let delta_progress = newest_progress.saturating_sub(oldest_progress) as f64;
                            let delta_time = newest_time.duration_since(oldest_time).as_secs_f64();

                            if delta_progress > 0.0 && delta_time > 0.0 {
                                let rate_30s = delta_progress / delta_time;
                                let remaining_bytes = bytes_total.saturating_sub(newest_progress) as f64;
                                let remaining_seconds = remaining_bytes / rate_30s;

                                Cow::Owned(if remaining_seconds < 60.0 {
                                    format!("{:.0}s", remaining_seconds)
                                } else if remaining_seconds < 3600.0 {
                                    format!("{:.0}m {:.0}s", remaining_seconds / 60.0, remaining_seconds % 60.0)
                                } else {
                                    format!("{:.1}h {:.0}m",
                                        remaining_seconds / 3600.0,
                                        (remaining_seconds % 3600.0) / 60.0
                                    )
                                })
                            } else {
                                Cow::Borrowed("calculating...")
                            }
                        } else {
                            Cow::Borrowed("unknown")
                        };

                        let elapsed_time = if total_elapsed_secs < 60.0 {
                            format!("{:.0}s", total_elapsed_secs)
                        } else if total_elapsed_secs < 3600.0 {
                            format!("{:.0}m {:.0}s",
                                total_elapsed_secs / 60.0,
                                total_elapsed_secs % 60.0
                            )
                        } else {
                            format!("{:.0}h {:.0}m",
                                total_elapsed_secs / 3600.0,
                                (total_elapsed_secs % 3600.0) / 60.0
                            )
                        };

                        let progress_log = format!(
                            "{} - ETA: {}\r\nArchive: {} of {} ({}/s) - {} files - Elapsed: {}\r\nNetwork: {} sent ({}/s)",
                            crate::utils::draw_progress_bar(30, current_bytes_archived as f64, bytes_total as f64),
                            time_estimate,
                            formatted_bytes_archived,
                            formatted_bytes_total,
                            formatted_archive_rate,
                            current_files_archived,
                            elapsed_time,
                            formatted_bytes_sent,
                            formatted_network_rate
                        );

                        Self::log(&server, &progress_log);

                        server
                            .websocket
                            .send(
                                super::websocket::WebsocketMessage::builder(
                                    super::websocket::WebsocketEvent::ServerTransferProgress,
                                )
                                .structured_arg(crate::models::TransferProgress {
                                    archive_bytes_processed: current_bytes_archived,
                                    network_bytes_processed: current_bytes_sent,
                                    bytes_total,
                                    files_processed: current_files_archived,
                                })
                                .build(),
                            )
                            .ok();

                        tracing::debug!(
                            server = %server.uuid,
                            "Progress: {}, Archive: {} of {} ({}/s, {} files), Network: {} ({}/s), ETA: {}",
                            formatted_archive_percentage,
                            formatted_bytes_archived,
                            formatted_bytes_total,
                            formatted_archive_rate,
                            current_files_archived,
                            formatted_bytes_sent,
                            formatted_network_rate,
                            time_estimate
                        );

                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            });

            let response = Self::destination_client(proxy.as_ref())
                .post(&url)
                .header("Authorization", &token)
                .header("Multiplex-Stream-Count", multiplex_streams)
                .multipart(form)
                .send();
            let mut multiplex_responses = Vec::new();
            multiplex_responses.reserve_exact(multiplex_streams);

            type MultiplexTaskResult = Box<dyn Future<Output = Result<(), anyhow::Error>> + Send>;
            let mut multiplex_tasks: Vec<Pin<MultiplexTaskResult>> = Vec::new();
            multiplex_tasks.reserve_exact(multiplex_streams * 2);

            for i in 0..multiplex_streams {
                let (checksum_sender, checksum_receiver) = tokio::sync::oneshot::channel();
                let (checksummed_reader, checksummed_writer) = crate::io::pipe::pipe(crate::TRANSFER_BUFFER_SIZE);
                let (mut checksummed_reader, archive_signal) =
                    crate::io::fallible_reader::FallibleReader::new_with_eof(checksummed_reader);
                let (reader, mut writer) = crate::io::pipe::pipe(crate::TRANSFER_BUFFER_SIZE);

                let archive_task = get_archive_task(checksummed_writer.into_sync(), archive_signal);

                let checksum_task = Box::pin({
                    let bytes_sent = Arc::clone(&bytes_sent);

                    async move {
                        let mut hasher = sha2::Sha256::new();

                        let mut buffer = crate::io::mem_buffer(crate::TRANSFER_BUFFER_SIZE);
                        loop {
                            let bytes_read = checksummed_reader.read(&mut buffer).await?;
                            if crate::unlikely(bytes_read == 0) {
                                break;
                            }

                            hasher.safe_update(&buffer, bytes_read)?;
                            writer.safe_write_all(&buffer, bytes_read).await?;
                            bytes_sent.fetch_add(bytes_read as u64, Ordering::Relaxed);
                        }

                        checksum_sender.send(hex::encode(hasher.finalize())).ok();
                        writer.flush().await?;
                        writer.shutdown().await?;

                        Ok::<_, anyhow::Error>(())
                    }
                });

                let form = reqwest::multipart::Form::new()
                    .part(
                        "archive",
                        reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                            tokio_util::io::ReaderStream::with_capacity(reader, crate::TRANSFER_BUFFER_SIZE),
                        ))
                        .file_name(format!("archive.{}", archive_format.extension()))
                        .mime_str("application/x-tar")
                        .expect("failed to set mime type for archive"),
                    )
                    .part(
                        "checksum",
                        reqwest::multipart::Part::stream(reqwest::Body::wrap_stream(
                            checksum_receiver.into_stream()
                        ))
                        .file_name("checksum")
                        .mime_str("text/plain")
                        .expect("failed to set mime type for checksum"),
                    );

                multiplex_responses.push(
                    Self::destination_client(proxy.as_ref())
                        .post(&url)
                        .header("Authorization", &token)
                        .header("Multiplex-Stream", i)
                        .multipart(form)
                        .send()
                );
                multiplex_tasks.push(archive_task);
                multiplex_tasks.push(checksum_task);
            }

            Self::log(&server, "Streaming archive to destination...");

            async fn check_response(response: reqwest::Response) -> Result<(), anyhow::Error> {
                let status = response.status();
                if status.is_success() {
                    return Ok(());
                }

                let body = response.text().await.unwrap_or_default();

                Err(anyhow::anyhow!(
                    "destination node rejected the transfer with status {status}: {body}"
                ))
            }

            tokio::select! {
                result = async {
                    tokio::try_join!(
                        archive_task,
                        checksum_task,
                        file_collector_task,
                        futures::future::try_join_all(multiplex_tasks),
                        async { check_response(response.await?).await },
                        async {
                            for response in futures::future::try_join_all(multiplex_responses).await? {
                                check_response(response).await?;
                            }

                            Ok::<_, anyhow::Error>(())
                        }
                    )
                } => {
                    if let Err(err) = result {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to transfer server: {}",
                            err
                        );

                        Self::log(&server, &format!("Transfer failed: {err}"));

                        backup_sender.finish().await;
                        Self::transfer_failure(&server).await;
                        return;
                    }
                }
                _ = progress_task => {}
            };

            let transferred_backups = backup_sender.sent().to_vec();
            backup_sender.finish().await;

            Self::log(&server, "Finished streaming archive to destination.");

            if delete_backups {
                for backup in transferred_backups {
                    match backup_manager.find(&server.app_state, backup).await {
                        Ok(Some(backup)) => {
                            if let Err(err) = backup.delete(&server.app_state).await {
                                tracing::error!(
                                    server = %server.uuid,
                                    "failed to delete backup {}: {}",
                                    backup.uuid(),
                                    err
                                );
                            } else {
                                tracing::info!(
                                    server = %server.uuid,
                                    "deleted backup {} after transfer",
                                    backup.uuid()
                                );
                            }
                        }
                        Ok(None) => {
                            tracing::warn!(
                                server = %server.uuid,
                                "requested backup {} does not exist",
                                backup
                            );
                        }
                        Err(err) => {
                            tracing::error!(
                                server = %server.uuid,
                                "failed to find backup {}: {:#?}",
                                backup,
                                err
                            );
                        }
                    }
                }
            }

            server.set_transferring(false).await;

            tracing::info!(
                server = %server.uuid,
                "finished outgoing server transfer"
            );

            server
                .websocket
                .send(
                    super::websocket::WebsocketMessage::builder(
                        super::websocket::WebsocketEvent::ServerTransferStatus,
                    )
                    .arg("completed")
                    .build(),
                )
                .ok();

            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;

                server.user_permissions.clear_permissions();
            });
        }));

        if let Some(old_task) = old_task {
            old_task.abort();
        }

        Ok(())
    }
}

impl Drop for OutgoingServerTransfer {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub struct IncomingServerTransfer {
    pub main_handle: AbortHandle,

    pub expected_streams: usize,

    pub multiplex_abort_handles: Vec<AbortHandle>,
    pub multiplex_receivers: Vec<tokio::sync::oneshot::Receiver<Result<(), anyhow::Error>>>,
}

impl IncomingServerTransfer {
    pub async fn try_join_handles(
        &mut self,
        main: JoinHandle<Result<super::backup::transfer::ReceivedBackups, anyhow::Error>>,
    ) -> Result<super::backup::transfer::ReceivedBackups, anyhow::Error> {
        let (backups, _) = tokio::try_join!(
            async { main.await? },
            futures::future::try_join_all(self.multiplex_receivers.drain(..).map(
                |receiver| async {
                    match receiver.await {
                        Ok(result) => result,
                        Err(_) => Err(anyhow::anyhow!(
                            "multiplex stream closed without completing"
                        )),
                    }
                },
            ))
        )?;

        Ok(backups)
    }
}

impl Drop for IncomingServerTransfer {
    fn drop(&mut self) {
        self.main_handle.abort();

        for handle in self.multiplex_abort_handles.iter() {
            handle.abort();
        }
    }
}
