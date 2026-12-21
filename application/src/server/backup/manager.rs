use crate::{
    remote::backups::RawServerBackup,
    server::{backup::adapters::BackupAdapter, filesystem::virtualfs::VirtualReadableFilesystem},
};
use compact_str::ToCompactString;
use futures::TryStreamExt;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

async fn is_database_dump(filesystem: &dyn VirtualReadableFilesystem, uuid: uuid::Uuid) -> bool {
    let Ok(listing) = filesystem
        .async_read_dir(
            &"",
            Some(2),
            1,
            Default::default(),
            crate::models::DirectorySortingMode::default(),
        )
        .await
    else {
        return false;
    };
    let prefix = format!("{uuid}.");

    listing.total_entries == 1
        && listing
            .entries
            .first()
            .is_some_and(|entry| !entry.directory && entry.name.starts_with(&prefix))
}

pub struct BackupManager {
    cached_backups: moka::future::Cache<uuid::Uuid, Arc<super::Backup>>,
    cached_browse_backups: moka::future::Cache<uuid::Uuid, Arc<dyn VirtualReadableFilesystem>>,
    cached_browse_backup_locks: crate::utils::KeyedLocks<uuid::Uuid>,
    cached_backup_adapters: moka::future::Cache<uuid::Uuid, BackupAdapter>,
    database_backup_restores: tokio::sync::broadcast::Sender<DatabaseBackupRestore>,
    active: AtomicUsize,
    creating: InFlightRegistry,
    restoring: InFlightRegistry,
}

pub enum BackupAbort {
    Aborted,
    NotRunning,
    Unsupported,
}

struct InFlight {
    server: uuid::Uuid,
    abortable: bool,
    abort: Option<tokio::sync::oneshot::Sender<()>>,
}

type InFlightRegistry = Arc<parking_lot::Mutex<HashMap<uuid::Uuid, InFlight>>>;

struct InFlightGuard {
    registry: InFlightRegistry,
    key: uuid::Uuid,
}

pub struct BackupReservation {
    _guard: InFlightGuard,
    aborted: tokio::sync::oneshot::Receiver<()>,
}

impl InFlightGuard {
    fn register(
        registry: &InFlightRegistry,
        key: uuid::Uuid,
        server: uuid::Uuid,
        abortable: bool,
    ) -> Option<(Self, tokio::sync::oneshot::Receiver<()>)> {
        let mut registry_guard = registry.lock();
        if registry_guard.contains_key(&key) {
            return None;
        }

        let (abort, aborted) = tokio::sync::oneshot::channel();
        registry_guard.insert(
            key,
            InFlight {
                server,
                abortable,
                abort: Some(abort),
            },
        );

        Some((
            Self {
                registry: Arc::clone(registry),
                key,
            },
            aborted,
        ))
    }

    fn abort(registry: &InFlightRegistry, key: uuid::Uuid, server: uuid::Uuid) -> BackupAbort {
        let mut registry = registry.lock();
        let Some(in_flight) = registry
            .get_mut(&key)
            .filter(|in_flight| in_flight.server == server)
        else {
            return BackupAbort::NotRunning;
        };

        if !in_flight.abortable {
            return BackupAbort::Unsupported;
        }

        match in_flight.abort.take().map(|abort| abort.send(())) {
            Some(Ok(())) => BackupAbort::Aborted,
            _ => BackupAbort::NotRunning,
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.key);
    }
}

#[inline]
fn is_create_abortable(adapter: BackupAdapter) -> bool {
    !matches!(adapter, BackupAdapter::Btrfs | BackupAdapter::Zfs)
}

struct ActiveBackup<'a>(&'a AtomicUsize);

impl<'a> ActiveBackup<'a> {
    fn new(active: &'a AtomicUsize) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(active)
    }
}

impl Drop for ActiveBackup<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
struct DatabaseBackupRestore {
    request_uuid: uuid::Uuid,
    completion: tokio::sync::watch::Receiver<Option<bool>>,
}

pub struct DatabaseBackupRestoreWaiter {
    receiver: tokio::sync::broadcast::Receiver<DatabaseBackupRestore>,
}

impl DatabaseBackupRestoreWaiter {
    pub async fn wait(
        mut self,
        request_uuid: uuid::Uuid,
        start_timeout: std::time::Duration,
    ) -> Result<(), anyhow::Error> {
        let mut completion = tokio::time::timeout(start_timeout, async {
            loop {
                let restore = self.receiver.recv().await?;
                if restore.request_uuid == request_uuid {
                    return Ok::<_, anyhow::Error>(restore.completion);
                }
            }
        })
        .await
        .map_err(|_| {
            anyhow::anyhow!("database backup restore did not start before the timeout")
        })??;

        loop {
            if let Some(successful) = *completion.borrow_and_update() {
                return if successful {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!("database backup restore failed"))
                };
            }

            completion
                .changed()
                .await
                .map_err(|_| anyhow::anyhow!("database backup restore ended without a result"))?;
        }
    }
}

impl Default for BackupManager {
    fn default() -> Self {
        Self {
            database_backup_restores: tokio::sync::broadcast::channel(128).0,
            cached_backups: moka::future::CacheBuilder::new(128)
                .time_to_live(std::time::Duration::from_mins(10))
                .build(),
            cached_browse_backups: moka::future::CacheBuilder::new(64)
                .time_to_live(std::time::Duration::from_mins(5))
                .build(),
            cached_backup_adapters: moka::future::Cache::new(1024),
            cached_browse_backup_locks: crate::utils::KeyedLocks::new(),
            active: AtomicUsize::new(0),
            creating: Default::default(),
            restoring: Default::default(),
        }
    }
}

impl BackupManager {
    /// Backups being created or database backups being restored.
    #[inline]
    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    pub fn subscribe_database_backup_restores(&self) -> DatabaseBackupRestoreWaiter {
        DatabaseBackupRestoreWaiter {
            receiver: self.database_backup_restores.subscribe(),
        }
    }

    fn start_database_backup_restore(
        &self,
        request_uuid: uuid::Uuid,
    ) -> tokio::sync::watch::Sender<Option<bool>> {
        let (sender, completion) = tokio::sync::watch::channel(None);
        self.database_backup_restores
            .send(DatabaseBackupRestore {
                request_uuid,
                completion,
            })
            .ok();

        sender
    }

    pub async fn fast_contains(&self, server: &crate::server::Server, uuid: uuid::Uuid) -> bool {
        if self.cached_backups.contains_key(&uuid) || self.creating.lock().contains_key(&uuid) {
            return true;
        }

        let configuration = server.configuration.read().await;
        configuration.backups.contains(&uuid) || configuration.database_backups.contains(&uuid)
    }

    pub fn abort_create(&self, server: uuid::Uuid, uuid: uuid::Uuid) -> BackupAbort {
        InFlightGuard::abort(&self.creating, uuid, server)
    }

    pub fn abort_restore(&self, server: uuid::Uuid) -> BackupAbort {
        InFlightGuard::abort(&self.restoring, server, server)
    }

    pub fn reserve_create(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        adapter: BackupAdapter,
    ) -> Option<BackupReservation> {
        InFlightGuard::register(
            &self.creating,
            uuid,
            server.uuid,
            is_create_abortable(adapter),
        )
        .map(|(guard, aborted)| BackupReservation {
            _guard: guard,
            aborted,
        })
    }

    pub fn reserve_create_database(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
    ) -> Option<BackupReservation> {
        InFlightGuard::register(&self.creating, uuid, server.uuid, true).map(|(guard, aborted)| {
            BackupReservation {
                _guard: guard,
                aborted,
            }
        })
    }

    pub fn reserve_restore(&self, server: &crate::server::Server) -> Option<BackupReservation> {
        InFlightGuard::register(&self.restoring, server.uuid, server.uuid, true).map(
            |(guard, aborted)| BackupReservation {
                _guard: guard,
                aborted,
            },
        )
    }

    pub async fn create(
        &self,
        adapter: BackupAdapter,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        ignore: compact_str::CompactString,
        forced_ignore: compact_str::CompactString,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let Some(reservation) = self.reserve_create(server, uuid, adapter) else {
            return Err(anyhow::anyhow!("backup {uuid} is already being created"));
        };

        self.create_reserved(reservation, adapter, server, uuid, ignore, forced_ignore)
            .await
    }

    pub async fn create_reserved(
        &self,
        reservation: BackupReservation,
        adapter: BackupAdapter,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        ignore: compact_str::CompactString,
        forced_ignore: compact_str::CompactString,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let BackupReservation {
            _guard: _in_flight,
            aborted,
        } = reservation;
        let _active = ActiveBackup::new(&self.active);

        tracing::info!(
            server = %server.uuid,
            backup = %uuid,
            adapter = ?adapter,
            "creating backup",
        );

        let mut ignore_builder = crate::server::filesystem::ignore_list::IgnoreList::builder();

        for line in ignore.lines() {
            ignore_builder.push_line(line);
        }

        if let Ok(pteroignore) = server
            .filesystem
            .async_read_to_string(".pteroignore", 1024 * 1024)
            .await
        {
            for line in pteroignore.lines() {
                ignore_builder.push_line(line);
            }
        }

        for line in forced_ignore.lines() {
            ignore_builder.push_line(line);
        }

        for line in server.configuration.read().await.egg.file_denylist.iter() {
            ignore_builder.push_line(line);
        }

        ignore_builder.push_line(&crate::server::filesystem::trash::ignore_line());

        let ignore_raw = ignore_builder.raw().to_compact_string();
        let ignore = ignore_builder.build()?;

        let progress = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));
        let files = Arc::new(AtomicU64::new(0));

        let progress_task = tokio::spawn({
            let progress = Arc::clone(&progress);
            let total = Arc::clone(&total);
            let files = Arc::clone(&files);
            let server = server.clone();

            async move {
                loop {
                    let progress = progress.load(Ordering::SeqCst);
                    let total = total.load(Ordering::SeqCst);
                    let files = files.load(Ordering::SeqCst);

                    server
                        .websocket
                        .send(
                            crate::server::websocket::WebsocketMessage::builder(
                                crate::server::websocket::WebsocketEvent::ServerBackupProgress,
                            )
                            .arg(uuid.to_compact_string())
                            .structured_arg(crate::models::BackupProgress {
                                bytes_processed: progress,
                                bytes_total: total,
                                files_processed: files,
                            })
                            .build(),
                        )
                        .ok();

                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        });

        server.websocket.send(
            crate::server::websocket::WebsocketMessage::builder(
                crate::server::websocket::WebsocketEvent::ServerBackupStarted,
            )
            .arg(uuid.to_compact_string())
            .build(),
        )?;
        server
            .schedules
            .execute_backup_status_trigger(crate::models::ServerBackupStatus::Starting)
            .await;

        let result = tokio::select! {
            result = adapter.create(
                server,
                uuid,
                crate::server::filesystem::archive::create::ArchiveProgress::new(
                    Arc::clone(&progress),
                    Arc::clone(&files),
                ),
                Arc::clone(&total),
                ignore,
                ignore_raw,
            ) => result,
            _ = aborted => Err(anyhow::anyhow!("backup was aborted")),
        };

        let backup = match result {
            Ok(backup) => {
                progress_task.abort();

                backup
            }
            Err(err) => {
                progress_task.abort();

                if let Err(err) = adapter.clean(server, uuid).await {
                    tracing::error!(server = %server.uuid, adapter = ?adapter, "failed to clean up backup {} after error: {:#?}", uuid, err);
                }

                server
                    .schedules
                    .execute_backup_status_trigger(crate::models::ServerBackupStatus::Failed)
                    .await;
                server
                    .app_state
                    .config
                    .client
                    .set_backup_status(uuid, &RawServerBackup::default())
                    .await?;
                server.websocket.send(
                    crate::server::websocket::WebsocketMessage::builder(
                        crate::server::websocket::WebsocketEvent::ServerBackupCompleted,
                    )
                    .arg(uuid.to_compact_string())
                    .structured_arg(serde_json::json!({
                        "checksum_type": "",
                        "checksum": "",
                        "size": 0,
                        "files": 0,
                        "successful": false,
                        "browsable": false,
                        "streaming": false,
                    }))
                    .build(),
                )?;
                self.cached_backup_adapters.insert(uuid, adapter).await;

                return Err(err);
            }
        };

        server
            .schedules
            .execute_backup_status_trigger(crate::models::ServerBackupStatus::Finished)
            .await;
        server
            .app_state
            .config
            .client
            .set_backup_status(uuid, &backup)
            .await?;
        server.websocket.send(
            crate::server::websocket::WebsocketMessage::builder(
                crate::server::websocket::WebsocketEvent::ServerBackupCompleted,
            )
            .arg(uuid.to_compact_string())
            .structured_arg(serde_json::json!({
                "checksum_type": backup.checksum_type,
                "checksum": backup.checksum,
                "size": backup.size,
                "files": backup.files,
                "successful": backup.successful,
                "browsable": backup.browsable,
                "streaming": backup.streaming,
            }))
            .build(),
        )?;
        server.configuration.write().await.backups.push(uuid);
        self.cached_backup_adapters.insert(uuid, adapter).await;

        tracing::info!(
            server = %server.uuid,
            adapter = ?adapter,
            "completed backup {}",
            uuid,
        );

        Ok(backup)
    }

    fn spawn_backup_progress_task(
        server: &crate::server::Server,
        event: crate::server::websocket::WebsocketEvent,
        uuid: uuid::Uuid,
        database_instance: Option<uuid::Uuid>,
        progress: Arc<AtomicU64>,
        total: Arc<AtomicU64>,
    ) -> tokio::task::JoinHandle<()> {
        let server = server.clone();

        tokio::spawn(async move {
            loop {
                let mut builder = crate::server::websocket::WebsocketMessage::builder(event)
                    .arg(uuid.to_compact_string());
                if let Some(database_instance) = database_instance {
                    builder = builder.arg(database_instance.to_compact_string());
                }

                server
                    .websocket
                    .send(
                        builder
                            .structured_arg(crate::models::BackupProgress {
                                bytes_processed: progress.load(Ordering::SeqCst),
                                bytes_total: total.load(Ordering::SeqCst),
                                files_processed: 0,
                            })
                            .build(),
                    )
                    .ok();

                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        })
    }

    async fn finish_database_backup(
        &self,
        server: &crate::server::Server,
        adapter: BackupAdapter,
        uuid: uuid::Uuid,
        result: Result<RawServerBackup, anyhow::Error>,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let backup = match result {
            Ok(backup) => backup,
            Err(err) => {
                if let Err(err) = adapter.clean(server, uuid).await {
                    tracing::error!(server = %server.uuid, adapter = ?adapter, "failed to clean up backup {} after error: {:#?}", uuid, err);
                }

                server
                    .schedules
                    .execute_database_backup_status_trigger(
                        crate::models::ServerBackupStatus::Failed,
                    )
                    .await;
                server
                    .app_state
                    .config
                    .client
                    .set_backup_status(uuid, &RawServerBackup::default())
                    .await?;
                server.websocket.send(
                    crate::server::websocket::WebsocketMessage::builder(
                        crate::server::websocket::WebsocketEvent::ServerBackupCompleted,
                    )
                    .arg(uuid.to_compact_string())
                    .structured_arg(serde_json::json!({
                        "checksum_type": "",
                        "checksum": "",
                        "size": 0,
                        "files": 0,
                        "successful": false,
                        "browsable": false,
                        "streaming": false,
                    }))
                    .build(),
                )?;
                self.cached_backup_adapters.insert(uuid, adapter).await;

                return Err(err);
            }
        };

        server
            .schedules
            .execute_database_backup_status_trigger(crate::models::ServerBackupStatus::Finished)
            .await;
        server
            .app_state
            .config
            .client
            .set_backup_status(uuid, &backup)
            .await?;
        server.websocket.send(
            crate::server::websocket::WebsocketMessage::builder(
                crate::server::websocket::WebsocketEvent::ServerBackupCompleted,
            )
            .arg(uuid.to_compact_string())
            .structured_arg(serde_json::json!({
                "checksum_type": backup.checksum_type,
                "checksum": backup.checksum,
                "size": backup.size,
                "files": backup.files,
                "successful": backup.successful,
                "browsable": backup.browsable,
                "streaming": backup.streaming,
            }))
            .build(),
        )?;
        server
            .configuration
            .write()
            .await
            .database_backups
            .push(uuid);
        self.cached_backup_adapters.insert(uuid, adapter).await;

        Ok(backup)
    }

    pub async fn create_database(
        &self,
        adapter: BackupAdapter,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        database_instance: uuid::Uuid,
        extension: &str,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let Some(reservation) = self.reserve_create_database(server, uuid) else {
            return Err(anyhow::anyhow!("backup {uuid} is already being created"));
        };

        self.create_database_reserved(
            reservation,
            adapter,
            server,
            uuid,
            database_instance,
            extension,
        )
        .await
    }

    pub async fn create_database_reserved(
        &self,
        reservation: BackupReservation,
        adapter: BackupAdapter,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        database_instance: uuid::Uuid,
        extension: &str,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let BackupReservation {
            _guard: _in_flight,
            aborted,
        } = reservation;
        let _active = ActiveBackup::new(&self.active);

        tracing::info!(
            server = %server.uuid,
            backup = %uuid,
            database_instance = %database_instance,
            adapter = ?adapter,
            "creating database backup",
        );

        let progress = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));

        let progress_task = Self::spawn_backup_progress_task(
            server,
            crate::server::websocket::WebsocketEvent::ServerBackupProgress,
            uuid,
            None,
            Arc::clone(&progress),
            Arc::clone(&total),
        );

        server.websocket.send(
            crate::server::websocket::WebsocketMessage::builder(
                crate::server::websocket::WebsocketEvent::ServerBackupStarted,
            )
            .arg(uuid.to_compact_string())
            .build(),
        )?;
        server
            .schedules
            .execute_database_backup_status_trigger(crate::models::ServerBackupStatus::Starting)
            .await;

        let create = async {
            super::parse_dump_extension(extension)?;

            let source: super::DumpSource = Box::pin({
                let state = Arc::clone(&server.app_state);
                let progress = Arc::clone(&progress);
                let total = Arc::clone(&total);

                async move {
                    let response = state
                        .config
                        .client
                        .database_backup_source(uuid, database_instance)
                        .await?;
                    if let Some(length) = response.content_length() {
                        total.store(length, Ordering::SeqCst);
                    }

                    let reader =
                        tokio_util::io::StreamReader::new(response.bytes_stream().map_err(|err| {
                            std::io::Error::other(
                                anyhow::Error::from(err)
                                    .context("failed to read database dump from panel"),
                            )
                        }));

                    Ok(Box::new(
                        crate::io::counting_reader::AsyncCountingReader::new_with_bytes_read(
                            reader, progress,
                        ),
                    ) as super::DumpReader)
                }
            });

            adapter
                .create_from_stream(&server.app_state, uuid, extension, source)
                .await
        };

        let result = tokio::select! {
            result = create => result,
            _ = aborted => Err(anyhow::anyhow!("backup was aborted")),
        };

        progress_task.abort();

        let backup = self
            .finish_database_backup(server, adapter, uuid, result)
            .await?;

        tracing::info!(
            server = %server.uuid,
            adapter = ?adapter,
            "completed database backup {}",
            uuid,
        );

        Ok(backup)
    }

    pub async fn restore_database(
        &self,
        backup: &super::Backup,
        server: &crate::server::Server,
        database_instance: uuid::Uuid,
        download_url: Option<compact_str::CompactString>,
        request_uuid: Option<uuid::Uuid>,
    ) -> Result<(), anyhow::Error> {
        let _active = ActiveBackup::new(&self.active);

        let completion = request_uuid.map(|uuid| self.start_database_backup_restore(uuid));
        let uuid = backup.uuid();

        tracing::info!(
            server = %server.uuid,
            backup = %uuid,
            database_instance = %database_instance,
            adapter = ?backup.adapter(),
            "restoring database backup",
        );

        let progress = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));

        let progress_task = Self::spawn_backup_progress_task(
            server,
            crate::server::websocket::WebsocketEvent::ServerDatabaseBackupRestoreProgress,
            uuid,
            Some(database_instance),
            Arc::clone(&progress),
            Arc::clone(&total),
        );

        server.websocket.send(
            crate::server::websocket::WebsocketMessage::builder(
                crate::server::websocket::WebsocketEvent::ServerDatabaseBackupRestoreStarted,
            )
            .arg(uuid.to_compact_string())
            .arg(database_instance.to_compact_string())
            .build(),
        )?;

        let import_result = async {
            let stream = backup.read_stream(&server.app_state, download_url).await?;
            if let Some(size) = stream.size {
                total.store(size, Ordering::SeqCst);
            }

            let reader = crate::io::counting_reader::AsyncCountingReader::new_with_bytes_read(
                stream.reader,
                Arc::clone(&progress),
            );
            let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::with_capacity(
                reader,
                crate::BUFFER_SIZE,
            ));

            server
                .app_state
                .config
                .client
                .database_backup_restore_target(uuid, database_instance, body)
                .await
        }
        .await;

        progress_task.abort();

        let import_successful = import_result.is_ok();
        let status_result = server
            .app_state
            .config
            .client
            .set_database_backup_restore_status(uuid, database_instance, import_successful)
            .await;
        if import_result.is_err()
            && let Err(err) = &status_result
        {
            tracing::error!(
                server = %server.uuid,
                backup = %uuid,
                database_instance = %database_instance,
                "failed to report database backup restore status: {:#?}",
                err
            );
        }

        let successful = import_successful && status_result.is_ok();

        server.websocket.send(
            crate::server::websocket::WebsocketMessage::builder(
                crate::server::websocket::WebsocketEvent::ServerDatabaseBackupRestoreCompleted,
            )
            .arg(uuid.to_compact_string())
            .arg(database_instance.to_compact_string())
            .arg(if successful { "true" } else { "false" })
            .build(),
        )?;

        if successful {
            tracing::info!(
                server = %server.uuid,
                backup = %uuid,
                adapter = ?backup.adapter(),
                "completed restore of database backup",
            );
        }

        if let Some(completion) = completion {
            completion.send_replace(Some(successful));
        }

        import_result?;

        status_result.map_err(|err| err.context("failed to report database backup restore status"))
    }

    pub async fn restore(
        &self,
        backup: &super::Backup,
        server: &crate::server::Server,
        truncate_directory: bool,
        download_url: Option<compact_str::CompactString>,
    ) -> Result<(), anyhow::Error> {
        let Some(reservation) = self.reserve_restore(server) else {
            return Err(anyhow::anyhow!("server is already restoring a backup"));
        };

        self.restore_reserved(
            reservation,
            backup,
            server,
            truncate_directory,
            download_url,
        )
        .await
    }

    pub async fn restore_reserved(
        &self,
        reservation: BackupReservation,
        backup: &super::Backup,
        server: &crate::server::Server,
        truncate_directory: bool,
        download_url: Option<compact_str::CompactString>,
    ) -> Result<(), anyhow::Error> {
        let BackupReservation {
            _guard: in_flight,
            mut aborted,
        } = reservation;

        if let Some(state) = server.locked_state() {
            return Err(anyhow::anyhow!(
                "server is in a locked state ({state}), cannot restore backup"
            ));
        }

        if server.set_restoring(true).await {
            return Err(anyhow::anyhow!(
                "server is in a locked state (restoring), cannot restore backup"
            ));
        }
        if let Err(err) = server
            .stop_with_kill_timeout(None, std::time::Duration::from_secs(30), false)
            .await
        {
            tracing::error!(
                server = %server.uuid,
                "failed to stop server before restoring backup: {:#?}",
                err
            );

            server.set_restoring(false).await;
            server
                .app_state
                .config
                .client
                .set_backup_restore_status(server.uuid, backup.uuid(), false)
                .await?;

            return Err(err);
        }

        tracing::info!(
            server = %server.uuid,
            backup = %backup.uuid(),
            adapter = ?backup.adapter(),
            "restoring backup",
        );

        if aborted.try_recv().is_ok() {
            server.set_restoring(false).await;
            server
                .app_state
                .config
                .client
                .set_backup_restore_status(server.uuid, backup.uuid(), false)
                .await?;
            server.websocket.send(
                crate::server::websocket::WebsocketMessage::builder(
                    crate::server::websocket::WebsocketEvent::ServerBackupRestoreCompleted,
                )
                .arg("false")
                .build(),
            )?;

            return Err(anyhow::anyhow!("backup restore was aborted"));
        }

        if truncate_directory && let Err(err) = server.filesystem.truncate_root().await {
            server.set_restoring(false).await;
            server
                .app_state
                .config
                .client
                .set_backup_restore_status(server.uuid, backup.uuid(), false)
                .await?;

            return Err(anyhow::anyhow!(err)
                .context("failed to truncate root directory before restoring backup"));
        }

        let progress = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(1));
        let files = Arc::new(AtomicU64::new(0));

        let progress_task = tokio::spawn({
            let progress = Arc::clone(&progress);
            let total = Arc::clone(&total);
            let files = Arc::clone(&files);
            let server = server.clone();

            async move {
                loop {
                    let progress_value = progress.load(Ordering::SeqCst);
                    let total_value = total.load(Ordering::SeqCst);
                    let files_value = files.load(Ordering::SeqCst);

                    server
                        .websocket
                        .send(
                            crate::server::websocket::WebsocketMessage::builder(
                                crate::server::websocket::WebsocketEvent::ServerBackupRestoreProgress,
                            )
                            .structured_arg(crate::models::BackupProgress {
                                bytes_processed: progress_value,
                                bytes_total: total_value,
                                files_processed: files_value,
                            })
                            .build(),
                        )
                        .ok();

                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
            }
        });

        server.websocket.send(
            crate::server::websocket::WebsocketMessage::builder(
                crate::server::websocket::WebsocketEvent::ServerBackupRestoreStarted,
            )
            .build(),
        )?;

        let result = tokio::select! {
            result = backup.restore(
                server,
                crate::server::filesystem::archive::create::ArchiveProgress::new(
                    Arc::clone(&progress),
                    Arc::clone(&files),
                ),
                Arc::clone(&total),
                download_url,
            ) => result,
            _ = aborted => Err(anyhow::anyhow!("backup restore was aborted")),
        };
        drop(in_flight);

        match result {
            Ok(_) => {
                progress_task.abort();

                server.set_restoring(false).await;
                server.log_daemon(
                    format!(
                        "Completed server restoration from {} backup.",
                        backup.adapter().to_str()
                    )
                    .into(),
                );
                if let Err(err) = server.diff.clear().await {
                    tracing::warn!(server = %server.uuid, "failed to clear file history: {:?}", err);
                }

                server
                    .app_state
                    .config
                    .client
                    .set_backup_restore_status(server.uuid, backup.uuid(), true)
                    .await?;
                server.websocket.send(
                    crate::server::websocket::WebsocketMessage::builder(
                        crate::server::websocket::WebsocketEvent::ServerBackupRestoreCompleted,
                    )
                    .arg("true")
                    .build(),
                )?;

                tracing::info!(
                    server = %server.uuid,
                    backup = %backup.uuid(),
                    adapter = ?backup.adapter(),
                    "completed restore of backup",
                );

                Ok(())
            }
            Err(err) => {
                progress_task.abort();

                server.set_restoring(false).await;
                server
                    .app_state
                    .config
                    .client
                    .set_backup_restore_status(server.uuid, backup.uuid(), false)
                    .await?;
                server.websocket.send(
                    crate::server::websocket::WebsocketMessage::builder(
                        crate::server::websocket::WebsocketEvent::ServerBackupRestoreCompleted,
                    )
                    .arg("false")
                    .build(),
                )?;

                Err(err)
            }
        }
    }

    pub async fn find(
        &self,
        state: &crate::routes::State,
        uuid: uuid::Uuid,
    ) -> Result<Option<Arc<super::Backup>>, anyhow::Error> {
        if let Some(backup) = self.cached_backups.get(&uuid).await {
            return Ok(Some(backup));
        }

        if let Some(adapter) = self.cached_backup_adapters.get(&uuid).await
            && let Some(backup) = adapter.find(state, uuid).await?
        {
            let backup = Arc::new(backup);
            self.cached_backups.insert(uuid, Arc::clone(&backup)).await;

            return Ok(Some(backup));
        }

        if let Some((adapter, backup)) = BackupAdapter::find_all(state, uuid).await? {
            let backup = Arc::new(backup);
            self.cached_backups.insert(uuid, Arc::clone(&backup)).await;
            self.cached_backup_adapters.insert(uuid, adapter).await;

            return Ok(Some(backup));
        }

        Ok(None)
    }

    pub async fn find_adapter(
        &self,
        state: &crate::routes::State,
        adapter: BackupAdapter,
        uuid: uuid::Uuid,
    ) -> Result<Option<Arc<super::Backup>>, anyhow::Error> {
        if let Some(backup) = self.cached_backups.get(&uuid).await {
            return Ok(Some(backup));
        }

        if let Some(backup) = adapter.find(state, uuid).await? {
            let backup = Arc::new(backup);
            self.cached_backups.insert(uuid, Arc::clone(&backup)).await;

            return Ok(Some(backup));
        }

        Ok(None)
    }

    pub async fn browse(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
    ) -> Result<Option<Arc<dyn VirtualReadableFilesystem>>, anyhow::Error> {
        if let Some(browse_backup) = self.cached_browse_backups.get(&uuid).await {
            return Ok(Some(browse_backup));
        }

        if let Some(backup) = self.find(&server.app_state, uuid).await? {
            let server = server.clone();
            let lock = self.cached_browse_backup_locks.get(uuid);
            let cached_browse_backups = self.cached_browse_backups.clone();

            return tokio::spawn(async move {
                let _guard = lock.lock().await;

                if let Some(browse_backup) = cached_browse_backups.get(&uuid).await {
                    return Ok(Some(browse_backup));
                }

                let browse_backup = backup.browse(&server).await?;
                if is_database_dump(&*browse_backup, uuid).await {
                    browse_backup.close().await.ok();

                    return Err(anyhow::anyhow!("database backups cannot be browsed"));
                }

                cached_browse_backups
                    .insert(uuid, Arc::clone(&browse_backup))
                    .await;

                Ok(Some(browse_backup))
            })
            .await?;
        }

        Ok(None)
    }

    pub async fn invalidate_cached_backup(&self, uuid: uuid::Uuid) {
        self.cached_backups.invalidate(&uuid).await;
        self.cached_backup_adapters.invalidate(&uuid).await;
    }

    pub async fn invalidate_cached_browse(&self, uuid: uuid::Uuid) {
        if let Some(browse) = self.cached_browse_backups.remove(&uuid).await
            && let Err(err) = browse.close().await
        {
            tracing::error!(backup = %uuid, "failed to close cached browse backup: {:#?}", err);
        }

        self.cached_browse_backups.run_pending_tasks().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn database_restore_completion_before_wait_is_preserved() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            let manager = BackupManager::default();
            let waiter = manager.subscribe_database_backup_restores();
            let request_uuid = uuid::Uuid::new_v4();
            let completion = manager.start_database_backup_restore(request_uuid);
            completion.send_replace(Some(true));
            drop(completion);

            waiter.wait(request_uuid, Duration::from_secs(1)).await
        })
    }

    #[test]
    fn database_restore_waits_for_its_own_completion() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            let manager = BackupManager::default();
            let waiter = manager.subscribe_database_backup_restores();
            let old = manager.start_database_backup_restore(uuid::Uuid::new_v4());
            let request_uuid = uuid::Uuid::new_v4();
            let completion = manager.start_database_backup_restore(request_uuid);
            old.send_replace(Some(true));

            let wait = waiter.wait(request_uuid, Duration::from_secs(1));
            tokio::pin!(wait);
            assert!(futures::poll!(&mut wait).is_pending());
            completion.send_replace(Some(true));
            wait.await
        })
    }

    #[test]
    fn database_restore_failure_reaches_waiter() {
        tokio_test::block_on(async {
            let manager = BackupManager::default();
            let waiter = manager.subscribe_database_backup_restores();
            let request_uuid = uuid::Uuid::new_v4();
            let completion = manager.start_database_backup_restore(request_uuid);
            completion.send_replace(Some(false));

            assert!(
                waiter
                    .wait(request_uuid, Duration::from_secs(1))
                    .await
                    .is_err_and(|err| err.to_string().contains("restore failed"))
            );
        });
    }

    #[test]
    fn database_restore_missing_start_times_out() {
        tokio_test::block_on(async {
            let manager = BackupManager::default();
            let waiter = manager.subscribe_database_backup_restores();
            let unrelated = manager.start_database_backup_restore(uuid::Uuid::new_v4());
            unrelated.send_replace(Some(true));

            assert!(
                waiter
                    .wait(uuid::Uuid::new_v4(), Duration::from_millis(5))
                    .await
                    .is_err_and(|err| err.to_string().contains("did not start"))
            );
        });
    }

    #[test]
    fn database_restore_dropped_task_fails_waiter() {
        tokio_test::block_on(async {
            let manager = BackupManager::default();
            let waiter = manager.subscribe_database_backup_restores();
            let request_uuid = uuid::Uuid::new_v4();
            drop(manager.start_database_backup_restore(request_uuid));

            assert!(
                waiter
                    .wait(request_uuid, Duration::from_secs(1))
                    .await
                    .is_err_and(|err| err.to_string().contains("without a result"))
            );
        });
    }

    #[test]
    fn database_restore_lagged_or_closed_notifications_fail_waiter() {
        tokio_test::block_on(async {
            let manager = BackupManager::default();
            let waiter = manager.subscribe_database_backup_restores();
            let request_uuid = uuid::Uuid::new_v4();
            let completion = manager.start_database_backup_restore(request_uuid);
            completion.send_replace(Some(true));
            for _ in 0..128 {
                manager.start_database_backup_restore(uuid::Uuid::new_v4());
            }

            assert!(
                waiter
                    .wait(request_uuid, Duration::from_secs(1))
                    .await
                    .is_err()
            );

            let waiter = manager.subscribe_database_backup_restores();
            drop(manager);
            assert!(
                waiter
                    .wait(request_uuid, Duration::from_secs(1))
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn database_restore_completion_has_no_start_deadline() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            let manager = BackupManager::default();
            let waiter = manager.subscribe_database_backup_restores();
            let request_uuid = uuid::Uuid::new_v4();
            let completion = manager.start_database_backup_restore(request_uuid);
            let wait = waiter.wait(request_uuid, Duration::from_millis(1));
            tokio::pin!(wait);
            assert!(futures::poll!(&mut wait).is_pending());
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert!(futures::poll!(&mut wait).is_pending());
            completion.send_replace(Some(true));

            wait.await
        })
    }

    // is_database_dump
    #[test]
    fn database_dump_is_a_lone_regular_file_named_after_the_backup() {
        crate::server::Server::with_mock(|server| async move {
            let uuid = uuid::Uuid::new_v4();
            let dump = format!("{uuid}.sql");
            let other = format!("{}.sql", uuid::Uuid::new_v4());
            let bare = uuid.to_string();

            let cases: [(&[&str], &[&str], bool); 6] = [
                (&[dump.as_str()], &[], true),
                (&[other.as_str()], &[], false),
                (&[], &[dump.as_str()], false),
                (&[dump.as_str(), "extra.txt"], &[], false),
                (&[], &[], false),
                (&[bare.as_str()], &[], false),
            ];

            for (files, dirs, expected) in cases {
                let temp = tempfile::tempdir().unwrap();
                for file in files {
                    std::fs::write(temp.path().join(file), b"dump").unwrap();
                }
                for dir in dirs {
                    std::fs::create_dir(temp.path().join(dir)).unwrap();
                }
                let filesystem = crate::server::filesystem::cap::CapFilesystem::new(temp.path())
                    .await
                    .unwrap()
                    .get_virtual(server.clone());

                assert_eq!(
                    is_database_dump(&filesystem, uuid).await,
                    expected,
                    "{files:?} {dirs:?}"
                );
            }
        });
    }

    // InFlightGuard
    #[test]
    fn in_flight_abort_fires_once_and_only_for_its_own_operation() {
        let manager = BackupManager::default();
        let (server, backup, other) = (
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
            uuid::Uuid::new_v4(),
        );

        let (_create, mut create_aborted) =
            InFlightGuard::register(&manager.creating, backup, server, true).unwrap();
        assert!(matches!(
            manager.abort_create(other, backup),
            BackupAbort::NotRunning
        ));
        assert!(matches!(
            manager.abort_create(server, other),
            BackupAbort::NotRunning
        ));
        assert!(matches!(
            manager.abort_restore(server),
            BackupAbort::NotRunning
        ));
        assert!(matches!(
            create_aborted.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            manager.abort_create(server, backup),
            BackupAbort::Aborted
        ));
        assert!(create_aborted.try_recv().is_ok());
        assert!(matches!(
            manager.abort_create(server, backup),
            BackupAbort::NotRunning
        ));

        let (_restore, mut restore_aborted) =
            InFlightGuard::register(&manager.restoring, server, server, true).unwrap();
        assert!(matches!(
            manager.abort_restore(other),
            BackupAbort::NotRunning
        ));
        assert!(matches!(
            manager.abort_restore(server),
            BackupAbort::Aborted
        ));
        assert!(restore_aborted.try_recv().is_ok());
    }

    #[test]
    fn in_flight_abort_of_a_non_abortable_operation_leaves_it_running() {
        let manager = BackupManager::default();
        let (server, backup) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());

        let (_guard, mut aborted) =
            InFlightGuard::register(&manager.creating, backup, server, false).unwrap();
        assert!(matches!(
            manager.abort_create(server, backup),
            BackupAbort::Unsupported
        ));
        assert!(matches!(
            aborted.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn in_flight_abort_after_the_operation_finished_is_not_running() {
        let manager = BackupManager::default();
        let (server, backup) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());

        let (guard, aborted) =
            InFlightGuard::register(&manager.creating, backup, server, true).unwrap();
        drop(aborted);
        assert!(matches!(
            manager.abort_create(server, backup),
            BackupAbort::NotRunning
        ));
        drop(guard);
        assert!(matches!(
            manager.abort_create(server, backup),
            BackupAbort::NotRunning
        ));
    }

    #[test]
    fn in_flight_key_is_exclusive_until_its_guard_drops() {
        let manager = BackupManager::default();
        let server = uuid::Uuid::new_v4();

        let (guard, _aborted) =
            InFlightGuard::register(&manager.restoring, server, server, true).unwrap();
        assert!(InFlightGuard::register(&manager.restoring, server, server, true).is_none());
        drop(guard);

        let (_guard, mut aborted) =
            InFlightGuard::register(&manager.restoring, server, server, true).unwrap();
        assert!(matches!(
            manager.abort_restore(server),
            BackupAbort::Aborted
        ));
        assert!(aborted.try_recv().is_ok());
    }
}
