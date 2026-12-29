use compact_str::ToCompactString;
use serde_json::json;
use std::{
    ops::Deref,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex, RwLock},
};

use crate::io::SafeSliceExt;

pub mod activity;
pub mod backup;
pub mod bandwidth;
pub mod collab;
pub mod configuration;
pub mod crash_history;
pub mod diff;
pub mod executor;
pub mod filesystem;
pub mod firewall;
pub mod installation;
pub mod manager;
pub mod permissions;
pub mod resource_history;
pub mod resources;
pub mod schedule;
pub mod script;
pub mod state;
pub mod transfer;
pub mod tunnel;
pub mod websocket;

pub enum PowerActionError {
    User(std::borrow::Cow<'static, str>),
    Reported(std::borrow::Cow<'static, str>),
    Internal(anyhow::Error),
}

struct ConsoleReported {
    line: std::borrow::Cow<'static, str>,
    err: anyhow::Error,
}

impl std::fmt::Display for ConsoleReported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.err)
    }
}

impl std::fmt::Debug for ConsoleReported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.err, f)
    }
}

impl std::error::Error for ConsoleReported {}

pub struct InnerServer {
    pub uuid: uuid::Uuid,
    app_state: crate::routes::State,

    pub configuration: RwLock<configuration::ServerConfiguration>,
    pub process_configuration: RwLock<configuration::process::ProcessConfiguration>,

    pub websocket: tokio::sync::broadcast::Sender<websocket::WebsocketMessage>,
    // Dummy receiver to avoid channel being closed
    _websocket_receiver: tokio::sync::broadcast::Receiver<websocket::WebsocketMessage>,
    status_task: RwLock<Option<tokio::task::JoinHandle<()>>>,
    pub targeted_websocket: tokio::sync::broadcast::Sender<websocket::TargetedWebsocketMessage>,
    // Dummy receiver to avoid channel being closed
    _targeted_websocket_receiver:
        tokio::sync::broadcast::Receiver<websocket::TargetedWebsocketMessage>,

    resource_usage: tokio::sync::watch::Sender<resources::ResourceUsage>,
    process_handle: RwLock<Option<Arc<dyn executor::ProcessHandle>>>,
    process_startup_task: RwLock<Option<tokio::task::JoinHandle<()>>>,
    pub schedules: Arc<schedule::manager::ScheduleManager>,
    pub collab: collab::manager::CollabManager,
    pub diff: diff::manager::DiffManager,
    pub activity: activity::ActivityManager,

    pub state: state::ServerStateLock,
    pub outgoing_transfer: RwLock<Option<transfer::OutgoingServerTransfer>>,
    pub incoming_transfer: RwLock<Option<transfer::IncomingServerTransfer>>,
    pub installer: RwLock<Option<Arc<installation::ServerInstaller>>>,

    suspended: AtomicBool,
    installing: AtomicBool,
    restoring: AtomicBool,
    transferring: AtomicBool,
    destroying: AtomicBool,
    last_locked: tokio::sync::watch::Sender<i64>,

    pub restarting: AtomicBool,
    stopping: AtomicBool,
    last_crash: Mutex<Option<std::time::Instant>>,
    crash_handled: AtomicBool,
    pub bandwidth_lock: Mutex<()>,
    pub install_teardown_lock: Mutex<()>,

    pub user_permissions: permissions::UserPermissionsMap,
    pub filesystem: filesystem::Filesystem,
    pub sqlite_query_semaphore: tokio::sync::Semaphore,
}

impl Drop for InnerServer {
    fn drop(&mut self) {
        tracing::info!(
            server = %self.uuid,
            "dropping server instance"
        );

        if let Some(startup_task) = self.process_startup_task.get_mut().take() {
            startup_task.abort();
        }
        if let Some(status_task) = self.status_task.get_mut().take() {
            status_task.abort();
        }
    }
}

#[repr(transparent)]
pub struct Server(Arc<InnerServer>);

impl InnerServer {
    pub fn log_daemon(&self, message: compact_str::CompactString) {
        self.websocket
            .send(
                websocket::WebsocketMessage::builder(
                    websocket::WebsocketEvent::ServerDaemonMessage,
                )
                .arg(message)
                .build(),
            )
            .ok();
    }

    pub fn log_daemon_install(&self, message: compact_str::CompactString) {
        self.websocket
            .send(
                websocket::WebsocketMessage::builder(
                    websocket::WebsocketEvent::ServerInstallOutput,
                )
                .arg(message)
                .build(),
            )
            .ok();
    }

    pub fn log_daemon_with_prelude(&self, message: &str) {
        let prelude = self.app_state.config.daemon_prelude();

        self.websocket
            .send(
                websocket::WebsocketMessage::builder(
                    websocket::WebsocketEvent::ServerConsoleOutput,
                )
                .arg(compact_str::format_compact!(
                    "{} {}",
                    prelude,
                    nu_ansi_term::Style::new().bold().paint(message)
                ))
                .build(),
            )
            .ok();
    }

    pub fn log_daemon_error(&self, message: &str) {
        self.log_daemon(
            nu_ansi_term::Style::new()
                .bold()
                .on(nu_ansi_term::Color::Red)
                .paint(message)
                .to_compact_string(),
        );
    }

    pub fn log_daemon_admin_error(&self, message: &str, details: &str) {
        self.log_daemon_error(message);

        let mut permissions = permissions::Permissions::default();
        permissions.insert(permissions::Permission::AdminWebsocketErrors);

        self.targeted_websocket
            .send(websocket::TargetedWebsocketMessage::new(
                std::collections::HashSet::new(),
                permissions,
                self.get_daemon_error(details),
            ))
            .ok();
    }

    fn report_power_error(
        &self,
        action: crate::models::ServerPowerAction,
        err: anyhow::Error,
    ) -> anyhow::Error {
        let line = match err.downcast_ref::<&'static str>() {
            Some(message) => {
                self.log_daemon_error(message);
                std::borrow::Cow::Borrowed(*message)
            }
            None => {
                let line = format!(
                    "Failed to {} the server. Please contact an Administrator.",
                    action.to_str()
                );
                self.log_daemon_admin_error(
                    &line,
                    &format!("Failed to {} the server: {err:#}", action.to_str()),
                );
                std::borrow::Cow::Owned(line)
            }
        };

        anyhow::Error::new(ConsoleReported { line, err })
    }

    pub fn get_daemon_error(&self, message: &str) -> websocket::WebsocketMessage {
        websocket::WebsocketMessage::builder(websocket::WebsocketEvent::ServerDaemonMessage)
            .arg(
                nu_ansi_term::Style::new()
                    .bold()
                    .on(nu_ansi_term::Color::Red)
                    .paint(message)
                    .to_compact_string(),
            )
            .build()
    }
}

impl Server {
    pub fn new(
        configuration: configuration::ServerConfiguration,
        process_configuration: configuration::process::ProcessConfiguration,
        app_state: crate::routes::State,
    ) -> Self {
        tracing::info!(
            server = %configuration.uuid,
            "creating server instance"
        );

        let (websocket_tx, websocket_rx) = tokio::sync::broadcast::channel(128);
        let (targeted_websocket_tx, targeted_websocket_rx) = tokio::sync::broadcast::channel(128);
        let (resource_usage, _) = tokio::sync::watch::channel(resources::ResourceUsage::default());

        let filesystem = filesystem::Filesystem::new(
            configuration.uuid,
            app_state.clone(),
            configuration.build.disk_space * 1024 * 1024,
            websocket_tx.clone(),
            resource_usage.clone(),
            Arc::clone(&app_state.config),
            &configuration.egg.file_denylist,
        );
        filesystem.trash.update(configuration.trash);
        filesystem.update_mounts(&configuration.mounts);

        let activity = activity::ActivityManager::new(configuration.uuid, &app_state.config);
        let collab = collab::manager::CollabManager::new(
            configuration.uuid,
            targeted_websocket_tx.clone(),
            &app_state.config,
        );
        let diff = diff::manager::DiffManager::new(configuration.uuid, &app_state.config);
        let schedules = Arc::new(schedule::manager::ScheduleManager::new(Arc::clone(
            &app_state.config,
        )));

        let suspended = configuration.suspended;
        let server = Self(Arc::new(InnerServer {
            uuid: configuration.uuid,
            app_state,

            configuration: RwLock::new(configuration),
            process_configuration: RwLock::new(process_configuration),

            websocket: websocket_tx.clone(),
            _websocket_receiver: websocket_rx,
            status_task: RwLock::new(None),
            targeted_websocket: targeted_websocket_tx,
            _targeted_websocket_receiver: targeted_websocket_rx,

            resource_usage,
            process_handle: RwLock::new(None),
            process_startup_task: RwLock::new(None),
            schedules: Arc::clone(&schedules),
            collab,
            diff,
            activity,

            state: state::ServerStateLock::new(websocket_tx, schedules),
            outgoing_transfer: RwLock::new(None),
            incoming_transfer: RwLock::new(None),
            installer: RwLock::new(None),

            suspended: AtomicBool::new(suspended),
            installing: AtomicBool::new(false),
            restoring: AtomicBool::new(false),
            transferring: AtomicBool::new(false),
            destroying: AtomicBool::new(false),
            last_locked: tokio::sync::watch::Sender::new(0),

            restarting: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            last_crash: Mutex::new(None),
            crash_handled: AtomicBool::new(false),
            bandwidth_lock: Mutex::new(()),
            install_teardown_lock: Mutex::new(()),

            user_permissions: permissions::UserPermissionsMap::default(),
            filesystem,
            sqlite_query_semaphore: tokio::sync::Semaphore::new(
                filesystem::sqlite::QUERY_MAX_CONCURRENT,
            ),
        }));

        server.spawn_stats_forwarder();
        server.spawn_trash_purge_task();

        server
    }

    fn spawn_stats_forwarder(&self) {
        let weak = Arc::downgrade(&self.0);
        let mut usage_rx = self.resource_usage.subscribe();

        tokio::spawn(async move {
            let period = std::time::Duration::from_secs(1);
            let mut throttle = tokio::time::interval_at(
                tokio::time::Instant::from_std(
                    crate::utils::next_aligned_instant(period) + period / 2,
                ),
                period,
            );
            throttle.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            while usage_rx.changed().await.is_ok() {
                let mut deadline = throttle.tick().await;
                if deadline.elapsed() >= period {
                    deadline = throttle.tick().await;
                }

                let Some(server) = weak.upgrade() else {
                    break;
                };

                let mut usage = usage_rx
                    .borrow_and_update()
                    .with_uptime_at(deadline.into_std());
                usage.state = server.state.get_state();

                server
                    .websocket
                    .send(
                        websocket::WebsocketMessage::builder(
                            websocket::WebsocketEvent::ServerStats,
                        )
                        .structured_arg(usage)
                        .build(),
                    )
                    .ok();
            }
        });
    }

    fn spawn_trash_purge_task(&self) {
        let weak = Arc::downgrade(&self.0);

        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(filesystem::trash::PURGE_INTERVAL).await;

                let Some(server) = weak.upgrade() else {
                    break;
                };
                let server = Self(server);

                server.filesystem.trash.run_maintenance(&server).await;
            }
        });

        self.filesystem.trash.set_purge_task(task.abort_handle());
    }

    #[cfg(test)]
    pub fn mock(uuid: uuid::Uuid, app_state: crate::routes::State) -> Self {
        Self::new(
            configuration::ServerConfiguration::mock(uuid),
            configuration::process::ProcessConfiguration::mock(),
            app_state,
        )
    }

    #[cfg(test)]
    pub async fn mock_in_tempdir() -> (tempfile::TempDir, Self) {
        let temp = tempfile::tempdir().expect("failed to create temp dir");
        let state = crate::routes::AppState::mock();
        {
            let config = state.config.mutate_in_place_for_testing();
            config.system.data_directory =
                crate::config::SystemPath::new(temp.path().to_string_lossy().into_owned());
            config.system.disk_check_use_inotify = false;
            #[cfg(unix)]
            {
                config.system.user.uid = rustix::process::geteuid().as_raw();
                config.system.user.gid = rustix::process::getegid().as_raw();
            }
        }

        let server = Self::mock(uuid::Uuid::new_v4(), state);
        server.filesystem.disk_checker.abort();

        std::fs::create_dir_all(&server.filesystem.base_path)
            .expect("failed to create server root");
        server.filesystem.attach().await;
        assert!(
            !server.filesystem.is_uninitialized(),
            "failed to open server root"
        );

        (temp, server)
    }

    #[cfg(all(test, unix))]
    pub fn mock_state(&self) -> crate::routes::State {
        Arc::clone(&self.app_state)
    }

    #[cfg(test)]
    pub fn with_mock<F: FnOnce(Self) -> Fut, Fut: Future<Output = ()>>(f: F) {
        tokio_test::block_on(async {
            let (_temp, server) = Self::mock_in_tempdir().await;

            f(server).await;
        });
    }

    pub async fn initialize_schedules(&self) {
        self.schedules.update_schedules(self.clone()).await;
    }

    async fn setup_startup_task(&self, process_handle: &dyn executor::ProcessHandle) {
        let server = self.clone();
        let startup_configuration = self.process_configuration.read().await.startup.clone();

        let mut stdout_lines = match process_handle.subscribe_stdout_lines().await {
            Ok(stdout_lines) => stdout_lines,
            Err(err) => {
                tracing::error!(
                    server = %server.uuid,
                    "failed to subscribe to process stdout for startup task: {}",
                    err
                );
                return;
            }
        };

        let old_task = self
            .process_startup_task
            .write()
            .await
            .replace(tokio::spawn(async move {
                let check_startup = async |line: &str| {
                    if server.state.get_state() != state::ServerState::Starting {
                        return true;
                    }

                    if let Some(done_vec) = &startup_configuration.done {
                        if startup_configuration.strip_ansi {
                            let mut result_line =
                                compact_str::CompactString::with_capacity(line.len());
                            let mut chars = line.chars().peekable();

                            while let Some(c) = chars.next() {
                                if c == '\u{1b}' {
                                    while let Some(&next) = chars.peek() {
                                        chars.next();

                                        if next.is_ascii_alphabetic() {
                                            break;
                                        }
                                    }
                                } else {
                                    result_line.push(c);
                                }
                            }

                            for done in done_vec {
                                if result_line.contains(&**done) {
                                    server.state.set_state(state::ServerState::Running).await;
                                    return true;
                                }
                            }
                        } else {
                            for done in done_vec {
                                if line.contains(&**done) {
                                    server.state.set_state(state::ServerState::Running).await;
                                    return true;
                                }
                            }
                        }
                    } else {
                        server.state.set_state(state::ServerState::Running).await;
                        return true;
                    }

                    false
                };

                loop {
                    match stdout_lines.recv().await {
                        Ok(line) => {
                            if check_startup(&line).await {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            tracing::debug!(
                                server = %server.uuid,
                                "stdout lines channel closed, ending startup task"
                            );
                            break;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                            tracing::warn!(
                                server = %server.uuid,
                                "lagged {} lines behind in stdout lines channel",
                                count
                            );
                        }
                    }
                }
            }));

        if let Some(old_task) = old_task {
            old_task.abort();
        }
    }

    fn setup_status_task(
        &self,
        mut status_rx: tokio::sync::mpsc::Receiver<executor::ProcessStatus>,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        tracing::debug!(
            server = %self.uuid,
            "setting up status task"
        );
        let server = self.clone();

        Box::pin(async move {
            let old_sender = server.clone().status_task.write().await.replace(tokio::spawn(async move {
                let mut full_since: Option<std::time::Instant> = None;

                loop {
                    let process_status = match status_rx.recv().await {
                        Some(process_status) => process_status,
                        None => break,
                    };

                    if !server.filesystem.write_tracking_active() {
                        server.filesystem.disk_checker_state_dirty.store(true, Ordering::Relaxed);
                    }

                    if server.state.get_state() != state::ServerState::Offline
                        && !server.stopping.load(Ordering::SeqCst)
                        && !server.filesystem.trash.ensure_not_full(&server).await
                    {
                        if full_since.is_none_or(|since| {
                            since.elapsed() < std::time::Duration::from_secs(5)
                        }) {
                            full_since.get_or_insert_with(std::time::Instant::now);
                        } else {
                            full_since = None;

                            server.log_daemon_with_prelude("Server is exceeding the assigned disk space limit, stopping process now.");

                            let server_clone = server.clone();
                            tokio::spawn(async move {
                                if let Err(err) = server_clone
                                    .stop_with_kill_timeout(
                                        None,
                                        std::time::Duration::from_secs(30),
                                        false,
                                    )
                                    .await
                                {
                                    tracing::error!(
                                        server = %server_clone.uuid,
                                        "failed to stop server: {:#?}",
                                        err
                                    );
                                }
                            });
                        }
                    } else {
                        full_since = None;
                    }

                    match process_status {
                        executor::ProcessStatus::Running
                            if !matches!(
                                server.state.get_state(),
                                state::ServerState::Running
                                    | state::ServerState::Starting
                                    | state::ServerState::Stopping,
                            ) => {
                                server.state.set_state(state::ServerState::Running).await;
                            }
                        executor::ProcessStatus::Stopped { exit_code, oom_killed } => {
                            server.state.set_state(state::ServerState::Offline).await;

                            let crash_detection = server
                                .configuration
                                .read()
                                .await
                                .egg
                                .crash_detection(&server.app_state.config);

                            tracing::info!(
                                server = %server.uuid,
                                restarting = %server.restarting.load(Ordering::SeqCst),
                                stopping = %server.stopping.load(Ordering::SeqCst),
                                crash_handled = %server.crash_handled.load(Ordering::SeqCst),
                                exit_code = %exit_code,
                                oom_killed = %oom_killed,
                                "container stopped, handling crash"
                            );

                            if server.destroying.load(Ordering::SeqCst) {
                                break;
                            }

                            if server.restarting.load(Ordering::SeqCst) {
                                server
                                    .crash_handled
                                    .store(true, Ordering::SeqCst);
                                server
                                    .restarting
                                    .store(false, Ordering::SeqCst);
                                server
                                    .stopping
                                    .store(false, Ordering::SeqCst);

                                let server = server.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = server.start(Some(std::time::Duration::from_secs(5)), false).await {
                                        tracing::error!(
                                            server = %server.uuid,
                                            "failed to start server after stopping to restart: {}",
                                            err
                                        );
                                    }
                                });
                            } else if server.stopping.load(Ordering::SeqCst) {
                                server
                                    .crash_handled
                                    .store(true, Ordering::SeqCst);
                                server
                                    .stopping
                                    .store(false, Ordering::SeqCst);
                                if server.app_state.config.load().docker.delete_container_on_stop {
                                    tokio::spawn({
                                        let server = server.clone();
                                        async move {
                                            if let Err(err) = server.filesystem.get_disk_limiter().shutdown().await {
                                                tracing::error!(
                                                    server = %server.uuid,
                                                    "failed to shutdown disk limiter on server stop: {}",
                                                    err
                                                );
                                            }
                                        }
                                    });

                                    server.destroy_container().await;
                                }
                            } else if crash_detection.enabled
                                && !server
                                    .crash_handled
                                    .load(Ordering::SeqCst)
                            {
                                server
                                    .crash_handled
                                    .store(true, Ordering::SeqCst);

                                if crash_detection.is_clean_exit(exit_code, oom_killed)
                                    && !crash_detection.detect_clean_exit_as_crash
                                {
                                    tracing::debug!(
                                        server = %server.uuid,
                                        "container exited cleanly, not restarting due to crash detection settings"
                                    );
                                    if server.app_state.config.load().docker.delete_container_on_stop {
                                        tokio::spawn({
                                            let server = server.clone();
                                            async move {
                                                if let Err(err) = server.filesystem.get_disk_limiter().shutdown().await {
                                                    tracing::error!(
                                                        server = %server.uuid,
                                                        "failed to shutdown disk limiter on server stop: {}",
                                                        err
                                                    );
                                                }
                                            }
                                        });

                                        server.destroy_container().await;
                                    }

                                    return;
                                }

                                let crash = server
                                    .app_state
                                    .crash_history
                                    .capture(&server, exit_code, oom_killed)
                                    .await;

                                server.activity.log_activity(activity::Activity {
                                    event: activity::ActivityEvent::CrashDetected,
                                    user: None,
                                    ip: None,
                                    metadata: Some(json!({
                                        "exit_code": exit_code,
                                        "oom_killed": oom_killed,
                                        "crash": crash,
                                    })),
                                    schedule: None,
                                    timestamp: jiff::Timestamp::now(),
                                });

                                server.schedules.execute_crash_trigger().await;

                                server.log_daemon_with_prelude("---------- Detected server process in a crashed state! ----------");
                                server
                                    .log_daemon_with_prelude(&format!(
                                        "Exit code: {}",
                                        exit_code
                                    ));
                                server
                                    .log_daemon_with_prelude(&format!(
                                        "Out of memory: {}",
                                        oom_killed
                                    ));

                                if oom_killed {
                                    tracing::info!(
                                        server = %server.uuid,
                                        "container has been oom killed"
                                    );
                                }

                                let mut last_crash_lock = server.last_crash.lock().await;
                                if let Some(last_crash) = *last_crash_lock {
                                    if last_crash.elapsed().as_secs()
                                        < crash_detection.timeout
                                    {
                                        tracing::debug!(
                                            server = %server.uuid,
                                            "last crash was less than {} seconds ago, aborting automatic restart",
                                            crash_detection.timeout
                                        );

                                        server.log_daemon_with_prelude(
                                            &format!(
                                                "Aborting automatic restart, last crash occurred less than {} seconds ago.",
                                                crash_detection.timeout
                                            ),
                                        );
                                        if server.app_state.config.load().docker.delete_container_on_stop {
                                            tokio::spawn({
                                                let server = server.clone();
                                                async move {
                                                    if let Err(err) = server.filesystem.get_disk_limiter().shutdown().await {
                                                        tracing::error!(
                                                            server = %server.uuid,
                                                            "failed to shutdown disk limiter on server stop: {}",
                                                            err
                                                        );
                                                    }
                                                }
                                            });

                                            server.destroy_container().await;
                                        }

                                        return;
                                    } else {
                                        tracing::debug!(
                                            server = %server.uuid,
                                            "last crash was more than {} seconds ago, restarting server",
                                            crash_detection.timeout
                                        );

                                        last_crash_lock.replace(std::time::Instant::now());
                                    }
                                } else {
                                    tracing::debug!(
                                        server = %server.uuid,
                                        "no previous crash recorded, restarting server"
                                    );

                                    last_crash_lock.replace(std::time::Instant::now());
                                }

                                drop(last_crash_lock);

                                tracing::info!(
                                    server = %server.uuid,
                                    "restarting server due to crash"
                                );

                                let server = server.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = server.start(Some(std::time::Duration::from_secs(5)), false).await {
                                        tracing::error!(
                                            server = %server.uuid,
                                            "failed to start server after crash: {}",
                                            err
                                        );
                                    }
                                });
                            }

                            break;
                        }
                        _ => {}
                    }
                }
            }));

            if let Some(old_sender) = old_sender {
                old_sender.abort();
            }
        })
    }

    pub async fn send_stdin(&self, data: Vec<u8>) -> Result<(), anyhow::Error> {
        match self.process_handle.read().await.as_ref() {
            Some(container) => container.send_stdin(data).await,
            None => Err(anyhow::anyhow!("server has no active process")),
        }
    }

    pub async fn get_stdout_lines_ratelimited(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<Arc<compact_str::CompactString>>> {
        if let Some(container) = self.process_handle.read().await.as_ref() {
            match container.subscribe_stdout_lines_ratelimited().await {
                Ok(rx) => return Some(rx),
                Err(err) => {
                    tracing::error!(
                        server = %self.uuid,
                        "failed to subscribe to container stdout: {}",
                        err
                    );
                }
            }
        }

        None
    }

    pub async fn get_stdout_lines(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<Arc<compact_str::CompactString>>> {
        if let Some(container) = self.process_handle.read().await.as_ref() {
            match container.subscribe_stdout_lines().await {
                Ok(rx) => return Some(rx),
                Err(err) => {
                    tracing::error!(
                        server = %self.uuid,
                        "failed to subscribe to container stdout: {}",
                        err
                    );
                }
            }
        }

        None
    }

    pub fn subscribe_resource_usage(
        &self,
    ) -> tokio::sync::watch::Receiver<resources::ResourceUsage> {
        self.resource_usage.subscribe()
    }

    pub fn resource_usage(&self) -> resources::ResourceUsage {
        let mut usage = self
            .resource_usage
            .borrow()
            .with_uptime_at(std::time::Instant::now());
        usage.state = self.state.get_state();

        usage
    }

    pub async fn update_configuration(
        &self,
        configuration: configuration::ServerConfiguration,
        process_configuration: configuration::process::ProcessConfiguration,
        skip_pending_restart_check: bool,
    ) {
        self.filesystem
            .update_ignored(&configuration.egg.file_denylist)
            .await;
        self.filesystem.trash.update(configuration.trash);
        self.filesystem.update_mounts(&configuration.mounts);
        self.set_suspended(configuration.suspended).await;
        {
            let mut configuration_lock = self.configuration.write().await;
            let old_configuration = std::mem::replace(&mut *configuration_lock, configuration);

            if !skip_pending_restart_check
                && !self.state.get_pending_restart()
                && (old_configuration.invocation != configuration_lock.invocation
                    || old_configuration.entrypoint != configuration_lock.entrypoint
                    || old_configuration.environment != configuration_lock.environment
                    || old_configuration.allocations != configuration_lock.allocations
                    || old_configuration.mounts != configuration_lock.mounts
                    || old_configuration.devices != configuration_lock.devices
                    || old_configuration.container != configuration_lock.container
                    || old_configuration.build.has_pending_restart(
                        &configuration_lock.build,
                        self.app_state.config.load().docker.container_runtime,
                    ))
            {
                self.state.set_pending_restart(true);
            }
        }
        *self.process_configuration.write().await = process_configuration;
        self.schedules.update_schedules(self.clone()).await;

        if let Err(err) = self.sync_container().await {
            tracing::error!(
                server = %self.uuid,
                "failed to sync container: {}",
                err
            );
        }
    }

    pub async fn sync_configuration(&self, skip_pending_restart_check: bool) {
        match self.app_state.config.client.server(self.uuid).await {
            Ok(configuration) => {
                self.update_configuration(
                    configuration.settings,
                    configuration.process_configuration,
                    skip_pending_restart_check,
                )
                .await;
            }
            Err(err) => {
                tracing::error!(
                    server = %self.uuid,
                    "failed to sync server configuration: {}",
                    err
                );
            }
        }
    }

    pub async fn reset_state(&self) {
        self.state.set_state(state::ServerState::Offline).await;
    }

    #[inline]
    pub fn locked_state(&self) -> Option<&'static str> {
        if self.suspended.load(Ordering::Relaxed) {
            tracing::debug!(
                server = %self.uuid,
                "server locked at state check: suspended"
            );
            return Some("suspended");
        }
        if self.installing.load(Ordering::Relaxed) {
            tracing::debug!(
                server = %self.uuid,
                "server locked at state check: installing"
            );
            return Some("installing");
        }
        if self.restoring.load(Ordering::Relaxed) {
            tracing::debug!(
                server = %self.uuid,
                "server locked at state check: restoring"
            );
            return Some("restoring");
        }
        if self.transferring.load(Ordering::Relaxed) {
            tracing::debug!(
                server = %self.uuid,
                "server locked at state check: transferring"
            );
            return Some("transferring");
        }

        None
    }

    #[inline]
    pub fn is_system_locked_state(&self) -> bool {
        if !self.app_state.config.load().debug {
            return self.installing.load(Ordering::Relaxed)
                || self.restoring.load(Ordering::Relaxed)
                || self.transferring.load(Ordering::Relaxed);
        }

        if self.installing.load(Ordering::Relaxed) {
            tracing::debug!(
                server = %self.uuid,
                "server locked at system state check: installing"
            );
            return true;
        }
        if self.restoring.load(Ordering::Relaxed) {
            tracing::debug!(
                server = %self.uuid,
                "server locked at system state check: restoring"
            );
            return true;
        }
        if self.transferring.load(Ordering::Relaxed) {
            tracing::debug!(
                server = %self.uuid,
                "server locked at system state check: transferring"
            );
            return true;
        }

        false
    }

    /// Returns whether the flag was already set. Entering any lock aborts the filesystem
    /// operations and uploads in flight at that moment; ones started afterwards are left alone,
    /// since only the panel can start them while the server is locked.
    async fn set_lock_flag(&self, flag: &AtomicBool, locked: bool) -> bool {
        let was_locked = flag.swap(locked, Ordering::SeqCst);

        if locked && !was_locked {
            self.last_locked
                .send_replace(jiff::Timestamp::now().as_second());
            self.filesystem.operations.abort_all().await;
        }

        was_locked
    }

    #[inline]
    pub async fn set_suspended(&self, suspended: bool) -> bool {
        self.set_lock_flag(&self.suspended, suspended).await
    }

    #[inline]
    pub async fn set_installing(&self, installing: bool) -> bool {
        self.set_lock_flag(&self.installing, installing).await
    }

    #[inline]
    pub async fn set_restoring(&self, restoring: bool) -> bool {
        self.set_lock_flag(&self.restoring, restoring).await
    }

    #[inline]
    pub async fn set_transferring(&self, transferring: bool) -> bool {
        self.set_lock_flag(&self.transferring, transferring).await
    }

    #[inline]
    pub fn is_transferring(&self) -> bool {
        self.transferring.load(Ordering::SeqCst)
    }

    /// Unix timestamp of the last time the server entered a locked state, `0` if it never did.
    #[inline]
    pub fn last_locked_at(&self) -> i64 {
        *self.last_locked.borrow()
    }

    /// Resolves once the server next enters a locked state; earlier ones do not count.
    pub fn locked_signal(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut receiver = self.last_locked.subscribe();

        async move {
            receiver.changed().await.ok();
        }
    }

    pub async fn setup_container(&self) -> Result<(), anyhow::Error> {
        self.crash_handled.store(false, Ordering::SeqCst);

        if self.process_handle.read().await.is_some() {
            return Ok(());
        }

        tracing::info!(
            server = %self.uuid,
            "setting up container"
        );

        let (process_handle, status_rx) = self
            .app_state
            .executor
            .setup_server_process(&self.clone())
            .await?;

        self.setup_status_task(status_rx).await;
        self.setup_startup_task(&*process_handle).await;
        *self.process_handle.write().await = Some(process_handle);

        #[cfg(unix)]
        if let Some(tundra) = self.app_state.tundra.as_ref()
            && tundra.hub.connected()
        {
            tundra.rebroadcast();
        }

        Ok(())
    }

    pub async fn attach_container(&self) -> Result<(), anyhow::Error> {
        if self.process_handle.read().await.is_some() {
            return Ok(());
        }

        tracing::info!(
            server = %self.uuid,
            "attaching to container"
        );

        match self
            .app_state
            .executor
            .attach_server_process(&self.clone())
            .await
        {
            Ok((process_handle, status_rx)) => {
                self.crash_handled.store(true, Ordering::SeqCst);
                self.setup_status_task(status_rx).await;
                self.setup_startup_task(&*process_handle).await;
                *self.process_handle.write().await = Some(process_handle);

                tokio::spawn({
                    let server = self.clone();
                    async move {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        if server.state.get_state() != state::ServerState::Offline {
                            server.crash_handled.store(false, Ordering::SeqCst);
                        }
                    }
                });
            }
            Err(err) => {
                tracing::debug!(server = %self.uuid, "no running container to attach to: {}", err);
            }
        }

        Ok(())
    }

    pub async fn sync_container(&self) -> Result<(), anyhow::Error> {
        self.filesystem
            .update_disk_limit(self.configuration.read().await.build.disk_space * 1024 * 1024)
            .await;

        if let Some(process_handle) = self.process_handle.read().await.as_ref() {
            process_handle.sync_configuration().await?;
        }

        Ok(())
    }

    pub async fn logs(&self, lines: Option<usize>) -> Box<dyn tokio::io::AsyncRead + Unpin + Send> {
        if let Some(process_handle) = self.process_handle.read().await.as_ref() {
            match process_handle.logs(lines).await {
                Ok(reader) => Box::new(reader),
                Err(_) => {
                    Box::new(tokio::io::empty()) as Box<dyn tokio::io::AsyncRead + Unpin + Send>
                }
            }
        } else {
            Box::new(tokio::io::empty()) as Box<dyn tokio::io::AsyncRead + Unpin + Send>
        }
    }

    pub async fn logs_lines(
        &self,
        lines: Option<usize>,
    ) -> Box<
        dyn futures::Stream<Item = Result<compact_str::CompactString, anyhow::Error>>
            + Unpin
            + Send,
    > {
        let process_handle = match &*self.process_handle.read().await {
            Some(c) => Arc::clone(c),
            None => {
                return Box::new(futures::stream::empty())
                    as Box<
                        dyn futures::Stream<
                                Item = Result<compact_str::CompactString, anyhow::Error>,
                            > + Unpin
                            + Send,
                    >;
            }
        };

        let reader = match process_handle.logs(lines).await {
            Ok(reader) => reader,
            Err(_) => {
                return Box::new(futures::stream::empty())
                    as Box<
                        dyn futures::Stream<
                                Item = Result<compact_str::CompactString, anyhow::Error>,
                            > + Unpin
                            + Send,
                    >;
            }
        };

        struct LogsState {
            reader: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
            line_buffer: crate::io::line_buffer::LineBuffer,
            read_buffer: Vec<u8>,
            eof: bool,
        }

        let stream = futures::stream::try_unfold(
            LogsState {
                reader,
                line_buffer: crate::io::line_buffer::LineBuffer::new(),
                read_buffer: crate::io::mem_buffer(crate::BUFFER_SIZE),
                eof: false,
            },
            |mut state| async move {
                loop {
                    if let Some(line) = state
                        .line_buffer
                        .next_line()
                        .map(compact_str::CompactString::from_utf8_lossy)
                    {
                        state.line_buffer.compact();

                        return Ok(Some((line, state)));
                    }

                    if state.eof {
                        return Ok(None);
                    }

                    match state.reader.read(&mut state.read_buffer).await {
                        Ok(0) => {
                            state.eof = true;

                            let line = state
                                .line_buffer
                                .flush()
                                .map(compact_str::CompactString::from_utf8_lossy);

                            return Ok(line.map(|line| (line, state)));
                        }
                        Ok(bytes_read) => {
                            let chunk = state.read_buffer.get_slice(..bytes_read)?;
                            state.line_buffer.extend(chunk);
                        }
                        Err(err) => return Err(anyhow::Error::from(err)),
                    }
                }
            },
        );

        let pinned: Pin<
            Box<
                dyn futures::Stream<Item = Result<compact_str::CompactString, anyhow::Error>>
                    + Send,
            >,
        > = Box::pin(stream);
        Box::new(pinned)
    }

    pub async fn start(
        &self,
        aquire_timeout: Option<std::time::Duration>,
        skip_schedules: bool,
    ) -> Result<(), anyhow::Error> {
        if let Some(state) = self.locked_state() {
            return Err(anyhow::anyhow!(match state {
                "suspended" => "Server is in a locked state (suspended), cannot start the server.",
                "installing" =>
                    "Server is in a locked state (installing), cannot start the server.",
                "restoring" => "Server is in a locked state (restoring), cannot start the server.",
                "transferring" =>
                    "Server is in a locked state (transferring), cannot start the server.",
                _ => "Server is in a locked state, cannot start the server.",
            }));
        }

        if self.state.get_state() != state::ServerState::Offline {
            return Err(anyhow::anyhow!("Server is already running."));
        }

        tracing::info!(
            server = %self.uuid,
            "starting server"
        );

        let server = self.clone();
        tokio::spawn(async move {
            match server
                .state
                .execute_action(
                    state::ServerState::Starting,
                    async || {
                        server.filesystem.setup().await;
                        server.filesystem.get_disk_limiter().startup().await?;

                        let (_, configuration) = tokio::join!(
                            server.destroy_container(),
                            server.app_state.config.client.server(server.uuid),
                        );

                        match configuration {
                            Ok(configuration) => {
                                server
                                    .update_configuration(
                                        configuration.settings,
                                        configuration.process_configuration,
                                        true,
                                    )
                                    .await;
                            }
                            Err(err) => {
                                tracing::error!(
                                    server = %server.uuid,
                                    "failed to sync server configuration: {}",
                                    err
                                );
                            }
                        }

                        if let Some(state) = server.locked_state() {
                            return Err(anyhow::anyhow!(
                                "Server is in a locked state ({state}), cannot start the server."
                            ));
                        }

                        if !server.filesystem.disk_checker_state_dirty.load(std::sync::atomic::Ordering::Relaxed) {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let last_check = server.filesystem.last_disk_check.load(std::sync::atomic::Ordering::Relaxed);
                            if now.saturating_sub(last_check) > server.app_state.config.load().system.disk_check_interval {
                                tracing::info!(
                                    server = %server.uuid,
                                    "disk usage check is stale (last check was {} seconds ago), doing foreground check before starting server",
                                    now.saturating_sub(last_check)
                                );

                                server.log_daemon_with_prelude(
                                    "Recalculating disk usage before startup, this may take a moment...",
                                );
                                server.filesystem.rerun_disk_checker();
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_secs(
                                        server.app_state.config.load().system.disk_check_interval.min(30),
                                    ),
                                    server.filesystem.disk_check_completed.notified(),
                                )
                                .await;
                            }
                        }

                        if !server.filesystem.trash.ensure_not_full(&server).await {
                            return Err(anyhow::anyhow!(
                                "Disk space is full, cannot start the server."
                            ));
                        }

                        server.log_daemon_with_prelude("Updating process configuration files...");
                        if let Err(err) = server.process_configuration
                            .read()
                            .await
                            .update_files(&server)
                            .await {
                            tracing::error!(
                                server = %server.uuid,
                                "failed to update process configuration files: {}",
                                err
                            );
                        }

                        if server.app_state.config.load().system.check_permissions_on_boot {
                            let walk_needed = !server.filesystem.write_tracking_active()
                                || server.filesystem.chown_state_dirty.swap(false, std::sync::atomic::Ordering::Relaxed);

                            if walk_needed {
                                tracing::debug!(
                                    server = %server.uuid,
                                    "checking permissions on boot"
                                );
                                server.log_daemon_with_prelude(
                                    "Ensuring file permissions are set correctly, this could take a few seconds...",
                                );

                                if let Err(err) = server.filesystem.async_chown_path_recursive(&server.filesystem.base_path).await {
                                    server.filesystem.chown_state_dirty.store(true, std::sync::atomic::Ordering::Relaxed);

                                    return Err(err);
                                }
                            } else {
                                tracing::debug!(
                                    server = %server.uuid,
                                    "skipping permission check on boot, no filesystem writes since the last one"
                                );
                            }
                        }

                        server.setup_container().await?;

                        let process_handle = match server.process_handle.read().await.as_ref() {
                            Some(c) => Arc::clone(c),
                            None => return Ok(()),
                        };

                        process_handle.start().await?;

                        Ok(())
                    },
                    aquire_timeout,
                )
                .await {
                    Ok(true) => {
                        if !skip_schedules {
                            server.schedules.execute_power_action_trigger(crate::models::ServerPowerAction::Start).await;
                        }

                        Ok(())
                    },
                    Ok(false) => {
                        Err(anyhow::anyhow!(
                            "Another power action is currently being processed for this server, please try again later."
                        ))
                    },
                    Err(err) => Err(server.report_power_error(crate::models::ServerPowerAction::Start, err)),
                }
        })
        .await?
    }

    pub async fn kill(&self, skip_schedules: bool) -> Result<(), anyhow::Error> {
        if self.state.get_state() == state::ServerState::Offline {
            return Ok(());
        }

        let process_handle = match &*self.process_handle.read().await {
            Some(c) => Arc::clone(c),
            None => return Ok(()),
        };

        tracing::info!(
            server = %self.uuid,
            "killing server"
        );

        let server = self.clone();
        tokio::spawn(async move {
            let was_stopping = server.stopping.swap(true, Ordering::SeqCst);
            if let Err(err) = process_handle.kill().await {
                server.stopping.store(was_stopping, Ordering::SeqCst);

                return Err(server.report_power_error(crate::models::ServerPowerAction::Kill, err));
            }

            if !skip_schedules {
                server
                    .schedules
                    .execute_power_action_trigger(crate::models::ServerPowerAction::Kill)
                    .await;
            }
            server.reset_state().await;

            Ok(())
        })
        .await?
    }

    pub async fn stop(
        &self,
        aquire_timeout: Option<std::time::Duration>,
        skip_schedules: bool,
    ) -> Result<(), anyhow::Error> {
        if self.state.get_state() == state::ServerState::Offline {
            return Err(anyhow::anyhow!("Server is already stopped."));
        }

        if self.state.get_state() == state::ServerState::Stopping {
            return Err(anyhow::anyhow!("Server is already stopping."));
        }

        tracing::info!(
            server = %self.uuid,
            "stopping server"
        );

        let server = self.clone();
        tokio::spawn(async move {
            match server
                .state
                .execute_action(
                    state::ServerState::Stopping,
                    async || {
                        server.stopping.store(true, Ordering::SeqCst);

                        if let Some(process_handle) = server.process_handle.read().await.as_ref()
                            && let Err(err) = process_handle.stop().await
                        {
                            tracing::warn!(
                                server = %server.uuid,
                                "stop command returned error (container may have already stopped): {}",
                                err
                            );
                        }

                        Ok(())
                    },
                    aquire_timeout,
                )
                .await {
                    Ok(true) => {
                        if !skip_schedules {
                            server.schedules.execute_power_action_trigger(crate::models::ServerPowerAction::Stop).await;
                        }

                        Ok(())
                    },
                    Ok(false) => {
                        server.stopping.store(false, Ordering::SeqCst);

                        Err(anyhow::anyhow!(
                            "Another power action is currently being processed for this server, please try again later."
                        ))
                    },
                    Err(err) => {
                        server.stopping.store(false, Ordering::SeqCst);

                        Err(err)
                    }
                }
        })
        .await?
    }

    pub async fn restart(
        &self,
        aquire_timeout: Option<std::time::Duration>,
    ) -> Result<(), anyhow::Error> {
        if self.restarting.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!("Server is already restarting."));
        }

        tracing::info!(
            server = %self.uuid,
            "restarting server"
        );

        let server = self.clone();
        tokio::spawn(async move {
            if server.state.get_state() != state::ServerState::Offline {
                server.restarting.store(true, Ordering::SeqCst);

                if server.state.get_state() != state::ServerState::Stopping
                    && let Err(err) = server.stop(aquire_timeout, true).await
                {
                    server.restarting.store(false, Ordering::SeqCst);

                    return Err(err);
                }
            } else {
                server.start(aquire_timeout, true).await?;
            }

            server
                .schedules
                .execute_power_action_trigger(crate::models::ServerPowerAction::Restart)
                .await;

            Ok(())
        })
        .await?
    }

    pub async fn restart_with_kill_timeout(
        &self,
        aquire_timeout: Option<std::time::Duration>,
        timeout: std::time::Duration,
    ) -> Result<(), anyhow::Error> {
        if self.restarting.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!("Server is already restarting."));
        }

        tracing::info!(
            server = %self.uuid,
            "restarting server with kill timeout {}s",
            timeout.as_secs()
        );

        let server = self.clone();
        tokio::spawn(async move {
            if server.state.get_state() != state::ServerState::Offline {
                server.restarting.store(true, Ordering::SeqCst);

                if server.state.get_state() != state::ServerState::Stopping
                    && let Err(err) = server.stop(aquire_timeout, true).await
                {
                    server.restarting.store(false, Ordering::SeqCst);

                    return Err(err);
                }

                if !server
                    .state
                    .wait_while_state(state::ServerState::Stopping, timeout)
                    .await
                {
                    tracing::info!(
                        server = %server.uuid,
                        "kill timeout reached during restart, killing server"
                    );
                    server.kill(true).await?;
                }
            } else {
                server.start(aquire_timeout, true).await?;
            }

            server
                .schedules
                .execute_power_action_trigger(crate::models::ServerPowerAction::Restart)
                .await;

            Ok(())
        })
        .await?
    }

    pub async fn stop_with_kill_timeout(
        &self,
        aquire_timeout: Option<std::time::Duration>,
        timeout: std::time::Duration,
        skip_schedules: bool,
    ) -> Result<(), anyhow::Error> {
        if self.state.get_state() == state::ServerState::Offline {
            return Ok(());
        }

        tracing::info!(
            server = %self.uuid,
            "stopping server with kill timeout {}s",
            timeout.as_secs()
        );

        self.log_daemon(format!("Killing server after {} seconds...", timeout.as_secs()).into());

        let server = self.clone();
        tokio::spawn(async move {
            if server.state.get_state() != state::ServerState::Stopping {
                server.stop(aquire_timeout, skip_schedules).await?;
            }

            if server
                .state
                .wait_for_state(state::ServerState::Offline, timeout)
                .await
            {
                return Ok(());
            }

            tracing::info!(
                server = %server.uuid,
                "kill timeout reached, killing server"
            );

            server.kill(skip_schedules).await
        })
        .await?
    }

    /// Runs a power action, honoring the server's auto kill configuration for
    /// stops and restarts.
    pub async fn power_action(
        &self,
        action: crate::models::ServerPowerAction,
        aquire_timeout: Option<std::time::Duration>,
    ) -> Result<(), anyhow::Error> {
        use crate::models::ServerPowerAction;

        let auto_kill = self.configuration.read().await.auto_kill;
        let kill_timeout = (auto_kill.enabled && auto_kill.seconds > 0)
            .then(|| std::time::Duration::from_secs(auto_kill.seconds));

        match (action, kill_timeout) {
            (ServerPowerAction::Start, _) => self.start(aquire_timeout, false).await,
            (ServerPowerAction::Stop, Some(timeout)) => {
                self.stop_with_kill_timeout(aquire_timeout, timeout, false)
                    .await
            }
            (ServerPowerAction::Stop, None) => self.stop(aquire_timeout, false).await,
            (ServerPowerAction::Restart, Some(timeout)) => {
                self.restart_with_kill_timeout(aquire_timeout, timeout)
                    .await
            }
            (ServerPowerAction::Restart, None) => self.restart(aquire_timeout).await,
            (ServerPowerAction::Kill, _) => self.kill(false).await,
        }
    }

    /// [`Self::power_action`] for user-initiated requests: rejects actions the
    /// current state makes redundant and logs internal errors before returning them.
    pub async fn checked_power_action(
        &self,
        action: crate::models::ServerPowerAction,
    ) -> Result<(), PowerActionError> {
        use crate::models::ServerPowerAction;

        let state = self.state.get_state();
        let redundant = match action {
            ServerPowerAction::Start => (state != state::ServerState::Offline)
                .then_some("Server is already running or starting."),
            ServerPowerAction::Restart => self
                .restarting
                .load(Ordering::SeqCst)
                .then_some("Server is already restarting."),
            ServerPowerAction::Stop => matches!(
                state,
                state::ServerState::Offline | state::ServerState::Stopping
            )
            .then_some("Server is already offline or stopping."),
            ServerPowerAction::Kill => {
                (state == state::ServerState::Offline).then_some("Server is already offline.")
            }
        };

        if let Some(message) = redundant {
            return Err(PowerActionError::User(message.into()));
        }

        self.power_action(action, None).await.map_err(|err| {
            if let Some(reported) = err.downcast_ref::<ConsoleReported>() {
                tracing::error!(
                    server = %self.uuid,
                    "failed to {} server: {:#?}",
                    action.to_str(),
                    reported
                );

                return PowerActionError::Reported(reported.line.clone());
            }

            match err.downcast::<&str>() {
                Ok(message) => PowerActionError::User(message.into()),
                Err(err) => {
                    tracing::error!(
                        server = %self.uuid,
                        "failed to {} server: {:#?}",
                        action.to_str(),
                        err
                    );

                    PowerActionError::Internal(err)
                }
            }
        })
    }

    pub async fn destroy_container(&self) {
        tracing::info!(
            server = %self.uuid,
            "destroying container"
        );

        if let Err(err) = self
            .app_state
            .executor
            .cleanup_server_process(&self.clone())
            .await
        {
            tracing::error!(server = %self.uuid, "failed to cleanup server process: {}", err);
        }

        self.process_handle.write().await.take();
        if let Some(handle) = self.status_task.write().await.take() {
            handle.abort();
        }
        if let Some(handle) = self.process_startup_task.write().await.take() {
            handle.abort();
        }
    }

    pub async fn destroy(&self) {
        tracing::info!(
            server = %self.uuid,
            "destroying server"
        );

        self.destroying.store(true, Ordering::SeqCst);
        self.set_suspended(true).await;
        if let Some(installer) = self.installer.read().await.as_ref() {
            installer.abort();
        }
        self.kill(true).await.ok();
        self.destroy_container().await;

        crate::server::installation::ServerInstaller::delete_install_logs(self).await;

        self.diff.close().await;
        self.app_state
            .resource_history
            .delete_server(self.uuid)
            .await;
        self.app_state.crash_history.delete_server(self.uuid).await;

        self.diff.destroy().await;
        let result = self.filesystem.destroy().await;
        self.filesystem.close();
        self.configuration
            .read()
            .await
            .remove_vmounts(&self.app_state.config)
            .await;

        match result {
            Ok(()) => tracing::info!(server = %self.uuid, "server destroyed"),
            Err(err) => tracing::error!(
                server = %self.uuid,
                path = %self.filesystem.base_path.display(),
                "failed to delete server base directory: {}",
                err
            ),
        }
    }

    pub async fn to_api_response(&self) -> serde_json::Value {
        json!({
            "state": self.state.get_state(),
            "is_suspended": self.suspended.load(Ordering::SeqCst),
            "utilization": self.resource_usage(),
            "configuration": *self.configuration.read().await,
        })
    }
}

impl Clone for Server {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl Deref for Server {
    type Target = Arc<InnerServer>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filesystem::operations::FilesystemOperation;

    fn copy() -> FilesystemOperation {
        FilesystemOperation::Copy {
            path: "a".into(),
            destination_path: "b".into(),
            start_time: jiff::Timestamp::now(),
            bytes_processed: Arc::default(),
            bytes_total: Arc::default(),
            files_processed: Arc::default(),
        }
    }

    async fn pending() -> Result<(), anyhow::Error> {
        std::future::pending::<()>().await;
        Ok(())
    }

    async fn resolves(signal: impl Future<Output = ()>) -> bool {
        tokio::time::timeout(std::time::Duration::from_millis(50), signal)
            .await
            .is_ok()
    }

    // Server lock setters
    #[test]
    fn setters_return_previous_value_and_report_state() {
        Server::with_mock(|server| async move {
            assert!(!server.set_suspended(true).await);
            assert!(server.set_suspended(true).await);
            assert_eq!(server.locked_state(), Some("suspended"));
            assert!(server.set_suspended(false).await);
            assert!(!server.set_suspended(false).await);
            assert_eq!(server.locked_state(), None);

            assert!(!server.set_installing(true).await);
            assert_eq!(server.locked_state(), Some("installing"));
            server.set_installing(false).await;

            assert!(!server.set_restoring(true).await);
            assert_eq!(server.locked_state(), Some("restoring"));
            server.set_restoring(false).await;

            assert!(!server.set_transferring(true).await);
            assert!(server.is_transferring());
            assert_eq!(server.locked_state(), Some("transferring"));
            assert!(server.set_transferring(false).await);
            assert!(!server.is_transferring());
        });
    }

    #[test]
    fn rising_edge_signals_stamps_and_aborts_operations() {
        Server::with_mock(|server| async move {
            assert_eq!(server.last_locked_at(), 0);
            let signal = server.locked_signal();
            let (_, handle) = server
                .filesystem
                .operations
                .add_operation(copy(), pending())
                .await
                .expect("operation should start");

            let before = jiff::Timestamp::now().as_second();
            server.set_installing(true).await;

            assert!(resolves(signal).await);
            assert!(matches!(handle.await, Ok(None)));
            assert!(server.filesystem.operations.operations().await.is_empty());
            assert!(server.last_locked_at() >= before);
            assert!(server.last_locked_at() <= jiff::Timestamp::now().as_second());
        });
    }

    #[test]
    fn only_new_rising_edges_signal_and_abort() {
        Server::with_mock(|server| async move {
            server.set_suspended(true).await;

            let signal = server.locked_signal();
            let (_, handle) = server
                .filesystem
                .operations
                .add_operation(copy(), pending())
                .await
                .expect("operation should start");

            server.set_suspended(true).await;
            server.set_restoring(false).await;
            tokio::task::yield_now().await;
            assert!(!handle.is_finished());
            assert_eq!(server.filesystem.operations.operations().await.len(), 1);

            let mut signal = Box::pin(signal);
            assert!(!resolves(signal.as_mut()).await);

            server.set_installing(true).await;
            assert!(resolves(signal).await);
            assert!(matches!(handle.await, Ok(None)));
        });
    }

    #[test]
    fn unlocking_does_not_signal_or_abort() {
        Server::with_mock(|server| async move {
            server.set_transferring(true).await;
            let signal = server.locked_signal();
            let (_, handle) = server
                .filesystem
                .operations
                .add_operation(copy(), pending())
                .await
                .expect("operation should start");

            server.set_transferring(false).await;
            assert!(!resolves(signal).await);
            assert!(!handle.is_finished());

            server.filesystem.operations.abort_all().await;
        });
    }

    // Server::checked_power_action
    #[test]
    fn redundant_or_locked_power_actions_are_user_errors() {
        use crate::models::ServerPowerAction;

        async fn user_error(server: &Server, action: ServerPowerAction) -> String {
            match server.checked_power_action(action).await {
                Err(PowerActionError::User(message)) => message.into_owned(),
                Err(PowerActionError::Internal(err)) => panic!("{action:?}: internal error {err}"),
                Err(PowerActionError::Reported(message)) => {
                    panic!("{action:?}: reported error {message}")
                }
                Ok(()) => panic!("{action:?}: unexpectedly executed"),
            }
        }

        Server::with_mock(|server| async move {
            assert_eq!(server.state.get_state(), state::ServerState::Offline);
            user_error(&server, ServerPowerAction::Stop).await;
            user_error(&server, ServerPowerAction::Kill).await;

            server.set_suspended(true).await;
            assert!(
                user_error(&server, ServerPowerAction::Start)
                    .await
                    .contains("suspended")
            );
            server.set_suspended(false).await;

            server.restarting.store(true, Ordering::SeqCst);
            user_error(&server, ServerPowerAction::Restart).await;
            server.restarting.store(false, Ordering::SeqCst);

            server.state.set_state(state::ServerState::Running).await;
            user_error(&server, ServerPowerAction::Start).await;
            assert_eq!(server.state.get_state(), state::ServerState::Running);
        });
    }
}
