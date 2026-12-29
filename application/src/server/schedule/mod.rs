use crate::server::websocket::{WebsocketEvent, WebsocketMessage};
use compact_str::ToCompactString;
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashMap, sync::Arc};
use tokio::sync::{Mutex, RwLock};
use utoipa::ToSchema;

pub mod actions;
pub mod conditions;
pub mod http;
pub mod manager;

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleResourceMetric {
    Cpu,
    Memory,
    Disk,
}

impl ScheduleResourceMetric {
    /// Returns `None` for a percentage against an unlimited memory/disk limit.
    pub async fn current_value(
        self,
        server: &crate::server::Server,
        usage: &crate::server::resources::ResourceUsage,
        percentage: bool,
    ) -> Option<f64> {
        let current = match self {
            Self::Cpu => usage.cpu_absolute,
            Self::Memory => usage.memory_bytes as f64,
            Self::Disk => usage.disk_bytes as f64,
        };
        if !percentage {
            return Some(current);
        }

        let limit = match self {
            Self::Cpu => match server.configuration.read().await.build.cpu_limit {
                limit if limit > 0 => limit as f64,
                _ => {
                    std::thread::available_parallelism().map_or(1, |threads| threads.get()) as f64
                        * 100.0
                }
            },
            Self::Memory => {
                server.configuration.read().await.build.memory_limit.max(0) as f64 * 1024.0 * 1024.0
            }
            Self::Disk => server.filesystem.disk_limit().max(0) as f64,
        };

        (limit > 0.0).then_some(current / limit * 100.0)
    }
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ScheduleTrigger {
    Cron {
        schedule: Box<croner::Cron>,
        #[serde(default = "default_week_interval")]
        week_interval: u32,
        #[serde(default)]
        week_anchor: Option<jiff::civil::Date>,
    },
    PowerAction {
        action: crate::models::ServerPowerAction,
    },
    ServerState {
        state: crate::server::state::ServerState,
    },
    BackupStatus {
        status: crate::models::ServerBackupStatus,
    },
    DatabaseBackupStatus {
        status: crate::models::ServerBackupStatus,
    },
    ScheduleCompletion {
        schedule: uuid::Uuid,
        successful: bool,
    },
    ResourceUsage {
        metric: ScheduleResourceMetric,
        comparator: conditions::ScheduleConditionComparator,
        value: f64,
        #[serde(default)]
        percentage: bool,
        #[serde(default)]
        for_seconds: u64,
    },
    ConsoleLine {
        contains: compact_str::CompactString,
        #[serde(default)]
        case_insensitive: bool,
        output_into: Option<actions::ScheduleVariable>,
    },
    Crash,
}

fn default_week_interval() -> u32 {
    1
}

pub fn next_cron_occurrence(
    schedule: &croner::Cron,
    week_interval: u32,
    week_anchor: Option<jiff::civil::Date>,
    after: &jiff::ZonedDateTime,
) -> Option<jiff::ZonedDateTime> {
    let mut candidate = schedule.find_next_occurrence(after, false).ok()?;
    if week_interval <= 1 {
        return Some(candidate);
    }

    let interval = i64::from(week_interval);
    let anchor = week_anchor.unwrap_or(jiff::civil::date(1970, 1, 5));

    loop {
        let week = candidate
            .date()
            .duration_since(anchor)
            .as_secs()
            .div_euclid(7 * 86400);
        let phase = week.rem_euclid(interval);
        if phase == 0 {
            return Some(candidate);
        }

        let window_start = anchor
            .checked_add(
                jiff::Span::new()
                    .try_weeks(week.checked_add(interval - phase)?)
                    .ok()?,
            )
            .ok()?;
        let timezone = candidate.time_zone().clone();
        let window_start = (0..24).find_map(|hour| {
            let local = timezone.to_ambiguous_zoned_datetime(window_start.at(hour, 0, 0, 0));
            if matches!(local.offset(), jiff::tz::AmbiguousOffset::Gap { .. }) {
                return None;
            }

            local.earlier().ok()
        })?;

        candidate = schedule.find_next_occurrence(&window_start, true).ok()?;
    }
}

#[derive(Debug, ToSchema, Serialize)]
pub struct ApiScheduleCompletionStatus {
    pub uuid: uuid::Uuid,
    pub successful: bool,
    pub errors: HashMap<uuid::Uuid, Cow<'static, str>>,
    pub timestamp: jiff::Timestamp,
}

#[derive(ToSchema, Serialize)]
pub struct ScheduleStatus {
    pub running: bool,
    pub errors: HashMap<uuid::Uuid, Cow<'static, str>>,
    pub step: Option<uuid::Uuid>,
}

pub struct ScheduleExecutionContext {
    schedule_uuid: uuid::Uuid,
    variables: HashMap<compact_str::CompactString, compact_str::CompactString>,
}

impl ScheduleExecutionContext {
    pub fn new(schedule_uuid: uuid::Uuid) -> Self {
        Self {
            schedule_uuid,
            variables: HashMap::new(),
        }
    }

    pub fn resolve_parameter<'a>(
        &'a self,
        parameter: &'a actions::ScheduleDynamicParameter,
    ) -> Option<&'a compact_str::CompactString> {
        match parameter {
            actions::ScheduleDynamicParameter::Raw(value) => Some(value),
            actions::ScheduleDynamicParameter::Variable(variable) => {
                self.variables.get(&variable.variable)
            }
        }
    }

    pub fn resolve_required<'a>(
        &'a self,
        parameter: &'a actions::ScheduleDynamicParameter,
        name: &str,
    ) -> Result<&'a compact_str::CompactString, Cow<'static, str>> {
        self.resolve_parameter(parameter)
            .ok_or_else(|| format!("unable to resolve parameter `{name}` into a string.").into())
    }

    pub fn resolve_optional<'a>(
        &'a self,
        parameter: Option<&'a actions::ScheduleDynamicParameter>,
        name: &str,
    ) -> Result<Option<&'a compact_str::CompactString>, Cow<'static, str>> {
        parameter
            .map(|parameter| self.resolve_required(parameter, name))
            .transpose()
    }

    pub fn get_variable_by_str(&self, variable: &str) -> Option<&compact_str::CompactString> {
        self.variables.get(variable)
    }

    pub fn store_variable<'a>(
        &mut self,
        variable: impl Into<Cow<'a, actions::ScheduleVariable>>,
        value: compact_str::CompactString,
    ) -> Result<(), Cow<'static, str>> {
        let variable = variable.into();

        if value.len() > MAX_VARIABLE_SIZE {
            return Err(format!(
                "variable `{}` exceeds the maximum size of {} bytes.",
                variable.variable, MAX_VARIABLE_SIZE
            )
            .into());
        }

        if !self.variables.contains_key(&variable.variable) && self.variables.len() >= MAX_VARIABLES
        {
            return Err(
                format!("a schedule may not store more than {MAX_VARIABLES} variables.").into(),
            );
        }

        self.variables.insert(variable.into_owned().variable, value);

        Ok(())
    }
}

struct ConditionFrame {
    parent_active: bool,
    active: bool,
    branch_taken: bool,
}

pub const MAX_IF_DEPTH: usize = 8;
pub const MAX_VARIABLES: usize = 64;
pub const MAX_VARIABLE_SIZE: usize = 16 * 1024;

fn validate_action_structure(
    actions: &[super::configuration::ScheduleAction],
) -> Result<(), (uuid::Uuid, Cow<'static, str>)> {
    let mut stack: Vec<(uuid::Uuid, bool)> = Vec::new();

    for action in actions {
        match &action.action {
            actions::ScheduleAction::If { .. } => {
                if stack.len() >= MAX_IF_DEPTH {
                    return Err((action.uuid, "maximum `if` nesting depth exceeded".into()));
                }

                stack.push((action.uuid, false));
            }
            actions::ScheduleAction::ElseIf { .. } => match stack.last() {
                None => {
                    return Err((action.uuid, "`else_if` without a matching `if`".into()));
                }
                Some((_, true)) => {
                    return Err((
                        action.uuid,
                        "`else_if` after `else` in the same block".into(),
                    ));
                }
                Some((_, false)) => {}
            },
            actions::ScheduleAction::Else => match stack.last_mut() {
                None => {
                    return Err((action.uuid, "`else` without a matching `if`".into()));
                }
                Some((_, else_seen)) => {
                    if *else_seen {
                        return Err((action.uuid, "multiple `else` in the same block".into()));
                    }

                    *else_seen = true;
                }
            },
            actions::ScheduleAction::EndIf if stack.pop().is_none() => {
                return Err((action.uuid, "`end_if` without a matching `if`".into()));
            }
            _ => {}
        }
    }

    if let Some((uuid, _)) = stack.pop() {
        return Err((uuid, "`if` block is never closed with `end_if`".into()));
    }

    Ok(())
}

pub struct Schedule {
    pub uuid: uuid::Uuid,
    pub triggers: Vec<ScheduleTrigger>,
    pub condition: Arc<RwLock<conditions::ScheduleCondition>>,
    pub raw_actions: Arc<RwLock<Arc<Vec<super::configuration::ScheduleAction>>>>,
    pub status: Arc<RwLock<ScheduleStatus>>,
    pub completion_status: Arc<Mutex<Option<ApiScheduleCompletionStatus>>>,

    raw_triggers: Vec<ScheduleTrigger>,
    trigger_tasks: Vec<tokio::task::JoinHandle<()>>,

    next_execution_context: Arc<Mutex<Option<ScheduleExecutionContext>>>,
    executor_task: tokio::task::JoinHandle<()>,
    executor_notifier: Arc<tokio::sync::Notify>,
    executor_skip_notifier: Arc<tokio::sync::Notify>,
}

impl Schedule {
    pub fn new(
        server: crate::server::Server,
        raw_schedule: super::configuration::Schedule,
    ) -> Self {
        let executor_notifier = Arc::new(tokio::sync::Notify::new());
        let executor_skip_notifier = Arc::new(tokio::sync::Notify::new());

        let condition = Arc::new(RwLock::new(raw_schedule.condition));
        let raw_actions = Arc::new(RwLock::new(Arc::new(raw_schedule.actions)));
        let status = Arc::new(RwLock::new(ScheduleStatus {
            running: false,
            errors: HashMap::new(),
            step: None,
        }));
        let completion_status = Arc::new(Mutex::new(None));
        let next_execution_context = Arc::new(Mutex::new(None));

        let raw_triggers = raw_schedule.triggers.clone();
        let (triggers, trigger_tasks) = Self::create_trigger_tasks(
            raw_schedule.uuid,
            server.clone(),
            raw_schedule.triggers,
            Arc::clone(&next_execution_context),
            Arc::clone(&executor_notifier),
        );

        Self {
            uuid: raw_schedule.uuid,
            triggers,
            condition: Arc::clone(&condition),
            raw_actions: Arc::clone(&raw_actions),
            status: Arc::clone(&status),
            completion_status: Arc::clone(&completion_status),
            raw_triggers,
            trigger_tasks,
            next_execution_context: Arc::clone(&next_execution_context),
            executor_task: Self::create_executor_task(
                server,
                raw_schedule.uuid,
                condition,
                raw_actions,
                next_execution_context,
                Arc::clone(&executor_notifier),
                Arc::clone(&executor_skip_notifier),
                status,
                completion_status,
            ),
            executor_notifier,
            executor_skip_notifier,
        }
    }

    #[inline]
    pub fn trigger(&self, skip_condition: bool) {
        if skip_condition {
            self.executor_skip_notifier.notify_one();
        } else {
            self.executor_notifier.notify_one();
        }
    }

    pub async fn update(&self, raw_schedule: &super::configuration::Schedule) {
        *self.condition.write().await = raw_schedule.condition.clone();
        *self.raw_actions.write().await = Arc::new(raw_schedule.actions.clone());
    }

    pub fn recreate_triggers(
        &mut self,
        server: crate::server::Server,
        triggers: Vec<ScheduleTrigger>,
    ) {
        tracing::debug!(schedule = %self.uuid, "recreating triggers");

        for task in self.trigger_tasks.drain(..) {
            task.abort();
        }

        self.raw_triggers = triggers.clone();
        let (triggers, tasks) = Self::create_trigger_tasks(
            self.uuid,
            server,
            triggers,
            Arc::clone(&self.next_execution_context),
            Arc::clone(&self.executor_notifier),
        );

        self.triggers = triggers;
        self.trigger_tasks = tasks;
    }

    pub async fn abort_run(&mut self, server: &crate::server::Server) {
        self.executor_task.abort();
        if !self.executor_task.is_finished() {
            (&mut self.executor_task).await.ok();
        }

        self.executor_notifier.notified().now_or_never();
        self.executor_skip_notifier.notified().now_or_never();
        self.next_execution_context.lock().await.take();

        let running = self.status.read().await.running;
        if running {
            Self::complete_run(
                server,
                self.uuid,
                &self.status,
                &self.completion_status,
                false,
            )
            .await;
        }
    }

    async fn complete_run(
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        status: &RwLock<ScheduleStatus>,
        completion_status: &Mutex<Option<ApiScheduleCompletionStatus>>,
        successful: bool,
    ) {
        let mut status_lock = status.write().await;
        let mut completion_status_lock = completion_status.lock().await;

        tracing::debug!(server = %server.uuid, schedule = %uuid, successful, errors = ?status_lock.errors, "schedule run completed");

        status_lock.running = false;
        status_lock.step = None;

        let timestamp = jiff::Timestamp::now();

        server
            .websocket
            .send(
                WebsocketMessage::builder(WebsocketEvent::ServerScheduleCompleted)
                    .arg(uuid.to_compact_string())
                    .arg(successful.to_compact_string())
                    .arg(timestamp.to_string())
                    .build(),
            )
            .ok();

        *completion_status_lock = Some(ApiScheduleCompletionStatus {
            uuid,
            successful,
            errors: status_lock.errors.clone(),
            timestamp,
        });
        server.schedules.notify_completed();
    }

    pub async fn recreate_executor(&mut self, server: crate::server::Server) {
        tracing::debug!(server = %server.uuid, schedule = %self.uuid, "recreating executor task");

        self.abort_run(&server).await;
        self.executor_task = Self::create_executor_task(
            server,
            self.uuid,
            Arc::clone(&self.condition),
            Arc::clone(&self.raw_actions),
            Arc::clone(&self.next_execution_context),
            Arc::clone(&self.executor_notifier),
            Arc::clone(&self.executor_skip_notifier),
            Arc::clone(&self.status),
            Arc::clone(&self.completion_status),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn create_executor_task(
        server: crate::server::Server,
        uuid: uuid::Uuid,
        condition: Arc<RwLock<conditions::ScheduleCondition>>,
        raw_actions: Arc<RwLock<Arc<Vec<super::configuration::ScheduleAction>>>>,
        next_execution_context: Arc<Mutex<Option<ScheduleExecutionContext>>>,
        executor_notifier: Arc<tokio::sync::Notify>,
        executor_skip_notifier: Arc<tokio::sync::Notify>,
        status: Arc<RwLock<ScheduleStatus>>,
        completion_status: Arc<Mutex<Option<ApiScheduleCompletionStatus>>>,
    ) -> tokio::task::JoinHandle<()> {
        tracing::debug!(server = %server.uuid, schedule = %uuid, "creating executor task");

        tokio::task::spawn(async move {
            loop {
                let skip_condition = tokio::select! {
                    _ = executor_skip_notifier.notified() => true,
                    _ = executor_notifier.notified() => false,
                };

                let mut execution_context = match next_execution_context.lock().await.take() {
                    Some(context) => context,
                    None => ScheduleExecutionContext::new(uuid),
                };

                if !skip_condition
                    && !condition
                        .read()
                        .await
                        .evaluate(&server, &execution_context)
                        .await
                {
                    continue;
                }

                tracing::debug!(server = %server.uuid, schedule = %uuid, skip_condition, "schedule condition met, executing actions");

                let raw_actions_lock = raw_actions.read().await;
                let raw_actions = Arc::clone(&*raw_actions_lock);
                drop(raw_actions_lock);

                let mut successful = true;

                let mut status_lock = status.write().await;
                status_lock.running = true;
                status_lock.errors.clear();
                drop(status_lock);

                server
                    .websocket
                    .send(
                        WebsocketMessage::builder(WebsocketEvent::ServerScheduleStarted)
                            .arg(uuid.to_compact_string())
                            .build(),
                    )
                    .ok();

                let send_step_status = |step: uuid::Uuid, skipped: bool| {
                    let mut builder =
                        WebsocketMessage::builder(WebsocketEvent::ServerScheduleStepStatus)
                            .arg(uuid.to_compact_string())
                            .arg(step.to_compact_string());
                    if skipped {
                        builder = builder.arg("skipped");
                    }

                    server.websocket.send(builder.build()).ok();
                };

                if let Err((action_uuid, err)) = validate_action_structure(&raw_actions) {
                    successful = false;
                    status.write().await.errors.insert(action_uuid, err.clone());

                    server
                        .websocket
                        .send(
                            WebsocketMessage::builder(WebsocketEvent::ServerScheduleStepError)
                                .arg(uuid.to_compact_string())
                                .arg(action_uuid.to_compact_string())
                                .arg(err.to_compact_string())
                                .build(),
                        )
                        .ok();
                } else {
                    let mut condition_stack: Vec<ConditionFrame> = Vec::new();

                    for raw_action in raw_actions.iter() {
                        status.write().await.step = Some(raw_action.uuid);

                        match &raw_action.action {
                            actions::ScheduleAction::If { condition } => {
                                send_step_status(raw_action.uuid, false);

                                let parent_active =
                                    condition_stack.iter().all(|frame| frame.active);
                                let active = parent_active
                                    && condition.evaluate(&server, &execution_context).await;

                                condition_stack.push(ConditionFrame {
                                    parent_active,
                                    active,
                                    branch_taken: active,
                                });

                                continue;
                            }
                            actions::ScheduleAction::ElseIf { condition } => {
                                send_step_status(raw_action.uuid, false);

                                if let Some(frame) = condition_stack.last() {
                                    let active = frame.parent_active
                                        && !frame.branch_taken
                                        && condition.evaluate(&server, &execution_context).await;

                                    if let Some(frame) = condition_stack.last_mut() {
                                        frame.active = active;
                                        frame.branch_taken |= active;
                                    }
                                }

                                continue;
                            }
                            actions::ScheduleAction::Else => {
                                send_step_status(raw_action.uuid, false);

                                if let Some(frame) = condition_stack.last_mut() {
                                    frame.active = frame.parent_active && !frame.branch_taken;
                                    frame.branch_taken = true;
                                }

                                continue;
                            }
                            actions::ScheduleAction::EndIf => {
                                send_step_status(raw_action.uuid, false);
                                condition_stack.pop();

                                continue;
                            }
                            actions::ScheduleAction::Exit {
                                successful: exit_successful,
                            } => {
                                if !condition_stack.iter().all(|frame| frame.active) {
                                    send_step_status(raw_action.uuid, true);
                                    continue;
                                }

                                send_step_status(raw_action.uuid, false);
                                successful = *exit_successful;

                                break;
                            }
                            _ => {}
                        }

                        if !condition_stack.iter().all(|frame| frame.active) {
                            send_step_status(raw_action.uuid, true);
                            continue;
                        }

                        send_step_status(raw_action.uuid, false);

                        match raw_action
                            .action
                            .execute(&server.app_state, &server, &mut execution_context)
                            .await
                        {
                            Ok(()) => {}
                            Err(err) => {
                                status
                                    .write()
                                    .await
                                    .errors
                                    .insert(raw_action.uuid, err.clone());

                                server
                                    .websocket
                                    .send(
                                        WebsocketMessage::builder(
                                            WebsocketEvent::ServerScheduleStepError,
                                        )
                                        .arg(uuid.to_compact_string())
                                        .arg(raw_action.uuid.to_compact_string())
                                        .arg(err.to_compact_string())
                                        .build(),
                                    )
                                    .ok();

                                if !raw_action.action.ignore_failure() {
                                    successful = false;
                                    break;
                                }
                            }
                        }
                    }
                }

                Self::complete_run(&server, uuid, &status, &completion_status, successful).await;

                server
                    .schedules
                    .execute_schedule_completion_trigger(uuid, successful)
                    .await;
            }
        })
    }

    fn create_trigger_tasks(
        schedule_uuid: uuid::Uuid,
        server: crate::server::Server,
        raw_triggers: Vec<ScheduleTrigger>,
        nest_execution_context: Arc<Mutex<Option<ScheduleExecutionContext>>>,
        executor_notifier: Arc<tokio::sync::Notify>,
    ) -> (Vec<ScheduleTrigger>, Vec<tokio::task::JoinHandle<()>>) {
        let taskable_triggers_count = raw_triggers
            .iter()
            .filter(|t| {
                matches!(
                    t,
                    ScheduleTrigger::Cron { .. }
                        | ScheduleTrigger::ConsoleLine { .. }
                        | ScheduleTrigger::ResourceUsage { .. }
                )
            })
            .count();
        let mut triggers = Vec::new();
        triggers.reserve_exact(raw_triggers.len() - taskable_triggers_count);
        let mut tasks = Vec::new();
        tasks.reserve_exact(taskable_triggers_count);

        for trigger in raw_triggers {
            match trigger {
                ScheduleTrigger::Cron {
                    schedule,
                    week_interval,
                    week_anchor,
                } => {
                    tasks.push(tokio::task::spawn({
                        let executor_notifier = Arc::clone(&executor_notifier);
                        let server = server.clone();

                        async move {
                            loop {
                                let timezone_lock = server.configuration.read().await;
                                let timezone = timezone_lock
                                    .container
                                    .timezone
                                    .as_deref()
                                    .map_or_else(
                                        || {
                                            crate::utils::resolve_timezone(
                                                &server.app_state.config.load().system.timezone,
                                            )
                                        },
                                        crate::utils::resolve_timezone,
                                    )
                                    .unwrap_or(jiff::tz::TimeZone::UTC);
                                drop(timezone_lock);

                                let now_datetime =
                                    jiff::Timestamp::now().to_zoned_datetime(timezone);
                                let target_datetime = match next_cron_occurrence(
                                    &schedule,
                                    week_interval,
                                    week_anchor,
                                    &now_datetime,
                                ) {
                                    Some(dt) => dt,
                                    None => break,
                                };

                                let target_timestamp = target_datetime.timestamp().as_second();
                                let now_timestamp = now_datetime.timestamp().as_second();
                                let sleep_duration = target_timestamp - now_timestamp;
                                if sleep_duration <= 0 {
                                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                    continue;
                                }

                                tokio::time::sleep(std::time::Duration::from_secs(
                                    sleep_duration as u64,
                                ))
                                .await;
                                executor_notifier.notify_one();
                            }
                        }
                    }));
                }
                ScheduleTrigger::ResourceUsage {
                    metric,
                    comparator,
                    value,
                    percentage,
                    for_seconds,
                } => {
                    tasks.push(tokio::task::spawn({
                        let executor_notifier = Arc::clone(&executor_notifier);
                        let server = server.clone();

                        async move {
                            let for_duration = std::time::Duration::from_secs(for_seconds);
                            let mut met_since: Option<tokio::time::Instant> = None;
                            let mut fired = false;
                            let mut usage_rx = server.subscribe_resource_usage();

                            loop {
                                let usage = *usage_rx.borrow_and_update();
                                let evaluable = !matches!(
                                    metric,
                                    ScheduleResourceMetric::Cpu | ScheduleResourceMetric::Memory
                                ) || usage.state
                                    == crate::server::state::ServerState::Running;
                                let current = if evaluable {
                                    metric.current_value(&server, &usage, percentage).await
                                } else {
                                    None
                                };

                                if current
                                    .is_some_and(|current| comparator.compare_f64(current, value))
                                {
                                    let since =
                                        *met_since.get_or_insert_with(tokio::time::Instant::now);

                                    if !fired && since.elapsed() >= for_duration {
                                        fired = true;
                                        executor_notifier.notify_one();
                                    }
                                } else {
                                    met_since = None;
                                    fired = false;
                                }

                                if !fired && let Some(since) = met_since {
                                    tokio::select! {
                                        changed = usage_rx.changed() => {
                                            if changed.is_err() {
                                                break;
                                            }
                                        }
                                        _ = tokio::time::sleep_until(since + for_duration) => {
                                            fired = true;
                                            executor_notifier.notify_one();
                                        }
                                    }
                                } else if usage_rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        }
                    }));
                }
                ScheduleTrigger::ConsoleLine {
                    contains,
                    case_insensitive,
                    output_into,
                } => {
                    tasks.push(tokio::task::spawn({
                        let nest_execution_context = Arc::clone(&nest_execution_context);
                        let executor_notifier = Arc::clone(&executor_notifier);
                        let server = server.clone();

                        async move {
                            loop {
                                let mut stdout = match server.get_stdout_lines().await {
                                    Some(stdout) => stdout,
                                    None => {
                                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                        continue;
                                    }
                                };

                                if case_insensitive {
                                    let contains = contains.to_lowercase();

                                    while let Ok(line) = stdout.recv().await {
                                        if line.to_lowercase().contains(&*contains) {
                                            if let Some(output_into) = &output_into {
                                                let mut execution_context =
                                                    ScheduleExecutionContext::new(schedule_uuid);
                                                if let Err(err) = execution_context
                                                    .store_variable(
                                                        output_into,
                                                        line.to_compact_string(),
                                                    )
                                                {
                                                    tracing::warn!(
                                                        server = %server.uuid,
                                                        "failed to store console line trigger variable: {}",
                                                        err
                                                    );
                                                }
                                                nest_execution_context
                                                    .lock()
                                                    .await
                                                    .replace(execution_context);
                                            }

                                            executor_notifier.notify_one();
                                        }
                                    }
                                } else {
                                    while let Ok(line) = stdout.recv().await {
                                        if line.contains(&*contains) {
                                            if let Some(output_into) = &output_into {
                                                let mut execution_context =
                                                    ScheduleExecutionContext::new(schedule_uuid);
                                                if let Err(err) = execution_context
                                                    .store_variable(
                                                        output_into,
                                                        line.to_compact_string(),
                                                    )
                                                {
                                                    tracing::warn!(
                                                        server = %server.uuid,
                                                        "failed to store console line trigger variable: {}",
                                                        err
                                                    );
                                                }
                                                nest_execution_context
                                                    .lock()
                                                    .await
                                                    .replace(execution_context);
                                            }

                                            executor_notifier.notify_one();
                                        }
                                    }
                                }

                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            }
                        }
                    }));
                }
                _ => triggers.push(trigger),
            }
        }

        (triggers, tasks)
    }
}

impl Drop for Schedule {
    fn drop(&mut self) {
        for task in self.trigger_tasks.drain(..) {
            task.abort();
        }
        self.executor_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        Server,
        configuration::{Schedule as RawSchedule, ScheduleAction as RawAction},
        websocket::{WebsocketEvent, WebsocketMessage},
    };
    use tokio::sync::broadcast::Receiver;

    fn raw(action: actions::ScheduleAction) -> RawAction {
        RawAction {
            uuid: uuid::Uuid::new_v4(),
            action,
        }
    }

    fn r#if() -> RawAction {
        raw(actions::ScheduleAction::If {
            condition: conditions::ScheduleCondition::None,
        })
    }

    fn else_if() -> RawAction {
        raw(actions::ScheduleAction::ElseIf {
            condition: conditions::ScheduleCondition::None,
        })
    }

    fn r#else() -> RawAction {
        raw(actions::ScheduleAction::Else)
    }

    fn end_if() -> RawAction {
        raw(actions::ScheduleAction::EndIf)
    }

    fn sleep() -> RawAction {
        raw(actions::ScheduleAction::Sleep { duration: 1 })
    }

    #[test]
    fn empty_and_marker_free_lists_are_valid() {
        assert!(validate_action_structure(&[]).is_ok());
        assert!(validate_action_structure(&[sleep(), sleep()]).is_ok());
    }

    #[test]
    fn balanced_blocks_are_valid() {
        assert!(validate_action_structure(&[r#if(), sleep(), end_if()]).is_ok());
        assert!(
            validate_action_structure(&[
                r#if(),
                sleep(),
                else_if(),
                sleep(),
                r#else(),
                sleep(),
                end_if(),
            ])
            .is_ok()
        );
    }

    #[test]
    fn nested_blocks_are_valid() {
        assert!(
            validate_action_structure(&[
                r#if(),
                r#if(),
                sleep(),
                r#else(),
                sleep(),
                end_if(),
                end_if(),
            ])
            .is_ok()
        );
    }

    #[test]
    fn unclosed_if_reports_the_if_step() {
        let opening = r#if();
        let opening_uuid = opening.uuid;
        let err = validate_action_structure(&[opening, sleep()]).unwrap_err();
        assert_eq!(err.0, opening_uuid);
    }

    #[test]
    fn orphaned_markers_are_rejected() {
        assert!(validate_action_structure(&[end_if()]).is_err());
        assert!(validate_action_structure(&[r#else()]).is_err());
        assert!(validate_action_structure(&[else_if()]).is_err());
    }

    #[test]
    fn else_if_after_else_is_rejected() {
        assert!(validate_action_structure(&[r#if(), r#else(), else_if(), end_if()]).is_err());
    }

    #[test]
    fn multiple_else_in_one_block_is_rejected() {
        assert!(validate_action_structure(&[r#if(), r#else(), r#else(), end_if()]).is_err());
    }

    #[test]
    fn nesting_deeper_than_cap_is_rejected() {
        let mut steps = Vec::new();
        for _ in 0..=MAX_IF_DEPTH {
            steps.push(r#if());
        }
        for _ in 0..=MAX_IF_DEPTH {
            steps.push(end_if());
        }

        assert!(validate_action_structure(&steps).is_err());
    }

    fn cron(pattern: &str) -> croner::Cron {
        pattern.parse().unwrap()
    }

    fn date(y: i16, m: i8, d: i8) -> jiff::civil::Date {
        jiff::civil::date(y, m, d)
    }

    fn zoned(tz: &str, y: i16, m: i8, d: i8, h: i8, min: i8) -> jiff::ZonedDateTime {
        date(y, m, d)
            .at(h, min, 0, 0)
            .to_zoned_datetime(jiff::tz::TimeZone::get(tz).unwrap())
            .unwrap()
    }

    fn utc(y: i16, m: i8, d: i8, h: i8, min: i8) -> jiff::ZonedDateTime {
        zoned("UTC", y, m, d, h, min)
    }

    // next_cron_occurrence
    #[test]
    fn interval_zero_and_one_behave_like_plain_cron() {
        let mondays = cron("0 9 * * 1");
        let after = utc(2025, 1, 6, 10, 0);

        for interval in [0, 1] {
            for anchor in [None, Some(date(2025, 1, 13)), Some(date(2001, 4, 3))] {
                assert_eq!(
                    next_cron_occurrence(&mondays, interval, anchor, &after),
                    Some(utc(2025, 1, 13, 9, 0))
                );
            }
        }
    }

    #[test]
    fn every_second_week_skips_the_inactive_week() {
        let mondays = cron("0 9 * * 1");
        let anchor = Some(date(2025, 1, 6));

        assert_eq!(
            next_cron_occurrence(&mondays, 2, anchor, &utc(2025, 1, 6, 8, 0)),
            Some(utc(2025, 1, 6, 9, 0))
        );
        assert_eq!(
            next_cron_occurrence(&mondays, 2, anchor, &utc(2025, 1, 6, 10, 0)),
            Some(utc(2025, 1, 20, 9, 0))
        );
    }

    #[test]
    fn every_third_week_lands_in_the_third_week() {
        let mondays = cron("0 9 * * 1");
        let anchor = Some(date(2025, 1, 6));

        assert_eq!(
            next_cron_occurrence(&mondays, 3, anchor, &utc(2025, 1, 7, 0, 0)),
            Some(utc(2025, 1, 27, 9, 0))
        );
    }

    #[test]
    fn occurrence_exactly_at_after_is_not_returned() {
        let mondays = cron("0 9 * * 1");
        let anchor = Some(date(2025, 1, 6));

        assert_eq!(
            next_cron_occurrence(&mondays, 1, anchor, &utc(2025, 1, 6, 9, 0)),
            Some(utc(2025, 1, 13, 9, 0))
        );
        assert_eq!(
            next_cron_occurrence(&mondays, 2, anchor, &utc(2025, 1, 20, 9, 0)),
            Some(utc(2025, 2, 3, 9, 0))
        );
    }

    #[test]
    fn skipping_lands_on_an_occurrence_at_window_start() {
        let midnight = cron("0 0 * * *");
        let anchor = Some(date(2025, 1, 6));

        assert_eq!(
            next_cron_occurrence(&midnight, 2, anchor, &utc(2025, 1, 12, 12, 0)),
            Some(utc(2025, 1, 20, 0, 0))
        );
    }

    #[test]
    fn dates_before_the_anchor_follow_the_same_period() {
        let mondays = cron("0 9 * * 1");
        let sundays = cron("0 9 * * 0");
        let anchor = Some(date(2025, 1, 6));

        assert_eq!(
            next_cron_occurrence(&mondays, 2, anchor, &utc(2024, 12, 1, 0, 0)),
            Some(utc(2024, 12, 9, 9, 0))
        );
        assert_eq!(
            next_cron_occurrence(&sundays, 2, anchor, &utc(2025, 1, 1, 0, 0)),
            Some(utc(2025, 1, 12, 9, 0))
        );
    }

    #[test]
    fn windows_start_on_the_anchor_weekday() {
        let weekends = cron("0 9 * * 0,6");
        let anchor = Some(date(2025, 1, 5));

        assert_eq!(
            next_cron_occurrence(&weekends, 2, anchor, &utc(2025, 1, 4, 12, 0)),
            Some(utc(2025, 1, 5, 9, 0))
        );
        assert_eq!(
            next_cron_occurrence(&weekends, 2, anchor, &utc(2025, 1, 5, 9, 0)),
            Some(utc(2025, 1, 11, 9, 0))
        );
        assert_eq!(
            next_cron_occurrence(&weekends, 2, anchor, &utc(2025, 1, 11, 9, 0)),
            Some(utc(2025, 1, 19, 9, 0))
        );
    }

    #[test]
    fn missing_anchor_aligns_to_monday_1970_01_05() {
        let sun_mon = cron("0 9 * * 0,1");

        assert_eq!(
            next_cron_occurrence(&sun_mon, 2, None, &utc(2025, 1, 6, 10, 0)),
            Some(utc(2025, 1, 12, 9, 0))
        );
        assert_eq!(
            next_cron_occurrence(&sun_mon, 2, None, &utc(2025, 1, 12, 10, 0)),
            Some(utc(2025, 1, 20, 9, 0))
        );
    }

    #[test]
    fn active_week_is_judged_by_local_date() {
        let mondays = cron("0 7 * * 1");
        let anchor = Some(date(2025, 1, 6));
        let local = |d, h| zoned("Asia/Tokyo", 2025, 1, d, h, 0);

        assert_eq!(
            next_cron_occurrence(&mondays, 2, anchor, &local(5, 12)),
            Some(local(6, 7))
        );
        assert_eq!(
            next_cron_occurrence(&mondays, 2, anchor, &local(6, 8)),
            Some(local(20, 7))
        );
    }

    #[test]
    fn window_starting_in_a_midnight_dst_gap_starts_at_first_existing_hour() {
        let hourly = cron("0 * * * *");
        let local = |m, d, h| zoned("America/Santiago", 2025, m, d, h, 0);

        assert_eq!(
            next_cron_occurrence(&hourly, 2, Some(date(2025, 9, 7)), &local(8, 31, 12)),
            Some(local(9, 7, 1))
        );
    }

    // ScheduleTrigger
    #[test]
    fn cron_trigger_defaults_to_every_week_without_anchor() {
        let trigger: ScheduleTrigger =
            serde_json::from_str(r#"{"type":"cron","schedule":"0 0 0 * * *"}"#).unwrap();

        match trigger {
            ScheduleTrigger::Cron {
                week_interval,
                week_anchor,
                ..
            } => {
                assert_eq!(week_interval, 1);
                assert_eq!(week_anchor, None);
            }
            _ => panic!("expected cron trigger"),
        }
    }

    fn raw_schedule(action: RawAction) -> RawSchedule {
        RawSchedule {
            uuid: uuid::Uuid::new_v4(),
            triggers: vec![],
            condition: conditions::ScheduleCondition::None,
            actions: vec![action],
        }
    }

    fn long_sleep() -> RawAction {
        raw(actions::ScheduleAction::Sleep { duration: 60_000 })
    }

    async fn next_message(
        rx: &mut Receiver<WebsocketMessage>,
        schedule: uuid::Uuid,
    ) -> Option<WebsocketMessage> {
        let schedule = schedule.to_string();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let message = rx.recv().await.unwrap();
                if message.args.first().is_some_and(|a| a.as_str() == schedule) {
                    return message;
                }
            }
        })
        .await
        .ok()
    }

    async fn expect_step(rx: &mut Receiver<WebsocketMessage>, schedule: uuid::Uuid) {
        let started = next_message(rx, schedule).await.expect("no started event");
        assert!(matches!(
            started.event,
            WebsocketEvent::ServerScheduleStarted
        ));
        let step = next_message(rx, schedule).await.expect("no step event");
        assert!(matches!(
            step.event,
            WebsocketEvent::ServerScheduleStepStatus
        ));
    }

    async fn expect_completed(
        rx: &mut Receiver<WebsocketMessage>,
        schedule: uuid::Uuid,
        successful: &str,
    ) {
        let completed = next_message(rx, schedule)
            .await
            .expect("no completed event");
        assert!(matches!(
            completed.event,
            WebsocketEvent::ServerScheduleCompleted
        ));
        assert_eq!(completed.args[1].as_str(), successful);
    }

    // Schedule::abort_run
    #[test]
    fn abort_mid_run_finalizes_the_run_as_unsuccessful() {
        Server::with_mock(|server| async move {
            tokio::time::pause();
            let mut rx = server.websocket.subscribe();
            let mut schedule = Schedule::new(server.clone(), raw_schedule(long_sleep()));

            schedule.trigger(true);
            expect_step(&mut rx, schedule.uuid).await;
            assert!(schedule.status.read().await.running);

            schedule.abort_run(&server).await;

            {
                let status = schedule.status.read().await;
                assert!(!status.running);
                assert_eq!(status.step, None);
            }
            {
                let completion = schedule.completion_status.lock().await;
                let completion = completion.as_ref().expect("no completion record");
                assert_eq!(completion.uuid, schedule.uuid);
                assert!(!completion.successful);
            }
            expect_completed(&mut rx, schedule.uuid, "false").await;
            assert!(next_message(&mut rx, schedule.uuid).await.is_none());
        });
    }

    #[test]
    fn abort_while_idle_leaves_the_last_completion_untouched() {
        Server::with_mock(|server| async move {
            tokio::time::pause();
            let mut rx = server.websocket.subscribe();
            let mut schedule = Schedule::new(server.clone(), raw_schedule(sleep()));

            schedule.abort_run(&server).await;
            assert!(next_message(&mut rx, schedule.uuid).await.is_none());
            assert!(schedule.completion_status.lock().await.is_none());

            schedule.recreate_executor(server.clone()).await;
            schedule.trigger(true);
            expect_step(&mut rx, schedule.uuid).await;
            expect_completed(&mut rx, schedule.uuid, "true").await;
            assert!(next_message(&mut rx, schedule.uuid).await.is_none());

            schedule.abort_run(&server).await;
            assert!(next_message(&mut rx, schedule.uuid).await.is_none());
            let completion = schedule.completion_status.lock().await;
            assert!(completion.as_ref().is_some_and(|c| c.successful));
        });
    }

    // Schedule::recreate_executor
    #[test]
    fn recreate_drops_queued_triggers_but_accepts_new_ones() {
        Server::with_mock(|server| async move {
            tokio::time::pause();
            let mut rx = server.websocket.subscribe();
            let mut schedule = Schedule::new(server.clone(), raw_schedule(long_sleep()));

            schedule.trigger(true);
            expect_step(&mut rx, schedule.uuid).await;
            schedule.trigger(true);

            schedule.recreate_executor(server.clone()).await;
            expect_completed(&mut rx, schedule.uuid, "false").await;
            assert!(next_message(&mut rx, schedule.uuid).await.is_none());

            schedule.trigger(true);
            expect_step(&mut rx, schedule.uuid).await;
            assert!(schedule.status.read().await.running);
        });
    }

    // ScheduleManager::update_schedules
    #[test]
    fn removing_a_running_schedule_finalizes_it_and_keeps_others_running() {
        Server::with_mock(|server| async move {
            tokio::time::pause();
            let removed = raw_schedule(long_sleep());
            let kept = raw_schedule(long_sleep());
            let (removed_uuid, kept_uuid) = (removed.uuid, kept.uuid);
            let mut removed_rx = server.websocket.subscribe();
            let mut kept_rx = server.websocket.subscribe();

            server.configuration.write().await.schedules = vec![removed, kept.clone()];
            server.schedules.update_schedules(server.clone()).await;

            let (status, completion_status) = {
                let schedules = server.schedules.get_schedules().await;
                for schedule in schedules.iter() {
                    schedule.trigger(true);
                }
                let removed = schedules.iter().find(|s| s.uuid == removed_uuid).unwrap();

                (
                    Arc::clone(&removed.status),
                    Arc::clone(&removed.completion_status),
                )
            };
            expect_step(&mut removed_rx, removed_uuid).await;
            expect_step(&mut kept_rx, kept_uuid).await;

            server.configuration.write().await.schedules = vec![kept];
            server.schedules.update_schedules(server.clone()).await;

            {
                let status = status.read().await;
                assert!(!status.running);
                assert_eq!(status.step, None);
            }
            assert!(
                completion_status
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(|c| !c.successful)
            );
            expect_completed(&mut removed_rx, removed_uuid, "false").await;

            assert!(next_message(&mut kept_rx, kept_uuid).await.is_none());
            let schedules = server.schedules.get_schedules().await;
            assert_eq!(schedules.len(), 1);
            assert_eq!(schedules[0].uuid, kept_uuid);
            assert!(schedules[0].status.read().await.running);
        });
    }
}
