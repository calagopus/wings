use crate::{
    routes::State,
    server::{
        activity::{Activity, ActivityEvent},
        filesystem::{
            RenameParents, RequestIgnored, VIRTUAL_PATH_MESSAGE,
            archive::ArchiveFormat,
            cap::FileType,
            patch::{Patch, PatchError},
            trash::TrashSource,
            virtualfs::{AsyncWritableFileStream, IsIgnoredFn, resolve_copy_source},
            wildcard::{self, WildcardError},
        },
    },
};
use cap_std::fs::OpenOptions;
use compact_str::{CompactStringExt, ToCompactString};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicU64},
};
use tokio::io::AsyncWriteExt;

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ScheduleVariable {
    pub variable: compact_str::CompactString,
}

impl<'a> From<&'a ScheduleVariable> for Cow<'a, ScheduleVariable> {
    fn from(value: &'a ScheduleVariable) -> Self {
        Cow::Borrowed(value)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ScheduleDynamicParameter {
    Raw(compact_str::CompactString),
    Variable(ScheduleVariable),
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleHttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

impl From<ScheduleHttpMethod> for reqwest::Method {
    fn from(value: ScheduleHttpMethod) -> Self {
        match value {
            ScheduleHttpMethod::Get => reqwest::Method::GET,
            ScheduleHttpMethod::Post => reqwest::Method::POST,
            ScheduleHttpMethod::Put => reqwest::Method::PUT,
            ScheduleHttpMethod::Patch => reqwest::Method::PATCH,
            ScheduleHttpMethod::Delete => reqwest::Method::DELETE,
            ScheduleHttpMethod::Head => reqwest::Method::HEAD,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ScheduleHttpHeader {
    pub name: compact_str::CompactString,
    pub value: ScheduleDynamicParameter,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum ScheduleBackupSelector {
    Latest {
        #[serde(default)]
        backup_group_uuid: Option<uuid::Uuid>,
    },
    Oldest {
        #[serde(default)]
        backup_group_uuid: Option<uuid::Uuid>,
    },
    Uuid {
        uuid: ScheduleDynamicParameter,
    },
    Name {
        name: ScheduleDynamicParameter,
        #[serde(default)]
        backup_group_uuid: Option<uuid::Uuid>,
        #[serde(default)]
        oldest: bool,
    },
}

#[derive(Debug, Default, Serialize)]
pub struct ResolvedBackupSelector {
    pub backup_uuid: Option<uuid::Uuid>,
    pub backup_name: Option<compact_str::CompactString>,
    pub backup_group_uuid: Option<uuid::Uuid>,
    pub oldest: bool,
}

impl ScheduleBackupSelector {
    pub fn resolve(
        &self,
        execution_context: &super::ScheduleExecutionContext,
    ) -> Result<ResolvedBackupSelector, Cow<'static, str>> {
        match self {
            ScheduleBackupSelector::Latest { backup_group_uuid } => Ok(ResolvedBackupSelector {
                backup_group_uuid: *backup_group_uuid,
                ..Default::default()
            }),
            ScheduleBackupSelector::Oldest { backup_group_uuid } => Ok(ResolvedBackupSelector {
                backup_group_uuid: *backup_group_uuid,
                oldest: true,
                ..Default::default()
            }),
            ScheduleBackupSelector::Uuid { uuid } => {
                let uuid = execution_context.resolve_required(uuid, "uuid")?;

                match uuid::Uuid::parse_str(uuid) {
                    Ok(uuid) => Ok(ResolvedBackupSelector {
                        backup_uuid: Some(uuid),
                        ..Default::default()
                    }),
                    Err(_) => Err("unable to parse parameter `uuid` into a uuid.".into()),
                }
            }
            ScheduleBackupSelector::Name {
                name,
                backup_group_uuid,
                oldest,
            } => Ok(ResolvedBackupSelector {
                backup_name: Some(
                    execution_context
                        .resolve_required(name, "name")?
                        .to_compact_string(),
                ),
                backup_group_uuid: *backup_group_uuid,
                oldest: *oldest,
                ..Default::default()
            }),
        }
    }
}

fn patch_strip_default() -> usize {
    1
}

fn wildcard_error(server: &crate::server::Server, err: WildcardError) -> Cow<'static, str> {
    match err {
        WildcardError::Failed(message) => message,
        WildcardError::Internal(err) => {
            tracing::error!(server = %server.uuid, "failed to expand file patterns: {:#?}", err);

            "failed to expand file patterns".into()
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum ScheduleAction {
    Sleep {
        duration: u64,
    },
    Ensure {
        condition: super::conditions::ScheduleCondition,
    },
    If {
        condition: super::conditions::ScheduleCondition,
    },
    ElseIf {
        condition: super::conditions::ScheduleCondition,
    },
    Else,
    EndIf,
    Exit {
        successful: bool,
    },
    WaitForState {
        ignore_failure: bool,

        state: crate::server::state::ServerState,
        timeout: u64,
    },
    Format {
        format: String,
        output_into: ScheduleVariable,
    },
    MatchRegex {
        input: ScheduleDynamicParameter,

        #[serde(with = "serde_regex")]
        regex: regex::Regex,

        output_into: Vec<Option<ScheduleVariable>>,
    },
    WaitForConsoleLine {
        ignore_failure: bool,

        contains: ScheduleDynamicParameter,
        #[serde(default)]
        case_insensitive: bool,
        timeout: u64,

        output_into: Option<ScheduleVariable>,
    },
    SendPower {
        ignore_failure: bool,

        action: crate::models::ServerPowerAction,
    },
    SendCommand {
        ignore_failure: bool,

        command: ScheduleDynamicParameter,
    },
    CreateBackup {
        ignore_failure: bool,
        foreground: bool,

        name: Option<ScheduleDynamicParameter>,
        #[serde(default)]
        backup_group_uuid: Option<uuid::Uuid>,
        ignored_files: Vec<compact_str::CompactString>,

        #[serde(default)]
        output_into: Option<ScheduleVariable>,
    },
    RestoreBackup {
        ignore_failure: bool,
        truncate_directory: bool,
        #[serde(default)]
        restore_startup: bool,

        backup: ScheduleBackupSelector,
    },
    DeleteBackup {
        #[serde(default)]
        ignore_failure: bool,

        backup: ScheduleBackupSelector,
    },
    MoveBackup {
        #[serde(default)]
        ignore_failure: bool,

        backup: ScheduleBackupSelector,
        #[serde(default)]
        backup_group_uuid: Option<uuid::Uuid>,
    },
    CreateDatabaseBackup {
        ignore_failure: bool,
        foreground: bool,

        name: Option<ScheduleDynamicParameter>,
        database_instance_uuid: uuid::Uuid,
        #[serde(default)]
        backup_group_uuid: Option<uuid::Uuid>,

        #[serde(default)]
        output_into: Option<ScheduleVariable>,
    },
    DeleteDatabaseBackup {
        #[serde(default)]
        ignore_failure: bool,

        backup: ScheduleBackupSelector,
        #[serde(default)]
        database_instance_uuid: Option<uuid::Uuid>,
    },
    MoveDatabaseBackup {
        #[serde(default)]
        ignore_failure: bool,

        backup: ScheduleBackupSelector,
        #[serde(default)]
        database_instance_uuid: Option<uuid::Uuid>,
        #[serde(default)]
        backup_group_uuid: Option<uuid::Uuid>,
    },
    RestoreDatabaseBackup {
        #[serde(default)]
        ignore_failure: bool,

        backup: ScheduleBackupSelector,
        #[serde(default)]
        source_database_instance_uuid: Option<uuid::Uuid>,
        #[serde(default)]
        database_instance_uuid: Option<uuid::Uuid>,
    },
    CreateDirectory {
        ignore_failure: bool,

        root: ScheduleDynamicParameter,
        name: ScheduleDynamicParameter,
    },
    WriteFile {
        ignore_failure: bool,
        append: bool,

        file: ScheduleDynamicParameter,
        content: ScheduleDynamicParameter,
    },
    CopyFile {
        ignore_failure: bool,
        foreground: bool,

        file: ScheduleDynamicParameter,
        destination: ScheduleDynamicParameter,
    },
    DeleteFiles {
        #[serde(default)]
        ignore_failure: bool,
        #[serde(default)]
        trash: bool,
        #[serde(default)]
        wildcards: bool,

        root: ScheduleDynamicParameter,
        files: Vec<compact_str::CompactString>,
    },
    RenameFiles {
        #[serde(default)]
        ignore_failure: bool,

        root: ScheduleDynamicParameter,
        files: Vec<crate::models::RenameFile>,
    },
    CompressFiles {
        ignore_failure: bool,
        foreground: bool,
        #[serde(default)]
        wildcards: bool,

        root: ScheduleDynamicParameter,
        files: Vec<compact_str::CompactString>,
        format: ArchiveFormat,
        name: ScheduleDynamicParameter,
    },
    DecompressFile {
        ignore_failure: bool,
        foreground: bool,

        root: ScheduleDynamicParameter,
        file: ScheduleDynamicParameter,
    },
    PatchFiles {
        ignore_failure: bool,

        root: ScheduleDynamicParameter,
        format: crate::server::filesystem::patch::PatchFormat,
        patch: ScheduleDynamicParameter,
        #[serde(default)]
        file: Option<ScheduleDynamicParameter>,
        #[serde(default = "patch_strip_default")]
        strip: usize,
    },
    PullFile {
        ignore_failure: bool,
        foreground: bool,

        root: ScheduleDynamicParameter,
        url: ScheduleDynamicParameter,
        #[serde(default)]
        file_name: Option<ScheduleDynamicParameter>,
        #[serde(default)]
        use_header: bool,
    },
    UpdateStartupVariable {
        ignore_failure: bool,

        env_variable: ScheduleDynamicParameter,
        value: ScheduleDynamicParameter,
    },
    UpdateStartupCommand {
        ignore_failure: bool,

        command: ScheduleDynamicParameter,
    },
    UpdateStartupDockerImage {
        ignore_failure: bool,

        image: ScheduleDynamicParameter,
    },
    HttpRequest {
        ignore_failure: bool,

        method: ScheduleHttpMethod,
        url: reqwest::Url,
        #[serde(default)]
        headers: Vec<ScheduleHttpHeader>,
        #[serde(default)]
        body: Option<ScheduleDynamicParameter>,
        timeout: u64,
        #[serde(default)]
        ignore_error_status: bool,

        #[serde(default)]
        output_status_into: Option<ScheduleVariable>,
        #[serde(default)]
        output_body_into: Option<ScheduleVariable>,
    },
}

impl ScheduleAction {
    #[inline]
    pub fn ignore_failure(&self) -> bool {
        match self {
            ScheduleAction::Sleep { .. } => false,
            ScheduleAction::Ensure { .. } => false,
            ScheduleAction::If { .. } => false,
            ScheduleAction::ElseIf { .. } => false,
            ScheduleAction::Else => false,
            ScheduleAction::EndIf => false,
            ScheduleAction::Exit { .. } => false,
            ScheduleAction::WaitForState { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::Format { .. } => false,
            ScheduleAction::MatchRegex { .. } => false,
            ScheduleAction::WaitForConsoleLine { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::SendPower { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::SendCommand { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::CreateBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::RestoreBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::DeleteBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::MoveBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::CreateDatabaseBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::DeleteDatabaseBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::MoveDatabaseBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::RestoreDatabaseBackup { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::CreateDirectory { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::WriteFile { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::CopyFile { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::DeleteFiles { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::RenameFiles { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::CompressFiles { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::DecompressFile { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::PatchFiles { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::PullFile { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::UpdateStartupVariable { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::UpdateStartupCommand { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::UpdateStartupDockerImage { ignore_failure, .. } => *ignore_failure,
            ScheduleAction::HttpRequest { ignore_failure, .. } => *ignore_failure,
        }
    }

    pub async fn execute(
        &self,
        state: &State,
        server: &crate::server::Server,
        execution_context: &mut super::ScheduleExecutionContext,
    ) -> Result<(), Cow<'static, str>> {
        if let Some(state) = server.locked_state() {
            return Err(format!(
                "server is in a locked state ({state}), cannot execute schedule action"
            )
            .into());
        }

        match self {
            ScheduleAction::If { .. }
            | ScheduleAction::ElseIf { .. }
            | ScheduleAction::Else
            | ScheduleAction::EndIf
            | ScheduleAction::Exit { .. } => {}

            ScheduleAction::Sleep { duration } => {
                tokio::time::sleep(std::time::Duration::from_millis(*duration)).await;
            }
            ScheduleAction::Ensure { condition } => {
                if !condition.evaluate(server, execution_context).await {
                    return Err("condition did not evaluate with success.".into());
                }
            }
            ScheduleAction::WaitForState {
                state: target_state,
                timeout,
                ..
            } => {
                if !server
                    .state
                    .wait_for_state(*target_state, std::time::Duration::from_millis(*timeout))
                    .await
                {
                    return Err(format!(
                        "timeout while waiting for server state `{}`.",
                        target_state.to_str()
                    )
                    .into());
                }
            }
            ScheduleAction::Format {
                format,
                output_into,
            } => {
                fn format_value(
                    format: &str,
                    execution_context: &super::ScheduleExecutionContext,
                ) -> Result<compact_str::CompactString, Cow<'static, str>> {
                    let mut result = compact_str::CompactString::default();
                    let mut chars = format.chars().peekable();

                    fn push_str_within_limit(
                        result: &mut compact_str::CompactString,
                        value: &str,
                    ) -> Result<(), Cow<'static, str>> {
                        if result.len() + value.len() > super::MAX_VARIABLE_SIZE {
                            return Err(format!(
                                "formatted value exceeds the maximum size of {} bytes.",
                                super::MAX_VARIABLE_SIZE
                            )
                            .into());
                        }

                        result.push_str(value);

                        Ok(())
                    }

                    fn push_within_limit(
                        result: &mut compact_str::CompactString,
                        value: char,
                    ) -> Result<(), Cow<'static, str>> {
                        let mut buffer = [0u8; 4];

                        push_str_within_limit(result, value.encode_utf8(&mut buffer))
                    }

                    while let Some(ch) = chars.next() {
                        if ch != '{' || chars.peek() != Some(&'{') {
                            push_within_limit(&mut result, ch)?;
                            continue;
                        }

                        chars.next();

                        let mut var_name = String::new();
                        let mut found_closing = false;

                        while let Some(inner_ch) = chars.next() {
                            if inner_ch == '}' && chars.peek() == Some(&'}') {
                                chars.next();
                                found_closing = true;
                                break;
                            }

                            var_name.push(inner_ch);
                        }

                        match execution_context
                            .get_variable_by_str(var_name.trim())
                            .filter(|_| found_closing)
                        {
                            Some(value) => push_str_within_limit(&mut result, value.as_str())?,
                            None => {
                                push_str_within_limit(&mut result, "{{")?;
                                push_str_within_limit(&mut result, &var_name)?;

                                if found_closing {
                                    push_str_within_limit(&mut result, "}}")?;
                                }
                            }
                        }
                    }

                    Ok(result)
                }

                let result = format_value(format, execution_context)?;

                execution_context.store_variable(output_into, result)?;
            }
            ScheduleAction::MatchRegex {
                input,
                regex,
                output_into,
            } => {
                let input = execution_context
                    .resolve_required(input, "input")?
                    .to_string();

                let Some(matches) = regex.captures(&input) else {
                    return Ok(());
                };

                for (group_match, output_into) in matches.iter().skip(1).zip(output_into.iter()) {
                    let (Some(group_match), Some(output_into)) = (group_match, output_into) else {
                        continue;
                    };

                    execution_context
                        .store_variable(output_into, group_match.as_str().to_compact_string())?;
                }
            }
            ScheduleAction::WaitForConsoleLine {
                contains,
                case_insensitive,
                timeout,
                output_into,
                ..
            } => {
                let mut stdout = match server.get_stdout_lines().await {
                    Some(stdout) => stdout,
                    None => {
                        return Err("unable to get server stdout, is the server offline?".into());
                    }
                };

                let contains = execution_context.resolve_required(contains, "contains")?;

                let line_finder = async {
                    if *case_insensitive {
                        let contains = contains.to_lowercase();

                        while let Ok(line) = stdout.recv().await {
                            if line.to_lowercase().contains(&*contains) {
                                return Some(line.to_compact_string());
                            }
                        }
                    } else {
                        while let Ok(line) = stdout.recv().await {
                            if line.contains(&**contains) {
                                return Some(line.to_compact_string());
                            }
                        }
                    }

                    None
                };

                if let Ok(line) =
                    tokio::time::timeout(std::time::Duration::from_millis(*timeout), line_finder)
                        .await
                {
                    if let Some(output_into) = output_into
                        && let Some(line) = line
                    {
                        execution_context.store_variable(output_into, line)?;
                    }

                    return Ok(());
                }

                return Err("timeout while waiting for matching console output.".into());
            }
            ScheduleAction::SendPower { action, .. } => {
                match server.checked_power_action(*action).await {
                    Ok(()) => {
                        server.activity.log_activity(Activity {
                            event: action.activity_event(),
                            user: None,
                            ip: None,
                            metadata: None,
                            schedule: Some(execution_context.schedule_uuid),
                            timestamp: jiff::Timestamp::now(),
                        });
                    }
                    Err(
                        crate::server::PowerActionError::User(message)
                        | crate::server::PowerActionError::Reported(message),
                    ) => {
                        return Err(crate::utils::lowercase_first_ascii(message));
                    }
                    Err(crate::server::PowerActionError::Internal(_)) => {
                        return Err(format!(
                            "an unexpected error occurred while trying to {} the server.",
                            action.to_str()
                        )
                        .into());
                    }
                }
            }
            ScheduleAction::SendCommand { command, .. } => {
                if server.state.get_state() == crate::server::state::ServerState::Offline {
                    return Err("server is not running.".into());
                }

                let command = execution_context.resolve_required(command, "command")?;

                if server
                    .send_stdin(format!("{command}\n").into())
                    .await
                    .is_ok()
                {
                    server.activity.log_activity(Activity {
                        event: ActivityEvent::ConsoleCommand,
                        user: None,
                        ip: None,
                        metadata: Some(serde_json::json!({
                            "command": command,
                        })),
                        schedule: Some(execution_context.schedule_uuid),
                        timestamp: jiff::Timestamp::now(),
                    });
                }
            }
            ScheduleAction::CreateBackup {
                foreground,
                name,
                backup_group_uuid,
                ignored_files,
                output_into,
                ..
            } => {
                let name = execution_context
                    .resolve_optional(name.as_ref(), "name")?
                    .map(|name| name.as_str());

                let (adapter, uuid, forced_ignore) = match state
                    .config
                    .client
                    .create_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        name,
                        *backup_group_uuid,
                        ignored_files,
                    )
                    .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to create backup: {:#?}",
                            err
                        );

                        return Err(crate::remote::ApiError::message_or(
                            &err,
                            "failed to create backup",
                        ));
                    }
                };

                if state.backup_manager.fast_contains(server, uuid).await {
                    return Err("backup already exists".into());
                }

                if let Some(output_into) = output_into {
                    execution_context.store_variable(output_into, uuid.to_compact_string())?;
                }

                let thread = tokio::spawn({
                    let state = Arc::clone(state);
                    let ignored_files = ignored_files.join_compact("\n");
                    let server = server.clone();

                    async move {
                        if let Err(err) = state
                            .backup_manager
                            .create(adapter, &server, uuid, ignored_files, forced_ignore)
                            .await
                        {
                            tracing::error!(
                                "failed to create backup {} (adapter = {:?}) for {}: {}",
                                uuid,
                                adapter,
                                server.uuid,
                                err
                            );

                            return Err("failed to create backup".into());
                        }

                        Ok::<_, Cow<'static, str>>(())
                    }
                });

                if *foreground && let Ok(Err(err)) = thread.await {
                    return Err(err);
                }
            }
            ScheduleAction::RestoreBackup {
                truncate_directory,
                restore_startup,
                backup,
                ..
            } => {
                let selector = backup.resolve(execution_context)?;

                let (adapter, uuid, download_url) = match state
                    .config
                    .client
                    .restore_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        &selector,
                        *truncate_directory,
                        *restore_startup,
                    )
                    .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to request backup restore: {:#?}",
                            err
                        );

                        return Err(crate::remote::ApiError::message_or(
                            &err,
                            "failed to request backup restore",
                        ));
                    }
                };

                let backup = match state
                    .backup_manager
                    .find_adapter(state, adapter, uuid)
                    .await
                {
                    Ok(backup) => backup,
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            backup = %uuid,
                            "failed to find backup: {:#?}",
                            err
                        );

                        None
                    }
                };

                let backup = match backup {
                    Some(backup) => backup,
                    None => {
                        if let Err(err) = state
                            .config
                            .client
                            .set_backup_restore_status(server.uuid, uuid, false)
                            .await
                        {
                            tracing::error!(
                                server = %server.uuid,
                                backup = %uuid,
                                "failed to reset backup restore status: {:#?}",
                                err
                            );
                        }

                        return Err("backup not found".into());
                    }
                };

                let truncate_directory = *truncate_directory;
                let thread = tokio::spawn({
                    let state = Arc::clone(state);
                    let server = server.clone();

                    async move {
                        if let Err(err) = state
                            .backup_manager
                            .restore(&backup, &server, truncate_directory, download_url)
                            .await
                        {
                            tracing::error!(
                                "failed to restore backup {} (adapter = {:?}) for {}: {}",
                                uuid,
                                adapter,
                                server.uuid,
                                err
                            );

                            return Err("failed to restore backup".into());
                        }

                        Ok::<_, Cow<'static, str>>(())
                    }
                });

                match thread.await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(err),
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            backup = %uuid,
                            "failed to restore backup: {:#?}",
                            err
                        );

                        return Err("failed to restore backup".into());
                    }
                }
            }
            ScheduleAction::DeleteBackup { backup, .. } => {
                let selector = backup.resolve(execution_context)?;

                if let Err(err) = state
                    .config
                    .client
                    .delete_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        &selector,
                    )
                    .await
                {
                    tracing::error!(
                        server = %server.uuid,
                        "failed to delete backup: {:#?}",
                        err
                    );

                    return Err(crate::remote::ApiError::message_or(
                        &err,
                        "failed to delete backup",
                    ));
                }
            }
            ScheduleAction::MoveBackup {
                backup,
                backup_group_uuid,
                ..
            } => {
                let selector = backup.resolve(execution_context)?;

                if let Err(err) = state
                    .config
                    .client
                    .move_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        &selector,
                        *backup_group_uuid,
                    )
                    .await
                {
                    tracing::error!(
                        server = %server.uuid,
                        "failed to move backup: {:#?}",
                        err
                    );

                    return Err(crate::remote::ApiError::message_or(
                        &err,
                        "failed to move backup",
                    ));
                }
            }
            ScheduleAction::CreateDatabaseBackup {
                foreground,
                name,
                database_instance_uuid,
                backup_group_uuid,
                output_into,
                ..
            } => {
                let name = execution_context
                    .resolve_optional(name.as_ref(), "name")?
                    .map(|name| name.as_str());

                let (adapter, uuid, extension) = match state
                    .config
                    .client
                    .create_database_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        *database_instance_uuid,
                        name,
                        *backup_group_uuid,
                    )
                    .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to create database backup: {:#?}",
                            err
                        );

                        return Err(crate::remote::ApiError::message_or(
                            &err,
                            "failed to create database backup",
                        ));
                    }
                };

                if state.backup_manager.fast_contains(server, uuid).await {
                    return Err("backup already exists".into());
                }

                if let Some(output_into) = output_into {
                    execution_context.store_variable(output_into, uuid.to_compact_string())?;
                }

                let thread = tokio::spawn({
                    let state = Arc::clone(state);
                    let server = server.clone();
                    let database_instance_uuid = *database_instance_uuid;

                    async move {
                        if let Err(err) = state
                            .backup_manager
                            .create_database(
                                adapter,
                                &server,
                                uuid,
                                database_instance_uuid,
                                &extension,
                            )
                            .await
                        {
                            tracing::error!(
                                "failed to create database backup {} (adapter = {:?}) for {}: {:#}",
                                uuid,
                                adapter,
                                server.uuid,
                                err
                            );

                            return Err("failed to create database backup".into());
                        }

                        Ok::<_, Cow<'static, str>>(())
                    }
                });

                if *foreground && let Ok(Err(err)) = thread.await {
                    return Err(err);
                }
            }
            ScheduleAction::DeleteDatabaseBackup {
                backup,
                database_instance_uuid,
                ..
            } => {
                let selector = backup.resolve(execution_context)?;

                if let Err(err) = state
                    .config
                    .client
                    .delete_database_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        &selector,
                        *database_instance_uuid,
                    )
                    .await
                {
                    tracing::error!(
                        server = %server.uuid,
                        "failed to delete database backup: {:#?}",
                        err
                    );

                    return Err(crate::remote::ApiError::message_or(
                        &err,
                        "failed to delete database backup",
                    ));
                }
            }
            ScheduleAction::MoveDatabaseBackup {
                backup,
                database_instance_uuid,
                backup_group_uuid,
                ..
            } => {
                let selector = backup.resolve(execution_context)?;

                if let Err(err) = state
                    .config
                    .client
                    .move_database_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        &selector,
                        *backup_group_uuid,
                        *database_instance_uuid,
                    )
                    .await
                {
                    tracing::error!(
                        server = %server.uuid,
                        "failed to move database backup: {:#?}",
                        err
                    );

                    return Err(crate::remote::ApiError::message_or(
                        &err,
                        "failed to move database backup",
                    ));
                }
            }
            ScheduleAction::RestoreDatabaseBackup {
                backup,
                source_database_instance_uuid,
                database_instance_uuid,
                ..
            } => {
                let selector = backup.resolve(execution_context)?;
                let request_uuid = uuid::Uuid::new_v4();
                let restore_waiter = state.backup_manager.subscribe_database_backup_restores();

                let (uuid, database_instance_uuid) = match state
                    .config
                    .client
                    .restore_database_backup(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        &selector,
                        *source_database_instance_uuid,
                        *database_instance_uuid,
                        request_uuid,
                    )
                    .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to request database backup restore: {:#?}",
                            err
                        );

                        return Err(crate::remote::ApiError::message_or(
                            &err,
                            "failed to request database backup restore",
                        ));
                    }
                };

                tracing::info!(
                    server = %server.uuid,
                    backup = %uuid,
                    database_instance = %database_instance_uuid,
                    "requested database backup restore"
                );

                if let Err(err) = restore_waiter
                    .wait(request_uuid, std::time::Duration::from_secs(60))
                    .await
                {
                    tracing::error!(
                        server = %server.uuid,
                        backup = %uuid,
                        database_instance = %database_instance_uuid,
                        "failed to restore database backup: {:#?}",
                        err
                    );

                    return Err("failed to restore database backup".into());
                }
            }
            ScheduleAction::CreateDirectory { root, name, .. } => {
                let raw_root = execution_context.resolve_required(root, "root")?;
                let name = execution_context.resolve_required(name, "name")?;

                let (root, filesystem) = server
                    .filesystem
                    .resolve_writable_fs(server, raw_root)
                    .await;

                let metadata = filesystem.async_metadata(&root).await;
                if !metadata.map_or(true, |m| m.file_type.is_dir()) {
                    return Err("path is not a directory".into());
                }

                if filesystem.is_primary_server_fs()
                    && server
                        .filesystem
                        .async_is_ignored(&root, FileType::Dir)
                        .await
                {
                    return Err("path not found".into());
                }

                let destination = root.join(name);

                if filesystem.is_primary_server_fs()
                    && server
                        .filesystem
                        .async_is_ignored(&destination, FileType::Dir)
                        .await
                {
                    return Err("destination not found".into());
                }

                if let Err(err) = filesystem.async_create_dir_all(&destination, None).await {
                    tracing::error!(path = %destination.display(), "failed to create directory: {:?}", err);

                    return Err("failed to create directory".into());
                }

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FileCreateDirectory,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "directory": raw_root,
                        "name": name,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });
            }
            ScheduleAction::WriteFile {
                file: file_path,
                content,
                append,
                ..
            } => {
                let file_path = execution_context.resolve_required(file_path, "file")?;
                let content = execution_context.resolve_required(content, "content")?;

                let parent = match Path::new(&file_path).parent() {
                    Some(parent) => parent,
                    None => {
                        return Err("file has no parent".into());
                    }
                };

                let file_name = match Path::new(&file_path).file_name() {
                    Some(name) => name,
                    None => {
                        return Err("invalid file name".into());
                    }
                };

                let (root, filesystem) =
                    server.filesystem.resolve_writable_fs(server, &parent).await;
                let path = root.join(file_name);

                if filesystem.is_primary_server_fs()
                    && server
                        .filesystem
                        .async_is_ignored(parent, FileType::Dir)
                        .await
                {
                    return Err("parent directory not found".into());
                }

                if let Ok(metadata) = filesystem.async_metadata(&path).await
                    && !metadata.file_type.is_file()
                {
                    return Err("file is not a file".into());
                }

                if let Err(err) = server
                    .filesystem
                    .async_create_chowned_dir_all(parent, None)
                    .await
                {
                    tracing::error!(path = %parent.display(), "failed to create parent directory: {:?}", err);

                    return Err("failed to create parent directory".into());
                }

                let file = if *append {
                    let mut options = OpenOptions::new();
                    options.write(true).create(true).append(true);

                    filesystem
                        .async_open_file_with_options(&path, options)
                        .await
                        .map(|file| file as AsyncWritableFileStream)
                } else {
                    filesystem.async_create_file(&path).await
                };

                let mut file = match file {
                    Ok(file) => file,
                    Err(err) => {
                        tracing::error!(path = %path.display(), "failed to open file: {:?}", err);
                        return Err("failed to open file".into());
                    }
                };

                if let Err(err) = file.write_all(content.as_bytes()).await {
                    if err.kind() == std::io::ErrorKind::StorageFull {
                        return Err("failed to allocate space".into());
                    }

                    tracing::error!(path = %path.display(), "failed to write file: {:?}", err);
                    return Err("failed to write file".into());
                }
                if let Err(err) = file.shutdown().await {
                    if err.kind() == std::io::ErrorKind::StorageFull {
                        return Err("failed to allocate space".into());
                    }

                    tracing::error!(path = %path.display(), "failed to shutdown file: {:?}", err);
                    return Err("failed to shutdown file".into());
                }

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FileWrite,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "file": file_path,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });
            }
            ScheduleAction::CopyFile {
                foreground,
                file,
                destination,
                ..
            } => {
                let file = execution_context.resolve_required(file, "file")?;
                let destination = execution_context.resolve_required(destination, "destination")?;

                let parent = match Path::new(file).parent() {
                    Some(parent) => parent,
                    None => {
                        return Err("file has no parent".into());
                    }
                };

                let file_name = match Path::new(file).file_name() {
                    Some(name) => name,
                    None => {
                        return Err("invalid file name".into());
                    }
                };

                let (root, filesystem) =
                    server.filesystem.resolve_readable_fs(server, parent).await;
                let path = root.join(file_name);

                let (metadata, path) = match resolve_copy_source(&*filesystem, &path).await {
                    Ok((metadata, source)) if metadata.file_type.is_file() => (metadata, source),
                    _ => {
                        return Err("file not found".into());
                    }
                };

                if filesystem.is_primary_server_fs()
                    && server
                        .filesystem
                        .async_is_ignored(parent, FileType::Dir)
                        .await
                {
                    return Err("parent directory not found".into());
                }

                let file_name = parent.join(destination);
                let destination_parent = match file_name.parent() {
                    Some(parent) => parent,
                    None => {
                        return Err("destination has no parent".into());
                    }
                };
                let destination_file_name = match file_name.file_name() {
                    Some(name) => name,
                    None => {
                        return Err("invalid destination file name".into());
                    }
                };

                let (destination_path, destination_filesystem) = server
                    .filesystem
                    .resolve_writable_fs(server, destination_parent)
                    .await;
                let destination_path = server
                    .filesystem
                    .relative_path(&destination_path.join(destination_file_name));

                if destination_filesystem.is_primary_server_fs()
                    && server
                        .filesystem
                        .async_is_ignored(&destination_path, metadata.file_type)
                        .await
                {
                    return Err("destination file not found".into());
                }

                let bytes_processed = Arc::new(AtomicU64::new(0));
                let bytes_total = Arc::new(AtomicU64::new(metadata.size));
                let files_processed = Arc::new(AtomicU64::new(0));

                let (_, task) = server
                    .filesystem
                    .operations
                    .add_operation(
                        crate::server::filesystem::operations::FilesystemOperation::Copy {
                            path: path.clone(),
                            destination_path: file_name,
                            start_time: jiff::Timestamp::now(),
                            bytes_processed: bytes_processed.clone(),
                            bytes_total: bytes_total.clone(),
                            files_processed: files_processed.clone(),
                        },
                        {
                            let server = server.clone();
                            let destination_path = destination_path.clone();
                            let destination_filesystem = destination_filesystem.clone();

                            async move {
                                server
                                    .filesystem
                                    .copy_path(
                                        crate::server::filesystem::archive::create::ArchiveProgress::new(
                                            bytes_processed,
                                            files_processed,
                                        ),
                                        &server,
                                        metadata,
                                        path,
                                        filesystem.clone(),
                                        destination_path,
                                        destination_filesystem,
                                    )
                                    .await?;

                                Ok(())
                            }
                        },
                    )
                    .await
                    .map_err(|err| err.to_string())?;

                if *foreground {
                    crate::server::filesystem::operations::await_operation(
                        task,
                        "file copy aborted by another source",
                        "failed to copy file",
                        |err| {
                            tracing::error!(
                                server = %server.uuid,
                                root = %root.display(),
                                "failed to copy file: {:#?}",
                                err,
                            )
                        },
                    )
                    .await?;
                }

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FileCopy,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "file": file,
                        "name": destination,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });
            }
            ScheduleAction::DeleteFiles {
                trash,
                wildcards,
                root,
                files,
                ..
            } => {
                let raw_root = execution_context.resolve_required(root, "root")?;

                let trash = *trash && server.filesystem.trash.is_enabled();
                let sources = if *wildcards {
                    wildcard::expand_removable(
                        server,
                        Path::new(&raw_root),
                        files,
                        &RequestIgnored::default(),
                    )
                    .await
                    .map_err(|err| wildcard_error(server, err))?
                } else {
                    for file in files {
                        if server
                            .filesystem
                            .async_is_protected_path(&Path::new(&raw_root).join(file))
                            .await
                        {
                            return Err(VIRTUAL_PATH_MESSAGE.into());
                        }
                    }

                    files.iter().map(PathBuf::from).collect()
                };

                for file in &sources {
                    let (source, filesystem) = server
                        .filesystem
                        .resolve_writable_fs(server, Path::new(&raw_root).join(file))
                        .await;
                    if source.as_os_str().is_empty() || source == Path::new(&raw_root) {
                        continue;
                    }

                    let metadata = match filesystem.async_symlink_metadata(&source).await {
                        Ok(metadata) => metadata,
                        Err(_) => continue,
                    };

                    let ignored = RequestIgnored::default();
                    let source = if filesystem.is_primary_server_fs() {
                        server.filesystem.async_canonicalize_parent(&source).await
                    } else {
                        source
                    };
                    if filesystem.is_primary_server_fs()
                        && (ignored
                            .is_ignored_resolved_parent(server, &source, metadata.file_type)
                            .await
                            || ignored
                                .contains_ignored(server, metadata.file_type, &source, &[&source])
                                .await)
                    {
                        continue;
                    }

                    let result = if filesystem.is_primary_server_fs() {
                        if trash {
                            server
                                .filesystem
                                .trash
                                .trash(server, &source, TrashSource::Schedule)
                                .await
                                .map(drop)
                        } else {
                            server.filesystem.truncate_path(&source).await
                        }
                    } else if metadata.file_type.is_dir() {
                        if filesystem.async_holds_ignored(&source, &[]).await {
                            continue;
                        }

                        filesystem.async_remove_dir_all(&source).await
                    } else {
                        filesystem.async_remove_file(&source).await
                    };

                    if let Err(err) = result {
                        tracing::error!(
                            server = %server.uuid,
                            path = %source.display(),
                            "failed to delete file: {:#?}",
                            err
                        );

                        return Err(format!("failed to delete `{}`", file.display()).into());
                    }
                }

                server.activity.log_activity(Activity {
                    event: if trash {
                        ActivityEvent::FileTrash
                    } else {
                        ActivityEvent::FileDelete
                    },
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "directory": raw_root,
                        "files": files,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });
            }
            ScheduleAction::RenameFiles { root, files, .. } => {
                let raw_root = Path::new(execution_context.resolve_required(root, "root")?);

                let (root, filesystem) = server
                    .filesystem
                    .resolve_writable_fs(server, &raw_root)
                    .await;

                for file in files {
                    let from = root.join(&file.from);
                    if from == root {
                        continue;
                    }

                    let to = root.join(&file.to);
                    if to == root {
                        continue;
                    }

                    if from == to {
                        continue;
                    }

                    let from_metadata = match filesystem.async_symlink_metadata(&from).await {
                        Ok(metadata) => metadata,
                        Err(_) => continue,
                    };

                    let ignored = RequestIgnored::default();
                    let (from, to) = if filesystem.is_primary_server_fs() {
                        if ignored
                            .is_ignored(server, &to, from_metadata.file_type)
                            .await
                        {
                            continue;
                        }

                        (
                            server.filesystem.async_canonicalize_parent(&from).await,
                            server.filesystem.async_canonicalize_parent(&to).await,
                        )
                    } else {
                        (from, to)
                    };

                    if filesystem.async_metadata(&to).await.is_ok()
                        || (filesystem.is_primary_server_fs()
                            && (ignored
                                .is_ignored_resolved_parent(server, &from, from_metadata.file_type)
                                .await
                                || ignored
                                    .is_ignored_resolved(server, &to, from_metadata.file_type)
                                    .await))
                    {
                        continue;
                    }

                    let holds_ignored = if filesystem.is_primary_server_fs() {
                        ignored
                            .contains_ignored(server, from_metadata.file_type, &from, &[&from, &to])
                            .await
                    } else {
                        from_metadata.file_type.is_dir()
                            && filesystem.async_holds_ignored(&from, &[&to]).await
                    };
                    if holds_ignored {
                        continue;
                    }

                    let result = if filesystem.is_primary_server_fs() {
                        server
                            .filesystem
                            .rename_path(from, to, RenameParents::Create)
                            .await
                    } else {
                        filesystem
                            .async_rename(&from, &to, from_metadata.file_type)
                            .await
                    };

                    if let Err(err) = result {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to rename file: {:#?}",
                            err
                        );

                        return Err(
                            format!("failed to rename `{}` to `{}`", file.from, file.to).into()
                        );
                    }
                }

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FileRename,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "directory": raw_root,
                        "files": files,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });
            }
            ScheduleAction::CompressFiles {
                foreground,
                wildcards,
                root,
                files,
                format,
                name,
                ..
            } => {
                let raw_root = execution_context.resolve_required(root, "root")?;
                let name = execution_context.resolve_required(name, "name")?;

                let (root, filesystem) = server
                    .filesystem
                    .resolve_readable_fs(server, Path::new(&raw_root))
                    .await;

                let metadata = filesystem.async_symlink_metadata(&root).await;
                if !metadata.map_or(true, |m| m.file_type.is_dir()) {
                    return Err("root is not a directory".into());
                }

                let file_name = root.join(name);

                let parent = match file_name.parent() {
                    Some(parent) => parent,
                    None => {
                        return Err("file has no parent".into());
                    }
                };

                let file_name = match file_name.file_name() {
                    Some(name) => name,
                    None => {
                        return Err("invalid file name".into());
                    }
                };

                let (destination_root, destination_filesystem) =
                    server.filesystem.resolve_writable_fs(server, parent).await;
                let destination_path = destination_root.join(file_name);

                if destination_filesystem.is_primary_server_fs()
                    && server
                        .filesystem
                        .async_is_ignored(&destination_path, FileType::File)
                        .await
                {
                    return Err("file not found".into());
                }

                let excluded_destination = destination_filesystem
                    .is_primary_server_fs()
                    .then(|| destination_path.clone());

                let sources = if *wildcards {
                    wildcard::expand_archivable(
                        &filesystem,
                        &root,
                        files,
                        excluded_destination.as_deref(),
                    )
                    .await
                    .map_err(|err| wildcard_error(server, err))?
                } else {
                    files.iter().map(PathBuf::from).collect()
                };

                let bytes_processed = Arc::new(AtomicU64::new(0));
                let bytes_total = Arc::new(AtomicU64::new(0));
                let files_processed = Arc::new(AtomicU64::new(0));

                let (_, task) = server
                    .filesystem
                    .operations
                    .add_operation(
                        crate::server::filesystem::operations::FilesystemOperation::Compress {
                            path: PathBuf::from(&raw_root),
                            files: files.iter().map(PathBuf::from).collect(),
                            destination_path: PathBuf::from(&raw_root).join(file_name),
                            start_time: jiff::Timestamp::now(),
                            bytes_processed: bytes_processed.clone(),
                            bytes_total: bytes_total.clone(),
                            files_processed: files_processed.clone(),
                        },
                        {
                            let state = state.clone();
                            let root = root.clone();
                            let format = *format;
                            let server = server.clone();
                            let filesystem = filesystem.clone();
                            let destination_path = destination_path.clone();
                            let destination_filesystem = destination_filesystem.clone();

                            async move {
                                let mut ignored: IsIgnoredFn =
                                    server.filesystem.get_ignored().into();
                                if let Some(excluded_destination) = excluded_destination {
                                    ignored = ignored.excluding(excluded_destination);
                                }

                                let writer = tokio::task::spawn_blocking(move || {
                                    destination_filesystem.create_seekable_file(&destination_path)
                                })
                                .await??;

                                let total_size = crate::server::filesystem::virtualfs::total_size(
                                    filesystem.clone(),
                                    sources.iter().map(|source| root.join(source)).collect(),
                                )
                                .await?;

                                bytes_total.store(total_size, std::sync::atomic::Ordering::Relaxed);

                                crate::server::filesystem::archive::create::create_archive(
                                    format,
                                    server.filesystem.clone(),
                                    writer,
                                    &root,
                                    sources,
                                    crate::server::filesystem::archive::create::ArchiveProgress::new(bytes_processed.clone(), files_processed.clone()),
                                    ignored,
                                    state.config.load().system.backups.compression_level,
                                    state.config.load().api.file_compression_threads,
                                )
                                .await?;

                                Ok(())
                            }
                        },
                    )
                    .await
                    .map_err(|err| err.to_string())?;

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FileCompress,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "directory": raw_root,
                        "name": name,
                        "files": files,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });

                if *foreground {
                    crate::server::filesystem::operations::await_operation(
                        task,
                        "archive compression aborted by another source",
                        "failed to compress files",
                        |err| {
                            tracing::error!(
                                server = %server.uuid,
                                root = %root.display(),
                                "failed to compress files: {:#?}",
                                err,
                            )
                        },
                    )
                    .await?;
                }
            }
            ScheduleAction::DecompressFile {
                foreground,
                root,
                file,
                ..
            } => {
                let root = execution_context.resolve_required(root, "root")?;
                let file = execution_context.resolve_required(file, "file")?;

                let root = match server.filesystem.async_canonicalize(root).await {
                    Ok(path) => path,
                    Err(_) => {
                        return Err("root not found".into());
                    }
                };

                let metadata = server.filesystem.async_metadata(&root).await;
                if !metadata.map(|m| m.is_dir()).unwrap_or(true) {
                    return Err("root is not a directory".into());
                }

                let source = root.join(file);

                let source_type = server.filesystem.probe_file_type(&source).await;
                let resolved_source = server
                    .filesystem
                    .async_canonicalize(&source)
                    .await
                    .unwrap_or_else(|_| source.clone());

                let ignored = RequestIgnored::default();
                if ignored.is_ignored(server, &source, source_type).await
                    || ignored
                        .is_ignored(server, &resolved_source, source_type)
                        .await
                {
                    return Err("file not found".into());
                }

                let archive = match crate::server::filesystem::archive::Archive::open(
                    server.clone(),
                    source.clone(),
                    resolved_source,
                )
                .await
                {
                    Ok(archive) => archive,
                    Err(err) => {
                        return Err(format!("failed to open archive: {err}").into());
                    }
                };

                let (destination_root, destination_filesystem) =
                    server.filesystem.resolve_writable_fs(server, &root).await;

                let bytes_processed = Arc::new(AtomicU64::new(0));
                let bytes_total = Arc::new(AtomicU64::new(0));
                let files_processed = Arc::new(AtomicU64::new(0));

                let (_, task) = server
                    .filesystem
                    .operations
                    .add_operation(
                        crate::server::filesystem::operations::FilesystemOperation::Decompress {
                            path: source.clone(),
                            destination_path: root.clone(),
                            start_time: jiff::Timestamp::now(),
                            bytes_processed: bytes_processed.clone(),
                            bytes_total: bytes_total.clone(),
                            files_processed: files_processed.clone(),
                        },
                        async move {
                            archive
                                .extract(
                                    destination_root,
                                    destination_filesystem,
                                    crate::server::filesystem::archive::create::ArchiveProgress::new(
                                        bytes_processed,
                                        files_processed,
                                    ),
                                    Some(bytes_total),
                                    crate::server::filesystem::archive::ExtractOptions::default(),
                                )
                                .await
                        },
                    )
                    .await
                    .map_err(|err| err.to_string())?;

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FileDecompress,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "directory": root.display().to_string(),
                        "file": file,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });

                if *foreground {
                    crate::server::filesystem::operations::await_operation(
                        task,
                        "archive decompression aborted by another source",
                        "failed to decompress file",
                        |err| {
                            tracing::error!(
                                server = %server.uuid,
                                path = %source.display(),
                                "failed to decompress file: {:#?}",
                                err,
                            )
                        },
                    )
                    .await?;
                }
            }
            ScheduleAction::PatchFiles {
                root,
                format,
                patch,
                file,
                strip,
                ..
            } => {
                let root = execution_context.resolve_required(root, "root")?;
                let patch = execution_context.resolve_required(patch, "patch")?;
                let file = match file {
                    Some(file) => Some(execution_context.resolve_required(file, "file")?.as_str()),
                    None => None,
                };

                let ignored = RequestIgnored::default();
                let result = async {
                    let contents =
                        Patch::read_file(server, Path::new(root), Path::new(patch), &ignored)
                            .await?;

                    Patch::parse(*format, &contents, file, *strip)?
                        .apply(server, Path::new(root), &ignored, None)
                        .await
                }
                .await;

                match result {
                    Ok(_) => {}
                    Err(PatchError::Internal(err)) => {
                        tracing::error!(server = %server.uuid, "failed to patch files: {:#?}", err);
                        return Err("failed to patch files".into());
                    }
                    Err(err) => return Err(err.to_string().into()),
                }

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FilePatch,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "directory": root,
                        "patch": patch,
                        "file": file,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });
            }
            ScheduleAction::PullFile {
                foreground,
                root,
                url,
                file_name,
                use_header,
                ..
            } => {
                let raw_root = execution_context.resolve_required(root, "root")?;
                let url = execution_context
                    .resolve_required(url, "url")?
                    .to_compact_string();
                let file_name = execution_context
                    .resolve_optional(file_name.as_ref(), "file_name")?
                    .map(|file_name| file_name.to_compact_string());

                if state.config.load().api.disable_remote_download {
                    return Err("remote pulling is disabled".into());
                }

                let (root, filesystem) = server
                    .filesystem
                    .resolve_writable_fs(server, raw_root)
                    .await;

                let metadata = filesystem.async_symlink_metadata(&root).await;
                if !metadata.map_or(true, |m| m.file_type.is_dir()) {
                    return Err("root is not a directory".into());
                }

                if filesystem.is_primary_server_fs()
                    && server
                        .filesystem
                        .async_is_ignored(&root, FileType::Dir)
                        .await
                {
                    return Err("root not found".into());
                }

                if let Err(err) = filesystem.async_create_dir_all(&root, None).await {
                    tracing::error!(path = %root.display(), "failed to create directory: {:?}", err);

                    return Err("failed to create directory".into());
                }

                let mut download = match crate::server::filesystem::pull::Download::new(
                    server.clone(),
                    filesystem,
                    &root,
                    file_name,
                    url.clone(),
                    *use_header,
                )
                .await
                {
                    Ok(download) => download,
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to create pull: {:?}",
                            err,
                        );

                        return Err(format!("failed to create pull: {err}").into());
                    }
                };

                let (_, task) = match download.start().await {
                    Ok(started) => started,
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to start pull: {:?}",
                            err,
                        );

                        return Err(format!("failed to start pull: {err}").into());
                    }
                };

                server.activity.log_activity(Activity {
                    event: ActivityEvent::FilePull,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "directory": raw_root,
                        "url": url,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });

                if *foreground {
                    crate::server::filesystem::operations::await_operation(
                        task,
                        "pull aborted by another source",
                        "failed to pull file",
                        |err| {
                            tracing::error!(
                                server = %server.uuid,
                                root = %root.display(),
                                "failed to pull file: {:#?}",
                                err,
                            )
                        },
                    )
                    .await?;
                }
            }
            ScheduleAction::UpdateStartupVariable {
                env_variable,
                value,
                ..
            } => {
                let env_variable =
                    execution_context.resolve_required(env_variable, "env_variable")?;
                let value = execution_context.resolve_required(value, "value")?;

                match state
                    .config
                    .client
                    .set_server_startup_variable(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        env_variable,
                        value,
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to set server startup variable: {:#?}",
                            err
                        );

                        return Err(crate::remote::ApiError::message_or(
                            &err,
                            "failed to set server startup variable",
                        ));
                    }
                };
            }
            ScheduleAction::UpdateStartupCommand { command, .. } => {
                let command = execution_context.resolve_required(command, "command")?;

                match state
                    .config
                    .client
                    .set_server_startup_command(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        command,
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to set server startup command: {:#?}",
                            err
                        );

                        return Err(crate::remote::ApiError::message_or(
                            &err,
                            "failed to set server startup command",
                        ));
                    }
                };
            }
            ScheduleAction::UpdateStartupDockerImage { image, .. } => {
                let image = execution_context.resolve_required(image, "image")?;

                match state
                    .config
                    .client
                    .set_server_startup_docker_image(
                        server.uuid,
                        Some(execution_context.schedule_uuid),
                        image,
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(err) => {
                        tracing::error!(
                            server = %server.uuid,
                            "failed to set server startup docker image: {:#?}",
                            err
                        );

                        return Err(crate::remote::ApiError::message_or(
                            &err,
                            "failed to set server startup docker image",
                        ));
                    }
                };
            }
            ScheduleAction::HttpRequest {
                method,
                url,
                headers,
                body,
                timeout,
                ignore_error_status,
                output_status_into,
                output_body_into,
                ..
            } => {
                let mut resolved_headers = Vec::with_capacity(headers.len());
                for header in headers {
                    let value = execution_context.resolve_required(&header.value, &header.name)?;
                    resolved_headers.push((header.name.clone(), value.clone()));
                }

                let resolved_body = execution_context
                    .resolve_optional(body.as_ref(), "body")?
                    .map(|body| body.as_str());

                let outcome = super::http::execute(
                    &state.config,
                    server.uuid,
                    super::http::HttpRequestOptions {
                        method: (*method).into(),
                        url,
                        headers: resolved_headers
                            .iter()
                            .map(|(name, value)| (name.as_str(), value.as_str()))
                            .collect(),
                        body: resolved_body,
                        timeout: std::time::Duration::from_millis(*timeout),
                        capture_body: output_body_into.is_some(),
                    },
                )
                .await?;

                server.activity.log_activity(Activity {
                    event: ActivityEvent::ScheduleHttpRequest,
                    user: None,
                    ip: None,
                    metadata: Some(serde_json::json!({
                        "method": method,
                        "host": outcome.host,
                        "status": outcome.status,
                    })),
                    schedule: Some(execution_context.schedule_uuid),
                    timestamp: jiff::Timestamp::now(),
                });

                if let Some(output_into) = output_status_into {
                    execution_context
                        .store_variable(output_into, outcome.status.to_compact_string())?;
                }

                if let Some(output_into) = output_body_into
                    && let Some(body) = outcome.body
                {
                    execution_context.store_variable(output_into, body)?;
                }

                if !ignore_error_status && !(200..400).contains(&outcome.status) {
                    return Err(
                        format!("the http request returned status {}.", outcome.status).into(),
                    );
                }
            }
        }

        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::server::{Server, schedule::ScheduleExecutionContext};

    fn raw(value: &str) -> ScheduleDynamicParameter {
        ScheduleDynamicParameter::Raw(value.into())
    }

    fn holders(dir: &Path, needle: &[u8]) -> Result<Vec<PathBuf>, anyhow::Error> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;

            if file_type.is_dir() {
                found.extend(holders(&entry.path(), needle)?);
            } else if file_type.is_file()
                && std::fs::read(entry.path())?
                    .windows(needle.len())
                    .any(|window| window == needle)
            {
                found.push(entry.path());
            }
        }

        Ok(found)
    }

    fn delete(trash: bool, root: &str, files: &[&str]) -> ScheduleAction {
        ScheduleAction::DeleteFiles {
            ignore_failure: false,
            trash,
            wildcards: true,
            root: raw(root),
            files: files.iter().map(|file| (*file).into()).collect(),
        }
    }

    fn compress(files: &[&str], format: ArchiveFormat, name: &str) -> ScheduleAction {
        ScheduleAction::CompressFiles {
            ignore_failure: false,
            foreground: true,
            wildcards: true,
            root: raw("/"),
            files: files.iter().map(|file| (*file).into()).collect(),
            format,
            name: raw(name),
        }
    }

    async fn execute(server: &Server, action: &ScheduleAction) -> Result<(), anyhow::Error> {
        action
            .execute(
                &server.app_state,
                server,
                &mut ScheduleExecutionContext::new(uuid::Uuid::new_v4()),
            )
            .await
            .map_err(|err| anyhow::anyhow!("{err}"))
    }

    async fn mount_mods(server: &Server) -> Result<tempfile::TempDir, anyhow::Error> {
        let source = tempfile::tempdir()?;
        std::fs::create_dir(source.path().join("sub"))?;
        std::fs::write(source.path().join("sub/nested.jar"), "nested jar")?;
        std::fs::write(source.path().join("top.jar"), "top jar")?;
        std::fs::create_dir_all(server.filesystem.base_path.join("game/mods"))?;

        let source_path: compact_str::CompactString = source.path().to_string_lossy().into();
        server
            .app_state
            .config
            .mutate_in_place_for_testing()
            .allowed_mounts = vec![source_path.clone()];
        let mount = crate::server::configuration::Mount {
            default: false,
            target: "/home/container/game/mods".into(),
            source: source_path,
            read_only: false,
        };
        server
            .configuration
            .write()
            .await
            .mounts
            .push(mount.clone());
        server.filesystem.update_mounts(&[mount]);

        Ok(source)
    }

    // ScheduleAction::execute
    #[test]
    fn file_actions_cannot_take_denied_files_through_a_symlinked_directory()
    -> Result<(), anyhow::Error> {
        let actions: [(&str, fn(&str) -> ScheduleAction); 5] = [
            ("copy", |file| ScheduleAction::CopyFile {
                ignore_failure: false,
                foreground: true,
                file: raw(file),
                destination: raw("copied.txt"),
            }),
            ("rename", |file| ScheduleAction::RenameFiles {
                ignore_failure: false,
                root: raw("/"),
                files: vec![crate::models::RenameFile {
                    from: file.into(),
                    to: "renamed.txt".into(),
                }],
            }),
            ("compress", |file| ScheduleAction::CompressFiles {
                ignore_failure: false,
                foreground: true,
                wildcards: false,
                root: raw("/"),
                files: vec![file.into()],
                format: ArchiveFormat::Tar,
                name: raw("out.tar"),
            }),
            ("wildcard compress", |file| {
                compress(
                    &[&file.replace(".txt", ".*")],
                    ArchiveFormat::Tar,
                    "out.tar",
                )
            }),
            ("decompress", |file| ScheduleAction::DecompressFile {
                ignore_failure: false,
                foreground: true,
                root: raw("/"),
                file: raw(file),
            }),
        ];

        tokio_test::block_on(async {
            for (name, action) in actions {
                let (_temp, server) = Server::mock_in_tempdir().await;
                let root = server.filesystem.base_path.to_path_buf();
                std::fs::create_dir(root.join("secret"))?;
                std::fs::write(root.join("secret/key.txt"), "denied contents")?;
                std::fs::write(root.join("secret/ok.txt"), "allowed contents")?;
                std::os::unix::fs::symlink("secret", root.join("peek"))?;
                server.filesystem.update_ignored(&["/secret/key.txt"]).await;
                let mut context = ScheduleExecutionContext::new(uuid::Uuid::new_v4());

                // some actions skip a denied file instead of failing
                action("peek/key.txt")
                    .execute(&server.app_state, &server, &mut context)
                    .await
                    .ok();
                assert_eq!(
                    holders(&root, b"denied contents")?,
                    [root.join("secret/key.txt")],
                    "{name}"
                );

                action("peek/ok.txt")
                    .execute(&server.app_state, &server, &mut context)
                    .await
                    .map_err(|err| anyhow::anyhow!("{name}: {err}"))?;
                assert!(
                    holders(&root, b"allowed contents")?
                        .iter()
                        .any(|path| *path != root.join("secret/ok.txt")),
                    "{name}"
                );
            }

            Ok(())
        })
    }

    #[test]
    fn a_stored_step_without_wildcards_takes_names_literally() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            let (_temp, server) = Server::mock_in_tempdir().await;
            let root = server.filesystem.base_path.to_path_buf();
            std::fs::write(root.join("*"), "star")?;
            std::fs::write(root.join("keep.txt"), "keep")?;

            let action: ScheduleAction = serde_json::from_value(serde_json::json!({
                "type": "compress_files",
                "ignore_failure": false,
                "foreground": true,
                "root": "/",
                "files": ["*"],
                "format": "tar",
                "name": "out.tar",
            }))?;
            execute(&server, &action).await?;
            let mut archive = tar::Archive::new(std::fs::File::open(root.join("out.tar"))?);
            let mut names = Vec::new();
            for entry in archive.entries()? {
                names.push(entry?.path()?.into_owned());
            }
            assert_eq!(names, [PathBuf::from("*")]);

            let action: ScheduleAction = serde_json::from_value(serde_json::json!({
                "type": "delete_files",
                "root": "/",
                "files": ["*"],
            }))?;
            execute(&server, &action).await?;
            assert!(!root.join("*").exists());
            assert!(root.join("keep.txt").exists());

            Ok(())
        })
    }

    #[test]
    fn an_invalid_wildcard_fails_before_anything_is_deleted() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            let (_temp, server) = Server::mock_in_tempdir().await;
            let root = server.filesystem.base_path.to_path_buf();
            std::fs::create_dir(root.join("logs"))?;
            std::fs::write(root.join("logs/a.log"), "log")?;

            for invalid in ["../*", "logs/../*", "[ab"] {
                assert!(
                    execute(&server, &delete(false, "/", &["logs/*", invalid]))
                        .await
                        .is_err(),
                    "{invalid}"
                );
                assert!(root.join("logs/a.log").exists(), "{invalid}");
            }

            Ok(())
        })
    }

    #[test]
    fn wildcard_deletes_spare_protected_entries() -> Result<(), anyhow::Error> {
        let cases: &[&[&str]] = &[
            &["*"],
            &["**/*"],
            &["junk.txt", "game/*", "secret/*", "peek/*", ".trash/*"],
        ];

        tokio_test::block_on(async {
            for patterns in cases {
                let (_temp, server) = Server::mock_in_tempdir().await;
                let root = server.filesystem.base_path.to_path_buf();
                let source = mount_mods(&server).await?;
                std::fs::create_dir_all(root.join(".trash/entry"))?;
                std::fs::create_dir(root.join("secret"))?;
                std::fs::write(root.join(".trash/entry/old.txt"), "trashed")?;
                std::fs::write(root.join("secret/key.txt"), "denied")?;
                std::fs::write(root.join("junk.txt"), "junk")?;
                std::os::unix::fs::symlink("secret", root.join("peek"))?;
                server.filesystem.update_ignored(&["/secret/key.txt"]).await;

                execute(&server, &delete(false, "/", patterns)).await?;

                assert!(!root.join("junk.txt").exists(), "{patterns:?}");
                for kept in [
                    root.join("game/mods"),
                    root.join("secret/key.txt"),
                    root.join(".trash/entry/old.txt"),
                    source.path().join("top.jar"),
                    source.path().join("sub/nested.jar"),
                ] {
                    assert!(kept.exists(), "{patterns:?} {}", kept.display());
                }
            }

            Ok(())
        })
    }

    #[test]
    fn wildcard_deletes_work_inside_a_named_mount() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            for (dir, pattern) in [("/game/mods", "*.jar"), ("/", "game/mods/*.jar")] {
                let (_temp, server) = Server::mock_in_tempdir().await;
                let source = mount_mods(&server).await?;

                execute(&server, &delete(false, dir, &[pattern])).await?;

                assert!(!source.path().join("top.jar").exists(), "{dir} {pattern}");
                assert!(
                    source.path().join("sub/nested.jar").exists(),
                    "{dir} {pattern}"
                );
            }

            Ok(())
        })
    }

    #[test]
    fn deletes_naming_a_mount_leave_everything_in_place() -> Result<(), anyhow::Error> {
        let cases: &[(bool, &str, &[&str])] = &[
            (false, "/", &["junk.txt", "game/mods"]),
            (true, "/", &["junk.txt", "game/mods"]),
            (false, "/", &["junk.txt", "game"]),
            (true, "/", &["junk.txt", "game"]),
            (false, "/game/mods", &["top.jar", "."]),
            (false, "/", &["."]),
        ];

        tokio_test::block_on(async {
            for (wildcards, dir, files) in cases {
                let (_temp, server) = Server::mock_in_tempdir().await;
                let root = server.filesystem.base_path.to_path_buf();
                let source = mount_mods(&server).await?;
                std::fs::write(root.join("junk.txt"), "junk")?;

                let result = execute(
                    &server,
                    &ScheduleAction::DeleteFiles {
                        ignore_failure: false,
                        trash: false,
                        wildcards: *wildcards,
                        root: raw(dir),
                        files: files.iter().map(|file| (*file).into()).collect(),
                    },
                )
                .await;

                let names_server_root = *dir == "/" && *files == ["."];
                assert!(
                    result.is_err() || names_server_root,
                    "{wildcards} {dir} {files:?}"
                );
                for kept in [
                    root.join("junk.txt"),
                    root.join("game/mods"),
                    source.path().join("top.jar"),
                    source.path().join("sub/nested.jar"),
                ] {
                    assert!(
                        kept.exists(),
                        "{wildcards} {dir} {files:?} {}",
                        kept.display()
                    );
                }
            }

            Ok(())
        })
    }

    #[test]
    fn a_literal_delete_reaches_a_file_inside_a_mount() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            for wildcards in [false, true] {
                let (_temp, server) = Server::mock_in_tempdir().await;
                let source = mount_mods(&server).await?;

                execute(
                    &server,
                    &ScheduleAction::DeleteFiles {
                        ignore_failure: false,
                        trash: false,
                        wildcards,
                        root: raw("/"),
                        files: vec!["game/mods/top.jar".into()],
                    },
                )
                .await?;

                assert!(!source.path().join("top.jar").exists(), "{wildcards}");
                assert!(source.path().join("sub/nested.jar").exists(), "{wildcards}");
            }

            Ok(())
        })
    }

    #[test]
    fn overlapping_wildcards_trash_each_topmost_match_once() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            let (_temp, server) = Server::mock_in_tempdir().await;
            let root = server.filesystem.base_path.to_path_buf();
            server.filesystem.trash.update(Some(
                crate::server::configuration::ServerConfigurationTrash {
                    retention: 60,
                    usage_threshold: None,
                },
            ));
            std::fs::create_dir(root.join("logs"))?;
            std::fs::write(root.join("logs/a.log"), "nested log")?;
            std::fs::write(root.join("b.log"), "top log")?;
            std::fs::write(root.join("keep.txt"), "keep")?;

            let action = delete(true, "/", &["**/*.log", "logs", "b.*"]);
            execute(&server, &action).await?;
            for (contents, name) in [("nested log", "logs/a.log"), ("top log", "b.log")] {
                let found = holders(&root, contents.as_bytes())?;
                assert!(
                    matches!(found.as_slice(), [path]
                        if path.starts_with(root.join(".trash")) && path.ends_with(name)),
                    "{found:?}"
                );
            }
            assert!(root.join("keep.txt").exists());

            execute(&server, &action).await?;

            Ok(())
        })
    }

    #[test]
    fn wildcard_compression_excludes_its_own_output() -> Result<(), anyhow::Error> {
        tokio_test::block_on(async {
            let (_temp, server) = Server::mock_in_tempdir().await;
            let root = server.filesystem.base_path.to_path_buf();
            std::fs::create_dir(root.join("logs"))?;
            std::fs::write(root.join("logs/a.log"), "log")?;
            std::fs::write(root.join("keep.txt"), "keep")?;

            let action = compress(&["logs/*", "*", "**/*.log"], ArchiveFormat::Zip, "out.zip");
            for run in ["first", "second"] {
                execute(&server, &action).await?;

                let archive = zip::ZipArchive::new(std::fs::File::open(root.join("out.zip"))?)?;
                let mut names = Vec::new();
                for name in archive.file_names() {
                    let name = name?.into_owned();
                    if !name.ends_with('/') {
                        names.push(name);
                    }
                }
                names.sort();
                assert_eq!(names, ["keep.txt", "logs/a.log"], "{run}");
            }

            Ok(())
        })
    }

    #[test]
    fn wildcard_compression_without_matches_keeps_the_existing_archive() -> Result<(), anyhow::Error>
    {
        tokio_test::block_on(async {
            let (_temp, server) = Server::mock_in_tempdir().await;
            let archive = server.filesystem.base_path.join("out.tar");
            std::fs::write(&archive, "previous archive")?;

            for pattern in ["*.none", "out.*"] {
                assert!(
                    execute(
                        &server,
                        &compress(&[pattern], ArchiveFormat::Tar, "out.tar")
                    )
                    .await
                    .is_err(),
                    "{pattern}"
                );
                assert_eq!(std::fs::read(&archive)?, b"previous archive", "{pattern}");
            }

            Ok(())
        })
    }
}
