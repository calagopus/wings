use crate::server::state::ServerState;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use utoipa::ToSchema;

#[derive(ToSchema, Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", tag = "type")]
#[non_exhaustive]
pub enum ServerSelector {
    Uuids {
        uuids: std::collections::HashSet<uuid::Uuid>,
    },
    All,
}

impl ServerSelector {
    #[inline]
    pub fn matches(&self, uuid: &uuid::Uuid) -> bool {
        match self {
            Self::Uuids { uuids } => uuids.contains(uuid),
            Self::All => true,
        }
    }
}

#[derive(ToSchema, Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerPowerAction {
    Start,
    Stop,
    Restart,
    Kill,
}

impl ServerPowerAction {
    #[inline]
    pub const fn to_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Kill => "kill",
        }
    }

    #[inline]
    pub const fn required_permission(self) -> crate::server::permissions::Permission {
        use crate::server::permissions::Permission;

        match self {
            Self::Start => Permission::ControlStart,
            Self::Restart => Permission::ControlRestart,
            Self::Stop | Self::Kill => Permission::ControlStop,
        }
    }

    #[inline]
    pub const fn activity_event(self) -> crate::server::activity::ActivityEvent {
        use crate::server::activity::ActivityEvent;

        match self {
            Self::Start => ActivityEvent::PowerStart,
            Self::Stop => ActivityEvent::PowerStop,
            Self::Restart => ActivityEvent::PowerRestart,
            Self::Kill => ActivityEvent::PowerKill,
        }
    }
}

impl FromStr for ServerPowerAction {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "start" => Ok(Self::Start),
            "stop" => Ok(Self::Stop),
            "restart" => Ok(Self::Restart),
            "kill" => Ok(Self::Kill),
            _ => Err(anyhow::anyhow!(
                "invalid server power action provided: {}",
                s
            )),
        }
    }
}

#[derive(ToSchema, Default, Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerAutoStartBehavior {
    Always,
    #[default]
    UnlessStopped,
    Never,
}

#[derive(ToSchema, Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerBackupStatus {
    Starting,
    Finished,
    Failed,
}

#[derive(ToSchema, Default, Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServerBackupKind {
    #[default]
    Server,
    DatabaseInstance,
}

#[derive(ToSchema, Serialize)]
pub struct Server {
    pub state: ServerState,
    pub is_suspended: bool,
    pub utilization: crate::server::resources::ResourceUsage,
    pub configuration: crate::server::configuration::ServerConfiguration,
}

#[derive(ToSchema, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DirectorySortingMode {
    #[default]
    NameAsc,
    NameDesc,
    SizeAsc,
    SizeDesc,
    PhysicalSizeAsc,
    PhysicalSizeDesc,
    ModifiedAsc,
    ModifiedDesc,
    CreatedAsc,
    CreatedDesc,
}

#[derive(ToSchema, Serialize)]
pub struct DirectoryEntry {
    pub name: compact_str::CompactString,
    pub mode: compact_str::CompactString,
    pub mode_bits: compact_str::CompactString,
    pub size: u64,
    pub size_physical: u64,
    pub editable: bool,
    pub inner_editable: bool,
    pub directory: bool,
    pub file: bool,
    pub symlink: bool,
    pub r#virtual: bool,
    pub mime: &'static str,
    #[serde(serialize_with = "serialize_utc_seconds")]
    pub created: jiff::Timestamp,
    #[serde(serialize_with = "serialize_utc_seconds")]
    pub modified: jiff::Timestamp,
}

#[derive(ToSchema, Serialize)]
pub struct DirectorySizes {
    pub name: compact_str::CompactString,
    pub size: u64,
    pub size_physical: u64,
    pub files_size: u64,
    pub inaccessible_size: u64,
    pub other_size: u64,
    pub other_count: u64,
    pub truncated: bool,
    #[schema(no_recursion)]
    pub children: Vec<DirectorySizes>,
}

fn serialize_utc_seconds<S: serde::Serializer>(
    datetime: &jiff::Timestamp,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let civil = jiff::tz::Offset::UTC.to_datetime(*datetime);
    if civil.subsec_nanosecond() != 0 || civil.year() < 0 {
        return datetime.serialize(serializer);
    }

    let two_digits = |value: u32| [b'0' + (value / 10 % 10) as u8, b'0' + (value % 10) as u8];
    let [y0, y1] = two_digits(civil.year() as u32 / 100);
    let [y2, y3] = two_digits(civil.year() as u32);
    let [mo0, mo1] = two_digits(civil.month() as u32);
    let [d0, d1] = two_digits(civil.day() as u32);
    let [h0, h1] = two_digits(civil.hour() as u32);
    let [mi0, mi1] = two_digits(civil.minute() as u32);
    let [s0, s1] = two_digits(civil.second() as u32);
    let buffer = [
        y0, y1, y2, y3, b'-', mo0, mo1, b'-', d0, d1, b'T', h0, h1, b':', mi0, mi1, b':', s0, s1,
        b'Z',
    ];

    match std::str::from_utf8(&buffer) {
        Ok(text) => serializer.serialize_str(text),
        Err(_) => datetime.serialize(serializer),
    }
}

#[derive(ToSchema, Serialize)]
pub struct Download {
    pub identifier: uuid::Uuid,
    pub destination: String,

    pub progress: u64,
    pub total: u64,
}

#[derive(ToSchema, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PullProgressStatus {
    Pulling,
    Extracting,
}

#[derive(ToSchema, Serialize)]
pub struct PullProgress {
    pub status: PullProgressStatus,
    pub bytes_processed: i64,
    pub bytes_total: i64,
}

#[derive(ToSchema, Serialize)]
pub struct TransferProgress {
    pub archive_bytes_processed: u64,
    pub network_bytes_processed: u64,
    pub bytes_total: u64,
    pub files_processed: u64,
}

#[derive(ToSchema, Serialize)]
pub struct BackupProgress {
    pub bytes_processed: u64,
    pub bytes_total: u64,
    pub files_processed: u64,
}

#[derive(ToSchema, Serialize)]
pub struct InstallProgress {
    pub progress: u64,
    pub total: u64,
    pub label: Option<compact_str::CompactString>,
}

#[derive(ToSchema, Serialize, Deserialize, Clone)]
pub struct RenameFile {
    pub from: compact_str::CompactString,
    pub to: compact_str::CompactString,
}

#[derive(ToSchema, Serialize, Deserialize, Clone)]
pub struct CopyFile {
    pub from: compact_str::CompactString,
    pub to: compact_str::CompactString,
}
