use anyhow::Context;
use arc_swap::ArcSwap;
use axum::{extract::ConnectInfo, http::HeaderMap};
use compact_str::ToCompactString;
use serde::{Deserialize, Serialize};
use serde_default::DefaultFromSerde;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::{BufRead, BufWriter, IsTerminal},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::{
    filter::Targets,
    fmt::writer::MakeWriterExt,
    layer::{Layered, SubscriberExt},
    util::SubscriberInitExt,
};
use utoipa::ToSchema;

fn app_name() -> String {
    "Calagopus".to_string()
}
fn api_host() -> String {
    "0.0.0.0".to_string()
}
fn api_port() -> u16 {
    8080
}
fn api_remote_download_blocked_cidrs() -> Vec<cidr::IpCidr> {
    unsafe {
        Vec::from([
            cidr::IpCidr::from_str("0.0.0.0/8").unwrap_unchecked(),
            cidr::IpCidr::from_str("127.0.0.0/8").unwrap_unchecked(),
            cidr::IpCidr::from_str("10.0.0.0/8").unwrap_unchecked(),
            cidr::IpCidr::from_str("100.64.0.0/10").unwrap_unchecked(),
            cidr::IpCidr::from_str("172.16.0.0/12").unwrap_unchecked(),
            cidr::IpCidr::from_str("192.168.0.0/16").unwrap_unchecked(),
            cidr::IpCidr::from_str("169.254.0.0/16").unwrap_unchecked(),
            cidr::IpCidr::from_str("192.0.0.0/24").unwrap_unchecked(),
            cidr::IpCidr::from_str("198.18.0.0/15").unwrap_unchecked(),
            cidr::IpCidr::from_str("224.0.0.0/4").unwrap_unchecked(),
            cidr::IpCidr::from_str("240.0.0.0/4").unwrap_unchecked(),
            cidr::IpCidr::from_str("::/128").unwrap_unchecked(),
            cidr::IpCidr::from_str("::1/128").unwrap_unchecked(),
            cidr::IpCidr::from_str("fe80::/10").unwrap_unchecked(),
            cidr::IpCidr::from_str("fc00::/7").unwrap_unchecked(),
            cidr::IpCidr::from_str("2002::/16").unwrap_unchecked(),
            cidr::IpCidr::from_str("ff00::/8").unwrap_unchecked(),
        ])
    }
}
fn api_schedule_steps_http_request_enabled() -> bool {
    true
}
fn api_schedule_steps_http_request_blocked_cidrs() -> Vec<cidr::IpCidr> {
    unsafe {
        Vec::from([
            cidr::IpCidr::from_str("0.0.0.0/8").unwrap_unchecked(),
            cidr::IpCidr::from_str("127.0.0.0/8").unwrap_unchecked(),
            cidr::IpCidr::from_str("10.0.0.0/8").unwrap_unchecked(),
            cidr::IpCidr::from_str("100.64.0.0/10").unwrap_unchecked(),
            cidr::IpCidr::from_str("172.16.0.0/12").unwrap_unchecked(),
            cidr::IpCidr::from_str("192.168.0.0/16").unwrap_unchecked(),
            cidr::IpCidr::from_str("169.254.0.0/16").unwrap_unchecked(),
            cidr::IpCidr::from_str("192.0.0.0/24").unwrap_unchecked(),
            cidr::IpCidr::from_str("198.18.0.0/15").unwrap_unchecked(),
            cidr::IpCidr::from_str("224.0.0.0/4").unwrap_unchecked(),
            cidr::IpCidr::from_str("240.0.0.0/4").unwrap_unchecked(),
            cidr::IpCidr::from_str("::/128").unwrap_unchecked(),
            cidr::IpCidr::from_str("::1/128").unwrap_unchecked(),
            cidr::IpCidr::from_str("fe80::/10").unwrap_unchecked(),
            cidr::IpCidr::from_str("fc00::/7").unwrap_unchecked(),
            cidr::IpCidr::from_str("2002::/16").unwrap_unchecked(),
            cidr::IpCidr::from_str("ff00::/8").unwrap_unchecked(),
        ])
    }
}
fn api_schedule_steps_http_request_requests() -> u32 {
    5
}
fn api_schedule_steps_http_request_window_seconds() -> u64 {
    60
}
fn api_schedule_steps_http_request_max_response_size() -> usize {
    16 * 1024
}
fn api_directory_entry_limit() -> usize {
    10000
}
fn api_file_search_threads() -> usize {
    4
}
fn api_file_search_context_max_matches() -> usize {
    100
}
fn api_file_search_context_max_response_size() -> u64 {
    8 * 1024 * 1024
}
fn api_file_copy_threads() -> usize {
    4
}
fn api_file_delete_threads() -> usize {
    2
}
fn api_file_decompression_threads() -> usize {
    4
}
fn api_file_compression_threads() -> usize {
    2
}
fn api_file_fingerprint_threads() -> usize {
    4
}
fn api_upload_limit() -> MiB {
    0u64.into()
}
fn api_max_jwt_uses() -> usize {
    5
}
fn api_request_log_limit() -> usize {
    250
}

fn system_root_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("/var/lib/calagopus-wings")
    }
    #[cfg(windows)]
    {
        SystemPath::new("C:\\ProgramData\\Calagopus-Wings")
    }
}
fn system_log_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("/var/log/calagopus-wings")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\logs")
    }
}
fn system_data_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/volumes")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\volumes")
    }
}
fn system_diffs_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/diffs")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\diffs")
    }
}
fn system_vmount_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/vmounts")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\vmounts")
    }
}
fn system_archive_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/archives")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\archives")
    }
}
fn system_backup_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/backups")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\backups")
    }
}
fn system_tmp_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/tmp")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\tmp")
    }
}
fn system_username() -> compact_str::CompactString {
    "calagopus".into()
}
fn system_timezone() -> compact_str::CompactString {
    if let Ok(tz) = jiff::tz::TimeZone::try_system()
        && let Some(name) = tz.iana_name()
    {
        return name.into();
    }

    if let Ok(tz) = std::env::var("TZ")
        && crate::utils::resolve_timezone(&tz).is_some()
    {
        return tz.into();
    }

    if let Ok(tz) = File::open("/etc/timezone") {
        let mut buf = String::new();

        if std::io::BufReader::new(tz).read_line(&mut buf).is_ok() && !buf.trim().is_empty() {
            return buf.trim().to_compact_string();
        }
    }

    "UTC".into()
}
/// The host zone when it uses `offset_seconds` during the year (old defaults captured the host's
/// offset), else the fixed `Etc/GMT` zone for whole-hour offsets, else the host zone.
fn offset_timezone(offset_seconds: i32) -> compact_str::CompactString {
    let host = system_timezone();
    if let Some(tz) = crate::utils::resolve_timezone(&host) {
        let now = jiff::Timestamp::now();
        let half_year_ago = now
            .checked_sub(jiff::SignedDuration::from_hours(24 * 183))
            .ok();

        if std::iter::once(now)
            .chain(half_year_ago)
            .any(|at| tz.to_offset(at).seconds() == offset_seconds)
        {
            return host;
        }
    }

    match offset_seconds / 3600 {
        0 if offset_seconds == 0 => "UTC".into(),
        hours if offset_seconds % 3600 == 0 && (-12..=14).contains(&hours) => {
            compact_str::format_compact!("Etc/GMT{:+}", -hours)
        }
        _ => host,
    }
}

#[cfg(unix)]
fn system_passwd_directory() -> SystemPath {
    SystemPath::new("/run/calagopus-wings/etc")
}
#[cfg(unix)]
fn system_machine_id_enabled() -> bool {
    true
}
fn system_disk_check_concurrency() -> usize {
    2
}
fn system_disk_check_interval() -> u64 {
    150
}
fn system_full_disk_check_every() -> u64 {
    4
}
fn system_disk_check_use_inotify() -> bool {
    true
}
fn system_activity_send_interval() -> u64 {
    60
}
fn system_activity_send_count() -> usize {
    100
}
fn system_tcp_congestion_control() -> String {
    "bbr".to_string()
}
fn system_check_permissions_on_boot() -> bool {
    true
}
fn system_check_permissions_on_boot_threads() -> usize {
    4
}
fn system_websocket_log_count() -> usize {
    150
}

fn system_sftp_enabled() -> bool {
    true
}
fn system_sftp_bind_address() -> std::net::IpAddr {
    std::net::IpAddr::from([0, 0, 0, 0])
}
fn system_sftp_bind_port() -> u16 {
    2022
}
fn system_sftp_key_algorithms() -> Vec<crate::ssh::SftpHostKeyAlgorithm> {
    vec![
        crate::ssh::SftpHostKeyAlgorithm::MlDsa44Ed25519,
        crate::ssh::SftpHostKeyAlgorithm::Ed25519,
    ]
}
fn system_sftp_directory_entry_limit() -> u64 {
    20000
}
fn system_sftp_directory_entry_send_amount() -> usize {
    500
}

fn system_sftp_limits_authentication_password_attempts() -> usize {
    3
}
fn system_sftp_limits_authentication_pubkey_attempts() -> usize {
    20
}
fn system_sftp_limits_authentication_cooldown() -> u64 {
    60
}
fn system_sftp_limits_max_connections_per_user() -> usize {
    10
}
fn system_sftp_limits_max_channels_per_connection() -> usize {
    10
}
fn system_sftp_limits_max_handles_per_channel() -> usize {
    32
}
fn system_sftp_limits_max_handles_total() -> usize {
    1024
}

fn system_sftp_shell_enabled() -> bool {
    true
}

fn system_sftp_shell_cli_name() -> String {
    ".wings".to_string()
}

fn system_crash_detection_enabled() -> bool {
    true
}
fn system_crash_detection_detect_clean_exit_as_crash() -> bool {
    true
}
fn system_crash_detection_timeout() -> u64 {
    60
}
fn system_crash_detection_clean_exit_codes() -> Vec<i32> {
    vec![0]
}

fn system_file_history_enabled() -> bool {
    true
}
fn system_file_history_zstd_level() -> i32 {
    9
}
fn system_file_history_anchor_interval() -> u64 {
    4
}
fn system_file_history_keep_chains() -> u64 {
    5
}
fn system_file_history_file_size_cap() -> u64 {
    1024 * 1024
}
fn system_file_history_per_file_disk_budget() -> u64 {
    5 * 1024 * 1024
}
fn system_file_history_per_server_disk_budget() -> u64 {
    200 * 1024 * 1024
}
fn system_file_history_maintenance_interval() -> u64 {
    3600
}

fn system_crash_history_enabled() -> bool {
    true
}
fn system_crash_history_lines() -> usize {
    2000
}
fn system_crash_history_record_size_cap() -> u64 {
    512 * 1024
}
fn system_crash_history_zstd_level() -> i32 {
    3
}
fn system_crash_history_max_records() -> u64 {
    10
}
fn system_crash_history_max_age() -> u64 {
    30 * 24 * 60 * 60
}
fn system_crash_history_per_server_disk_budget() -> u64 {
    2 * 1024 * 1024
}
fn system_crash_history_capture_timeout() -> u64 {
    5
}

fn system_resource_history_enabled() -> bool {
    true
}
fn system_resource_history_flush_interval() -> u64 {
    10
}
fn system_resource_history_tiers() -> Vec<ResourceHistoryTier> {
    vec![
        ResourceHistoryTier {
            step: 1,
            retention: 60 * 60,
        },
        ResourceHistoryTier {
            step: 10,
            retention: 7 * 24 * 60 * 60,
        },
        ResourceHistoryTier {
            step: 60,
            retention: 365 * 24 * 60 * 60,
        },
        ResourceHistoryTier {
            step: 10 * 60,
            retention: 0,
        },
    ]
}

fn system_file_collaboration_enabled() -> bool {
    true
}
fn system_file_collaboration_file_size_cap() -> u64 {
    1024 * 1024
}
fn system_file_collaboration_max_sessions_per_server() -> u64 {
    16
}
fn system_file_collaboration_max_sessions_per_connection() -> u64 {
    8
}
fn system_file_collaboration_max_editors_per_session() -> u64 {
    32
}
fn system_file_collaboration_max_cursors_per_connection() -> u64 {
    64
}
fn system_file_collaboration_session_grace_period() -> u64 {
    30
}

fn system_websocket_max_message_size() -> u64 {
    1024 * 1024
}
fn system_websocket_max_frame_size() -> u64 {
    1024 * 1024
}
fn system_websocket_read_buffer_size() -> u64 {
    8 * 1024
}
fn system_websocket_authentication_timeout() -> u64 {
    60
}
fn system_websocket_unauthenticated_connections_per_ip() -> usize {
    32
}
fn system_websocket_max_connections_total() -> usize {
    0
}

fn system_backup_mounting_enabled() -> bool {
    true
}
fn system_backup_mounting_path() -> String {
    ".backups".to_string()
}

fn system_backup_wings_create_threads() -> usize {
    4
}
fn system_backup_wings_restore_threads() -> usize {
    4
}

fn system_backup_s3_create_threads() -> usize {
    4
}
fn system_backup_s3_streaming() -> bool {
    true
}
fn system_backup_s3_part_upload_timeout() -> u64 {
    2 * 60 * 60
}
fn system_backup_s3_retry_limit() -> u64 {
    10
}

fn system_backup_ddup_bak_create_threads() -> usize {
    4
}
fn system_backup_ddup_bak_restore_threads() -> usize {
    4
}

fn system_backup_restic_repository() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/backups/restic")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\backups\\restic")
    }
}
fn system_backup_restic_password_file() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/backups/restic_password")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\backups\\restic_password")
    }
}
fn system_backup_restic_retry_lock_seconds() -> u64 {
    60
}

fn system_backup_kopia_restore_threads() -> usize {
    8
}
fn system_backup_kopia_retry_limit() -> u64 {
    3
}

fn system_backup_btrfs_restore_threads() -> usize {
    4
}
fn system_backup_btrfs_create_read_only() -> bool {
    true
}

fn system_backup_zfs_restore_threads() -> usize {
    4
}

fn system_backup_pbs_create_threads() -> usize {
    4
}
fn system_backup_pbs_download_concurrency() -> usize {
    4
}

fn docker_socket() -> String {
    #[cfg(unix)]
    {
        "/var/run/docker.sock".to_string()
    }
    #[cfg(windows)]
    {
        "//./pipe/docker_engine".to_string()
    }
}
fn docker_delete_container_on_stop() -> bool {
    true
}

fn docker_network_interface() -> String {
    "172.18.0.1".to_string()
}
fn docker_network_dns() -> Vec<String> {
    vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()]
}
fn docker_network_dns_options() -> Vec<String> {
    vec![
        "ndots:0".to_string(),
        "timeout:2".to_string(),
        "attempts:3".to_string(),
        "single-request-reopen".to_string(),
    ]
}
fn docker_network_name() -> String {
    "calagopus_nw".to_string()
}
fn docker_network_driver() -> String {
    "bridge".to_string()
}
fn docker_network_mode() -> String {
    "calagopus_nw".to_string()
}
fn docker_network_enable_icc() -> bool {
    true
}
fn docker_network_network_mtu() -> u64 {
    1500
}

fn docker_network_interfaces_v4_enabled() -> bool {
    true
}
fn docker_network_interfaces_v4_subnet() -> String {
    "172.18.0.0/16".to_string()
}
fn docker_network_interfaces_v4_gateway() -> String {
    "172.18.0.1".to_string()
}
fn docker_network_interfaces_v6_enabled() -> bool {
    true
}
fn docker_network_interfaces_v6_subnet() -> String {
    "fdba:17c8:6c94::/64".to_string()
}
fn docker_network_interfaces_v6_gateway() -> String {
    "fdba:17c8:6c94::1011".to_string()
}

fn docker_firewall_source_file_max_entries() -> u64 {
    10000
}
fn docker_firewall_source_file_max_bytes() -> u64 {
    1024 * 1024
}

fn docker_registry_image_fetch_cache_enabled() -> bool {
    true
}
fn docker_registry_image_fetch_cache_duration() -> u64 {
    5 * 60
}

fn docker_tmpfs_size() -> MiB {
    100u64.into()
}
fn docker_container_pid_limit() -> u64 {
    5120
}
fn docker_container_apply_seccomp() -> bool {
    true
}
fn docker_numa_memory_binding() -> bool {
    true
}
fn docker_cpu_period() -> u64 {
    100000
}
fn docker_cfs_burst_enabled() -> bool {
    true
}
fn docker_cfs_burst_multiple() -> f64 {
    1.0
}
pub(crate) fn docker_startup_boost_timeout() -> u64 {
    120
}
fn docker_startup_boost_max_concurrent() -> u64 {
    3
}
pub(crate) fn docker_runtime_boost_threshold() -> u64 {
    90
}
pub(crate) fn docker_runtime_boost_sustained() -> u64 {
    10
}
pub(crate) fn docker_runtime_boost_multiple() -> f64 {
    2.0
}
pub(crate) fn docker_runtime_boost_duration() -> u64 {
    60
}
pub(crate) fn docker_runtime_boost_cooldown() -> u64 {
    300
}
fn docker_runtime_boost_max_concurrent() -> u64 {
    3
}

#[cfg(unix)]
fn docker_lxcfs_directory() -> SystemPath {
    SystemPath::new("/var/lib/lxcfs")
}

fn docker_installer_limits_timeout() -> u64 {
    30 * 60
}
fn docker_installer_limits_memory() -> MiB {
    1024u64.into()
}
fn docker_installer_limits_cpu() -> u64 {
    100
}

fn docker_overhead_default_multiplier() -> f64 {
    1.05
}

fn docker_log_config_type() -> String {
    "local".to_string()
}
fn docker_log_config_config() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("max-size".to_string(), "5m".to_string()),
        ("max-file".to_string(), "1".to_string()),
        ("compress".to_string(), "false".to_string()),
        ("mode".to_string(), "non-blocking".to_string()),
    ])
}

fn limits_server_concurrent_pulls() -> usize {
    3
}
fn limits_file_patch_size() -> MiB {
    64u64.into()
}
fn limits_file_patch_total_size() -> MiB {
    256u64.into()
}

fn throttles_enabled() -> bool {
    true
}
fn throttles_lines() -> u64 {
    2000
}
fn throttles_line_reset_interval() -> u64 {
    100
}

fn tundra_data_directory() -> SystemPath {
    #[cfg(unix)]
    {
        SystemPath::new("{root_directory}/tundra")
    }
    #[cfg(windows)]
    {
        SystemPath::new("{root_directory}\\tundra")
    }
}
fn tundra_image() -> String {
    "debian:trixie-slim".to_string()
}
fn tundra_source_image() -> String {
    "calagopus/tundra:latest".to_string()
}
fn tundra_bind_address() -> std::net::IpAddr {
    std::net::Ipv4Addr::UNSPECIFIED.into()
}
fn tundra_metrics_port() -> u16 {
    7101
}

fn remote_query_timeout() -> u64 {
    30
}
fn remote_query_boot_servers_per_page() -> u64 {
    50
}
fn remote_query_retry_limit() -> u64 {
    10
}

/// Represents a size in Mebibytes (MiB). The inner value is the number of MiB (not bytes!!).
#[derive(
    ToSchema, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default,
)]
#[serde(transparent)]
#[repr(transparent)]
pub struct MiB(u64);

impl MiB {
    pub fn as_bytes(self) -> u64 {
        self.0 * 1024 * 1024
    }

    pub fn as_kib(self) -> u64 {
        self.0 * 1024
    }

    pub fn as_mib(self) -> u64 {
        self.0
    }
}

impl From<u64> for MiB {
    fn from(value: u64) -> Self {
        MiB(value)
    }
}

impl From<i64> for MiB {
    fn from(value: i64) -> Self {
        MiB(value as u64)
    }
}

#[derive(ToSchema, Deserialize, Serialize, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(transparent)]
#[repr(transparent)]
pub struct SystemPath(String);

impl SystemPath {
    pub fn new(value: impl Into<String>) -> Self {
        SystemPath(value.into())
    }

    pub fn as_str(&self, cfg: &InnerConfig) -> Cow<'_, str> {
        if self.0.contains("{root_directory}") {
            Cow::Owned(
                self.0
                    .replace("{root_directory}", &cfg.system.root_directory.0),
            )
        } else {
            Cow::Borrowed(&self.0)
        }
    }

    pub fn as_path(&self, cfg: &InnerConfig) -> PathBuf {
        PathBuf::from(self.as_str(cfg).into_owned())
    }
}

impl From<String> for SystemPath {
    fn from(value: String) -> Self {
        SystemPath(value)
    }
}

#[derive(ToSchema, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResourceHistoryTier {
    /// Width of one bucket in seconds.
    pub step: u64,
    /// How long buckets are kept in seconds, `0` keeps them forever.
    pub retention: u64,
}

nestify::nest! {
    #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)]
    pub struct InnerConfig {
        #[serde(default)]
        pub debug: bool,
        #[serde(default = "app_name")]
        pub app_name: String,
        #[serde(default)]
        pub uuid: uuid::Uuid,

        #[serde(default)]
        pub token_id: String,
        #[serde(default)]
        pub token: String,

        #[serde(default)]
        #[schema(inline)]
        pub api: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct Api {
            #[serde(default = "api_host")]
            pub host: String,
            #[serde(default = "api_port")]
            pub port: u16,

            #[serde(default)]
            #[schema(inline)]
            pub ssl: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct ApiSsl {
                #[serde(default)]
                pub enabled: bool,
                #[serde(default)]
                pub ktls_enabled: bool,
                #[serde(default)]
                pub cert: String,
                #[serde(default)]
                pub key: String,
            },

            #[serde(default)]
            #[schema(inline)]
            pub redirects: HashMap<String, String>,

            #[serde(default)]
            pub disable_openapi_docs: bool,
            #[serde(default)]
            pub disable_remote_download: bool,
            /// moved to `limits.server_concurrent_pulls`, only read to migrate older configs
            #[serde(default, skip_serializing)]
            #[schema(ignore)]
            pub server_remote_download_limit: Option<usize>,
            #[serde(default = "api_remote_download_blocked_cidrs")]
            #[schema(value_type = Vec<String>)]
            pub remote_download_blocked_cidrs: Vec<cidr::IpCidr>,
            #[serde(default)]
            pub disable_directory_size: bool,
            #[serde(default = "api_directory_entry_limit")]
            pub directory_entry_limit: usize,
            #[serde(default)]
            pub send_offline_server_logs: bool,
            #[serde(default = "api_file_search_threads")]
            pub file_search_threads: usize,
            #[serde(default)]
            #[schema(inline)]
            pub file_search_context: #[derive(Clone, Copy, ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct ApiFileSearchContext {
                #[serde(default = "api_file_search_context_max_matches")]
                pub max_matches: usize,
                #[serde(default = "api_file_search_context_max_response_size")]
                pub max_response_size: u64,
            },
            #[serde(default = "api_file_copy_threads")]
            pub file_copy_threads: usize,
            #[serde(default = "api_file_delete_threads")]
            pub file_delete_threads: usize,
            #[serde(default = "api_file_decompression_threads")]
            pub file_decompression_threads: usize,
            #[serde(default = "api_file_compression_threads")]
            pub file_compression_threads: usize,
            #[serde(default = "api_file_fingerprint_threads")]
            pub file_fingerprint_threads: usize,
            #[serde(default = "api_upload_limit")]
            pub upload_limit: MiB,
            #[serde(default = "api_max_jwt_uses")]
            pub max_jwt_uses: usize,
            #[serde(default = "api_request_log_limit")]
            pub request_log_limit: usize,
            #[serde(default)]
            #[schema(value_type = Vec<String>)]
            pub trusted_proxies: Vec<cidr::IpCidr>,

            #[serde(default)]
            #[schema(inline)]
            pub schedule: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct ApiSchedule {
                #[serde(default)]
                #[schema(inline)]
                pub steps: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct ApiScheduleSteps {
                    #[serde(default)]
                    #[schema(inline)]
                    pub http_request: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct ApiScheduleStepsHttpRequest {
                        #[serde(default = "api_schedule_steps_http_request_enabled")]
                        pub enabled: bool,
                        #[serde(default = "api_schedule_steps_http_request_requests")]
                        pub requests: u32,
                        #[serde(default = "api_schedule_steps_http_request_window_seconds")]
                        pub window_seconds: u64,
                        #[serde(default = "api_schedule_steps_http_request_max_response_size")]
                        pub max_response_size: usize,
                        #[serde(default = "api_schedule_steps_http_request_blocked_cidrs")]
                        #[schema(value_type = Vec<String>)]
                        pub blocked_cidrs: Vec<cidr::IpCidr>,
                    },
                },
            },
        },
        #[serde(default)]
        #[schema(inline)]
        pub system: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct System {
            #[serde(default = "system_root_directory")]
            pub root_directory: SystemPath,
            #[serde(default = "system_log_directory")]
            pub log_directory: SystemPath,
            #[serde(default = "system_data_directory", rename = "data")]
            pub data_directory: SystemPath,
            #[serde(default = "system_diffs_directory")]
            pub diffs_directory: SystemPath,
            #[serde(default = "system_vmount_directory")]
            pub vmount_directory: SystemPath,
            #[serde(default = "system_archive_directory")]
            pub archive_directory: SystemPath,
            #[serde(default = "system_backup_directory")]
            pub backup_directory: SystemPath,
            #[serde(default = "system_tmp_directory")]
            pub tmp_directory: SystemPath,

            #[serde(default = "system_username")]
            pub username: compact_str::CompactString,
            #[serde(default = "system_timezone")]
            pub timezone: compact_str::CompactString,

            #[serde(default)]
            #[schema(inline)]
            pub user: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemUser {
                #[serde(default)]
                #[schema(inline)]
                pub rootless: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemUserRootless {
                    #[serde(default)]
                    pub enabled: bool,
                    #[serde(default)]
                    pub container_uid: u32,
                    #[serde(default)]
                    pub container_gid: u32,
                },

                #[serde(default)]
                pub uid: u32,
                #[serde(default)]
                pub gid: u32,
            },

            #[cfg(unix)]
            #[serde(default)]
            #[schema(inline)]
            pub passwd: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemPasswd {
                #[cfg(unix)]
                #[serde(default)]
                pub enabled: bool,
                #[cfg(unix)]
                #[serde(default = "system_passwd_directory")]
                pub directory: SystemPath,
            },

            #[cfg(unix)]
            #[serde(default)]
            #[schema(inline)]
            pub machine_id: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemMachineId {
                #[cfg(unix)]
                #[serde(default = "system_machine_id_enabled")]
                pub enabled: bool,
            },

            #[serde(default = "system_disk_check_concurrency")]
            pub disk_check_concurrency: usize,
            #[serde(default = "system_disk_check_interval")]
            pub disk_check_interval: u64,
            #[serde(default = "system_full_disk_check_every")]
            pub full_disk_check_every: u64,
            #[serde(default = "system_disk_check_use_inotify")]
            pub disk_check_use_inotify: bool,
            #[serde(default)]
            pub disk_limiter_mode: crate::server::filesystem::limiter::DiskLimiterMode,
            #[serde(default = "system_activity_send_interval")]
            pub activity_send_interval: u64,
            #[serde(default = "system_activity_send_count")]
            pub activity_send_count: usize,
            #[serde(default = "system_check_permissions_on_boot")]
            pub check_permissions_on_boot: bool,
            #[serde(default = "system_check_permissions_on_boot_threads")]
            pub check_permissions_on_boot_threads: usize,
            #[serde(default = "system_websocket_log_count")]
            pub websocket_log_count: usize,
            #[serde(default = "system_tcp_congestion_control")]
            pub tcp_congestion_control: String,

            #[serde(default)]
            #[schema(inline)]
            pub sftp: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemSftp {
                #[serde(default = "system_sftp_enabled")]
                pub enabled: bool,

                #[serde(default = "system_sftp_bind_address")]
                #[schema(value_type = String)]
                pub bind_address: std::net::IpAddr,
                #[serde(default = "system_sftp_bind_port")]
                pub bind_port: u16,

                #[serde(default)]
                pub read_only: bool,
                #[serde(default = "system_sftp_key_algorithms")]
                pub key_algorithms: Vec<crate::ssh::SftpHostKeyAlgorithm>,
                /// replaced by `key_algorithms`, only read to migrate older configs
                #[serde(default, skip_serializing)]
                #[schema(ignore)]
                pub key_algorithm: Option<String>,
                #[serde(default)]
                pub post_quantum_kex: crate::ssh::SftpPostQuantumKexMode,
                #[serde(default)]
                pub disable_password_auth: bool,
                #[serde(default = "system_sftp_directory_entry_limit")]
                pub directory_entry_limit: u64,
                #[serde(default = "system_sftp_directory_entry_send_amount")]
                pub directory_entry_send_amount: usize,

                #[serde(default)]
                #[schema(inline)]
                pub limits: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemSftpLimits {
                    #[serde(default = "system_sftp_limits_authentication_password_attempts")]
                    pub authentication_password_attempts: usize,
                    #[serde(default = "system_sftp_limits_authentication_pubkey_attempts")]
                    pub authentication_pubkey_attempts: usize,
                    #[serde(default = "system_sftp_limits_authentication_cooldown")]
                    pub authentication_cooldown: u64,

                    #[serde(default = "system_sftp_limits_max_connections_per_user")]
                    pub max_connections_per_user: usize,
                    #[serde(default = "system_sftp_limits_max_channels_per_connection")]
                    pub max_channels_per_connection: usize,
                    #[serde(default = "system_sftp_limits_max_handles_per_channel")]
                    pub max_handles_per_channel: usize,
                    #[serde(default = "system_sftp_limits_max_handles_total")]
                    pub max_handles_total: usize,
                },

                #[serde(default)]
                #[schema(inline)]
                pub shell: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemSftpShell {
                    #[serde(default = "system_sftp_shell_enabled")]
                    pub enabled: bool,

                    #[serde(default)]
                    #[schema(inline)]
                    pub cli: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemSftpShellCli {
                        #[serde(default = "system_sftp_shell_cli_name")]
                        pub name: String,
                    },
                },

                #[serde(default)]
                #[schema(inline)]
                pub activity: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemSftpActivity {
                    #[serde(default)]
                    pub log_logins: bool,
                    #[serde(default)]
                    pub log_file_reads: bool,
                },
            },

            #[serde(default)]
            #[schema(inline)]
            pub crash_detection: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemCrashDetection {
                #[serde(default = "system_crash_detection_enabled")]
                pub enabled: bool,
                #[serde(default = "system_crash_detection_detect_clean_exit_as_crash")]
                pub detect_clean_exit_as_crash: bool,
                #[serde(default = "system_crash_detection_timeout")]
                pub timeout: u64,
                #[serde(default = "system_crash_detection_clean_exit_codes")]
                pub clean_exit_codes: Vec<i32>,
            },

            #[serde(default)]
            #[schema(inline)]
            pub file_history: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemFileHistory {
                #[serde(default = "system_file_history_enabled")]
                pub enabled: bool,

                #[serde(default = "system_file_history_zstd_level")]
                pub zstd_level: i32,
                #[serde(default = "system_file_history_anchor_interval")]
                pub anchor_interval: u64,

                #[serde(default = "system_file_history_keep_chains")]
                pub keep_chains: u64,

                #[serde(default = "system_file_history_file_size_cap")]
                pub file_size_cap: u64,

                #[serde(default = "system_file_history_per_file_disk_budget")]
                pub per_file_disk_budget: u64,
                #[serde(default = "system_file_history_per_server_disk_budget")]
                pub per_server_disk_budget: u64,

                #[serde(default = "system_file_history_maintenance_interval")]
                pub maintenance_interval: u64,
            },

            #[serde(default)]
            #[schema(inline)]
            pub crash_history: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemCrashHistory {
                #[serde(default = "system_crash_history_enabled")]
                pub enabled: bool,

                #[serde(default = "system_crash_history_lines")]
                pub lines: usize,
                #[serde(default = "system_crash_history_record_size_cap")]
                pub record_size_cap: u64,
                #[serde(default = "system_crash_history_zstd_level")]
                pub zstd_level: i32,

                #[serde(default = "system_crash_history_max_records")]
                pub max_records: u64,
                #[serde(default = "system_crash_history_max_age")]
                pub max_age: u64,
                #[serde(default = "system_crash_history_per_server_disk_budget")]
                pub per_server_disk_budget: u64,

                #[serde(default = "system_crash_history_capture_timeout")]
                pub capture_timeout: u64,
            },

            #[serde(default)]
            #[schema(inline)]
            pub resource_history: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemResourceHistory {
                #[serde(default = "system_resource_history_enabled")]
                pub enabled: bool,
                #[serde(default = "system_resource_history_flush_interval")]
                pub flush_interval: u64,
                #[serde(default = "system_resource_history_tiers")]
                pub tiers: Vec<ResourceHistoryTier>,
            },

            #[serde(default)]
            #[schema(inline)]
            pub file_collaboration: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemFileCollaboration {
                #[serde(default = "system_file_collaboration_enabled")]
                pub enabled: bool,

                #[serde(default = "system_file_collaboration_file_size_cap")]
                pub file_size_cap: u64,

                #[serde(default = "system_file_collaboration_max_sessions_per_server")]
                pub max_sessions_per_server: u64,
                #[serde(default = "system_file_collaboration_max_sessions_per_connection")]
                pub max_sessions_per_connection: u64,
                #[serde(default = "system_file_collaboration_max_editors_per_session")]
                pub max_editors_per_session: u64,
                #[serde(default = "system_file_collaboration_max_cursors_per_connection")]
                pub max_cursors_per_connection: u64,

                #[serde(default = "system_file_collaboration_session_grace_period")]
                pub session_grace_period: u64,
            },

            #[serde(default)]
            #[schema(inline)]
            pub websocket: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemWebsocket {
                #[serde(default = "system_websocket_max_message_size")]
                pub max_message_size: u64,
                #[serde(default = "system_websocket_max_frame_size")]
                pub max_frame_size: u64,
                #[serde(default = "system_websocket_read_buffer_size")]
                pub read_buffer_size: u64,

                #[serde(default = "system_websocket_authentication_timeout")]
                pub authentication_timeout: u64,

                #[serde(default = "system_websocket_unauthenticated_connections_per_ip")]
                pub unauthenticated_connections_per_ip: usize,
                #[serde(default = "system_websocket_max_connections_total")]
                pub max_connections_total: usize,
            },

            #[serde(default)]
            #[schema(inline)]
            pub backups: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackups {
                #[serde(default)]
                pub write_limit: MiB,
                #[serde(default)]
                pub read_limit: MiB,
                #[serde(default)]
                pub compression_level: crate::io::compression::CompressionLevel,

                #[serde(default)]
                #[schema(inline)]
                pub mounting: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsMounting {
                    #[serde(default = "system_backup_mounting_enabled")]
                    pub enabled: bool,
                    #[serde(default = "system_backup_mounting_path")]
                    pub path: String,
                },

                #[serde(default)]
                #[schema(inline)]
                pub wings: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsWings {
                    #[serde(default = "system_backup_wings_create_threads")]
                    pub create_threads: usize,
                    #[serde(default = "system_backup_wings_restore_threads")]
                    pub restore_threads: usize,

                    #[serde(default)]
                    pub archive_format: crate::server::filesystem::archive::ArchiveFormat,
                },
                #[serde(default)]
                #[schema(inline)]
                pub s3: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsS3 {
                    #[serde(default = "system_backup_s3_create_threads")]
                    pub create_threads: usize,
                    #[serde(default = "system_backup_s3_streaming")]
                    pub streaming: bool,
                    #[serde(default = "system_backup_s3_part_upload_timeout")]
                    pub part_upload_timeout: u64,
                    #[serde(default = "system_backup_s3_retry_limit")]
                    pub retry_limit: u64,
                },
                #[serde(default)]
                #[schema(inline)]
                pub ddup_bak: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsDdupBak {
                    #[serde(default = "system_backup_ddup_bak_create_threads")]
                    pub create_threads: usize,
                    #[serde(default = "system_backup_ddup_bak_restore_threads")]
                    pub restore_threads: usize,

                    #[serde(default)]
                    pub compression_format: #[derive(ToSchema, Clone, Copy, Deserialize, Serialize, Default)] #[serde(rename_all = "snake_case")] pub enum SystemBackupsDdupBakCompressionFormat {
                        None,
                        Deflate,
                        Gzip,
                        Brotli,
                        #[default]
                        Zstd
                    },
                },
                #[serde(default)]
                #[schema(inline)]
                pub restic: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsRestic {
                    #[serde(default = "system_backup_restic_repository")]
                    pub repository: SystemPath,
                    #[serde(default = "system_backup_restic_password_file")]
                    pub password_file: SystemPath,

                    #[serde(default = "system_backup_restic_retry_lock_seconds")]
                    pub retry_lock_seconds: u64,
                    #[serde(default)]
                    pub environment: BTreeMap<String, String>,
                },
                #[serde(default)]
                #[schema(inline)]
                pub kopia: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsKopia {
                    #[serde(default)]
                    pub create_threads: usize,
                    #[serde(default = "system_backup_kopia_restore_threads")]
                    pub restore_threads: usize,
                    #[serde(default = "system_backup_kopia_retry_limit")]
                    pub retry_limit: u64,
                },
                #[serde(default)]
                #[schema(inline)]
                pub btrfs: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsBtrfs {
                    #[serde(default = "system_backup_btrfs_restore_threads")]
                    pub restore_threads: usize,

                    #[serde(default = "system_backup_btrfs_create_read_only")]
                    pub create_read_only: bool,
                },
                #[serde(default)]
                #[schema(inline)]
                pub zfs: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsZfs {
                    #[serde(default = "system_backup_zfs_restore_threads")]
                    pub restore_threads: usize,
                },
                #[serde(default)]
                #[schema(inline)]
                pub pbs: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemBackupsPbs {
                    #[serde(default = "system_backup_pbs_create_threads")]
                    pub create_threads: usize,
                    #[serde(default = "system_backup_pbs_download_concurrency")]
                    pub download_concurrency: usize,
                },
            },

            #[serde(default)]
            #[schema(inline)]
            pub transfers: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct SystemTransfers {
                #[serde(default)]
                pub download_limit: MiB,
            },
        },
        #[serde(default)]
        pub executor: crate::server::executor::ExecutorKind,
        #[serde(default)]
        #[schema(inline)]
        pub docker: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct Docker {
            #[serde(default = "docker_socket")]
            pub socket: String,
            #[serde(default)]
            pub server_name_in_container_name: bool,
            #[serde(default = "docker_delete_container_on_stop")]
            pub delete_container_on_stop: bool,

            #[serde(default)]
            #[schema(inline)]
            pub network: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerNetwork {
                #[serde(default = "docker_network_interface")]
                pub interface: String,
                #[serde(default)]
                pub disable_interface_binding: bool,
                #[serde(default = "docker_network_dns")]
                pub dns: Vec<String>,
                #[serde(default = "docker_network_dns_options")]
                pub dns_options: Vec<String>,

                #[serde(default = "docker_network_name")]
                pub name: String,
                #[serde(default)]
                pub ispn: bool,
                #[serde(default = "docker_network_driver")]
                pub driver: String,
                #[serde(default = "docker_network_mode", alias = "network_mode")]
                pub mode: String,
                #[serde(default)]
                pub is_internal: bool,
                #[serde(default = "docker_network_enable_icc")]
                pub enable_icc: bool,
                #[serde(default = "docker_network_network_mtu")]
                pub network_mtu: u64,

                #[serde(default)]
                #[schema(inline)]
                pub interfaces: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerNetworkInterfaces {
                    #[serde(default)]
                    #[schema(inline)]
                    pub v4: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerNetworkInterfacesV4 {
                        #[serde(default = "docker_network_interfaces_v4_enabled")]
                        pub enabled: bool,
                        #[serde(default = "docker_network_interfaces_v4_subnet")]
                        pub subnet: String,
                        #[serde(default = "docker_network_interfaces_v4_gateway")]
                        pub gateway: String,
                    },
                    #[serde(default)]
                    #[schema(inline)]
                    pub v6: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerNetworkInterfacesV6 {
                        #[serde(default = "docker_network_interfaces_v6_enabled")]
                        pub enabled: bool,
                        #[serde(default = "docker_network_interfaces_v6_subnet")]
                        pub subnet: String,
                        #[serde(default = "docker_network_interfaces_v6_gateway")]
                        pub gateway: String,
                    },
                },
            },

            #[serde(default)]
            #[schema(inline)]
            pub firewall: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerFirewall {
                #[serde(default)]
                pub backend: crate::server::firewall::FirewallBackendKind,
                #[serde(default = "docker_firewall_source_file_max_entries")]
                pub source_file_max_entries: u64,
                #[serde(default = "docker_firewall_source_file_max_bytes")]
                pub source_file_max_bytes: u64,
            },

            #[serde(default)]
            #[schema(inline)]
            pub bandwidth: #[derive(Clone, Copy, ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerBandwidth {
                #[serde(default)]
                pub backend: crate::server::bandwidth::BandwidthBackendKind,
                /// replaced by `backend`, only read to migrate older configs
                #[serde(default, skip_serializing)]
                #[schema(ignore)]
                pub enabled: Option<bool>,
            },

            #[serde(default)]
            pub domainname: String,
            #[serde(default)]
            #[schema(inline)]
            pub registries: HashMap<String, #[derive(ToSchema, Deserialize, Serialize)] pub struct DockerRegistryConfiguration {
                pub username: String,
                pub password: String,
            }>,
            #[serde(default)]
            #[schema(inline)]
            pub registry_image_fetch_cache: #[derive(Clone, Copy, ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerRegistryImageFetchCache {
                #[serde(default = "docker_registry_image_fetch_cache_enabled")]
                pub enabled: bool,
                #[serde(default = "docker_registry_image_fetch_cache_duration")]
                pub duration: u64,
                #[serde(default)]
                pub background_refresh: bool,
            },

            #[serde(default = "docker_tmpfs_size")]
            pub tmpfs_size: MiB,
            #[serde(default)]
            pub shm_size: MiB,
            #[serde(default)]
            pub container_runtime: crate::server::executor::docker::runtime::ContainerRuntimeKind,
            #[serde(default = "docker_container_pid_limit")]
            pub container_pid_limit: u64,
            #[serde(default = "docker_container_apply_seccomp")]
            pub container_apply_seccomp: bool,
            #[serde(default)]
            pub container_no_new_privileges_whitelist: HashSet<uuid::Uuid>,
            #[serde(default)]
            pub container_namespaces_whitelist: HashSet<uuid::Uuid>,
            #[serde(default)]
            pub container_apparmor_profile: String,
            #[serde(default)]
            #[schema(inline)]
            pub container_ulimits: Vec<#[derive(Clone, ToSchema, Deserialize, Serialize)] pub struct DockerUlimit {
                pub name: String,
                pub soft: i64,
                pub hard: i64,
            }>,
            #[serde(default)]
            pub container_sysctls: HashMap<String, String>,
            #[serde(default = "docker_numa_memory_binding")]
            pub numa_memory_binding: bool,

            #[serde(default = "docker_cpu_period")]
            pub cpu_period: u64,

            #[serde(default)]
            #[schema(inline)]
            pub cfs_burst: #[derive(Clone, Copy, ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerCfsBurst {
                #[serde(default = "docker_cfs_burst_enabled")]
                pub enabled: bool,
                #[serde(default = "docker_cfs_burst_multiple")]
                pub multiple: f64,
            },

            #[serde(default)]
            #[schema(inline)]
            pub startup_boost: #[derive(Clone, Copy, ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerStartupBoost {
                #[serde(default)]
                pub enabled: bool,
                #[serde(default = "docker_startup_boost_timeout")]
                pub timeout: u64,
                #[serde(default = "docker_startup_boost_max_concurrent")]
                pub max_concurrent: u64,
            },

            #[serde(default)]
            #[schema(inline)]
            pub runtime_boost: #[derive(Clone, Copy, ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerRuntimeBoost {
                #[serde(default)]
                pub enabled: bool,
                #[serde(default = "docker_runtime_boost_threshold")]
                /// % of the configured cpu limit
                pub threshold: u64,
                #[serde(default = "docker_runtime_boost_sustained")]
                pub sustained: u64,
                #[serde(default = "docker_runtime_boost_multiple")]
                pub multiple: f64,
                #[serde(default = "docker_runtime_boost_duration")]
                pub duration: u64,
                #[serde(default = "docker_runtime_boost_cooldown")]
                pub cooldown: u64,
                #[serde(default = "docker_runtime_boost_max_concurrent")]
                pub max_concurrent: u64,
            },

            #[cfg(unix)]
            #[serde(default)]
            #[schema(inline)]
            pub lxcfs: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerLxcfs {
                #[cfg(unix)]
                #[serde(default)]
                pub enabled: bool,
                #[cfg(unix)]
                #[serde(default = "docker_lxcfs_directory")]
                pub directory: SystemPath,
            },

            #[serde(default)]
            #[schema(inline)]
            pub installer_limits: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerInstallerLimits {
                #[serde(default = "docker_installer_limits_timeout")]
                pub timeout: u64,

                #[serde(default = "docker_installer_limits_memory")]
                pub memory: MiB,
                #[serde(default = "docker_installer_limits_cpu")]
                /// %
                pub cpu: u64,
            },

            #[serde(default)]
            #[schema(inline)]
            pub overhead: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerOverhead {
                #[serde(default)]
                pub r#override: bool,
                #[serde(default = "docker_overhead_default_multiplier")]
                pub default_multiplier: f64,

                #[serde(default)]
                /// Memory Limit MiB -> Multiplier
                pub multipliers: BTreeMap<MiB, f64>,
            },

            #[serde(default)]
            pub userns_mode: String,
            #[serde(default)]
            pub mount_options: Vec<String>,

            #[serde(default)]
            #[schema(inline)]
            pub log_config: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct DockerLogConfig {
                #[serde(default = "docker_log_config_type")]
                pub r#type: String,
                #[serde(default = "docker_log_config_config")]
                pub config: BTreeMap<String, String>,
            },
        },

        #[serde(default)]
        #[schema(inline)]
        pub limits: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct Limits {
            #[serde(default = "limits_server_concurrent_pulls")]
            /// 0 = unlimited
            pub server_concurrent_pulls: usize,
            #[serde(default)]
            /// 0 = unlimited
            pub server_concurrent_operations: usize,
            #[serde(default = "limits_file_patch_size")]
            pub file_patch_size: MiB,
            #[serde(default = "limits_file_patch_total_size")]
            pub file_patch_total_size: MiB,
        },

        #[serde(default)]
        #[schema(inline)]
        pub throttles: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct Throttles {
            #[serde(default = "throttles_enabled")]
            pub enabled: bool,
            #[serde(default = "throttles_lines")]
            pub lines: u64,
            #[serde(default = "throttles_line_reset_interval")]
            /// ms
            pub line_reset_interval: u64,
        },

        #[serde(default)]
        #[schema(inline)]
        pub tundra: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct Tundra {
            #[serde(default)]
            pub enabled: bool,

            #[serde(default = "tundra_data_directory")]
            pub data_directory: SystemPath,

            #[serde(default)]
            /// when empty, the binary is extracted from source_image
            pub binary: SystemPath,

            #[serde(default = "tundra_image")]
            pub image: String,
            #[serde(default = "tundra_source_image")]
            pub source_image: String,
            /// Local IP for the QUIC listener. The panel supplies the tunnel port.
            #[serde(default = "tundra_bind_address")]
            #[schema(value_type = String)]
            pub bind_address: std::net::IpAddr,
            #[serde(default = "tundra_metrics_port")]
            pub metrics_port: u16,
        },

        #[serde(default)]
        pub remote: String,
        #[serde(default)]
        #[schema(inline)]
        pub remote_headers: BTreeMap<String, String>,
        #[serde(default)]
        #[schema(inline)]
        pub remote_query: #[derive(ToSchema, Clone, Copy, Deserialize, Serialize, DefaultFromSerde)] #[serde(default)] pub struct RemoteQuery {
            #[serde(default = "remote_query_timeout")]
            pub timeout: u64,
            #[serde(default = "remote_query_boot_servers_per_page")]
            pub boot_servers_per_page: u64,
            #[serde(default = "remote_query_retry_limit")]
            pub retry_limit: u64,
        },

        #[serde(default)]
        pub allowed_mounts: Vec<compact_str::CompactString>,
        #[serde(default)]
        pub allowed_devices: Vec<compact_str::CompactString>,
        #[serde(default)]
        pub allowed_origins: Vec<String>,

        #[serde(default)]
        pub allow_cors_private_network: bool,
        #[serde(default)]
        pub ignore_panel_config_updates: bool,
        #[serde(default)]
        pub ignore_panel_wings_upgrades: bool,
    }
}

impl SystemSftp {
    pub fn validate(&self) -> Result<(), anyhow::Error> {
        if self.key_algorithms.is_empty() {
            return Err(anyhow::anyhow!(
                "system.sftp.key_algorithms must contain at least one host key algorithm"
            ));
        }

        let mut seen = HashSet::new();
        for alg in &self.key_algorithms {
            if !seen.insert(*alg) {
                return Err(anyhow::anyhow!(
                    "system.sftp.key_algorithms contains {alg} more than once"
                ));
            }
        }

        Ok(())
    }
}

impl SystemCrashHistory {
    pub fn validate(&self) -> Result<(), anyhow::Error> {
        let max = crate::server::crash_history::MAX_RECORD_SIZE;
        if self.record_size_cap > max {
            return Err(anyhow::anyhow!(
                "system.crash_history.record_size_cap may be at most {max} bytes"
            ));
        }

        Ok(())
    }
}

impl SystemResourceHistory {
    pub fn validate(&self) -> Result<(), anyhow::Error> {
        let max_tiers = crate::server::resource_history::MAX_TIERS;
        if self.tiers.len() > max_tiers {
            return Err(anyhow::anyhow!(
                "system.resource_history.tiers may contain at most {max_tiers} tiers"
            ));
        }

        let mut seen = HashSet::new();
        for tier in &self.tiers {
            if tier.step == 0 {
                return Err(anyhow::anyhow!(
                    "system.resource_history.tiers step must be at least 1 second"
                ));
            }
            if tier.retention != 0 && tier.retention < tier.step {
                return Err(anyhow::anyhow!(
                    "system.resource_history.tiers retention of the {}s tier must be 0 or at least its step",
                    tier.step
                ));
            }
            if !seen.insert(tier.step) {
                return Err(anyhow::anyhow!(
                    "system.resource_history.tiers contains the {}s step more than once",
                    tier.step
                ));
            }
        }

        Ok(())
    }
}

impl Docker {
    /// The configured CFS period in microseconds, clamped to what the kernel accepts.
    pub fn cpu_period_us(&self) -> i64 {
        self.cpu_period.clamp(1000, 1000000) as i64
    }
}

impl DockerOverhead {
    /// ```yaml
    /// multipliers:
    ///   1024: 1.05
    ///   2048: 1.10
    /// ```
    /// means, <=1024MiB ram = 1.05 multiplier,
    /// <=2048MiB ram = 1.10 multiplier,
    /// >2048MiB ram = 1.05 multiplier (default_multiplier)
    pub fn get_multiplier(&self, memory: MiB) -> f64 {
        if !self.r#override {
            if memory.as_mib() <= 2048 {
                return 1.15;
            } else if memory.as_mib() <= 4096 {
                return 1.10;
            }

            return 1.05;
        }

        for (m, v) in self.multipliers.iter() {
            if memory <= *m {
                return *v;
            }
        }

        self.default_multiplier
    }

    #[inline]
    pub fn get_memory(&self, memory: MiB) -> MiB {
        let multiplier = self.get_multiplier(memory);

        MiB((memory.as_mib() as f64 * multiplier) as u64)
    }
}

pub const FORBIDDEN_PATHS: &[&str] = &[
    "uuid",
    "token",
    "token_id",
    "remote",
    "remote_headers",
    "system.root_directory",
    "system.log_directory",
    "system.data",
    "system.diffs_directory",
    "system.vmount_directory",
    "system.archive_directory",
    "system.backup_directory",
    "system.tmp_directory",
    "system.passwd.directory",
    "system.backups.restic.repository",
    "system.backups.restic.password_file",
    "system.backups.restic.environment",
    "system.backups.mounting.path",
    "system.username",
    "system.user",
    "system.passwd",
    "docker.socket",
    "docker.network.mode",
    "docker.userns_mode",
    "docker.mount_options",
    "docker.container_runtime",
    "docker.container_apply_seccomp",
    "docker.container_no_new_privileges_whitelist",
    "docker.container_namespaces_whitelist",
    "docker.container_apparmor_profile",
    "docker.container_sysctls",
    "docker.lxcfs.directory",
    "tundra.data_directory",
    "tundra.binary",
    "tundra.image",
    "tundra.source_image",
    "tundra.bind_address",
    "allowed_mounts",
    "allowed_devices",
    "ignore_panel_config_updates",
    "ignore_panel_wings_upgrades",
    "api.host",
    "api.port",
    "api.ssl",
    "api.trusted_proxies",
    "api.disable_remote_download",
    "api.remote_download_blocked_cidrs",
    "api.schedule.steps.http_request",
];

#[allow(dead_code)]
pub struct ConfigGuard(
    tracing_appender::non_blocking::WorkerGuard,
    tracing_appender::non_blocking::WorkerGuard,
);

pub type ConfigSnapshot = arc_swap::Guard<Arc<InnerConfig>>;
type ReloadHandle =
    tracing_subscriber::reload::Handle<Targets, Layered<LevelFilter, tracing_subscriber::Registry>>;

const LOG_CHANNEL_LINES: usize = 4096;

struct LocalTimer;

impl tracing_subscriber::fmt::time::FormatTime for LocalTimer {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        write!(
            w,
            "{}",
            jiff::ZonedDateTime::now().strftime("%Y-%m-%d %H:%M:%S %z")
        )
    }
}
const LEGACY_LIMITS_WARNING: &str = "migrated api.server_remote_download_limit to limits.server_concurrent_pulls, the old key is no longer used";
const LEGACY_BANDWIDTH_WARNING: &str =
    "migrated docker.bandwidth.enabled to docker.bandwidth.backend, the old key is no longer used";
const LEGACY_SFTP_KEY_ALGORITHM_WARNING: &str = "migrated system.sftp.key_algorithm to system.sftp.key_algorithms, the old key is no longer used";

fn log_filter(debug: bool) -> Targets {
    let crate_level = if debug {
        LevelFilter::DEBUG
    } else {
        LevelFilter::INFO
    };

    Targets::new()
        .with_default(LevelFilter::INFO)
        .with_target("wings_rs", crate_level)
        .with_target("pbs_client", crate_level)
}

pub struct Config {
    inner: ArcSwap<InnerConfig>,
    log_reload_handle: ReloadHandle,

    pub path: String,
    pub ignore_certificate_errors: bool,
    pub disk_check_concurrency_semaphore: ArcSwap<tokio::sync::Semaphore>,
    pub client: crate::remote::client::Client,
    pub jwt: crate::remote::jwt::JwtClient,
}

impl Config {
    #[cfg(unix)]
    pub const DEFAULT_PATH: &'static str = "/etc/calagopus-wings/config.yml";
    #[cfg(windows)]
    pub const DEFAULT_PATH: &'static str = "C:\\ProgramData\\Calagopus-Wings\\config.yml";

    pub fn find() -> Option<&'static str> {
        let paths = [
            #[cfg(unix)]
            "/etc/calagopus-wings/config.yml",
            #[cfg(unix)]
            "/etc/pterodactyl/config.yml",
            #[cfg(unix)]
            "/etc/pelican/config.yml",
            #[cfg(windows)]
            "C:\\ProgramData\\Calagopus-Wings\\config.yml",
            "./config.yml",
        ];

        paths
            .iter()
            .find(|path| std::path::Path::new(path).exists())
            .copied()
    }

    pub fn open(
        path: &str,
        debug: bool,
        ignore_debug: bool,
        ignore_certificate_errors: bool,
    ) -> Result<(Arc<Self>, ConfigGuard), anyhow::Error> {
        let file = File::open(path).context(format!("failed to open config file {path}"))?;
        let reader = std::io::BufReader::new(file);
        let mut inner: InnerConfig = serde_saphyr::from_reader(reader)
            .context(format!("failed to parse config file {path}"))?;

        #[cfg(unix)]
        let migrated_tmp_directory = Self::migrate_tmp_directory(&mut inner);
        let migrated_legacy_limits = Self::migrate_legacy_limits(&mut inner);
        let migrated_legacy_bandwidth = Self::migrate_legacy_bandwidth(&mut inner);
        let migrated_legacy_sftp_key_algorithm =
            Self::migrate_legacy_sftp_key_algorithm(&mut inner)?;
        let migrated_offset_timezone = Self::migrate_offset_timezone(&mut inner);
        let (mut inner, env_overrides) = crate::env_overrides::apply_to_config(inner)?;

        Self::ensure_directories(&inner)?;

        let (stdout_writer, stdout_guard) =
            tracing_appender::non_blocking::NonBlockingBuilder::default()
                .buffered_lines_limit(LOG_CHANNEL_LINES)
                .finish(BufWriter::new(std::io::stdout()));

        let latest_log_path = inner.system.log_directory.as_path(&inner).join("wings.log");
        let latest_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&latest_log_path)
            .context("failed to open latest log file")?;

        let rolling_appender = tracing_appender::rolling::Builder::new()
            .filename_prefix("wings")
            .filename_suffix("log")
            .max_log_files(30)
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .build(inner.system.log_directory.as_path(&inner))
            .context("failed to create rolling log file appender")?;

        let (file_appender, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .buffered_lines_limit(LOG_CHANNEL_LINES)
            .finish(BufWriter::new(latest_file.and(rolling_appender)));

        #[cfg(unix)]
        {
            Self::ensure_user(&mut inner)?;
            Self::ensure_passwd(&inner)?;
        }

        if debug {
            inner.debug = true;
        }

        Self::validate_inner(&inner)?;
        Self::save_to(path, &inner)?;

        let initial_filter = log_filter(inner.debug && !ignore_debug);
        let (reload_layer, log_reload_handle) =
            tracing_subscriber::reload::Layer::new(initial_filter);

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_timer(LocalTimer)
            .with_writer(stdout_writer.and(file_appender))
            .with_ansi(std::io::stdout().is_terminal())
            .with_target(false)
            .with_level(true)
            .with_file(true)
            .with_line_number(true);

        tracing_subscriber::registry()
            .with(LevelFilter::DEBUG)
            .with(reload_layer)
            .with(fmt_layer)
            .try_init()
            .context("failed to install tracing subscriber")?;

        #[cfg(unix)]
        if let Some((old, new)) = migrated_tmp_directory {
            tracing::warn!(
                "migrated system.tmp_directory from {old} to {new}, {old} is no longer used and can be removed"
            );
        }

        if migrated_legacy_limits {
            tracing::warn!("{LEGACY_LIMITS_WARNING}");
        }
        if migrated_legacy_bandwidth {
            tracing::warn!("{LEGACY_BANDWIDTH_WARNING}");
        }
        if migrated_legacy_sftp_key_algorithm {
            tracing::warn!("{LEGACY_SFTP_KEY_ALGORITHM_WARNING}");
        }
        if let Some((old, new)) = migrated_offset_timezone {
            tracing::warn!(
                "replaced the bare offset {old} in system.timezone with {new}, bare offsets are not valid timezones so schedules and containers ran on UTC until now"
            );
        }

        for applied in &env_overrides.applied {
            tracing::info!("applied environment override {applied}");
        }
        for unknown in &env_overrides.unknown {
            tracing::warn!("ignoring environment override {unknown}, no matching config option");
        }

        let disk_check_concurrency_semaphore = ArcSwap::from_pointee(tokio::sync::Semaphore::new(
            inner.system.disk_check_concurrency,
        ));
        let client = crate::remote::client::Client::new(&inner, ignore_certificate_errors);
        let jwt = crate::remote::jwt::JwtClient::new(&inner)?;

        let config = Arc::new(Self {
            inner: ArcSwap::new(Arc::new(inner)),
            log_reload_handle,

            path: path.to_string(),
            ignore_certificate_errors,
            disk_check_concurrency_semaphore,
            client,
            jwt,
        });

        Ok((config, ConfigGuard(guard, stdout_guard)))
    }

    #[cfg(test)]
    pub fn mock() -> Self {
        let mut inner = InnerConfig::default();
        inner.token = "test-token".into();
        let client = crate::remote::client::Client::new(&inner, true);
        let jwt = crate::remote::jwt::JwtClient::new(&inner).expect("failed to create jwt client");

        Self {
            inner: ArcSwap::new(Arc::new(inner)),
            log_reload_handle: tracing_subscriber::reload::Layer::new(log_filter(false)).1,
            path: String::new(),
            ignore_certificate_errors: false,
            disk_check_concurrency_semaphore: ArcSwap::from_pointee(tokio::sync::Semaphore::new(1)),
            client,
            jwt,
        }
    }

    #[inline]
    pub fn load(&self) -> ConfigSnapshot {
        self.inner.load()
    }

    pub fn replace(&self, mut new: InnerConfig) -> Result<(), anyhow::Error> {
        if Self::migrate_legacy_limits(&mut new) {
            tracing::warn!("{LEGACY_LIMITS_WARNING}");
        }
        if Self::migrate_legacy_bandwidth(&mut new) {
            tracing::warn!("{LEGACY_BANDWIDTH_WARNING}");
        }
        if Self::migrate_legacy_sftp_key_algorithm(&mut new)? {
            tracing::warn!("{LEGACY_SFTP_KEY_ALGORITHM_WARNING}");
        }
        if let Some((old, new)) = Self::migrate_offset_timezone(&mut new) {
            tracing::warn!(
                "replaced the bare offset {old} in system.timezone with {new}, bare offsets are not valid timezones"
            );
        }
        let (new, _) = crate::env_overrides::apply_to_config(new)?;
        Self::validate_inner(&new)?;
        Self::save_to(&self.path, &new)?;

        let old = self.load();
        let old_debug = old.debug;
        let new_debug = new.debug;
        let old_concurrency = old.system.disk_check_concurrency;
        let new_concurrency = new.system.disk_check_concurrency;
        let sftp_crypto_changed = old.system.sftp.key_algorithms != new.system.sftp.key_algorithms
            || old.system.sftp.post_quantum_kex != new.system.sftp.post_quantum_kex;
        drop(old);

        self.inner.store(Arc::new(new));

        if sftp_crypto_changed {
            tracing::warn!(
                "system.sftp.key_algorithms or system.sftp.post_quantum_kex changed; restart wings to apply to the ssh server"
            );
        }

        if old_debug != new_debug {
            self.log_reload_handle
                .modify(|filter| *filter = log_filter(new_debug))
                .context("failed to reload tracing level filter")?;
        }

        if new_concurrency != old_concurrency {
            self.disk_check_concurrency_semaphore
                .store(Arc::new(tokio::sync::Semaphore::new(new_concurrency)));
        }

        Ok(())
    }

    #[allow(clippy::mut_from_ref)]
    unsafe fn mutate_in_place(&self) -> &mut InnerConfig {
        let arc = self.inner.load();
        let ptr = Arc::as_ptr(&arc) as *mut InnerConfig;
        unsafe { &mut *ptr }
    }

    #[allow(clippy::mut_from_ref)]
    #[cfg(test)]
    pub fn mutate_in_place_for_testing(&self) -> &mut InnerConfig {
        unsafe { self.mutate_in_place() }
    }

    fn save_to(path: &str, inner: &InnerConfig) -> Result<(), anyhow::Error> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(path)
            .context(format!("failed to create config file {path}"))?;
        let mut writer = std::io::BufWriter::new(file);
        serde_saphyr::to_io_writer(&mut writer, inner)
            .context(format!("failed to write config file {path}"))?;
        Ok(())
    }

    pub fn save_new(path: &str, config: InnerConfig) -> Result<(), anyhow::Error> {
        if let Some(parent) = Path::new(path).parent() {
            std::fs::create_dir_all(parent)
                .context(format!("failed to create config directory {path}"))?;
        }
        Self::save_to(path, &config)
    }

    pub fn save(&self) -> Result<(), anyhow::Error> {
        let snap = self.load();
        Self::validate_inner(&snap)?;
        Self::save_to(&self.path, &snap)
    }

    #[inline]
    pub fn find_ip(
        &self,
        headers: &HeaderMap,
        connect_info: ConnectInfo<std::net::SocketAddr>,
    ) -> std::net::IpAddr {
        let cfg = self.load();

        let trusted = headers
            .get("X-Real-Ip-Token")
            .and_then(|token| token.to_str().ok())
            .is_some_and(|token| {
                constant_time_eq::constant_time_eq(token.as_bytes(), cfg.token.as_bytes())
            })
            || cfg
                .api
                .trusted_proxies
                .iter()
                .any(|cidr| cidr.contains(&connect_info.ip()));

        if trusted {
            fn find_forwarded_ip(
                forwarded: &str,
                trusted_proxies: &[cidr::IpCidr],
            ) -> Option<std::net::IpAddr> {
                for entry in forwarded.rsplit(',') {
                    let ip: std::net::IpAddr = entry.trim().parse().ok()?;

                    if !trusted_proxies.iter().any(|cidr| cidr.contains(&ip)) {
                        return Some(ip);
                    }
                }

                None
            }

            if let Some(forwarded) = headers.get("X-Forwarded-For")
                && let Ok(forwarded) = forwarded.to_str()
                && let Some(ip) = find_forwarded_ip(forwarded, &cfg.api.trusted_proxies)
            {
                return ip;
            }

            if let Some(forwarded) = headers.get("X-Real-IP")
                && let Ok(forwarded) = forwarded.to_str()
                && let Ok(ip) = forwarded.trim().parse()
            {
                return ip;
            }
        }

        connect_info.ip()
    }

    fn validate_inner(cfg: &InnerConfig) -> Result<(), anyhow::Error> {
        if cfg.api.send_offline_server_logs && cfg.docker.delete_container_on_stop {
            tracing::warn!(
                "you have enabled sending offline server logs, but also deleting containers on stop. This will result in no logs being sent for stopped servers."
            );
        }
        #[cfg(unix)]
        if matches!(
            cfg.system.disk_limiter_mode,
            crate::server::filesystem::limiter::DiskLimiterMode::FuseQuota
        ) && !cfg.docker.delete_container_on_stop
        {
            tracing::warn!(
                "you have enabled FUSEquota disk limiting, but also disabled deleting containers on stop. This can cause issues if you try manually starting things. this setup is not recommended."
            );
        }
        #[cfg(unix)]
        if matches!(
            cfg.system.disk_limiter_mode,
            crate::server::filesystem::limiter::DiskLimiterMode::FuseQuota
        ) && std::env::var("OCI_CONTAINER").is_ok()
        {
            for _ in 0..5 {
                tracing::error!(
                    "you have enabled FUSEquota disk limiting while running in a container. this setup is NOT recommended and WILL cause issues when the container recreates."
                );
            }

            tracing::info!("waiting 10 seconds to allow you to read the above message...");
            if std::env::var("ALLOW_FUSEQUOTA_CONTAINER_USAGE").is_err() {
                std::thread::sleep(std::time::Duration::from_secs(10));
            }
            tracing::warn!("you are treading on thin ice. proceed at your own risk.");
        }

        if cfg.docker.network.mode == docker_network_mode()
            && cfg.docker.network.name != docker_network_name()
        {
            tracing::warn!(
                "docker.network.mode is set to the default \"{}\" while docker.network.name is \"{}\", containers will be attached to a network that does not exist. if this is not intentional, set docker.network.mode to \"{}\".",
                cfg.docker.network.mode,
                cfg.docker.network.name,
                cfg.docker.network.name
            );
        }

        #[cfg(unix)]
        if cfg.system.user.uid == 0 || cfg.system.user.gid == 0 {
            return Err(anyhow::anyhow!(
                "refusing to use user with UID or GID of 0 (root), please check your wings config and change system.username to a non-root user"
            ));
        }

        cfg.system.sftp.validate()?;
        cfg.system.crash_history.validate()?;
        cfg.system.resource_history.validate()?;

        if cfg.remote.is_empty() {
            return Err(anyhow::anyhow!(
                "invalid remote configuration, cannot connect to panel without a remote"
            ));
        }

        if !cfg.remote.starts_with("http://") && !cfg.remote.starts_with("https://") {
            return Err(anyhow::anyhow!(
                "invalid remote configuration, cannot connect to panel without http:// or https:// protocol"
            ));
        }

        const MIN_DIRECTORY_SEGMENTS: usize = 1;
        let directories = &[
            (&cfg.system.root_directory, "root_directory"),
            (&cfg.system.log_directory, "log_directory"),
            (&cfg.system.data_directory, "data_directory"),
            (&cfg.system.diffs_directory, "diffs_directory"),
            (&cfg.system.vmount_directory, "vmount_directory"),
            (&cfg.system.archive_directory, "archive_directory"),
            (&cfg.system.backup_directory, "backup_directory"),
            (&cfg.system.tmp_directory, "tmp_directory"),
        ];

        for (dir, name) in directories {
            let path = dir.as_path(cfg);
            let segments = path
                .components()
                .filter(|c| matches!(c, std::path::Component::Normal(_)))
                .count();
            if segments < MIN_DIRECTORY_SEGMENTS {
                return Err(anyhow::anyhow!(
                    "the {} '{}' must have at least {} segment(s)",
                    name,
                    path.display(),
                    MIN_DIRECTORY_SEGMENTS
                ));
            }
        }

        Ok(())
    }

    #[cfg(unix)]
    fn migrate_tmp_directory(cfg: &mut InnerConfig) -> Option<(String, String)> {
        const LEGACY_TMP_DIRECTORIES: [&str; 2] = ["/tmp/calagopus-wings", "/tmp/pterodactyl"];

        let old = cfg.system.tmp_directory.as_str(cfg).into_owned();
        if !LEGACY_TMP_DIRECTORIES.contains(&old.as_str()) {
            return None;
        }

        cfg.system.tmp_directory = system_tmp_directory();

        Some((old, cfg.system.tmp_directory.as_str(cfg).into_owned()))
    }

    fn migrate_offset_timezone(cfg: &mut InnerConfig) -> Option<(String, String)> {
        let &[sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] = cfg.system.timezone.as_bytes() else {
            return None;
        };
        if ![h1, h2, m1, m2].iter().all(u8::is_ascii_digit) {
            return None;
        }

        let digit = |byte: u8| i32::from(byte - b'0');
        let seconds = (digit(h1) * 10 + digit(h2)) * 3600 + (digit(m1) * 10 + digit(m2)) * 60;
        let seconds = if sign == b'-' { -seconds } else { seconds };

        let old = cfg.system.timezone.to_string();
        cfg.system.timezone = offset_timezone(seconds);

        Some((old, cfg.system.timezone.to_string()))
    }

    fn migrate_legacy_limits(cfg: &mut InnerConfig) -> bool {
        let Some(limit) = cfg.api.server_remote_download_limit.take() else {
            return false;
        };

        if limit == 0 {
            cfg.api.disable_remote_download = true;
        } else {
            cfg.limits.server_concurrent_pulls = limit;
        }

        true
    }

    fn migrate_legacy_bandwidth(cfg: &mut InnerConfig) -> bool {
        let Some(enabled) = cfg.docker.bandwidth.enabled.take() else {
            return false;
        };

        if !enabled {
            cfg.docker.bandwidth.backend = crate::server::bandwidth::BandwidthBackendKind::Disabled;
        }

        true
    }

    fn migrate_legacy_sftp_key_algorithm(cfg: &mut InnerConfig) -> Result<bool, anyhow::Error> {
        let Some(legacy) = cfg.system.sftp.key_algorithm.take() else {
            return Ok(false);
        };

        let algorithm: crate::ssh::SftpHostKeyAlgorithm = legacy.parse().map_err(|err| {
            anyhow::anyhow!("invalid legacy system.sftp.key_algorithm {legacy:?}: {err}")
        })?;

        if algorithm != crate::ssh::SftpHostKeyAlgorithm::Ed25519 {
            cfg.system.sftp.key_algorithms = vec![algorithm];
        }

        Ok(true)
    }

    fn ensure_directories(cfg: &InnerConfig) -> std::io::Result<()> {
        let directories = vec![
            &cfg.system.root_directory,
            &cfg.system.log_directory,
            &cfg.system.data_directory,
            &cfg.system.diffs_directory,
            &cfg.system.vmount_directory,
            &cfg.system.archive_directory,
            &cfg.system.backup_directory,
            &cfg.system.tmp_directory,
        ];

        for dir in directories {
            let path = dir.as_path(cfg);
            if !path.exists() {
                std::fs::create_dir_all(&path)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
                }
            }
        }

        #[cfg(unix)]
        {
            let passwd_dir = cfg.system.passwd.directory.as_path(cfg);
            if cfg.system.passwd.enabled && !passwd_dir.exists() {
                use std::os::unix::fs::PermissionsExt;
                std::fs::create_dir_all(&passwd_dir)?;
                std::fs::set_permissions(&passwd_dir, std::fs::Permissions::from_mode(0o755))?;
            }
        }

        Ok(())
    }

    #[cfg(unix)]
    fn ensure_rootless_userns_mode(cfg: &mut InnerConfig) {
        if !cfg.docker.userns_mode.is_empty() {
            return;
        }

        cfg.docker.userns_mode = format!(
            "keep-id:uid={},gid={}",
            cfg.system.user.rootless.container_uid, cfg.system.user.rootless.container_gid
        );
    }

    #[cfg(unix)]
    fn ensure_user(cfg: &mut InnerConfig) -> Result<(), anyhow::Error> {
        let release =
            std::fs::read_to_string("/etc/os-release").unwrap_or_else(|_| "unknown".to_string());

        if release.contains("distroless") || std::env::var("OCI_CONTAINER").is_ok() {
            cfg.system.username =
                std::env::var("WINGS_USERNAME").map_or_else(|_| system_username(), |u| u.into());
            cfg.system.user.uid = std::env::var("WINGS_UID")
                .unwrap_or_else(|_| "988".to_string())
                .parse()?;
            cfg.system.user.gid = std::env::var("WINGS_GID")
                .unwrap_or_else(|_| "988".to_string())
                .parse()?;

            if cfg.system.user.rootless.enabled {
                Self::ensure_rootless_userns_mode(cfg);
            }

            return Ok(());
        }

        let users = sysinfo::Users::new_with_refreshed_list()?;

        if cfg.system.user.rootless.enabled
            && let Ok(current_pid) = sysinfo::get_current_pid()
        {
            let mut sys = sysinfo::System::new_all()?;
            sys.refresh_processes_specifics(
                sysinfo::ProcessesToUpdate::Some(&[current_pid]),
                false,
                sysinfo::ProcessRefreshKind::nothing().with_memory(),
            );

            if let Some(process) = sys.process(current_pid) {
                if let Some(user) = process.user_id() {
                    if let Some(user) = users.get_user_by_id(user) {
                        cfg.system.username = user.name().to_compact_string();
                    }

                    cfg.system.user.uid = **user;
                }
                if let Some(group) = process.group_id() {
                    cfg.system.user.gid = *group;
                }

                if cfg.system.user.uid == 0 || cfg.system.user.gid == 0 {
                    return Err(anyhow::anyhow!(
                        "refusing to use user with UID or GID of 0 (root), please check your wings config and change system.username to a non-root user or disable rootless mode"
                    ));
                }

                Self::ensure_rootless_userns_mode(cfg);

                return Ok(());
            }
        }

        let mut found_user = false;
        for user in users.iter() {
            if user.name() == cfg.system.username {
                cfg.system.user.uid = **user.id();
                cfg.system.user.gid = *user.group_id();

                if cfg.system.user.uid == 0 || cfg.system.user.gid == 0 {
                    return Err(anyhow::anyhow!(
                        "refusing to use user with UID or GID of 0 (root), please check your wings config and change system.username to a non-root user"
                    ));
                }

                found_user = true;
                break;
            }
        }

        if found_user {
            return Ok(());
        }

        let output = if release.contains("alpine") {
            std::process::Command::new("addgroup")
                .arg("-S")
                .arg(cfg.system.username.as_str())
                .output()
                .context("failed to create group")?;

            std::process::Command::new("adduser")
                .arg("-S")
                .arg("-D")
                .arg("-H")
                .arg("-G")
                .arg(cfg.system.username.as_str())
                .arg("-s")
                .arg("/sbin/nologin")
                .arg(cfg.system.username.as_str())
                .output()
                .context(format!("failed to create user {}", cfg.system.username))?
        } else {
            std::process::Command::new("useradd")
                .arg("--system")
                .arg("--no-create-home")
                .arg("--shell")
                .arg("/usr/sbin/nologin")
                .arg(cfg.system.username.as_str())
                .output()
                .context(format!("failed to create user {}", cfg.system.username))?
        };

        if !output.status.success() {
            return Err(
                anyhow::anyhow!("failed to create user {}", cfg.system.username).context(format!(
                    "failed to create user {}: {}",
                    cfg.system.username,
                    String::from_utf8_lossy(&output.stderr)
                )),
            );
        }

        let users = sysinfo::Users::new_with_refreshed_list()?;

        let Some(user) = users.iter().find(|u| u.name() == cfg.system.username) else {
            return Err(anyhow::anyhow!(
                "failed to find user {} after creating it",
                cfg.system.username
            ));
        };

        cfg.system.user.uid = **user.id();
        cfg.system.user.gid = *user.group_id();

        if cfg.system.user.uid == 0 || cfg.system.user.gid == 0 {
            return Err(anyhow::anyhow!(
                "refusing to use user with UID or GID of 0 (root), please check your wings config and change system.username to a non-root user"
            ));
        }

        Ok(())
    }

    #[cfg(unix)]
    fn ensure_passwd(cfg: &InnerConfig) -> Result<(), anyhow::Error> {
        use std::os::unix::fs::PermissionsExt;

        if cfg.system.passwd.enabled {
            let passwd_dir = cfg.system.passwd.directory.as_path(cfg);

            std::fs::write(
                passwd_dir.join("group"),
                format!(
                    "root:x:0:\ncontainer:x:{}:\nnogroup:x:65534:",
                    cfg.system.user.gid
                ),
            )
            .context(format!(
                "failed to write group file {}",
                passwd_dir.join("group").display()
            ))?;
            std::fs::set_permissions(
                passwd_dir.join("group"),
                std::fs::Permissions::from_mode(0o644),
            )
            .context(format!(
                "failed to set permissions for group file {}",
                passwd_dir.join("group").display()
            ))?;

            std::fs::write(
                passwd_dir.join("passwd"),
                format!(
                    "root:x:0:0::/root:/bin/sh\ncontainer:x:{}:{}::/home/container:/bin/sh\nnobody:x:65534:65534::/var/empty:/bin/sh\n",
                    cfg.system.user.uid, cfg.system.user.gid
                ),
            )
            .context(format!(
                "failed to write passwd file {}",
                passwd_dir.join("passwd").display()
            ))?;
            std::fs::set_permissions(
                passwd_dir.join("passwd"),
                std::fs::Permissions::from_mode(0o644),
            )
            .context(format!(
                "failed to set permissions for passwd file {}",
                passwd_dir.join("passwd").display()
            ))?;
        }

        Ok(())
    }

    pub fn vmount_path(&self, server_uuid: uuid::Uuid) -> PathBuf {
        self.resolve_as_path(|cfg| &cfg.system.vmount_directory)
            .join(server_uuid.to_compact_string())
    }

    pub fn data_path(&self, server_uuid: uuid::Uuid) -> PathBuf {
        self.resolve_as_path(|cfg| &cfg.system.data_directory)
            .join(server_uuid.to_compact_string())
    }

    pub fn tmp_data_path(&self, server_uuid: uuid::Uuid) -> PathBuf {
        self.resolve_as_path(|cfg| &cfg.system.tmp_directory)
            .join(server_uuid.to_compact_string())
    }

    /// Removes leftovers of previous runs, being the staging directories of installations that
    /// are not going to be restored and binaries extracted by other wings versions.
    pub async fn cleanup_tmp_directory(&self) {
        let installing: serde_json::Value = serde_json::from_str(
            &tokio::fs::read_to_string(
                self.resolve_as_path(|cfg| &cfg.system.root_directory)
                    .join("installing.json"),
            )
            .await
            .unwrap_or_default(),
        )
        .unwrap_or_default();

        let mut entries = match tokio::fs::read_dir(
            self.resolve_as_path(|cfg| &cfg.system.tmp_directory),
        )
        .await
        {
            Ok(entries) => entries,
            Err(_) => return,
        };

        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();

            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| installing.get(name).is_some())
            {
                continue;
            }

            if entry
                .file_type()
                .await
                .is_ok_and(|file_type| file_type.is_dir())
            {
                tokio::fs::remove_dir_all(&path).await.ok();
            } else {
                tokio::fs::remove_file(&path).await.ok();
            }
        }
    }

    pub fn daemon_prelude(&self) -> compact_str::CompactString {
        nu_ansi_term::Color::Yellow
            .bold()
            .paint(format!("[{} Daemon]:", self.load().app_name))
            .to_compact_string()
    }

    #[inline]
    pub fn resolve_as_str(&self, path: impl FnOnce(&InnerConfig) -> &SystemPath) -> String {
        let cfg = self.load();
        path(&cfg).as_str(&cfg).into_owned()
    }

    #[inline]
    pub fn resolve_as_path(&self, path: impl FnOnce(&InnerConfig) -> &SystemPath) -> PathBuf {
        let cfg = self.load();
        path(&cfg).as_path(&cfg)
    }

    pub async fn create_docker_network(
        client: &bollard::Docker,
        cfg: &InnerConfig,
    ) -> Result<(), bollard::errors::Error> {
        let mut ipam_config = Vec::new();

        if cfg.docker.network.interfaces.v4.enabled {
            ipam_config.push(bollard::models::IpamConfig {
                subnet: Some(cfg.docker.network.interfaces.v4.subnet.clone()),
                gateway: Some(cfg.docker.network.interfaces.v4.gateway.clone()),
                ..Default::default()
            });
        }
        if cfg.docker.network.interfaces.v6.enabled {
            ipam_config.push(bollard::models::IpamConfig {
                subnet: Some(cfg.docker.network.interfaces.v6.subnet.clone()),
                gateway: Some(cfg.docker.network.interfaces.v6.gateway.clone()),
                ..Default::default()
            });
        }

        client
            .create_network(bollard::plugin::NetworkCreateRequest {
                name: cfg.docker.network.name.to_string(),
                driver: Some(cfg.docker.network.driver.to_string()),
                enable_ipv4: Some(cfg.docker.network.interfaces.v4.enabled),
                enable_ipv6: Some(cfg.docker.network.interfaces.v6.enabled),
                internal: Some(cfg.docker.network.is_internal),
                ipam: Some(bollard::models::Ipam {
                    config: Some(ipam_config),
                    ..Default::default()
                }),
                options: Some(HashMap::from([
                    ("encryption".to_string(), "false".to_string()),
                    (
                        "com.docker.network.bridge.default_bridge".to_string(),
                        "false".to_string(),
                    ),
                    (
                        "com.docker.network.bridge.enable_icc".to_string(),
                        cfg.docker.network.enable_icc.to_string(),
                    ),
                    (
                        "com.docker.network.bridge.enable_ip_masquerade".to_string(),
                        "true".to_string(),
                    ),
                    (
                        "com.docker.network.bridge.host_binding_ipv4".to_string(),
                        "0.0.0.0".to_string(),
                    ),
                    (
                        "com.docker.network.bridge.name".to_string(),
                        cfg.docker.network.name.to_string(),
                    ),
                    (
                        "com.docker.network.driver.mtu".to_string(),
                        cfg.docker.network.network_mtu.to_string(),
                    ),
                ])),
                ..Default::default()
            })
            .await?;

        Ok(())
    }

    pub async fn ensure_docker_network(
        &self,
        client: &bollard::Docker,
    ) -> Result<(), anyhow::Error> {
        let network_name = self.load().docker.network.name.clone();
        let network = client.inspect_network(&network_name, None).await;

        if network.is_err() {
            if !self.load().docker.network.interfaces.v4.enabled
                && !self.load().docker.network.interfaces.v6.enabled
            {
                return Err(anyhow::anyhow!(
                    "docker network {} has both v4 and v6 disabled, aborting creation",
                    self.load().docker.network.name
                ));
            }

            let initial_result = Self::create_docker_network(client, &self.load()).await;
            match initial_result {
                Ok(_) => {
                    tracing::info!("created docker network {}", self.load().docker.network.name);
                }
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code,
                    message,
                }) if status_code == 403 && message.contains("Pool overlaps") => {
                    tracing::warn!(
                        "the docker network overlaps with another network. automatically incrementing interface, pool subnet and gateway by 1 and trying again..."
                    );

                    let mut attempts = 0;
                    loop {
                        fn increment_ip_or_cidr(ip: &str) -> String {
                            let (ip, network_mask) = ip.split_once('/').unwrap_or((ip, ""));

                            if let Ok(ip) = ip.parse::<std::net::Ipv4Addr>() {
                                let octets = ip.octets();
                                let incremented = std::net::Ipv4Addr::new(
                                    octets[0],
                                    octets[1].wrapping_add(1),
                                    octets[2],
                                    octets[3],
                                );
                                if network_mask.is_empty() {
                                    incremented.to_string()
                                } else {
                                    format!("{incremented}/{network_mask}")
                                }
                            } else if let Ok(ip) = ip.parse::<std::net::Ipv6Addr>() {
                                let segments = ip.segments();
                                let incremented = std::net::Ipv6Addr::new(
                                    segments[0],
                                    segments[1],
                                    segments[2].wrapping_add(1),
                                    segments[3],
                                    segments[4],
                                    segments[5],
                                    segments[6],
                                    segments[7],
                                );
                                if network_mask.is_empty() {
                                    incremented.to_string()
                                } else {
                                    format!("{incremented}/{network_mask}")
                                }
                            } else {
                                ip.into()
                            }
                        }

                        unsafe {
                            let m = self.mutate_in_place();
                            m.docker.network.interface =
                                increment_ip_or_cidr(&m.docker.network.interface);
                            m.docker.network.interfaces.v4.subnet =
                                increment_ip_or_cidr(&m.docker.network.interfaces.v4.subnet);
                            m.docker.network.interfaces.v4.gateway =
                                increment_ip_or_cidr(&m.docker.network.interfaces.v4.gateway);
                            m.docker.network.interfaces.v6.subnet =
                                increment_ip_or_cidr(&m.docker.network.interfaces.v6.subnet);
                            m.docker.network.interfaces.v6.gateway =
                                increment_ip_or_cidr(&m.docker.network.interfaces.v6.gateway);
                        }

                        if let Err(err) = Self::create_docker_network(client, &self.load()).await {
                            tracing::warn!("failed to create docker network, trying again...");
                            tracing::error!("failed to create docker network: {:?}", err);
                        } else {
                            tracing::info!(
                                "created docker network {}",
                                self.load().docker.network.name
                            );
                            break;
                        }

                        if attempts >= 80 {
                            return Err(anyhow::anyhow!(
                                "failed to create docker network after 80 attempts, aborting"
                            ));
                        }

                        attempts += 1;
                    }
                }
                Err(err) => return Err(err.into()),
            }

            let driver_is_routed = !matches!(
                self.load().docker.network.driver.as_str(),
                "host" | "overlay" | "weavemesh"
            );
            if driver_is_routed {
                unsafe {
                    let m = self.mutate_in_place();
                    m.docker.network.interface = m.docker.network.interfaces.v4.gateway.clone();
                }
            }
        }

        unsafe {
            let m = self.mutate_in_place();
            match m.docker.network.driver.as_str() {
                "host" => {
                    m.docker.network.interface = "127.0.0.1".to_string();
                }
                "overlay" | "weavemesh" => {
                    m.docker.network.interface = String::new();
                    m.docker.network.ispn = true;
                }
                _ => {
                    m.docker.network.ispn = false;
                }
            }
        }

        self.save()?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_yaml(yaml: &str) -> InnerConfig {
        serde_saphyr::from_str(yaml).expect("failed to parse config")
    }

    fn history_with(tiers: &[ResourceHistoryTier]) -> Result<(), anyhow::Error> {
        SystemResourceHistory {
            tiers: tiers.to_vec(),
            ..Default::default()
        }
        .validate()
    }

    fn tier(step: u64, retention: u64) -> ResourceHistoryTier {
        ResourceHistoryTier { step, retention }
    }

    #[test]
    fn allowed_devices_default_to_empty_and_cannot_be_changed_by_panel_patches() {
        assert!(from_yaml("{}").allowed_devices.is_empty());
        let config = from_yaml("allowed_devices:\n  - /dev/null\n");
        let mut doc = serde_json::to_value(config).expect("config should serialize");
        let mut patch = serde_json::json!({ "allowed_devices": ["/dev"], "debug": true });
        crate::utils::strip_paths(&mut patch, FORBIDDEN_PATHS);
        json_patch::merge(&mut doc, &patch);
        let config: InnerConfig = serde_json::from_value(doc).expect("config should deserialize");
        assert_eq!(
            config.allowed_devices,
            vec![compact_str::CompactString::from("/dev/null")]
        );
        assert!(config.debug);
    }

    #[cfg(unix)]
    #[test]
    fn lxcfs_directory_cannot_be_changed_by_panel_patches_but_enabled_can() {
        let defaults = from_yaml("{}");
        assert!(!defaults.docker.lxcfs.enabled);
        assert_eq!(defaults.docker.lxcfs.directory.0, "/var/lib/lxcfs");

        let mut doc = serde_json::to_value(defaults).expect("config should serialize");
        let mut patch = serde_json::json!({
            "docker": { "lxcfs": { "enabled": true, "directory": "/" } }
        });
        crate::utils::strip_paths(&mut patch, FORBIDDEN_PATHS);
        json_patch::merge(&mut doc, &patch);
        let config: InnerConfig = serde_json::from_value(doc).expect("config should deserialize");
        assert!(config.docker.lxcfs.enabled);
        assert_eq!(config.docker.lxcfs.directory.0, "/var/lib/lxcfs");
    }

    // FORBIDDEN_PATHS
    #[test]
    fn tundra_bind_address_defaults_to_ipv4_and_stays_local() {
        assert_eq!(
            from_yaml("{}").tundra.bind_address,
            std::net::Ipv4Addr::UNSPECIFIED
        );

        let config = from_yaml("tundra:\n  bind_address: '::'\n");
        assert_eq!(config.tundra.bind_address, std::net::Ipv6Addr::UNSPECIFIED);

        let mut patch =
            serde_json::json!({ "tundra": { "bind_address": "0.0.0.0", "enabled": true } });
        crate::utils::strip_paths(&mut patch, FORBIDDEN_PATHS);
        assert_eq!(patch, serde_json::json!({ "tundra": { "enabled": true } }));
    }

    #[test]
    fn restic_environment_cannot_be_changed_by_panel_patches_but_retry_lock_seconds_can() {
        let config = from_yaml(
            "system:\n  backups:\n    restic:\n      environment:\n        AWS_REGION: us-east-1\n",
        );
        let mut doc = serde_json::to_value(config).expect("config should serialize");
        let mut patch = serde_json::json!({
            "system": { "backups": { "restic": {
                "environment": { "LD_PRELOAD": "/tmp/evil.so" },
                "retry_lock_seconds": 99
            } } }
        });
        crate::utils::strip_paths(&mut patch, FORBIDDEN_PATHS);
        json_patch::merge(&mut doc, &patch);
        let config: InnerConfig = serde_json::from_value(doc).expect("config should deserialize");
        assert_eq!(
            config.system.backups.restic.environment,
            BTreeMap::from([("AWS_REGION".to_string(), "us-east-1".to_string())])
        );
        assert_eq!(config.system.backups.restic.retry_lock_seconds, 99);
    }

    #[test]
    fn container_runtime_defaults_to_auto_and_cannot_be_changed_by_panel_patches() {
        use crate::server::executor::docker::runtime::ContainerRuntimeKind;

        assert_eq!(
            from_yaml("{}").docker.container_runtime,
            ContainerRuntimeKind::Auto
        );

        let config = from_yaml("docker:\n  container_runtime: gvisor\n");
        let mut doc = serde_json::to_value(config).expect("config should serialize");
        let mut patch = serde_json::json!({
            "docker": { "container_runtime": "auto" },
            "debug": true
        });
        crate::utils::strip_paths(&mut patch, FORBIDDEN_PATHS);
        json_patch::merge(&mut doc, &patch);
        let config: InnerConfig = serde_json::from_value(doc).expect("config should deserialize");
        assert_eq!(
            config.docker.container_runtime,
            ContainerRuntimeKind::Gvisor
        );
        assert!(config.debug);
    }

    #[test]
    fn s3_streaming_defaults_to_true_and_can_be_disabled() {
        assert!(from_yaml("{}").system.backups.s3.streaming);
        assert!(InnerConfig::default().system.backups.s3.streaming);

        let cfg = from_yaml("system:\n  backups:\n    s3:\n      streaming: false\n");
        assert!(!cfg.system.backups.s3.streaming);
        assert_eq!(
            cfg.system.backups.s3.retry_limit,
            InnerConfig::default().system.backups.s3.retry_limit
        );
    }

    // migrate_legacy_limits
    #[test]
    fn positive_legacy_limit_moves_to_pulls_and_is_not_serialized() {
        let mut cfg = from_yaml("api:\n  server_remote_download_limit: 7\n");

        assert!(Config::migrate_legacy_limits(&mut cfg));
        assert_eq!(cfg.limits.server_concurrent_pulls, 7);
        assert!(!cfg.api.disable_remote_download);
        assert_eq!(cfg.api.server_remote_download_limit, None);
        assert!(!Config::migrate_legacy_limits(&mut cfg));
        assert_eq!(cfg.limits.server_concurrent_pulls, 7);

        let yaml = serde_saphyr::to_string(&cfg).expect("config should round trip");
        assert!(!yaml.contains("server_remote_download_limit"));
        let reparsed = from_yaml(&yaml);
        assert_eq!(reparsed.limits.server_concurrent_pulls, 7);
    }

    #[test]
    fn zero_legacy_limit_disables_remote_downloads() {
        let mut cfg = from_yaml("api:\n  server_remote_download_limit: 0\n");
        let default_pulls = InnerConfig::default().limits.server_concurrent_pulls;

        assert!(Config::migrate_legacy_limits(&mut cfg));
        assert!(cfg.api.disable_remote_download);
        assert_eq!(cfg.limits.server_concurrent_pulls, default_pulls);
        assert_eq!(cfg.api.server_remote_download_limit, None);
        assert!(!Config::migrate_legacy_limits(&mut cfg));
    }

    #[test]
    fn absent_legacy_limit_is_untouched() {
        let mut cfg = from_yaml("limits:\n  server_concurrent_pulls: 9\n");

        assert!(!Config::migrate_legacy_limits(&mut cfg));
        assert_eq!(cfg.limits.server_concurrent_pulls, 9);
        assert!(!cfg.api.disable_remote_download);
    }

    #[test]
    fn legacy_limit_in_merge_patch_is_migrated() {
        let mut doc =
            serde_json::to_value(InnerConfig::default()).expect("config should round trip");
        json_patch::merge(
            &mut doc,
            &serde_json::json!({ "api": { "server_remote_download_limit": 5 } }),
        );
        let mut cfg: InnerConfig = serde_json::from_value(doc).expect("config should round trip");

        assert!(Config::migrate_legacy_limits(&mut cfg));
        assert_eq!(cfg.limits.server_concurrent_pulls, 5);
    }

    // offset_timezone
    fn offset_timezone_matches_host(name: &str, offset_seconds: i32) -> bool {
        let tz = crate::utils::resolve_timezone(name)
            .unwrap_or_else(|| panic!("{name:?} should resolve"));
        let now = jiff::Timestamp::now();
        let half_year_ago = now
            .checked_sub(jiff::SignedDuration::from_hours(24 * 183))
            .unwrap();

        [now, half_year_ago]
            .into_iter()
            .any(|ts| tz.to_offset(ts).seconds() == offset_seconds)
    }

    #[test]
    fn offset_timezone_maps_whole_hours_to_etc_gmt_with_inverted_sign() {
        for (offset, expected, inverted) in [
            (3600, "Etc/GMT-1", "Etc/GMT+1"),
            (-18000, "Etc/GMT+5", "Etc/GMT-5"),
            (50400, "Etc/GMT-14", "Etc/GMT+14"),
            (-43200, "Etc/GMT+12", "Etc/GMT-12"),
        ] {
            let name = offset_timezone(offset);

            assert_ne!(name, inverted, "{offset}");
            assert!(
                name == expected || offset_timezone_matches_host(&name, offset),
                "{offset} -> {name:?}"
            );
            assert!(
                crate::utils::resolve_timezone(&name).is_some(),
                "{offset} -> {name:?}"
            );
        }
    }

    #[test]
    fn offset_timezone_maps_zero_to_utc() {
        let name = offset_timezone(0);

        assert!(
            name == "UTC" || offset_timezone_matches_host(&name, 0),
            "{name:?}"
        );
        assert!(crate::utils::resolve_timezone(&name).is_some(), "{name:?}");
    }

    #[test]
    fn offset_timezone_falls_back_to_a_named_zone_for_unmappable_offsets() {
        for (offset, forbidden) in [(19800, "Etc/GMT-5"), (54000, "Etc/GMT-15")] {
            let name = offset_timezone(offset);

            assert_ne!(name, forbidden, "{offset}");
            assert!(!name.starts_with(['+', '-']), "{offset} -> {name:?}");
            assert!(
                crate::utils::resolve_timezone(&name).is_some(),
                "{offset} -> {name:?}"
            );
        }
    }

    // migrate_offset_timezone
    #[test]
    fn offset_timezone_from_yaml_is_replaced_once() {
        let mut cfg = from_yaml("system:\n  timezone: \"+01:00\"\n");

        let migrated = Config::migrate_offset_timezone(&mut cfg);

        let (old, new) = migrated.expect("offset timezone should be migrated");
        assert_eq!(old, "+01:00");
        assert_eq!(new, cfg.system.timezone.as_str());
        assert_ne!(cfg.system.timezone, "+01:00");
        assert!(!cfg.system.timezone.is_empty());
        assert_eq!(Config::migrate_offset_timezone(&mut cfg), None);
    }

    #[test]
    fn every_hh_mm_offset_shape_is_replaced() {
        for offset in ["+01:00", "-05:30", "+00:00"] {
            let mut cfg = InnerConfig::default();
            cfg.system.timezone = offset.into();

            let migrated = Config::migrate_offset_timezone(&mut cfg);

            assert_eq!(
                migrated,
                Some((offset.to_string(), cfg.system.timezone.to_string())),
                "{offset}"
            );
            assert_ne!(cfg.system.timezone, offset, "{offset}");
            assert!(!cfg.system.timezone.is_empty(), "{offset}");
            assert_eq!(Config::migrate_offset_timezone(&mut cfg), None, "{offset}");
        }
    }

    #[test]
    fn non_offset_timezones_are_untouched() {
        for timezone in [
            "Europe/Berlin",
            "UTC",
            "+0100",
            "+1:00",
            "+01:00:00",
            "01:00",
            "+ab:cd",
            "",
        ] {
            let mut cfg = InnerConfig::default();
            cfg.system.timezone = timezone.into();

            let migrated = Config::migrate_offset_timezone(&mut cfg);

            assert_eq!(migrated, None, "{timezone:?}");
            assert_eq!(cfg.system.timezone, timezone, "{timezone:?}");
        }
    }

    // SystemResourceHistory
    #[test]
    fn validate_accepts_valid_lists() {
        assert!(history_with(&[]).is_ok());
        assert!(history_with(&[tier(10, 10), tier(60, 0), tier(600, 86400)]).is_ok());
        assert!(
            history_with(
                &(1..=crate::server::resource_history::MAX_TIERS as u64)
                    .map(|s| tier(s, 0))
                    .collect::<Vec<_>>()
            )
            .is_ok()
        );
    }

    #[test]
    fn validate_rejects_invalid_lists() {
        assert!(
            history_with(
                &(1..=crate::server::resource_history::MAX_TIERS as u64 + 1)
                    .map(|s| tier(s, 0))
                    .collect::<Vec<_>>()
            )
            .is_err()
        );
        assert!(history_with(&[tier(0, 0)]).is_err());
        assert!(history_with(&[tier(60, 59)]).is_err());
        assert!(history_with(&[tier(10, 0), tier(60, 0), tier(10, 100)]).is_err());
    }

    // SystemSftp
    #[test]
    fn sftp_defaults_and_validate_key_algorithms() {
        let mut cfg = from_yaml("{}");
        assert_eq!(
            cfg.system.sftp.key_algorithms,
            vec![
                crate::ssh::SftpHostKeyAlgorithm::MlDsa44Ed25519,
                crate::ssh::SftpHostKeyAlgorithm::Ed25519,
            ]
        );
        assert_eq!(cfg.system.sftp.key_algorithm, None);
        assert_eq!(
            cfg.system.sftp.post_quantum_kex,
            crate::ssh::SftpPostQuantumKexMode::Preferred
        );
        assert!(cfg.system.sftp.validate().is_ok());

        cfg.system.sftp.key_algorithms = vec![];
        assert!(cfg.system.sftp.validate().is_err());

        cfg.system.sftp.key_algorithms = vec![
            crate::ssh::SftpHostKeyAlgorithm::Ed25519,
            crate::ssh::SftpHostKeyAlgorithm::MlDsa44Ed25519,
            crate::ssh::SftpHostKeyAlgorithm::Ed25519,
        ];
        assert!(cfg.system.sftp.validate().is_err());

        cfg.system.sftp.key_algorithms = vec![
            crate::ssh::SftpHostKeyAlgorithm::MlDsa87P384,
            crate::ssh::SftpHostKeyAlgorithm::EcdsaSha2NistP384,
            crate::ssh::SftpHostKeyAlgorithm::Rsa,
        ];
        assert!(cfg.system.sftp.validate().is_ok());
    }

    // migrate_legacy_sftp_key_algorithm
    #[test]
    fn migrate_legacy_sftp_key_algorithm_none_is_noop() {
        let mut cfg = from_yaml("{}");
        let original = cfg.system.sftp.key_algorithms.clone();

        assert!(
            !Config::migrate_legacy_sftp_key_algorithm(&mut cfg)
                .expect("migration without legacy field should succeed")
        );
        assert_eq!(cfg.system.sftp.key_algorithms, original);
        assert_eq!(cfg.system.sftp.key_algorithm, None);
    }

    #[test]
    fn migrate_legacy_sftp_key_algorithm_ed25519_preserves_key_algorithms() {
        let mut default_cfg = from_yaml("system:\n  sftp:\n    key_algorithm: ssh-ed25519\n");
        assert!(
            Config::migrate_legacy_sftp_key_algorithm(&mut default_cfg)
                .expect("legacy ssh-ed25519 should migrate")
        );
        assert_eq!(default_cfg.system.sftp.key_algorithm, None);
        assert_eq!(
            default_cfg.system.sftp.key_algorithms,
            vec![
                crate::ssh::SftpHostKeyAlgorithm::MlDsa44Ed25519,
                crate::ssh::SftpHostKeyAlgorithm::Ed25519,
            ]
        );
        assert!(
            !Config::migrate_legacy_sftp_key_algorithm(&mut default_cfg)
                .expect("second migration should be idempotent")
        );

        let mut explicit_cfg = from_yaml(
            "system:\n  sftp:\n    key_algorithm: ssh-ed25519\n    key_algorithms:\n      - ecdsa-sha2-nistp256\n",
        );
        assert!(
            Config::migrate_legacy_sftp_key_algorithm(&mut explicit_cfg)
                .expect("legacy ssh-ed25519 with explicit key_algorithms should migrate")
        );
        assert_eq!(explicit_cfg.system.sftp.key_algorithm, None);
        assert_eq!(
            explicit_cfg.system.sftp.key_algorithms,
            vec![crate::ssh::SftpHostKeyAlgorithm::EcdsaSha2NistP256]
        );
    }

    #[test]
    fn migrate_legacy_sftp_key_algorithm_non_ed25519_overwrites_and_omits_legacy_field() {
        let mut cfg = from_yaml(
            "system:\n  sftp:\n    key_algorithm: ssh-rsa\n    key_algorithms:\n      - ssh-ed25519\n",
        );

        let before_yaml = serde_saphyr::to_string(&cfg).expect("serialize before migration");
        assert!(
            !before_yaml
                .lines()
                .any(|line| line.trim_start().starts_with("key_algorithm:"))
        );

        assert!(
            Config::migrate_legacy_sftp_key_algorithm(&mut cfg)
                .expect("legacy ssh-rsa should migrate")
        );
        assert_eq!(cfg.system.sftp.key_algorithm, None);
        assert_eq!(
            cfg.system.sftp.key_algorithms,
            vec![crate::ssh::SftpHostKeyAlgorithm::Rsa]
        );
        assert!(
            !Config::migrate_legacy_sftp_key_algorithm(&mut cfg)
                .expect("second migration should be idempotent")
        );

        let after_yaml = serde_saphyr::to_string(&cfg).expect("serialize after migration");
        assert!(
            !after_yaml
                .lines()
                .any(|line| line.trim_start().starts_with("key_algorithm:"))
        );
        assert!(after_yaml.contains("ssh-rsa"));
    }

    #[test]
    fn migrate_legacy_sftp_key_algorithm_rejects_invalid_values() {
        for invalid in ["rsa-sha2-256", "unknown-algo"] {
            let mut cfg = from_yaml(&format!("system:\n  sftp:\n    key_algorithm: {invalid}\n"));
            assert!(Config::migrate_legacy_sftp_key_algorithm(&mut cfg).is_err());
        }
    }
}
