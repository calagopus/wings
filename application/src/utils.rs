use crate::routes::MimeCacheValue;
use std::{
    collections::BTreeSet,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::LazyLock,
};

fn is_assignable_ip(ip: &IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }

    match ip {
        IpAddr::V4(ip) => !ip.is_link_local(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local(),
    }
}

pub async fn assignable_host_ips(
    docker_network_name: String,
) -> Result<BTreeSet<IpAddr>, anyhow::Error> {
    let networks =
        tokio::task::spawn_blocking(sysinfo::Networks::new_with_refreshed_list).await??;

    Ok(networks
        .iter()
        .filter(|(name, _)| {
            let name = name.as_encoded_bytes();

            name != docker_network_name.as_bytes()
                && !name.starts_with(b"docker")
                && !name.starts_with(b"br-")
                && !name.starts_with(b"veth")
        })
        .flat_map(|(_, data)| data.ip_networks())
        .map(|network| network.addr)
        .filter(is_assignable_ip)
        .collect())
}

/// Resolves an IANA zone name, falling back to a POSIX TZ string like `CET-1CEST,M3.5.0,M10.5.0/3`,
/// which containers accept as `TZ` too.
pub fn resolve_timezone(name: &str) -> Option<jiff::tz::TimeZone> {
    jiff::tz::TimeZone::get(name)
        .or_else(|_| jiff::tz::TimeZone::posix(name))
        .ok()
}

pub fn draw_progress_bar(width: usize, current: f64, total: f64) -> String {
    let progress_percentage = (current / total) * 100.0;
    let formatted_percentage = if progress_percentage.is_finite() {
        &format!("{:.2}%", progress_percentage)
    } else {
        "0.00%"
    };

    let completed_width = std::cmp::min(
        (progress_percentage / 100.0 * width as f64).round() as usize,
        width,
    );
    let remaining_width = width - completed_width;

    let bar = if completed_width == width {
        "=".repeat(width)
    } else {
        format!(
            "{}{}{}",
            "=".repeat(completed_width),
            ">",
            " ".repeat(remaining_width.saturating_sub(1))
        )
    };

    format!("[{bar}] {formatted_percentage}")
}

#[inline]
pub fn slice_up_to(s: &str, max_len: usize) -> &str {
    if max_len >= s.len() || s.is_empty() {
        return s;
    }

    let mut idx = max_len;
    while !s.is_char_boundary(idx) {
        idx -= 1;
    }

    s.get(..idx).unwrap_or(s)
}

pub fn is_single_component_file_name(name: &str) -> bool {
    let mut components = Path::new(name).components();

    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(component)), None) => component.to_str() == Some(name),
        _ => false,
    }
}

pub fn is_log_file_name(name: &str) -> bool {
    !name
        .chars()
        .any(|c| matches!(c, '\\' | '%' | '?' | '#') || c.is_control())
        && is_single_component_file_name(name)
}

const CONTENT_DISPOSITION_ENCODE_SET: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC
        .remove(b'!')
        .remove(b'#')
        .remove(b'$')
        .remove(b'&')
        .remove(b'+')
        .remove(b'-')
        .remove(b'.')
        .remove(b'^')
        .remove(b'_')
        .remove(b'`')
        .remove(b'|')
        .remove(b'~');

const MAX_DOWNLOAD_FILE_NAME_LEN: usize = 200;

pub fn download_file_name(custom: Option<&str>, fallback: &str, extension: &str) -> String {
    let stem = custom
        .map(|custom| {
            let sanitized: String = custom
                .chars()
                .map(|c| {
                    if matches!(c, '/' | '\\') || c.is_control() {
                        '_'
                    } else {
                        c
                    }
                })
                .collect();

            let mut stem = sanitized.trim();
            if !extension.is_empty()
                && let Some(split) = stem.len().checked_sub(extension.len() + 1)
                && let Some((head, suffix)) = stem.split_at_checked(split)
                && suffix
                    .strip_prefix('.')
                    .is_some_and(|suffix| suffix.eq_ignore_ascii_case(extension))
            {
                stem = head;
            }

            slice_up_to(stem, MAX_DOWNLOAD_FILE_NAME_LEN)
                .trim_end_matches(['.', ' '])
                .trim()
                .to_string()
        })
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| fallback.to_string());

    if extension.is_empty() {
        stem
    } else {
        format!("{stem}.{extension}")
    }
}

pub fn encode_content_disposition(file_name: &str) -> String {
    let fallback: String = file_name
        .chars()
        .map(|c| {
            if !c.is_ascii() || c.is_ascii_control() || matches!(c, '"' | '\\') {
                '_'
            } else {
                c
            }
        })
        .collect();

    format!(
        "attachment; filename=\"{fallback}\"; filename*=UTF-8''{}",
        percent_encoding::utf8_percent_encode(file_name, CONTENT_DISPOSITION_ENCODE_SET)
    )
}

pub fn parse_content_disposition_filename(header: &str) -> Option<String> {
    static RE_STAR: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)filename\*=utf-8''([^;]+)").expect("Failed to compile regex")
    });

    if let Some(caps) = RE_STAR.captures(header) {
        let encoded_filename = caps.get(1)?.as_str();

        if let Ok(decoded) = percent_encoding::percent_decode_str(encoded_filename).decode_utf8() {
            return Some(decoded.into_owned());
        }
    }

    static RE_LEGACY: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?i)filename="?([^";]+)"?"#).expect("Failed to compile regex")
    });

    if let Some(caps) = RE_LEGACY.captures(header) {
        return Some(caps.get(1)?.as_str().into());
    }

    None
}

pub fn detect_utf8_from_mime(mime: &str) -> bool {
    const ADDITIONAL_TEXT_MIME_TYPES: &[&str] = &[
        "application/json",
        "application/javascript",
        "application/xml",
        "application/x-yaml",
        "application/yaml",
        "application/toml",
        "application/sql",
        "application/x-sh",
        "application/x-httpd-php",
        "image/svg+xml",
    ];

    mime.starts_with("text/") || ADDITIONAL_TEXT_MIME_TYPES.contains(&mime)
}

pub fn detect_inner_utf8(path: &Path, mime: &str) -> bool {
    let compression_type = crate::io::compression::CompressionType::from_mime(mime);

    if matches!(
        compression_type,
        crate::io::compression::CompressionType::None
    ) {
        return false;
    }

    let Some(file_stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };

    if let Some(stem_mime) = new_mime_guess::from_path(file_stem).first_raw() {
        detect_utf8_from_mime(stem_mime)
    } else {
        false
    }
}

pub fn detect_mime_type(path: &Path, buffer: Option<&[u8]>) -> MimeCacheValue {
    let valid_utf8 = buffer.is_some_and(|buffer| is_valid_utf8_slice(buffer) || buffer.is_empty());

    if let Some(buffer) = buffer
        && let Some(mime) = infer::get(buffer)
    {
        MimeCacheValue {
            mime: mime.mime_type(),
            valid_utf8,
            valid_inner_utf8: detect_inner_utf8(path, mime.mime_type()),
        }
    } else if let Some(mime) = new_mime_guess::from_path(path).first_raw() {
        MimeCacheValue {
            mime,
            valid_utf8: valid_utf8 || detect_utf8_from_mime(mime),
            valid_inner_utf8: detect_inner_utf8(path, mime),
        }
    } else if valid_utf8 {
        MimeCacheValue {
            mime: "text/plain",
            valid_utf8: true,
            valid_inner_utf8: false,
        }
    } else {
        MimeCacheValue {
            mime: "application/octet-stream",
            valid_utf8: false,
            valid_inner_utf8: false,
        }
    }
}

pub fn deduplicate_paths(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    if paths.is_empty() {
        return Vec::new();
    }

    paths.sort();
    paths.dedup();

    let mut unique = Vec::new();
    for path in paths {
        if let Some(last) = unique.last()
            && path.starts_with(last)
        {
            continue;
        }

        unique.push(path);
    }

    unique
}

#[inline]
pub fn is_valid_utf8_slice(s: &[u8]) -> bool {
    match str::from_utf8(s) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}

pub async fn read_limited_multipart_bytes(
    field: &mut axum::extract::multipart::Field<'_>,
    max_len: usize,
) -> Result<Vec<u8>, anyhow::Error> {
    let mut buf = Vec::new();
    while let Some(chunk) = field.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_len {
            anyhow::bail!("multipart field exceeds maximum length of {max_len} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub async fn read_limited_multipart_field(
    field: &mut axum::extract::multipart::Field<'_>,
    max_len: usize,
) -> Result<String, anyhow::Error> {
    let buf = read_limited_multipart_bytes(field, max_len).await?;

    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn strip_paths(value: &mut serde_json::Value, paths: &[&str]) {
    for path in paths {
        let mut cursor = &mut *value;
        let mut parts = path.split('.').peekable();

        while let Some(part) = parts.next() {
            let serde_json::Value::Object(map) = cursor else {
                break;
            };

            if parts.peek().is_none() {
                map.remove(part);
                break;
            }

            if map.get(part).is_some_and(|next| !next.is_object()) {
                map.remove(part);
                break;
            }

            match map.get_mut(part) {
                Some(next) => cursor = next,
                None => break,
            }
        }
    }
}

const SENSITIVE_QUERY_KEY_PARTS: [&str; 6] = [
    "token",
    "secret",
    "password",
    "key",
    "signature",
    "credential",
];
const SENSITIVE_QUERY_KEYS: [&str; 2] = ["code", "data"];

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

fn is_sensitive_query_key(key: &str) -> bool {
    SENSITIVE_QUERY_KEYS
        .iter()
        .any(|sensitive| key.eq_ignore_ascii_case(sensitive))
        || SENSITIVE_QUERY_KEY_PARTS
            .iter()
            .any(|part| contains_ignore_ascii_case(key, part))
}

pub fn redact_query(query: &str) -> std::borrow::Cow<'_, str> {
    fn is_sensitive_pair(pair: &str) -> bool {
        pair.split_once('=')
            .is_some_and(|(key, _)| is_sensitive_query_key(key))
    }

    if !query.split('&').any(is_sensitive_pair) {
        return std::borrow::Cow::Borrowed(query);
    }

    let mut redacted = String::with_capacity(query.len());
    for (index, pair) in query.split('&').enumerate() {
        if index > 0 {
            redacted.push('&');
        }

        match pair.split_once('=') {
            Some((key, _)) if is_sensitive_query_key(key) => {
                redacted.push_str(key);
                redacted.push_str("=<redacted>");
            }
            _ => redacted.push_str(pair),
        }
    }

    std::borrow::Cow::Owned(redacted)
}

pub fn lowercase_first_ascii(text: std::borrow::Cow<'_, str>) -> std::borrow::Cow<'_, str> {
    if !text.starts_with(|c: char| c.is_ascii_uppercase()) {
        return text;
    }

    let mut text = text.into_owned();
    if let Some(first) = text.get_mut(..1) {
        first.make_ascii_lowercase();
    }

    std::borrow::Cow::Owned(text)
}

pub(crate) trait IntoMode {
    fn into_mode(self) -> u16;
}
macro_rules! impl_into_mode {
    ($($t:ty),*) => {
        $(impl IntoMode for $t {
            fn into_mode(self) -> u16 {
                self as u16
            }
        })*
    };
}
impl_into_mode!(i32, u16, u32, u64, usize);

/// PortablePermissions is a wrapper around a u32 representing file permissions in a portable way.
/// It only covers the lower 9 bits of the mode, which correspond to the standard Unix permission bits (rwx for user, group, and others).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortablePermissions {
    mode: u16,
}

impl PortablePermissions {
    /// Creates a new `PortablePermissions` from a given mode, masking to the lower 9 bits.
    /// This variant specifically sets the file permissions to be at least readable and writable by the owner (0o600).
    #[inline]
    pub fn from_mode_file(mode: impl IntoMode) -> Self {
        Self {
            mode: mode.into_mode() & 0o777 | 0o600,
        }
    }

    /// Creates a new `PortablePermissions` from a given mode, masking to the lower 9 bits.
    /// This variant specifically sets the directory permissions to be at least readable, writable, and executable by the owner (0o700).
    #[inline]
    pub fn from_mode_dir(mode: impl IntoMode) -> Self {
        Self {
            mode: mode.into_mode() & 0o777 | 0o700,
        }
    }

    /// Returns the underlying mode of the `PortablePermissions`.
    #[inline]
    pub fn mode(&self) -> u16 {
        self.mode
    }

    #[cfg(not(unix))]
    #[inline]
    pub fn is_readonly(&self) -> bool {
        self.mode & 0o200 == 0
    }

    /// Whether creating something with this mode through a mode-taking syscall (e.g. `mkdirat`)
    /// may lose bits to the process umask, meaning a follow-up chmod is required.
    /// The umask is read once from `/proc/self/status`; if unavailable this is always `true`.
    #[cfg(unix)]
    pub fn masked_by_umask(self) -> bool {
        static UMASK: LazyLock<Option<u16>> = LazyLock::new(|| {
            let status = std::fs::read_to_string("/proc/self/status").ok()?;
            let umask = status
                .lines()
                .find_map(|line| line.strip_prefix("Umask:"))?;

            u16::from_str_radix(umask.trim(), 8).ok()
        });

        UMASK.is_none_or(|umask| self.mode & umask != 0)
    }

    #[inline]
    pub fn into_std_permissions(self) -> Option<std::fs::Permissions> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Some(std::fs::Permissions::from_mode(self.mode as _))
        }
        #[cfg(windows)]
        None
    }
}

#[cfg(unix)]
impl From<std::fs::Permissions> for PortablePermissions {
    fn from(perms: std::fs::Permissions) -> Self {
        Self {
            mode: std::os::unix::fs::PermissionsExt::mode(&perms) as u16 & 0o777,
        }
    }
}

#[cfg(unix)]
impl From<cap_std::fs::Permissions> for PortablePermissions {
    fn from(perms: cap_std::fs::Permissions) -> Self {
        Self {
            mode: cap_std::fs::PermissionsExt::mode(&perms) as u16 & 0o777,
        }
    }
}

#[cfg(not(unix))]
impl From<std::fs::Permissions> for PortablePermissions {
    fn from(perms: std::fs::Permissions) -> Self {
        Self {
            mode: if perms.readonly() { 0o444 } else { 0o666 },
        }
    }
}

#[cfg(not(unix))]
impl From<cap_std::fs::Permissions> for PortablePermissions {
    fn from(perms: cap_std::fs::Permissions) -> Self {
        Self {
            mode: if perms.readonly() { 0o444 } else { 0o666 },
        }
    }
}

pub trait PortablePermissionsApplier {
    fn apply_permissions(&self, new_permissions: PortablePermissions) -> std::io::Result<()>;
}

#[cfg(unix)]
impl PortablePermissionsApplier for std::fs::File {
    fn apply_permissions(&self, new_permissions: PortablePermissions) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let permissions = std::fs::Permissions::from_mode(new_permissions.mode as _);
        self.set_permissions(permissions)
    }
}

#[cfg(unix)]
impl PortablePermissionsApplier for cap_std::fs::File {
    fn apply_permissions(&self, new_permissions: PortablePermissions) -> std::io::Result<()> {
        use cap_std::fs::PermissionsExt;

        let permissions = cap_std::fs::Permissions::from_mode(new_permissions.mode as _);
        self.set_permissions(permissions)
    }
}

#[cfg(not(unix))]
impl PortablePermissionsApplier for std::fs::File {
    fn apply_permissions(&self, new_permissions: PortablePermissions) -> std::io::Result<()> {
        let mut permissions = self.metadata()?.permissions();
        permissions.set_readonly(new_permissions.is_readonly());
        self.set_permissions(permissions)
    }
}

#[cfg(not(unix))]
impl PortablePermissionsApplier for cap_std::fs::File {
    fn apply_permissions(&self, new_permissions: PortablePermissions) -> std::io::Result<()> {
        let mut permissions = self.metadata()?.permissions();
        permissions.set_readonly(new_permissions.is_readonly());
        self.set_permissions(permissions)
    }
}

pub trait PortableSizeExt {
    fn size_logical(&self) -> u64;
    fn size_physical(&self) -> u64;
}

#[cfg(unix)]
impl PortableSizeExt for std::fs::Metadata {
    fn size_logical(&self) -> u64 {
        self.len()
    }

    fn size_physical(&self) -> u64 {
        std::os::unix::fs::MetadataExt::blocks(self) * 512
    }
}

#[cfg(unix)]
impl PortableSizeExt for cap_std::fs::Metadata {
    fn size_logical(&self) -> u64 {
        self.len()
    }

    fn size_physical(&self) -> u64 {
        cap_std::fs::MetadataExt::blocks(self) * 512
    }
}

#[cfg(not(unix))]
impl PortableSizeExt for std::fs::Metadata {
    fn size_logical(&self) -> u64 {
        self.len()
    }

    fn size_physical(&self) -> u64 {
        self.len()
    }
}

#[cfg(not(unix))]
impl PortableSizeExt for cap_std::fs::Metadata {
    fn size_logical(&self) -> u64 {
        self.len()
    }

    fn size_physical(&self) -> u64 {
        self.len()
    }
}

pub trait StdoutTakeExt: Sized {
    fn take_stdout(&mut self) -> Result<std::process::ChildStdout, std::io::Error>;
    fn into_stdout(mut self) -> Result<std::process::ChildStdout, std::io::Error> {
        self.take_stdout()
    }
}

impl StdoutTakeExt for std::process::Child {
    fn take_stdout(&mut self) -> Result<std::process::ChildStdout, std::io::Error> {
        self.stdout
            .take()
            .ok_or_else(|| std::io::Error::other("No stdout available"))
    }
}

pub trait TokioStdoutTakeExt: Sized {
    fn take_stdout(&mut self) -> Result<tokio::process::ChildStdout, std::io::Error>;
    fn into_stdout(mut self) -> Result<tokio::process::ChildStdout, std::io::Error> {
        self.take_stdout()
    }
}

impl TokioStdoutTakeExt for tokio::process::Child {
    fn take_stdout(&mut self) -> Result<tokio::process::ChildStdout, std::io::Error> {
        self.stdout
            .take()
            .ok_or_else(|| std::io::Error::other("No stdout available"))
    }
}

pub trait CmpExt {
    fn cmp_ascii_case_insensitive(&self, other: &Self) -> std::cmp::Ordering;
}

impl CmpExt for str {
    fn cmp_ascii_case_insensitive(&self, other: &Self) -> std::cmp::Ordering {
        let (a, b) = (self.as_bytes(), other.as_bytes());

        for (x, y) in a.iter().zip(b) {
            let (x, y) = (x.to_ascii_lowercase(), y.to_ascii_lowercase());
            if x != y {
                return x.cmp(&y);
            }
        }

        a.len().cmp(&b.len())
    }
}

impl CmpExt for Path {
    fn cmp_ascii_case_insensitive(&self, other: &Self) -> std::cmp::Ordering {
        self.as_os_str()
            .as_encoded_bytes()
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .cmp(
                other
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .map(|b| b.to_ascii_lowercase()),
            )
    }
}

/// serde-saphyr expands every alias into a full copy of its anchor, so a few hundred KB of
/// aliases can materialize into many GB; YAML parsed from untrusted input never needs them.
pub fn yaml_deserialize_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        alias_limits: serde_saphyr::alias_limits! {
            max_alias_expansions_per_anchor: 0,
        },
    }
}

/// Whether the error comes from a budget or alias limit rather than malformed YAML.
pub fn is_yaml_limit_error(mut err: &serde_saphyr::Error) -> bool {
    while let serde_saphyr::Error::AliasError { error, .. }
    | serde_saphyr::Error::WithSnippet { error, .. } = err
    {
        err = error;
    }

    matches!(
        err,
        serde_saphyr::Error::Budget { .. }
            | serde_saphyr::Error::AliasExpansionLimitExceeded { .. }
            | serde_saphyr::Error::AliasReplayLimitExceeded { .. }
            | serde_saphyr::Error::AliasReplayStackDepthExceeded { .. }
            | serde_saphyr::Error::AliasReplayCounterOverflow { .. }
    )
}

#[cfg(target_os = "linux")]
pub fn process_memory_usage() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;

    status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))
        .and_then(|value| {
            value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map(|kib| kib * 1024)
}

#[cfg(not(target_os = "linux"))]
pub fn process_memory_usage() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
pub fn system_memory_usage() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;

    let field = |name: &str| {
        meminfo
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .and_then(|value| {
                value
                    .trim()
                    .trim_end_matches("kB")
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
    };

    let cached = (field("Cached")? + field("SReclaimable").unwrap_or(0))
        .saturating_sub(field("Shmem").unwrap_or(0));

    Some(
        field("MemTotal")?
            .saturating_sub(field("MemFree")?)
            .saturating_sub(field("Buffers").unwrap_or(0))
            .saturating_sub(cached)
            * 1024,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn system_memory_usage() -> Option<u64> {
    None
}

/// Returns `(total, used, available)` bytes, where used excludes blocks reserved for root
/// and available is what unprivileged users can still write.
#[cfg(unix)]
pub fn disk_usage(path: &std::path::Path) -> Option<(u64, u64, u64)> {
    let stat = rustix::fs::statvfs(path).ok()?;

    Some((
        stat.f_blocks * stat.f_frsize,
        stat.f_blocks.saturating_sub(stat.f_bfree) * stat.f_frsize,
        stat.f_bavail * stat.f_frsize,
    ))
}

#[cfg(not(unix))]
pub fn disk_usage(_path: &std::path::Path) -> Option<(u64, u64, u64)> {
    None
}

pub fn next_aligned_instant(period: std::time::Duration) -> std::time::Instant {
    static EPOCH: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);

    let periods = EPOCH.elapsed().as_nanos() / period.as_nanos().max(1) + 1;

    *EPOCH + period.saturating_mul(u32::try_from(periods).unwrap_or(u32::MAX))
}

pub fn aligned_interval(period: std::time::Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::from_std(next_aligned_instant(period)),
        period,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    interval
}

/// A map of per-key async mutexes. An entry lives exactly as long as someone holds its
/// mutex, so two callers asking for the same key always share one mutex, unlike a
/// bounded cache, which can evict or refuse an entry that is still in use.
pub struct KeyedLocks<K> {
    locks:
        parking_lot::Mutex<std::collections::HashMap<K, std::sync::Weak<tokio::sync::Mutex<()>>>>,
}

impl<K: std::hash::Hash + Eq> KeyedLocks<K> {
    pub fn new() -> Self {
        Self {
            locks: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn get(&self, key: K) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock();
        if let Some(lock) = locks.get(&key).and_then(std::sync::Weak::upgrade) {
            return lock;
        }

        if locks.len() >= locks.capacity() {
            locks.retain(|_, lock| lock.strong_count() > 0);
        }

        let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(key, std::sync::Arc::downgrade(&lock));

        lock
    }

    pub async fn lock(&self, key: K) -> tokio::sync::OwnedMutexGuard<()> {
        self.get(key).lock_owned().await
    }
}

impl<K: std::hash::Hash + Eq> Default for KeyedLocks<K> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    // is_single_component_file_name

    #[test]
    fn single_component_accepts_plain_file_names() {
        assert!(is_single_component_file_name("loot.txt"));
        assert!(is_single_component_file_name("wings.log"));
        assert!(is_single_component_file_name("wings.log.gz"));
        assert!(is_single_component_file_name("server.tar.gz"));
        assert!(is_single_component_file_name(".env"));
        assert!(is_single_component_file_name("..hidden"));
    }

    #[test]
    fn single_component_rejects_traversal_and_separators() {
        assert!(!is_single_component_file_name("../protected.jar"));
        assert!(!is_single_component_file_name("../protected.jar/."));
        assert!(!is_single_component_file_name("a/b"));
        assert!(!is_single_component_file_name("protected.jar/"));
    }

    #[test]
    fn single_component_rejects_the_decoded_log_traversals() {
        // what `%2Fetc%2Fshadow` and `%2Froot%2F.ssh%2Fid_rsa` decode to before the join
        assert!(!is_single_component_file_name("/etc/shadow"));
        assert!(!is_single_component_file_name("/root/.ssh/id_rsa"));
        assert!(!is_single_component_file_name("/proc/self/environ"));
    }

    #[test]
    fn single_component_rejects_empty_and_dot_names() {
        assert!(!is_single_component_file_name(""));
        assert!(!is_single_component_file_name("."));
        assert!(!is_single_component_file_name(".."));
        assert!(!is_single_component_file_name("./x"));
    }

    // is_log_file_name

    #[test]
    fn log_file_name_accepts_rotated_and_compressed_logs() {
        assert!(is_log_file_name("wings.log"));
        assert!(is_log_file_name("wings.2026-11-10.log"));
        assert!(is_log_file_name("wings.log.gz"));
    }

    #[test]
    fn log_file_name_rejects_url_significant_characters() {
        assert!(!is_log_file_name("..\\config"));
        assert!(!is_log_file_name("a\\b"));
        assert!(!is_log_file_name("%2e%2e"));
        assert!(!is_log_file_name("a?b"));
        assert!(!is_log_file_name("a#b"));
        assert!(!is_log_file_name("a\0b"));
        assert!(!is_log_file_name("a\nb"));
        assert!(!is_log_file_name("../config"));
        assert!(!is_log_file_name(".."));
    }

    // draw_progress_bar

    fn bar_inner(s: &str) -> &str {
        let open = s.find('[').unwrap();
        let close = s.find(']').unwrap();
        &s[open + 1..close]
    }

    #[test]
    fn progress_bar_exact_renders() {
        assert_eq!(draw_progress_bar(10, 0.0, 100.0), "[>         ] 0.00%");
        assert_eq!(draw_progress_bar(10, 50.0, 100.0), "[=====>    ] 50.00%");
        assert_eq!(draw_progress_bar(10, 100.0, 100.0), "[==========] 100.00%");
    }

    #[test]
    fn progress_bar_over_100_clamps_fill_but_not_label() {
        assert_eq!(draw_progress_bar(10, 150.0, 100.0), "[==========] 150.00%");
    }

    #[test]
    fn progress_bar_non_finite_reads_as_zero() {
        assert_eq!(draw_progress_bar(10, 0.0, 0.0), "[>         ] 0.00%");
    }

    #[test]
    fn progress_bar_inner_width_is_constant() {
        for &(cur, total, width) in &[
            (0.0, 100.0, 10),
            (37.0, 100.0, 20),
            (100.0, 100.0, 8),
            (250.0, 100.0, 12),
            (0.0, 0.0, 15),
        ] {
            assert_eq!(
                bar_inner(&draw_progress_bar(width, cur, total))
                    .chars()
                    .count(),
                width
            );
        }
    }

    // parse_content_disposition_filename

    #[test]
    fn parse_filename_legacy_quoted() {
        let got = parse_content_disposition_filename("attachment; filename=\"example.txt\"");
        assert_eq!(got.as_deref(), Some("example.txt"));
    }

    #[test]
    fn parse_filename_legacy_unquoted() {
        let got = parse_content_disposition_filename("attachment; filename=example.txt");
        assert_eq!(got.as_deref(), Some("example.txt"));
    }

    #[test]
    fn parse_filename_rfc5987_percent_decoded() {
        let got = parse_content_disposition_filename(
            "attachment; filename*=UTF-8''My%20Report%20%282%29.pdf",
        );
        assert_eq!(got.as_deref(), Some("My Report (2).pdf"));
    }

    #[test]
    fn parse_filename_star_takes_precedence() {
        let got = parse_content_disposition_filename(
            "attachment; filename=\"fallback.txt\"; filename*=utf-8''real.txt",
        );
        assert_eq!(got.as_deref(), Some("real.txt"));
    }

    #[test]
    fn parse_filename_preserves_question_mark() {
        let got = parse_content_disposition_filename("attachment; filename=\"a?b.txt\"");
        assert_eq!(got.as_deref(), Some("a?b.txt"));
    }

    #[test]
    fn parse_filename_absent_is_none() {
        assert_eq!(parse_content_disposition_filename("attachment"), None);
    }

    // download_file_name

    #[test]
    fn download_file_name_none_uses_unsanitized_fallback() {
        assert_eq!(
            download_file_name(None, "backup-1234", "tar.gz"),
            "backup-1234.tar.gz"
        );
        assert_eq!(download_file_name(None, "a/b", "zip"), "a/b.zip");
    }

    #[test]
    fn download_file_name_sanitizes_separators_and_controls() {
        assert_eq!(
            download_file_name(Some("  a/b\\c\nd\u{7}e  "), "fb", "zip"),
            "a_b_c_d_e.zip"
        );
    }

    #[test]
    fn download_file_name_strips_existing_extension_once_case_insensitively() {
        assert_eq!(
            download_file_name(Some("World.TAR.GZ"), "fb", "tar.gz"),
            "World.tar.gz"
        );
        assert_eq!(
            download_file_name(Some("x.zip.zip"), "fb", "zip"),
            "x.zip.zip"
        );
        assert_eq!(download_file_name(Some("xzip"), "fb", "zip"), "xzip.zip");
    }

    #[test]
    fn download_file_name_empty_extension_has_no_dot() {
        assert_eq!(download_file_name(Some("name"), "fb", ""), "name");
        assert_eq!(download_file_name(Some("file.txt"), "fb", ""), "file.txt");
        assert_eq!(download_file_name(None, "fb", ""), "fb");
    }

    #[test]
    fn download_file_name_empty_stem_uses_fallback() {
        for custom in ["", "   ", ".", ". . ", ".zip", " .ZIP "] {
            assert_eq!(
                download_file_name(Some(custom), "fb", "zip"),
                "fb.zip",
                "{custom:?}"
            );
        }
    }

    #[test]
    fn download_file_name_caps_stem_on_char_boundary() {
        assert_eq!(
            download_file_name(Some(&"é".repeat(150)), "fb", "zip"),
            format!("{}.zip", "é".repeat(100))
        );
        // byte 200 falls inside a two-byte char
        assert_eq!(
            download_file_name(Some(&format!("a{}", "é".repeat(150))), "fb", "zip"),
            format!("a{}.zip", "é".repeat(99))
        );
        assert_eq!(
            download_file_name(Some(&format!("{}.zip", "a".repeat(250))), "fb", "zip"),
            format!("{}.zip", "a".repeat(200))
        );
    }

    #[test]
    fn download_file_name_trims_trailing_dots_left_by_the_cap() {
        assert_eq!(
            download_file_name(Some(&format!("{}. bbb", "a".repeat(198))), "fb", "zip"),
            format!("{}.zip", "a".repeat(198))
        );
    }

    // content_disposition

    #[test]
    fn content_disposition_plain_ascii() {
        assert_eq!(
            encode_content_disposition("report.pdf"),
            "attachment; filename=\"report.pdf\"; filename*=UTF-8''report.pdf"
        );
    }

    #[test]
    fn content_disposition_escapes_fallback_and_encodes_star() {
        assert_eq!(
            encode_content_disposition("a\"b\\c\u{1}d"),
            "attachment; filename=\"a_b_c_d\"; filename*=UTF-8''a%22b%5Cc%01d"
        );
        assert_eq!(
            encode_content_disposition("a b%;'é!#$&+-.^_`|~"),
            "attachment; filename=\"a b%;'_!#$&+-.^_`|~\"; filename*=UTF-8''a%20b%25%3B%27%C3%A9!#$&+-.^_`|~"
        );
    }

    #[test]
    fn content_disposition_is_always_a_valid_header_value() {
        for name in ["a\r\nb", "\0", "\u{7f}", "😀", "日本語.zip", "\"\\", ""] {
            let value = encode_content_disposition(name);
            assert!(
                axum::http::HeaderValue::from_str(&value).is_ok(),
                "{name:?} -> {value:?}"
            );
        }
    }

    #[test]
    fn content_disposition_round_trips_through_parse() {
        for name in [
            "plain.txt",
            "a\"b.txt",
            "semi;colon.txt",
            "100%.txt",
            "it's.txt",
            "with space.txt",
            "😀 émoji.tar.gz",
            "日本語.zip",
        ] {
            assert_eq!(
                parse_content_disposition_filename(&encode_content_disposition(name)).as_deref(),
                Some(name)
            );
        }
    }

    // deduplicate_paths

    #[test]
    fn deduplicate_empty() {
        assert!(deduplicate_paths(Vec::new()).is_empty());
    }

    #[test]
    fn deduplicate_removes_duplicates_and_descendants() {
        let input = ["/a/b", "/a", "/a/b", "/c"].map(PathBuf::from).to_vec();
        let got = deduplicate_paths(input);
        assert_eq!(got, [PathBuf::from("/a"), PathBuf::from("/c")]);
    }

    #[test]
    fn deduplicate_keeps_sibling_with_shared_string_prefix() {
        // "/ab" is not a path-descendant of "/a", so it must survive
        let got = deduplicate_paths(["/a", "/ab"].map(PathBuf::from).to_vec());
        assert_eq!(got, [PathBuf::from("/a"), PathBuf::from("/ab")]);
    }

    #[test]
    fn deduplicate_keeps_unrelated_siblings() {
        let got = deduplicate_paths(["/b", "/a"].map(PathBuf::from).to_vec());
        assert_eq!(got, [PathBuf::from("/a"), PathBuf::from("/b")]);
    }

    // is_valid_utf8_slice

    #[test]
    fn valid_utf8_accepts_complete_and_empty() {
        assert!(is_valid_utf8_slice(b""));
        assert!(is_valid_utf8_slice("héllo 😀".as_bytes()));
    }

    #[test]
    fn valid_utf8_accepts_truncated_trailing_char() {
        assert!(is_valid_utf8_slice(b"ok\xf0\x9f\x98"));
    }

    #[test]
    fn valid_utf8_rejects_mid_sequence_garbage() {
        assert!(!is_valid_utf8_slice(b"ab\xffcd"));
        assert!(!is_valid_utf8_slice(b"\xf0\x28"));
    }

    // strip_paths

    #[test]
    fn strip_paths_top_level() {
        let mut v = serde_json::json!({"a": 1, "b": 2});
        strip_paths(&mut v, &["a"]);
        assert_eq!(v, serde_json::json!({"b": 2}));
    }

    #[test]
    fn strip_paths_nested() {
        let mut v = serde_json::json!({"a": {"b": 1, "c": 2}});
        strip_paths(&mut v, &["a.b"]);
        assert_eq!(v, serde_json::json!({"a": {"c": 2}}));
    }

    #[test]
    fn strip_paths_removes_a_non_object_standing_in_for_a_parent() {
        let mut v = serde_json::json!({"a": 5});
        strip_paths(&mut v, &["a.b"]);
        assert_eq!(v, serde_json::json!({}));
    }

    #[test]
    fn strip_paths_removes_a_nulled_parent() {
        // `json_patch::merge` treats null as a delete, so a nulled parent would drop the
        // protected leaf and let it come back as a serde default
        let mut v = serde_json::json!({"system": null});
        strip_paths(&mut v, &["system.user.uid"]);
        assert_eq!(v, serde_json::json!({}));
    }

    #[test]
    fn strip_paths_removes_a_nulled_intermediate() {
        let mut v = serde_json::json!({"system": {"user": null, "sftp": {"bind_port": 2022}}});
        strip_paths(&mut v, &["system.user.uid"]);
        assert_eq!(
            v,
            serde_json::json!({"system": {"sftp": {"bind_port": 2022}}})
        );
    }

    #[test]
    fn strip_paths_missing_intermediate_is_noop() {
        let mut v = serde_json::json!({"a": {"x": 1}});
        strip_paths(&mut v, &["a.b.c"]);
        assert_eq!(v, serde_json::json!({"a": {"x": 1}}));
    }

    #[test]
    fn strip_paths_multiple() {
        let mut v = serde_json::json!({"a": 1, "b": 2, "c": 3});
        strip_paths(&mut v, &["a", "c"]);
        assert_eq!(v, serde_json::json!({"b": 2}));
    }

    // PortablePermissions

    #[test]
    fn portable_permissions_from_mode_masks_to_lower_nine_bits() {
        assert_eq!(PortablePermissions::from_mode_file(0o7755).mode(), 0o755);
        assert_eq!(PortablePermissions::from_mode_file(0o644).mode(), 0o644);
        assert_eq!(PortablePermissions::from_mode_file(0o1777).mode(), 0o777);
    }

    #[test]
    fn portable_permissions_from_mode_file_sets_owner_read_write() {
        assert_eq!(PortablePermissions::from_mode_file(0o000).mode(), 0o600);
        assert_eq!(PortablePermissions::from_mode_file(0o400).mode(), 0o600);
        assert_eq!(PortablePermissions::from_mode_file(0o200).mode(), 0o600);
    }

    #[test]
    fn portable_permissions_from_mode_dir_sets_owner_read_write_execute() {
        assert_eq!(PortablePermissions::from_mode_dir(0o000).mode(), 0o700);
        assert_eq!(PortablePermissions::from_mode_dir(0o400).mode(), 0o700);
        assert_eq!(PortablePermissions::from_mode_dir(0o200).mode(), 0o700);
        assert_eq!(PortablePermissions::from_mode_dir(0o100).mode(), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn portable_permissions_into_std_roundtrips_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let perms = PortablePermissions::from_mode_file(0o640)
            .into_std_permissions()
            .unwrap();
        assert_eq!(perms.mode() & 0o777, 0o640);
    }

    // CmpExt

    #[test]
    fn cmp_str_is_case_insensitive() {
        assert_eq!("ABC".cmp_ascii_case_insensitive("abc"), Ordering::Equal);
        assert_eq!("abc".cmp_ascii_case_insensitive("abd"), Ordering::Less);
        assert_eq!("ab".cmp_ascii_case_insensitive("abc"), Ordering::Less);
        // folding flips the raw byte ordering of 'Z' (0x5A) vs 'a' (0x61)
        assert_eq!("Z".cmp_ascii_case_insensitive("a"), Ordering::Greater);
    }

    #[test]
    fn cmp_path_is_case_insensitive() {
        assert_eq!(
            Path::new("FOO/Bar").cmp_ascii_case_insensitive(Path::new("foo/bar")),
            Ordering::Equal,
        );
        assert_eq!(
            Path::new("a").cmp_ascii_case_insensitive(Path::new("B")),
            Ordering::Less,
        );
    }

    // redact_query

    #[test]
    fn redact_query_leaves_harmless_queries_borrowed() {
        let query = "directory=%2F&ignored=&per_page=100&page=1";

        assert!(matches!(redact_query(query), std::borrow::Cow::Borrowed(_)));
        assert_eq!(redact_query(query), query);
        assert_eq!(redact_query(""), "");
    }

    #[test]
    fn redact_query_redacts_the_download_and_upload_tokens() {
        assert_eq!(
            redact_query(
                "token=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzY29wZSI6ImJhY2t1cC1kb3dubG9hZCJ9.sig"
            ),
            "token=<redacted>"
        );
        assert_eq!(
            redact_query("token=eyJ0eXAi.eyJzY29wZSJ9.sig&archive_format=tar_gz"),
            "token=<redacted>&archive_format=tar_gz"
        );
    }

    #[test]
    fn redact_query_redacts_the_password_reset_and_oauth_parameters() {
        assert_eq!(
            redact_query("token=6RnJvbTNoZVNoYWRvd3NPZlRoZURlZXBXZUNhbGxUb1RoZWU"),
            "token=<redacted>"
        );
        assert_eq!(
            redact_query("code=abc123&state=xyz"),
            "code=<redacted>&state=xyz"
        );
        assert_eq!(redact_query("data=eyJ1c2VyIjp7fX0="), "data=<redacted>");
    }

    #[test]
    fn redact_query_matches_keys_case_insensitively_and_by_substring() {
        assert_eq!(redact_query("Token=abc"), "Token=<redacted>");
        assert_eq!(redact_query("access_token=abc"), "access_token=<redacted>");
        assert_eq!(redact_query("api_key=abc"), "api_key=<redacted>");
        assert_eq!(
            redact_query("X-Amz-Signature=abc&X-Amz-Credential=def&X-Amz-Date=20260825T000000Z"),
            "X-Amz-Signature=<redacted>&X-Amz-Credential=<redacted>&X-Amz-Date=20260825T000000Z"
        );
    }

    #[test]
    fn redact_query_keeps_valueless_and_malformed_pairs_intact() {
        assert_eq!(redact_query("token"), "token");
        assert_eq!(redact_query("token="), "token=<redacted>");
        assert_eq!(redact_query("&&"), "&&");
        assert_eq!(redact_query("token=a=b&x=1"), "token=<redacted>&x=1");
    }

    // resolve_timezone
    #[test]
    fn resolve_timezone_accepts_iana_names_and_posix_strings() {
        let summer = "2026-07-01T12:00:00Z".parse::<jiff::Timestamp>().unwrap();
        let winter = "2026-01-15T12:00:00Z".parse::<jiff::Timestamp>().unwrap();

        let berlin = resolve_timezone("Europe/Berlin");
        let utc = resolve_timezone("UTC");
        let cet = resolve_timezone("CET-1CEST,M3.5.0,M10.5.0/3");
        let est = resolve_timezone("EST5EDT,M3.2.0,M11.1.0");

        let berlin = berlin.expect("Europe/Berlin should resolve");
        assert_eq!(berlin.to_offset(summer).seconds(), 7200);
        assert_eq!(berlin.to_offset(winter).seconds(), 3600);
        assert_eq!(
            utc.expect("UTC should resolve").to_offset(summer).seconds(),
            0
        );
        let cet = cet.expect("CET POSIX string should resolve");
        assert_eq!(cet.to_offset(summer).seconds(), 7200);
        assert_eq!(cet.to_offset(winter).seconds(), 3600);
        let est = est.expect("EST POSIX string should resolve");
        assert_eq!(est.to_offset(summer).seconds(), -4 * 3600);
        assert_eq!(est.to_offset(winter).seconds(), -5 * 3600);
    }

    #[test]
    fn resolve_timezone_rejects_garbage() {
        for name in ["Not/AZone", "", "abc def"] {
            assert!(resolve_timezone(name).is_none(), "{name:?}");
        }
    }
}
