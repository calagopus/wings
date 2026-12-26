use crate::{
    io::{
        SafeWriteExt, UninterruptedReadExt,
        compression::{CompressionLevel, writer::CompressionWriter},
    },
    models::DirectoryEntry,
    remote::backups::{KopiaBackupConfiguration, RawServerBackup},
    response::ApiResponse,
    routes::MimeCacheValue,
    server::{
        backup::{
            Backup, BackupCleanExt, BackupCreateExt, BackupExt, BackupFindExt, BackupStream,
            BackupStreamCreateExt, BackupStreamExt, BackupTestExt, DumpSource,
        },
        filesystem::{
            archive::StreamableArchiveFormat,
            cap::FileType,
            encode_mode,
            virtualfs::{
                AsyncDirectoryStreamWalk, AsyncFileRead, AsyncReadableFileStream, ByteRange,
                DirectoryListing, DirectoryWalk, FileMetadata, FileRead, IsIgnoredFn,
                VirtualReadableFilesystem,
            },
        },
    },
    utils::{CmpExt, PortablePermissions},
};
use compact_str::{CompactString, ToCompactString};
use serde::Deserialize;
use sha2::Digest;
use std::{
    collections::HashMap,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::io::AsyncBufReadExt;

const BACKUP_UUID_TAG: &str = "backup-uuid";
/// Ignore rules per `policy set` call, well under the argument length limit.
const KOPIA_IGNORE_BATCH: usize = 500;
/// Dot-ignore file name replacing the inherited `.kopiaignore`, always a directory and
/// therefore never read. An empty list would inherit again.
const KOPIA_NO_DOT_IGNORE: &str = ".";
const MAX_TREE_DEPTH: usize = 1024;
const KOPIA_STDERR_CAPTURE_LIMIT: usize = 64 * 1024;
/// How long a successful `repository status` or connect is trusted without checking again.
const KOPIA_CONNECTED_TTL: Duration = Duration::from_secs(300);
/// How long a snapshot listing answers lookups for the backups it contains.
const KOPIA_CATALOG_TTL: Duration = Duration::from_secs(60);

/// Every kopia process opens a repository server session, and each session makes the
/// server load its whole manifest catalog, so connection checks and snapshot lookups
/// are shared per repository.
#[derive(Default)]
struct KopiaRepositoryState {
    connected: tokio::sync::Mutex<Option<([u8; 32], Instant)>>,
    catalog: tokio::sync::Mutex<Option<KopiaCatalog>>,
    absolute_url_rejected: AtomicBool,
}

struct KopiaCatalog {
    listed_at: Instant,
    manifests: HashMap<uuid::Uuid, Arc<KopiaManifest>>,
}

type KopiaRepositories = moka::future::Cache<String, Arc<KopiaRepositoryState>>;
static KOPIA_REPOSITORIES: LazyLock<KopiaRepositories> =
    LazyLock::new(|| moka::future::Cache::new(1024));

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KopiaManifest {
    id: String,
    #[serde(default)]
    source: KopiaSource,
    root_entry: KopiaRootEntry,
    #[serde(default)]
    tags: HashMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
struct KopiaSource {
    #[serde(default)]
    path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KopiaRootEntry {
    #[serde(rename = "obj")]
    obj: String,
    #[serde(default)]
    summ: KopiaSummary,
}

#[derive(Debug, Default, Deserialize)]
struct KopiaPolicy {
    #[serde(default)]
    files: KopiaFilesPolicy,
}

#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KopiaFilesPolicy {
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default)]
    ignore_dot_files: Vec<String>,
    #[serde(default)]
    ignore_cache_dirs: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KopiaSummary {
    #[serde(default)]
    size: u64,
    #[serde(default)]
    files: u64,
}

pub struct KopiaBackup {
    uuid: uuid::Uuid,
    root_oid: String,
    manifest_id: String,
    source_path: String,
    total_size: u64,

    config: Arc<crate::config::Config>,
    config_file: PathBuf,
    remote: Arc<KopiaBackupConfiguration>,
}

impl KopiaBackup {
    fn repository_slug(remote: &KopiaBackupConfiguration) -> String {
        let mut hasher = sha2::Sha256::new();
        hasher.update(remote.url.as_bytes());
        hasher.update([0]);
        hasher.update(remote.username.as_bytes());
        hex::encode(hasher.finalize().get(..8).unwrap_or(&[]))
    }

    fn get_kopia_state_path(config: &crate::config::Config) -> PathBuf {
        config
            .resolve_as_path(|cfg| &cfg.system.backup_directory)
            .join(".kopia")
    }

    fn get_dump_staging_path(config: &crate::config::Config, uuid: uuid::Uuid) -> PathBuf {
        Self::get_kopia_state_path(config)
            .join("dumps")
            .join(uuid.to_string())
    }

    fn get_config_file_path(
        config: &crate::config::Config,
        remote: &KopiaBackupConfiguration,
    ) -> PathBuf {
        Self::get_kopia_state_path(config).join(format!("{}.config", Self::repository_slug(remote)))
    }

    fn get_cache_dir_path(
        config: &crate::config::Config,
        remote: &KopiaBackupConfiguration,
    ) -> PathBuf {
        Self::get_kopia_state_path(config).join(format!("{}.cache", Self::repository_slug(remote)))
    }

    fn is_transient_error(stderr: &str) -> bool {
        stderr.contains("policy not found") || stderr.contains("connection refused")
    }

    async fn retry_delay(attempt: u64) {
        let jitter = rand::random::<f32>() * 0.3;
        tokio::time::sleep(std::time::Duration::from_secs_f32(
            attempt.pow(2) as f32 * (1.0 + jitter),
        ))
        .await;
    }

    // kopia trims rules, and decodes every invalid byte of a rule or name to its own
    // replacement character
    fn ignore_rule(path: &Path) -> String {
        let mut rule = String::from("/");

        for chunk in path.as_os_str().as_encoded_bytes().utf8_chunks() {
            for character in chunk.valid().chars() {
                if matches!(character, '*' | '?' | '[' | ']' | '\\') {
                    rule.push('\\');
                }
                rule.push(character);
            }
            rule.extend(chunk.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
        }

        if let Some(character) = rule.chars().last().filter(|c| c.is_whitespace()) {
            rule.pop();
            rule.extend(['[', character, ']']);
        }

        rule
    }

    async fn defined_files_policy(
        config_file: &Path,
        remote: &KopiaBackupConfiguration,
        source_path: &Path,
    ) -> Option<KopiaFilesPolicy> {
        let output = Self::get_tokio_command(config_file, remote)
            .arg("policy")
            .arg("export")
            .arg(source_path)
            .stderr(std::process::Stdio::null())
            .output()
            .await
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let policies: std::collections::HashMap<String, KopiaPolicy> =
            serde_json::from_slice(&output.stdout).ok()?;

        Some(policies.into_values().next()?.files)
    }

    async fn apply_policy(
        config: &crate::config::Config,
        mut policy: tokio::process::Command,
        uuid: uuid::Uuid,
    ) -> Result<(), anyhow::Error> {
        let retry_limit = config.load().system.backups.kopia.retry_limit;
        let mut attempt = 0;

        loop {
            let output = policy.output().await?;
            if output.status.success() {
                return Ok(());
            }

            let stderr = String::from_utf8_lossy(&output.stderr);
            if attempt < retry_limit && Self::is_transient_error(&stderr) {
                attempt += 1;
                tracing::warn!(
                    "retrying ignore policy for Kopia backup {} after transient error (attempt {}): {}",
                    uuid,
                    attempt,
                    stderr.trim()
                );
                Self::retry_delay(attempt).await;
                continue;
            }

            return Err(anyhow::anyhow!(
                "failed to apply ignore policy for Kopia backup {}: {}",
                uuid,
                stderr
            ));
        }
    }

    fn get_tokio_command(
        config_file: &Path,
        remote: &KopiaBackupConfiguration,
    ) -> tokio::process::Command {
        let mut command = tokio::process::Command::new("kopia");
        command
            .env("KOPIA_PASSWORD", &remote.password)
            .env("TZ", "UTC")
            .arg("--config-file")
            .arg(config_file);

        command
    }

    fn get_std_command(
        config_file: &Path,
        remote: &KopiaBackupConfiguration,
    ) -> std::process::Command {
        let mut command = std::process::Command::new("kopia");
        command
            .env("KOPIA_PASSWORD", &remote.password)
            .env("TZ", "UTC")
            .arg("--config-file")
            .arg(config_file);

        command
    }

    #[cfg(target_os = "linux")]
    fn get_sandboxed_command(
        config_file: &Path,
        cache_dir: &Path,
        remote: &KopiaBackupConfiguration,
        source_path: &Path,
    ) -> Result<(tokio::process::Command, impl FnOnce() + use<>), anyhow::Error> {
        use crate::sandbox::{
            exec::SandboxRequest,
            mount_namespace::{Bind, MountNamespace},
        };

        let mut mount_namespace = MountNamespace::system();
        mount_namespace.binds.extend([
            Bind::read_only(source_path),
            Bind::read_only(config_file),
            Bind::writable(cache_dir),
        ]);
        let request = SandboxRequest {
            mount_namespace: Some(mount_namespace),
            ..Default::default()
        }
        .keep_capabilities(rustix::thread::CapabilitySet::DAC_READ_SEARCH);

        let (mut command, report) = crate::sandbox::exec::command("kopia", &request)?;
        command
            .env("KOPIA_PASSWORD", &remote.password)
            .env("TZ", "UTC")
            .arg("--config-file")
            .arg(config_file);

        Ok((command, move || report.watch("kopia snapshot create")))
    }

    #[cfg(not(target_os = "linux"))]
    fn get_sandboxed_command(
        config_file: &Path,
        _cache_dir: &Path,
        remote: &KopiaBackupConfiguration,
        _source_path: &Path,
    ) -> Result<(tokio::process::Command, impl FnOnce() + use<>), anyhow::Error> {
        Ok((Self::get_tokio_command(config_file, remote), || {}))
    }

    fn parse_human_bytes(value: &str) -> Option<u64> {
        let value = value.trim();
        let (number, unit) = value.split_once(' ').unwrap_or((value, "B"));

        let number: f64 = number.parse().ok()?;
        let multiplier: f64 = match unit.trim() {
            "B" => 1.0,
            "KB" => 1e3,
            "MB" => 1e6,
            "GB" => 1e9,
            "TB" => 1e12,
            "PB" => 1e15,
            "EB" => 1e18,
            _ => return None,
        };

        Some((number * multiplier) as u64)
    }

    fn extract_parenthesised_bytes(line: &str, label: &str) -> Option<u64> {
        let start = line.find(label)? + label.len();
        let open = line.get(start..)?.find('(')? + start + 1;
        let close = line.get(open..)?.find(')')? + open;
        Self::parse_human_bytes(line.get(open..close)?)
    }

    fn extract_labelled_bytes(line: &str, label: &str, terminator: &str) -> Option<u64> {
        let start = line.find(label)? + label.len();
        let rest = line.get(start..)?;
        let end = rest.find(terminator).unwrap_or(rest.len());
        Self::parse_human_bytes(rest.get(..end)?)
    }

    async fn repository_state(remote: &KopiaBackupConfiguration) -> Arc<KopiaRepositoryState> {
        KOPIA_REPOSITORIES
            .get_with(Self::repository_slug(remote), async { Arc::default() })
            .await
    }

    fn connection_key(remote: &KopiaBackupConfiguration) -> [u8; 32] {
        let mut hasher = sha2::Sha256::new();
        for part in [
            remote.url.as_str(),
            remote.username.as_str(),
            remote.password.as_str(),
            remote.fingerprint().unwrap_or_default(),
        ] {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        hasher.finalize().into()
    }

    async fn ensure_connected(
        config_file: &Path,
        cache_dir: &Path,
        remote: &KopiaBackupConfiguration,
    ) -> Result<(), anyhow::Error> {
        let repository = Self::repository_state(remote).await;
        let key = Self::connection_key(remote);

        let mut connected = repository.connected.lock().await;
        if connected.is_some_and(|(connected_key, connected_at)| {
            connected_key == key && connected_at.elapsed() < KOPIA_CONNECTED_TTL
        }) {
            return Ok(());
        }
        *connected = None;

        let status = Self::get_tokio_command(config_file, remote)
            .arg("repository")
            .arg("status")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;

        if !matches!(status, Ok(status) if status.success()) {
            Self::connect(config_file, cache_dir, remote).await?;
        }

        if !repository.absolute_url_rejected.load(Ordering::Relaxed)
            && let Err(err) = Self::use_absolute_url(config_file, remote).await
        {
            repository
                .absolute_url_rejected
                .store(true, Ordering::Relaxed);
            tracing::debug!(
                url = %remote.url,
                "keeping the configured kopia repository url: {:?}",
                err
            );
        }

        *connected = Some((key, Instant::now()));

        Ok(())
    }

    /// Rooting the hostname keeps DNS search domains out of the SRV and TXT lookups every
    /// kopia process waits on.
    async fn use_absolute_url(
        config_file: &Path,
        remote: &KopiaBackupConfiguration,
    ) -> Result<(), anyhow::Error> {
        let mut config: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(config_file).await?)?;
        let Some(url) = config.pointer_mut("/apiServer/url") else {
            return Ok(());
        };
        let Some(absolute_url) = url.as_str().and_then(Self::absolute_url) else {
            return Ok(());
        };
        *url = absolute_url.into();

        let parent = config_file
            .parent()
            .ok_or_else(|| anyhow::anyhow!("kopia config file has no parent"))?;
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        staged.write_all(&serde_json::to_vec_pretty(&config)?)?;
        let staged = staged.into_temp_path();

        let output = Self::get_tokio_command(&staged, remote)
            .arg("repository")
            .arg("status")
            .stdout(std::process::Stdio::null())
            .output()
            .await?;

        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "{}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }

        staged.persist(config_file)?;

        Ok(())
    }

    // `Url` would drop an explicit default port, which kopia requires
    fn absolute_url(url: &str) -> Option<String> {
        let (host, port) = url.strip_prefix("https://")?.split_once(':')?;
        if host.is_empty()
            || host.ends_with('.')
            || host.starts_with('[')
            || crate::net::host_to_ip(host).is_some()
        {
            return None;
        }

        Some(format!("https://{host}.:{port}"))
    }

    async fn invalidate_connection(remote: &KopiaBackupConfiguration) {
        *Self::repository_state(remote).await.connected.lock().await = None;
    }

    async fn connect(
        config_file: &Path,
        cache_dir: &Path,
        remote: &KopiaBackupConfiguration,
    ) -> Result<(), anyhow::Error> {
        if let Some(parent) = config_file.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::create_dir_all(cache_dir).await?;

        let (username, hostname) = remote
            .username
            .split_once('@')
            .unwrap_or((&remote.username, "wings"));

        let mut command = Self::get_tokio_command(config_file, remote);
        command
            .arg("repository")
            .arg("connect")
            .arg("server")
            .arg("--url")
            .arg(&remote.url);

        if let Some(fingerprint) = remote.fingerprint() {
            command.arg("--server-cert-fingerprint").arg(fingerprint);
        }

        let output = command
            .arg("--override-username")
            .arg(username)
            .arg("--override-hostname")
            .arg(hostname)
            .arg("--cache-directory")
            .arg(cache_dir)
            .arg("--no-persist-credentials")
            .output()
            .await?;

        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "failed to connect to Kopia repository server at {}: {}",
                remote.url,
                String::from_utf8_lossy(&output.stderr)
            ));
        }

        Ok(())
    }

    async fn find_manifest(
        config_file: &Path,
        remote: &KopiaBackupConfiguration,
        uuid: uuid::Uuid,
    ) -> Result<Option<Arc<KopiaManifest>>, anyhow::Error> {
        let requested_at = Instant::now();
        let repository = Self::repository_state(remote).await;
        let mut catalog = repository.catalog.lock().await;

        if let Some(catalog) = &*catalog {
            let manifest = catalog.manifests.get(&uuid);

            if catalog.listed_at >= requested_at
                || (manifest.is_some() && catalog.listed_at.elapsed() < KOPIA_CATALOG_TTL)
            {
                return Ok(manifest.cloned());
            }
        }

        let listed_at = Instant::now();
        let manifests = match Self::list_snapshots(config_file, remote).await {
            Ok(manifests) => manifests,
            Err(err) => {
                *catalog = None;
                drop(catalog);
                Self::invalidate_connection(remote).await;

                return Err(err);
            }
        };

        let manifest = manifests.get(&uuid).cloned();
        *catalog = Some(KopiaCatalog {
            listed_at,
            manifests,
        });

        Ok(manifest)
    }

    async fn forget_manifest(remote: &KopiaBackupConfiguration, uuid: uuid::Uuid) {
        if let Some(catalog) = &mut *Self::repository_state(remote).await.catalog.lock().await {
            catalog.manifests.remove(&uuid);
        }
    }

    async fn list_snapshots(
        config_file: &Path,
        remote: &KopiaBackupConfiguration,
    ) -> Result<HashMap<uuid::Uuid, Arc<KopiaManifest>>, anyhow::Error> {
        let output = Self::get_tokio_command(config_file, remote)
            .arg("snapshot")
            .arg("list")
            .arg("--json")
            .arg("--all")
            .arg("--no-retention")
            .output()
            .await?;

        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "failed to list Kopia snapshots: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }

        let manifests: Vec<KopiaManifest> = serde_json::from_slice(&output.stdout)?;
        let tag = format!("tag:{BACKUP_UUID_TAG}");

        Ok(manifests
            .into_iter()
            .filter_map(|manifest| {
                let uuid = manifest.tags.get(&tag)?.parse().ok()?;
                Some((uuid, Arc::new(manifest)))
            })
            .collect())
    }
}

#[async_trait::async_trait]
impl BackupFindExt for KopiaBackup {
    async fn find(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
    ) -> Result<Option<Backup>, anyhow::Error> {
        let remote = match state.config.client.backup_kopia_configuration(uuid).await {
            Ok(remote) => remote,
            Err(err) if super::is_configuration_missing(&err) => return Ok(None),
            Err(err) => return Err(err.context("failed to get kopia backup configuration")),
        };

        let config_file = Self::get_config_file_path(&state.config, &remote);
        let cache_dir = Self::get_cache_dir_path(&state.config, &remote);

        Self::ensure_connected(&config_file, &cache_dir, &remote).await?;

        let manifest = match Self::find_manifest(&config_file, &remote, uuid).await? {
            Some(manifest) => manifest,
            None => return Ok(None),
        };

        Ok(Some(Backup::Kopia(KopiaBackup {
            uuid,
            root_oid: manifest.root_entry.obj.clone(),
            manifest_id: manifest.id.clone(),
            source_path: manifest.source.path.clone(),
            total_size: manifest.root_entry.summ.size,
            config: Arc::clone(&state.config),
            config_file,
            remote: Arc::new(remote),
        })))
    }
}

#[async_trait::async_trait]
impl BackupCreateExt for KopiaBackup {
    async fn create(
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        progress: crate::server::filesystem::archive::create::ArchiveProgress,
        total: Arc<AtomicU64>,
        ignore: crate::server::filesystem::ignore_list::IgnoreList,
        ignore_raw: compact_str::CompactString,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let remote = server
            .app_state
            .config
            .client
            .backup_kopia_configuration(uuid)
            .await?;

        let config_file = Self::get_config_file_path(&server.app_state.config, &remote);
        let cache_dir = Self::get_cache_dir_path(&server.app_state.config, &remote);
        Self::ensure_connected(&config_file, &cache_dir, &remote).await?;

        let source_path = server.filesystem.base_path.clone();

        let total_task = {
            let filesystem = server.filesystem.clone();
            let ignore = ignore.clone();
            let total = Arc::clone(&total);
            let progress = progress.clone();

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
                        if !metadata.is_dir() {
                            progress.increment_files();
                        }
                    }

                    Ok::<_, anyhow::Error>(())
                })
                .await?
            }
        };

        // kopia has no re-includes, so a list that needs them is handed the exact
        // entries to leave out instead, anchored at the snapshot root
        let mut ignore_lines: Vec<String> = if ignore.has_reincludes() {
            let filesystem = server.filesystem.clone();
            let ignore = ignore.clone();
            let frontier =
                tokio::task::spawn_blocking(move || ignore.exclusion_frontier(&filesystem))
                    .await??;
            if frontier.len() > super::EXCLUSION_FRONTIER_WARN {
                tracing::warn!(
                    server = %server.uuid,
                    "kopia backup {} excludes {} entries one by one, expect a slow scan",
                    uuid,
                    frontier.len()
                );
            }

            frontier
                .iter()
                .map(|path| Self::ignore_rule(path))
                .collect()
        } else {
            ignore_raw.lines().map(str::to_string).collect()
        };

        ignore_lines.sort_unstable();
        ignore_lines.dedup();
        let files_policy = KopiaFilesPolicy {
            ignore: ignore_lines,
            ignore_dot_files: vec![KOPIA_NO_DOT_IGNORE.to_string()],
            ignore_cache_dirs: Some(false),
        };

        // every `policy set` replaces the manifest, racing concurrent snapshots on the repository
        if Self::defined_files_policy(&config_file, &remote, &source_path)
            .await
            .as_ref()
            != Some(&files_policy)
        {
            // the policy keeps the previous backup's rules, and clearing does not combine
            // with adding in one call
            let mut policy = Self::get_tokio_command(&config_file, &remote);
            policy
                .arg("policy")
                .arg("set")
                .arg(&source_path)
                .arg("--clear-ignore")
                .arg("--clear-dot-ignore")
                .arg("--ignore-cache-dirs=false");
            Self::apply_policy(&server.app_state.config, policy, uuid).await?;

            let mut additions = vec![format!("--add-dot-ignore={KOPIA_NO_DOT_IGNORE}")];
            additions.extend(
                files_policy
                    .ignore
                    .iter()
                    .map(|line| format!("--add-ignore={line}")),
            );
            for batch in additions.chunks(KOPIA_IGNORE_BATCH) {
                let mut policy = Self::get_tokio_command(&config_file, &remote);
                policy
                    .arg("policy")
                    .arg("set")
                    .arg(&source_path)
                    .args(batch);
                Self::apply_policy(&server.app_state.config, policy, uuid).await?;
            }
        }

        let snapshot_command = || {
            let (mut command, after_spawn) =
                Self::get_sandboxed_command(&config_file, &cache_dir, &remote, &source_path)?;
            command
                .arg("--progress")
                .arg("--progress-update-interval")
                .arg("1s")
                .arg("--progress-estimation-type")
                .arg("rough")
                .arg("snapshot")
                .arg("create")
                .arg(&source_path)
                .arg("--json")
                .arg("--description")
                .arg(format!("wings backup {uuid}"));

            let create_threads = server
                .app_state
                .config
                .load()
                .system
                .backups
                .kopia
                .create_threads;
            if create_threads > 0 {
                command.arg(format!("--parallel={create_threads}"));
            }

            command
                .arg("--tags")
                .arg(format!("{BACKUP_UUID_TAG}:{uuid}"));
            for (key, value) in &remote.tags {
                command.arg("--tags").arg(format!("{key}:{value}"));
            }

            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true);

            Ok::<_, anyhow::Error>((command, after_spawn))
        };

        let retry_limit = server
            .app_state
            .config
            .load()
            .system
            .backups
            .kopia
            .retry_limit;
        let snapshot_task = async {
            let mut attempt = 0;

            loop {
                let (mut command, after_spawn) = snapshot_command()?;
                let mut child = command.spawn()?;
                after_spawn();

                let progress_task = {
                    let progress = progress.clone();
                    let stderr = child.stderr.take();

                    async move {
                        let mut captured = Vec::new();
                        let Some(stderr) = stderr else {
                            return captured;
                        };

                        let mut segments = tokio::io::BufReader::new(stderr).split(b'\r');
                        while let Ok(Some(segment)) = segments.next_segment().await {
                            let line = String::from_utf8_lossy(&segment);

                            let hashed = Self::extract_parenthesised_bytes(&line, "hashed ");
                            let cached = Self::extract_parenthesised_bytes(&line, "cached ");
                            let uploaded = Self::extract_labelled_bytes(&line, "uploaded ", ",");

                            progress.store_bytes(
                                (hashed.unwrap_or(0) + cached.unwrap_or(0))
                                    .max(uploaded.unwrap_or(0)),
                            );

                            captured.extend_from_slice(&segment);
                            captured.push(b'\n');
                            if captured.len() > KOPIA_STDERR_CAPTURE_LIMIT {
                                captured.drain(..captured.len() - KOPIA_STDERR_CAPTURE_LIMIT);
                            }
                        }

                        captured
                    }
                };

                let (output, stderr) = tokio::join!(child.wait_with_output(), progress_task);
                let output = output?;
                if output.status.success() {
                    return Ok::<_, anyhow::Error>(output);
                }

                let stderr = String::from_utf8_lossy(&stderr);
                if attempt < retry_limit && Self::is_transient_error(&stderr) {
                    attempt += 1;
                    tracing::warn!(
                        server = %server.uuid,
                        "retrying Kopia snapshot for backup {} after transient error (attempt {}): {}",
                        uuid,
                        attempt,
                        stderr.trim()
                    );
                    progress.store_bytes(0);
                    Self::retry_delay(attempt).await;
                    continue;
                }

                Self::invalidate_connection(&remote).await;
                return Err(anyhow::anyhow!(
                    "failed to create Kopia snapshot: {}",
                    stderr
                ));
            }
        };

        let (output, total_result) = tokio::join!(snapshot_task, total_task);
        total_result?;
        let output = output?;

        let manifest: KopiaManifest = serde_json::from_slice(&output.stdout)?;
        let summary = &manifest.root_entry.summ;

        progress.store_bytes(total.load(Ordering::Relaxed));
        if summary.files > 0 {
            progress.store_files(summary.files);
        }

        Ok(RawServerBackup {
            checksum: manifest.id,
            checksum_type: "kopia".into(),
            size: summary.size,
            files: summary.files,
            successful: true,
            browsable: true,
            streaming: true,
            parts: vec![],
        })
    }
}

#[async_trait::async_trait]
impl BackupStreamCreateExt for KopiaBackup {
    async fn create_from_stream(
        state: &crate::routes::State,
        uuid: uuid::Uuid,
        extension: &str,
        _compression: crate::io::compression::CompressionType,
        source: DumpSource,
    ) -> Result<RawServerBackup, anyhow::Error> {
        let remote = state.config.client.backup_kopia_configuration(uuid).await?;

        let config_file = Self::get_config_file_path(&state.config, &remote);
        let cache_dir = Self::get_cache_dir_path(&state.config, &remote);
        Self::ensure_connected(&config_file, &cache_dir, &remote).await?;

        let staging_dir = Self::get_dump_staging_path(&state.config, uuid);
        tokio::fs::create_dir_all(&staging_dir).await?;
        let staged_file = staging_dir.join(format!("{uuid}.{extension}"));

        let result =
            async {
                let mut reader = source.await?;
                let mut file = tokio::fs::File::create(&staged_file).await?;
                crate::io::async_copy(&mut reader, &mut file).await?;
                file.sync_all().await?;
                drop(file);

                let mut command = Self::get_tokio_command(&config_file, &remote);
                command
                        .arg("snapshot")
                        .arg("create")
                        .arg(&staged_file)
                        .arg("--json")
                        .arg("--description")
                        .arg(format!("wings database backup {uuid}"))
                        .arg("--tags")
                        .arg(format!("{BACKUP_UUID_TAG}:{uuid}"))
                        .args(remote.tags.iter().flat_map(|(key, value)| {
                            ["--tags".to_string(), format!("{key}:{value}")]
                        }))
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .kill_on_drop(true);

                let retry_limit = state.config.load().system.backups.kopia.retry_limit;
                let mut attempt = 0;
                let output = loop {
                    let output = command.output().await?;
                    if output.status.success() {
                        break output;
                    }

                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if attempt < retry_limit && Self::is_transient_error(&stderr) {
                        attempt += 1;
                        tracing::warn!(
                            "retrying Kopia snapshot for database backup {} after transient error (attempt {}): {}",
                            uuid,
                            attempt,
                            stderr.trim()
                        );
                        Self::retry_delay(attempt).await;
                        continue;
                    }

                    Self::invalidate_connection(&remote).await;
                    return Err(anyhow::anyhow!("failed to create Kopia snapshot: {}", stderr));
                };

                let manifest: KopiaManifest = serde_json::from_slice(&output.stdout)?;
                let size = tokio::fs::metadata(&staged_file).await?.len();

                Ok::<_, anyhow::Error>((manifest.id, size))
            }
            .await;

        if let Err(err) = tokio::fs::remove_dir_all(&staging_dir).await {
            tracing::warn!(backup = %uuid, "failed to remove kopia dump staging directory: {:?}", err);
        }

        let (checksum, size) = result?;

        Ok(RawServerBackup {
            checksum,
            checksum_type: "kopia".into(),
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
impl BackupStreamExt for KopiaBackup {
    async fn read_stream(
        &self,
        _state: &crate::routes::State,
        _download_url: Option<compact_str::CompactString>,
    ) -> Result<BackupStream, anyhow::Error> {
        let cache_dir = Self::get_cache_dir_path(&self.config, &self.remote);
        Self::ensure_connected(&self.config_file, &cache_dir, &self.remote).await?;

        let file_name = Path::new(&self.source_path)
            .file_name()
            .and_then(|name| name.to_str())
            .map(compact_str::CompactString::from)
            .ok_or_else(|| anyhow::anyhow!("kopia snapshot does not contain a database dump"))?;

        let child = Self::get_tokio_command(&self.config_file, &self.remote)
            .arg("show")
            .arg(&self.root_oid)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        BackupStream::from_process(
            child,
            (self.total_size > 0).then_some(self.total_size),
            file_name,
        )
    }
}

#[async_trait::async_trait]
impl BackupExt for KopiaBackup {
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
        let compression_level = state.config.load().system.backups.compression_level;
        let file_compression_threads = state.config.load().api.file_compression_threads;
        let (reader, writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
        let (reader, signal) = crate::io::fallible_reader::FallibleReader::new_with_eof(reader);

        let spawn_restore = || {
            tokio::task::block_in_place(|| {
                Self::get_std_command(&self.config_file, &self.remote)
                    .arg("restore")
                    .arg(&self.root_oid)
                    .arg("/dev/stdout")
                    .arg("--mode")
                    .arg("tar")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            })
        };

        match archive_format {
            StreamableArchiveFormat::Zip => {
                let child = spawn_restore()?;

                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let writer = writer.into_sync();
                    let mut archive = zip::ZipWriter::new_stream(writer);

                    let stdout = child
                        .stdout
                        .ok_or_else(|| anyhow::anyhow!("kopia restore produced no stdout"))?;
                    let mut subtar = tar::Archive::new(stdout);
                    let entries = subtar.entries()?;

                    let mut read_buffer = crate::io::mem_buffer(crate::BUFFER_SIZE);
                    for entry in entries {
                        let mut entry = entry?;
                        let header = entry.header().clone();
                        let relative = entry.path()?;

                        let is_dir = header.entry_type() == tar::EntryType::Directory;
                        let mode = header.mode().unwrap_or(if is_dir { 0o755 } else { 0o644 });
                        let size = header.size().unwrap_or(0);

                        let mut options: zip::write::FileOptions<'_, '_, ()> =
                            zip::write::FileOptions::default()
                                .compression_level(
                                    Some(compression_level.to_deflate_level() as i64),
                                )
                                .unix_permissions(mode)
                                .large_file(size >= u32::MAX as u64);
                        if let Ok(mtime) = header.mtime()
                            && let Some(mtime) = jiff::Timestamp::new(mtime as i64, 0).ok()
                            && let Some(mtime) =
                                crate::server::filesystem::archive::zip_datetime(mtime)
                        {
                            options = options.last_modified_time(mtime);
                        }

                        match header.entry_type() {
                            tar::EntryType::Directory => {
                                archive.add_directory(relative.to_string_lossy(), options)?;
                            }
                            tar::EntryType::Regular => {
                                archive.start_file(relative.to_string_lossy(), options)?;
                                crate::io::copy_shared(&mut read_buffer, &mut entry, &mut archive)?;
                            }
                            _ => continue,
                        }
                    }

                    let mut inner = archive.finish()?.into_inner();
                    inner.flush()?;
                    inner.shutdown()?;

                    Ok(())
                });
            }
            f if f.is_tar() => {
                let child = spawn_restore()?;

                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let mut writer = CompressionWriter::new(
                        writer.into_sync(),
                        f.compression_format(),
                        compression_level,
                        file_compression_threads,
                    )?;

                    let mut stdout = child
                        .stdout
                        .ok_or_else(|| anyhow::anyhow!("kopia restore produced no stdout"))?;
                    if let Err(err) = crate::io::copy(&mut stdout, &mut writer) {
                        tracing::error!("failed to compress tar archive for kopia backup: {}", err);
                    }

                    let mut inner = writer.finish()?;
                    inner.flush()?;
                    inner.shutdown()?;

                    Ok(())
                });
            }
            _ => {
                tracing::error!(
                    "unsupported archive format for kopia backup download: {}",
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
        total.store(self.total_size, Ordering::Relaxed);

        let mut command = Self::get_tokio_command(&self.config_file, &self.remote);
        command
            .arg("restore")
            .arg(&self.root_oid)
            .arg("/dev/stdout")
            .arg("--mode")
            .arg("tar")
            .arg(format!(
                "--parallel={}",
                server
                    .app_state
                    .config
                    .load()
                    .system
                    .backups
                    .kopia
                    .restore_threads
            ));

        super::restore_tar_command(
            server,
            "Kopia",
            command,
            progress,
            total,
            KOPIA_STDERR_CAPTURE_LIMIT,
        )
        .await
    }

    async fn delete(&self, state: &crate::routes::State) -> Result<(), anyhow::Error> {
        let output = Self::get_tokio_command(&self.config_file, &self.remote)
            .arg("snapshot")
            .arg("delete")
            .arg(&self.manifest_id)
            .arg("--delete")
            .output()
            .await;
        Self::forget_manifest(&self.remote, self.uuid).await;

        let output = output?;

        if !output.status.success() {
            Self::invalidate_connection(&self.remote).await;
            return Err(anyhow::anyhow!(
                "failed to delete Kopia backup: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }

        state
            .backup_manager
            .invalidate_cached_browse(self.uuid)
            .await;

        Ok(())
    }

    async fn browse(
        &self,
        server: &crate::server::Server,
    ) -> Result<Arc<dyn VirtualReadableFilesystem>, anyhow::Error> {
        let cache_dir = Self::get_cache_dir_path(&self.config, &self.remote);
        Self::ensure_connected(&self.config_file, &cache_dir, &self.remote).await?;

        Ok(Arc::new(VirtualKopiaBackup {
            server: server.clone(),
            config_file: self.config_file.clone(),
            remote: Arc::clone(&self.remote),
            root_oid: Arc::from(self.root_oid.as_str()),
            root_size: self.total_size,
            dir_cache: moka::sync::Cache::builder().max_capacity(8192).build(),
        }))
    }
}

#[async_trait::async_trait]
impl BackupTestExt for KopiaBackup {
    type Configuration = KopiaBackupConfiguration;

    async fn test(
        state: &crate::routes::State,
        configuration: Option<Self::Configuration>,
    ) -> Result<(), anyhow::Error> {
        let remote =
            configuration.ok_or_else(|| anyhow::anyhow!("no kopia configuration was provided"))?;

        // a scratch config, so stored credentials can't mask a wrong password
        let directory = tempfile::TempDir::new_in(
            state
                .config
                .resolve_as_path(|cfg| &cfg.system.tmp_directory),
        )?;

        Self::connect(
            &directory.path().join("repository.config"),
            &directory.path().join("cache"),
            &remote,
        )
        .await
    }
}

#[async_trait::async_trait]
impl BackupCleanExt for KopiaBackup {
    async fn clean(server: &crate::server::Server, uuid: uuid::Uuid) -> Result<(), anyhow::Error> {
        match tokio::fs::remove_dir_all(Self::get_dump_staging_path(&server.app_state.config, uuid))
            .await
        {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

#[derive(Clone)]
struct KopiaEntry {
    file_type: FileType,
    mode: u32,
    size: u64,
    mtime: jiff::Timestamp,
    oid: String,
}

struct ParsedDir {
    entries: Vec<(CompactString, KopiaEntry)>,
}

#[derive(Deserialize)]
struct RawDirManifest {
    #[serde(default)]
    entries: Option<Vec<RawDirEntry>>,
}

#[derive(Deserialize)]
struct RawDirEntry {
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    entry_type: CompactString,
    #[serde(default)]
    mode: CompactString,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    mtime: Option<jiff::Timestamp>,
    #[serde(default)]
    obj: String,
    #[serde(default)]
    summ: Option<RawDirSummary>,
}

#[derive(Deserialize)]
struct RawDirSummary {
    #[serde(default)]
    size: u64,
}

fn parse_dir(bytes: &[u8]) -> Result<ParsedDir, anyhow::Error> {
    let raw: RawDirManifest = serde_json::from_slice(bytes)?;
    let epoch = jiff::Timestamp::new(0, 0).ok().unwrap_or_default();

    let mut entries: Vec<(CompactString, KopiaEntry)> = raw
        .entries
        .unwrap_or_default()
        .into_iter()
        .filter_map(|e| {
            if e.name.is_empty() {
                return None;
            }

            let file_type = match e.entry_type.as_str() {
                "d" => FileType::Dir,
                "s" => FileType::Symlink,
                _ => FileType::File,
            };

            let default_mode = if file_type.is_dir() { 0o755 } else { 0o644 };
            let mode = if e.mode.is_empty() {
                default_mode
            } else {
                u32::from_str_radix(e.mode.as_str(), 8).unwrap_or(default_mode)
            };

            let size = if file_type.is_dir() {
                e.summ.map(|s| s.size).unwrap_or(0)
            } else {
                e.size
            };

            Some((
                CompactString::from(e.name),
                KopiaEntry {
                    file_type,
                    mode,
                    size,
                    mtime: e.mtime.unwrap_or(epoch),
                    oid: e.obj,
                },
            ))
        })
        .collect();

    entries.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));

    Ok(ParsedDir { entries })
}

pub struct VirtualKopiaBackup {
    server: crate::server::Server,
    config_file: PathBuf,
    remote: Arc<KopiaBackupConfiguration>,
    root_oid: Arc<str>,
    root_size: u64,
    dir_cache: moka::sync::Cache<Arc<str>, Arc<ParsedDir>>,
}

impl VirtualKopiaBackup {
    fn open_object(&self, oid: &str) -> Result<std::process::ChildStdout, anyhow::Error> {
        let child = KopiaBackup::get_std_command(&self.config_file, &self.remote)
            .arg("show")
            .arg(oid)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()?;

        child
            .stdout
            .ok_or_else(|| anyhow::anyhow!("kopia show produced no stdout"))
    }

    async fn load_dir(&self, oid: &str) -> Result<Arc<ParsedDir>, anyhow::Error> {
        if let Some(hit) = self.dir_cache.get(oid) {
            return Ok(hit);
        }

        let output = KopiaBackup::get_tokio_command(&self.config_file, &self.remote)
            .arg("show")
            .arg(oid)
            .stderr(std::process::Stdio::null())
            .output()
            .await?;
        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "failed to read Kopia directory object {oid}"
            ));
        }

        let parsed = Arc::new(parse_dir(&output.stdout)?);
        self.dir_cache.insert(oid.into(), Arc::clone(&parsed));

        Ok(parsed)
    }

    fn load_dir_blocking(&self, oid: &str) -> Result<Arc<ParsedDir>, anyhow::Error> {
        if let Some(hit) = self.dir_cache.get(oid) {
            return Ok(hit);
        }

        let output = KopiaBackup::get_std_command(&self.config_file, &self.remote)
            .arg("show")
            .arg(oid)
            .stderr(std::process::Stdio::null())
            .output()?;
        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "failed to read Kopia directory object {oid}"
            ));
        }

        let parsed = Arc::new(parse_dir(&output.stdout)?);
        self.dir_cache.insert(oid.into(), Arc::clone(&parsed));

        Ok(parsed)
    }

    fn not_found() -> anyhow::Error {
        anyhow::anyhow!(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "File not found"
        ))
    }

    async fn resolve_dir_oid(&self, path: &Path) -> Result<Arc<str>, anyhow::Error> {
        let mut oid = Arc::clone(&self.root_oid);
        for component in path.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            let Some(name) = name.to_str() else {
                return Err(Self::not_found());
            };

            let dir = self.load_dir(&oid).await?;
            let idx = dir
                .entries
                .binary_search_by(|(n, _)| n.as_str().cmp(name))
                .map_err(|_| Self::not_found())?;
            let entry = &dir.entries.get(idx).ok_or_else(Self::not_found)?.1;
            if !entry.file_type.is_dir() {
                return Err(Self::not_found());
            }
            oid = Arc::from(entry.oid.as_str());
        }

        Ok(oid)
    }

    fn resolve_dir_oid_blocking(&self, path: &Path) -> Result<Arc<str>, anyhow::Error> {
        let mut oid = Arc::clone(&self.root_oid);
        for component in path.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            let Some(name) = name.to_str() else {
                return Err(Self::not_found());
            };

            let dir = self.load_dir_blocking(&oid)?;
            let idx = dir
                .entries
                .binary_search_by(|(n, _)| n.as_str().cmp(name))
                .map_err(|_| Self::not_found())?;
            let entry = &dir.entries.get(idx).ok_or_else(Self::not_found)?.1;
            if !entry.file_type.is_dir() {
                return Err(Self::not_found());
            }
            oid = Arc::from(entry.oid.as_str());
        }

        Ok(oid)
    }

    async fn resolve_dir(&self, path: &Path) -> Result<Arc<ParsedDir>, anyhow::Error> {
        let oid = self.resolve_dir_oid(path).await?;
        self.load_dir(&oid).await
    }

    async fn lookup_entry(&self, path: &Path) -> Result<KopiaEntry, anyhow::Error> {
        let parent = path.parent().unwrap_or(Path::new(""));
        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(Self::not_found)?;

        let dir = self.resolve_dir(parent).await?;
        let idx = dir
            .entries
            .binary_search_by(|(n, _)| n.as_str().cmp(leaf))
            .map_err(|_| Self::not_found())?;

        Ok(dir.entries.get(idx).ok_or_else(Self::not_found)?.1.clone())
    }

    fn lookup_entry_blocking(&self, path: &Path) -> Result<KopiaEntry, anyhow::Error> {
        let parent = path.parent().unwrap_or(Path::new(""));
        let leaf = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(Self::not_found)?;

        let oid = self.resolve_dir_oid_blocking(parent)?;
        let dir = self.load_dir_blocking(&oid)?;
        let idx = dir
            .entries
            .binary_search_by(|(n, _)| n.as_str().cmp(leaf))
            .map_err(|_| Self::not_found())?;

        Ok(dir.entries.get(idx).ok_or_else(Self::not_found)?.1.clone())
    }

    fn root_entry(&self) -> KopiaEntry {
        KopiaEntry {
            file_type: FileType::Dir,
            mode: 0o755,
            size: self.root_size,
            mtime: jiff::Timestamp::new(0, 0).ok().unwrap_or_default(),
            oid: self.root_oid.to_string(),
        }
    }

    fn root_metadata(&self) -> FileMetadata {
        FileMetadata {
            file_type: FileType::Dir,
            permissions: PortablePermissions::from_mode_dir(0o755),
            size: 0,
            modified: None,
            created: None,
        }
    }

    fn metadata_from_entry(entry: &KopiaEntry) -> FileMetadata {
        FileMetadata {
            file_type: entry.file_type,
            permissions: if entry.file_type.is_dir() {
                PortablePermissions::from_mode_dir(entry.mode)
            } else {
                PortablePermissions::from_mode_file(entry.mode)
            },
            size: if entry.file_type.is_dir() {
                0
            } else {
                entry.size
            },
            modified: std::time::SystemTime::try_from(entry.mtime).ok(),
            created: None,
        }
    }

    fn directory_entry(path: &Path, entry: &KopiaEntry, buffer: Option<&[u8]>) -> DirectoryEntry {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into();
        let epoch = jiff::Timestamp::new(0, 0).ok().unwrap_or_default();

        match entry.file_type {
            FileType::Dir => {
                let mode = if entry.mode != 0 { entry.mode } else { 0o755 };
                DirectoryEntry {
                    name,
                    mode: encode_mode(mode),
                    mode_bits: compact_str::format_compact!("{:o}", mode & 0o777),
                    size: entry.size,
                    size_physical: entry.size,
                    editable: false,
                    inner_editable: false,
                    directory: true,
                    file: false,
                    symlink: false,
                    r#virtual: true,
                    mime: MimeCacheValue::directory().mime,
                    modified: entry.mtime,
                    created: epoch,
                }
            }
            _ => {
                let detected_mime = if entry.file_type.is_symlink() {
                    MimeCacheValue::symlink()
                } else if entry.file_type.is_file() && entry.size == 0 {
                    MimeCacheValue::text()
                } else {
                    crate::utils::detect_mime_type(path, buffer)
                };

                DirectoryEntry {
                    name,
                    mode: encode_mode(entry.mode),
                    mode_bits: compact_str::format_compact!("{:o}", entry.mode & 0o777),
                    size: entry.size,
                    size_physical: entry.size,
                    editable: entry.file_type.is_file() && detected_mime.valid_utf8,
                    inner_editable: entry.file_type.is_file() && detected_mime.valid_inner_utf8,
                    directory: false,
                    file: entry.file_type.is_file(),
                    symlink: entry.file_type.is_symlink(),
                    r#virtual: true,
                    mime: detected_mime.mime,
                    modified: entry.mtime,
                    created: epoch,
                }
            }
        }
    }

    fn flatten_walk_blocking(
        &self,
        rel: PathBuf,
        oid: Arc<str>,
        depth: usize,
        is_ignored: &IsIgnoredFn,
        out: &mut Vec<(FileType, PathBuf, String)>,
    ) -> Result<(), anyhow::Error> {
        if depth >= MAX_TREE_DEPTH {
            tracing::warn!(
                rel = %rel.display(),
                "kopia flatten_walk exceeded the maximum tree depth, skipping subtree",
            );

            return Ok(());
        }

        let dir = match self.load_dir_blocking(&oid) {
            Ok(dir) => dir,
            Err(err) => {
                tracing::warn!(
                    rel = %rel.display(),
                    oid = %oid,
                    "kopia flatten_walk failed to load directory, skipping subtree: {:?}",
                    err,
                );
                return Ok(());
            }
        };

        for (name, entry) in dir.entries.iter() {
            if entry.file_type.is_dir() {
                continue;
            }
            let child_path = rel.join(name.as_str());
            if let Some(filtered) = (is_ignored)(entry.file_type, child_path).keep() {
                out.push((entry.file_type, filtered, entry.oid.clone()));
            }
        }

        for (name, entry) in dir.entries.iter() {
            if !entry.file_type.is_dir() {
                continue;
            }
            let child_path = rel.join(name.as_str());
            if let Some(filtered) = (is_ignored)(FileType::Dir, child_path.clone()).keep() {
                out.push((FileType::Dir, filtered, String::new()));
            }
            self.flatten_walk_blocking(
                child_path,
                Arc::from(entry.oid.as_str()),
                depth + 1,
                is_ignored,
                out,
            )?;
        }

        Ok(())
    }
}

#[async_trait::async_trait]
impl VirtualReadableFilesystem for VirtualKopiaBackup {
    fn backing_server(&self) -> &crate::server::Server {
        &self.server
    }

    fn metadata(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<FileMetadata, anyhow::Error> {
        let path = path.as_ref();
        if path == Path::new("") || path == Path::new("/") {
            return Ok(self.root_metadata());
        }
        let entry = self.lookup_entry_blocking(path)?;
        Ok(Self::metadata_from_entry(&entry))
    }
    async fn async_metadata(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<FileMetadata, anyhow::Error> {
        let path = path.as_ref();
        if path == Path::new("") || path == Path::new("/") {
            return Ok(self.root_metadata());
        }
        let entry = self.lookup_entry(path).await?;
        Ok(Self::metadata_from_entry(&entry))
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
        self.async_metadata(path).await
    }

    async fn async_directory_entry(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<DirectoryEntry, anyhow::Error> {
        let path = path.as_ref();
        if path == Path::new("") || path == Path::new("/") {
            return Ok(Self::directory_entry(path, &self.root_entry(), None));
        }
        let entry = self.lookup_entry(path).await?;
        Ok(Self::directory_entry(path, &entry, None))
    }

    fn directory_entry_buffer(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        buffer: &[u8],
    ) -> Result<DirectoryEntry, anyhow::Error> {
        let path = path.as_ref();
        if path == Path::new("") || path == Path::new("/") {
            return Ok(Self::directory_entry(path, &self.root_entry(), None));
        }
        let entry = self.lookup_entry_blocking(path)?;
        Ok(Self::directory_entry(path, &entry, Some(buffer)))
    }
    async fn async_directory_entry_buffer(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        buffer: &[u8],
    ) -> Result<DirectoryEntry, anyhow::Error> {
        let path = path.as_ref();
        if path == Path::new("") || path == Path::new("/") {
            return Ok(Self::directory_entry(path, &self.root_entry(), None));
        }
        let entry = self.lookup_entry(path).await?;
        Ok(Self::directory_entry(path, &entry, Some(buffer)))
    }

    async fn async_read_dir(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        per_page: Option<usize>,
        page: usize,
        is_ignored: IsIgnoredFn,
        sort: crate::models::DirectorySortingMode,
    ) -> Result<DirectoryListing, anyhow::Error> {
        use crate::models::DirectorySortingMode::*;

        let path = path.as_ref().to_path_buf();
        let dir = match self.resolve_dir(&path).await {
            Ok(dir) => dir,
            Err(_) => {
                return Ok(DirectoryListing {
                    total_entries: 0,
                    entries: Vec::new(),
                });
            }
        };

        let mut dir_children: Vec<(PathBuf, &KopiaEntry)> = Vec::new();
        let mut file_children: Vec<(PathBuf, &KopiaEntry)> = Vec::new();

        for (name, entry) in dir.entries.iter() {
            let child_path = match is_ignored
                .call_async(entry.file_type, path.join(name.as_str()))
                .await
                .keep()
            {
                Some(kept) => kept,
                None => continue,
            };
            if entry.file_type.is_dir() {
                dir_children.push((child_path, entry));
            } else {
                file_children.push((child_path, entry));
            }
        }

        let cmp = |a: &(PathBuf, &KopiaEntry), b: &(PathBuf, &KopiaEntry)| -> std::cmp::Ordering {
            match sort {
                NameAsc => a.0.cmp_ascii_case_insensitive(&b.0),
                NameDesc => b.0.cmp_ascii_case_insensitive(&a.0),
                SizeAsc | PhysicalSizeAsc => a.1.size.cmp(&b.1.size),
                SizeDesc | PhysicalSizeDesc => b.1.size.cmp(&a.1.size),
                ModifiedAsc | CreatedAsc => a.1.mtime.cmp(&b.1.mtime),
                ModifiedDesc | CreatedDesc => b.1.mtime.cmp(&a.1.mtime),
            }
        };

        dir_children.sort_unstable_by(&cmp);
        file_children.sort_unstable_by(&cmp);

        let total_entries = dir_children.len() + file_children.len();
        let merged = dir_children.into_iter().chain(file_children);

        let target: Vec<(PathBuf, &KopiaEntry)> = if let Some(per_page) = per_page {
            let start = page.saturating_sub(1).saturating_mul(per_page);
            merged.skip(start).take(per_page).collect()
        } else {
            merged.collect()
        };

        let mut entries = Vec::with_capacity(target.len());
        for (child_path, entry) in target {
            entries.push(Self::directory_entry(&child_path, entry, None));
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
        let base = path.as_ref().to_path_buf();
        let mut flat: Vec<(FileType, PathBuf, String)> = Vec::new();

        if let Ok(oid) = self.resolve_dir_oid_blocking(&base) {
            self.flatten_walk_blocking(base, oid, 0, &is_ignored, &mut flat)?;
        }

        struct TreeWalk {
            items: std::vec::IntoIter<(FileType, PathBuf)>,
        }

        impl DirectoryWalk for TreeWalk {
            fn next_entry(&mut self) -> Option<Result<(FileType, PathBuf), anyhow::Error>> {
                self.items.next().map(Ok)
            }
        }

        let items: Vec<(FileType, PathBuf)> = flat.into_iter().map(|(ft, p, _)| (ft, p)).collect();

        Ok(Box::new(TreeWalk {
            items: items.into_iter(),
        }))
    }
    async fn async_walk_dir_stream<'a>(
        &'a self,
        path: &(dyn AsRef<Path> + Send + Sync),
        is_ignored: IsIgnoredFn,
    ) -> Result<Box<dyn AsyncDirectoryStreamWalk + Send + Sync + 'a>, anyhow::Error> {
        struct KopiaDirStreamWalk {
            entry_wanted_notifier: Arc<tokio::sync::Notify>,
            entry_channel_rx: tokio::sync::mpsc::Receiver<
                Result<(FileType, PathBuf, AsyncReadableFileStream), anyhow::Error>,
            >,
        }

        #[async_trait::async_trait]
        impl AsyncDirectoryStreamWalk for KopiaDirStreamWalk {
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

        let base = path.as_ref().to_path_buf();
        let base_oid = match self.resolve_dir_oid(&base).await {
            Ok(oid) => Some(oid),
            Err(err) => {
                tracing::warn!(
                    base = %base.display(),
                    "kopia stream walk could not resolve directory oid: {:?}",
                    err,
                );
                None
            }
        };

        let entry_wanted_notifier = Arc::new(tokio::sync::Notify::new());
        let (entry_channel_tx, entry_channel_rx) = tokio::sync::mpsc::channel(1);

        if let Some(base_oid) = base_oid {
            let entry_wanted_notifier = Arc::clone(&entry_wanted_notifier);
            let config_file = self.config_file.clone();
            let remote = Arc::clone(&self.remote);

            crate::spawn_handled(async move {
                tokio::task::spawn_blocking(move || -> Result<(), anyhow::Error> {
                    let child = KopiaBackup::get_std_command(&config_file, &remote)
                        .arg("restore")
                        .arg(base_oid.as_ref())
                        .arg("/dev/stdout")
                        .arg("--mode")
                        .arg("tar")
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::null())
                        .spawn()?;
                    let stdout = child
                        .stdout
                        .ok_or_else(|| anyhow::anyhow!("kopia restore produced no stdout"))?;

                    let mut subtar = tar::Archive::new(stdout);
                    let entries = subtar.entries()?;

                    for entry in entries {
                        let mut entry = entry?;
                        let header = entry.header().clone();
                        let relative = entry.path()?.to_path_buf();
                        if relative.as_os_str().is_empty() || relative.as_os_str() == "." {
                            continue;
                        }

                        let file_type = match header.entry_type() {
                            tar::EntryType::Directory => FileType::Dir,
                            tar::EntryType::Symlink => FileType::Symlink,
                            tar::EntryType::Regular => FileType::File,
                            _ => continue,
                        };

                        let Some(entry_path) = (is_ignored)(file_type, base.join(&relative)).keep()
                        else {
                            continue;
                        };

                        let (reader, writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
                        entry_channel_tx.blocking_send(Ok((
                            file_type,
                            entry_path,
                            Box::new(reader) as AsyncReadableFileStream,
                        )))?;

                        let mut writer = writer.into_sync();
                        crate::io::copy(&mut entry, &mut writer)?;
                        writer.shutdown()?;

                        if !futures::executor::block_on(async {
                            tokio::select! {
                                biased;
                                _ = entry_channel_tx.closed() => false,
                                _ = entry_wanted_notifier.notified() => true,
                            }
                        }) {
                            return Ok(());
                        }
                    }

                    entry_wanted_notifier.notify_one();
                    Ok(())
                })
                .await??;

                Ok::<_, anyhow::Error>(())
            });
        }

        entry_wanted_notifier.notify_one();

        Ok(Box::new(KopiaDirStreamWalk {
            entry_wanted_notifier,
            entry_channel_rx,
        }))
    }

    fn read_file(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        _range: Option<ByteRange>,
    ) -> Result<FileRead, anyhow::Error> {
        let entry = self.lookup_entry_blocking(path.as_ref())?;
        if !entry.file_type.is_file() {
            return Err(Self::not_found());
        }

        let reader = self.open_object(&entry.oid)?;

        Ok(FileRead {
            size: entry.size,
            total_size: entry.size,
            reader_range: None,
            reader: Box::new(reader),
        })
    }
    async fn async_read_file(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
        _range: Option<ByteRange>,
    ) -> Result<AsyncFileRead, anyhow::Error> {
        let entry = self.lookup_entry(path.as_ref()).await?;
        if !entry.file_type.is_file() {
            return Err(Self::not_found());
        }

        let child = KopiaBackup::get_tokio_command(&self.config_file, &self.remote)
            .arg("show")
            .arg(&entry.oid)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()?;

        let reader = child
            .stdout
            .ok_or_else(|| anyhow::anyhow!("kopia show produced no stdout"))?;

        Ok(AsyncFileRead {
            size: entry.size,
            total_size: entry.size,
            reader_range: None,
            reader: Box::new(reader),
        })
    }

    fn read_symlink(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<PathBuf, anyhow::Error> {
        let entry = self.lookup_entry_blocking(path.as_ref())?;
        if !entry.file_type.is_symlink() {
            return Err(Self::not_found());
        }

        let mut reader = self.open_object(&entry.oid)?;
        let mut target = String::new();
        reader.read_to_string(&mut target)?;
        Ok(PathBuf::from(target))
    }
    async fn async_read_symlink(
        &self,
        path: &(dyn AsRef<Path> + Send + Sync),
    ) -> Result<PathBuf, anyhow::Error> {
        let entry = self.lookup_entry(path.as_ref()).await?;
        if !entry.file_type.is_symlink() {
            return Err(Self::not_found());
        }

        let output = KopiaBackup::get_tokio_command(&self.config_file, &self.remote)
            .arg("show")
            .arg(&entry.oid)
            .stderr(std::process::Stdio::null())
            .output()
            .await?;
        if !output.status.success() {
            return Err(Self::not_found());
        }

        Ok(PathBuf::from(
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ))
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
        let base_oid = match self.resolve_dir_oid(&base_path).await {
            Ok(oid) => oid,
            Err(_) => return Err(Self::not_found()),
        };

        let threads = self
            .server
            .app_state
            .config
            .load()
            .api
            .file_compression_threads;
        let config_file = self.config_file.clone();
        let remote = Arc::clone(&self.remote);
        let (reader, writer) = crate::io::pipe::pipe(crate::BUFFER_SIZE);
        let (reader, signal) = crate::io::fallible_reader::FallibleReader::new(reader);

        let spawn_restore = move || -> Result<std::process::ChildStdout, anyhow::Error> {
            let child = KopiaBackup::get_std_command(&config_file, &remote)
                .arg("restore")
                .arg(base_oid.as_ref())
                .arg("/dev/stdout")
                .arg("--mode")
                .arg("tar")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()?;
            child
                .stdout
                .ok_or_else(|| anyhow::anyhow!("kopia restore produced no stdout"))
        };

        match archive_format {
            StreamableArchiveFormat::Zip => {
                crate::spawn_blocking_signalled(signal, move || -> Result<(), anyhow::Error> {
                    let stdout = spawn_restore()?;

                    let writer = writer.into_sync();
                    let mut zip = zip::ZipWriter::new_stream(writer);

                    let mut subtar = tar::Archive::new(stdout);
                    let entries = subtar.entries()?;

                    let mut read_buffer = crate::io::mem_buffer(crate::BUFFER_SIZE);
                    for entry in entries {
                        let mut entry = entry?;
                        let header = entry.header().clone();
                        let relative = entry.path()?.to_path_buf();
                        if relative.as_os_str().is_empty() || relative.as_os_str() == "." {
                            continue;
                        }

                        let file_type = match header.entry_type() {
                            tar::EntryType::Directory => FileType::Dir,
                            tar::EntryType::Symlink => FileType::Symlink,
                            tar::EntryType::Regular => FileType::File,
                            _ => continue,
                        };

                        let absolute_path = base_path.join(&relative);
                        if (is_ignored)(file_type, absolute_path).keep().is_none() {
                            continue;
                        }

                        let mode =
                            header
                                .mode()
                                .unwrap_or(if file_type.is_dir() { 0o755 } else { 0o644 });
                        let size = header.size().unwrap_or(0);

                        let mut options: zip::write::FileOptions<'_, '_, ()> =
                            zip::write::FileOptions::default()
                                .compression_level(
                                    Some(compression_level.to_deflate_level() as i64),
                                )
                                .unix_permissions(mode)
                                .large_file(size >= u32::MAX as u64);

                        if let Ok(mtime) = header.mtime()
                            && let Some(mtime) = jiff::Timestamp::new(mtime as i64, 0).ok()
                            && let Some(mtime) =
                                crate::server::filesystem::archive::zip_datetime(mtime)
                        {
                            options = options.last_modified_time(mtime);
                        }

                        match file_type {
                            FileType::Dir => {
                                zip.add_directory(relative.to_string_lossy(), options)?;
                            }
                            FileType::File => {
                                zip.start_file(relative.to_string_lossy(), options)?;
                                progress.increment_files();

                                loop {
                                    let bytes_read = entry.read_uninterrupted(&mut read_buffer)?;
                                    if crate::unlikely(bytes_read == 0) {
                                        break;
                                    }
                                    zip.safe_write_all(&read_buffer, bytes_read)?;
                                    progress.increment_bytes(bytes_read as u64);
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
                    let stdout = spawn_restore()?;

                    let writer = CompressionWriter::new(
                        writer.into_sync(),
                        f.compression_format(),
                        compression_level,
                        threads,
                    )?;
                    let mut tar = tar::Builder::new(writer);

                    let mut subtar = tar::Archive::new(stdout);
                    let entries = subtar.entries()?;

                    for entry in entries {
                        let entry = entry?;
                        let mut header = entry.header().clone();
                        let relative = entry.path()?.to_path_buf();
                        if relative.as_os_str().is_empty() || relative.as_os_str() == "." {
                            continue;
                        }

                        let file_type = match header.entry_type() {
                            tar::EntryType::Directory => FileType::Dir,
                            tar::EntryType::Symlink => FileType::Symlink,
                            tar::EntryType::Regular => FileType::File,
                            _ => continue,
                        };

                        let absolute_path = base_path.join(&relative);
                        if (is_ignored)(file_type, absolute_path).keep().is_none() {
                            continue;
                        }

                        if file_type.is_file() {
                            let reader = progress.counting_reader(entry);
                            tar.append_data(&mut header, relative, reader)?;
                            progress.increment_files();
                        } else {
                            tar.append_data(&mut header, relative, std::io::empty())?;
                            if file_type.is_symlink() {
                                progress.increment_files();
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
            _ => {
                return Err(anyhow::anyhow!(
                    "unsupported archive format for kopia backups: {}",
                    archive_format.extension()
                ));
            }
        }

        Ok(reader)
    }

    async fn close(&self) -> Result<(), anyhow::Error> {
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    // KopiaBackup::ignore_rule
    #[test]
    fn ignore_rules_spell_every_name_literally() {
        for (path, expected) in [
            (&b"plain/path.txt"[..], "/plain/path.txt"),
            (b"we*ird?/[x]\\y", "/we\\*ird\\?/\\[x\\]\\\\y"),
            (b"!x\n!secret.key", "/!x\n!secret.key"),
            (b"#name", "/#name"),
            (b" name ", "/ name[ ]"),
            (b"name\t", "/name[\t]"),
            (b"name\\ ", "/name\\\\[ ]"),
            ("name\u{a0}".as_bytes(), "/name[\u{a0}]"),
            (b"\xe2\x82-\xff", "/\u{fffd}\u{fffd}-\u{fffd}"),
        ] {
            assert_eq!(
                KopiaBackup::ignore_rule(Path::new(std::ffi::OsStr::from_bytes(path))),
                expected,
                "{}",
                path.escape_ascii()
            );
        }
    }

    // KopiaBackup::absolute_url
    #[test]
    fn absolute_urls_only_add_a_trailing_dot_to_hostnames() {
        for (url, expected) in [
            (
                "https://kopia.example.com:51515",
                Some("https://kopia.example.com.:51515"),
            ),
            ("https://kopia:51515", Some("https://kopia.:51515")),
            (
                "https://kopia.example.com:443/",
                Some("https://kopia.example.com.:443/"),
            ),
            ("https://kopia.example.com.:51515", None),
            ("https://192.0.2.1:51515", None),
            ("https://[2001:db8::1]:51515", None),
            ("https://kopia.example.com", None),
            ("http://kopia.example.com:51515", None),
            ("unix+https:///path/to.sock", None),
            ("https://:51515", None),
            ("kopia.example.com:51515", None),
        ] {
            assert_eq!(
                KopiaBackup::absolute_url(url).as_deref(),
                expected,
                "{}",
                url
            );
        }
    }
}
