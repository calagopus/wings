use super::{
    RequestIgnored,
    cap::{CapFilesystem, FileType},
    usage::DiskUsage,
    virtualfs::{IgnoreVerdict, IsIgnoredFn, VirtualReadableFilesystem},
};
use crate::server::resources::{ResourceUsage, ResourceUsageWatchExt};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::{OwnedMutexGuard, RwLock};
use utoipa::ToSchema;

pub const TRASH_DIRECTORY: &str = ".trash";
pub const PURGE_INTERVAL: std::time::Duration = std::time::Duration::from_mins(5);

const META_FILE: &str = "meta.json";
const RESERVED_NAME_DIRECTORY: &str = "payload";
const META_SIZE_CAP: usize = 64 * 1024;
const MAX_RESTORATIONS: usize = 64;
const RESTORATION_LIFETIME: jiff::SignedDuration = jiff::SignedDuration::from_hours(1);

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrashSource {
    Api,
    Schedule,
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TrashMeta {
    pub path: compact_str::CompactString,
    pub name: compact_str::CompactString,
    pub directory: bool,
    pub size: u64,
    #[serde(alias = "deleted_at")]
    pub deleted: jiff::Timestamp,
    pub source: TrashSource,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restorations: Vec<TrashRestoration>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TrashRestoration {
    pub id: uuid::Uuid,
    pub inner: compact_str::CompactString,
    pub destination: compact_str::CompactString,
    pub directory: bool,
    pub restored_at: jiff::Timestamp,
    pub dev: u64,
    pub ino: u64,
}

impl TrashMeta {
    #[inline]
    pub fn file_type(&self) -> FileType {
        FileType::from_is_dir(self.directory)
    }

    fn is_valid(&self) -> bool {
        crate::utils::is_single_component_file_name(&self.name)
            && !self.path.is_empty()
            && is_clean_path(&self.path)
            && self.restorations.iter().all(|restoration| {
                is_clean_path(&restoration.inner) && is_clean_path(&restoration.destination)
            })
    }

    pub fn entry(&self, uuid: uuid::Uuid, disk_usage: &DiskUsage) -> TrashEntry {
        let size = if self.directory {
            disk_usage
                .get_size(&payload_path(uuid, &self.name))
                .map_or(self.size, |space| space.get_logical())
        } else {
            self.size
        };

        TrashEntry {
            uuid,
            name: self.name.clone(),
            path: self.path.clone(),
            directory: self.directory,
            file: !self.directory,
            size,
            deleted: self.deleted,
            unknown_origin: self.source == TrashSource::Unknown,
        }
    }
}

impl TrashRestoration {
    #[inline]
    pub fn file_type(&self) -> FileType {
        FileType::from_is_dir(self.directory)
    }
}

#[derive(ToSchema, Serialize, Clone)]
pub struct TrashEntry {
    pub uuid: uuid::Uuid,
    pub name: compact_str::CompactString,
    pub path: compact_str::CompactString,
    pub directory: bool,
    pub file: bool,
    pub size: u64,
    pub deleted: jiff::Timestamp,
    pub unknown_origin: bool,
}

#[derive(Clone, Copy)]
enum PurgeUntil {
    Expired(jiff::Timestamp),
    Headroom(i64),
    NotFull,
    BelowUsageThreshold,
}

pub enum RestoreOutcome {
    Restored(TrashEntry),
    Conflict,
    Missing,
}

pub enum InnerRestoreOutcome {
    Restored(Option<TrashRestoration>),
    Conflict,
    Missing,
}

pub enum ReturnOutcome {
    Returned,
    Unavailable,
}

pub fn ignore_line() -> String {
    format!("/{TRASH_DIRECTORY}")
}

pub(super) fn physical_usage(disk_usage: &DiskUsage) -> u64 {
    disk_usage
        .get_size(Path::new(TRASH_DIRECTORY))
        .map_or(0, |space| space.get_physical())
}

pub fn inner_path(path: &str) -> Option<PathBuf> {
    let mut inner = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::Normal(component) => inner.push(component),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }

    Some(inner)
}

fn is_clean_path(path: &str) -> bool {
    inner_path(path).is_some_and(|inner| inner == Path::new(path))
}

fn is_full_at(server: &crate::server::Server, usage: u64) -> bool {
    let limit = server.filesystem.disk_limit();

    limit != 0 && usage >= limit as u64
}

fn entry_directory(uuid: uuid::Uuid) -> PathBuf {
    Path::new(TRASH_DIRECTORY).join(uuid.to_string())
}

fn temporary_meta_name(uuid: uuid::Uuid) -> String {
    format!("{META_FILE}.{uuid}.tmp")
}

fn payload_path(uuid: uuid::Uuid, name: &str) -> PathBuf {
    let mut path = entry_directory(uuid);
    if name == META_FILE {
        path.push(RESERVED_NAME_DIRECTORY);
    }
    path.push(name);

    path
}

#[inline]
fn file_id(metadata: &cap_std::fs::Metadata) -> (u64, u64) {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;

        (metadata.dev(), metadata.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;

        (0, 0)
    }
}

pub struct TrashManager {
    entries: RwLock<HashMap<uuid::Uuid, TrashMeta>>,
    entry_locks: crate::utils::KeyedLocks<uuid::Uuid>,
    /// The last limiter usage seen and the bytes purged since, which polled limiters
    /// (btrfs, xfs, zfs) only reflect once their next poll lands.
    unreflected_purges: parking_lot::Mutex<(u64, u64)>,
    disk_usage: Arc<RwLock<DiskUsage>>,
    retention: AtomicU64,
    usage_threshold: AtomicU64,
    purge_task: std::sync::OnceLock<tokio::task::AbortHandle>,
    resource_usage: tokio::sync::watch::Sender<ResourceUsage>,
}

impl TrashManager {
    pub fn new(
        resource_usage: tokio::sync::watch::Sender<ResourceUsage>,
        disk_usage: Arc<RwLock<DiskUsage>>,
    ) -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            entry_locks: crate::utils::KeyedLocks::new(),
            unreflected_purges: parking_lot::Mutex::new((0, 0)),
            disk_usage,
            retention: AtomicU64::new(0),
            usage_threshold: AtomicU64::new(0),
            purge_task: std::sync::OnceLock::new(),
            resource_usage,
        }
    }

    async fn lock_entry(&self, uuid: uuid::Uuid) -> OwnedMutexGuard<()> {
        self.entry_locks.lock(uuid).await
    }

    async fn projected_usage(&self, server: &crate::server::Server) -> u64 {
        let usage = server.filesystem.limiter_usage().await;

        let mut unreflected = self.unreflected_purges.lock();
        if unreflected.0 != usage {
            *unreflected = (usage, 0);
        }

        usage.saturating_sub(unreflected.1)
    }

    async fn publish_usage(&self) {
        let trash_bytes = physical_usage(&*self.disk_usage.read().await);
        self.resource_usage.publish_trash_usage(trash_bytes);
    }

    pub async fn entry(&self, uuid: uuid::Uuid, meta: &TrashMeta) -> TrashEntry {
        meta.entry(uuid, &*self.disk_usage.read().await)
    }

    async fn tree_size(&self, path: &Path) -> Option<u64> {
        self.disk_usage
            .read()
            .await
            .get_size(path)
            .map(|space| space.get_logical())
    }

    /// Retention `0` and thresholds outside `1..=100` disable their purge.
    pub fn update(&self, config: Option<crate::server::configuration::ServerConfigurationTrash>) {
        self.set_retention(config.map(|config| config.retention));
        self.set_usage_threshold(
            config
                .and_then(|config| config.usage_threshold)
                .filter(|threshold| (1..=100).contains(threshold)),
        );
    }

    #[inline]
    fn set_retention(&self, retention: Option<u64>) {
        self.retention
            .store(retention.unwrap_or(0), Ordering::Relaxed);
    }

    #[inline]
    fn retention(&self) -> Option<u64> {
        match self.retention.load(Ordering::Relaxed) {
            0 => None,
            retention => Some(retention),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.retention().is_some()
    }

    #[inline]
    fn set_usage_threshold(&self, threshold: Option<u64>) {
        self.usage_threshold
            .store(threshold.unwrap_or(0), Ordering::Relaxed);
    }

    #[inline]
    fn usage_threshold(&self) -> Option<u64> {
        match self.usage_threshold.load(Ordering::Relaxed) {
            0 => None,
            threshold => Some(threshold),
        }
    }

    pub async fn is_empty(&self) -> bool {
        self.entries.read().await.is_empty()
    }

    async fn get(&self, uuid: uuid::Uuid) -> Option<TrashMeta> {
        self.entries.read().await.get(&uuid).cloned()
    }

    async fn is_hidden(
        server: &crate::server::Server,
        meta: &TrashMeta,
        ignored: &RequestIgnored,
    ) -> bool {
        (meta.source == TrashSource::Unknown && ignored.0.is_some())
            || ignored
                .is_ignored(server, Path::new(&meta.path), meta.file_type())
                .await
    }

    pub async fn get_visible(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        ignored: &RequestIgnored,
    ) -> Option<TrashMeta> {
        let meta = self.get(uuid).await?;
        if Self::is_hidden(server, &meta, ignored).await {
            return None;
        }

        Some(meta)
    }

    pub async fn visible_entry(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        ignored: &RequestIgnored,
    ) -> Option<TrashEntry> {
        let meta = self.get_visible(server, uuid, ignored).await?;

        Some(self.entry(uuid, &meta).await)
    }

    async fn entries(&self) -> Vec<(uuid::Uuid, TrashMeta)> {
        let mut entries: Vec<_> = self
            .entries
            .read()
            .await
            .iter()
            .map(|(uuid, meta)| (*uuid, meta.clone()))
            .collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.1.deleted));

        entries
    }

    pub async fn visible_entries(
        &self,
        server: &crate::server::Server,
        ignored: &RequestIgnored,
    ) -> Vec<TrashEntry> {
        let mut entries = Vec::new();
        for (uuid, meta) in self.entries().await {
            if Self::is_hidden(server, &meta, ignored).await {
                continue;
            }

            entries.push(self.entry(uuid, &meta).await);
        }

        entries
    }

    pub async fn is_inner_ignored(
        &self,
        server: &crate::server::Server,
        meta: &TrashMeta,
        inner: &Path,
        file_type: FileType,
        ignored: &RequestIgnored,
    ) -> bool {
        let mut original = PathBuf::from(meta.path.as_str());
        let mut components = inner.components().peekable();
        while let Some(component) = components.next() {
            original.push(component);

            let file_type = match components.peek() {
                Some(_) => FileType::Dir,
                None => FileType::from_is_dir(file_type.is_dir()),
            };
            if ignored.is_ignored(server, &original, file_type).await {
                return true;
            }
        }

        false
    }

    /// Whether moving `inner` of an entry (the whole payload when empty) out to
    /// `target` would carry along something hidden at its original place or at
    /// `target`, or, with `overwrite`, replace a directory holding something hidden.
    #[allow(clippy::too_many_arguments)]
    pub async fn restore_carries_ignored(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        meta: &TrashMeta,
        inner: &Path,
        file_type: FileType,
        target: &Path,
        overwrite: bool,
        ignored: &RequestIgnored,
    ) -> bool {
        let mut source = payload_path(uuid, &meta.name);
        let mut original = PathBuf::from(meta.path.as_str());
        if !inner.as_os_str().is_empty() {
            source.push(inner);
            original.push(inner);
        }

        if ignored
            .contains_ignored(server, file_type, &source, &[&original, target])
            .await
        {
            return true;
        }

        overwrite
            && ignored
                .contains_ignored(
                    server,
                    server.filesystem.probe_file_type(target).await,
                    target,
                    &[target],
                )
                .await
    }

    /// Whether removing the payload of an entry would destroy something hidden at
    /// its original place.
    pub async fn payload_holds_ignored(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        meta: &TrashMeta,
        ignored: &RequestIgnored,
    ) -> bool {
        ignored
            .contains_ignored(
                server,
                meta.file_type(),
                &payload_path(uuid, &meta.name),
                &[Path::new(meta.path.as_str())],
            )
            .await
    }

    pub async fn inner_file_type(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        meta: &TrashMeta,
        inner: &Path,
    ) -> Option<FileType> {
        server
            .filesystem
            .async_symlink_metadata(payload_path(uuid, &meta.name).join(inner))
            .await
            .ok()
            .map(|metadata| metadata.file_type().into())
    }

    fn inner_filter(
        server: &crate::server::Server,
        meta: &TrashMeta,
        payload: PathBuf,
        ignored: &RequestIgnored,
    ) -> IsIgnoredFn {
        let server = server.clone();
        let ignored = ignored.clone();
        let original = PathBuf::from(meta.path.as_str());
        let entry_directory = payload.parent().map(Path::to_path_buf);

        IsIgnoredFn::from(move |file_type: FileType, path: PathBuf| {
            if entry_directory.as_deref() == Some(path.as_path()) {
                return IgnoreVerdict::Keep(path);
            }

            let Ok(inner) = path.strip_prefix(&payload) else {
                return IgnoreVerdict::Skip;
            };

            ignored.verdict_as(&server, file_type, &original.join(inner), path)
        })
    }

    async fn resolve_inner(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        inner: &Path,
        ignored: &RequestIgnored,
    ) -> Option<(PathBuf, Arc<dyn VirtualReadableFilesystem>)> {
        let meta = self.get_visible(server, uuid, ignored).await?;
        let file_type = self
            .inner_file_type(server, uuid, &meta, inner)
            .await
            .unwrap_or(FileType::File);
        if self
            .is_inner_ignored(server, &meta, inner, file_type, ignored)
            .await
        {
            return None;
        }

        let payload = payload_path(uuid, &meta.name);
        let filesystem = Self::payload_filesystem(server, &meta, payload.clone(), ignored);

        let path = if inner.as_os_str().is_empty() {
            payload
        } else {
            payload.join(inner)
        };

        Some((path, filesystem))
    }

    fn payload_filesystem(
        server: &crate::server::Server,
        meta: &TrashMeta,
        payload: PathBuf,
        ignored: &RequestIgnored,
    ) -> Arc<dyn VirtualReadableFilesystem> {
        let mut fs = server.filesystem.cap_filesystem.get_virtual(server.clone());
        fs.check_links = true;
        fs.directory_size = true;

        Arc::new(fs.with_is_ignored(Self::inner_filter(server, meta, payload, ignored)))
    }

    pub async fn resolve_virtual(
        &self,
        server: &crate::server::Server,
        path: &Path,
        ignored: &RequestIgnored,
    ) -> Option<(PathBuf, Arc<dyn VirtualReadableFilesystem>)> {
        let mut components = path.components();
        let uuid: uuid::Uuid = components.next()?.as_os_str().to_str()?.parse().ok()?;
        let meta = self.get_visible(server, uuid, ignored).await?;

        let Some(name) = components.next() else {
            let payload = payload_path(uuid, &meta.name);
            let directory = payload.parent()?.to_path_buf();
            let filesystem = Self::payload_filesystem(server, &meta, payload, ignored);

            return Some((directory, filesystem));
        };

        if name.as_os_str() != meta.name.as_str() {
            return None;
        }

        self.resolve_inner(server, uuid, components.as_path(), ignored)
            .await
    }

    pub async fn clear(&self) {
        self.entries.write().await.clear();
        self.publish_usage().await;
    }

    /// Rebuilds the index from `.trash/*/meta.json`, dropping entry directories whose
    /// payload never arrived and recovering payloads whose metadata is gone.
    pub async fn load(&self, filesystem: &CapFilesystem) {
        let mut read_dir = match filesystem.async_read_dir(TRASH_DIRECTORY).await {
            Ok(read_dir) => read_dir,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.clear().await;
                return;
            }
            Err(err) => {
                tracing::warn!(
                    path = %filesystem.base_path.display(),
                    "failed to read trash directory: {}",
                    err
                );
                return;
            }
        };

        let mut entries = HashMap::new();
        while let Some(entry) = read_dir.next_entry().await {
            let Ok((file_type, name)) = entry else {
                continue;
            };

            if !file_type.is_dir() {
                continue;
            }

            let Ok(uuid) = name.parse::<uuid::Uuid>() else {
                continue;
            };

            let entry_directory = entry_directory(uuid);
            let meta = match filesystem
                .async_read_to_string(entry_directory.join(META_FILE), META_SIZE_CAP)
                .await
                .map_err(anyhow::Error::from)
                .and_then(|content| serde_json::from_str::<TrashMeta>(&content).map_err(Into::into))
            {
                Ok(meta) if meta.is_valid() => meta,
                Ok(_) => {
                    tracing::warn!(
                        path = %filesystem.base_path.display(),
                        entry = %uuid,
                        "skipping trash entry with invalid metadata"
                    );
                    continue;
                }
                Err(err)
                    if err
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|err| err.kind() == std::io::ErrorKind::NotFound) =>
                {
                    match Self::recover_entry(filesystem, uuid).await {
                        Ok(Some(meta)) => {
                            entries.insert(uuid, meta);
                        }
                        Ok(None) => {}
                        Err(err) => tracing::warn!(
                            path = %filesystem.base_path.display(),
                            entry = %uuid,
                            "failed to recover trash entry without metadata: {:#?}",
                            err
                        ),
                    }
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        path = %filesystem.base_path.display(),
                        entry = %uuid,
                        "skipping trash entry with unreadable metadata: {:#?}",
                        err
                    );
                    continue;
                }
            };

            if filesystem
                .async_symlink_metadata(payload_path(uuid, &meta.name))
                .await
                .is_err()
            {
                tracing::debug!(
                    path = %filesystem.base_path.display(),
                    entry = %uuid,
                    "removing trash entry without payload"
                );

                if let Err(err) = filesystem.async_remove_dir_all(&entry_directory, 1).await {
                    tracing::warn!(
                        path = %filesystem.base_path.display(),
                        entry = %uuid,
                        "failed to remove orphaned trash entry: {}",
                        err
                    );
                }

                continue;
            }

            entries.insert(uuid, meta);
        }

        *self.entries.write().await = entries;
        self.publish_usage().await;
    }

    /// Gives a payload that lost its metadata a new one, or removes the entry directory
    /// when it is empty. The deletion time starts over so retention does not purge the
    /// entry before anyone has seen it.
    async fn recover_entry(
        filesystem: &CapFilesystem,
        uuid: uuid::Uuid,
    ) -> Result<Option<TrashMeta>, anyhow::Error> {
        let entry_directory = entry_directory(uuid);
        let temporary_path = entry_directory.join(temporary_meta_name(uuid));

        let mut names = Vec::new();
        let mut read_dir = filesystem.async_read_dir(&entry_directory).await?;
        while let Some(entry) = read_dir.next_entry().await {
            let (_, name) = entry?;
            if name != temporary_meta_name(uuid) {
                names.push(name);
            }
        }

        let name = match names.as_slice() {
            [] => {
                filesystem.async_remove_dir_all(&entry_directory, 1).await?;
                return Ok(None);
            }
            [name] => name.as_str(),
            _ => return Err(anyhow::anyhow!("entry holds more than one payload")),
        };

        let metadata = filesystem
            .async_symlink_metadata(entry_directory.join(name))
            .await?;
        let meta = TrashMeta {
            path: name.into(),
            name: name.into(),
            directory: metadata.is_dir(),
            size: if metadata.is_dir() { 0 } else { metadata.len() },
            deleted: jiff::Timestamp::now(),
            source: TrashSource::Unknown,
            restorations: Vec::new(),
        };
        if !meta.is_valid() {
            return Err(anyhow::anyhow!("entry payload has an invalid name"));
        }

        let result = async {
            filesystem
                .async_write(&temporary_path, serde_json::to_vec(&meta)?)
                .await?;
            filesystem
                .async_rename(&temporary_path, filesystem, entry_directory.join(META_FILE))
                .await?;

            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(err) = result {
            tracing::warn!(
                path = %filesystem.base_path.display(),
                entry = %uuid,
                "failed to write metadata of recovered trash entry: {:#?}",
                err
            );
        }

        Ok(Some(meta))
    }

    /// Moves `path` into the trash. The metadata file is written before the payload is
    /// renamed, so a crash in between leaves an orphan that [`Self::load`] drops.
    pub async fn trash(
        &self,
        server: &crate::server::Server,
        path: &Path,
        source: TrashSource,
    ) -> Result<TrashEntry, anyhow::Error> {
        let server = server.clone();
        let path = path.to_path_buf();

        tokio::spawn(async move {
            server
                .filesystem
                .trash
                .trash_inner(&server, &path, source)
                .await
        })
        .await?
    }

    async fn trash_inner(
        &self,
        server: &crate::server::Server,
        path: &Path,
        source: TrashSource,
    ) -> Result<TrashEntry, anyhow::Error> {
        let filesystem = &server.filesystem;
        let path = filesystem.relative_path(path);
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("path has no file name"))?
            .to_string_lossy()
            .into_owned();

        let metadata = filesystem.async_symlink_metadata(&path).await?;
        let file_type: FileType = metadata.file_type().into();

        let size = if file_type.is_dir() {
            self.tree_size(&path).await.unwrap_or(0)
        } else {
            metadata.len()
        };

        let from_key = if file_type.is_file() {
            Some(filesystem.diff_key(&path).await)
        } else {
            None
        };

        let uuid = uuid::Uuid::new_v4();
        let entry_directory = entry_directory(uuid);
        let payload_path = payload_path(uuid, &name);
        let meta = TrashMeta {
            path: path.to_string_lossy().as_ref().into(),
            name: name.as_str().into(),
            directory: file_type.is_dir(),
            size,
            deleted: jiff::Timestamp::now(),
            source,
            restorations: Vec::new(),
        };

        let result = async {
            filesystem
                .async_create_chowned_dir_all(
                    payload_path.parent().unwrap_or(&entry_directory),
                    None,
                )
                .await?;

            let content = serde_json::to_vec(&meta)?;
            let meta_path = entry_directory.join(META_FILE);
            filesystem.async_write(&meta_path, &content).await?;
            filesystem
                .async_allocate_in_path(&entry_directory, content.len() as i64, true)
                .await;

            if let Err(err) = filesystem.async_clear_inode_flags(&path, file_type).await {
                tracing::debug!(
                    server = %server.uuid,
                    path = %path.display(),
                    "failed to clear inode flags before trashing: {}",
                    err
                );
            }

            if filesystem
                .async_symlink_metadata(&payload_path)
                .await
                .is_ok()
            {
                return Err(anyhow::anyhow!("trash entry payload already exists"));
            }

            filesystem
                .rename_path(&path, &payload_path, super::RenameParents::Require)
                .await?;

            Ok::<_, anyhow::Error>(())
        }
        .await;

        if let Err(err) = result {
            if let Err(err) = filesystem.truncate_path(&entry_directory).await {
                tracing::warn!(
                    server = %server.uuid,
                    entry = %uuid,
                    "failed to remove incomplete trash entry: {:#?}",
                    err
                );
            }

            return Err(err);
        }

        if let Some(from_key) = from_key
            && let Err(err) = server
                .diff
                .rename_file(&from_key.to_string_lossy(), &payload_path.to_string_lossy())
                .await
        {
            tracing::error!("failed to rename file in diff storage: {:?}", err);
        }

        self.entries.write().await.insert(uuid, meta.clone());
        self.publish_usage().await;

        Ok(self.entry(uuid, &meta).await)
    }

    /// Moves an entry back to `target`. The restored path gets a fresh mtime so
    /// collaboration sessions that watched it notice the file is back. The returned
    /// entry carries `target`, not the original path.
    pub async fn restore(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        target: &Path,
        overwrite: bool,
    ) -> Result<RestoreOutcome, anyhow::Error> {
        let guard = self.lock_entry(uuid).await;
        let server = server.clone();
        let target = target.to_path_buf();

        tokio::spawn(async move {
            server
                .filesystem
                .trash
                .restore_locked(&server, uuid, &target, overwrite, guard)
                .await
        })
        .await?
    }

    async fn restore_locked(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        target: &Path,
        overwrite: bool,
        _guard: OwnedMutexGuard<()>,
    ) -> Result<RestoreOutcome, anyhow::Error> {
        let Some(meta) = self.get(uuid).await else {
            return Ok(RestoreOutcome::Missing);
        };

        let filesystem = &server.filesystem;
        let target = filesystem.relative_path(target);
        if target.as_os_str().is_empty() {
            return Ok(RestoreOutcome::Conflict);
        }

        if filesystem.async_symlink_metadata(&target).await.is_ok() {
            if !overwrite {
                return Ok(RestoreOutcome::Conflict);
            }

            filesystem.truncate_path(&target).await?;
        }

        let payload_path = payload_path(uuid, &meta.name);
        filesystem
            .rename_path(&payload_path, &target, super::RenameParents::Create)
            .await?;

        if let Err(err) = server
            .diff
            .rename_file(&payload_path.to_string_lossy(), &target.to_string_lossy())
            .await
        {
            tracing::error!("failed to rename file in diff storage: {:?}", err);
        }

        if let Err(err) = filesystem
            .async_set_times(&target, std::time::SystemTime::now(), None)
            .await
        {
            tracing::debug!(
                server = %server.uuid,
                path = %target.display(),
                "failed to touch restored path: {}",
                err
            );
        }

        self.entries.write().await.remove(&uuid);

        if let Err(err) = filesystem.truncate_path(entry_directory(uuid)).await {
            tracing::warn!(
                server = %server.uuid,
                entry = %uuid,
                "failed to remove restored trash entry directory: {:#?}",
                err
            );
        }
        self.publish_usage().await;

        let mut entry = self.entry(uuid, &meta).await;
        entry.path = target.to_string_lossy().as_ref().into();
        entry.name = target
            .file_name()
            .map(|name| name.to_string_lossy().as_ref().into())
            .unwrap_or(entry.name);

        Ok(RestoreOutcome::Restored(entry))
    }

    pub async fn restore_inner(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        inner: &Path,
        target: &Path,
        overwrite: bool,
    ) -> Result<InnerRestoreOutcome, anyhow::Error> {
        let guard = self.lock_entry(uuid).await;
        let server = server.clone();
        let inner = inner.to_path_buf();
        let target = target.to_path_buf();

        tokio::spawn(async move {
            server
                .filesystem
                .trash
                .restore_inner_locked(&server, uuid, &inner, &target, overwrite, guard)
                .await
        })
        .await?
    }

    async fn restore_inner_locked(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        inner: &Path,
        target: &Path,
        overwrite: bool,
        guard: OwnedMutexGuard<()>,
    ) -> Result<InnerRestoreOutcome, anyhow::Error> {
        let Some(mut meta) = self.get(uuid).await else {
            return Ok(InnerRestoreOutcome::Missing);
        };

        if !meta.directory {
            return Ok(InnerRestoreOutcome::Missing);
        }

        let filesystem = &server.filesystem;
        let source = payload_path(uuid, &meta.name).join(inner);
        let Ok(metadata) = filesystem.async_symlink_metadata(&source).await else {
            return Ok(InnerRestoreOutcome::Missing);
        };
        let file_type: FileType = metadata.file_type().into();

        let target = filesystem.relative_path(target);
        if target.as_os_str().is_empty() {
            return Ok(InnerRestoreOutcome::Conflict);
        }

        if filesystem.async_symlink_metadata(&target).await.is_ok() {
            if !overwrite {
                return Ok(InnerRestoreOutcome::Conflict);
            }

            filesystem.truncate_path(&target).await?;
        }

        filesystem
            .rename_path(&source, &target, super::RenameParents::Create)
            .await?;

        if let Err(err) = filesystem
            .async_set_times(&target, std::time::SystemTime::now(), None)
            .await
        {
            tracing::debug!(
                server = %server.uuid,
                path = %target.display(),
                "failed to touch restored path: {}",
                err
            );
        }

        let restoration = filesystem
            .async_symlink_metadata(&target)
            .await
            .ok()
            .map(|metadata| {
                let (dev, ino) = file_id(&metadata);

                TrashRestoration {
                    id: uuid::Uuid::new_v4(),
                    inner: inner.to_string_lossy().as_ref().into(),
                    destination: target.to_string_lossy().as_ref().into(),
                    directory: metadata.is_dir(),
                    restored_at: jiff::Timestamp::now(),
                    dev,
                    ino,
                }
            });

        meta.restorations
            .retain(|restoration| !Path::new(restoration.inner.as_str()).starts_with(inner));
        if let Some(restoration) = &restoration {
            meta.restorations.push(restoration.clone());
        }

        let original = Path::new(meta.path.as_str()).join(inner);
        self.finish_inner_move(server, uuid, meta, file_type, &original, &target)
            .await;
        self.purge_if_spent(server, uuid, guard).await;

        Ok(InnerRestoreOutcome::Restored(restoration))
    }

    async fn is_spent(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        meta: &TrashMeta,
    ) -> bool {
        if !meta.directory {
            return false;
        }

        let cutoff = jiff::Timestamp::now() - RESTORATION_LIFETIME;
        if meta
            .restorations
            .iter()
            .any(|restoration| restoration.restored_at >= cutoff)
        {
            return false;
        }

        match server
            .filesystem
            .async_read_dir(payload_path(uuid, &meta.name))
            .await
        {
            Ok(mut read_dir) => read_dir.next_entry().await.is_none(),
            Err(_) => false,
        }
    }

    /// [`Self::purge_locked`] for entries [`Self::is_spent`] reports.
    async fn purge_if_spent(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        guard: OwnedMutexGuard<()>,
    ) -> bool {
        let Some(meta) = self.get(uuid).await else {
            return false;
        };
        if !self.is_spent(server, uuid, &meta).await {
            return false;
        }

        match self.purge_locked(server, uuid, guard).await {
            Ok(purged) => purged,
            Err(err) => {
                tracing::error!(
                    server = %server.uuid,
                    entry = %uuid,
                    "failed to purge emptied trash entry: {:#?}",
                    err
                );

                false
            }
        }
    }

    async fn purge_spent(&self, server: &crate::server::Server) -> usize {
        let mut purged = 0;
        for (uuid, _) in self.entries().await {
            let guard = self.lock_entry(uuid).await;
            if self.purge_if_spent(server, uuid, guard).await {
                purged += 1;
            }
        }

        purged
    }

    pub async fn return_restoration(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        id: uuid::Uuid,
    ) -> Result<ReturnOutcome, anyhow::Error> {
        let guard = self.lock_entry(uuid).await;
        let server = server.clone();

        tokio::spawn(async move {
            server
                .filesystem
                .trash
                .return_restoration_locked(&server, uuid, id, guard)
                .await
        })
        .await?
    }

    async fn return_restoration_locked(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        id: uuid::Uuid,
        _guard: OwnedMutexGuard<()>,
    ) -> Result<ReturnOutcome, anyhow::Error> {
        let Some(mut meta) = self.get(uuid).await else {
            return Ok(ReturnOutcome::Unavailable);
        };

        let Some(restoration) = meta
            .restorations
            .iter()
            .find(|restoration| restoration.id == id)
            .cloned()
        else {
            return Ok(ReturnOutcome::Unavailable);
        };

        let filesystem = &server.filesystem;
        let destination = &filesystem
            .async_canonicalize_parent(restoration.destination.as_str())
            .await;
        let Ok(metadata) = filesystem.async_symlink_metadata(destination).await else {
            return Ok(ReturnOutcome::Unavailable);
        };

        if file_id(&metadata) != (restoration.dev, restoration.ino)
            || metadata.is_dir() != restoration.directory
        {
            return Ok(ReturnOutcome::Unavailable);
        }

        let slot = payload_path(uuid, &meta.name).join(restoration.inner.as_str());
        if filesystem.async_symlink_metadata(&slot).await.is_ok() {
            return Ok(ReturnOutcome::Unavailable);
        }

        let file_type: FileType = metadata.file_type().into();
        if let Err(err) = filesystem
            .async_clear_inode_flags(destination, file_type)
            .await
        {
            tracing::debug!(
                server = %server.uuid,
                path = %destination.display(),
                "failed to clear inode flags before returning to trash: {}",
                err
            );
        }

        filesystem
            .rename_path(destination, &slot, super::RenameParents::Require)
            .await?;

        meta.restorations.retain(|restoration| restoration.id != id);

        let original = Path::new(meta.path.as_str()).join(restoration.inner.as_str());
        self.finish_inner_move(server, uuid, meta, file_type, destination, &original)
            .await;

        Ok(ReturnOutcome::Returned)
    }

    async fn finish_inner_move(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        mut meta: TrashMeta,
        file_type: FileType,
        from: &Path,
        to: &Path,
    ) {
        if file_type.is_file()
            && meta.source != TrashSource::Unknown
            && from != to
            && let Err(err) = server
                .diff
                .rename_file(&from.to_string_lossy(), &to.to_string_lossy())
                .await
        {
            tracing::error!("failed to rename file in diff storage: {:?}", err);
        }

        if let Some(size) = self.tree_size(&payload_path(uuid, &meta.name)).await {
            meta.size = size;
        }
        if let Err(err) = Self::write_meta(&server.filesystem, uuid, &mut meta).await {
            tracing::error!(
                server = %server.uuid,
                entry = %uuid,
                "failed to write trash entry metadata: {:#?}",
                err
            );
        }

        self.entries.write().await.insert(uuid, meta);
        self.publish_usage().await;
    }

    async fn write_meta(
        filesystem: &super::Filesystem,
        uuid: uuid::Uuid,
        meta: &mut TrashMeta,
    ) -> Result<(), anyhow::Error> {
        let cutoff = jiff::Timestamp::now() - RESTORATION_LIFETIME;
        meta.restorations
            .retain(|restoration| restoration.restored_at >= cutoff);
        let excess = meta.restorations.len().saturating_sub(MAX_RESTORATIONS);
        meta.restorations.drain(..excess);

        let content = loop {
            let content = serde_json::to_vec(meta)?;
            if content.len() <= META_SIZE_CAP || meta.restorations.is_empty() {
                break content;
            }

            meta.restorations.remove(0);
        };

        let entry_directory = entry_directory(uuid);
        let meta_path = entry_directory.join(META_FILE);
        let temporary_path = entry_directory.join(temporary_meta_name(uuid));
        let previous_size = filesystem
            .async_symlink_metadata(&meta_path)
            .await
            .map_or(0, |metadata| metadata.len());

        filesystem.async_write(&temporary_path, &content).await?;
        filesystem
            .async_rename(&temporary_path, filesystem, &meta_path)
            .await?;
        filesystem
            .async_allocate_in_path(
                &entry_directory,
                content.len() as i64 - previous_size as i64,
                true,
            )
            .await;

        Ok(())
    }

    async fn purge(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
    ) -> Result<bool, anyhow::Error> {
        let guard = self.lock_entry(uuid).await;

        self.purge_locked(server, uuid, guard).await
    }

    /// [`Self::purge`] for callers already holding the entry lock. Runs in its own task, which
    /// keeps the lock, so a dropped caller cannot stop it between the deletion and the usage
    /// update.
    async fn purge_locked(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
        guard: OwnedMutexGuard<()>,
    ) -> Result<bool, anyhow::Error> {
        let server = server.clone();

        tokio::spawn(async move {
            let _guard = guard;

            server.filesystem.trash.purge_inner(&server, uuid).await
        })
        .await?
    }

    async fn purge_inner(
        &self,
        server: &crate::server::Server,
        uuid: uuid::Uuid,
    ) -> Result<bool, anyhow::Error> {
        let Some(meta) = self.entries.write().await.remove(&uuid) else {
            return Ok(false);
        };

        if !meta.directory {
            let path = payload_path(uuid, &meta.name);

            if let Err(err) = server.diff.forget_file(&path.to_string_lossy(), None).await {
                tracing::error!("failed to forget file from diff storage: {:?}", err);
            }
        }

        let size = self.stored_size(uuid, &meta).await;
        let result = Self::remove_entry(&server.filesystem, uuid, &meta).await;
        if result.is_ok() {
            let mut unreflected = self.unreflected_purges.lock();
            unreflected.1 = unreflected.1.saturating_add(size);
        }
        self.publish_usage().await;

        if let Err(err) = result {
            if server
                .filesystem
                .async_symlink_metadata(entry_directory(uuid).join(META_FILE))
                .await
                .is_ok()
            {
                self.entries.write().await.insert(uuid, meta);
            }

            return Err(err);
        }

        Ok(true)
    }

    /// Removes the payload before the metadata, so an interrupted removal leaves an entry
    /// that [`Self::load`] still recognizes.
    async fn remove_entry(
        filesystem: &super::Filesystem,
        uuid: uuid::Uuid,
        meta: &TrashMeta,
    ) -> Result<(), anyhow::Error> {
        let payload_path = payload_path(uuid, &meta.name);
        match filesystem.async_symlink_metadata(&payload_path).await {
            Ok(_) => filesystem.truncate_path(&payload_path).await?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        filesystem.truncate_path(entry_directory(uuid)).await
    }

    fn should_purge(
        &self,
        server: &crate::server::Server,
        until: PurgeUntil,
        meta: &TrashMeta,
        usage: u64,
    ) -> bool {
        match until {
            PurgeUntil::Expired(cutoff) => meta.deleted < cutoff,
            PurgeUntil::Headroom(delta) => !server.filesystem.has_headroom(delta),
            PurgeUntil::NotFull => is_full_at(server, usage),
            PurgeUntil::BelowUsageThreshold => self.exceeds_usage_threshold(server, usage),
        }
    }

    async fn stored_size(&self, uuid: uuid::Uuid, meta: &TrashMeta) -> u64 {
        self.disk_usage
            .read()
            .await
            .get_size(&entry_directory(uuid))
            .map_or(meta.size, |space| space.get_physical())
    }

    async fn purge_oldest_while(&self, server: &crate::server::Server, until: PurgeUntil) -> usize {
        let mut entries = self.entries().await;
        entries.reverse();

        let mut usage = match until {
            PurgeUntil::NotFull | PurgeUntil::BelowUsageThreshold => {
                self.projected_usage(server).await
            }
            PurgeUntil::Expired(_) | PurgeUntil::Headroom(_) => 0,
        };

        let mut purged = 0;
        for (uuid, meta) in entries {
            if !self.should_purge(server, until, &meta, usage) {
                break;
            }

            let size = self.stored_size(uuid, &meta).await;
            if self.purge_logged(server, uuid).await {
                purged += 1;
                usage = usage.saturating_sub(size);
            }
        }

        purged
    }

    pub async fn purge_many(
        &self,
        server: &crate::server::Server,
        entries: impl IntoIterator<Item = uuid::Uuid>,
    ) -> usize {
        let mut purged = 0;
        for uuid in entries {
            if self.purge_logged(server, uuid).await {
                purged += 1;
            }
        }

        purged
    }

    async fn purge_logged(&self, server: &crate::server::Server, uuid: uuid::Uuid) -> bool {
        match self.purge(server, uuid).await {
            Ok(purged) => purged,
            Err(err) => {
                tracing::error!(
                    server = %server.uuid,
                    entry = %uuid,
                    "failed to purge trash entry: {:#?}",
                    err
                );

                false
            }
        }
    }

    async fn purge_expired(&self, server: &crate::server::Server) -> usize {
        let Some(retention) = self.retention() else {
            return 0;
        };

        let cutoff = jiff::Timestamp::now()
            .checked_sub(jiff::SignedDuration::from_secs(
                i64::try_from(retention).unwrap_or(i64::MAX),
            ))
            .unwrap_or(jiff::Timestamp::MIN);

        self.purge_oldest_while(server, PurgeUntil::Expired(cutoff))
            .await
    }

    fn exceeds_usage_threshold(&self, server: &crate::server::Server, usage: u64) -> bool {
        let Some(threshold) = self.usage_threshold() else {
            return false;
        };

        let limit = server.filesystem.disk_limit();
        if limit <= 0 {
            return false;
        }

        (usage as u128) * 100 >= (limit as u128) * (threshold as u128)
    }

    async fn over_usage_threshold(&self, server: &crate::server::Server) -> bool {
        self.usage_threshold().is_some()
            && server.filesystem.disk_limit() > 0
            && self.exceeds_usage_threshold(server, self.projected_usage(server).await)
    }

    async fn purge_over_threshold(&self, server: &crate::server::Server) -> usize {
        if !self.over_usage_threshold(server).await {
            return 0;
        }

        self.purge_oldest_while(server, PurgeUntil::BelowUsageThreshold)
            .await
    }

    pub async fn run_maintenance(&self, server: &crate::server::Server) -> usize {
        let purged = self.purge_expired(server).await
            + self.purge_over_threshold(server).await
            + self.purge_spent(server).await;
        self.log_purge(server, purged);

        purged
    }

    pub async fn ensure_headroom(&self, server: &crate::server::Server, delta: i64) -> bool {
        let mut purged = 0;
        if !server.filesystem.has_headroom(delta) {
            if self.is_empty().await {
                return false;
            }

            purged += self
                .purge_oldest_while(server, PurgeUntil::Headroom(delta))
                .await;
        }

        let fits = server.filesystem.has_headroom(delta);
        if fits {
            purged += self.purge_over_threshold(server).await;
        }

        self.log_purge(server, purged);

        fits
    }

    pub async fn ensure_not_full(&self, server: &crate::server::Server) -> bool {
        let mut purged = 0;
        let not_full = if is_full_at(server, self.projected_usage(server).await) {
            if self.is_empty().await {
                return false;
            }

            purged += self.purge_oldest_while(server, PurgeUntil::NotFull).await;

            !is_full_at(server, self.projected_usage(server).await)
        } else {
            true
        };
        if not_full {
            purged += self.purge_over_threshold(server).await;
        }

        self.log_purge(server, purged);

        not_full
    }

    fn log_purge(&self, server: &crate::server::Server, count: usize) {
        if count == 0 {
            return;
        }

        server
            .activity
            .log_activity(crate::server::activity::Activity {
                event: crate::server::activity::ActivityEvent::FileTrashPurge,
                user: None,
                ip: None,
                metadata: Some(serde_json::json!({ "count": count })),
                schedule: None,
                timestamp: jiff::Timestamp::now(),
            });
    }

    pub fn set_purge_task(&self, task: tokio::task::AbortHandle) {
        let _ = self.purge_task.set(task);
    }

    pub fn abort_purge_task(&self) {
        if let Some(task) = self.purge_task.get() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{Server, filesystem::virtualfs::CheckedDirectoryListing};

    fn root(server: &Server) -> PathBuf {
        server.filesystem.base_path.to_path_buf()
    }

    async fn trash_world(server: &Server) -> TrashEntry {
        let root = root(server);
        std::fs::create_dir_all(root.join("world/region")).unwrap();
        std::fs::write(root.join("world/level.dat"), b"level").unwrap();
        std::fs::write(root.join("world/region/r.mca"), b"0123456789").unwrap();
        server
            .filesystem
            .async_allocate_in_path(Path::new("world"), 5, true)
            .await;
        server
            .filesystem
            .async_allocate_in_path(Path::new("world/region"), 10, true)
            .await;

        server
            .filesystem
            .trash
            .trash(server, Path::new("world"), TrashSource::Api)
            .await
            .unwrap()
    }

    fn payload(server: &Server, entry: &TrashEntry) -> PathBuf {
        root(server)
            .join(".trash")
            .join(entry.uuid.to_string())
            .join("world")
    }

    async fn restore_region(server: &Server, entry: &TrashEntry, target: &str) -> TrashRestoration {
        let outcome = server
            .filesystem
            .trash
            .restore_inner(
                server,
                entry.uuid,
                Path::new("region"),
                Path::new(target),
                false,
            )
            .await
            .unwrap();
        let InnerRestoreOutcome::Restored(Some(restoration)) = outcome else {
            panic!("expected restore with restoration");
        };

        restoration
    }

    async fn read_through(fs: &Arc<dyn VirtualReadableFilesystem>, path: &Path) -> Option<Vec<u8>> {
        let mut file = fs.async_read_file(&path, None).await.ok()?;
        let mut buf = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut file.reader, &mut buf)
            .await
            .ok()?;

        Some(buf)
    }

    async fn empty_world(server: &Server) -> (TrashEntry, TrashRestoration) {
        let entry = trash_world(server).await;
        let region = restore_region(server, &entry, "region").await;
        let outcome = server
            .filesystem
            .trash
            .restore_inner(
                server,
                entry.uuid,
                Path::new("level.dat"),
                Path::new("level.dat"),
                false,
            )
            .await
            .unwrap();
        assert!(matches!(outcome, InnerRestoreOutcome::Restored(_)));

        (entry, region)
    }

    async fn age_restorations(server: &Server, uuid: uuid::Uuid) {
        let mut entries = server.filesystem.trash.entries.write().await;
        for restoration in &mut entries.get_mut(&uuid).unwrap().restorations {
            restoration.restored_at = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(2);
        }
    }

    // TrashManager
    #[test]
    fn trash_then_restore_round_trips_a_directory() {
        Server::with_mock(|server| async move {
            server.filesystem.trash.set_retention(Some(60));
            let root = root(&server);
            let entry = trash_world(&server).await;

            assert_eq!(entry.name, "world");
            assert_eq!(entry.path, "world");
            assert!(entry.directory);
            assert_eq!(entry.size, 15);
            assert!(!root.join("world").exists());
            assert!(
                root.join(".trash")
                    .join(entry.uuid.to_string())
                    .join("world/level.dat")
                    .is_file()
            );
            assert!(
                root.join(".trash")
                    .join(entry.uuid.to_string())
                    .join("meta.json")
                    .is_file()
            );

            let listed = server.filesystem.trash.entries().await;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].0, entry.uuid);

            let outcome = server
                .filesystem
                .trash
                .restore(&server, entry.uuid, Path::new("world"), false)
                .await
                .unwrap();
            let RestoreOutcome::Restored(restored) = outcome else {
                panic!("expected restore");
            };
            assert_eq!(restored.uuid, entry.uuid);
            assert_eq!(restored.path, "world");
            assert_eq!(
                std::fs::read(root.join("world/level.dat")).unwrap(),
                b"level"
            );
            assert!(!root.join(".trash").join(entry.uuid.to_string()).exists());
            assert!(server.filesystem.trash.is_empty().await);
        });
    }

    #[test]
    fn restore_reports_conflict_unless_overwrite() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("a.txt"), b"old").unwrap();

            let entry = server
                .filesystem
                .trash
                .trash(&server, Path::new("a.txt"), TrashSource::Api)
                .await
                .unwrap();
            std::fs::write(root.join("a.txt"), b"new").unwrap();

            let outcome = server
                .filesystem
                .trash
                .restore(&server, entry.uuid, Path::new("a.txt"), false)
                .await
                .unwrap();
            assert!(matches!(outcome, RestoreOutcome::Conflict));
            assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"new");

            let outcome = server
                .filesystem
                .trash
                .restore(&server, entry.uuid, Path::new("a.txt"), true)
                .await
                .unwrap();
            assert!(matches!(outcome, RestoreOutcome::Restored(_)));
            assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"old");
        });
    }

    #[test]
    fn restore_to_another_directory_creates_parents() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("a.txt"), b"x").unwrap();

            let entry = server
                .filesystem
                .trash
                .trash(&server, Path::new("a.txt"), TrashSource::Api)
                .await
                .unwrap();

            let outcome = server
                .filesystem
                .trash
                .restore(
                    &server,
                    entry.uuid,
                    Path::new("elsewhere/deep/a.txt"),
                    false,
                )
                .await
                .unwrap();
            let RestoreOutcome::Restored(restored) = outcome else {
                panic!("expected restore");
            };
            assert_eq!(restored.path, "elsewhere/deep/a.txt");
            assert_eq!(restored.name, "a.txt");
            assert!(root.join("elsewhere/deep/a.txt").is_file());
        });
    }

    #[test]
    fn load_rebuilds_index_and_drops_orphans() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("a.txt"), b"x").unwrap();

            let entry = server
                .filesystem
                .trash
                .trash(&server, Path::new("a.txt"), TrashSource::Schedule)
                .await
                .unwrap();

            let orphan = uuid::Uuid::new_v4();
            let orphan_dir = root.join(".trash").join(orphan.to_string());
            std::fs::create_dir_all(&orphan_dir).unwrap();
            std::fs::write(
                orphan_dir.join("meta.json"),
                serde_json::to_vec(&TrashMeta {
                    path: "gone.txt".into(),
                    name: "gone.txt".into(),
                    directory: false,
                    size: 0,
                    deleted: jiff::Timestamp::now(),
                    source: TrashSource::Api,
                    restorations: Vec::new(),
                })
                .unwrap(),
            )
            .unwrap();
            std::fs::create_dir_all(root.join(".trash/not-a-uuid")).unwrap();

            server.filesystem.trash.clear().await;
            server.filesystem.trash.load(&server.filesystem).await;

            let entries = server.filesystem.trash.entries().await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, entry.uuid);
            assert_eq!(entries[0].1.source, TrashSource::Schedule);
            assert!(!orphan_dir.exists());
            assert!(root.join(".trash/not-a-uuid").exists());
        });
    }

    #[test]
    fn purge_expired_respects_retention_and_disabled_state() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("old.txt"), b"x").unwrap();
            std::fs::write(root.join("new.txt"), b"y").unwrap();

            let old = server
                .filesystem
                .trash
                .trash(&server, Path::new("old.txt"), TrashSource::Api)
                .await
                .unwrap();
            server
                .filesystem
                .trash
                .entries
                .write()
                .await
                .get_mut(&old.uuid)
                .unwrap()
                .deleted = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(2);
            let new = server
                .filesystem
                .trash
                .trash(&server, Path::new("new.txt"), TrashSource::Api)
                .await
                .unwrap();

            server.filesystem.trash.set_retention(None);
            assert_eq!(server.filesystem.trash.purge_expired(&server).await, 0);
            assert_eq!(server.filesystem.trash.entries().await.len(), 2);

            server.filesystem.trash.set_retention(Some(3600));
            assert_eq!(server.filesystem.trash.purge_expired(&server).await, 1);

            let entries = server.filesystem.trash.entries().await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, new.uuid);
            assert!(!root.join(".trash").join(old.uuid.to_string()).exists());
        });
    }

    #[test]
    fn ensure_headroom_purges_oldest_first() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("old.bin"), vec![0u8; 4096]).unwrap();
            std::fs::write(root.join("new.bin"), vec![0u8; 4096]).unwrap();
            server.filesystem.rerun_disk_checker();

            let old = server
                .filesystem
                .trash
                .trash(&server, Path::new("old.bin"), TrashSource::Api)
                .await
                .unwrap();
            server
                .filesystem
                .trash
                .entries
                .write()
                .await
                .get_mut(&old.uuid)
                .unwrap()
                .deleted = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1);
            let new = server
                .filesystem
                .trash
                .trash(&server, Path::new("new.bin"), TrashSource::Api)
                .await
                .unwrap();

            let used = server.filesystem.get_physical_cached_size();
            server.filesystem.update_disk_limit(used + 1024).await;
            assert!(!server.filesystem.has_headroom(2048));

            assert!(server.filesystem.trash.ensure_headroom(&server, 2048).await);

            let entries = server.filesystem.trash.entries().await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, new.uuid);
        });
    }

    #[test]
    fn usage_threshold_purges_oldest_until_below() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("old.bin"), vec![0u8; 4096]).unwrap();
            std::fs::write(root.join("new.bin"), vec![0u8; 4096]).unwrap();
            server
                .filesystem
                .async_allocate_in_path(Path::new(""), 8192, true)
                .await;

            let old = server
                .filesystem
                .trash
                .trash(&server, Path::new("old.bin"), TrashSource::Api)
                .await
                .unwrap();
            server
                .filesystem
                .trash
                .entries
                .write()
                .await
                .get_mut(&old.uuid)
                .unwrap()
                .deleted = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1);
            let new = server
                .filesystem
                .trash
                .trash(&server, Path::new("new.bin"), TrashSource::Api)
                .await
                .unwrap();

            let usage = server.filesystem.limiter_usage().await;
            assert!(usage >= 8192);
            server.filesystem.update_disk_limit(usage + 1500).await;

            assert_eq!(
                server.filesystem.trash.purge_over_threshold(&server).await,
                0
            );
            assert_eq!(server.filesystem.trash.entries().await.len(), 2);

            server.filesystem.trash.set_usage_threshold(Some(50));
            server.filesystem.update_disk_limit(0).await;
            assert_eq!(
                server.filesystem.trash.purge_over_threshold(&server).await,
                0
            );
            assert_eq!(server.filesystem.trash.entries().await.len(), 2);

            server.filesystem.update_disk_limit(usage + 1500).await;
            assert_eq!(
                server.filesystem.trash.purge_over_threshold(&server).await,
                1
            );

            let entries = server.filesystem.trash.entries().await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, new.uuid);
            assert!(server.filesystem.limiter_usage().await * 100 < (usage + 1500) * 50);
        });
    }

    #[test]
    fn restore_inner_moves_one_child_and_persists_size() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            assert_eq!(entry.size, 15);

            let restoration = restore_region(&server, &entry, "restored/region").await;
            assert_eq!(restoration.inner, "region");
            assert_eq!(restoration.destination, "restored/region");
            assert!(restoration.directory);

            assert_eq!(
                std::fs::read(root.join("restored/region/r.mca")).unwrap(),
                b"0123456789"
            );
            assert!(!payload(&server, &entry).join("region").exists());
            assert!(payload(&server, &entry).join("level.dat").is_file());

            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            assert_eq!(meta.size, 5);
            assert_eq!(meta.restorations.len(), 1);

            server.filesystem.trash.clear().await;
            server.filesystem.trash.load(&server.filesystem).await;

            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            assert_eq!(meta.size, 5);
            assert_eq!(meta.restorations.len(), 1);
            assert_eq!(meta.restorations[0].id, restoration.id);
        });
    }

    #[test]
    fn restore_inner_conflicts_on_occupied_or_empty_target() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            std::fs::write(root.join("taken"), b"mine").unwrap();

            for target in ["taken", ""] {
                let outcome = server
                    .filesystem
                    .trash
                    .restore_inner(
                        &server,
                        entry.uuid,
                        Path::new("region"),
                        Path::new(target),
                        false,
                    )
                    .await
                    .unwrap();
                assert!(matches!(outcome, InnerRestoreOutcome::Conflict));
            }

            assert_eq!(std::fs::read(root.join("taken")).unwrap(), b"mine");
            assert!(payload(&server, &entry).join("region/r.mca").is_file());
            assert_eq!(
                server.filesystem.trash.get(entry.uuid).await.unwrap().size,
                15
            );
        });
    }

    #[test]
    fn return_restoration_puts_item_back_into_its_slot() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            let restoration = restore_region(&server, &entry, "restored/region").await;

            let outcome = server
                .filesystem
                .trash
                .return_restoration(&server, entry.uuid, restoration.id)
                .await
                .unwrap();
            assert!(matches!(outcome, ReturnOutcome::Returned));
            assert!(!root.join("restored/region").exists());

            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            assert_eq!(meta.size, 15);
            assert!(meta.restorations.is_empty());

            let outcome = server
                .filesystem
                .trash
                .restore(&server, entry.uuid, Path::new("world"), false)
                .await
                .unwrap();
            assert!(matches!(outcome, RestoreOutcome::Restored(_)));
            assert_eq!(
                std::fs::read(root.join("world/region/r.mca")).unwrap(),
                b"0123456789"
            );
            assert!(root.join("world/level.dat").is_file());
        });
    }

    #[test]
    fn return_restoration_refuses_a_replaced_destination() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            let outcome = server
                .filesystem
                .trash
                .restore_inner(
                    &server,
                    entry.uuid,
                    Path::new("level.dat"),
                    Path::new("level.dat"),
                    false,
                )
                .await
                .unwrap();
            let InnerRestoreOutcome::Restored(Some(restoration)) = outcome else {
                panic!("expected restore with restoration");
            };

            // rename over the original so the replacement cannot reuse its inode
            std::fs::write(root.join("replacement"), b"other").unwrap();
            std::fs::rename(root.join("replacement"), root.join("level.dat")).unwrap();

            let outcome = server
                .filesystem
                .trash
                .return_restoration(&server, entry.uuid, restoration.id)
                .await
                .unwrap();
            assert!(matches!(outcome, ReturnOutcome::Unavailable));
            assert_eq!(std::fs::read(root.join("level.dat")).unwrap(), b"other");
            assert!(!payload(&server, &entry).join("level.dat").exists());
        });
    }

    #[test]
    fn return_restoration_refuses_an_occupied_slot() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            let restoration = restore_region(&server, &entry, "restored/region").await;
            std::fs::write(payload(&server, &entry).join("region"), b"squatter").unwrap();

            let outcome = server
                .filesystem
                .trash
                .return_restoration(&server, entry.uuid, restoration.id)
                .await
                .unwrap();
            assert!(matches!(outcome, ReturnOutcome::Unavailable));
            assert!(root.join("restored/region/r.mca").is_file());
            assert_eq!(
                std::fs::read(payload(&server, &entry).join("region")).unwrap(),
                b"squatter"
            );
        });
    }

    #[test]
    fn return_restoration_is_unavailable_once_the_entry_is_restored() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            let restoration = restore_region(&server, &entry, "restored/region").await;

            let outcome = server
                .filesystem
                .trash
                .restore(&server, entry.uuid, Path::new("world"), false)
                .await
                .unwrap();
            assert!(matches!(outcome, RestoreOutcome::Restored(_)));

            let outcome = server
                .filesystem
                .trash
                .return_restoration(&server, entry.uuid, restoration.id)
                .await
                .unwrap();
            assert!(matches!(outcome, ReturnOutcome::Unavailable));
            assert!(root.join("restored/region/r.mca").is_file());
            assert!(!root.join("world/region").exists());
        });
    }

    #[test]
    fn is_inner_ignored_matches_rules_against_the_original_path() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;
            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            let ignored = RequestIgnored::compile(&["world/region"]).unwrap();
            let trash = &server.filesystem.trash;

            assert!(
                trash
                    .is_inner_ignored(&server, &meta, Path::new("region"), FileType::Dir, &ignored)
                    .await
            );
            assert!(
                trash
                    .is_inner_ignored(
                        &server,
                        &meta,
                        Path::new("region/r.mca"),
                        FileType::File,
                        &ignored
                    )
                    .await
            );
            assert!(
                !trash
                    .is_inner_ignored(
                        &server,
                        &meta,
                        Path::new("level.dat"),
                        FileType::File,
                        &ignored
                    )
                    .await
            );
        });
    }

    #[test]
    fn virtual_listing_hides_ignored_children() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;
            let ignored = RequestIgnored::compile(&["world/region"]).unwrap();

            let (path, fs) = server
                .filesystem
                .resolve_readable_fs_ignoring(
                    &server,
                    &entry_directory(entry.uuid).join("world"),
                    &ignored,
                )
                .await;
            let listing = fs
                .async_read_dir_checked(
                    &path,
                    None,
                    1,
                    IsIgnoredFn::default(),
                    crate::models::DirectorySortingMode::default(),
                )
                .await
                .unwrap();
            let CheckedDirectoryListing::Listing(listing) = listing else {
                panic!("expected listing");
            };
            let names: Vec<_> = listing
                .entries
                .iter()
                .map(|entry| entry.name.to_string())
                .collect();
            assert_eq!(names, ["level.dat"]);
            assert_eq!(listing.total_entries, 1);
        });
    }

    #[test]
    fn resolve_inner_reads_a_file_inside_a_directory_entry() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;

            let (path, fs) = server
                .filesystem
                .trash
                .resolve_inner(
                    &server,
                    entry.uuid,
                    Path::new("level.dat"),
                    &RequestIgnored::default(),
                )
                .await
                .unwrap();
            assert_eq!(read_through(&fs, &path).await.unwrap(), b"level");
        });
    }

    #[test]
    fn resolve_inner_reads_a_file_entry_with_an_empty_inner_path() {
        Server::with_mock(|server| async move {
            std::fs::write(root(&server).join("a.txt"), b"alpha").unwrap();
            let entry = server
                .filesystem
                .trash
                .trash(&server, Path::new("a.txt"), TrashSource::Api)
                .await
                .unwrap();

            let (path, fs) = server
                .filesystem
                .trash
                .resolve_inner(
                    &server,
                    entry.uuid,
                    Path::new(""),
                    &RequestIgnored::default(),
                )
                .await
                .unwrap();
            assert_eq!(read_through(&fs, &path).await.unwrap(), b"alpha");
        });
    }

    #[test]
    fn resolve_inner_filesystem_denies_paths_outside_the_payload() {
        Server::with_mock(|server| async move {
            std::fs::write(root(&server).join("secret.txt"), b"secret").unwrap();
            let entry = trash_world(&server).await;

            let (_, fs) = server
                .filesystem
                .trash
                .resolve_inner(
                    &server,
                    entry.uuid,
                    Path::new(""),
                    &RequestIgnored::default(),
                )
                .await
                .unwrap();

            let meta = Path::new(".trash")
                .join(entry.uuid.to_string())
                .join("meta.json");
            assert!(fs.async_metadata(&meta).await.is_err());
            assert!(read_through(&fs, &meta).await.is_none());
            assert!(read_through(&fs, Path::new("secret.txt")).await.is_none());
        });
    }

    #[cfg(unix)]
    #[test]
    fn resolve_inner_does_not_follow_symlinks_out_of_the_payload() {
        Server::with_mock(|server| async move {
            std::fs::write(root(&server).join("secret.txt"), b"secret").unwrap();
            let entry = trash_world(&server).await;
            let payload = payload(&server, &entry);
            std::os::unix::fs::symlink("../../../secret.txt", payload.join("escape")).unwrap();
            std::os::unix::fs::symlink("../meta.json", payload.join("meta")).unwrap();
            assert!(payload.join("escape").is_file());
            assert!(payload.join("meta").is_file());

            let trash = &server.filesystem.trash;
            for link in ["escape", "meta"] {
                let (path, fs) = trash
                    .resolve_inner(
                        &server,
                        entry.uuid,
                        Path::new(link),
                        &RequestIgnored::default(),
                    )
                    .await
                    .unwrap();
                assert!(read_through(&fs, &path).await.is_none(), "{link}");
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn resolve_inner_does_not_follow_symlinks_to_ignored_files() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;
            let payload = payload(&server, &entry);
            std::fs::write(payload.join("hidden.txt"), b"hidden").unwrap();
            std::os::unix::fs::symlink("hidden.txt", payload.join("link")).unwrap();

            let trash = &server.filesystem.trash;
            let (path, fs) = trash
                .resolve_inner(
                    &server,
                    entry.uuid,
                    Path::new("link"),
                    &RequestIgnored::default(),
                )
                .await
                .unwrap();
            assert_eq!(read_through(&fs, &path).await.unwrap(), b"hidden");

            let ignored = RequestIgnored::compile(&["world/hidden.txt"]).unwrap();
            let (path, fs) = trash
                .resolve_inner(&server, entry.uuid, Path::new("link"), &ignored)
                .await
                .unwrap();
            assert!(read_through(&fs, &path).await.is_none());
        });
    }

    #[test]
    fn resolve_inner_rejects_ignored_paths_and_ancestors() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;
            let trash = &server.filesystem.trash;
            let ignored = RequestIgnored::compile(&["world/region"]).unwrap();

            assert!(
                trash
                    .resolve_inner(&server, entry.uuid, Path::new("region"), &ignored)
                    .await
                    .is_none()
            );
            assert!(
                trash
                    .resolve_inner(&server, entry.uuid, Path::new("region/r.mca"), &ignored)
                    .await
                    .is_none()
            );
            assert!(
                trash
                    .resolve_inner(&server, entry.uuid, Path::new("level.dat"), &ignored)
                    .await
                    .is_some()
            );
        });
    }

    #[test]
    fn emptied_entry_survives_while_a_restoration_can_be_undone() {
        Server::with_mock(|server| async move {
            let (entry, region) = empty_world(&server).await;

            assert!(server.filesystem.trash.get(entry.uuid).await.is_some());
            assert_eq!(server.filesystem.trash.run_maintenance(&server).await, 0);
            assert!(server.filesystem.trash.get(entry.uuid).await.is_some());

            let outcome = server
                .filesystem
                .trash
                .return_restoration(&server, entry.uuid, region.id)
                .await
                .unwrap();
            assert!(matches!(outcome, ReturnOutcome::Returned));
            assert!(payload(&server, &entry).join("region/r.mca").is_file());
        });
    }

    #[test]
    fn emptied_entry_is_purged_once_restorations_expire() {
        Server::with_mock(|server| async move {
            let (entry, _) = empty_world(&server).await;
            age_restorations(&server, entry.uuid).await;

            assert_eq!(server.filesystem.trash.run_maintenance(&server).await, 1);
            assert!(server.filesystem.trash.get(entry.uuid).await.is_none());
            assert!(
                !root(&server)
                    .join(".trash")
                    .join(entry.uuid.to_string())
                    .exists()
            );
            assert!(root(&server).join("region/r.mca").is_file());
            assert!(root(&server).join("level.dat").is_file());
        });
    }

    #[test]
    fn non_empty_entry_is_never_spent() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;
            restore_region(&server, &entry, "region").await;
            age_restorations(&server, entry.uuid).await;

            assert_eq!(server.filesystem.trash.run_maintenance(&server).await, 0);
            assert!(server.filesystem.trash.get(entry.uuid).await.is_some());
            assert!(payload(&server, &entry).join("level.dat").is_file());
        });
    }

    #[test]
    fn file_entry_is_never_spent() {
        Server::with_mock(|server| async move {
            std::fs::write(root(&server).join("a.txt"), b"").unwrap();
            let entry = server
                .filesystem
                .trash
                .trash(&server, Path::new("a.txt"), TrashSource::Api)
                .await
                .unwrap();

            assert_eq!(server.filesystem.trash.run_maintenance(&server).await, 0);
            assert!(server.filesystem.trash.get(entry.uuid).await.is_some());
        });
    }

    async fn trash_plugins(server: &Server) -> TrashEntry {
        let root = root(server);
        std::fs::create_dir_all(root.join("plugins/Vault")).unwrap();
        std::fs::write(root.join("plugins/Vault/config.yml"), b"secret").unwrap();
        std::fs::write(root.join("plugins/Vault/other.yml"), b"public").unwrap();

        server
            .filesystem
            .trash
            .trash(server, Path::new("plugins"), TrashSource::Api)
            .await
            .unwrap()
    }

    #[test]
    fn restore_carries_ignored_flags_hidden_payload_contents() {
        Server::with_mock(|server| async move {
            let entry = trash_plugins(&server).await;
            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            let ignored = RequestIgnored::compile(&["plugins/Vault/config.yml"]).unwrap();
            let trash = &server.filesystem.trash;

            assert!(
                trash
                    .restore_carries_ignored(
                        &server,
                        entry.uuid,
                        &meta,
                        Path::new(""),
                        FileType::Dir,
                        Path::new("elsewhere"),
                        false,
                        &ignored
                    )
                    .await
            );
            assert!(
                trash
                    .restore_carries_ignored(
                        &server,
                        entry.uuid,
                        &meta,
                        Path::new("Vault"),
                        FileType::Dir,
                        Path::new("vault"),
                        false,
                        &ignored
                    )
                    .await
            );

            let unrelated = RequestIgnored::compile(&["world/level.dat"]).unwrap();
            assert!(
                !trash
                    .restore_carries_ignored(
                        &server,
                        entry.uuid,
                        &meta,
                        Path::new(""),
                        FileType::Dir,
                        Path::new("elsewhere"),
                        false,
                        &unrelated
                    )
                    .await
            );
        });
    }

    #[test]
    fn restore_carries_ignored_flags_overwriting_a_hiding_directory() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            std::fs::create_dir_all(root.join("plugins/Vault")).unwrap();
            std::fs::write(root.join("plugins/Vault/config.yml"), b"secret").unwrap();
            let ignored = RequestIgnored::compile(&["plugins/Vault/config.yml"]).unwrap();
            let trash = &server.filesystem.trash;

            for (overwrite, expected) in [(false, false), (true, true)] {
                assert_eq!(
                    trash
                        .restore_carries_ignored(
                            &server,
                            entry.uuid,
                            &meta,
                            Path::new(""),
                            FileType::Dir,
                            Path::new("plugins"),
                            overwrite,
                            &ignored
                        )
                        .await,
                    expected,
                    "overwrite {overwrite}"
                );
            }
        });
    }

    #[test]
    fn payload_holds_ignored_only_for_hidden_contents() {
        Server::with_mock(|server| async move {
            let plugins = trash_plugins(&server).await;
            let world = trash_world(&server).await;
            let ignored = RequestIgnored::compile(&["plugins/Vault/config.yml"]).unwrap();
            let trash = &server.filesystem.trash;

            let meta = trash.get(plugins.uuid).await.unwrap();
            assert!(
                trash
                    .payload_holds_ignored(&server, plugins.uuid, &meta, &ignored)
                    .await
            );

            let meta = trash.get(world.uuid).await.unwrap();
            assert!(
                !trash
                    .payload_holds_ignored(&server, world.uuid, &meta, &ignored)
                    .await
            );
        });
    }

    async fn trash_path(server: &Server, path: &str) -> TrashEntry {
        server
            .filesystem
            .trash
            .trash(server, Path::new(path), TrashSource::Api)
            .await
            .unwrap()
    }

    async fn reload(server: &Server) {
        server.filesystem.trash.clear().await;
        server.filesystem.trash.load(&server.filesystem).await;
    }

    async fn restore_to(server: &Server, uuid: uuid::Uuid, target: &str) {
        let outcome = server
            .filesystem
            .trash
            .restore(server, uuid, Path::new(target), false)
            .await
            .unwrap();
        assert!(matches!(outcome, RestoreOutcome::Restored(_)), "{target}");
    }

    async fn read_virtual(server: &Server, path: &Path) -> Option<Vec<u8>> {
        let (path, fs) = server
            .filesystem
            .trash
            .resolve_virtual(server, path, &RequestIgnored::default())
            .await?;

        read_through(&fs, &path).await
    }

    #[test]
    fn trashed_file_cannot_forge_entry_metadata() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let forged = br#"{"path":"notes.txt","name":"../../secret.cfg","directory":false,"size":1,"deleted":"2099-01-01T00:00:00Z","source":"api"}"#;
            std::fs::write(root.join("secret.cfg"), b"secret").unwrap();
            std::fs::write(root.join("meta.json"), forged).unwrap();

            let entry = trash_path(&server, "meta.json").await;
            reload(&server).await;

            let entries = server.filesystem.trash.entries().await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, entry.uuid);
            assert_eq!(entries[0].1.name, "meta.json");
            assert_eq!(entries[0].1.path, "meta.json");

            restore_to(&server, entry.uuid, "loot.txt").await;
            assert_eq!(std::fs::read(root.join("loot.txt")).unwrap(), forged);
            assert_eq!(std::fs::read(root.join("secret.cfg")).unwrap(), b"secret");
        });
    }

    #[test]
    fn files_with_reserved_names_round_trip() {
        Server::with_mock(|server| async move {
            let root = root(&server);

            for name in ["meta.json", "meta.json.tmp", "payload"] {
                std::fs::write(root.join(name), name).unwrap();
                let entry = trash_path(&server, name).await;
                assert!(!root.join(name).exists(), "{name}");
                reload(&server).await;

                let directory = PathBuf::from(entry.uuid.to_string());
                let (path, fs) = server
                    .filesystem
                    .trash
                    .resolve_virtual(&server, &directory, &RequestIgnored::default())
                    .await
                    .unwrap();
                let listing = fs
                    .async_read_dir_checked(
                        &path,
                        None,
                        1,
                        IsIgnoredFn::default(),
                        crate::models::DirectorySortingMode::default(),
                    )
                    .await
                    .unwrap();
                let CheckedDirectoryListing::Listing(listing) = listing else {
                    panic!("expected listing for {name}");
                };
                let names: Vec<_> = listing
                    .entries
                    .iter()
                    .map(|entry| entry.name.to_string())
                    .collect();
                assert_eq!(names, [name]);
                assert_eq!(
                    read_virtual(&server, &directory.join(name)).await.unwrap(),
                    name.as_bytes()
                );

                restore_to(&server, entry.uuid, name).await;
                assert_eq!(
                    std::fs::read(root.join(name)).unwrap(),
                    name.as_bytes(),
                    "{name}"
                );
                assert!(!root.join(".trash").join(directory).exists(), "{name}");
            }
        });
    }

    #[test]
    fn directories_with_reserved_names_survive_a_partial_restore() {
        Server::with_mock(|server| async move {
            let root = root(&server);

            for name in ["meta.json", "meta.json.tmp"] {
                std::fs::create_dir(root.join(name)).unwrap();
                std::fs::write(root.join(name).join("one.txt"), b"one").unwrap();
                std::fs::write(root.join(name).join("two.txt"), b"two").unwrap();
                let entry = trash_path(&server, name).await;

                let target = format!("restored-{name}.txt");
                let outcome = server
                    .filesystem
                    .trash
                    .restore_inner(
                        &server,
                        entry.uuid,
                        Path::new("one.txt"),
                        Path::new(&target),
                        false,
                    )
                    .await
                    .unwrap();
                assert!(
                    matches!(outcome, InnerRestoreOutcome::Restored(Some(_))),
                    "{name}"
                );
                assert_eq!(std::fs::read(root.join(target)).unwrap(), b"one", "{name}");
                reload(&server).await;

                let meta = server.filesystem.trash.get(entry.uuid).await.expect(name);
                assert_eq!(meta.name, name);
                assert_eq!(meta.restorations.len(), 1, "{name}");
                assert_eq!(meta.restorations[0].inner, "one.txt", "{name}");

                let two = PathBuf::from(entry.uuid.to_string())
                    .join(name)
                    .join("two.txt");
                assert_eq!(read_virtual(&server, &two).await.unwrap(), b"two", "{name}");
            }
        });
    }

    #[test]
    fn load_rejects_metadata_with_unclean_paths() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("secret.cfg"), b"secret").unwrap();

            let write_entry = |name: &str, path: &str, inner: &str, directory: bool| {
                let uuid = uuid::Uuid::new_v4();
                let entry_dir = root.join(".trash").join(uuid.to_string());
                std::fs::create_dir_all(entry_dir.join("a")).unwrap();
                std::fs::write(entry_dir.join("a/b"), b"x").unwrap();
                std::fs::write(
                    entry_dir.join("meta.json"),
                    serde_json::to_vec(&TrashMeta {
                        path: path.into(),
                        name: name.into(),
                        directory,
                        size: 1,
                        deleted: jiff::Timestamp::now(),
                        source: TrashSource::Api,
                        restorations: vec![TrashRestoration {
                            id: uuid::Uuid::new_v4(),
                            inner: inner.into(),
                            destination: "c".into(),
                            directory: false,
                            restored_at: jiff::Timestamp::now(),
                            dev: 0,
                            ino: 0,
                        }],
                    })
                    .unwrap(),
                )
                .unwrap();

                uuid
            };

            for (name, path, inner, directory) in [
                ("../../secret.cfg", "a", "c", false),
                ("..", "a", "c", true),
                ("", "a", "c", true),
                ("a/b", "a", "c", false),
                ("/etc", "a", "c", true),
                ("a", "../x", "c", true),
                ("a", "a/../b", "c", true),
                ("a", "/abs", "c", true),
                ("a", "", "c", true),
                ("a", "a", "../x", true),
                ("a", "a", "a/../b", true),
                ("a", "a", "/abs", true),
            ] {
                write_entry(name, path, inner, directory);
                reload(&server).await;

                assert!(
                    server.filesystem.trash.is_empty().await,
                    "name {name:?}, path {path:?}, inner {inner:?}"
                );
                assert_eq!(std::fs::read(root.join("secret.cfg")).unwrap(), b"secret");
            }

            let clean = write_entry("a", "a", "c", true);
            reload(&server).await;
            let entries = server.filesystem.trash.entries().await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, clean);
        });
    }

    #[test]
    fn load_accepts_metadata_in_the_released_format() {
        Server::with_mock(|server| async move {
            let root = root(&server);

            for name in ["a.txt", "meta.json.tmp"] {
                let uuid = uuid::Uuid::new_v4();
                let entry_dir = root.join(".trash").join(uuid.to_string());
                std::fs::create_dir_all(&entry_dir).unwrap();
                std::fs::write(entry_dir.join(name), name).unwrap();
                std::fs::write(
                    entry_dir.join("meta.json"),
                    format!(
                        r#"{{"path":"config/{name}","name":"{name}","directory":false,"size":{},"deleted":"2026-12-01T00:00:00Z","source":"api"}}"#,
                        name.len()
                    ),
                )
                .unwrap();
                reload(&server).await;

                let meta = server.filesystem.trash.get(uuid).await.expect(name);
                assert_eq!(meta.name, name);
                assert_eq!(meta.path, format!("config/{name}"));

                restore_to(&server, uuid, &meta.path).await;
                assert_eq!(
                    std::fs::read(root.join("config").join(name)).unwrap(),
                    name.as_bytes(),
                    "{name}"
                );
            }
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn purge_deletes_the_payload_before_its_metadata() {
        use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};

        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;
            let entry_dir = root(&server).join(".trash").join(entry.uuid.to_string());

            let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
            inotify::add_watch(&fd, &entry_dir, WatchFlags::DELETE).unwrap();

            let trash = &server.filesystem.trash;
            assert!(trash.purge(&server, entry.uuid).await.unwrap());

            let mut buffer = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
            let mut reader = inotify::Reader::new(&fd, &mut buffer);
            let mut deleted = Vec::new();
            while let Ok(event) = reader.next() {
                if !event.events().contains(ReadFlags::IGNORED) {
                    deleted.push(event.file_name().unwrap().to_str().unwrap().to_string());
                }
            }
            assert_eq!(deleted, ["world", "meta.json"]);
        });
    }

    #[test]
    fn abandoned_purge_still_deletes_the_entry_and_its_usage() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;
            let entry_dir = root(&server).join(".trash").join(entry.uuid.to_string());
            assert!(server.resource_usage().trash_bytes > 0);

            let stall = server.filesystem.disk_usage.write().await;
            {
                let purge = server.filesystem.trash.purge_many(&server, [entry.uuid]);
                tokio::pin!(purge);
                assert!(futures::poll!(&mut purge).is_pending());
                tokio::task::yield_now().await;
            }
            drop(stall);

            let mut usage = server.subscribe_resource_usage();
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                usage.wait_for(|usage| usage.trash_bytes == 0),
            )
            .await
            .expect("abandoned purge never lowered the usage")
            .unwrap();
            assert!(!entry_dir.exists());
            assert!(server.filesystem.trash.get(entry.uuid).await.is_none());
        });
    }

    #[test]
    fn restore_waits_for_an_abandoned_purge() {
        Server::with_mock(|server| async move {
            let entry = trash_world(&server).await;

            {
                let purge = server.filesystem.trash.purge_many(&server, [entry.uuid]);
                tokio::pin!(purge);
                assert!(futures::poll!(&mut purge).is_pending());
            }

            let outcome = server
                .filesystem
                .trash
                .restore(&server, entry.uuid, Path::new("restored"), false)
                .await
                .unwrap();
            assert!(matches!(outcome, RestoreOutcome::Missing));
            assert!(!root(&server).join("restored").exists());
        });
    }

    async fn drop_after_move(server: &Server, operation: impl Future, moved: impl Fn() -> bool) {
        let stall = server.filesystem.trash.entries.read().await;
        {
            tokio::pin!(operation);
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while !moved() {
                    assert!(futures::poll!(&mut operation).is_pending());
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("operation never moved the files");
        }
        drop(stall);
    }

    async fn abandon_after_move(
        server: &Server,
        uuid: uuid::Uuid,
        operation: impl Future,
        moved: &Path,
    ) {
        drop_after_move(server, operation, || moved.exists()).await;
        drop(server.filesystem.trash.lock_entry(uuid).await);
    }

    async fn assert_published_usage_is_current(server: &Server) {
        assert_eq!(
            server.resource_usage().trash_bytes,
            physical_usage(&*server.filesystem.disk_usage.read().await)
        );
    }

    #[test]
    fn abandoned_restore_still_completes() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            assert!(server.resource_usage().trash_bytes > 0);

            abandon_after_move(
                &server,
                entry.uuid,
                server
                    .filesystem
                    .trash
                    .restore(&server, entry.uuid, Path::new("restored"), false),
                &root.join("restored"),
            )
            .await;

            assert!(root.join("restored/region/r.mca").is_file());
            assert!(!root.join(".trash").join(entry.uuid.to_string()).exists());
            assert!(server.filesystem.trash.is_empty().await);
            assert_eq!(server.resource_usage().trash_bytes, 0);
        });
    }

    #[test]
    fn abandoned_inner_restore_still_completes() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            let before = server.resource_usage().trash_bytes;

            abandon_after_move(
                &server,
                entry.uuid,
                server.filesystem.trash.restore_inner(
                    &server,
                    entry.uuid,
                    Path::new("region"),
                    Path::new("restored"),
                    false,
                ),
                &root.join("restored"),
            )
            .await;

            assert!(root.join("restored/r.mca").is_file());
            assert!(!payload(&server, &entry).join("region").exists());
            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            assert_eq!(meta.size, 5);
            assert_eq!(meta.restorations.len(), 1);
            assert_ne!(server.resource_usage().trash_bytes, before);
            assert_published_usage_is_current(&server).await;
        });
    }

    #[test]
    fn abandoned_return_still_completes() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            let entry = trash_world(&server).await;
            let restoration = restore_region(&server, &entry, "restored").await;
            let before = server.resource_usage().trash_bytes;

            abandon_after_move(
                &server,
                entry.uuid,
                server
                    .filesystem
                    .trash
                    .return_restoration(&server, entry.uuid, restoration.id),
                &payload(&server, &entry).join("region"),
            )
            .await;

            assert!(!root.join("restored").exists());
            assert!(payload(&server, &entry).join("region/r.mca").is_file());
            let meta = server.filesystem.trash.get(entry.uuid).await.unwrap();
            assert_eq!(meta.size, 15);
            assert!(meta.restorations.is_empty());
            assert_ne!(server.resource_usage().trash_bytes, before);
            assert_published_usage_is_current(&server).await;
        });
    }

    #[test]
    fn abandoned_trash_still_completes() {
        Server::with_mock(|server| async move {
            let root = root(&server);
            std::fs::write(root.join("a.txt"), b"0123456789").unwrap();
            server
                .filesystem
                .async_allocate_in_path(Path::new(""), 10, true)
                .await;
            assert_eq!(server.resource_usage().trash_bytes, 0);

            drop_after_move(
                &server,
                server
                    .filesystem
                    .trash
                    .trash(&server, Path::new("a.txt"), TrashSource::Api),
                || !root.join("a.txt").exists(),
            )
            .await;

            let mut usage = server.subscribe_resource_usage();
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                usage.wait_for(|usage| usage.trash_bytes > 0),
            )
            .await
            .expect("abandoned trash never published its usage")
            .unwrap();

            assert!(!root.join("a.txt").exists());
            let entries = server.filesystem.trash.entries().await;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].1.path, "a.txt");
            assert_eq!(
                std::fs::read(
                    root.join(".trash")
                        .join(entries[0].0.to_string())
                        .join("a.txt")
                )
                .unwrap(),
                b"0123456789"
            );
            assert_published_usage_is_current(&server).await;
        });
    }

    async fn leftover_world(server: &Server) -> TrashEntry {
        let entry = trash_world(server).await;
        std::fs::remove_file(payload(server, &entry).with_file_name("meta.json")).unwrap();
        reload(server).await;

        entry
    }

    #[test]
    fn load_lists_a_leftover_payload_with_unknown_origin() {
        Server::with_mock(|server| async move {
            let trash = &server.filesystem.trash;
            let started = jiff::Timestamp::now();
            let leftover = leftover_world(&server).await;

            let listed = trash
                .visible_entries(&server, &RequestIgnored::default())
                .await;
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].uuid, leftover.uuid);
            assert!(listed[0].unknown_origin);
            assert_eq!(listed[0].path, "world");
            assert_eq!(listed[0].name, "world");
            assert!(listed[0].directory);
            assert!(listed[0].deleted >= started);
            assert_eq!(
                std::fs::read(payload(&server, &leftover).join("region/r.mca")).unwrap(),
                b"0123456789"
            );

            reload(&server).await;
            let relisted = trash
                .visible_entries(&server, &RequestIgnored::default())
                .await;
            assert_eq!(relisted.len(), 1);
            assert!(relisted[0].unknown_origin);
            assert_eq!(relisted[0].deleted, listed[0].deleted);

            restore_to(&server, leftover.uuid, "restored").await;
            assert!(root(&server).join("restored/region/r.mca").is_file());
        });
    }

    #[test]
    fn load_removes_an_empty_leftover() {
        Server::with_mock(|server| async move {
            let empty = root(&server)
                .join(".trash")
                .join(uuid::Uuid::new_v4().to_string());
            std::fs::create_dir_all(&empty).unwrap();

            reload(&server).await;

            assert!(!empty.exists());
            assert!(server.filesystem.trash.is_empty().await);
        });
    }

    #[test]
    fn load_leaves_an_ambiguous_leftover_untouched() {
        Server::with_mock(|server| async move {
            let ambiguous = root(&server)
                .join(".trash")
                .join(uuid::Uuid::new_v4().to_string());
            std::fs::create_dir_all(&ambiguous).unwrap();
            std::fs::write(ambiguous.join("a.txt"), b"a").unwrap();
            std::fs::write(ambiguous.join("b.txt"), b"b").unwrap();

            reload(&server).await;

            assert_eq!(std::fs::read(ambiguous.join("a.txt")).unwrap(), b"a");
            assert_eq!(std::fs::read(ambiguous.join("b.txt")).unwrap(), b"b");
            assert_eq!(std::fs::read_dir(&ambiguous).unwrap().count(), 2);
            assert!(server.filesystem.trash.is_empty().await);
        });
    }

    #[test]
    fn unknown_origin_is_hidden_from_restricted_requests() {
        Server::with_mock(|server| async move {
            let trash = &server.filesystem.trash;
            leftover_world(&server).await;

            let unrelated = RequestIgnored::compile(&["unrelated"]).unwrap();
            assert!(trash.visible_entries(&server, &unrelated).await.is_empty());
            assert_eq!(
                trash
                    .visible_entries(&server, &RequestIgnored::default())
                    .await
                    .len(),
                1
            );
        });
    }

    #[test]
    fn inner_restore_of_unknown_origin_keeps_live_file_history() {
        tokio_test::block_on(async {
            let temp = tempfile::tempdir().unwrap();
            let state = crate::routes::AppState::mock();
            {
                let config = state.config.mutate_in_place_for_testing();
                config.system.data_directory =
                    crate::config::SystemPath::new(temp.path().join("data").to_string_lossy());
                config.system.diffs_directory =
                    crate::config::SystemPath::new(temp.path().join("diffs").to_string_lossy());
                config.system.disk_check_use_inotify = false;
                #[cfg(unix)]
                {
                    config.system.user.uid = rustix::process::geteuid().as_raw();
                    config.system.user.gid = rustix::process::getegid().as_raw();
                }
            }
            std::fs::create_dir(temp.path().join("diffs")).unwrap();
            let server = Server::mock(uuid::Uuid::new_v4(), state);
            server.filesystem.disk_checker.abort();
            let root = root(&server);
            std::fs::create_dir_all(&root).unwrap();
            server.filesystem.attach().await;

            let leftover = leftover_world(&server).await;
            std::fs::create_dir(root.join("world")).unwrap();
            std::fs::write(root.join("world/level.dat"), b"live").unwrap();
            server
                .diff
                .record_edit(
                    "world/level.dat",
                    Some(b"old".to_vec()),
                    b"live".to_vec(),
                    None,
                )
                .await
                .unwrap();
            let before = server.diff.list("world/level.dat").await.unwrap().len();
            assert!(before > 0);

            let outcome = server
                .filesystem
                .trash
                .restore_inner(
                    &server,
                    leftover.uuid,
                    Path::new("level.dat"),
                    Path::new("elsewhere/level.dat"),
                    false,
                )
                .await
                .unwrap();
            assert!(matches!(outcome, InnerRestoreOutcome::Restored(_)));

            assert_eq!(
                server.diff.list("world/level.dat").await.unwrap().len(),
                before
            );
            assert!(
                server
                    .diff
                    .list("elsewhere/level.dat")
                    .await
                    .unwrap()
                    .is_empty()
            );
        });
    }

    // Filesystem
    #[test]
    fn trash_directory_is_denied_and_hidden() {
        Server::with_mock(|server| async move {
            assert!(
                server
                    .filesystem
                    .is_ignored(Path::new(".trash"), FileType::Dir)
            );
            assert!(
                server
                    .filesystem
                    .is_ignored(Path::new(".trash/abc/file.txt"), FileType::File)
            );

            server.filesystem.update_ignored(&["!.trash"]).await;
            assert!(
                server
                    .filesystem
                    .is_ignored(Path::new(".trash"), FileType::Dir)
            );
        });
    }

    // inner_path
    #[test]
    fn inner_path_normalizes_and_rejects_parent_components() {
        assert_eq!(inner_path(""), Some(PathBuf::new()));
        assert_eq!(inner_path("/"), Some(PathBuf::new()));
        assert_eq!(inner_path("/a/./b/"), Some(PathBuf::from("a/b")));
        assert_eq!(inner_path("a/../b"), None);
        assert_eq!(inner_path("../a"), None);
        assert_eq!(inner_path("/.."), None);
    }
}
