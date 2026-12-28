use super::{CollabConflict, CollabError, CollabParticipant, CollabSaved, CollabSyncMeta};
use crate::server::{
    activity::{Activity, ActivityEvent},
    filesystem::{
        cap::FileType,
        virtualfs::{IsIgnoredFn, VirtualWritableFilesystem},
    },
    permissions::{Permission, Permissions},
    websocket::{
        ServerWebsocketHandler, TargetedWebsocketMessage, WebsocketEvent, WebsocketMessage,
    },
};
use compact_str::ToCompactString;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use yrs::{
    Doc, GetString, ReadTxn, StateVector, Text, TextRef, Transact, Update,
    encoding::{
        read::{Cursor, Read},
        write::Write,
    },
    updates::{decoder::Decode, encoder::Encode},
};

const RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
const DIVERGED_REBUILD_TICKS: u32 = 5;

#[derive(PartialEq, Eq, Debug)]
enum Diverged {
    Repairable,
    Rebuilt,
}

const MAX_AWARENESS_INT: u64 = (1 << 53) - 1;

struct AwarenessEntry {
    client: u64,
    clock: u64,
    removed: bool,
}

fn decode_awareness(update: &[u8]) -> Option<Vec<AwarenessEntry>> {
    let mut cursor = Cursor::new(update);
    let count: u64 = cursor.read_var().ok()?;

    let mut entries = Vec::with_capacity((count as usize).min(64));
    for _ in 0..count {
        let client: u64 = cursor.read_var().ok()?;
        let clock: u64 = cursor.read_var().ok()?;
        let state = cursor.read_buf().ok()?;

        entries.push(AwarenessEntry {
            client,
            clock,
            removed: state == b"null",
        });
    }

    Some(entries)
}

const MAX_CLIENT_ID: u64 = (1 << 53) - 1;

fn is_plain_text_update(update: &[u8]) -> bool {
    use yrs::block::{
        BLOCK_GC_REF_NUMBER, BLOCK_ITEM_DELETED_REF_NUMBER, BLOCK_ITEM_STRING_REF_NUMBER,
        BLOCK_SKIP_REF_NUMBER, HAS_ORIGIN, HAS_PARENT_SUB, HAS_RIGHT_ORIGIN,
    };

    fn read_client(cursor: &mut Cursor) -> Option<u64> {
        let client: u64 = cursor.read_var().ok()?;

        (client <= MAX_CLIENT_ID).then_some(client)
    }

    fn read_id(cursor: &mut Cursor) -> Option<()> {
        read_client(cursor)?;
        cursor.read_var::<u32>().ok()?;

        Some(())
    }

    fn blocks(cursor: &mut Cursor) -> Option<()> {
        let clients: u32 = cursor.read_var().ok()?;
        let mut seen_clients = HashSet::new();
        for _ in 0..clients {
            let blocks: u32 = cursor.read_var().ok()?;
            let client = read_client(cursor)?;
            if !seen_clients.insert(client) {
                return None;
            }
            let mut clock = u64::from(cursor.read_var::<u32>().ok()?);

            if clock > i32::MAX as u64 {
                return None;
            }

            for _ in 0..blocks {
                let info = cursor.read_u8().ok()?;

                let len = if info == BLOCK_GC_REF_NUMBER || info == BLOCK_SKIP_REF_NUMBER {
                    u64::from(cursor.read_var::<u32>().ok()?)
                } else {
                    if info & HAS_ORIGIN != 0 {
                        read_id(cursor)?;
                    }
                    if info & HAS_RIGHT_ORIGIN != 0 {
                        read_id(cursor)?;
                    }
                    if info & (HAS_ORIGIN | HAS_RIGHT_ORIGIN) == 0
                        && (cursor.read_var::<u32>().ok()? != 1
                            || cursor.read_string().ok()? != "content"
                            || info & HAS_PARENT_SUB != 0)
                    {
                        return None;
                    }

                    match info & 0b1111 {
                        BLOCK_ITEM_DELETED_REF_NUMBER => u64::from(cursor.read_var::<u32>().ok()?),
                        BLOCK_ITEM_STRING_REF_NUMBER => {
                            cursor.read_string().ok()?.encode_utf16().count() as u64
                        }
                        _ => return None,
                    }
                };

                clock = clock.checked_add(len)?;
                if clock > i32::MAX as u64 {
                    return None;
                }
            }
        }

        Some(())
    }

    fn delete_set(cursor: &mut Cursor) -> Option<()> {
        let clients: u32 = cursor.read_var().ok()?;
        for _ in 0..clients {
            read_client(cursor)?;
            let ranges: u32 = cursor.read_var().ok()?;
            for _ in 0..ranges {
                let clock = u64::from(cursor.read_var::<u32>().ok()?);
                let len = u64::from(cursor.read_var::<u32>().ok()?);
                if clock + len > i32::MAX as u64 {
                    return None;
                }
            }
        }

        Some(())
    }

    let mut cursor = Cursor::new(update);

    blocks(&mut cursor).is_some() && delete_set(&mut cursor).is_some() && !cursor.has_content()
}

fn encode_awareness_removal(clients: &HashMap<u64, u64>) -> Vec<u8> {
    let mut update = Vec::new();
    update.write_var(clients.len() as u64);

    for (&client, &clock) in clients {
        update.write_var(client);
        update.write_var(clock);
        Write::write_buf(&mut update, b"null");
    }

    update
}

const MAX_EDITOR_ID_LEN: usize = 64;

fn editor_id(editor: Option<&str>) -> Result<compact_str::CompactString, CollabError> {
    match editor {
        None => Ok(compact_str::CompactString::const_new("")),
        Some(editor) if editor.len() <= MAX_EDITOR_ID_LEN => Ok(editor.to_compact_string()),
        Some(_) => Err(CollabError::User("editor id is too long")),
    }
}

#[derive(Default)]
struct ConnectionState {
    subscriptions: HashMap<compact_str::CompactString, HashSet<compact_str::CompactString>>,
    keys: HashMap<compact_str::CompactString, compact_str::CompactString>,
    pending_resync: bool,
}

impl ConnectionState {
    fn subscribe(
        &mut self,
        raw_path: &str,
        key: &compact_str::CompactString,
        editor: compact_str::CompactString,
    ) {
        self.subscriptions
            .entry(key.clone())
            .or_default()
            .insert(editor);
        self.keys.insert(raw_path.to_compact_string(), key.clone());
        self.pending_resync = false;
    }

    fn unsubscribe(
        &mut self,
        raw_path: &str,
        resolved: Option<compact_str::CompactString>,
        editor: &str,
    ) -> Option<Unsubscribed> {
        let key = self.keys.get(raw_path).cloned().or(resolved)?;
        let editors = self.subscriptions.get_mut(&key)?;

        editors.remove(editor);
        if !editors.is_empty() {
            return Some(Unsubscribed { key, last: false });
        }

        self.subscriptions.remove(&key);
        self.keys.retain(|_, resolved| resolved != &key);

        Some(Unsubscribed { key, last: true })
    }
}

#[derive(PartialEq, Eq, Debug)]
struct Unsubscribed {
    key: compact_str::CompactString,
    last: bool,
}

fn track_awareness_clients(
    clients: &mut HashMap<u64, u64>,
    entries: &[AwarenessEntry],
    max_cursors: usize,
) {
    for entry in entries {
        if entry.client > MAX_AWARENESS_INT || entry.clock > MAX_AWARENESS_INT {
            continue;
        }

        if entry.removed {
            clients.remove(&entry.client);
        } else if clients.len() < max_cursors || clients.contains_key(&entry.client) {
            let clock = clients.entry(entry.client).or_default();
            *clock = (*clock).max(entry.clock);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ConflictState {
    hash: Option<blake3::Hash>,
    deleted: bool,
}

impl From<ConflictState> for CollabConflict {
    fn from(state: ConflictState) -> Self {
        Self {
            hash: state.hash.map(|hash| hash.to_hex().to_string()),
            deleted: state.deleted,
        }
    }
}

struct Participant {
    user_uuid: uuid::Uuid,
    user_name: compact_str::CompactString,
    user_avatar: Option<String>,
}

fn broadcast_permissions() -> Permissions {
    let mut permissions = Permissions::default();
    permissions.insert(Permission::FileReadContent);

    permissions
}

const BOM: char = '\u{feff}';

fn normalize_line_endings(text: String) -> String {
    let (mut cr, mut lf, mut crlf) = (0usize, 0usize, 0usize);
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\r' if bytes.next_if_eq(&b'\n').is_some() => crlf += 1,
            b'\r' => cr += 1,
            b'\n' => lf += 1,
            _ => {}
        }
    }

    let total = cr + lf + crlf;
    let eol = if (cr + crlf) * 2 > total {
        "\r\n"
    } else {
        "\n"
    };
    let needs_rewrite = if eol == "\r\n" {
        cr > 0 || lf > 0
    } else {
        cr > 0 || crlf > 0
    };
    if !needs_rewrite {
        return text;
    }

    let mut normalized = String::with_capacity(text.len() + lf);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                chars.next_if_eq(&'\n');
                normalized.push_str(eol);
            }
            '\n' => normalized.push_str(eol),
            c => normalized.push(c),
        }
    }

    normalized
}

struct DiskContent {
    text: String,
    hash: blake3::Hash,
    bom: bool,
}

impl DiskContent {
    fn from_bytes(bytes: Vec<u8>) -> Result<Self, std::string::FromUtf8Error> {
        let hash = blake3::hash(&bytes);
        let mut text = String::from_utf8(bytes)?;
        let bom = text.starts_with(BOM);
        if bom {
            text.drain(..BOM.len_utf8());
        }

        Ok(Self {
            text: normalize_line_endings(text),
            hash,
            bom,
        })
    }
}

struct CollabDoc {
    doc: Doc,
    text: TextRef,
    applied_update_bytes: u64,
    /// hash of the raw bytes on disk, including a BOM and original line endings
    disk_hash: blake3::Hash,
    /// hash of the text as loaded into or last saved from the document
    text_hash: blake3::Hash,
    bom: bool,
    epoch: uuid::Uuid,
}

impl CollabDoc {
    fn new(content: &str) -> Self {
        let doc = Doc::new();
        let text = doc.get_or_insert_text("content");

        {
            let mut txn = doc.transact_mut();
            text.insert(&mut txn, 0, content);
        }

        let hash = blake3::hash(content.as_bytes());

        Self {
            doc,
            text,
            applied_update_bytes: 0,
            disk_hash: hash,
            text_hash: hash,
            bom: false,
            epoch: uuid::Uuid::new_v4(),
        }
    }

    fn from_disk(content: &DiskContent) -> Self {
        let mut doc = Self::new(&content.text);
        doc.disk_hash = content.hash;
        doc.bom = content.bom;

        doc
    }

    fn bom_len(&self) -> u64 {
        if self.bom { BOM.len_utf8() as u64 } else { 0 }
    }

    fn to_disk_bytes(&self, content: String) -> Vec<u8> {
        if !self.bom {
            return content.into_bytes();
        }

        let mut prefixed = String::with_capacity(BOM.len_utf8() + content.len());
        prefixed.push(BOM);
        prefixed.push_str(&content);

        prefixed.into_bytes()
    }

    fn encode_full_state(&self) -> Vec<u8> {
        self.doc
            .transact()
            .encode_state_as_update_v1(&StateVector::default())
    }

    fn encode_state_vector(&self) -> Vec<u8> {
        self.doc.transact().state_vector().encode_v1()
    }

    fn has_missing_updates(&self) -> bool {
        self.doc.transact().has_missing_updates()
    }

    fn rebuild_with(&mut self, content: &str) {
        let (disk_hash, text_hash, bom) = (self.disk_hash, self.text_hash, self.bom);
        *self = Self::new(content);
        self.disk_hash = disk_hash;
        self.text_hash = text_hash;
        self.bom = bom;
    }

    fn rebuild(&mut self) {
        let content = self.content();
        self.rebuild_with(&content);
    }

    fn content(&self) -> String {
        self.text.get_string(&self.doc.transact())
    }
}

pub struct CollabSession {
    path: compact_str::CompactString,
    abs_path: PathBuf,
    filesystem: Arc<dyn VirtualWritableFilesystem>,
    websocket: tokio::sync::broadcast::Sender<TargetedWebsocketMessage>,
    doc: parking_lot::Mutex<CollabDoc>,
    dirty: AtomicBool,
    diverged_ticks: std::sync::atomic::AtomicU32,
    conflict: parking_lot::Mutex<Option<ConflictState>>,
    participants: tokio::sync::Mutex<HashMap<uuid::Uuid, Participant>>,
    awareness: parking_lot::Mutex<HashMap<uuid::Uuid, HashMap<u64, u64>>>,
    save_lock: tokio::sync::Mutex<()>,
}

impl CollabSession {
    async fn broadcast(&self, except: Option<uuid::Uuid>, message: WebsocketMessage) {
        let connections: HashSet<uuid::Uuid> = {
            let participants = self.participants.lock().await;
            participants
                .keys()
                .copied()
                .filter(|connection| Some(*connection) != except)
                .collect()
        };

        if connections.is_empty() {
            return;
        }

        self.websocket
            .send(TargetedWebsocketMessage::new_connections(
                connections,
                broadcast_permissions(),
                message,
            ))
            .ok();
    }

    async fn broadcast_conflict(&self, state: Option<ConflictState>) {
        self.broadcast(
            None,
            WebsocketMessage::builder(WebsocketEvent::FileCollabConflict)
                .arg(self.path.clone())
                .structured_arg(state.map(CollabConflict::from))
                .build(),
        )
        .await;
    }

    async fn broadcast_resync(&self) {
        self.broadcast(
            None,
            WebsocketMessage::builder(WebsocketEvent::FileCollabError)
                .arg(self.path.clone())
                .arg("resync")
                .build(),
        )
        .await;
    }

    fn set_conflict(&self, state: Option<ConflictState>) -> bool {
        let mut conflict = self.conflict.lock();
        if *conflict != state {
            *conflict = state;
            true
        } else {
            false
        }
    }

    fn current_conflict(&self) -> Option<ConflictState> {
        *self.conflict.lock()
    }

    fn is_diverged(&self) -> bool {
        self.doc.lock().has_missing_updates()
    }

    fn take_diverged(&self) -> Option<Diverged> {
        let mut doc = self.doc.lock();

        if !doc.has_missing_updates() {
            self.diverged_ticks.store(0, Ordering::Relaxed);
            return None;
        }

        if self.diverged_ticks.fetch_add(1, Ordering::Relaxed) < DIVERGED_REBUILD_TICKS {
            return Some(Diverged::Repairable);
        }

        doc.rebuild();
        self.diverged_ticks.store(0, Ordering::Relaxed);

        Some(Diverged::Rebuilt)
    }

    fn track_awareness(
        &self,
        connection_id: uuid::Uuid,
        entries: &[AwarenessEntry],
        max_cursors: usize,
    ) {
        let mut awareness = self.awareness.lock();
        let clients = awareness.entry(connection_id).or_default();

        track_awareness_clients(clients, entries, max_cursors);

        if clients.is_empty() {
            awareness.remove(&connection_id);
        }
    }

    fn awareness_removal_message(&self, connection_id: uuid::Uuid) -> Option<WebsocketMessage> {
        let clients = self.awareness.lock().remove(&connection_id)?;
        if clients.is_empty() {
            return None;
        }

        Some(
            WebsocketMessage::builder(WebsocketEvent::FileCollabAwareness)
                .arg(self.path.clone())
                .binary_arg(encode_awareness_removal(&clients))
                .build(),
        )
    }

    async fn participants_message(&self) -> WebsocketMessage {
        let participants: Vec<CollabParticipant> = {
            let participants = self.participants.lock().await;
            let mut seen = HashSet::new();
            participants
                .values()
                .filter(|p| seen.insert(p.user_uuid))
                .map(|p| CollabParticipant {
                    user: p.user_uuid,
                    name: p.user_name.clone(),
                    avatar: p.user_avatar.clone(),
                })
                .collect()
        };

        WebsocketMessage::builder(WebsocketEvent::FileCollabParticipants)
            .arg(self.path.clone())
            .structured_arg(participants)
            .build()
    }
}

pub struct CollabManager {
    server: uuid::Uuid,
    websocket: tokio::sync::broadcast::Sender<TargetedWebsocketMessage>,
    config: Arc<crate::config::Config>,
    sessions: Arc<tokio::sync::Mutex<HashMap<compact_str::CompactString, Arc<CollabSession>>>>,
    connections: tokio::sync::Mutex<HashMap<uuid::Uuid, ConnectionState>>,
    pending_updates: parking_lot::Mutex<
        HashMap<
            (
                uuid::Uuid,
                compact_str::CompactString,
                compact_str::CompactString,
            ),
            Vec<u8>,
        >,
    >,
    pending_teardowns:
        Arc<parking_lot::Mutex<HashMap<compact_str::CompactString, tokio::task::AbortHandle>>>,
}

impl CollabManager {
    pub fn new(
        server: uuid::Uuid,
        websocket: tokio::sync::broadcast::Sender<TargetedWebsocketMessage>,
        config: &Arc<crate::config::Config>,
    ) -> Self {
        Self {
            server,
            websocket,
            config: Arc::clone(config),
            sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            connections: tokio::sync::Mutex::new(HashMap::new()),
            pending_updates: parking_lot::Mutex::new(HashMap::new()),
            pending_teardowns: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        }
    }

    async fn resolve(
        &self,
        server: &crate::server::Server,
        user_uuid: uuid::Uuid,
        raw_path: &str,
    ) -> Result<
        (
            PathBuf,
            compact_str::CompactString,
            Arc<dyn VirtualWritableFilesystem>,
        ),
        CollabError,
    > {
        use compact_str::ToCompactString;

        if !self.config.load().system.file_collaboration.enabled {
            return Err(CollabError::User("collaborative editing is disabled"));
        }

        let parent = Path::new(raw_path)
            .parent()
            .ok_or(CollabError::User("file has no parent"))?;
        let file_name = Path::new(raw_path)
            .file_name()
            .ok_or(CollabError::User("invalid file name"))?;

        let (root, filesystem) = server.filesystem.resolve_writable_fs(server, parent).await;
        if !filesystem.is_primary_server_fs() {
            return Err(CollabError::User(
                "collaborative editing is only available on the primary filesystem",
            ));
        }

        let path = root.join(file_name);
        let resolved = server.filesystem.diff_key(&path).await;
        if server
            .filesystem
            .async_is_ignored(&path, FileType::File)
            .await
            || server
                .user_permissions
                .async_is_ignored(server, user_uuid, &path, FileType::File)
                .await
            || server
                .user_permissions
                .async_is_ignored(server, user_uuid, &resolved, FileType::File)
                .await
        {
            return Err(CollabError::User("file not found"));
        }

        let filesystem = filesystem
            .as_virtual_cap()
            .ok_or(CollabError::User("file not found"))?
            .clone()
            .with_is_ignored(IsIgnoredFn::from({
                let resolved = resolved.clone();

                move |_, path: PathBuf| (path == resolved).then_some(path)
            }));
        let key = resolved.to_string_lossy().to_compact_string();

        Ok((resolved, key, Arc::new(filesystem)))
    }

    async fn read_content(
        filesystem: &Arc<dyn VirtualWritableFilesystem>,
        path: &Path,
        size_cap: u64,
    ) -> Result<DiskContent, CollabError> {
        let metadata = filesystem
            .async_metadata(&path)
            .await
            .map_err(|_| CollabError::User("file not found"))?;
        if !metadata.file_type.is_file() {
            return Err(CollabError::User("file is not a file"));
        }
        if metadata.size > size_cap {
            return Err(CollabError::User(
                "file is too large for collaborative editing",
            ));
        }

        let mut handle = filesystem
            .async_read_file(&path, None)
            .await
            .map_err(|_| CollabError::User("file not found"))?;
        if handle.size > size_cap {
            return Err(CollabError::User(
                "file is too large for collaborative editing",
            ));
        }

        let mut buf = Vec::with_capacity(handle.size as usize);
        (&mut handle.reader)
            .take(size_cap.saturating_add(1))
            .read_to_end(&mut buf)
            .await
            .map_err(|err| CollabError::Internal(err.into()))?;
        if buf.len() as u64 > size_cap {
            return Err(CollabError::User(
                "file is too large for collaborative editing",
            ));
        }

        let content = DiskContent::from_bytes(buf)
            .map_err(|_| CollabError::User("file is not editable as text"))?;
        if (content.text.len() + if content.bom { BOM.len_utf8() } else { 0 }) as u64 > size_cap {
            return Err(CollabError::User(
                "file is too large for collaborative editing",
            ));
        }

        Ok(content)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn subscribe(
        &self,
        server: &crate::server::Server,
        handler: &Arc<ServerWebsocketHandler>,
        user_uuid: uuid::Uuid,
        user_name: compact_str::CompactString,
        user_avatar: Option<String>,
        raw_path: &str,
        editor: Option<&str>,
    ) -> Result<(), CollabError> {
        let editor = editor_id(editor)?;
        let (path, key, filesystem) = self.resolve(server, user_uuid, raw_path).await?;

        let config = self.config.load();
        let size_cap = config.system.file_collaboration.file_size_cap;
        let max_sessions = config.system.file_collaboration.max_sessions_per_server as usize;
        let max_subscriptions =
            config.system.file_collaboration.max_sessions_per_connection as usize;
        let max_editors = config.system.file_collaboration.max_editors_per_session as usize;
        drop(config);

        {
            let connections = self.connections.lock().await;
            if let Some(connection) = connections.get(&handler.connection_id) {
                if !connection.subscriptions.contains_key(&key)
                    && connection.subscriptions.len() >= max_subscriptions
                {
                    return Err(CollabError::User(
                        "too many collaborative sessions open on this connection",
                    ));
                }

                if let Some(editors) = connection.subscriptions.get(&key)
                    && !editors.contains(&editor)
                    && editors.len() >= max_editors
                {
                    return Err(CollabError::User(
                        "too many editors open for this file on this connection",
                    ));
                }
            }
        }

        if let Some(abort) = self.pending_teardowns.lock().remove(&key) {
            abort.abort();
        }

        let session = {
            let mut sessions = self.sessions.lock().await;

            let session = match sessions.get(&key) {
                Some(session) => {
                    let session = Arc::clone(session);

                    if session.participants.lock().await.is_empty()
                        && !session.dirty.load(Ordering::Relaxed)
                    {
                        let content = match Self::read_content(&filesystem, &path, size_cap).await {
                            Ok(content) => content,
                            Err(err) => {
                                sessions.remove(&key);
                                tracing::debug!(
                                    server = %self.server,
                                    path = %key,
                                    "closed empty collaborative editing session after refresh failure"
                                );

                                return Err(err);
                            }
                        };
                        {
                            let mut doc = session.doc.lock();
                            if doc.disk_hash != content.hash {
                                *doc = CollabDoc::from_disk(&content);
                            }
                        }
                        session.set_conflict(None);
                        session.awareness.lock().clear();
                    }

                    session
                }
                None => {
                    if sessions.len() >= max_sessions {
                        return Err(CollabError::User(
                            "too many collaborative sessions open on this server",
                        ));
                    }

                    let content = Self::read_content(&filesystem, &path, size_cap).await?;
                    let session = Arc::new(CollabSession {
                        path: key.clone(),
                        abs_path: path.clone(),
                        filesystem: Arc::clone(&filesystem),
                        websocket: self.websocket.clone(),
                        doc: parking_lot::Mutex::new(CollabDoc::from_disk(&content)),
                        dirty: AtomicBool::new(false),
                        diverged_ticks: std::sync::atomic::AtomicU32::new(0),
                        conflict: parking_lot::Mutex::new(None),
                        participants: tokio::sync::Mutex::new(HashMap::new()),
                        awareness: parking_lot::Mutex::new(HashMap::new()),
                        save_lock: tokio::sync::Mutex::new(()),
                    });

                    sessions.insert(key.clone(), Arc::clone(&session));
                    self.spawn_reconciler(&session);
                    tracing::debug!(
                        server = %self.server,
                        path = %key,
                        "opened collaborative editing session"
                    );

                    session
                }
            };

            session.participants.lock().await.insert(
                handler.connection_id,
                Participant {
                    user_uuid,
                    user_name,
                    user_avatar,
                },
            );

            session
        };
        self.connections
            .lock()
            .await
            .entry(handler.connection_id)
            .or_default()
            .subscribe(raw_path, &key, editor);

        let (state, state_vector, epoch, dirty) = {
            let doc = session.doc.lock();
            (
                doc.encode_full_state(),
                doc.encode_state_vector(),
                doc.epoch,
                session.dirty.load(Ordering::Relaxed),
            )
        };
        let conflict = session.current_conflict().map(CollabConflict::from);

        handler
            .send_message(
                WebsocketMessage::builder(WebsocketEvent::FileCollabSync)
                    .arg(key)
                    .binary_arg(state)
                    .structured_arg(CollabSyncMeta {
                        dirty,
                        conflict,
                        epoch,
                    })
                    .arg(raw_path)
                    .binary_arg(state_vector)
                    .build(),
            )
            .await;

        let participants = session.participants_message().await;
        session.broadcast(None, participants).await;

        Ok(())
    }

    fn spawn_reconciler(&self, session: &Arc<CollabSession>) {
        let weak = Arc::downgrade(session);
        let config = Arc::clone(&self.config);
        let server = self.server;

        tokio::spawn(async move {
            let mut last_mtime: Option<std::time::SystemTime> = None;
            let mut reported_unreadable = false;

            loop {
                tokio::time::sleep(RECONCILE_INTERVAL).await;

                let Some(session) = weak.upgrade() else { break };
                let Ok(_save_guard) = session.save_lock.try_lock() else {
                    continue;
                };

                if let Some(diverged) = session.take_diverged() {
                    tracing::warn!(
                        server = %server,
                        path = %session.path,
                        "collab: document is missing updates ({:?}), requesting resync",
                        diverged
                    );
                    session.broadcast_resync().await;

                    continue;
                }

                if session.dirty.load(Ordering::Relaxed) {
                    let converged = {
                        let doc = session.doc.lock();
                        blake3::hash(doc.content().as_bytes()) == doc.text_hash
                    };
                    if converged {
                        session.dirty.store(false, Ordering::Relaxed);
                    }
                }

                let size_cap = config.load().system.file_collaboration.file_size_cap;

                let content = match session.filesystem.async_metadata(&session.abs_path).await {
                    Ok(metadata) if metadata.file_type.is_file() && metadata.size <= size_cap => {
                        if metadata.modified.is_some() && metadata.modified == last_mtime {
                            continue;
                        }

                        match Self::read_content(&session.filesystem, &session.abs_path, size_cap)
                            .await
                        {
                            Ok(content) => {
                                last_mtime = metadata.modified;
                                Ok(content)
                            }
                            Err(_) => Err(false),
                        }
                    }
                    Ok(metadata) if metadata.file_type.is_file() => Err(false),
                    _ => Err(true),
                };

                match content {
                    Ok(content) => {
                        reported_unreadable = false;

                        let disk_hash = content.hash;
                        let matches = {
                            let doc = session.doc.lock();
                            doc.disk_hash == disk_hash
                        };

                        if matches {
                            if session.set_conflict(None) {
                                session.broadcast_conflict(None).await;
                            }
                        } else if session.dirty.load(Ordering::Relaxed) {
                            let state = ConflictState {
                                hash: Some(disk_hash),
                                deleted: false,
                            };
                            if session.set_conflict(Some(state)) {
                                tracing::debug!(
                                    server = %server,
                                    path = %session.path,
                                    "collab: file changed on disk while session has unsaved changes"
                                );
                                session.broadcast_conflict(Some(state)).await;
                            }
                        } else {
                            let reloaded = {
                                let mut doc = session.doc.lock();
                                if !session.dirty.load(Ordering::Relaxed)
                                    && doc.disk_hash != disk_hash
                                {
                                    *doc = CollabDoc::from_disk(&content);
                                    true
                                } else {
                                    false
                                }
                            };

                            if reloaded {
                                session.set_conflict(None);
                                tracing::debug!(
                                    server = %server,
                                    path = %session.path,
                                    "collab: reloaded clean session from external file change"
                                );
                                session.broadcast_resync().await;
                            }
                        }
                    }
                    Err(deleted) => {
                        if session.dirty.load(Ordering::Relaxed) {
                            let state = ConflictState {
                                hash: None,
                                deleted,
                            };
                            if session.set_conflict(Some(state)) {
                                session.broadcast_conflict(Some(state)).await;
                            }
                        } else if !reported_unreadable {
                            reported_unreadable = true;
                            session.broadcast_resync().await;
                        }
                    }
                }
            }
        });
    }

    async fn subscribed_session(
        &self,
        server: &crate::server::Server,
        connection_id: uuid::Uuid,
        user_uuid: uuid::Uuid,
        raw_path: &str,
        editor: Option<&str>,
    ) -> Result<(compact_str::CompactString, Arc<CollabSession>), CollabError> {
        let (_, resolved, _) = self.resolve(server, user_uuid, raw_path).await?;

        let key = {
            let connections = self.connections.lock().await;
            let Some(connection) = connections.get(&connection_id) else {
                return Err(CollabError::User("not subscribed to this file"));
            };

            let key = connection.keys.get(raw_path).cloned().unwrap_or(resolved);
            let Some(editors) = connection.subscriptions.get(&key) else {
                return Err(CollabError::User("not subscribed to this file"));
            };
            if let Some(editor) = editor
                && !editors.contains(editor)
            {
                return Err(CollabError::User("not subscribed to this file"));
            }

            key
        };

        if server
            .user_permissions
            .async_is_ignored(server, user_uuid, key.as_str(), FileType::File)
            .await
        {
            return Err(CollabError::User("file not found"));
        }

        let session = self
            .sessions
            .lock()
            .await
            .get(&key)
            .map(Arc::clone)
            .ok_or(CollabError::User("not subscribed to this file"))?;

        Ok((key, session))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn apply_update(
        &self,
        server: &crate::server::Server,
        connection_id: uuid::Uuid,
        user_uuid: uuid::Uuid,
        raw_path: &str,
        finished: bool,
        chunk: Cow<'_, [u8]>,
        editor: Option<&str>,
    ) -> Result<(), CollabError> {
        let editor = editor_id(editor)?;
        let (key, session) = self
            .subscribed_session(
                server,
                connection_id,
                user_uuid,
                raw_path,
                Some(editor.as_str()),
            )
            .await?;

        let size_cap = self.config.load().system.file_collaboration.file_size_cap;

        let update = {
            let mut pending = self.pending_updates.lock();
            let pending_key = (connection_id, editor, key.clone());

            match pending.get_mut(&pending_key) {
                Some(buffer) => {
                    if buffer.len() + chunk.len() > size_cap as usize {
                        pending.remove(&pending_key);
                        return Err(CollabError::User("update is too large"));
                    }
                    buffer.extend_from_slice(&chunk);

                    if !finished {
                        return Ok(());
                    }
                    pending.remove(&pending_key).unwrap_or_default()
                }
                None => {
                    if chunk.len() > size_cap as usize {
                        return Err(CollabError::User("update is too large"));
                    }
                    if !finished {
                        pending.insert(pending_key, chunk.into_owned());
                        return Ok(());
                    }
                    chunk.into_owned()
                }
            }
        };

        if !is_plain_text_update(&update) {
            return Err(CollabError::User("invalid update encoding"));
        }

        let decoded =
            Update::decode_v1(&update).map_err(|_| CollabError::User("invalid update encoding"))?;

        let needs_resync = {
            let mut guard = session.doc.lock();

            let overflow = {
                let doc = &mut *guard;
                let mut txn = doc.doc.transact_mut();
                txn.apply_update(decoded)
                    .map_err(|_| CollabError::User("invalid update"))?;

                doc.text.len(&txn) as u64 + doc.bom_len() > size_cap
            };
            session.dirty.store(true, Ordering::Relaxed);

            if overflow {
                let mut content = guard.content();
                let mut cap =
                    (size_cap.saturating_sub(guard.bom_len()) as usize).min(content.len());
                while cap > 0 && !content.is_char_boundary(cap) {
                    cap -= 1;
                }
                content.truncate(cap);
                guard.rebuild_with(&content);

                true
            } else {
                guard.applied_update_bytes += update.len() as u64;

                if guard.applied_update_bytes > size_cap.saturating_mul(8) {
                    guard.rebuild();
                    true
                } else {
                    false
                }
            }
        };

        if needs_resync {
            session.broadcast_resync().await;

            return Ok(());
        }

        session
            .broadcast(
                Some(connection_id),
                WebsocketMessage::builder(WebsocketEvent::FileCollabUpdate)
                    .arg(key)
                    .binary_arg(update)
                    .build(),
            )
            .await;

        Ok(())
    }

    pub async fn relay_awareness(
        &self,
        server: &crate::server::Server,
        connection_id: uuid::Uuid,
        user_uuid: uuid::Uuid,
        raw_path: &str,
        payload: &[u8],
    ) -> Result<(), CollabError> {
        let (key, session) = self
            .subscribed_session(server, connection_id, user_uuid, raw_path, None)
            .await?;

        match decode_awareness(payload) {
            Some(entries) => {
                let max_cursors = self
                    .config
                    .load()
                    .system
                    .file_collaboration
                    .max_cursors_per_connection as usize;

                session.track_awareness(connection_id, &entries, max_cursors)
            }
            None => tracing::debug!(
                server = %self.server,
                path = %key,
                "received an unparseable collaborative editing awareness update"
            ),
        }

        session
            .broadcast(
                Some(connection_id),
                WebsocketMessage::builder(WebsocketEvent::FileCollabAwareness)
                    .arg(key)
                    .binary_arg(payload)
                    .build(),
            )
            .await;

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn save(
        &self,
        server: &crate::server::Server,
        connection_id: uuid::Uuid,
        user_uuid: uuid::Uuid,
        user_ip: Option<std::net::IpAddr>,
        raw_path: &str,
        force: bool,
        expected_hash: Option<&str>,
    ) -> Result<(), CollabError> {
        let (key, session) = self
            .subscribed_session(server, connection_id, user_uuid, raw_path, None)
            .await?;
        let path = session.abs_path.clone();
        let filesystem = Arc::clone(&session.filesystem);

        let _save_guard = session.save_lock.lock().await;

        if server.locked_state().is_some() {
            return Err(CollabError::User("server is in a locked state"));
        }

        if session.is_diverged() {
            tracing::warn!(
                server = %self.server,
                path = %key,
                "collab: refusing to save document that is missing updates, requesting resync"
            );
            session.broadcast_resync().await;

            return Ok(());
        }

        let (content, bytes, doc_disk_hash) = {
            let doc = session.doc.lock();
            let content = doc.content();
            let bytes = doc.to_disk_bytes(content.clone());
            (content, bytes, doc.disk_hash)
        };
        let written_hash = blake3::hash(&bytes);

        let config = self.config.load();
        let history = &config.system.file_history;
        let history_enabled = history.enabled;
        let history_size_cap = history.file_size_cap;
        let size_cap = config.system.file_collaboration.file_size_cap;
        drop(config);

        let (file_exists, old_content_size) = match filesystem.async_metadata(&path).await {
            Ok(metadata) if metadata.file_type.is_file() => (true, metadata.size as i64),
            Ok(_) => return Err(CollabError::User("file is not a file")),
            Err(_) => (false, 0),
        };

        let read_cap = history_size_cap.max(size_cap);
        let old_bytes: Option<Vec<u8>> =
            if file_exists && old_content_size > 0 && old_content_size as u64 <= read_cap {
                match filesystem.async_read_file(&path, None).await {
                    Ok(mut handle) if handle.size <= read_cap => {
                        let mut buf = Vec::with_capacity(handle.size as usize);
                        match (&mut handle.reader)
                            .take(read_cap.saturating_add(1))
                            .read_to_end(&mut buf)
                            .await
                        {
                            Ok(_) if buf.len() as u64 <= read_cap => Some(buf),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };

        let current_hash: Option<blake3::Hash> = if !file_exists {
            None
        } else if old_content_size == 0 {
            Some(blake3::hash(b""))
        } else {
            old_bytes.as_deref().map(blake3::hash)
        };

        if !current_hash.is_some_and(|hash| hash == doc_disk_hash) {
            let force_applies = force
                && expected_hash.is_none_or(|expected| {
                    current_hash.is_some_and(|hash| hash.to_hex().as_str() == expected)
                });

            if !force_applies {
                let state = ConflictState {
                    hash: current_hash,
                    deleted: !file_exists,
                };
                session.set_conflict(Some(state));
                session.broadcast_conflict(Some(state)).await;

                return Ok(());
            }
        }

        if !server
            .filesystem
            .trash
            .ensure_headroom(server, bytes.len() as i64 - old_content_size)
            .await
        {
            return Err(CollabError::User("failed to allocate space"));
        }

        let captured_before: Option<Vec<u8>> = if history_enabled
            && old_content_size > 0
            && old_content_size as u64 <= history_size_cap
        {
            old_bytes
                .as_ref()
                .filter(|buf| buf.len() as u64 <= history_size_cap)
                .cloned()
        } else {
            None
        };

        let mut file = filesystem.async_create_file(&path).await?;
        file.write_all(&bytes)
            .await
            .map_err(|err| CollabError::Internal(anyhow::anyhow!("failed to write file: {err}")))?;
        file.shutdown()
            .await
            .map_err(|err| CollabError::Internal(anyhow::anyhow!("failed to write file: {err}")))?;

        let mut revision_id = None;
        if history_enabled && bytes.len() as u64 <= history_size_cap {
            match server
                .diff
                .record_edit(&key, captured_before, bytes, Some(user_uuid))
                .await
            {
                Ok(id) => {
                    if id != 0 {
                        revision_id = Some(id);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        server = %self.server,
                        path = %key,
                        "collab: record_edit failed: {err:#}"
                    );
                }
            }
        }

        {
            let mut doc = session.doc.lock();
            doc.disk_hash = written_hash;
            doc.text_hash = blake3::hash(content.as_bytes());
            session
                .dirty
                .store(doc.content() != content, Ordering::Relaxed);
        }
        session.set_conflict(None);

        server.activity.log_activity(Activity {
            event: ActivityEvent::FileWrite,
            user: Some(user_uuid),
            ip: user_ip,
            metadata: Some(serde_json::json!({
                "file": key,
                "revision_id": revision_id,
            })),
            schedule: None,
            timestamp: jiff::Timestamp::now(),
        });

        session
            .broadcast(
                None,
                WebsocketMessage::builder(WebsocketEvent::FileCollabSaved)
                    .arg(key)
                    .structured_arg(CollabSaved {
                        user: user_uuid,
                        revision_id,
                    })
                    .build(),
            )
            .await;

        Ok(())
    }

    pub async fn reload(
        &self,
        server: &crate::server::Server,
        connection_id: uuid::Uuid,
        user_uuid: uuid::Uuid,
        raw_path: &str,
    ) -> Result<(), CollabError> {
        let (key, session) = self
            .subscribed_session(server, connection_id, user_uuid, raw_path, None)
            .await?;
        let size_cap = self.config.load().system.file_collaboration.file_size_cap;

        let _save_guard = session.save_lock.lock().await;

        let content = Self::read_content(&session.filesystem, &session.abs_path, size_cap).await?;
        {
            let mut doc = session.doc.lock();
            *doc = CollabDoc::from_disk(&content);
        }
        session.dirty.store(false, Ordering::Relaxed);
        session.set_conflict(None);

        tracing::debug!(
            server = %self.server,
            path = %key,
            "collab: session reloaded from disk"
        );

        session.broadcast_resync().await;

        Ok(())
    }

    pub async fn unsubscribe(
        &self,
        server: &crate::server::Server,
        connection_id: uuid::Uuid,
        user_uuid: uuid::Uuid,
        raw_path: &str,
        editor: Option<&str>,
    ) -> Result<(), CollabError> {
        let editor = editor_id(editor)?;

        let resolved = self
            .resolve(server, user_uuid, raw_path)
            .await
            .ok()
            .map(|(_, key, _)| key);

        let unsubscribed = {
            let mut connections = self.connections.lock().await;
            let Some(connection) = connections.get_mut(&connection_id) else {
                return Ok(());
            };

            let unsubscribed = connection.unsubscribe(raw_path, resolved, &editor);
            if connection.subscriptions.is_empty() {
                connections.remove(&connection_id);
            }

            unsubscribed
        };

        let Some(Unsubscribed { key, last }) = unsubscribed else {
            return Ok(());
        };

        self.pending_updates
            .lock()
            .remove(&(connection_id, editor, key.clone()));

        if last {
            self.leave_session(connection_id, &key).await;
        }

        Ok(())
    }

    /// Re-arms the resync debounce for a connection. A resync emitted while the client
    /// could not act on it (an expired jwt dropped the resubscribe, or the socket was
    /// closing) would otherwise leave `pending_resync` latched and suppress every later
    /// resync for the life of the connection.
    pub async fn clear_pending_resync(&self, connection_id: uuid::Uuid) {
        if let Some(connection) = self.connections.lock().await.get_mut(&connection_id) {
            connection.pending_resync = false;
        }
    }

    /// Asks a connection to resubscribe to all of its collaborative sessions after
    /// targeted websocket messages were dropped (channel lag or an expired jwt), since
    /// a missed update leaves the client's document permanently stalled. Debounced per
    /// connection until the client resubscribes. The resync errors are stamped with the
    /// raw paths the connection subscribed with, not the canonical session keys — a
    /// client that never received its sync ack only recognizes the former.
    pub async fn resync_connection(&self, handler: &ServerWebsocketHandler) {
        let paths: Vec<compact_str::CompactString> = {
            let mut connections = self.connections.lock().await;
            let Some(connection) = connections.get_mut(&handler.connection_id) else {
                return;
            };

            if connection.pending_resync {
                return;
            }
            connection.pending_resync = true;

            connection.keys.keys().cloned().collect()
        };

        for key in paths {
            handler
                .send_message(
                    WebsocketMessage::builder(WebsocketEvent::FileCollabError)
                        .arg(key)
                        .arg("resync")
                        .build(),
                )
                .await;
        }
    }

    pub async fn disconnect(&self, connection_id: uuid::Uuid) {
        let connection = self.connections.lock().await.remove(&connection_id);
        self.pending_updates
            .lock()
            .retain(|(connection, _, _), _| *connection != connection_id);

        if let Some(connection) = connection {
            for key in connection.subscriptions.into_keys() {
                self.leave_session(connection_id, &key).await;
            }
        }
    }

    async fn leave_session(&self, connection_id: uuid::Uuid, key: &compact_str::CompactString) {
        let session = match self.sessions.lock().await.get(key) {
            Some(session) => Arc::clone(session),
            None => return,
        };

        let empty = {
            let mut participants = session.participants.lock().await;
            participants.remove(&connection_id);
            participants.is_empty()
        };

        let removal = session.awareness_removal_message(connection_id);

        if empty {
            self.schedule_teardown(key.clone());
        } else {
            if let Some(removal) = removal {
                session.broadcast(None, removal).await;
            }

            let participants = session.participants_message().await;
            session.broadcast(None, participants).await;
        }
    }

    fn schedule_teardown(&self, key: compact_str::CompactString) {
        let grace = std::time::Duration::from_secs(
            self.config
                .load()
                .system
                .file_collaboration
                .session_grace_period,
        );

        let task = tokio::spawn({
            let key = key.clone();
            let server = self.server;
            let sessions = Arc::clone(&self.sessions);
            let pending_teardowns = Arc::clone(&self.pending_teardowns);

            async move {
                tokio::time::sleep(grace).await;

                let mut sessions = sessions.lock().await;
                if let Some(session) = sessions.get(&key)
                    && session.participants.lock().await.is_empty()
                {
                    if session.dirty.load(Ordering::Relaxed) {
                        tracing::warn!(
                            server = %server,
                            path = %key,
                            "discarding collaborative editing session with unsaved changes"
                        );
                    }
                    sessions.remove(&key);
                }

                pending_teardowns.lock().remove(&key);
            }
        });

        let mut pending_teardowns = self.pending_teardowns.lock();
        if let Some(old) = pending_teardowns.insert(key, task.abort_handle()) {
            old.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replays `edits` into a fresh document, handing back the updates a client would have
    /// sent for each one so tests can deliver, drop or reorder them individually.
    fn client_updates(edits: &[(u32, &str)]) -> (Doc, TextRef, Vec<Vec<u8>>) {
        let doc = Doc::new();
        let text = doc.get_or_insert_text("content");

        let mut state = doc.transact().state_vector();
        let mut updates = Vec::with_capacity(edits.len());

        for (index, chunk) in edits {
            {
                let mut txn = doc.transact_mut();
                text.insert(&mut txn, *index, chunk);
            }

            let txn = doc.transact();
            updates.push(txn.encode_diff_v1(&state));
            state = txn.state_vector();
        }

        (doc, text, updates)
    }

    fn apply(doc: &CollabDoc, update: &[u8]) {
        let mut txn = doc.doc.transact_mut();
        txn.apply_update(Update::decode_v1(update).unwrap())
            .unwrap();
    }

    /// What a client sends back after comparing its document against the state vector
    /// carried in a sync.
    fn resync_diff(client: &Doc, doc: &CollabDoc) -> Vec<u8> {
        let state = StateVector::decode_v1(&doc.encode_state_vector()).unwrap();

        client.transact().encode_diff_v1(&state)
    }

    #[test]
    fn dropped_update_leaves_the_document_behind_without_erroring() {
        let (client, text, updates) = client_updates(&[(0, "aaa"), (3, "bbb"), (6, "ccc")]);

        let doc = CollabDoc::new("");
        apply(&doc, &updates[0]);
        // the update whose dependency was dropped still applies without an error
        apply(&doc, &updates[2]);

        assert_eq!(text.get_string(&client.transact()), "aaabbbccc");
        assert_eq!(doc.content(), "aaa");
        assert!(doc.has_missing_updates());
    }

    #[test]
    fn plain_text_gate_rejects_updates_that_crash_apply_update() {
        // a normal plain-text update is still accepted
        let (_client, _text, updates) = client_updates(&[(0, "hello")]);
        assert!(is_plain_text_update(&updates[0]));

        // REDACTED COMMENT FOR SECURITY
        let out_of_range_clock = [
            1, 1, 7, 240, 255, 255, 255, 15, 4, 1, 7, b'c', b'o', b'n', b't', b'e', b'n', b't', 1,
            b'b', 0,
        ];
        assert!(!is_plain_text_update(&out_of_range_clock));

        // the same block at an allowed clock still passes, so the bound is not over-broad
        let in_range_clock = [
            1, 1, 7, 0, 4, 1, 7, b'c', b'o', b'n', b't', b'e', b'n', b't', 1, b'b', 0,
        ];
        assert!(is_plain_text_update(&in_range_clock));

        // client 7 appearing in two sections of one update (the duplicate-client shape)
        // is rejected before it reaches apply_update
        let duplicate_client = [
            2, 1, 7, 0, 4, 1, 7, b'c', b'o', b'n', b't', b'e', b'n', b't', 1, b'a', 1, 7, 0, 4, 1,
            7, b'c', b'o', b'n', b't', b'e', b'n', b't', 1, b'b', 0,
        ];
        assert!(!is_plain_text_update(&duplicate_client));
    }

    #[test]
    fn resync_diff_repairs_a_document_that_dropped_an_update() {
        let (client, text, updates) = client_updates(&[(0, "aaa"), (3, "bbb"), (6, "ccc")]);

        let doc = CollabDoc::new("");
        apply(&doc, &updates[0]);
        apply(&doc, &updates[2]);
        assert!(doc.has_missing_updates());

        // the daemon's state vector excludes the orphaned update, so the diff a client
        // computes from it carries the dependency that went missing
        apply(&doc, &resync_diff(&client, &doc));

        assert_eq!(doc.content(), text.get_string(&client.transact()));
        assert!(!doc.has_missing_updates());
    }

    #[test]
    fn resync_diff_carries_deletions_that_leave_the_state_vector_untouched() {
        let client = Doc::new();
        let text = client.get_or_insert_text("content");
        {
            let mut txn = client.transact_mut();
            text.insert(&mut txn, 0, "hello world");
        }

        let doc = CollabDoc::new("");
        apply(
            &doc,
            &client.transact().encode_diff_v1(&StateVector::default()),
        );
        assert_eq!(doc.content(), "hello world");

        let before = doc.encode_state_vector();
        {
            let mut txn = client.transact_mut();
            text.remove_range(&mut txn, 5, 6);
        }

        // a deletion creates no new operations, so the client's clocks are unchanged and
        // the divergence is invisible to any state vector comparison
        let diff = resync_diff(&client, &doc);
        apply(&doc, &diff);

        assert_eq!(doc.encode_state_vector(), before);
        assert_eq!(doc.content(), "hello");
    }

    #[test]
    fn take_diverged_leaves_a_repairable_document_alone() {
        let (_client, _text, updates) = client_updates(&[(0, "aaa"), (3, "bbb"), (6, "ccc")]);

        let mut doc = CollabDoc::new("");
        let epoch = doc.epoch;
        apply(&doc, &updates[0]);
        apply(&doc, &updates[2]);

        // rotating the epoch here would force clients to replace their own document and
        // discard the very edits that would have repaired this one
        for _ in 0..DIVERGED_REBUILD_TICKS {
            assert!(doc.has_missing_updates());
            assert_eq!(doc.epoch, epoch);
        }

        doc.rebuild();
        assert_ne!(doc.epoch, epoch);
    }

    #[test]
    fn rebuild_keeps_the_document_from_claiming_it_matches_disk() {
        let (_client, _text, updates) = client_updates(&[(0, "aaa"), (3, "bbb"), (6, "ccc")]);

        let mut doc = CollabDoc::new("");
        doc.disk_hash = blake3::hash(b"on disk");
        doc.text_hash = blake3::hash(b"on disk text");
        doc.bom = true;
        apply(&doc, &updates[0]);
        apply(&doc, &updates[2]);

        doc.rebuild();

        assert_eq!(doc.content(), "aaa");
        // claiming convergence here makes the reconciler drop `dirty` and reload over
        // unsaved work
        assert_eq!(doc.disk_hash, blake3::hash(b"on disk"));
        assert_eq!(doc.text_hash, blake3::hash(b"on disk text"));
        assert_ne!(doc.text_hash, blake3::hash(doc.content().as_bytes()));
        assert!(doc.bom);
        // and the rebuilt document is clean, so it cannot resync in a loop
        assert!(!doc.has_missing_updates());

        doc.rebuild_with("other");

        assert_eq!(doc.content(), "other");
        assert_eq!(doc.disk_hash, blake3::hash(b"on disk"));
        assert_eq!(doc.text_hash, blake3::hash(b"on disk text"));
        assert!(doc.bom);
    }

    #[test]
    fn a_document_that_received_every_update_is_never_diverged() {
        let (_client, _text, updates) = client_updates(&[(0, "aaa"), (3, "bbb"), (6, "ccc")]);

        let doc = CollabDoc::new("");
        for update in &updates {
            apply(&doc, update);
        }

        assert!(!doc.has_missing_updates());
        assert_eq!(doc.content(), "aaabbbccc");
    }

    #[test]
    fn every_document_gets_its_own_epoch() {
        let mut doc = CollabDoc::new("same");
        let epoch = doc.epoch;

        assert_ne!(CollabDoc::new("same").epoch, epoch);

        doc.rebuild();
        assert_ne!(doc.epoch, epoch);
    }

    // normalize_line_endings
    #[test]
    fn mostly_crlf_file_with_an_lf_tail_becomes_all_crlf() {
        let mut mixed = String::new();
        let mut expected = String::new();
        for line in 1..=74 {
            let ending = if line <= 43 { "\r\n" } else { "\n" };
            mixed.push_str(&format!("line {line}{ending}"));
            expected.push_str(&format!("line {line}\r\n"));
        }

        let normalized = normalize_line_endings(mixed);

        assert_eq!(normalized, expected);
        assert_eq!(normalized.lines().count(), 74);
    }

    #[test]
    fn line_endings_follow_the_majority_and_ties_go_to_lf() {
        assert_eq!(normalize_line_endings("a\r\nb\nc\n".into()), "a\nb\nc\n");
        assert_eq!(normalize_line_endings("a\r\nb\n".into()), "a\nb\n");
        assert_eq!(normalize_line_endings("a\rb\n".into()), "a\nb\n");
        assert_eq!(normalize_line_endings("a\rb\rc".into()), "a\r\nb\r\nc");
        assert_eq!(
            normalize_line_endings("héllo\r\nwörld\n日本\r\n".into()),
            "héllo\r\nwörld\r\n日本\r\n"
        );
    }

    #[test]
    fn uniform_line_endings_are_left_alone() {
        for text in ["a\r\nb\r\n", "a\nb\n", "no endings", ""] {
            assert_eq!(normalize_line_endings(text.into()), text);
        }
    }

    // DiskContent
    #[test]
    fn disk_content_strips_the_bom_normalizes_and_hashes_the_raw_bytes() {
        let raw = b"\xEF\xBB\xBFa\r\nb\r\nc\n".to_vec();

        let content = DiskContent::from_bytes(raw.clone()).unwrap();

        assert_eq!(content.text, "a\r\nb\r\nc\r\n");
        assert_eq!(content.hash, blake3::hash(&raw));
        assert!(content.bom);
    }

    #[test]
    fn disk_content_only_treats_a_leading_feff_as_a_bom() {
        let content = DiskContent::from_bytes("a\u{FEFF}b".into()).unwrap();

        assert_eq!(content.text, "a\u{FEFF}b");
        assert!(!content.bom);
    }

    #[test]
    fn disk_content_rejects_invalid_utf8() {
        assert!(DiskContent::from_bytes(vec![b'a', 0xFF, b'b']).is_err());
    }

    // CollabDoc::from_disk
    #[test]
    fn doc_from_disk_keeps_raw_and_normalized_hashes_apart() {
        let raw = b"\xEF\xBB\xBFa\r\nb\n".to_vec();
        let content = DiskContent::from_bytes(raw.clone()).unwrap();

        let doc = CollabDoc::from_disk(&content);

        assert_eq!(doc.content(), content.text);
        assert_eq!(doc.disk_hash, blake3::hash(&raw));
        assert_eq!(doc.text_hash, blake3::hash(content.text.as_bytes()));
        assert!(doc.bom);
        assert_eq!(doc.bom_len(), 3);
    }

    // CollabDoc::to_disk_bytes
    #[test]
    fn bom_file_with_uniform_endings_round_trips_byte_for_byte() {
        let raw = b"\xEF\xBB\xBFfirst\r\nsecond\r\n".to_vec();
        let doc = CollabDoc::from_disk(&DiskContent::from_bytes(raw.clone()).unwrap());

        assert_eq!(doc.to_disk_bytes(doc.content()), raw);
    }

    #[test]
    fn file_without_bom_is_written_unchanged() {
        let raw = b"first\nsecond\n".to_vec();
        let doc = CollabDoc::from_disk(&DiskContent::from_bytes(raw.clone()).unwrap());

        assert!(!doc.bom);
        assert_eq!(doc.bom_len(), 0);
        assert_eq!(doc.to_disk_bytes(doc.content()), raw);
    }

    // is_plain_text_update
    #[test]
    fn plain_text_update_accepts_what_a_text_editor_sends() {
        let (client, text, updates) = client_updates(&[(0, "hello"), (5, " world"), (0, "> ")]);
        for update in &updates {
            assert!(is_plain_text_update(update));
        }

        let before = client.transact().state_vector();
        {
            let mut txn = client.transact_mut();
            text.remove_range(&mut txn, 2, 6);
        }
        assert!(is_plain_text_update(
            &client.transact().encode_diff_v1(&before)
        ));

        let (other, other_text, _) = client_updates(&[(0, "other")]);
        {
            let mut txn = other.transact_mut();
            other_text.remove_range(&mut txn, 1, 2);
        }
        {
            let mut txn = client.transact_mut();
            txn.apply_update(
                Update::decode_v1(&other.transact().encode_diff_v1(&StateVector::default()))
                    .unwrap(),
            )
            .unwrap();
        }
        let full = client
            .transact()
            .encode_state_as_update_v1(&StateVector::default());
        assert!(is_plain_text_update(&full));

        let empty = Doc::new();
        assert!(is_plain_text_update(
            &empty
                .transact()
                .encode_state_as_update_v1(&StateVector::default())
        ));
    }

    #[test]
    fn plain_text_update_refuses_embeds_maps_and_other_roots() {
        use yrs::Map;

        let embed = Doc::new();
        let text = embed.get_or_insert_text("content");
        {
            let mut txn = embed.transact_mut();
            text.insert(&mut txn, 0, "ab");
            text.insert_embed(&mut txn, 1, true);
        }

        let map = Doc::new();
        let root = map.get_or_insert_map("m");
        {
            let mut txn = map.transact_mut();
            root.insert(&mut txn, "key", "value");
        }

        let renamed = Doc::new();
        let other = renamed.get_or_insert_text("notes");
        {
            let mut txn = renamed.transact_mut();
            other.insert(&mut txn, 0, "hello");
        }

        for doc in [&embed, &map, &renamed] {
            assert!(!is_plain_text_update(
                &doc.transact()
                    .encode_state_as_update_v1(&StateVector::default())
            ));
        }
    }

    #[test]
    fn plain_text_update_refuses_truncated_and_garbage_bytes() {
        use crate::io::SafeSliceExt;

        let (_client, _text, updates) = client_updates(&[(0, "hello")]);
        let update = updates.first().unwrap();
        for len in 0..update.len() {
            assert!(
                !is_plain_text_update(update.get_slice(..len).unwrap()),
                "{len}"
            );
        }

        for garbage in [
            b"not a yjs update".as_slice(),
            &[0xff; 32],
            &[0x01, 0x01, 0x01],
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80],
        ] {
            assert!(!is_plain_text_update(garbage), "{garbage:?}");
        }
    }

    #[test]
    fn plain_text_update_refuses_deeply_nested_values_without_decoding() {
        let mut update = vec![0x01, 0x01, 0x01, 0x00, 0x08, 0x01, 0x07];
        update.extend_from_slice(b"content");
        update.push(0x01);
        for _ in 0..400_000 {
            update.extend_from_slice(&[0x75, 0x01]);
        }

        assert!(!is_plain_text_update(&update));
    }

    #[test]
    fn plain_text_update_refuses_sections_that_collapse_into_one_client() {
        let block = b"\x00\x04\x01\x07content\x01b";

        let mut update = vec![0x02, 0x01, 0x07];
        update.extend_from_slice(block);
        update.extend_from_slice(&[0x01, 0x87, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x10]);
        update.extend_from_slice(block);
        update.push(0x00);

        assert!(!is_plain_text_update(&update));
    }

    #[test]
    fn plain_text_update_refuses_client_ids_above_53_bits_in_every_position() {
        let positions: [(&str, &[u8], &[u8]); 4] = [
            ("section", b"\x01\x01", b"\x00\x04\x01\x07content\x01b\x00"),
            ("origin", b"\x01\x01\x07\x00\x84", b"\x00\x01b\x00"),
            ("right origin", b"\x01\x01\x07\x00\x44", b"\x00\x01b\x00"),
            (
                "delete set",
                b"\x01\x01\x07\x00\x04\x01\x07content\x01b\x01",
                b"\x01\x00\x01",
            ),
        ];
        let accepted = |client: &[u8]| {
            positions
                .iter()
                .filter(|(_, before, after)| {
                    is_plain_text_update(&[*before, client, *after].concat())
                })
                .map(|(position, _, _)| *position)
                .collect::<Vec<_>>()
        };

        assert_eq!(
            accepted(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f]),
            ["section", "origin", "right origin", "delete set"]
        );
        assert_eq!(
            accepted(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x10]),
            Vec::<&str>::new()
        );
    }

    // CollabManager::resolve
    #[cfg(unix)]
    #[test]
    fn resolved_filesystem_does_not_follow_a_retargeted_path() -> Result<(), anyhow::Error> {
        use crate::server::permissions::{Permission, Permissions};

        tokio_test::block_on(async {
            for retargeted in ["alias", "safe"] {
                let (_temp, server) = crate::server::Server::mock_in_tempdir().await;
                let root = server.filesystem.base_path.to_path_buf();
                std::fs::create_dir(root.join("config"))?;
                std::fs::create_dir(root.join("safe"))?;
                std::fs::write(root.join("config/settings.yml"), "hidden")?;
                std::fs::write(root.join("safe/settings.yml"), "visible")?;
                std::os::unix::fs::symlink("safe", root.join("alias"))?;

                let user = uuid::Uuid::new_v4();
                server.user_permissions.set_pushed_permissions(
                    user,
                    Permissions::from_list(&[
                        Permission::WebsocketConnect,
                        Permission::FileReadContent,
                        Permission::FileUpdate,
                    ]),
                    Some(&["config/settings.yml"][..]),
                );

                let Ok((path, key, filesystem)) = server
                    .collab
                    .resolve(&server, user, "alias/settings.yml")
                    .await
                else {
                    anyhow::bail!("allowed file was refused");
                };
                let read = async || {
                    CollabManager::read_content(&filesystem, &path, 1024)
                        .await
                        .ok()
                        .map(|content| content.text)
                };
                assert_eq!(key, "safe/settings.yml");
                assert_eq!(read().await.as_deref(), Some("visible"));

                std::fs::rename(root.join(retargeted), root.join("moved"))?;
                std::os::unix::fs::symlink("config", root.join(retargeted))?;

                assert_ne!(read().await.as_deref(), Some("hidden"), "{retargeted}");
                if let Ok(mut file) = filesystem.async_create_file(&path).await {
                    tokio::io::AsyncWriteExt::write_all(&mut file, b"overwritten").await?;
                    tokio::io::AsyncWriteExt::shutdown(&mut file).await?;
                }
                assert_eq!(
                    std::fs::read(root.join("config/settings.yml"))?,
                    b"hidden",
                    "{retargeted}"
                );
            }

            Ok(())
        })
    }
}
