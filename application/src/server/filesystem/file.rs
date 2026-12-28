use crate::utils::{PortablePermissions, PortablePermissionsApplier};
use futures::ready;
use positioned_io::{ReadAt, WriteAt};
use std::{
    future::Future,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    pin::Pin,
    task::{Context, Poll},
    time::SystemTime,
};
use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, AsyncWriteExt, ReadBuf};

pub const ALLOCATION_THRESHOLD: i64 = 1024 * 1024; // 1 MiB

type NoCheck = fn(&std::fs::File) -> Result<(), anyhow::Error>;

pub struct ServerFile {
    server: crate::server::Server,
    parent: Vec<String>,
    file: Option<std::fs::File>,
    ignorant: bool,
    accumulated_bytes: i64,
    modified: Option<SystemTime>,
    current_position: u64,
    highest_position: u64,
}

#[cfg(unix)]
fn has_mode(metadata: &std::fs::Metadata, permissions: PortablePermissions) -> bool {
    use std::os::unix::fs::PermissionsExt;

    metadata.permissions().mode() & 0o7777 == u32::from(permissions.mode())
}

#[cfg(not(unix))]
fn has_mode(_metadata: &std::fs::Metadata, _permissions: PortablePermissions) -> bool {
    false
}

/// Opens `path` with `options`, runs `check`, if any, on the opened file and only then
/// truncates it when asked, so nothing is lost before the check passes. An empty
/// file the open created is removed again when the check rejects it. Returns
/// the file, its size before truncation and its metadata from before truncation.
fn open_and_check(
    server: &crate::server::Server,
    path: &Path,
    mut options: cap_std::fs::OpenOptions,
    truncate: bool,
    check: Option<impl FnOnce(&std::fs::File) -> Result<(), anyhow::Error>>,
) -> Result<(std::fs::File, u64, Option<std::fs::Metadata>), anyhow::Error> {
    options.truncate(false);

    let missing = check.is_some()
        && server
            .filesystem
            .metadata(path)
            .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound);
    let file = server.filesystem.open_regular_with(path, options)?;
    if let Some(check) = check
        && let Err(err) = check(&file)
    {
        if missing {
            remove_created(server, &file);
        }

        return Err(err);
    }
    let metadata = file.metadata().ok();
    let previous_size = metadata
        .as_ref()
        .filter(|metadata| metadata.is_file())
        .map_or(0, |metadata| metadata.len());
    if truncate && previous_size > 0 {
        file.set_len(0)?;
    }

    Ok((file, previous_size, metadata))
}

#[cfg(target_os = "linux")]
fn remove_created(server: &crate::server::Server, file: &std::fs::File) {
    if !file.metadata().is_ok_and(|metadata| metadata.len() == 0) {
        return;
    }

    if let Ok(created) = server.filesystem.opened_relative_path(file)
        && let Err(err) = server.filesystem.remove_file(&created)
    {
        tracing::debug!(
            path = %created.display(),
            "failed to remove file created before a rejected open: {:?}",
            err
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn remove_created(_server: &crate::server::Server, _file: &std::fs::File) {}

fn parent_components(
    server: &crate::server::Server,
    destination: &Path,
) -> Result<Vec<String>, std::io::Error> {
    let parent_path = destination.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Destination has no parent",
        )
    })?;

    Ok(server
        .filesystem
        .path_to_components(&server.filesystem.relative_path(parent_path)))
}

fn open_destination(
    server: &crate::server::Server,
    destination: &Path,
    permissions: Option<PortablePermissions>,
    check: Option<impl FnOnce(&std::fs::File) -> Result<(), anyhow::Error>>,
) -> Result<(std::fs::File, u64), anyhow::Error> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    if let Some(permissions) = permissions {
        cap_std::fs::OpenOptionsExt::mode(&mut options, permissions.mode().into());
    }

    let (file, previous_size, metadata) =
        open_and_check(server, destination, options, true, check)?;

    // chown runs first since it clears setuid/setgid, which the chmod may be asked to set
    let chowned = !metadata
        .as_ref()
        .is_some_and(|metadata| server.filesystem.is_owned(metadata));
    if chowned {
        server.filesystem.chown_file(&file)?;
    }

    if let Some(permissions) = permissions
        && ((chowned && permissions.mode() & 0o6000 != 0)
            || !metadata
                .as_ref()
                .is_some_and(|metadata| has_mode(metadata, permissions)))
    {
        file.apply_permissions(permissions)?;
    }

    Ok((file, previous_size))
}

impl ServerFile {
    pub fn new(
        server: crate::server::Server,
        destination: &Path,
        permissions: Option<PortablePermissions>,
        modified: Option<SystemTime>,
    ) -> Result<Self, anyhow::Error> {
        Self::new_checked(server, destination, permissions, modified, None::<NoCheck>)
    }

    /// Like [`Self::new`], but runs `check` on the opened file before it is
    /// truncated or its permissions and owner are changed.
    pub fn new_checked(
        server: crate::server::Server,
        destination: &Path,
        permissions: Option<PortablePermissions>,
        modified: Option<SystemTime>,
        check: Option<impl FnOnce(&std::fs::File) -> Result<(), anyhow::Error>>,
    ) -> Result<Self, anyhow::Error> {
        let (file, previous_size) = open_destination(&server, destination, permissions, check)?;

        let mut file = Self::wrap(server, destination, file, -(previous_size as i64), 0)?;
        file.modified = modified;

        Ok(file)
    }

    /// Opens `path` with the caller's `options`, running `check` on the opened file
    /// before it is truncated. Unlike [`Self::new_checked`], the file is left as it
    /// is unless `truncate` is set, and its permissions and owner are not changed.
    pub fn open_checked(
        server: crate::server::Server,
        path: &Path,
        options: cap_std::fs::OpenOptions,
        truncate: bool,
        check: Option<impl FnOnce(&std::fs::File) -> Result<(), anyhow::Error>>,
    ) -> Result<Self, anyhow::Error> {
        let (file, previous_size, _) = open_and_check(&server, path, options, truncate, check)?;

        if truncate {
            Self::wrap(server, path, file, -(previous_size as i64), 0)
        } else {
            Self::wrap(server, path, file, 0, previous_size)
        }
    }

    fn wrap(
        server: crate::server::Server,
        destination: &Path,
        file: std::fs::File,
        accumulated_bytes: i64,
        highest_position: u64,
    ) -> Result<Self, anyhow::Error> {
        let parent = parent_components(&server, destination)?;

        Ok(Self {
            server,
            parent,
            file: Some(file),
            ignorant: false,
            accumulated_bytes,
            modified: None,
            current_position: 0,
            highest_position,
        })
    }

    fn file(&self) -> std::io::Result<&std::fs::File> {
        self.file
            .as_ref()
            .ok_or_else(|| std::io::Error::other("file is not available"))
    }

    fn file_mut(&mut self) -> std::io::Result<&mut std::fs::File> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("file is not available"))
    }

    /// Skip Disk Limit Checks if `ignorant` is set
    pub fn ignorant_if(mut self, ignorant: bool) -> Self {
        self.ignorant |= ignorant;
        self
    }

    pub fn sync_all(&mut self) -> std::io::Result<()> {
        self.allocate_accumulated()?;

        let file = self.file()?;

        file.sync_all()
    }

    /// Reads up to `limit` bytes of the opened file itself, even when it was only opened
    /// for writing or its path names something else by now.
    #[cfg(target_os = "linux")]
    pub fn read_opened(&self, limit: u64) -> std::io::Result<Vec<u8>> {
        let file = std::fs::File::open(super::cap::proc_fd_path(self.file()?))?;

        let mut content = Vec::new();
        file.take(limit).read_to_end(&mut content)?;

        Ok(content)
    }

    pub fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        let file = self.file()?;

        file.metadata()
    }

    fn allocate_accumulated(&mut self) -> std::io::Result<()> {
        if self.accumulated_bytes != 0 {
            if !self.server.filesystem.allocate_in_path_iterator(
                &self.parent,
                self.accumulated_bytes,
                self.ignorant,
            ) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::StorageFull,
                    "Failed to allocate space",
                ));
            }

            self.accumulated_bytes = 0;
        }

        Ok(())
    }
}

impl Write for ServerFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let file = self.file_mut()?;

        let written = file.write(buf)?;

        self.current_position += written as u64;

        if crate::likely(self.current_position > self.highest_position) {
            let additional_space = (self.current_position - self.highest_position) as i64;
            self.accumulated_bytes += additional_space;
            self.highest_position = self.current_position;
        }

        if crate::unlikely(self.accumulated_bytes >= ALLOCATION_THRESHOLD) {
            self.allocate_accumulated()?;
        }

        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.allocate_accumulated()?;

        let file = self.file_mut()?;

        Write::flush(file)
    }
}

impl Seek for ServerFile {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.allocate_accumulated()?;

        let file = self.file_mut()?;

        let new_pos = file.seek(pos)?;

        self.current_position = new_pos;

        Ok(new_pos)
    }
}

impl Read for ServerFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let file = self.file_mut()?;

        file.read(buf)
    }
}

impl ReadAt for ServerFile {
    fn read_at(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let file = self.file()?;

        file.read_at(pos, buf)
    }
}

impl WriteAt for ServerFile {
    fn write_at(&mut self, pos: u64, buf: &[u8]) -> std::io::Result<usize> {
        let file = self.file_mut()?;

        let written = file.write_at(pos, buf)?;
        let end = pos.saturating_add(written as u64);

        if crate::likely(end > self.highest_position) {
            self.accumulated_bytes = self
                .accumulated_bytes
                .saturating_add(i64::try_from(end - self.highest_position).unwrap_or(i64::MAX));
            self.highest_position = end;
        }

        if crate::unlikely(self.accumulated_bytes >= ALLOCATION_THRESHOLD) {
            self.allocate_accumulated()?;
        }

        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.allocate_accumulated()?;

        let file = self.file_mut()?;

        Write::flush(file)
    }
}

impl Drop for ServerFile {
    fn drop(&mut self) {
        if self.accumulated_bytes != 0 {
            let server = self.server.clone();
            let parent = self.parent.clone();
            let bytes = self.accumulated_bytes;
            let ignorant = self.ignorant;
            self.accumulated_bytes = 0;

            if tokio::runtime::Handle::try_current().is_ok() {
                tokio::spawn(async move {
                    server
                        .filesystem
                        .async_allocate_in_path_iterator(&parent, bytes, ignorant)
                        .await;
                });
            } else {
                server
                    .filesystem
                    .allocate_in_path_iterator(&parent, bytes, ignorant);
            }
        }

        if let Some(modified) = self.modified
            && let Some(file) = self.file.take()
        {
            file.set_modified(modified).ok();
        }
    }
}

pub struct AsyncServerFile {
    server: crate::server::Server,
    parent: Vec<String>,
    file: Option<tokio::fs::File>,
    ignorant: bool,
    accumulated_bytes: i64,
    allocating_bytes: i64,
    modified: Option<SystemTime>,
    allocation_in_progress: Option<Pin<Box<dyn Future<Output = bool> + Send>>>,
    current_position: u64,
    highest_position: u64,
}

impl AsyncServerFile {
    pub async fn new(
        server: crate::server::Server,
        destination: &Path,
        permissions: Option<PortablePermissions>,
        modified: Option<SystemTime>,
    ) -> Result<Self, anyhow::Error> {
        Self::new_checked(server, destination, permissions, modified, None::<NoCheck>).await
    }

    /// Async counterpart of [`ServerFile::new_checked`].
    pub async fn new_checked(
        server: crate::server::Server,
        destination: &Path,
        permissions: Option<PortablePermissions>,
        modified: Option<SystemTime>,
        check: Option<impl FnOnce(&std::fs::File) -> Result<(), anyhow::Error> + Send + 'static>,
    ) -> Result<Self, anyhow::Error> {
        let (file, previous_size) = tokio::task::spawn_blocking({
            let server = server.clone();
            let destination = destination.to_path_buf();

            move || open_destination(&server, &destination, permissions, check)
        })
        .await??;
        let file = tokio::fs::File::from_std(file);

        let mut file = Self::wrap(server, destination, file, -(previous_size as i64), 0)?;
        file.modified = modified;

        Ok(file)
    }

    /// Wraps an already opened file, accounting only for what is written past
    /// `initial_size`.
    ///
    /// Positions are counted from this handle, not from the file, so `initial_size`
    /// must be `0` for an `O_APPEND` handle: writes there land at the end of the file
    /// while the handle's own position starts at zero, and any other value would leave
    /// that many appended bytes uncharged.
    pub fn new_file(
        server: crate::server::Server,
        destination: &Path,
        file: tokio::fs::File,
        initial_size: u64,
    ) -> Result<Self, anyhow::Error> {
        Self::wrap(server, destination, file, 0, initial_size)
    }

    fn wrap(
        server: crate::server::Server,
        destination: &Path,
        file: tokio::fs::File,
        accumulated_bytes: i64,
        highest_position: u64,
    ) -> Result<Self, anyhow::Error> {
        let parent = parent_components(&server, destination)?;

        Ok(Self {
            server,
            parent,
            file: Some(file),
            ignorant: false,
            accumulated_bytes,
            allocating_bytes: 0,
            modified: None,
            allocation_in_progress: None,
            current_position: 0,
            highest_position,
        })
    }

    fn file_mut(&mut self) -> std::io::Result<&mut tokio::fs::File> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("file is not available"))
    }

    /// Skip Disk Limit Checks if `ignorant` is set
    pub fn ignorant_if(mut self, ignorant: bool) -> Self {
        self.ignorant |= ignorant;
        self
    }

    fn start_allocation(&mut self) {
        if crate::likely(self.accumulated_bytes != 0 && self.allocation_in_progress.is_none()) {
            let server = self.server.clone();
            let parent = self.parent.clone();
            let bytes = self.accumulated_bytes;
            let ignorant = self.ignorant;

            self.allocation_in_progress = Some(Box::pin(async move {
                server
                    .filesystem
                    .async_allocate_in_path_iterator(&parent, bytes, ignorant)
                    .await
            }));

            self.allocating_bytes = bytes;
            self.accumulated_bytes = 0;
        }
    }

    fn poll_allocation(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(fut) = &mut self.allocation_in_progress {
            match fut.as_mut().poll(cx) {
                Poll::Ready(true) => {
                    self.allocation_in_progress = None;
                    self.allocating_bytes = 0;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(false) => {
                    self.allocation_in_progress = None;
                    self.accumulated_bytes += self.allocating_bytes;
                    self.allocating_bytes = 0;
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::StorageFull,
                        "Failed to allocate space",
                    )))
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

impl AsyncWrite for AsyncServerFile {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        ready!(self.poll_allocation(cx))?;

        let file = self.file_mut()?;

        let result = Pin::new(file).poll_write(cx, buf);

        if let Poll::Ready(Ok(written)) = &result {
            let written = *written as u64;
            self.current_position += written;

            if self.current_position > self.highest_position {
                let additional_space = (self.current_position - self.highest_position) as i64;
                self.accumulated_bytes += additional_space;
                self.highest_position = self.current_position;
            }

            if self.accumulated_bytes >= ALLOCATION_THRESHOLD {
                self.start_allocation();
            }
        }

        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.poll_allocation(cx))?;

        if crate::likely(self.accumulated_bytes != 0) {
            self.start_allocation();

            ready!(self.poll_allocation(cx))?;
        }

        let file = self.file_mut()?;

        Pin::new(file).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.poll_allocation(cx))?;

        if crate::likely(self.accumulated_bytes != 0) {
            self.start_allocation();

            ready!(self.poll_allocation(cx))?;
        }

        let file = self.file_mut()?;

        Pin::new(file).poll_shutdown(cx)
    }
}

impl AsyncSeek for AsyncServerFile {
    fn start_seek(mut self: Pin<&mut Self>, position: SeekFrom) -> std::io::Result<()> {
        if crate::unlikely(self.accumulated_bytes != 0) {
            self.start_allocation();
        }

        let file = self.file_mut()?;

        Pin::new(file).start_seek(position)
    }

    fn poll_complete(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<u64>> {
        ready!(self.poll_allocation(cx))?;

        let file = self.file_mut()?;

        let result = Pin::new(file).poll_complete(cx);

        if let Poll::Ready(Ok(new_pos)) = &result {
            self.current_position = *new_pos;
        }

        result
    }
}

impl AsyncRead for AsyncServerFile {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let file = self.file_mut()?;

        Pin::new(file).poll_read(cx, buf)
    }
}

impl Drop for AsyncServerFile {
    fn drop(&mut self) {
        let in_progress = self.allocation_in_progress.take();
        let accumulated = self.accumulated_bytes;
        if in_progress.is_some() || accumulated != 0 {
            let server = self.server.clone();
            let parent = self.parent.clone();
            let allocating = self.allocating_bytes;
            let ignorant = self.ignorant;

            tokio::spawn(async move {
                let mut leftover = accumulated;
                if let Some(in_progress) = in_progress
                    && !in_progress.await
                {
                    leftover += allocating;
                }

                if leftover != 0 {
                    server
                        .filesystem
                        .async_allocate_in_path_iterator(&parent, leftover, ignorant)
                        .await;
                }
            });
        }

        if let Some(mut file) = self.file.take() {
            let modified = self.modified;

            tokio::spawn(async move {
                file.flush().await.ok();

                if let Some(modified) = modified {
                    let file = file.into_std().await;

                    crate::spawn_blocking_handled(move || file.set_modified(modified));
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reject(_: &std::fs::File) -> Result<(), anyhow::Error> {
        Err(anyhow::anyhow!("rejected"))
    }

    // ServerFile::new_checked
    #[cfg(target_os = "linux")]
    #[test]
    fn new_checked_rejection_removes_file_it_created() {
        crate::server::Server::with_mock(|server| async move {
            let root = server.filesystem.base_path.to_path_buf();

            let result = ServerFile::new_checked(
                server.clone(),
                Path::new("new.txt"),
                None,
                None,
                Some(reject),
            );
            assert!(result.is_err());
            assert!(!root.join("new.txt").exists());
        });
    }

    #[test]
    fn new_checked_rejection_keeps_existing_content() {
        crate::server::Server::with_mock(|server| async move {
            let root = server.filesystem.base_path.to_path_buf();
            std::fs::write(root.join("old.txt"), b"content").unwrap();

            let result = ServerFile::new_checked(
                server.clone(),
                Path::new("old.txt"),
                None,
                None,
                Some(reject),
            );
            assert!(result.is_err());
            assert_eq!(std::fs::read(root.join("old.txt")).unwrap(), b"content");
        });
    }

    #[test]
    fn new_checked_rejection_keeps_existing_empty_file() {
        crate::server::Server::with_mock(|server| async move {
            let root = server.filesystem.base_path.to_path_buf();
            std::fs::write(root.join("empty.txt"), b"").unwrap();

            let result = ServerFile::new_checked(
                server.clone(),
                Path::new("empty.txt"),
                None,
                None,
                Some(reject),
            );
            assert!(result.is_err());
            assert!(root.join("empty.txt").exists());
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn new_checked_refuses_fifo_without_blocking_or_checking() {
        use std::os::unix::fs::FileTypeExt;

        crate::server::Server::with_mock(|server| async move {
            let fifo = server.filesystem.base_path.join("fifo");
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o644),
                0,
            )
            .unwrap();

            let (sender, receiver) = std::sync::mpsc::channel();
            let worker = server.clone();
            std::thread::spawn(move || {
                let mut checked = false;
                let result = ServerFile::new_checked(
                    worker,
                    Path::new("fifo"),
                    None,
                    None,
                    Some(|_: &std::fs::File| {
                        checked = true;
                        Ok(())
                    }),
                );
                sender.send((result.is_err(), checked)).unwrap();
            });
            let (refused, checked) = receiver
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("new_checked blocked");
            assert!(refused);
            assert!(!checked);
            assert!(fifo.symlink_metadata().unwrap().file_type().is_fifo());
        });
    }

    // ServerFile::new
    #[test]
    fn new_creates_missing_file() {
        crate::server::Server::with_mock(|server| async move {
            let root = server.filesystem.base_path.to_path_buf();

            let file = ServerFile::new(server.clone(), Path::new("created.txt"), None, None);
            assert!(file.is_ok());
            drop(file);
            assert!(root.join("created.txt").is_file());
        });
    }
}
