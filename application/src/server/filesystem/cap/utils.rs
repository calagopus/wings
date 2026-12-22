use crate::server::filesystem::virtualfs::{DirectoryWalkFilterFn, IsIgnoredFn};
use std::{
    borrow::Cow,
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{sync::Semaphore, task::JoinSet};

#[derive(Clone, Copy, Debug)]
pub enum FileType {
    File,
    Dir,
    Symlink,
    Unknown,
}

impl FileType {
    #[inline]
    pub fn from_is_dir(is_dir: bool) -> Self {
        if is_dir {
            FileType::Dir
        } else {
            FileType::File
        }
    }

    #[inline]
    pub fn is_file(self) -> bool {
        matches!(self, FileType::File)
    }

    #[inline]
    pub fn is_dir(self) -> bool {
        matches!(self, FileType::Dir)
    }

    #[inline]
    pub fn is_symlink(self) -> bool {
        matches!(self, FileType::Symlink)
    }
}

impl From<cap_std::fs::FileType> for FileType {
    fn from(ft: cap_std::fs::FileType) -> Self {
        match () {
            _ if ft.is_file() => FileType::File,
            _ if ft.is_dir() => FileType::Dir,
            _ if ft.is_symlink() => FileType::Symlink,
            _ => FileType::Unknown,
        }
    }
}

impl From<std::fs::FileType> for FileType {
    fn from(ft: std::fs::FileType) -> Self {
        match () {
            _ if ft.is_file() => FileType::File,
            _ if ft.is_dir() => FileType::Dir,
            _ if ft.is_symlink() => FileType::Symlink,
            _ => FileType::Unknown,
        }
    }
}

#[cfg(target_os = "linux")]
impl From<rustix::fs::FileType> for FileType {
    fn from(ft: rustix::fs::FileType) -> Self {
        match ft {
            rustix::fs::FileType::RegularFile => FileType::File,
            rustix::fs::FileType::Directory => FileType::Dir,
            rustix::fs::FileType::Symlink => FileType::Symlink,
            _ => FileType::Unknown,
        }
    }
}

fn entry_file_type(entry: &cap_std::fs::DirEntry) -> Result<FileType, std::io::Error> {
    match entry.file_type().map_or(FileType::Unknown, FileType::from) {
        FileType::Unknown => Ok(FileType::from(entry.metadata()?.file_type())),
        file_type => Ok(file_type),
    }
}

pub struct AsyncReadDir(
    pub Option<cap_std::fs::ReadDir>,
    pub Option<VecDeque<std::io::Result<cap_std::fs::DirEntry>>>,
);

impl AsyncReadDir {
    pub async fn next(&mut self) -> Option<std::io::Result<cap_std::fs::DirEntry>> {
        if let Some(buffer) = self.1.as_mut()
            && !buffer.is_empty()
        {
            return buffer.pop_front();
        }

        let mut read_dir = self.0.take()?;
        let mut buffer = self.1.take()?;

        match tokio::task::spawn_blocking(move || {
            for _ in 0..128 {
                if let Some(entry) = read_dir.next() {
                    buffer.push_back(entry);
                } else {
                    break;
                }
            }

            (buffer, read_dir)
        })
        .await
        {
            Ok((buffer, read_dir)) => {
                self.0 = Some(read_dir);
                self.1 = Some(buffer);

                self.1.as_mut()?.pop_front()
            }
            Err(_) => None,
        }
    }

    pub async fn next_entry(&mut self) -> Option<std::io::Result<(FileType, String)>> {
        Some(self.next().await?.map(|entry| name_and_type(&entry)))
    }
}

/// A directory opened once for a listing
pub struct ListingDir(pub(super) cap_std::fs::Dir);

#[cfg(unix)]
impl std::os::fd::AsFd for ListingDir {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl ListingDir {
    /// Visits every entry except `.` and `..` in enumeration order. An
    /// enumeration error ends the walk and is returned.
    pub fn for_each_entry<E: From<std::io::Error>>(
        &self,
        mut visit: impl FnMut(FileType, String) -> Result<(), E>,
    ) -> Result<(), E> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;

            let mut buffer = vec![std::mem::MaybeUninit::<u8>::uninit(); 32 * 1024];
            let mut entries = rustix::fs::RawDir::new(self.0.as_fd(), &mut buffer);

            while let Some(entry) = entries.next() {
                let entry = entry.map_err(std::io::Error::from)?;
                let name = entry.file_name().to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }

                let name = String::from_utf8_lossy(name).into_owned();
                let file_type = match entry.file_type() {
                    rustix::fs::FileType::Unknown => rustix::fs::statat(
                        self.0.as_fd(),
                        entry.file_name(),
                        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                    )
                    .map_or(FileType::Unknown, |stat| {
                        rustix::fs::FileType::from_raw_mode(stat.st_mode).into()
                    }),
                    file_type => file_type.into(),
                };

                visit(file_type, name)?;
            }
        }

        #[cfg(not(target_os = "linux"))]
        for entry in self.0.entries()? {
            let entry = entry?;
            let (file_type, name) = name_and_type(&entry);

            visit(file_type, name)?;
        }

        Ok(())
    }

    #[inline]
    pub fn symlink_metadata(&self, name: &str) -> Result<cap_std::fs::Metadata, std::io::Error> {
        self.0.symlink_metadata(name)
    }

    #[inline]
    pub fn open(&self, name: &std::ffi::OsStr) -> Result<std::fs::File, std::io::Error> {
        Ok(self.0.open(name)?.into_std())
    }
}

pub struct ReadDir(pub cap_std::fs::ReadDir);

impl ReadDir {
    pub fn next(&mut self) -> Option<std::io::Result<cap_std::fs::DirEntry>> {
        self.0.next()
    }
}

impl From<ReadDir> for AsyncReadDir {
    fn from(ReadDir(read_dir): ReadDir) -> Self {
        Self(Some(read_dir), Some(VecDeque::with_capacity(128)))
    }
}

fn read_entry_dir(entry: &cap_std::fs::DirEntry) -> Result<ReadDir, std::io::Error> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsMaybeDirExt};

    let mut options = cap_std::fs::OpenOptions::new();
    options
        .read(true)
        .follow(FollowSymlinks::No)
        .maybe_dir(true);
    #[cfg(target_os = "linux")]
    {
        use cap_std::fs::OpenOptionsExt;

        options.custom_flags(rustix::fs::OFlags::DIRECTORY.bits() as i32);
    }

    let dir = entry.open_with(&options)?.into_std();

    Ok(ReadDir(cap_std::fs::Dir::from_std_file(dir).entries()?))
}

pub fn name_and_type(entry: &cap_std::fs::DirEntry) -> (FileType, String) {
    (
        entry.file_type().map_or(FileType::Unknown, FileType::from),
        entry
            .file_name()
            .into_string()
            .unwrap_or_else(|name| name.to_string_lossy().into_owned()),
    )
}

#[cfg_attr(windows, allow(clippy::large_enum_variant))]
enum StatSource {
    Entry(Arc<cap_std::fs::DirEntry>),
    Path(super::CapFilesystem),
}

pub struct WalkEntry {
    pub path: PathBuf,
    file_type: FileType,
    source: StatSource,
}

impl WalkEntry {
    #[inline]
    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    #[allow(dead_code)]
    pub fn name(&self) -> Cow<'_, str> {
        match self.path.file_name() {
            Some(name) => name.to_string_lossy(),
            None => Cow::Borrowed(""),
        }
    }

    pub fn metadata(&self) -> Result<cap_std::fs::Metadata, std::io::Error> {
        match &self.source {
            StatSource::Entry(entry) => entry.metadata(),
            StatSource::Path(cap_filesystem) => cap_filesystem.symlink_metadata(&self.path),
        }
    }

    /// Opens the entry for reading relative to the directory it was listed from,
    /// which skips resolving the whole path from the sandbox root again and refuses
    /// a symlink that took its place since.
    pub fn open(&self) -> Result<std::fs::File, std::io::Error> {
        match &self.source {
            StatSource::Entry(entry) => {
                use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};

                let mut options = cap_std::fs::OpenOptions::new();
                options.read(true).follow(FollowSymlinks::No);

                Ok(entry.open_with(&options)?.into_std())
            }
            StatSource::Path(cap_filesystem) => cap_filesystem.open(&self.path),
        }
    }

    pub fn open_with(
        &self,
        options: cap_std::fs::OpenOptions,
    ) -> Result<std::fs::File, std::io::Error> {
        match &self.source {
            StatSource::Entry(entry) => Ok(entry.open_with(&options)?.into_std()),
            StatSource::Path(cap_filesystem) => cap_filesystem.open_with(&self.path, options),
        }
    }

    pub async fn async_metadata(&self) -> Result<cap_std::fs::Metadata, std::io::Error> {
        match &self.source {
            StatSource::Entry(entry) => entry.metadata(),
            StatSource::Path(cap_filesystem) => {
                cap_filesystem.async_symlink_metadata(&self.path).await
            }
        }
    }

    /// Changes the owner of the entry itself, relative to the directory it was
    /// listed from, without following it if it is a symlink.
    #[cfg(target_os = "linux")]
    pub fn lchown(&self, uid: rustix::fs::Uid, gid: rustix::fs::Gid) -> Result<(), std::io::Error> {
        match &self.source {
            StatSource::Entry(entry) => {
                use cap_std::fs::OpenOptionsExt;

                let file =
                    entry.open_with(cap_std::fs::OpenOptions::new().read(true).custom_flags(
                        (rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW).bits() as i32,
                    ))?;

                Ok(rustix::fs::chownat(
                    &file,
                    "",
                    Some(uid),
                    Some(gid),
                    rustix::fs::AtFlags::EMPTY_PATH,
                )?)
            }
            StatSource::Path(cap_filesystem) => cap_filesystem.lchown(&self.path, uid, gid),
        }
    }
}

pub struct AsyncWalkDir {
    cap_filesystem: super::CapFilesystem,
    stack: Vec<(PathBuf, AsyncReadDir, bool)>,
    is_ignored: IsIgnoredFn,
    reversed: bool,
    inline_dirs: bool,
}

impl AsyncWalkDir {
    pub async fn new(
        cap_filesystem: super::CapFilesystem,
        path: PathBuf,
    ) -> Result<Self, std::io::Error> {
        let read_dir = cap_filesystem.async_read_dir(&path).await?;

        Ok(Self::from_read_dir(cap_filesystem, path, read_dir))
    }

    pub(super) fn from_read_dir(
        cap_filesystem: super::CapFilesystem,
        path: PathBuf,
        read_dir: AsyncReadDir,
    ) -> Self {
        Self {
            cap_filesystem,
            stack: vec![(path, read_dir, true)],
            is_ignored: IsIgnoredFn::default(),
            reversed: false,
            inline_dirs: false,
        }
    }

    pub fn with_is_ignored(mut self, is_ignored: IsIgnoredFn) -> Self {
        self.is_ignored = is_ignored;
        self
    }

    /// Multithreaded walks run directory callbacks on the walking task before any
    /// of the directory's descendants are dispatched, so a callback that creates
    /// the directory has finished before its children's callbacks start. Ignored
    /// for reversed walks.
    pub fn with_inline_dirs(mut self) -> Self {
        self.inline_dirs = true;
        self
    }

    /// Yields descendants before their directories. Multithreaded walks also wait
    /// for descendant callbacks to finish before invoking a directory callback.
    #[allow(dead_code)]
    pub fn reversed(mut self) -> Self {
        self.reversed = true;
        self
    }

    pub async fn next_entry(&mut self) -> Option<Result<WalkEntry, std::io::Error>> {
        'stack: while let Some((parent_path, read_dir, _)) = self.stack.last_mut() {
            match read_dir.next().await {
                Some(Ok(entry)) => {
                    let file_type = match entry_file_type(&entry) {
                        Ok(file_type) => file_type,
                        Err(err) => return Some(Err(err)),
                    };
                    let full_path = parent_path.join(entry.file_name());

                    let verdict = self.is_ignored.call_async(file_type, full_path).await;
                    let kept = verdict.is_kept();
                    let Some(full_path) = verdict.descend() else {
                        continue 'stack;
                    };

                    let entry = Arc::new(entry);

                    if file_type.is_dir() {
                        let dir = tokio::task::spawn_blocking({
                            let entry = Arc::clone(&entry);

                            move || read_entry_dir(&entry)
                        })
                        .await;

                        match dir.map_err(std::io::Error::from).flatten() {
                            Ok(dir) => self.stack.push((full_path.clone(), dir.into(), kept)),
                            Err(err) => return Some(Err(err)),
                        };

                        if self.reversed || !kept {
                            continue 'stack;
                        }
                    } else if !kept {
                        continue 'stack;
                    }

                    return Some(Ok(WalkEntry {
                        path: full_path,
                        file_type,
                        source: StatSource::Entry(entry),
                    }));
                }
                Some(Err(err)) => return Some(Err(err)),
                None => {
                    let (path, _, kept) = self.stack.pop()?;

                    if self.reversed && kept && !self.stack.is_empty() {
                        return Some(Ok(WalkEntry {
                            path,
                            file_type: FileType::Dir,
                            source: StatSource::Path(self.cap_filesystem.clone()),
                        }));
                    }
                }
            }
        }

        None
    }

    pub async fn run_multithreaded<
        F: Fn(WalkEntry) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), anyhow::Error>> + Send + 'static,
    >(
        &mut self,
        threads: usize,
        func: Arc<F>,
    ) -> Result<(), anyhow::Error> {
        let threads = crate::threading::resolve_threads(threads);
        let semaphore = Arc::new(Semaphore::new(threads));
        let pending = Arc::new(Semaphore::new(if self.reversed {
            crate::threading::WALK_IN_FLIGHT_LIMIT
        } else {
            threads
        }));
        let error = Arc::new(crate::threading::SharedError::new());
        let mut tasks = vec![JoinSet::new()];

        while let Some(entry) = self.next_entry().await {
            if crate::unlikely(error.stopped()) {
                break;
            }

            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    error.fail(err.into());
                    break;
                }
            };

            if self.inline_dirs && !self.reversed && entry.file_type.is_dir() {
                let Ok(_permit) = semaphore.acquire().await else {
                    break;
                };

                if let Err(err) = func(entry).await {
                    error.fail(err);
                    break;
                }

                continue;
            }

            let directory = self.reversed && entry.file_type.is_dir();
            if self.reversed {
                // a reversed directory entry has already been popped by next_entry
                let depth = self.stack.len() + usize::from(directory);

                while tasks.len() < depth {
                    tasks.push(JoinSet::new());
                }
            }

            let children = if directory {
                tasks.pop().expect("completed directory has a task frame")
            } else {
                JoinSet::new()
            };

            let parent = tasks.last_mut().expect("walk root has a task frame");
            while let Some(result) = parent.try_join_next() {
                if let Err(err) = result {
                    error.fail(err.into());
                }
            }

            let permit = match Arc::clone(&pending).acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => break,
            };
            let semaphore = Arc::clone(&semaphore);
            let error = Arc::clone(&error);
            let func = Arc::clone(&func);

            parent.spawn(async move {
                let _pending = permit;

                finish_walk_tasks(children, &error).await;
                if crate::unlikely(error.stopped()) {
                    return;
                }

                let Ok(_permit) = semaphore.acquire_owned().await else {
                    return;
                };
                if crate::unlikely(error.stopped()) {
                    return;
                }

                if let Err(err) = func(entry).await {
                    error.fail(err);
                }
            });
        }

        for tasks in tasks.into_iter().rev() {
            finish_walk_tasks(tasks, &error).await;
        }

        if let Some(err) = error.take() {
            return Err(err);
        }

        Ok(())
    }
}

async fn finish_walk_tasks(
    mut tasks: JoinSet<()>,
    error: &crate::threading::SharedError<anyhow::Error>,
) {
    while let Some(result) = tasks.join_next().await {
        if let Err(err) = result {
            error.fail(err.into());
        }
    }
}

pub struct WalkDir {
    cap_filesystem: super::CapFilesystem,
    stack: Vec<(PathBuf, ReadDir, bool)>,
    is_ignored: IsIgnoredFn,
    reversed: bool,
}

impl WalkDir {
    pub fn new(
        cap_filesystem: super::CapFilesystem,
        path: PathBuf,
    ) -> Result<Self, std::io::Error> {
        let read_dir = cap_filesystem.read_dir(&path)?;

        Ok(Self::from_read_dir(cap_filesystem, path, read_dir))
    }

    pub(super) fn from_read_dir(
        cap_filesystem: super::CapFilesystem,
        path: PathBuf,
        read_dir: ReadDir,
    ) -> Self {
        Self {
            cap_filesystem,
            stack: vec![(path, read_dir, true)],
            is_ignored: IsIgnoredFn::default(),
            reversed: false,
        }
    }

    pub fn with_is_ignored(mut self, is_ignored: IsIgnoredFn) -> Self {
        self.is_ignored = is_ignored;
        self
    }

    /// Yields descendants before their directories. Multithreaded walks also wait
    /// for descendant callbacks to finish before invoking a directory callback.
    /// Only the walker tests use it since `remove_dir_all` stopped walking.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn reversed(mut self) -> Self {
        self.reversed = true;
        self
    }

    pub fn next_entry(&mut self) -> Option<Result<WalkEntry, std::io::Error>> {
        'stack: while let Some((parent_path, read_dir, _)) = self.stack.last_mut() {
            match read_dir.next() {
                Some(Ok(entry)) => {
                    let file_type = match entry_file_type(&entry) {
                        Ok(file_type) => file_type,
                        Err(err) => return Some(Err(err)),
                    };
                    let full_path = parent_path.join(entry.file_name());

                    let verdict = (self.is_ignored)(file_type, full_path);
                    let kept = verdict.is_kept();
                    let Some(full_path) = verdict.descend() else {
                        continue 'stack;
                    };

                    if file_type.is_dir() {
                        match read_entry_dir(&entry) {
                            Ok(dir) => self.stack.push((full_path.clone(), dir, kept)),
                            Err(err) => return Some(Err(err)),
                        };

                        if self.reversed || !kept {
                            continue 'stack;
                        }
                    } else if !kept {
                        continue 'stack;
                    }

                    return Some(Ok(WalkEntry {
                        path: full_path,
                        file_type,
                        source: StatSource::Entry(Arc::new(entry)),
                    }));
                }
                Some(Err(err)) => {
                    return Some(Err(err));
                }
                None => {
                    let (path, _, kept) = self.stack.pop()?;

                    if self.reversed && kept && !self.stack.is_empty() {
                        return Some(Ok(WalkEntry {
                            path,
                            file_type: FileType::Dir,
                            source: StatSource::Path(self.cap_filesystem.clone()),
                        }));
                    }
                }
            }
        }

        None
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn run_multithreaded<
        F: Fn(WalkEntry) -> Result<(), anyhow::Error> + Send + Sync + 'static,
    >(
        &mut self,
        threads: usize,
        func: Arc<F>,
    ) -> Result<(), anyhow::Error> {
        self.run_multithreaded_filtered(threads, None, func)
    }

    pub fn run_multithreaded_filtered<
        F: Fn(WalkEntry) -> Result<(), anyhow::Error> + Send + Sync + 'static,
    >(
        &mut self,
        threads: usize,
        filter: Option<DirectoryWalkFilterFn>,
        func: Arc<F>,
    ) -> Result<(), anyhow::Error> {
        self.run_multithreaded_with_error_handler(threads, filter, func, |err| Err(err.into()))
    }

    pub(super) fn run_multithreaded_with_error_handler<
        F: Fn(WalkEntry) -> Result<(), anyhow::Error> + Send + Sync + 'static,
        E: FnMut(std::io::Error) -> Result<(), anyhow::Error>,
    >(
        &mut self,
        threads: usize,
        filter: Option<DirectoryWalkFilterFn>,
        func: Arc<F>,
        mut on_error: E,
    ) -> Result<(), anyhow::Error> {
        let pool = crate::threading::build_pool(threads)?;
        let error = Arc::new(crate::threading::SharedError::new());
        let in_flight =
            crate::threading::InFlightLimit::new(crate::threading::WALK_BATCHES_IN_FLIGHT);

        loop {
            let directory = pool.in_place_scope(|scope| {
                let mut directory = None;
                let mut batch = Vec::with_capacity(crate::threading::WALK_BATCH_SIZE);

                while let Some(entry) = self.next_entry() {
                    match entry {
                        Ok(entry) => {
                            if crate::unlikely(error.stopped()) {
                                break;
                            }

                            if let Some(filter) = &filter
                                && !filter(entry.file_type, &entry.path)
                            {
                                continue;
                            }

                            if self.reversed && entry.file_type.is_dir() {
                                directory = Some(entry);
                                break;
                            }

                            batch.push(entry);
                            if batch.len() < crate::threading::WALK_BATCH_SIZE {
                                continue;
                            }

                            let batch = std::mem::replace(
                                &mut batch,
                                Vec::with_capacity(crate::threading::WALK_BATCH_SIZE),
                            );
                            let permit = in_flight.acquire();

                            crate::threading::spawn_walk_batch(
                                scope,
                                Arc::clone(&error),
                                {
                                    let func = Arc::clone(&func);
                                    move |entry| func(entry)
                                },
                                permit,
                                batch,
                            );
                        }
                        Err(err) => {
                            if let Err(err) = on_error(err) {
                                error.fail(err);
                                break;
                            }
                        }
                    }
                }

                if !batch.is_empty() {
                    let permit = in_flight.acquire();

                    crate::threading::spawn_walk_batch(
                        scope,
                        Arc::clone(&error),
                        {
                            let func = Arc::clone(&func);
                            move |entry| func(entry)
                        },
                        permit,
                        batch,
                    );
                }

                directory
            });

            if let Some(err) = error.take() {
                return Err(err);
            }

            match directory {
                Some(entry) => func(entry)?,
                None => break,
            }
        }

        Ok(())
    }

    /// Reads directories as independent pool tasks instead of from one producer
    /// thread. Entries arrive in no particular order; a directory that fails to
    /// open fails the walk like the serial walker does. Only a fresh, pre-order
    /// walker can be split this way, anything else takes the serial path.
    pub fn run_parallel<F: Fn(WalkEntry) -> Result<(), anyhow::Error> + Send + Sync + 'static>(
        &mut self,
        threads: usize,
        filter: Option<DirectoryWalkFilterFn>,
        func: Arc<F>,
    ) -> Result<(), anyhow::Error> {
        if self.reversed || self.stack.len() != 1 {
            return self.run_multithreaded_filtered(threads, filter, func);
        }

        let (root, root_read_dir, _) = self.stack.pop().expect("stack holds the root");
        let pool = crate::threading::build_pool(threads)?;
        let context = ParallelWalkContext {
            is_ignored: self.is_ignored.clone(),
            filter,
            func,
            error: crate::threading::SharedError::new(),
            queued: AtomicUsize::new(0),
        };

        pool.in_place_scope(|scope| {
            parallel_walk_visit(scope, &context, root, root_read_dir);
        });

        if let Some(err) = context.error.take() {
            return Err(err);
        }

        Ok(())
    }
}

struct ParallelWalkContext<F> {
    is_ignored: IsIgnoredFn,
    filter: Option<DirectoryWalkFilterFn>,
    func: Arc<F>,
    error: crate::threading::SharedError<anyhow::Error>,
    queued: AtomicUsize,
}

impl<F: Fn(WalkEntry) -> Result<(), anyhow::Error> + Send + Sync + 'static> ParallelWalkContext<F> {
    fn process_batch(&self, batch: Vec<WalkEntry>) {
        for entry in batch {
            if crate::unlikely(self.error.stopped()) {
                return;
            }

            if let Err(err) = (self.func)(entry) {
                self.error.fail(err);
                return;
            }
        }
    }
}

fn parallel_walk_visit<'scope, F>(
    scope: &rayon::Scope<'scope>,
    context: &'scope ParallelWalkContext<F>,
    path: PathBuf,
    mut read_dir: ReadDir,
) where
    F: Fn(WalkEntry) -> Result<(), anyhow::Error> + Send + Sync + 'static,
{
    if context.error.stopped() {
        return;
    }

    let queue_limit = crate::threading::WALK_BATCHES_IN_FLIGHT;
    let mut batch = Vec::with_capacity(crate::threading::WALK_BATCH_SIZE);

    while let Some(entry) = read_dir.next() {
        if context.error.stopped() {
            return;
        }

        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => return context.error.fail(err.into()),
        };
        let file_type = match entry_file_type(&entry) {
            Ok(file_type) => file_type,
            Err(err) => return context.error.fail(err.into()),
        };
        let full_path = path.join(entry.file_name());

        let verdict = (context.is_ignored)(file_type, full_path);
        let kept = verdict.is_kept();
        let Some(full_path) = verdict.descend() else {
            continue;
        };

        let entry = Arc::new(entry);

        if file_type.is_dir() {
            let child = full_path.clone();
            let entry = Arc::clone(&entry);
            scope.spawn(move |scope| {
                if context.error.stopped() {
                    return;
                }

                match read_entry_dir(&entry) {
                    Ok(read_dir) => {
                        drop(entry);
                        parallel_walk_visit(scope, context, child, read_dir);
                    }
                    Err(err) => context.error.fail(err.into()),
                }
            });
        }

        if !kept {
            continue;
        }

        if let Some(filter) = &context.filter
            && !filter(file_type, &full_path)
        {
            continue;
        }

        batch.push(WalkEntry {
            path: full_path,
            file_type,
            source: StatSource::Entry(entry),
        });
        if batch.len() < crate::threading::WALK_BATCH_SIZE {
            continue;
        }

        let batch = std::mem::replace(
            &mut batch,
            Vec::with_capacity(crate::threading::WALK_BATCH_SIZE),
        );
        if context.queued.load(Ordering::Relaxed) < queue_limit {
            context.queued.fetch_add(1, Ordering::Relaxed);
            scope.spawn(move |_| {
                context.process_batch(batch);
                context.queued.fetch_sub(1, Ordering::Relaxed);
            });
        } else {
            context.process_batch(batch);
        }
    }

    if !batch.is_empty() {
        context.process_batch(batch);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::server::filesystem::cap::CapFilesystem;
    use parking_lot::Mutex;
    use std::path::Path;

    fn swappable_tree() -> Result<(tempfile::TempDir, CapFilesystem), anyhow::Error> {
        let temp = tempfile::tempdir()?;
        for dir in ["tree/a", "tree/b", "secret"] {
            std::fs::create_dir_all(temp.path().join(dir))?;
        }
        std::fs::write(temp.path().join("tree/a/own.txt"), "own")?;
        std::fs::write(temp.path().join("tree/b/own.txt"), "own")?;
        std::fs::write(temp.path().join("secret/key.txt"), "key")?;
        let filesystem = tokio_test::block_on(CapFilesystem::new(temp.path()))?;

        Ok((temp, filesystem))
    }

    fn swap_for_secret(root: &Path, dir: &Path) -> std::io::Result<()> {
        std::fs::rename(root.join(dir), root.join("moved"))?;
        std::os::unix::fs::symlink("../secret", root.join(dir))
    }

    fn sibling(first: &Path) -> &'static Path {
        if first.starts_with("tree/a") {
            Path::new("tree/b")
        } else {
            Path::new("tree/a")
        }
    }

    fn assert_secret_unseen(seen: &[PathBuf], kept: &Path) {
        assert!(
            !seen.iter().any(|path| path.ends_with("key.txt")),
            "{seen:?}"
        );
        assert!(seen.contains(&kept.join("own.txt")), "{seen:?}");
    }

    // WalkDir::next_entry
    #[test]
    fn walk_dir_does_not_follow_a_directory_swapped_for_a_symlink() -> Result<(), anyhow::Error> {
        let (temp, filesystem) = swappable_tree()?;
        let mut walk = filesystem.walk_dir("tree")?;

        let first = walk.next_entry().expect("tree is empty")?.path;
        swap_for_secret(temp.path(), sibling(&first))?;

        let mut seen = vec![first.clone()];
        while let Some(entry) = walk.next_entry() {
            seen.extend(entry.ok().map(|entry| entry.path));
        }
        assert_secret_unseen(&seen, &first);

        Ok(())
    }

    // AsyncWalkDir::next_entry
    #[test]
    fn async_walk_dir_does_not_follow_a_directory_swapped_for_a_symlink()
    -> Result<(), anyhow::Error> {
        let (temp, filesystem) = swappable_tree()?;

        tokio_test::block_on(async {
            let mut walk = filesystem.async_walk_dir("tree").await?;

            let first = walk.next_entry().await.expect("tree is empty")?.path;
            swap_for_secret(temp.path(), sibling(&first))?;

            let mut seen = vec![first.clone()];
            while let Some(entry) = walk.next_entry().await {
                seen.extend(entry.ok().map(|entry| entry.path));
            }
            assert_secret_unseen(&seen, &first);

            Ok(())
        })
    }

    // WalkDir::run_parallel
    #[test]
    fn run_parallel_does_not_follow_a_directory_swapped_for_a_symlink() -> Result<(), anyhow::Error>
    {
        let (temp, filesystem) = swappable_tree()?;
        let root = temp.path().to_path_buf();
        let filter = DirectoryWalkFilterFn::from(move |_: FileType, path: &Path| {
            if path == Path::new("tree/b") {
                swap_for_secret(&root, path).expect("failed to swap directory");
            }
            true
        });
        let seen = Arc::new(Mutex::new(Vec::new()));

        // refusing the swapped directory may surface as an error
        filesystem
            .walk_dir("tree")?
            .run_parallel(
                1,
                Some(filter),
                Arc::new({
                    let seen = Arc::clone(&seen);
                    move |entry: WalkEntry| {
                        seen.lock().push(entry.path);
                        Ok(())
                    }
                }),
            )
            .ok();

        let seen = seen.lock();
        assert!(temp.path().join("moved").exists());
        assert!(
            !seen.iter().any(|path| path.ends_with("key.txt")),
            "{seen:?}"
        );
        assert!(seen.iter().any(|path| path.starts_with("tree")), "{seen:?}");

        Ok(())
    }
}
