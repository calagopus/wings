use super::{Outcome, SandboxLayer, SandboxState};
use anyhow::{Context, bail};
use rustix::{
    fd::OwnedFd,
    fs::{CWD, FileType},
    mount::{
        MountFlags, MountPropagationFlags, MoveMountFlags, OpenTreeFlags, UnmountFlags,
        mount_change, mount_remount, move_mount, open_tree, unmount,
    },
    thread::{UnshareFlags, unshare_unsafe},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CStr,
    path::{Path, PathBuf},
};

const STAGING: &str = "/tmp";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Bind {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub writable: bool,
    pub optional: bool,
}

impl Bind {
    pub fn read_only(path: impl Into<PathBuf>) -> Self {
        let path = path.into();

        Self {
            source: path.clone(),
            destination: path,
            writable: false,
            optional: false,
        }
    }

    pub fn writable(path: impl Into<PathBuf>) -> Self {
        Self {
            writable: true,
            ..Self::read_only(path)
        }
    }

    pub fn optional(self) -> Self {
        Self {
            optional: true,
            ..self
        }
    }
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct MountNamespace {
    pub binds: Vec<Bind>,
    pub tmpfs: Vec<PathBuf>,
}

impl MountNamespace {
    /// Binds that dynamically linked tools, TLS and DNS lookups need, with a fresh `/tmp`.
    pub fn system() -> Self {
        let mut binds: Vec<Bind> = ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64"]
            .into_iter()
            .map(|path| Bind::read_only(path).optional())
            .collect();
        binds.extend(
            [
                "/etc/resolv.conf",
                "/etc/hosts",
                "/etc/nsswitch.conf",
                "/etc/passwd",
                "/etc/group",
                "/etc/ssl",
                "/etc/pki",
                "/etc/ca-certificates",
                "/dev/null",
            ]
            .into_iter()
            .map(|path| Bind::read_only(path).optional()),
        );

        Self {
            binds,
            tmpfs: vec![PathBuf::from("/tmp")],
        }
    }

    /// Whether `path` lies inside a bind or tmpfs destination.
    pub fn covers(&self, path: &Path) -> bool {
        self.binds
            .iter()
            .map(|bind| bind.destination.as_path())
            .chain(self.tmpfs.iter().map(PathBuf::as_path))
            .any(|destination| path.starts_with(destination))
    }
}

impl SandboxLayer for MountNamespace {
    fn name(&self) -> &'static str {
        "mount namespace"
    }

    fn apply(&self, state: &mut SandboxState) -> Result<Outcome, anyhow::Error> {
        // SAFETY: the sandbox helper is single-threaded, and a private mount namespace changes
        // nothing other threads could rely on.
        if let Err(err) = unsafe { unshare_unsafe(UnshareFlags::NEWNS) } {
            return Ok(Outcome::Skipped(format!(
                "mount namespaces are not available: {err}"
            )));
        }
        mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .context("failed to make the mount namespace private")?;

        let mut trees = Vec::with_capacity(self.binds.len());
        for bind in &self.binds {
            match open_tree(
                CWD,
                &bind.source,
                OpenTreeFlags::OPEN_TREE_CLONE
                    | OpenTreeFlags::OPEN_TREE_CLOEXEC
                    | OpenTreeFlags::AT_RECURSIVE,
            ) {
                Ok(tree) => trees.push((bind, tree)),
                Err(rustix::io::Errno::NOENT) if bind.optional => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to clone {}", bind.source.display()));
                }
            }
        }

        mount_tmpfs(Path::new(STAGING), c"mode=0755")
            .context("failed to mount the staging root")?;
        if let Err(err) = self.populate(&trees) {
            let _ = unmount(STAGING, UnmountFlags::DETACH);
            return Err(err);
        }

        rustix::process::chdir(STAGING).context("failed to enter the staging root")?;
        if let Err(err) = rustix::process::pivot_root(".", ".") {
            let _ = rustix::process::chdir("/");
            let _ = unmount(STAGING, UnmountFlags::DETACH);
            return Err(err).context("failed to pivot into the new root");
        }
        unmount(".", UnmountFlags::DETACH).context("failed to detach the host root")?;
        rustix::process::chdir("/").context("failed to enter the new root")?;
        state.confined = true;

        Ok(Outcome::Applied)
    }
}

impl MountNamespace {
    fn populate(&self, trees: &[(&Bind, OwnedFd)]) -> Result<(), anyhow::Error> {
        let mut mounted: Vec<&Path> = Vec::with_capacity(trees.len() + self.tmpfs.len());

        for (bind, tree) in trees {
            let target = staged(&bind.destination, &mounted)?;
            let is_dir = FileType::from_raw_mode(
                rustix::fs::fstat(tree)
                    .with_context(|| format!("failed to stat {}", bind.source.display()))?
                    .st_mode,
            ) == FileType::Directory;
            create_mountpoint(&target, is_dir)?;

            move_mount(
                tree,
                "",
                CWD,
                &target,
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
            )
            .with_context(|| format!("failed to mount {}", bind.destination.display()))?;
            if !bind.writable {
                mount_remount(&target, MountFlags::BIND | MountFlags::RDONLY, "").with_context(
                    || format!("failed to make {} read-only", bind.destination.display()),
                )?;
            }
            mounted.push(&bind.destination);
        }

        for path in &self.tmpfs {
            let target = staged(path, &mounted)?;
            create_mountpoint(&target, true)?;
            mount_tmpfs(&target, c"mode=1777")
                .with_context(|| format!("failed to mount a tmpfs on {}", path.display()))?;
            mounted.push(path);
        }

        Ok(())
    }
}

/// Where `destination` lives in the staging root.
fn staged(destination: &Path, mounted: &[&Path]) -> Result<PathBuf, anyhow::Error> {
    let Ok(relative) = destination.strip_prefix("/") else {
        bail!("{} is not an absolute path", destination.display());
    };
    if let Some(parent) = mounted
        .iter()
        .find(|parent| destination.starts_with(parent))
    {
        bail!(
            "{} lies inside the earlier mount {}",
            destination.display(),
            parent.display()
        );
    }

    Ok(Path::new(STAGING).join(relative))
}

fn create_mountpoint(target: &Path, is_dir: bool) -> Result<(), anyhow::Error> {
    let created = if is_dir {
        std::fs::create_dir_all(target)
    } else {
        target
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::File::create(target).map(drop))
    };

    created.with_context(|| format!("failed to create the mountpoint {}", target.display()))
}

fn mount_tmpfs(target: &Path, options: &CStr) -> rustix::io::Result<()> {
    rustix::mount::mount(
        "tmpfs",
        target,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        options,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{SandboxReport, SandboxUser, apply_lenient};
    use rustix::process::{geteuid, getgid, getuid};

    const ROOT_ENV: &str = "WINGS_MOUNT_NAMESPACE_TEST_ROOT";
    const MODE_ENV: &str = "WINGS_MOUNT_NAMESPACE_TEST_MODE";
    const ENTRY: &str = "sandbox::mount_namespace::tests::namespace_entry";

    fn user() -> SandboxUser {
        SandboxUser {
            uid: getuid().as_raw(),
            gid: getgid().as_raw(),
        }
    }

    fn missing(path: &Path) -> bool {
        matches!(path.try_exists(), Ok(false))
    }

    fn check_confined(root: &Path) {
        let data = root.join("data");
        let cache = root.join("cache");
        let namespace = MountNamespace {
            binds: vec![Bind::read_only(&data), Bind::writable(&cache)],
            tmpfs: vec![PathBuf::from("/tmp")],
        };

        let report = apply_lenient(&[&namespace], user());

        assert!(report.confined(), "{report:?}");
        assert_eq!(std::fs::read_to_string(data.join("file")).unwrap(), "data");
        assert!(std::fs::write(data.join("new"), "").is_err());
        std::fs::write(cache.join("written"), "cache").unwrap();
        assert!(missing(&root.join("outside").join("secret")));
        assert!(missing(Path::new("/proc")));
        assert!(missing(Path::new("/etc/shadow")));
        assert!(std::fs::read(data.join("link")).is_err());
    }

    fn assert_skipped(report: &SandboxReport, namespace: &MountNamespace) {
        assert!(!report.confined(), "{report:?}");
        assert!(report.applied.is_empty(), "{report:?}");
        assert!(
            report
                .skipped
                .iter()
                .any(|(name, reason)| name == namespace.name() && !reason.is_empty()),
            "{report:?}"
        );
    }

    fn check_failing(root: &Path) {
        let data = root.join("data");
        let secret = root.join("outside").join("secret");
        let absent = root.join("absent");

        for namespace in [
            MountNamespace {
                binds: vec![Bind::read_only(&data), Bind::read_only(data.join("sub"))],
                tmpfs: Vec::new(),
            },
            MountNamespace {
                binds: vec![Bind::read_only(&absent)],
                tmpfs: Vec::new(),
            },
        ] {
            let report = apply_lenient(&[&namespace], user());

            assert_skipped(&report, &namespace);
            assert_eq!(std::fs::read_to_string(&secret).unwrap(), "secret");
        }

        let namespace = MountNamespace {
            binds: vec![Bind::read_only(&data), Bind::read_only(&absent).optional()],
            tmpfs: Vec::new(),
        };
        let report = apply_lenient(&[&namespace], user());

        assert!(report.confined(), "{report:?}");
        assert_eq!(std::fs::read_to_string(data.join("file")).unwrap(), "data");
        assert!(missing(&secret));
    }

    #[test]
    #[ignore = "entry point for the mount namespace tests"]
    fn namespace_entry() {
        let (Ok(root), Ok(mode)) = (std::env::var(ROOT_ENV), std::env::var(MODE_ENV)) else {
            return;
        };

        match mode.as_str() {
            "confined" => check_confined(Path::new(&root)),
            "failing" => check_failing(Path::new(&root)),
            mode => panic!("unknown mode {mode}"),
        }
    }

    // outside /tmp, which the namespace mounts a tmpfs over
    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let data = dir.path().join("data");
        let secret = dir.path().join("outside").join("secret");
        std::fs::create_dir_all(data.join("sub")).unwrap();
        std::fs::create_dir(dir.path().join("cache")).unwrap();
        std::fs::create_dir(dir.path().join("outside")).unwrap();
        std::fs::write(data.join("file"), "data").unwrap();
        std::fs::write(&secret, "secret").unwrap();
        std::os::unix::fs::symlink(&secret, data.join("link")).unwrap();

        dir
    }

    fn run_in_child(root: &Path, mode: &str) -> bool {
        let Some(mut command) = crate::sandbox::entry_command(ENTRY) else {
            return false;
        };
        let output = command
            .env(ROOT_ENV, root)
            .env(MODE_ENV, mode)
            .output()
            .unwrap();
        crate::sandbox::assert_entry_passed(&output);

        true
    }

    // MountNamespace

    #[test]
    fn confines_the_view_to_the_binds() {
        if !geteuid().is_root() {
            return;
        }
        let dir = fixture();

        if run_in_child(dir.path(), "confined") {
            assert_eq!(
                std::fs::read_to_string(dir.path().join("cache").join("written")).unwrap(),
                "cache"
            );
        }
    }

    #[test]
    fn failing_bind_leaves_the_view_unchanged() {
        if !geteuid().is_root() {
            return;
        }
        let dir = fixture();

        run_in_child(dir.path(), "failing");
    }
}
