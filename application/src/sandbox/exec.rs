use super::{
    JEMALLOC_CONF_ENV, SandboxLayer, SandboxReport, SandboxUser,
    bounding_set::BoundingSet,
    mount_namespace::{Bind, MountNamespace},
};
use anyhow::{Context, ensure};
use rustix::thread::CapabilitySet;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
        unix::{fs::PermissionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
};

pub const HELPER_ARG: &str = "__wings-sandbox";
const REQUEST_ENV: &str = "WINGS_SANDBOX_REQUEST";
const REPORT_FD_ENV: &str = "WINGS_SANDBOX_REPORT_FD";

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct SandboxRequest {
    pub mount_namespace: Option<MountNamespace>,
    /// Bits of the capabilities the program keeps, see [`BoundingSet`]. `None` keeps all.
    pub keep_capabilities: Option<u64>,
}

impl SandboxRequest {
    pub fn keep_capabilities(mut self, keep: CapabilitySet) -> Self {
        self.keep_capabilities = Some(keep.bits());
        self
    }
}

pub struct PendingReport {
    reader: std::io::PipeReader,
    writer: Option<std::io::PipeWriter>,
}

impl PendingReport {
    pub fn watch(mut self, label: &'static str) {
        drop(self.writer.take());

        tokio::task::spawn_blocking(move || {
            let mut report = Vec::new();
            if let Err(err) = self.reader.read_to_end(&mut report) {
                tracing::warn!("failed to read the {label} sandbox report: {err}");
                return;
            }
            let report: SandboxReport = match serde_json::from_slice(&report) {
                Ok(report) => report,
                Err(_) if report.is_empty() => {
                    tracing::warn!("{label} exited before reporting its sandbox");
                    return;
                }
                Err(err) => {
                    tracing::warn!("invalid {label} sandbox report: {err}");
                    return;
                }
            };

            if report.confined() {
                tracing::debug!(
                    applied = ?report.applied,
                    skipped = ?report.skipped,
                    "{label} sandbox"
                );
            } else {
                tracing::warn!(
                    applied = ?report.applied,
                    skipped = ?report.skipped,
                    "{label} runs without a filesystem sandbox"
                );
            }
        });
    }
}

pub fn command(
    program: impl Into<OsString>,
    request: &SandboxRequest,
) -> Result<(tokio::process::Command, PendingReport), anyhow::Error> {
    let (reader, writer) = std::io::pipe().context("failed to create the sandbox report pipe")?;
    let raw = writer.as_raw_fd();

    let mut command = tokio::process::Command::new("/proc/self/exe");
    command
        .arg(HELPER_ARG)
        .arg(program.into())
        .env(REQUEST_ENV, serde_json::to_string(request)?)
        .env(REPORT_FD_ENV, raw.to_string())
        .env(JEMALLOC_CONF_ENV.0, JEMALLOC_CONF_ENV.1);
    // SAFETY: inherit issues a single fcntl on an fd the PendingReport keeps open until after
    // the spawn, and neither allocates nor takes locks between fork and exec.
    unsafe {
        command.pre_exec(move || inherit(raw).map_err(Into::into));
    }

    Ok((
        command,
        PendingReport {
            reader,
            writer: Some(writer),
        },
    ))
}

fn inherit(fd: RawFd) -> rustix::io::Result<()> {
    // SAFETY: the PendingReport keeps the write end open until the child has exec'd.
    rustix::io::fcntl_setfd(
        unsafe { BorrowedFd::borrow_raw(fd) },
        rustix::io::FdFlags::empty(),
    )
}

pub fn helper_main(args: &[OsString]) -> i32 {
    match run_helper(args) {
        Ok(never) => match never {},
        Err(err) => {
            eprintln!("{err:#}");
            127
        }
    }
}

fn run_helper(args: &[OsString]) -> Result<std::convert::Infallible, anyhow::Error> {
    let [program, args @ ..] = args else {
        anyhow::bail!("the sandbox helper needs a program to run");
    };
    let fd: RawFd = std::env::var(REPORT_FD_ENV)
        .ok()
        .and_then(|fd| fd.parse().ok())
        .context("invalid sandbox report fd")?;
    ensure!(
        fd > 2,
        "the sandbox report fd collides with a standard stream"
    );
    // SAFETY: a borrow that only lives for this call, which also fails if the fd is not open
    // and keeps the program from inheriting it.
    rustix::io::fcntl_setfd(
        unsafe { BorrowedFd::borrow_raw(fd) },
        rustix::io::FdFlags::CLOEXEC,
    )
    .context("invalid sandbox report fd")?;
    // SAFETY: the parent passed this open fd for the helper to own, and nothing else in this
    // process refers to it.
    let report_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let request: SandboxRequest =
        serde_json::from_str(&std::env::var(REQUEST_ENV).context("missing sandbox request")?)
            .context("invalid sandbox request")?;

    let program = resolve(Path::new(program))
        .with_context(|| format!("failed to find {}", program.to_string_lossy()))?;
    let mount_namespace = request.mount_namespace.map(|mut mount_namespace| {
        if !mount_namespace.covers(&program) {
            mount_namespace.binds.push(Bind::read_only(&program));
        }
        mount_namespace
    });
    let bounding_set = request.keep_capabilities.map(|keep| BoundingSet {
        keep: CapabilitySet::from_bits_retain(keep),
    });

    let mut layers: Vec<&dyn SandboxLayer> = Vec::new();
    if let Some(mount_namespace) = &mount_namespace {
        layers.push(mount_namespace);
    }
    if let Some(bounding_set) = &bounding_set {
        layers.push(bounding_set);
    }
    let user = SandboxUser {
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    };
    let report = super::apply_lenient(&layers, user);

    std::fs::File::from(report_fd)
        .write_all(&serde_json::to_vec(&report)?)
        .context("failed to write the report")?;

    Err(std::process::Command::new(&program)
        .args(args)
        .env_remove(REQUEST_ENV)
        .env_remove(REPORT_FD_ENV)
        .env_remove(JEMALLOC_CONF_ENV.0)
        .exec())
    .with_context(|| format!("failed to run {}", program.display()))
}

fn resolve(program: &Path) -> Option<PathBuf> {
    if program.components().count() > 1 {
        return std::fs::canonicalize(program).ok();
    }

    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter_map(|directory| std::fs::canonicalize(directory.join(program)).ok())
        .find(|candidate| {
            std::fs::metadata(candidate).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{mem::ManuallyDrop, process::Output};

    const ARGS_ENV: &str = "WINGS_SANDBOX_TEST_ARGS";
    const ENTRY: &str = "sandbox::exec::tests::helper_entry";
    // dash only parses single-digit fds in redirections
    const REPORT_FD: RawFd = 9;

    #[test]
    #[ignore = "entry point for the sandbox helper tests"]
    fn helper_entry() {
        let Ok(args) = std::env::var(ARGS_ENV) else {
            return;
        };
        let args: Vec<OsString> = serde_json::from_str::<Vec<String>>(&args)
            .unwrap()
            .into_iter()
            .map(OsString::from)
            .collect();

        std::process::exit(helper_main(&args));
    }

    fn run_in_child(args: &[&str], request: &SandboxRequest) -> Option<(Output, Vec<u8>)> {
        let mut command = crate::sandbox::entry_command(ENTRY)?;
        let (mut reader, writer) = std::io::pipe().unwrap();
        let raw = writer.as_raw_fd();
        command
            .env(ARGS_ENV, serde_json::to_string(args).unwrap())
            .env(REQUEST_ENV, serde_json::to_string(request).unwrap())
            .env(REPORT_FD_ENV, REPORT_FD.to_string());
        // SAFETY: the hook only issues fcntl/dup2, and `writer` stays open until after the spawn.
        unsafe {
            command.pre_exec(move || {
                let writer = BorrowedFd::borrow_raw(raw);
                if raw == REPORT_FD {
                    rustix::io::fcntl_setfd(writer, rustix::io::FdFlags::empty())?;
                } else {
                    let mut target = ManuallyDrop::new(OwnedFd::from_raw_fd(REPORT_FD));
                    rustix::io::dup2(writer, &mut target)?;
                }
                Ok(())
            });
        }

        let child = command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(writer);
        let output = child.wait_with_output().unwrap();
        let mut report = Vec::new();
        reader.read_to_end(&mut report).unwrap();

        Some((output, report))
    }

    // helper_main

    #[test]
    fn runs_the_program_confined() {
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir_in("/var/tmp").unwrap();
        let work = dir.path().join("work");
        let secret = dir.path().join("secret");
        std::fs::create_dir(&work).unwrap();
        std::fs::write(&secret, "secret").unwrap();
        let mut namespace = MountNamespace::system();
        namespace.binds.push(Bind::writable(&work));
        let request = SandboxRequest {
            mount_namespace: Some(namespace),
            keep_capabilities: None,
        };
        let jemalloc = JEMALLOC_CONF_ENV.0;
        let script = format!(
            "echo \"argv=$1 $2\"\n\
             echo \"env=${{{REQUEST_ENV}-unset}} ${{{REPORT_FD_ENV}-unset}} ${{{jemalloc}-unset}}\"\n\
             if ( : >&{REPORT_FD} ) 2>/dev/null; then echo fd=inherited; else echo fd=closed; fi\n\
             if [ -e {secret} ]; then echo secret=visible; else echo secret=hidden; fi\n\
             echo written > {work}/written\n\
             exit 7",
            secret = secret.display(),
            work = work.display(),
        );

        let Some((output, report)) =
            run_in_child(&["/bin/sh", "-c", &script, "sh", "one", "two"], &request)
        else {
            return;
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        let context = format!("{stdout}{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.status.code(), Some(7), "{context}");
        for line in [
            "argv=one two",
            "env=unset unset unset",
            "fd=closed",
            "secret=hidden",
        ] {
            assert!(
                stdout.lines().any(|l| l.ends_with(line)),
                "{line}: {context}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(work.join("written")).unwrap(),
            "written\n"
        );
        let report: SandboxReport = serde_json::from_slice(&report).unwrap();
        assert!(report.confined(), "{report:?}");
    }

    #[test]
    fn missing_program_exits_127_without_report() {
        let Some((output, report)) = run_in_child(
            &["/nonexistent/wings-sandbox-test-program"],
            &SandboxRequest::default(),
        ) else {
            return;
        };

        assert_eq!(
            output.status.code(),
            Some(127),
            "{:?} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(report.is_empty());
    }
}
