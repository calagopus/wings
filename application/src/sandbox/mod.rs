pub mod bounding_set;
pub mod chroot;
pub mod drop_user;
pub mod exec;
pub mod landlock;
pub mod mount_namespace;
pub mod privilege_lock;
pub mod rlimits;
pub mod user_namespace;

use serde::{Deserialize, Serialize};

pub const JEMALLOC_CONF_ENV: (&str, &str) = ("_RJEM_MALLOC_CONF", "background_thread:false");

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub struct SandboxUser {
    pub uid: u32,
    pub gid: u32,
}

pub enum Outcome {
    Applied,
    Skipped(String),
}

pub struct SandboxState {
    pub user: SandboxUser,
    /// Set by layers that confine the filesystem view.
    pub confined: bool,
    pub user_namespace: bool,
}

pub trait SandboxLayer {
    fn name(&self) -> &'static str;
    fn apply(&self, state: &mut SandboxState) -> Result<Outcome, anyhow::Error>;
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct SandboxReport {
    pub applied: Vec<String>,
    pub skipped: Vec<(String, String)>,
    confined: bool,
}

impl SandboxReport {
    #[inline]
    pub fn confined(&self) -> bool {
        self.confined
    }
}

/// Applies `layers` in order, failing on the first layer error.
pub fn apply(
    layers: &[&dyn SandboxLayer],
    user: SandboxUser,
) -> Result<SandboxReport, anyhow::Error> {
    run(layers, user, |layer, err| {
        Err(err.context(format!(
            "failed to apply the {} sandbox layer",
            layer.name()
        )))
    })
}

/// Applies `layers` in order, reporting a failed layer as skipped. Layers must leave the
/// process unchanged when they fail.
pub fn apply_lenient(layers: &[&dyn SandboxLayer], user: SandboxUser) -> SandboxReport {
    let report = run(layers, user, |_, err| {
        Ok(Outcome::Skipped(format!("{err:#}")))
    });

    report.unwrap_or_default()
}

fn run(
    layers: &[&dyn SandboxLayer],
    user: SandboxUser,
    mut on_error: impl FnMut(&dyn SandboxLayer, anyhow::Error) -> Result<Outcome, anyhow::Error>,
) -> Result<SandboxReport, anyhow::Error> {
    let mut state = SandboxState {
        user,
        confined: false,
        user_namespace: false,
    };
    let mut report = SandboxReport::default();

    for &layer in layers {
        let outcome = match layer.apply(&mut state) {
            Ok(outcome) => outcome,
            Err(err) => on_error(layer, err)?,
        };
        match outcome {
            Outcome::Applied => report.applied.push(layer.name().to_owned()),
            Outcome::Skipped(reason) => report.skipped.push((layer.name().to_owned(), reason)),
        }
    }
    report.confined = state.confined;

    Ok(report)
}

#[cfg(test)]
fn entry_command(entry: &str) -> Option<std::process::Command> {
    let exe = std::env::current_exe().unwrap();
    let supported = std::process::Command::new(&exe)
        .args(["--list", "--ignored", "--exact", entry])
        .output()
        .is_ok_and(|output| output.status.success());
    if !supported {
        eprintln!("skipping: the test binary cannot re-exec itself");
        return None;
    }

    let mut command = std::process::Command::new(exe);
    command
        .args([
            "--ignored",
            "--exact",
            entry,
            "--test-threads=1",
            "--nocapture",
        ])
        .env(JEMALLOC_CONF_ENV.0, JEMALLOC_CONF_ENV.1);

    Some(command)
}

#[cfg(test)]
fn assert_entry_passed(output: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
