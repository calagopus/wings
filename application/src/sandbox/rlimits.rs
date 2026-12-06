use super::{Outcome, SandboxLayer, SandboxState};
use anyhow::Context;
use rustix::process::{Resource, Rlimit, setrlimit};

/// Sets each resource's soft and hard limit to the given value.
pub struct Rlimits(pub &'static [(Resource, u64)]);

impl SandboxLayer for Rlimits {
    fn name(&self) -> &'static str {
        "resource limits"
    }

    fn apply(&self, _state: &mut SandboxState) -> Result<Outcome, anyhow::Error> {
        for &(resource, limit) in self.0 {
            setrlimit(
                resource,
                Rlimit {
                    current: Some(limit),
                    maximum: Some(limit),
                },
            )
            .with_context(|| format!("failed to set the {resource:?} limit"))?;
        }

        Ok(Outcome::Applied)
    }
}
