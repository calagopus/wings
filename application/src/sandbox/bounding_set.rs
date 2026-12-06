use super::{Outcome, SandboxLayer, SandboxState};
use anyhow::Context;
use rustix::thread::{
    CapabilitySet, CapabilitySets, capabilities, capability_is_in_bounding_set,
    remove_capability_from_bounding_set, set_capabilities,
};

pub struct BoundingSet {
    pub keep: CapabilitySet,
}

impl SandboxLayer for BoundingSet {
    fn name(&self) -> &'static str {
        "capability bounding set"
    }

    fn apply(&self, _state: &mut SandboxState) -> Result<Outcome, anyhow::Error> {
        let sets = capabilities(None).context("failed to read capabilities")?;
        if !sets.effective.contains(CapabilitySet::SETPCAP) {
            return Ok(Outcome::Skipped("CAP_SETPCAP is not available".to_string()));
        }

        for capability in CapabilitySet::all().difference(self.keep).iter() {
            if capability_is_in_bounding_set(capability).unwrap_or(false) {
                remove_capability_from_bounding_set(capability)
                    .with_context(|| format!("failed to drop {capability:?}"))?;
            }
        }
        set_capabilities(
            None,
            CapabilitySets {
                inheritable: CapabilitySet::empty(),
                ..sets
            },
        )
        .context("failed to clear the inheritable capabilities")?;

        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{SandboxUser, apply_lenient};

    const ENTRY_ENV: &str = "WINGS_BOUNDING_SET_TEST";
    const ENTRY: &str = "sandbox::bounding_set::tests::bounding_set_entry";

    #[test]
    #[ignore = "entry point for the bounding set tests"]
    fn bounding_set_entry() {
        if std::env::var_os(ENTRY_ENV).is_none() {
            return;
        }
        let sets = capabilities(None).unwrap();
        set_capabilities(
            None,
            CapabilitySets {
                inheritable: CapabilitySet::CHOWN | CapabilitySet::DAC_READ_SEARCH,
                ..sets
            },
        )
        .unwrap();
        let layer = BoundingSet {
            keep: CapabilitySet::DAC_READ_SEARCH,
        };

        let report = apply_lenient(&[&layer], SandboxUser { uid: 0, gid: 0 });

        assert_eq!(report.applied, [layer.name()], "{report:?}");
        for (name, capability) in CapabilitySet::all().iter_names() {
            assert_eq!(
                capability_is_in_bounding_set(capability).unwrap(),
                capability == CapabilitySet::DAC_READ_SEARCH,
                "{name}"
            );
        }
        assert!(capabilities(None).unwrap().inheritable.is_empty());
    }

    // BoundingSet

    #[test]
    fn keeps_only_the_listed_capabilities() {
        if !capabilities(None)
            .unwrap()
            .effective
            .contains(CapabilitySet::SETPCAP)
        {
            return;
        }
        let Some(mut command) = crate::sandbox::entry_command(ENTRY) else {
            return;
        };

        let output = command.env(ENTRY_ENV, "1").output().unwrap();

        crate::sandbox::assert_entry_passed(&output);
    }
}
