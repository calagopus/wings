use crate::server::bandwidth::limits::BandwidthLimits;
use anyhow::{bail, ensure};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(ToSchema, Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntimeKind {
    #[default]
    Auto,
    Gvisor,
    Kata,
}

impl ContainerRuntimeKind {
    /// `runsc` is the name `runsc install` registers. gVisor's own shim (`io.containerd.runsc.v1`)
    /// loses exit codes and non-tty output under docker.
    #[inline]
    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Gvisor => Some("runsc"),
            Self::Kata => Some("io.containerd.kata.v2"),
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    #[inline]
    pub const fn uses_host_kernel(self) -> bool {
        matches!(self, Self::Auto)
    }

    /// The memory and vcpus given at boot are kept until the next restart.
    #[inline]
    pub const fn has_fixed_size(self) -> bool {
        matches!(self, Self::Kata)
    }

    #[inline]
    pub const fn supports_cgroup_stats(self) -> bool {
        !matches!(self, Self::Kata)
    }

    #[inline]
    pub const fn supports_bandwidth_shaping(self) -> bool {
        !matches!(self, Self::Kata)
    }

    pub fn from_host_config(host_config: Option<&bollard::models::HostConfig>) -> Self {
        let runtime = host_config.and_then(|host_config| host_config.runtime.as_deref());

        [Self::Gvisor, Self::Kata]
            .into_iter()
            .find(|kind| kind.name() == runtime)
            .unwrap_or_default()
    }

    /// `podman` is `None` when the engine could not be identified.
    pub fn resolve(
        self,
        podman: Option<bool>,
        network_mode: &str,
    ) -> Result<Option<String>, anyhow::Error> {
        let Some(name) = self.name() else {
            return Ok(None);
        };

        match podman {
            Some(false) => {}
            Some(true) => bail!(
                "docker.container_runtime is not supported with podman, its docker api ignores the requested runtime - set it to auto and configure the runtime in containers.conf"
            ),
            None => bail!(
                "docker.container_runtime requires a known container engine, but its version could not be read"
            ),
        }
        ensure!(
            network_mode != "host" && !network_mode.starts_with("container:"),
            "docker.container_runtime {name} does not support the {network_mode} network mode"
        );

        Ok(Some(name.to_string()))
    }

    pub fn ensure_bandwidth(self, limits: BandwidthLimits) -> Result<(), anyhow::Error> {
        match self {
            Self::Auto => {}
            Self::Gvisor => ensure!(
                limits.download == 0,
                "download bandwidth limits have no effect on gVisor containers - remove the limit, or set docker.bandwidth.backend to disabled to run without it"
            ),
            Self::Kata => ensure!(
                !limits.is_limited(),
                "bandwidth limits are not supported on Kata containers - remove the limits, or set docker.bandwidth.backend to disabled to run without them"
            ),
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bollard::models::HostConfig;

    fn all_kinds() -> [ContainerRuntimeKind; 3] {
        match ContainerRuntimeKind::Auto {
            ContainerRuntimeKind::Auto
            | ContainerRuntimeKind::Gvisor
            | ContainerRuntimeKind::Kata => [
                ContainerRuntimeKind::Auto,
                ContainerRuntimeKind::Gvisor,
                ContainerRuntimeKind::Kata,
            ],
        }
    }

    // ContainerRuntimeKind
    #[test]
    fn only_known_kinds_can_be_configured() {
        for kind in ["auto", "gvisor", "kata"] {
            assert!(
                serde_saphyr::from_str::<ContainerRuntimeKind>(kind).is_ok(),
                "{kind}"
            );
        }
        for runtime in ["runc", "runsc", "io.containerd.kata.v2", "\"\""] {
            assert!(
                serde_saphyr::from_str::<ContainerRuntimeKind>(runtime).is_err(),
                "{runtime}"
            );
        }
    }

    // ContainerRuntimeKind::from_host_config
    #[test]
    fn every_kind_is_recovered_from_the_container_it_created() {
        for kind in all_kinds() {
            let host_config = HostConfig {
                runtime: kind.name().map(String::from),
                ..Default::default()
            };
            assert_eq!(
                ContainerRuntimeKind::from_host_config(Some(&host_config)),
                kind
            );
        }

        let runc = HostConfig {
            runtime: Some("runc".to_string()),
            ..Default::default()
        };
        assert_eq!(
            ContainerRuntimeKind::from_host_config(Some(&runc)),
            ContainerRuntimeKind::Auto
        );
        assert_eq!(
            ContainerRuntimeKind::from_host_config(None),
            ContainerRuntimeKind::Auto
        );
    }

    // ContainerRuntimeKind::resolve
    #[test]
    fn auto_never_requests_a_runtime_or_fails() {
        for podman in [None, Some(false), Some(true)] {
            for network_mode in ["bridge", "host", "container:abc", "pterodactyl_nw"] {
                assert_eq!(
                    ContainerRuntimeKind::Auto
                        .resolve(podman, network_mode)
                        .expect("auto should always resolve"),
                    None
                );
            }
        }
    }

    #[test]
    fn forced_runtimes_require_docker_and_an_isolated_network() {
        for kind in [ContainerRuntimeKind::Gvisor, ContainerRuntimeKind::Kata] {
            for network_mode in ["bridge", "pterodactyl_nw"] {
                assert_eq!(
                    kind.resolve(Some(false), network_mode)
                        .expect("docker should be accepted")
                        .as_deref(),
                    kind.name()
                );
                assert!(kind.resolve(Some(true), network_mode).is_err());
                assert!(kind.resolve(None, network_mode).is_err());
            }
            for network_mode in ["host", "container:abc"] {
                assert!(kind.resolve(Some(false), network_mode).is_err());
            }
        }
    }

    // ContainerRuntimeKind::ensure_bandwidth
    #[test]
    fn bandwidth_limits_a_runtime_cannot_enforce_are_rejected() {
        let accepted = |kind: ContainerRuntimeKind| {
            [(0, 0), (1, 0), (0, 1), (1, 1)].map(|(upload, download)| {
                kind.ensure_bandwidth(BandwidthLimits { upload, download })
                    .is_ok()
            })
        };

        assert_eq!(accepted(ContainerRuntimeKind::Auto), [true; 4]);
        assert_eq!(
            accepted(ContainerRuntimeKind::Gvisor),
            [true, true, false, false]
        );
        assert_eq!(
            accepted(ContainerRuntimeKind::Kata),
            [true, false, false, false]
        );
    }
}
