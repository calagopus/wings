use crate::{io::SafeSliceExt, server::resources::ResourceUsageWatchExt};
use bollard::errors::Error::DockerResponseServerError;
use futures::StreamExt;
use rand::distr::SampleString;
use std::{
    collections::HashMap,
    path::Path,
    pin::Pin,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncWriteExt, ReadBuf};

pub mod cgroup;
pub mod host_mounts;
#[cfg(unix)]
pub mod lxcfs;
pub mod runtime;

use runtime::ContainerRuntimeKind;

pub fn split_image_reference(image: &str) -> (&str, &str) {
    match image.rsplit_once(':') {
        Some((name, tag)) if !tag.is_empty() => {
            let colon_is_tag_sep = image.rfind('/').is_none_or(|slash| slash < name.len());
            if colon_is_tag_sep {
                (name, tag)
            } else {
                (image, "latest")
            }
        }
        _ => (image, "latest"),
    }
}

fn registry_matches(registry: &str, image: &str) -> bool {
    let registry = registry.trim_end_matches('/');
    let (registry_host, registry_path) = registry.split_once('/').unwrap_or((registry, ""));
    let Some((image_host, image_path)) = image.split_once('/') else {
        return false;
    };

    if registry_host.is_empty() || !registry_host.eq_ignore_ascii_case(image_host) {
        return false;
    }

    registry_path.is_empty()
        || image_path
            .strip_prefix(registry_path)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', ':', '@']))
}

pub fn registry_credentials(
    config: &crate::config::InnerConfig,
    image: &str,
) -> Option<bollard::auth::DockerCredentials> {
    config
        .docker
        .registries
        .iter()
        .filter(|(registry, _)| registry_matches(registry, image))
        .max_by_key(|(registry, _)| registry.len())
        .map(|(registry, config)| bollard::auth::DockerCredentials {
            username: Some(config.username.clone()),
            password: Some(config.password.clone()),
            serveraddress: Some(registry.clone()),
            ..Default::default()
        })
}

pub async fn connect(
    socket: &str,
    timeout: u64,
) -> Result<bollard::Docker, bollard::errors::Error> {
    let docker = if socket.starts_with("http://") || socket.starts_with("tcp://") {
        bollard::Docker::connect_with_http(socket, timeout, bollard::API_DEFAULT_VERSION)?
    } else {
        bollard::Docker::connect_with_local(socket, timeout, bollard::API_DEFAULT_VERSION)?
    };

    docker.negotiate_version().await
}

fn memory_reservation(resources: &bollard::models::Resources) -> Option<i64> {
    if cgroup::engine_unified() {
        None
    } else {
        resources.memory_reservation
    }
}

#[inline]
pub fn string_to_option(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn selinux_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();

    *ENABLED.get_or_init(|| Path::new("/sys/fs/selinux/enforce").exists())
}

fn is_kernel_filesystem(source: &str) -> bool {
    let source = Path::new(source);

    source.starts_with("/dev") || source.starts_with("/proc") || source.starts_with("/sys")
}

fn split_binds(
    mounts: Vec<bollard::models::Mount>,
    options: &[String],
) -> (Vec<bollard::models::Mount>, Option<Vec<String>>) {
    split_binds_with(mounts, selinux_enabled(), options)
}

fn split_binds_with(
    mounts: Vec<bollard::models::Mount>,
    relabel: bool,
    options: &[String],
) -> (Vec<bollard::models::Mount>, Option<Vec<String>>) {
    let options = options
        .iter()
        .map(|option| option.trim())
        .filter(|option| !option.is_empty())
        .collect::<Vec<_>>();

    if !relabel && options.is_empty() {
        return (mounts, None);
    }

    let mut binds = Vec::new();
    let mut structured = Vec::new();

    for mount in mounts {
        match (mount.source.as_deref(), mount.target.as_deref()) {
            (Some(source), Some(target)) if !is_kernel_filesystem(source) => {
                let mut bind_options = vec![if mount.read_only.unwrap_or(false) {
                    "ro"
                } else {
                    "rw"
                }];
                if relabel {
                    bind_options.push("z");
                }
                bind_options.extend(&options);

                binds.push(format!("{source}:{target}:{}", bind_options.join(",")));
            }
            _ => structured.push(mount),
        }
    }

    (structured, (!binds.is_empty()).then_some(binds))
}

#[cfg(target_os = "linux")]
fn nofile_ceiling(requested: u64) -> u64 {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let current = getrlimit(Resource::Nofile);
    let current_hard = current.maximum.unwrap_or(u64::MAX);
    if requested <= current_hard {
        return requested;
    }

    let probe = Rlimit {
        current: current.current,
        maximum: Some(requested),
    };

    match setrlimit(Resource::Nofile, probe) {
        Ok(()) => {
            setrlimit(Resource::Nofile, current).ok();

            requested
        }
        Err(_) => current_hard,
    }
}

#[cfg(not(target_os = "linux"))]
fn nofile_ceiling(requested: u64) -> u64 {
    requested
}

fn convert_ulimits(
    config: &crate::config::Config,
) -> Option<Vec<bollard::models::ResourcesUlimits>> {
    static WARNED_CLAMP: OnceLock<()> = OnceLock::new();

    let config = config.load();
    if config.docker.container_ulimits.is_empty() {
        return None;
    }

    Some(
        config
            .docker
            .container_ulimits
            .iter()
            .map(|ulimit| {
                let (mut soft, mut hard) = (ulimit.soft, ulimit.hard);
                if ulimit.name == "nofile" && hard > 0 {
                    let ceiling = nofile_ceiling(hard as u64) as i64;
                    if ceiling < hard {
                        if WARNED_CLAMP.set(()).is_ok() {
                            tracing::warn!(
                                "configured nofile ulimit {} exceeds what this host can set, clamping to {}",
                                hard,
                                ceiling
                            );
                        }

                        hard = ceiling;
                        soft = soft.min(ceiling);
                    }
                }

                bollard::models::ResourcesUlimits {
                    name: Some(ulimit.name.clone()),
                    soft: Some(soft),
                    hard: Some(hard),
                }
            })
            .collect(),
    )
}

fn convert_sysctls(
    config: &crate::config::Config,
    network_mode: &str,
) -> Option<HashMap<String, String>> {
    let config = config.load();
    if config.docker.container_sysctls.is_empty() {
        return None;
    }

    let foreign_netns = network_mode == "host" || network_mode.starts_with("container:");
    let sysctls: HashMap<String, String> = config
        .docker
        .container_sysctls
        .iter()
        .filter(|(key, _)| {
            if key.starts_with("net.") && foreign_netns {
                tracing::debug!(
                    sysctl = %key,
                    network_mode = %network_mode,
                    "skipping net sysctl, container shares a foreign network namespace"
                );

                return false;
            }

            true
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();

    if sysctls.is_empty() {
        None
    } else {
        Some(sysctls)
    }
}

enum HostBinding {
    Wildcard,
    Address(std::net::IpAddr),
    Unbound,
}

impl HostBinding {
    fn resolve(network: &crate::config::DockerNetwork, ip: std::net::IpAddr) -> Self {
        if network.disable_interface_binding {
            return Self::Wildcard;
        }

        if ip == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) {
            if network.ispn {
                return Self::Unbound;
            }

            return match network.interface.parse::<std::net::IpAddr>() {
                Ok(interface) if interface.is_unspecified() => Self::Wildcard,
                Ok(interface) => Self::Address(interface),
                Err(_) => Self::Wildcard,
            };
        }

        if ip.is_unspecified() {
            return Self::Wildcard;
        }

        Self::Address(ip)
    }

    fn collides_with(&self, host_ip: Option<&str>) -> bool {
        let address = match self {
            Self::Unbound => return false,
            Self::Wildcard => return true,
            Self::Address(address) => address,
        };

        match host_ip.and_then(|host_ip| host_ip.parse::<std::net::IpAddr>().ok()) {
            Some(host_ip) => host_ip.is_unspecified() || host_ip == *address,
            None => true,
        }
    }
}

pub(super) fn container_server(names: Option<&[String]>) -> Option<uuid::Uuid> {
    for name in names.unwrap_or_default() {
        let name = name.trim_start_matches('/');

        if let Ok(uuid) = name.parse::<uuid::Uuid>() {
            return Some(uuid);
        }

        if let Some((_, uuid)) = name.rsplit_once('.')
            && let Ok(uuid) = uuid.parse::<uuid::Uuid>()
        {
            return Some(uuid);
        }
    }

    None
}

pub(super) async fn container_name(
    config: &crate::config::Config,
    server: &super::super::Server,
) -> String {
    let cfg = server.configuration.read().await;

    if config.load().docker.server_name_in_container_name {
        let mut filtered = String::new();
        for c in cfg.meta.name.chars() {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                filtered.push(c);
            }
        }
        filtered.truncate(63 - 1 - 36);

        format!("{}.{}", filtered, cfg.uuid)
    } else {
        cfg.uuid.to_string()
    }
}

impl crate::server::configuration::ServerConfiguration {
    async fn convert_mounts(
        &self,
        config: &crate::config::Config,
        filesystem: &crate::server::filesystem::Filesystem,
        host_mounts: Option<&host_mounts::HostMountTable>,
    ) -> Vec<bollard::models::Mount> {
        self.mounts(config, filesystem)
            .await
            .into_iter()
            .map(|mount| bollard::models::Mount {
                typ: Some(bollard::plugin::MountType::BIND),
                target: Some(mount.target.into()),
                source: Some(host_mounts::translate_source(host_mounts, &mount.source)),
                read_only: Some(mount.read_only),
                ..Default::default()
            })
            .collect()
    }

    #[cfg(unix)]
    async fn convert_devices(
        &self,
        config: &crate::config::Config,
        host_mounts: Option<&host_mounts::HostMountTable>,
    ) -> Vec<bollard::models::DeviceMapping> {
        let mut devices = Vec::new();

        if self.container.kvm_passthrough_enabled {
            devices.push(bollard::models::DeviceMapping {
                path_on_host: Some("/dev/kvm".into()),
                path_in_container: Some("/dev/kvm".into()),
                cgroup_permissions: Some("rwm".into()),
            });
        }

        if !self.devices.is_empty() {
            let allowed = crate::server::configuration::AllowedDevices::load(config).await;

            for device in &self.devices {
                let source = match device.resolve_allowed_source(&allowed).await {
                    Ok(source) => source,
                    Err(err) => {
                        tracing::warn!(
                            server = %self.uuid,
                            "not binding device {} -> {}: {:#}",
                            device.source,
                            device.target,
                            err
                        );

                        continue;
                    }
                };

                devices.push(bollard::models::DeviceMapping {
                    path_on_host: Some(host_mounts::translate_source(
                        host_mounts,
                        &source.to_string_lossy(),
                    )),
                    path_in_container: Some(device.target.to_string()),
                    cgroup_permissions: Some(device.permissions.to_string()),
                });
            }
        }

        devices
    }

    fn convert_allocations_bindings(&self) -> bollard::models::PortMap {
        let mut map = HashMap::new();

        for (ip, ports) in &self.allocations.mappings {
            for port in ports {
                let binding = bollard::models::PortBinding {
                    host_ip: Some(ip.to_string()),
                    host_port: Some(port.to_string()),
                };

                if let Some(tcp_bindings) = map
                    .entry(format!("{port}/tcp"))
                    .or_insert_with(|| Some(Vec::new()))
                {
                    tcp_bindings.push(binding.clone());
                }

                if let Some(udp_bindings) = map
                    .entry(format!("{port}/udp"))
                    .or_insert_with(|| Some(Vec::new()))
                {
                    udp_bindings.push(binding);
                }
            }
        }

        map
    }

    fn convert_allocations_docker_bindings(
        &self,
        config: &crate::config::Config,
    ) -> bollard::models::PortMap {
        let config = config.load();
        let iface = &config.docker.network.interface;
        let mut map = self.convert_allocations_bindings();

        for binds in map.values_mut().flatten() {
            let mut i = 0;
            while i < binds.len() {
                let Some(binding) = binds.get_mut(i) else {
                    break;
                };
                if config.docker.network.disable_interface_binding {
                    binding.host_ip = None;
                }

                if binding.host_ip.as_deref() == Some("127.0.0.1") {
                    if config.docker.network.ispn {
                        binds.remove(i);

                        continue;
                    } else {
                        binding.host_ip = Some(iface.clone());
                    }
                }

                i += 1;
            }
        }

        map
    }

    fn convert_firewall_spec(
        &self,
        config: &crate::config::Config,
    ) -> crate::server::firewall::FirewallServerSpec {
        let config = config.load();
        let mut bindings = std::collections::BTreeSet::new();

        for (ip, ports) in &self.allocations.mappings {
            let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
                continue;
            };

            let ip = match HostBinding::resolve(&config.docker.network, ip) {
                HostBinding::Wildcard => None,
                HostBinding::Address(address) => Some(address),
                HostBinding::Unbound => continue,
            };

            for port in ports {
                bindings.insert(crate::server::firewall::FirewallBinding { ip, port: *port });
            }
        }

        let mut container_ports = std::collections::BTreeSet::new();
        for ports in self.allocations.mappings.values() {
            container_ports.extend(ports.iter().copied());
        }

        crate::server::firewall::FirewallServerSpec {
            server: self.uuid,
            bindings: bindings.into_iter().collect(),
            container_ports: container_ports.into_iter().collect(),
            container_ips: Vec::new(),
            rules: self.firewall.clone(),
            files: None,
        }
    }

    fn convert_allocations_exposed(&self) -> Vec<String> {
        let mut exposed = Vec::new();

        for ports in self.allocations.mappings.values() {
            for port in ports {
                exposed.push(format!("{port}/tcp"));
                exposed.push(format!("{port}/udp"));
            }
        }

        exposed
    }

    async fn container_config(
        &self,
        config: &crate::config::Config,
        client: &bollard::Docker,
        filesystem: &crate::server::filesystem::Filesystem,
        host_mounts: Option<&host_mounts::HostMountTable>,
    ) -> Result<bollard::plugin::ContainerCreateBody, anyhow::Error> {
        let mut labels = self.labels.clone();
        labels.insert("Service".into(), config.load().app_name.clone());
        labels.insert("ContainerType".into(), "server_process".into());

        let network_mode = if self.allocations.force_outgoing_ip
            && let Some(default) = &self.allocations.default
        {
            let network_name = format!("ip-{}", default.ip.replace('.', "-").replace(':', "--"));

            if client.inspect_network(&network_name, None).await.is_err()
                && let Err(err) = client
                    .create_network(bollard::plugin::NetworkCreateRequest {
                        name: network_name.to_string(),
                        driver: Some("bridge".to_string()),
                        enable_ipv6: Some(false),
                        internal: Some(false),
                        attachable: Some(false),
                        ingress: Some(false),
                        options: Some(HashMap::from([
                            ("encryption".to_string(), "false".to_string()),
                            (
                                "com.docker.network.bridge.default_bridge".to_string(),
                                "false".to_string(),
                            ),
                            (
                                "com.docker.network.host_ipv4".to_string(),
                                default.ip.to_string(),
                            ),
                            (
                                "com.docker.network.driver.mtu".to_string(),
                                config.load().docker.network.network_mtu.to_string(),
                            ),
                        ])),
                        ..Default::default()
                    })
                    .await
            {
                tracing::error!(
                    server = %self.uuid,
                    "failed to create container network {}: {}",
                    network_name,
                    err
                );
            }

            network_name
        } else {
            config.load().docker.network.mode.clone()
        };

        let runtime_kind = config.load().docker.container_runtime;
        let runtime = runtime_kind.resolve(ENGINE_PODMAN.get().copied(), &network_mode)?;

        let resources = self.convert_container_resources(config);
        let sysctls = convert_sysctls(config, &network_mode);

        if runtime_kind.has_fixed_size()
            && (self.build.memory_limit <= 0 || self.build.cpu_limit <= 0)
        {
            tracing::warn!(
                server = %self.uuid,
                "server has no memory or cpu limit, its VM is sized by default_memory and default_vcpus of the runtime configuration instead"
            );
        }

        if resources.blkio_weight.is_some() && !cgroup::io_weight_effective() {
            static WARNED_IO_WEIGHT: OnceLock<()> = OnceLock::new();

            if WARNED_IO_WEIGHT.set(()).is_ok() {
                tracing::warn!(
                    server = %self.uuid,
                    "io weights are configured, but no io scheduler on this host enforces them (needs bfq or an iocost model) - they will have no effect"
                );
            }
        }

        #[cfg_attr(not(unix), allow(unused_mut))]
        let (mut mounts, binds) = split_binds(
            self.convert_mounts(config, filesystem, host_mounts).await,
            &config.load().docker.mount_options,
        );

        #[cfg(unix)]
        if config.load().docker.lxcfs.enabled && runtime_kind.uses_host_kernel() {
            let directory = {
                let config = config.load();
                config.docker.lxcfs.directory.as_path(&config)
            };

            match lxcfs::mounts(&directory, host_mounts.is_none()) {
                Ok(lxcfs_mounts) => mounts.extend(lxcfs_mounts),
                Err(err) => tracing::warn!(
                    server = %self.uuid,
                    "not mounting lxcfs into the container: {:#}",
                    err
                ),
            }
        }

        Ok(bollard::plugin::ContainerCreateBody {
            exposed_ports: Some(self.convert_allocations_exposed()),
            host_config: Some(bollard::plugin::HostConfig {
                runtime,
                memory: resources.memory,
                memory_reservation: memory_reservation(&resources),
                memory_swap: resources.memory_swap,
                cpu_quota: resources.cpu_quota,
                cpu_period: resources.cpu_period,
                cpuset_cpus: resources.cpuset_cpus,
                cpuset_mems: resources.cpuset_mems,
                pids_limit: resources.pids_limit,
                blkio_weight: resources.blkio_weight,
                oom_kill_disable: resources.oom_kill_disable,
                shm_size: match config.load().docker.shm_size.as_bytes() {
                    0 => None,
                    size => Some(size as i64),
                },

                port_bindings: Some(self.convert_allocations_docker_bindings(config)),
                mounts: Some(mounts),
                binds,
                #[cfg(unix)]
                devices: Some(self.convert_devices(config, host_mounts).await),
                network_mode: Some(network_mode),
                dns: Some(config.load().docker.network.dns.clone()),
                dns_options: Some(config.load().docker.network.dns_options.clone()),
                tmpfs: Some(HashMap::from([
                    (
                        "/tmp".to_string(),
                        format!(
                            "rw,exec,nosuid,size={}M",
                            config.load().docker.tmpfs_size.as_mib()
                        ),
                    ),
                    (
                        format!(
                            "{}/{}",
                            crate::server::configuration::CONTAINER_ROOT,
                            crate::server::filesystem::trash::TRASH_DIRECTORY
                        ),
                        trash_tmpfs_options().to_string(),
                    ),
                ])),
                log_config: Some(bollard::plugin::HostConfigLogConfig {
                    typ: Some(config.load().docker.log_config.r#type.clone()),
                    config: Some(
                        config
                            .load()
                            .docker
                            .log_config
                            .config
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                    ),
                }),
                security_opt: Some(self.security_opt(config)?),
                ulimits: convert_ulimits(config),
                sysctls,
                cap_drop: Some(vec![
                    "setpcap".to_string(),
                    "mknod".to_string(),
                    "audit_write".to_string(),
                    "net_raw".to_string(),
                    "dac_override".to_string(),
                    "fowner".to_string(),
                    "fsetid".to_string(),
                    "net_bind_service".to_string(),
                    "sys_chroot".to_string(),
                    "setfcap".to_string(),
                    "sys_ptrace".to_string(),
                ]),
                userns_mode: string_to_option(&config.load().docker.userns_mode),
                readonly_rootfs: Some(true),
                ..Default::default()
            }),
            hostname: Some(self.uuid.to_string()),
            domainname: string_to_option(&config.load().docker.domainname),
            entrypoint: self.entrypoint.clone(),
            image: Some(self.container.image.trim_end_matches('~').to_string()),
            env: Some(self.environment(config)),
            user: Some(if config.load().system.user.rootless.enabled {
                let config = config.load();

                format!(
                    "{}:{}",
                    config.system.user.rootless.container_uid,
                    config.system.user.rootless.container_gid
                )
            } else {
                let config = config.load();

                format!("{}:{}", config.system.user.uid, config.system.user.gid)
            }),
            labels: Some(labels),
            attach_stdin: Some(true),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            open_stdin: Some(true),
            tty: Some(true),
            ..Default::default()
        })
    }

    fn container_update_config(
        &self,
        config: &crate::config::Config,
    ) -> bollard::plugin::ContainerUpdateBody {
        let resources = self.convert_container_resources(config);

        bollard::plugin::ContainerUpdateBody {
            memory: resources.memory,
            memory_reservation: memory_reservation(&resources),
            memory_swap: resources.memory_swap,
            cpu_quota: resources.cpu_quota,
            cpu_period: resources.cpu_period,
            cpuset_cpus: resources.cpuset_cpus,
            cpuset_mems: resources.cpuset_mems,
            pids_limit: resources.pids_limit,
            blkio_weight: resources.blkio_weight,
            oom_kill_disable: resources.oom_kill_disable,
            ..Default::default()
        }
    }

    pub(super) fn installer_resources(
        &self,
        config: &crate::config::Config,
    ) -> bollard::models::Resources {
        let mut resources = self.convert_container_resources(config);

        let config = config.load();
        let installer_limits = &config.docker.installer_limits;

        if resources
            .memory_reservation
            .is_some_and(|m| m > 0 && m < installer_limits.memory.as_bytes() as i64)
        {
            resources.memory = None;
            resources.memory_reservation = Some(installer_limits.memory.as_bytes() as i64);
            resources.memory_swap = None;
        }

        let floor = installer_limits.cpu as i64 * config.docker.cpu_period_us() / 100;
        if resources.cpu_quota.is_some_and(|c| c > 0 && c < floor) {
            resources.cpu_quota = Some(floor);
        }

        resources
    }

    fn security_opt(
        &self,
        config: &crate::config::Config,
    ) -> Result<Vec<String>, serde_json::Error> {
        let config = config.load();

        let mut security_opt = Vec::new();
        if !config
            .docker
            .container_no_new_privileges_whitelist
            .contains(&self.uuid)
        {
            security_opt.push("no-new-privileges".to_string());
        }
        if config.docker.container_apply_seccomp {
            let mut seccomp = crate::server::configuration::seccomp::Seccomp::default();
            if config
                .docker
                .container_namespaces_whitelist
                .contains(&self.uuid)
            {
                seccomp.allow_names(crate::server::configuration::seccomp::NAMESPACE_SYSCALLS);
            }

            security_opt.push(
                seccomp
                    .remove_names(
                        &self.container.seccomp.remove_allowed,
                        crate::server::configuration::seccomp::Action::Allow,
                    )
                    .to_string()?,
            );
        }
        if let Some(profile) = string_to_option(&config.docker.container_apparmor_profile) {
            security_opt.push(format!("apparmor={profile}"));
        }

        Ok(security_opt)
    }
}

/// An empty read-only mount hiding the host-side trash directory from the container.
const TRASH_TMPFS_OPTIONS: &str = "ro,nosuid,nodev,noexec,size=4k";
/// Podman copies the shadowed directory into a tmpfs by default, which fills the 4k mount
/// and exposes the trash; docker rejects `notmpcopyup`. (tldr: I hate podman.)
const PODMAN_TRASH_TMPFS_OPTIONS: &str = "ro,nosuid,nodev,noexec,size=4k,notmpcopyup";

static ENGINE_PODMAN: OnceLock<bool> = OnceLock::new();

pub fn set_engine_podman(podman: bool) {
    let _ = ENGINE_PODMAN.set(podman);
}

pub fn engine_podman() -> bool {
    ENGINE_PODMAN.get().copied().unwrap_or(false)
}

pub fn trash_tmpfs_options() -> &'static str {
    if engine_podman() {
        PODMAN_TRASH_TMPFS_OPTIONS
    } else {
        TRASH_TMPFS_OPTIONS
    }
}

const TRANSIENT_JSON_ATTEMPTS: u32 = 4;
const TRANSIENT_JSON_BACKOFF: std::time::Duration = std::time::Duration::from_millis(50);
const REMOVAL_IN_PROGRESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const REMOVAL_IN_PROGRESS_POLL: std::time::Duration = std::time::Duration::from_millis(250);

#[inline]
fn is_transient_json_error(err: &bollard::errors::Error) -> bool {
    matches!(
        err,
        bollard::errors::Error::JsonDataError { .. }
            | bollard::errors::Error::JsonSerdeError { .. }
    )
}

trait DockerExt {
    async fn list_containers_settled(
        &self,
        options: Option<bollard::query_parameters::ListContainersOptions>,
    ) -> Result<Vec<bollard::models::ContainerSummary>, bollard::errors::Error>;

    async fn inspect_container_settled(
        &self,
        container_id: &str,
        options: Option<bollard::query_parameters::InspectContainerOptions>,
    ) -> Result<bollard::models::ContainerInspectResponse, bollard::errors::Error>;

    async fn remove_container_forgiving(
        &self,
        container_id: &str,
    ) -> Result<(), bollard::errors::Error>;

    async fn write_cfs_burst(&self, container_id: &str, multiple: f64);
    async fn apply_cfs_burst(&self, container_id: &str, config: &crate::config::Config);
    async fn clear_cfs_burst(&self, container_id: &str);
}

impl DockerExt for bollard::Docker {
    async fn list_containers_settled(
        &self,
        options: Option<bollard::query_parameters::ListContainersOptions>,
    ) -> Result<Vec<bollard::models::ContainerSummary>, bollard::errors::Error> {
        for attempt in 1..TRANSIENT_JSON_ATTEMPTS {
            match self.list_containers(options.clone()).await {
                Err(err) if is_transient_json_error(&err) => {
                    tracing::debug!(
                        "container list returned an unparseable state, retrying ({}/{}): {}",
                        attempt,
                        TRANSIENT_JSON_ATTEMPTS,
                        err
                    );

                    tokio::time::sleep(TRANSIENT_JSON_BACKOFF * attempt).await;
                }
                result => return result,
            }
        }

        self.list_containers(options).await
    }

    async fn inspect_container_settled(
        &self,
        container_id: &str,
        options: Option<bollard::query_parameters::InspectContainerOptions>,
    ) -> Result<bollard::models::ContainerInspectResponse, bollard::errors::Error> {
        for attempt in 1..TRANSIENT_JSON_ATTEMPTS {
            match self.inspect_container(container_id, options.clone()).await {
                Err(err) if is_transient_json_error(&err) => {
                    tracing::debug!(
                        container = %container_id,
                        "container inspect returned an unparseable state, retrying ({}/{}): {}",
                        attempt,
                        TRANSIENT_JSON_ATTEMPTS,
                        err
                    );

                    tokio::time::sleep(TRANSIENT_JSON_BACKOFF * attempt).await;
                }
                result => return result,
            }
        }

        self.inspect_container(container_id, options).await
    }

    async fn remove_container_forgiving(
        &self,
        container_id: &str,
    ) -> Result<(), bollard::errors::Error> {
        let result = self
            .remove_container(
                container_id,
                Some(bollard::query_parameters::RemoveContainerOptions {
                    v: true,
                    force: true,
                    ..Default::default()
                }),
            )
            .await;

        match result {
            Ok(()) => Ok(()),
            Err(DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(()),
            Err(
                err @ DockerResponseServerError {
                    status_code: 409, ..
                },
            ) => {
                // with force=true a 409 means another removal is in flight; the container may still report
                // running while it is being killed, and only turns dead if that removal fails
                let deadline = tokio::time::Instant::now() + REMOVAL_IN_PROGRESS_TIMEOUT;

                while tokio::time::Instant::now() < deadline {
                    match self.inspect_container_settled(container_id, None).await {
                        Err(DockerResponseServerError {
                            status_code: 404, ..
                        }) => return Ok(()),
                        Ok(inspect)
                            if inspect.state.as_ref().and_then(|state| state.status)
                                != Some(bollard::plugin::ContainerStateStatusEnum::DEAD) =>
                        {
                            tokio::time::sleep(REMOVAL_IN_PROGRESS_POLL).await;
                        }
                        _ => return Err(err),
                    }
                }

                Err(err)
            }
            Err(err) => match self.inspect_container_settled(container_id, None).await {
                Err(DockerResponseServerError {
                    status_code: 404, ..
                }) => {
                    tracing::debug!(
                        container = %container_id,
                        "container removal reported an error but the container is gone, treating as removed: {}",
                        err
                    );

                    Ok(())
                }
                _ => Err(err),
            },
        }
    }

    async fn write_cfs_burst(&self, container_id: &str, multiple: f64) {
        for attempt in 0..2 {
            let inspect = match self.inspect_container_settled(container_id, None).await {
                Ok(inspect) => inspect,
                Err(err) => {
                    tracing::debug!(
                        container = %container_id,
                        "failed to inspect container for cfs burst: {}",
                        err
                    );

                    return;
                }
            };

            let Some(pid) = inspect
                .state
                .and_then(|state| state.pid)
                .filter(|pid| *pid > 0)
            else {
                return;
            };

            match cgroup::CpuCgroup::write_process_burst(pid, multiple) {
                cgroup::BurstOutcome::CgroupGone if attempt == 0 => continue,
                _ => return,
            }
        }
    }

    async fn apply_cfs_burst(&self, container_id: &str, config: &crate::config::Config) {
        let burst = config.load().docker.cfs_burst;

        if burst.enabled {
            self.write_cfs_burst(container_id, burst.multiple).await;
        }
    }

    async fn clear_cfs_burst(&self, container_id: &str) {
        self.write_cfs_burst(container_id, 0.0).await;
    }
}

pub struct DockerExecutor {
    docker: Arc<bollard::Docker>,
    app_config: Arc<crate::config::Config>,
    firewall: Arc<dyn crate::server::firewall::FirewallBackend>,
    bandwidth: Arc<crate::server::bandwidth::Bandwidth>,
    stats_sampler: Arc<cgroup::StatsSampler>,
    host_mounts: OnceLock<Option<host_mounts::HostMountTable>>,
    host_gateway: OnceLock<Option<std::net::IpAddr>>,
}

impl DockerExecutor {
    pub fn new(
        docker: Arc<bollard::Docker>,
        app_config: Arc<crate::config::Config>,
        firewall: Arc<dyn crate::server::firewall::FirewallBackend>,
        bandwidth: Arc<crate::server::bandwidth::Bandwidth>,
    ) -> Self {
        Self {
            docker,
            app_config,
            firewall,
            bandwidth,
            stats_sampler: Arc::new(cgroup::StatsSampler::default()),
            host_mounts: OnceLock::new(),
            host_gateway: OnceLock::new(),
        }
    }

    /// Id and inspect of the container wings itself runs in, used by the
    /// firewall to pick a working backend and exempt wings's own connections
    /// to servers. `None` when wings is not running in a container, or when
    /// its own container cannot be found.
    pub async fn own_container(
        docker: &bollard::Docker,
    ) -> Option<(String, bollard::models::ContainerInspectResponse)> {
        if !std::path::Path::new("/.dockerenv").exists() && std::env::var("OCI_CONTAINER").is_err()
        {
            return None;
        }

        match host_mounts::HostMountTable::own_container_inspect(docker).await {
            Ok(own_container) => Some(own_container),
            Err(err) => {
                tracing::warn!("failed to inspect own container: {err:#}");

                None
            }
        }
    }

    #[inline]
    pub fn endpoint_ips(
        inspect: &bollard::models::ContainerInspectResponse,
    ) -> Vec<std::net::IpAddr> {
        ContainerFirewallState::endpoint_ips(inspect)
    }

    fn firewall_file_access(
        server: &Arc<super::super::InnerServer>,
    ) -> crate::server::firewall::sets::FirewallFileAccess {
        crate::server::firewall::sets::FirewallFileAccess {
            filesystem: (*server.filesystem).clone(),
            notifier: Some(server.filesystem.server_notifier().clone()),
            server: Some(Arc::downgrade(server)),
        }
    }

    fn installer_host_config(
        &self,
        server_base: &str,
        resources: bollard::models::Resources,
        staging_dir: &std::path::Path,
        staging_target: &str,
        security_opt: Vec<String>,
        mask_trash: bool,
    ) -> Result<bollard::plugin::HostConfig, anyhow::Error> {
        let config = self.app_config.load();
        let runtime_kind = config.docker.container_runtime;
        let runtime =
            runtime_kind.resolve(ENGINE_PODMAN.get().copied(), &config.docker.network.mode)?;
        let (mounts, binds) = split_binds(
            vec![
                bollard::plugin::Mount {
                    typ: Some(bollard::plugin::MountType::BIND),
                    source: Some(host_mounts::translate_source(
                        self.host_mounts(),
                        server_base,
                    )),
                    target: Some("/mnt/server".to_string()),
                    ..Default::default()
                },
                bollard::plugin::Mount {
                    typ: Some(bollard::plugin::MountType::BIND),
                    source: Some(host_mounts::translate_source(
                        self.host_mounts(),
                        &staging_dir.to_string_lossy(),
                    )),
                    target: Some(staging_target.to_string()),
                    ..Default::default()
                },
            ],
            &config.docker.mount_options,
        );

        let memory = if runtime_kind.has_fixed_size() {
            resources.memory.or(resources.memory_reservation)
        } else {
            resources.memory
        };

        Ok(bollard::plugin::HostConfig {
            runtime,
            memory,
            memory_reservation: memory_reservation(&resources),
            memory_swap: resources.memory_swap,
            cpu_quota: resources.cpu_quota,
            cpu_period: resources.cpu_period,
            cpuset_cpus: resources.cpuset_cpus,
            cpuset_mems: resources.cpuset_mems,
            pids_limit: resources.pids_limit,
            blkio_weight: resources.blkio_weight,
            oom_kill_disable: resources.oom_kill_disable,
            mounts: Some(mounts),
            binds,
            network_mode: Some(config.docker.network.mode.clone()),
            dns: Some(config.docker.network.dns.clone()),
            dns_options: Some(config.docker.network.dns_options.clone()),
            tmpfs: Some({
                let mut tmpfs = HashMap::from([(
                    "/tmp".to_string(),
                    format!("rw,exec,nosuid,size={}M", config.docker.tmpfs_size.as_mib()),
                )]);
                if mask_trash {
                    tmpfs.insert(
                        format!(
                            "/mnt/server/{}",
                            crate::server::filesystem::trash::TRASH_DIRECTORY
                        ),
                        trash_tmpfs_options().to_string(),
                    );
                }

                tmpfs
            }),
            log_config: Some(bollard::plugin::HostConfigLogConfig {
                typ: Some(config.docker.log_config.r#type.clone()),
                config: Some(
                    config
                        .docker
                        .log_config
                        .config
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                ),
            }),
            security_opt: Some(security_opt),
            userns_mode: string_to_option(&config.docker.userns_mode),
            ..Default::default()
        })
    }

    #[inline]
    fn host_mounts(&self) -> Option<&host_mounts::HostMountTable> {
        self.host_mounts.get().and_then(Option::as_ref)
    }

    /// Returns the host gateway address to route through when wings itself is
    /// running inside a container. `None` means wings is running on the host (or
    /// the gateway could not be determined), in which case the game server's
    /// internal docker network IP is reachable directly.
    #[inline]
    fn host_gateway(&self) -> Option<std::net::IpAddr> {
        *self.host_gateway.get_or_init(Self::detect_host_gateway)
    }

    #[cfg(target_os = "linux")]
    fn detect_host_gateway() -> Option<std::net::IpAddr> {
        // Only reroute when wings is running inside a container. On the host the
        // default route points at the LAN router, which must never receive game
        // server traffic.
        if !Path::new("/.dockerenv").exists() {
            return None;
        }

        let routes = std::fs::read_to_string("/proc/net/route").ok()?;
        for line in routes.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let _iface = fields.next()?;
            let destination = fields.next()?;
            let gateway = fields.next()?;

            // The default route has a zero destination and a non-zero gateway.
            // Both fields are little-endian hex of the raw IPv4 address.
            if destination == "00000000" && gateway != "00000000" {
                let raw = u32::from_str_radix(gateway, 16).ok()?;
                return Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    raw.to_le_bytes(),
                )));
            }
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    fn detect_host_gateway() -> Option<std::net::IpAddr> {
        None
    }

    async fn image_exists(&self, image: &str) -> bool {
        self.docker
            .list_images(Some(bollard::query_parameters::ListImagesOptions {
                all: true,
                filters: Some(HashMap::from([(
                    "reference".to_string(),
                    vec![image.to_string()],
                )])),
                ..Default::default()
            }))
            .await
            .is_ok_and(|images| !images.is_empty())
    }

    async fn pull_image(
        &self,
        image: &str,
        server: &super::super::Server,
        quiet: bool,
    ) -> Result<(), anyhow::Error> {
        if image.ends_with('~') {
            return Ok(());
        }

        let (image_name, tag) = split_image_reference(image);

        let pull_cache = {
            type InnerMap = HashMap<
                compact_str::CompactString,
                Arc<tokio::sync::Mutex<Option<std::time::Instant>>>,
            >;
            static IMAGE_PULL_CACHE: OnceLock<Arc<parking_lot::Mutex<InnerMap>>> = OnceLock::new();

            IMAGE_PULL_CACHE.get_or_init(|| {
                let cache = Arc::new(parking_lot::Mutex::new(HashMap::new()));

                tokio::spawn({
                    let cache = Arc::clone(&cache);
                    let config = Arc::clone(&self.app_config);

                    async move {
                        loop {
                            tokio::time::sleep(std::time::Duration::from_secs(60)).await;

                            let mut cache = cache.lock();
                            let duration = config.load().docker.registry_image_fetch_cache.duration;
                            cache.retain(
                                |_,
                                 timestamp: &mut Arc<
                                    tokio::sync::Mutex<Option<std::time::Instant>>,
                                >| {
                                    match timestamp.try_lock() {
                                        Ok(timestamp) => timestamp
                                            .is_some_and(|t| t.elapsed().as_secs() < duration),
                                        Err(_) => true,
                                    }
                                },
                            );
                        }
                    }
                });

                cache
            })
        };

        let cache_config = self.app_config.load().docker.registry_image_fetch_cache;

        let registry_auth = registry_credentials(&self.app_config.load(), image);

        if cache_config.background_refresh && self.image_exists(image).await {
            let entry = {
                let mut cache = pull_cache.lock();
                Arc::clone(cache.entry(image.into()).or_default())
            };

            if let Ok(mut last_pull) = entry.try_lock_owned() {
                let stale = !cache_config.enabled
                    || last_pull.is_none_or(|pulled_at| {
                        pulled_at.elapsed().as_secs() >= cache_config.duration
                    });

                if stale {
                    let docker = Arc::clone(&self.docker);
                    let image_name = image_name.to_string();
                    let tag = tag.to_string();

                    tokio::spawn(async move {
                        let mut stream = docker.create_image(
                            Some(bollard::query_parameters::CreateImageOptions {
                                from_image: Some(image_name.clone()),
                                tag: Some(tag),
                                ..Default::default()
                            }),
                            None,
                            registry_auth,
                        );

                        while let Some(status) = stream.next().await {
                            if let Err(err) = status {
                                tracing::debug!(
                                    image = %image_name,
                                    "background image refresh failed: {}",
                                    err
                                );

                                return;
                            }
                        }

                        *last_pull = Some(std::time::Instant::now());

                        tracing::debug!(image = %image_name, "background image refresh finished");
                    });
                }
            }

            tracing::debug!(
                server = %server.uuid,
                image = %image_name,
                "image exists locally, starting from it and refreshing in the background"
            );

            return Ok(());
        }

        let mut last_pull = if cache_config.enabled {
            let entry = {
                let mut cache = pull_cache.lock();
                Arc::clone(cache.entry(image.into()).or_default())
            };

            Some(entry.lock_owned().await)
        } else {
            None
        };

        if let Some(guard) = &last_pull
            && let Some(pulled_at) = **guard
            && pulled_at.elapsed().as_secs() < cache_config.duration
            && self.image_exists(image).await
        {
            tracing::debug!(
                server = %server.uuid,
                image = %image_name,
                "image pull skipped, cached as recently pulled"
            );

            return Ok(());
        }

        if !quiet {
            server.log_daemon_with_prelude(
                "Pulling Docker container image, this could take a few minutes to complete...",
            );
        }

        let mut stream = self.docker.create_image(
            Some(bollard::query_parameters::CreateImageOptions {
                from_image: Some(image_name.to_string()),
                tag: Some(tag.to_string()),
                ..Default::default()
            }),
            None,
            registry_auth,
        );

        while let Some(status) = stream.next().await {
            match status {
                Ok(info) => {
                    if let Some(id) = &info.id {
                        match info.status.as_deref().map(str::to_lowercase).as_deref() {
                            Some("downloading") => {
                                if let Some(ref detail) = info.progress_detail {
                                    server
                                        .websocket
                                        .send(
                                            super::super::websocket::WebsocketMessage::builder(
                                                super::super::websocket::WebsocketEvent::ServerImagePullProgress,
                                            )
                                            .arg(id.clone())
                                            .structured_arg(crate::models::PullProgress {
                                                status: crate::models::PullProgressStatus::Pulling,
                                                bytes_processed: detail.current.unwrap_or_default(),
                                                bytes_total: detail.total.unwrap_or_default(),
                                            })
                                            .build(),
                                        )
                                        .ok();
                                }
                            }
                            Some("extracting") => {
                                if let Some(ref detail) = info.progress_detail {
                                    server
                                        .websocket
                                        .send(
                                            super::super::websocket::WebsocketMessage::builder(
                                                super::super::websocket::WebsocketEvent::ServerImagePullProgress,
                                            )
                                            .arg(id.clone())
                                            .structured_arg(crate::models::PullProgress {
                                                status: crate::models::PullProgressStatus::Extracting,
                                                bytes_processed: detail.current.unwrap_or_default(),
                                                bytes_total: detail.total.unwrap_or_default(),
                                            })
                                            .build(),
                                        )
                                        .ok();
                                }
                            }
                            Some("download complete") | Some("pull complete") => {
                                server
                                    .websocket
                                    .send(
                                        super::super::websocket::WebsocketMessage::builder(
                                            super::super::websocket::WebsocketEvent::ServerImagePullCompleted,
                                        )
                                        .arg(id.clone())
                                        .build(),
                                    )
                                    .ok();
                            }
                            _ => {}
                        }
                    }

                    if !quiet && let Some(status_str) = info.status {
                        if let Some(ref detail) = info.progress_detail {
                            server.log_daemon_install(
                                format!(
                                    "{status_str} {} of {}",
                                    crate::utils::draw_progress_bar(
                                        50usize.saturating_sub(status_str.len()),
                                        detail.current.unwrap_or_default() as f64,
                                        detail.total.unwrap_or_default() as f64,
                                    ),
                                    human_bytes::human_bytes(
                                        detail.total.unwrap_or_default() as f64
                                    ),
                                )
                                .into(),
                            );
                        } else {
                            server.log_daemon_install(status_str.into());
                        }
                    }
                }
                Err(err) => {
                    tracing::error!(
                        server = %server.uuid,
                        image = %image_name,
                        "failed to pull image: {:?}",
                        err
                    );

                    if !quiet {
                        server.log_daemon_error(&format!("failed to pull image: {err}"));
                    }

                    if !self.image_exists(image).await {
                        return Err(err.into());
                    }

                    tracing::warn!(
                        server = %server.uuid,
                        image = %image_name,
                        "image already exists locally, ignoring pull error"
                    );
                }
            }
        }

        if let Some(guard) = &mut last_pull {
            **guard = Some(std::time::Instant::now());
        }

        if !quiet {
            server.log_daemon_with_prelude("Finished pulling Docker container image");
        }

        Ok(())
    }
}

struct LogsReader {
    stream: futures::stream::BoxStream<'static, Result<Vec<u8>, std::io::Error>>,
    buffer: Vec<u8>,
    pos: usize,
}

impl tokio::io::AsyncRead for LogsReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.buffer.len() {
                let n = buf.remaining().min(self.buffer.len() - self.pos);
                let buffer_slice = match self.buffer.get_slice(self.pos..self.pos + n) {
                    Ok(slice) => slice,
                    Err(err) => return Poll::Ready(Err(err)),
                };
                buf.put_slice(buffer_slice);
                self.pos += n;

                return Poll::Ready(Ok(()));
            }

            self.buffer.clear();
            self.pos = 0;

            match self.stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => self.buffer = chunk,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

struct DockerProcessHandle {
    container_id: String,
    docker: Arc<bollard::Docker>,
    server: Weak<super::super::InnerServer>,
    app_config: Arc<crate::config::Config>,
    firewall: Arc<dyn crate::server::firewall::FirewallBackend>,

    resource_usage: tokio::sync::watch::Sender<super::super::resources::ResourceUsage>,
    publish_resource_usage: super::PublishResourceUsage,
    bandwidth: Option<Arc<crate::server::bandwidth::Bandwidth>>,
    cfs_lock: Arc<tokio::sync::Mutex<()>>,
    boosted_limit_percent: Arc<AtomicU32>,
    stdin_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    stdout_ratelimited_rx: tokio::sync::broadcast::Receiver<Arc<compact_str::CompactString>>,
    stdout_rx: tokio::sync::broadcast::Receiver<Arc<compact_str::CompactString>>,

    state_task: tokio::task::JoinHandle<()>,
    stats_task: tokio::task::JoinHandle<()>,
    stdin_task: tokio::task::JoinHandle<()>,
}

impl DockerProcessHandle {
    #[allow(clippy::too_many_arguments)]
    async fn new(
        container_id: String,
        docker: Arc<bollard::Docker>,
        server: &super::super::Server,
        app_config: Arc<crate::config::Config>,
        firewall: Arc<dyn crate::server::firewall::FirewallBackend>,
        stats_sampler: Arc<cgroup::StatsSampler>,
        status_tx: tokio::sync::mpsc::Sender<super::ProcessStatus>,
        publish_resource_usage: super::PublishResourceUsage,
        attach_stdin: bool,
        bandwidth: Option<Arc<crate::server::bandwidth::Bandwidth>>,
    ) -> Result<Self, anyhow::Error> {
        let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(150);
        let (stdout_ratelimited_tx, stdout_ratelimited_rx) =
            tokio::sync::broadcast::channel::<Arc<compact_str::CompactString>>(
                app_config.load().system.websocket_log_count,
            );
        let (stdout_tx, stdout_rx) = tokio::sync::broadcast::channel::<
            Arc<compact_str::CompactString>,
        >(app_config.load().system.websocket_log_count * 2);

        let resource_usage = server.resource_usage.clone();
        if publish_resource_usage != super::PublishResourceUsage::Disabled {
            let disk_bytes = server.filesystem.limiter_usage().await;
            resource_usage.send_modify(|usage| {
                usage.wipe(server.state.get_state());
                usage.disk_bytes = disk_bytes;
            });
        }

        let mut attach = docker
            .attach_container(
                &container_id,
                Some(bollard::query_parameters::AttachContainerOptions {
                    stdin: attach_stdin,
                    stdout: true,
                    stderr: true,
                    stream: true,
                    ..Default::default()
                }),
            )
            .await?;

        let stdin_task = tokio::spawn(async move {
            if !attach_stdin {
                return;
            }

            while let Some(data) = stdin_rx.recv().await {
                if let Err(err) = attach.input.write_all(&data).await {
                    tracing::error!(error = %err, "failed to write to container stdin");
                }
            }
        });

        // intentionally not aborted on drop so that it can finish writing any remaining logs to the channel
        tokio::spawn(super::pump_output(
            Arc::clone(server),
            Arc::clone(&app_config),
            attach
                .output
                .map(|output| output.map(|output| output.into_bytes())),
            stdout_ratelimited_tx,
            stdout_tx,
        ));

        let stats_docker = Arc::clone(&docker);
        let stats_id = container_id.clone();
        let stats_usage = resource_usage.clone();
        let stats_server = server.clone();

        let boosted_limit_percent = Arc::new(AtomicU32::new(0));
        let cfs_lock = Arc::new(tokio::sync::Mutex::new(()));

        let stats_app_config = Arc::clone(&app_config);
        let stats_cfs_lock = Arc::clone(&cfs_lock);
        let stats_boosted_limit = Arc::clone(&boosted_limit_percent);

        let stats_task = tokio::spawn(async move {
            if publish_resource_usage == super::PublishResourceUsage::Disabled {
                return;
            }

            enum StatsSource {
                Unresolved,
                Cgroup(cgroup::SampleReceiver),
                Api,
            }

            let mut source = StatsSource::Unresolved;
            let mut cgroup_sampled = false;
            let mut prev_cpu_total = 0;
            let mut prev_at = None;

            let mut boost_streak = 0u64;
            let mut boost_cooldown_until: Option<std::time::Instant> = None;

            let mut tick = crate::utils::aligned_interval(std::time::Duration::from_secs(1));

            loop {
                let received = match &mut source {
                    StatsSource::Cgroup(samples) => {
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(3),
                            samples.recv(),
                        )
                        .await
                        {
                            Ok(Some(result)) => Some(result),
                            Ok(None) | Err(_) => {
                                tracing::debug!(
                                    server = %stats_server.uuid,
                                    "cgroup stats sampler stopped delivering, using the stats api"
                                );
                                source = StatsSource::Api;

                                continue;
                            }
                        }
                    }
                    _ => {
                        tick.tick().await;

                        None
                    }
                };

                let disk_bytes = stats_server.filesystem.limiter_usage().await;

                if publish_resource_usage != super::PublishResourceUsage::Installer
                    && stats_server.state.get_state() == super::super::state::ServerState::Offline
                {
                    stats_usage.send_modify(|usage| {
                        usage.disk_bytes = disk_bytes;
                        usage.state = stats_server.state.get_state();
                    });
                    source = StatsSource::Unresolved;
                    prev_at = None;
                    boost_streak = 0;

                    continue;
                }

                if matches!(source, StatsSource::Unresolved) {
                    source = match stats_docker
                        .inspect_container_settled(&stats_id, None)
                        .await
                    {
                        Ok(inspect)
                            if !ContainerRuntimeKind::from_host_config(
                                inspect.host_config.as_ref(),
                            )
                            .supports_cgroup_stats() =>
                        {
                            StatsSource::Api
                        }
                        Ok(inspect) => {
                            match inspect
                                .state
                                .and_then(|state| state.pid)
                                .filter(|pid| *pid > 0)
                            {
                                Some(pid) => match cgroup::StatFiles::resolve(pid) {
                                    Some(files) => {
                                        cgroup_sampled = false;

                                        StatsSource::Cgroup(stats_sampler.register(files))
                                    }
                                    None => {
                                        tracing::debug!(
                                            server = %stats_server.uuid,
                                            "container cgroup not resolvable from here, using the stats api"
                                        );

                                        StatsSource::Api
                                    }
                                },
                                None => continue,
                            }
                        }
                        Err(_) => continue,
                    };

                    if matches!(source, StatsSource::Cgroup(_)) {
                        continue;
                    }
                }

                let sample = match received {
                    Some(Ok(sample)) => {
                        cgroup_sampled = true;

                        sample
                    }
                    Some(Err(err))
                        if err.kind() == std::io::ErrorKind::NotFound && cgroup_sampled =>
                    {
                        source = StatsSource::Unresolved;

                        continue;
                    }
                    Some(Err(err)) => {
                        tracing::debug!(
                            server = %stats_server.uuid,
                            "failed to read container cgroup stats, using the stats api: {}",
                            err
                        );
                        source = StatsSource::Api;

                        continue;
                    }
                    None => {
                        let mut stream = stats_docker.stats(
                            &stats_id,
                            Some(bollard::query_parameters::StatsOptions {
                                stream: false,
                                one_shot: true,
                            }),
                        );

                        let stats = match stream.next().await {
                            Some(Ok(stats)) => stats,
                            Some(Err(err)) => {
                                tracing::warn!(
                                    server = %stats_server.uuid,
                                    "failed to get container stats: {:?}",
                                    err
                                );
                                continue;
                            }
                            None => break,
                        };

                        let mut memory_bytes = stats
                            .memory_stats
                            .as_ref()
                            .and_then(|memory| memory.usage)
                            .unwrap_or(0);
                        if let Some(stats) = stats
                            .memory_stats
                            .as_ref()
                            .and_then(|memory| memory.stats.as_ref())
                            && let Some(&inactive_file) = stats
                                .get("total_inactive_file")
                                .or_else(|| stats.get("inactive_file"))
                            && inactive_file < memory_bytes
                        {
                            memory_bytes -= inactive_file;
                        }

                        cgroup::StatSample {
                            memory_bytes,
                            memory_limit_bytes: stats
                                .memory_stats
                                .as_ref()
                                .and_then(|memory| memory.limit)
                                .unwrap_or(0),
                            network: stats.networks.as_ref().and_then(|networks| {
                                let mut totals: Option<(u64, u64, u64, u64)> = None;

                                for (_, net) in networks.iter().filter(|(name, _)| {
                                    *name != crate::server::bandwidth::IFB_DEVICE
                                }) {
                                    let total = totals.get_or_insert((0, 0, 0, 0));
                                    total.0 = total.0.saturating_add(net.rx_bytes.unwrap_or(0));
                                    total.1 = total.1.saturating_add(net.rx_packets.unwrap_or(0));
                                    total.2 = total.2.saturating_add(net.tx_bytes.unwrap_or(0));
                                    total.3 = total.3.saturating_add(net.tx_packets.unwrap_or(0));
                                }

                                totals
                            }),
                            disk: stats.blkio_stats.as_ref().and_then(|blkio| {
                                let sum =
                                    |entries: &[bollard::models::ContainerBlkioStatEntry],
                                     op: &str| {
                                        entries
                                            .iter()
                                            .filter(|entry| {
                                                entry.op.as_deref().is_some_and(|entry_op| {
                                                    entry_op.eq_ignore_ascii_case(op)
                                                })
                                            })
                                            .fold(0u64, |total, entry| {
                                                total.saturating_add(entry.value.unwrap_or(0))
                                            })
                                    };

                                let bytes = blkio.io_service_bytes_recursive.as_deref()?;
                                let ops =
                                    blkio.io_serviced_recursive.as_deref().unwrap_or_default();

                                Some((
                                    sum(bytes, "read"),
                                    sum(ops, "read"),
                                    sum(bytes, "write"),
                                    sum(ops, "write"),
                                ))
                            }),
                            cpu_total_ns: stats
                                .cpu_stats
                                .as_ref()
                                .and_then(|cpu| cpu.cpu_usage.as_ref())
                                .and_then(|cpu| cpu.total_usage)
                                .unwrap_or(0),
                            at: std::time::Instant::now(),
                        }
                    }
                };

                let cpu_absolute = if let Some(prev) = prev_at {
                    let cpu_delta_ns = sample.cpu_total_ns.saturating_sub(prev_cpu_total) as f64;
                    let wall_delta_ns = sample.at.duration_since(prev).as_nanos() as f64;

                    if wall_delta_ns > 0.0 && cpu_delta_ns > 0.0 {
                        ((cpu_delta_ns / wall_delta_ns) * 100.0 * 1000.0).round() / 1000.0
                    } else {
                        0.0
                    }
                } else {
                    0.0
                };

                prev_cpu_total = sample.cpu_total_ns;
                prev_at = Some(sample.at);

                stats_usage.send_modify(|usage| {
                    usage.memory_bytes = sample.memory_bytes;
                    usage.memory_limit_bytes = sample.memory_limit_bytes;
                    usage.disk_bytes = disk_bytes;
                    usage.state = stats_server.state.get_state();

                    if let Some((rx_bytes, rx_packets, tx_bytes, tx_packets)) = sample.network {
                        usage.network.rx_bytes = rx_bytes;
                        usage.network.rx_packets = rx_packets;
                        usage.network.tx_bytes = tx_bytes;
                        usage.network.tx_packets = tx_packets;
                    }

                    if let Some((read_bytes, read_ops, write_bytes, write_ops)) = sample.disk {
                        usage.disk.read_bytes = read_bytes;
                        usage.disk.read_ops = read_ops;
                        usage.disk.write_bytes = write_bytes;
                        usage.disk.write_ops = write_ops;
                    }

                    usage.cpu_absolute = cpu_absolute;
                });

                if stats_boosted_limit.load(Ordering::Relaxed) == 0
                    && boost_cooldown_until.is_none_or(|until| until <= std::time::Instant::now())
                    && stats_server.state.get_state() == super::super::state::ServerState::Running
                {
                    let (boost, cpu_limit) = {
                        let configuration = stats_server.configuration.read().await;

                        (
                            configuration.features.runtime_cpu_boost(&stats_app_config),
                            configuration.build.cpu_limit,
                        )
                    };

                    if boost.enabled
                        && cpu_limit > 0
                        && cpu_absolute >= cpu_limit as f64 * boost.threshold as f64 / 100.0
                    {
                        boost_streak += 1;
                    } else {
                        boost_streak = 0;
                    }

                    if boost_streak >= boost.sustained.max(1)
                        && DockerProcessHandle::begin_runtime_boost(
                            Arc::clone(&stats_docker),
                            Arc::clone(&stats_app_config),
                            stats_id.clone(),
                            Arc::clone(&stats_cfs_lock),
                            Arc::clone(&stats_boosted_limit),
                            Arc::downgrade(&*stats_server),
                            boost,
                            cpu_limit,
                        )
                    {
                        boost_streak = 0;
                        boost_cooldown_until = Some(
                            std::time::Instant::now()
                                + std::time::Duration::from_secs(
                                    boost.duration.saturating_add(boost.cooldown),
                                ),
                        );
                    }
                } else {
                    boost_streak = 0;
                }
            }
        });

        let state_docker = Arc::clone(&docker);
        let state_id = container_id.clone();
        let state_usage = resource_usage.clone();
        let state_boosted_limit = Arc::clone(&boosted_limit_percent);
        let state_firewall = Arc::clone(&firewall);
        let state_app_config = Arc::clone(&app_config);
        let state_server = Arc::downgrade(&**server);

        let state_task = tokio::spawn(async move {
            const RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
            let host_cpu_limit = std::thread::available_parallelism()
                .map_or(1, |threads| threads.get()) as u32
                * 100;

            struct CachedState {
                status: Option<bollard::plugin::ContainerStateStatusEnum>,
                started_at: Option<jiff::Timestamp>,
                started_instant: Option<std::time::Instant>,
                exit_code: i32,
                oom_killed: bool,
                cpu_limit: u32,
            }

            let arm_wait = || {
                state_docker.wait_container(
                    &state_id,
                    Some(bollard::query_parameters::WaitContainerOptions {
                        condition: "next-exit".to_string(),
                    }),
                )
            };

            let mut wait_stream = arm_wait();
            let mut wait_armed = true;
            let mut wait_exit_code = None;
            let mut cached: Option<CachedState> = None;
            let mut last_inspect: Option<std::time::Instant> = None;
            let mut last_running: Option<bool> = None;
            #[cfg(unix)]
            let mut lxcfs_stale_reported = false;

            let mut tick = crate::utils::aligned_interval(std::time::Duration::from_secs(1));

            loop {
                let died = tokio::select! {
                    exit = wait_stream.next(), if wait_armed => {
                        wait_armed = false;
                        if let Some(Ok(response)) = exit {
                            wait_exit_code = Some(response.status_code);
                        }

                        true
                    }
                    _ = tick.tick() => false,
                };

                if died
                    || cached.is_none()
                    || last_inspect.is_none_or(|at| at.elapsed() >= RECONCILE_INTERVAL)
                {
                    let inspect = match state_docker
                        .inspect_container_settled(&state_id, None)
                        .await
                    {
                        Ok(inspect) => inspect,
                        Err(DockerResponseServerError {
                            status_code: 404, ..
                        }) => Default::default(),
                        Err(err) => {
                            tracing::warn!(
                                server = %state_id,
                                "failed to inspect container for state: {:?}",
                                err
                            );
                            continue;
                        }
                    };
                    last_inspect = Some(std::time::Instant::now());

                    let state = inspect.state.unwrap_or_default();

                    #[cfg(unix)]
                    if !lxcfs_stale_reported
                        && let Some(pid) = state.pid.filter(|pid| *pid > 0)
                        && inspect.mounts.as_deref().is_some_and(lxcfs::is_mounted)
                        && lxcfs::is_stale(pid)
                    {
                        lxcfs_stale_reported = true;
                        tracing::warn!(
                            server = %state_id,
                            "lxcfs is no longer reachable inside the container, restart the server to remount it"
                        );

                        if let Some(server) = state_server.upgrade() {
                            server.log_daemon_error(
                                "LXCFS stopped running on this node, /proc/meminfo and related files will error until this server is restarted.",
                            );
                        }
                    }
                    let host_config = inspect.host_config.unwrap_or_default();

                    let started_at = state
                        .started_at
                        .as_deref()
                        .and_then(|started_at| started_at.parse::<jiff::Timestamp>().ok());
                    let started_instant = match &cached {
                        Some(previous) if previous.started_at == started_at => {
                            previous.started_instant
                        }
                        _ => started_at.map(|started_at| {
                            let now = std::time::Instant::now();
                            let elapsed =
                                std::time::Duration::try_from(jiff::Timestamp::now() - started_at)
                                    .unwrap_or_default();

                            now.checked_sub(elapsed).unwrap_or(now)
                        }),
                    };

                    cached = Some(CachedState {
                        status: state.status,
                        started_at,
                        started_instant,
                        exit_code: state.exit_code.or(wait_exit_code).unwrap_or(-1) as i32,
                        oom_killed: state.oom_killed.unwrap_or(false),
                        cpu_limit: cgroup::CpuCgroup::limit_percent(
                            host_config.cpu_quota.unwrap_or(0),
                            host_config.cpu_period.unwrap_or(100000),
                        ),
                    });
                }

                let Some(state) = &cached else {
                    continue;
                };

                let process_status = match state.status {
                    Some(bollard::plugin::ContainerStateStatusEnum::RUNNING) => {
                        if publish_resource_usage != super::PublishResourceUsage::Disabled
                            && let Some(started_instant) = state.started_instant
                        {
                            let limit = match state_boosted_limit.load(Ordering::Relaxed) {
                                0 => state.cpu_limit,
                                boosted => boosted,
                            };

                            state_usage.send_modify(|usage| {
                                usage.started_at = Some(started_instant);
                                usage.cpu_limit_absolute =
                                    if limit > 0 { limit } else { host_cpu_limit };
                            });
                        }
                        super::ProcessStatus::Running
                    }
                    Some(bollard::plugin::ContainerStateStatusEnum::PAUSED) => {
                        super::ProcessStatus::Paused
                    }
                    _ if state
                        .started_at
                        .is_none_or(|started_at| started_at.as_second() <= 0) =>
                    {
                        continue;
                    }
                    _ => {
                        if publish_resource_usage != super::PublishResourceUsage::Disabled {
                            state_usage.send_if_modified(|usage| usage.started_at.take().is_some());
                        }
                        super::ProcessStatus::Stopped {
                            exit_code: state.exit_code,
                            oom_killed: state.oom_killed,
                        }
                    }
                };

                if !wait_armed && matches!(process_status, super::ProcessStatus::Running) {
                    wait_stream = arm_wait();
                    wait_armed = true;
                    wait_exit_code = None;
                }

                let running = !matches!(process_status, super::ProcessStatus::Stopped { .. });
                match last_running {
                    None => last_running = Some(running),
                    Some(previous) if previous != running => {
                        last_running = Some(running);

                        if let Some(server) = state_server.upgrade() {
                            tokio::spawn({
                                let docker = Arc::clone(&state_docker);
                                let firewall = Arc::clone(&state_firewall);
                                let app_config = Arc::clone(&state_app_config);
                                let container_id = state_id.clone();

                                async move {
                                    Self::sync_firewall(
                                        &docker,
                                        &*firewall,
                                        &app_config,
                                        &server,
                                        &container_id,
                                    )
                                    .await;
                                }
                            });
                        }
                    }
                    _ => {}
                }

                if status_tx.send(process_status).await.is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            container_id,
            docker,
            server: Arc::downgrade(&**server),
            app_config,
            firewall,
            resource_usage,
            publish_resource_usage,
            bandwidth,
            cfs_lock,
            boosted_limit_percent,
            stdin_tx,
            stdout_ratelimited_rx,
            stdout_rx,
            state_task,
            stats_task,
            stdin_task,
        })
    }

    #[inline]
    async fn start_container(&self) -> Result<(), anyhow::Error> {
        static NETWORK_RECREATIONS: tokio::sync::Mutex<u64> = tokio::sync::Mutex::const_new(0);

        let generation = *NETWORK_RECREATIONS.lock().await;
        let err = match self.docker.start_container(&self.container_id, None).await {
            Ok(_) => return Ok(()),
            Err(err) => err,
        };

        let network_name = self.app_config.load().docker.network.name.clone();
        let uses_network = self
            .docker
            .inspect_container_settled(&self.container_id, None)
            .await
            .ok()
            .and_then(|inspect| inspect.host_config?.network_mode)
            .is_some_and(|network_mode| network_mode == network_name);
        if !uses_network {
            return Err(err.into());
        }

        let mut recreations = NETWORK_RECREATIONS.lock().await;
        if *recreations == generation {
            if !matches!(
                self.docker.inspect_network(&network_name, None).await,
                Err(DockerResponseServerError {
                    status_code: 404,
                    ..
                })
            ) {
                return Err(err.into());
            }

            tracing::warn!(
                network = %network_name,
                "docker network is missing, recreating it"
            );

            match crate::config::Config::create_docker_network(
                &self.docker,
                &self.app_config.load(),
            )
            .await
            {
                Ok(())
                | Err(DockerResponseServerError {
                    status_code: 409, ..
                }) => {}
                Err(create_err) => {
                    return Err(anyhow::anyhow!(
                        "{err}, recreating the missing docker network {network_name} failed: {create_err}"
                    ));
                }
            }

            *recreations += 1;

            if let Ok(server) = self.get_server() {
                server.log_daemon(compact_str::format_compact!(
                    "Recreated the missing docker network {network_name}."
                ));
            }
        }
        drop(recreations);

        self.docker
            .start_container(&self.container_id, None)
            .await?;

        Ok(())
    }

    fn get_server(&self) -> Result<Arc<super::super::InnerServer>, anyhow::Error> {
        self.server
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("server has been dropped"))
    }

    async fn sync_firewall(
        docker: &bollard::Docker,
        firewall: &dyn crate::server::firewall::FirewallBackend,
        app_config: &crate::config::Config,
        server: &Arc<super::super::InnerServer>,
        container_id: &str,
    ) {
        let mut spec = server
            .configuration
            .read()
            .await
            .convert_firewall_spec(app_config);
        spec.files = Some(DockerExecutor::firewall_file_access(server));
        match ContainerFirewallState::read(docker, container_id).await {
            Ok(state) => {
                spec.bindings = state.bindings;
                spec.container_ports = state.container_ports;
                spec.container_ips = state.container_ips;
            }
            Err(err) => {
                tracing::warn!(
                    server = %spec.server,
                    "failed to read the container's published ports, firewalling the configured allocations instead: {err:#}"
                );
            }
        }
        if let Err(err) = firewall.sync(&spec).await {
            tracing::error!(
                server = %spec.server,
                "failed to sync firewall rules: {err:#}"
            );
        }
    }

    async fn apply_bandwidth(
        docker: &bollard::Docker,
        bandwidth: &crate::server::bandwidth::Bandwidth,
        container_id: &str,
        server: &super::super::InnerServer,
    ) -> Result<(), anyhow::Error> {
        let _guard = server.bandwidth_lock.lock().await;
        let limits = server.configuration.read().await.build.bandwidth;

        match bandwidth.apply(docker, container_id, limits).await {
            Err(err) if !limits.is_limited() => {
                tracing::warn!(server = %server.uuid, "failed to clear bandwidth limits: {err:#}");

                Ok(())
            }
            result => result,
        }
    }

    async fn begin_startup_boost(&self) -> bool {
        static ACTIVE_BOOSTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let Ok(server) = self.get_server() else {
            return false;
        };

        let configuration = server.configuration.read().await;
        let boost = configuration.features.startup_cpu_boost(&self.app_config);
        if !boost.enabled {
            return false;
        }

        let update_config = configuration.container_update_config(&self.app_config);
        drop(configuration);

        let quota = update_config.cpu_quota.unwrap_or(-1);
        let period = update_config.cpu_period.unwrap_or(100000);
        if quota <= 0 {
            return false;
        }

        let mut active = ACTIVE_BOOSTS.load(Ordering::Relaxed);
        loop {
            if active >= boost.max_concurrent {
                tracing::debug!(
                    server = %server.uuid,
                    "startup boost skipped, {} boosts already active",
                    active
                );

                return false;
            }

            match ACTIVE_BOOSTS.compare_exchange(
                active,
                active + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(current) => active = current,
            }
        }

        {
            let _cfs_guard = self.cfs_lock.lock().await;

            self.docker.clear_cfs_burst(&self.container_id).await;
            if let Err(err) = self
                .docker
                .update_container(
                    &self.container_id,
                    bollard::plugin::ContainerUpdateBody {
                        cpu_quota: Some(-1),
                        cpu_period: Some(period),
                        ..Default::default()
                    },
                )
                .await
            {
                tracing::debug!(
                    container = %self.container_id,
                    "failed to apply startup boost: {}",
                    err
                );
                ACTIVE_BOOSTS.fetch_sub(1, Ordering::Relaxed);

                return false;
            }
        }

        self.boosted_limit_percent.store(
            cgroup::CpuCgroup::limit_percent(quota, period),
            Ordering::Relaxed,
        );

        tracing::debug!(
            server = %server.uuid,
            container = %self.container_id,
            "startup boost active, cpu quota lifted until the server is running"
        );

        tokio::spawn({
            let docker = Arc::clone(&self.docker);
            let app_config = Arc::clone(&self.app_config);
            let container_id = self.container_id.clone();
            let cfs_lock = Arc::clone(&self.cfs_lock);
            let boosted_limit_percent = Arc::clone(&self.boosted_limit_percent);
            let server = Arc::downgrade(&server);

            async move {
                if let Some(server) = server.upgrade() {
                    server
                        .state
                        .wait_while_state(
                            super::super::state::ServerState::Starting,
                            std::time::Duration::from_secs(boost.timeout),
                        )
                        .await;
                }

                if let Some(server) = server.upgrade() {
                    let update_config = server
                        .configuration
                        .read()
                        .await
                        .container_update_config(&app_config);

                    let _cfs_guard = cfs_lock.lock().await;

                    docker.clear_cfs_burst(&container_id).await;
                    if let Err(err) = docker.update_container(&container_id, update_config).await {
                        tracing::debug!(
                            container = %container_id,
                            "failed to restore cpu quota after startup boost: {}",
                            err
                        );
                    }
                    docker.apply_cfs_burst(&container_id, &app_config).await;

                    tracing::debug!(
                        server = %server.uuid,
                        container = %container_id,
                        "startup boost ended, cpu quota restored"
                    );
                }

                boosted_limit_percent.store(0, Ordering::Relaxed);
                ACTIVE_BOOSTS.fetch_sub(1, Ordering::Relaxed);
            }
        });

        true
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_runtime_boost(
        docker: Arc<bollard::Docker>,
        app_config: Arc<crate::config::Config>,
        container_id: String,
        cfs_lock: Arc<tokio::sync::Mutex<()>>,
        boosted_limit_percent: Arc<AtomicU32>,
        server: Weak<super::super::InnerServer>,
        boost: crate::config::DockerRuntimeBoost,
        cpu_limit: i64,
    ) -> bool {
        static ACTIVE_BOOSTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let mut active = ACTIVE_BOOSTS.load(Ordering::Relaxed);
        loop {
            if active >= boost.max_concurrent {
                tracing::debug!(
                    container = %container_id,
                    "runtime boost skipped, {} boosts already active",
                    active
                );

                return false;
            }

            match ACTIVE_BOOSTS.compare_exchange(
                active,
                active + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(current) => active = current,
            }
        }

        if boosted_limit_percent
            .compare_exchange(0, cpu_limit as u32, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            ACTIVE_BOOSTS.fetch_sub(1, Ordering::Relaxed);

            return false;
        }

        tokio::spawn(async move {
            let period = app_config.load().docker.cpu_period_us();
            let boosted_quota = (cpu_limit * period / 100) as f64 * boost.multiple.max(1.0);

            {
                let _cfs_guard = cfs_lock.lock().await;

                docker.clear_cfs_burst(&container_id).await;
                if let Err(err) = docker
                    .update_container(
                        &container_id,
                        bollard::plugin::ContainerUpdateBody {
                            cpu_quota: Some(boosted_quota as i64),
                            cpu_period: Some(period),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    tracing::debug!(
                        container = %container_id,
                        "failed to apply runtime boost: {}",
                        err
                    );
                    docker.apply_cfs_burst(&container_id, &app_config).await;

                    boosted_limit_percent.store(0, Ordering::Relaxed);
                    ACTIVE_BOOSTS.fetch_sub(1, Ordering::Relaxed);

                    return;
                }
                docker.apply_cfs_burst(&container_id, &app_config).await;
            }

            tracing::debug!(
                container = %container_id,
                "runtime boost active, cpu quota raised for {}s",
                boost.duration
            );

            tokio::time::sleep(std::time::Duration::from_secs(boost.duration)).await;

            if let Some(server) = server.upgrade() {
                let update_config = server
                    .configuration
                    .read()
                    .await
                    .container_update_config(&app_config);

                let _cfs_guard = cfs_lock.lock().await;

                docker.clear_cfs_burst(&container_id).await;
                if let Err(err) = docker.update_container(&container_id, update_config).await {
                    tracing::debug!(
                        container = %container_id,
                        "failed to restore cpu quota after runtime boost: {}",
                        err
                    );
                }
                docker.apply_cfs_burst(&container_id, &app_config).await;

                tracing::debug!(
                    server = %server.uuid,
                    container = %container_id,
                    "runtime boost ended, cpu quota restored"
                );
            }

            boosted_limit_percent.store(0, Ordering::Relaxed);
            ACTIVE_BOOSTS.fetch_sub(1, Ordering::Relaxed);
        });

        true
    }
}

impl Drop for DockerProcessHandle {
    fn drop(&mut self) {
        self.state_task.abort();
        self.stats_task.abort();
        self.stdin_task.abort();

        if self.publish_resource_usage != super::PublishResourceUsage::Disabled
            && let Some(server) = self.server.upgrade()
        {
            self.resource_usage.wipe(server.state.get_state());
        }
    }
}

#[async_trait::async_trait]
impl super::ProcessHandle for DockerProcessHandle {
    async fn logs(
        &self,
        lines: Option<usize>,
    ) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, anyhow::Error> {
        let docker = Arc::clone(&self.docker);
        let container_id = self.container_id.clone();
        let tail = lines.map_or_else(|| "all".to_string(), |n| n.to_string());

        let stream = docker
            .logs(
                &container_id,
                Some(bollard::query_parameters::LogsOptions {
                    follow: false,
                    stdout: true,
                    stderr: true,
                    timestamps: false,
                    tail,
                    ..Default::default()
                }),
            )
            .map(|result| {
                result
                    .map(|log| log.into_bytes().to_vec())
                    .map_err(std::io::Error::other)
            });

        Ok(Box::new(LogsReader {
            stream: Box::pin(stream),
            buffer: Vec::new(),
            pos: 0,
        }))
    }

    async fn send_stdin(&self, data: Vec<u8>) -> Result<(), anyhow::Error> {
        self.stdin_tx.send(data).await.map_err(Into::into)
    }

    async fn subscribe_stdout_lines_ratelimited(
        &self,
    ) -> Result<tokio::sync::broadcast::Receiver<Arc<compact_str::CompactString>>, anyhow::Error>
    {
        Ok(self.stdout_ratelimited_rx.resubscribe())
    }
    async fn subscribe_stdout_lines(
        &self,
    ) -> Result<tokio::sync::broadcast::Receiver<Arc<compact_str::CompactString>>, anyhow::Error>
    {
        Ok(self.stdout_rx.resubscribe())
    }

    async fn sync_configuration(&self) -> Result<(), anyhow::Error> {
        let server = self.get_server()?;

        Self::sync_firewall(
            &self.docker,
            &*self.firewall,
            &self.app_config,
            &server,
            &self.container_id,
        )
        .await;

        let update_config = server
            .configuration
            .read()
            .await
            .container_update_config(&self.app_config);

        let _cfs_guard = self.cfs_lock.lock().await;

        self.docker.clear_cfs_burst(&self.container_id).await;
        self.docker
            .update_container(&self.container_id, update_config)
            .await?;
        self.docker
            .apply_cfs_burst(&self.container_id, &self.app_config)
            .await;

        if let Some(bandwidth) = &self.bandwidth
            && let Err(err) =
                Self::apply_bandwidth(&self.docker, bandwidth, &self.container_id, &server).await
        {
            tracing::error!(server = %server.uuid, "failed to apply bandwidth limits: {err:#}");
        }

        Ok(())
    }

    async fn start(&self) -> Result<(), anyhow::Error> {
        self.start_container().await?;

        if let Ok(server) = self.get_server() {
            if let Some(bandwidth) = &self.bandwidth
                && let Err(err) =
                    Self::apply_bandwidth(&self.docker, bandwidth, &self.container_id, &server)
                        .await
            {
                self.kill().await.ok();
                return Err(err.context("failed to apply bandwidth limits"));
            }

            Self::sync_firewall(
                &self.docker,
                &*self.firewall,
                &self.app_config,
                &server,
                &self.container_id,
            )
            .await;
        }

        if !self.begin_startup_boost().await {
            let _cfs_guard = self.cfs_lock.lock().await;
            self.docker
                .apply_cfs_burst(&self.container_id, &self.app_config)
                .await;
        }

        Ok(())
    }

    async fn stop(&self) -> Result<(), anyhow::Error> {
        let server = self.get_server()?;

        let process_config = server.process_configuration.read().await;
        let stop_type = process_config.stop.r#type.clone();
        let stop_value = process_config.stop.value.clone();
        drop(process_config);

        match stop_type.as_str() {
            "signal" => {
                let signal = match stop_value.as_deref().map(str::to_uppercase).as_deref() {
                    Some("SIGABRT") => "SIGABRT",
                    Some("SIGINT") | Some("C") => "SIGINT",
                    Some("SIGTERM") => "SIGTERM",
                    Some("SIGQUIT") => "SIGQUIT",
                    _ => "SIGKILL",
                };
                self.docker
                    .kill_container(
                        &self.container_id,
                        Some(bollard::query_parameters::KillContainerOptions {
                            signal: signal.to_string(),
                        }),
                    )
                    .await
                    .map_err(Into::into)
            }
            "command" => {
                let mut command = stop_value
                    .map(|s| s.as_bytes().to_vec())
                    .unwrap_or_default();
                command.push(b'\n');
                self.stdin_tx
                    .send(command)
                    .await
                    .map_err(|e| anyhow::anyhow!(e))
            }
            _ => self
                .docker
                .stop_container(
                    &self.container_id,
                    Some(bollard::query_parameters::StopContainerOptions {
                        t: Some(-1),
                        ..Default::default()
                    }),
                )
                .await
                .map(|_| ())
                .map_err(Into::into),
        }
    }

    async fn kill(&self) -> Result<(), anyhow::Error> {
        match self
            .docker
            .kill_container(
                &self.container_id,
                Some(bollard::query_parameters::KillContainerOptions {
                    signal: "SIGKILL".to_string(),
                }),
            )
            .await
        {
            Ok(())
            | Err(DockerResponseServerError {
                status_code: 404 | 409,
                ..
            }) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

type StatusReceiver = tokio::sync::mpsc::Receiver<super::ProcessStatus>;

struct ContainerFirewallState {
    bindings: Vec<crate::server::firewall::FirewallBinding>,
    container_ports: Vec<u16>,
    container_ips: Vec<std::net::IpAddr>,
}

impl ContainerFirewallState {
    async fn read(docker: &bollard::Docker, container_id: &str) -> Result<Self, anyhow::Error> {
        let inspect = docker.inspect_container_settled(container_id, None).await?;

        let container_ips = Self::endpoint_ips(&inspect);

        let mut container_ports = std::collections::BTreeSet::new();
        for exposed in inspect
            .config
            .and_then(|config| config.exposed_ports)
            .unwrap_or_default()
        {
            if let Some(port) = exposed
                .split('/')
                .next()
                .and_then(|port| port.parse::<u16>().ok())
            {
                container_ports.insert(port);
            }
        }

        let mut bindings = std::collections::BTreeSet::new();
        for port_bindings in inspect
            .host_config
            .and_then(|host_config| host_config.port_bindings)
            .unwrap_or_default()
            .into_values()
        {
            for binding in port_bindings.into_iter().flatten() {
                let Some(port) = binding
                    .host_port
                    .as_deref()
                    .and_then(|port| port.parse::<u16>().ok())
                else {
                    continue;
                };

                let ip = match binding.host_ip.as_deref() {
                    None | Some("") => None,
                    Some(ip) => match ip.parse::<std::net::IpAddr>() {
                        Ok(ip) if ip.is_unspecified() => None,
                        Ok(ip) => Some(ip),
                        Err(_) => continue,
                    },
                };

                bindings.insert(crate::server::firewall::FirewallBinding { ip, port });
            }
        }

        Ok(Self {
            bindings: bindings.into_iter().collect(),
            container_ports: container_ports.into_iter().collect(),
            container_ips,
        })
    }

    fn endpoint_ips(inspect: &bollard::models::ContainerInspectResponse) -> Vec<std::net::IpAddr> {
        let mut ips = std::collections::BTreeSet::new();
        for endpoint in inspect
            .network_settings
            .iter()
            .filter_map(|settings| settings.networks.as_ref())
            .flat_map(|networks| networks.values())
        {
            for ip in [
                endpoint.ip_address.as_deref(),
                endpoint.global_ipv6_address.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Ok(ip) = ip.parse::<std::net::IpAddr>() {
                    ips.insert(ip);
                }
            }
        }

        ips.into_iter().collect()
    }
}

async fn find_running_container(
    docker: &bollard::Docker,
    name_filter: &str,
    container_type: Option<&str>,
) -> Option<String> {
    let mut filters = HashMap::from([
        ("name".to_string(), vec![name_filter.to_string()]),
        ("status".to_string(), vec!["running".to_string()]),
    ]);
    if let Some(container_type) = container_type {
        filters.insert(
            "label".to_string(),
            vec![format!("ContainerType={container_type}")],
        );
    }

    let containers = docker
        .list_containers_settled(Some(bollard::query_parameters::ListContainersOptions {
            all: true,
            filters: Some(filters),
            ..Default::default()
        }))
        .await
        .unwrap_or_default();

    for c in containers {
        if c.state != Some(bollard::plugin::ContainerSummaryStateEnum::RUNNING) {
            continue;
        }

        if let Some(id) = c.id {
            return Some(id);
        }
    }

    None
}

#[async_trait::async_trait]
impl super::ServerExecutor for DockerExecutor {
    async fn boot(&self) -> Result<(), anyhow::Error> {
        self.firewall.boot().await?;

        if std::env::var("OCI_CONTAINER").is_ok() {
            match host_mounts::HostMountTable::discover(&self.docker).await {
                Ok(table) => {
                    table.validate_directories(&self.app_config.load())?;

                    tracing::info!(
                        "running in container {}, translating bind mount sources to host paths",
                        table.container_id().get(..12).unwrap_or_default()
                    );
                    for (destination, source) in table.mounts() {
                        if destination != source {
                            tracing::info!(
                                "translating bind mount sources under {} to {}",
                                destination.display(),
                                source.display()
                            );
                        }
                    }

                    let _ = self.host_mounts.set(Some(table));
                }
                Err(err) => {
                    tracing::warn!(
                        "running in a container, but failed to inspect own container: {err:#}"
                    );
                    tracing::warn!(
                        "bind mount sources will be passed to the container engine untranslated, host paths must match the wings container's paths exactly"
                    );
                    let _ = self.host_mounts.set(None);
                }
            }
        }

        Ok(())
    }

    async fn reconcile_firewall(
        &self,
        servers: &[crate::remote::servers::RawServer],
    ) -> Result<(), anyhow::Error> {
        let mut specs = Vec::with_capacity(servers.len());
        for server in servers {
            let mut spec = server.settings.convert_firewall_spec(&self.app_config);

            if spec.references_files() {
                match crate::server::filesystem::cap::CapFilesystem::new(
                    &self.app_config.data_path(spec.server),
                )
                .await
                {
                    Ok(filesystem) => {
                        spec.files = Some(crate::server::firewall::sets::FirewallFileAccess {
                            filesystem,
                            notifier: None,
                            server: None,
                        });
                    }
                    Err(err) => {
                        tracing::warn!(
                            server = %spec.server,
                            "failed to open the server directory for its firewall source files: {err}"
                        );
                    }
                }
            }

            specs.push(spec);
        }

        self.firewall.reconcile(&specs).await
    }

    async fn setup_server_process(
        &self,
        server: &super::super::Server,
    ) -> Result<(Arc<dyn super::ProcessHandle>, StatusReceiver), anyhow::Error> {
        let image = server.configuration.read().await.container.image.clone();

        self.pull_image(&image, server, false).await?;

        let container_name = container_name(&self.app_config, server).await;

        server.filesystem.ensure_trash_directory().await;

        let bollard_config = server
            .configuration
            .read()
            .await
            .container_config(
                &self.app_config,
                &self.docker,
                &server.filesystem,
                self.host_mounts(),
            )
            .await?;
        server
            .configuration
            .read()
            .await
            .ensure_vmounts(&self.app_config)
            .await?;

        let mut firewall_spec = server
            .configuration
            .read()
            .await
            .convert_firewall_spec(&self.app_config);
        firewall_spec.files = Some(Self::firewall_file_access(server));
        if let Err(err) = self.firewall.sync(&firewall_spec).await {
            if firewall_spec.rules.is_empty() {
                tracing::warn!(
                    server = %server.uuid,
                    "failed to clear firewall rules: {err:#}"
                );
            } else {
                return Err(err.context("failed to apply firewall rules"));
            }
        }

        let bandwidth = server.configuration.read().await.build.bandwidth;
        if bandwidth.is_limited() && self.bandwidth.enabled() {
            let runtime_kind = self.app_config.load().docker.container_runtime;

            if let Err(err) = runtime_kind.ensure_bandwidth(bandwidth) {
                return Err(err.context("failed to apply bandwidth limits"));
            }
            if let Err(err) = self.bandwidth.ready().await {
                return Err(err.context("failed to apply bandwidth limits"));
            }
        }

        let container = self
            .docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(container_name),
                    ..Default::default()
                }),
                bollard_config,
            )
            .await?;

        let (status_tx, status_rx) = tokio::sync::mpsc::channel(1);
        let handle = Arc::new(
            DockerProcessHandle::new(
                container.id,
                Arc::clone(&self.docker),
                server,
                Arc::clone(&self.app_config),
                Arc::clone(&self.firewall),
                Arc::clone(&self.stats_sampler),
                status_tx,
                super::PublishResourceUsage::Server,
                true,
                Some(Arc::clone(&self.bandwidth)),
            )
            .await?,
        );

        Ok((handle, status_rx))
    }

    async fn attach_server_process(
        &self,
        server: &super::super::Server,
    ) -> Result<(Arc<dyn super::ProcessHandle>, StatusReceiver), anyhow::Error> {
        let container_id = find_running_container(
            &self.docker,
            &server.uuid.to_string(),
            Some("server_process"),
        )
        .await
        .ok_or_else(|| anyhow::anyhow!("no running server container found"))?;

        DockerProcessHandle::sync_firewall(
            &self.docker,
            &*self.firewall,
            &self.app_config,
            server,
            &container_id,
        )
        .await;

        self.docker
            .apply_cfs_burst(&container_id, &self.app_config)
            .await;

        if let Err(err) = DockerProcessHandle::apply_bandwidth(
            &self.docker,
            &self.bandwidth,
            &container_id,
            server,
        )
        .await
        {
            tracing::error!(server = %server.uuid, "failed to apply bandwidth limits: {err:#}");
        }

        let (status_tx, status_rx) = tokio::sync::mpsc::channel(1);
        let handle = Arc::new(
            DockerProcessHandle::new(
                container_id,
                Arc::clone(&self.docker),
                server,
                Arc::clone(&self.app_config),
                Arc::clone(&self.firewall),
                Arc::clone(&self.stats_sampler),
                status_tx,
                super::PublishResourceUsage::Server,
                true,
                Some(Arc::clone(&self.bandwidth)),
            )
            .await?,
        );

        Ok((handle, status_rx))
    }

    async fn cleanup_server_process(
        &self,
        server: &super::super::Server,
    ) -> Result<(), anyhow::Error> {
        if let Err(err) = self.firewall.clear(server.uuid).await {
            tracing::warn!(
                server = %server.uuid,
                "failed to clear firewall rules: {err:#}"
            );
        }

        let containers = self
            .docker
            .list_containers_settled(Some(bollard::query_parameters::ListContainersOptions {
                all: true,
                filters: Some(HashMap::from([(
                    "name".to_string(),
                    // `[<name>.]<uuid>` (see container_name) but not `<uuid>_installer` etc.;
                    // docker matches names with a leading slash, podman without
                    vec![format!(r"^/?([A-Za-z0-9_-]*\.)?{}$", server.uuid)],
                )])),
                ..Default::default()
            }))
            .await?;

        for c in containers {
            let Some(id) = c.id else { continue };
            if let Err(err) = self.docker.remove_container_forgiving(&id).await {
                tracing::error!(
                    server = %server.uuid,
                    container = %id,
                    "failed to remove container: {}",
                    err
                );
            }
        }

        Ok(())
    }

    async fn setup_installation_process(
        &self,
        server: &super::super::Server,
        script: &super::super::installation::InstallationScript,
    ) -> Result<(Arc<dyn super::ProcessHandle>, StatusReceiver), anyhow::Error> {
        self.pull_image(&script.container_image, server, false)
            .await?;

        let server_config = server.configuration.read().await;
        let resources = server_config.installer_resources(&self.app_config);
        let security_opt = server_config.security_opt(&self.app_config)?;

        let mut env = server_config.environment(&self.app_config);
        for (k, v) in &script.environment {
            env.push(format!(
                "{k}={}",
                match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                }
            ));
        }

        env.push(format!(
            "INSTALL_STATUS_FILE=/mnt/install/{}",
            super::super::installation::INSTALL_STATUS_FILE_NAME
        ));
        env.push(format!(
            "INSTALL_PROGRESS_FILE=/mnt/install/{}",
            super::super::installation::INSTALL_PROGRESS_FILE_NAME
        ));

        drop(server_config);

        let tmp_dir = self.app_config.tmp_data_path(server.uuid);
        let mask_trash = server.filesystem.prepare_trash_for_installer().await;
        let host_config = self.installer_host_config(
            &server.filesystem.base(),
            resources,
            &tmp_dir,
            "/mnt/install",
            security_opt,
            mask_trash,
        )?;

        async {
            tokio::fs::create_dir_all(&tmp_dir).await?;
            super::super::installation::ServerInstaller::create_install_file(
                &tmp_dir.join("install.sh"),
                &script.script.replace("\r\n", "\n"),
                None,
            )
            .await?;
            super::super::installation::ServerInstaller::create_install_file(
                &tmp_dir.join(super::super::installation::INSTALL_STATUS_FILE_NAME),
                "",
                Some(0o666),
            )
            .await?;
            super::super::installation::ServerInstaller::create_install_file(
                &tmp_dir.join(super::super::installation::INSTALL_PROGRESS_FILE_NAME),
                "",
                Some(0o666),
            )
            .await?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tokio::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o755))
                    .await?;
            }

            Ok::<(), std::io::Error>(())
        }
        .await
        .map_err(|err| {
            anyhow::anyhow!(
                "failed to prepare install staging directory {}: {err}",
                tmp_dir.display()
            )
        })?;

        let bollard_config = bollard::plugin::ContainerCreateBody {
            host_config: Some(host_config),
            cmd: Some(vec![
                script.entrypoint.to_string(),
                "/mnt/install/install.sh".to_string(),
            ]),
            hostname: Some("installer".to_string()),
            image: Some(script.container_image.trim_end_matches('~').to_string()),
            env: Some(env),
            labels: Some(HashMap::from([
                (
                    "Service".to_string(),
                    self.app_config.load().app_name.clone(),
                ),
                ("ContainerType".to_string(), "server_installer".to_string()),
            ])),
            attach_stdin: Some(true),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            open_stdin: Some(true),
            tty: Some(true),
            ..Default::default()
        };

        let container = self
            .docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(format!("{}_installer", server.uuid)),
                    ..Default::default()
                }),
                bollard_config,
            )
            .await?;

        let (status_tx, status_rx) = tokio::sync::mpsc::channel(1);
        let handle = Arc::new(
            DockerProcessHandle::new(
                container.id,
                Arc::clone(&self.docker),
                server,
                Arc::clone(&self.app_config),
                Arc::clone(&self.firewall),
                Arc::clone(&self.stats_sampler),
                status_tx,
                super::PublishResourceUsage::Installer,
                true,
                None,
            )
            .await?,
        );

        Ok((handle, status_rx))
    }

    async fn attach_installation_process(
        &self,
        server: &super::super::Server,
    ) -> Result<(Arc<dyn super::ProcessHandle>, StatusReceiver), anyhow::Error> {
        let container_id = find_running_container(
            &self.docker,
            &format!("{}_installer", server.uuid),
            Some("server_installer"),
        )
        .await
        .ok_or_else(|| anyhow::anyhow!("no running installer container found"))?;

        self.docker
            .apply_cfs_burst(&container_id, &self.app_config)
            .await;

        let (status_tx, status_rx) = tokio::sync::mpsc::channel(1);
        let handle = Arc::new(
            DockerProcessHandle::new(
                container_id,
                Arc::clone(&self.docker),
                server,
                Arc::clone(&self.app_config),
                Arc::clone(&self.firewall),
                Arc::clone(&self.stats_sampler),
                status_tx,
                super::PublishResourceUsage::Installer,
                true,
                None,
            )
            .await?,
        );

        Ok((handle, status_rx))
    }

    async fn cleanup_installation_process(
        &self,
        server: &super::super::Server,
    ) -> Result<(), anyhow::Error> {
        let containers = self
            .docker
            .list_containers_settled(Some(bollard::query_parameters::ListContainersOptions {
                all: true,
                filters: Some(HashMap::from([(
                    "name".to_string(),
                    vec![format!("{}_installer", server.uuid)],
                )])),
                ..Default::default()
            }))
            .await?;

        for c in containers {
            let Some(id) = c.id else { continue };
            if let Err(err) = self.docker.remove_container_forgiving(&id).await {
                tracing::error!(
                    server = %server.uuid,
                    container = %id,
                    "failed to remove installation container: {}",
                    err
                );
            }
        }

        Ok(())
    }

    async fn setup_script_process(
        &self,
        server: &super::super::Server,
        script: &super::super::installation::InstallationScript,
        timeout: Option<std::time::Duration>,
    ) -> Result<(Arc<dyn super::ProcessHandle>, StatusReceiver), anyhow::Error> {
        self.pull_image(&script.container_image, server, true)
            .await?;

        let server_config = server.configuration.read().await;
        let resources = server_config.installer_resources(&self.app_config);
        let security_opt = server_config.security_opt(&self.app_config)?;

        let mut env = server_config.environment(&self.app_config);
        for (k, v) in &script.environment {
            env.push(format!(
                "{k}={}",
                match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                }
            ));
        }

        drop(server_config);

        let suffix = rand::distr::Alphanumeric.sample_string(&mut rand::rng(), 8);
        let tmp_dir = self.app_config.tmp_data_path(server.uuid);
        let script_dir = tmp_dir.join(format!("script-{suffix}"));
        let mask_trash = server.filesystem.prepare_trash_for_installer().await;
        let host_config = self.installer_host_config(
            &server.filesystem.base(),
            resources,
            &script_dir,
            "/mnt/script",
            security_opt,
            mask_trash,
        )?;

        let staged = async {
            tokio::fs::create_dir_all(&script_dir).await?;
            tokio::fs::write(
                script_dir.join("script.sh"),
                script.script.replace("\r\n", "\n"),
            )
            .await?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tokio::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o755))
                    .await?;
                tokio::fs::set_permissions(&script_dir, std::fs::Permissions::from_mode(0o755))
                    .await?;
            }

            Ok::<(), std::io::Error>(())
        }
        .await;
        if let Err(err) = staged {
            tokio::fs::remove_dir_all(&script_dir).await.ok();
            return Err(anyhow::anyhow!(
                "failed to prepare script staging directory {}: {err}",
                script_dir.display()
            ));
        }

        let bollard_config = bollard::plugin::ContainerCreateBody {
            host_config: Some(host_config),
            cmd: Some(vec![
                script.entrypoint.to_string(),
                "/mnt/script/script.sh".to_string(),
            ]),
            hostname: Some("script".to_string()),
            image: Some(script.container_image.trim_end_matches('~').to_string()),
            env: Some(env),
            labels: Some(HashMap::from([
                (
                    "Service".to_string(),
                    self.app_config.load().app_name.clone(),
                ),
                ("ContainerType".to_string(), "script_runner".to_string()),
            ])),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            tty: Some(false),
            ..Default::default()
        };

        let container = match self
            .docker
            .create_container(
                Some(bollard::query_parameters::CreateContainerOptions {
                    name: Some(format!("{}_script_runner_{suffix}", server.uuid)),
                    ..Default::default()
                }),
                bollard_config,
            )
            .await
        {
            Ok(container) => container,
            Err(err) => {
                tokio::fs::remove_dir_all(&script_dir).await.ok();
                return Err(err.into());
            }
        };

        let (status_tx, status_rx) = tokio::sync::mpsc::channel(1);
        let handle = match DockerProcessHandle::new(
            container.id.clone(),
            Arc::clone(&self.docker),
            server,
            Arc::clone(&self.app_config),
            Arc::clone(&self.firewall),
            Arc::clone(&self.stats_sampler),
            status_tx,
            super::PublishResourceUsage::Disabled,
            false,
            None,
        )
        .await
        {
            Ok(handle) => Arc::new(handle),
            Err(err) => {
                self.docker
                    .remove_container_forgiving(&container.id)
                    .await
                    .ok();
                tokio::fs::remove_dir_all(&script_dir).await.ok();
                return Err(err);
            }
        };

        tokio::spawn({
            let docker = Arc::clone(&self.docker);
            let server = server.uuid;

            async move {
                let mut wait = docker.wait_container(
                    &container.id,
                    Some(bollard::query_parameters::WaitContainerOptions {
                        condition: "next-exit".to_string(),
                    }),
                );
                let start_deadline = tokio::time::sleep(std::time::Duration::from_secs(120));
                tokio::pin!(start_deadline);
                let mut start_checked = false;
                let run_deadline = tokio::time::sleep(timeout.unwrap_or_default());
                tokio::pin!(run_deadline);

                let exit = loop {
                    tokio::select! {
                        exit = wait.next() => break exit,
                        _ = &mut run_deadline, if timeout.is_some() => {
                            tracing::warn!(
                                server = %server,
                                container = %container.id,
                                "script timed out, killing container"
                            );
                            break None;
                        }
                        _ = &mut start_deadline, if !start_checked => {
                            start_checked = true;
                            let never_started = match docker
                                .inspect_container_settled(&container.id, None)
                                .await
                            {
                                Ok(inspect) => {
                                    inspect.state.and_then(|state| state.status)
                                        == Some(bollard::plugin::ContainerStateStatusEnum::CREATED)
                                }
                                Err(DockerResponseServerError {
                                    status_code: 404, ..
                                }) => true,
                                Err(_) => false,
                            };
                            if never_started {
                                break None;
                            }
                        }
                    }
                };

                if let Some(Err(err)) = exit {
                    tracing::error!(
                        server = %server,
                        container = %container.id,
                        "script failed: {}",
                        err
                    );
                }

                if let Err(err) = docker.remove_container_forgiving(&container.id).await {
                    tracing::error!(
                        server = %server,
                        container = %container.id,
                        "failed to remove script container: {}",
                        err
                    );
                }

                tokio::fs::remove_dir_all(&script_dir).await.ok();
            }
        });

        Ok((handle, status_rx))
    }

    async fn resolve_internal_target(
        &self,
        server: &super::super::Server,
        port: u16,
    ) -> Result<Option<std::net::SocketAddr>, anyhow::Error> {
        let container_id = match find_running_container(
            &self.docker,
            &server.uuid.to_string(),
            Some("server_process"),
        )
        .await
        {
            Some(id) => id,
            None => return Ok(None),
        };

        if let Some(gateway) = self.host_gateway() {
            let binding = {
                let configuration = server.configuration.read().await;
                configuration
                    .allocations
                    .mappings
                    .iter()
                    .find(|(_, ports)| ports.contains(&port))
                    .and_then(|(ip, _)| ip.parse::<std::net::IpAddr>().ok())
            };

            if let Some(binding_ip) = binding {
                let target_ip = if binding_ip.is_unspecified() || binding_ip.is_loopback() {
                    gateway
                } else {
                    binding_ip
                };

                return Ok(Some(std::net::SocketAddr::new(target_ip, port)));
            }
        }

        let inspect = self
            .docker
            .inspect_container_settled(&container_id, None)
            .await?;

        let network_name = self.app_config.load().docker.network.name.clone();
        match inspect
            .network_settings
            .and_then(|settings| settings.networks)
            .and_then(|mut networks| networks.remove(&network_name))
            .and_then(|endpoint| endpoint.ip_address)
            .filter(|ip| !ip.is_empty())
        {
            Some(ip) => Ok(Some(std::net::SocketAddr::new(ip.parse()?, port))),
            None => Ok(None),
        }
    }
    async fn resolve_published_address(
        &self,
        server: &super::super::Server,
    ) -> Option<std::net::IpAddr> {
        let config = self.app_config.load();

        if config.docker.network.mode != "host" && !config.system.user.rootless.enabled {
            return None;
        }

        let ip = {
            let configuration = server.configuration.read().await;
            configuration
                .allocations
                .default
                .as_ref()?
                .ip
                .parse::<std::net::IpAddr>()
                .ok()?
        };

        match HostBinding::resolve(&config.docker.network, ip) {
            HostBinding::Address(address) => Some(address),
            HostBinding::Wildcard => Some(std::net::Ipv4Addr::LOCALHOST.into()),
            HostBinding::Unbound => None,
        }
    }

    async fn container_refs(
        &self,
        servers: &[super::super::Server],
    ) -> HashMap<uuid::Uuid, String> {
        let containers = self
            .docker
            .list_containers_settled(Some(bollard::query_parameters::ListContainersOptions {
                all: true,
                filters: Some(HashMap::from([
                    ("status".to_string(), vec!["running".to_string()]),
                    (
                        "label".to_string(),
                        vec!["ContainerType=server_process".to_string()],
                    ),
                ])),
                ..Default::default()
            }))
            .await
            .unwrap_or_default();

        let mut running = HashMap::new();
        for container in containers {
            if container.state != Some(bollard::plugin::ContainerSummaryStateEnum::RUNNING) {
                continue;
            }

            if let Some(server) = container_server(container.names.as_deref())
                && let Some(id) = container.id
            {
                running.insert(server, id);
            }
        }

        let mut refs = HashMap::with_capacity(servers.len());
        for server in servers {
            let container = match running.remove(&server.uuid) {
                Some(id) => id,
                None => container_name(&self.app_config, server).await,
            };

            refs.insert(server.uuid, container);
        }

        refs
    }

    async fn used_ports(
        &self,
        ips: &[std::net::IpAddr],
    ) -> Result<HashMap<std::net::IpAddr, Vec<super::UsedPort>>, anyhow::Error> {
        if ips.is_empty() {
            return Ok(HashMap::new());
        }

        let config = self.app_config.load();
        let bindings: Vec<(std::net::IpAddr, HostBinding)> = ips
            .iter()
            .map(|ip| (*ip, HostBinding::resolve(&config.docker.network, *ip)))
            .collect();
        let mut used: HashMap<std::net::IpAddr, HashMap<u16, Option<uuid::Uuid>>> =
            ips.iter().map(|ip| (*ip, HashMap::new())).collect();

        let containers = self
            .docker
            .list_containers_settled(Some(bollard::query_parameters::ListContainersOptions {
                all: false,
                ..Default::default()
            }))
            .await?;

        for container in containers {
            let server = container_server(container.names.as_deref());

            for port in container.ports.unwrap_or_default() {
                let Some(public_port) = port.public_port else {
                    continue;
                };

                for (ip, binding) in &bindings {
                    if binding.collides_with(port.ip.as_deref())
                        && let Some(ports) = used.get_mut(ip)
                    {
                        ports.entry(public_port).or_insert(server);
                    }
                }
            }
        }

        Ok(used
            .into_iter()
            .map(|(ip, ports)| {
                let mut ports: Vec<super::UsedPort> = ports
                    .into_iter()
                    .map(|(port, server)| super::UsedPort { port, server })
                    .collect();
                ports.sort_unstable_by_key(|port| port.port);

                (ip, ports)
            })
            .collect())
    }

    fn bandwidth(&self) -> Option<&crate::server::bandwidth::Bandwidth> {
        Some(&self.bandwidth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::configuration::ServerConfiguration;

    #[cfg(unix)]
    #[test]
    fn device_conversion_preserves_bindings_and_skips_invalid_entries() {
        tokio_test::block_on(async {
            let config = crate::config::Config::mock();
            config.mutate_in_place_for_testing().allowed_devices = vec!["/dev/null".into()];
            let mut configuration = ServerConfiguration::mock(uuid::Uuid::new_v4());
            for (source, permissions) in
                [("/dev/null", "rw"), ("/dev/zero", "rw"), ("/dev/null", "x")]
            {
                configuration
                    .devices
                    .push(crate::server::configuration::Device {
                        source: source.into(),
                        target: "/dev/custom".into(),
                        permissions: permissions.into(),
                    });
            }

            let devices = configuration.convert_devices(&config, None).await;
            assert_eq!(
                devices,
                vec![bollard::models::DeviceMapping {
                    path_on_host: Some("/dev/null".into()),
                    path_in_container: Some("/dev/custom".into()),
                    cgroup_permissions: Some("rw".into()),
                }]
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn device_conversion_keeps_kvm_independent_of_the_allowlist() {
        tokio_test::block_on(async {
            let config = crate::config::Config::mock();
            let mut configuration = ServerConfiguration::mock(uuid::Uuid::new_v4());
            configuration
                .devices
                .push(crate::server::configuration::Device {
                    source: "/dev/null".into(),
                    target: "/dev/custom".into(),
                    permissions: "rwm".into(),
                });
            assert!(
                configuration
                    .convert_devices(&config, None)
                    .await
                    .is_empty()
            );

            configuration.container.kvm_passthrough_enabled = true;
            let devices = configuration.convert_devices(&config, None).await;
            assert_eq!(
                devices,
                vec![bollard::models::DeviceMapping {
                    path_on_host: Some("/dev/kvm".into()),
                    path_in_container: Some("/dev/kvm".into()),
                    cgroup_permissions: Some("rwm".into()),
                }]
            );
        });
    }

    // cpu period scaling

    #[test]
    fn a_non_default_cpu_period_scales_every_quota_consistently() {
        let config = tokio_test::block_on(async { crate::config::Config::mock() });
        {
            let inner = config.mutate_in_place_for_testing();
            inner.docker.cpu_period = 20000;
            inner.docker.installer_limits.cpu = 100;
        }

        let mut configuration = ServerConfiguration::mock(uuid::Uuid::new_v4());
        configuration.build.cpu_limit = 250;

        let resources = configuration.convert_container_resources(&config);
        assert_eq!(resources.cpu_period, Some(20000));
        assert_eq!(resources.cpu_quota, Some(50000));
        assert_eq!(cgroup::CpuCgroup::limit_percent(50000, 20000), 250);

        // below the installer floor, which is a percentage of the same period
        configuration.build.cpu_limit = 50;
        let installer = configuration.installer_resources(&config);
        assert_eq!(installer.cpu_quota, Some(20000));
        assert_eq!(cgroup::CpuCgroup::limit_percent(20000, 20000), 100);

        // above the floor, the server limit is kept
        configuration.build.cpu_limit = 400;
        let installer = configuration.installer_resources(&config);
        assert_eq!(installer.cpu_quota, Some(80000));
    }

    // split_binds_with

    fn bind(source: &str, target: &str, read_only: bool) -> bollard::models::Mount {
        bollard::models::Mount {
            typ: Some(bollard::plugin::MountType::BIND),
            source: Some(source.to_string()),
            target: Some(target.to_string()),
            read_only: Some(read_only),
            ..Default::default()
        }
    }

    #[test]
    fn without_selinux_mounts_stay_structured() {
        let (mounts, binds) = split_binds_with(
            vec![bind("/var/lib/wings/volumes/a", "/home/container", false)],
            false,
            &[],
        );

        assert_eq!(mounts.len(), 1);
        assert_eq!(binds, None);
    }

    #[test]
    fn with_selinux_binds_carry_the_shared_relabel_option() {
        let (mounts, binds) = split_binds_with(
            vec![
                bind("/var/lib/wings/volumes/a", "/home/container", false),
                bind("/run/wings/etc/passwd", "/etc/passwd", true),
            ],
            true,
            &[],
        );

        assert!(mounts.is_empty());
        assert_eq!(
            binds,
            Some(vec![
                "/var/lib/wings/volumes/a:/home/container:rw,z".to_string(),
                "/run/wings/etc/passwd:/etc/passwd:ro,z".to_string(),
            ])
        );
    }

    #[test]
    fn kernel_filesystems_are_never_relabelled() {
        let (mounts, binds) = split_binds_with(
            vec![
                bind("/dev/hugepages", "/dev/hugepages", false),
                bind("/var/lib/wings/volumes/a", "/home/container", false),
            ],
            true,
            &[],
        );

        assert_eq!(
            mounts.first().and_then(|mount| mount.source.as_deref()),
            Some("/dev/hugepages")
        );
        assert_eq!(
            binds,
            Some(vec![
                "/var/lib/wings/volumes/a:/home/container:rw,z".to_string()
            ])
        );
    }

    #[test]
    fn mount_options_without_selinux_become_binds() {
        let (mounts, binds) = split_binds_with(
            vec![
                bind("/var/lib/wings/volumes/a", "/home/container", false),
                bind("/run/wings/etc/passwd", "/etc/passwd", true),
            ],
            false,
            &["idmap".to_string()],
        );

        assert!(mounts.is_empty());
        assert_eq!(
            binds,
            Some(vec![
                "/var/lib/wings/volumes/a:/home/container:rw,idmap".to_string(),
                "/run/wings/etc/passwd:/etc/passwd:ro,idmap".to_string(),
            ])
        );
    }

    #[test]
    fn relabel_precedes_mount_options_in_configured_order() {
        let (mounts, binds) = split_binds_with(
            vec![bind("/var/lib/wings/volumes/a", "/home/container", true)],
            true,
            &["noexec".to_string(), "idmap".to_string()],
        );

        assert!(mounts.is_empty());
        assert_eq!(
            binds,
            Some(vec![
                "/var/lib/wings/volumes/a:/home/container:ro,z,noexec,idmap".to_string()
            ])
        );
    }

    #[test]
    fn blank_mount_options_are_ignored() {
        let (mounts, binds) = split_binds_with(
            vec![bind("/var/lib/wings/volumes/a", "/home/container", false)],
            false,
            &[String::new(), "  ".to_string()],
        );

        assert_eq!(mounts.len(), 1);
        assert_eq!(binds, None);

        let (mounts, binds) = split_binds_with(
            vec![bind("/var/lib/wings/volumes/a", "/home/container", false)],
            false,
            &[" idmap ".to_string(), " ".to_string()],
        );

        assert!(mounts.is_empty());
        assert_eq!(
            binds,
            Some(vec![
                "/var/lib/wings/volumes/a:/home/container:rw,idmap".to_string()
            ])
        );
    }

    #[test]
    fn kernel_filesystems_keep_structured_mounts_with_mount_options() {
        let (mounts, binds) = split_binds_with(
            vec![
                bind("/sys/fs/cgroup", "/sys/fs/cgroup", true),
                bind("/proc/cpuinfo", "/proc/cpuinfo", true),
                bind("/devices/a", "/home/container", false),
            ],
            false,
            &["idmap".to_string()],
        );

        assert_eq!(
            mounts
                .iter()
                .map(|mount| mount.source.as_deref())
                .collect::<Vec<_>>(),
            vec![Some("/sys/fs/cgroup"), Some("/proc/cpuinfo")]
        );
        assert_eq!(
            binds,
            Some(vec!["/devices/a:/home/container:rw,idmap".to_string()])
        );
    }

    // registry_matches

    #[test]
    fn registry_host_must_equal_the_image_host_exactly() {
        for (registry, image, expected) in [
            ("ghcr.io", "ghcr.io/org/img:tag", true),
            ("GHCR.io", "ghcr.IO/img", true),
            ("ghcr.io/", "ghcr.io/img", true),
            (
                "registry.example.com:5000",
                "registry.example.com:5000/img",
                true,
            ),
            ("ghcr.io", "ghcr.io.example.com/img", false),
            ("ghcr.io", "evilghcr.io/img", false),
            (
                "registry.example.com:5000",
                "registry.example.com:5001/img",
                false,
            ),
            (
                "registry.example.com:5000",
                "registry.example.com/img",
                false,
            ),
        ] {
            assert_eq!(
                registry_matches(registry, image),
                expected,
                "{registry} vs {image}"
            );
        }
    }

    #[test]
    fn hostless_images_and_empty_registry_hosts_never_match() {
        for (registry, image) in [
            ("ubuntu", "ubuntu:latest"),
            ("docker.io", "ubuntu:latest"),
            ("", "ghcr.io/img"),
            ("", "/img"),
            ("/org", "/org/img"),
            ("/org", "ghcr.io/org/img"),
        ] {
            assert!(!registry_matches(registry, image), "{registry} vs {image}");
        }
    }

    #[test]
    fn registry_path_prefix_must_end_at_a_component_boundary() {
        for (image, expected) in [
            ("host:5000/org/img", true),
            ("host:5000/org/img:tag", true),
            ("host:5000/org:tag", true),
            ("host:5000/org@sha256:abcdef", true),
            ("host:5000/organisation/img", false),
            ("host:5000/other/img", false),
        ] {
            assert_eq!(
                registry_matches("host:5000/org", image),
                expected,
                "{image}"
            );
            assert_eq!(
                registry_matches("host:5000/org/", image),
                expected,
                "{image} (trailing slash)"
            );
        }
    }

    // registry_credentials

    fn config_with_registries(registries: &[&str]) -> crate::config::InnerConfig {
        let mut config = crate::config::InnerConfig::default();
        for registry in registries {
            config.docker.registries.insert(
                registry.to_string(),
                crate::config::DockerRegistryConfiguration {
                    username: format!("user-{registry}"),
                    password: format!("pass-{registry}"),
                },
            );
        }
        config
    }

    #[test]
    fn the_most_specific_matching_registry_supplies_the_credentials() {
        let config = config_with_registries(&["ghcr.io", "ghcr.io/org", "ghcr.io/org/team"]);

        let credentials = registry_credentials(&config, "ghcr.io/org/team/img:tag").unwrap();
        assert_eq!(
            credentials.username.as_deref(),
            Some("user-ghcr.io/org/team")
        );
        assert_eq!(
            credentials.password.as_deref(),
            Some("pass-ghcr.io/org/team")
        );
        assert_eq!(
            credentials.serveraddress.as_deref(),
            Some("ghcr.io/org/team")
        );

        let credentials = registry_credentials(&config, "ghcr.io/org/other").unwrap();
        assert_eq!(credentials.serveraddress.as_deref(), Some("ghcr.io/org"));

        let credentials = registry_credentials(&config, "ghcr.io/elsewhere/img").unwrap();
        assert_eq!(credentials.serveraddress.as_deref(), Some("ghcr.io"));
    }

    #[test]
    fn lookalike_or_unconfigured_hosts_get_no_registry_credentials() {
        let config = config_with_registries(&["ghcr.io"]);

        for image in [
            "ghcr.io.attacker.tld/img",
            "docker.io/library/ubuntu",
            "ubuntu:latest",
        ] {
            assert!(registry_credentials(&config, image).is_none(), "{image}");
        }
    }
}
