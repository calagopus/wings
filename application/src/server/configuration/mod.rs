use crate::server::executor::docker::runtime::ContainerRuntimeKind;
use anyhow::Context;
use compact_str::ToCompactString;
use serde::{Deserialize, Serialize};
use serde_default::DefaultFromSerde;
use std::{
    collections::{BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::OnceLock,
};
use utoipa::ToSchema;

pub mod process;
pub mod seccomp;

pub const CONTAINER_ROOT: &str = "/home/container";

fn is_plain_absolute_path(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
}

/// Like [`is_plain_absolute_path`] for a path inside the container, which is rooted at `/` no
/// matter what the host considers absolute.
fn is_plain_container_path(path: &Path) -> bool {
    path.has_root()
        && path.components().all(|component| {
            matches!(
                component,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        })
}

fn parse_cpu_list(list: &str) -> Option<Vec<u64>> {
    let mut cpus = Vec::new();

    for part in list.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }

        match part.split_once('-') {
            Some((start, end)) => {
                let start: u64 = start.trim().parse().ok()?;
                let end: u64 = end.trim().parse().ok()?;
                if start > end {
                    return None;
                }

                cpus.extend(start..=end);
            }
            None => cpus.push(part.parse().ok()?),
        }
    }

    Some(cpus)
}

fn numa_memory_nodes(threads: &str) -> Option<String> {
    static NUMA_NODE_CPUS: OnceLock<Vec<(u64, Vec<u64>)>> = OnceLock::new();

    let nodes = NUMA_NODE_CPUS.get_or_init(|| {
        let mut nodes = Vec::new();

        let Ok(entries) = std::fs::read_dir("/sys/devices/system/node") else {
            return nodes;
        };

        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name
                .to_string_lossy()
                .strip_prefix("node")
                .and_then(|id| id.parse().ok())
            else {
                continue;
            };

            let Ok(cpulist) = std::fs::read_to_string(entry.path().join("cpulist")) else {
                continue;
            };

            if let Some(cpus) = parse_cpu_list(&cpulist) {
                nodes.push((id, cpus));
            }
        }

        nodes
    });

    if nodes.len() < 2 {
        return None;
    }

    let cpus = parse_cpu_list(threads)?;
    let mut node_ids = BTreeSet::new();
    for cpu in cpus {
        node_ids.insert(nodes.iter().find(|(_, cpus)| cpus.contains(&cpu))?.0);
    }

    if node_ids.is_empty() {
        return None;
    }

    Some(
        node_ids
            .into_iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(","),
    )
}

#[derive(ToSchema, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct Mount {
    #[serde(skip_deserializing, default)]
    pub default: bool,

    pub target: compact_str::CompactString,
    pub source: compact_str::CompactString,
    pub read_only: bool,
}

#[derive(Default)]
pub struct AllowedMounts(Vec<PathBuf>);

impl AllowedMounts {
    pub async fn load(config: &crate::config::Config) -> Self {
        let configured = config.load().allowed_mounts.clone();

        Self::from_entries(configured).await
    }

    pub async fn from_entries<E: AsRef<Path>>(entries: impl IntoIterator<Item = E>) -> Self {
        let entries = owned_entries(entries);

        tokio::task::spawn_blocking(move || Self::from_entries_blocking(entries))
            .await
            .unwrap_or_default()
    }

    pub fn load_blocking(config: &crate::config::Config) -> Self {
        Self::from_entries_blocking(
            config
                .load()
                .allowed_mounts
                .iter()
                .map(|entry| entry.as_str()),
        )
    }

    pub fn from_entries_blocking<E: AsRef<Path>>(entries: impl IntoIterator<Item = E>) -> Self {
        Self(load_allowed_paths(entries, "allowed_mounts"))
    }
}

impl Mount {
    /// The target relative to [`CONTAINER_ROOT`], unless it lies outside or is the root.
    pub fn container_relative_target(&self) -> Option<&str> {
        self.target
            .strip_prefix(CONTAINER_ROOT)?
            .strip_prefix('/')
            .filter(|target| !target.is_empty())
    }

    pub async fn resolve_allowed_source(
        &self,
        allowed: &AllowedMounts,
    ) -> Result<PathBuf, anyhow::Error> {
        let mount = self.clone();
        let allowed = AllowedMounts(allowed.0.clone());

        tokio::task::spawn_blocking(move || mount.resolve_allowed_source_blocking(&allowed)).await?
    }

    pub fn resolve_allowed_source_blocking(
        &self,
        allowed: &AllowedMounts,
    ) -> Result<PathBuf, anyhow::Error> {
        resolve_allowed_path(&self.source, &self.target, &allowed.0, "allowed_mounts")
    }
}

#[derive(ToSchema, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct Device {
    pub target: compact_str::CompactString,
    pub source: compact_str::CompactString,
    #[serde(default = "device_permissions")]
    pub permissions: compact_str::CompactString,
}

fn device_permissions() -> compact_str::CompactString {
    "rwm".into()
}

#[cfg(unix)]
#[derive(Default)]
pub struct AllowedDevices(Vec<PathBuf>);

#[cfg(unix)]
impl AllowedDevices {
    pub async fn load(config: &crate::config::Config) -> Self {
        let configured = config.load().allowed_devices.clone();

        Self::from_entries(configured).await
    }

    pub async fn from_entries<E: AsRef<Path>>(entries: impl IntoIterator<Item = E>) -> Self {
        let entries = owned_entries(entries);

        tokio::task::spawn_blocking(move || Self(load_allowed_paths(entries, "allowed_devices")))
            .await
            .unwrap_or_default()
    }
}

#[cfg(unix)]
impl Device {
    pub async fn resolve_allowed_source(
        &self,
        allowed: &AllowedDevices,
    ) -> Result<PathBuf, anyhow::Error> {
        use std::os::unix::fs::FileTypeExt;

        if self.permissions.is_empty()
            || !self
                .permissions
                .bytes()
                .all(|permission| matches!(permission, b'r' | b'w' | b'm'))
        {
            return Err(anyhow::anyhow!(
                "permissions {} must be a nonempty combination of r, w and m",
                self.permissions
            ));
        }

        let source = {
            let (source, target) = (self.source.clone(), self.target.clone());
            let allowed = allowed.0.clone();

            tokio::task::spawn_blocking(move || {
                resolve_allowed_path(&source, &target, &allowed, "allowed_devices")
            })
            .await??
        };
        let file_type = tokio::fs::metadata(&source).await?.file_type();
        if !file_type.is_char_device() && !file_type.is_block_device() {
            return Err(anyhow::anyhow!(
                "source {} is not a character or block device",
                source.display()
            ));
        }

        Ok(source)
    }
}

fn owned_entries<E: AsRef<Path>>(entries: impl IntoIterator<Item = E>) -> Vec<PathBuf> {
    entries
        .into_iter()
        .map(|entry| entry.as_ref().to_path_buf())
        .collect()
}

fn load_allowed_paths<E: AsRef<Path>>(
    entries: impl IntoIterator<Item = E>,
    name: &str,
) -> Vec<PathBuf> {
    let entries = entries.into_iter();

    let mut allowed = Vec::with_capacity(entries.size_hint().0);
    for entry in entries {
        let entry = entry.as_ref();

        match std::fs::canonicalize(entry) {
            Ok(path) => allowed.push(path),
            Err(err) => {
                tracing::warn!(
                    "ignoring {} entry {}, it could not be resolved: {:#?}",
                    name,
                    entry.display(),
                    err
                );
            }
        }
    }

    allowed
}

fn resolve_allowed_path(
    source: &str,
    target: &str,
    allowed: &[PathBuf],
    name: &str,
) -> Result<PathBuf, anyhow::Error> {
    if allowed.is_empty() {
        return Err(anyhow::anyhow!("{name} is empty"));
    }

    if !is_plain_container_path(Path::new(target)) {
        return Err(anyhow::anyhow!(
            "target {target} is not an absolute, normalized path"
        ));
    }

    if !is_plain_absolute_path(Path::new(source)) {
        return Err(anyhow::anyhow!(
            "source {source} is not an absolute, normalized path"
        ));
    }

    let resolved = std::fs::canonicalize(source)
        .with_context(|| format!("source {source} could not be resolved"))?;

    if !allowed.iter().any(|allowed| resolved.starts_with(allowed)) {
        return Err(anyhow::anyhow!(
            "source {source} resolves to {}, which is outside {name}",
            resolved.display()
        ));
    }

    Ok(resolved)
}

#[derive(Clone, Deserialize, Serialize)]
pub struct ScheduleAction {
    pub uuid: uuid::Uuid,

    #[serde(flatten)]
    pub action: super::schedule::actions::ScheduleAction,
}

#[derive(ToSchema, Clone, Deserialize, Serialize)]
pub struct Schedule {
    pub uuid: uuid::Uuid,
    #[schema(value_type = serde_json::Value)]
    pub triggers: Vec<super::schedule::ScheduleTrigger>,
    #[schema(value_type = serde_json::Value)]
    pub condition: super::schedule::conditions::ScheduleCondition,
    #[schema(value_type = Vec<serde_json::Value>)]
    pub actions: Vec<ScheduleAction>,
}

nestify::nest! {
    #[derive(ToSchema, Deserialize, Serialize)]
    pub struct ServerConfiguration {
        pub uuid: uuid::Uuid,
        pub start_on_completion: Option<bool>,

        #[schema(inline)]
        pub meta: #[derive(ToSchema, Deserialize, Serialize)] pub struct ServerConfigurationMeta {
            pub name: compact_str::CompactString,
            pub description: compact_str::CompactString,
        },

        pub suspended: bool,
        pub invocation: compact_str::CompactString,
        pub skip_egg_scripts: bool,

        pub entrypoint: Option<Vec<String>>,
        pub environment: HashMap<compact_str::CompactString, serde_json::Value>,
        #[serde(default)]
        pub labels: HashMap<String, String>,
        #[serde(default)]
        pub backups: Vec<uuid::Uuid>,
        #[serde(default)]
        pub database_backups: Vec<uuid::Uuid>,
        #[serde(default)]
        pub schedules: Vec<Schedule>,

        #[schema(inline)]
        pub allocations: #[derive(ToSchema, Deserialize, Serialize, PartialEq, Eq)] pub struct ServerConfigurationAllocations {
            pub force_outgoing_ip: bool,

            #[schema(inline)]
            pub default: Option<#[derive(ToSchema, Deserialize, Serialize, PartialEq, Eq)] pub struct ServerConfigurationAllocationsDefault {
                pub ip: compact_str::CompactString,
                pub port: u16,
            }>,

            #[serde(default, deserialize_with = "crate::deserialize::deserialize_defaultable")]
            pub mappings: HashMap<compact_str::CompactString, Vec<u16>>,
        },
        #[schema(inline)]
        pub build: #[derive(ToSchema, Deserialize, Serialize)] pub struct ServerConfigurationBuild {
            pub memory_limit: i64,
            #[serde(default, deserialize_with = "crate::deserialize::deserialize_defaultable")]
            pub overhead_memory: i64,
            pub swap: i64,
            pub io_weight: Option<u16>,
            pub cpu_limit: i64,
            pub disk_space: u64,
            pub threads: Option<compact_str::CompactString>,
            pub oom_disabled: bool,
            #[serde(default)]
            pub bandwidth: crate::server::bandwidth::limits::BandwidthLimits,
        },
        pub mounts: Vec<Mount>,
        #[serde(default)]
        pub devices: Vec<Device>,
        #[serde(default, deserialize_with = "crate::deserialize::deserialize_nullable")]
        pub firewall: Vec<super::firewall::FirewallRule>,
        #[schema(inline)]
        pub egg: #[derive(ToSchema, Deserialize, Serialize)] pub struct ServerConfigurationEgg {
            pub id: uuid::Uuid,
            #[serde(default, deserialize_with = "crate::deserialize::deserialize_defaultable")]
            pub file_denylist: Vec<compact_str::CompactString>,

            #[serde(default, deserialize_with = "crate::deserialize::deserialize_defaultable")]
            #[schema(inline)]
            pub crash_detection: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde, Clone)] #[serde(default)] pub struct ServerConfigurationEggCrashDetection {
                pub enabled: Option<bool>,
                pub detect_clean_exit_as_crash: Option<bool>,
                pub timeout: Option<u64>,
                pub clean_exit_codes: Option<Vec<i32>>,
            },
        },

        #[schema(inline)]
        pub container: #[derive(ToSchema, Deserialize, Serialize, PartialEq, Eq)] pub struct ServerConfigurationContainer {
            pub image: compact_str::CompactString,
            pub timezone: Option<compact_str::CompactString>,

            #[serde(default)]
            pub hugepages_passthrough_enabled: bool,
            #[serde(default)]
            pub kvm_passthrough_enabled: bool,

            #[serde(default)]
            #[schema(inline)]
            pub seccomp: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde, PartialEq, Eq)] pub struct ServerConfigurationContainerSeccomp {
                #[serde(default)]
                pub remove_allowed: Vec<compact_str::CompactString>,
            },
        },

        #[serde(default)]
        #[schema(inline)]
        pub auto_kill: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde, Clone, Copy)] pub struct ServerConfigurationAutoKill {
            #[serde(default)]
            pub enabled: bool,
            #[serde(default)]
            pub seconds: u64,
        },

        #[serde(default)]
        pub auto_start_behavior: crate::models::ServerAutoStartBehavior,

        #[serde(default)]
        #[schema(inline)]
        pub features: #[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde, Clone, Copy)] pub struct ServerConfigurationFeatures {
            #[serde(default)]
            #[schema(inline)]
            pub startup_cpu_boost: Option<#[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde, Clone, Copy)] #[serde(default)] pub struct ServerConfigurationFeaturesStartupCpuBoost {
                #[serde(default)]
                pub enabled: bool,
                #[serde(default = "crate::config::docker_startup_boost_timeout")]
                pub timeout: u64,
            }>,

            #[serde(default)]
            #[schema(inline)]
            pub runtime_cpu_boost: Option<#[derive(ToSchema, Deserialize, Serialize, DefaultFromSerde, Clone, Copy)] #[serde(default)] pub struct ServerConfigurationFeaturesRuntimeCpuBoost {
                #[serde(default)]
                pub enabled: bool,
                #[serde(default = "crate::config::docker_runtime_boost_threshold")]
                pub threshold: u64,
                #[serde(default = "crate::config::docker_runtime_boost_sustained")]
                pub sustained: u64,
                #[serde(default = "crate::config::docker_runtime_boost_multiple")]
                pub multiple: f64,
                #[serde(default = "crate::config::docker_runtime_boost_duration")]
                pub duration: u64,
                #[serde(default = "crate::config::docker_runtime_boost_cooldown")]
                pub cooldown: u64,
            }>,
        },

        #[serde(default)]
        #[schema(inline)]
        pub trash: Option<#[derive(ToSchema, Deserialize, Serialize, Clone, Copy)] pub struct ServerConfigurationTrash {
            pub retention: u64,
            pub usage_threshold: Option<u64>,
        }>,
    }
}

impl ServerConfigurationFeatures {
    pub fn startup_cpu_boost(
        &self,
        config: &crate::config::Config,
    ) -> crate::config::DockerStartupBoost {
        let node = config.load().docker.startup_boost;

        match self.startup_cpu_boost {
            Some(boost) => crate::config::DockerStartupBoost {
                enabled: boost.enabled,
                timeout: boost.timeout,
                max_concurrent: node.max_concurrent,
            },
            None => node,
        }
    }

    pub fn runtime_cpu_boost(
        &self,
        config: &crate::config::Config,
    ) -> crate::config::DockerRuntimeBoost {
        let node = config.load().docker.runtime_boost;

        match self.runtime_cpu_boost {
            Some(boost) => crate::config::DockerRuntimeBoost {
                enabled: boost.enabled,
                threshold: boost.threshold,
                sustained: boost.sustained,
                multiple: boost.multiple,
                duration: boost.duration,
                cooldown: boost.cooldown,
                max_concurrent: node.max_concurrent,
            },
            None => node,
        }
    }
}

pub struct CrashDetection {
    pub enabled: bool,
    pub detect_clean_exit_as_crash: bool,
    pub timeout: u64,
    pub clean_exit_codes: Vec<i32>,
}

impl CrashDetection {
    pub fn is_clean_exit(&self, exit_code: i32, oom_killed: bool) -> bool {
        !oom_killed && self.clean_exit_codes.contains(&exit_code)
    }
}

impl ServerConfigurationEgg {
    pub fn crash_detection(&self, config: &crate::config::Config) -> CrashDetection {
        let config = config.load();
        let node = &config.system.crash_detection;
        let egg = &self.crash_detection;

        CrashDetection {
            enabled: node.enabled && egg.enabled.unwrap_or(true),
            detect_clean_exit_as_crash: egg
                .detect_clean_exit_as_crash
                .unwrap_or(node.detect_clean_exit_as_crash),
            timeout: egg.timeout.unwrap_or(node.timeout),
            clean_exit_codes: egg
                .clean_exit_codes
                .clone()
                .unwrap_or_else(|| node.clean_exit_codes.clone()),
        }
    }
}

impl ServerConfigurationBuild {
    pub fn has_pending_restart(&self, other: &Self, runtime: ContainerRuntimeKind) -> bool {
        self.memory_limit != other.memory_limit
            || self.overhead_memory != other.overhead_memory
            || self.swap != other.swap
            || self.io_weight != other.io_weight
            || self.threads != other.threads
            || self.oom_disabled != other.oom_disabled
            || (runtime.has_fixed_size() && self.cpu_limit != other.cpu_limit)
    }
}

impl ServerConfiguration {
    #[cfg(test)]
    pub fn mock(uuid: uuid::Uuid) -> Self {
        Self {
            uuid,
            start_on_completion: None,
            meta: ServerConfigurationMeta {
                name: "Example Server".into(),
                description: "This is an example server configuration.".into(),
            },
            suspended: false,
            invocation: "java -Xmx{{SERVER_MEMORY}}M -jar server.jar".into(),
            skip_egg_scripts: false,
            entrypoint: None,
            environment: HashMap::new(),
            labels: HashMap::new(),
            backups: Vec::new(),
            database_backups: Vec::new(),
            schedules: Vec::new(),
            allocations: ServerConfigurationAllocations {
                force_outgoing_ip: false,
                default: None,
                mappings: HashMap::new(),
            },
            build: ServerConfigurationBuild {
                memory_limit: 2048,
                overhead_memory: 256,
                swap: 1024,
                io_weight: Some(500),
                cpu_limit: 2,
                disk_space: 10240,
                threads: None,
                oom_disabled: false,
                bandwidth: crate::server::bandwidth::limits::BandwidthLimits::default(),
            },
            mounts: Vec::new(),
            devices: Vec::new(),
            firewall: Vec::new(),
            egg: ServerConfigurationEgg {
                id: uuid::Uuid::new_v4(),
                file_denylist: Vec::new(),
                crash_detection: ServerConfigurationEggCrashDetection::default(),
            },
            container: ServerConfigurationContainer {
                image: "example/image:latest".into(),
                timezone: None,
                hugepages_passthrough_enabled: false,
                kvm_passthrough_enabled: false,
                seccomp: ServerConfigurationContainerSeccomp {
                    remove_allowed: Vec::new(),
                },
            },
            auto_kill: ServerConfigurationAutoKill {
                enabled: false,
                seconds: 0,
            },
            auto_start_behavior: crate::models::ServerAutoStartBehavior::default(),
            features: ServerConfigurationFeatures::default(),
            trash: None,
        }
    }

    fn machine_id_path(&self, config: &crate::config::Config) -> PathBuf {
        config.vmount_path(self.uuid).join("machine-id")
    }

    fn machine_uuid_path(&self, config: &crate::config::Config) -> PathBuf {
        config.vmount_path(self.uuid).join("machine-uuid")
    }

    #[cfg(unix)]
    fn hosts_path(&self, config: &crate::config::Config) -> PathBuf {
        config.vmount_path(self.uuid).join("hosts")
    }

    #[cfg(unix)]
    fn default_hosts(&self) -> String {
        format!(
            "127.0.0.1\tlocalhost\n\
             ::1\tlocalhost ip6-localhost ip6-loopback\n\
             fe00::0\tip6-localnet\n\
             ff00::0\tip6-mcastprefix\n\
             ff02::1\tip6-allnodes\n\
             ff02::2\tip6-allrouters\n\
             127.0.0.2\t{}\n",
            self.uuid
        )
    }

    #[cfg_attr(not(unix), allow(unused_mut, unused_variables))]
    async fn vmounts(&self, config: &crate::config::Config) -> Vec<Mount> {
        let mut mounts = Vec::new();

        #[cfg(unix)]
        if config.load().system.machine_id.enabled {
            mounts.push(Mount {
                default: false,
                target: "/etc/machine-id".into(),
                source: self
                    .machine_id_path(config)
                    .to_string_lossy()
                    .to_compact_string(),
                read_only: true,
            });
            if config.load().docker.container_runtime.uses_host_kernel()
                && !config.load().system.user.rootless.enabled
                && tokio::fs::metadata("/sys/class/dmi/id/product_uuid")
                    .await
                    .is_ok()
            {
                mounts.push(Mount {
                    default: false,
                    target: "/sys/class/dmi/id/product_uuid".into(),
                    source: self
                        .machine_uuid_path(config)
                        .to_string_lossy()
                        .to_compact_string(),
                    read_only: true,
                });
            }
        }

        #[cfg(unix)]
        if config.load().tundra.enabled {
            mounts.push(Mount {
                default: false,
                target: "/etc/hosts".into(),
                source: self
                    .hosts_path(config)
                    .to_string_lossy()
                    .to_compact_string(),
                read_only: true,
            });
        }

        mounts
    }

    pub async fn mounts(
        &self,
        config: &crate::config::Config,
        filesystem: &super::filesystem::Filesystem,
    ) -> Vec<Mount> {
        let mut mounts = self.vmounts(config).await;

        mounts.push(Mount {
            default: true,
            target: CONTAINER_ROOT.into(),
            source: filesystem
                .get_base_fs_mount_path()
                .await
                .to_string_lossy()
                .into(),
            read_only: false,
        });

        #[cfg(unix)]
        if self.container.hugepages_passthrough_enabled {
            mounts.push(Mount {
                default: false,
                target: "/dev/hugepages".into(),
                source: "/dev/hugepages".into(),
                read_only: false,
            });
        }

        #[cfg(unix)]
        if config.load().system.passwd.enabled {
            let cfg = config.load();

            mounts.push(Mount {
                default: false,
                target: "/etc/group".into(),
                source: cfg
                    .system
                    .passwd
                    .directory
                    .as_path(&cfg)
                    .join("group")
                    .to_string_lossy()
                    .to_compact_string(),
                read_only: true,
            });
            mounts.push(Mount {
                default: false,
                target: "/etc/passwd".into(),
                source: cfg
                    .system
                    .passwd
                    .directory
                    .as_path(&cfg)
                    .join("passwd")
                    .to_string_lossy()
                    .to_compact_string(),
                read_only: true,
            });
        }

        if !self.mounts.is_empty() {
            let allowed = AllowedMounts::load(config).await;

            for mount in &self.mounts {
                let source = match mount.resolve_allowed_source(&allowed).await {
                    Ok(source) => source,
                    Err(err) => {
                        tracing::warn!(
                            server = %self.uuid,
                            "not mounting {} -> {}: {:#}",
                            mount.source,
                            mount.target,
                            err
                        );

                        continue;
                    }
                };

                mounts.push(Mount {
                    source: source.to_string_lossy().to_compact_string(),
                    ..mount.clone()
                });
            }
        }

        mounts
    }

    pub async fn ensure_vmounts(
        &self,
        config: &crate::config::Config,
    ) -> Result<(), std::io::Error> {
        let machine_id_path = self.machine_id_path(config);
        if let Some(parent) = machine_id_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&machine_id_path, self.uuid.simple().to_string()).await?;

        let machine_uuid_path = self.machine_uuid_path(config);
        if let Some(parent) = machine_uuid_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&machine_uuid_path, self.uuid.to_string()).await?;

        #[cfg(unix)]
        if config.load().tundra.enabled {
            let hosts_path = self.hosts_path(config);
            if let Some(parent) = hosts_path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }

            let existing = tokio::fs::read_to_string(&hosts_path)
                .await
                .unwrap_or_default();
            if !existing.contains(&format!("\t{}\n", self.uuid)) {
                tokio::fs::write(&hosts_path, self.default_hosts()).await?;
            }
        }

        Ok(())
    }

    pub async fn remove_vmounts(&self, config: &crate::config::Config) {
        let vmount_path = config.vmount_path(self.uuid);
        if let Err(err) = tokio::fs::remove_dir_all(&vmount_path).await {
            tracing::error!(
                server = %self.uuid,
                "failed to remove vmounts at {}: {:?}",
                vmount_path.to_string_lossy(),
                err
            );
        }
    }

    pub fn convert_container_resources(
        &self,
        config: &crate::config::Config,
    ) -> bollard::models::Resources {
        let real_memory = if self.build.memory_limit > 0 {
            self.build.memory_limit + self.build.overhead_memory
        } else {
            0
        };

        let memory = match real_memory {
            0 => None,
            limit => Some(
                config
                    .load()
                    .docker
                    .overhead
                    .get_memory(limit.into())
                    .as_bytes() as i64,
            ),
        };

        if self.build.oom_disabled && crate::server::executor::docker::cgroup::engine_unified() {
            tracing::warn!(
                server = %self.uuid,
                "oom_disabled is set, but the container engine discards it on cgroup v2 hosts"
            );
        }

        let mut resources = bollard::models::Resources {
            memory,
            memory_reservation: match real_memory {
                0 => None,
                limit => Some(limit * 1024 * 1024),
            },
            memory_swap: match memory {
                None => {
                    if self.build.swap != 0 {
                        tracing::warn!(
                            server = %self.uuid,
                            swap = self.build.swap,
                            "ignoring the swap limit, it cannot be set without a memory limit"
                        );
                    }

                    None
                }
                Some(memory) => match self.build.swap {
                    0 => Some(memory),
                    -1 => Some(-1),
                    limit => Some(memory + limit * 1024 * 1024),
                },
            },
            blkio_weight: self.build.io_weight,
            oom_kill_disable: Some(self.build.oom_disabled),
            pids_limit: match config.load().docker.container_pid_limit {
                0 => None,
                limit => Some(limit as i64),
            },
            cpuset_cpus: self.build.threads.clone().map(|t| t.into()),
            cpuset_mems: if config.load().docker.numa_memory_binding {
                self.build.threads.as_deref().and_then(numa_memory_nodes)
            } else {
                None
            },
            ..Default::default()
        };

        if self.build.cpu_limit > 0 {
            let period = config.load().docker.cpu_period_us();

            resources.cpu_quota = Some(self.build.cpu_limit * period / 100);
            resources.cpu_period = Some(period);
        } else {
            resources.cpu_quota = Some(-1);
        }

        resources
    }

    pub fn environment(&self, config: &crate::config::Config) -> Vec<String> {
        let mut environment = self.environment.clone();
        environment.reserve(5);

        environment.entry("TZ".into()).or_insert_with(|| {
            serde_json::Value::String(self.container.timezone.as_ref().map_or_else(
                || config.load().system.timezone.to_string(),
                |tz| tz.to_string(),
            ))
        });
        environment
            .entry("STARTUP".into())
            .or_insert_with(|| serde_json::Value::String(self.invocation.to_string()));
        environment
            .entry("SERVER_MEMORY".into())
            .or_insert_with(|| serde_json::Value::from(self.build.memory_limit));
        if let Some(default) = &self.allocations.default {
            environment
                .entry("SERVER_IP".into())
                .or_insert_with(|| serde_json::Value::String(default.ip.to_string()));
            environment
                .entry("SERVER_PORT".into())
                .or_insert_with(|| serde_json::Value::from(default.port));
        }

        environment
            .into_iter()
            .map(|(k, v)| {
                format!(
                    "{k}={}",
                    match v {
                        serde_json::Value::String(s) => s,
                        _ => v.to_string(),
                    }
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(source: impl AsRef<Path>) -> Mount {
        Mount {
            default: false,
            target: "/home/container/mounted".into(),
            source: source.as_ref().to_string_lossy().to_compact_string(),
            read_only: false,
        }
    }

    #[test]
    fn devices_default_to_empty_and_permissions_default_to_rwm() {
        let mut value = serde_json::to_value(ServerConfiguration::mock(uuid::Uuid::new_v4()))
            .expect("configuration should serialize");
        value
            .as_object_mut()
            .expect("configuration should be an object")
            .remove("devices");
        let configuration: ServerConfiguration =
            serde_json::from_value(value).expect("existing configurations should deserialize");
        assert!(configuration.devices.is_empty());

        let device: Device = serde_json::from_value(serde_json::json!({
            "source": "/dev/null", "target": "/dev/example"
        }))
        .expect("device should deserialize");
        assert_eq!(device.permissions, "rwm");
    }

    #[cfg(unix)]
    fn device(source: impl AsRef<Path>) -> Device {
        Device {
            source: source.as_ref().to_string_lossy().to_compact_string(),
            target: "/dev/example".into(),
            permissions: "rw".into(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn devices_allow_exact_paths_and_directory_ancestors() {
        tokio_test::block_on(async {
            for entry in ["/dev/null", "/dev"] {
                let allowed = AllowedDevices::from_entries([entry]).await;
                assert_eq!(
                    device("/dev/null")
                        .resolve_allowed_source(&allowed)
                        .await
                        .expect("device should be allowed"),
                    std::fs::canonicalize("/dev/null").expect("device should exist")
                );
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn devices_reject_empty_unrelated_and_unresolvable_allowlists() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().expect("temporary directory should exist");
            for allowed in [
                AllowedDevices::default(),
                AllowedDevices::from_entries([root.path()]).await,
                AllowedDevices::from_entries([root.path().join("missing")]).await,
            ] {
                assert!(
                    device("/dev/null")
                        .resolve_allowed_source(&allowed)
                        .await
                        .is_err()
                );
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn devices_resolve_symlinks_before_checking_the_allowlist() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().expect("temporary directory should exist");
            let alias = root.path().join("device");
            std::os::unix::fs::symlink("/dev/null", &alias).expect("symlink should be created");
            let allowed = AllowedDevices::from_entries([root.path()]).await;
            assert!(
                device(&alias)
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );

            let allowed = AllowedDevices::from_entries([&alias]).await;
            assert_eq!(
                device(&alias)
                    .resolve_allowed_source(&allowed)
                    .await
                    .expect("explicitly allowed alias should resolve"),
                std::fs::canonicalize("/dev/null").expect("device should exist")
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn devices_reject_regular_files_directories_and_missing_sources() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().expect("temporary directory should exist");
            let file = root.path().join("file");
            std::fs::write(&file, "data").expect("file should be created");
            let allowed = AllowedDevices::from_entries([root.path()]).await;
            for source in [root.path().to_path_buf(), file, root.path().join("missing")] {
                assert!(
                    device(source)
                        .resolve_allowed_source(&allowed)
                        .await
                        .is_err()
                );
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn devices_reject_relative_and_traversing_paths() {
        tokio_test::block_on(async {
            let allowed = AllowedDevices::from_entries(["/dev"]).await;
            for path in ["dev/null", "/dev/../dev/null"] {
                assert!(device(path).resolve_allowed_source(&allowed).await.is_err());
                let mut binding = device("/dev/null");
                binding.target = path.into();
                assert!(binding.resolve_allowed_source(&allowed).await.is_err());
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn devices_validate_cgroup_permissions() {
        tokio_test::block_on(async {
            let allowed = AllowedDevices::from_entries(["/dev/null"]).await;
            for permissions in ["r", "w", "m", "rw", "rwm", "mr"] {
                let mut binding = device("/dev/null");
                binding.permissions = permissions.into();
                assert!(binding.resolve_allowed_source(&allowed).await.is_ok());
            }
            for permissions in ["", "rwx", "R", "rw "] {
                let mut binding = device("/dev/null");
                binding.permissions = permissions.into();
                assert!(binding.resolve_allowed_source(&allowed).await.is_err());
            }
        });
    }

    fn resources(memory_limit: i64, swap: i64) -> bollard::models::Resources {
        let config = tokio_test::block_on(async { crate::config::Config::mock() });

        let mut configuration = ServerConfiguration::mock(uuid::Uuid::new_v4());
        configuration.build.memory_limit = memory_limit;
        configuration.build.overhead_memory = 0;
        configuration.build.swap = swap;

        configuration.convert_container_resources(&config)
    }

    // ServerConfiguration::convert_container_resources

    #[test]
    fn convert_container_resources_disables_swap_by_matching_the_memory_limit() {
        let resources = resources(2048, 0);

        assert!(resources.memory.is_some());
        assert_eq!(resources.memory_swap, resources.memory);
    }

    #[test]
    fn convert_container_resources_passes_unlimited_swap_through() {
        assert_eq!(resources(2048, -1).memory_swap, Some(-1));
    }

    #[test]
    fn convert_container_resources_adds_a_positive_swap_limit_to_the_memory_limit() {
        let resources = resources(2048, 512);

        assert_eq!(
            resources.memory_swap,
            Some(resources.memory.unwrap() + 512 * 1024 * 1024)
        );
    }

    #[test]
    fn convert_container_resources_never_sets_swap_without_a_memory_limit() {
        for swap in [0, -1, 512] {
            let resources = resources(0, swap);

            assert_eq!(resources.memory, None);
            assert_eq!(resources.memory_swap, None);
        }
    }

    #[test]
    fn convert_container_resources_leaves_cpu_shares_at_the_host_default() {
        assert_eq!(resources(2048, 0).cpu_shares, None);
    }

    // Mount::resolve_allowed_source

    #[test]
    fn resolve_allowed_source_accepts_a_subdirectory_of_an_allowed_path() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            let source = allowed_root.join("server-storage");
            std::fs::create_dir_all(&source).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            assert_eq!(
                mount(&source)
                    .resolve_allowed_source(&allowed)
                    .await
                    .unwrap(),
                source.canonicalize().unwrap()
            );
        });
    }

    #[test]
    fn resolve_allowed_source_accepts_an_allowed_path_itself() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            std::fs::create_dir_all(&allowed_root).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            assert_eq!(
                mount(&allowed_root)
                    .resolve_allowed_source(&allowed)
                    .await
                    .unwrap(),
                allowed_root.canonicalize().unwrap()
            );
        });
    }

    #[test]
    fn resolve_allowed_source_rejects_parent_dir_traversal() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            std::fs::create_dir_all(&allowed_root).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            assert!(
                mount(allowed_root.join("../..").as_path())
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );
            assert!(
                mount(allowed_root.join("../../../etc").as_path())
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn resolve_allowed_source_rejects_a_sibling_sharing_a_string_prefix() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("data");
            let sibling = root.path().join("database");
            std::fs::create_dir_all(&allowed_root).unwrap();
            std::fs::create_dir_all(&sibling).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            assert!(
                mount(&sibling)
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn resolve_allowed_source_rejects_a_symlink_out_of_an_allowed_path() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            let outside = root.path().join("outside");
            std::fs::create_dir_all(&allowed_root).unwrap();
            std::fs::create_dir_all(&outside).unwrap();

            let escape = allowed_root.join("escape");
            std::os::unix::fs::symlink(&outside, &escape).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            assert!(
                mount(&escape)
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn resolve_allowed_source_rejects_a_relative_source() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            std::fs::create_dir_all(&allowed_root).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            assert!(
                mount(Path::new("allowed"))
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn resolve_allowed_source_rejects_a_source_that_does_not_exist() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            std::fs::create_dir_all(&allowed_root).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            assert!(
                mount(allowed_root.join("missing").as_path())
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn resolve_allowed_source_rejects_a_non_normalized_target() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            std::fs::create_dir_all(&allowed_root).unwrap();

            let allowed = AllowedMounts::from_entries([&allowed_root]).await;

            let mut mount = mount(&allowed_root);
            mount.target = "/home/container/../../etc".into();

            assert!(mount.resolve_allowed_source(&allowed).await.is_err());
        });
    }

    #[test]
    fn resolve_allowed_source_rejects_everything_when_the_allowlist_is_empty() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let source = root.path().join("anything");
            std::fs::create_dir_all(&source).unwrap();

            let allowed = AllowedMounts::from_entries(Vec::<PathBuf>::new()).await;

            assert!(
                mount(&source)
                    .resolve_allowed_source(&allowed)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn allowed_mounts_drops_entries_that_do_not_resolve() {
        tokio_test::block_on(async {
            let root = tempfile::tempdir().unwrap();
            let allowed_root = root.path().join("allowed");
            std::fs::create_dir_all(&allowed_root).unwrap();

            let allowed =
                AllowedMounts::from_entries([&allowed_root, &root.path().join("missing")]).await;

            assert_eq!(allowed.0, vec![allowed_root.canonicalize().unwrap()]);
        });
    }

    fn egg_crash_detection(
        crash_detection: ServerConfigurationEggCrashDetection,
    ) -> ServerConfigurationEgg {
        let mut egg = ServerConfiguration::mock(uuid::Uuid::new_v4()).egg;
        egg.crash_detection = crash_detection;
        egg
    }

    // ServerConfigurationEgg::crash_detection
    #[test]
    fn egg_crash_detection_inherits_unset_fields_from_the_node() {
        let config = tokio_test::block_on(async { crate::config::Config::mock() });
        let node = &mut config.mutate_in_place_for_testing().system.crash_detection;
        node.detect_clean_exit_as_crash = false;
        node.timeout = 17;
        node.clean_exit_codes = vec![0, 143];

        let effective = egg_crash_detection(ServerConfigurationEggCrashDetection::default())
            .crash_detection(&config);
        assert!(effective.enabled);
        assert!(!effective.detect_clean_exit_as_crash);
        assert_eq!(effective.timeout, 17);
        assert_eq!(effective.clean_exit_codes, vec![0, 143]);
    }

    #[test]
    fn egg_crash_detection_overrides_win_over_the_node() {
        let config = tokio_test::block_on(async { crate::config::Config::mock() });
        let node = &mut config.mutate_in_place_for_testing().system.crash_detection;
        node.detect_clean_exit_as_crash = true;
        node.timeout = 60;
        node.clean_exit_codes = vec![0];

        let effective = egg_crash_detection(ServerConfigurationEggCrashDetection {
            enabled: None,
            detect_clean_exit_as_crash: Some(false),
            timeout: Some(5),
            clean_exit_codes: Some(vec![1, 130]),
        })
        .crash_detection(&config);
        assert!(effective.enabled);
        assert!(!effective.detect_clean_exit_as_crash);
        assert_eq!(effective.timeout, 5);
        assert_eq!(effective.clean_exit_codes, vec![1, 130]);
    }

    #[test]
    fn egg_crash_detection_can_disable_but_never_enable() {
        let config = tokio_test::block_on(async { crate::config::Config::mock() });
        for (node_enabled, egg_enabled, expected) in [
            (true, Some(false), false),
            (true, Some(true), true),
            (false, Some(true), false),
            (false, None, false),
        ] {
            config
                .mutate_in_place_for_testing()
                .system
                .crash_detection
                .enabled = node_enabled;
            let effective = egg_crash_detection(ServerConfigurationEggCrashDetection {
                enabled: egg_enabled,
                ..Default::default()
            })
            .crash_detection(&config);
            assert_eq!(
                effective.enabled, expected,
                "node {node_enabled}, egg {egg_enabled:?}"
            );
        }
    }

    // ServerConfigurationEggCrashDetection
    #[test]
    fn egg_crash_detection_deserializes_missing_null_and_malformed_as_unset() {
        let mut value = serde_json::to_value(ServerConfiguration::mock(uuid::Uuid::new_v4()))
            .expect("configuration should serialize");
        for crash_detection in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!("garbage")),
            Some(serde_json::json!({ "timeout": "soon" })),
        ] {
            let egg = value["egg"]
                .as_object_mut()
                .expect("egg should be an object");
            match &crash_detection {
                Some(crash_detection) => {
                    egg.insert("crash_detection".into(), crash_detection.clone());
                }
                None => {
                    egg.remove("crash_detection");
                }
            }

            let configuration: ServerConfiguration =
                serde_json::from_value(value.clone()).expect("configuration should deserialize");
            let parsed = configuration.egg.crash_detection;
            assert!(
                parsed.enabled.is_none()
                    && parsed.detect_clean_exit_as_crash.is_none()
                    && parsed.timeout.is_none()
                    && parsed.clean_exit_codes.is_none(),
                "{crash_detection:?}"
            );
        }
    }

    // CrashDetection::is_clean_exit
    #[test]
    fn is_clean_exit_requires_a_listed_code_and_no_oom_kill() {
        let crash_detection = CrashDetection {
            enabled: true,
            detect_clean_exit_as_crash: true,
            timeout: 60,
            clean_exit_codes: vec![0, 143],
        };
        assert!(crash_detection.is_clean_exit(0, false));
        assert!(crash_detection.is_clean_exit(143, false));
        assert!(!crash_detection.is_clean_exit(1, false));
        assert!(!crash_detection.is_clean_exit(0, true));
        assert!(!crash_detection.is_clean_exit(143, true));
    }
}
