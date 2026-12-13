use anyhow::Context;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, fmt, io::Write, path::Path, str::FromStr};
use utoipa::ToSchema;

#[derive(ToSchema, Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SftpHostKeyAlgorithm {
    #[serde(rename = "ssh-mldsa44-ed25519")]
    #[schema(rename = "ssh-mldsa44-ed25519")]
    MlDsa44Ed25519,
    #[serde(rename = "ssh-mldsa87-p384")]
    #[schema(rename = "ssh-mldsa87-p384")]
    MlDsa87P384,
    #[serde(rename = "ssh-ed25519")]
    #[schema(rename = "ssh-ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa-sha2-nistp256")]
    #[schema(rename = "ecdsa-sha2-nistp256")]
    EcdsaSha2NistP256,
    #[serde(rename = "ecdsa-sha2-nistp384")]
    #[schema(rename = "ecdsa-sha2-nistp384")]
    EcdsaSha2NistP384,
    #[serde(rename = "ecdsa-sha2-nistp521")]
    #[schema(rename = "ecdsa-sha2-nistp521")]
    EcdsaSha2NistP521,
    #[serde(rename = "ssh-rsa")]
    #[schema(rename = "ssh-rsa")]
    Rsa,
}

impl SftpHostKeyAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "ssh-mldsa44-ed25519",
            Self::MlDsa87P384 => "ssh-mldsa87-p384",
            Self::Ed25519 => "ssh-ed25519",
            Self::EcdsaSha2NistP256 => "ecdsa-sha2-nistp256",
            Self::EcdsaSha2NistP384 => "ecdsa-sha2-nistp384",
            Self::EcdsaSha2NistP521 => "ecdsa-sha2-nistp521",
            Self::Rsa => "ssh-rsa",
        }
    }

    pub const fn file_name(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "id_ssh_mldsa44_ed25519",
            Self::MlDsa87P384 => "id_ssh_mldsa87_p384",
            Self::Ed25519 => "id_ssh_ed25519",
            Self::EcdsaSha2NistP256 => "id_ecdsa_sha2_nistp256",
            Self::EcdsaSha2NistP384 => "id_ecdsa_sha2_nistp384",
            Self::EcdsaSha2NistP521 => "id_ecdsa_sha2_nistp521",
            Self::Rsa => "id_ssh_rsa",
        }
    }

    pub const fn to_ssh_algorithm(self) -> Algorithm {
        match self {
            Self::MlDsa44Ed25519 => Algorithm::MlDsa44Ed25519,
            Self::MlDsa87P384 => Algorithm::MlDsa87P384,
            Self::Ed25519 => Algorithm::Ed25519,
            Self::EcdsaSha2NistP256 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            Self::EcdsaSha2NistP384 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Self::EcdsaSha2NistP521 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
            Self::Rsa => Algorithm::Rsa { hash: None },
        }
    }

    pub fn matches_key_algorithm(self, algorithm: &Algorithm) -> bool {
        match self {
            Self::Rsa => matches!(algorithm, Algorithm::Rsa { .. }),
            other => *algorithm == other.to_ssh_algorithm(),
        }
    }
}

impl fmt::Display for SftpHostKeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SftpHostKeyAlgorithm {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ssh-mldsa44-ed25519" => Ok(Self::MlDsa44Ed25519),
            "ssh-mldsa87-p384" => Ok(Self::MlDsa87P384),
            "ssh-ed25519" => Ok(Self::Ed25519),
            "ecdsa-sha2-nistp256" => Ok(Self::EcdsaSha2NistP256),
            "ecdsa-sha2-nistp384" => Ok(Self::EcdsaSha2NistP384),
            "ecdsa-sha2-nistp521" => Ok(Self::EcdsaSha2NistP521),
            "ssh-rsa" => Ok(Self::Rsa),
            "rsa-sha2-256" | "rsa-sha2-512" => Err(anyhow::anyhow!(
                "use \"ssh-rsa\" for RSA host keys (rsa-sha2-256 and rsa-sha2-512 are negotiated automatically)"
            )),
            _ => Err(anyhow::anyhow!(
                "unsupported sftp host key algorithm \"{s}\", expected one of: ssh-mldsa44-ed25519, ssh-mldsa87-p384, ssh-ed25519, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, ssh-rsa"
            )),
        }
    }
}

#[derive(ToSchema, Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SftpPostQuantumKexMode {
    #[default]
    Preferred,
    Required,
    Disabled,
}

impl SftpPostQuantumKexMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preferred => "preferred",
            Self::Required => "required",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for SftpPostQuantumKexMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const PREFERRED_KEX: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::SNTRUP761X25519_SHA512,
    russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
    russh::kex::MLKEM768NISTP256_SHA256,
    russh::kex::MLKEM1024NISTP384_SHA384,
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::DH_GEX_SHA256,
    russh::kex::DH_G18_SHA512,
    russh::kex::DH_G17_SHA512,
    russh::kex::DH_G16_SHA512,
    russh::kex::DH_G15_SHA512,
    russh::kex::DH_G14_SHA256,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

const REQUIRED_PQ_KEX: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::SNTRUP761X25519_SHA512,
    russh::kex::SNTRUP761X25519_SHA512_OPENSSH,
    russh::kex::MLKEM768NISTP256_SHA256,
    russh::kex::MLKEM1024NISTP384_SHA384,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

const CLASSICAL_KEX: &[russh::kex::Name] = &[
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::DH_GEX_SHA256,
    russh::kex::DH_G18_SHA512,
    russh::kex::DH_G17_SHA512,
    russh::kex::DH_G16_SHA512,
    russh::kex::DH_G15_SHA512,
    russh::kex::DH_G14_SHA256,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

const PREFERRED_KEYS: &[Algorithm] = &[
    Algorithm::MlDsa44Ed25519,
    Algorithm::MlDsa87P384,
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa { hash: None },
];

const PREFERRED_CIPHERS: &[russh::cipher::Name] = &[
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_192_CTR,
    russh::cipher::AES_128_CTR,
];

pub fn build_preferred(mode: SftpPostQuantumKexMode) -> russh::Preferred {
    let kex = match mode {
        SftpPostQuantumKexMode::Preferred => PREFERRED_KEX,
        SftpPostQuantumKexMode::Required => REQUIRED_PQ_KEX,
        SftpPostQuantumKexMode::Disabled => CLASSICAL_KEX,
    };

    russh::Preferred {
        kex: Cow::Borrowed(kex),
        key: Cow::Borrowed(PREFERRED_KEYS),
        cipher: Cow::Borrowed(PREFERRED_CIPHERS),
        ..russh::Preferred::DEFAULT
    }
}

pub fn build_server_config(
    config: &crate::config::InnerConfig,
    keys: Vec<PrivateKey>,
) -> russh::server::Config {
    russh::server::Config {
        server_id: russh::SshId::Standard("SSH-2.0-Calagopus-Wings".into()),
        auth_rejection_time: std::time::Duration::from_secs(0),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        maximum_packet_size: 32 * 1024,
        keepalive_interval: Some(std::time::Duration::from_secs(60)),
        max_auth_attempts: 6,
        methods: super::auth_methods(config),
        channel_buffer_size: 1024,
        event_buffer_size: 1024,
        keys,
        nodelay: true,
        preferred: build_preferred(config.system.sftp.post_quantum_kex),
        ..Default::default()
    }
}

pub async fn load_or_generate_host_keys(
    key_dir: &Path,
    algorithms: &[SftpHostKeyAlgorithm],
) -> Result<Vec<PrivateKey>, anyhow::Error> {
    if algorithms.is_empty() {
        return Err(anyhow::anyhow!(
            "at least one sftp host key algorithm must be configured"
        ));
    }

    let mut keys = Vec::with_capacity(algorithms.len());

    for &algorithm in algorithms {
        let key_file = key_dir.join(algorithm.file_name());

        let key = match tokio::fs::read(&key_file).await {
            Ok(bytes) => {
                let key = PrivateKey::from_openssh(bytes).with_context(|| {
                    format!("failed to parse sftp host key {}", key_file.display())
                })?;

                if key.is_encrypted() {
                    return Err(anyhow::anyhow!(
                        "sftp host key {} is encrypted; passphrases are not supported",
                        key_file.display()
                    ));
                }

                if !algorithm.matches_key_algorithm(&key.algorithm()) {
                    return Err(anyhow::anyhow!(
                        "sftp host key {} has algorithm {}, expected {}",
                        key_file.display(),
                        key.algorithm(),
                        algorithm
                    ));
                }

                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;

                    if let Err(err) = tokio::fs::set_permissions(
                        &key_file,
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .await
                    {
                        tracing::warn!(
                            path = %key_file.display(),
                            "failed to restrict sftp host key permissions: {}",
                            err
                        );
                    }
                }

                tracing::info!(
                    algorithm = %key.algorithm(),
                    fingerprint = %key.fingerprint(Default::default()),
                    "loaded existing sftp host key"
                );

                key
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!(%algorithm, "generating new sftp host key");

                let key_dir = key_dir.to_path_buf();
                let key_file_owned = key_file.clone();
                let key =
                    tokio::task::spawn_blocking(move || -> Result<PrivateKey, anyhow::Error> {
                        let key =
                            PrivateKey::random(&mut rand::rng(), algorithm.to_ssh_algorithm())
                                .with_context(|| {
                                    format!("failed to generate {algorithm} sftp host key")
                                })?;
                        let encoded = key
                            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
                            .context("failed to encode sftp host key to OpenSSH format")?;

                        if !key_dir.exists() {
                            std::fs::create_dir_all(&key_dir).with_context(|| {
                                format!(
                                    "failed to create sftp host key directory {}",
                                    key_dir.display()
                                )
                            })?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;

                                std::fs::set_permissions(
                                    &key_dir,
                                    std::fs::Permissions::from_mode(0o700),
                                )
                                .with_context(|| {
                                    format!(
                                        "failed to set permissions on sftp host key directory {}",
                                        key_dir.display()
                                    )
                                })?;
                            }
                        }

                        let mut staged =
                            tempfile::NamedTempFile::new_in(&key_dir).with_context(|| {
                                format!(
                                    "failed to create temporary sftp host key file in {}",
                                    key_dir.display()
                                )
                            })?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;

                            staged
                                .as_file()
                                .set_permissions(std::fs::Permissions::from_mode(0o600))
                                .context("failed to set permissions on temporary sftp host key")?;
                        }
                        staged
                            .write_all(encoded.as_bytes())
                            .context("failed to write temporary sftp host key")?;
                        staged
                            .as_file()
                            .sync_all()
                            .context("failed to sync temporary sftp host key")?;
                        staged.persist(&key_file_owned).with_context(|| {
                            format!(
                                "failed to persist sftp host key {}",
                                key_file_owned.display()
                            )
                        })?;

                        Ok(key)
                    })
                    .await
                    .context("sftp host key generation task failed")??;

                tracing::info!(
                    algorithm = %key.algorithm(),
                    fingerprint = %key.fingerprint(Default::default()),
                    "new sftp host key generated"
                );

                key
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("failed to read sftp host key {}", key_file.display())
                });
            }
        };

        keys.push(key);
    }

    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::{
        SftpHostKeyAlgorithm, SftpPostQuantumKexMode, build_preferred, build_server_config,
        load_or_generate_host_keys,
    };
    use russh::keys::{
        Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
        PublicKeyOrCertificate, ssh_key::LineEnding,
    };
    use russh::{Disconnect, MethodKind, Names, Preferred, client, kex, server};
    use std::borrow::Cow;
    use std::sync::{Arc, Mutex};

    struct AcceptAuthServer;

    impl server::Handler for AcceptAuthServer {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _public_key: server::VerifiedPublicKey<'_>,
        ) -> Result<server::Auth, Self::Error> {
            Ok(server::Auth::Accept)
        }
    }

    struct RecordingClient {
        negotiated: Arc<Mutex<Option<Names>>>,
        server_key: Arc<Mutex<Option<PublicKey>>>,
    }

    impl client::Handler for RecordingClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            server_public_key: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            *self.server_key.lock().expect("lock") = Some(server_public_key.public_key());
            Ok(true)
        }

        async fn kex_done(
            &mut self,
            _shared_secret: Option<&[u8]>,
            names: &Names,
            _session: &mut client::Session,
        ) -> Result<(), Self::Error> {
            *self.negotiated.lock().expect("lock") = Some(names.clone());
            Ok(())
        }
    }

    fn client_with_kex(mut kex_list: Vec<kex::Name>) -> Preferred {
        kex_list.push(kex::EXTENSION_SUPPORT_AS_CLIENT);
        kex_list.push(kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT);
        Preferred {
            kex: Cow::Owned(kex_list),
            ..Preferred::default()
        }
    }

    async fn connect_pair(
        server_config: Arc<server::Config>,
        client_preferred: Preferred,
    ) -> Result<(client::Handle<RecordingClient>, Names, PublicKey), russh::Error> {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            if let Ok(session) =
                server::run_stream(server_config, server_io, AcceptAuthServer).await
            {
                let _ = session.await;
            }
        });

        let negotiated = Arc::new(Mutex::new(None));
        let server_key = Arc::new(Mutex::new(None));
        let client_config = Arc::new(client::Config {
            preferred: client_preferred,
            ..Default::default()
        });
        let handle = client::connect_stream(
            client_config,
            client_io,
            RecordingClient {
                negotiated: Arc::clone(&negotiated),
                server_key: Arc::clone(&server_key),
            },
        )
        .await?;

        let names = negotiated
            .lock()
            .expect("lock")
            .take()
            .expect("kex_done should record negotiated names");
        let key = server_key
            .lock()
            .expect("lock")
            .take()
            .expect("check_server_key should record host key");

        Ok((handle, names, key))
    }

    // SftpHostKeyAlgorithm
    #[test]
    fn host_key_algorithm_mappings_serde_and_matching() {
        let cases = [
            (
                SftpHostKeyAlgorithm::MlDsa44Ed25519,
                "ssh-mldsa44-ed25519",
                "id_ssh_mldsa44_ed25519",
                Algorithm::MlDsa44Ed25519,
            ),
            (
                SftpHostKeyAlgorithm::MlDsa87P384,
                "ssh-mldsa87-p384",
                "id_ssh_mldsa87_p384",
                Algorithm::MlDsa87P384,
            ),
            (
                SftpHostKeyAlgorithm::Ed25519,
                "ssh-ed25519",
                "id_ssh_ed25519",
                Algorithm::Ed25519,
            ),
            (
                SftpHostKeyAlgorithm::EcdsaSha2NistP256,
                "ecdsa-sha2-nistp256",
                "id_ecdsa_sha2_nistp256",
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP256,
                },
            ),
            (
                SftpHostKeyAlgorithm::EcdsaSha2NistP384,
                "ecdsa-sha2-nistp384",
                "id_ecdsa_sha2_nistp384",
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP384,
                },
            ),
            (
                SftpHostKeyAlgorithm::EcdsaSha2NistP521,
                "ecdsa-sha2-nistp521",
                "id_ecdsa_sha2_nistp521",
                Algorithm::Ecdsa {
                    curve: EcdsaCurve::NistP521,
                },
            ),
            (
                SftpHostKeyAlgorithm::Rsa,
                "ssh-rsa",
                "id_ssh_rsa",
                Algorithm::Rsa { hash: None },
            ),
        ];

        for (alg, wire, file, ssh_alg) in cases {
            assert_eq!(alg.as_str(), wire);
            assert_eq!(alg.to_string(), wire);
            assert_eq!(alg.file_name(), file);
            assert_eq!(alg.to_ssh_algorithm(), ssh_alg);
            assert_eq!(
                wire.parse::<SftpHostKeyAlgorithm>()
                    .expect("parse wire name"),
                alg
            );
            assert_eq!(
                serde_json::to_value(alg).expect("serialize"),
                serde_json::json!(wire)
            );
            assert_eq!(
                serde_json::from_value::<SftpHostKeyAlgorithm>(serde_json::json!(wire))
                    .expect("deserialize"),
                alg
            );
            assert!(alg.matches_key_algorithm(&ssh_alg));
        }

        assert!(
            SftpHostKeyAlgorithm::Rsa.matches_key_algorithm(&Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            })
        );
        assert!(
            SftpHostKeyAlgorithm::Rsa.matches_key_algorithm(&Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            })
        );
        assert!(!SftpHostKeyAlgorithm::Rsa.matches_key_algorithm(&Algorithm::Ed25519));
        assert!(!SftpHostKeyAlgorithm::MlDsa44Ed25519.matches_key_algorithm(&Algorithm::Ed25519));
        assert!(
            !SftpHostKeyAlgorithm::EcdsaSha2NistP256.matches_key_algorithm(&Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            })
        );
    }

    #[test]
    fn host_key_algorithm_from_str_rejects_rsa_sha2_and_unknown() {
        for rsa_sig_alg in ["rsa-sha2-256", "rsa-sha2-512"] {
            let err = rsa_sig_alg
                .parse::<SftpHostKeyAlgorithm>()
                .expect_err("rsa-sha2-* should be rejected");
            assert!(
                err.to_string().contains("ssh-rsa"),
                "expected guidance to use ssh-rsa, got: {err}"
            );
        }

        for invalid in ["", "ssh-dss", "SSH-ED25519", "ed25519"] {
            assert!(invalid.parse::<SftpHostKeyAlgorithm>().is_err());
        }
    }

    // SftpPostQuantumKexMode
    #[test]
    fn post_quantum_kex_mode_default_and_serde() {
        assert_eq!(
            SftpPostQuantumKexMode::default(),
            SftpPostQuantumKexMode::Preferred
        );

        for (mode, wire) in [
            (SftpPostQuantumKexMode::Preferred, "preferred"),
            (SftpPostQuantumKexMode::Required, "required"),
            (SftpPostQuantumKexMode::Disabled, "disabled"),
        ] {
            assert_eq!(mode.as_str(), wire);
            assert_eq!(mode.to_string(), wire);
            assert_eq!(
                serde_json::to_value(mode).expect("serialize"),
                serde_json::json!(wire)
            );
            assert_eq!(
                serde_json::from_value::<SftpPostQuantumKexMode>(serde_json::json!(wire))
                    .expect("deserialize"),
                mode
            );
        }
    }

    // build_preferred
    #[test]
    fn preferred_kex_modes_extensions_and_sig_algs() {
        let pq_kex = [
            kex::MLKEM768X25519_SHA256,
            kex::SNTRUP761X25519_SHA512,
            kex::SNTRUP761X25519_SHA512_OPENSSH,
            kex::MLKEM768NISTP256_SHA256,
            kex::MLKEM1024NISTP384_SHA384,
        ];
        let extensions = [
            kex::EXTENSION_SUPPORT_AS_SERVER,
            kex::EXTENSION_SUPPORT_AS_CLIENT,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ];

        for mode in [
            SftpPostQuantumKexMode::Preferred,
            SftpPostQuantumKexMode::Required,
            SftpPostQuantumKexMode::Disabled,
        ] {
            let pref = build_preferred(mode);
            assert!(pref.kex.contains(&kex::EXTENSION_SUPPORT_AS_SERVER));
            assert!(
                pref.kex
                    .contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER)
            );
            assert!(pref.key.contains(&Algorithm::MlDsa44Ed25519));
            assert!(pref.key.contains(&Algorithm::MlDsa87P384));
            assert!(pref.key.contains(&Algorithm::Ed25519));
            assert!(pref.key.contains(&Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            }));
            assert!(pref.key.contains(&Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            }));
        }

        let preferred = build_preferred(SftpPostQuantumKexMode::Preferred);
        let last_pq_idx = pq_kex
            .iter()
            .map(|alg| {
                preferred
                    .kex
                    .iter()
                    .position(|k| k == alg)
                    .expect("PQ KEX should be offered in preferred mode")
            })
            .max()
            .expect("non-empty PQ KEX list");
        let first_classical_idx = preferred
            .kex
            .iter()
            .position(|k| !pq_kex.contains(k) && !extensions.contains(k))
            .expect("classical fallback KEX should be offered in preferred mode");
        assert!(last_pq_idx < first_classical_idx);
        assert!(preferred.kex.contains(&kex::CURVE25519));

        let required = build_preferred(SftpPostQuantumKexMode::Required);
        for alg in pq_kex {
            assert!(required.kex.contains(&alg));
        }
        assert!(
            required
                .kex
                .iter()
                .all(|k| pq_kex.contains(k) || extensions.contains(k))
        );

        let disabled = build_preferred(SftpPostQuantumKexMode::Disabled);
        assert!(disabled.kex.iter().all(|k| !pq_kex.contains(k)));
        assert!(disabled.kex.contains(&kex::CURVE25519));
    }

    // build_server_config
    #[test]
    fn server_config_wires_keys_kex_mode_and_auth_methods() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("keygen");

        let default_cfg = crate::config::InnerConfig::default();
        let server_cfg = build_server_config(&default_cfg, vec![host_key.clone()]);
        assert_eq!(server_cfg.keys.len(), 1);
        assert!(server_cfg.methods.contains(&MethodKind::PublicKey));
        assert!(server_cfg.methods.contains(&MethodKind::Password));
        assert_eq!(
            server_cfg.preferred.kex,
            build_preferred(SftpPostQuantumKexMode::Preferred).kex
        );

        let mut hardened_cfg = crate::config::InnerConfig::default();
        hardened_cfg.system.sftp.disable_password_auth = true;
        hardened_cfg.system.sftp.post_quantum_kex = SftpPostQuantumKexMode::Required;
        let server_cfg = build_server_config(&hardened_cfg, vec![host_key]);
        assert!(server_cfg.methods.contains(&MethodKind::PublicKey));
        assert!(!server_cfg.methods.contains(&MethodKind::Password));
        assert_eq!(
            server_cfg.preferred.kex,
            build_preferred(SftpPostQuantumKexMode::Required).kex
        );
    }

    #[tokio::test]
    async fn handshake_kex_modes_enforce_policy_with_strict_kex_and_ext_info() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("keygen");

        let server_for = |mode: SftpPostQuantumKexMode| {
            let mut cfg = crate::config::InnerConfig::default();
            cfg.system.sftp.post_quantum_kex = mode;
            Arc::new(build_server_config(&cfg, vec![host_key.clone()]))
        };

        let preferred_server = server_for(SftpPostQuantumKexMode::Preferred);
        let (handle, names, _) = connect_pair(Arc::clone(&preferred_server), Preferred::default())
            .await
            .expect("default client should connect in preferred mode");
        assert_eq!(names.kex, kex::MLKEM768X25519_SHA256);
        assert!(names.strict_kex());
        assert_eq!(
            handle.best_supported_rsa_hash().await.expect("ext-info"),
            Some(Some(HashAlg::Sha512))
        );
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;

        let (handle, names, _) =
            connect_pair(preferred_server, client_with_kex(vec![kex::CURVE25519]))
                .await
                .expect("classical client should fall back in preferred mode");
        assert_eq!(names.kex, kex::CURVE25519);
        assert!(names.strict_kex());
        assert_eq!(
            handle.best_supported_rsa_hash().await.expect("ext-info"),
            Some(Some(HashAlg::Sha512))
        );
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;

        let required_server = server_for(SftpPostQuantumKexMode::Required);
        for pq_kex in [
            kex::MLKEM768X25519_SHA256,
            kex::SNTRUP761X25519_SHA512,
            kex::SNTRUP761X25519_SHA512_OPENSSH,
            kex::MLKEM768NISTP256_SHA256,
            kex::MLKEM1024NISTP384_SHA384,
        ] {
            let (handle, names, _) =
                connect_pair(Arc::clone(&required_server), client_with_kex(vec![pq_kex]))
                    .await
                    .expect("PQ client should connect in required mode");
            assert_eq!(names.kex, pq_kex);
            assert!(names.strict_kex());
            assert_eq!(
                handle.best_supported_rsa_hash().await.expect("ext-info"),
                Some(Some(HashAlg::Sha512))
            );
            let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
        }
        assert!(
            connect_pair(required_server, client_with_kex(vec![kex::CURVE25519]))
                .await
                .is_err(),
            "classical-only client must fail KEX in required mode"
        );

        let disabled_server = server_for(SftpPostQuantumKexMode::Disabled);
        let (handle, names, _) = connect_pair(
            Arc::clone(&disabled_server),
            client_with_kex(vec![kex::CURVE25519]),
        )
        .await
        .expect("classical client should connect in disabled mode");
        assert_eq!(names.kex, kex::CURVE25519);
        assert!(names.strict_kex());
        assert_eq!(
            handle.best_supported_rsa_hash().await.expect("ext-info"),
            Some(Some(HashAlg::Sha512))
        );
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
        assert!(
            connect_pair(
                disabled_server,
                client_with_kex(vec![kex::MLKEM768X25519_SHA256])
            )
            .await
            .is_err(),
            "PQ-only client must fail KEX in disabled mode"
        );
    }

    #[tokio::test]
    async fn handshake_multi_host_key_negotiation_and_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let keys = load_or_generate_host_keys(
            dir.path(),
            &[
                SftpHostKeyAlgorithm::MlDsa44Ed25519,
                SftpHostKeyAlgorithm::Ed25519,
            ],
        )
        .await
        .expect("generate host keys");
        let [mldsa_key, ed25519_key] = keys.as_slice() else {
            panic!("expected 2 host keys");
        };
        let mldsa_pub = mldsa_key.public_key().clone();
        let ed25519_pub = ed25519_key.public_key().clone();

        let server_cfg = Arc::new(build_server_config(
            &crate::config::InnerConfig::default(),
            keys,
        ));

        let (handle, names, presented) = connect_pair(
            Arc::clone(&server_cfg),
            Preferred {
                key: Cow::Borrowed(&[Algorithm::MlDsa44Ed25519, Algorithm::Ed25519]),
                ..Preferred::default()
            },
        )
        .await
        .expect("PQ host key client should negotiate ML-DSA");
        assert_eq!(names.key, Algorithm::MlDsa44Ed25519);
        assert_eq!(presented, mldsa_pub);
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;

        let (handle, names, presented) = connect_pair(
            Arc::clone(&server_cfg),
            Preferred {
                key: Cow::Borrowed(&[Algorithm::Ed25519]),
                ..Preferred::default()
            },
        )
        .await
        .expect("classical host key client should fall back to Ed25519");
        assert_eq!(names.key, Algorithm::Ed25519);
        assert_eq!(presented, ed25519_pub);
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;

        assert!(
            connect_pair(
                server_cfg,
                Preferred {
                    key: Cow::Borrowed(&[Algorithm::MlDsa87P384]),
                    ..Preferred::default()
                },
            )
            .await
            .is_err(),
            "client requiring unconfigured host key algorithm must fail"
        );
    }

    #[tokio::test]
    async fn handshake_user_pubkey_auth_supports_mldsa_and_rsa_sha2_without_matching_host_key() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("keygen");
        let server_cfg = Arc::new(build_server_config(
            &crate::config::InnerConfig::default(),
            vec![host_key],
        ));

        let mldsa_user_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::MlDsa44Ed25519).expect("mldsa keygen");
        let (mut handle, _, _) = connect_pair(Arc::clone(&server_cfg), Preferred::default())
            .await
            .expect("connect for ML-DSA userauth");
        let auth = handle
            .authenticate_publickey(
                "user",
                PrivateKeyWithHashAlg::new(Arc::new(mldsa_user_key), None),
            )
            .await
            .expect("ML-DSA pubkey auth");
        assert!(auth.success());
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;

        let rsa_user_key = PrivateKey::random(&mut rand::rng(), Algorithm::Rsa { hash: None })
            .expect("rsa keygen");
        let (mut handle, _, _) = connect_pair(server_cfg, Preferred::default())
            .await
            .expect("connect for RSA userauth");
        let best_rsa_hash = handle
            .best_supported_rsa_hash()
            .await
            .expect("ext-info server-sig-algs");
        assert_eq!(best_rsa_hash, Some(Some(HashAlg::Sha512)));
        let auth = handle
            .authenticate_publickey(
                "user",
                PrivateKeyWithHashAlg::new(Arc::new(rsa_user_key), best_rsa_hash.flatten()),
            )
            .await
            .expect("RSA SHA-2 pubkey auth");
        assert!(auth.success());
        let _ = handle.disconnect(Disconnect::ByApplication, "", "").await;
    }

    // load_or_generate_host_keys
    #[tokio::test]
    async fn load_or_generate_rejects_empty_algorithms() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(load_or_generate_host_keys(dir.path(), &[]).await.is_err());
    }

    #[tokio::test]
    async fn load_or_generate_creates_reloads_hardens_and_preserves_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_dir = dir.path().join("host_keys");

        let initial = load_or_generate_host_keys(
            &key_dir,
            &[
                SftpHostKeyAlgorithm::MlDsa44Ed25519,
                SftpHostKeyAlgorithm::Ed25519,
            ],
        )
        .await
        .expect("initial generate");
        let [mldsa_initial, ed25519_initial] = initial.as_slice() else {
            panic!("expected 2 generated keys");
        };
        assert_eq!(mldsa_initial.algorithm(), Algorithm::MlDsa44Ed25519);
        assert_eq!(ed25519_initial.algorithm(), Algorithm::Ed25519);

        let mldsa_fp = mldsa_initial.fingerprint(HashAlg::Sha256);
        let ed25519_fp = ed25519_initial.fingerprint(HashAlg::Sha256);

        let mldsa_path = key_dir.join(SftpHostKeyAlgorithm::MlDsa44Ed25519.file_name());
        let ed25519_path = key_dir.join(SftpHostKeyAlgorithm::Ed25519.file_name());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            assert_eq!(
                std::fs::metadata(&key_dir)
                    .expect("key_dir metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            for path in [&mldsa_path, &ed25519_path] {
                assert_eq!(
                    std::fs::metadata(path)
                        .expect("key metadata")
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
            std::fs::set_permissions(&ed25519_path, std::fs::Permissions::from_mode(0o644))
                .expect("loosen permissions");
        }

        let reloaded = load_or_generate_host_keys(
            &key_dir,
            &[
                SftpHostKeyAlgorithm::EcdsaSha2NistP256,
                SftpHostKeyAlgorithm::Ed25519,
                SftpHostKeyAlgorithm::MlDsa44Ed25519,
            ],
        )
        .await
        .expect("mixed reload and generate");
        let [ecdsa_loaded, ed25519_loaded, mldsa_loaded] = reloaded.as_slice() else {
            panic!("expected 3 keys");
        };
        assert_eq!(
            ecdsa_loaded.algorithm(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            }
        );
        assert_eq!(ed25519_loaded.fingerprint(HashAlg::Sha256), ed25519_fp);
        assert_eq!(mldsa_loaded.fingerprint(HashAlg::Sha256), mldsa_fp);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let ecdsa_path = key_dir.join(SftpHostKeyAlgorithm::EcdsaSha2NistP256.file_name());
            for path in [&ed25519_path, &ecdsa_path] {
                assert_eq!(
                    std::fs::metadata(path)
                        .expect("key metadata")
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600
                );
            }
        }
    }

    #[tokio::test]
    async fn load_or_generate_fails_closed_without_overwriting_invalid_files() {
        let dir = tempfile::tempdir().expect("tempdir");

        let corrupt_path = dir.path().join(SftpHostKeyAlgorithm::Ed25519.file_name());
        let corrupt_bytes = b"not-a-valid-openssh-key";
        std::fs::write(&corrupt_path, corrupt_bytes).expect("write corrupt key");
        assert!(
            load_or_generate_host_keys(dir.path(), &[SftpHostKeyAlgorithm::Ed25519])
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read(&corrupt_path).expect("read corrupt key"),
            corrupt_bytes
        );

        let encrypted_pem = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .expect("keygen")
            .encrypt(&mut rand::rng(), "passphrase")
            .expect("encrypt key")
            .to_openssh(LineEnding::LF)
            .expect("encode encrypted pem");
        std::fs::write(&corrupt_path, encrypted_pem.as_bytes()).expect("write encrypted key");
        assert!(
            load_or_generate_host_keys(dir.path(), &[SftpHostKeyAlgorithm::Ed25519])
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read(&corrupt_path).expect("read encrypted key"),
            encrypted_pem.as_bytes()
        );

        let wrong_slot_path = dir
            .path()
            .join(SftpHostKeyAlgorithm::MlDsa44Ed25519.file_name());
        let ed25519_pem = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .expect("keygen")
            .to_openssh(LineEnding::LF)
            .expect("encode ed25519 pem");
        std::fs::write(&wrong_slot_path, ed25519_pem.as_bytes()).expect("write mismatched key");
        assert!(
            load_or_generate_host_keys(dir.path(), &[SftpHostKeyAlgorithm::MlDsa44Ed25519])
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read(&wrong_slot_path).expect("read mismatched key"),
            ed25519_pem.as_bytes()
        );

        let dir_as_key = dir
            .path()
            .join(SftpHostKeyAlgorithm::EcdsaSha2NistP256.file_name());
        std::fs::create_dir(&dir_as_key).expect("create directory at key path");
        assert!(
            load_or_generate_host_keys(dir.path(), &[SftpHostKeyAlgorithm::EcdsaSha2NistP256])
                .await
                .is_err()
        );
        assert!(dir_as_key.is_dir());
    }
}
