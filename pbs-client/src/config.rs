use super::{crypt::CryptConfig, error::PbsError};
use compact_str::CompactString;
use std::sync::Arc;

#[derive(Clone)]
pub struct PbsConfig {
    pub url: CompactString,
    pub datastore: CompactString,
    pub namespace: Option<CompactString>,
    pub token_id: CompactString,
    pub token_secret: CompactString,
    pub fingerprint: Option<CompactString>,
    pub backup_id_prefix: Option<CompactString>,
    pub crypt_config: Option<Arc<CryptConfig>>,
}

impl std::fmt::Debug for PbsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PbsConfig")
            .field("url", &self.url)
            .field("datastore", &self.datastore)
            .field("namespace", &self.namespace)
            .field("token_id", &self.token_id)
            .field("token_secret", &"<redacted>")
            .field("fingerprint", &self.fingerprint)
            .field("backup_id_prefix", &self.backup_id_prefix)
            .field("crypt_config", &self.crypt_config)
            .finish()
    }
}

impl PbsConfig {
    pub fn validate(&self) -> Result<(), PbsError> {
        for (name, value) in [
            ("url", &self.url),
            ("datastore", &self.datastore),
            ("token_id", &self.token_id),
            ("token_secret", &self.token_secret),
        ] {
            if value.trim().is_empty() {
                return Err(PbsError::Config(compact_str::format_compact!(
                    "missing required field '{name}'"
                )));
            }
        }

        if !self.url.starts_with("http://") && !self.url.starts_with("https://") {
            return Err(PbsError::Config(
                "url must start with http:// or https://".into(),
            ));
        }

        if let Some(fingerprint) = &self.fingerprint {
            super::tls::normalize_fingerprint(fingerprint).map_err(PbsError::Config)?;

            if self.url.starts_with("http://") {
                return Err(PbsError::Config(
                    "fingerprint pinning requires an https:// url".into(),
                ));
            }
        }

        Ok(())
    }

    pub fn authorization_header(&self) -> String {
        format!("PBSAPIToken={}:{}", self.token_id, self.token_secret)
    }

    pub fn crypt(&self) -> Option<&CryptConfig> {
        self.crypt_config.as_deref()
    }

    pub fn base_url(&self) -> &str {
        self.url.trim_end_matches('/')
    }

    pub fn id_prefix(&self) -> &str {
        self.backup_id_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("calagopus")
    }
}
