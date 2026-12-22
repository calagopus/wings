use super::{crypt::CryptConfig, error::PbsError};
use serde::{Deserialize, Serialize};

pub const MANIFEST_BLOB_NAME: &str = "index.json.blob";

#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum CryptMode {
    #[default]
    None,
    SignOnly,
    Encrypt,
}

impl CryptMode {
    pub fn of(crypt: Option<&CryptConfig>) -> Self {
        match crypt {
            Some(_) => CryptMode::Encrypt,
            None => CryptMode::None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FileInfo {
    pub filename: String,
    #[serde(default)]
    pub crypt_mode: CryptMode,
    pub size: u64,
    pub csum: String,
}

impl FileInfo {
    pub fn new(
        filename: impl Into<String>,
        crypt_mode: CryptMode,
        size: u64,
        csum: &[u8; 32],
    ) -> Self {
        Self {
            filename: filename.into(),
            crypt_mode,
            size,
            csum: hex::encode(csum),
        }
    }

    pub fn verify(&self, size: u64, csum: &[u8; 32]) -> Result<(), PbsError> {
        if self.size != size || self.csum != hex::encode(csum) {
            return Err(PbsError::Decode(compact_str::format_compact!(
                "'{}' does not match its manifest entry",
                self.filename
            )));
        }

        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BackupManifest {
    pub backup_type: String,
    pub backup_id: String,
    pub backup_time: i64,
    pub files: Vec<FileInfo>,
    #[serde(default)]
    pub unprotected: serde_json::Value,
}

fn json_err(err: serde_json::Error) -> PbsError {
    PbsError::Decode(compact_str::format_compact!("manifest json: {err}"))
}

fn write_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) -> Result<(), PbsError> {
    match value {
        serde_json::Value::Null => {
            return Err(PbsError::Decode(
                "manifest contains an unexpected null value".into(),
            ));
        }
        serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {
            serde_json::to_writer(&mut *out, value).map_err(json_err)?;
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by_key(|(key, _)| *key);

            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key).map_err(json_err)?;
                out.push(b':');
                write_canonical_json(item, out)?;
            }
            out.push(b'}');
        }
    }

    Ok(())
}

impl BackupManifest {
    pub fn new(
        backup_type: impl Into<String>,
        backup_id: impl Into<String>,
        backup_time: i64,
    ) -> Self {
        Self {
            backup_type: backup_type.into(),
            backup_id: backup_id.into(),
            backup_time,
            files: Vec::new(),
            unprotected: serde_json::json!({}),
        }
    }

    pub fn add_file(&mut self, file: FileInfo) {
        self.files.push(file);
    }

    pub fn file(&self, file_name: &str) -> Result<&FileInfo, PbsError> {
        self.files
            .iter()
            .find(|file| file.filename == file_name)
            .ok_or_else(|| {
                PbsError::Decode(compact_str::format_compact!(
                    "'{file_name}' is not listed in the manifest"
                ))
            })
    }

    pub fn to_json_bytes(&self, crypt: Option<&CryptConfig>) -> Result<Vec<u8>, PbsError> {
        let mut manifest = serde_json::to_value(self).map_err(json_err)?;

        if let Some(crypt) = crypt {
            let signature = hex::encode(Self::signature(&manifest, crypt)?);
            if let Some(object) = manifest.as_object_mut() {
                object.insert("signature".into(), signature.into());
            }
            if let Some(unprotected) = manifest
                .get_mut("unprotected")
                .and_then(|unprotected| unprotected.as_object_mut())
            {
                unprotected.insert("key-fingerprint".into(), crypt.fingerprint_string().into());
            }
        }

        serde_json::to_vec(&manifest).map_err(json_err)
    }

    fn signature(manifest: &serde_json::Value, crypt: &CryptConfig) -> Result<[u8; 32], PbsError> {
        let mut signed = manifest.clone();
        if let Some(object) = signed.as_object_mut() {
            object.remove("unprotected");
            object.remove("signature");
        }

        let mut canonical = Vec::new();
        write_canonical_json(&signed, &mut canonical)?;

        Ok(crypt.compute_auth_tag(&canonical))
    }

    pub fn key_fingerprint(manifest: &serde_json::Value) -> Result<Option<[u8; 32]>, PbsError> {
        match manifest
            .get("unprotected")
            .and_then(|unprotected| unprotected.get("key-fingerprint"))
        {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(fingerprint)) => {
                CryptConfig::parse_fingerprint(fingerprint).map(Some)
            }
            Some(_) => Err(PbsError::Decode(
                "manifest key-fingerprint is not a string".into(),
            )),
        }
    }

    pub fn check_key_fingerprint(
        manifest: &serde_json::Value,
        crypt: Option<&CryptConfig>,
    ) -> Result<(), PbsError> {
        let Some(fingerprint) = Self::key_fingerprint(manifest)? else {
            return Ok(());
        };

        match crypt {
            None => Err(PbsError::Crypt(compact_str::format_compact!(
                "snapshot is encrypted with key {}, but no encryption key is configured",
                CryptConfig::format_fingerprint(&fingerprint)
            ))),
            Some(crypt) if crypt.fingerprint() != fingerprint => {
                Err(PbsError::Crypt(compact_str::format_compact!(
                    "snapshot is encrypted with key {}, but the configured key is {}",
                    CryptConfig::format_fingerprint(&fingerprint),
                    crypt.fingerprint_string()
                )))
            }
            Some(_) => Ok(()),
        }
    }

    pub fn parse(data: &[u8], crypt: Option<&CryptConfig>) -> Result<Self, PbsError> {
        let manifest: serde_json::Value = serde_json::from_slice(data).map_err(json_err)?;
        Self::check_key_fingerprint(&manifest, crypt)?;

        let stored = manifest.get("signature").and_then(|sig| sig.as_str());
        if let Some(crypt) = crypt
            && (stored.is_some() || Self::key_fingerprint(&manifest)?.is_some())
            && stored != Some(hex::encode(Self::signature(&manifest, crypt)?).as_str())
        {
            return Err(PbsError::Crypt(
                "manifest signature is missing or does not match".into(),
            ));
        }

        serde_json::from_value(manifest).map_err(json_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> CryptConfig {
        CryptConfig::new([byte; 32]).expect("key should load")
    }

    fn manifest() -> BackupManifest {
        let mut manifest = BackupManifest::new("host", "elsa", 1593179765);
        manifest.add_file(FileInfo::new(
            "test1.img.fidx",
            CryptMode::Encrypt,
            200,
            &[1u8; 32],
        ));
        manifest.add_file(FileInfo::new("abc.blob", CryptMode::None, 200, &[2u8; 32]));
        manifest.unprotected["note"] = "This is not protected by the signature.".into();
        manifest
    }

    fn signed(crypt: &CryptConfig) -> serde_json::Value {
        let bytes = manifest()
            .to_json_bytes(Some(crypt))
            .expect("manifest should serialize");
        serde_json::from_slice(&bytes).expect("manifest should be json")
    }

    fn parse(value: &serde_json::Value, crypt: Option<&CryptConfig>) -> Result<(), PbsError> {
        BackupManifest::parse(value.to_string().as_bytes(), crypt).map(|_| ())
    }

    // BackupManifest

    #[test]
    fn signature_matches_upstream_vector() {
        let mut enc_key = [0u8; 32];
        scrypt::scrypt(
            b"test",
            b"",
            &scrypt::Params::new(16, 8, 1).expect("scrypt params"),
            &mut enc_key,
        )
        .expect("scrypt should derive");
        let crypt = CryptConfig::new(enc_key).expect("key should load");

        let value = signed(&crypt);
        assert_eq!(
            value["signature"],
            "d7b446fb7db081662081d4b40fedd858a1d6307a5aff4ecff7d5bf4fd35679e9"
        );
        parse(&value, Some(&crypt)).expect("signed manifest should verify");
    }

    // parse_manifest

    #[test]
    fn tampered_signed_manifest_is_rejected() {
        let crypt = key(1);
        let mut value = signed(&crypt);
        value["files"][0]["size"] = 201.into();

        assert!(parse(&value, Some(&crypt)).is_err());
    }

    #[test]
    fn stripped_signature_with_fingerprint_is_rejected() {
        let crypt = key(1);
        let mut value = signed(&crypt);
        assert!(!value["unprotected"]["key-fingerprint"].is_null());
        value
            .as_object_mut()
            .expect("manifest should be an object")
            .remove("signature");

        assert!(parse(&value, Some(&crypt)).is_err());
    }

    #[test]
    fn signed_manifest_needs_the_right_key() {
        let value = signed(&key(1));

        assert!(parse(&value, None).is_err());
        assert!(parse(&value, Some(&key(2))).is_err());
    }

    #[test]
    fn unsigned_manifest_is_accepted_with_or_without_key() {
        let bytes = manifest()
            .to_json_bytes(None)
            .expect("manifest should serialize");

        BackupManifest::parse(&bytes, None).expect("plain manifest should parse");
        BackupManifest::parse(&bytes, Some(&key(1))).expect("plain manifest should parse with key");
    }
}
