use super::error::PbsError;
use aes_gcm::{AeadInOut, AesGcm, KeyInit, aead::consts::U16, aes::Aes256};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};

type Aes256Gcm16 = AesGcm<Aes256, U16>;

// sha256(b"Proxmox Backup Encryption Key Fingerprint")
const FINGERPRINT_INPUT: [u8; 32] = [
    110, 208, 239, 119, 71, 31, 255, 77, 85, 199, 168, 254, 74, 157, 182, 33, 97, 64, 127, 19, 76,
    114, 93, 223, 48, 153, 45, 37, 236, 69, 237, 38,
];

const MIN_PASSPHRASE_LEN: usize = 5;
const MAX_SCRYPT_MEMORY: u64 = 1025 * 1024 * 1024;

pub const IV_SIZE: usize = 16;
pub const TAG_SIZE: usize = 16;

fn crypt_err(msg: impl Into<compact_str::CompactString>) -> PbsError {
    PbsError::Crypt(msg.into())
}

pub struct CryptConfig {
    cipher: Aes256Gcm16,
    id_key: [u8; 32],
    id_mac: Hmac<Sha256>,
}

impl std::fmt::Debug for CryptConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptConfig")
            .field("fingerprint", &self.fingerprint_string())
            .finish_non_exhaustive()
    }
}

impl CryptConfig {
    pub fn new(enc_key: [u8; 32]) -> Result<Self, PbsError> {
        let mut id_key = [0; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(&enc_key, b"_id_key", 10, &mut id_key);

        Ok(Self {
            cipher: Aes256Gcm16::new(&enc_key.into()),
            id_key,
            id_mac: <Hmac<Sha256> as KeyInit>::new_from_slice(&id_key)
                .map_err(|err| crypt_err(format!("hmac key: {err}")))?,
        })
    }

    pub fn from_key_file(key_file: &str, passphrase: Option<&str>) -> Result<Self, PbsError> {
        KeyConfig::from_json(key_file)?.decrypt(passphrase)
    }

    pub fn compute_digest(&self, data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.update(self.id_key);
        hasher.finalize().into()
    }

    pub fn compute_auth_tag(&self, data: &[u8]) -> [u8; 32] {
        self.id_mac
            .clone()
            .chain_update(data)
            .finalize()
            .into_bytes()
            .into()
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.compute_digest(&FINGERPRINT_INPUT)
    }

    pub fn fingerprint_string(&self) -> String {
        Self::format_fingerprint(&self.fingerprint())
    }

    pub fn encrypt_in_place(
        &self,
        buffer: &mut [u8],
    ) -> Result<([u8; IV_SIZE], [u8; TAG_SIZE]), PbsError> {
        let mut iv = [0; IV_SIZE];
        getrandom::fill(&mut iv).map_err(|err| crypt_err(format!("random iv: {err}")))?;

        let tag = self
            .cipher
            .encrypt_inout_detached(&iv.into(), b"", buffer.into())
            .map_err(|_| crypt_err("aes-gcm encryption failed"))?;

        Ok((iv, tag.into()))
    }

    pub fn decrypt_in_place(
        &self,
        iv: &[u8; IV_SIZE],
        tag: &[u8; TAG_SIZE],
        buffer: &mut [u8],
    ) -> Result<(), PbsError> {
        self.cipher
            .decrypt_inout_detached(&(*iv).into(), b"", buffer.into(), &(*tag).into())
            .map_err(|_| crypt_err("aes-gcm authentication failed (wrong encryption key?)"))
    }

    pub fn format_fingerprint(bytes: &[u8; 32]) -> String {
        let mut out = String::with_capacity(32 * 3);
        for (i, byte) in bytes.iter().enumerate() {
            if i > 0 {
                out.push(':');
            }
            out.push_str(&hex::encode([*byte]));
        }

        out
    }

    pub fn parse_fingerprint(value: &str) -> Result<[u8; 32], PbsError> {
        let hex: String = value.chars().filter(|c| *c != ':').collect();
        let mut out = [0; 32];
        hex::decode_to_slice(hex.trim(), &mut out)
            .map_err(|err| crypt_err(format!("invalid key fingerprint '{value}': {err}")))?;

        Ok(out)
    }
}

fn decode_base64(field: &str, value: &str) -> Result<Vec<u8>, PbsError> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|err| {
            crypt_err(format!(
                "key file field '{field}' is not valid base64: {err}"
            ))
        })
}

#[derive(Deserialize)]
enum KeyDerivation {
    Scrypt {
        n: u64,
        r: u64,
        p: u64,
        salt: String,
    },
    #[serde(rename = "PBKDF2")]
    Pbkdf2 { iter: u64, salt: String },
}

impl KeyDerivation {
    fn derive_key(&self, passphrase: &[u8]) -> Result<[u8; 32], PbsError> {
        let mut key = [0; 32];

        match self {
            KeyDerivation::Scrypt { n, r, p, salt } => {
                let salt = decode_base64("kdf.Scrypt.salt", salt)?;
                if !n.is_power_of_two() || *n < 2 {
                    return Err(crypt_err("scrypt parameter n must be a power of two"));
                }

                let memory = r
                    .checked_mul(128)
                    .and_then(|r128| r128.checked_mul(n.checked_add(2)?.checked_add(*p)?));
                if memory.is_none_or(|memory| memory > MAX_SCRYPT_MEMORY) {
                    return Err(crypt_err("scrypt parameters exceed the memory limit"));
                }

                let params = u32::try_from(*r)
                    .ok()
                    .zip(u32::try_from(*p).ok())
                    .and_then(|(r, p)| scrypt::Params::new(n.trailing_zeros() as u8, r, p).ok())
                    .ok_or_else(|| crypt_err("invalid scrypt parameters"))?;

                scrypt::scrypt(passphrase, &salt, &params, &mut key)
                    .map_err(|err| crypt_err(format!("scrypt: {err}")))?;
            }
            KeyDerivation::Pbkdf2 { iter, salt } => {
                let salt = decode_base64("kdf.PBKDF2.salt", salt)?;
                let iter = u32::try_from(*iter)
                    .map_err(|_| crypt_err("pbkdf2 iteration count is too large"))?;

                pbkdf2::pbkdf2_hmac::<Sha256>(passphrase, &salt, iter, &mut key);
            }
        }

        Ok(key)
    }
}

#[derive(Deserialize)]
pub struct KeyConfig {
    kdf: Option<KeyDerivation>,
    data: String,
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    hint: Option<String>,
}

impl KeyConfig {
    pub fn from_json(json: &str) -> Result<Self, PbsError> {
        serde_json::from_str(json)
            .map_err(|err| crypt_err(format!("invalid encryption key file: {err}")))
    }

    pub fn decrypt(&self, passphrase: Option<&str>) -> Result<CryptConfig, PbsError> {
        let data = decode_base64("data", &self.data)?;

        let raw_key = match &self.kdf {
            None => data,
            Some(kdf) => {
                let passphrase = passphrase.unwrap_or_default();
                if passphrase.len() < MIN_PASSPHRASE_LEN {
                    return Err(crypt_err(
                        "encryption key is password protected, but no (or a too short) password was given",
                    ));
                }

                let derived = kdf.derive_key(passphrase.as_bytes())?;
                let (iv, rest) = data
                    .split_first_chunk::<IV_SIZE>()
                    .ok_or_else(|| crypt_err("encrypted key data is too short"))?;
                let (tag, encrypted) = rest
                    .split_first_chunk::<TAG_SIZE>()
                    .ok_or_else(|| crypt_err("encrypted key data is too short"))?;

                let mut key = encrypted.to_vec();
                Aes256Gcm16::new(&derived.into())
                    .decrypt_inout_detached(
                        &(*iv).into(),
                        b"",
                        key.as_mut_slice().into(),
                        &(*tag).into(),
                    )
                    .map_err(|_| match &self.hint {
                        Some(hint) => crypt_err(format!(
                            "unable to decrypt encryption key (password hint: {hint})"
                        )),
                        None => crypt_err("unable to decrypt encryption key (wrong password?)"),
                    })?;

                key
            }
        };

        let raw_key: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| crypt_err("encryption key must be 32 bytes"))?;
        let config = CryptConfig::new(raw_key)?;

        if let Some(stored) = &self.fingerprint
            && CryptConfig::parse_fingerprint(stored)? != config.fingerprint()
        {
            return Err(crypt_err(format!(
                "key file fingerprint {stored} does not match the contained key ({})",
                config.fingerprint_string()
            )));
        }

        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(data: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    fn seal_key(derived: &[u8; 32], raw_key: &[u8; 32]) -> Vec<u8> {
        let iv = [9u8; IV_SIZE];
        let mut buffer = *raw_key;
        let tag = Aes256Gcm16::new(&(*derived).into())
            .encrypt_inout_detached(&iv.into(), &[], buffer.as_mut_slice().into())
            .expect("key should encrypt");

        let mut data = iv.to_vec();
        data.extend_from_slice(&tag);
        data.extend_from_slice(&buffer);
        data
    }

    fn key_file(kdf: serde_json::Value, data: &[u8], fingerprint: Option<String>) -> String {
        let mut json = serde_json::json!({
            "kdf": kdf,
            "created": "2020-01-01T00:00:00Z",
            "modified": "2020-01-01T00:00:00Z",
            "data": b64(data),
        });
        if let Some(fingerprint) = fingerprint {
            json["fingerprint"] = fingerprint.into();
        }

        json.to_string()
    }

    fn pbkdf2_key_file(
        raw_key: &[u8; 32],
        passphrase: &str,
        fingerprint: Option<String>,
    ) -> String {
        let salt = [3u8; 32];
        let iter = 16;
        let mut derived = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, iter, &mut derived);

        key_file(
            serde_json::json!({ "PBKDF2": { "iter": iter, "salt": b64(&salt) } }),
            &seal_key(&derived, raw_key),
            fingerprint,
        )
    }

    fn decrypt(json: &str, passphrase: Option<&str>) -> Result<CryptConfig, PbsError> {
        KeyConfig::from_json(json)?.decrypt(passphrase)
    }

    // CryptConfig

    #[test]
    fn fingerprint_uses_upstream_input_constant() {
        let crypt = CryptConfig::new([5u8; 32]).expect("key should load");
        let input = Sha256::digest(b"Proxmox Backup Encryption Key Fingerprint");

        assert_eq!(crypt.fingerprint(), crypt.compute_digest(&input));
    }

    // KeyConfig

    #[test]
    fn pbkdf2_key_decrypts_with_correct_password_only() {
        let raw_key = [0x42u8; 32];
        let expected = CryptConfig::new(raw_key).expect("key should load");
        let json = pbkdf2_key_file(
            &raw_key,
            "correct horse",
            Some(CryptConfig::format_fingerprint(&expected.fingerprint())),
        );

        let crypt = decrypt(&json, Some("correct horse")).expect("key should decrypt");
        assert_eq!(crypt.fingerprint(), expected.fingerprint());

        assert!(matches!(
            decrypt(&json, Some("wrong horse")),
            Err(PbsError::Crypt(_))
        ));
    }

    #[test]
    fn unencrypted_key_needs_no_password() {
        let raw_key = [0x17u8; 32];
        let json = key_file(serde_json::Value::Null, &raw_key, None);

        let crypt = decrypt(&json, None).expect("plain key should load");
        assert_eq!(
            crypt.fingerprint(),
            CryptConfig::new(raw_key)
                .expect("key should load")
                .fingerprint()
        );
    }

    #[test]
    fn stored_fingerprint_mismatch_is_rejected() {
        let other = CryptConfig::new([0x99u8; 32]).expect("key should load");
        let json = pbkdf2_key_file(
            &[0x42u8; 32],
            "correct horse",
            Some(CryptConfig::format_fingerprint(&other.fingerprint())),
        );

        assert!(decrypt(&json, Some("correct horse")).is_err());
    }

    #[test]
    fn absurd_scrypt_cost_is_rejected_before_allocating() {
        let json = key_file(
            serde_json::json!({ "Scrypt": { "n": 1u64 << 40, "r": 8, "p": 1, "salt": b64(&[1u8; 32]) } }),
            &[0u8; IV_SIZE + TAG_SIZE + 32],
            None,
        );

        let started = std::time::Instant::now();
        assert!(matches!(
            decrypt(&json, Some("correct horse")),
            Err(PbsError::Crypt(_))
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
