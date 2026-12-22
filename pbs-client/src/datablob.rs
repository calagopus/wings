use super::{
    crypt::{CryptConfig, IV_SIZE, TAG_SIZE},
    error::PbsError,
    manifest::{CryptMode, FileInfo},
};
use sha2::{Digest, Sha256};

pub const UNCOMPRESSED_BLOB_MAGIC: [u8; 8] = [66, 171, 56, 7, 190, 131, 112, 161];
pub const COMPRESSED_BLOB_MAGIC: [u8; 8] = [49, 185, 88, 66, 111, 182, 163, 127];
pub const ENCRYPTED_BLOB_MAGIC: [u8; 8] = [123, 103, 133, 190, 34, 45, 76, 240];
pub const ENCRYPTED_COMPRESSED_BLOB_MAGIC: [u8; 8] = [230, 89, 27, 191, 11, 191, 216, 11];

const HEADER_SIZE: usize = 12;
const ENCRYPTED_HEADER_SIZE: usize = HEADER_SIZE + IV_SIZE + TAG_SIZE;

const MAX_DECODED_BLOB: usize = 256 * 1024 * 1024;

pub struct EncodedBlob {
    pub data: Vec<u8>,
    pub digest: [u8; 32],
    pub plaintext_size: u64,
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0; 32];
    out.copy_from_slice(&digest);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

impl EncodedBlob {
    pub fn digest(data: &[u8], crypt: Option<&CryptConfig>) -> [u8; 32] {
        match crypt {
            Some(crypt) => crypt.compute_digest(data),
            None => sha256(data),
        }
    }

    pub fn encode(plaintext: &[u8], crypt: Option<&CryptConfig>) -> Result<Self, PbsError> {
        Self::encode_with_digest(plaintext, Self::digest(plaintext, crypt), crypt)
    }

    pub fn encode_with_digest(
        plaintext: &[u8],
        digest: [u8; 32],
        crypt: Option<&CryptConfig>,
    ) -> Result<Self, PbsError> {
        let compressed = zstd::bulk::compress(plaintext, 1).ok();
        let (is_compressed, payload): (bool, &[u8]) = match &compressed {
            Some(compressed) if compressed.len() < plaintext.len() => (true, compressed.as_slice()),
            _ => (false, plaintext),
        };

        let data = match crypt {
            Some(crypt) => {
                let magic = if is_compressed {
                    ENCRYPTED_COMPRESSED_BLOB_MAGIC
                } else {
                    ENCRYPTED_BLOB_MAGIC
                };

                let mut data = vec![0; ENCRYPTED_HEADER_SIZE];
                data.extend_from_slice(payload);
                let (header, ciphertext) = data.split_at_mut(ENCRYPTED_HEADER_SIZE);
                let (iv, tag) = crypt.encrypt_in_place(ciphertext)?;
                let crc = crc32(ciphertext);

                let (magic_field, rest) = header.split_at_mut(8);
                let (crc_field, rest) = rest.split_at_mut(4);
                let (iv_field, tag_field) = rest.split_at_mut(IV_SIZE);
                magic_field.copy_from_slice(&magic);
                crc_field.copy_from_slice(&crc.to_le_bytes());
                iv_field.copy_from_slice(&iv);
                tag_field.copy_from_slice(&tag);

                data
            }
            None => {
                let magic = if is_compressed {
                    COMPRESSED_BLOB_MAGIC
                } else {
                    UNCOMPRESSED_BLOB_MAGIC
                };

                let mut data = Vec::with_capacity(HEADER_SIZE + payload.len());
                data.extend_from_slice(&magic);
                data.extend_from_slice(&crc32(payload).to_le_bytes());
                data.extend_from_slice(payload);

                data
            }
        };

        Ok(Self {
            data,
            digest,
            plaintext_size: plaintext.len() as u64,
        })
    }
}

fn decompress(payload: &[u8]) -> Result<Vec<u8>, PbsError> {
    zstd::bulk::decompress(payload, MAX_DECODED_BLOB)
        .map_err(|err| PbsError::Decode(compact_str::format_compact!("zstd decode: {err}")))
}

fn decode_blob_inner(raw: &[u8], crypt: Option<&CryptConfig>) -> Result<(Vec<u8>, bool), PbsError> {
    let short = || PbsError::Decode("blob shorter than header".into());

    let (magic, rest) = raw.split_first_chunk::<8>().ok_or_else(short)?;
    let (crc_field, rest) = rest.split_first_chunk::<4>().ok_or_else(short)?;
    let stored_crc = u32::from_le_bytes(*crc_field);

    match *magic {
        UNCOMPRESSED_BLOB_MAGIC | COMPRESSED_BLOB_MAGIC => {
            if crc32(rest) != stored_crc {
                return Err(PbsError::Decode("blob crc mismatch".into()));
            }

            let plaintext = if *magic == COMPRESSED_BLOB_MAGIC {
                decompress(rest)?
            } else {
                rest.to_vec()
            };

            Ok((plaintext, false))
        }
        ENCRYPTED_BLOB_MAGIC | ENCRYPTED_COMPRESSED_BLOB_MAGIC => {
            let (iv, rest) = rest.split_first_chunk::<IV_SIZE>().ok_or_else(short)?;
            let (tag, ciphertext) = rest.split_first_chunk::<TAG_SIZE>().ok_or_else(short)?;
            if crc32(ciphertext) != stored_crc {
                return Err(PbsError::Decode("blob crc mismatch".into()));
            }

            let crypt = crypt.ok_or_else(|| {
                PbsError::Crypt("data is encrypted, but no encryption key is configured".into())
            })?;

            let mut payload = ciphertext.to_vec();
            crypt.decrypt_in_place(iv, tag, &mut payload)?;

            let plaintext = if *magic == ENCRYPTED_COMPRESSED_BLOB_MAGIC {
                decompress(&payload)?
            } else {
                payload
            };

            Ok((plaintext, true))
        }
        _ => Err(PbsError::Decode("unknown blob magic".into())),
    }
}

pub fn decode_blob(raw: &[u8], crypt: Option<&CryptConfig>) -> Result<Vec<u8>, PbsError> {
    decode_blob_inner(raw, crypt).map(|(plaintext, _)| plaintext)
}

fn check_crypt_mode(crypt_mode: CryptMode, encrypted: bool) -> Result<(), PbsError> {
    if crypt_mode == CryptMode::Encrypt && !encrypted {
        return Err(PbsError::Crypt(
            "data is not encrypted, but the manifest requires encryption".into(),
        ));
    }

    Ok(())
}

pub fn decode_verified_blob(
    raw: &[u8],
    file: &FileInfo,
    crypt: Option<&CryptConfig>,
) -> Result<Vec<u8>, PbsError> {
    file.verify(raw.len() as u64, &sha256(raw))?;

    let (plaintext, encrypted) = decode_blob_inner(raw, crypt)?;
    check_crypt_mode(file.crypt_mode, encrypted)?;

    Ok(plaintext)
}

pub fn decode_chunk(
    raw: &[u8],
    digest: &[u8; 32],
    crypt_mode: CryptMode,
    crypt: Option<&CryptConfig>,
) -> Result<Vec<u8>, PbsError> {
    let (plaintext, encrypted) = decode_blob_inner(raw, crypt)?;
    check_crypt_mode(crypt_mode, encrypted)?;

    let actual = if encrypted {
        EncodedBlob::digest(&plaintext, crypt)
    } else {
        sha256(&plaintext)
    };
    if &actual != digest {
        return Err(PbsError::Decode("chunk digest mismatch".into()));
    }

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> CryptConfig {
        CryptConfig::new([byte; 32]).expect("key should load")
    }

    fn compressible() -> Vec<u8> {
        b"wings pbs blob ".repeat(4096)
    }

    fn incompressible() -> Vec<u8> {
        (0u32..2048)
            .flat_map(|i| sha256(&i.to_le_bytes()))
            .collect()
    }

    fn magic(blob: &EncodedBlob) -> &[u8] {
        blob.data.get(..8).expect("blob should have a header")
    }

    // decode_blob

    #[test]
    fn encrypted_blobs_round_trip_with_matching_magic() {
        let crypt = key(1);

        for (plaintext, expected_magic) in [
            (compressible(), ENCRYPTED_COMPRESSED_BLOB_MAGIC),
            (incompressible(), ENCRYPTED_BLOB_MAGIC),
        ] {
            let blob = EncodedBlob::encode(&plaintext, Some(&crypt)).expect("blob should encode");
            assert_eq!(magic(&blob), expected_magic);
            assert_eq!(
                decode_blob(&blob.data, Some(&crypt)).expect("blob should decode"),
                plaintext
            );
        }
    }

    #[test]
    fn plain_blobs_round_trip_with_matching_magic() {
        for (plaintext, expected_magic) in [
            (compressible(), COMPRESSED_BLOB_MAGIC),
            (incompressible(), UNCOMPRESSED_BLOB_MAGIC),
        ] {
            let blob = EncodedBlob::encode(&plaintext, None).expect("blob should encode");
            assert_eq!(magic(&blob), expected_magic);
            assert_eq!(
                decode_blob(&blob.data, None).expect("blob should decode"),
                plaintext
            );
        }
    }

    #[test]
    fn encrypted_blob_needs_the_right_key() {
        let blob = EncodedBlob::encode(&compressible(), Some(&key(1))).expect("blob should encode");

        assert!(matches!(
            decode_blob(&blob.data, Some(&key(2))),
            Err(PbsError::Crypt(_))
        ));
        assert!(matches!(
            decode_blob(&blob.data, None),
            Err(PbsError::Crypt(_))
        ));
    }

    #[test]
    fn tampered_tag_with_valid_crc_is_rejected() {
        let crypt = key(1);
        let mut raw = EncodedBlob::encode(&compressible(), Some(&crypt))
            .expect("blob should encode")
            .data;

        *raw.get_mut(ENCRYPTED_HEADER_SIZE - 1).expect("tag byte") ^= 1;
        let crc = crc32fast::hash(raw.get(ENCRYPTED_HEADER_SIZE..).expect("payload"));
        raw.get_mut(8..12)
            .expect("crc field")
            .copy_from_slice(&crc.to_le_bytes());

        assert!(matches!(
            decode_blob(&raw, Some(&crypt)),
            Err(PbsError::Crypt(_))
        ));
    }

    // decode_chunk

    #[test]
    fn encrypted_chunk_is_verified_against_keyed_digest() {
        let crypt = key(1);
        let plaintext = compressible();
        let blob = EncodedBlob::encode(&plaintext, Some(&crypt)).expect("blob should encode");

        assert_eq!(blob.digest, crypt.compute_digest(&plaintext));
        assert_ne!(blob.digest, sha256(&plaintext));
        assert_eq!(
            decode_chunk(&blob.data, &blob.digest, CryptMode::Encrypt, Some(&crypt))
                .expect("chunk should decode"),
            plaintext
        );
        assert!(
            decode_chunk(
                &blob.data,
                &sha256(&plaintext),
                CryptMode::Encrypt,
                Some(&crypt)
            )
            .is_err()
        );
    }

    #[test]
    fn plain_chunk_with_key_configured_uses_plain_digest() {
        let crypt = key(1);
        let plaintext = compressible();
        let blob = EncodedBlob::encode(&plaintext, None).expect("blob should encode");

        assert_eq!(
            decode_chunk(
                &blob.data,
                &sha256(&plaintext),
                CryptMode::None,
                Some(&crypt)
            )
            .expect("chunk should decode"),
            plaintext
        );
        assert!(
            decode_chunk(
                &blob.data,
                &crypt.compute_digest(&plaintext),
                CryptMode::None,
                Some(&crypt)
            )
            .is_err()
        );
    }
}
