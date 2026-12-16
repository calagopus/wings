use super::{
    config::PbsConfig,
    crypt::CryptConfig,
    datablob,
    error::PbsError,
    h2::H2Transport,
    manifest::{BackupManifest, MANIFEST_BLOB_NAME},
    writer::ARCHIVE_NAME,
};
use futures::StreamExt;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::io::{AsyncWrite, AsyncWriteExt};

const DYNAMIC_INDEX_HEADER_SIZE: usize = 4096;
const DYNAMIC_INDEX_ENTRY_SIZE: usize = 40;

pub struct PbsBackupReader {
    transport: H2Transport,
    crypt: Option<Arc<CryptConfig>>,
}

impl PbsBackupReader {
    pub async fn connect(
        config: &PbsConfig,
        backup_id: &str,
        backup_time: i64,
    ) -> Result<Self, PbsError> {
        let transport = H2Transport::connect(
            config,
            "proxmox-backup-reader-protocol-v1",
            "reader",
            &super::h2::snapshot_query(config, backup_id, backup_time),
        )
        .await?;
        Ok(Self {
            transport,
            crypt: config.crypt_config.clone(),
        })
    }

    pub async fn download_file(&mut self, file_name: &str) -> Result<Vec<u8>, PbsError> {
        self.transport
            .download("download", &[("file-name", file_name.to_string())])
            .await
    }

    pub async fn download_blob(&mut self, file_name: &str) -> Result<Vec<u8>, PbsError> {
        let raw = self.download_file(file_name).await?;
        datablob::decode_blob(&raw, self.crypt.as_deref())
    }

    pub async fn download_manifest(&mut self) -> Result<serde_json::Value, PbsError> {
        let raw = self.download_file(MANIFEST_BLOB_NAME).await?;
        BackupManifest::parse(&datablob::decode_blob(&raw, None)?, self.crypt.as_deref())
    }

    pub async fn download_chunk_plaintext(&self, digest: &[u8; 32]) -> Result<Vec<u8>, PbsError> {
        let encoded = self
            .transport
            .download("chunk", &[("digest", hex::encode(digest))])
            .await?;
        let crypt = self.crypt.clone();
        let digest = *digest;
        tokio::task::spawn_blocking(move || {
            datablob::decode_chunk(&encoded, &digest, crypt.as_deref())
        })
        .await
        .map_err(|err| PbsError::Transport(err.to_string().into()))?
    }

    pub async fn archive_chunk_digests(&mut self) -> Result<Vec<[u8; 32]>, PbsError> {
        self.archive_chunk_digests_named(ARCHIVE_NAME).await
    }

    pub async fn archive_chunk_digests_named(
        &mut self,
        archive_name: &str,
    ) -> Result<Vec<[u8; 32]>, PbsError> {
        let index = self.download_file(archive_name).await?;
        parse_dynamic_index(&index)
    }

    pub async fn close(&self) {
        self.transport.close().await;
    }

    pub async fn reassemble_archive<W: AsyncWrite + Unpin>(
        self,
        writer: &mut W,
        progress: Option<Arc<AtomicU64>>,
        download_concurrency: usize,
    ) -> Result<(), PbsError> {
        self.reassemble_archive_named(ARCHIVE_NAME, writer, progress, download_concurrency)
            .await
    }

    pub async fn reassemble_archive_named<W: AsyncWrite + Unpin>(
        mut self,
        archive_name: &str,
        writer: &mut W,
        progress: Option<Arc<AtomicU64>>,
        download_concurrency: usize,
    ) -> Result<(), PbsError> {
        let result = self
            .reassemble_archive_inner(archive_name, writer, progress, download_concurrency)
            .await;
        self.close().await;
        result
    }

    async fn reassemble_archive_inner<W: AsyncWrite + Unpin>(
        &mut self,
        archive_name: &str,
        writer: &mut W,
        progress: Option<Arc<AtomicU64>>,
        download_concurrency: usize,
    ) -> Result<(), PbsError> {
        let digests = self.archive_chunk_digests_named(archive_name).await?;

        let this = &*self;
        let mut chunks = futures::stream::iter(digests)
            .map(|digest| async move { this.download_chunk_plaintext(&digest).await })
            .buffered(download_concurrency.max(1));

        while let Some(plaintext) = chunks.next().await {
            let plaintext = plaintext?;
            if let Some(progress) = &progress {
                progress.fetch_add(plaintext.len() as u64, Ordering::SeqCst);
            }
            writer
                .write_all(&plaintext)
                .await
                .map_err(|err| PbsError::Transport(err.to_string().into()))?;
        }
        Ok(())
    }
}

pub fn parse_dynamic_index_entries(data: &[u8]) -> Result<Vec<(u64, [u8; 32])>, PbsError> {
    let entries = data
        .get(DYNAMIC_INDEX_HEADER_SIZE..)
        .ok_or_else(|| PbsError::Decode("dynamic index shorter than its header".into()))?;

    if entries.len() % DYNAMIC_INDEX_ENTRY_SIZE != 0 {
        return Err(PbsError::Decode(
            "dynamic index has a truncated entry".into(),
        ));
    }

    let mut out = Vec::with_capacity(entries.len() / DYNAMIC_INDEX_ENTRY_SIZE);
    for entry in entries.as_chunks::<DYNAMIC_INDEX_ENTRY_SIZE>().0 {
        let offset_bytes = entry
            .get(0..8)
            .ok_or_else(|| PbsError::Decode("dynamic index entry too short".into()))?;
        let digest_bytes = entry
            .get(8..DYNAMIC_INDEX_ENTRY_SIZE)
            .ok_or_else(|| PbsError::Decode("dynamic index entry too short".into()))?;

        let mut offset = [0; 8];
        offset.copy_from_slice(offset_bytes);
        let mut digest = [0; 32];
        digest.copy_from_slice(digest_bytes);
        out.push((u64::from_le_bytes(offset), digest));
    }

    Ok(out)
}

pub fn parse_dynamic_index(data: &[u8]) -> Result<Vec<[u8; 32]>, PbsError> {
    Ok(parse_dynamic_index_entries(data)?
        .into_iter()
        .map(|(_, digest)| digest)
        .collect())
}
