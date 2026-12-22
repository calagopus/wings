use super::{
    config::PbsConfig,
    crypt::CryptConfig,
    datablob,
    error::PbsError,
    h2::H2Transport,
    manifest::{BackupManifest, CryptMode, FileInfo, MANIFEST_BLOB_NAME},
    writer::{ARCHIVE_NAME, index_csum},
};
use futures::StreamExt;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::OnceCell,
};

const DYNAMIC_INDEX_HEADER_SIZE: usize = 4096;
const DYNAMIC_INDEX_ENTRY_SIZE: usize = 40;

pub struct PbsBackupReader {
    transport: H2Transport,
    crypt: Option<Arc<CryptConfig>>,
    manifest: OnceCell<BackupManifest>,
}

pub(super) async fn download_file(
    transport: &H2Transport,
    file_name: &str,
) -> Result<Vec<u8>, PbsError> {
    transport
        .download("download", &[("file-name", file_name.to_string())])
        .await
}

pub(super) async fn download_manifest(
    transport: &H2Transport,
    crypt: Option<&CryptConfig>,
) -> Result<BackupManifest, PbsError> {
    let raw = download_file(transport, MANIFEST_BLOB_NAME).await?;
    BackupManifest::parse(&datablob::decode_blob(&raw, None)?, crypt)
}

pub(super) async fn download_index(
    transport: &H2Transport,
    manifest: &BackupManifest,
    archive_name: &str,
) -> Result<DynamicIndex, PbsError> {
    let file = manifest.file(archive_name)?;
    DynamicIndex::parse(&download_file(transport, archive_name).await?, file)
}

pub(super) async fn download_chunk(
    transport: &H2Transport,
    digest: [u8; 32],
    crypt_mode: CryptMode,
    crypt: Option<Arc<CryptConfig>>,
) -> Result<Vec<u8>, PbsError> {
    let encoded = transport
        .download("chunk", &[("digest", hex::encode(digest))])
        .await?;
    tokio::task::spawn_blocking(move || {
        datablob::decode_chunk(&encoded, &digest, crypt_mode, crypt.as_deref())
    })
    .await
    .map_err(|err| PbsError::Transport(err.to_string().into()))?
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
            manifest: OnceCell::new(),
        })
    }

    pub async fn download_blob(&self, file_name: &str) -> Result<Vec<u8>, PbsError> {
        let file = self.manifest().await?.file(file_name)?;
        let raw = download_file(&self.transport, file_name).await?;
        datablob::decode_verified_blob(&raw, file, self.crypt.as_deref())
    }

    pub async fn manifest(&self) -> Result<&BackupManifest, PbsError> {
        self.manifest
            .get_or_try_init(|| download_manifest(&self.transport, self.crypt.as_deref()))
            .await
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
        self,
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
        &self,
        archive_name: &str,
        writer: &mut W,
        progress: Option<Arc<AtomicU64>>,
        download_concurrency: usize,
    ) -> Result<(), PbsError> {
        let index = download_index(&self.transport, self.manifest().await?, archive_name).await?;

        let crypt_mode = index.crypt_mode();
        let mut chunks = futures::stream::iter(index.into_entries())
            .map(|(_, digest)| {
                download_chunk(&self.transport, digest, crypt_mode, self.crypt.clone())
            })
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

pub struct DynamicIndex {
    entries: Vec<(u64, [u8; 32])>,
    crypt_mode: CryptMode,
}

impl DynamicIndex {
    pub fn parse(data: &[u8], file: &FileInfo) -> Result<Self, PbsError> {
        let entries = parse_dynamic_index_entries(data)?;
        let size = entries.last().map_or(0, |(end, _)| *end);
        file.verify(size, &index_csum(&entries))?;

        Ok(Self {
            entries,
            crypt_mode: file.crypt_mode,
        })
    }

    pub fn entries(&self) -> &[(u64, [u8; 32])] {
        &self.entries
    }

    pub fn into_entries(self) -> Vec<(u64, [u8; 32])> {
        self.entries
    }

    pub fn crypt_mode(&self) -> CryptMode {
        self.crypt_mode
    }
}

fn parse_dynamic_index_entries(data: &[u8]) -> Result<Vec<(u64, [u8; 32])>, PbsError> {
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

#[cfg(test)]
mod tests {
    use super::PbsBackupReader;
    use crate::{
        accessor::PbsArchive,
        catalog::CATALOG_NAME,
        config::PbsConfig,
        crypt::CryptConfig,
        datablob::{EncodedBlob, sha256},
        error::PbsError,
        manifest::{BackupManifest, CryptMode, FileInfo, MANIFEST_BLOB_NAME},
        writer::{ARCHIVE_NAME, META_BLOB_NAME, index_csum},
    };
    use bytes::Bytes;
    use hyper::http::Response;
    use std::{collections::HashMap, sync::Arc};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    const ARCHIVES: [&str; 3] = [ARCHIVE_NAME, CATALOG_NAME, "dump.didx"];
    const META: &[u8] = b"{\"server\":\"genuine\"}";

    struct Snapshot {
        crypt: Option<Arc<CryptConfig>>,
        manifest: BackupManifest,
        responses: HashMap<String, Bytes>,
    }

    impl Snapshot {
        fn genuine(crypt: Option<Arc<CryptConfig>>) -> Self {
            Self::with_plaintext(crypt, &[])
        }

        fn with_plaintext(crypt: Option<Arc<CryptConfig>>, plaintext: &[&str]) -> Self {
            let mut snapshot = Self {
                crypt: crypt.clone(),
                manifest: BackupManifest::new("host", "server", 0),
                responses: HashMap::new(),
            };
            let key_for = |name: &str| crypt.as_deref().filter(|_| !plaintext.contains(&name));

            for name in ARCHIVES {
                let index = snapshot.add_chunks(&parts(name), key_for(name));
                snapshot.set_index(name, &index);

                let size = index.last().expect("index should have entries").0;
                snapshot.add_to_manifest(name, size, &index_csum(&index));
            }

            let blob = encode(META, key_for(META_BLOB_NAME));
            snapshot.add_to_manifest(META_BLOB_NAME, blob.len() as u64, &sha256(&blob));
            snapshot.set_file(META_BLOB_NAME, blob);

            snapshot
        }

        fn add_to_manifest(&mut self, name: &str, size: u64, csum: &[u8; 32]) {
            let mode = if self.crypt.is_some() {
                CryptMode::Encrypt
            } else {
                CryptMode::None
            };
            self.manifest
                .add_file(FileInfo::new(name, mode, size, csum));
        }

        fn add_chunks(
            &mut self,
            parts: &[Vec<u8>],
            crypt: Option<&CryptConfig>,
        ) -> Vec<(u64, [u8; 32])> {
            let mut end = 0;

            parts
                .iter()
                .map(|part| {
                    let chunk = EncodedBlob::encode(part, crypt).expect("chunk should encode");
                    self.responses.insert(
                        format!("/chunk?digest={}", hex::encode(chunk.digest)),
                        chunk.data.into(),
                    );
                    end += part.len() as u64;

                    (end, chunk.digest)
                })
                .collect()
        }

        fn set_index(&mut self, name: &str, index: &[(u64, [u8; 32])]) {
            let mut didx = vec![0; 4096];
            for (end, digest) in index {
                didx.extend_from_slice(&end.to_le_bytes());
                didx.extend_from_slice(digest);
            }
            self.set_file(name, didx);
        }

        fn set_file(&mut self, name: &str, data: Vec<u8>) {
            self.responses
                .insert(format!("/download?file-name={name}"), data.into());
        }

        async fn serve(mut self, crypt_config: Option<Arc<CryptConfig>>) -> PbsConfig {
            let manifest = self
                .manifest
                .to_json_bytes(self.crypt.as_deref())
                .expect("manifest should serialize");
            self.set_file(MANIFEST_BLOB_NAME, encode(&manifest, None));

            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let address = listener.local_addr().expect("listener should be bound");
            let responses = Arc::new(self.responses);

            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    tokio::spawn(serve_connection(socket, Arc::clone(&responses)));
                }
            });

            PbsConfig {
                url: format!("http://{address}").into(),
                datastore: "store".into(),
                namespace: None,
                token_id: "root@pam!wings".into(),
                token_secret: "secret".into(),
                fingerprint: None,
                backup_id_prefix: None,
                crypt_config,
            }
        }
    }

    async fn serve_connection(mut socket: TcpStream, responses: Arc<HashMap<String, Bytes>>) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.expect("request should be complete"));
        }
        socket
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                Connection: upgrade\r\n\
                Upgrade: proxmox-backup-reader-protocol-v1\r\n\r\n",
            )
            .await
            .expect("upgrade should be sent");

        let mut connection = ::h2::server::handshake(socket)
            .await
            .expect("handshake should succeed");
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            let body = request
                .uri()
                .path_and_query()
                .and_then(|path| responses.get(path.as_str()));
            let response = Response::builder()
                .status(if body.is_some() { 200 } else { 404 })
                .body(())
                .expect("response should build");

            if let Ok(mut stream) = respond.send_response(response, body.is_none())
                && let Some(body) = body
            {
                let _ = stream.send_data(body.clone(), true);
            }
        }
    }

    fn key() -> Arc<CryptConfig> {
        Arc::new(CryptConfig::new([1; 32]).expect("key should load"))
    }

    fn encode(data: &[u8], crypt: Option<&CryptConfig>) -> Vec<u8> {
        EncodedBlob::encode(data, crypt)
            .expect("blob should encode")
            .data
    }

    fn parts(name: &str) -> Vec<Vec<u8>> {
        (0..3)
            .map(|i| format!("{name} part {i};").repeat(64).into_bytes())
            .collect()
    }

    fn forged_parts(name: &str) -> Vec<Vec<u8>> {
        parts(name)
            .iter()
            .map(|part| part.to_ascii_uppercase())
            .collect()
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime should build")
            .block_on(future)
    }

    async fn connect(config: &PbsConfig) -> PbsBackupReader {
        PbsBackupReader::connect(config, "server", 0)
            .await
            .expect("reader should connect")
    }

    async fn read_archive(config: &PbsConfig, name: &str) -> (Result<(), PbsError>, Vec<u8>) {
        let mut out = Vec::new();
        let result = connect(config)
            .await
            .reassemble_archive_named(name, &mut out, None, 2)
            .await;

        (result, out)
    }

    async fn read_blob(config: &PbsConfig, name: &str) -> Result<Vec<u8>, PbsError> {
        #[allow(unused_mut)]
        let mut reader = connect(config).await;
        reader.download_blob(name).await
    }

    async fn read_catalog(config: &PbsConfig) -> Result<Vec<u8>, PbsError> {
        PbsArchive::connect(config, "server", 0)
            .await?
            .read_catalog()
            .await
    }

    fn assert_refused<T>(result: Result<T, PbsError>, case: &str) {
        let error = result.err().expect(case);
        assert!(
            !matches!(error, PbsError::Http { .. } | PbsError::Transport { .. }),
            "{case}: {error:?}"
        );
    }

    async fn assert_archive_refused(config: &PbsConfig, name: &str) {
        let (result, out) = read_archive(config, name).await;
        assert_refused(result, name);
        assert!(out.is_empty(), "{name} was partially written");
    }

    // PbsBackupReader

    #[test]
    fn genuine_snapshots_are_returned_unchanged() {
        block_on(async {
            for (written_with, read_with) in [
                (Some(key()), Some(key())),
                (None, None),
                (None, Some(key())),
            ] {
                let config = Snapshot::genuine(written_with).serve(read_with).await;

                for name in ARCHIVES {
                    let (result, out) = read_archive(&config, name).await;
                    result.expect("archive should be readable");
                    assert_eq!(out, parts(name).concat());
                }
                assert_eq!(
                    read_blob(&config, META_BLOB_NAME)
                        .await
                        .expect("blob should be readable"),
                    META
                );
                assert_eq!(
                    read_catalog(&config)
                        .await
                        .expect("catalog should be readable"),
                    parts(CATALOG_NAME).concat()
                );
            }
        });
    }

    #[test]
    fn index_differing_from_the_manifest_is_refused() {
        block_on(async {
            for name in ARCHIVES {
                let mut reordered = parts(name);
                reordered.swap(0, 1);
                let mut truncated = parts(name);
                truncated.pop();

                for (parts, crypt) in [
                    (forged_parts(name), None),
                    (reordered, Some(key())),
                    (truncated, Some(key())),
                ] {
                    let mut snapshot = Snapshot::genuine(Some(key()));
                    let index = snapshot.add_chunks(&parts, crypt.as_deref());
                    snapshot.set_index(name, &index);
                    let config = snapshot.serve(Some(key())).await;

                    assert_archive_refused(&config, name).await;
                    if name != "dump.didx" {
                        assert_refused(read_catalog(&config).await, name);
                    }
                }
            }
        });
    }

    #[test]
    fn plaintext_chunks_of_an_encrypted_archive_are_refused() {
        block_on(async {
            for name in ARCHIVES {
                let config = Snapshot::with_plaintext(Some(key()), &[name])
                    .serve(Some(key()))
                    .await;

                assert_archive_refused(&config, name).await;
                if name == CATALOG_NAME {
                    assert_refused(read_catalog(&config).await, name);
                }
            }
        });
    }

    #[test]
    fn replaced_or_plaintext_blobs_are_refused() {
        block_on(async {
            let forged = b"{\"server\":\"forged!\"}";
            let mut plaintext = Snapshot::genuine(Some(key()));
            plaintext.set_file(META_BLOB_NAME, encode(forged, None));
            let mut same_key = Snapshot::genuine(Some(key()));
            same_key.set_file(META_BLOB_NAME, encode(forged, Some(&key())));

            for (case, snapshot) in [
                ("replaced by plaintext", plaintext),
                ("replaced by another encrypted blob", same_key),
                (
                    "listed as encrypted but plaintext",
                    Snapshot::with_plaintext(Some(key()), &[META_BLOB_NAME]),
                ),
            ] {
                let config = snapshot.serve(Some(key())).await;
                assert_refused(read_blob(&config, META_BLOB_NAME).await, case);
            }
        });
    }

    #[test]
    fn files_absent_from_the_manifest_are_refused() {
        block_on(async {
            let mut snapshot = Snapshot::genuine(Some(key()));
            let index = snapshot.add_chunks(&parts("extra.didx"), Some(&key()));
            snapshot.set_index("extra.didx", &index);
            snapshot.set_file("extra.blob", encode(META, Some(&key())));
            let config = snapshot.serve(Some(key())).await;

            let (result, out) = read_archive(&config, "extra.didx").await;
            assert!(result.is_err());
            assert!(out.is_empty());
            assert!(read_blob(&config, "extra.blob").await.is_err());
        });
    }
}
