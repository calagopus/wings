use axum_server::accept::Accept;
use compact_str::format_compact;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{future::Future, io, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

const PLAINTEXT_TIMEOUT: Duration = Duration::from_secs(10);
const PLAINTEXT_DRAIN_LIMIT: u64 = 1024 * 1024;
const PLAINTEXT_BODY: &str =
    r#"{"error":"this port only accepts https, but the request was sent over http"}"#;

pub async fn server_config(cert: &str, key: &str, ktls: bool) -> io::Result<Arc<ServerConfig>> {
    let (cert, key) = (cert.to_owned(), key.to_owned());

    tokio::task::spawn_blocking(move || {
        let certs = CertificateDer::pem_file_iter(&cert)
            .map_err(|err| io::Error::other(format!("failed to read ssl certificate: {err}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| io::Error::other(format!("failed to parse ssl certificate: {err}")))?;
        let key = PrivateKeyDer::from_pem_file(&key)
            .map_err(|err| io::Error::other(format!("failed to read ssl key: {err}")))?;

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| io::Error::other(format!("failed to build ssl config: {err}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| io::Error::other(format!("failed to build ssl config: {err}")))?;

        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.enable_secret_extraction = ktls;

        Ok(Arc::new(config))
    })
    .await
    .map_err(io::Error::other)?
}

#[derive(Debug, Clone)]
pub struct HttpsOnlyAcceptor<A> {
    inner: A,
}

impl<A> HttpsOnlyAcceptor<A> {
    pub fn new(inner: A) -> Self {
        Self { inner }
    }
}

impl<A: Accept<TcpStream, S, Future: Send> + Clone + Send + Sync + 'static, S: Send + 'static>
    Accept<TcpStream, S> for HttpsOnlyAcceptor<A>
{
    type Stream = A::Stream;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let inner = self.inner.clone();

        Box::pin(async move {
            let mut first = [0];
            tokio::time::timeout(PLAINTEXT_TIMEOUT, stream.peek(&mut first)).await??;

            if matches!(first, [b'A'..=b'Z']) {
                tokio::time::timeout(PLAINTEXT_TIMEOUT, reject_plaintext(stream)).await??;

                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "plaintext http request on https listener",
                ));
            }

            inner.accept(stream, service).await
        })
    }
}

async fn reject_plaintext(mut stream: TcpStream) -> io::Result<()> {
    let response = format_compact!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PLAINTEXT_BODY}",
        PLAINTEXT_BODY.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.shutdown().await?;

    tokio::io::copy(
        &mut stream.take(PLAINTEXT_DRAIN_LIMIT),
        &mut tokio::io::sink(),
    )
    .await?;

    Ok(())
}

#[cfg(target_os = "linux")]
pub use ktls::*;

#[cfg(target_os = "linux")]
mod ktls {
    use ::ktls::{CompatibleCiphers, CorkStream, KtlsStream};
    use axum_server::{accept::Accept, tls_rustls::RustlsConfig};
    use std::{
        future::Future,
        io,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite, ReadBuf},
        net::TcpStream,
    };
    use tokio_rustls::server::TlsStream;

    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

    pub async fn detect_ktls_support() -> Option<Arc<CompatibleCiphers>> {
        let mut ciphers = match tokio::time::timeout(PROBE_TIMEOUT, CompatibleCiphers::new()).await
        {
            Ok(Ok(ciphers)) => ciphers,
            Ok(Err(err)) => {
                tracing::warn!("failed to probe kernel tls support: {:#?}", err);

                return None;
            }
            Err(_) => {
                tracing::warn!("timed out probing kernel tls support");

                return None;
            }
        };

        // ktls hands the kernel an iv rustls already used for its Finished record on TLS 1.2 AES-GCM
        ciphers.tls12 = Default::default();

        let supported = [
            ("TLS1.3 AES-GCM-128", ciphers.tls13.aes_gcm_128),
            ("TLS1.3 AES-GCM-256", ciphers.tls13.aes_gcm_256),
            ("TLS1.3 CHACHA20-POLY1305", ciphers.tls13.chacha20_poly1305),
        ];

        let names: Vec<&str> = supported
            .iter()
            .filter(|(_, ok)| *ok)
            .map(|(name, _)| *name)
            .collect();

        if names.is_empty() {
            tracing::warn!("kernel tls is not supported by this kernel, using userspace tls");

            return None;
        }

        tracing::info!("kernel tls enabled (ciphers: {})", names.join(", "));

        Some(Arc::new(ciphers))
    }

    #[derive(Clone)]
    pub struct KtlsAcceptor {
        config: RustlsConfig,
        ciphers: Arc<CompatibleCiphers>,
    }

    impl KtlsAcceptor {
        pub fn new(config: RustlsConfig, ciphers: Arc<CompatibleCiphers>) -> Self {
            Self { config, ciphers }
        }
    }

    impl<S: Send + 'static> Accept<TcpStream, S> for KtlsAcceptor {
        type Stream = MaybeKtlsStream;
        type Service = S;
        type Future =
            Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

        fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
            stream.set_nodelay(true).ok();
            let acceptor = tokio_rustls::TlsAcceptor::from(self.config.get_inner());
            let ciphers = Arc::clone(&self.ciphers);

            Box::pin(async move {
                let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, async move {
                    let stream = acceptor.accept(CorkStream::new(stream)).await?;

                    let suite = stream.get_ref().1.negotiated_cipher_suite();
                    if !suite.is_some_and(|suite| ciphers.is_compatible(suite)) {
                        tracing::debug!(
                            "negotiated cipher suite ({:?}) is not kernel tls compatible, using userspace tls",
                            suite.map(|suite| suite.suite())
                        );

                        return Ok(MaybeKtlsStream::Rustls(Box::new(stream)));
                    }

                    let (drained, tcp) = ::ktls::config_ktls_server(stream)
                        .await
                        .map_err(|err| {
                            io::Error::other(format!(
                                "failed to hand connection off to kernel tls: {err}"
                            ))
                        })?
                        .into_raw();

                    Ok(MaybeKtlsStream::Ktls {
                        stream: KtlsStream::new(tcp, None),
                        drained: drained.filter(|d| !d.is_empty()).map(|d| (0, d)),
                    })
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out"));

                let stream = match stream {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) | Err(err) => {
                        tracing::debug!("failed to accept https connection: {:#?}", err);

                        return Err(err);
                    }
                };

                Ok((stream, service))
            })
        }
    }

    impl std::fmt::Debug for KtlsAcceptor {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("KtlsAcceptor").finish_non_exhaustive()
        }
    }

    pub enum MaybeKtlsStream {
        Ktls {
            stream: KtlsStream<TcpStream>,
            drained: Option<(usize, Vec<u8>)>,
        },
        Rustls(Box<TlsStream<CorkStream<TcpStream>>>),
    }

    impl AsyncRead for MaybeKtlsStream {
        #[inline]
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Ktls { stream, drained } => {
                    if let Some((offset, bytes)) = drained
                        && buf.remaining() > 0
                    {
                        let rest = bytes.get(*offset..).unwrap_or_default();
                        let len = rest.len().min(buf.remaining());
                        buf.put_slice(rest.get(..len).unwrap_or_default());
                        *offset += len;
                        if *offset >= bytes.len() {
                            *drained = None;
                        }
                        return Poll::Ready(Ok(()));
                    }

                    Pin::new(stream).poll_read(cx, buf)
                }
                Self::Rustls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            }
        }
    }

    impl AsyncWrite for MaybeKtlsStream {
        #[inline]
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.get_mut() {
                Self::Ktls { stream, .. } => Pin::new(stream).poll_write(cx, buf),
                Self::Rustls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            }
        }

        #[inline]
        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            match self.get_mut() {
                Self::Ktls { stream, .. } => {
                    Pin::new(stream.get_mut()).poll_write_vectored(cx, bufs)
                }
                Self::Rustls(stream) => Pin::new(&mut **stream).poll_write_vectored(cx, bufs),
            }
        }

        #[inline]
        fn is_write_vectored(&self) -> bool {
            match self {
                Self::Ktls { stream, .. } => stream.get_ref().is_write_vectored(),
                Self::Rustls(stream) => stream.is_write_vectored(),
            }
        }

        #[inline]
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Ktls { stream, .. } => Pin::new(stream).poll_flush(cx),
                Self::Rustls(stream) => Pin::new(&mut **stream).poll_flush(cx),
            }
        }

        #[inline]
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.get_mut() {
                Self::Ktls { stream, .. } => Pin::new(stream).poll_shutdown(cx),
                Self::Rustls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        const DRAINED: &[u8] = b"0123456789abcde";
        const SOCKET: &[u8] = b"from-the-socket";

        async fn ktls_with_drained() -> MaybeKtlsStream {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local addr");
            let mut peer = TcpStream::connect(addr).await.expect("connect");
            let (tcp, _) = listener.accept().await.expect("accept");

            peer.write_all(SOCKET).await.expect("peer write");
            peer.shutdown().await.expect("peer shutdown");

            MaybeKtlsStream::Ktls {
                stream: KtlsStream::new(tcp, None),
                drained: Some((0, DRAINED.to_vec())),
            }
        }

        fn expected() -> Vec<u8> {
            [DRAINED, SOCKET].concat()
        }

        // MaybeKtlsStream

        #[tokio::test]
        async fn ktls_serves_drained_bytes_first_when_read_bytewise() {
            let mut stream = ktls_with_drained().await;
            let mut out = Vec::new();
            for _ in 0..expected().len() {
                out.push(stream.read_u8().await.expect("read byte"));
            }
            assert_eq!(out, expected());
            assert_eq!(
                stream.read_u8().await.err().map(|e| e.kind()),
                Some(io::ErrorKind::UnexpectedEof)
            );
        }

        #[tokio::test]
        async fn ktls_serves_drained_bytes_first_with_large_read() {
            let mut stream = ktls_with_drained().await;
            let mut out = vec![0; expected().len()];
            stream.read_exact(&mut out).await.expect("read_exact");
            assert_eq!(out, expected());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum_server::accept::DefaultAcceptor;
    use tokio::net::TcpListener;

    const CLIENT_HELLO: &[u8] = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";

    async fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(address).await.expect("connect");
        let (server, _) = listener.accept().await.expect("accept");

        (client, server)
    }

    // HttpsOnlyAcceptor

    #[tokio::test]
    async fn tls_reaches_inner_with_all_bytes() {
        let (mut client, server) = socket_pair().await;
        client.write_all(CLIENT_HELLO).await.expect("write hello");

        let (mut stream, ()) = HttpsOnlyAcceptor::new(DefaultAcceptor)
            .accept(server, ())
            .await
            .expect("inner accept");
        drop(client);

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.expect("read hello");
        assert_eq!(received, CLIENT_HELLO);
    }

    #[tokio::test]
    async fn plaintext_request_with_unread_body_gets_a_readable_error() {
        let (mut client, server) = socket_pair().await;
        let length = PLAINTEXT_DRAIN_LIMIT as usize / 2;
        let mut request =
            format!("POST /upload HTTP/1.1\r\nHost: node:8080\r\nContent-Length: {length}\r\n\r\n")
                .into_bytes();
        request.resize(request.len() + length, b'a');

        let exchange = async move {
            client.write_all(&request).await.expect("write request");
            let mut response = String::new();
            client
                .read_to_string(&mut response)
                .await
                .expect("read response");

            response
        };
        let acceptor = HttpsOnlyAcceptor::new(DefaultAcceptor);
        let (accepted, response) = tokio::join!(acceptor.accept(server, ()), exchange);
        assert!(accepted.is_err());

        let (head, body) = response.split_once("\r\n\r\n").expect("complete head");
        assert!(head.starts_with("HTTP/1.1 400 "), "{head}");
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{head}"
        );
        let body: serde_json::Value = serde_json::from_str(body).expect("json body");
        assert!(body.get("error").is_some_and(|error| error.is_string()));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_clients_are_dropped() {
        for sent in ["", "GET / HTTP/1.1\r\n"] {
            let (mut client, server) = socket_pair().await;
            client.write_all(sent.as_bytes()).await.expect("write");

            let accepted = tokio::time::timeout(
                PLAINTEXT_TIMEOUT * 10,
                HttpsOnlyAcceptor::new(DefaultAcceptor).accept(server, ()),
            )
            .await
            .expect("accept gave up");

            assert!(accepted.is_err(), "{sent:?}");
        }
    }
}
