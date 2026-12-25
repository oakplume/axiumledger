//! `nng` and HTTP/HTTPS(+mTLS) client wrappers for proposing blocks, querying state,
//! and subscribing to tips in both local and distributed `ledgerd` deployments.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ledger_proto::{decode_block, Block, Hash32};
use nng::options::protocol::pubsub::Subscribe;
use nng::options::{Options, RecvTimeout, SendTimeout};
use nng::{Message, Protocol, Socket};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use crate::error::LedgerdError;
use crate::rpc::{decode_response, encode_request, ProposeRequest, ProposeResponse};

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for connecting [`LedgerClient`] over HTTP or HTTPS (with optional mTLS & Bearer auth).
#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    /// Base URL, e.g. `http://127.0.0.1:8080` or `https://ledgerd.corp.internal:8443`.
    pub base_url: String,
    /// Optional Bearer token sent in `Authorization: Bearer <token>`.
    pub api_token: Option<String>,
    /// PEM-encoded CA certificate bundle trusted to verify the server certificate.
    pub ca_cert: Option<PathBuf>,
    /// Optional PEM-encoded client certificate chain for mutual TLS (mTLS).
    pub client_cert: Option<PathBuf>,
    /// Optional PEM-encoded client private key for mutual TLS (mTLS).
    pub client_key: Option<PathBuf>,
}

struct HttpTransport {
    host: String,
    port: u16,
    api_token: Option<String>,
    tls: Option<Arc<ClientConfig>>,
}

enum ClientTransport {
    Nng(Socket),
    Http(HttpTransport),
}

/// Synchronous RPC client for interacting with [`crate::SequencerServer`] over `nng` or HTTP/HTTPS(+mTLS).
pub struct LedgerClient {
    transport: ClientTransport,
}

impl LedgerClient {
    /// Connects to `propose_addr` using `nng` (`ipc://`, `tcp://`, `inproc://`) or HTTP/HTTPS (`http://`, `https://`).
    ///
    /// For `http://` and `https://` URLs, optional enterprise credentials are read from
    /// `AXIOMLEDGER_API_TOKEN`, `AXIOMLEDGER_TLS_CA`, `AXIOMLEDGER_TLS_CLIENT_CERT`,
    /// and `AXIOMLEDGER_TLS_CLIENT_KEY`.
    pub fn connect(propose_addr: &str) -> Result<Self, LedgerdError> {
        if propose_addr.starts_with("http://") || propose_addr.starts_with("https://") {
            return Self::connect_http(HttpClientConfig {
                base_url: propose_addr.to_string(),
                api_token: std::env::var("AXIOMLEDGER_API_TOKEN").ok(),
                ca_cert: std::env::var_os("AXIOMLEDGER_TLS_CA").map(PathBuf::from),
                client_cert: std::env::var_os("AXIOMLEDGER_TLS_CLIENT_CERT").map(PathBuf::from),
                client_key: std::env::var_os("AXIOMLEDGER_TLS_CLIENT_KEY").map(PathBuf::from),
            });
        }

        let socket = Socket::new(Protocol::Req0)?;
        socket.set_opt::<RecvTimeout>(Some(DEFAULT_RPC_TIMEOUT))?;
        socket.set_opt::<SendTimeout>(Some(DEFAULT_RPC_TIMEOUT))?;
        socket.dial(propose_addr)?;
        Ok(Self {
            transport: ClientTransport::Nng(socket),
        })
    }

    /// Connects to a distributed `ledgerd` HTTP/HTTPS(+mTLS) endpoint with explicit TLS/auth configuration.
    pub fn connect_http(cfg: HttpClientConfig) -> Result<Self, LedgerdError> {
        let (is_https, rest) = if let Some(r) = cfg.base_url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = cfg.base_url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(LedgerdError::Transport(format!(
                "unsupported HTTP URL scheme: {}",
                cfg.base_url
            )));
        };

        let authority = rest.split('/').next().unwrap_or("");
        let (host, port) = parse_host_port(authority, if is_https { 443 } else { 80 })?;

        let tls = if is_https {
            Some(build_rustls_client_config(&cfg)?)
        } else {
            None
        };

        Ok(Self {
            transport: ClientTransport::Http(HttpTransport {
                host,
                port,
                api_token: cfg.api_token,
                tls,
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_nng_socket(socket: Socket) -> Self {
        Self {
            transport: ClientTransport::Nng(socket),
        }
    }

    /// Submits a signed `block` with optimistic CAS guard `expected_prev_hash`.
    pub fn propose_block(
        &self,
        expected_prev_hash: Hash32,
        block: Block,
    ) -> Result<ProposeResponse, LedgerdError> {
        self.round_trip(&ProposeRequest::ProposeBlock {
            expected_prev_hash,
            block,
        })
    }

    /// Requests the current deterministic [`ProposeResponse::StateSnapshot`].
    pub fn get_state(&self) -> Result<ProposeResponse, LedgerdError> {
        self.round_trip(&ProposeRequest::GetState)
    }

    /// Requests all committed blocks starting at `from_height` (inclusive).
    pub fn get_blocks(&self, from_height: u64) -> Result<Vec<Block>, LedgerdError> {
        match self.round_trip(&ProposeRequest::GetBlocks { from_height })? {
            ProposeResponse::Blocks { blocks } => Ok(blocks),
            other => Err(LedgerdError::UnexpectedResponse(format!(
                "expected Blocks response, got {other:?}"
            ))),
        }
    }

    /// Stores raw `data` in `ledgerd`'s content-addressed BLAKE3 blob store and returns its hash.
    pub fn put_blob(&self, data: &[u8]) -> Result<Hash32, LedgerdError> {
        match self.round_trip(&ProposeRequest::PutBlob {
            data: data.to_vec(),
        })? {
            ProposeResponse::BlobStored { hash } => Ok(hash),
            ProposeResponse::Rejected { reason } => Err(LedgerdError::UnexpectedResponse(reason)),
            other => Err(LedgerdError::UnexpectedResponse(format!(
                "expected BlobStored response, got {other:?}"
            ))),
        }
    }

    /// Retrieves and BLAKE3-verifies raw blob bytes from `ledgerd`'s blob store.
    pub fn get_blob(&self, hash: Hash32) -> Result<Vec<u8>, LedgerdError> {
        match self.round_trip(&ProposeRequest::GetBlob { hash })? {
            ProposeResponse::BlobData { data } => Ok(data),
            ProposeResponse::Rejected { reason } => Err(LedgerdError::UnexpectedResponse(reason)),
            other => Err(LedgerdError::UnexpectedResponse(format!(
                "expected BlobData response, got {other:?}"
            ))),
        }
    }

    fn round_trip(&self, request: &ProposeRequest) -> Result<ProposeResponse, LedgerdError> {
        let bytes = encode_request(request)?;
        match &self.transport {
            ClientTransport::Nng(socket) => {
                socket
                    .send(Message::from(bytes.as_slice()))
                    .map_err(|(_, err)| LedgerdError::from(err))?;
                let reply = socket.recv()?;
                decode_response(reply.as_slice())
            }
            ClientTransport::Http(http) => {
                let reply_bytes = http_post_rpc(http, &bytes)?;
                decode_response(&reply_bytes)
            }
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), LedgerdError> {
    if authority.is_empty() {
        return Err(LedgerdError::Transport("empty HTTP host".to_string()));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|err| LedgerdError::Transport(format!("invalid HTTP port '{p}': {err}")))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

fn build_rustls_client_config(cfg: &HttpClientConfig) -> Result<Arc<ClientConfig>, LedgerdError> {
    let mut roots = RootCertStore::empty();
    let Some(ca_path) = cfg.ca_cert.as_ref() else {
        return Err(LedgerdError::Transport(
            "HTTPS requires ca_cert (or AXIOMLEDGER_TLS_CA) to verify server identity".to_string(),
        ));
    };
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
        .map_err(|err| LedgerdError::Transport(format!("failed to read CA cert: {err}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| LedgerdError::Transport(format!("invalid CA cert PEM: {err}")))?;
    if ca_certs.is_empty() {
        return Err(LedgerdError::Transport(
            "CA certificate file contains no certificates".to_string(),
        ));
    }
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|err| LedgerdError::Transport(format!("invalid CA cert: {err}")))?;
    }

    // `ring` builds cleanly on Windows MSVC and Linux without external NASM/CMake dependencies.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| LedgerdError::Transport(format!("TLS client protocol error: {err}")))?
        .with_root_certificates(roots);

    let client_cfg = match (&cfg.client_cert, &cfg.client_key) {
        (Some(cert_path), Some(key_path)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
                .map_err(|err| {
                    LedgerdError::Transport(format!("failed to read client cert: {err}"))
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    LedgerdError::Transport(format!("invalid client cert PEM: {err}"))
                })?;
            let key = PrivateKeyDer::from_pem_file(key_path).map_err(|err| {
                LedgerdError::Transport(format!("failed to read client key: {err}"))
            })?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| LedgerdError::Transport(format!("mTLS client auth error: {err}")))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(LedgerdError::Transport(
                "client_cert and client_key must be specified together for mTLS".to_string(),
            ));
        }
    };

    Ok(Arc::new(client_cfg))
}

fn http_post_rpc(http: &HttpTransport, body: &[u8]) -> Result<Vec<u8>, LedgerdError> {
    let tcp = TcpStream::connect((http.host.as_str(), http.port))
        .map_err(|err| LedgerdError::Transport(format!("HTTP connect failed: {err}")))?;
    let _ = tcp.set_read_timeout(Some(DEFAULT_RPC_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(DEFAULT_RPC_TIMEOUT));

    if let Some(tls_cfg) = http.tls.as_ref() {
        let server_name = ServerName::try_from(http.host.clone())
            .map_err(|err| LedgerdError::Transport(format!("invalid TLS server name: {err}")))?;
        let conn = ClientConnection::new(Arc::clone(tls_cfg), server_name)
            .map_err(|err| LedgerdError::Transport(format!("TLS handshake init failed: {err}")))?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        send_and_read_http(&mut tls_stream, http, body)
    } else {
        let mut plain = tcp;
        send_and_read_http(&mut plain, http, body)
    }
}

fn send_and_read_http<S: Read + Write>(
    stream: &mut S,
    http: &HttpTransport,
    body: &[u8],
) -> Result<Vec<u8>, LedgerdError> {
    let (status_code, reply) = send_and_read_http_io(stream, http, body)
        .map_err(|err| LedgerdError::Transport(format!("HTTP RPC I/O error: {err}")))?;
    if status_code != 200 {
        let msg = String::from_utf8_lossy(&reply);
        return Err(LedgerdError::Transport(format!(
            "HTTP RPC returned status {status_code}: {msg}"
        )));
    }
    Ok(reply)
}

fn send_and_read_http_io<S: Read + Write>(
    stream: &mut S,
    http: &HttpTransport,
    body: &[u8],
) -> std::io::Result<(u16, Vec<u8>)> {
    let auth_header = match http.api_token.as_deref() {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let head = format!(
        "POST /api/v1/rpc HTTP/1.1\r\nHost: {}:{}\r\n{}Content-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        http.host,
        http.port,
        auth_header,
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("malformed HTTP status line: {status_line}"),
            )
        })?;

    let mut content_length = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }

    let mut reply = Vec::new();
    if let Some(len) = content_length {
        reply.resize(len, 0);
        reader.read_exact(&mut reply)?;
    } else {
        reader.read_to_end(&mut reply)?;
    }
    Ok((status_code, reply))
}

/// Live `Sub0` subscriber receiving committed [`Block`] broadcasts from `ledgerd`.
pub struct TipSubscriber {
    pub(crate) socket: Socket,
}

impl TipSubscriber {
    /// Connects a `Sub0` socket to `tip_addr` and subscribes to all block broadcasts.
    pub fn connect(tip_addr: &str) -> Result<Self, LedgerdError> {
        let socket = Socket::new(Protocol::Sub0)?;
        socket.set_opt::<Subscribe>(Vec::new())?;
        socket.dial(tip_addr)?;
        Ok(Self { socket })
    }

    /// Waits up to `timeout` for the next committed [`Block`], returning `Ok(None)` on timeout.
    pub fn recv_block(&self, timeout: Duration) -> Result<Option<Block>, LedgerdError> {
        self.socket.set_opt::<RecvTimeout>(Some(timeout))?;
        match self.socket.recv() {
            Ok(msg) => Ok(Some(decode_block(msg.as_slice())?)),
            Err(nng::Error::TimedOut) => Ok(None),
            Err(err) => Err(LedgerdError::from(err)),
        }
    }
}
