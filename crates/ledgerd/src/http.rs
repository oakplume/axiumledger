//! Native Rust HTTP/1.1 + optional `rustls` TLS/mTLS server for the distributed
//! `ledgerd` Control Plane UI, structured query API, SSE live stream, Prometheus `/metrics`,
//! and remote binary `POST /api/v1/rpc` transport.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;

use crate::assistant::{run_assistant_query, AssistantConfig};
use crate::error::LedgerdError;
use crate::query::{
    block_to_json, build_evidence_json, execute_query, profiles_to_json, proposals_to_json,
    render_prometheus_metrics, state_to_json,
};
use crate::rpc::{decode_request, encode_response, ProposeResponse};
use crate::server::{current_unix_time_ns, SequencerEngine};
use crate::session::verify_session_token;
use ledger_proto::PubKey32;

const CONTROL_PLANE_HTML: &str = include_str!("ui.html");
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const MAX_SSE_SUBSCRIBERS: usize = 64;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const ACCEPT_POLL_SLEEP: Duration = Duration::from_millis(25);
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(250);
const SECURITY_HEADERS: &str = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'\r\n";
const HSTS_HEADER: &str = "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n";

/// Configuration for the optional distributed HTTP/HTTPS(+mTLS) Control Plane server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpServerConfig {
    /// Socket address to bind (e.g. `127.0.0.1:8080`, `0.0.0.0:8443`, or `127.0.0.1:0`).
    pub bind_addr: String,
    /// Optional Bearer token required for `/api/*` and `/metrics` endpoints.
    pub api_token: Option<String>,
    /// Optional Ed25519 issuer public key enabling short-lived `axsess.` session tokens (ADR-0002).
    pub session_issuer_pubkey: Option<PubKey32>,
    /// Expected `aud` claim for `axsess.` session tokens.
    pub session_aud: String,
    /// PEM-encoded TLS server certificate chain (enables HTTPS when paired with `tls_key`).
    pub tls_cert: Option<PathBuf>,
    /// PEM-encoded TLS server private key.
    pub tls_key: Option<PathBuf>,
    /// Optional PEM-encoded client CA bundle (enables strict mutual TLS / mTLS).
    pub tls_client_ca: Option<PathBuf>,
    /// Optional wrapped LLM CLI for the Control Plane Assistant (`POST /api/v1/assistant`).
    pub assistant: Option<AssistantConfig>,
}

/// Broadcast hub pushing committed block JSON events to connected SSE clients.
#[derive(Default)]
pub(crate) struct EventHub {
    subscribers: Mutex<Vec<mpsc::Sender<String>>>,
}

impl EventHub {
    pub(crate) fn subscribe(&self) -> Option<mpsc::Receiver<String>> {
        let (tx, rx) = mpsc::channel();
        let mut subs = self.subscribers.lock().ok()?;
        subs.retain(|existing| existing.send(String::new()).is_ok());
        if subs.len() >= MAX_SSE_SUBSCRIBERS {
            return None;
        }
        subs.push(tx);
        Some(rx)
    }

    pub(crate) fn broadcast(&self, payload: &str) {
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.retain(|tx| tx.send(payload.to_string()).is_ok());
        }
    }
}

pub(crate) struct ActiveConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) fn try_acquire_connection(
    counter: &Arc<AtomicUsize>,
    max_connections: usize,
) -> Option<ActiveConnectionGuard> {
    let prev = counter.fetch_add(1, Ordering::AcqRel);
    if prev >= max_connections {
        counter.fetch_sub(1, Ordering::AcqRel);
        tracing::warn!(
            max_connections,
            "rejecting HTTP connection: concurrency cap reached"
        );
        return None;
    }
    Some(ActiveConnectionGuard {
        counter: Arc::clone(counter),
    })
}

/// Builds a native `rustls` [`ServerConfig`] supporting server TLS and optional strict mTLS.
pub fn build_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> Result<Arc<ServerConfig>, LedgerdError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|err| LedgerdError::Transport(format!("failed to read TLS cert: {err}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| LedgerdError::Transport(format!("invalid TLS cert PEM: {err}")))?;
    if certs.is_empty() {
        return Err(LedgerdError::Transport(
            "TLS certificate file contains no certificates".to_string(),
        ));
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|err| LedgerdError::Transport(format!("failed to read TLS private key: {err}")))?;

    // `ring` builds cleanly on Windows MSVC and Linux without external NASM/CMake dependencies.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| LedgerdError::Transport(format!("TLS protocol config failed: {err}")))?;

    let config = if let Some(ca_path) = client_ca_path {
        let mut roots = RootCertStore::empty();
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .map_err(|err| LedgerdError::Transport(format!("failed to read client CA: {err}")))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| LedgerdError::Transport(format!("invalid client CA PEM: {err}")))?;
        if ca_certs.is_empty() {
            return Err(LedgerdError::Transport(
                "TLS client CA file contains no certificates".to_string(),
            ));
        }
        for cert in ca_certs {
            roots
                .add(cert)
                .map_err(|err| LedgerdError::Transport(format!("invalid client CA cert: {err}")))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|err| LedgerdError::Transport(format!("mTLS verifier build failed: {err}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|err| LedgerdError::Transport(format!("mTLS server config failed: {err}")))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| LedgerdError::Transport(format!("TLS server config failed: {err}")))?
    };

    Ok(Arc::new(config))
}

struct HttpAuthConfig {
    api_token: Option<String>,
    session_auth: Option<(PubKey32, String)>,
}

/// Starts the HTTP/HTTPS(+mTLS) server loop on a background thread and returns the bound address.
pub(crate) fn start_http_server(
    config: HttpServerConfig,
    engine: Arc<Mutex<SequencerEngine>>,
    events: Arc<EventHub>,
    shutdown: Arc<AtomicBool>,
) -> Result<(String, JoinHandle<()>), LedgerdError> {
    let tls_config = match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => Some(build_rustls_server_config(
            cert,
            key,
            config.tls_client_ca.as_deref(),
        )?),
        (None, None) => {
            if config.tls_client_ca.is_some() {
                return Err(LedgerdError::Transport(
                    "--tls-client-ca requires --tls-cert and --tls-key".to_string(),
                ));
            }
            None
        }
        _ => {
            return Err(LedgerdError::Transport(
                "--tls-cert and --tls-key must be specified together".to_string(),
            ));
        }
    };

    let listener = TcpListener::bind(&config.bind_addr)?;
    listener.set_nonblocking(true)?;
    let local_addr = listener.local_addr()?;
    let bound_addr = local_addr.to_string();
    let bearer_auth_enabled = config.api_token.is_some();
    let auth = Arc::new(HttpAuthConfig {
        api_token: config.api_token,
        session_auth: config
            .session_issuer_pubkey
            .map(|pk| (pk, config.session_aud)),
    });
    let assistant = config.assistant.map(Arc::new);
    let active_connections = Arc::new(AtomicUsize::new(0));

    if !local_addr.ip().is_loopback() && (tls_config.is_none() || !bearer_auth_enabled) {
        tracing::warn!(
            bind_addr = %bound_addr,
            tls_enabled = tls_config.is_some(),
            bearer_auth_enabled,
            "ledgerd HTTP bound to non-loopback address without both TLS and Bearer authentication"
        );
    }

    let handle = thread::Builder::new()
        .name("ledgerd-http".to_string())
        .spawn(move || {
            while !shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let Some(conn_guard) =
                            try_acquire_connection(&active_connections, MAX_CONCURRENT_CONNECTIONS)
                        else {
                            drop(stream);
                            continue;
                        };
                        let engine = Arc::clone(&engine);
                        let events = Arc::clone(&events);
                        let shutdown = Arc::clone(&shutdown);
                        let tls_config = tls_config.clone();
                        let auth = Arc::clone(&auth);
                        let assistant = assistant.clone();
                        if let Err(err) = thread::Builder::new()
                            .name("ledgerd-http-conn".to_string())
                            .spawn(move || {
                                let _guard = conn_guard;
                                handle_tcp_stream(
                                    stream, tls_config, &auth, assistant, engine, events, shutdown,
                                );
                            })
                        {
                            tracing::warn!(error = %err, "failed to spawn HTTP worker thread");
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_SLEEP);
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "HTTP accept error");
                        thread::sleep(ACCEPT_POLL_SLEEP);
                    }
                }
            }
        })?;

    Ok((bound_addr, handle))
}

fn handle_tcp_stream(
    stream: TcpStream,
    tls_config: Option<Arc<ServerConfig>>,
    auth: &HttpAuthConfig,
    assistant: Option<Arc<AssistantConfig>>,
    engine: Arc<Mutex<SequencerEngine>>,
    events: Arc<EventHub>,
    shutdown: Arc<AtomicBool>,
) {
    if let Err(err) = stream.set_nonblocking(false) {
        tracing::debug!(error = %err, "failed to set blocking mode on HTTP stream");
        return;
    }
    let _ = stream.set_read_timeout(Some(CONNECTION_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONNECTION_IO_TIMEOUT));

    let result = match tls_config {
        Some(cfg) => match ServerConnection::new(cfg) {
            Ok(conn) => {
                let tls_stream = StreamOwned::new(conn, stream);
                handle_http_request(
                    tls_stream,
                    auth,
                    true,
                    assistant.as_deref(),
                    &engine,
                    &events,
                    &shutdown,
                )
            }
            Err(err) => Err(io::Error::other(err.to_string())),
        },
        None => handle_http_request(
            stream,
            auth,
            false,
            assistant.as_deref(),
            &engine,
            &events,
            &shutdown,
        ),
    };

    if let Err(err) = result {
        tracing::debug!(error = %err, "HTTP connection closed");
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP header line exceeds limit",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header line"))
}

fn read_http_request<S: Read>(stream: &mut S) -> io::Result<Option<ParsedHttpRequest>> {
    let mut reader = BufReader::new(stream);
    let request_line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)?;
    if request_line.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP request line",
        ));
    }
    let method = parts[0].to_string();
    let target = parts[1];
    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (target.to_string(), ""),
    };
    let query = parse_query_params(query_str);

    let mut headers = HashMap::new();
    let mut header_count = 0usize;
    loop {
        let line = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES)?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header count exceeds limit",
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP request body exceeds limit",
        ));
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn lock_engine(engine: &Mutex<SequencerEngine>) -> io::Result<MutexGuard<'_, SequencerEngine>> {
    engine
        .lock()
        .map_err(|_| io::Error::other("sequencer lock poisoned"))
}

fn handle_http_request<S: Read + Write>(
    mut stream: S,
    auth: &HttpAuthConfig,
    tls_enabled: bool,
    assistant: Option<&AssistantConfig>,
    engine: &Arc<Mutex<SequencerEngine>>,
    events: &Arc<EventHub>,
    shutdown: &Arc<AtomicBool>,
) -> io::Result<()> {
    let Some(req) = read_http_request(&mut stream)? else {
        return Ok(());
    };

    if req.method == "GET" && req.path == "/" {
        return write_response(
            &mut stream,
            200,
            "OK",
            "text/html; charset=utf-8",
            CONTROL_PLANE_HTML.as_bytes(),
            tls_enabled,
        );
    }

    if req.method == "GET" && req.path == "/healthz" {
        let guard = lock_engine(engine)?;
        let payload = json!({
            "status": "ok",
            "height": guard.state.height,
            "phase": format!("{:?}", guard.state.phase),
        });
        return write_json(&mut stream, 200, "OK", &payload, tls_enabled);
    }

    if auth.api_token.is_some() || auth.session_auth.is_some() {
        let now_secs = u64::try_from(current_unix_time_ns().max(0)).unwrap_or(0) / 1_000_000_000;
        if !is_authorized(
            &req,
            auth.api_token.as_ref(),
            auth.session_auth.as_ref(),
            now_secs,
        ) {
            return write_json(
                &mut stream,
                401,
                "Unauthorized",
                &json!({"error": "missing or invalid bearer token"}),
                tls_enabled,
            );
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/metrics") => {
            let guard = lock_engine(engine)?;
            let text =
                render_prometheus_metrics(&guard.state, &guard.blocks, current_unix_time_ns());
            write_response(
                &mut stream,
                200,
                "OK",
                "text/plain; version=0.0.4; charset=utf-8",
                text.as_bytes(),
                tls_enabled,
            )
        }
        ("GET", "/api/v1/state") => {
            let guard = lock_engine(engine)?;
            let payload = state_to_json(&guard.state, &guard.blocks, current_unix_time_ns());
            write_json(&mut stream, 200, "OK", &payload, tls_enabled)
        }
        ("GET", "/api/v1/blocks") => {
            let from = req
                .query
                .get("from")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let limit = req
                .query
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 2000);
            let guard = lock_engine(engine)?;
            let start = from.min(guard.blocks.len());
            let end = start.saturating_add(limit).min(guard.blocks.len());
            let blocks: Vec<_> = guard.blocks[start..end].iter().map(block_to_json).collect();
            write_json(
                &mut stream,
                200,
                "OK",
                &json!({"from": start, "count": blocks.len(), "blocks": blocks}),
                tls_enabled,
            )
        }
        ("GET", "/api/v1/query") => {
            let q = req.query.get("q").map(String::as_str).unwrap_or("");
            let guard = lock_engine(engine)?;
            let payload = execute_query(&guard.state, &guard.blocks, q, current_unix_time_ns());
            write_json(&mut stream, 200, "OK", &payload, tls_enabled)
        }
        ("GET", "/api/v1/evidence") => {
            let slsa = req
                .query
                .get("format")
                .is_some_and(|f| f.eq_ignore_ascii_case("slsa"));
            let guard = lock_engine(engine)?;
            let payload = build_evidence_json(&guard.state, &guard.blocks, slsa);
            write_json(&mut stream, 200, "OK", &payload, tls_enabled)
        }
        ("GET", "/api/v1/proposals") => {
            let guard = lock_engine(engine)?;
            write_json(
                &mut stream,
                200,
                "OK",
                &proposals_to_json(&guard.state),
                tls_enabled,
            )
        }
        ("GET", "/api/v1/profiles") => {
            let guard = lock_engine(engine)?;
            write_json(
                &mut stream,
                200,
                "OK",
                &profiles_to_json(&guard.state),
                tls_enabled,
            )
        }
        ("GET", "/api/v1/events") => stream_sse(&mut stream, events, shutdown),
        ("POST", "/api/v1/assistant") => {
            let body_json = match serde_json::from_slice::<serde_json::Value>(&req.body) {
                Ok(v) if v.is_object() => v,
                _ => {
                    return write_json(
                        &mut stream,
                        400,
                        "Bad Request",
                        &json!({"error": "request body must be a valid JSON object with 'question'"}),
                        tls_enabled,
                    );
                }
            };
            let question = body_json["question"].as_str().unwrap_or("").trim();
            let (state_clone, blocks_clone, blobs_clone) = {
                let guard = lock_engine(engine)?;
                (
                    guard.state.clone(),
                    guard.blocks.clone(),
                    guard.blobs.clone(),
                )
            };
            let payload = run_assistant_query(
                &state_clone,
                &blocks_clone,
                Some(&blobs_clone),
                question,
                current_unix_time_ns(),
                assistant,
            );
            write_json(&mut stream, 200, "OK", &payload, tls_enabled)
        }
        ("POST", "/api/v1/rpc") => {
            let response = match decode_request(&req.body) {
                Ok(rpc_req) => lock_engine(engine)?.handle_request(rpc_req),
                Err(err) => ProposeResponse::Rejected {
                    reason: format!("invalid request: {err}"),
                },
            };
            let encoded =
                encode_response(&response).map_err(|err| io::Error::other(err.to_string()))?;
            write_response(
                &mut stream,
                200,
                "OK",
                "application/octet-stream",
                &encoded,
                tls_enabled,
            )
        }
        _ => write_json(
            &mut stream,
            404,
            "Not Found",
            &json!({"error": "endpoint not found"}),
            tls_enabled,
        ),
    }
}

pub(crate) fn stream_sse<S: Write>(
    stream: &mut S,
    events: &Arc<EventHub>,
    shutdown: &Arc<AtomicBool>,
) -> io::Result<()> {
    let Some(rx) = events.subscribe() else {
        return write_json(
            stream,
            503,
            "Service Unavailable",
            &json!({"error": "too many concurrent SSE subscribers"}),
            false,
        );
    };
    stream.write_all(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{SECURITY_HEADERS}Connection: close\r\n\r\n: connected\n\n"
        )
        .as_bytes(),
    )?;
    stream.flush()?;

    while !shutdown.load(Ordering::Acquire) {
        match rx.recv_timeout(SSE_HEARTBEAT_INTERVAL) {
            Ok(payload) if payload.is_empty() => {}
            Ok(payload) => {
                stream.write_all(format!("data: {payload}\n\n").as_bytes())?;
                stream.flush()?;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                stream.write_all(b": ping\n\n")?;
                stream.flush()?;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

fn is_authorized(
    req: &ParsedHttpRequest,
    api_token: Option<&String>,
    session_auth: Option<&(PubKey32, String)>,
    now_secs: u64,
) -> bool {
    let Some(provided) = req
        .headers
        .get("authorization")
        .and_then(|auth| auth.strip_prefix("Bearer "))
    else {
        return false;
    };
    if let Some((issuer_pk, expected_aud)) = session_auth {
        if provided.starts_with("axsess.") {
            return verify_session_token(provided, issuer_pk, expected_aud, now_secs).is_ok();
        }
    }
    if let Some(expected) = api_token {
        return constant_time_eq(provided.as_bytes(), expected.as_bytes());
    }
    false
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_json<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    value: &serde_json::Value,
    tls_enabled: bool,
) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(|err| io::Error::other(err.to_string()))?;
    write_response(
        stream,
        status,
        reason,
        "application/json",
        &body,
        tls_enabled,
    )
}

fn write_response<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    tls_enabled: bool,
) -> io::Result<()> {
    let hsts = if tls_enabled { HSTS_HEADER } else { "" };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{SECURITY_HEADERS}{hsts}Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

pub(crate) fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (url_decode(k), url_decode(v)),
            None => (url_decode(pair), String::new()),
        };
        map.insert(k, v);
    }
    map
}

pub(crate) fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
