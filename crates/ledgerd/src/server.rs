//! Single-writer sequencer server (`nng` `Rep0` proposal loop + `Pub0` tip broadcast).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ledger_core::{apply_block, LedgerState, WorkflowPhase};
use ledger_proto::{
    encode_block, Block, FrameReader, FrameWriter, PubKey32, Tx, GENESIS_PREV_HASH,
};
use nng::options::{Options, RecvTimeout, SendTimeout};
use nng::{Message, Protocol, Socket};

use crate::blobs::BlobStore;
use crate::error::LedgerdError;
use crate::http::{start_http_server, EventHub, HttpServerConfig};
use crate::immutability::{apply_append_only, apply_immutable, remove_append_only};
use crate::meta::{append_meta_anchor, MetaAnchor};
use crate::query::block_to_json;
use crate::rpc::{decode_request, encode_response, ProposeRequest, ProposeResponse};

const REP_POLL_TIMEOUT: Duration = Duration::from_millis(50);
const SOCKET_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Deployment configuration for [`SequencerServer`].
#[derive(Debug, Clone)]
pub struct SequencerConfig {
    pub ledger_path: PathBuf,
    pub meta_ledger_path: PathBuf,
    pub blobs_dir: Option<PathBuf>,
    pub human_root_pubkey: PubKey32,
    pub propose_addr: String,
    pub tip_addr: String,
    pub max_clock_skew_ns: Option<i64>,
    /// Optional HTTP/HTTPS(+mTLS) Control Plane & remote RPC server configuration.
    pub http: Option<HttpServerConfig>,
}

/// Handle to a running [`SequencerServer`] thread (and optional HTTP/TLS Control Plane server).
pub struct ServerHandle {
    shutdown: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
    http_join_handle: Option<JoinHandle<()>>,
    propose_addr: String,
    tip_addr: String,
    http_addr: Option<String>,
}

impl ServerHandle {
    /// Returns the `nng` `Rep0` proposal address bound by this server.
    pub fn propose_addr(&self) -> &str {
        &self.propose_addr
    }

    /// Returns the `nng` `Pub0` tip broadcast address bound by this server.
    pub fn tip_addr(&self) -> &str {
        &self.tip_addr
    }

    /// Returns the bound HTTP/HTTPS Control Plane address (`ip:port`), if enabled.
    pub fn http_addr(&self) -> Option<&str> {
        self.http_addr.as_deref()
    }

    /// Signals all server loops to stop and waits for background threads to exit cleanly.
    pub fn shutdown(mut self) -> Result<(), LedgerdError> {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            handle.join().map_err(|_| LedgerdError::ThreadJoin)?;
        }
        if let Some(handle) = self.http_join_handle.take() {
            handle.join().map_err(|_| LedgerdError::ThreadJoin)?;
        }
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.join_handle.take() {
            if handle.join().is_err() {
                tracing::error!("sequencer background thread panicked during drop");
            }
        }
        if let Some(handle) = self.http_join_handle.take() {
            if handle.join().is_err() {
                tracing::error!("HTTP control plane background thread panicked during drop");
            }
        }
    }
}

/// Single-writer sequencer daemon owning an append-only ledger and `meta.ledger`.
pub struct SequencerServer;

impl SequencerServer {
    /// Replays existing blocks, binds `Rep0` and `Pub0` sockets, and starts the sequencer loop.
    pub fn start(config: SequencerConfig) -> Result<ServerHandle, LedgerdError> {
        let mut state = LedgerState::new(config.human_root_pubkey);
        let mut blocks = Vec::new();

        if config.ledger_path.exists() {
            let report = FrameReader::read_all_with_report(&config.ledger_path)?;
            let recovered = if report.truncation_deferred {
                tracing::warn!(
                    path = %config.ledger_path.display(),
                    truncated_tail_bytes = report.truncated_tail_bytes,
                    "EOF truncation deferred; temporarily removing append-only attribute for recovery"
                );
                remove_append_only(&config.ledger_path);
                FrameReader::read_all_and_recover(&config.ledger_path)?
            } else {
                report.blocks
            };
            for block in recovered {
                let height = block.header.height;
                apply_block(&mut state, &block)
                    .map_err(|reason| LedgerdError::ReplayFailed { height, reason })?;
                blocks.push(block);
            }
        }

        let blobs_dir = resolve_blobs_dir(&config.ledger_path, config.blobs_dir.clone());
        let blobs = BlobStore::open(blobs_dir)?;

        let writer = FrameWriter::open(&config.ledger_path)?;
        if state.phase != WorkflowPhase::Sealed {
            apply_append_only(&config.ledger_path);
        }

        let rep_socket = Socket::new(Protocol::Rep0)?;
        rep_socket.set_opt::<RecvTimeout>(Some(REP_POLL_TIMEOUT))?;
        rep_socket.set_opt::<SendTimeout>(Some(SOCKET_SEND_TIMEOUT))?;
        rep_socket.listen(&config.propose_addr)?;

        let pub_socket = Socket::new(Protocol::Pub0)?;
        pub_socket.set_opt::<SendTimeout>(Some(SOCKET_SEND_TIMEOUT))?;
        pub_socket.listen(&config.tip_addr)?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let propose_addr = config.propose_addr.clone();
        let tip_addr = config.tip_addr.clone();
        let events = Arc::new(EventHub::default());

        let engine = Arc::new(Mutex::new(SequencerEngine {
            state,
            blocks,
            writer,
            blobs,
            ledger_path: config.ledger_path,
            meta_ledger_path: config.meta_ledger_path,
            max_clock_skew_ns: config.max_clock_skew_ns,
            pub_socket: Some(pub_socket),
            events: Arc::clone(&events),
        }));

        let (http_addr, http_join_handle) = if let Some(http_cfg) = config.http {
            let (bound, handle) =
                start_http_server(http_cfg, Arc::clone(&engine), events, Arc::clone(&shutdown))?;
            tracing::info!(http_addr = %bound, "ledgerd HTTP/TLS Control Plane started");
            (Some(bound), Some(handle))
        } else {
            (None, None)
        };

        let loop_engine = Arc::clone(&engine);
        let join_handle = thread::Builder::new()
            .name("ledgerd-sequencer".to_string())
            .spawn(move || {
                run_sequencer_loop(&loop_engine, &rep_socket, &thread_shutdown);
            })?;

        tracing::info!(
            propose_addr = %propose_addr,
            tip_addr = %tip_addr,
            "ledgerd sequencer started"
        );

        Ok(ServerHandle {
            shutdown,
            join_handle: Some(join_handle),
            http_join_handle,
            propose_addr,
            tip_addr,
            http_addr,
        })
    }
}

pub(crate) struct SequencerEngine {
    pub(crate) state: LedgerState,
    pub(crate) blocks: Vec<Block>,
    pub(crate) writer: FrameWriter,
    pub(crate) blobs: BlobStore,
    pub(crate) ledger_path: PathBuf,
    pub(crate) meta_ledger_path: PathBuf,
    pub(crate) max_clock_skew_ns: Option<i64>,
    pub(crate) pub_socket: Option<Socket>,
    pub(crate) events: Arc<EventHub>,
}

impl SequencerEngine {
    pub(crate) fn handle_request(&mut self, request: ProposeRequest) -> ProposeResponse {
        match request {
            ProposeRequest::GetState => ProposeResponse::StateSnapshot {
                phase: self.state.phase,
                height: self.state.height,
                tip_hash: self.state.tip_hash,
                genesis_block_hash: self.state.genesis_block_hash,
                blueprint_manifest_hash: self.state.blueprint_manifest_hash,
                tasks: self.state.tasks.values().cloned().collect(),
                swarm_board: self.state.swarm_board.clone(),
                frozen_spec_manifest: self.state.frozen_spec_manifest.clone(),
            },
            ProposeRequest::GetBlocks { from_height } => {
                let start = usize::try_from(from_height)
                    .unwrap_or(self.blocks.len())
                    .min(self.blocks.len());
                ProposeResponse::Blocks {
                    blocks: self.blocks[start..].to_vec(),
                }
            }
            ProposeRequest::PutBlob { data } => match self.blobs.put(&data) {
                Ok(hash) => ProposeResponse::BlobStored { hash },
                Err(err) => ProposeResponse::Rejected {
                    reason: format!("blob store write error: {err}"),
                },
            },
            ProposeRequest::GetBlob { hash } => match self.blobs.get(&hash) {
                Ok(data) => ProposeResponse::BlobData { data },
                Err(err) => ProposeResponse::Rejected {
                    reason: format!("blob store read error: {err}"),
                },
            },
            ProposeRequest::ProposeBlock {
                expected_prev_hash,
                block,
            } => self.handle_propose_block(expected_prev_hash, block),
        }
    }

    fn handle_propose_block(
        &mut self,
        expected_prev_hash: [u8; 32],
        block: Block,
    ) -> ProposeResponse {
        if let Some(max_skew) = self.max_clock_skew_ns {
            let now_ns = current_unix_time_ns();
            let skew_ns = now_ns.abs_diff(block.header.timestamp_ns);
            if max_skew < 0 || skew_ns > max_skew as u64 {
                return ProposeResponse::Rejected {
                    reason: format!(
                        "block timestamp skew {skew_ns}ns exceeds max_clock_skew_ns {max_skew}ns"
                    ),
                };
            }
        }

        if expected_prev_hash != self.state.tip_hash {
            return ProposeResponse::Rejected {
                reason: format!(
                    "CAS prev_hash mismatch: current tip does not match expected_prev_hash (height {})",
                    self.state.height
                ),
            };
        }

        let mut candidate_state = self.state.clone();
        if let Err(reason) = apply_block(&mut candidate_state, &block) {
            return ProposeResponse::Rejected {
                reason: reason.to_string(),
            };
        }

        if let Err(err) = self.writer.append_block(&block) {
            tracing::error!(error = %err, "failed to persist block frame");
            return ProposeResponse::Rejected {
                reason: format!("persistence error: {err}"),
            };
        }

        let committed_height = block.header.height;
        let committed_hash = candidate_state.tip_hash;
        self.state = candidate_state;
        self.blocks.push(block.clone());

        if let Some(socket) = self.pub_socket.as_ref() {
            if let Err(err) = broadcast_block(socket, &block) {
                tracing::warn!(height = committed_height, error = %err, "Pub0 broadcast failed");
            }
        }
        self.events.broadcast(&block_to_json(&block).to_string());

        if matches!(block.tx, Tx::BlueprintSealed { .. }) {
            let anchor = MetaAnchor {
                genesis_hash: self.state.genesis_block_hash.unwrap_or(GENESIS_PREV_HASH),
                blueprint_manifest_hash: self
                    .state
                    .blueprint_manifest_hash
                    .unwrap_or(GENESIS_PREV_HASH),
                final_tip_hash: committed_hash,
                sealed_at_ns: block.header.timestamp_ns,
            };
            if let Err(err) = append_meta_anchor(&self.meta_ledger_path, &anchor) {
                tracing::error!(path = %self.meta_ledger_path.display(), error = %err, "meta.ledger append failed");
            }
            apply_immutable(&self.ledger_path);
        }

        ProposeResponse::Ack {
            height: committed_height,
            block_hash: committed_hash,
        }
    }
}

pub(crate) fn resolve_blobs_dir(ledger_path: &Path, blobs_dir: Option<PathBuf>) -> PathBuf {
    blobs_dir.unwrap_or_else(|| match ledger_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("blobs"),
        _ => PathBuf::from("blobs"),
    })
}

pub(crate) fn current_unix_time_ns() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX)
}

pub(crate) fn broadcast_block(socket: &Socket, block: &Block) -> Result<(), LedgerdError> {
    let encoded = encode_block(block)?;
    socket
        .send(Message::from(encoded.as_slice()))
        .map_err(|(_, err)| LedgerdError::from(err))?;
    Ok(())
}

pub(crate) fn send_reply(
    rep_socket: &Socket,
    response: &ProposeResponse,
) -> Result<(), LedgerdError> {
    let bytes = encode_response(response)?;
    rep_socket
        .send(Message::from(bytes.as_slice()))
        .map_err(|(_, err)| LedgerdError::from(err))?;
    Ok(())
}

pub(crate) fn run_sequencer_loop(
    engine: &Arc<Mutex<SequencerEngine>>,
    rep_socket: &Socket,
    shutdown: &AtomicBool,
) {
    while !shutdown.load(Ordering::Acquire) {
        match rep_socket.recv() {
            Ok(msg) => {
                let response = match decode_request(msg.as_slice()) {
                    Ok(request) => match engine.lock() {
                        Ok(mut guard) => guard.handle_request(request),
                        Err(_) => ProposeResponse::Rejected {
                            reason: "sequencer lock poisoned".to_string(),
                        },
                    },
                    Err(err) => ProposeResponse::Rejected {
                        reason: format!("invalid request: {err}"),
                    },
                };
                if let Err(err) = send_reply(rep_socket, &response) {
                    tracing::warn!(error = %err, "Rep0 reply failed");
                }
            }
            Err(nng::Error::TimedOut) => {}
            Err(nng::Error::Closed) => break,
            Err(err) => tracing::warn!(error = %err, "Rep0 receive error"),
        }
    }
}
