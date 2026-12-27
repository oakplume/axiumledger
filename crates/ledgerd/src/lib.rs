//! Single-writer sequencer daemon, `nng` RPC protocol, and `meta.ledger` anchoring for `verus-harness`.

mod airgap;
mod assistant;
mod blobs;
mod cli;
mod client;
mod error;
mod http;
mod immutability;
mod meta;
mod query;
mod rpc;
mod server;
mod session;
#[cfg(test)]
mod tests;

pub use airgap::{sync_replica_from_primary, validate_airgap_endpoint};
pub use assistant::{
    redact_sensitive_text, run_assistant_query, translate_nl_to_query, AssistantConfig,
};

pub use blobs::{BlobStore, MAX_BLOB_SIZE_BYTES};
pub use cli::{parse_config_from, parse_hex_pubkey, run_from_args, run_with_args, CliArgs};
pub use client::{HttpClientConfig, LedgerClient, TipSubscriber};
pub use error::LedgerdError;
pub use http::{build_rustls_server_config, HttpServerConfig};
pub use meta::{genesis_ledger_filename, read_meta_anchors, MetaAnchor};
pub use query::{
    block_to_json, build_evidence_json, execute_query, profiles_to_json, proposals_to_json,
    render_prometheus_metrics, state_to_json, ParsedQuery,
};
pub use rpc::{
    decode_request, decode_response, encode_request, encode_response, ProposeRequest,
    ProposeResponse,
};
pub use server::{SequencerConfig, SequencerServer, ServerHandle};
pub use session::{sign_session_token, verify_session_token, SessionClaims};
