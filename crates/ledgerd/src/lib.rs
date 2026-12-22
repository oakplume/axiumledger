//! Single-writer sequencer daemon, `nng` RPC protocol, and `meta.ledger` anchoring for `verus-harness`.

mod blobs;
mod cli;
mod client;
mod error;
mod immutability;
mod meta;
mod rpc;
mod server;
#[cfg(test)]
mod tests;

pub use blobs::{BlobStore, MAX_BLOB_SIZE_BYTES};
pub use cli::{parse_config_from, parse_hex_pubkey, run_from_args, run_with_args, CliArgs};
pub use client::{LedgerClient, TipSubscriber};
pub use error::LedgerdError;
pub use meta::{genesis_ledger_filename, read_meta_anchors, MetaAnchor};
pub use rpc::{
    decode_request, decode_response, encode_request, encode_response, ProposeRequest,
    ProposeResponse,
};
pub use server::{SequencerConfig, SequencerServer, ServerHandle};
