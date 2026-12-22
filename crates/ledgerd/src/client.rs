//! `nng` client wrappers for proposing blocks, querying state, and subscribing to tips.

use std::time::Duration;

use ledger_proto::{decode_block, Block, Hash32};
use nng::options::protocol::pubsub::Subscribe;
use nng::options::{Options, RecvTimeout, SendTimeout};
use nng::{Message, Protocol, Socket};

use crate::error::LedgerdError;
use crate::rpc::{decode_response, encode_request, ProposeRequest, ProposeResponse};

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Synchronous `Req0` client for interacting with [`crate::SequencerServer`].
pub struct LedgerClient {
    pub(crate) socket: Socket,
}

impl LedgerClient {
    /// Connects a `Req0` socket to `propose_addr`.
    pub fn connect(propose_addr: &str) -> Result<Self, LedgerdError> {
        let socket = Socket::new(Protocol::Req0)?;
        socket.set_opt::<RecvTimeout>(Some(DEFAULT_RPC_TIMEOUT))?;
        socket.set_opt::<SendTimeout>(Some(DEFAULT_RPC_TIMEOUT))?;
        socket.dial(propose_addr)?;
        Ok(Self { socket })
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
        self.socket
            .send(Message::from(bytes.as_slice()))
            .map_err(|(_, err)| LedgerdError::from(err))?;
        let reply = self.socket.recv()?;
        decode_response(reply.as_slice())
    }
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
