//! RPC message types and canonical `postcard` wire encoding for `ledgerd`.

use ledger_core::{BoardEntry, TaskState, TaskStatus, WorkflowPhase};
use ledger_proto::{AgentUuid, Block, BoardPostKind, FileHash, Hash32, TaskId};
use serde::{Deserialize, Serialize};

use crate::error::LedgerdError;

/// Request sent from a client (`harness-cli`, `verus-oracle`, `swarm-runtime`) over `nng` `Req0`.
// ProposeRequest is short-lived at the RPC boundary; keeping `Block` unboxed matches the shared API contract.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposeRequest {
    ProposeBlock {
        expected_prev_hash: Hash32,
        block: Block,
    },
    GetState,
    GetBlocks {
        from_height: u64,
    },
    PutBlob {
        data: Vec<u8>,
    },
    GetBlob {
        hash: Hash32,
    },
}

/// Response returned by `ledgerd` over `nng` `Rep0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposeResponse {
    Ack {
        height: u64,
        block_hash: Hash32,
    },
    Rejected {
        reason: String,
    },
    StateSnapshot {
        #[serde(with = "WorkflowPhaseDef")]
        phase: WorkflowPhase,
        height: u64,
        tip_hash: Hash32,
        genesis_block_hash: Option<Hash32>,
        blueprint_manifest_hash: Option<Hash32>,
        #[serde(with = "serde_vec_task_state")]
        tasks: Vec<TaskState>,
        #[serde(with = "serde_vec_board_entry")]
        swarm_board: Vec<BoardEntry>,
        frozen_spec_manifest: Vec<FileHash>,
    },
    Blocks {
        blocks: Vec<Block>,
    },
    BlobStored {
        hash: Hash32,
    },
    BlobData {
        data: Vec<u8>,
    },
}

/// Encodes a [`ProposeRequest`] into canonical `postcard` bytes.
pub fn encode_request(req: &ProposeRequest) -> Result<Vec<u8>, LedgerdError> {
    Ok(postcard::to_allocvec(req)?)
}

/// Decodes a [`ProposeRequest`] from `postcard` bytes, rejecting trailing bytes.
pub fn decode_request(bytes: &[u8]) -> Result<ProposeRequest, LedgerdError> {
    let (req, rest) = postcard::take_from_bytes::<ProposeRequest>(bytes)?;
    if !rest.is_empty() {
        return Err(LedgerdError::Serialization(format!(
            "trailing {} bytes in ProposeRequest",
            rest.len()
        )));
    }
    Ok(req)
}

/// Encodes a [`ProposeResponse`] into canonical `postcard` bytes.
pub fn encode_response(resp: &ProposeResponse) -> Result<Vec<u8>, LedgerdError> {
    Ok(postcard::to_allocvec(resp)?)
}

/// Decodes a [`ProposeResponse`] from `postcard` bytes, rejecting trailing bytes.
pub fn decode_response(bytes: &[u8]) -> Result<ProposeResponse, LedgerdError> {
    let (resp, rest) = postcard::take_from_bytes::<ProposeResponse>(bytes)?;
    if !rest.is_empty() {
        return Err(LedgerdError::Serialization(format!(
            "trailing {} bytes in ProposeResponse",
            rest.len()
        )));
    }
    Ok(resp)
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "WorkflowPhase")]
enum WorkflowPhaseDef {
    Uninitialized,
    AwaitingBlueprintAudit,
    AwaitingBlueprintRevision,
    AwaitingBlueprintConfirm,
    AwaitingDagConfirm,
    AutonomousExecution,
    AwaitingExternalVerification,
    AwaitingSeal,
    Sealed,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "TaskStatus")]
enum TaskStatusDef {
    Blocked,
    Ready,
    Locked,
    PendingVerification,
    Completed,
    Split,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "TaskState")]
struct TaskStateDef {
    id: TaskId,
    target_module: String,
    depends_on: Vec<TaskId>,
    #[serde(with = "TaskStatusDef")]
    status: TaskStatus,
    locked_by: Option<AgentUuid>,
    lease_until_ns: Option<i64>,
    pending_base_commit: Option<String>,
    pending_commit: Option<String>,
    retry_count: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "BoardEntry")]
struct BoardEntryDef {
    height: u64,
    timestamp_ns: i64,
    signer_uuid: AgentUuid,
    task_id: TaskId,
    kind: BoardPostKind,
    payload_hash: Hash32,
}

mod serde_vec_task_state {
    use ledger_core::TaskState;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::TaskStateDef;

    #[derive(Serialize)]
    struct TaskStateRef<'a>(#[serde(with = "TaskStateDef")] &'a TaskState);

    #[derive(Deserialize)]
    struct TaskStateOwned(#[serde(with = "TaskStateDef")] TaskState);

    pub fn serialize<S>(items: &[TaskState], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let refs: Vec<TaskStateRef<'_>> = items.iter().map(TaskStateRef).collect();
        refs.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<TaskState>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let owned = Vec::<TaskStateOwned>::deserialize(deserializer)?;
        Ok(owned.into_iter().map(|entry| entry.0).collect())
    }
}

mod serde_vec_board_entry {
    use ledger_core::BoardEntry;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::BoardEntryDef;

    #[derive(Serialize)]
    struct BoardEntryRef<'a>(#[serde(with = "BoardEntryDef")] &'a BoardEntry);

    #[derive(Deserialize)]
    struct BoardEntryOwned(#[serde(with = "BoardEntryDef")] BoardEntry);

    pub fn serialize<S>(items: &[BoardEntry], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let refs: Vec<BoardEntryRef<'_>> = items.iter().map(BoardEntryRef).collect();
        refs.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<BoardEntry>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let owned = Vec::<BoardEntryOwned>::deserialize(deserializer)?;
        Ok(owned.into_iter().map(|entry| entry.0).collect())
    }
}
