//! Core ledger block and transaction wire types.

use serde::{Deserialize, Serialize};

/// 32-byte BLAKE3 digest.
pub type Hash32 = [u8; 32];

/// 16-byte agent identifier derived from `BLAKE3(pubkey)[0..16]`.
pub type AgentUuid = [u8; 16];

/// 32-byte Ed25519 public key.
pub type PubKey32 = [u8; 32];

/// 64-byte Ed25519 signature.
pub type Signature64 = [u8; 64];

/// Unique identifier for a task node in the workflow DAG.
pub type TaskId = String;

/// Previous-hash sentinel used by Genesis (height 0) blocks.
pub const GENESIS_PREV_HASH: Hash32 = [0u8; 32];

/// Frozen specification file entry pairing a repository-relative path with its BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHash {
    pub path: String,
    pub blake3: Hash32,
}

/// Directed acyclic graph node describing a unit of verification work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskNode {
    pub id: TaskId,
    pub target_module: String,
    pub depends_on: Vec<TaskId>,
}

/// Cryptographic role assigned to a registered participant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRole {
    Human,
    ExternalAuditor,
    Oracle,
    Coordinator,
    Worker,
}

/// Category for messages appended to the ledger-backed swarm board.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoardPostKind {
    Progress,
    Handoff,
    Blocker,
    Escalation,
}

/// Six Google Cloud Professional Agentic Architect (PAA) production agent profiles (ADR-0001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentProfile {
    ConversationalExternal,
    EnterpriseAutomation,
    CodingEngineering,
    AutonomousReasoning,
    DeterministicOrchestrator,
    SpecialistPeer,
}

/// Human-in-the-loop approval policy bound to a spawned agent profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalPolicy {
    None,
    RiskTiered,
    HitlStep,
    FiveGateCoding,
}

/// Immutable spawn-time capability contract registered on the ledger before an agent acts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnPolicyManifest {
    pub agent_pubkey: PubKey32,
    pub profile: AgentProfile,
    pub approval_policy: ApprovalPolicy,
    pub allowed_tools: Vec<String>,
    pub read_only: bool,
    pub max_steps: u32,
}

/// Category of an out-of-band proposal submitted by a Context/Proposal agent for human decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalKind {
    IntentDraft,
    BlueprintDraft,
    DagDraft,
    AgentPolicy,
    HitlAction,
}

/// Human or auditor decision on a pending proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalDecision {
    Approved,
    Rejected,
}

/// Transaction payload carried inside a signed [`Block`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tx {
    IntentSubmitted {
        instructions_hash: Hash32,
        external_auditor_pubkey: PubKey32,
        oracle_pubkey: PubKey32,
        coordinator_pubkey: PubKey32,
    },
    BlueprintValidated {
        draft_spec_manifest_hash: Hash32,
        audit_report_hash: Hash32,
    },
    BlueprintRejected {
        audit_report_hash: Hash32,
    },
    BlueprintConfirmed {
        frozen_spec_manifest: Vec<FileHash>,
    },
    DagConfirmed {
        tasks: Vec<TaskNode>,
    },
    WorkVerified {
        final_commit_hash: String,
        test_report_hash: Hash32,
    },
    WorkRejected {
        test_report_hash: Hash32,
        reopen_tasks: Vec<TaskId>,
    },
    BlueprintSealed {
        final_tip_hash: Hash32,
    },
    AgentRegister {
        worker_pubkey: PubKey32,
        role: AgentRole,
        model_tier: String,
    },
    LockClaim {
        task_id: TaskId,
        lease_until_ns: i64,
    },
    BoardPost {
        task_id: TaskId,
        kind: BoardPostKind,
        payload_hash: Hash32,
    },
    TaskSplit {
        parent_task_id: TaskId,
        subtasks: Vec<TaskNode>,
    },
    ProofCandidate {
        task_id: TaskId,
        base_commit_hash: String,
        git_commit_hash: String,
    },
    ProofVerified {
        task_id: TaskId,
        git_commit_hash: String,
        artifact_hash: Hash32,
    },
    /// Backward-compatible extension of [`Tx::ProofVerified`] carrying deterministic benchmark metadata.
    ProofVerifiedWithMetrics {
        task_id: TaskId,
        git_commit_hash: String,
        artifact_hash: Hash32,
        metrics: crate::pregate::OracleMetrics,
    },
    ProofRejected {
        task_id: TaskId,
        git_commit_hash: String,
        error_log_hash: Hash32,
    },
    LeaseExpire {
        task_id: TaskId,
    },
    /// Human-signed mid-flight update to the project intent blob (preserving prior history).
    IntentUpdated {
        instructions_hash: Hash32,
    },
    /// Human-signed pause from `AutonomousExecution` back to `AwaitingBlueprintAudit`
    /// while preserving already-`Completed` tasks.
    BlueprintRevisionRequested {
        reason_hash: Hash32,
    },
    /// Human/Coordinator-signed governed amendment of non-completed, non-locked DAG tasks.
    DagAmended {
        tasks: Vec<TaskNode>,
    },
    /// Human-signed organization governance policy (M-of-N auditor approvals and protected paths).
    OrgPolicySet {
        required_auditor_approvals: u8,
        additional_auditor_pubkeys: Vec<PubKey32>,
        protected_paths: Vec<String>,
    },
    /// Human/Coordinator-signed spawn-time PAA profile registration (ADR-0001 Gate 0).
    AgentProfileRegistered {
        manifest: SpawnPolicyManifest,
    },
    /// Proposal submitted by a Context/Proposal agent or human for out-of-band human sign-off.
    ProposalSubmitted {
        proposal_id: String,
        kind: ProposalKind,
        summary: String,
        payload_hash: Hash32,
    },
    /// Out-of-band Human or Auditor decision on a pending proposal (non-self-approvable by agents).
    ProposalDecided {
        proposal_id: String,
        decision: ProposalDecision,
        note_hash: Hash32,
    },
    /// Tamper-evident action telemetry recorded for any of the 6 PAA agent profiles.
    ActionAudit {
        profile: AgentProfile,
        action: String,
        context_hash: Hash32,
        input_hash: Hash32,
        output_hash: Hash32,
    },
    /// Hard-blocked policy violation (e.g., prompt injection or disallowed tool call) logged by Gateway/Oracle/Human.
    PolicyDenied {
        profile: AgentProfile,
        action: String,
        reason: String,
        input_hash: Hash32,
    },
}

/// Chain-linking metadata and signer identity for a [`Block`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: Hash32,
    pub timestamp_ns: i64,
    pub signer_uuid: AgentUuid,
    pub signer_pubkey: PubKey32,
}

/// Signed append-only ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub tx: Tx,
    #[serde(with = "serde_sig64")]
    pub signature: Signature64,
}

/// Schema-versioned wrapper for persisted [`Block`] frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VersionedBlock {
    V1(Block),
}

impl VersionedBlock {
    /// Consumes the wrapper and returns the inner [`Block`].
    pub fn into_block(self) -> Block {
        match self {
            Self::V1(block) => block,
        }
    }

    /// Returns a shared reference to the inner [`Block`].
    pub fn as_block(&self) -> &Block {
        match self {
            Self::V1(block) => block,
        }
    }
}

/// Fixed-size 64-byte tuple serialization matching serde's native fixed-array encoding.
mod serde_sig64 {
    use std::fmt;

    use serde::de::{Error, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};

    use super::Signature64;

    pub fn serialize<S>(sig: &Signature64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut tuple = serializer.serialize_tuple(64)?;
        for byte in sig {
            tuple.serialize_element(byte)?;
        }
        tuple.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Signature64, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Sig64Visitor;

        impl<'de> Visitor<'de> for Sig64Visitor {
            type Value = Signature64;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| Error::invalid_length(idx, &self))?;
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(64, Sig64Visitor)
    }
}
