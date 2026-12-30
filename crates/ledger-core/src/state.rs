//! State types and rejection errors for the deterministic `ledger-core` state machine.

use std::collections::BTreeMap;

use ledger_proto::{
    AgentProfile, AgentRole, AgentUuid, BoardPostKind, FileHash, Hash32, OracleMetrics,
    ProposalDecision, ProposalKind, PubKey32, SpawnPolicyManifest, TaskId, GENESIS_PREV_HASH,
};

/// Maximum permitted duration for a single task lock lease (1 hour in nanoseconds).
pub const MAX_LEASE_DURATION_NS: i64 = 3_600_000_000_000;

/// Enforced 5-gate workflow lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowPhase {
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

/// Execution status of a single DAG task node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStatus {
    Blocked,
    Ready,
    Locked,
    PendingVerification,
    Completed,
    Split,
}

/// Deterministic state of a task node in the DAG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskState {
    pub id: TaskId,
    pub target_module: String,
    pub depends_on: Vec<TaskId>,
    pub status: TaskStatus,
    pub locked_by: Option<AgentUuid>,
    pub lease_until_ns: Option<i64>,
    pub pending_base_commit: Option<String>,
    pub pending_commit: Option<String>,
    pub retry_count: u32,
}

/// Append-only entry on the ledger-backed swarm message board.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardEntry {
    pub height: u64,
    pub timestamp_ns: i64,
    pub signer_uuid: AgentUuid,
    pub task_id: TaskId,
    pub kind: BoardPostKind,
    pub payload_hash: Hash32,
}

/// Registered swarm participant identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredAgent {
    pub pubkey: PubKey32,
    pub uuid: AgentUuid,
    pub role: AgentRole,
    pub model_tier: String,
}

/// Lifecycle status of an out-of-band human approval proposal (ADR-0001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
}

/// Proposal record tracked deterministically on [`LedgerState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRecord {
    pub proposal_id: String,
    pub kind: ProposalKind,
    pub summary: String,
    pub payload_hash: Hash32,
    pub proposer_pubkey: PubKey32,
    pub proposer_uuid: AgentUuid,
    pub submitted_height: u64,
    pub status: ProposalStatus,
    pub decided_by: Option<PubKey32>,
    pub decision_note_hash: Option<Hash32>,
}

/// Append-only action telemetry entry for any of the 6 PAA agent profiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionAuditEntry {
    pub height: u64,
    pub timestamp_ns: i64,
    pub signer_uuid: AgentUuid,
    pub profile: AgentProfile,
    pub action: String,
    pub context_hash: Hash32,
    pub input_hash: Hash32,
    pub output_hash: Hash32,
}

/// Append-only security alert entry recording a blocked policy violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDenialEntry {
    pub height: u64,
    pub timestamp_ns: i64,
    pub signer_uuid: AgentUuid,
    pub profile: AgentProfile,
    pub action: String,
    pub reason: String,
    pub input_hash: Hash32,
}

/// Complete deterministic state derived by replaying blocks from height 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerState {
    pub phase: WorkflowPhase,
    pub height: u64,
    pub tip_hash: Hash32,
    pub genesis_block_hash: Option<Hash32>,
    pub audited_spec_manifest_hash: Option<Hash32>,
    pub blueprint_manifest_hash: Option<Hash32>,
    pub last_audit_report_hash: Option<Hash32>,
    pub last_test_report_hash: Option<Hash32>,
    pub human_root_pubkey: PubKey32,
    pub external_auditor_pubkey: Option<PubKey32>,
    pub oracle_pubkey: Option<PubKey32>,
    pub coordinator_pubkey: Option<PubKey32>,
    pub instructions_hash: Option<Hash32>,
    pub frozen_spec_manifest: Vec<FileHash>,
    pub tasks: BTreeMap<TaskId, TaskState>,
    pub registered_agents: BTreeMap<AgentUuid, RegisteredAgent>,
    pub swarm_board: Vec<BoardEntry>,
    pub required_auditor_approvals: u8,
    pub additional_auditor_pubkeys: Vec<PubKey32>,
    pub protected_paths: Vec<String>,
    pub work_verified_signers: Vec<PubKey32>,
    pub candidate_submitter_pubkeys: Vec<PubKey32>,
    pub agent_profiles: BTreeMap<AgentUuid, SpawnPolicyManifest>,
    pub proposals: BTreeMap<String, ProposalRecord>,
    pub action_audits: Vec<ActionAuditEntry>,
    pub policy_denials: Vec<PolicyDenialEntry>,
    /// Optional deterministic oracle benchmark metrics recorded per `(task_id, git_commit_hash)`.
    pub proof_metrics: BTreeMap<(TaskId, String), OracleMetrics>,
}

impl LedgerState {
    /// Creates an uninitialized ledger anchored to `human_root_pubkey`.
    pub fn new(human_root_pubkey: PubKey32) -> Self {
        Self {
            phase: WorkflowPhase::Uninitialized,
            height: 0,
            tip_hash: GENESIS_PREV_HASH,
            genesis_block_hash: None,
            audited_spec_manifest_hash: None,
            blueprint_manifest_hash: None,
            last_audit_report_hash: None,
            last_test_report_hash: None,
            human_root_pubkey,
            external_auditor_pubkey: None,
            oracle_pubkey: None,
            coordinator_pubkey: None,
            instructions_hash: None,
            frozen_spec_manifest: Vec::new(),
            tasks: BTreeMap::new(),
            registered_agents: BTreeMap::new(),
            swarm_board: Vec::new(),
            required_auditor_approvals: 1,
            additional_auditor_pubkeys: Vec::new(),
            protected_paths: Vec::new(),
            work_verified_signers: Vec::new(),
            candidate_submitter_pubkeys: Vec::new(),
            agent_profiles: BTreeMap::new(),
            proposals: BTreeMap::new(),
            action_audits: Vec::new(),
            policy_denials: Vec::new(),
            proof_metrics: BTreeMap::new(),
        }
    }

    /// Returns all pending proposals awaiting out-of-band human or auditor sign-off.
    pub fn pending_proposals(&self) -> Vec<&ProposalRecord> {
        self.proposals
            .values()
            .filter(|proposal| proposal.status == ProposalStatus::Pending)
            .collect()
    }

    /// Returns all tasks currently eligible to be claimed via `LockClaim`.
    pub fn ready_tasks(&self) -> Vec<&TaskState> {
        self.tasks
            .values()
            .filter(|task| task.status == TaskStatus::Ready)
            .collect()
    }
}

/// Structured rejection reason returned when `apply_block` rejects a block.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RejectReason {
    #[error("ledger is sealed and accepts no further blocks")]
    LedgerSealed,
    #[error("invalid block signature or encoding: {0}")]
    InvalidSignature(String),
    #[error("height mismatch: expected {expected}, got {actual}")]
    HeightMismatch { expected: u64, actual: u64 },
    #[error("prev_hash mismatch")]
    PrevHashMismatch,
    #[error("unauthorized signer for transaction")]
    UnauthorizedSigner,
    #[error("invalid workflow phase: expected {expected:?}, got {actual:?}")]
    InvalidPhase {
        expected: WorkflowPhase,
        actual: WorkflowPhase,
    },
    #[error("unknown task: {0}")]
    UnknownTask(TaskId),
    #[error("task {0} has incomplete dependencies")]
    DependenciesIncomplete(TaskId),
    #[error("task {task_id} is not in expected status {expected:?} (actual: {actual:?})")]
    InvalidTaskStatus {
        task_id: TaskId,
        expected: TaskStatus,
        actual: TaskStatus,
    },
    #[error("task {task_id} is not locked or pending verification (actual: {actual:?})")]
    TaskNotLocked { task_id: TaskId, actual: TaskStatus },
    #[error(
        "invalid lease: lease_until_ns {lease_until_ns} <= block timestamp {block_timestamp_ns}"
    )]
    InvalidLease {
        lease_until_ns: i64,
        block_timestamp_ns: i64,
    },
    #[error("lease duration {duration_ns}ns exceeds maximum {max_duration_ns}ns")]
    LeaseDurationExceedsMax {
        duration_ns: i64,
        max_duration_ns: i64,
    },
    #[error("lock owner mismatch for task {0}")]
    LockOwnerMismatch(TaskId),
    #[error("commit hash mismatch for task {task_id}: expected {expected}, got {actual}")]
    CommitHashMismatch {
        task_id: TaskId,
        expected: String,
        actual: String,
    },
    #[error("lease for task {task_id} has not expired yet")]
    LeaseNotExpired { task_id: TaskId },
    #[error("invalid DAG: {0}")]
    InvalidDag(String),
    #[error("blueprint manifest hash does not match the auditor-approved Gate 2 draft manifest")]
    BlueprintManifestMismatch,
    #[error("final tip hash does not match current ledger tip")]
    FinalTipHashMismatch,
    #[error("task {task_id} cannot be split in status {status:?}")]
    CannotSplitTask { task_id: TaskId, status: TaskStatus },
    #[error("work rejection must specify at least one task to reopen")]
    EmptyReopenTasks,
    #[error("cannot reopen split task: {0}")]
    CannotReopenSplitTask(TaskId),
    #[error("separation of duties violation: commit author cannot audit their own work")]
    SeparationOfDutiesViolation,
    #[error("auditor already signed Gate 5a approval for this verification cycle")]
    DuplicateAuditorApproval,
    #[error("invalid organization policy: {0}")]
    InvalidOrgPolicy(String),
    #[error("cannot amend task while locked or pending verification: {0}")]
    CannotAmendLockedTask(TaskId),
    #[error("invalid spawn policy manifest: {0}")]
    InvalidPolicyManifest(String),
    #[error("duplicate proposal id: {0}")]
    DuplicateProposal(String),
    #[error("unknown proposal id: {0}")]
    UnknownProposal(String),
    #[error("proposal {0} has already been decided")]
    ProposalAlreadyDecided(String),
    #[error("agent profile mismatch: registered {expected:?}, claimed {actual:?}")]
    ProfileMismatch {
        expected: AgentProfile,
        actual: AgentProfile,
    },
    #[error("signer has no registered spawn policy profile")]
    UnregisteredAgentProfile,
}

impl From<ProposalDecision> for ProposalStatus {
    fn from(decision: ProposalDecision) -> Self {
        match decision {
            ProposalDecision::Approved => Self::Approved,
            ProposalDecision::Rejected => Self::Rejected,
        }
    }
}
