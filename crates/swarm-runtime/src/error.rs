//! Structured error types for `swarm-runtime`.

use thiserror::Error;

/// Errors produced by `swarm-runtime` worktree management, coordination, execution, or RPC.
#[derive(Debug, Error)]
pub enum SwarmError {
    #[error("ledger protocol error: {0}")]
    Proto(#[from] ledger_proto::ProtoError),

    #[error("ledgerd RPC error: {0}")]
    Ledgerd(#[from] ledgerd::LedgerdError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("git worktree error: {0}")]
    Git(String),

    #[error("git merge conflict merging {commit} into '{branch}': {details}")]
    MergeConflict {
        branch: String,
        commit: String,
        details: String,
    },

    #[error("worker execution failed for task '{task_id}': {message}")]
    Execution { task_id: String, message: String },

    #[error("proposal rejected by ledgerd: {0}")]
    ProposalRejected(String),

    #[error("CAS retries exhausted after {attempts} attempts")]
    CasRetriesExhausted { attempts: usize },

    #[error("unexpected ledgerd response: {0}")]
    UnexpectedResponse(String),

    #[error("system clock error: {0}")]
    Clock(String),

    #[error("entropy generation failed: {0}")]
    Entropy(String),

    #[error("invalid signing key: {0}")]
    InvalidHexKey(String),

    #[error("CLI argument error: {0}")]
    CliArgs(String),

    #[error("background task join failed: {0}")]
    TaskJoin(String),
}
