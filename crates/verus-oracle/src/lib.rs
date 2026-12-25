//! Fresh-context verification oracle daemon (`@verifier`) for `verus-harness`.

mod audit;
mod cli;
mod daemon;
mod error;
mod git;
mod pipeline;
#[cfg(test)]
mod tests;

pub use audit::{audit_diff_added_lines, check_frozen_spec_manifest, run_mock_verus_scan};
pub use cli::{load_signing_key, parse_config_from, run_from_args, run_with_args, CliArgs};
pub use daemon::{OracleDaemon, OracleHandle};
pub use error::OracleError;
pub use pipeline::{
    verify_and_submit, verify_commit, verify_commit_with_cmd, OracleConfig, VerificationOutcome,
};
