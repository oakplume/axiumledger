//! Optional fresh-checkout verification hooks (`--holdout-cmd`, `--vacuity-cmd`, `--mutation-cmd`).

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::audit::{combine_output, run_cmd_with_timeout, scrub_sensitive_env};
use crate::error::OracleError;

/// Specification for one optional fresh-checkout verification hook command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookSpec {
    pub label: &'static str,
    pub program: String,
    pub args: Vec<String>,
}

/// Collection of optional anti-reward-hacking hooks run after primary verification succeeds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationHooks {
    pub holdout: Option<(String, Vec<String>)>,
    pub vacuity: Option<(String, Vec<String>)>,
    pub mutation: Option<(String, Vec<String>)>,
}

impl VerificationHooks {
    /// Returns the ordered list of configured hooks (`holdout`, `vacuity`, `mutation`).
    pub fn configured_hooks(&self) -> Vec<HookSpec> {
        let mut out = Vec::new();
        if let Some((program, args)) = &self.holdout {
            out.push(HookSpec {
                label: "holdout",
                program: program.clone(),
                args: args.clone(),
            });
        }
        if let Some((program, args)) = &self.vacuity {
            out.push(HookSpec {
                label: "vacuity",
                program: program.clone(),
                args: args.clone(),
            });
        }
        if let Some((program, args)) = &self.mutation {
            out.push(HookSpec {
                label: "mutation",
                program: program.clone(),
                args: args.clone(),
            });
        }
        out
    }
}

/// Outcome of running all configured optional hooks inside the temporary checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HooksOutcome {
    Passed(Vec<u8>),
    Failed { reason: String, log_bytes: Vec<u8> },
}

/// Runs each configured hook sequentially inside `checkout_dir`, scrubbing sensitive environment
/// variables and enforcing `timeout` and optional solver `rlimit`.
pub fn run_verification_hooks(
    checkout_dir: &Path,
    hooks: &VerificationHooks,
    timeout: Duration,
    rlimit: Option<u64>,
) -> Result<HooksOutcome, OracleError> {
    let mut combined_logs = Vec::new();

    for hook in hooks.configured_hooks() {
        let mut cmd = Command::new(&hook.program);
        cmd.args(&hook.args).current_dir(checkout_dir);
        scrub_sensitive_env(&mut cmd);
        cmd.env("AXIOM_VERIFY_TIMEOUT_SECS", timeout.as_secs().to_string());
        if let Some(limit) = rlimit {
            cmd.env("AXIOM_SOLVER_RLIMIT", limit.to_string());
        }

        let output = run_cmd_with_timeout(&mut cmd, timeout, hook.label)?;
        let hook_output = combine_output(&output.stdout, &output.stderr);

        if !combined_logs.is_empty() {
            combined_logs.push(b'\n');
        }
        combined_logs.extend_from_slice(format!("--- hook:{} ---\n", hook.label).as_bytes());
        combined_logs.extend_from_slice(&hook_output);

        if !output.status.success() {
            let stderr_preview = String::from_utf8_lossy(&output.stderr);
            let detail = stderr_preview.trim();
            let reason = if detail.is_empty() {
                format!(
                    "{} hook '{}' exited with status {}",
                    hook.label, hook.program, output.status
                )
            } else {
                format!(
                    "{} hook '{}' exited with status {}: {detail}",
                    hook.label, hook.program, output.status
                )
            };
            return Ok(HooksOutcome::Failed {
                reason,
                log_bytes: combined_logs,
            });
        }
    }

    Ok(HooksOutcome::Passed(combined_logs))
}
