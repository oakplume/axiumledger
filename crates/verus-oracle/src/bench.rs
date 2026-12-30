//! Optional deterministic micro-benchmark hook (`--bench-cmd`) producing [`OracleMetrics`].

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use ledger_proto::OracleMetrics;

use crate::audit::{run_cmd_with_timeout, scrub_sensitive_env};
use crate::error::OracleError;

/// Runs `--bench-cmd` inside `checkout_dir` and parses structured [`OracleMetrics`] JSON from stdout.
///
/// Expected stdout JSON fields: `{"cycles": <u64>, "allocations": <u64>, "wall_ms": <u64>}`
/// with optional `"rlimit": <u64>` and `"solver_version": "<str>"`.
pub fn run_benchmark_cmd(
    checkout_dir: &Path,
    program: &str,
    args: &[String],
    timeout: Duration,
    rlimit: Option<u64>,
) -> Result<OracleMetrics, OracleError> {
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(checkout_dir);
    scrub_sensitive_env(&mut cmd);
    cmd.env("AXIOM_VERIFY_TIMEOUT_SECS", timeout.as_secs().to_string());
    if let Some(limit) = rlimit {
        cmd.env("AXIOM_SOLVER_RLIMIT", limit.to_string());
    }

    let output = run_cmd_with_timeout(&mut cmd, timeout, "bench")?;
    if !output.status.success() {
        let stderr_preview = String::from_utf8_lossy(&output.stderr);
        let detail = stderr_preview.trim();
        return Err(OracleError::VerusExec(if detail.is_empty() {
            format!("bench-cmd '{program}' exited with status {}", output.status)
        } else {
            format!(
                "bench-cmd '{program}' exited with status {}: {detail}",
                output.status
            )
        }));
    }

    let stdout_str = std::str::from_utf8(&output.stdout).map_err(|err| {
        OracleError::VerusExec(format!("bench-cmd stdout is not valid UTF-8: {err}"))
    })?;
    parse_oracle_metrics_json(stdout_str.trim(), rlimit)
}

/// Parses and validates deterministic [`OracleMetrics`] from JSON without adding a `serde_json`
/// dependency to `verus-oracle`.
pub fn parse_oracle_metrics_json(
    raw: &str,
    default_rlimit: Option<u64>,
) -> Result<OracleMetrics, OracleError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(OracleError::VerusExec(
            "bench-cmd stdout must be a single JSON object".to_string(),
        ));
    }

    let inner = &trimmed[1..trimmed.len() - 1];
    let mut cycles = None;
    let mut allocations = None;
    let mut wall_ms = None;
    let mut rlimit = default_rlimit;
    let mut solver_version = None;

    for pair in split_json_fields(inner)? {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = pair.split_once(':').ok_or_else(|| {
            OracleError::VerusExec(format!("invalid bench metrics field: '{pair}'"))
        })?;
        let key = parse_json_string(raw_key.trim())?;
        let val = raw_val.trim();

        match key.as_str() {
            "cycles" => cycles = Some(parse_u64_field("cycles", val)?),
            "allocations" => allocations = Some(parse_u64_field("allocations", val)?),
            "wall_ms" => wall_ms = Some(parse_u64_field("wall_ms", val)?),
            "rlimit" => {
                rlimit = if val == "null" {
                    None
                } else {
                    Some(parse_u64_field("rlimit", val)?)
                };
            }
            "solver_version" => {
                solver_version = if val == "null" {
                    None
                } else {
                    Some(parse_json_string(val)?)
                };
            }
            other => {
                return Err(OracleError::VerusExec(format!(
                    "unexpected bench metrics field: '{other}'"
                )));
            }
        }
    }

    Ok(OracleMetrics {
        cycles: cycles.ok_or_else(|| {
            OracleError::VerusExec("bench metrics missing required field 'cycles'".to_string())
        })?,
        allocations: allocations.ok_or_else(|| {
            OracleError::VerusExec("bench metrics missing required field 'allocations'".to_string())
        })?,
        wall_ms: wall_ms.ok_or_else(|| {
            OracleError::VerusExec("bench metrics missing required field 'wall_ms'".to_string())
        })?,
        rlimit,
        solver_version,
    })
}

fn split_json_fields(inner: &str) -> Result<Vec<&str>, OracleError> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for (idx, ch) in inner.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
        } else if ch == ',' {
            parts.push(&inner[start..idx]);
            start = idx + 1;
        }
    }

    if in_string {
        return Err(OracleError::VerusExec(
            "unterminated string in bench metrics JSON".to_string(),
        ));
    }
    parts.push(&inner[start..]);
    Ok(parts)
}

fn parse_json_string(raw: &str) -> Result<String, OracleError> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(OracleError::VerusExec(format!(
            "expected JSON string in bench metrics, got '{raw}'"
        )));
    }
    Ok(raw[1..raw.len() - 1].to_string())
}

fn parse_u64_field(name: &str, raw: &str) -> Result<u64, OracleError> {
    raw.parse::<u64>().map_err(|err| {
        OracleError::VerusExec(format!(
            "invalid unsigned integer for bench field '{name}': '{raw}' ({err})"
        ))
    })
}
