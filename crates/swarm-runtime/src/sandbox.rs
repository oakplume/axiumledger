//! Zero-dependency OS sandbox policy compiler and wrapper (`none`, `srt`, `bwrap`).
//!
//! Enforces path-confinement and key-denial invariants before delegating kernel isolation
//! to battle-tested OS primitives (`bubblewrap` on Linux, Anthropic's `srt` CLI where installed).

use std::fs;
use std::path::{Component, Path, PathBuf};

use clap::ValueEnum;
use ledger_proto::SpawnPolicyManifest;

use crate::error::SwarmError;
use crate::executor::resolve_program_in_path;

/// Enforces Gate 0 / PAA spawn-time tool policy before any tool or MCP call executes (ADR-0001).
pub fn enforce_paa_tool_policy(
    manifest: &SpawnPolicyManifest,
    tool_name: &str,
    is_write_or_exec: bool,
) -> Result<(), SwarmError> {
    if is_write_or_exec && manifest.read_only {
        return Err(SwarmError::CliArgs(format!(
            "policy denied: read-only {:?} agent cannot invoke mutating tool '{tool_name}'",
            manifest.profile
        )));
    }
    if !manifest.allowed_tools.is_empty() && !manifest.allowed_tools.iter().any(|t| t == tool_name)
    {
        return Err(SwarmError::CliArgs(format!(
            "policy denied: tool '{tool_name}' is not in {:?} allowlist",
            manifest.profile
        )));
    }
    Ok(())
}

/// Pluggable process sandboxing mode for worker execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum SandboxMode {
    /// Execute worker commands directly without an OS sandbox wrapper.
    #[default]
    None,
    /// Wrap worker commands with Anthropic's `srt` (`@anthropic-ai/sandbox-runtime`) CLI.
    Srt,
    /// Wrap worker commands with Linux `bubblewrap` (`bwrap`) directly (no Node.js required).
    Bwrap,
}

impl SandboxMode {
    /// Canonical lowercase CLI label for this sandbox mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Srt => "srt",
            Self::Bwrap => "bwrap",
        }
    }
}

/// Verified filesystem and network confinement policy for a single task execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub worktree_path: PathBuf,
    pub deny_read_paths: Vec<PathBuf>,
    pub allow_network: bool,
}

/// Validates hard path-confinement invariants on `policy`.
///
/// Rejects parent-directory traversal (`..`) and any overlap between `worktree_path`
/// and `deny_read_paths` using component-level path comparison (preventing prefix collisions).
pub fn validate_policy(policy: &SandboxPolicy) -> Result<(), SwarmError> {
    if policy.worktree_path.as_os_str().is_empty() {
        return Err(SwarmError::CliArgs(
            "sandbox worktree_path must not be empty".to_string(),
        ));
    }
    if has_parent_dir(&policy.worktree_path) {
        return Err(SwarmError::CliArgs(format!(
            "sandbox worktree_path must not contain '..': {}",
            policy.worktree_path.display()
        )));
    }
    for denied in &policy.deny_read_paths {
        if has_parent_dir(denied) {
            return Err(SwarmError::CliArgs(format!(
                "sandbox deny_read path must not contain '..': {}",
                denied.display()
            )));
        }
        if policy.worktree_path.starts_with(denied) || denied.starts_with(&policy.worktree_path) {
            return Err(SwarmError::CliArgs(format!(
                "sandbox worktree_path {} overlaps denied path {}",
                policy.worktree_path.display(),
                denied.display()
            )));
        }
    }
    Ok(())
}

fn has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

/// Renders a minimal, strict JSON settings file for Anthropic's `srt --settings <file>`.
pub fn build_srt_settings_json(policy: &SandboxPolicy) -> String {
    let allow_write = escape_json_str(&policy.worktree_path.to_string_lossy());
    let deny_read: Vec<String> = policy
        .deny_read_paths
        .iter()
        .map(|p| format!("\"{}\"", escape_json_str(&p.to_string_lossy())))
        .collect();
    let network_block = if policy.allow_network {
        r#""allowedDomains": ["*"]"#
    } else {
        r#""allowedDomains": []"#
    };
    format!(
        "{{\n  \"filesystem\": {{\n    \"denyRead\": [{}],\n    \"allowWrite\": [\"{}\"],\n    \"denyWrite\": []\n  }},\n  \"network\": {{\n    {}\n  }}\n}}\n",
        deny_read.join(", "),
        allow_write,
        network_block
    )
}

/// Builds `bubblewrap` (`bwrap`) command-line arguments confining writes to `worktree_path`,
/// masking denied directories with empty tmpfs mounts, and optionally unsharing the network.
pub fn build_bwrap_args(
    policy: &SandboxPolicy,
    inner_program: &Path,
    inner_args: &[String],
) -> Vec<String> {
    let wt = policy.worktree_path.to_string_lossy().into_owned();
    let mut args = vec![
        "--ro-bind".to_string(),
        "/".to_string(),
        "/".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--proc".to_string(),
        "/proc".to_string(),
        "--tmpfs".to_string(),
        "/tmp".to_string(),
        "--bind".to_string(),
        wt.clone(),
        wt.clone(),
        "--chdir".to_string(),
        wt,
    ];
    for denied in &policy.deny_read_paths {
        let denied_str = denied.to_string_lossy().into_owned();
        args.push("--tmpfs".to_string());
        args.push(denied_str);
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        for sensitive in [".ssh", ".aws", ".gnupg", ".config/gcloud"] {
            let candidate = home_path.join(sensitive);
            if candidate.is_dir() && !policy.worktree_path.starts_with(&candidate) {
                args.push("--tmpfs".to_string());
                args.push(candidate.to_string_lossy().into_owned());
            }
        }
    }
    if !policy.allow_network {
        args.push("--unshare-net".to_string());
    }
    args.push("--".to_string());
    args.push(inner_program.to_string_lossy().into_owned());
    args.extend(inner_args.iter().cloned());
    args
}

/// Wraps `(program, args)` according to `mode` and `policy`.
///
/// Returns `(effective_program, effective_args, optional_temp_settings_file_to_cleanup)`.
pub fn wrap_command(
    mode: SandboxMode,
    policy: &SandboxPolicy,
    program: &Path,
    args: &[String],
    settings_dir: &Path,
) -> Result<(PathBuf, Vec<String>, Option<PathBuf>), SwarmError> {
    if mode == SandboxMode::None {
        return Ok((program.to_path_buf(), args.to_vec(), None));
    }

    validate_policy(policy)?;

    match mode {
        SandboxMode::None => Ok((program.to_path_buf(), args.to_vec(), None)),
        SandboxMode::Srt => {
            fs::create_dir_all(settings_dir)?;
            let settings_path =
                settings_dir.join(format!("srt-policy-{}.json", std::process::id()));
            fs::write(&settings_path, build_srt_settings_json(policy))?;
            let srt_bin = resolve_program_in_path("srt", std::env::var_os("PATH").as_deref());
            let mut wrapped_args = Vec::with_capacity(args.len() + 3);
            wrapped_args.push("--settings".to_string());
            wrapped_args.push(settings_path.to_string_lossy().into_owned());
            wrapped_args.push(program.to_string_lossy().into_owned());
            wrapped_args.extend(args.iter().cloned());
            Ok((srt_bin, wrapped_args, Some(settings_path)))
        }
        SandboxMode::Bwrap => {
            let bwrap_bin = resolve_program_in_path("bwrap", std::env::var_os("PATH").as_deref());
            let wrapped_args = build_bwrap_args(policy, program, args);
            Ok((bwrap_bin, wrapped_args, None))
        }
    }
}

fn escape_json_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod paa_policy_tests {
    use super::*;
    use ledger_proto::{AgentProfile, ApprovalPolicy};

    #[test]
    fn enforce_paa_tool_policy_blocks_read_only_writes_and_unlisted_tools() {
        let manifest = SpawnPolicyManifest {
            agent_pubkey: [0x11; 32],
            profile: AgentProfile::EnterpriseAutomation,
            approval_policy: ApprovalPolicy::HitlStep,
            allowed_tools: vec!["query_ledger".to_string(), "propose_intent".to_string()],
            read_only: true,
            max_steps: 10,
        };
        assert!(enforce_paa_tool_policy(&manifest, "query_ledger", false).is_ok());
        assert!(enforce_paa_tool_policy(&manifest, "query_ledger", true).is_err());
        assert!(enforce_paa_tool_policy(&manifest, "run_shell", false).is_err());
    }
}
