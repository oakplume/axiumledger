//! Frozen-spec integrity check, trusted-boundary diff audit, and Verus execution.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ledger_proto::{FileHash, Hash32};

use crate::error::OracleError;
use crate::pipeline::VerificationOutcome;

/// Default timeout in seconds for verification and hook subprocesses.
pub const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 300;
const VERIFY_POLL_INTERVAL: Duration = Duration::from_millis(20);

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

const ATTR_VERUS_TRUSTED: &str = concat!("#[", "verus::trusted");
const ATTR_VERIFIER_EXTERNAL: &str = concat!("#[", "verifier::external");
const ATTR_VERIFIER_EXTERNAL_BODY: &str = concat!("#[", "verifier::external_body]");
const TOKEN_ASSUME_SPEC: &str = concat!("assu", "me_specification");
const TOKEN_ASSUME_CALL: &str = concat!("assu", "me(");
const TOKEN_ADMIT_CALL: &str = concat!("adm", "it(");

const SENSITIVE_ENV_VARS: &[&str] = &[
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "PUSH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
];

pub(crate) fn scrub_sensitive_env(cmd: &mut Command) {
    for var in SENSITIVE_ENV_VARS {
        cmd.env_remove(var);
    }
}

pub(crate) fn combine_output(stdout: &[u8], stderr: &[u8]) -> Vec<u8> {
    let mut combined = Vec::with_capacity(stdout.len() + stderr.len() + 1);
    combined.extend_from_slice(stdout);
    if !stdout.is_empty() && !stderr.is_empty() {
        combined.push(b'\n');
    }
    combined.extend_from_slice(stderr);
    combined
}

pub(crate) fn run_cmd_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<Output, OracleError> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|err| OracleError::VerusExec(format!("failed to spawn '{label}': {err}")))?;

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(OracleError::VerusExec(format!(
                        "verification command '{label}' timed out after {}s",
                        timeout.as_secs()
                    )));
                }
                thread::sleep(VERIFY_POLL_INTERVAL);
            }
            Err(err) => {
                return Err(OracleError::VerusExec(format!(
                    "failed waiting for '{label}': {err}"
                )));
            }
        }
    };

    let mut stdout = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut stdout);
    }
    let mut stderr = Vec::new();
    if let Some(mut err_pipe) = child.stderr.take() {
        let _ = err_pipe.read_to_end(&mut stderr);
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Verifies every file in `manifest` exists under `checkout_dir`, is not a symlink,
/// and matches its frozen BLAKE3 hash.
pub fn check_frozen_spec_manifest(
    checkout_dir: &Path,
    manifest: &[FileHash],
) -> Result<(), String> {
    for entry in manifest {
        if !is_safe_relative_path(&entry.path) {
            return Err(format!(
                "invalid frozen spec path '{}' (must be a clean relative path)",
                entry.path
            ));
        }
        let full_path = checkout_dir.join(&entry.path);
        let meta = fs::symlink_metadata(&full_path).map_err(|err| {
            format!(
                "frozen spec file '{}' missing or unreadable: {err}",
                entry.path
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "frozen spec file '{}' must not be a symlink",
                entry.path
            ));
        }
        let bytes = fs::read(&full_path).map_err(|err| {
            format!(
                "frozen spec file '{}' missing or unreadable: {err}",
                entry.path
            )
        })?;
        let actual = *blake3::hash(&bytes).as_bytes();
        if actual != entry.blake3 {
            let lf_bytes: Vec<u8> = bytes.iter().copied().filter(|&b| b != b'\r').collect();
            let lf_note = if lf_bytes.len() != bytes.len() {
                " (line-ending difference detected; ensure git core.autocrlf=false and LF .gitattributes)"
            } else {
                ""
            };
            return Err(format!(
                "frozen spec hash mismatch for '{}': expected {}, actual {}{lf_note}",
                entry.path,
                encode_hex(&entry.blake3),
                encode_hex(&actual)
            ));
        }
    }
    Ok(())
}

/// Scans added lines (`+`) in a unified git diff for forbidden trusted-boundary or proof-escape tokens.
pub fn audit_diff_added_lines(diff_text: &str) -> Result<(), Vec<String>> {
    let mut current_file: Option<&str> = None;
    let mut violations = Vec::new();

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                current_file = None;
            } else {
                current_file = Some(trimmed.strip_prefix("b/").unwrap_or(trimmed));
            }
            continue;
        }

        if !line.starts_with('+') {
            continue;
        }

        let is_rust_file = current_file.is_none_or(|path| path.ends_with(".rs"));
        if !is_rust_file {
            continue;
        }

        let added = &line[1..];
        if let Some(matched) = find_banned_diff_pattern(added) {
            let file_label = current_file.unwrap_or("<diff>");
            violations.push(format!(
                "{file_label}: forbidden trusted-boundary pattern '{matched}' in line: {}",
                added.trim()
            ));
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Deterministic CI verification mode (`--mock-verus`): scans `.rs` files in `checkout_dir` for
/// proof-escape patterns and hashes all Rust sources to produce `artifact_hash`.
pub fn run_mock_verus_scan(checkout_dir: &Path) -> Result<VerificationOutcome, OracleError> {
    let mut rust_files = Vec::new();
    collect_rust_files(checkout_dir, checkout_dir, &mut rust_files)?;
    rust_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut transcript = String::new();
    let mut violations = Vec::new();

    for (rel_path, full_path) in &rust_files {
        let content = fs::read_to_string(full_path)?;
        let file_hash = blake3::hash(content.as_bytes());
        transcript.push_str("mock-verus verified: ");
        transcript.push_str(rel_path);
        transcript.push_str(" (");
        transcript.push_str(&encode_hex(file_hash.as_bytes()));
        transcript.push_str(")\n");

        for (line_idx, line) in content.lines().enumerate() {
            if let Some(matched) = find_mock_verus_violation(line) {
                violations.push(format!(
                    "{rel_path}:{}: forbidden proof-escape pattern '{matched}'",
                    line_idx + 1
                ));
            }
        }
    }

    if violations.is_empty() {
        if transcript.is_empty() {
            transcript.push_str("mock-verus verified (0 files)\n");
        }
        let log_bytes = transcript.into_bytes();
        let artifact_hash = *blake3::hash(&log_bytes).as_bytes();
        Ok(VerificationOutcome::Verified {
            artifact_hash,
            log_bytes,
            metrics: None,
        })
    } else {
        let log = violations.join("\n");
        let error_log_hash = hash_str(&log);
        Ok(VerificationOutcome::Rejected {
            reason: format!(
                "mock-verus rejected {} proof-escape violation(s): {}",
                violations.len(),
                violations[0]
            ),
            error_log_hash,
            log_bytes: log.into_bytes(),
        })
    }
}

/// Executes the real Verus verifier (`cargo verus verify -- --no-cheating` or custom `--verus-bin`)
/// inside `checkout_dir` with explicit timeout and optional Z3 `--rlimit`.
pub(crate) fn run_real_verus(
    checkout_dir: &Path,
    verus_bin: Option<&Path>,
    timeout: Duration,
    rlimit: Option<u64>,
) -> Result<VerificationOutcome, OracleError> {
    let mut cmd = match verus_bin {
        Some(bin) => {
            let is_cargo = bin
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|stem| stem.eq_ignore_ascii_case("cargo"));
            let mut command = Command::new(bin);
            if is_cargo {
                command.args(["verus", "verify", "--", "--no-cheating"]);
            } else {
                command.arg("--no-cheating");
            }
            command
        }
        None => {
            let mut command = Command::new("cargo");
            command.args(["verus", "verify", "--", "--no-cheating"]);
            command
        }
    };

    if let Some(limit) = rlimit {
        cmd.args(["--rlimit", &limit.to_string()]);
    }
    scrub_sensitive_env(&mut cmd);
    cmd.current_dir(checkout_dir);
    let output = run_cmd_with_timeout(&mut cmd, timeout, "verus")?;

    let combined = combine_output(&output.stdout, &output.stderr);
    let log_hash = *blake3::hash(&combined).as_bytes();

    if output.status.success() {
        Ok(VerificationOutcome::Verified {
            artifact_hash: log_hash,
            log_bytes: combined,
            metrics: None,
        })
    } else {
        let stderr_preview = String::from_utf8_lossy(&output.stderr);
        let detail = stderr_preview.trim();
        let reason = if detail.is_empty() {
            format!("verus exited with status {}", output.status)
        } else {
            format!("verus exited with status {}: {detail}", output.status)
        };
        Ok(VerificationOutcome::Rejected {
            reason,
            error_log_hash: log_hash,
            log_bytes: combined,
        })
    }
}

/// Executes a pluggable compliance/test/security command (`--verify-cmd` + `--verify-arg`)
/// inside the fresh temporary `checkout_dir` with explicit timeout and optional solver rlimit.
pub(crate) fn run_custom_verify_cmd(
    checkout_dir: &Path,
    program: &str,
    args: &[String],
    timeout: Duration,
    rlimit: Option<u64>,
) -> Result<VerificationOutcome, OracleError> {
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(checkout_dir);
    scrub_sensitive_env(&mut cmd);
    cmd.env("AXIOM_VERIFY_TIMEOUT_SECS", timeout.as_secs().to_string());
    if let Some(limit) = rlimit {
        cmd.env("AXIOM_SOLVER_RLIMIT", limit.to_string());
    }
    let output = run_cmd_with_timeout(&mut cmd, timeout, program)?;

    let combined = combine_output(&output.stdout, &output.stderr);
    let log_hash = *blake3::hash(&combined).as_bytes();

    if output.status.success() {
        Ok(VerificationOutcome::Verified {
            artifact_hash: log_hash,
            log_bytes: combined,
            metrics: None,
        })
    } else {
        let stderr_preview = String::from_utf8_lossy(&output.stderr);
        let detail = stderr_preview.trim();
        let reason = if detail.is_empty() {
            format!(
                "verify-cmd '{program}' exited with status {}",
                output.status
            )
        } else {
            format!(
                "verify-cmd '{program}' exited with status {}: {detail}",
                output.status
            )
        };
        Ok(VerificationOutcome::Rejected {
            reason,
            error_log_hash: log_hash,
            log_bytes: combined,
        })
    }
}

pub(crate) fn hash_str(text: &str) -> Hash32 {
    *blake3::hash(text.as_bytes()).as_bytes()
}

fn find_banned_diff_pattern(line: &str) -> Option<&'static str> {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains(ATTR_VERUS_TRUSTED) {
        return Some(ATTR_VERUS_TRUSTED);
    }
    if compact.contains(ATTR_VERIFIER_EXTERNAL) {
        return Some(ATTR_VERIFIER_EXTERNAL);
    }
    if contains_word_bounded(line, TOKEN_ASSUME_SPEC, true) {
        return Some(TOKEN_ASSUME_SPEC);
    }
    if contains_word_bounded(line, TOKEN_ASSUME_CALL, false)
        || contains_word_bounded(&compact, TOKEN_ASSUME_CALL, false)
    {
        return Some(TOKEN_ASSUME_CALL);
    }
    if contains_word_bounded(line, TOKEN_ADMIT_CALL, false)
        || contains_word_bounded(&compact, TOKEN_ADMIT_CALL, false)
    {
        return Some(TOKEN_ADMIT_CALL);
    }
    None
}

fn find_mock_verus_violation(line: &str) -> Option<&'static str> {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains(ATTR_VERIFIER_EXTERNAL_BODY) {
        return Some(ATTR_VERIFIER_EXTERNAL_BODY);
    }
    if contains_word_bounded(line, TOKEN_ASSUME_SPEC, true) {
        return Some(TOKEN_ASSUME_SPEC);
    }
    if contains_word_bounded(line, TOKEN_ASSUME_CALL, false)
        || contains_word_bounded(&compact, TOKEN_ASSUME_CALL, false)
    {
        return Some(TOKEN_ASSUME_CALL);
    }
    if contains_word_bounded(line, TOKEN_ADMIT_CALL, false)
        || contains_word_bounded(&compact, TOKEN_ADMIT_CALL, false)
    {
        return Some(TOKEN_ADMIT_CALL);
    }
    None
}

fn contains_word_bounded(haystack: &str, needle: &str, check_trailing_boundary: bool) -> bool {
    let bytes = haystack.as_bytes();
    let mut search_start = 0;

    while let Some(rel_idx) = haystack[search_start..].find(needle) {
        let start = search_start + rel_idx;
        let end = start + needle.len();

        let leading_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let trailing_ok =
            !check_trailing_boundary || end == bytes.len() || !is_ident_byte(bytes[end]);

        if leading_ok && trailing_ok {
            return true;
        }
        search_start = start + 1;
    }

    false
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    let p = Path::new(path);
    let mut has_normal = false;
    for comp in p.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => return false,
        }
    }
    has_normal
}

fn collect_rust_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), std::io::Error> {
    for entry_res in fs::read_dir(current)? {
        let entry = entry_res?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let name = entry.file_name();
            if name == ".git" || name == "target" {
                continue;
            }
            collect_rust_files(root, &path, out)?;
        } else if file_type.is_file() && path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let normalized = normalize_relative_path(rel);
            out.push((normalized, path));
        }
    }
    Ok(())
}

fn normalize_relative_path(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
