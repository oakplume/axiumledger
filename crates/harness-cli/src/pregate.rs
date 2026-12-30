//! Deterministic CPU pre-auditor, JSON/postcard pre-gate loaders, JSON Schema emission,
//! and Gate 3/4 executive summary rendering.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use ledger_core::{render_executive_summary, validate_pregate_bundle};
use ledger_proto::{
    decode_pregate_postcard, AuditReport, AuditVerdict, BlueprintManifest, DeterministicChecks,
    ExtendedDag, ModuleSpec, PREGATE_SCHEMA_VERSION,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::CliError;

/// Configuration for running the deterministic CPU pre-auditor.
#[derive(Debug, Clone)]
pub struct PreAuditConfig {
    pub z3_bin: String,
    pub z3_timeout_ms: u64,
    pub require_z3: bool,
}

impl Default for PreAuditConfig {
    fn default() -> Self {
        Self {
            z3_bin: "z3".to_string(),
            z3_timeout_ms: 5_000,
            require_z3: false,
        }
    }
}

/// Loads a typed JSON or `postcard` pre-gate artifact based on file extension (`.bin`/`.postcard` vs JSON).
pub fn load_typed_artifact<T: DeserializeOwned>(path: &Path) -> Result<T, CliError> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "postcard" || ext == "bin" {
        let bytes = fs::read(path)?;
        decode_pregate_postcard(&bytes).map_err(|err| {
            CliError::InvalidArgument(format!(
                "failed to decode postcard artifact '{}': {err}",
                path.display()
            ))
        })
    } else {
        let contents = fs::read_to_string(path)?;
        let contents = contents.strip_prefix('\u{feff}').unwrap_or(&contents);
        serde_json::from_str(contents).map_err(|err| {
            CliError::InvalidArgument(format!(
                "failed to decode JSON artifact '{}': {err}",
                path.display()
            ))
        })
    }
}

/// Runs deterministic CPU pre-audit checks (`ledger-core` invariants plus optional Z3 SMT-LIB2
/// satisfiability/vacuity checks) and returns a structured [`AuditReport`].
pub fn run_deterministic_pre_audit(
    blueprint: &BlueprintManifest,
    specs: &[ModuleSpec],
    dag: &ExtendedDag,
    existing_audit: Option<&AuditReport>,
    cfg: &PreAuditConfig,
) -> Result<AuditReport, CliError> {
    let validation = validate_pregate_bundle(blueprint, specs, dag, existing_audit);
    let mut messages = validation.messages.clone();

    let (z3_executed, z3_satisfiable) = run_z3_satisfiability_checks(specs, cfg, &mut messages)?;

    let intent_coverage = existing_audit
        .map(|a| a.intent_coverage.clone())
        .unwrap_or_default();
    let loophole_findings = existing_audit
        .map(|a| a.loophole_findings.clone())
        .unwrap_or_default();

    let existing_passed = existing_audit
        .map(|a| a.verdict == AuditVerdict::Pass)
        .unwrap_or(true);
    let verdict = if validation.all_passed() && z3_satisfiable && existing_passed {
        AuditVerdict::Pass
    } else {
        AuditVerdict::Reject
    };

    Ok(AuditReport {
        schema_version: PREGATE_SCHEMA_VERSION,
        verdict,
        deterministic_checks: DeterministicChecks {
            dag_acyclic: validation.dag_acyclic,
            spec_hashes_valid: validation.spec_hashes_valid,
            type_effect_aligned: validation.type_effect_aligned,
            z3_satisfiable,
            z3_executed,
            messages,
        },
        intent_coverage,
        loophole_findings,
    })
}

/// Checks every `smtlib2` precondition snippet with `z3 -smt2 -T:<ms> -in`.
///
/// Returns `(z3_executed, z3_satisfiable)`. Fails closed if `require_z3` is `true` and `z3`
/// is unavailable, or if any formula returns `unsat` / `error`.
pub fn run_z3_satisfiability_checks(
    specs: &[ModuleSpec],
    cfg: &PreAuditConfig,
    messages: &mut Vec<String>,
) -> Result<(bool, bool), CliError> {
    let mut queries = Vec::new();
    for spec in specs {
        for pred in &spec.requires {
            if let Some(script) = pred.smtlib2.as_deref() {
                queries.push((spec.spec_id.as_str(), pred.id.as_str(), script));
            }
        }
    }

    if queries.is_empty() {
        return Ok((false, true));
    }

    let timeout_flag = format!("-T:{}", cfg.z3_timeout_ms);
    let mut all_sat = true;

    for (spec_id, pred_id, script) in queries {
        let mut child = match Command::new(&cfg.z3_bin)
            .args(["-smt2", &timeout_flag, "-in"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(err) if cfg.require_z3 => {
                return Err(CliError::InvalidArgument(format!(
                    "required z3 binary '{}' failed to spawn: {err}",
                    cfg.z3_bin
                )));
            }
            Err(err) => {
                messages.push(format!(
                    "z3 unavailable ('{}'): {err}; SMT satisfiability check skipped",
                    cfg.z3_bin
                ));
                return Ok((false, true));
            }
        };

        let mut full_script = script.to_string();
        if !full_script.contains("(check-sat)") {
            full_script.push_str("\n(check-sat)\n");
        }
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(full_script.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let trimmed = stdout.trim();

        if !output.status.success() {
            all_sat = false;
            messages.push(format!(
                "VACUOUS_OR_ERROR: spec '{spec_id}' requires '{pred_id}' z3 exit {}: {}",
                output.status,
                if stderr.trim().is_empty() {
                    trimmed
                } else {
                    stderr.trim()
                }
            ));
        } else if trimmed.lines().any(|line| line.trim() == "unsat") {
            all_sat = false;
            messages.push(format!(
                "VACUOUS_PRECONDITION: spec '{spec_id}' requires '{pred_id}' is unsatisfiable (unsat)"
            ));
        } else if !trimmed.lines().any(|line| line.trim() == "sat") {
            all_sat = false;
            messages.push(format!(
                "Z3_INCONCLUSIVE: spec '{spec_id}' requires '{pred_id}' returned '{trimmed}'"
            ));
        }
    }

    Ok((true, all_sat))
}

/// Renders a one-page Markdown summary from pre-gate files for Human Gate 3/4 sign-off.
pub fn render_summary_from_files(
    blueprint_path: &Path,
    specs_path: &Path,
    dag_path: &Path,
    audit_path: &Path,
) -> Result<String, CliError> {
    let blueprint: BlueprintManifest = load_typed_artifact(blueprint_path)?;
    let specs: Vec<ModuleSpec> = load_typed_artifact(specs_path)?;
    let dag: ExtendedDag = load_typed_artifact(dag_path)?;
    let audit: AuditReport = load_typed_artifact(audit_path)?;
    Ok(render_executive_summary(&blueprint, &specs, &dag, &audit))
}

/// Emits JSON Schema definitions (Draft 2020-12) for the four typed pre-gate artifacts so
/// `@spec-author` and `@spec-auditor` can compile strict grammar/structured-output masks.
pub fn pregate_json_schema(kind: &str) -> Result<Value, CliError> {
    let schema = match kind {
        "blueprint" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "BlueprintManifest",
            "type": "object",
            "additionalProperties": false,
            "required": ["schema_version", "project_id", "version", "intent_hash", "intent_requirements", "subsystems", "global_invariants", "frozen_manifest"],
            "properties": {
                "schema_version": { "type": "integer", "const": PREGATE_SCHEMA_VERSION },
                "project_id": { "type": "string", "minLength": 1 },
                "version": { "type": "string", "minLength": 1 },
                "intent_hash": { "type": "array", "items": { "type": "integer", "minimum": 0, "maximum": 255 }, "minItems": 32, "maxItems": 32 },
                "intent_requirements": { "type": "array", "items": { "type": "string" } },
                "subsystems": { "type": "array", "items": { "type": "object" } },
                "global_invariants": { "type": "array", "items": { "type": "object" } },
                "frozen_manifest": { "type": "array", "items": { "type": "object" } }
            }
        }),
        "spec" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "ModuleSpec",
            "type": "object",
            "additionalProperties": false,
            "required": ["schema_version", "spec_id", "module_id", "subsystem_id", "signature", "requires", "ensures", "termination_measure", "called_effects", "holdout_properties"],
            "properties": {
                "schema_version": { "type": "integer", "const": PREGATE_SCHEMA_VERSION },
                "spec_id": { "type": "string", "minLength": 1 },
                "module_id": { "type": "string", "minLength": 1 },
                "subsystem_id": { "type": "string", "minLength": 1 },
                "signature": { "type": "object" },
                "requires": { "type": "array", "items": { "type": "object" } },
                "ensures": { "type": "array", "items": { "type": "object" } },
                "termination_measure": { "type": ["string", "null"] },
                "called_effects": { "type": "array", "items": { "type": "string" } },
                "holdout_properties": { "type": "array", "items": { "type": "object" } }
            }
        }),
        "dag" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "ExtendedDag",
            "type": "object",
            "additionalProperties": false,
            "required": ["schema_version", "tasks"],
            "properties": {
                "schema_version": { "type": "integer", "const": PREGATE_SCHEMA_VERSION },
                "tasks": { "type": "array", "items": { "type": "object" } }
            }
        }),
        "audit" => json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "AuditReport",
            "type": "object",
            "additionalProperties": false,
            "required": ["schema_version", "verdict", "deterministic_checks", "intent_coverage", "loophole_findings"],
            "properties": {
                "schema_version": { "type": "integer", "const": PREGATE_SCHEMA_VERSION },
                "verdict": { "type": "string", "enum": ["PASS", "REJECT"] },
                "deterministic_checks": { "type": "object" },
                "intent_coverage": { "type": "array", "items": { "type": "object" } },
                "loophole_findings": { "type": "array", "items": { "type": "object" } }
            }
        }),
        other => {
            return Err(CliError::InvalidArgument(format!(
                "unknown pre-gate schema kind '{other}' (expected blueprint, spec, dag, or audit)"
            )));
        }
    };
    Ok(schema)
}
