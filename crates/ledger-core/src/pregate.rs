//! Pure, side-effect-free validation and summary rendering for typed pre-gate schemas
//! (`BlueprintManifest`, `ModuleSpec`, `ExtendedDag`, and `AuditReport`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ledger_proto::{
    AuditReport, AuditVerdict, BlueprintManifest, ExtendedDag, ExtendedDagNode, Hash32,
    LoopholeSeverity, ModuleSpec, PREGATE_SCHEMA_VERSION,
};

pub use ledger_proto::compute_module_spec_hash;

/// Result of running pure deterministic pre-gate checks (excluding external Z3 execution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PregateValidationReport {
    pub dag_acyclic: bool,
    pub spec_hashes_valid: bool,
    pub type_effect_aligned: bool,
    pub intent_covered: bool,
    pub messages: Vec<String>,
}

impl PregateValidationReport {
    /// Returns `true` when every pure deterministic pre-gate check passed.
    pub fn all_passed(&self) -> bool {
        self.dag_acyclic
            && self.spec_hashes_valid
            && self.type_effect_aligned
            && self.intent_covered
    }
}

/// Validates schema versions, DAG acyclicity, `spec_hash` bindings, cross-module type/effect
/// alignment, and 1:1 `intent_requirements` coverage without performing any I/O.
pub fn validate_pregate_bundle(
    blueprint: &BlueprintManifest,
    specs: &[ModuleSpec],
    dag: &ExtendedDag,
    audit: Option<&AuditReport>,
) -> PregateValidationReport {
    let mut messages = Vec::new();
    let mut dag_acyclic = true;
    let mut spec_hashes_valid = true;
    let mut type_effect_aligned = true;
    let mut intent_covered = true;

    if blueprint.schema_version != PREGATE_SCHEMA_VERSION {
        type_effect_aligned = false;
        messages.push(format!(
            "blueprint schema_version mismatch: expected {PREGATE_SCHEMA_VERSION}, got {}",
            blueprint.schema_version
        ));
    }
    if dag.schema_version != PREGATE_SCHEMA_VERSION {
        dag_acyclic = false;
        messages.push(format!(
            "dag schema_version mismatch: expected {PREGATE_SCHEMA_VERSION}, got {}",
            dag.schema_version
        ));
    }

    let subsystems: BTreeMap<&str, &ledger_proto::SubsystemContract> = blueprint
        .subsystems
        .iter()
        .map(|s| (s.subsystem_id.as_str(), s))
        .collect();

    if subsystems.len() != blueprint.subsystems.len() {
        type_effect_aligned = false;
        messages.push("duplicate subsystem_id in blueprint".to_string());
    }

    let mut specs_by_module: BTreeMap<&str, &ModuleSpec> = BTreeMap::new();
    let mut specs_by_hash: BTreeMap<Hash32, &ModuleSpec> = BTreeMap::new();
    let mut spec_ids: BTreeSet<&str> = BTreeSet::new();

    for spec in specs {
        if spec.schema_version != PREGATE_SCHEMA_VERSION {
            type_effect_aligned = false;
            messages.push(format!(
                "spec '{}' schema_version mismatch: expected {PREGATE_SCHEMA_VERSION}, got {}",
                spec.spec_id, spec.schema_version
            ));
        }
        if !spec_ids.insert(spec.spec_id.as_str()) {
            type_effect_aligned = false;
            messages.push(format!("duplicate spec_id: {}", spec.spec_id));
        }
        if specs_by_module
            .insert(spec.module_id.as_str(), spec)
            .is_some()
        {
            type_effect_aligned = false;
            messages.push(format!("duplicate module_id in specs: {}", spec.module_id));
        }

        match compute_module_spec_hash(spec) {
            Ok(hash) => {
                specs_by_hash.insert(hash, spec);
            }
            Err(err) => {
                spec_hashes_valid = false;
                messages.push(err);
            }
        }

        let Some(subsystem) = subsystems.get(spec.subsystem_id.as_str()) else {
            type_effect_aligned = false;
            messages.push(format!(
                "spec '{}' references unknown subsystem '{}'",
                spec.spec_id, spec.subsystem_id
            ));
            continue;
        };

        let declared_effects: BTreeSet<&str> = spec
            .signature
            .effect_row
            .iter()
            .map(String::as_str)
            .collect();
        let allowed_effects: BTreeSet<&str> = subsystem
            .allowed_effects
            .iter()
            .map(String::as_str)
            .collect();

        for effect in &spec.called_effects {
            if !declared_effects.contains(effect.as_str()) {
                type_effect_aligned = false;
                messages.push(format!(
                    "spec '{}' calls undeclared effect '{effect}' (missing from signature.effect_row)",
                    spec.spec_id
                ));
            }
        }
        for effect in &declared_effects {
            if !allowed_effects.contains(effect) {
                type_effect_aligned = false;
                messages.push(format!(
                    "spec '{}' declares effect '{effect}' forbidden by subsystem '{}'",
                    spec.spec_id, subsystem.subsystem_id
                ));
            }
        }
        if spec.signature.output.trim().is_empty() {
            type_effect_aligned = false;
            messages.push(format!(
                "spec '{}' has empty signature output type",
                spec.spec_id
            ));
        }
        for param in &spec.signature.inputs {
            if param.name.trim().is_empty() || param.ty.trim().is_empty() {
                type_effect_aligned = false;
                messages.push(format!(
                    "spec '{}' has empty parameter name or type",
                    spec.spec_id
                ));
            }
        }
    }

    if !check_extended_dag_acyclic(&dag.tasks, &mut messages) {
        dag_acyclic = false;
    }

    for node in &dag.tasks {
        if node.initial_k == 0 {
            spec_hashes_valid = false;
            messages.push(format!("dag node '{}' has initial_k=0", node.id));
        }
        if node.fuel_cap.rlimit == 0 || node.fuel_cap.timeout_secs == 0 {
            spec_hashes_valid = false;
            messages.push(format!(
                "dag node '{}' has zero fuel_cap rlimit or timeout_secs",
                node.id
            ));
        }
        let Some(spec) = specs_by_hash.get(&node.spec_hash) else {
            spec_hashes_valid = false;
            messages.push(format!(
                "dag node '{}' spec_hash does not match any provided ModuleSpec",
                node.id
            ));
            continue;
        };
        if spec.module_id != node.target_module {
            spec_hashes_valid = false;
            messages.push(format!(
                "dag node '{}' targets '{}' but spec_hash binds module '{}'",
                node.id, node.target_module, spec.module_id
            ));
        }
    }

    if let Some(report) = audit {
        if report.schema_version != PREGATE_SCHEMA_VERSION {
            intent_covered = false;
            messages.push(format!(
                "audit schema_version mismatch: expected {PREGATE_SCHEMA_VERSION}, got {}",
                report.schema_version
            ));
        }
        let mut covered: BTreeSet<&str> = BTreeSet::new();
        for entry in &report.intent_coverage {
            if entry.covered_by_spec_ids.is_empty() {
                intent_covered = false;
                messages.push(format!(
                    "intent requirement '{}' has no covering spec_id",
                    entry.requirement_id
                ));
                continue;
            }
            let mut all_known = true;
            for sid in &entry.covered_by_spec_ids {
                if !spec_ids.contains(sid.as_str()) {
                    all_known = false;
                    intent_covered = false;
                    messages.push(format!(
                        "intent requirement '{}' references unknown spec_id '{sid}'",
                        entry.requirement_id
                    ));
                }
            }
            if all_known {
                covered.insert(entry.requirement_id.as_str());
            }
        }
        for req in &blueprint.intent_requirements {
            if !covered.contains(req.as_str()) {
                intent_covered = false;
                messages.push(format!(
                    "UNCOVERED_INTENT: requirement '{req}' is not covered in audit.intent_coverage"
                ));
            }
        }
        if report.verdict == AuditVerdict::Reject {
            messages.push("audit verdict is REJECT".to_string());
        }
    }

    PregateValidationReport {
        dag_acyclic,
        spec_hashes_valid,
        type_effect_aligned,
        intent_covered,
        messages,
    }
}

fn check_extended_dag_acyclic(nodes: &[ExtendedDagNode], messages: &mut Vec<String>) -> bool {
    if nodes.is_empty() {
        messages.push("extended DAG must contain at least one task".to_string());
        return false;
    }

    let mut by_id: BTreeMap<&str, &ExtendedDagNode> = BTreeMap::new();
    for node in nodes {
        if node.id.trim().is_empty() {
            messages.push("extended DAG task id must not be empty".to_string());
            return false;
        }
        if by_id.insert(node.id.as_str(), node).is_some() {
            messages.push(format!("duplicate extended DAG task id: {}", node.id));
            return false;
        }
    }

    let mut indegree: BTreeMap<&str, usize> = by_id.keys().map(|id| (*id, 0usize)).collect();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for node in nodes {
        for dep in &node.depends_on {
            if dep == &node.id {
                messages.push(format!("task '{}' cannot depend on itself", node.id));
                return false;
            }
            if !by_id.contains_key(dep.as_str()) {
                messages.push(format!(
                    "task '{}' depends on missing task '{dep}'",
                    node.id
                ));
                return false;
            }
            if let Some(slot) = indegree.get_mut(node.id.as_str()) {
                *slot += 1;
            }
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(node.id.as_str());
        }
    }

    let mut queue: VecDeque<&str> = indegree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut visited = 0usize;

    while let Some(current) = queue.pop_front() {
        visited += 1;
        if let Some(children) = dependents.get(current) {
            for child in children {
                if let Some(deg) = indegree.get_mut(child) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(child);
                    }
                }
            }
        }
    }

    if visited != nodes.len() {
        messages.push("extended DAG contains a dependency cycle".to_string());
        return false;
    }

    true
}

/// Deterministically renders `blueprint`, `specs`, `dag`, and `audit` into a concise one-page
/// Markdown executive summary for Human Gate 3/4 sign-off.
pub fn render_executive_summary(
    blueprint: &BlueprintManifest,
    specs: &[ModuleSpec],
    dag: &ExtendedDag,
    audit: &AuditReport,
) -> String {
    let mut out = String::new();
    let verdict_label = match audit.verdict {
        AuditVerdict::Pass => "PASS",
        AuditVerdict::Reject => "REJECT",
    };

    out.push_str(&format!(
        "# Gate 3/4 Executive Summary: {} ({})\n\n",
        blueprint.project_id, blueprint.version
    ));
    out.push_str(&format!("- **Audit Verdict:** `{verdict_label}`\n"));
    out.push_str(&format!(
        "- **Subsystems:** {} | **Specs:** {} | **DAG Tasks:** {}\n",
        blueprint.subsystems.len(),
        specs.len(),
        dag.tasks.len()
    ));
    out.push_str(&format!(
        "- **Frozen Manifest Files:** {} | **Global Invariants:** {}\n\n",
        blueprint.frozen_manifest.len(),
        blueprint.global_invariants.len()
    ));
    out.push_str("## Deterministic Pre-Audit\n");
    let checks = &audit.deterministic_checks;
    out.push_str(&format!("- DAG Acyclic: `{}`\n", checks.dag_acyclic));
    out.push_str(&format!(
        "- Spec Hashes Valid: `{}`\n",
        checks.spec_hashes_valid
    ));
    out.push_str(&format!(
        "- Type/Effect Aligned: `{}`\n",
        checks.type_effect_aligned
    ));
    out.push_str(&format!(
        "- Z3 Satisfiable: `{}` (executed: `{}`)\n",
        checks.z3_satisfiable, checks.z3_executed
    ));
    if !checks.messages.is_empty() {
        out.push_str("- Diagnostics:\n");
        for msg in &checks.messages {
            out.push_str(&format!("  - {msg}\n"));
        }
    }

    out.push_str("\n## Intent Coverage\n");
    for entry in &audit.intent_coverage {
        out.push_str(&format!(
            "- `{}` -> `{}`\n",
            entry.requirement_id,
            entry.covered_by_spec_ids.join("`, `")
        ));
    }

    out.push_str("\n## Adversarial Loophole Findings\n");
    if audit.loophole_findings.is_empty() {
        out.push_str("None reported.\n");
    } else {
        for finding in &audit.loophole_findings {
            let sev = match finding.severity {
                LoopholeSeverity::Low => "low",
                LoopholeSeverity::Medium => "medium",
                LoopholeSeverity::High => "high",
                LoopholeSeverity::Critical => "critical",
            };
            out.push_str(&format!(
                "- **[{sev}] `{}` ({}):** {} — fix: {}\n",
                finding.spec_id, finding.code, finding.cheat_example, finding.required_fix
            ));
        }
    }

    out
}
