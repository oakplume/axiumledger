//! Strict typed pre-gate schemas (`blueprint`, `spec`, `dag`, `audit`) and deterministic
//! oracle benchmark metrics shared across `verus-harness`.

use serde::{Deserialize, Serialize};

use crate::types::{FileHash, Hash32, TaskId, TaskNode};

/// Schema version for typed pre-gate contract artifacts.
pub const PREGATE_SCHEMA_VERSION: u32 = 1;

/// Deterministic execution and solver metrics attached to a verified proof commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleMetrics {
    pub cycles: u64,
    pub allocations: u64,
    pub wall_ms: u64,
    pub rlimit: Option<u64>,
    pub solver_version: Option<String>,
}

/// System-wide invariant enforced across every subsystem in a blueprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalInvariant {
    pub id: String,
    pub rule: String,
}

/// Decoupled crate/package interface boundary declared in a [`BlueprintManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubsystemContract {
    pub subsystem_id: String,
    pub crate_path: String,
    pub exported_interfaces: Vec<String>,
    pub allowed_effects: Vec<String>,
    pub depends_on: Vec<String>,
}

/// Frozen system-level architectural manifest (replaces ad-hoc repo wiring).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlueprintManifest {
    pub schema_version: u32,
    pub project_id: String,
    pub version: String,
    pub intent_hash: Hash32,
    pub intent_requirements: Vec<String>,
    pub subsystems: Vec<SubsystemContract>,
    pub global_invariants: Vec<GlobalInvariant>,
    pub frozen_manifest: Vec<FileHash>,
}

/// Named, explicitly typed parameter in a [`ModuleSignature`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedParam {
    pub name: String,
    pub ty: String,
}

/// Complete local function/module signature including explicit effect row (`needs { ... }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleSignature {
    pub inputs: Vec<TypedParam>,
    pub output: String,
    pub effect_row: Vec<String>,
}

/// SMT-checkable precondition or postcondition predicate attached to a [`ModuleSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractPredicate {
    pub id: String,
    pub expression: String,
    #[serde(default)]
    pub smtlib2: Option<String>,
}

/// Hidden algebraic or property-based fuzzing invariant withheld from drafters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldoutProperty {
    pub id: String,
    pub description: String,
    pub oracle_check: String,
}

/// Strict per-module formal contract record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleSpec {
    pub schema_version: u32,
    pub spec_id: String,
    pub module_id: String,
    pub subsystem_id: String,
    pub signature: ModuleSignature,
    pub requires: Vec<ContractPredicate>,
    pub ensures: Vec<ContractPredicate>,
    pub termination_measure: Option<String>,
    pub called_effects: Vec<String>,
    pub holdout_properties: Vec<HoldoutProperty>,
}

/// Initial routing tier hint for a node in an [`ExtendedDag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierHint {
    Batched1p5b,
    Local4b,
    Frontier,
}

/// Per-node retry, token, and solver resource caps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FuelCap {
    pub max_repair_rounds: u32,
    pub max_tokens: u32,
    pub rlimit: u64,
    pub timeout_secs: u64,
}

/// Extended DAG task node carrying content-addressed cache, isomorphism, and routing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedDagNode {
    pub id: TaskId,
    pub target_module: String,
    pub depends_on: Vec<TaskId>,
    pub spec_hash: Hash32,
    #[serde(default)]
    pub isomorphism_group: Option<String>,
    pub tier_hint: TierHint,
    pub initial_k: u8,
    pub fuel_cap: FuelCap,
}

impl ExtendedDagNode {
    /// Projects this extended node down to the core [`TaskNode`] used by Gate 4 `DagConfirmed`.
    pub fn to_task_node(&self) -> TaskNode {
        TaskNode {
            id: self.id.clone(),
            target_module: self.target_module.clone(),
            depends_on: self.depends_on.clone(),
        }
    }
}

/// Versioned extended execution DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtendedDag {
    pub schema_version: u32,
    pub tasks: Vec<ExtendedDagNode>,
}

/// Computes the canonical BLAKE3 digest of a [`ModuleSpec`] serialized via `postcard`.
pub fn compute_module_spec_hash(spec: &ModuleSpec) -> Result<Hash32, String> {
    let bytes = encode_pregate_postcard(spec)?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

/// Serializes any pre-gate schema value using canonical `postcard` encoding.
pub fn encode_pregate_postcard<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    postcard::to_allocvec(value).map_err(|err| format!("failed to encode pregate postcard: {err}"))
}

/// Deserializes any pre-gate schema value from canonical `postcard` bytes.
pub fn decode_pregate_postcard<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, String> {
    postcard::from_bytes(bytes).map_err(|err| format!("failed to decode pregate postcard: {err}"))
}

/// Gate 2 audit decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuditVerdict {
    Pass,
    Reject,
}

/// Machine-generated results from the zero-LLM deterministic CPU pre-auditor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeterministicChecks {
    pub dag_acyclic: bool,
    pub spec_hashes_valid: bool,
    pub type_effect_aligned: bool,
    pub z3_satisfiable: bool,
    pub z3_executed: bool,
    pub messages: Vec<String>,
}

/// Explicit 1:1 coverage mapping from an `intent.md` requirement ID to satisfying spec IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentCoverageEntry {
    pub requirement_id: String,
    pub covered_by_spec_ids: Vec<String>,
}

/// Severity classification for adversarial reward-hacking findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopholeSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Actionable finding emitted by the adversarial `@spec-auditor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopholeFinding {
    pub spec_id: String,
    pub severity: LoopholeSeverity,
    pub code: String,
    pub cheat_example: String,
    pub required_fix: String,
}

/// Structured Gate 2 verification report replacing freeform `audit.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditReport {
    pub schema_version: u32,
    pub verdict: AuditVerdict,
    pub deterministic_checks: DeterministicChecks,
    pub intent_coverage: Vec<IntentCoverageEntry>,
    pub loophole_findings: Vec<LoopholeFinding>,
}
