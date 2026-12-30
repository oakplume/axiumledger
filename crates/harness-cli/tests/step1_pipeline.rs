use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use harness_cli::run_with_args;
use ledger_proto::{
    block_hash, compute_module_spec_hash, sign_block, AuditReport, AuditVerdict, BlueprintManifest,
    DeterministicChecks, ExtendedDag, ExtendedDagNode, FileHash, FrameWriter, FuelCap,
    IntentCoverageEntry, ModuleSignature, ModuleSpec, OracleMetrics, SigningKey, SubsystemContract,
    TaskNode, TierHint, Tx, TypedParam, GENESIS_PREV_HASH, PREGATE_SCHEMA_VERSION,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "axiomledger-step1-e2e-{}-{id}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("mkdir tmp");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.0) {
            eprintln!("cleanup warning: {err}");
        }
    }
}

#[test]
fn step1_pregate_audit_and_offline_trace_export_end_to_end() {
    let tmp = TempDir::new("e2e");

    // 1. Typed pre-gate bundle passes pre-audit and renders executive summary.
    let spec = ModuleSpec {
        schema_version: PREGATE_SCHEMA_VERSION,
        spec_id: "spec_core".to_string(),
        module_id: "src/core.rs".to_string(),
        subsystem_id: "core".to_string(),
        signature: ModuleSignature {
            inputs: vec![TypedParam {
                name: "n".to_string(),
                ty: "u64".to_string(),
            }],
            output: "u64".to_string(),
            effect_row: Vec::new(),
        },
        requires: Vec::new(),
        ensures: Vec::new(),
        termination_measure: Some("n".to_string()),
        called_effects: Vec::new(),
        holdout_properties: Vec::new(),
    };
    let spec_hash = compute_module_spec_hash(&spec).expect("spec hash");
    let bp = BlueprintManifest {
        schema_version: PREGATE_SCHEMA_VERSION,
        project_id: "step1-e2e".to_string(),
        version: "0.1.0".to_string(),
        intent_hash: [0x10; 32],
        intent_requirements: vec!["R1".to_string()],
        subsystems: vec![SubsystemContract {
            subsystem_id: "core".to_string(),
            crate_path: "crates/core".to_string(),
            exported_interfaces: vec!["compute".to_string()],
            allowed_effects: Vec::new(),
            depends_on: Vec::new(),
        }],
        global_invariants: Vec::new(),
        frozen_manifest: Vec::new(),
    };
    let dag = ExtendedDag {
        schema_version: PREGATE_SCHEMA_VERSION,
        tasks: vec![ExtendedDagNode {
            id: "t_core".to_string(),
            target_module: "src/core.rs".to_string(),
            depends_on: Vec::new(),
            spec_hash,
            isomorphism_group: None,
            tier_hint: TierHint::Batched1p5b,
            initial_k: 4,
            fuel_cap: FuelCap {
                max_repair_rounds: 2,
                max_tokens: 256,
                rlimit: 100_000,
                timeout_secs: 60,
            },
        }],
    };
    let audit = AuditReport {
        schema_version: PREGATE_SCHEMA_VERSION,
        verdict: AuditVerdict::Pass,
        deterministic_checks: DeterministicChecks {
            dag_acyclic: true,
            spec_hashes_valid: true,
            type_effect_aligned: true,
            z3_satisfiable: true,
            z3_executed: false,
            messages: Vec::new(),
        },
        intent_coverage: vec![IntentCoverageEntry {
            requirement_id: "R1".to_string(),
            covered_by_spec_ids: vec!["spec_core".to_string()],
        }],
        loophole_findings: Vec::new(),
    };

    let bp_file = tmp.0.join("blueprint.json");
    let specs_file = tmp.0.join("specs.json");
    let dag_file = tmp.0.join("dag.json");
    let audit_file = tmp.0.join("audit.json");
    let summary_file = tmp.0.join("summary.md");
    fs::write(&bp_file, serde_json::to_string(&bp).expect("bp")).expect("write bp");
    fs::write(
        &specs_file,
        serde_json::to_string(&vec![spec]).expect("specs"),
    )
    .expect("write specs");
    fs::write(&dag_file, serde_json::to_string(&dag).expect("dag")).expect("write dag");
    fs::write(&audit_file, serde_json::to_string(&audit).expect("audit")).expect("write audit");

    let mut out = Vec::new();
    run_with_args(
        [
            "axiomledger",
            "pre-audit",
            "--blueprint",
            bp_file.to_str().expect("bp"),
            "--specs",
            specs_file.to_str().expect("specs"),
            "--dag",
            dag_file.to_str().expect("dag"),
            "--audit",
            audit_file.to_str().expect("audit"),
            "--summary-out",
            summary_file.to_str().expect("summary"),
        ],
        &mut out,
    )
    .expect("pre-audit pass");
    assert!(fs::read_to_string(&summary_file)
        .expect("read summary")
        .contains("step1-e2e (0.1.0)"));

    // 2. Sealed ledger with ProofRejected -> ProofVerifiedWithMetrics exports JSONL cleanly.
    let human = SigningKey::from_bytes(&[31; 32]);
    let auditor = SigningKey::from_bytes(&[32; 32]);
    let oracle = SigningKey::from_bytes(&[33; 32]);
    let coord = SigningKey::from_bytes(&[34; 32]);
    let worker = SigningKey::from_bytes(&[35; 32]);
    let frozen = vec![FileHash {
        path: "specs/core.json".to_string(),
        blake3: spec_hash,
    }];
    let ledger_file = tmp.0.join("active.ledger");
    let mut writer = FrameWriter::open(&ledger_file).expect("open ledger");
    let mut prev = GENESIS_PREV_HASH;
    let mut h = 0u64;
    let mut append = |key: &SigningKey, tx: Tx| {
        let blk = sign_block(key, h, prev, 10_000 + h as i64, tx).expect("sign");
        prev = block_hash(&blk).expect("hash");
        h += 1;
        writer.append_block(&blk).expect("append");
    };
    append(
        &human,
        Tx::IntentSubmitted {
            instructions_hash: [0x10; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coord.verifying_key().to_bytes(),
        },
    );
    append(
        &auditor,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: ledger_core::compute_blueprint_manifest_hash(&frozen),
            audit_report_hash: [0x20; 32],
        },
    );
    append(
        &human,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: frozen,
        },
    );
    append(
        &human,
        Tx::DagConfirmed {
            tasks: vec![TaskNode {
                id: "t_core".to_string(),
                target_module: "src/core.rs".to_string(),
                depends_on: Vec::new(),
            }],
        },
    );
    append(
        &worker,
        Tx::LockClaim {
            task_id: "t_core".to_string(),
            lease_until_ns: 9_000_000,
        },
    );
    append(
        &worker,
        Tx::ProofCandidate {
            task_id: "t_core".to_string(),
            base_commit_hash: "0000".to_string(),
            git_commit_hash: "1111".to_string(),
        },
    );
    append(
        &oracle,
        Tx::ProofRejected {
            task_id: "t_core".to_string(),
            git_commit_hash: "1111".to_string(),
            error_log_hash: [0xaa; 32],
        },
    );
    append(
        &worker,
        Tx::LockClaim {
            task_id: "t_core".to_string(),
            lease_until_ns: 10_000_000,
        },
    );
    append(
        &worker,
        Tx::ProofCandidate {
            task_id: "t_core".to_string(),
            base_commit_hash: "0000".to_string(),
            git_commit_hash: "2222".to_string(),
        },
    );
    append(
        &oracle,
        Tx::ProofVerifiedWithMetrics {
            task_id: "t_core".to_string(),
            git_commit_hash: "2222".to_string(),
            artifact_hash: [0xbb; 32],
            metrics: OracleMetrics {
                cycles: 500,
                allocations: 0,
                wall_ms: 2,
                rlimit: Some(100_000),
                solver_version: Some("z3".to_string()),
            },
        },
    );
    drop(writer);

    let trace_file = tmp.0.join("traces.jsonl");
    run_with_args(
        [
            "axiomledger",
            "export-traces",
            "--ledger",
            ledger_file.to_str().expect("ledger"),
            "--out",
            trace_file.to_str().expect("trace"),
        ],
        &mut Vec::new(),
    )
    .expect("export-traces e2e");
    let exported = fs::read_to_string(&trace_file).expect("read traces");
    let row: serde_json::Value = serde_json::from_str(exported.trim()).expect("parse jsonl");
    assert_eq!(row["task_id"], "t_core");
    assert_eq!(row["metrics"]["cycles"], 500);
}
