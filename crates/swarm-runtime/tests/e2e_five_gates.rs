//! End-to-end 5-Gate integration test for Milestone 4 (`e2e_five_gates`).
//!
//! Exercises the complete workflow lifecycle:
//! `IntentSubmitted` -> `BlueprintValidated` -> `BlueprintConfirmed` -> `DagConfirmed`
//! -> `AutonomousExecution` (4 parallel mock workers + `@coordinator` + `verus-oracle` on diamond DAG)
//! -> auto `AwaitingExternalVerification` -> `WorkVerified` -> `BlueprintSealed` (`meta.ledger` anchor).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ledger_core::{TaskStatus, WorkflowPhase};
use ledger_proto::{sign_block, BoardPostKind, FileHash, Hash32, SigningKey, TaskNode, Tx};
use ledgerd::{read_meta_anchors, LedgerClient, ProposeResponse, SequencerConfig, SequencerServer};
use swarm_runtime::{
    current_timestamp_ns, fetch_state_snapshot, Coordinator, CoordinatorConfig, MockWorkerExecutor,
    SwarmError, TaskExecutionContext, TaskOutput, WorkerExecutor, WorkerPool, WorkerPoolConfig,
};
use verus_oracle::{OracleConfig, OracleDaemon};

static E2E_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempE2eDir {
    path: PathBuf,
}

impl TempE2eDir {
    fn new(label: &str) -> Self {
        let seq = E2E_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("verus-e2e-five-gates-{pid}-{seq}-{label}"));
        fs::create_dir_all(&path).expect("create e2e temp dir");
        Self { path }
    }
}

impl Drop for TempE2eDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone)]
struct ExecutionRecord {
    task_id: String,
    parent_handoff_tasks: BTreeSet<String>,
    started_at: Instant,
    finished_at: Instant,
}

struct ObservingMockExecutor {
    inner: MockWorkerExecutor,
    records: Arc<Mutex<Vec<ExecutionRecord>>>,
}

impl WorkerExecutor for ObservingMockExecutor {
    fn execute(&self, ctx: &TaskExecutionContext) -> Result<TaskOutput, SwarmError> {
        let started_at = Instant::now();
        let parent_handoff_tasks: BTreeSet<String> = ctx
            .parent_handoffs
            .iter()
            .map(|entry| entry.task_id.clone())
            .collect();

        // Small deterministic delay so parallel workers genuinely overlap on [task_b, task_c].
        std::thread::sleep(Duration::from_millis(40));
        let output = self.inner.execute(ctx)?;
        let finished_at = Instant::now();

        self.records
            .lock()
            .expect("records mutex")
            .push(ExecutionRecord {
                task_id: ctx.task_id.clone(),
                parent_handoff_tasks,
                started_at,
                finished_at,
            });
        Ok(output)
    }
}

fn init_repo_with_frozen_spec(repo_dir: &Path) -> FileHash {
    fs::create_dir_all(repo_dir.join("specs")).expect("create specs dir");
    let spec_content = b"pub fn invariant_holds(x: u64) -> bool { x == x }\n";
    fs::write(repo_dir.join("specs/blueprint_spec.rs"), spec_content).expect("write frozen spec");

    let run = |args: &[&str]| {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(args)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} must succeed");
    };

    run(&["init"]);
    run(&["config", "core.autocrlf", "false"]);
    run(&["add", "-A"]);
    run(&[
        "-c",
        "user.name=e2e-harness",
        "-c",
        "user.email=e2e@verus-harness.local",
        "commit",
        "-m",
        "initial blueprint spec",
    ]);

    FileHash {
        path: "specs/blueprint_spec.rs".to_string(),
        blake3: *blake3::hash(spec_content).as_bytes(),
    }
}

fn submit_signed(client: &LedgerClient, key: &SigningKey, tx: Tx) -> (u64, Hash32) {
    let snap = fetch_state_snapshot(client).expect("get state");
    let now = current_timestamp_ns().expect("clock");
    let block = sign_block(key, snap.height, snap.tip_hash, now, tx).expect("sign block");
    match client
        .propose_block(snap.tip_hash, block)
        .expect("propose block")
    {
        ProposeResponse::Ack { height, block_hash } => (height, block_hash),
        other => panic!("expected Ack, got {other:?}"),
    }
}

#[tokio::test]
async fn e2e_five_gates_diamond_dag_with_four_parallel_workers() {
    let tmp = TempE2eDir::new("diamond");
    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(&repo_dir).expect("create repo dir");
    let frozen_spec = init_repo_with_frozen_spec(&repo_dir);

    let human_key = SigningKey::from_bytes(&[0x01; 32]);
    let auditor_key = SigningKey::from_bytes(&[0x02; 32]);
    let oracle_key = SigningKey::from_bytes(&[0x03; 32]);
    let coordinator_key = SigningKey::from_bytes(&[0x04; 32]);

    let human_pubkey = human_key.verifying_key().to_bytes();
    let auditor_pubkey = auditor_key.verifying_key().to_bytes();
    let oracle_pubkey = oracle_key.verifying_key().to_bytes();
    let coordinator_pubkey = coordinator_key.verifying_key().to_bytes();

    let pid = std::process::id();
    let seq = E2E_COUNTER.fetch_add(1, Ordering::Relaxed);
    let propose_addr = format!("ipc:///tmp/verus-e2e-{pid}-{seq}-propose.ipc");
    let tip_addr = format!("ipc:///tmp/verus-e2e-{pid}-{seq}-tip.ipc");
    let ledger_path = tmp.path.join("blueprint.ledger");
    let meta_ledger_path = tmp.path.join("meta.ledger");

    let sequencer = SequencerServer::start(SequencerConfig {
        ledger_path,
        meta_ledger_path: meta_ledger_path.clone(),
        human_root_pubkey: human_pubkey,
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
    })
    .expect("start ledgerd");

    let oracle = OracleDaemon::start(OracleConfig {
        repo_path: repo_dir.clone(),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        oracle_signing_key: oracle_key.clone(),
        mock_verus: true,
        verus_bin: None,
    })
    .expect("start verus-oracle");

    let coordinator = Coordinator::start(CoordinatorConfig::new(
        propose_addr.clone(),
        tip_addr.clone(),
        coordinator_key.clone(),
    ))
    .expect("start coordinator");

    let client = LedgerClient::connect(&propose_addr).expect("connect ledger client");

    // Gate 1: IntentSubmitted (Human)
    let instructions_hash = *blake3::hash(b"diamond-dag-e2e-instructions").as_bytes();
    submit_signed(
        &client,
        &human_key,
        Tx::IntentSubmitted {
            instructions_hash,
            external_auditor_pubkey: auditor_pubkey,
            oracle_pubkey,
            coordinator_pubkey,
        },
    );
    assert_eq!(
        fetch_state_snapshot(&client).expect("state").phase,
        WorkflowPhase::AwaitingBlueprintAudit
    );

    // Gate 2: BlueprintValidated (External Auditor)
    submit_signed(
        &client,
        &auditor_key,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: frozen_spec.blake3,
            audit_report_hash: *blake3::hash(b"audit-pass").as_bytes(),
        },
    );
    assert_eq!(
        fetch_state_snapshot(&client).expect("state").phase,
        WorkflowPhase::AwaitingBlueprintConfirm
    );

    // Gate 3: BlueprintConfirmed (Human)
    submit_signed(
        &client,
        &human_key,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![frozen_spec],
        },
    );
    assert_eq!(
        fetch_state_snapshot(&client).expect("state").phase,
        WorkflowPhase::AwaitingDagConfirm
    );

    // Gate 4: DagConfirmed (Human) — diamond DAG: task_a -> [task_b, task_c] -> task_d
    let diamond_dag = vec![
        TaskNode {
            id: "task_a".to_string(),
            target_module: "crates/mod_a".to_string(),
            depends_on: Vec::new(),
        },
        TaskNode {
            id: "task_b".to_string(),
            target_module: "crates/mod_b".to_string(),
            depends_on: vec!["task_a".to_string()],
        },
        TaskNode {
            id: "task_c".to_string(),
            target_module: "crates/mod_c".to_string(),
            depends_on: vec!["task_a".to_string()],
        },
        TaskNode {
            id: "task_d".to_string(),
            target_module: "crates/mod_d".to_string(),
            depends_on: vec!["task_b".to_string(), "task_c".to_string()],
        },
    ];
    let (dag_confirmed_height, _) =
        submit_signed(&client, &human_key, Tx::DagConfirmed { tasks: diamond_dag });
    assert_eq!(
        fetch_state_snapshot(&client).expect("state").phase,
        WorkflowPhase::AutonomousExecution
    );

    // AutonomousExecution: 4 parallel mock workers run to completion with ZERO human/auditor input.
    let records = Arc::new(Mutex::new(Vec::new()));
    let executor = Arc::new(ObservingMockExecutor {
        inner: MockWorkerExecutor::new(),
        records: Arc::clone(&records),
    });

    let pool = WorkerPool::spawn(
        WorkerPoolConfig::new(
            repo_dir.clone(),
            propose_addr.clone(),
            tip_addr.clone(),
            coordinator_key.clone(),
            4,
        ),
        executor,
    )
    .expect("spawn 4-worker pool");

    tokio::time::timeout(Duration::from_secs(30), pool.wait())
        .await
        .expect("autonomous execution must finish within 30s")
        .expect("worker pool must exit cleanly");

    // Verify auto-transition to AwaitingExternalVerification and all 4 tasks Completed.
    let post_exec = fetch_state_snapshot(&client).expect("state after autonomous execution");
    assert_eq!(post_exec.phase, WorkflowPhase::AwaitingExternalVerification);
    assert_eq!(post_exec.tasks.len(), 4);
    for task_id in ["task_a", "task_b", "task_c", "task_d"] {
        let task = post_exec
            .tasks
            .iter()
            .find(|t| t.id == task_id)
            .expect("task present");
        assert_eq!(task.status, TaskStatus::Completed);
    }

    // Gate 5a: WorkVerified (External Auditor)
    let (work_verified_height, _) = submit_signed(
        &client,
        &auditor_key,
        Tx::WorkVerified {
            final_commit_hash: "e2e-final-verified".to_string(),
            test_report_hash: *blake3::hash(b"all-tests-passed").as_bytes(),
        },
    );
    assert_eq!(
        fetch_state_snapshot(&client).expect("state").phase,
        WorkflowPhase::AwaitingSeal
    );

    // Gate 5b: BlueprintSealed (Human)
    let pre_seal_tip = fetch_state_snapshot(&client).expect("pre-seal").tip_hash;
    let (_seal_height, final_sealed_tip_hash) = submit_signed(
        &client,
        &human_key,
        Tx::BlueprintSealed {
            final_tip_hash: pre_seal_tip,
        },
    );
    let sealed_state = fetch_state_snapshot(&client).expect("sealed state");
    assert_eq!(sealed_state.phase, WorkflowPhase::Sealed);
    assert_eq!(sealed_state.tip_hash, final_sealed_tip_hash);

    // Inspect committed block log for strict invariants.
    let blocks = client.get_blocks(0).expect("get all blocks");

    // 1. Zero human/auditor blocks between DagConfirmed and AwaitingExternalVerification (WorkVerified).
    for block in &blocks {
        if block.header.height > dag_confirmed_height && block.header.height < work_verified_height
        {
            assert_ne!(
                block.header.signer_pubkey, human_pubkey,
                "human must not sign during AutonomousExecution"
            );
            assert_ne!(
                block.header.signer_pubkey, auditor_pubkey,
                "external auditor must not sign during AutonomousExecution"
            );
        }
    }

    // 2. Zero double-locks and strict diamond DAG ordering in committed block heights.
    let mut lock_heights = BTreeMap::<String, u64>::new();
    let mut verified_heights = BTreeMap::<String, u64>::new();
    let mut handoff_tasks = BTreeSet::<String>::new();

    for block in &blocks {
        match &block.tx {
            Tx::LockClaim { task_id, .. } => {
                let prev = lock_heights.insert(task_id.clone(), block.header.height);
                assert!(
                    prev.is_none(),
                    "task {task_id} must be locked exactly once (zero double-locks)"
                );
            }
            Tx::ProofVerified { task_id, .. } => {
                verified_heights.insert(task_id.clone(), block.header.height);
            }
            Tx::BoardPost {
                task_id,
                kind: BoardPostKind::Handoff,
                ..
            } => {
                handoff_tasks.insert(task_id.clone());
            }
            _ => {}
        }
    }

    assert_eq!(lock_heights.len(), 4);
    assert_eq!(verified_heights.len(), 4);
    assert_eq!(
        handoff_tasks,
        ["task_a", "task_b", "task_c", "task_d"]
            .into_iter()
            .map(String::from)
            .collect()
    );

    // task_b and task_c claimed after task_a verified; task_d claimed after both task_b & task_c verified.
    assert!(lock_heights["task_b"] > verified_heights["task_a"]);
    assert!(lock_heights["task_c"] > verified_heights["task_a"]);
    assert!(lock_heights["task_d"] > verified_heights["task_b"]);
    assert!(lock_heights["task_d"] > verified_heights["task_c"]);

    // 3. Verify observed execution records & parent handoffs delivered to downstream workers.
    let recorded = records.lock().expect("records lock").clone();
    assert_eq!(recorded.len(), 4);
    let by_id: BTreeMap<String, ExecutionRecord> = recorded
        .into_iter()
        .map(|rec| (rec.task_id.clone(), rec))
        .collect();

    assert!(by_id["task_a"].parent_handoff_tasks.is_empty());
    assert_eq!(
        by_id["task_b"].parent_handoff_tasks,
        BTreeSet::from(["task_a".to_string()])
    );
    assert_eq!(
        by_id["task_c"].parent_handoff_tasks,
        BTreeSet::from(["task_a".to_string()])
    );
    assert_eq!(
        by_id["task_d"].parent_handoff_tasks,
        BTreeSet::from(["task_b".to_string(), "task_c".to_string()])
    );
    assert!(by_id["task_b"].started_at >= by_id["task_a"].finished_at);
    assert!(by_id["task_c"].started_at >= by_id["task_a"].finished_at);
    assert!(by_id["task_d"].started_at >= by_id["task_b"].finished_at);
    assert!(by_id["task_d"].started_at >= by_id["task_c"].finished_at);

    // 4. Verify all task worktrees were cleaned up.
    for task_id in ["task_a", "task_b", "task_c", "task_d"] {
        assert!(
            !repo_dir
                .join(".worktrees")
                .join(format!("wt-{task_id}"))
                .exists(),
            "worktree for {task_id} must be cleaned up"
        );
    }

    // 5. Verify meta.ledger contains the sealed MetaAnchor matching final_tip_hash.
    let anchors = read_meta_anchors(&meta_ledger_path).expect("read meta.ledger");
    assert_eq!(anchors.len(), 1);
    assert_eq!(anchors[0].blueprint_hash, instructions_hash);
    assert_eq!(anchors[0].final_tip_hash, final_sealed_tip_hash);

    coordinator.shutdown().expect("shutdown coordinator");
    oracle.shutdown().expect("shutdown oracle");
    sequencer.shutdown().expect("shutdown sequencer");
}
