//! Milestone 2 concurrency gate:
//! 16 concurrent threads racing to lock 50 DAG nodes over `nng` with zero double-locks,
//! exact state recovery after server restart, and `meta.ledger` sealing verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use ledger_core::{compute_blueprint_manifest_hash, TaskStatus, WorkflowPhase};
use ledger_proto::{
    agent_uuid_from_pubkey, sign_block, AgentUuid, FileHash, SigningKey, TaskNode, Tx,
    GENESIS_PREV_HASH,
};
use ledgerd::{
    read_meta_anchors, LedgerClient, MetaAnchor, ProposeResponse, SequencerConfig, SequencerServer,
};

const WORKER_COUNT: usize = 16;
const TASK_COUNT: usize = 50;

static IT_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    dir: PathBuf,
    id: u64,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let id = IT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("ledgerd-it-{pid}-{id}-{label}"));
        fs::create_dir_all(&dir).expect("create integration test dir");
        Self { dir, id }
    }

    fn ledger_path(&self) -> PathBuf {
        self.dir.join("blueprint.ledger")
    }

    fn meta_path(&self) -> PathBuf {
        self.dir.join("meta.ledger")
    }

    fn propose_addr(&self) -> String {
        format!(
            "ipc://verus-harness-it-{}-{}-propose",
            std::process::id(),
            self.id
        )
    }

    fn tip_addr(&self) -> String {
        format!(
            "ipc://verus-harness-it-{}-{}-tip",
            std::process::id(),
            self.id
        )
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn submit_and_ack(
    client: &LedgerClient,
    signer: &SigningKey,
    height: &mut u64,
    tip: &mut [u8; 32],
    timestamp_ns: i64,
    tx: Tx,
) -> [u8; 32] {
    let block = sign_block(signer, *height, *tip, timestamp_ns, tx).expect("sign block");
    match client.propose_block(*tip, block).expect("propose block") {
        ProposeResponse::Ack {
            height: ack_h,
            block_hash,
        } => {
            assert_eq!(ack_h, *height);
            *height += 1;
            *tip = block_hash;
            block_hash
        }
        other => panic!("expected Ack, got {other:?}"),
    }
}

#[test]
fn sixteen_threads_race_to_lock_fifty_dag_nodes_with_zero_double_locks_and_recovery() {
    let tmp = TempWorkspace::new("concurrency-16x50");
    let human = key_from_seed(1);
    let auditor = key_from_seed(2);
    let oracle = key_from_seed(3);
    let coordinator = key_from_seed(4);

    let config = SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    };

    let server = SequencerServer::start(config.clone()).expect("start sequencer");
    let setup_client = LedgerClient::connect(server.propose_addr()).expect("connect setup client");

    let mut height = 0u64;
    let mut tip = GENESIS_PREV_HASH;
    let instructions_hash = [0xab; 32];

    // Advance through Gates 1-4 so 50 independent DAG nodes are READY.
    let genesis_hash = submit_and_ack(
        &setup_client,
        &human,
        &mut height,
        &mut tip,
        1_000,
        Tx::IntentSubmitted {
            instructions_hash,
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
    );
    let frozen_manifest = vec![FileHash {
        path: "specs/verified.rs".to_string(),
        blake3: [0x22; 32],
    }];
    let expected_manifest_hash = compute_blueprint_manifest_hash(&frozen_manifest);
    submit_and_ack(
        &setup_client,
        &auditor,
        &mut height,
        &mut tip,
        2_000,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: expected_manifest_hash,
            audit_report_hash: [0x12; 32],
        },
    );
    submit_and_ack(
        &setup_client,
        &human,
        &mut height,
        &mut tip,
        3_000,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: frozen_manifest,
        },
    );

    let tasks: Vec<TaskNode> = (0..TASK_COUNT)
        .map(|i| TaskNode {
            id: format!("node-{i:02}"),
            target_module: format!("crates/mod_{i:02}"),
            depends_on: vec![],
        })
        .collect();

    submit_and_ack(
        &setup_client,
        &human,
        &mut height,
        &mut tip,
        4_000,
        Tx::DagConfirmed { tasks },
    );

    // Spawn 16 concurrent worker threads racing to lock all 50 DAG nodes.
    let barrier = Arc::new(Barrier::new(WORKER_COUNT));
    let winners: Arc<Mutex<BTreeMap<String, AgentUuid>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let propose_addr = server.propose_addr().to_string();

    let mut handles = Vec::with_capacity(WORKER_COUNT);
    for worker_idx in 0..WORKER_COUNT {
        let barrier = Arc::clone(&barrier);
        let winners = Arc::clone(&winners);
        let addr = propose_addr.clone();

        handles.push(thread::spawn(move || {
            let worker_key = key_from_seed(100 + worker_idx as u8);
            let worker_uuid = agent_uuid_from_pubkey(&worker_key.verifying_key().to_bytes());
            let client = LedgerClient::connect(&addr).expect("worker connect");

            barrier.wait();

            loop {
                let (cur_height, cur_tip, ready_tasks) =
                    match client.get_state().expect("get_state") {
                        ProposeResponse::StateSnapshot {
                            height,
                            tip_hash,
                            tasks,
                            ..
                        } => {
                            let ready: Vec<String> = tasks
                                .into_iter()
                                .filter(|t| t.status == TaskStatus::Ready)
                                .map(|t| t.id)
                                .collect();
                            (height, tip_hash, ready)
                        }
                        other => panic!("unexpected response: {other:?}"),
                    };

                if ready_tasks.is_empty() {
                    break;
                }

                // Deterministic per-worker rotation so threads heavily contend on overlapping tasks.
                let target_task = &ready_tasks[worker_idx % ready_tasks.len()];
                let ts = 10_000 + cur_height as i64;
                let block = sign_block(
                    &worker_key,
                    cur_height,
                    cur_tip,
                    ts,
                    Tx::LockClaim {
                        task_id: target_task.clone(),
                        lease_until_ns: ts + 60_000,
                    },
                )
                .expect("sign lock claim");

                if let ProposeResponse::Ack { .. } =
                    client.propose_block(cur_tip, block).expect("propose lock")
                {
                    let mut map = winners.lock().expect("lock winners");
                    let previous = map.insert(target_task.clone(), worker_uuid);
                    assert!(
                        previous.is_none(),
                        "DOUBLE LOCK DETECTED on task {target_task}"
                    );
                }
            }
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread must not panic");
    }

    let recorded_winners = winners.lock().expect("lock winners").clone();
    assert_eq!(
        recorded_winners.len(),
        TASK_COUNT,
        "all 50 tasks must be locked exactly once"
    );

    // Verify ledger state before restart matches winners 1:1.
    let pre_restart_snapshot = setup_client.get_state().expect("pre-restart state");
    let (pre_height, pre_tip, pre_tasks) = match pre_restart_snapshot {
        ProposeResponse::StateSnapshot {
            phase,
            height,
            tip_hash,
            tasks,
            ..
        } => {
            assert_eq!(phase, WorkflowPhase::AutonomousExecution);
            assert_eq!(height, 4 + TASK_COUNT as u64);
            (height, tip_hash, tasks)
        }
        other => panic!("unexpected snapshot: {other:?}"),
    };

    assert_eq!(pre_tasks.len(), TASK_COUNT);
    for task in &pre_tasks {
        assert_eq!(task.status, TaskStatus::Locked);
        assert_eq!(task.locked_by, recorded_winners.get(&task.id).copied());
    }

    // Verify committed block log contains exactly 50 unique LockClaim blocks.
    let all_blocks = setup_client.get_blocks(0).expect("get all blocks");
    assert_eq!(all_blocks.len(), pre_height as usize);
    let mut locked_ids = BTreeSet::new();
    for block in &all_blocks {
        if let Tx::LockClaim { task_id, .. } = &block.tx {
            assert!(
                locked_ids.insert(task_id.clone()),
                "duplicate LockClaim committed for {task_id}"
            );
        }
    }
    assert_eq!(locked_ids.len(), TASK_COUNT);

    // Shut down and restart ledgerd to verify exact state recovery from disk.
    server.shutdown().expect("shutdown server");

    let restarted = SequencerServer::start(config.clone()).expect("restart sequencer");
    let client = LedgerClient::connect(restarted.propose_addr()).expect("reconnect");
    let post_restart_snapshot = client.get_state().expect("post-restart state");
    let (mut cur_height, mut cur_tip, post_tasks) = match post_restart_snapshot {
        ProposeResponse::StateSnapshot {
            phase,
            height,
            tip_hash,
            tasks,
            ..
        } => {
            assert_eq!(phase, WorkflowPhase::AutonomousExecution);
            assert_eq!(height, pre_height);
            assert_eq!(tip_hash, pre_tip);
            (height, tip_hash, tasks)
        }
        other => panic!("unexpected post-restart snapshot: {other:?}"),
    };
    assert_eq!(
        post_tasks, pre_tasks,
        "recovered state must match pre-restart state exactly"
    );

    // Complete all 50 tasks, run Gate 5a + Gate 5b, and verify meta.ledger sealing.
    let worker_keys: BTreeMap<AgentUuid, SigningKey> = (0..WORKER_COUNT)
        .map(|i| {
            let key = key_from_seed(100 + i as u8);
            let uuid = agent_uuid_from_pubkey(&key.verifying_key().to_bytes());
            (uuid, key)
        })
        .collect();

    for (idx, task) in post_tasks.iter().enumerate() {
        let owner_uuid = task.locked_by.expect("task must have lock owner");
        let owner_key = worker_keys.get(&owner_uuid).expect("owner key");
        let commit = format!("commit-{idx:02}");
        submit_and_ack(
            &client,
            owner_key,
            &mut cur_height,
            &mut cur_tip,
            100_000 + idx as i64 * 2,
            Tx::ProofCandidate {
                task_id: task.id.clone(),
                base_commit_hash: "base-main".to_string(),
                git_commit_hash: commit.clone(),
            },
        );
        submit_and_ack(
            &client,
            &oracle,
            &mut cur_height,
            &mut cur_tip,
            100_001 + idx as i64 * 2,
            Tx::ProofVerified {
                task_id: task.id.clone(),
                git_commit_hash: commit,
                artifact_hash: [idx as u8; 32],
            },
        );
    }

    submit_and_ack(
        &client,
        &auditor,
        &mut cur_height,
        &mut cur_tip,
        200_000,
        Tx::WorkVerified {
            final_commit_hash: "final-commit".to_string(),
            test_report_hash: [0xee; 32],
        },
    );

    let seal_ts = 200_500;
    let pre_seal_tip = cur_tip;
    let final_tip = submit_and_ack(
        &client,
        &human,
        &mut cur_height,
        &mut cur_tip,
        seal_ts,
        Tx::BlueprintSealed {
            final_tip_hash: pre_seal_tip,
        },
    );

    let anchors = read_meta_anchors(&config.meta_ledger_path).expect("read meta.ledger");
    assert_eq!(
        anchors,
        vec![MetaAnchor {
            genesis_hash,
            blueprint_manifest_hash: expected_manifest_hash,
            final_tip_hash: final_tip,
            sealed_at_ns: seal_ts,
        }]
    );

    restarted.shutdown().expect("shutdown restarted server");
}
