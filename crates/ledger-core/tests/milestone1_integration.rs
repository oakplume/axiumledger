use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ledger_core::{
    apply_block, compute_blueprint_manifest_hash, LedgerState, RejectReason, TaskStatus,
    WorkflowPhase, MAX_LEASE_DURATION_NS,
};
use ledger_proto::{
    sign_block, AgentRole, BoardPostKind, FileHash, FrameReader, FrameWriter, PubKey32, SigningKey,
    TaskNode, Tx,
};

struct TempLedgerFile(PathBuf);

impl TempLedgerFile {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "verus_harness_{label}_{}_{nanos}.ledger",
            std::process::id()
        ));
        Self(path)
    }
}

impl Drop for TempLedgerFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn pubkey(key: &SigningKey) -> PubKey32 {
    key.verifying_key().to_bytes()
}

fn append_and_apply(
    writer: &mut FrameWriter,
    state: &mut LedgerState,
    key: &SigningKey,
    timestamp_ns: i64,
    tx: Tx,
) {
    let block = sign_block(key, state.height, state.tip_hash, timestamp_ns, tx)
        .expect("block signing succeeds");
    apply_block(state, &block).expect("valid block must apply");
    writer
        .append_block(&block)
        .expect("frame append must succeed");
}

#[test]
fn end_to_end_framed_replay_with_crash_tail_recovery() {
    let ledger_file = TempLedgerFile::new("m1_e2e");
    let mut writer = FrameWriter::open(&ledger_file.0).expect("open ledger writer");

    let human = SigningKey::from_bytes(&[11u8; 32]);
    let auditor = SigningKey::from_bytes(&[12u8; 32]);
    let oracle = SigningKey::from_bytes(&[13u8; 32]);
    let coordinator = SigningKey::from_bytes(&[14u8; 32]);
    let worker_a = SigningKey::from_bytes(&[15u8; 32]);
    let worker_b = SigningKey::from_bytes(&[16u8; 32]);

    let mut live_state = LedgerState::new(pubkey(&human));

    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        100,
        Tx::IntentSubmitted {
            instructions_hash: [0x01; 32],
            external_auditor_pubkey: pubkey(&auditor),
            oracle_pubkey: pubkey(&oracle),
            coordinator_pubkey: pubkey(&coordinator),
        },
    );
    let core_manifest = vec![FileHash {
        path: "specs/core.rs".to_string(),
        blake3: [0x04; 32],
    }];
    append_and_apply(
        &mut writer,
        &mut live_state,
        &auditor,
        200,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&core_manifest),
            audit_report_hash: [0x03; 32],
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        300,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: core_manifest,
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        400,
        Tx::DagConfirmed {
            tasks: vec![
                TaskNode {
                    id: "task_a".to_string(),
                    target_module: "mod_a".to_string(),
                    depends_on: vec![],
                },
                TaskNode {
                    id: "task_b".to_string(),
                    target_module: "mod_b".to_string(),
                    depends_on: vec!["task_a".to_string()],
                },
                TaskNode {
                    id: "task_c".to_string(),
                    target_module: "mod_c".to_string(),
                    depends_on: vec!["task_a".to_string()],
                },
                TaskNode {
                    id: "task_d".to_string(),
                    target_module: "mod_d".to_string(),
                    depends_on: vec!["task_b".to_string(), "task_c".to_string()],
                },
            ],
        },
    );

    append_and_apply(
        &mut writer,
        &mut live_state,
        &coordinator,
        450,
        Tx::AgentRegister {
            worker_pubkey: pubkey(&worker_a),
            role: AgentRole::Worker,
            model_tier: "standard".to_string(),
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &worker_a,
        500,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 900,
        },
    );

    // ACID double-lock collision is rejected without mutating state or appending to the log.
    let competing_lock = sign_block(
        &worker_b,
        live_state.height,
        live_state.tip_hash,
        505,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_000,
        },
    )
    .expect("sign competing lock");
    assert_eq!(
        apply_block(&mut live_state, &competing_lock),
        Err(RejectReason::InvalidTaskStatus {
            task_id: "task_a".to_string(),
            expected: TaskStatus::Ready,
            actual: TaskStatus::Locked,
        })
    );

    // Lease expiry returns task_a to Ready so worker_b can claim and complete it.
    append_and_apply(
        &mut writer,
        &mut live_state,
        &coordinator,
        901,
        Tx::LeaseExpire {
            task_id: "task_a".to_string(),
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &worker_b,
        910,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_500,
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &worker_a,
        915,
        Tx::BoardPost {
            task_id: "task_a".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: [0xAA; 32],
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &worker_b,
        920,
        Tx::ProofCandidate {
            task_id: "task_a".to_string(),
            base_commit_hash: "base_a_v1".to_string(),
            git_commit_hash: "commit_a_v1".to_string(),
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &oracle,
        930,
        Tx::ProofVerified {
            task_id: "task_a".to_string(),
            git_commit_hash: "commit_a_v1".to_string(),
            artifact_hash: [0xAB; 32],
        },
    );

    // Split task_b into task_b_1 -> task_b_2 and complete all remaining tasks.
    append_and_apply(
        &mut writer,
        &mut live_state,
        &coordinator,
        1_000,
        Tx::TaskSplit {
            parent_task_id: "task_b".to_string(),
            subtasks: vec![
                TaskNode {
                    id: "task_b_1".to_string(),
                    target_module: "mod_b".to_string(),
                    depends_on: vec![],
                },
                TaskNode {
                    id: "task_b_2".to_string(),
                    target_module: "mod_b".to_string(),
                    depends_on: vec!["task_b_1".to_string()],
                },
            ],
        },
    );

    for (idx, task_id) in ["task_b_1", "task_b_2", "task_c", "task_d"]
        .iter()
        .enumerate()
    {
        let ts = 1_100 + (idx as i64) * 100;
        let commit = format!("commit_{task_id}");
        append_and_apply(
            &mut writer,
            &mut live_state,
            &worker_a,
            ts,
            Tx::LockClaim {
                task_id: (*task_id).to_string(),
                lease_until_ns: ts + 80,
            },
        );
        append_and_apply(
            &mut writer,
            &mut live_state,
            &worker_a,
            ts + 10,
            Tx::ProofCandidate {
                task_id: (*task_id).to_string(),
                base_commit_hash: format!("base_{task_id}"),
                git_commit_hash: commit.clone(),
            },
        );
        append_and_apply(
            &mut writer,
            &mut live_state,
            &oracle,
            ts + 20,
            Tx::ProofVerified {
                task_id: (*task_id).to_string(),
                git_commit_hash: commit,
                artifact_hash: [0xCC; 32],
            },
        );
    }

    assert_eq!(
        live_state.phase,
        WorkflowPhase::AwaitingExternalVerification
    );

    append_and_apply(
        &mut writer,
        &mut live_state,
        &auditor,
        2_000,
        Tx::WorkVerified {
            final_commit_hash: "commit_final".to_string(),
            test_report_hash: [0xDD; 32],
        },
    );
    let seal_tip = live_state.tip_hash;
    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        2_100,
        Tx::BlueprintSealed {
            final_tip_hash: seal_tip,
        },
    );
    assert_eq!(live_state.phase, WorkflowPhase::Sealed);

    // Append a simulated mid-write crash tail to the ledger file and recover cleanly.
    drop(writer);
    let mut raw = OpenOptions::new()
        .append(true)
        .open(&ledger_file.0)
        .expect("reopen ledger for crash simulation");
    raw.write_all(&[0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02])
        .expect("write truncated tail");
    raw.sync_data().expect("sync truncated tail");
    drop(raw);

    let recovered_blocks =
        FrameReader::read_all_and_recover(&ledger_file.0).expect("recover valid blocks");
    assert_eq!(recovered_blocks.len() as u64, live_state.height);

    let mut replayed_state = LedgerState::new(pubkey(&human));
    for block in &recovered_blocks {
        apply_block(&mut replayed_state, block).expect("replayed block must apply");
    }

    assert_eq!(replayed_state, live_state);
}

#[test]
fn end_to_end_v2_revision_and_work_rejection_replay() {
    let ledger_file = TempLedgerFile::new("v2_revisions");
    let mut writer = FrameWriter::open(&ledger_file.0).expect("open ledger writer");

    let human = SigningKey::from_bytes(&[21u8; 32]);
    let auditor = SigningKey::from_bytes(&[22u8; 32]);
    let oracle = SigningKey::from_bytes(&[23u8; 32]);
    let coordinator = SigningKey::from_bytes(&[24u8; 32]);
    let worker = SigningKey::from_bytes(&[25u8; 32]);

    let mut live_state = LedgerState::new(pubkey(&human));

    // Gate 1 -> Gate 2 rejection -> revision -> Gate 2 validation.
    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        100,
        Tx::IntentSubmitted {
            instructions_hash: [0x10; 32],
            external_auditor_pubkey: pubkey(&auditor),
            oracle_pubkey: pubkey(&oracle),
            coordinator_pubkey: pubkey(&coordinator),
        },
    );
    let genesis_hash = live_state
        .genesis_block_hash
        .expect("genesis_block_hash set at height 0");

    append_and_apply(
        &mut writer,
        &mut live_state,
        &auditor,
        200,
        Tx::BlueprintRejected {
            audit_report_hash: [0x20; 32],
        },
    );
    assert_eq!(live_state.phase, WorkflowPhase::AwaitingBlueprintRevision);

    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        300,
        Tx::IntentSubmitted {
            instructions_hash: [0x11; 32],
            external_auditor_pubkey: pubkey(&auditor),
            oracle_pubkey: pubkey(&oracle),
            coordinator_pubkey: pubkey(&coordinator),
        },
    );
    assert_eq!(live_state.genesis_block_hash, Some(genesis_hash));

    let manifest = vec![
        FileHash {
            path: "specs/z.rs".to_string(),
            blake3: [0x31; 32],
        },
        FileHash {
            path: "specs/a.rs".to_string(),
            blake3: [0x32; 32],
        },
    ];
    append_and_apply(
        &mut writer,
        &mut live_state,
        &auditor,
        400,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&manifest),
            audit_report_hash: [0x22; 32],
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        500,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: manifest.clone(),
        },
    );
    assert_eq!(
        live_state.blueprint_manifest_hash,
        Some(compute_blueprint_manifest_hash(&manifest))
    );

    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        600,
        Tx::DagConfirmed {
            tasks: vec![
                TaskNode {
                    id: "t1".to_string(),
                    target_module: "m1".to_string(),
                    depends_on: vec![],
                },
                TaskNode {
                    id: "t2".to_string(),
                    target_module: "m2".to_string(),
                    depends_on: vec!["t1".to_string()],
                },
            ],
        },
    );

    // Complete t1 and t2 within bounded lease duration.
    for (task_id, ts) in [("t1", 700), ("t2", 800)] {
        append_and_apply(
            &mut writer,
            &mut live_state,
            &worker,
            ts,
            Tx::LockClaim {
                task_id: task_id.to_string(),
                lease_until_ns: ts + MAX_LEASE_DURATION_NS,
            },
        );
        append_and_apply(
            &mut writer,
            &mut live_state,
            &worker,
            ts + 10,
            Tx::ProofCandidate {
                task_id: task_id.to_string(),
                base_commit_hash: format!("base_{task_id}"),
                git_commit_hash: format!("head_{task_id}"),
            },
        );
        append_and_apply(
            &mut writer,
            &mut live_state,
            &oracle,
            ts + 20,
            Tx::ProofVerified {
                task_id: task_id.to_string(),
                git_commit_hash: format!("head_{task_id}"),
                artifact_hash: [0x44; 32],
            },
        );
    }
    assert_eq!(
        live_state.phase,
        WorkflowPhase::AwaitingExternalVerification
    );

    // Gate 5a rejection reopens t1 and re-blocks dependent t2.
    append_and_apply(
        &mut writer,
        &mut live_state,
        &auditor,
        1_000,
        Tx::WorkRejected {
            test_report_hash: [0x50; 32],
            reopen_tasks: vec!["t1".to_string()],
        },
    );
    assert_eq!(live_state.phase, WorkflowPhase::AutonomousExecution);
    assert_eq!(live_state.tasks["t1"].status, TaskStatus::Ready);
    assert_eq!(live_state.tasks["t1"].retry_count, 1);
    assert_eq!(live_state.tasks["t2"].status, TaskStatus::Blocked);

    // Re-complete t1 and t2, verify, and seal.
    for (task_id, ts) in [("t1", 1_100), ("t2", 1_200)] {
        append_and_apply(
            &mut writer,
            &mut live_state,
            &worker,
            ts,
            Tx::LockClaim {
                task_id: task_id.to_string(),
                lease_until_ns: ts + 500,
            },
        );
        append_and_apply(
            &mut writer,
            &mut live_state,
            &worker,
            ts + 10,
            Tx::ProofCandidate {
                task_id: task_id.to_string(),
                base_commit_hash: format!("base2_{task_id}"),
                git_commit_hash: format!("head2_{task_id}"),
            },
        );
        append_and_apply(
            &mut writer,
            &mut live_state,
            &oracle,
            ts + 20,
            Tx::ProofVerified {
                task_id: task_id.to_string(),
                git_commit_hash: format!("head2_{task_id}"),
                artifact_hash: [0x55; 32],
            },
        );
    }

    append_and_apply(
        &mut writer,
        &mut live_state,
        &auditor,
        1_300,
        Tx::WorkVerified {
            final_commit_hash: "final_commit".to_string(),
            test_report_hash: [0x60; 32],
        },
    );
    let final_tip = live_state.tip_hash;
    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        1_400,
        Tx::BlueprintSealed {
            final_tip_hash: final_tip,
        },
    );
    drop(writer);

    let recovered =
        FrameReader::read_all_and_recover(&ledger_file.0).expect("recover framed blocks");
    let mut replayed = LedgerState::new(pubkey(&human));
    for block in &recovered {
        apply_block(&mut replayed, block).expect("replay block");
    }
    assert_eq!(replayed, live_state);
    assert_eq!(replayed.phase, WorkflowPhase::Sealed);
}
