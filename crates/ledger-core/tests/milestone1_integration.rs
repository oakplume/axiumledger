use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ledger_core::{apply_block, LedgerState, RejectReason, TaskStatus, WorkflowPhase};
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
    append_and_apply(
        &mut writer,
        &mut live_state,
        &auditor,
        200,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: [0x02; 32],
            audit_report_hash: [0x03; 32],
        },
    );
    append_and_apply(
        &mut writer,
        &mut live_state,
        &human,
        300,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![FileHash {
                path: "specs/core.rs".to_string(),
                blake3: [0x04; 32],
            }],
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
