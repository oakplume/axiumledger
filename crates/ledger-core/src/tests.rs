use ledger_proto::{
    agent_uuid_from_pubkey, sign_block, AgentRole, Block, BoardPostKind, FileHash, Hash32,
    PubKey32, SigningKey, TaskNode, Tx,
};

use crate::{
    apply_block, supported_protocol_version, LedgerState, RejectReason, TaskStatus, WorkflowPhase,
};

struct TestKeys {
    human: SigningKey,
    auditor: SigningKey,
    oracle: SigningKey,
    coordinator: SigningKey,
    worker_a: SigningKey,
    worker_b: SigningKey,
}

impl TestKeys {
    fn new() -> Self {
        Self {
            human: SigningKey::from_bytes(&[1u8; 32]),
            auditor: SigningKey::from_bytes(&[2u8; 32]),
            oracle: SigningKey::from_bytes(&[3u8; 32]),
            coordinator: SigningKey::from_bytes(&[4u8; 32]),
            worker_a: SigningKey::from_bytes(&[5u8; 32]),
            worker_b: SigningKey::from_bytes(&[6u8; 32]),
        }
    }

    fn pubkey(key: &SigningKey) -> PubKey32 {
        key.verifying_key().to_bytes()
    }
}

fn hash(byte: u8) -> Hash32 {
    [byte; 32]
}

fn make_block(state: &LedgerState, key: &SigningKey, timestamp_ns: i64, tx: Tx) -> Block {
    sign_block(key, state.height, state.tip_hash, timestamp_ns, tx).expect("sign_block succeeds")
}

fn apply_ok(state: &mut LedgerState, key: &SigningKey, timestamp_ns: i64, tx: Tx) {
    let block = make_block(state, key, timestamp_ns, tx);
    apply_block(state, &block).expect("block should apply");
}

fn assert_rejected_atomically(state: &mut LedgerState, block: &Block) -> RejectReason {
    let snapshot = state.clone();
    let err = apply_block(state, block).expect_err("block should be rejected");
    assert_eq!(*state, snapshot, "rejected block must not mutate state");
    assert!(!err.to_string().is_empty());
    err
}

fn diamond_dag() -> Vec<TaskNode> {
    vec![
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
    ]
}

fn setup_autonomous_state(keys: &TestKeys, tasks: Vec<TaskNode>) -> LedgerState {
    let mut state = LedgerState::new(TestKeys::pubkey(&keys.human));

    apply_ok(
        &mut state,
        &keys.human,
        100,
        Tx::IntentSubmitted {
            instructions_hash: hash(0x10),
            external_auditor_pubkey: TestKeys::pubkey(&keys.auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );
    apply_ok(
        &mut state,
        &keys.auditor,
        200,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: hash(0x20),
            audit_report_hash: hash(0x21),
        },
    );
    apply_ok(
        &mut state,
        &keys.human,
        300,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![FileHash {
                path: "specs/invariants.rs".to_string(),
                blake3: hash(0x30),
            }],
        },
    );
    apply_ok(&mut state, &keys.human, 400, Tx::DagConfirmed { tasks });
    state
}

#[test]
fn protocol_version_matches_proto() {
    assert_eq!(supported_protocol_version(), ledger_proto::PROTOCOL_VERSION);
}

#[test]
fn full_five_gate_diamond_lifecycle_and_seal() {
    let keys = TestKeys::new();
    let mut state = setup_autonomous_state(&keys, diamond_dag());

    assert_eq!(state.phase, WorkflowPhase::AutonomousExecution);
    assert_eq!(state.height, 4);
    assert_eq!(state.instructions_hash, Some(hash(0x10)));
    assert_eq!(state.frozen_spec_manifest.len(), 1);

    let ready_ids: Vec<&str> = state.ready_tasks().iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ready_ids, vec!["task_a"]);

    // Register worker_a via coordinator and worker_b via human.
    apply_ok(
        &mut state,
        &keys.coordinator,
        410,
        Tx::AgentRegister {
            worker_pubkey: TestKeys::pubkey(&keys.worker_a),
            role: AgentRole::Worker,
            model_tier: "standard".to_string(),
        },
    );
    apply_ok(
        &mut state,
        &keys.human,
        420,
        Tx::AgentRegister {
            worker_pubkey: TestKeys::pubkey(&keys.worker_b),
            role: AgentRole::Worker,
            model_tier: "frontier".to_string(),
        },
    );
    assert_eq!(state.registered_agents.len(), 2);

    // Complete task_a.
    apply_ok(
        &mut state,
        &keys.worker_a,
        500,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_000,
        },
    );
    apply_ok(
        &mut state,
        &keys.worker_a,
        510,
        Tx::BoardPost {
            task_id: "task_a".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: hash(0xAA),
        },
    );
    assert_eq!(state.swarm_board.len(), 1);
    assert_eq!(
        state.swarm_board[0].signer_uuid,
        agent_uuid_from_pubkey(&TestKeys::pubkey(&keys.worker_a))
    );

    apply_ok(
        &mut state,
        &keys.worker_a,
        520,
        Tx::ProofCandidate {
            task_id: "task_a".to_string(),
            git_commit_hash: "commit_a".to_string(),
        },
    );
    apply_ok(
        &mut state,
        &keys.oracle,
        530,
        Tx::ProofVerified {
            task_id: "task_a".to_string(),
            git_commit_hash: "commit_a".to_string(),
            artifact_hash: hash(0xA1),
        },
    );

    // task_b and task_c are now Ready; task_d is still Blocked.
    let ready_ids: Vec<&str> = state.ready_tasks().iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ready_ids, vec!["task_b", "task_c"]);
    assert_eq!(state.tasks["task_d"].status, TaskStatus::Blocked);

    // Complete task_b and task_c in parallel.
    for (task_id, worker, commit, ts) in [
        ("task_b", &keys.worker_a, "commit_b", 600),
        ("task_c", &keys.worker_b, "commit_c", 650),
    ] {
        apply_ok(
            &mut state,
            worker,
            ts,
            Tx::LockClaim {
                task_id: task_id.to_string(),
                lease_until_ns: ts + 500,
            },
        );
        apply_ok(
            &mut state,
            worker,
            ts + 10,
            Tx::ProofCandidate {
                task_id: task_id.to_string(),
                git_commit_hash: commit.to_string(),
            },
        );
        apply_ok(
            &mut state,
            &keys.oracle,
            ts + 20,
            Tx::ProofVerified {
                task_id: task_id.to_string(),
                git_commit_hash: commit.to_string(),
                artifact_hash: hash(0xB1),
            },
        );
    }

    // task_d is now unlocked.
    assert_eq!(state.tasks["task_d"].status, TaskStatus::Ready);
    assert_eq!(state.phase, WorkflowPhase::AutonomousExecution);

    // Complete task_d -> auto-transition to AwaitingExternalVerification.
    apply_ok(
        &mut state,
        &keys.worker_a,
        800,
        Tx::LockClaim {
            task_id: "task_d".to_string(),
            lease_until_ns: 1_500,
        },
    );
    apply_ok(
        &mut state,
        &keys.worker_a,
        810,
        Tx::ProofCandidate {
            task_id: "task_d".to_string(),
            git_commit_hash: "commit_d".to_string(),
        },
    );
    apply_ok(
        &mut state,
        &keys.oracle,
        820,
        Tx::ProofVerified {
            task_id: "task_d".to_string(),
            git_commit_hash: "commit_d".to_string(),
            artifact_hash: hash(0xD1),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingExternalVerification);

    // Gate 5a: WorkVerified by auditor.
    apply_ok(
        &mut state,
        &keys.auditor,
        900,
        Tx::WorkVerified {
            final_commit_hash: "commit_final".to_string(),
            test_report_hash: hash(0xF0),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingSeal);

    // Gate 5b: BlueprintSealed with wrong tip hash fails.
    let bad_seal = make_block(
        &state,
        &keys.human,
        910,
        Tx::BlueprintSealed {
            final_tip_hash: hash(0xFF),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_seal),
        RejectReason::FinalTipHashMismatch
    );

    // Gate 5b: BlueprintSealed with exact tip hash succeeds.
    let tip = state.tip_hash;
    apply_ok(
        &mut state,
        &keys.human,
        920,
        Tx::BlueprintSealed {
            final_tip_hash: tip,
        },
    );
    assert_eq!(state.phase, WorkflowPhase::Sealed);

    // Any block after Sealed is rejected.
    let post_seal = make_block(
        &state,
        &keys.human,
        930,
        Tx::BlueprintSealed {
            final_tip_hash: state.tip_hash,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &post_seal),
        RejectReason::LedgerSealed
    );
}

#[test]
fn rejects_forged_signature_bad_height_and_stale_prev_hash() {
    let keys = TestKeys::new();
    let mut state = LedgerState::new(TestKeys::pubkey(&keys.human));

    let tx = Tx::IntentSubmitted {
        instructions_hash: hash(1),
        external_auditor_pubkey: TestKeys::pubkey(&keys.auditor),
        oracle_pubkey: TestKeys::pubkey(&keys.oracle),
        coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
    };

    // Forged signature.
    let mut forged = make_block(&state, &keys.human, 10, tx.clone());
    forged.signature[0] ^= 0xFF;
    assert!(matches!(
        assert_rejected_atomically(&mut state, &forged),
        RejectReason::InvalidSignature(_)
    ));

    // Wrong height.
    let wrong_height = sign_block(&keys.human, 1, state.tip_hash, 10, tx.clone()).unwrap();
    assert_eq!(
        assert_rejected_atomically(&mut state, &wrong_height),
        RejectReason::HeightMismatch {
            expected: 0,
            actual: 1
        }
    );

    // Stale prev_hash.
    let stale_prev = sign_block(&keys.human, 0, hash(0x99), 10, tx).unwrap();
    assert_eq!(
        assert_rejected_atomically(&mut state, &stale_prev),
        RejectReason::PrevHashMismatch
    );
}

#[test]
fn rejects_phase_skipping_and_unauthorized_signers() {
    let keys = TestKeys::new();
    let mut state = LedgerState::new(TestKeys::pubkey(&keys.human));

    // Non-human cannot submit intent.
    let bad_intent = make_block(
        &state,
        &keys.auditor,
        10,
        Tx::IntentSubmitted {
            instructions_hash: hash(1),
            external_auditor_pubkey: TestKeys::pubkey(&keys.auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_intent),
        RejectReason::UnauthorizedSigner
    );

    // Cannot skip Gate 1.
    let skip_to_audit = make_block(
        &state,
        &keys.auditor,
        10,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: hash(2),
            audit_report_hash: hash(3),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &skip_to_audit),
        RejectReason::InvalidPhase {
            expected: WorkflowPhase::AwaitingBlueprintAudit,
            actual: WorkflowPhase::Uninitialized,
        }
    );

    // Advance to AwaitingBlueprintAudit.
    apply_ok(
        &mut state,
        &keys.human,
        10,
        Tx::IntentSubmitted {
            instructions_hash: hash(1),
            external_auditor_pubkey: TestKeys::pubkey(&keys.auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );

    // Non-auditor cannot validate blueprint.
    let wrong_auditor = make_block(
        &state,
        &keys.human,
        20,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: hash(2),
            audit_report_hash: hash(3),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &wrong_auditor),
        RejectReason::UnauthorizedSigner
    );

    // Cannot lock before Gate 4.
    let early_lock = make_block(
        &state,
        &keys.worker_a,
        20,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 100,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &early_lock),
        RejectReason::InvalidPhase {
            expected: WorkflowPhase::AutonomousExecution,
            actual: WorkflowPhase::AwaitingBlueprintAudit,
        }
    );

    // Advance to AwaitingBlueprintConfirm and test unauthorized confirm.
    apply_ok(
        &mut state,
        &keys.auditor,
        20,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: hash(2),
            audit_report_hash: hash(3),
        },
    );
    let bad_confirm = make_block(
        &state,
        &keys.coordinator,
        30,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_confirm),
        RejectReason::UnauthorizedSigner
    );

    // Advance to AwaitingDagConfirm and test unauthorized DAG confirm.
    apply_ok(
        &mut state,
        &keys.human,
        30,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![],
        },
    );
    let bad_dag_signer = make_block(
        &state,
        &keys.coordinator,
        40,
        Tx::DagConfirmed {
            tasks: diamond_dag(),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_dag_signer),
        RejectReason::UnauthorizedSigner
    );
}

#[test]
fn rejects_invalid_dags() {
    let keys = TestKeys::new();
    let mut state = LedgerState::new(TestKeys::pubkey(&keys.human));
    apply_ok(
        &mut state,
        &keys.human,
        10,
        Tx::IntentSubmitted {
            instructions_hash: hash(1),
            external_auditor_pubkey: TestKeys::pubkey(&keys.auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );
    apply_ok(
        &mut state,
        &keys.auditor,
        20,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: hash(2),
            audit_report_hash: hash(3),
        },
    );
    apply_ok(
        &mut state,
        &keys.human,
        30,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![],
        },
    );

    let invalid_dags = vec![
        // Empty DAG
        vec![],
        // Empty ID
        vec![TaskNode {
            id: "".to_string(),
            target_module: "m".to_string(),
            depends_on: vec![],
        }],
        // Duplicate ID
        vec![
            TaskNode {
                id: "a".to_string(),
                target_module: "m".to_string(),
                depends_on: vec![],
            },
            TaskNode {
                id: "a".to_string(),
                target_module: "m2".to_string(),
                depends_on: vec![],
            },
        ],
        // Self dependency
        vec![TaskNode {
            id: "a".to_string(),
            target_module: "m".to_string(),
            depends_on: vec!["a".to_string()],
        }],
        // Missing dependency
        vec![TaskNode {
            id: "a".to_string(),
            target_module: "m".to_string(),
            depends_on: vec!["nonexistent".to_string()],
        }],
        // 2-node cycle
        vec![
            TaskNode {
                id: "a".to_string(),
                target_module: "m".to_string(),
                depends_on: vec!["b".to_string()],
            },
            TaskNode {
                id: "b".to_string(),
                target_module: "m".to_string(),
                depends_on: vec!["a".to_string()],
            },
        ],
    ];

    for bad_tasks in invalid_dags {
        let block = make_block(
            &state,
            &keys.human,
            40,
            Tx::DagConfirmed { tasks: bad_tasks },
        );
        assert!(matches!(
            assert_rejected_atomically(&mut state, &block),
            RejectReason::InvalidDag(_)
        ));
    }
}

#[test]
fn acid_double_lock_lease_expire_and_proof_rejected() {
    let keys = TestKeys::new();
    let mut state = setup_autonomous_state(&keys, diamond_dag());

    // Worker cannot register agents.
    let bad_reg = make_block(
        &state,
        &keys.worker_a,
        450,
        Tx::AgentRegister {
            worker_pubkey: TestKeys::pubkey(&keys.worker_a),
            role: AgentRole::Worker,
            model_tier: "std".to_string(),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_reg),
        RejectReason::UnauthorizedSigner
    );

    // Unregistered worker cannot BoardPost; coordinator can; unknown task fails.
    let bad_post = make_block(
        &state,
        &keys.worker_a,
        460,
        Tx::BoardPost {
            task_id: "task_a".to_string(),
            kind: BoardPostKind::Progress,
            payload_hash: hash(0x55),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_post),
        RejectReason::UnauthorizedSigner
    );

    let unknown_post = make_block(
        &state,
        &keys.coordinator,
        460,
        Tx::BoardPost {
            task_id: "no_such_task".to_string(),
            kind: BoardPostKind::Blocker,
            payload_hash: hash(0x55),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unknown_post),
        RejectReason::UnknownTask("no_such_task".to_string())
    );

    // LockClaim validation: invalid lease, unknown task, blocked task.
    let bad_lease = make_block(
        &state,
        &keys.worker_a,
        500,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 500,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_lease),
        RejectReason::InvalidLease {
            lease_until_ns: 500,
            block_timestamp_ns: 500,
        }
    );

    let unknown_lock = make_block(
        &state,
        &keys.worker_a,
        500,
        Tx::LockClaim {
            task_id: "ghost".to_string(),
            lease_until_ns: 1_000,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unknown_lock),
        RejectReason::UnknownTask("ghost".to_string())
    );

    let blocked_lock = make_block(
        &state,
        &keys.worker_a,
        500,
        Tx::LockClaim {
            task_id: "task_b".to_string(),
            lease_until_ns: 1_000,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &blocked_lock),
        RejectReason::DependenciesIncomplete("task_b".to_string())
    );

    // ACID double-lock collision: worker_a locks task_a; worker_b's competing claim fails.
    apply_ok(
        &mut state,
        &keys.worker_a,
        500,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_000,
        },
    );
    let double_lock = make_block(
        &state,
        &keys.worker_b,
        505,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_200,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &double_lock),
        RejectReason::InvalidTaskStatus {
            task_id: "task_a".to_string(),
            expected: TaskStatus::Ready,
            actual: TaskStatus::Locked,
        }
    );

    // ProofCandidate checks: wrong owner, unknown task, non-locked task.
    let wrong_owner = make_block(
        &state,
        &keys.worker_b,
        510,
        Tx::ProofCandidate {
            task_id: "task_a".to_string(),
            git_commit_hash: "c1".to_string(),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &wrong_owner),
        RejectReason::LockOwnerMismatch("task_a".to_string())
    );

    let not_locked = make_block(
        &state,
        &keys.worker_a,
        510,
        Tx::ProofCandidate {
            task_id: "task_b".to_string(),
            git_commit_hash: "c1".to_string(),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &not_locked),
        RejectReason::InvalidTaskStatus {
            task_id: "task_b".to_string(),
            expected: TaskStatus::Locked,
            actual: TaskStatus::Blocked,
        }
    );

    // LeaseExpire before expiry fails; on Ready/Blocked task fails; after expiry succeeds.
    let premature_expire = make_block(
        &state,
        &keys.coordinator,
        1_000,
        Tx::LeaseExpire {
            task_id: "task_a".to_string(),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &premature_expire),
        RejectReason::LeaseNotExpired {
            task_id: "task_a".to_string(),
        }
    );

    let expire_blocked = make_block(
        &state,
        &keys.coordinator,
        2_000,
        Tx::LeaseExpire {
            task_id: "task_b".to_string(),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &expire_blocked),
        RejectReason::TaskNotLocked {
            task_id: "task_b".to_string(),
            actual: TaskStatus::Blocked,
        }
    );

    apply_ok(
        &mut state,
        &keys.coordinator,
        1_001,
        Tx::LeaseExpire {
            task_id: "task_a".to_string(),
        },
    );
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Ready);
    assert_eq!(state.tasks["task_a"].locked_by, None);

    // Re-lock, submit candidate, test oracle rejections and commit mismatches.
    apply_ok(
        &mut state,
        &keys.worker_b,
        1_100,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 2_000,
        },
    );

    // ProofVerified before PendingVerification fails.
    let early_verify = make_block(
        &state,
        &keys.oracle,
        1_110,
        Tx::ProofVerified {
            task_id: "task_a".to_string(),
            git_commit_hash: "c2".to_string(),
            artifact_hash: hash(1),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &early_verify),
        RejectReason::InvalidTaskStatus {
            task_id: "task_a".to_string(),
            expected: TaskStatus::PendingVerification,
            actual: TaskStatus::Locked,
        }
    );

    let early_reject = make_block(
        &state,
        &keys.oracle,
        1_110,
        Tx::ProofRejected {
            task_id: "task_a".to_string(),
            git_commit_hash: "c2".to_string(),
            error_log_hash: hash(2),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &early_reject),
        RejectReason::InvalidTaskStatus {
            task_id: "task_a".to_string(),
            expected: TaskStatus::PendingVerification,
            actual: TaskStatus::Locked,
        }
    );

    apply_ok(
        &mut state,
        &keys.worker_b,
        1_120,
        Tx::ProofCandidate {
            task_id: "task_a".to_string(),
            git_commit_hash: "commit_v1".to_string(),
        },
    );

    // Non-oracle cannot verify or reject.
    let non_oracle_verify = make_block(
        &state,
        &keys.worker_b,
        1_130,
        Tx::ProofVerified {
            task_id: "task_a".to_string(),
            git_commit_hash: "commit_v1".to_string(),
            artifact_hash: hash(1),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &non_oracle_verify),
        RejectReason::UnauthorizedSigner
    );

    // Commit hash mismatch fails for both ProofVerified and ProofRejected.
    let mismatch_verify = make_block(
        &state,
        &keys.oracle,
        1_130,
        Tx::ProofVerified {
            task_id: "task_a".to_string(),
            git_commit_hash: "wrong_commit".to_string(),
            artifact_hash: hash(1),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &mismatch_verify),
        RejectReason::CommitHashMismatch {
            task_id: "task_a".to_string(),
            expected: "commit_v1".to_string(),
            actual: "wrong_commit".to_string(),
        }
    );

    let mismatch_reject = make_block(
        &state,
        &keys.oracle,
        1_130,
        Tx::ProofRejected {
            task_id: "task_a".to_string(),
            git_commit_hash: "wrong_commit".to_string(),
            error_log_hash: hash(2),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &mismatch_reject),
        RejectReason::CommitHashMismatch {
            task_id: "task_a".to_string(),
            expected: "commit_v1".to_string(),
            actual: "wrong_commit".to_string(),
        }
    );

    // Valid ProofRejected increments retry_count and returns task to Ready.
    apply_ok(
        &mut state,
        &keys.oracle,
        1_140,
        Tx::ProofRejected {
            task_id: "task_a".to_string(),
            git_commit_hash: "commit_v1".to_string(),
            error_log_hash: hash(0xEE),
        },
    );
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Ready);
    assert_eq!(state.tasks["task_a"].retry_count, 1);
    assert_eq!(state.tasks["task_a"].pending_commit, None);

    // LeaseExpire also works from PendingVerification.
    apply_ok(
        &mut state,
        &keys.worker_a,
        1_200,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_500,
        },
    );
    apply_ok(
        &mut state,
        &keys.worker_a,
        1_210,
        Tx::ProofCandidate {
            task_id: "task_a".to_string(),
            git_commit_hash: "commit_v2".to_string(),
        },
    );
    apply_ok(
        &mut state,
        &keys.coordinator,
        1_501,
        Tx::LeaseExpire {
            task_id: "task_a".to_string(),
        },
    );
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Ready);
    assert_eq!(state.tasks["task_a"].pending_commit, None);
}

#[test]
fn task_split_rewires_dependents_preserves_specs_and_validates_invariants() {
    let keys = TestKeys::new();
    let mut state = setup_autonomous_state(&keys, diamond_dag());
    let original_specs = state.frozen_spec_manifest.clone();

    // Non-coordinator cannot split.
    let bad_signer = make_block(
        &state,
        &keys.worker_a,
        500,
        Tx::TaskSplit {
            parent_task_id: "task_a".to_string(),
            subtasks: vec![TaskNode {
                id: "task_a_1".to_string(),
                target_module: "mod_a".to_string(),
                depends_on: vec![],
            }],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_signer),
        RejectReason::UnauthorizedSigner
    );

    // Unknown parent fails.
    let unknown_parent = make_block(
        &state,
        &keys.coordinator,
        500,
        Tx::TaskSplit {
            parent_task_id: "missing".to_string(),
            subtasks: vec![TaskNode {
                id: "sub1".to_string(),
                target_module: "m".to_string(),
                depends_on: vec![],
            }],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unknown_parent),
        RejectReason::UnknownTask("missing".to_string())
    );

    // Invalid subtask graphs fail atomically.
    let invalid_subtask_sets = vec![
        vec![],
        vec![TaskNode {
            id: "".to_string(),
            target_module: "m".to_string(),
            depends_on: vec![],
        }],
        vec![
            TaskNode {
                id: "s1".to_string(),
                target_module: "m".to_string(),
                depends_on: vec![],
            },
            TaskNode {
                id: "s1".to_string(),
                target_module: "m".to_string(),
                depends_on: vec![],
            },
        ],
        vec![TaskNode {
            id: "task_b".to_string(),
            target_module: "m".to_string(),
            depends_on: vec![],
        }],
        vec![TaskNode {
            id: "s1".to_string(),
            target_module: "m".to_string(),
            depends_on: vec!["s1".to_string()],
        }],
        vec![TaskNode {
            id: "s1".to_string(),
            target_module: "m".to_string(),
            depends_on: vec!["task_a".to_string()],
        }],
        vec![TaskNode {
            id: "s1".to_string(),
            target_module: "m".to_string(),
            depends_on: vec!["ghost".to_string()],
        }],
        // Pure cycle (no leaves)
        vec![
            TaskNode {
                id: "s1".to_string(),
                target_module: "m".to_string(),
                depends_on: vec!["s2".to_string()],
            },
            TaskNode {
                id: "s2".to_string(),
                target_module: "m".to_string(),
                depends_on: vec!["s1".to_string()],
            },
        ],
        // Cycle with a leaf (catches ensure_acyclic after leaf check)
        vec![
            TaskNode {
                id: "s1".to_string(),
                target_module: "m".to_string(),
                depends_on: vec!["s2".to_string()],
            },
            TaskNode {
                id: "s2".to_string(),
                target_module: "m".to_string(),
                depends_on: vec!["s1".to_string()],
            },
            TaskNode {
                id: "s3".to_string(),
                target_module: "m".to_string(),
                depends_on: vec!["s2".to_string()],
            },
        ],
        // Subtask depending on downstream task_b creates a cycle when task_b rewires to s1
        vec![TaskNode {
            id: "s1".to_string(),
            target_module: "m".to_string(),
            depends_on: vec!["task_b".to_string()],
        }],
    ];

    for subtasks in invalid_subtask_sets {
        let block = make_block(
            &state,
            &keys.coordinator,
            500,
            Tx::TaskSplit {
                parent_task_id: "task_a".to_string(),
                subtasks,
            },
        );
        assert!(matches!(
            assert_rejected_atomically(&mut state, &block),
            RejectReason::InvalidDag(_)
        ));
    }

    // Complete task_a first so we can test splitting a Completed task fails.
    apply_ok(
        &mut state,
        &keys.worker_a,
        510,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_000,
        },
    );
    apply_ok(
        &mut state,
        &keys.worker_a,
        520,
        Tx::ProofCandidate {
            task_id: "task_a".to_string(),
            git_commit_hash: "c_a".to_string(),
        },
    );
    apply_ok(
        &mut state,
        &keys.oracle,
        530,
        Tx::ProofVerified {
            task_id: "task_a".to_string(),
            git_commit_hash: "c_a".to_string(),
            artifact_hash: hash(1),
        },
    );

    let split_completed = make_block(
        &state,
        &keys.coordinator,
        540,
        Tx::TaskSplit {
            parent_task_id: "task_a".to_string(),
            subtasks: vec![TaskNode {
                id: "task_a_sub".to_string(),
                target_module: "mod_a".to_string(),
                depends_on: vec![],
            }],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &split_completed),
        RejectReason::CannotSplitTask {
            task_id: "task_a".to_string(),
            status: TaskStatus::Completed,
        }
    );

    // Split task_b into task_b_1 -> task_b_2 (task_b_1 inherits task_a which is Completed -> Ready).
    apply_ok(
        &mut state,
        &keys.coordinator,
        550,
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

    assert_eq!(state.frozen_spec_manifest, original_specs);
    assert_eq!(state.tasks["task_b"].status, TaskStatus::Split);
    assert_eq!(state.tasks["task_b_1"].status, TaskStatus::Ready);
    assert_eq!(
        state.tasks["task_b_1"].depends_on,
        vec!["task_a".to_string()]
    );
    assert_eq!(state.tasks["task_b_2"].status, TaskStatus::Blocked);
    assert_eq!(
        state.tasks["task_d"].depends_on,
        vec!["task_b_2".to_string(), "task_c".to_string()]
    );

    // Splitting an already-Split task fails.
    let split_again = make_block(
        &state,
        &keys.coordinator,
        560,
        Tx::TaskSplit {
            parent_task_id: "task_b".to_string(),
            subtasks: vec![TaskNode {
                id: "task_b_3".to_string(),
                target_module: "mod_b".to_string(),
                depends_on: vec![],
            }],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &split_again),
        RejectReason::CannotSplitTask {
            task_id: "task_b".to_string(),
            status: TaskStatus::Split,
        }
    );

    // Subtask depending on already-Split task fails.
    let dep_on_split = make_block(
        &state,
        &keys.coordinator,
        565,
        Tx::TaskSplit {
            parent_task_id: "task_c".to_string(),
            subtasks: vec![TaskNode {
                id: "task_c_1".to_string(),
                target_module: "mod_c".to_string(),
                depends_on: vec!["task_b".to_string()],
            }],
        },
    );
    assert!(matches!(
        assert_rejected_atomically(&mut state, &dep_on_split),
        RejectReason::InvalidDag(_)
    ));

    // Complete remaining non-Split tasks (task_b_1, task_b_2, task_c, task_d) -> AwaitingExternalVerification.
    for (idx, task_id) in ["task_b_1", "task_b_2", "task_c", "task_d"]
        .iter()
        .enumerate()
    {
        let ts = 600 + (idx as i64) * 50;
        let commit = format!("commit_{task_id}");
        apply_ok(
            &mut state,
            &keys.worker_a,
            ts,
            Tx::LockClaim {
                task_id: (*task_id).to_string(),
                lease_until_ns: ts + 100,
            },
        );
        apply_ok(
            &mut state,
            &keys.worker_a,
            ts + 10,
            Tx::ProofCandidate {
                task_id: (*task_id).to_string(),
                git_commit_hash: commit.clone(),
            },
        );
        apply_ok(
            &mut state,
            &keys.oracle,
            ts + 20,
            Tx::ProofVerified {
                task_id: (*task_id).to_string(),
                git_commit_hash: commit,
                artifact_hash: hash(0xCC),
            },
        );
    }

    assert_eq!(state.phase, WorkflowPhase::AwaitingExternalVerification);
}

#[test]
fn covers_remaining_unknown_task_and_gate5_authorization_paths() {
    let keys = TestKeys::new();
    let mut state = setup_autonomous_state(&keys, diamond_dag());

    // UnknownTask on ProofCandidate, ProofVerified, ProofRejected, LeaseExpire.
    for (key, tx) in [
        (
            &keys.worker_a,
            Tx::ProofCandidate {
                task_id: "missing".to_string(),
                git_commit_hash: "c".to_string(),
            },
        ),
        (
            &keys.oracle,
            Tx::ProofVerified {
                task_id: "missing".to_string(),
                git_commit_hash: "c".to_string(),
                artifact_hash: hash(1),
            },
        ),
        (
            &keys.oracle,
            Tx::ProofRejected {
                task_id: "missing".to_string(),
                git_commit_hash: "c".to_string(),
                error_log_hash: hash(2),
            },
        ),
        (
            &keys.coordinator,
            Tx::LeaseExpire {
                task_id: "missing".to_string(),
            },
        ),
    ] {
        let block = make_block(&state, key, 500, tx);
        assert_eq!(
            assert_rejected_atomically(&mut state, &block),
            RejectReason::UnknownTask("missing".to_string())
        );
    }

    // Non-oracle cannot ProofRejected.
    let bad_reject = make_block(
        &state,
        &keys.worker_a,
        500,
        Tx::ProofRejected {
            task_id: "task_a".to_string(),
            git_commit_hash: "c".to_string(),
            error_log_hash: hash(2),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_reject),
        RejectReason::UnauthorizedSigner
    );

    // Gate 5a/5b phase-skipping and unauthorized signers.
    let early_work_verified = make_block(
        &state,
        &keys.auditor,
        500,
        Tx::WorkVerified {
            final_commit_hash: "c".to_string(),
            test_report_hash: hash(3),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &early_work_verified),
        RejectReason::InvalidPhase {
            expected: WorkflowPhase::AwaitingExternalVerification,
            actual: WorkflowPhase::AutonomousExecution,
        }
    );

    let early_seal = make_block(
        &state,
        &keys.human,
        500,
        Tx::BlueprintSealed {
            final_tip_hash: state.tip_hash,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &early_seal),
        RejectReason::InvalidPhase {
            expected: WorkflowPhase::AwaitingSeal,
            actual: WorkflowPhase::AutonomousExecution,
        }
    );
}
