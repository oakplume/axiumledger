use ledger_proto::{
    agent_uuid_from_pubkey, block_hash, sign_block, AgentRole, Block, BoardPostKind, FileHash,
    Hash32, PubKey32, SigningKey, TaskNode, Tx,
};

use crate::{
    apply_block, compute_blueprint_manifest_hash, render_executive_summary,
    supported_protocol_version, validate_pregate_bundle, LedgerState, RejectReason, TaskStatus,
    WorkflowPhase, MAX_LEASE_DURATION_NS,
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
    let frozen_manifest = vec![FileHash {
        path: "specs/invariants.rs".to_string(),
        blake3: hash(0x30),
    }];
    apply_ok(
        &mut state,
        &keys.auditor,
        200,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&frozen_manifest),
            audit_report_hash: hash(0x21),
        },
    );
    apply_ok(
        &mut state,
        &keys.human,
        300,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: frozen_manifest,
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
            base_commit_hash: "base_a".to_string(),
            git_commit_hash: "commit_a".to_string(),
        },
    );
    assert_eq!(
        state.tasks["task_a"].pending_base_commit.as_deref(),
        Some("base_a")
    );
    assert_eq!(
        state.tasks["task_a"].pending_commit.as_deref(),
        Some("commit_a")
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
    assert_eq!(state.tasks["task_a"].pending_base_commit, None);
    assert_eq!(state.tasks["task_a"].pending_commit, None);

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
                base_commit_hash: format!("base_{task_id}"),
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
            base_commit_hash: "base_d".to_string(),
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

    // Advance to AwaitingBlueprintConfirm and test unauthorized confirm + manifest mismatch.
    apply_ok(
        &mut state,
        &keys.auditor,
        20,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&[]),
            audit_report_hash: hash(3),
        },
    );
    let mismatched_confirm = make_block(
        &state,
        &keys.human,
        30,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![FileHash {
                path: "specs/tampered.rs".to_string(),
                blake3: hash(9),
            }],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &mismatched_confirm),
        RejectReason::BlueprintManifestMismatch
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
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&[]),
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
            base_commit_hash: "base_c1".to_string(),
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
            base_commit_hash: "base_c1".to_string(),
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
            base_commit_hash: "base_v1".to_string(),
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
    assert_eq!(state.tasks["task_a"].pending_base_commit, None);
    assert_eq!(state.tasks["task_a"].pending_commit, None);

    // LeaseExpire also works from PendingVerification (and human_root_pubkey is authorized).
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
            base_commit_hash: "base_v2".to_string(),
            git_commit_hash: "commit_v2".to_string(),
        },
    );
    assert_eq!(
        state.tasks["task_a"].pending_base_commit.as_deref(),
        Some("base_v2")
    );
    apply_ok(
        &mut state,
        &keys.human,
        1_501,
        Tx::LeaseExpire {
            task_id: "task_a".to_string(),
        },
    );
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Ready);
    assert_eq!(state.tasks["task_a"].pending_base_commit, None);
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
            base_commit_hash: "base_ca".to_string(),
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
                base_commit_hash: format!("base_{task_id}"),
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
                base_commit_hash: "b".to_string(),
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

#[test]
fn blueprint_rejection_revision_loop_and_identity_hashes() {
    let keys = TestKeys::new();
    let revised_auditor = SigningKey::from_bytes(&[22u8; 32]);
    let mut state = LedgerState::new(TestKeys::pubkey(&keys.human));

    assert_eq!(state.genesis_block_hash, None);
    assert_eq!(state.blueprint_manifest_hash, None);
    assert_eq!(state.last_audit_report_hash, None);
    assert_eq!(state.last_test_report_hash, None);

    // Block 0 sets genesis_block_hash.
    let block0 = make_block(
        &state,
        &keys.human,
        100,
        Tx::IntentSubmitted {
            instructions_hash: hash(0x10),
            external_auditor_pubkey: TestKeys::pubkey(&keys.auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );
    let expected_genesis = block_hash(&block0).expect("block_hash succeeds");
    apply_block(&mut state, &block0).expect("block 0 applies");
    assert_eq!(state.genesis_block_hash, Some(expected_genesis));
    assert_eq!(state.phase, WorkflowPhase::AwaitingBlueprintAudit);

    // IntentSubmitted is rejected in AwaitingBlueprintAudit.
    let dup_intent = make_block(
        &state,
        &keys.human,
        150,
        Tx::IntentSubmitted {
            instructions_hash: hash(0x11),
            external_auditor_pubkey: TestKeys::pubkey(&keys.auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &dup_intent),
        RejectReason::InvalidPhase {
            expected: WorkflowPhase::Uninitialized,
            actual: WorkflowPhase::AwaitingBlueprintAudit,
        }
    );

    // Non-auditor cannot reject blueprint.
    let bad_reject = make_block(
        &state,
        &keys.human,
        160,
        Tx::BlueprintRejected {
            audit_report_hash: hash(0x21),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_reject),
        RejectReason::UnauthorizedSigner
    );

    // Auditor rejects blueprint -> AwaitingBlueprintRevision.
    apply_ok(
        &mut state,
        &keys.auditor,
        200,
        Tx::BlueprintRejected {
            audit_report_hash: hash(0x22),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingBlueprintRevision);
    assert_eq!(state.last_audit_report_hash, Some(hash(0x22)));

    // Non-human cannot re-submit intent in AwaitingBlueprintRevision.
    let bad_resubmit = make_block(
        &state,
        &keys.coordinator,
        210,
        Tx::IntentSubmitted {
            instructions_hash: hash(0x12),
            external_auditor_pubkey: TestKeys::pubkey(&revised_auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_resubmit),
        RejectReason::UnauthorizedSigner
    );

    // Human re-submits revised intent -> back to AwaitingBlueprintAudit, genesis_block_hash preserved.
    apply_ok(
        &mut state,
        &keys.human,
        220,
        Tx::IntentSubmitted {
            instructions_hash: hash(0x12),
            external_auditor_pubkey: TestKeys::pubkey(&revised_auditor),
            oracle_pubkey: TestKeys::pubkey(&keys.oracle),
            coordinator_pubkey: TestKeys::pubkey(&keys.coordinator),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingBlueprintAudit);
    assert_eq!(state.instructions_hash, Some(hash(0x12)));
    assert_eq!(
        state.external_auditor_pubkey,
        Some(TestKeys::pubkey(&revised_auditor))
    );
    assert_eq!(state.genesis_block_hash, Some(expected_genesis));

    // Old auditor is no longer authorized; revised auditor validates.
    let old_auditor_validate = make_block(
        &state,
        &keys.auditor,
        230,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: hash(0x30),
            audit_report_hash: hash(0x31),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &old_auditor_validate),
        RejectReason::UnauthorizedSigner
    );

    let manifest_ab = vec![
        FileHash {
            path: "specs/b.rs".to_string(),
            blake3: hash(0xB0),
        },
        FileHash {
            path: "specs/a.rs".to_string(),
            blake3: hash(0xA0),
        },
    ];
    apply_ok(
        &mut state,
        &revised_auditor,
        240,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&manifest_ab),
            audit_report_hash: hash(0x31),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingBlueprintConfirm);
    assert_eq!(state.last_audit_report_hash, Some(hash(0x31)));

    // BlueprintConfirmed computes deterministic order-independent blueprint_manifest_hash.
    let manifest_ba = vec![manifest_ab[1].clone(), manifest_ab[0].clone()];
    assert_eq!(
        compute_blueprint_manifest_hash(&manifest_ab),
        compute_blueprint_manifest_hash(&manifest_ba)
    );

    apply_ok(
        &mut state,
        &keys.human,
        250,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: manifest_ab.clone(),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingDagConfirm);
    assert_eq!(
        state.blueprint_manifest_hash,
        Some(compute_blueprint_manifest_hash(&manifest_ba))
    );
}

#[test]
fn bounded_lease_duration_and_lease_expire_authorization() {
    let keys = TestKeys::new();
    let mut state = setup_autonomous_state(&keys, diamond_dag());

    // Exceeding MAX_LEASE_DURATION_NS by 1ns is rejected atomically.
    let over_max = make_block(
        &state,
        &keys.worker_a,
        1_000,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_000 + MAX_LEASE_DURATION_NS + 1,
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &over_max),
        RejectReason::LeaseDurationExceedsMax {
            duration_ns: MAX_LEASE_DURATION_NS + 1,
            max_duration_ns: MAX_LEASE_DURATION_NS,
        }
    );

    // Exact MAX_LEASE_DURATION_NS boundary is accepted.
    apply_ok(
        &mut state,
        &keys.worker_a,
        1_000,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 1_000 + MAX_LEASE_DURATION_NS,
        },
    );
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Locked);

    // Worker, auditor, and oracle cannot call LeaseExpire.
    for unauthorized in [&keys.worker_a, &keys.worker_b, &keys.auditor, &keys.oracle] {
        let bad_expire = make_block(
            &state,
            unauthorized,
            1_000 + MAX_LEASE_DURATION_NS + 1,
            Tx::LeaseExpire {
                task_id: "task_a".to_string(),
            },
        );
        assert_eq!(
            assert_rejected_atomically(&mut state, &bad_expire),
            RejectReason::UnauthorizedSigner
        );
    }

    // Coordinator can expire once timestamp_ns > lease_until_ns.
    apply_ok(
        &mut state,
        &keys.coordinator,
        1_000 + MAX_LEASE_DURATION_NS + 1,
        Tx::LeaseExpire {
            task_id: "task_a".to_string(),
        },
    );
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Ready);
}

#[test]
fn work_rejected_reopens_tasks_reblocks_transitive_dependents_and_recomplets() {
    let keys = TestKeys::new();
    let mut state = setup_autonomous_state(&keys, diamond_dag());

    // WorkRejected is rejected in AutonomousExecution.
    let early_work_reject = make_block(
        &state,
        &keys.auditor,
        450,
        Tx::WorkRejected {
            test_report_hash: hash(0xE0),
            reopen_tasks: vec!["task_a".to_string()],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &early_work_reject),
        RejectReason::InvalidPhase {
            expected: WorkflowPhase::AwaitingExternalVerification,
            actual: WorkflowPhase::AutonomousExecution,
        }
    );

    // Complete task_a, split task_b into task_b_1 -> task_b_2, then complete all remaining tasks.
    let complete_task = |state: &mut LedgerState, task_id: &str, ts: i64| {
        let commit = format!("commit_{task_id}_{ts}");
        apply_ok(
            state,
            &keys.worker_a,
            ts,
            Tx::LockClaim {
                task_id: task_id.to_string(),
                lease_until_ns: ts + 500,
            },
        );
        apply_ok(
            state,
            &keys.worker_a,
            ts + 10,
            Tx::ProofCandidate {
                task_id: task_id.to_string(),
                base_commit_hash: format!("base_{task_id}_{ts}"),
                git_commit_hash: commit.clone(),
            },
        );
        apply_ok(
            state,
            &keys.oracle,
            ts + 20,
            Tx::ProofVerified {
                task_id: task_id.to_string(),
                git_commit_hash: commit,
                artifact_hash: hash(0xAA),
            },
        );
    };

    complete_task(&mut state, "task_a", 500);
    apply_ok(
        &mut state,
        &keys.coordinator,
        600,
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
    complete_task(&mut state, "task_b_1", 700);
    complete_task(&mut state, "task_b_2", 800);
    complete_task(&mut state, "task_c", 900);
    complete_task(&mut state, "task_d", 1_000);
    assert_eq!(state.phase, WorkflowPhase::AwaitingExternalVerification);

    // Non-auditor cannot submit WorkRejected.
    let bad_signer = make_block(
        &state,
        &keys.coordinator,
        1_100,
        Tx::WorkRejected {
            test_report_hash: hash(0xE1),
            reopen_tasks: vec!["task_b_1".to_string()],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_signer),
        RejectReason::UnauthorizedSigner
    );

    // Empty reopen_tasks is rejected.
    let empty_reopen = make_block(
        &state,
        &keys.auditor,
        1_100,
        Tx::WorkRejected {
            test_report_hash: hash(0xE1),
            reopen_tasks: vec![],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &empty_reopen),
        RejectReason::EmptyReopenTasks
    );

    // Unknown task in reopen_tasks is rejected.
    let unknown_reopen = make_block(
        &state,
        &keys.auditor,
        1_100,
        Tx::WorkRejected {
            test_report_hash: hash(0xE1),
            reopen_tasks: vec!["no_such_task".to_string()],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unknown_reopen),
        RejectReason::UnknownTask("no_such_task".to_string())
    );

    // Split task in reopen_tasks is rejected.
    let split_reopen = make_block(
        &state,
        &keys.auditor,
        1_100,
        Tx::WorkRejected {
            test_report_hash: hash(0xE1),
            reopen_tasks: vec!["task_b".to_string()],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &split_reopen),
        RejectReason::CannotReopenSplitTask("task_b".to_string())
    );

    // Valid WorkRejected reopening task_b_1 and task_b_2 (task_b_2 depends on task_b_1):
    // task_b_1 -> Ready (retry 1), task_b_2 -> Blocked (retry 1), task_d -> Blocked (retry 0),
    // task_a & task_c remain Completed, task_b remains Split.
    apply_ok(
        &mut state,
        &keys.auditor,
        1_200,
        Tx::WorkRejected {
            test_report_hash: hash(0xE2),
            reopen_tasks: vec![
                "task_b_1".to_string(),
                "task_b_2".to_string(),
                "task_b_1".to_string(),
            ],
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AutonomousExecution);
    assert_eq!(state.last_test_report_hash, Some(hash(0xE2)));
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Completed);
    assert_eq!(state.tasks["task_c"].status, TaskStatus::Completed);
    assert_eq!(state.tasks["task_b"].status, TaskStatus::Split);
    assert_eq!(state.tasks["task_b_1"].status, TaskStatus::Ready);
    assert_eq!(state.tasks["task_b_1"].retry_count, 1);
    assert_eq!(state.tasks["task_b_2"].status, TaskStatus::Blocked);
    assert_eq!(state.tasks["task_b_2"].retry_count, 1);
    assert_eq!(state.tasks["task_d"].status, TaskStatus::Blocked);
    assert_eq!(state.tasks["task_d"].retry_count, 0);

    // Re-complete task_b_1 -> task_b_2 -> task_d, then verify and seal.
    complete_task(&mut state, "task_b_1", 1_300);
    assert_eq!(state.tasks["task_b_2"].status, TaskStatus::Ready);
    complete_task(&mut state, "task_b_2", 1_400);
    assert_eq!(state.tasks["task_d"].status, TaskStatus::Ready);
    complete_task(&mut state, "task_d", 1_500);
    assert_eq!(state.phase, WorkflowPhase::AwaitingExternalVerification);

    apply_ok(
        &mut state,
        &keys.auditor,
        1_600,
        Tx::WorkVerified {
            final_commit_hash: "final_v2".to_string(),
            test_report_hash: hash(0xE3),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingSeal);
    assert_eq!(state.last_test_report_hash, Some(hash(0xE3)));

    let tip = state.tip_hash;
    apply_ok(
        &mut state,
        &keys.human,
        1_700,
        Tx::BlueprintSealed {
            final_tip_hash: tip,
        },
    );
    assert_eq!(state.phase, WorkflowPhase::Sealed);
}

#[test]
fn recovery_amendments_sod_and_m_of_n_auditor_policy() {
    let keys = TestKeys::new();
    let auditor_2 = SigningKey::from_bytes(&[0x99; 32]);
    let mut state = setup_autonomous_state(
        &keys,
        vec![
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
    );

    // Update intent mid-flight.
    apply_ok(
        &mut state,
        &keys.human,
        450,
        Tx::IntentUpdated {
            instructions_hash: hash(0xAB),
        },
    );
    assert_eq!(state.instructions_hash, Some(hash(0xAB)));

    // Complete t1 with worker_a.
    apply_ok(
        &mut state,
        &keys.worker_a,
        500,
        Tx::LockClaim {
            task_id: "t1".to_string(),
            lease_until_ns: 5_000,
        },
    );
    // DagAmended must reject while t1 is Locked.
    let bad_amend = make_block(
        &state,
        &keys.human,
        510,
        Tx::DagAmended {
            tasks: vec![TaskNode {
                id: "t1".to_string(),
                target_module: "m1".to_string(),
                depends_on: vec![],
            }],
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &bad_amend),
        RejectReason::CannotAmendLockedTask("t1".to_string())
    );

    apply_ok(
        &mut state,
        &keys.worker_a,
        520,
        Tx::ProofCandidate {
            task_id: "t1".to_string(),
            base_commit_hash: "base0".to_string(),
            git_commit_hash: "commit1".to_string(),
        },
    );
    apply_ok(
        &mut state,
        &keys.oracle,
        530,
        Tx::ProofVerified {
            task_id: "t1".to_string(),
            git_commit_hash: "commit1".to_string(),
            artifact_hash: hash(0xC1),
        },
    );
    assert_eq!(state.tasks["t1"].status, TaskStatus::Completed);

    // Mid-flight blueprint amendment pauses to AwaitingBlueprintAudit and preserves Completed t1.
    apply_ok(
        &mut state,
        &keys.human,
        540,
        Tx::BlueprintRevisionRequested {
            reason_hash: hash(0xD1),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingBlueprintAudit);

    let new_specs = vec![FileHash {
        path: "specs/invariants_v2.rs".to_string(),
        blake3: hash(0xD2),
    }];
    apply_ok(
        &mut state,
        &keys.auditor,
        550,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&new_specs),
            audit_report_hash: hash(0xD3),
        },
    );
    apply_ok(
        &mut state,
        &keys.human,
        560,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: new_specs,
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AutonomousExecution);
    assert_eq!(state.tasks["t1"].status, TaskStatus::Completed);

    // DagAmended preserves Completed t1 and updates t2 target_module.
    apply_ok(
        &mut state,
        &keys.human,
        570,
        Tx::DagAmended {
            tasks: vec![
                TaskNode {
                    id: "t1".to_string(),
                    target_module: "m1".to_string(),
                    depends_on: vec![],
                },
                TaskNode {
                    id: "t2".to_string(),
                    target_module: "m2_updated".to_string(),
                    depends_on: vec!["t1".to_string()],
                },
            ],
        },
    );
    assert_eq!(state.tasks["t1"].status, TaskStatus::Completed);
    assert_eq!(state.tasks["t2"].target_module, "m2_updated");
    assert_eq!(state.tasks["t2"].status, TaskStatus::Ready);

    // Invalid OrgPolicySet (0 or > total auditors) is rejected.
    let bad_pol = make_block(
        &state,
        &keys.human,
        580,
        Tx::OrgPolicySet {
            required_auditor_approvals: 3,
            additional_auditor_pubkeys: vec![TestKeys::pubkey(&auditor_2)],
            protected_paths: vec!["auth/".to_string()],
        },
    );
    assert!(matches!(
        assert_rejected_atomically(&mut state, &bad_pol),
        RejectReason::InvalidOrgPolicy(_)
    ));

    // Configure 2-of-3 auditors (including worker_a to test Separation of Duties!).
    apply_ok(
        &mut state,
        &keys.human,
        590,
        Tx::OrgPolicySet {
            required_auditor_approvals: 2,
            additional_auditor_pubkeys: vec![
                TestKeys::pubkey(&auditor_2),
                TestKeys::pubkey(&keys.worker_a),
            ],
            protected_paths: vec!["auth/".to_string()],
        },
    );

    // Complete t2 -> AwaitingExternalVerification.
    apply_ok(
        &mut state,
        &keys.worker_b,
        600,
        Tx::LockClaim {
            task_id: "t2".to_string(),
            lease_until_ns: 6_000,
        },
    );
    apply_ok(
        &mut state,
        &keys.worker_b,
        610,
        Tx::ProofCandidate {
            task_id: "t2".to_string(),
            base_commit_hash: "commit1".to_string(),
            git_commit_hash: "commit2".to_string(),
        },
    );
    apply_ok(
        &mut state,
        &keys.oracle,
        620,
        Tx::ProofVerified {
            task_id: "t2".to_string(),
            git_commit_hash: "commit2".to_string(),
            artifact_hash: hash(0xC2),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingExternalVerification);

    // worker_a submitted a ProofCandidate earlier, so SoD rejects worker_a auditing!
    let sod_block = make_block(
        &state,
        &keys.worker_a,
        630,
        Tx::WorkVerified {
            final_commit_hash: "commit2".to_string(),
            test_report_hash: hash(0xE1),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &sod_block),
        RejectReason::SeparationOfDutiesViolation
    );

    // First auditor signs -> stays in AwaitingExternalVerification (1/2).
    apply_ok(
        &mut state,
        &keys.auditor,
        640,
        Tx::WorkVerified {
            final_commit_hash: "commit2".to_string(),
            test_report_hash: hash(0xE1),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingExternalVerification);

    // Same auditor signing twice is rejected.
    let dup_block = make_block(
        &state,
        &keys.auditor,
        650,
        Tx::WorkVerified {
            final_commit_hash: "commit2".to_string(),
            test_report_hash: hash(0xE1),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &dup_block),
        RejectReason::DuplicateAuditorApproval
    );

    // Second distinct auditor signs -> reaches 2/2 and advances to AwaitingSeal!
    apply_ok(
        &mut state,
        &auditor_2,
        660,
        Tx::WorkVerified {
            final_commit_hash: "commit2".to_string(),
            test_report_hash: hash(0xE2),
        },
    );
    assert_eq!(state.phase, WorkflowPhase::AwaitingSeal);

    // Uninitialized phase rejects IntentUpdated and OrgPolicySet.
    let mut fresh = LedgerState::new(TestKeys::pubkey(&keys.human));
    let bad_intent = make_block(
        &fresh,
        &keys.human,
        10,
        Tx::IntentUpdated {
            instructions_hash: hash(1),
        },
    );
    assert!(matches!(
        assert_rejected_atomically(&mut fresh, &bad_intent),
        RejectReason::InvalidPhase { .. }
    ));
    let bad_policy = make_block(
        &fresh,
        &keys.human,
        10,
        Tx::OrgPolicySet {
            required_auditor_approvals: 1,
            additional_auditor_pubkeys: Vec::new(),
            protected_paths: Vec::new(),
        },
    );
    assert!(matches!(
        assert_rejected_atomically(&mut fresh, &bad_policy),
        RejectReason::InvalidPhase { .. }
    ));

    // DagAmended where all remaining tasks are already Completed transitions to AwaitingExternalVerification.
    let mut done_dag = setup_autonomous_state(
        &keys,
        vec![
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
    );
    apply_ok(
        &mut done_dag,
        &keys.worker_a,
        500,
        Tx::LockClaim {
            task_id: "t1".to_string(),
            lease_until_ns: 5_000,
        },
    );
    apply_ok(
        &mut done_dag,
        &keys.worker_a,
        510,
        Tx::ProofCandidate {
            task_id: "t1".to_string(),
            base_commit_hash: "b0".to_string(),
            git_commit_hash: "c1".to_string(),
        },
    );
    apply_ok(
        &mut done_dag,
        &keys.oracle,
        520,
        Tx::ProofVerified {
            task_id: "t1".to_string(),
            git_commit_hash: "c1".to_string(),
            artifact_hash: hash(0x77),
        },
    );
    apply_ok(
        &mut done_dag,
        &keys.human,
        530,
        Tx::DagAmended {
            tasks: vec![TaskNode {
                id: "t1".to_string(),
                target_module: "m1".to_string(),
                depends_on: vec![],
            }],
        },
    );
    assert_eq!(done_dag.phase, WorkflowPhase::AwaitingExternalVerification);

    // Re-confirming a blueprint when all existing tasks are already Completed resumes AwaitingExternalVerification.
    let updated_specs = vec![FileHash {
        path: "specs/final.rs".to_string(),
        blake3: hash(0x88),
    }];
    let updated_manifest_hash = crate::compute_blueprint_manifest_hash(&updated_specs);
    apply_ok(
        &mut done_dag,
        &keys.human,
        540,
        Tx::BlueprintRevisionRequested {
            reason_hash: hash(0x89),
        },
    );
    let duplicate_revision = make_block(
        &done_dag,
        &keys.human,
        545,
        Tx::BlueprintRevisionRequested {
            reason_hash: hash(0x89),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut done_dag, &duplicate_revision),
        RejectReason::InvalidPhase {
            expected: WorkflowPhase::AutonomousExecution,
            actual: WorkflowPhase::AwaitingBlueprintAudit,
        }
    );
    apply_ok(
        &mut done_dag,
        &keys.auditor,
        550,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: updated_manifest_hash,
            audit_report_hash: hash(0x8A),
        },
    );
    apply_ok(
        &mut done_dag,
        &keys.human,
        560,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: updated_specs,
        },
    );
    assert_eq!(done_dag.phase, WorkflowPhase::AwaitingExternalVerification);
}

#[test]
fn paa_agent_profiles_proposals_and_action_audit_enforce_adr0001_invariants() {
    use crate::ProposalStatus;
    use ledger_proto::{
        AgentProfile, ApprovalPolicy, ProposalDecision, ProposalKind, SpawnPolicyManifest,
    };

    let keys = TestKeys::new();
    let mut state = LedgerState::new(keys.human.verifying_key().to_bytes());
    let proposal_agent = SigningKey::from_bytes(&[0x91; 32]);
    let unregistered_agent = SigningKey::from_bytes(&[0x92; 32]);

    // Gate 0: Unregistered agent cannot submit proposals or action audits.
    let unreg_prop = make_block(
        &state,
        &unregistered_agent,
        10,
        Tx::ProposalSubmitted {
            proposal_id: "p-unreg".to_string(),
            kind: ProposalKind::IntentDraft,
            summary: "unauthorized draft".to_string(),
            payload_hash: hash(0x10),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unreg_prop),
        RejectReason::UnregisteredAgentProfile
    );
    let unreg_audit = make_block(
        &state,
        &unregistered_agent,
        11,
        Tx::ActionAudit {
            profile: AgentProfile::AutonomousReasoning,
            action: "mcp:query".to_string(),
            context_hash: hash(1),
            input_hash: hash(2),
            output_hash: hash(3),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unreg_audit),
        RejectReason::UnregisteredAgentProfile
    );

    // Invalid manifest (max_steps == 0) is rejected.
    let bad_manifest = make_block(
        &state,
        &keys.human,
        12,
        Tx::AgentProfileRegistered {
            manifest: SpawnPolicyManifest {
                agent_pubkey: proposal_agent.verifying_key().to_bytes(),
                profile: AgentProfile::EnterpriseAutomation,
                approval_policy: ApprovalPolicy::HitlStep,
                allowed_tools: vec!["read_ledger".to_string()],
                read_only: true,
                max_steps: 0,
            },
        },
    );
    assert!(matches!(
        assert_rejected_atomically(&mut state, &bad_manifest),
        RejectReason::InvalidPolicyManifest(_)
    ));

    // Human registers Context/Proposal Agent at Gate 0 (Uninitialized phase!).
    apply_ok(
        &mut state,
        &keys.human,
        20,
        Tx::AgentProfileRegistered {
            manifest: SpawnPolicyManifest {
                agent_pubkey: proposal_agent.verifying_key().to_bytes(),
                profile: AgentProfile::EnterpriseAutomation,
                approval_policy: ApprovalPolicy::HitlStep,
                allowed_tools: vec!["read_ledger".to_string(), "propose_intent".to_string()],
                read_only: true,
                max_steps: 25,
            },
        },
    );
    assert_eq!(state.agent_profiles.len(), 1);

    // Empty proposal_id or summary is rejected.
    let empty_prop = make_block(
        &state,
        &proposal_agent,
        25,
        Tx::ProposalSubmitted {
            proposal_id: "   ".to_string(),
            kind: ProposalKind::IntentDraft,
            summary: "bad".to_string(),
            payload_hash: hash(0x11),
        },
    );
    assert!(matches!(
        assert_rejected_atomically(&mut state, &empty_prop),
        RejectReason::InvalidPolicyManifest(_)
    ));

    // Proposal Agent submits a Gate 0 IntentDraft proposal.
    apply_ok(
        &mut state,
        &proposal_agent,
        30,
        Tx::ProposalSubmitted {
            proposal_id: "prop-intent-1".to_string(),
            kind: ProposalKind::IntentDraft,
            summary: "Draft v0.8 intent".to_string(),
            payload_hash: hash(0x12),
        },
    );
    assert_eq!(state.pending_proposals().len(), 1);

    // Duplicate proposal_id is rejected.
    let dup_prop = make_block(
        &state,
        &proposal_agent,
        31,
        Tx::ProposalSubmitted {
            proposal_id: "prop-intent-1".to_string(),
            kind: ProposalKind::IntentDraft,
            summary: "duplicate".to_string(),
            payload_hash: hash(0x12),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &dup_prop),
        RejectReason::DuplicateProposal("prop-intent-1".to_string())
    );

    // CRITICAL ADR-0001 INVARIANT: Proposal Agent CANNOT approve its own proposal!
    let self_approve = make_block(
        &state,
        &proposal_agent,
        32,
        Tx::ProposalDecided {
            proposal_id: "prop-intent-1".to_string(),
            decision: ProposalDecision::Approved,
            note_hash: hash(0x13),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &self_approve),
        RejectReason::UnauthorizedSigner
    );

    // Unknown proposal is rejected.
    let unknown_decide = make_block(
        &state,
        &keys.human,
        33,
        Tx::ProposalDecided {
            proposal_id: "prop-missing".to_string(),
            decision: ProposalDecision::Rejected,
            note_hash: hash(0x14),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unknown_decide),
        RejectReason::UnknownProposal("prop-missing".to_string())
    );

    // Human approves out-of-band; second decision is rejected as ProposalAlreadyDecided.
    apply_ok(
        &mut state,
        &keys.human,
        35,
        Tx::ProposalDecided {
            proposal_id: "prop-intent-1".to_string(),
            decision: ProposalDecision::Approved,
            note_hash: hash(0x15),
        },
    );
    assert!(state.pending_proposals().is_empty());
    assert_eq!(
        state.proposals["prop-intent-1"].status,
        ProposalStatus::Approved
    );
    let double_decide = make_block(
        &state,
        &keys.human,
        36,
        Tx::ProposalDecided {
            proposal_id: "prop-intent-1".to_string(),
            decision: ProposalDecision::Rejected,
            note_hash: hash(0x16),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &double_decide),
        RejectReason::ProposalAlreadyDecided("prop-intent-1".to_string())
    );

    // Proposal Agent logs ActionAudit with matching profile; mismatched profile & empty action rejected.
    let empty_action = make_block(
        &state,
        &proposal_agent,
        37,
        Tx::ActionAudit {
            profile: AgentProfile::EnterpriseAutomation,
            action: " ".to_string(),
            context_hash: hash(1),
            input_hash: hash(2),
            output_hash: hash(3),
        },
    );
    assert!(matches!(
        assert_rejected_atomically(&mut state, &empty_action),
        RejectReason::InvalidPolicyManifest(_)
    ));
    let wrong_profile = make_block(
        &state,
        &proposal_agent,
        38,
        Tx::ActionAudit {
            profile: AgentProfile::CodingEngineering,
            action: "write_code".to_string(),
            context_hash: hash(1),
            input_hash: hash(2),
            output_hash: hash(3),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &wrong_profile),
        RejectReason::ProfileMismatch {
            expected: AgentProfile::EnterpriseAutomation,
            actual: AgentProfile::CodingEngineering,
        }
    );
    apply_ok(
        &mut state,
        &proposal_agent,
        40,
        Tx::ActionAudit {
            profile: AgentProfile::EnterpriseAutomation,
            action: "query_ledger".to_string(),
            context_hash: hash(0x21),
            input_hash: hash(0x22),
            output_hash: hash(0x23),
        },
    );
    assert_eq!(state.action_audits.len(), 1);

    // PolicyDenied rejects unauthorized signer and records blocked attacks from Human/Coordinator/Oracle.
    let unauth_deny = make_block(
        &state,
        &proposal_agent,
        41,
        Tx::PolicyDenied {
            profile: AgentProfile::ConversationalExternal,
            action: "dump_db".to_string(),
            reason: "disallowed".to_string(),
            input_hash: hash(0x31),
        },
    );
    assert_eq!(
        assert_rejected_atomically(&mut state, &unauth_deny),
        RejectReason::UnauthorizedSigner
    );
    apply_ok(
        &mut state,
        &keys.human,
        42,
        Tx::PolicyDenied {
            profile: AgentProfile::ConversationalExternal,
            action: "dump_db".to_string(),
            reason: "prompt injection blocked".to_string(),
            input_hash: hash(0x32),
        },
    );
    assert_eq!(state.policy_denials.len(), 1);
    assert_eq!(
        ProposalStatus::from(ProposalDecision::Rejected),
        ProposalStatus::Rejected
    );
}

fn sample_pregate_bundle() -> (
    ledger_proto::BlueprintManifest,
    Vec<ledger_proto::ModuleSpec>,
    ledger_proto::ExtendedDag,
    ledger_proto::AuditReport,
) {
    use ledger_proto::*;
    let spec_a = ModuleSpec {
        schema_version: PREGATE_SCHEMA_VERSION,
        spec_id: "spec_a".to_string(),
        module_id: "src/a.rs".to_string(),
        subsystem_id: "core".to_string(),
        signature: ModuleSignature {
            inputs: vec![TypedParam {
                name: "x".to_string(),
                ty: "u64".to_string(),
            }],
            output: "u64".to_string(),
            effect_row: vec!["log".to_string()],
        },
        requires: Vec::new(),
        ensures: Vec::new(),
        termination_measure: None,
        called_effects: vec!["log".to_string()],
        holdout_properties: Vec::new(),
    };
    let spec_b = ModuleSpec {
        schema_version: PREGATE_SCHEMA_VERSION,
        spec_id: "spec_b".to_string(),
        module_id: "src/b.rs".to_string(),
        subsystem_id: "core".to_string(),
        signature: ModuleSignature {
            inputs: Vec::new(),
            output: "bool".to_string(),
            effect_row: Vec::new(),
        },
        requires: Vec::new(),
        ensures: Vec::new(),
        termination_measure: None,
        called_effects: Vec::new(),
        holdout_properties: Vec::new(),
    };
    let h_a = compute_module_spec_hash(&spec_a).expect("hash a");
    let h_b = compute_module_spec_hash(&spec_b).expect("hash b");
    let bp = BlueprintManifest {
        schema_version: PREGATE_SCHEMA_VERSION,
        project_id: "alpha".to_string(),
        version: "1.0.0".to_string(),
        intent_hash: hash(0x01),
        intent_requirements: vec!["req-1".to_string()],
        subsystems: vec![SubsystemContract {
            subsystem_id: "core".to_string(),
            crate_path: "crates/core".to_string(),
            exported_interfaces: vec!["a".to_string()],
            allowed_effects: vec!["log".to_string()],
            depends_on: Vec::new(),
        }],
        global_invariants: vec![GlobalInvariant {
            id: "inv-1".to_string(),
            rule: "no_unsafe".to_string(),
        }],
        frozen_manifest: vec![FileHash {
            path: "specs/a.json".to_string(),
            blake3: h_a,
        }],
    };
    let dag = ExtendedDag {
        schema_version: PREGATE_SCHEMA_VERSION,
        tasks: vec![
            ExtendedDagNode {
                id: "ta".to_string(),
                target_module: "src/a.rs".to_string(),
                depends_on: Vec::new(),
                spec_hash: h_a,
                isomorphism_group: None,
                tier_hint: TierHint::Batched1p5b,
                initial_k: 4,
                fuel_cap: FuelCap {
                    max_repair_rounds: 2,
                    max_tokens: 256,
                    rlimit: 1000,
                    timeout_secs: 30,
                },
            },
            ExtendedDagNode {
                id: "tb".to_string(),
                target_module: "src/b.rs".to_string(),
                depends_on: vec!["ta".to_string()],
                spec_hash: h_b,
                isomorphism_group: None,
                tier_hint: TierHint::Local4b,
                initial_k: 2,
                fuel_cap: FuelCap {
                    max_repair_rounds: 2,
                    max_tokens: 256,
                    rlimit: 1000,
                    timeout_secs: 30,
                },
            },
        ],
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
            requirement_id: "req-1".to_string(),
            covered_by_spec_ids: vec!["spec_a".to_string()],
        }],
        loophole_findings: Vec::new(),
    };
    (bp, vec![spec_a, spec_b], dag, audit)
}

#[test]
fn pregate_validation_covers_pass_all_failure_modes_and_summary() {
    use ledger_proto::*;
    let (bp, specs, dag, audit) = sample_pregate_bundle();
    let ok = validate_pregate_bundle(&bp, &specs, &dag, Some(&audit));
    assert!(ok.all_passed(), "unexpected msgs: {:?}", ok.messages);

    let summary = render_executive_summary(&bp, &specs, &dag, &audit);
    assert!(summary.contains("alpha (1.0.0)"));
    assert!(summary.contains("None reported."));

    // Reject summary with diagnostics and every loophole severity.
    let mut reject_audit = audit.clone();
    reject_audit.verdict = AuditVerdict::Reject;
    reject_audit.deterministic_checks.messages = vec!["bad spec".to_string()];
    reject_audit.loophole_findings = vec![
        LoopholeSeverity::Low,
        LoopholeSeverity::Medium,
        LoopholeSeverity::High,
        LoopholeSeverity::Critical,
    ]
    .into_iter()
    .map(|severity| LoopholeFinding {
        spec_id: "spec_a".to_string(),
        severity,
        code: "WEAK_POST".to_string(),
        cheat_example: "return 0".to_string(),
        required_fix: "tighten ensures".to_string(),
    })
    .collect();
    let rej_md = render_executive_summary(&bp, &specs, &dag, &reject_audit);
    assert!(rej_md.contains("REJECT"));
    assert!(rej_md.contains("[critical]"));
    assert!(
        validate_pregate_bundle(&bp, &specs, &dag, Some(&reject_audit))
            .messages
            .iter()
            .any(|m| m.contains("REJECT"))
    );

    // Schema version mismatches, duplicates, unknown subsystem, effect violations, empty fields.
    let mut bad_bp = bp.clone();
    bad_bp.schema_version = 99;
    bad_bp.subsystems.push(bad_bp.subsystems[0].clone());
    let mut bad_dag = dag.clone();
    bad_dag.schema_version = 99;
    bad_dag.tasks[0].initial_k = 0;
    bad_dag.tasks[0].fuel_cap.rlimit = 0;
    bad_dag.tasks[0].spec_hash = hash(0xee);
    bad_dag.tasks[1].target_module = "wrong.rs".to_string();
    let mut bad_specs = specs.clone();
    bad_specs[0].schema_version = 99;
    bad_specs[0].called_effects.push("net".to_string());
    bad_specs[0].signature.effect_row.push("fs".to_string());
    bad_specs[0].signature.output = "   ".to_string();
    bad_specs[0].signature.inputs[0].name = String::new();
    let mut dup = bad_specs[0].clone();
    dup.subsystem_id = "missing_sub".to_string();
    bad_specs.push(dup);
    let mut bad_audit = audit.clone();
    bad_audit.schema_version = 99;
    bad_audit.intent_coverage = vec![
        IntentCoverageEntry {
            requirement_id: "req-1".to_string(),
            covered_by_spec_ids: Vec::new(),
        },
        IntentCoverageEntry {
            requirement_id: "req-2".to_string(),
            covered_by_spec_ids: vec!["no_such_spec".to_string()],
        },
    ];
    let bad_rep = validate_pregate_bundle(&bad_bp, &bad_specs, &bad_dag, Some(&bad_audit));
    assert!(!bad_rep.dag_acyclic);
    assert!(!bad_rep.spec_hashes_valid);
    assert!(!bad_rep.type_effect_aligned);
    assert!(!bad_rep.intent_covered);

    // Cycle, self-dep, missing-dep, duplicate id, empty id, empty dag.
    let mut empty_dag = dag.clone();
    empty_dag.tasks.clear();
    assert!(!validate_pregate_bundle(&bp, &specs, &empty_dag, None).dag_acyclic);

    let mut empty_id_dag = dag.clone();
    empty_id_dag.tasks[0].id = String::new();
    assert!(!validate_pregate_bundle(&bp, &specs, &empty_id_dag, None).dag_acyclic);

    let mut dup_id_dag = dag.clone();
    dup_id_dag.tasks[1].id = "ta".to_string();
    assert!(!validate_pregate_bundle(&bp, &specs, &dup_id_dag, None).dag_acyclic);

    let mut self_dep_dag = dag.clone();
    self_dep_dag.tasks[0].depends_on = vec!["ta".to_string()];
    assert!(!validate_pregate_bundle(&bp, &specs, &self_dep_dag, None).dag_acyclic);

    let mut missing_dep_dag = dag.clone();
    missing_dep_dag.tasks[0].depends_on = vec!["ghost".to_string()];
    assert!(!validate_pregate_bundle(&bp, &specs, &missing_dep_dag, None).dag_acyclic);

    let mut cycle_dag = dag;
    cycle_dag.tasks[0].depends_on = vec!["tb".to_string()];
    assert!(!validate_pregate_bundle(&bp, &specs, &cycle_dag, None).dag_acyclic);
}

#[test]
fn proof_verified_with_metrics_updates_state_and_records_metrics() {
    let keys = TestKeys::new();
    let mut state = setup_autonomous_state(&keys, diamond_dag());

    apply_ok(
        &mut state,
        &keys.worker_a,
        1_000,
        Tx::LockClaim {
            task_id: "task_a".to_string(),
            lease_until_ns: 100_000,
        },
    );
    apply_ok(
        &mut state,
        &keys.worker_a,
        1_001,
        Tx::ProofCandidate {
            task_id: "task_a".to_string(),
            base_commit_hash: "0000".to_string(),
            git_commit_hash: "aaaa".to_string(),
        },
    );

    let metrics = ledger_proto::OracleMetrics {
        cycles: 12_345,
        allocations: 0,
        wall_ms: 4,
        rlimit: Some(50_000),
        solver_version: Some("z3-4.13".to_string()),
    };
    apply_ok(
        &mut state,
        &keys.oracle,
        1_002,
        Tx::ProofVerifiedWithMetrics {
            task_id: "task_a".to_string(),
            git_commit_hash: "aaaa".to_string(),
            artifact_hash: hash(0xab),
            metrics: metrics.clone(),
        },
    );
    assert_eq!(state.tasks["task_a"].status, TaskStatus::Completed);
    assert_eq!(
        state
            .proof_metrics
            .get(&("task_a".to_string(), "aaaa".to_string())),
        Some(&metrics)
    );
}
