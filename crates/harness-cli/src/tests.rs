//! Unit and in-process integration tests for `harness-cli`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ledger_core::{BoardEntry, TaskState, TaskStatus, WorkflowPhase};
use ledger_proto::{
    agent_uuid_from_pubkey, sign_block, AgentRole, BoardPostKind, FileHash, SigningKey, TaskNode,
    Tx, GENESIS_PREV_HASH,
};
use ledgerd::{LedgerClient, ProposeResponse, SequencerConfig, SequencerServer};

use crate::board::{format_tip_block, render_state_snapshot};
use crate::crypto::{decode_hex_32, encode_hex, generate_keypair_file, load_signing_key};
use crate::manifest::{build_spec_manifest, hash_file, hash_spec_manifest, load_dag_file};
use crate::{
    extract_ack, extract_state_snapshot, init_tracing, run_with_args, Cli, CliError, KeyRole,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("harness-cli-test-{pid}-{id}-{label}"));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn now_ns() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch");
    i64::try_from(dur.as_nanos()).expect("timestamp fits i64")
}

fn run_cli(args: &[&str]) -> Result<String, CliError> {
    let mut out = Vec::new();
    run_with_args(args, &mut out)?;
    Ok(String::from_utf8(out).expect("utf-8 cli output"))
}

#[test]
fn hex_encode_and_decode_validation() {
    let sample = [0x0au8; 32];
    let encoded = encode_hex(&sample);
    assert_eq!(encoded, "0a".repeat(32));
    assert_eq!(decode_hex_32("sample", &encoded).expect("decode"), sample);

    // Uppercase and surrounding whitespace are accepted
    let upper = format!("  {}\n", "AB".repeat(32));
    assert_eq!(decode_hex_32("upper", &upper).expect("decode"), [0xab; 32]);

    // Wrong length
    let err = decode_hex_32("short", "abcd").expect_err("must reject short hex");
    assert!(matches!(err, CliError::InvalidHex { .. }));

    // Invalid hex character
    let mut bad = "00".repeat(32);
    bad.replace_range(0..1, "z");
    let err = decode_hex_32("bad", &bad).expect_err("must reject non-hex");
    assert!(matches!(err, CliError::InvalidHex { .. }));
}

#[test]
fn keygen_writes_loadable_seed_for_all_roles() {
    init_tracing();
    init_tracing(); // exercises already-initialized branch

    let tmp = TempDir::new("keygen");
    for role in [
        KeyRole::Human,
        KeyRole::Auditor,
        KeyRole::Oracle,
        KeyRole::Coordinator,
    ] {
        let key_path = tmp.path.join("keys").join(format!("{}.key", role.as_str()));
        let generated = generate_keypair_file(role, &key_path).expect("keygen");
        assert_eq!(generated.role, role);

        let loaded = load_signing_key(&key_path).expect("load key");
        assert_eq!(loaded.verifying_key().to_bytes(), generated.pubkey);
        assert_eq!(
            agent_uuid_from_pubkey(&generated.pubkey),
            generated.agent_uuid
        );
    }

    let missing_err = load_signing_key(&tmp.path.join("missing.key")).expect_err("missing key");
    assert!(matches!(missing_err, CliError::Io(_)));
}

#[test]
fn spec_manifest_is_deterministic_sorted_and_validates_errors() {
    let tmp = TempDir::new("specs");
    let specs_dir = tmp.path.join("specs");
    let nested = specs_dir.join("nested");
    fs::create_dir_all(&nested).expect("create nested");

    fs::write(specs_dir.join("z_last.rs"), b"fn z() {}").expect("write z");
    fs::write(specs_dir.join("a_first.rs"), b"fn a() {}").expect("write a");
    fs::write(nested.join("b_inner.rs"), b"fn b() {}").expect("write b");

    let manifest1 = build_spec_manifest(&specs_dir).expect("manifest 1");
    let manifest2 = build_spec_manifest(&specs_dir).expect("manifest 2");
    assert_eq!(manifest1, manifest2);

    let paths: Vec<&str> = manifest1.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(paths, vec!["a_first.rs", "nested/b_inner.rs", "z_last.rs"]);

    assert_eq!(
        hash_spec_manifest(&manifest1),
        hash_spec_manifest(&manifest2)
    );
    assert_eq!(
        manifest1[0].blake3,
        hash_file(&specs_dir.join("a_first.rs")).expect("hash file")
    );

    // Non-directory error
    let file_err = build_spec_manifest(&specs_dir.join("a_first.rs")).expect_err("not a dir");
    assert!(matches!(file_err, CliError::InvalidSpecsDir { .. }));

    // Empty directory error
    let empty_dir = tmp.path.join("empty");
    fs::create_dir_all(&empty_dir).expect("create empty");
    let empty_err = build_spec_manifest(&empty_dir).expect_err("empty dir");
    assert!(matches!(empty_err, CliError::InvalidSpecsDir { .. }));
}

#[test]
fn dag_json_loading_supports_list_and_wrapped_formats_and_rejects_invalid() {
    let tmp = TempDir::new("dag");

    let list_path = tmp.path.join("dag-list.json");
    fs::write(
        &list_path,
        r#"[
            {"id": "task_a", "target_module": "mod_a", "depends_on": []},
            {"id": "task_b", "target_module": "mod_b", "depends_on": ["task_a"]}
        ]"#,
    )
    .expect("write list dag");
    let list_tasks = load_dag_file(&list_path).expect("load list dag");
    assert_eq!(list_tasks.len(), 2);
    assert_eq!(list_tasks[1].depends_on, vec!["task_a".to_string()]);

    let wrapped_path = tmp.path.join("dag-wrapped.json");
    fs::write(
        &wrapped_path,
        r#"{"tasks": [{"id": "task_x", "target_module": "mod_x", "depends_on": []}]}"#,
    )
    .expect("write wrapped dag");
    let wrapped_tasks = load_dag_file(&wrapped_path).expect("load wrapped dag");
    assert_eq!(wrapped_tasks.len(), 1);
    assert_eq!(wrapped_tasks[0].id, "task_x");

    let empty_path = tmp.path.join("dag-empty.json");
    fs::write(&empty_path, "[]").expect("write empty dag");
    assert!(matches!(
        load_dag_file(&empty_path),
        Err(CliError::InvalidDag(_))
    ));

    let bad_path = tmp.path.join("dag-bad.json");
    fs::write(&bad_path, "{not-valid-json").expect("write bad json");
    assert!(matches!(load_dag_file(&bad_path), Err(CliError::Json(_))));
}

#[test]
fn board_rendering_and_tip_block_formatting_cover_all_variants() {
    let empty_snapshot = render_state_snapshot(
        WorkflowPhase::Uninitialized,
        0,
        &GENESIS_PREV_HASH,
        &[],
        &[],
    );
    assert!(empty_snapshot.contains("Phase: Uninitialized"));
    assert!(empty_snapshot.contains("(none)"));
    assert!(empty_snapshot.contains("(no posts)"));

    let tasks = vec![
        TaskState {
            id: "task_a".to_string(),
            target_module: "crates/a".to_string(),
            depends_on: vec![],
            status: TaskStatus::Completed,
            locked_by: None,
            lease_until_ns: None,
            pending_commit: None,
            retry_count: 0,
        },
        TaskState {
            id: "task_b".to_string(),
            target_module: "crates/b".to_string(),
            depends_on: vec!["task_a".to_string()],
            status: TaskStatus::Locked,
            locked_by: Some([0x11; 16]),
            lease_until_ns: Some(9_999),
            pending_commit: None,
            retry_count: 2,
        },
    ];
    let board = vec![BoardEntry {
        height: 5,
        timestamp_ns: 12345,
        signer_uuid: [0x22; 16],
        task_id: "task_b".to_string(),
        kind: BoardPostKind::Handoff,
        payload_hash: [0x33; 32],
    }];
    let populated = render_state_snapshot(
        WorkflowPhase::AutonomousExecution,
        6,
        &[0xaa; 32],
        &tasks,
        &board,
    );
    assert!(populated.contains("task_b [Locked]"));
    assert!(populated.contains("deps=task_a"));
    assert!(populated.contains("retries=2"));
    assert!(populated.contains("kind=Handoff"));

    let key = SigningKey::from_bytes(&[7u8; 32]);
    let txs = vec![
        Tx::IntentSubmitted {
            instructions_hash: [1; 32],
            external_auditor_pubkey: [2; 32],
            oracle_pubkey: [3; 32],
            coordinator_pubkey: [4; 32],
        },
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: [5; 32],
            audit_report_hash: [6; 32],
        },
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![FileHash {
                path: "a.rs".to_string(),
                blake3: [7; 32],
            }],
        },
        Tx::DagConfirmed {
            tasks: vec![TaskNode {
                id: "t1".to_string(),
                target_module: "m1".to_string(),
                depends_on: vec![],
            }],
        },
        Tx::WorkVerified {
            final_commit_hash: "abc123".to_string(),
            test_report_hash: [8; 32],
        },
        Tx::BlueprintSealed {
            final_tip_hash: [9; 32],
        },
        Tx::AgentRegister {
            worker_pubkey: [10; 32],
            role: AgentRole::Worker,
            model_tier: "tier-1".to_string(),
        },
        Tx::LockClaim {
            task_id: "t1".to_string(),
            lease_until_ns: 999,
        },
        Tx::BoardPost {
            task_id: "t1".to_string(),
            kind: BoardPostKind::Progress,
            payload_hash: [11; 32],
        },
        Tx::TaskSplit {
            parent_task_id: "t1".to_string(),
            subtasks: vec![TaskNode {
                id: "t1a".to_string(),
                target_module: "m1".to_string(),
                depends_on: vec![],
            }],
        },
        Tx::ProofCandidate {
            task_id: "t1".to_string(),
            git_commit_hash: "deadbeef".to_string(),
        },
        Tx::ProofVerified {
            task_id: "t1".to_string(),
            git_commit_hash: "deadbeef".to_string(),
            artifact_hash: [12; 32],
        },
        Tx::ProofRejected {
            task_id: "t1".to_string(),
            git_commit_hash: "deadbeef".to_string(),
            error_log_hash: [13; 32],
        },
        Tx::LeaseExpire {
            task_id: "t1".to_string(),
        },
    ];

    for (idx, tx) in txs.into_iter().enumerate() {
        let block =
            sign_block(&key, idx as u64, GENESIS_PREV_HASH, 100 + idx as i64, tx).expect("sign tx");
        let line = format_tip_block(&block);
        assert!(line.contains(&format!("h={idx}")));
    }
}

#[test]
fn cli_argument_error_paths_and_response_validation() {
    let parse_err = run_cli(&["harness-cli", "unknown-cmd"]).expect_err("unknown cmd");
    assert!(matches!(parse_err, CliError::ArgParse(_)));
    assert!(parse_err.to_string().contains("argument parse error"));

    let empty_commit_err = run_cli(&[
        "harness-cli",
        "verify-work",
        "--report",
        "report.md",
        "--commit",
        "   ",
        "--key",
        "auditor.key",
        "--propose-addr",
        "inproc://unused",
    ])
    .expect_err("empty commit must fail");
    assert!(matches!(empty_commit_err, CliError::InvalidArgument(_)));

    // Invalid endpoint scheme propagates CliError::Ledgerd
    let bad_addr_err = run_cli(&[
        "harness-cli",
        "swarm-board",
        "--propose-addr",
        "invalid-scheme://nowhere",
    ])
    .expect_err("invalid address must fail");
    assert!(matches!(bad_addr_err, CliError::Ledgerd(_)));

    // Unexpected server response variants fail cleanly
    let snap_err = extract_state_snapshot(ProposeResponse::Blocks { blocks: vec![] })
        .err()
        .expect("non-snapshot must fail");
    assert!(matches!(snap_err, CliError::UnexpectedResponse(_)));

    let ack_err =
        extract_ack(ProposeResponse::Blocks { blocks: vec![] }).expect_err("non-ack must fail");
    assert!(matches!(ack_err, CliError::UnexpectedResponse(_)));

    let rej_err = extract_ack(ProposeResponse::Rejected {
        reason: "stale tip".to_string(),
    })
    .expect_err("rejected must map to ProposalRejected");
    assert!(matches!(rej_err, CliError::ProposalRejected(msg) if msg == "stale tip"));

    // Verify Debug impl on parsed Cli / Command
    let parsed = <Cli as clap::Parser>::try_parse_from([
        "harness-cli",
        "seal",
        "--key",
        "human.key",
        "--propose-addr",
        "inproc://seal-check",
    ])
    .expect("parse seal");
    assert!(format!("{parsed:?}").contains("Seal"));

    // Verify I/O write error propagation through write_line
    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken pipe",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let tmp = TempDir::new("failing-writer");
    let key_out = tmp.path.join("k.key");
    let write_err = run_with_args(
        [
            "harness-cli",
            "keygen",
            "--role",
            "human",
            "--out",
            key_out.to_str().expect("utf8 path"),
        ],
        &mut FailingWriter,
    )
    .expect_err("broken pipe must return Io error");
    assert!(matches!(write_err, CliError::Io(_)));
}

#[test]
fn full_five_gate_cli_workflow_and_swarm_board_follow() {
    let tmp = TempDir::new("five-gates");
    let pid = std::process::id();
    let seq_id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let propose_addr = format!("inproc://harness-cli-propose-{pid}-{seq_id}");
    let tip_addr = format!("inproc://harness-cli-tip-{pid}-{seq_id}");

    // Generate all 4 role keys through the CLI keygen subcommand
    let human_key_path = tmp.path.join("human.key");
    let auditor_key_path = tmp.path.join("auditor.key");
    let oracle_key_path = tmp.path.join("oracle.key");
    let coordinator_key_path = tmp.path.join("coordinator.key");

    let human_out = run_cli(&[
        "harness-cli",
        "keygen",
        "--role",
        "human",
        "--out",
        human_key_path.to_str().expect("utf8 path"),
    ])
    .expect("human keygen");
    assert!(human_out.contains("role=human"));
    assert!(human_out.contains("pubkey="));
    assert!(human_out.contains("agent_uuid="));

    run_cli(&[
        "harness-cli",
        "keygen",
        "--role",
        "auditor",
        "--out",
        auditor_key_path.to_str().expect("utf8 path"),
    ])
    .expect("auditor keygen");
    run_cli(&[
        "harness-cli",
        "keygen",
        "--role",
        "oracle",
        "--out",
        oracle_key_path.to_str().expect("utf8 path"),
    ])
    .expect("oracle keygen");
    run_cli(&[
        "harness-cli",
        "keygen",
        "--role",
        "coordinator",
        "--out",
        coordinator_key_path.to_str().expect("utf8 path"),
    ])
    .expect("coordinator keygen");

    let human_key = load_signing_key(&human_key_path).expect("load human");
    let auditor_key = load_signing_key(&auditor_key_path).expect("load auditor");
    let oracle_key = load_signing_key(&oracle_key_path).expect("load oracle");
    let coordinator_key = load_signing_key(&coordinator_key_path).expect("load coordinator");

    let human_pub = human_key.verifying_key().to_bytes();
    let auditor_pub_hex = encode_hex(&auditor_key.verifying_key().to_bytes());
    let oracle_pub_hex = encode_hex(&oracle_key.verifying_key().to_bytes());
    let coordinator_pub_hex = encode_hex(&coordinator_key.verifying_key().to_bytes());

    // Start in-process ledgerd SequencerServer
    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("project.ledger"),
        meta_ledger_path: tmp.path.join("meta.ledger"),
        human_root_pubkey: human_pub,
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
    })
    .expect("start sequencer");

    // Prepare input artifacts
    let instructions_path = tmp.path.join("instructions.md");
    fs::write(
        &instructions_path,
        b"# Project Intent\nBuild verified kernel.",
    )
    .expect("write");

    let audit_path = tmp.path.join("audit.md");
    fs::write(&audit_path, b"# Audit Report\nSpecs reviewed.").expect("write");

    let specs_dir = tmp.path.join("specs");
    fs::create_dir_all(&specs_dir).expect("create specs");
    fs::write(
        specs_dir.join("spec.rs"),
        b"pub fn invariant() -> bool { true }",
    )
    .expect("write");

    let dag_path = tmp.path.join("dag.json");
    fs::write(
        &dag_path,
        r#"[{"id": "task_1", "target_module": "crates/kernel", "depends_on": []}]"#,
    )
    .expect("write dag");

    let test_report_path = tmp.path.join("test-report.md");
    fs::write(
        &test_report_path,
        b"# Verification Report\nAll tests passed.",
    )
    .expect("write");

    // Gate 1: submit-intent
    let out1 = run_cli(&[
        "harness-cli",
        "submit-intent",
        "--file",
        instructions_path.to_str().expect("path"),
        "--key",
        human_key_path.to_str().expect("path"),
        "--auditor-pubkey",
        &auditor_pub_hex,
        "--oracle-pubkey",
        &oracle_pub_hex,
        "--coordinator-pubkey",
        &coordinator_pub_hex,
        "--propose-addr",
        &propose_addr,
    ])
    .expect("submit-intent");
    assert!(out1.contains("committed=IntentSubmitted height=0"));

    // Gate 2: audit-blueprint
    let out2 = run_cli(&[
        "harness-cli",
        "audit-blueprint",
        "--report",
        audit_path.to_str().expect("path"),
        "--specs",
        specs_dir.to_str().expect("path"),
        "--key",
        auditor_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("audit-blueprint");
    assert!(out2.contains("committed=BlueprintValidated height=1"));

    // Gate 3: confirm-blueprint
    let out3 = run_cli(&[
        "harness-cli",
        "confirm-blueprint",
        "--specs",
        specs_dir.to_str().expect("path"),
        "--key",
        human_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("confirm-blueprint");
    assert!(out3.contains("committed=BlueprintConfirmed height=2"));

    // Gate 4: confirm-dag
    let out4 = run_cli(&[
        "harness-cli",
        "confirm-dag",
        "--dag",
        dag_path.to_str().expect("path"),
        "--key",
        human_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("confirm-dag");
    assert!(out4.contains("committed=DagConfirmed height=3"));

    // Missing --tip-addr when --follow is set must fail cleanly
    let missing_tip = run_cli(&[
        "harness-cli",
        "swarm-board",
        "--propose-addr",
        &propose_addr,
        "--follow",
    ])
    .expect_err("follow without tip-addr must fail");
    assert!(matches!(missing_tip, CliError::MissingTipAddr));

    // AutonomousExecution: worker claims task_1, posts board handoff, submits proofCandidate,
    // and oracle verifies it so we transition to AwaitingExternalVerification.
    let worker_key = SigningKey::from_bytes(&[0x55; 32]);
    let client = LedgerClient::connect(&propose_addr).expect("connect client");

    let propose = |signer: &SigningKey, tx: Tx| -> u64 {
        let (height, tip_hash) = match client.get_state().expect("get_state") {
            ProposeResponse::StateSnapshot {
                height, tip_hash, ..
            } => (height, tip_hash),
            other => panic!("unexpected state: {other:?}"),
        };
        let block = sign_block(signer, height, tip_hash, now_ns(), tx).expect("sign");
        match client.propose_block(tip_hash, block).expect("propose") {
            ProposeResponse::Ack { height, .. } => height,
            other => panic!("unexpected propose response: {other:?}"),
        }
    };

    propose(
        &coordinator_key,
        Tx::AgentRegister {
            worker_pubkey: worker_key.verifying_key().to_bytes(),
            role: AgentRole::Worker,
            model_tier: "tier-1".to_string(),
        },
    );
    propose(
        &worker_key,
        Tx::LockClaim {
            task_id: "task_1".to_string(),
            lease_until_ns: now_ns() + 60_000_000_000,
        },
    );
    propose(
        &worker_key,
        Tx::BoardPost {
            task_id: "task_1".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: [0x99; 32],
        },
    );

    // Inspect swarm-board snapshot (without --follow)
    let board_out = run_cli(&[
        "harness-cli",
        "swarm-board",
        "--propose-addr",
        &propose_addr,
    ])
    .expect("swarm-board");
    assert!(board_out.contains("Phase: AutonomousExecution"));
    assert!(board_out.contains("task_1 [Locked]"));
    assert!(board_out.contains("kind=Handoff"));

    // Test swarm-board --follow with max-events=1 while another thread submits ProofCandidate
    let propose_addr_bg = propose_addr.clone();
    let tip_addr_bg = tip_addr.clone();
    let follower = thread::spawn(move || {
        run_cli(&[
            "harness-cli",
            "swarm-board",
            "--propose-addr",
            &propose_addr_bg,
            "--tip-addr",
            &tip_addr_bg,
            "--follow",
            "--max-events",
            "1",
        ])
    });

    thread::sleep(Duration::from_millis(80));
    propose(
        &worker_key,
        Tx::ProofCandidate {
            task_id: "task_1".to_string(),
            git_commit_hash: "feedface1234".to_string(),
        },
    );

    let follow_out = follower
        .join()
        .expect("follower thread panicked")
        .expect("swarm-board --follow");
    assert!(follow_out.contains("ProofCandidate(task=task_1, commit=feedface1234)"));

    // Oracle verifies proof -> transitions to AwaitingExternalVerification
    propose(
        &oracle_key,
        Tx::ProofVerified {
            task_id: "task_1".to_string(),
            git_commit_hash: "feedface1234".to_string(),
            artifact_hash: [0x77; 32],
        },
    );

    // Gate 5a: verify-work
    let out5a = run_cli(&[
        "harness-cli",
        "verify-work",
        "--report",
        test_report_path.to_str().expect("path"),
        "--commit",
        "feedface1234",
        "--key",
        auditor_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("verify-work");
    assert!(out5a.contains("committed=WorkVerified"));

    // Gate 5b: seal
    let out5b = run_cli(&[
        "harness-cli",
        "seal",
        "--key",
        human_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("seal");
    assert!(out5b.contains("committed=BlueprintSealed"));

    // Attempting another seal after Sealed must return ProposalRejected
    let rejected = run_cli(&[
        "harness-cli",
        "seal",
        "--key",
        human_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect_err("sealed ledger must reject");
    assert!(matches!(rejected, CliError::ProposalRejected(_)));

    server.shutdown().expect("shutdown sequencer");
}
