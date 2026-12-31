//! Unit and in-process integration tests for `harness-cli`.

use std::collections::BTreeMap;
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

use crate::board::{
    format_blob_preview, format_tip_block, render_state_snapshot, render_state_snapshot_with_blobs,
};
use crate::crypto::{decode_hex_32, encode_hex, generate_keypair_file, load_signing_key};
use crate::manifest::{
    build_spec_manifest, collect_hardened_spec_manifest, hash_file, hash_spec_manifest,
    load_dag_file,
};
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
    let mut full = Vec::with_capacity(args.len() + 1);
    let inject_plaintext =
        args.len() >= 2 && !matches!(args[1], "daemon" | "--help" | "-h" | "--version" | "-V");
    if let Some((first, rest)) = args.split_first() {
        full.push(*first);
        if inject_plaintext {
            full.push("--allow-plaintext-key");
        }
        full.extend_from_slice(rest);
    }
    let mut out = Vec::new();
    run_with_args(full, &mut out)?;
    Ok(String::from_utf8(out).expect("utf-8 cli output"))
}

fn run_cli_strict(args: &[&str]) -> Result<String, CliError> {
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
fn hardened_spec_manifest_includes_root_files_without_duplicates() {
    let tmp = TempDir::new("hardened-manifest");
    let repo_root = tmp.path.join("repo");
    let specs_dir = repo_root.join("specs");
    let src_dir = repo_root.join("src");
    fs::create_dir_all(&specs_dir).expect("create specs");
    fs::create_dir_all(&src_dir).expect("create src");

    fs::write(specs_dir.join("invariants.rs"), b"pub fn inv() {}").expect("write spec");
    fs::write(repo_root.join("Cargo.toml"), b"[package]\nname = \"demo\"").expect("write toml");
    fs::write(repo_root.join("Cargo.lock"), b"# lock").expect("write lock");
    fs::write(repo_root.join("build.rs"), b"fn main() {}").expect("write build.rs");
    fs::write(src_dir.join("lib.rs"), b"pub mod specs;").expect("write lib.rs");

    let manifest =
        collect_hardened_spec_manifest(&specs_dir, Some(&repo_root)).expect("hardened manifest");
    let paths: Vec<&str> = manifest.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "Cargo.lock",
            "Cargo.toml",
            "build.rs",
            "specs/invariants.rs",
            "src/lib.rs",
        ]
    );

    // Overlap case: specs_dir == repo_root must not duplicate hardened root files
    let overlap_manifest =
        collect_hardened_spec_manifest(&repo_root, Some(&repo_root)).expect("overlap manifest");
    let overlap_paths: Vec<&str> = overlap_manifest
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(overlap_paths, paths);

    // External specs_dir outside repo_root falls back to specs-relative path while including root files
    let external_specs = tmp.path.join("external-specs");
    fs::create_dir_all(&external_specs).expect("create external specs");
    fs::write(external_specs.join("ext.rs"), b"pub fn ext() {}").expect("write ext");
    let external_manifest = collect_hardened_spec_manifest(&external_specs, Some(&repo_root))
        .expect("external manifest");
    let external_paths: Vec<&str> = external_manifest
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    assert_eq!(
        external_paths,
        vec![
            "Cargo.lock",
            "Cargo.toml",
            "build.rs",
            "ext.rs",
            "src/lib.rs",
        ]
    );

    // Non-directory repo_root must fail cleanly
    let bad_root = collect_hardened_spec_manifest(&specs_dir, Some(&repo_root.join("Cargo.toml")))
        .expect_err("file repo_root must fail");
    assert!(matches!(bad_root, CliError::InvalidSpecsDir { .. }));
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
            pending_base_commit: None,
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
            pending_base_commit: None,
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
    assert!(!populated.contains("preview="));

    let mut previews = BTreeMap::new();
    previews.insert([0x33; 32], "ready for review".to_string());
    let with_preview = render_state_snapshot_with_blobs(
        WorkflowPhase::AutonomousExecution,
        6,
        &[0xaa; 32],
        &tasks,
        &board,
        &previews,
    );
    assert!(with_preview.contains("preview=\"ready for review\""));

    assert_eq!(
        format_blob_preview(b"line 1\n  line 2\tline 3"),
        Some("line 1 line 2 line 3".to_string())
    );
    assert_eq!(format_blob_preview(b"   \n\t  "), None);
    assert_eq!(format_blob_preview(&[0xff, 0xfe]), None);
    let long_blob = "a".repeat(150);
    let truncated = format_blob_preview(long_blob.as_bytes()).expect("truncated preview");
    assert!(truncated.ends_with("..."));
    assert_eq!(truncated.len(), 123);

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
        Tx::BlueprintRejected {
            audit_report_hash: [14; 32],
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
        Tx::WorkRejected {
            test_report_hash: [15; 32],
            reopen_tasks: vec!["t1".to_string()],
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
            base_commit_hash: "0000aaaa".to_string(),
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

    let empty_reopen_err = run_cli(&[
        "harness-cli",
        "reject-work",
        "--report",
        "reject.md",
        "--reopen",
        "   ",
        "--key",
        "auditor.key",
        "--propose-addr",
        "inproc://unused",
    ])
    .expect_err("empty reopen task id must fail");
    assert!(matches!(empty_reopen_err, CliError::InvalidArgument(_)));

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
        blobs_dir: Some(tmp.path.join("blobs")),
        human_root_pubkey: human_pub,
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        max_clock_skew_ns: Some(300_000_000_000),
        http: None,
    })
    .expect("start sequencer");

    // Prepare input artifacts
    let instructions_bytes = b"# Project Intent\nBuild verified kernel.";
    let instructions_path = tmp.path.join("instructions.md");
    fs::write(&instructions_path, instructions_bytes).expect("write");

    let blueprint_reject_bytes = b"# Rejection\nMissing invariant proof spec.";
    let blueprint_reject_path = tmp.path.join("blueprint-reject.md");
    fs::write(&blueprint_reject_path, blueprint_reject_bytes).expect("write");

    let audit_bytes = b"# Audit Report\nSpecs reviewed.";
    let audit_path = tmp.path.join("audit.md");
    fs::write(&audit_path, audit_bytes).expect("write");

    let repo_root = tmp.path.join("repo");
    let specs_dir = repo_root.join("specs");
    let src_dir = repo_root.join("src");
    fs::create_dir_all(&specs_dir).expect("create specs");
    fs::create_dir_all(&src_dir).expect("create src");
    fs::write(
        specs_dir.join("spec.rs"),
        b"pub fn invariant() -> bool { true }",
    )
    .expect("write");
    fs::write(
        repo_root.join("Cargo.toml"),
        b"[package]\nname = \"kernel\"",
    )
    .expect("write toml");
    fs::write(repo_root.join("build.rs"), b"fn main() {}").expect("write build.rs");
    fs::write(src_dir.join("lib.rs"), b"pub mod specs;").expect("write lib.rs");

    let dag_path = tmp.path.join("dag.json");
    fs::write(
        &dag_path,
        r#"[{"id": "task_1", "target_module": "crates/kernel", "depends_on": []}]"#,
    )
    .expect("write dag");

    let work_reject_bytes = b"# Work Rejected\nReopen task_1 for edge case.";
    let work_reject_path = tmp.path.join("work-reject.md");
    fs::write(&work_reject_path, work_reject_bytes).expect("write");

    let test_report_bytes = b"# Verification Report\nAll tests passed.";
    let test_report_path = tmp.path.join("test-report.md");
    fs::write(&test_report_path, test_report_bytes).expect("write");

    // Gate 1: submit-intent (stores instructions blob)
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

    let client = LedgerClient::connect(&propose_addr).expect("connect client");
    assert_eq!(
        client
            .get_blob(*blake3::hash(instructions_bytes).as_bytes())
            .expect("instructions blob stored"),
        instructions_bytes
    );

    // Gate 2 (rejection): reject-blueprint -> AwaitingBlueprintRevision
    let out_rej_bp = run_cli(&[
        "harness-cli",
        "reject-blueprint",
        "--report",
        blueprint_reject_path.to_str().expect("path"),
        "--key",
        auditor_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("reject-blueprint");
    assert!(out_rej_bp.contains("committed=BlueprintRejected height=1"));
    assert_eq!(
        client
            .get_blob(*blake3::hash(blueprint_reject_bytes).as_bytes())
            .expect("blueprint rejection report blob stored"),
        blueprint_reject_bytes
    );

    // Revision submit-intent returns to AwaitingBlueprintAudit
    let out1_rev = run_cli(&[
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
    .expect("revision submit-intent");
    assert!(out1_rev.contains("committed=IntentSubmitted height=2"));

    // Gate 2: audit-blueprint (stores audit report blob)
    let out2 = run_cli(&[
        "harness-cli",
        "audit-blueprint",
        "--report",
        audit_path.to_str().expect("path"),
        "--specs",
        specs_dir.to_str().expect("path"),
        "--repo-root",
        repo_root.to_str().expect("path"),
        "--key",
        auditor_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("audit-blueprint");
    assert!(out2.contains("committed=BlueprintValidated height=3"));
    assert_eq!(
        client
            .get_blob(*blake3::hash(audit_bytes).as_bytes())
            .expect("audit report blob stored"),
        audit_bytes
    );

    // Gate 3: confirm-blueprint with --repo-root (hardened manifest: spec.rs + Cargo.toml + build.rs + src/lib.rs)
    let out3 = run_cli(&[
        "harness-cli",
        "confirm-blueprint",
        "--specs",
        specs_dir.to_str().expect("path"),
        "--repo-root",
        repo_root.to_str().expect("path"),
        "--key",
        human_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("confirm-blueprint");
    assert!(out3.contains("committed=BlueprintConfirmed height=4"));
    assert!(out3.contains("files=4"));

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
    assert!(out4.contains("committed=DagConfirmed height=5"));

    // Missing --tip-addr when --follow is set must fail cleanly (isolated from user ~/.axl/projects.json)
    let mut missing_tip_out = Vec::new();
    let stop_flag = std::sync::atomic::AtomicBool::new(false);
    let missing_tip = crate::execute_command_with_home(
        crate::Command::SwarmBoard {
            propose_addr: Some(propose_addr.clone()),
            tip_addr: None,
            follow: true,
            max_events: None,
        },
        None,
        true,
        &tmp.path.join(".axl-missing-tip"),
        &stop_flag,
        &mut missing_tip_out,
    )
    .expect_err("follow without tip-addr must fail");
    assert!(matches!(missing_tip, CliError::MissingTipAddr));

    // AutonomousExecution: worker claims task_1, posts board handoff (with blob + missing blob),
    // submits proofCandidate, and oracle verifies it so we transition to AwaitingExternalVerification.
    let worker_key = SigningKey::from_bytes(&[0x55; 32]);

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

    let handoff_hash = client
        .put_blob(b"Completed invariant proof\nready for oracle")
        .expect("store handoff blob");
    propose(
        &worker_key,
        Tx::BoardPost {
            task_id: "task_1".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: handoff_hash,
        },
    );
    // Repeat same payload hash to exercise dedup cache, plus an unstored hash
    propose(
        &worker_key,
        Tx::BoardPost {
            task_id: "task_1".to_string(),
            kind: BoardPostKind::Progress,
            payload_hash: handoff_hash,
        },
    );
    propose(
        &worker_key,
        Tx::BoardPost {
            task_id: "task_1".to_string(),
            kind: BoardPostKind::Progress,
            payload_hash: [0x99; 32],
        },
    );

    // Inspect swarm-board snapshot (without --follow) and verify blob preview resolution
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
    assert!(board_out.contains("preview=\"Completed invariant proof ready for oracle\""));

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
            base_commit_hash: "000011112222".to_string(),
            git_commit_hash: "feedface1234".to_string(),
        },
    );

    let follow_out = follower
        .join()
        .expect("follower thread panicked")
        .expect("swarm-board --follow");
    assert!(
        follow_out.contains("ProofCandidate(task=task_1, base=000011112222, commit=feedface1234)")
    );

    // Oracle verifies proof -> transitions to AwaitingExternalVerification
    propose(
        &oracle_key,
        Tx::ProofVerified {
            task_id: "task_1".to_string(),
            git_commit_hash: "feedface1234".to_string(),
            artifact_hash: [0x77; 32],
        },
    );

    // Gate 5a (rejection): reject-work reopens task_1 and transitions back to AutonomousExecution
    let out_rej_work = run_cli(&[
        "harness-cli",
        "reject-work",
        "--report",
        work_reject_path.to_str().expect("path"),
        "--reopen",
        "task_1",
        "--key",
        auditor_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("reject-work");
    assert!(out_rej_work.contains("committed=WorkRejected"));
    assert!(out_rej_work.contains("reopened=task_1"));
    assert_eq!(
        client
            .get_blob(*blake3::hash(work_reject_bytes).as_bytes())
            .expect("work rejection report blob stored"),
        work_reject_bytes
    );

    // Re-claim, re-submit, and re-verify reopened task_1
    propose(
        &worker_key,
        Tx::LockClaim {
            task_id: "task_1".to_string(),
            lease_until_ns: now_ns() + 60_000_000_000,
        },
    );
    propose(
        &worker_key,
        Tx::ProofCandidate {
            task_id: "task_1".to_string(),
            base_commit_hash: "feedface1234".to_string(),
            git_commit_hash: "cafebabe5678".to_string(),
        },
    );
    propose(
        &oracle_key,
        Tx::ProofVerified {
            task_id: "task_1".to_string(),
            git_commit_hash: "cafebabe5678".to_string(),
            artifact_hash: [0x88; 32],
        },
    );

    // Gate 5a: verify-work (stores test report blob)
    let out5a = run_cli(&[
        "harness-cli",
        "verify-work",
        "--report",
        test_report_path.to_str().expect("path"),
        "--commit",
        "cafebabe5678",
        "--key",
        auditor_key_path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
    ])
    .expect("verify-work");
    assert!(out5a.contains("committed=WorkVerified"));
    assert_eq!(
        client
            .get_blob(*blake3::hash(test_report_bytes).as_bytes())
            .expect("test report blob stored"),
        test_report_bytes
    );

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

    // Run doctor against the live Sealed ledger before shutting down.
    let sealed_cfg = crate::config::LoadedConfig {
        root_dir: tmp.path.clone(),
        config_path: tmp.path.join(".axiomledger/config.json"),
        config: crate::config::WorkspaceConfig {
            repo: ".".to_string(),
            propose_addr: propose_addr.clone(),
            tip_addr: tip_addr.clone(),
            ledger: "project.ledger".to_string(),
            meta_ledger: "meta.ledger".to_string(),
            keys: crate::config::RoleKeyPaths {
                human: "human.key".to_string(),
                auditor: "auditor.key".to_string(),
                oracle: "oracle.key".to_string(),
                coordinator: "coordinator.key".to_string(),
            },
            pubkeys: crate::config::RolePubKeys {
                human: encode_hex(&human_pub),
                auditor: encode_hex(&auditor_key.verifying_key().to_bytes()),
                oracle: encode_hex(&oracle_key.verifying_key().to_bytes()),
                coordinator: encode_hex(&coordinator_key.verifying_key().to_bytes()),
            },
        },
    };
    let mut sealed_doc_out = Vec::new();
    crate::doctor::run_doctor(&sealed_cfg, None, &mut sealed_doc_out).expect("doctor sealed");
    assert!(String::from_utf8(sealed_doc_out)
        .expect("utf8")
        .contains("ledger is Sealed"));

    server.shutdown().expect("shutdown sequencer");

    // Archive sealed ledger via run_new_run into <genesis_hash>.ledger.
    let mut new_run_out = Vec::new();
    crate::doctor::run_new_run(&sealed_cfg, &mut new_run_out).expect("archive sealed ledger");
    let new_run_text = String::from_utf8(new_run_out).expect("utf8");
    assert!(new_run_text.contains("ready_for_new_run=true"));
    assert!(!tmp.path.join("project.ledger").exists());
}

#[test]
fn init_workspace_and_config_discovery_work_cross_platform() {
    use crate::config::{discover_config, init_workspace, load_config_file, InitOptions};

    let tmp = TempDir::new("init-workspace");
    let opts = InitOptions {
        root_dir: tmp.path.clone(),
        repo: tmp.path.clone(),
        keys_dir: Some(tmp.path.join(".axiomledger/keys")),
        propose_addr: "tcp://127.0.0.1:7190".to_string(),
        tip_addr: "tcp://127.0.0.1:7191".to_string(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    };

    let first = init_workspace(&opts).expect("init workspace");
    assert!(first.config_path.is_file());
    assert!(first.key_path(KeyRole::Human).is_file());
    assert!(first.key_path(KeyRole::Auditor).is_file());
    assert!(first.key_path(KeyRole::Oracle).is_file());
    assert!(first.key_path(KeyRole::Coordinator).is_file());
    assert_eq!(first.config.repo, ".");
    assert_eq!(first.repo_path(), tmp.path.join("."));
    assert!(first.ledger_path().ends_with("active.ledger"));
    assert!(first.meta_ledger_path().ends_with("meta.ledger"));

    // Idempotent re-init preserves existing keys.
    let second = init_workspace(&opts).expect("re-init workspace");
    assert_eq!(first.pubkey(KeyRole::Human), second.pubkey(KeyRole::Human));
    assert_eq!(
        first.pubkey(KeyRole::Auditor),
        second.pubkey(KeyRole::Auditor)
    );
    assert_eq!(
        first.pubkey(KeyRole::Oracle),
        second.pubkey(KeyRole::Oracle)
    );
    assert_eq!(
        first.pubkey(KeyRole::Coordinator),
        second.pubkey(KeyRole::Coordinator)
    );

    // --force regenerates keys.
    let mut forced_opts = opts.clone();
    forced_opts.force = true;
    let forced = init_workspace(&forced_opts).expect("forced init");
    assert_ne!(first.pubkey(KeyRole::Human), forced.pubkey(KeyRole::Human));

    // Discovery from a nested subdirectory finds .axiomledger/config.json.
    let nested = tmp.path.join("a/b/c");
    fs::create_dir_all(&nested).expect("create nested dir");
    let discovered = discover_config(None, &nested)
        .expect("discover config")
        .expect("config should be found");
    assert_eq!(discovered.config, forced.config);

    // Explicit config path loads directly.
    let explicit = discover_config(Some(&forced.config_path), &nested)
        .expect("explicit discover")
        .expect("explicit config found");
    assert_eq!(explicit.config, forced.config);

    let reloaded = load_config_file(&forced.config_path).expect("reload config");
    assert_eq!(reloaded.root_dir, tmp.path);

    // Relative sub-repo path is normalized.
    let sub_repo = tmp.path.join("subrepo");
    fs::create_dir_all(&sub_repo).expect("create subrepo");
    let sub_loaded = init_workspace(&InitOptions {
        root_dir: tmp.path.clone(),
        repo: sub_repo,
        keys_dir: Some(tmp.path.join(".axiomledger/keys")),
        propose_addr: "tcp://127.0.0.1:7190".to_string(),
        tip_addr: "tcp://127.0.0.1:7191".to_string(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    })
    .expect("init with subrepo");
    assert_eq!(sub_loaded.config.repo, "subrepo");

    // Empty temp dir without config returns None.
    let empty_dir = TempDir::new("no-config");
    let missing = discover_config(None, &empty_dir.path).expect("discover in empty dir");
    assert!(missing.is_none());
}

#[test]
fn supervisor_builds_isolated_daemon_specs_and_dispatches_help() {
    use std::path::Path;
    use swarm_runtime::WorkerPreset;

    use crate::config::{init_workspace, InitOptions};
    use crate::supervisor::{build_daemon_specs, run_daemon, run_up, DaemonKind, UpOptions};

    let tmp = TempDir::new("supervisor-specs");
    let loaded = init_workspace(&InitOptions {
        root_dir: tmp.path.clone(),
        repo: tmp.path.clone(),
        keys_dir: Some(tmp.path.join(".axiomledger/keys")),
        propose_addr: "tcp://127.0.0.1:7192".to_string(),
        tip_addr: "tcp://127.0.0.1:7193".to_string(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    })
    .expect("init workspace");

    let preset_specs = build_daemon_specs(
        &loaded,
        &UpOptions {
            worker: Some(WorkerPreset::Codex),
            workers: 2,
            worker_cmd: None,
            worker_args: Vec::new(),
            lease_secs: 900,
            sandbox: swarm_runtime::SandboxMode::Srt,
            mock_verus: true,
            verus_bin: Some(PathBuf::from("cargo-verus")),
            verify_cmd: Some("pytest".to_string()),
            verify_args: vec!["-q".to_string()],
            oracle_timeout_secs: Some(120),
            oracle_rlimit: Some(500),
            holdout_cmd: Some("holdout-check".to_string()),
            holdout_args: vec!["--strict".to_string()],
            vacuity_cmd: Some("vacuity-check".to_string()),
            vacuity_args: vec!["--sat".to_string()],
            mutation_cmd: Some("mutation-check".to_string()),
            mutation_args: vec!["--quick".to_string()],
            bench_cmd: Some("bench-check".to_string()),
            bench_args: vec!["--json".to_string()],
            no_swarm: false,
            http_addr: Some("127.0.0.1:8443".to_string()),
            api_token: Some("secret-token".to_string()),
            tls_cert: Some(PathBuf::from("tls.crt")),
            tls_key: Some(PathBuf::from("tls.key")),
            tls_client_ca: Some(PathBuf::from("ca.crt")),
            assistant_cmd: None,
            assistant_args: Vec::new(),
        },
    );
    assert_eq!(preset_specs.len(), 3);
    assert_eq!(preset_specs[0].name, "ledgerd");
    assert!(preset_specs[0].args.contains(&"ledgerd".to_string()));
    assert!(preset_specs[0].args.contains(&"--http-addr".to_string()));
    assert!(preset_specs[0].args.contains(&"--api-token".to_string()));
    assert!(preset_specs[0].args.contains(&"--tls-cert".to_string()));
    assert!(preset_specs[0].args.contains(&"--tls-key".to_string()));
    assert!(preset_specs[0]
        .args
        .contains(&"--tls-client-ca".to_string()));
    assert!(!preset_specs[0]
        .args
        .contains(&"--assistant-cmd".to_string()));
    assert!(!preset_specs[0].args.contains(&"codex".to_string()));
    assert_eq!(preset_specs[1].name, "oracle");
    assert!(preset_specs[1].args.contains(&"--mock-verus".to_string()));
    assert!(preset_specs[1].args.contains(&"--verus-bin".to_string()));
    assert!(preset_specs[1].args.contains(&"--verify-cmd".to_string()));
    assert!(preset_specs[1].args.contains(&"--verify-arg".to_string()));
    assert_eq!(preset_specs[2].name, "swarm");
    assert!(preset_specs[2].args.contains(&"--worker".to_string()));
    assert!(preset_specs[2].args.contains(&"codex".to_string()));
    assert!(preset_specs[2].args.contains(&"--deny-read".to_string()));

    let custom_specs = build_daemon_specs(
        &loaded,
        &UpOptions {
            worker: None,
            workers: 1,
            worker_cmd: Some("opencode".to_string()),
            worker_args: vec!["run".to_string(), "{prompt}".to_string()],
            lease_secs: 900,
            sandbox: swarm_runtime::SandboxMode::None,
            mock_verus: false,
            verus_bin: None,
            verify_cmd: None,
            verify_args: Vec::new(),
            oracle_timeout_secs: None,
            oracle_rlimit: None,
            holdout_cmd: None,
            holdout_args: Vec::new(),
            vacuity_cmd: None,
            vacuity_args: Vec::new(),
            mutation_cmd: None,
            mutation_args: Vec::new(),
            bench_cmd: None,
            bench_args: Vec::new(),
            no_swarm: false,
            http_addr: None,
            api_token: None,
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant_cmd: None,
            assistant_args: Vec::new(),
        },
    );
    assert!(custom_specs[2].args.contains(&"--worker-cmd".to_string()));
    assert!(custom_specs[2].args.contains(&"opencode".to_string()));
    assert!(custom_specs[2].args.contains(&"--worker-arg".to_string()));

    let no_swarm_specs = build_daemon_specs(
        &loaded,
        &UpOptions {
            worker: Some(WorkerPreset::Opencode),
            workers: 1,
            worker_cmd: None,
            worker_args: Vec::new(),
            lease_secs: 900,
            sandbox: swarm_runtime::SandboxMode::None,
            mock_verus: false,
            verus_bin: None,
            verify_cmd: None,
            verify_args: Vec::new(),
            oracle_timeout_secs: None,
            oracle_rlimit: None,
            holdout_cmd: None,
            holdout_args: Vec::new(),
            vacuity_cmd: None,
            vacuity_args: Vec::new(),
            mutation_cmd: None,
            mutation_args: Vec::new(),
            bench_cmd: None,
            bench_args: Vec::new(),
            no_swarm: true,
            http_addr: None,
            api_token: None,
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant_cmd: None,
            assistant_args: Vec::new(),
        },
    );
    assert_eq!(no_swarm_specs.len(), 2);
    assert!(
        !no_swarm_specs[0]
            .args
            .contains(&"--assistant-cmd".to_string()),
        "ledgerd must not inherit --worker preset as --assistant-cmd (LLM06 least privilege)"
    );

    let explicit_asst_specs = build_daemon_specs(
        &loaded,
        &UpOptions {
            worker: None,
            workers: 1,
            worker_cmd: None,
            worker_args: Vec::new(),
            lease_secs: 900,
            sandbox: swarm_runtime::SandboxMode::None,
            mock_verus: true,
            verus_bin: None,
            verify_cmd: None,
            verify_args: Vec::new(),
            oracle_timeout_secs: None,
            oracle_rlimit: None,
            holdout_cmd: None,
            holdout_args: Vec::new(),
            vacuity_cmd: None,
            vacuity_args: Vec::new(),
            mutation_cmd: None,
            mutation_args: Vec::new(),
            bench_cmd: None,
            bench_args: Vec::new(),
            no_swarm: true,
            http_addr: None,
            api_token: None,
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant_cmd: Some("claude".to_string()),
            assistant_args: vec!["-p".to_string(), "{prompt}".to_string()],
        },
    );
    assert!(explicit_asst_specs[0].args.contains(&"claude".to_string()));

    // Zero workers fails fast before spawning any child process.
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut out = Vec::new();
    let zero_err = run_up(
        Path::new("axiomledger"),
        &loaded,
        &UpOptions {
            worker: Some(WorkerPreset::Mock),
            workers: 0,
            worker_cmd: None,
            worker_args: Vec::new(),
            lease_secs: 900,
            sandbox: swarm_runtime::SandboxMode::None,
            mock_verus: true,
            verus_bin: None,
            verify_cmd: None,
            verify_args: Vec::new(),
            oracle_timeout_secs: None,
            oracle_rlimit: None,
            holdout_cmd: None,
            holdout_args: Vec::new(),
            vacuity_cmd: None,
            vacuity_args: Vec::new(),
            mutation_cmd: None,
            mutation_args: Vec::new(),
            bench_cmd: None,
            bench_args: Vec::new(),
            no_swarm: false,
            http_addr: None,
            api_token: None,
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant_cmd: None,
            assistant_args: Vec::new(),
        },
        &stop,
        &mut out,
    )
    .expect_err("workers=0 must fail");
    assert!(matches!(zero_err, CliError::InvalidArgument(_)));

    // Daemon subcommands handle --help cleanly.
    assert_eq!(
        run_daemon(
            DaemonKind::Ledgerd {
                args: vec!["--help".to_string()]
            },
            &stop
        ),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        run_daemon(
            DaemonKind::Oracle {
                args: vec!["--help".to_string()]
            },
            &stop
        ),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        run_daemon(
            DaemonKind::Swarm {
                args: vec!["--help".to_string()]
            },
            &stop
        ),
        std::process::ExitCode::SUCCESS
    );
}

#[test]
fn cli_init_and_config_auto_fill_simplified_gate_commands() {
    use crate::{execute_command, Command};

    let tmp = TempDir::new("simplified-cli");
    let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let propose_addr = format!("ipc:///tmp/verus-cli-simple-{pid}-{seq}-propose.ipc");
    let tip_addr = format!("ipc:///tmp/verus-cli-simple-{pid}-{seq}-tip.ipc");

    let init_out = run_cli(&[
        "axiomledger",
        "init",
        "--dir",
        tmp.path.to_str().expect("path"),
        "--propose-addr",
        &propose_addr,
        "--tip-addr",
        &tip_addr,
        "--unsafe-plaintext-keys",
        "--no-register",
    ])
    .expect("axiomledger init");
    assert!(init_out.contains("initialized="));
    assert!(init_out.contains(&propose_addr));

    let config_path = tmp.path.join(".axiomledger/config.json");
    let loaded = crate::config::load_config_file(&config_path).expect("load config");
    let human_key = load_signing_key(&loaded.key_path(KeyRole::Human)).expect("load human key");

    let server = SequencerServer::start(SequencerConfig {
        ledger_path: loaded.ledger_path(),
        meta_ledger_path: loaded.meta_ledger_path(),
        blobs_dir: None,
        human_root_pubkey: human_key.verifying_key().to_bytes(),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        max_clock_skew_ns: Some(300_000_000_000),
        http: None,
    })
    .expect("start sequencer");

    let intent_path = tmp.path.join("intent.md");
    fs::write(&intent_path, "# Simplified intent\n").expect("write intent");
    let audit_path = tmp.path.join("audit.md");
    fs::write(&audit_path, "# Audit OK\n").expect("write audit");
    let specs_dir = tmp.path.join("specs");
    fs::create_dir_all(&specs_dir).expect("create specs");
    fs::write(specs_dir.join("spec.rs"), "pub fn ok() -> bool { true }\n").expect("write spec");
    let dag_path = tmp.path.join("dag.json");
    fs::write(
        &dag_path,
        r#"[{"id":"task_1","target_module":"crates/demo","depends_on":[]}]"#,
    )
    .expect("write dag");

    let cfg_arg = config_path.to_str().expect("config path");

    // Gate 1 without passing --key, --propose-addr, or any role pubkeys!
    let out1 = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "submit-intent",
        "--file",
        intent_path.to_str().expect("intent"),
    ])
    .expect("simplified submit-intent");
    assert!(out1.contains("committed=IntentSubmitted"));

    // Gate 2 without --key or --propose-addr!
    let out2 = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "audit-blueprint",
        "--report",
        audit_path.to_str().expect("audit"),
        "--specs",
        specs_dir.to_str().expect("specs"),
    ])
    .expect("simplified audit-blueprint");
    assert!(out2.contains("committed=BlueprintValidated"));

    // Gate 3 without --key, --repo-root, or --propose-addr!
    let out3 = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "confirm-blueprint",
        "--specs",
        specs_dir.to_str().expect("specs"),
    ])
    .expect("simplified confirm-blueprint");
    assert!(out3.contains("committed=BlueprintConfirmed"));

    // Gate 4 without --key or --propose-addr!
    let out4 = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "confirm-dag",
        "--dag",
        dag_path.to_str().expect("dag"),
    ])
    .expect("simplified confirm-dag");
    assert!(out4.contains("committed=DagConfirmed"));

    // swarm-board without --propose-addr!
    let board = run_cli(&["axiomledger", "--config", cfg_arg, "swarm-board"])
        .expect("simplified swarm-board");
    assert!(board.contains("Phase: AutonomousExecution"));

    // Sidecar submit-commit registers an ephemeral worker, locks task_1, posts handoff, and submits ProofCandidate.
    let sidecar_out = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "submit-commit",
        "--task",
        "task_1",
        "--commit",
        "deadbeef1234",
        "--base-commit",
        "000011112222",
        "--handoff",
        "Submitted from external IAO harness",
    ])
    .expect("sidecar submit-commit");
    assert!(sidecar_out.contains("committed=ProofCandidate task=task_1 commit=deadbeef1234"));

    // Export verifiable JSON compliance evidence dossier.
    let evidence_path = tmp.path.join("evidence/dossier.json");
    let export_out = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "export-evidence",
        "--out",
        evidence_path.to_str().expect("evidence path"),
    ])
    .expect("export-evidence");
    assert!(export_out.contains("exported="));
    let evidence_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&evidence_path).expect("read evidence"))
            .expect("parse evidence json");
    assert_eq!(
        evidence_json["schema"],
        "axiomledger.compliance-evidence.v1"
    );
    assert_eq!(evidence_json["phase"], "AutonomousExecution");
    assert!(evidence_json["blocks"].as_array().expect("blocks").len() >= 7);

    // Git info/exclude auto-exclusion is idempotent on a git repo.
    let git_repo = tmp.path.join("fake-git-repo");
    fs::create_dir_all(git_repo.join(".git")).expect("create .git dir");
    crate::config::ensure_git_info_exclude(&git_repo).expect("first exclude");
    crate::config::ensure_git_info_exclude(&git_repo).expect("second exclude");
    let exclude_text =
        fs::read_to_string(git_repo.join(".git/info/exclude")).expect("read exclude");
    assert_eq!(exclude_text.matches(".axiomledger/").count(), 1);
    assert_eq!(exclude_text.matches(".worktrees/").count(), 1);

    // Export SLSA Provenance v1 JSON statement.
    let slsa_path = tmp.path.join("evidence/slsa.json");
    let slsa_out = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "export-evidence",
        "--format",
        "slsa",
        "--out",
        slsa_path.to_str().expect("slsa path"),
    ])
    .expect("export-evidence slsa");
    assert!(slsa_out.contains("format=Slsa"));
    let slsa_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&slsa_path).expect("read slsa"))
            .expect("parse slsa json");
    assert_eq!(slsa_json["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(slsa_json["predicateType"], "https://slsa.dev/provenance/v1");

    // Doctor reports clean state, then detects spec drift and intent drift.
    let doc_ok = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "doctor",
        "--intent",
        intent_path.to_str().expect("intent"),
    ])
    .expect("doctor clean");
    assert!(doc_ok.contains("OK: ledgerd online"));

    fs::write(specs_dir.join("spec.rs"), "// drifted spec\n").expect("mutate spec");
    fs::write(&intent_path, "# Updated intent on disk\n").expect("mutate intent");
    let doc_drift = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "doctor",
        "--intent",
        intent_path.to_str().expect("intent"),
    ])
    .expect("doctor drift");
    assert!(doc_drift.contains("frozen spec drift detected"));
    assert!(doc_drift.contains("intent drift detected"));

    // update-intent commits IntentUpdated; set-policy configures OrgPolicySet.
    let upd_intent = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "update-intent",
        "--file",
        intent_path.to_str().expect("intent"),
    ])
    .expect("update-intent");
    assert!(upd_intent.contains("committed=IntentUpdated"));

    let set_pol = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "set-policy",
        "--required-auditors",
        "1",
        "--add-auditor",
        loaded.pubkey(KeyRole::Auditor),
        "--protect-path",
        "auth/",
    ])
    .expect("set-policy");
    assert!(set_pol.contains("committed=OrgPolicySet"));

    // amend-blueprint pauses AutonomousExecution back to AwaitingBlueprintAudit,
    // then re-audit and re-confirm returns to AutonomousExecution.
    let amend = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "amend-blueprint",
        "--reason",
        "updated spec after review",
    ])
    .expect("amend-blueprint");
    assert!(amend.contains("committed=BlueprintRevisionRequested"));

    run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "audit-blueprint",
        "--report",
        audit_path.to_str().expect("audit"),
        "--specs",
        specs_dir.to_str().expect("specs"),
    ])
    .expect("re-audit after amend");
    run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "confirm-blueprint",
        "--specs",
        specs_dir.to_str().expect("specs"),
    ])
    .expect("re-confirm after amend");

    // unlock-task on a non-expired lock returns ProposalRejected (exercises CLI arm).
    let unlock_err = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "unlock-task",
        "--task",
        "task_1",
    ])
    .expect_err("task_1 is PendingVerification / not expired");
    assert!(matches!(unlock_err, CliError::ProposalRejected(_)));

    // update-dag rejects while task_1 is PendingVerification (exercises CLI arm).
    let upd_dag_err = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "update-dag",
        "--dag",
        dag_path.to_str().expect("dag"),
    ])
    .expect_err("update-dag while task_1 pending verification must fail");
    assert!(matches!(upd_dag_err, CliError::ProposalRejected(_)));

    // Remove frozen spec file to exercise doctor missing-spec warning.
    fs::remove_file(specs_dir.join("spec.rs")).expect("remove spec.rs");
    let doc_missing =
        run_cli(&["axiomledger", "--config", cfg_arg, "doctor"]).expect("doctor missing spec");
    assert!(doc_missing.contains("frozen spec missing on disk"));

    // Verify task_1 with oracle so task_1 becomes Completed, then exercise successful update-dag,
    // an expired LockClaim + doctor expired-lock warning + successful unlock-task!
    let oracle_key = load_signing_key(&loaded.key_path(KeyRole::Oracle)).expect("oracle key");
    let client_direct = LedgerClient::connect(&propose_addr).expect("connect client");
    let submit_direct = |signer: &SigningKey, tx: Tx| {
        let (h, tip) = match client_direct.get_state().expect("get_state") {
            ProposeResponse::StateSnapshot {
                height, tip_hash, ..
            } => (height, tip_hash),
            other => panic!("unexpected: {other:?}"),
        };
        let blk = sign_block(signer, h, tip, now_ns(), tx).expect("sign");
        match client_direct.propose_block(tip, blk).expect("propose") {
            ProposeResponse::Ack { .. } => {}
            other => panic!("expected Ack, got {other:?}"),
        }
    };
    submit_direct(
        &oracle_key,
        Tx::ProofVerified {
            task_id: "task_1".to_string(),
            git_commit_hash: "deadbeef1234".to_string(),
            artifact_hash: [0x55; 32],
        },
    );
    // Reopen task_1 via reject-work so we return to AutonomousExecution with no locked tasks.
    let rej_report = tmp.path.join("rej.md");
    fs::write(&rej_report, "reopen for dag test").expect("write rej");
    run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "reject-work",
        "--report",
        rej_report.to_str().expect("rej"),
        "--reopen",
        "task_1",
    ])
    .expect("reject-work");

    // Successful update-dag!
    let upd_dag_ok = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "update-dag",
        "--dag",
        dag_path.to_str().expect("dag"),
    ])
    .expect("update-dag ok");
    assert!(upd_dag_ok.contains("committed=DagAmended"));

    // Lock task_1 with a tiny 1ms lease, sleep 10ms, check doctor warning, then unlock-task!
    let coord_key = load_signing_key(&loaded.key_path(KeyRole::Coordinator)).expect("coord key");
    let worker_tmp = SigningKey::from_bytes(&[0x71; 32]);
    submit_direct(
        &coord_key,
        Tx::AgentRegister {
            worker_pubkey: worker_tmp.verifying_key().to_bytes(),
            role: AgentRole::Worker,
            model_tier: "test".to_string(),
        },
    );
    submit_direct(
        &worker_tmp,
        Tx::LockClaim {
            task_id: "task_1".to_string(),
            lease_until_ns: now_ns() + 1_000_000,
        },
    );
    thread::sleep(Duration::from_millis(15));
    let doc_expired =
        run_cli(&["axiomledger", "--config", cfg_arg, "doctor"]).expect("doctor expired lock");
    assert!(doc_expired.contains("lock is expired"));

    let unlock_ok = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "unlock-task",
        "--task",
        "task_1",
    ])
    .expect("unlock-task ok");
    assert!(unlock_ok.contains("committed=LeaseExpire"));

    // Exercise format_tip_block on the 4 new governance/recovery Tx variants.
    for tx in [
        Tx::IntentUpdated {
            instructions_hash: [0x11; 32],
        },
        Tx::BlueprintRevisionRequested {
            reason_hash: [0x22; 32],
        },
        Tx::DagAmended { tasks: Vec::new() },
        Tx::OrgPolicySet {
            required_auditor_approvals: 2,
            additional_auditor_pubkeys: vec![[0x33; 32]],
            protected_paths: vec!["auth/".to_string()],
        },
        Tx::AgentProfileRegistered {
            manifest: ledger_proto::SpawnPolicyManifest {
                agent_pubkey: [0x44; 32],
                profile: ledger_proto::AgentProfile::EnterpriseAutomation,
                approval_policy: ledger_proto::ApprovalPolicy::HitlStep,
                allowed_tools: vec!["query_ledger".to_string()],
                read_only: true,
                max_steps: 10,
            },
        },
        Tx::ProposalSubmitted {
            proposal_id: "p-1".to_string(),
            kind: ledger_proto::ProposalKind::IntentDraft,
            summary: "draft".to_string(),
            payload_hash: [0x45; 32],
        },
        Tx::ProposalDecided {
            proposal_id: "p-1".to_string(),
            decision: ledger_proto::ProposalDecision::Approved,
            note_hash: [0x46; 32],
        },
        Tx::ActionAudit {
            profile: ledger_proto::AgentProfile::ConversationalExternal,
            action: "get_order".to_string(),
            context_hash: [0x47; 32],
            input_hash: [0x48; 32],
            output_hash: [0x49; 32],
        },
        Tx::PolicyDenied {
            profile: ledger_proto::AgentProfile::ConversationalExternal,
            action: "export_db".to_string(),
            reason: "blocked".to_string(),
            input_hash: [0x4a; 32],
        },
    ] {
        let blk = sign_block(&human_key, 1, GENESIS_PREV_HASH, now_ns(), tx).expect("sign");
        assert!(!format_tip_block(&blk).is_empty());
    }

    // Doctor and NewRun without config fail cleanly.
    assert!(matches!(
        execute_command(Command::Doctor { intent: None }, &mut Vec::new()),
        Err(CliError::InvalidArgument(_))
    ));
    assert!(matches!(
        execute_command(Command::NewRun, &mut Vec::new()),
        Err(CliError::InvalidArgument(_))
    ));
    assert!(matches!(
        crate::build_compliance_evidence_json(
            ProposeResponse::Rejected {
                reason: "bad".to_string()
            },
            &[]
        ),
        Err(CliError::UnexpectedResponse(_))
    ));
    assert!(matches!(
        crate::build_slsa_provenance_json(
            ProposeResponse::Rejected {
                reason: "bad".to_string()
            },
            &[]
        ),
        Err(CliError::UnexpectedResponse(_))
    ));

    // new-run rejects an unsealed active ledger.
    let unsealed_err = run_cli(&["axiomledger", "--config", cfg_arg, "new-run"])
        .expect_err("unsealed new-run must fail");
    assert!(matches!(unsealed_err, CliError::InvalidArgument(_)));

    // Doctor with unreachable ledgerd reports offline warning cleanly.
    let offline_dir = TempDir::new("doctor-offline");
    let offline_loaded = crate::config::init_workspace(&crate::config::InitOptions {
        root_dir: offline_dir.path.clone(),
        repo: offline_dir.path.clone(),
        keys_dir: Some(offline_dir.path.join(".axiomledger/keys")),
        propose_addr: "ipc:///tmp/verus-nonexistent-doctor-offline.ipc".to_string(),
        tip_addr: "ipc:///tmp/verus-nonexistent-doctor-tip.ipc".to_string(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    })
    .expect("init offline workspace");
    let mut offline_out = Vec::new();
    crate::doctor::run_doctor(&offline_loaded, None, &mut offline_out)
        .expect("doctor offline should not crash");
    let offline_text = String::from_utf8(offline_out).expect("utf8");
    assert!(offline_text.contains("WARN: private keys directory"));
    assert!(offline_text.contains("WARN: ledgerd unreachable"));
    let missing_ledger_err = crate::doctor::run_new_run(&offline_loaded, &mut Vec::new())
        .expect_err("missing active ledger must fail");
    assert!(matches!(missing_ledger_err, CliError::InvalidArgument(_)));

    // Empty active ledger file also fails run_new_run cleanly.
    fs::create_dir_all(
        offline_loaded
            .ledger_path()
            .parent()
            .expect("ledger parent"),
    )
    .expect("create ledger dir");
    fs::write(offline_loaded.ledger_path(), b"").expect("write empty ledger");
    let empty_ledger_err = crate::doctor::run_new_run(&offline_loaded, &mut Vec::new())
        .expect_err("empty active ledger must fail");
    assert!(matches!(empty_ledger_err, CliError::InvalidArgument(_)));

    // Empty --task or --commit must be rejected by submit-commit.
    let bad_sidecar = run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "submit-commit",
        "--task",
        "   ",
        "--commit",
        "abc123",
    ])
    .expect_err("empty task id must fail");
    assert!(matches!(bad_sidecar, CliError::InvalidArgument(_)));

    // Missing keys/propose-addr error paths on recovery/governance subcommands.
    assert!(matches!(
        execute_command(
            Command::UpdateIntent {
                file: intent_path.clone(),
                key: None,
                propose_addr: None,
            },
            &mut Vec::new()
        ),
        Err(CliError::InvalidArgument(_))
    ));
    assert!(matches!(
        execute_command(
            Command::AmendBlueprint {
                reason: "fix".to_string(),
                key: None,
                propose_addr: None,
            },
            &mut Vec::new()
        ),
        Err(CliError::InvalidArgument(_))
    ));
    assert!(matches!(
        execute_command(
            Command::UpdateDag {
                dag: dag_path.clone(),
                key: None,
                propose_addr: None,
            },
            &mut Vec::new()
        ),
        Err(CliError::InvalidArgument(_))
    ));
    assert!(matches!(
        execute_command(
            Command::UnlockTask {
                task: "task_1".to_string(),
                key: None,
                propose_addr: None,
            },
            &mut Vec::new()
        ),
        Err(CliError::InvalidArgument(_))
    ));
    assert!(matches!(
        execute_command(
            Command::ExportEvidence {
                out: tmp.path.join("unused.json"),
                format: crate::EvidenceFormat::Json,
                propose_addr: None,
            },
            &mut Vec::new()
        ),
        Err(CliError::InvalidArgument(_))
    ));
    assert!(matches!(
        execute_command(
            Command::SetPolicy {
                required_auditors: 1,
                additional_auditors: Vec::new(),
                protected_paths: Vec::new(),
                key: None,
                propose_addr: None,
            },
            &mut Vec::new()
        ),
        Err(CliError::InvalidArgument(_))
    ));

    // Default external keys dir sits outside the repo directory.
    let ext_keys = crate::config::default_external_keys_dir(&git_repo);
    assert!(!ext_keys.starts_with(&git_repo));

    // Missing required flags when no config is provided must produce clear errors.
    let err_no_cfg = execute_command(
        Command::Seal {
            key: None,
            propose_addr: None,
        },
        &mut Vec::new(),
    )
    .expect_err("seal without config or flags must fail");
    assert!(matches!(err_no_cfg, CliError::InvalidArgument(_)));

    let err_no_propose = execute_command(
        Command::Seal {
            key: Some(loaded.key_path(KeyRole::Human)),
            propose_addr: None,
        },
        &mut Vec::new(),
    )
    .expect_err("seal without propose-addr must fail");
    assert!(matches!(err_no_propose, CliError::InvalidArgument(_)));

    let err_no_pubkey = execute_command(
        Command::SubmitIntent {
            file: intent_path.clone(),
            key: Some(loaded.key_path(KeyRole::Human)),
            auditor_pubkey: None,
            oracle_pubkey: None,
            coordinator_pubkey: None,
            propose_addr: Some(propose_addr.clone()),
        },
        &mut Vec::new(),
    )
    .expect_err("submit-intent without auditor-pubkey must fail");
    assert!(matches!(err_no_pubkey, CliError::InvalidArgument(_)));

    let err_up_no_cfg = execute_command(
        Command::Up {
            worker: None,
            workers: 1,
            worker_cmd: None,
            worker_args: Vec::new(),
            lease_secs: 900,
            sandbox: swarm_runtime::SandboxMode::None,
            mock_verus: true,
            verus_bin: None,
            verify_cmd: None,
            verify_args: Vec::new(),
            oracle: Box::new(crate::UpOracleArgs {
                oracle_timeout_secs: None,
                oracle_rlimit: None,
                holdout_cmd: None,
                holdout_args: Vec::new(),
                vacuity_cmd: None,
                vacuity_args: Vec::new(),
                mutation_cmd: None,
                mutation_args: Vec::new(),
                bench_cmd: None,
                bench_args: Vec::new(),
            }),
            no_swarm: true,
            http_addr: None,
            api_token: None,
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant_cmd: None,
            assistant_args: Vec::new(),
        },
        &mut Vec::new(),
    )
    .expect_err("up without config must fail");
    assert!(matches!(err_up_no_cfg, CliError::InvalidArgument(_)));

    // Daemon subcommand through run_with_args (clap help and non-zero failure).
    let daemon_help =
        run_cli(&["axiomledger", "daemon", "ledgerd", "--help"]).expect("daemon ledgerd --help");
    assert!(daemon_help.contains("Usage:"));

    let daemon_bad = run_cli(&["axiomledger", "daemon", "ledgerd", "--unknown-flag-xyz"])
        .expect_err("invalid daemon flag must fail");
    assert!(matches!(daemon_bad, CliError::InvalidArgument(_)));

    // Direct execute_command(Command::Daemon) exercises both success and failure arms.
    execute_command(
        Command::Daemon {
            kind: crate::supervisor::DaemonKind::Ledgerd {
                args: vec!["--help".into()],
            },
        },
        &mut Vec::new(),
    )
    .expect("execute_command daemon --help");
    let exec_daemon_err = execute_command(
        Command::Daemon {
            kind: crate::supervisor::DaemonKind::Ledgerd {
                args: vec!["--unknown-flag-xyz".into()],
            },
        },
        &mut Vec::new(),
    )
    .expect_err("execute_command daemon bad flag must fail");
    assert!(matches!(exec_daemon_err, CliError::InvalidArgument(_)));

    // Complete task_1 -> verify-work -> seal -> doctor (Sealed) -> shutdown -> new-run archive!
    submit_direct(
        &worker_tmp,
        Tx::LockClaim {
            task_id: "task_1".to_string(),
            lease_until_ns: now_ns() + 60_000_000_000,
        },
    );
    submit_direct(
        &worker_tmp,
        Tx::ProofCandidate {
            task_id: "task_1".to_string(),
            base_commit_hash: "base1234".to_string(),
            git_commit_hash: "final5678".to_string(),
        },
    );
    submit_direct(
        &oracle_key,
        Tx::ProofVerified {
            task_id: "task_1".to_string(),
            git_commit_hash: "final5678".to_string(),
            artifact_hash: [0x66; 32],
        },
    );
    let verify_report = tmp.path.join("verify-report.md");
    fs::write(&verify_report, "All checks passed").expect("write verify report");
    run_cli(&[
        "axiomledger",
        "--config",
        cfg_arg,
        "verify-work",
        "--commit",
        "final5678",
        "--report",
        verify_report.to_str().expect("verify report"),
    ])
    .expect("verify-work");
    run_cli(&["axiomledger", "--config", cfg_arg, "seal"]).expect("seal");

    let doc_sealed =
        run_cli(&["axiomledger", "--config", cfg_arg, "doctor"]).expect("doctor sealed");
    assert!(doc_sealed.contains("INFO: ledger is Sealed"));

    server.shutdown().expect("shutdown sequencer");

    let new_run_out =
        run_cli(&["axiomledger", "--config", cfg_arg, "new-run"]).expect("new-run archive");
    assert!(new_run_out.contains("ready_for_new_run=true"));
    assert!(!loaded.ledger_path().exists());
}

#[test]
fn supervisor_run_up_lifecycle_handles_ready_stop_and_child_failures() {
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use swarm_runtime::WorkerPreset;

    use crate::config::{init_workspace, InitOptions};
    use crate::supervisor::{run_up, UpOptions};

    let tmp = TempDir::new("supervisor-run-up");
    let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let propose_addr = format!("ipc:///tmp/verus-sup-{pid}-{seq}-propose.ipc");
    let tip_addr = format!("ipc:///tmp/verus-sup-{pid}-{seq}-tip.ipc");

    let loaded = init_workspace(&InitOptions {
        root_dir: tmp.path.clone(),
        repo: tmp.path.clone(),
        keys_dir: Some(tmp.path.join(".axiomledger/keys")),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    })
    .expect("init workspace");

    let opts = UpOptions {
        worker: Some(WorkerPreset::Mock),
        workers: 1,
        worker_cmd: None,
        worker_args: Vec::new(),
        lease_secs: 900,
        sandbox: swarm_runtime::SandboxMode::None,
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        oracle_timeout_secs: None,
        oracle_rlimit: None,
        holdout_cmd: None,
        holdout_args: Vec::new(),
        vacuity_cmd: None,
        vacuity_args: Vec::new(),
        mutation_cmd: None,
        mutation_args: Vec::new(),
        bench_cmd: None,
        bench_args: Vec::new(),
        no_swarm: false,
        http_addr: None,
        api_token: None,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        assistant_cmd: None,
        assistant_args: Vec::new(),
    };

    // 1. Missing executable returns an I/O error cleanly.
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut out = Vec::new();
    let spawn_err = run_up(
        Path::new("nonexistent-axiomledger-binary-xyz"),
        &loaded,
        &opts,
        &stop,
        &mut out,
    )
    .expect_err("missing binary must fail");
    assert!(matches!(spawn_err, CliError::Io(_)));

    fn write_test_script(path: &Path, windows_body: &str, unix_body: &str) {
        if cfg!(windows) {
            fs::write(path, windows_body).expect("write cmd");
        } else {
            fs::write(path, unix_body).expect("write sh");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(path).expect("metadata").permissions();
                perms.set_mode(0o755);
                fs::set_permissions(path, perms).expect("chmod +x");
            }
        }
    }

    // 2. Early-exiting ledgerd child fails wait_for_ledgerd_ready immediately.
    let early_exit_exe = if cfg!(windows) {
        tmp.path.join("exit_fast.cmd")
    } else {
        tmp.path.join("exit_fast.sh")
    };
    write_test_script(
        &early_exit_exe,
        "@echo off\r\nexit /b 1\r\n",
        "#!/bin/sh\nexit 1\n",
    );
    let mut out_early = Vec::new();
    let early_err = run_up(&early_exit_exe, &loaded, &opts, &stop, &mut out_early)
        .expect_err("early-exiting ledgerd must fail");
    assert!(matches!(early_err, CliError::InvalidArgument(_)));

    // 3. With a live sequencer on propose_addr and a fake binary that keeps ledgerd/oracle
    //    alive while swarm exits 0, run_up logs swarm completion and stops cleanly on Ctrl+C.
    let human_key = load_signing_key(&loaded.key_path(KeyRole::Human)).expect("load human key");
    let server = SequencerServer::start(SequencerConfig {
        ledger_path: loaded.ledger_path(),
        meta_ledger_path: loaded.meta_ledger_path(),
        blobs_dir: None,
        human_root_pubkey: human_key.verifying_key().to_bytes(),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        max_clock_skew_ns: Some(300_000_000_000),
        http: None,
    })
    .expect("start sequencer");

    let fake_exe = if cfg!(windows) {
        tmp.path.join("fake_axiomledger.cmd")
    } else {
        tmp.path.join("fake_axiomledger.sh")
    };
    write_test_script(
        &fake_exe,
        "@echo off\r\nif \"%2\"==\"swarm\" exit /b 0\r\nping -n 6 127.0.0.1 >nul\r\n",
        "#!/bin/sh\nif [ \"$2\" = \"swarm\" ]; then exit 0; fi\nsleep 5\n",
    );

    let stop_shared = Arc::new(AtomicBool::new(false));
    let stop_trigger = Arc::clone(&stop_shared);
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(350));
        stop_trigger.store(true, Ordering::Release);
    });

    let mut out_ok = Vec::new();
    run_up(&fake_exe, &loaded, &opts, &stop_shared, &mut out_ok)
        .expect("run_up should stop cleanly");
    stopper.join().expect("stopper thread");

    let ok_text = String::from_utf8(out_ok).expect("utf8 output");
    assert!(ok_text.contains("started=ledgerd"));
    assert!(ok_text.contains("started=oracle"));
    assert!(ok_text.contains("started=swarm"));
    assert!(ok_text.contains("completed=swarm status=0"));
    assert!(ok_text.contains("status=stopped"));

    // 4. If a daemon exits with non-zero status while running, run_up terminates all and errors.
    let fail_oracle_exe = if cfg!(windows) {
        tmp.path.join("fail_oracle.cmd")
    } else {
        tmp.path.join("fail_oracle.sh")
    };
    write_test_script(
        &fail_oracle_exe,
        "@echo off\r\nif \"%2\"==\"oracle\" exit /b 2\r\nping -n 6 127.0.0.1 >nul\r\n",
        "#!/bin/sh\nif [ \"$2\" = \"oracle\" ]; then exit 2; fi\nsleep 5\n",
    );
    let stop_never = AtomicBool::new(false);
    let mut out_fail = Vec::new();
    let fail_err = run_up(&fail_oracle_exe, &loaded, &opts, &stop_never, &mut out_fail)
        .expect_err("failing oracle must abort run_up");
    assert!(matches!(fail_err, CliError::InvalidArgument(_)));

    server.shutdown().expect("shutdown sequencer");
}

#[test]
fn encrypted_human_and_auditor_keys_block_plaintext_agent_forgery() {
    use crate::config::{init_workspace, InitOptions};
    use crate::crypto::{
        decode_hex_bytes, decrypt_seed_with_passphrase, encrypt_seed_with_passphrase,
        generate_encrypted_keypair_file, is_encrypted_key_content, is_encrypted_key_file,
        load_signing_key_for_role, load_signing_key_with_passphrase, protect_plaintext_key_file,
    };

    // 1. Seed encryption & decryption round-trip + negative security probes.
    let seed = [0x42u8; 32];
    let enc = encrypt_seed_with_passphrase(&seed, "correct-horse-battery").expect("encrypt seed");
    assert!(is_encrypted_key_content(&enc));
    assert!(!is_encrypted_key_content(&encode_hex(&seed)));
    assert_eq!(
        decrypt_seed_with_passphrase(&enc, "correct-horse-battery").expect("decrypt seed"),
        seed
    );

    assert!(encrypt_seed_with_passphrase(&seed, "").is_err());
    assert!(decrypt_seed_with_passphrase(&enc, "wrong-passphrase").is_err());
    assert!(decrypt_seed_with_passphrase("not-encrypted", "pass").is_err());
    assert!(decrypt_seed_with_passphrase("AXIOMLEDGER-ENC-KEY-V1:aa:bb", "pass").is_err());
    assert!(decrypt_seed_with_passphrase("AXIOMLEDGER-ENC-KEY-V1:aa:bb:cc", "pass").is_err());
    assert!(decode_hex_bytes("odd", "abc").is_err());

    let mut tampered = enc.into_bytes();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'a' { b'b' } else { b'a' };
    let tampered_str = String::from_utf8(tampered).expect("utf8");
    assert!(decrypt_seed_with_passphrase(&tampered_str, "correct-horse-battery").is_err());

    // 2. Encrypted keygen + load_signing_key_with_passphrase.
    let tmp = TempDir::new("encrypted-keys");
    let enc_key_path = tmp.path.join("human.key");
    let out = generate_encrypted_keypair_file(KeyRole::Human, &enc_key_path, "human-secret")
        .expect("generate encrypted key");
    assert!(is_encrypted_key_file(&enc_key_path).expect("check encrypted"));
    assert!(load_signing_key_with_passphrase(&enc_key_path, None).is_err());
    let loaded_key =
        load_signing_key_with_passphrase(&enc_key_path, Some("human-secret")).expect("unlock");
    assert_eq!(loaded_key.verifying_key().to_bytes(), out.pubkey);

    // 3. init_workspace with passphrases encrypts human.key & auditor.key while preserving them on re-init.
    let ws_dir = tmp.path.join("enc-ws");
    fs::create_dir_all(&ws_dir).expect("mkdir ws");
    let init_opts = InitOptions {
        root_dir: ws_dir.clone(),
        repo: ws_dir.clone(),
        keys_dir: Some(tmp.path.join("external-keys")),
        propose_addr: "ipc:///tmp/verus-enc-ws-propose.ipc".to_string(),
        tip_addr: "ipc:///tmp/verus-enc-ws-tip.ipc".to_string(),
        force: false,
        human_passphrase: Some("h-pass-123".to_string()),
        auditor_passphrase: Some("a-pass-456".to_string()),
        unsafe_plaintext_keys: false,
    };
    let loaded_ws = init_workspace(&init_opts).expect("init encrypted workspace");
    assert!(is_encrypted_key_file(&loaded_ws.key_path(KeyRole::Human)).expect("human enc"));
    assert!(is_encrypted_key_file(&loaded_ws.key_path(KeyRole::Auditor)).expect("auditor enc"));
    assert!(!is_encrypted_key_file(&loaded_ws.key_path(KeyRole::Oracle)).expect("oracle plain"));

    let reloaded_ws = init_workspace(&init_opts).expect("re-init preserves encrypted keys");
    assert_eq!(
        reloaded_ws.pubkey(KeyRole::Human),
        loaded_ws.pubkey(KeyRole::Human)
    );
    assert_eq!(
        reloaded_ws.pubkey(KeyRole::Auditor),
        loaded_ws.pubkey(KeyRole::Auditor)
    );

    // Doctor reports OK for encrypted human/auditor keys.
    let mut doc_enc = Vec::new();
    crate::doctor::run_doctor(&loaded_ws, None, &mut doc_enc).expect("doctor encrypted");
    let doc_enc_text = String::from_utf8(doc_enc).expect("utf8");
    assert!(doc_enc_text.contains("OK: human.key and auditor.key are encrypted at rest"));

    // 4. Plaintext human/auditor keys are REJECTED by default (preventing local AI agent gate forgery).
    let plain_key_path = tmp.path.join("plain-human.key");
    let plain_out = generate_keypair_file(KeyRole::Human, &plain_key_path).expect("gen plain");
    let forged_err = load_signing_key_for_role(KeyRole::Human, &plain_key_path, false)
        .expect_err("plaintext human key must be refused without --allow-plaintext-key");
    assert!(matches!(forged_err, CliError::InvalidArgument(_)));
    assert!(forged_err
        .to_string()
        .contains("refusing to sign human gate with unencrypted plaintext key"));

    // Strict CLI invocation without --allow-plaintext-key rejects plaintext human key before contacting ledgerd.
    let intent_f = tmp.path.join("intent.md");
    fs::write(&intent_f, "# intent").expect("write intent");
    let strict_err = run_cli_strict(&[
        "axiomledger",
        "submit-intent",
        "--file",
        intent_f.to_str().expect("intent"),
        "--key",
        plain_key_path.to_str().expect("plain key"),
        "--auditor-pubkey",
        &encode_hex(&plain_out.pubkey),
        "--oracle-pubkey",
        &encode_hex(&plain_out.pubkey),
        "--coordinator-pubkey",
        &encode_hex(&plain_out.pubkey),
        "--propose-addr",
        "ipc:///tmp/unused.ipc",
    ])
    .expect_err("strict CLI must block plaintext human key");
    assert!(strict_err
        .to_string()
        .contains("refusing to sign human gate with unencrypted plaintext key"));

    // Oracle/Coordinator plaintext keys still load for unattended daemons.
    assert!(load_signing_key_for_role(KeyRole::Oracle, &plain_key_path, false).is_ok());
    assert!(load_signing_key_with_passphrase(&plain_key_path, None).is_ok());

    // prompt_new_passphrase_with covers short (<12 chars), mismatch, and matching confirmation flows.
    let mut seq_short = vec!["short-11chr".to_string()].into_iter();
    assert!(
        crate::crypto::prompt_new_passphrase_with("human", &mut |_| {
            Ok(seq_short.next().unwrap_or_default())
        })
        .is_err()
    );
    let mut seq_mismatch = vec![
        "alpha-secret-123".to_string(),
        "beta-secret-456".to_string(),
    ]
    .into_iter();
    assert!(
        crate::crypto::prompt_new_passphrase_with("human", &mut |_| {
            Ok(seq_mismatch.next().unwrap_or_default())
        })
        .is_err()
    );
    let mut seq_ok = vec![
        "strong-pass-1234".to_string(),
        "strong-pass-1234".to_string(),
    ]
    .into_iter();
    assert_eq!(
        crate::crypto::prompt_new_passphrase_with("human", &mut |_| {
            Ok(seq_ok.next().unwrap_or_default())
        })
        .expect("matching passphrases"),
        "strong-pass-1234"
    );

    // load_signing_key_for_role_with unlocks encrypted keys and rejects wrong passphrases.
    let unlocked = crate::crypto::load_signing_key_for_role_with(
        KeyRole::Human,
        &enc_key_path,
        false,
        &mut |_| Ok("human-secret".to_string()),
    )
    .expect("unlock encrypted key");
    assert_eq!(unlocked.verifying_key().to_bytes(), out.pubkey);
    assert!(crate::crypto::load_signing_key_for_role_with(
        KeyRole::Human,
        &enc_key_path,
        false,
        &mut |_| Ok("wrong".to_string()),
    )
    .is_err());

    // protect_key_and_report upgrades in-place and rejects double-encryption.
    let mut prot_out = Vec::new();
    crate::protect_key_and_report(&plain_key_path, "new-strong-pass", &mut prot_out)
        .expect("protect key");
    let prot_text = String::from_utf8(prot_out).expect("utf8");
    assert!(prot_text.contains("cipher=argon2id+chacha20poly1305"));
    assert!(prot_text.contains(&encode_hex(&plain_out.pubkey)));
    assert!(is_encrypted_key_file(&plain_key_path).expect("now encrypted"));
    assert!(protect_plaintext_key_file(&plain_key_path, "again").is_err());

    // init_workspace_with_prompt covers interactive passphrase creation and re-init unlock paths.
    let prompt_ws_dir = tmp.path.join("prompt-ws");
    fs::create_dir_all(&prompt_ws_dir).expect("mkdir prompt ws");
    let prompt_opts = InitOptions {
        root_dir: prompt_ws_dir.clone(),
        repo: prompt_ws_dir.clone(),
        keys_dir: Some(tmp.path.join("prompt-keys")),
        propose_addr: "ipc:///tmp/verus-prompt-ws-propose.ipc".to_string(),
        tip_addr: "ipc:///tmp/verus-prompt-ws-tip.ipc".to_string(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: false,
    };
    let prompted_first = crate::config::init_workspace_with_prompt(&prompt_opts, &mut |_| {
        Ok("tty-secret-99".to_string())
    })
    .expect("interactive init");
    let prompted_second = crate::config::init_workspace_with_prompt(&prompt_opts, &mut |_| {
        Ok("tty-secret-99".to_string())
    })
    .expect("interactive re-init unlock");
    assert_eq!(
        prompted_first.pubkey(KeyRole::Human),
        prompted_second.pubkey(KeyRole::Human)
    );

    // Standalone config.json outside .axiomledger/ infers its parent directory cleanly.
    let standalone_cfg = tmp.path.join("custom-config.json");
    fs::copy(&prompted_first.config_path, &standalone_cfg).expect("copy config");
    let standalone_loaded =
        crate::config::load_config_file(&standalone_cfg).expect("load standalone config");
    assert_eq!(standalone_loaded.root_dir, tmp.path);

    // resolve_board_blobs skips missing blobs gracefully and deduplicates repeated hashes.
    let blob_srv_seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let blob_pid = std::process::id();
    let blob_propose = format!("inproc://harness-cli-blobs-{blob_pid}-{blob_srv_seq}-p");
    let blob_tip = format!("inproc://harness-cli-blobs-{blob_pid}-{blob_srv_seq}-t");
    let blob_srv = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("blobs-test.ledger"),
        meta_ledger_path: tmp.path.join("blobs-test.meta"),
        blobs_dir: None,
        human_root_pubkey: [0x11; 32],
        propose_addr: blob_propose.clone(),
        tip_addr: blob_tip,
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start blob server");
    let blob_client = LedgerClient::connect(&blob_propose).expect("connect blob client");
    let stored_hash = blob_client
        .put_blob(b"handoff summary payload")
        .expect("put blob");
    let present_entry = BoardEntry {
        height: 1,
        timestamp_ns: 1,
        signer_uuid: [0x22; 16],
        task_id: "t1".to_string(),
        kind: ledger_proto::BoardPostKind::Handoff,
        payload_hash: stored_hash,
    };
    let missing_entry = BoardEntry {
        height: 2,
        timestamp_ns: 2,
        signer_uuid: [0x22; 16],
        task_id: "t1".to_string(),
        kind: ledger_proto::BoardPostKind::Handoff,
        payload_hash: [0xee; 32],
    };
    let previews = crate::resolve_board_blobs(
        &blob_client,
        &[present_entry.clone(), present_entry, missing_entry],
    );
    assert_eq!(previews.len(), 1);
    blob_srv.shutdown().expect("shutdown blob server");

    // doctor confirms encrypted human.key + auditor.key on an encrypted workspace.
    let mut enc_doc_out = Vec::new();
    crate::doctor::run_doctor(&prompted_first, None, &mut enc_doc_out)
        .expect("doctor on encrypted workspace");
    let enc_doc_text = String::from_utf8(enc_doc_out).expect("utf8");
    assert!(enc_doc_text.contains(
        "OK: human.key and auditor.key are encrypted at rest (Argon2id + ChaCha20-Poly1305)"
    ));

    // ensure_git_info_exclude handles existing exclude files without a trailing newline,
    // and init_workspace_with_prompt preserves an external repo path cleanly.
    let ext_repo = tmp.path.join("external-repo");
    fs::create_dir_all(ext_repo.join(".git/info")).expect("mkdir git info");
    fs::write(ext_repo.join(".git/info/exclude"), "*.tmp").expect("write exclude");
    let ext_ws = tmp.path.join("external-ws");
    fs::create_dir_all(&ext_ws).expect("mkdir ext ws");
    let ext_loaded = crate::config::init_workspace_with_prompt(
        &InitOptions {
            root_dir: ext_ws,
            repo: ext_repo.clone(),
            keys_dir: Some(tmp.path.join("ext-keys")),
            propose_addr: "ipc:///tmp/verus-ext-ws-propose.ipc".to_string(),
            tip_addr: "ipc:///tmp/verus-ext-ws-tip.ipc".to_string(),
            force: false,
            human_passphrase: Some("ext-pass-1".to_string()),
            auditor_passphrase: Some("ext-pass-2".to_string()),
            unsafe_plaintext_keys: false,
        },
        &mut |_| Ok(String::new()),
    )
    .expect("init with external repo");
    assert_eq!(ext_loaded.repo_path(), ext_repo);
    let exclude_after =
        fs::read_to_string(ext_repo.join(".git/info/exclude")).expect("read exclude");
    assert!(exclude_after.contains("*.tmp\n.axiomledger/\n.worktrees/\n"));

    // execute_command_with_config delegates cleanly.
    let stop_flag = std::sync::atomic::AtomicBool::new(false);
    assert!(crate::execute_command_with_config(
        crate::Command::NewRun,
        None,
        &stop_flag,
        &mut Vec::new()
    )
    .is_err());
}

#[test]
fn export_traces_pregate_auditor_extended_dag_and_schemas_work() {
    use ledger_proto::*;
    let tmp = TempDir::new("step1-cli");

    // Build a sealed ledger containing ProofRejected followed by ProofVerifiedWithMetrics.
    let human = SigningKey::from_bytes(&[21; 32]);
    let auditor = SigningKey::from_bytes(&[22; 32]);
    let oracle = SigningKey::from_bytes(&[23; 32]);
    let coord = SigningKey::from_bytes(&[24; 32]);
    let worker = SigningKey::from_bytes(&[25; 32]);
    let frozen = vec![FileHash {
        path: "specs/core.rs".to_string(),
        blake3: [0x11; 32],
    }];
    let diag_bytes = b"error[E0308]: mismatched types";
    let diag_hash = *blake3::hash(diag_bytes).as_bytes();
    let blobs_dir = tmp.path.join("blobs");
    fs::create_dir_all(&blobs_dir).expect("mkdir blobs");
    fs::write(blobs_dir.join(encode_hex(&diag_hash)), diag_bytes).expect("write blob");

    let repo = tmp.path.join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");
    let git_ok = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };
    git_ok(&["init"]);
    git_ok(&["config", "user.name", "t"]);
    git_ok(&["config", "user.email", "t@example.com"]);
    fs::write(repo.join("a.rs"), "pub fn f() -> u32 { 0 }\n").expect("write base");
    git_ok(&["add", "-A"]);
    git_ok(&["commit", "-m", "base"]);
    let base_commit = String::from_utf8(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("rev-parse base")
            .stdout,
    )
    .expect("utf8")
    .trim()
    .to_string();
    fs::write(repo.join("a.rs"), "pub fn f() -> u32 { \"bad\" }\n").expect("write bad");
    git_ok(&["add", "-A"]);
    git_ok(&["commit", "-m", "bad"]);
    let bad_commit = String::from_utf8(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("rev-parse bad")
            .stdout,
    )
    .expect("utf8")
    .trim()
    .to_string();
    fs::write(repo.join("a.rs"), "pub fn f() -> u32 { 42 }\n").expect("write good");
    git_ok(&["add", "-A"]);
    git_ok(&["commit", "-m", "good"]);
    let good_commit = String::from_utf8(
        std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("rev-parse good")
            .stdout,
    )
    .expect("utf8")
    .trim()
    .to_string();

    let ledger_path = tmp.path.join("sealed.ledger");
    let mut writer = FrameWriter::open(&ledger_path).expect("open ledger");
    let mut prev = GENESIS_PREV_HASH;
    let mut h = 0u64;
    let mut push = |key: &SigningKey, tx: Tx| {
        let blk = sign_block(key, h, prev, 1_000 + h as i64, tx).expect("sign");
        prev = block_hash(&blk).expect("hash");
        h += 1;
        writer.append_block(&blk).expect("append");
    };
    push(
        &human,
        Tx::IntentSubmitted {
            instructions_hash: [0x01; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coord.verifying_key().to_bytes(),
        },
    );
    push(
        &auditor,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: ledger_core::compute_blueprint_manifest_hash(&frozen),
            audit_report_hash: [0x02; 32],
        },
    );
    push(
        &human,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: frozen,
        },
    );
    push(
        &human,
        Tx::DagConfirmed {
            tasks: vec![TaskNode {
                id: "t1".to_string(),
                target_module: "a.rs".to_string(),
                depends_on: Vec::new(),
            }],
        },
    );
    push(
        &worker,
        Tx::LockClaim {
            task_id: "t1".to_string(),
            lease_until_ns: 1_000_000,
        },
    );
    push(
        &worker,
        Tx::ProofCandidate {
            task_id: "t1".to_string(),
            base_commit_hash: base_commit.clone(),
            git_commit_hash: bad_commit.clone(),
        },
    );
    push(
        &oracle,
        Tx::ProofRejected {
            task_id: "t1".to_string(),
            git_commit_hash: bad_commit,
            error_log_hash: diag_hash,
        },
    );
    push(
        &worker,
        Tx::LockClaim {
            task_id: "t1".to_string(),
            lease_until_ns: 2_000_000,
        },
    );
    push(
        &worker,
        Tx::ProofCandidate {
            task_id: "t1".to_string(),
            base_commit_hash: base_commit,
            git_commit_hash: good_commit.clone(),
        },
    );
    push(
        &oracle,
        Tx::ProofVerifiedWithMetrics {
            task_id: "t1".to_string(),
            git_commit_hash: good_commit,
            artifact_hash: [0x99; 32],
            metrics: OracleMetrics {
                cycles: 999,
                allocations: 0,
                wall_ms: 3,
                rlimit: Some(1000),
                solver_version: Some("z3".to_string()),
            },
        },
    );
    drop(writer);

    let traces_out = tmp.path.join("traces/out.jsonl");
    let mut out = Vec::new();
    run_with_args(
        [
            "axiomledger",
            "export-traces",
            "--ledger",
            ledger_path.to_str().expect("ledger"),
            "--out",
            traces_out.to_str().expect("out"),
            "--blobs-dir",
            blobs_dir.to_str().expect("blobs"),
            "--repo",
            repo.to_str().expect("repo"),
        ],
        &mut out,
    )
    .expect("export-traces cli");
    let jsonl = fs::read_to_string(&traces_out).expect("read jsonl");
    assert!(jsonl.contains("mismatched types"));
    assert!(jsonl.contains("\"cycles\":999"));
    assert!(jsonl.contains("+pub fn f() -> u32 { 42 }"));

    // Empty ledger errors cleanly.
    assert!(crate::traces::extract_traces_from_blocks(&[], None, None, false).is_err());

    // Unverified rejections exported when include_unverified=true.
    let raw_blocks = FrameReader::read_all_readonly(&ledger_path).expect("read blocks");
    let partial = crate::traces::extract_traces_from_blocks(&raw_blocks[..7], None, None, true)
        .expect("include unverified");
    assert_eq!(partial.len(), 1);
    assert!(partial[0].verified_commit.is_none());

    // Pre-gate typed artifacts (JSON & postcard), pre-audit, render-summary, schema emission, ExtendedDag loading.
    let spec = ModuleSpec {
        schema_version: PREGATE_SCHEMA_VERSION,
        spec_id: "s1".to_string(),
        module_id: "a.rs".to_string(),
        subsystem_id: "core".to_string(),
        signature: ModuleSignature {
            inputs: vec![TypedParam {
                name: "x".to_string(),
                ty: "u32".to_string(),
            }],
            output: "u32".to_string(),
            effect_row: Vec::new(),
        },
        requires: vec![ContractPredicate {
            id: "r1".to_string(),
            expression: "x >= 0".to_string(),
            smtlib2: Some("(declare-const x Int)(assert (>= x 0))".to_string()),
        }],
        ensures: Vec::new(),
        termination_measure: None,
        called_effects: Vec::new(),
        holdout_properties: Vec::new(),
    };
    let spec_hash = compute_module_spec_hash(&spec).expect("spec hash");
    let bp = BlueprintManifest {
        schema_version: PREGATE_SCHEMA_VERSION,
        project_id: "demo".to_string(),
        version: "0.1.0".to_string(),
        intent_hash: [0x01; 32],
        intent_requirements: vec!["req1".to_string()],
        subsystems: vec![SubsystemContract {
            subsystem_id: "core".to_string(),
            crate_path: "crates/core".to_string(),
            exported_interfaces: vec!["f".to_string()],
            allowed_effects: Vec::new(),
            depends_on: Vec::new(),
        }],
        global_invariants: Vec::new(),
        frozen_manifest: Vec::new(),
    };
    let dag = ExtendedDag {
        schema_version: PREGATE_SCHEMA_VERSION,
        tasks: vec![ExtendedDagNode {
            id: "t1".to_string(),
            target_module: "a.rs".to_string(),
            depends_on: Vec::new(),
            spec_hash,
            isomorphism_group: None,
            tier_hint: TierHint::Batched1p5b,
            initial_k: 4,
            fuel_cap: FuelCap {
                max_repair_rounds: 2,
                max_tokens: 256,
                rlimit: 5000,
                timeout_secs: 30,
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
            requirement_id: "req1".to_string(),
            covered_by_spec_ids: vec!["s1".to_string()],
        }],
        loophole_findings: Vec::new(),
    };

    let bp_path = tmp.path.join("bp.json");
    let specs_path = tmp.path.join("specs.postcard");
    let dag_path = tmp.path.join("dag.json");
    let audit_path = tmp.path.join("audit.json");
    let report_out = tmp.path.join("out/audit-out.json");
    let summary_out = tmp.path.join("out/summary.md");
    fs::write(&bp_path, serde_json::to_string(&bp).expect("bp json")).expect("write bp");
    fs::write(
        &specs_path,
        encode_pregate_postcard(&vec![spec.clone()]).expect("specs pc"),
    )
    .expect("write specs");
    fs::write(&dag_path, serde_json::to_string(&dag).expect("dag json")).expect("write dag");
    fs::write(
        &audit_path,
        serde_json::to_string(&audit).expect("audit json"),
    )
    .expect("write audit");

    // manifest::load_dag_file accepts ExtendedDag transparently.
    let projected = load_dag_file(&dag_path).expect("load extended dag");
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].id, "t1");

    // pre-audit passes when optional z3 binary is missing (require_z3=false).
    let mut pa_out = Vec::new();
    run_with_args(
        [
            "axiomledger",
            "pre-audit",
            "--blueprint",
            bp_path.to_str().expect("bp"),
            "--specs",
            specs_path.to_str().expect("specs"),
            "--dag",
            dag_path.to_str().expect("dag"),
            "--audit",
            audit_path.to_str().expect("audit"),
            "--out",
            report_out.to_str().expect("rep"),
            "--summary-out",
            summary_out.to_str().expect("sum"),
            "--z3-bin",
            "nonexistent-z3-binary-test",
        ],
        &mut pa_out,
    )
    .expect("pre-audit ok");
    assert!(report_out.is_file());
    assert!(summary_out.is_file());

    // require_z3 fails closed when z3 is missing.
    assert!(crate::pregate::run_deterministic_pre_audit(
        &bp,
        std::slice::from_ref(&spec),
        &dag,
        Some(&audit),
        &crate::pregate::PreAuditConfig {
            z3_bin: "nonexistent-z3-binary-test".to_string(),
            z3_timeout_ms: 1000,
            require_z3: true,
        },
    )
    .is_err());

    // Mock z3 sat, unsat, inconclusive, and error scripts.
    let make_z3 = |name: &str, body_win: &str, body_unix: &str| -> String {
        if cfg!(windows) {
            let p = tmp.path.join(format!("{name}.cmd"));
            fs::write(&p, format!("@echo off\r\n{body_win}\r\n")).expect("write z3 cmd");
            p.to_string_lossy().into_owned()
        } else {
            let p = tmp.path.join(format!("{name}.sh"));
            fs::write(&p, format!("#!/bin/sh\n{body_unix}\n")).expect("write z3 sh");
            p.to_string_lossy().into_owned()
        }
    };
    let z3_sat = make_z3("z3_sat", "echo sat", "echo sat");
    let z3_unsat = make_z3("z3_unsat", "echo unsat", "echo unsat");
    let z3_err = make_z3(
        "z3_err",
        "echo boom 1>&2\r\nexit /B 1",
        "echo boom >&2; exit 1",
    );
    let z3_weird = make_z3("z3_weird", "echo unknown", "echo unknown");

    let sat_rep = crate::pregate::run_deterministic_pre_audit(
        &bp,
        std::slice::from_ref(&spec),
        &dag,
        Some(&audit),
        &crate::pregate::PreAuditConfig {
            z3_bin: z3_sat,
            z3_timeout_ms: 1000,
            require_z3: true,
        },
    )
    .expect("z3 sat");
    assert_eq!(sat_rep.verdict, AuditVerdict::Pass);
    assert!(sat_rep.deterministic_checks.z3_executed);

    for bad_z3 in [z3_unsat, z3_err, z3_weird] {
        let rep = crate::pregate::run_deterministic_pre_audit(
            &bp,
            std::slice::from_ref(&spec),
            &dag,
            Some(&audit),
            &crate::pregate::PreAuditConfig {
                z3_bin: bad_z3,
                z3_timeout_ms: 1000,
                require_z3: true,
            },
        )
        .expect("bad z3 report");
        assert_eq!(rep.verdict, AuditVerdict::Reject);
        assert!(!rep.deterministic_checks.z3_satisfiable);
    }

    // render-summary CLI (stdout and file).
    let mut sum_buf = Vec::new();
    run_with_args(
        [
            "axiomledger",
            "render-summary",
            "--blueprint",
            bp_path.to_str().expect("bp"),
            "--specs",
            specs_path.to_str().expect("specs"),
            "--dag",
            dag_path.to_str().expect("dag"),
            "--audit",
            audit_path.to_str().expect("audit"),
        ],
        &mut sum_buf,
    )
    .expect("render-summary stdout");
    assert!(String::from_utf8_lossy(&sum_buf).contains("Gate 3/4 Executive Summary"));

    // pregate-schema CLI for all four kinds + invalid kind.
    for kind in ["blueprint", "spec", "dag", "audit"] {
        let mut s_out = Vec::new();
        run_with_args(
            ["axiomledger", "pregate-schema", "--kind", kind],
            &mut s_out,
        )
        .expect("pregate-schema");
        assert!(String::from_utf8_lossy(&s_out).contains("json-schema.org"));
    }
    assert!(run_with_args(
        ["axiomledger", "pregate-schema", "--kind", "bogus"],
        &mut Vec::new()
    )
    .is_err());

    let schema_file = tmp.path.join("s/bp.schema.json");
    run_with_args(
        [
            "axiomledger",
            "pregate-schema",
            "--kind",
            "blueprint",
            "--out",
            schema_file.to_str().expect("sf"),
        ],
        &mut Vec::new(),
    )
    .expect("write schema file");
    assert!(schema_file.is_file());

    // Render summary to file + PreAuditConfig::default + decode errors + empty SMT queries.
    let rendered_file = tmp.path.join("sum/exec.md");
    run_with_args(
        [
            "axiomledger",
            "render-summary",
            "--blueprint",
            bp_path.to_str().expect("bp"),
            "--specs",
            specs_path.to_str().expect("specs"),
            "--dag",
            dag_path.to_str().expect("dag"),
            "--audit",
            audit_path.to_str().expect("audit"),
            "--out",
            rendered_file.to_str().expect("rf"),
        ],
        &mut Vec::new(),
    )
    .expect("render-summary file");
    assert!(rendered_file.is_file());

    let bad_pc = tmp.path.join("bad.postcard");
    fs::write(&bad_pc, [0xff, 0xff]).expect("write bad pc");
    assert!(crate::pregate::load_typed_artifact::<BlueprintManifest>(&bad_pc).is_err());
    let bad_json = tmp.path.join("bad.json");
    fs::write(&bad_json, "{oops").expect("write bad json");
    assert!(crate::pregate::load_typed_artifact::<BlueprintManifest>(&bad_json).is_err());

    let mut no_smt_spec = spec.clone();
    no_smt_spec.requires.clear();
    let default_cfg = crate::pregate::PreAuditConfig::default();
    let mut msgs = Vec::new();
    let (ran, sat) = crate::pregate::run_z3_satisfiability_checks(
        std::slice::from_ref(&no_smt_spec),
        &default_cfg,
        &mut msgs,
    )
    .expect("no smt");
    assert!(!ran && sat);

    // Pre-audit CLI returns error on rejected audit.
    let mut rej_audit = audit;
    rej_audit.verdict = AuditVerdict::Reject;
    let rej_audit_path = tmp.path.join("rej-audit.json");
    fs::write(
        &rej_audit_path,
        serde_json::to_string(&rej_audit).expect("rej json"),
    )
    .expect("write rej audit");
    assert!(run_with_args(
        [
            "axiomledger",
            "pre-audit",
            "--blueprint",
            bp_path.to_str().expect("bp"),
            "--specs",
            specs_path.to_str().expect("specs"),
            "--dag",
            dag_path.to_str().expect("dag"),
            "--audit",
            rej_audit_path.to_str().expect("rej"),
        ],
        &mut Vec::new(),
    )
    .is_err());

    // Traces error paths: invalid block replay, missing blob, bad git diff, and V1 ProofVerified.
    let mut tampered = raw_blocks.clone();
    tampered[0].header.height = 99;
    assert!(crate::traces::extract_traces_from_blocks(&tampered, None, None, false).is_err());
    let v1_no_blob =
        crate::traces::extract_traces_from_blocks(&raw_blocks, Some(&tmp.path), None, false)
            .expect("missing blob returns None");
    assert!(v1_no_blob[0].oracle_diagnostic.is_none());
    assert!(crate::traces::extract_traces_from_blocks(
        &raw_blocks,
        None,
        Some(&tmp.path.join("not-a-repo")),
        false
    )
    .is_err());
    // Replace final ProofVerifiedWithMetrics with V1 ProofVerified and replay.
    let mut v1_blocks = raw_blocks[..9].to_vec();
    let prev_tip = block_hash(&v1_blocks[8]).expect("prev tip");
    let v1_last_commit = match &v1_blocks[8].tx {
        Tx::ProofCandidate {
            git_commit_hash, ..
        } => git_commit_hash.clone(),
        other => panic!("expected candidate, got {other:?}"),
    };
    v1_blocks.push(
        sign_block(
            &oracle,
            9,
            prev_tip,
            1_099,
            Tx::ProofVerified {
                task_id: "t1".to_string(),
                git_commit_hash: v1_last_commit,
                artifact_hash: [0x99; 32],
            },
        )
        .expect("sign v1 ver good"),
    );
    let v1_rows =
        crate::traces::extract_traces_from_blocks(&v1_blocks, Some(&blobs_dir), None, false)
            .expect("v1 trace export");
    assert_eq!(v1_rows.len(), 1);
    assert!(v1_rows[0].metrics.is_none());

    // F5/F8: UTF-8 BOM stripped cleanly in dag.json & pregate loader, hostile git refs rejected.
    let bom_dag = tmp.path.join("bom-dag.json");
    fs::write(
        &bom_dag,
        "\u{feff}[{\"id\":\"t1\",\"target_module\":\"a.rs\",\"depends_on\":[]}]",
    )
    .expect("write bom dag");
    assert_eq!(load_dag_file(&bom_dag).expect("load bom dag").len(), 1);
    let bom_bp = tmp.path.join("bom-bp.json");
    fs::write(
        &bom_bp,
        format!("\u{feff}{}", serde_json::to_string(&bp).expect("bp")),
    )
    .expect("write bom bp");
    assert_eq!(
        crate::pregate::load_typed_artifact::<BlueprintManifest>(&bom_bp)
            .expect("load bom bp")
            .project_id,
        "demo"
    );
    let mut bad_ref_blocks = v1_blocks.clone();
    if let Tx::ProofCandidate {
        base_commit_hash, ..
    } = &mut bad_ref_blocks[8].tx
    {
        *base_commit_hash = "--output=/tmp/pwn".to_string();
    }
    assert!(
        crate::traces::extract_traces_from_blocks(&bad_ref_blocks, None, Some(&repo), false)
            .is_err()
    );

    // F7: SLSA v1.0 provenance uses crate version and deduplicates signers.
    let slsa_str = crate::build_slsa_provenance_json(
        ProposeResponse::StateSnapshot {
            phase: ledger_core::WorkflowPhase::Sealed,
            height: 10,
            tip_hash: [0xaa; 32],
            genesis_block_hash: Some([0x11; 32]),
            blueprint_manifest_hash: Some([0x22; 32]),
            tasks: Vec::new(),
            swarm_board: Vec::new(),
            frozen_spec_manifest: Vec::new(),
        },
        &v1_blocks,
    )
    .expect("build slsa");
    let slsa_val: serde_json::Value = serde_json::from_str(&slsa_str).expect("parse slsa");
    assert_eq!(
        slsa_val["predicate"]["runDetails"]["builder"]["id"],
        format!(
            "https://axiomledger.dev/axiomledger@{}",
            env!("CARGO_PKG_VERSION")
        )
    );
    let signers = slsa_val["predicate"]["runDetails"]["metadata"]["signerPubkeys"]
        .as_array()
        .expect("signers array");
    let unique_count: std::collections::BTreeSet<_> =
        signers.iter().filter_map(|v| v.as_str()).collect();
    assert_eq!(signers.len(), unique_count.len());
}

#[test]
fn axl_registry_upsert_switch_table_and_local_install() {
    use crate::registry::{
        derive_project_name, format_projects_table, install_local_binary, is_local_install,
        load_registry, save_registry, ProjectEntry,
    };

    let tmp = TempDir::new("axl-registry");
    let home = tmp.path.join(".axl");

    // Empty registry returns default and helpful message.
    let empty = load_registry(&home).expect("load empty");
    assert!(empty.projects.is_empty());
    assert!(format_projects_table(&empty).contains("No registered projects"));

    let mut reg = empty;
    let p1 = tmp.path.join("alpha");
    let p2 = tmp.path.join("beta");
    fs::create_dir_all(&p1).expect("mkdir p1");
    fs::create_dir_all(&p2).expect("mkdir p2");

    reg.upsert(
        ProjectEntry {
            name: derive_project_name(&p1),
            path: p1.clone(),
            config_path: None,
            agent_preset: Some("codex".to_string()),
            model: Some("codex-default".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        false,
    );
    assert_eq!(reg.active.as_deref(), Some("alpha"));
    assert_eq!(reg.active_position(), Some((1, 1)));

    reg.upsert(
        ProjectEntry {
            name: derive_project_name(&p2),
            path: p2.clone(),
            config_path: None,
            agent_preset: None,
            model: None,
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    assert_eq!(reg.active.as_deref(), Some("beta"));
    assert_eq!(reg.active_position(), Some((2, 2)));

    // Updating agent defaults and switching back to alpha by name and path.
    reg.update_agent_defaults(
        "beta",
        Some("antigravity".to_string()),
        Some("gemini-4-neon".to_string()),
    )
    .expect("update defaults");
    assert!(reg
        .update_agent_defaults("missing", Some("x".to_string()), None)
        .is_err());
    assert_eq!(reg.set_active("alpha").expect("set alpha").name, "alpha");
    assert!(reg.set_active("nope").is_err());

    // Upsert updates existing entry in-place rather than duplicating.
    reg.upsert(
        ProjectEntry {
            name: "alpha".to_string(),
            path: p1.clone(),
            config_path: None,
            agent_preset: Some("claude".to_string()),
            model: Some("claude-default".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    assert_eq!(reg.projects.len(), 2);

    // Save + reload round-trip (and strip BOM transparently).
    let saved_path = save_registry(&home, &reg).expect("save registry");
    let raw = fs::read_to_string(&saved_path).expect("read saved");
    fs::write(&saved_path, format!("\u{feff}{raw}")).expect("write bom");
    let reloaded = load_registry(&home).expect("reload");
    assert_eq!(reloaded, reg);
    let table = format_projects_table(&reloaded);
    assert!(table.contains("* alpha"));
    assert!(table.contains("beta"));

    assert_eq!(derive_project_name(std::path::Path::new("")), "default");
    assert_eq!(
        crate::registry::ProjectRegistry::default().active_position(),
        None
    );
    assert!(reg.find("missing").is_none());
    reg.update_agent_defaults("beta", None, Some("gemini-4-hydrogen".to_string()))
        .expect("update model only");

    // Local binary install and detection.
    let fake_src = tmp.path.join("src-axL.bin");
    fs::write(&fake_src, b"fake-binary").expect("write src");
    let dest = install_local_binary(&fake_src, &p1).expect("install local");
    assert!(dest.is_file());
    assert!(is_local_install(&dest));
    assert!(!is_local_install(&fake_src));
    assert!(install_local_binary(&tmp.path.join("missing.bin"), &p1).is_err());
}

#[test]
fn axl_wrap_gui_profile_isolation_env_stripping_and_sessions() {
    use crate::wrap::{
        build_wrap_plan, detect_installed_harnesses, execute_wrap_plan, format_detected_harnesses,
        format_sessions_table, load_sessions, prepare_isolated_gui_profile, save_sessions,
        HarnessKind, WrapOptions,
    };

    let tmp = TempDir::new("axl-wrap");
    let home = tmp.path.join(".axl");
    let wt = tmp.path.join("wt");
    let fake_bin_dir = tmp.path.join("bin");
    let fake_editor_user = tmp.path.join("editor-user");
    fs::create_dir_all(&wt).expect("mkdir wt");
    fs::create_dir_all(&fake_bin_dir).expect("mkdir bin");
    fs::create_dir_all(&fake_editor_user).expect("mkdir editor user");

    // Seed harmless UI prefs plus a sensitive token file that must NOT be copied.
    fs::write(
        fake_editor_user.join("settings.json"),
        r#"{"theme":"dark"}"#,
    )
    .expect("write settings");
    fs::write(fake_editor_user.join("keybindings.json"), "[]").expect("write keybindings");
    fs::write(fake_editor_user.join("auth-token.txt"), "secret-never-copy")
        .expect("write auth token");

    let profile = prepare_isolated_gui_profile(
        &home,
        "my/proj",
        HarnessKind::Antigravity,
        None,
        Some(&fake_editor_user),
    )
    .expect("prepare profile");
    assert!(profile.join("User/settings.json").is_file());
    assert!(profile.join("User/keybindings.json").is_file());
    assert!(!profile.join("User/auth-token.txt").exists());

    // Tool auto-detection finds binaries on custom PATH.
    let bin_name = if cfg!(windows) { "codex.cmd" } else { "codex" };
    fs::write(fake_bin_dir.join(bin_name), "@echo off\n").expect("write codex");
    let detected = detect_installed_harnesses(Some(fake_bin_dir.as_os_str()));
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].kind, HarnessKind::Codex);
    assert!(format_detected_harnesses(&detected).contains("codex"));
    assert!(format_detected_harnesses(&[]).contains("No known agent harnesses"));

    // Custom empty command rejected cleanly.
    let empty_opts = WrapOptions {
        project_name: "demo".to_string(),
        harness: HarnessKind::Custom,
        model: None,
        worktree: wt.clone(),
        proxy_url: None,
        user_data_dir: None,
        force_gui: false,
        detach: false,
        dry_run: true,
        allow_env: Vec::new(),
        command: Vec::new(),
    };
    assert!(build_wrap_plan(&empty_opts, &home, None, None).is_err());

    // GUI harness plan adds isolated --user-data-dir, proxy envs, and strips secrets unless allowed.
    let gui_opts = WrapOptions {
        project_name: "demo".to_string(),
        harness: HarnessKind::Cursor,
        model: Some("gemini-4-neon".to_string()),
        worktree: wt.clone(),
        proxy_url: Some("http://127.0.0.1:8899".to_string()),
        user_data_dir: None,
        force_gui: false,
        detach: false,
        dry_run: true,
        allow_env: vec!["GITHUB_TOKEN".to_string()],
        command: vec!["cursor".to_string()],
    };
    let plan = build_wrap_plan(&gui_opts, &home, None, None).expect("gui wrap plan");
    assert!(plan.args.iter().any(|a| a == "--user-data-dir"));
    assert!(plan.user_data_dir.is_some());
    assert!(plan
        .env_set
        .iter()
        .any(|(k, v)| k == "HTTPS_PROXY" && v == "http://127.0.0.1:8899"));
    assert!(plan
        .env_set
        .iter()
        .any(|(k, v)| k == "AXIOMLEDGER_MODEL" && v == "gemini-4-neon"));
    assert!(plan.env_remove.iter().any(|k| k == "OPENAI_API_KEY"));
    assert!(!plan.env_remove.iter().any(|k| k == "GITHUB_TOKEN"));

    let dry_entry = execute_wrap_plan(&gui_opts, &plan, &home).expect("dry run");
    assert_eq!(dry_entry.status, "dry-run");

    // Execute a real benign CLI command and verify session tracking records exit status.
    let run_cmd = if cfg!(windows) {
        vec!["cmd".to_string(), "/C".to_string(), "exit 0".to_string()]
    } else {
        vec!["sh".to_string(), "-c".to_string(), "exit 0".to_string()]
    };
    let cli_opts = WrapOptions {
        project_name: "demo".to_string(),
        harness: HarnessKind::Custom,
        model: None,
        worktree: wt.clone(),
        proxy_url: None,
        user_data_dir: None,
        force_gui: false,
        detach: false,
        dry_run: false,
        allow_env: Vec::new(),
        command: run_cmd,
    };
    let cli_plan =
        build_wrap_plan(&cli_opts, &home, None, std::env::var_os("PATH").as_deref()).expect("plan");
    let finished = execute_wrap_plan(&cli_opts, &cli_plan, &home).expect("execute wrap");
    assert_eq!(finished.status, "exited");
    assert!(finished.pid.is_some());

    let reg = load_sessions(&home).expect("load sessions");
    assert_eq!(reg.sessions.len(), 1);
    let table = format_sessions_table(&reg);
    assert!(table.contains(&finished.id));
    assert!(table.contains("exited"));
    assert!(format_sessions_table(&Default::default()).contains("No wrapped sessions"));
    save_sessions(&home, &reg).expect("save sessions");
    assert!(crate::wrap::stop_session(&home, "missing-id").is_err());

    assert!(HarnessKind::Antigravity.is_gui());
    assert!(HarnessKind::Vscode.is_gui());
    assert!(!HarnessKind::Opencode.is_gui());
    assert!(!HarnessKind::Claude.is_gui());
    assert_eq!(HarnessKind::Custom.as_str(), "custom");
}

#[test]
fn axl_guided_wizard_and_btm_tui_cover_all_phases_and_actions() {
    use crate::tui::{render_tui_frame, run_tui, TuiSnapshot};
    use crate::wizard::{normalize_dragged_path, recommend_next_step, run_guided_wizard};
    use ledger_core::WorkflowPhase;
    use std::io::Cursor;

    // Next-step recommendations cover every workflow phase.
    for phase in [
        None,
        Some(WorkflowPhase::Uninitialized),
        Some(WorkflowPhase::AwaitingBlueprintAudit),
        Some(WorkflowPhase::AwaitingBlueprintRevision),
        Some(WorkflowPhase::AwaitingBlueprintConfirm),
        Some(WorkflowPhase::AwaitingDagConfirm),
        Some(WorkflowPhase::AutonomousExecution),
        Some(WorkflowPhase::AwaitingExternalVerification),
        Some(WorkflowPhase::AwaitingSeal),
        Some(WorkflowPhase::Sealed),
    ] {
        let rec = recommend_next_step(phase);
        assert!(!rec.stage_label.is_empty());
        assert!(!rec.suggested_command.is_empty());
    }
    assert_eq!(
        normalize_dragged_path("  \"/tmp/my intent.md\"  "),
        "/tmp/my intent.md"
    );
    assert_eq!(normalize_dragged_path("'/tmp/dag.json'"), "/tmp/dag.json");
    assert_eq!(normalize_dragged_path("plain goal"), "plain goal");

    let tmp = TempDir::new("axl-wizard-tui");
    let home = tmp.path.join(".axl");
    let proj = tmp.path.join("sample-app");
    fs::create_dir_all(&proj).expect("mkdir proj");
    let intent_file = proj.join("intent.md");
    fs::write(&intent_file, "# Goal\n").expect("write intent");

    // First interactive run registers cwd, picks harness [2] (codex), picks model [1], and pastes file path.
    let mut input = Cursor::new(format!("2\n1\n\"{}\"\n", intent_file.display()));
    let mut out = Vec::new();
    run_guided_wizard(&home, &proj, None, false, &mut input, &mut out).expect("wizard run 1");
    let text1 = String::from_utf8(out).expect("utf8");
    assert!(text1.contains("Registered current directory"));
    assert!(text1.contains("Harness:  codex"));
    assert!(text1.contains("Step 2"));
    assert!(text1.contains("Selected artifact:"));

    // Second run lists existing project, selects via 'a' add flow, picks harness 10 (sidecar), and prints note.
    let mut input2 = Cursor::new("a\n\n10\nmy new goal\n");
    let mut out2 = Vec::new();
    run_guided_wizard(&home, &proj, None, false, &mut input2, &mut out2).expect("wizard run 2");
    let text2 = String::from_utf8(out2).expect("utf8");
    assert!(text2.contains("Select a project"));
    assert!(text2.contains("Captured note: my new goal"));

    // Non-interactive run with explicit selector.
    let mut input3 = Cursor::new("");
    let mut out3 = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        Some("sample-app"),
        true,
        &mut input3,
        &mut out3,
    )
    .expect("wizard non-interactive");
    assert!(String::from_utf8(out3)
        .expect("utf8")
        .contains("Suggested:"));

    // TUI snapshot renderer (plain & ANSI color).
    let snap = TuiSnapshot {
        project_name: "sample-app".to_string(),
        project_index: 1,
        project_total: 1,
        agent_label: "codex".to_string(),
        model_label: "o3".to_string(),
        sandbox_label: "none".to_string(),
        install_label: "Global CLI",
        is_initialized: true,
        daemon_running: true,
        phase: Some(WorkflowPhase::AutonomousExecution),
        height: 4,
        tasks: vec![ledger_core::TaskState {
            id: "t1".to_string(),
            target_module: "src/lib.rs".to_string(),
            depends_on: Vec::new(),
            status: ledger_core::TaskStatus::Completed,
            locked_by: None,
            lease_until_ns: None,
            retry_count: 0,
            pending_base_commit: None,
            pending_commit: None,
        }],
        blocks: Vec::new(),
        sessions: vec![crate::wrap::SessionEntry {
            id: "sess-1".to_string(),
            project: "sample-app".to_string(),
            harness: "codex".to_string(),
            model: None,
            command: "codex".to_string(),
            pid: Some(42),
            worktree: proj.clone(),
            user_data_dir: None,
            proxy_url: None,
            started_unix_secs: 1,
            status: "running".to_string(),
        }],
        projects: vec![crate::registry::ProjectEntry {
            name: "sample-app".to_string(),
            path: proj.clone(),
            config_path: Some(proj.join(".axiomledger/config.json")),
            agent_preset: Some("codex".to_string()),
            model: Some("o3".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        }],
        active_project: Some("sample-app".to_string()),
        installed_harnesses: vec!["codex".to_string(), "ollama".to_string()],
        active_tab: crate::tui::TuiTab::Dashboard,
        status_line: None,
        logs: Vec::new(),
        log_level: crate::events::LogLevel::Info,
        log_source: None,
        active_event: None,
    };
    let plain_frame = render_tui_frame(&snap, false);
    assert!(plain_frame.contains("Velocity & Commits"));
    assert!(plain_frame.contains("Pipeline & Gates"));
    assert!(plain_frame.contains("Projects & Sessions"));
    assert!(plain_frame.contains("Build / Ship"));
    assert!(plain_frame.contains("100%"));
    assert!(plain_frame.contains("RUNNING"));
    assert!(!plain_frame.contains("\x1b["));

    let color_frame = render_tui_frame(&snap, true);
    assert!(color_frame.contains("\x1b["));

    // All 4 btm workspace tabs render cleanly.
    let mut tab_snap = snap.clone();
    for (tab, needle) in [
        (crate::tui::TuiTab::Projects, "Projects Registry"),
        (crate::tui::TuiTab::Harnesses, "Supported Harnesses"),
        (
            crate::tui::TuiTab::Streams,
            "Live Ledger, Oracle & Agent Streams",
        ),
        (crate::tui::TuiTab::Logs, "Logs [level:"),
        (crate::tui::TuiTab::Gates, "5-Gate Pipeline Flow"),
    ] {
        tab_snap.active_tab = tab;
        assert!(render_tui_frame(&tab_snap, true).contains(needle));
    }

    // Interactive TUI loop handles 1-4, p, h, u, x, w, a, ?, unknown, r, and q cleanly.
    let mut tui_in = Cursor::new("2\n3\n4\n1\np\n\nh\n1\n1\nu\nx\nw\na\n? status\nbogus\nr\nq\n");
    let mut tui_out = Vec::new();
    run_tui(&home, None, false, true, &mut tui_in, &mut tui_out).expect("tui loop");
    let tui_text = String::from_utf8(tui_out).expect("utf8");
    assert!(tui_text.contains("Project not initialized yet"));
    assert!(tui_text.contains("Unknown TUI action 'bogus'"));
    assert!(tui_text.contains("Project not initialized yet"));
    assert!(tui_text.contains("No GUI-managed daemons running"));
}

#[test]
fn axl_cli_new_subcommands_dispatch_cleanly() {
    let tmp = TempDir::new("axl-cli-subcmds");
    let repo = tmp.path.join("my-repo");
    fs::create_dir_all(&repo).expect("mkdir repo");

    // `install --local` copies the running test binary into .axl/bin/axL(.exe).
    let install_out = run_cli(&[
        "axL",
        "install",
        "--local",
        "--dir",
        repo.to_str().expect("utf8"),
    ])
    .expect("install --local");
    assert!(install_out.contains("installed_local="));
    assert!(install_out.contains(".axl"));

    // `launch` with no harness lists detected tools (or prints none message).
    let launch_list = run_cli(&["axL", "launch"]).expect("launch list");
    assert!(launch_list.contains("Installed harnesses:"));

    // `wrap --dry-run` returns a valid dry-run session summary.
    let wrap_dry = run_cli(&[
        "axL",
        "wrap",
        "--dry-run",
        "--project",
        "demo",
        "--harness",
        "custom",
        "--worktree",
        repo.to_str().expect("utf8"),
        "--",
        "echo",
        "hi",
    ])
    .expect("wrap dry-run");
    assert!(wrap_dry.contains("status=dry-run"));

    // `tui --once --plain` renders a clean single-frame dashboard.
    let tui_once = run_cli(&["axL", "tui", "--once", "--plain"]).expect("tui once");
    assert!(tui_once.contains("[1:Dash]"));
    assert!(tui_once.contains("Pipeline & Gates"));
}

#[test]
fn axl_coverage_home_dispatch_live_tui_detached_stop_and_wizard_branches() {
    use crate::tui::{render_tui_frame, run_tui, TuiSnapshot};
    use crate::wizard::run_guided_wizard;
    use crate::wrap::{build_wrap_plan, execute_wrap_plan, HarnessKind, WrapOptions};
    use crate::{execute_command_with_home, Command};
    use ledger_core::WorkflowPhase;
    use ledger_proto::{sign_block, Block, Tx, GENESIS_PREV_HASH};
    use std::io::Cursor;

    let tmp = TempDir::new("axl-cov-deep");
    let home = tmp.path.join(".axl");
    let proj = tmp.path.join("proj-one");
    fs::create_dir_all(&proj).expect("mkdir proj");
    let stop = std::sync::atomic::AtomicBool::new(false);

    // Dispatch all new subcommands cleanly through an isolated axl_home.
    let run_home = |cmd: Command| -> Result<String, CliError> {
        let mut buf = Vec::new();
        execute_command_with_home(cmd, None, false, &home, &stop, &mut buf)?;
        Ok(String::from_utf8(buf).expect("utf8"))
    };

    assert!(run_home(Command::Projects)
        .expect("projects empty")
        .contains("No registered projects"));
    assert!(run_home(Command::Add {
        path: Some(proj.clone()),
        name: None,
        agent: None,
        model: None,
    })
    .expect("add default name")
    .contains("registered=proj-one"));
    assert!(run_home(Command::Wrap {
        project: Some("explicit-proj".to_string()),
        harness: HarnessKind::Claude,
        model: None,
        worktree: None,
        proxy_url: None,
        user_data_dir: None,
        gui: false,
        detach: false,
        dry_run: true,
        allow_env: Vec::new(),
        command: Vec::new(),
    })
    .expect("wrap claude dry")
    .contains("harness=claude"));
    assert!(run_home(Command::Wrap {
        project: Some("explicit-proj".to_string()),
        harness: HarnessKind::Opencode,
        model: None,
        worktree: None,
        proxy_url: None,
        user_data_dir: None,
        gui: false,
        detach: false,
        dry_run: true,
        allow_env: Vec::new(),
        command: Vec::new(),
    })
    .expect("wrap opencode dry")
    .contains("harness=opencode"));
    // Check `resolve_wrap_project` with an empty registry and explicit `worktree`.
    let empty_wrap_home = tmp.path.join(".axl-empty-wrap");
    let mut ew_buf = Vec::new();
    execute_command_with_home(
        Command::Wrap {
            project: None,
            harness: HarnessKind::Codex,
            model: None,
            worktree: Some(proj.clone()),
            proxy_url: None,
            user_data_dir: None,
            gui: false,
            detach: false,
            dry_run: true,
            allow_env: Vec::new(),
            command: Vec::new(),
        },
        None,
        false,
        &empty_wrap_home,
        &stop,
        &mut ew_buf,
    )
    .expect("empty registry wrap");
    assert!(String::from_utf8(ew_buf)
        .expect("utf8")
        .contains("project=proj-one"));
    // Also test `resolve_wrap_project` using `cwd` fallback (both project and worktree None).
    let mut cw_buf = Vec::new();
    execute_command_with_home(
        Command::Launch {
            harness: Some(HarnessKind::Codex),
            project: None,
            model: None,
            worktree: None,
            proxy_url: None,
            detach: false,
            dry_run: true,
        },
        None,
        false,
        &empty_wrap_home,
        &stop,
        &mut cw_buf,
    )
    .expect("cwd fallback launch");
    assert!(String::from_utf8(cw_buf)
        .expect("utf8")
        .contains("harness=codex"));
    assert!(run_home(Command::Add {
        path: Some(proj.clone()),
        name: Some("proj-one".to_string()),
        agent: Some("codex".to_string()),
        model: Some("codex-default".to_string()),
    })
    .expect("add")
    .contains("registered=proj-one"));
    assert!(run_home(Command::Projects)
        .expect("projects list")
        .contains("* proj-one"));
    assert!(run_home(Command::Use { project: None })
        .expect("use list")
        .contains("proj-one"));
    assert!(run_home(Command::Use {
        project: Some("proj-one".to_string()),
    })
    .expect("use switch")
    .contains("active=proj-one"));
    assert!(run_home(Command::Install {
        local: false,
        dir: Some(proj.clone()),
    })
    .is_err());
    assert!(run_home(Command::Install {
        local: true,
        dir: Some(proj.clone()),
    })
    .expect("install local")
    .contains("installed_local="));
    assert!(run_home(Command::Launch {
        harness: None,
        project: None,
        model: None,
        worktree: None,
        proxy_url: None,
        detach: false,
        dry_run: true,
    })
    .expect("launch list")
    .contains("Installed harnesses:"));
    assert!(run_home(Command::Launch {
        harness: Some(HarnessKind::Antigravity),
        project: None,
        model: Some("gemini-4-neon".to_string()),
        worktree: Some(proj.clone()),
        proxy_url: Some("http://127.0.0.1:8888".to_string()),
        detach: false,
        dry_run: true,
    })
    .expect("launch dry run")
    .contains("status=dry-run"));
    assert!(run_home(Command::Wrap {
        project: None,
        harness: HarnessKind::Custom,
        model: None,
        worktree: Some(proj.clone()),
        proxy_url: None,
        user_data_dir: Some(tmp.path.join("custom-profile")),
        gui: true,
        detach: false,
        dry_run: true,
        allow_env: Vec::new(),
        command: vec!["echo".to_string(), "ok".to_string()],
    })
    .expect("wrap gui dry")
    .contains("status=dry-run"));
    assert!(run_home(Command::Ps)
        .expect("ps empty")
        .contains("No wrapped sessions"));
    assert!(run_home(Command::Next {
        project: Some("proj-one".to_string()),
        non_interactive: true,
    })
    .expect("next")
    .contains("Stage:"));
    assert!(run_home(Command::Tui {
        once: true,
        plain: true,
        log_level: crate::events::LogLevel::Info,
        log_source: None,
    })
    .expect("tui once")
    .contains("[1:Dash]"));

    // Spawn a real detached process, verify `ps` + `stop` terminate it cleanly.
    let sleep_cmd = if cfg!(windows) {
        vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            "Start-Sleep -Seconds 30".to_string(),
        ]
    } else {
        vec!["sleep".to_string(), "30".to_string()]
    };
    let detach_opts = WrapOptions {
        project_name: "proj-one".to_string(),
        harness: HarnessKind::Custom,
        model: None,
        worktree: proj.clone(),
        proxy_url: None,
        user_data_dir: None,
        force_gui: false,
        detach: true,
        dry_run: false,
        allow_env: Vec::new(),
        command: sleep_cmd,
    };
    let detach_plan = build_wrap_plan(
        &detach_opts,
        &home,
        None,
        std::env::var_os("PATH").as_deref(),
    )
    .expect("detach plan");
    let detached = execute_wrap_plan(&detach_opts, &detach_plan, &home).expect("spawn detached");
    assert_eq!(detached.status, "running");
    assert!(run_home(Command::Ps)
        .expect("ps running")
        .contains(&detached.id));
    let stop_out = run_home(Command::Stop {
        session: detached.id.clone(),
    })
    .expect("stop detached");
    assert!(stop_out.contains("status=stopped"));

    // Wrap non-zero exit records `failed(...)` and missing binary returns Err.
    let fail_cmd = if cfg!(windows) {
        vec!["cmd".to_string(), "/C".to_string(), "exit 7".to_string()]
    } else {
        vec!["sh".to_string(), "-c".to_string(), "exit 7".to_string()]
    };
    let fail_opts = WrapOptions {
        command: fail_cmd,
        detach: false,
        ..detach_opts.clone()
    };
    let fail_plan = build_wrap_plan(&fail_opts, &home, None, std::env::var_os("PATH").as_deref())
        .expect("fail plan");
    let failed = execute_wrap_plan(&fail_opts, &fail_plan, &home).expect("run fail");
    assert_eq!(failed.status, "failed(7)");

    let missing_opts = WrapOptions {
        command: vec!["nonexistent-axl-wrap-bin-9999".to_string()],
        detach: false,
        ..detach_opts
    };
    let missing_plan = build_wrap_plan(&missing_opts, &home, None, None).expect("missing plan");
    assert!(execute_wrap_plan(&missing_opts, &missing_plan, &home).is_err());

    // Render TUI frame with blocks exercising every stream badge and sparkline height.
    let signer = ledger_proto::SigningKey::from_bytes(&[0x55; 32]);
    let mk = |height: u64, tx: Tx| -> Block {
        sign_block(
            &signer,
            height,
            GENESIS_PREV_HASH,
            1_000 + height as i64,
            tx,
        )
        .expect("sign")
    };
    let blocks = vec![
        mk(
            0,
            Tx::IntentSubmitted {
                instructions_hash: [1; 32],
                external_auditor_pubkey: [2; 32],
                oracle_pubkey: [3; 32],
                coordinator_pubkey: [4; 32],
            },
        ),
        mk(
            1,
            Tx::BlueprintValidated {
                audit_report_hash: [5; 32],
                draft_spec_manifest_hash: [6; 32],
            },
        ),
        mk(
            2,
            Tx::BlueprintConfirmed {
                frozen_spec_manifest: Vec::new(),
            },
        ),
        mk(3, Tx::DagConfirmed { tasks: Vec::new() }),
        mk(
            4,
            Tx::LockClaim {
                task_id: "t1".to_string(),
                lease_until_ns: 99,
            },
        ),
        mk(
            5,
            Tx::ProofCandidate {
                task_id: "t1".to_string(),
                base_commit_hash: "aaaa".to_string(),
                git_commit_hash: "bbbb".to_string(),
            },
        ),
        mk(
            6,
            Tx::ProofVerified {
                task_id: "t1".to_string(),
                git_commit_hash: "bbbb".to_string(),
                artifact_hash: [7; 32],
            },
        ),
        mk(
            7,
            Tx::ProofVerifiedWithMetrics {
                task_id: "t2".to_string(),
                git_commit_hash: "cccc".to_string(),
                artifact_hash: [8; 32],
                metrics: ledger_proto::OracleMetrics {
                    cycles: 100,
                    allocations: 2,
                    wall_ms: 5,
                    rlimit: Some(1000),
                    solver_version: Some("v1".to_string()),
                },
            },
        ),
        mk(
            8,
            Tx::ProofRejected {
                task_id: "t3".to_string(),
                git_commit_hash: "dddd".to_string(),
                error_log_hash: [10; 32],
            },
        ),
        mk(
            9,
            Tx::WorkVerified {
                test_report_hash: [11; 32],
                final_commit_hash: "eeee".to_string(),
            },
        ),
        mk(
            10,
            Tx::BlueprintSealed {
                final_tip_hash: [12; 32],
            },
        ),
        mk(
            11,
            Tx::AgentRegister {
                worker_pubkey: [13; 32],
                role: ledger_proto::AgentRole::Worker,
                model_tier: "tier-1".to_string(),
            },
        ),
    ];
    for phase in [
        None,
        Some(WorkflowPhase::Uninitialized),
        Some(WorkflowPhase::AwaitingBlueprintAudit),
        Some(WorkflowPhase::AwaitingBlueprintConfirm),
        Some(WorkflowPhase::AutonomousExecution),
        Some(WorkflowPhase::AwaitingSeal),
        Some(WorkflowPhase::Sealed),
    ] {
        let frame = render_tui_frame(
            &TuiSnapshot {
                project_name: "proj-one".to_string(),
                project_index: 1,
                project_total: 1,
                agent_label: "codex".to_string(),
                model_label: "o3".to_string(),
                sandbox_label: "none".to_string(),
                install_label: "Local CLI",
                is_initialized: true,
                daemon_running: true,
                phase,
                height: 11,
                tasks: Vec::new(),
                blocks: blocks.clone(),
                sessions: Vec::new(),
                projects: Vec::new(),
                active_project: None,
                installed_harnesses: Vec::new(),
                active_tab: crate::tui::TuiTab::Streams,
                status_line: None,
                logs: Vec::new(),
                log_level: crate::events::LogLevel::Info,
                log_source: None,
                active_event: None,
            },
            true,
        );
        assert!(frame.contains("Live Ledger, Oracle & Agent Streams"));
        let dash_frame = render_tui_frame(
            &TuiSnapshot {
                project_name: "proj-one".to_string(),
                project_index: 1,
                project_total: 1,
                agent_label: "codex".to_string(),
                model_label: "o3".to_string(),
                sandbox_label: "none".to_string(),
                install_label: "Local CLI",
                is_initialized: true,
                daemon_running: true,
                phase,
                height: 11,
                tasks: Vec::new(),
                blocks: blocks.clone(),
                sessions: Vec::new(),
                projects: Vec::new(),
                active_project: None,
                installed_harnesses: Vec::new(),
                active_tab: crate::tui::TuiTab::Dashboard,
                status_line: None,
                logs: Vec::new(),
                log_level: crate::events::LogLevel::Info,
                log_source: None,
                active_event: None,
            },
            true,
        );
        assert!(dash_frame.contains("Velocity & Commits"));
    }

    // Render earlier blocks too (IntentSubmitted..LockClaim) plus a long session path to exercise
    // every `classify_block` variant and `truncate`.
    let early_frame = render_tui_frame(
        &TuiSnapshot {
            project_name: "proj-one".to_string(),
            project_index: 1,
            project_total: 1,
            agent_label: "codex".to_string(),
            model_label: "o3".to_string(),
            sandbox_label: "none".to_string(),
            install_label: "Local CLI",
            is_initialized: true,
            daemon_running: false,
            phase: Some(WorkflowPhase::AwaitingBlueprintConfirm),
            height: 5,
            tasks: Vec::new(),
            blocks: blocks[..5].to_vec(),
            sessions: vec![crate::wrap::SessionEntry {
                id: "sess-very-long-id".to_string(),
                project: "proj-one".to_string(),
                harness: "antigravity".to_string(),
                model: None,
                command: "agy".to_string(),
                pid: Some(99),
                worktree: proj.join("very-long-nested-worktree-directory-name-for-truncation"),
                user_data_dir: None,
                proxy_url: None,
                started_unix_secs: 1,
                status: "exited".to_string(),
            }],
            projects: Vec::new(),
            active_project: None,
            installed_harnesses: Vec::new(),
            active_tab: crate::tui::TuiTab::Streams,
            status_line: Some("Ready".to_string()),
            logs: Vec::new(),
            log_level: crate::events::LogLevel::Info,
            log_source: None,
            active_event: None,
        },
        false,
    );
    assert!(early_frame.contains("Gate 1: Intent submitted"));
    assert!(early_frame.contains("Gate 3: Blueprint frozen"));
    assert!(early_frame.contains("[EXITED]"));
    assert!(early_frame.contains("..."));

    // Wizard numeric selection, empty-enter selection, and live ledgerd snapshot.
    let mut wiz_in = Cursor::new("1\n\n");
    let mut wiz_out = Vec::new();
    run_guided_wizard(&home, &proj, None, false, &mut wiz_in, &mut wiz_out).expect("wizard num");
    assert!(String::from_utf8(wiz_out)
        .expect("utf8")
        .contains("proj-one"));

    let mut wiz_in2 = Cursor::new("\n\n");
    let mut wiz_out2 = Vec::new();
    run_guided_wizard(&home, &proj, None, false, &mut wiz_in2, &mut wiz_out2)
        .expect("wizard enter");
    assert!(String::from_utf8(wiz_out2)
        .expect("utf8")
        .contains("proj-one"));

    // Live ledgerd server exercises TUI `build_snapshot` and wizard live phase lookup.
    let pid = std::process::id();
    let propose_addr = format!("inproc://axl-live-tui-{pid}-p");
    let tip_addr = format!("inproc://axl-live-tui-{pid}-t");
    let loaded = crate::config::init_workspace(&crate::config::InitOptions {
        root_dir: proj.clone(),
        repo: proj.clone(),
        keys_dir: Some(tmp.path.join("keys")),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        force: true,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    })
    .expect("init live");
    let srv = ledgerd::SequencerServer::start(ledgerd::SequencerConfig {
        ledger_path: loaded.ledger_path(),
        meta_ledger_path: loaded.meta_ledger_path(),
        blobs_dir: None,
        human_root_pubkey: decode_hex_32("human", loaded.pubkey(KeyRole::Human)).expect("pk"),
        propose_addr,
        tip_addr,
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start srv");
    let mut live_in = Cursor::new("");
    let mut live_out = Vec::new();
    run_tui(
        &home,
        Some(&loaded),
        true,
        true,
        &mut live_in,
        &mut live_out,
    )
    .expect("live tui");
    assert!(String::from_utf8(live_out)
        .expect("utf8")
        .contains("1. Plan"));

    // Verify `build_wrap_plan` injects ledger endpoints when LoadedConfig is present.
    let cfg_wrap_plan = build_wrap_plan(
        &WrapOptions {
            project_name: "proj-live".to_string(),
            harness: HarnessKind::Vscode,
            model: None,
            worktree: proj.clone(),
            proxy_url: None,
            user_data_dir: None,
            force_gui: true,
            detach: false,
            dry_run: true,
            allow_env: Vec::new(),
            command: vec!["code".to_string()],
        },
        &home,
        Some(&loaded),
        None,
    )
    .expect("cfg wrap plan");
    assert!(cfg_wrap_plan
        .env_set
        .iter()
        .any(|(k, _)| k == "AXIOMLEDGER_LEDGER_PROPOSE"));
    assert!(cfg_wrap_plan
        .env_set
        .iter()
        .any(|(k, _)| k == "AXIOMLEDGER_LEDGER_TIP"));
    assert!(cfg_wrap_plan.user_data_dir.is_some());

    // Live wizard hits the live `ledgerd` state branch and formats artifact command suggestions.
    let mut wiz_live_in = Cursor::new(format!("\"{}\"\n", proj.join("intent.md").display()));
    let mut wiz_live_out = Vec::new();
    fs::write(proj.join("intent.md"), "# Live goal\n").expect("write intent");
    let mut reg_live = crate::registry::load_registry(&home).expect("load reg");
    reg_live.upsert(
        crate::registry::ProjectEntry {
            name: "proj-live".to_string(),
            path: proj.clone(),
            config_path: Some(loaded.config_path.clone()),
            agent_preset: Some("codex".to_string()),
            model: Some("codex-default".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    crate::registry::save_registry(&home, &reg_live).expect("save reg");
    run_guided_wizard(
        &home,
        &proj,
        Some("proj-live"),
        false,
        &mut wiz_live_in,
        &mut wiz_live_out,
    )
    .expect("live wizard");
    assert!(String::from_utf8(wiz_live_out)
        .expect("utf8")
        .contains("submit-intent --file"));

    assert!(crate::wizard::command_for_artifact(
        Some(WorkflowPhase::AwaitingBlueprintAudit),
        "audit.md"
    )
    .contains("audit-blueprint"));
    assert!(crate::wizard::command_for_artifact(
        Some(WorkflowPhase::AwaitingDagConfirm),
        "dag.json"
    )
    .contains("confirm-dag"));
    assert!(crate::wizard::command_for_artifact(
        Some(WorkflowPhase::AwaitingExternalVerification),
        "report.md"
    )
    .contains("verify-work"));
    assert!(
        crate::wizard::command_for_artifact(Some(WorkflowPhase::Sealed), "bp.json")
            .contains("pre-audit")
    );

    assert!(run_home(Command::Use {
        project: Some("does-not-exist".to_string()),
    })
    .is_err());

    // Exercise `resolve_axl_home`, `default_editor_user_dir` (source_user_dir=None),
    // `sanitize_component("")`, `stop_session` on an already-exited PID, wizard selection by name,
    // and TUI `build_snapshot` fallback from an empty registry using LoadedConfig.
    let _resolved_home = crate::registry::resolve_axl_home();
    let _iso_default =
        crate::wrap::prepare_isolated_gui_profile(&home, "---", HarnessKind::Cursor, None, None)
            .expect("default profile");
    let _iso_empty_name =
        crate::wrap::prepare_isolated_gui_profile(&home, "", HarnessKind::Vscode, None, None)
            .expect("empty sanitized profile");
    assert_eq!(HarnessKind::Antigravity.as_str(), "antigravity");
    assert!(HarnessKind::Custom.candidate_binaries().is_empty());
    // Render TUI frame containing Tx::AgentRegister (`_ => [INFO]` branch).
    let info_frame = render_tui_frame(
        &TuiSnapshot {
            project_name: "proj-live".to_string(),
            project_index: 1,
            project_total: 1,
            agent_label: "codex".to_string(),
            model_label: "o3".to_string(),
            sandbox_label: "none".to_string(),
            install_label: "Global CLI",
            is_initialized: true,
            daemon_running: true,
            phase: Some(WorkflowPhase::AutonomousExecution),
            height: 12,
            tasks: Vec::new(),
            blocks: blocks[11..].to_vec(),
            sessions: Vec::new(),
            projects: Vec::new(),
            active_project: None,
            installed_harnesses: Vec::new(),
            active_tab: crate::tui::TuiTab::Streams,
            status_line: None,
            logs: Vec::new(),
            log_level: crate::events::LogLevel::Info,
            log_source: None,
            active_event: None,
        },
        false,
    );
    assert!(info_frame.contains("[INFO]"));
    // Non-interactive wizard on a fresh empty home registers cwd and returns Stage: Offline.
    let mut wiz_empty_in = Cursor::new("");
    let mut wiz_empty_out = Vec::new();
    run_guided_wizard(
        &tmp.path.join(".axl-wiz-empty"),
        &proj,
        None,
        true,
        &mut wiz_empty_in,
        &mut wiz_empty_out,
    )
    .expect("wizard empty non-interactive");
    assert!(String::from_utf8(wiz_empty_out)
        .expect("utf8")
        .contains("Stage:"));
    // Wizard pressing Enter keeps plan without note/artifact when offline.
    let mut wiz_noop_in = Cursor::new("\n\n");
    let mut wiz_noop_out = Vec::new();
    run_guided_wizard(
        &tmp.path.join(".axl-wiz-empty"),
        &proj,
        None,
        false,
        &mut wiz_noop_in,
        &mut wiz_noop_out,
    )
    .expect("wizard noop");
    assert!(String::from_utf8(wiz_noop_out)
        .expect("utf8")
        .contains("Suggested:"));
    // Wizard picking unknown agent defaults to harness 1 (antigravity), model [1], then quits.
    let mut wiz_default_agent_in = Cursor::new("99\n1\nq\n");
    let mut wiz_default_agent_out = Vec::new();
    run_guided_wizard(
        &tmp.path.join(".axl-wiz-def"),
        &proj,
        None,
        false,
        &mut wiz_default_agent_in,
        &mut wiz_default_agent_out,
    )
    .expect("wizard default agent");
    assert!(String::from_utf8(wiz_default_agent_out)
        .expect("utf8")
        .contains("antigravity"));
    let mut sreg = crate::wrap::load_sessions(&home).expect("load sessions");
    sreg.sessions.push(crate::wrap::SessionEntry {
        id: "sess-dead".to_string(),
        project: "proj-one".to_string(),
        harness: "custom".to_string(),
        model: None,
        command: "noop".to_string(),
        pid: Some(999_999_999),
        worktree: proj.clone(),
        user_data_dir: None,
        proxy_url: None,
        started_unix_secs: 1,
        status: "running".to_string(),
    });
    crate::wrap::save_sessions(&home, &sreg).expect("save dead session");
    assert!(crate::wrap::stop_session(&home, "sess-dead").is_err());

    // Wizard picking project by explicit name and adding a custom non-cwd path.
    let mut wiz_by_name_in = Cursor::new("proj-live\n\n");
    let mut wiz_by_name_out = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        None,
        false,
        &mut wiz_by_name_in,
        &mut wiz_by_name_out,
    )
    .expect("wizard by name");
    assert!(String::from_utf8(wiz_by_name_out)
        .expect("utf8")
        .contains("proj-live"));

    let empty_home = tmp.path.join(".axl-empty");
    let mut empty_tui_in = Cursor::new("");
    let mut empty_tui_out = Vec::new();
    run_tui(
        &empty_home,
        Some(&loaded),
        true,
        true,
        &mut empty_tui_in,
        &mut empty_tui_out,
    )
    .expect("tui empty registry with cfg");
    assert!(String::from_utf8(empty_tui_out)
        .expect("utf8")
        .contains("proj-one"));

    let mut add_path_in = Cursor::new(format!("a\n{}\n2\n\n", proj.display()));
    let mut add_path_out = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        None,
        false,
        &mut add_path_in,
        &mut add_path_out,
    )
    .expect("wizard add explicit path");
    assert!(String::from_utf8(add_path_out)
        .expect("utf8")
        .contains("proj-one"));

    srv.shutdown().expect("shutdown");

    // `axL init --local` keeps keys inside <repo>/.axiomledger/keys.
    let local_proj = tmp.path.join("local-srv");
    fs::create_dir_all(&local_proj).expect("mkdir local");
    let init_local_out = run_home(Command::Init {
        dir: Some(local_proj.clone()),
        repo: None,
        keys_dir: None,
        propose_addr: format!("inproc://axl-loc-{pid}-p"),
        tip_addr: format!("inproc://axl-loc-{pid}-t"),
        force: false,
        unsafe_plaintext_keys: true,
        local: true,
        no_register: false,
    })
    .expect("init --local");
    assert!(init_local_out.contains("initialized="));
    assert!(local_proj.join(".axiomledger/keys/human.key").is_file());
}

#[test]
fn axl_models_discovery_parsers_and_separate_harness_wizard() {
    use crate::models::{
        discover_models_for_harness, fallback_catalog, format_models_list, http_get_body,
        parse_agy_models, parse_ollama_list, parse_ollama_tags_json, parse_openai_models_json,
        parse_opencode_models, ModelDiscoveryResult, ModelOption, ModelSource,
    };
    use crate::wizard::{
        prompt_for_harness_and_model, prompt_model_from_discovery, run_guided_wizard,
    };
    use crate::wrap::HarnessKind;
    use crate::{execute_command_with_home, Command};
    use std::io::Cursor;
    use std::sync::atomic::AtomicBool;

    // Exact `agy models` parser matching live CLI format.
    let agy_out = "Fetching available models...\ngemini-helium-high\tGemini Helium (High)\ngemini-4-hydrogen-low\tGemini Hydrogen (Low)\n\n";
    let agy_models = parse_agy_models(agy_out);
    assert_eq!(agy_models.len(), 2);
    assert_eq!(agy_models[0].id, "gemini-helium-high");
    assert_eq!(agy_models[0].label, "Gemini Helium (High)");
    assert_eq!(agy_models[0].source, ModelSource::LiveCli);

    // Ollama `/api/tags` JSON + `ollama list` CLI parser.
    let ollama_json = r#"{"models":[{"name":"qwen3:8b"},{"name":"phi4:mini"}]}"#;
    let ollama_http = parse_ollama_tags_json(ollama_json);
    assert_eq!(ollama_http.len(), 2);
    assert_eq!(ollama_http[0].source, ModelSource::LiveHttp);
    assert!(parse_ollama_tags_json("bad json").is_empty());

    let ollama_cli = "NAME ID SIZE MODIFIED\nqwen3:8b abc 5GB now\n";
    let ollama_parsed = parse_ollama_list(ollama_cli);
    assert_eq!(ollama_parsed.len(), 1);
    assert_eq!(ollama_parsed[0].id, "qwen3:8b");

    // OpenAI-compatible `/v1/models` parser (LM Studio & vLLM).
    let openai_json = r#"{"data":[{"id":"qwen2.5-coder-7b"},{"id":"deepseek-r1"}]}"#;
    let openai_models = parse_openai_models_json(openai_json);
    assert_eq!(openai_models.len(), 2);
    assert_eq!(openai_models[1].id, "deepseek-r1");
    assert!(parse_openai_models_json("{}").is_empty());

    // OpenCode parser ignores error banners / sentences with spaces.
    let opencode_out =
        "Error: Unexpected error\nDatabase is not empty\nollama/qwen3:8b\nopenai/o3\n";
    let opencode_models = parse_opencode_models(opencode_out);
    assert_eq!(opencode_models.len(), 2);
    assert_eq!(opencode_models[0].id, "ollama/qwen3:8b");

    // Harness aliases & local server defaults.
    assert_eq!(
        HarnessKind::from_label("agy"),
        Some(HarnessKind::Antigravity)
    );
    assert_eq!(
        HarnessKind::from_label("vmstudio"),
        Some(HarnessKind::Lmstudio)
    );
    assert_eq!(
        HarnessKind::from_label("lm-studio"),
        Some(HarnessKind::Lmstudio)
    );
    assert_eq!(HarnessKind::from_label("ollama"), Some(HarnessKind::Ollama));
    assert_eq!(HarnessKind::from_label("vllm"), Some(HarnessKind::Vllm));
    assert_eq!(
        HarnessKind::from_label("claude-code"),
        Some(HarnessKind::Claude)
    );
    assert_eq!(HarnessKind::from_label("cursor"), Some(HarnessKind::Cursor));
    assert_eq!(HarnessKind::from_label("vscode"), Some(HarnessKind::Vscode));
    assert_eq!(HarnessKind::from_label("code"), Some(HarnessKind::Vscode));
    assert_eq!(
        HarnessKind::from_label("opencode"),
        Some(HarnessKind::Opencode)
    );
    assert_eq!(HarnessKind::from_label("custom"), Some(HarnessKind::Custom));
    assert_eq!(
        HarnessKind::from_label("sidecar"),
        Some(HarnessKind::Sidecar)
    );
    assert_eq!(HarnessKind::from_label("unknown"), None);
    assert!(HarnessKind::Ollama.is_local_server());
    assert!(HarnessKind::Lmstudio.is_local_server());
    assert!(HarnessKind::Vllm.is_local_server());
    assert!(!HarnessKind::Codex.is_local_server());
    assert_eq!(
        HarnessKind::Ollama.default_endpoint(),
        Some("http://127.0.0.1:11434")
    );
    assert_eq!(
        HarnessKind::Lmstudio.default_endpoint(),
        Some("http://127.0.0.1:1234")
    );
    assert_eq!(
        HarnessKind::Vllm.default_endpoint(),
        Some("http://127.0.0.1:8000")
    );
    assert_eq!(HarnessKind::Codex.default_endpoint(), None);

    // Fallback catalog + formatting + HTTP error paths.
    assert!(!fallback_catalog(HarnessKind::Antigravity).is_empty());
    assert!(!fallback_catalog(HarnessKind::Codex).is_empty());
    assert!(!fallback_catalog(HarnessKind::Claude).is_empty());
    assert!(!fallback_catalog(HarnessKind::Cursor).is_empty());
    assert!(http_get_body("https://example.com").is_err());

    let sidecar_res = discover_models_for_harness(HarnessKind::Sidecar, None, None);
    assert!(sidecar_res.models.is_empty());
    assert!(format_models_list(&sidecar_res).contains("(none discovered)"));

    let codex_res = discover_models_for_harness(HarnessKind::Codex, None, None);
    let codex_fmt = format_models_list(&codex_res);
    assert!(codex_fmt.contains("o3"));
    assert!(codex_fmt.contains("[catalog]"));

    // Unreachable local server returns empty list with helpful note.
    let vllm_res = discover_models_for_harness(HarnessKind::Vllm, Some("http://127.0.0.1:1"), None);
    assert!(vllm_res.models.is_empty());
    assert!(vllm_res.note.unwrap_or_default().contains("vLLM"));

    // Model prompt supports numbered selection, custom ID, empty-default, and name match.
    let disc = ModelDiscoveryResult {
        harness: "ollama".to_string(),
        endpoint: Some("http://127.0.0.1:11434".to_string()),
        models: vec![
            ModelOption {
                id: "qwen3:8b".to_string(),
                label: "qwen3:8b".to_string(),
                source: ModelSource::LiveHttp,
            },
            ModelOption {
                id: "phi4:mini".to_string(),
                label: "phi4:mini".to_string(),
                source: ModelSource::LiveHttp,
            },
        ],
        note: None,
    };
    let mut out = Vec::new();
    assert_eq!(
        prompt_model_from_discovery(&disc, &mut Cursor::new("2\n"), &mut out).expect("pick 2"),
        Some("phi4:mini".to_string())
    );
    assert_eq!(
        prompt_model_from_discovery(&disc, &mut Cursor::new("c\nmy-custom:q4\n"), &mut out)
            .expect("custom"),
        Some("my-custom:q4".to_string())
    );
    assert_eq!(
        prompt_model_from_discovery(&disc, &mut Cursor::new("\n"), &mut out).expect("default"),
        Some("qwen3:8b".to_string())
    );
    assert_eq!(
        prompt_model_from_discovery(&disc, &mut Cursor::new("phi4:mini\n"), &mut out)
            .expect("by name"),
        Some("phi4:mini".to_string())
    );
    assert_eq!(
        prompt_model_from_discovery(&sidecar_res, &mut Cursor::new(""), &mut out).expect("sidecar"),
        None
    );

    // Separate harness + model wizard flow and `axL models` / `axL rm` CLI commands.
    let tmp = TempDir::new("axl-models-wiz");
    let home = tmp.path.join(".axl");
    let proj = tmp.path.join("lang-app");
    fs::create_dir_all(&proj).expect("mkdir proj");
    let stop = AtomicBool::new(false);

    let mut buf = Vec::new();
    execute_command_with_home(
        Command::Add {
            path: Some(proj.clone()),
            name: Some("lang-app".to_string()),
            agent: None,
            model: None,
        },
        None,
        false,
        &home,
        &stop,
        &mut buf,
    )
    .expect("add");

    let mut reg = crate::registry::load_registry(&home).expect("load reg");
    let mut wiz_out = Vec::new();
    let updated = prompt_for_harness_and_model(
        &mut reg,
        "lang-app",
        &home,
        &mut Cursor::new("ollama\nhttp://127.0.0.1:1\nmy-local:q4\n"),
        &mut wiz_out,
    )
    .expect("harness+model ollama");
    assert_eq!(updated.agent_preset.as_deref(), Some("ollama"));
    assert_eq!(updated.endpoint_url.as_deref(), Some("http://127.0.0.1:1"));
    assert_eq!(updated.model.as_deref(), Some("my-local:q4"));

    // Wizard `[h]`, `[w]`, `[t]`, and `d 1` project removal actions.
    let mut out_h = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        Some("lang-app"),
        false,
        &mut Cursor::new("h\ncodex\n1\n"),
        &mut out_h,
    )
    .expect("wizard h");
    assert!(String::from_utf8(out_h)
        .expect("utf8")
        .contains("Harness:  codex"));

    let mut out_w = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        Some("lang-app"),
        false,
        &mut Cursor::new("w\n"),
        &mut out_w,
    )
    .expect("wizard w");
    assert!(String::from_utf8(out_w)
        .expect("utf8")
        .contains("axL wrap --harness codex"));

    let mut out_t = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        Some("lang-app"),
        false,
        &mut Cursor::new("t\n"),
        &mut out_t,
    )
    .expect("wizard t");
    assert!(String::from_utf8(out_t).expect("utf8").contains("axL tui"));

    let mut out_p = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        Some("lang-app"),
        false,
        &mut Cursor::new("p\n\n"),
        &mut out_p,
    )
    .expect("wizard p");
    assert!(String::from_utf8(out_p)
        .expect("utf8")
        .contains("Select a project"));

    let updated_lm = prompt_for_harness_and_model(
        &mut reg,
        "lang-app",
        &home,
        &mut Cursor::new("lmstudio\n\nlocal-m\n"),
        &mut wiz_out,
    )
    .expect("harness+model lmstudio");
    assert_eq!(
        updated_lm.endpoint_url.as_deref(),
        Some("http://127.0.0.1:1234")
    );

    let mut models_buf = Vec::new();
    execute_command_with_home(
        Command::Models {
            harness: HarnessKind::Codex,
            endpoint: None,
        },
        None,
        false,
        &home,
        &stop,
        &mut models_buf,
    )
    .expect("models cmd");
    assert!(String::from_utf8(models_buf)
        .expect("utf8")
        .contains("Models for harness 'codex'"));

    let mut rm_buf = Vec::new();
    execute_command_with_home(
        Command::Rm {
            project: "lang-app".to_string(),
        },
        None,
        false,
        &home,
        &stop,
        &mut rm_buf,
    )
    .expect("rm cmd");
    assert!(String::from_utf8(rm_buf)
        .expect("utf8")
        .contains("removed=lang-app"));

    // Spin up a local loopback HTTP mock server to test live Ollama / LM Studio / vLLM discovery
    // and non-200 HTTP error handling.
    let spawn_mock_http = |status: &'static str, body: &'static str| -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::{Read, Write};
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf);
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    };

    let ollama_ep = spawn_mock_http("200 OK", r#"{"models":[{"name":"qwen3:8b"}]}"#);
    let ollama_live = discover_models_for_harness(HarnessKind::Ollama, Some(&ollama_ep), None);
    assert_eq!(ollama_live.models.len(), 1);
    assert_eq!(ollama_live.models[0].id, "qwen3:8b");

    let empty_bin_early = tmp.path.join("empty-bins-early");
    fs::create_dir_all(&empty_bin_early).expect("mkdir empty-bins-early");
    let ollama_empty_ep = spawn_mock_http("200 OK", r#"{"models":[]}"#);
    let ollama_empty = discover_models_for_harness(
        HarnessKind::Ollama,
        Some(&ollama_empty_ep),
        Some(empty_bin_early.as_os_str()),
    );
    assert!(ollama_empty.models.is_empty());

    let lm_empty_ep = spawn_mock_http("200 OK", r#"{"data":[]}"#);
    let lm_empty = discover_models_for_harness(
        HarnessKind::Lmstudio,
        Some(&lm_empty_ep),
        Some(empty_bin_early.as_os_str()),
    );
    assert!(lm_empty.models.is_empty());

    let lm_ep = spawn_mock_http("200 OK", r#"{"data":[{"id":"local-coder-7b"}]}"#);
    let lm_live = discover_models_for_harness(HarnessKind::Lmstudio, Some(&lm_ep), None);
    assert_eq!(lm_live.models.len(), 1);
    assert_eq!(lm_live.models[0].id, "local-coder-7b");

    let err_ep = spawn_mock_http("500 Internal Server Error", "boom");
    assert!(http_get_body(&format!("{err_ep}/v1/models")).is_err());

    // Fake CLI scripts on a custom PATH exercise `run_cli_with_timeout` for agy, ollama, and opencode.
    let bin_dir = tmp.path.join("fake-bins");
    fs::create_dir_all(&bin_dir).expect("mkdir fake-bins");
    let write_fake = |name: &str, body: &str| {
        if cfg!(windows) {
            fs::write(bin_dir.join(format!("{name}.cmd")), body).expect("write cmd");
        } else {
            let p = bin_dir.join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).expect("write sh");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&p).expect("meta").permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&p, perms).expect("chmod");
            }
        }
    };
    if cfg!(windows) {
        write_fake("agy", "@echo off\r\necho Fetching available models...\r\necho gemini-helium-high\tGemini Helium (High)\r\n");
        write_fake(
            "ollama",
            "@echo off\r\necho NAME ID SIZE MODIFIED\r\necho qwen3:8b abc 5GB now\r\n",
        );
        write_fake("opencode", "@echo off\r\necho ollama/qwen3:8b\r\n");
    } else {
        write_fake("agy", "echo 'Fetching available models...'; printf 'gemini-helium-high\\tGemini Helium (High)\\n'");
        write_fake(
            "ollama",
            "echo 'NAME ID SIZE MODIFIED'; echo 'qwen3:8b abc 5GB now'",
        );
        write_fake("opencode", "echo 'ollama/qwen3:8b'");
    }
    let agy_live =
        discover_models_for_harness(HarnessKind::Antigravity, None, Some(bin_dir.as_os_str()));
    assert_eq!(agy_live.models.len(), 1);
    assert_eq!(agy_live.models[0].id, "gemini-helium-high");

    let oc_live =
        discover_models_for_harness(HarnessKind::Opencode, None, Some(bin_dir.as_os_str()));
    assert_eq!(oc_live.models.len(), 1);
    assert_eq!(oc_live.models[0].id, "ollama/qwen3:8b");

    let ollama_cli_live = discover_models_for_harness(
        HarnessKind::Ollama,
        Some("http://127.0.0.1:1"),
        Some(bin_dir.as_os_str()),
    );
    assert_eq!(ollama_cli_live.models.len(), 1);
    assert_eq!(ollama_cli_live.models[0].id, "qwen3:8b");

    // Empty PATH falls back cleanly for antigravity, ollama, lmstudio, and opencode.
    let empty_bin = tmp.path.join("empty-bins");
    fs::create_dir_all(&empty_bin).expect("mkdir empty-bins");
    let agy_fb =
        discover_models_for_harness(HarnessKind::Antigravity, None, Some(empty_bin.as_os_str()));
    assert!(agy_fb.note.is_some());
    assert!(!agy_fb.models.is_empty());

    let ollama_none = discover_models_for_harness(
        HarnessKind::Ollama,
        Some("http://127.0.0.1:1"),
        Some(empty_bin.as_os_str()),
    );
    assert!(ollama_none.models.is_empty());
    assert!(ollama_none.note.unwrap_or_default().contains("Ollama"));

    let lm_none = discover_models_for_harness(
        HarnessKind::Lmstudio,
        Some("http://127.0.0.1:1"),
        Some(empty_bin.as_os_str()),
    );
    assert!(lm_none.models.is_empty());
    assert!(lm_none.note.unwrap_or_default().contains("LM Studio"));

    let oc_fb =
        discover_models_for_harness(HarnessKind::Opencode, None, Some(empty_bin.as_os_str()));
    assert!(oc_fb.note.is_some());

    // Fake CLI returning non-zero exit triggers graceful fallback in `run_cli_with_timeout`.
    let fail_bin = tmp.path.join("fail-bins");
    fs::create_dir_all(&fail_bin).expect("mkdir fail-bins");
    if cfg!(windows) {
        fs::write(fail_bin.join("agy.cmd"), "@echo off\r\nexit /B 1\r\n").expect("write agy fail");
    } else {
        let p = fail_bin.join("agy");
        fs::write(&p, "#!/bin/sh\nexit 1\n").expect("write sh fail");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&p).expect("meta").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).expect("chmod");
        }
    }
    let agy_err_fb =
        discover_models_for_harness(HarnessKind::Antigravity, None, Some(fail_bin.as_os_str()));
    assert!(agy_err_fb.note.is_some());

    // `detect_installed_harnesses` + `format_detected_harnesses` tag local servers as `(local)`.
    let detected_local = crate::wrap::detect_installed_harnesses(Some(bin_dir.as_os_str()));
    assert!(crate::wrap::format_detected_harnesses(&detected_local).contains("(local)"));
    assert!(crate::wrap::format_detected_harnesses(&detected_local).contains("ollama"));

    // Timeout path kills and reaps a slow model-discovery CLI subprocess cleanly.
    let slow_args: &[&str] = if cfg!(windows) {
        &["-NoProfile", "-Command", "Start-Sleep -Seconds 5"]
    } else {
        &["5"]
    };
    let slow_prog = if cfg!(windows) { "powershell" } else { "sleep" };
    assert!(crate::models::run_cli_with_limit(
        slow_prog,
        slow_args,
        std::env::var_os("PATH").as_deref(),
        std::time::Duration::from_millis(80),
    )
    .is_none());

    // Also verify `parse_ollama_tags_json` rejects non-array `models` and `prompt_for_harness_and_model`
    // accepts `vllm` with default endpoint and wizard `d <name>` removal.
    assert!(parse_ollama_tags_json(r#"{"models":"nope"}"#).is_empty());
    assert!(parse_openai_models_json(r#"{"data":[{"other":1}]}"#).is_empty());
    let mut out_vllm = Vec::new();
    let updated_vllm = prompt_for_harness_and_model(
        &mut reg,
        "lang-app",
        &home,
        &mut Cursor::new("vllm\n\nmy-vllm:7b\n"),
        &mut out_vllm,
    )
    .expect("harness+model vllm");
    assert_eq!(
        updated_vllm.endpoint_url.as_deref(),
        Some("http://127.0.0.1:8000")
    );
    let mut out_vllm_summary = Vec::new();
    run_guided_wizard(
        &home,
        &proj,
        Some("lang-app"),
        true,
        &mut Cursor::new(""),
        &mut out_vllm_summary,
    )
    .expect("wizard endpoint summary");
    assert!(String::from_utf8(out_vllm_summary)
        .expect("utf8")
        .contains("Endpoint: http://127.0.0.1:8000"));
    let updated_num = prompt_for_harness_and_model(
        &mut reg,
        "lang-app",
        &home,
        &mut Cursor::new("10\n"),
        &mut out_vllm,
    )
    .expect("harness by number sidecar");
    assert_eq!(updated_num.agent_preset.as_deref(), Some("sidecar"));
    assert!(fallback_catalog(HarnessKind::Custom).is_empty());
    assert_eq!(ModelSource::LiveCli.label(), "live");
    assert_eq!(ModelSource::LiveHttp.label(), "server");
    assert_eq!(ModelSource::Catalog.label(), "catalog");
    let ollama_default_ep = prompt_for_harness_and_model(
        &mut reg,
        "lang-app",
        &home,
        &mut Cursor::new("ollama\n\n1\n"),
        &mut out_vllm,
    )
    .expect("ollama default endpoint");
    assert_eq!(
        ollama_default_ep.endpoint_url.as_deref(),
        Some("http://127.0.0.1:11434")
    );
    let mut rm_name_reg = crate::registry::ProjectRegistry::default();
    rm_name_reg.upsert(
        crate::registry::ProjectEntry {
            name: "keep".to_string(),
            path: tmp.path.join("keep"),
            config_path: None,
            agent_preset: Some("codex".to_string()),
            model: Some("o3".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    rm_name_reg.upsert(
        crate::registry::ProjectEntry {
            name: "dropme".to_string(),
            path: tmp.path.join("dropme"),
            config_path: None,
            agent_preset: Some("codex".to_string()),
            model: Some("o3".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        false,
    );
    let rm_name_home = tmp.path.join(".axl-rm-name");
    crate::registry::save_registry(&rm_name_home, &rm_name_reg).expect("save rm_name_reg");
    let mut out_rm_name = Vec::new();
    run_guided_wizard(
        &rm_name_home,
        &proj,
        None,
        false,
        &mut Cursor::new("d dropme\nq\n"),
        &mut out_rm_name,
    )
    .expect("wizard remove by name");
    assert!(String::from_utf8(out_rm_name)
        .expect("utf8")
        .contains("Removed project 'dropme'"));

    // Malformed HTTP response and bad URL/host error paths.
    let bad_http_ep = spawn_mock_http("200 OK", "");
    let listener_raw = std::net::TcpListener::bind("127.0.0.1:0").expect("bind raw");
    let raw_addr = listener_raw.local_addr().expect("raw addr");
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener_raw.accept() {
            use std::io::Write;
            let _ = s.write_all(b"not-http-at-all");
        }
    });
    assert!(http_get_body(&format!("http://{raw_addr}")).is_err());
    assert!(http_get_body("http://invalid..host..name:1/api").is_err());
    assert!(parse_ollama_tags_json(&http_get_body(&bad_http_ep).unwrap_or_default()).is_empty());
    assert!(parse_agy_models("no-tab-line\n").is_empty());
    assert!(parse_agy_models("Error: failed\n").is_empty());
    assert!(parse_ollama_list("NAME ID SIZE\n\n").is_empty());
    assert!(parse_opencode_models("Error: nope\nDatabase empty\nline with spaces\n").is_empty());

    // Prompt with empty model list leaves unset on Enter and accepts explicit ID.
    let empty_disc = ModelDiscoveryResult {
        harness: "vllm".to_string(),
        endpoint: Some("http://127.0.0.1:8000".to_string()),
        models: Vec::new(),
        note: Some("offline".to_string()),
    };
    let mut empty_out = Vec::new();
    assert_eq!(
        prompt_model_from_discovery(&empty_disc, &mut Cursor::new("\n"), &mut empty_out)
            .expect("empty enter"),
        None
    );
    assert_eq!(
        prompt_model_from_discovery(
            &empty_disc,
            &mut Cursor::new("my-vllm-model\n"),
            &mut empty_out
        )
        .expect("empty custom"),
        Some("my-vllm-model".to_string())
    );
    assert_eq!(
        prompt_model_from_discovery(&disc, &mut Cursor::new("other-id\n"), &mut empty_out)
            .expect("passthrough id"),
        Some("other-id".to_string())
    );

    // Registry remove error + update_harness_selection error + wizard `d 1` & `p` flows.
    assert!(reg.remove("nonexistent").is_err());
    assert!(reg
        .update_harness_selection("nonexistent", Some("codex".to_string()), None, None)
        .is_err());
    let mut rm_reg = crate::registry::ProjectRegistry::default();
    rm_reg.upsert(
        crate::registry::ProjectEntry {
            name: "stale".to_string(),
            path: proj.clone(),
            config_path: None,
            agent_preset: Some("codex".to_string()),
            model: Some("o3".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    let rm_home = tmp.path.join(".axl-rm");
    crate::registry::save_registry(&rm_home, &rm_reg).expect("save rm_reg");
    let mut out_rm = Vec::new();
    run_guided_wizard(
        &rm_home,
        &proj,
        None,
        false,
        &mut Cursor::new("d 1\n1\n1\nq\n"),
        &mut out_rm,
    )
    .expect("wizard remove project");
    assert!(String::from_utf8(out_rm)
        .expect("utf8")
        .contains("Removed project 'stale'"));
}

#[test]
fn axl_wizard_offers_and_runs_init_for_uninitialized_project() {
    use crate::registry::{load_registry, save_registry, ProjectEntry, ProjectRegistry};
    use crate::wizard::run_guided_wizard_with_prompt;
    use std::io::Cursor;

    let tmp = TempDir::new("axl-wizard-init");
    let home = tmp.path.join(".axl");
    let proj = tmp.path.join("fresh-app");
    let ext_keys = tmp.path.join("external-keys");
    fs::create_dir_all(&proj).expect("mkdir proj");

    let mut reg = ProjectRegistry::default();
    reg.upsert(
        ProjectEntry {
            name: "fresh-app".to_string(),
            path: proj.clone(),
            config_path: None,
            agent_preset: Some("antigravity".to_string()),
            model: Some("gemini-helium-high".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    save_registry(&home, &reg).expect("save reg");

    let mut out = Vec::new();
    let mut prompt = |_label: &str| Ok("test-passphrase-123".to_string());
    run_guided_wizard_with_prompt(
        &home,
        &proj,
        Some("fresh-app"),
        false,
        &mut Cursor::new("i\n"),
        &mut out,
        Some(&ext_keys),
        &mut prompt,
    )
    .expect("wizard init run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("Stage:    Not initialized"));
    assert!(text.contains("[i]     Initialize project (.axiomledger/ with external role keys)"));
    assert!(text.contains("Initialized .axiomledger/ at"));
    assert!(text.contains("Keys stored at"));
    let after_init = text
        .split("Initialized .axiomledger/ at")
        .nth(1)
        .expect("post-init output");
    assert!(after_init.contains("Stage:"));
    assert!(!after_init.contains("Stage:    Not initialized"));
    assert!(proj.join(".axiomledger").join("config.json").is_file());
    assert!(ext_keys.join("human.key").is_file());
    assert!(ext_keys.join("auditor.key").is_file());

    let updated = load_registry(&home).expect("reload reg");
    let entry = updated.find("fresh-app").expect("find fresh-app");
    assert!(entry.config_path.is_some());

    // Re-running on an initialized project shows the verify/re-run init option.
    let mut out2 = Vec::new();
    run_guided_wizard_with_prompt(
        &home,
        &proj,
        Some("fresh-app"),
        false,
        &mut Cursor::new("q\n"),
        &mut out2,
        Some(&ext_keys),
        &mut prompt,
    )
    .expect("wizard post-init run");
    let text2 = String::from_utf8(out2).expect("utf8");
    assert!(text2.contains("[i]     Re-run init (verify .axiomledger/ workspace)"));
}

#[test]
fn axl_tui_accepts_dragged_intent_md_and_goal_notes() {
    use crate::config::{init_workspace, InitOptions};
    use crate::tui::{run_tui, run_tui_with_key_mode};
    use std::io::Cursor;

    let tmp = TempDir::new("axl-tui-intent");
    let home = tmp.path.join(".axl");
    let proj = tmp.path.join("app");
    let keys = tmp.path.join("keys");
    fs::create_dir_all(&proj).expect("mkdir proj");
    let intent_path = proj.join("intent.md");
    fs::write(&intent_path, "# Goal\nBuild a verified parser.\n").expect("write intent");

    // 1) Offline TUI recognizes pasted file path without "Unknown TUI action".
    let mut offline_out = Vec::new();
    run_tui(
        &home,
        None,
        false,
        true,
        &mut Cursor::new(format!("\"{}\"\nq\n", intent_path.display())),
        &mut offline_out,
    )
    .expect("offline tui");
    let offline_text = String::from_utf8(offline_out).expect("utf8");
    assert!(offline_text.contains("Selected artifact:"));
    assert!(!offline_text.contains("Unknown TUI action"));

    // 2) Live Uninitialized ledgerd rejects plaintext key cleanly without crashing TUI when not opted in.
    let propose_addr = format!("inproc://tui-intent-propose-{}", std::process::id());
    let tip_addr = format!("inproc://tui-intent-tip-{}", std::process::id());
    let loaded = init_workspace(&InitOptions {
        root_dir: proj.clone(),
        repo: proj.clone(),
        keys_dir: Some(keys),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    })
    .expect("init ws");

    let srv = ledgerd::SequencerServer::start(ledgerd::SequencerConfig {
        ledger_path: loaded.ledger_path(),
        meta_ledger_path: loaded.meta_ledger_path(),
        blobs_dir: None,
        human_root_pubkey: decode_hex_32("human", loaded.pubkey(KeyRole::Human)).expect("pk"),
        propose_addr,
        tip_addr,
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start srv");

    let mut reject_out = Vec::new();
    run_tui(
        &home,
        Some(&loaded),
        false,
        true,
        &mut Cursor::new(format!("\"{}\"\nq\n", intent_path.display())),
        &mut reject_out,
    )
    .expect("live tui rejects plaintext key cleanly");
    assert!(String::from_utf8(reject_out)
        .expect("utf8")
        .contains("Failed to submit intent"));

    // 3) Live Uninitialized ledgerd accepts both goal text note and pasted intent.md -> Stage 2.
    let mut live_out = Vec::new();
    let input = format!(
        "p\nw\na\n?\nr\nbogus\nbuild a fast verified engine\n\"{}\"\nq\n",
        intent_path.display()
    );
    run_tui_with_key_mode(
        &home,
        Some(&loaded),
        false,
        true,
        true,
        &mut Cursor::new(input),
        &mut live_out,
    )
    .expect("live tui intent intake");
    drop(srv);

    let live_text = String::from_utf8(live_out).expect("utf8");
    assert!(live_text.contains("Suggested:"));
    assert!(live_text.contains("Unknown TUI action 'bogus'"));
    assert!(live_text.contains("Goal noted."));
    assert!(live_text.contains("Submitted Gate 1 intent"));
    assert!(live_text.contains("2. Review"));
}

#[test]
fn axl_tui_gui_init_up_stop_and_tabs_work() {
    use crate::registry::{load_registry, save_registry, ProjectEntry, ProjectRegistry};
    use crate::tui::run_tui_with_hooks;
    use std::io::Cursor;

    let tmp = TempDir::new("axl-tui-gui-controls");
    let home = tmp.path.join(".axl");
    let proj = tmp.path.join("gui-app");
    let ext_keys = tmp.path.join("ext-keys");
    fs::create_dir_all(&proj).expect("mkdir proj");

    let mut reg = ProjectRegistry::default();
    reg.upsert(
        ProjectEntry {
            name: "gui-app".to_string(),
            path: proj.clone(),
            config_path: None,
            agent_preset: Some("antigravity".to_string()),
            model: Some("gemini-helium-high".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    save_registry(&home, &reg).expect("save reg");

    let mut out = Vec::new();
    let mut prompt = |_label: &str| Ok("gui-passphrase-123".to_string());
    // Uninitialized -> show INIT PROJECT, press [i] to init, press [2],[3],[4],[1],
    // press [u] to start supervisor, [u] again (already running), [x] to stop, [q] to quit.
    let input = "i\n2\n3\n4\n5\n1\nu\nu\nx\n5\nq\n";
    run_tui_with_hooks(
        &home,
        None,
        false,
        true,
        false,
        Some(&ext_keys),
        &mut prompt,
        &mut Cursor::new(input),
        &mut out,
    )
    .expect("gui controls run");
    let text = String::from_utf8(out).expect("utf8");
    assert!(text.contains("INIT PROJECT"));
    assert!(text.contains("Initialized 'gui-app'"));
    assert!(text.contains("Projects Registry"));
    assert!(text.contains("Supported Harnesses"));
    assert!(text.contains("Live Ledger, Oracle & Agent Streams"));
    assert!(text.contains("Logs [level:"));
    assert!(text.contains("axL GUI started"));
    assert!(text.contains("Started ledgerd + verus-oracle"));
    assert!(text.contains("already running inside this GUI"));
    assert!(text.contains("Stopped GUI-managed daemons"));
    assert!(proj.join(".axiomledger").join("config.json").is_file());
    assert!(ext_keys.join("human.key").is_file());

    let reloaded = load_registry(&home).expect("reload reg");
    assert!(reloaded
        .find("gui-app")
        .expect("gui-app")
        .config_path
        .is_some());

    // Empty-registry TUI exercises no-active-project [h]/[i] messages, color clear screen,
    // and empty Dashboard/Projects/Streams tab branches.
    let empty_home = tmp.path.join(".axl-empty");
    let mut empty_out = Vec::new();
    run_tui_with_hooks(
        &empty_home,
        None,
        false,
        false,
        false,
        Some(&ext_keys),
        &mut prompt,
        &mut Cursor::new("h\ni\n2\n3\n4\n1\nq\n"),
        &mut empty_out,
    )
    .expect("empty gui run");
    let empty_text = String::from_utf8(empty_out).expect("utf8");
    assert!(empty_text.contains("\x1b[2J\x1b[H"));
    assert!(empty_text.contains("No active project"));
    assert!(empty_text.contains("Select or add a project first"));
    assert!(empty_text.contains("(no projects registered)"));
    assert!(empty_text.contains("[idle] waiting for ledger blocks"));
    assert!(empty_text.contains("no projects registered yet"));

    // Init failure inside TUI (project path points to a regular file) shows status error without crashing.
    let bad_path = tmp.path.join("not-a-dir");
    fs::write(&bad_path, "file").expect("write file");
    let bad_home = tmp.path.join(".axl-bad");
    let mut bad_reg = ProjectRegistry::default();
    bad_reg.upsert(
        ProjectEntry {
            name: "bad-app".to_string(),
            path: bad_path,
            config_path: None,
            agent_preset: Some("ollama".to_string()),
            model: Some("qwen3:8b".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    save_registry(&bad_home, &bad_reg).expect("save bad reg");
    let mut bad_out = Vec::new();
    run_tui_with_hooks(
        &bad_home,
        None,
        false,
        true,
        false,
        Some(&ext_keys),
        &mut prompt,
        &mut Cursor::new("i\nq\n"),
        &mut bad_out,
    )
    .expect("bad init handled");
    assert!(String::from_utf8(bad_out)
        .expect("utf8")
        .contains("Init failed:"));
}

#[test]
fn axl_tui_gates_tab_visualizes_pipeline_and_all_dag_statuses() {
    use crate::tui::{render_tui_frame, run_tui, TuiSnapshot, TuiTab};
    use ledger_core::{TaskState, TaskStatus, WorkflowPhase};
    use std::io::Cursor;

    let make_task = |id: &str,
                     module: &str,
                     deps: Vec<&str>,
                     status: TaskStatus,
                     owner: Option<[u8; 16]>,
                     retries: u32| TaskState {
        id: id.to_string(),
        target_module: module.to_string(),
        depends_on: deps.into_iter().map(str::to_string).collect(),
        status,
        locked_by: owner,
        lease_until_ns: None,
        pending_base_commit: None,
        pending_commit: None,
        retry_count: retries,
    };

    let snap = TuiSnapshot {
        project_name: "dag-app".to_string(),
        project_index: 1,
        project_total: 1,
        agent_label: "ollama".to_string(),
        model_label: "qwen3:8b".to_string(),
        sandbox_label: "none".to_string(),
        install_label: "Global CLI",
        is_initialized: true,
        daemon_running: true,
        phase: Some(WorkflowPhase::AutonomousExecution),
        height: 10,
        tasks: vec![
            make_task("t-ir", "crates/ir", vec![], TaskStatus::Completed, None, 0),
            make_task(
                "t-oracle",
                "crates/oracle",
                vec!["t-ir"],
                TaskStatus::Locked,
                Some([0xab, 0xcd, 0xef, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
                0,
            ),
            make_task(
                "t-check",
                "crates/check",
                vec!["t-ir"],
                TaskStatus::PendingVerification,
                None,
                1,
            ),
            make_task(
                "t-verify",
                "crates/verify",
                vec!["t-check"],
                TaskStatus::Ready,
                None,
                0,
            ),
            make_task(
                "t-cli",
                "crates/cli",
                vec!["t-oracle", "t-verify"],
                TaskStatus::Blocked,
                None,
                0,
            ),
            make_task("t-old", "crates/old", vec![], TaskStatus::Split, None, 2),
        ],
        blocks: Vec::new(),
        sessions: Vec::new(),
        projects: Vec::new(),
        active_project: None,
        installed_harnesses: Vec::new(),
        active_tab: TuiTab::Gates,
        status_line: None,
        logs: Vec::new(),
        log_level: crate::events::LogLevel::Info,
        log_source: None,
        active_event: None,
    };

    let frame = render_tui_frame(&snap, false);
    assert!(frame.contains("5-Gate Pipeline Flow"));
    assert!(frame.contains("[x] G1:Plan"));
    assert!(frame.contains("[x] G2:Audit"));
    assert!(frame.contains("[x] G3:Freeze"));
    assert!(frame.contains("[*] G4:DAG"));
    assert!(frame.contains("[DONE]"));
    assert!(frame.contains("[LOCKED]"));
    assert!(frame.contains("[VERIFY]"));
    assert!(frame.contains("[READY]"));
    assert!(frame.contains("[BLOCK]"));
    assert!(frame.contains("[SPLIT]"));
    assert!(frame.contains("root"));
    assert!(frame.contains("<- t-ir"));
    assert!(frame.contains("by abcdef01"));
    assert!(frame.contains("1/6"));
    assert!(frame.contains("Time"));

    // Tail-preserving path truncation keeps filenames visible.
    assert_eq!(
        crate::tui::truncate_path_tail("crates/axiom-cli/tests/e2e_golden.rs", 26),
        ".../tests/e2e_golden.rs"
    );
    assert_eq!(
        crate::tui::truncate_path_tail(
            "crates/axiom-cli/tests/very_long_security_matrix_name.rs",
            20
        ),
        "...ty_matrix_name.rs"
    );
    assert_eq!(
        crate::tui::truncate_path_tail("src/lib.rs", 26),
        "src/lib.rs"
    );
    assert_eq!(crate::tui::format_duration_secs(42), "42s");
    assert_eq!(crate::tui::format_duration_secs(125), "2m05s");
    assert_eq!(crate::tui::format_duration_secs(3720), "1h02m");

    // Gate timings line and per-task elapsed times render from block timestamps.
    let key = ledger_proto::SigningKey::from_bytes(&[7u8; 32]);
    let base_ns: i64 = 1_700_000_000_000_000_000;
    let b_g1 = ledger_proto::sign_block(
        &key,
        0,
        [0u8; 32],
        base_ns,
        ledger_proto::Tx::IntentSubmitted {
            instructions_hash: [1u8; 32],
            external_auditor_pubkey: [2u8; 32],
            oracle_pubkey: [3u8; 32],
            coordinator_pubkey: [4u8; 32],
        },
    )
    .expect("g1");
    let b_lock = ledger_proto::sign_block(
        &key,
        1,
        [0u8; 32],
        base_ns + 10_000_000_000,
        ledger_proto::Tx::LockClaim {
            task_id: "t-ir".to_string(),
            lease_until_ns: base_ns + 60_000_000_000,
        },
    )
    .expect("lock");
    let b_done = ledger_proto::sign_block(
        &key,
        2,
        [0u8; 32],
        base_ns + 95_000_000_000,
        ledger_proto::Tx::ProofVerified {
            task_id: "t-ir".to_string(),
            git_commit_hash: "a".repeat(40),
            artifact_hash: [3u8; 32],
        },
    )
    .expect("done");
    let b_lock2 = ledger_proto::sign_block(
        &key,
        3,
        [0u8; 32],
        base_ns + 20_000_000_000,
        ledger_proto::Tx::LockClaim {
            task_id: "t-oracle".to_string(),
            lease_until_ns: base_ns + 120_000_000_000,
        },
    )
    .expect("lock2");
    let timed_blocks = vec![b_g1, b_lock, b_done, b_lock2];
    let gline = crate::tui::render_gate_timings_line(&timed_blocks, base_ns + 100_000_000_000)
        .expect("timing line");
    assert!(gline.contains("Elapsed: 1m40s"));
    assert!(gline.contains("G1:0s"));
    assert_eq!(
        crate::tui::compute_task_elapsed(
            &timed_blocks,
            "t-ir",
            TaskStatus::Completed,
            base_ns + 100_000_000_000
        ),
        "1m25s"
    );
    assert_eq!(
        crate::tui::compute_task_elapsed(
            &timed_blocks,
            "t-oracle",
            TaskStatus::Locked,
            base_ns + 65_000_000_000
        ),
        "45s*"
    );
    assert_eq!(
        crate::tui::compute_task_elapsed(
            &timed_blocks,
            "t-cli",
            TaskStatus::Blocked,
            base_ns + 65_000_000_000
        ),
        "-"
    );
    assert!(crate::tui::render_gate_timings_line(&[], base_ns).is_none());
    let mut timed_snap = snap.clone();
    timed_snap.blocks = timed_blocks;
    let timed_frame = render_tui_frame(&timed_snap, false);
    assert!(timed_frame.contains("Elapsed:"));
    assert!(timed_frame.contains("1m25s"));

    // Color mode and empty DAG state.
    let mut empty = snap.clone();
    empty.tasks.clear();
    empty.phase = Some(WorkflowPhase::Sealed);
    let empty_frame = render_tui_frame(&empty, true);
    assert!(empty_frame.contains("no DAG tasks yet"));

    // Pressing `6` inside the interactive loop switches to the Gates tab.
    let tmp = TempDir::new("axl-tui-gates-key");
    let mut out = Vec::new();
    run_tui(
        &tmp.path.join(".axl"),
        None,
        false,
        true,
        &mut Cursor::new("6\nq\n"),
        &mut out,
    )
    .expect("tui 6 key");
    assert!(String::from_utf8(out)
        .expect("utf8")
        .contains("DAG Task Graph & Live Progress"));
}

#[test]
fn axl_events_jsonl_stream_and_tui_filters_and_exact_width() {
    use crate::events::{
        append_event, format_events_output, next_source_filter, read_events, EventRecord, LogLevel,
    };
    use crate::tui::{render_tui_frame, run_tui_with_filters, TuiSnapshot, TuiTab};
    use std::io::Cursor;

    let tmp = TempDir::new("axl-events");
    let home = tmp.path.join(".axl");
    assert_eq!(LogLevel::Info.next(), LogLevel::Warn);
    assert_eq!(LogLevel::Warn.next(), LogLevel::Error);
    assert_eq!(LogLevel::Error.next(), LogLevel::Debug);
    assert_eq!(LogLevel::Debug.next(), LogLevel::Info);
    assert_eq!(LogLevel::parse_label("WARN"), Some(LogLevel::Warn));
    assert_eq!(LogLevel::parse_label("err"), Some(LogLevel::Error));
    assert_eq!(LogLevel::parse_label("bogus"), None);
    assert_eq!(LogLevel::Debug.as_str(), "debug");
    assert_eq!(next_source_filter(None), Some("cli"));
    assert_eq!(next_source_filter(Some("cli")), Some("tui"));
    assert_eq!(next_source_filter(Some("oracle")), None);

    assert!(format_events_output(&[]).contains("No matching events"));

    append_event(
        &home,
        &EventRecord::now(
            LogLevel::Debug,
            "daemon",
            Some("app".to_string()),
            "heartbeat",
            "info",
            "ping",
        ),
    )
    .expect("append debug");
    append_event(
        &home,
        &EventRecord::now(
            LogLevel::Info,
            "cli",
            Some("app".to_string()),
            "audit-blueprint",
            "start",
            "started axL audit-blueprint",
        ),
    )
    .expect("append cli start");
    append_event(
        &home,
        &EventRecord::now(
            LogLevel::Warn,
            "oracle",
            Some("other".to_string()),
            "verify",
            "warn",
            "slow z3",
        ),
    )
    .expect("append warn");
    append_event(
        &home,
        &EventRecord::now(
            LogLevel::Error,
            "agent",
            Some("app".to_string()),
            "build",
            "fail",
            "compile error",
        ),
    )
    .expect("append err");

    assert_eq!(read_events(&home, LogLevel::Warn, None, None, 10).len(), 2);
    assert_eq!(
        read_events(&home, LogLevel::Debug, Some("cli"), Some("app"), 10).len(),
        1
    );
    assert_eq!(read_events(&home, LogLevel::Debug, None, None, 2).len(), 2);

    // Command::Logs filters via CLI args.
    let mut logs_out = Vec::new();
    let stop = std::sync::atomic::AtomicBool::new(false);
    crate::execute_command_with_home(
        crate::Command::Logs {
            level: LogLevel::Error,
            source: Some("agent".to_string()),
            project: Some("app".to_string()),
            limit: 10,
        },
        None,
        false,
        &home,
        &stop,
        &mut logs_out,
    )
    .expect("logs cmd");
    let logs_txt = String::from_utf8(logs_out).expect("utf8");
    assert!(logs_txt.contains("compile error"));
    assert!(!logs_txt.contains("ping"));

    // TUI displays filtered cross-process events and supports l/s/level/source live controls.
    let mut tui_out = Vec::new();
    run_tui_with_filters(
        &home,
        None,
        false,
        true,
        false,
        LogLevel::Info,
        None,
        &mut Cursor::new("5\n6\n5\nl\ns\nlevel debug\nsource cli\nlevel bad\nsource all\nq\n"),
        &mut tui_out,
    )
    .expect("tui filters");
    let tui_txt = String::from_utf8(tui_out).expect("utf8");
    assert!(tui_txt.contains("audit-blueprint"));
    assert!(tui_txt.contains("RUNNING:"));
    assert!(tui_txt.contains("Log level filter: WARN"));
    assert!(tui_txt.contains("Log source filter: cli"));
    assert!(tui_txt.contains("Invalid level"));

    // Every rendered line on Dashboard must be exactly 96 visible chars (no border overflow!).
    let dash = render_tui_frame(
        &TuiSnapshot {
            project_name: "app".to_string(),
            project_index: 1,
            project_total: 1,
            agent_label: "antigravity".to_string(),
            model_label: "gemini-helium-medium".to_string(),
            sandbox_label: "none".to_string(),
            install_label: "Global CLI",
            is_initialized: true,
            daemon_running: true,
            phase: Some(WorkflowPhase::AwaitingBlueprintAudit),
            height: 1,
            tasks: Vec::new(),
            blocks: Vec::new(),
            sessions: Vec::new(),
            projects: Vec::new(),
            active_project: None,
            installed_harnesses: Vec::new(),
            active_tab: TuiTab::Dashboard,
            status_line: None,
            logs: Vec::new(),
            log_level: LogLevel::Info,
            log_source: None,
            active_event: None,
        },
        false,
    );
    for (idx, line) in dash.lines().enumerate() {
        if line.starts_with("axL (") {
            continue;
        }
        assert_eq!(
            line.chars().count(),
            96,
            "dashboard line {idx} has width {}: {line:?}",
            line.chars().count()
        );
    }

    // find_active_event ignores tui gui startup events and clears once ok/fail arrives.
    use crate::events::find_active_event;
    let only_gui = vec![EventRecord::now(
        LogLevel::Info,
        "tui",
        Some("app".to_string()),
        "gui",
        "start",
        "axL GUI started",
    )];
    assert!(find_active_event(&only_gui).is_none());
    let mut with_cli = only_gui;
    with_cli.push(EventRecord::now(
        LogLevel::Info,
        "cli",
        Some("app".to_string()),
        "audit-blueprint",
        "start",
        "started",
    ));
    assert_eq!(
        find_active_event(&with_cli).map(|e| e.action.as_str()),
        Some("audit-blueprint")
    );
    with_cli.push(EventRecord::now(
        LogLevel::Info,
        "cli",
        Some("app".to_string()),
        "audit-blueprint",
        "ok",
        "done",
    ));
    assert!(find_active_event(&with_cli).is_none());
}

#[test]
fn axl_tui_submits_all_gates_1_through_5b_and_artifacts() {
    use crate::config::{init_workspace, InitOptions};
    use crate::tui::{run_gate_prompt_in_tui, submit_artifact_for_phase_in_tui, LogBufferWriter};
    use ledger_core::WorkflowPhase;
    use std::io::Cursor;

    let tmp = TempDir::new("axl-tui-all-gates");
    let home = tmp.path.join(".axl");
    let proj = tmp.path.join("app");
    let keys = tmp.path.join("keys");
    let specs = proj.join("specs");
    fs::create_dir_all(&specs).expect("mkdir specs");
    fs::write(specs.join("spec.md"), "# Spec\n").expect("write spec");
    fs::write(proj.join("intent.md"), "# Intent\n").expect("write intent");
    fs::write(proj.join("audit.md"), "# Audit\nPASS\n").expect("write audit");
    fs::write(proj.join("test_report.md"), "# Test Report\nPASS\n").expect("write report");
    fs::write(proj.join("dag.json"), "[]\n").expect("write dag");

    let propose_addr = format!("inproc://tui-gates-p-{}", std::process::id());
    let tip_addr = format!("inproc://tui-gates-t-{}", std::process::id());
    let loaded = init_workspace(&InitOptions {
        root_dir: proj.clone(),
        repo: proj.clone(),
        keys_dir: Some(keys),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        force: false,
        human_passphrase: None,
        auditor_passphrase: None,
        unsafe_plaintext_keys: true,
    })
    .expect("init ws");

    let _srv = ledgerd::SequencerServer::start(ledgerd::SequencerConfig {
        ledger_path: loaded.ledger_path(),
        meta_ledger_path: loaded.meta_ledger_path(),
        blobs_dir: None,
        human_root_pubkey: decode_hex_32("human", loaded.pubkey(KeyRole::Human)).expect("pk"),
        propose_addr,
        tip_addr,
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start srv");

    let log_buf = LogBufferWriter::new();
    let mut out = Vec::new();

    // Gate 1 via interactive [a] prompt (uses relative default resolved under root).
    let g1 = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::Uninitialized),
        true,
        &log_buf,
        &mut Cursor::new(format!("{}\n", proj.join("intent.md").display())),
        &mut out,
    )
    .expect("gate 1");
    assert!(g1.contains("Submitted Gate 1"));

    // Gate 2 via interactive [a] prompt (audit-blueprint).
    let g2 = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AwaitingBlueprintAudit),
        true,
        &log_buf,
        &mut Cursor::new("\n\n"),
        &mut out,
    )
    .expect("gate 2");
    assert!(g2.contains("Completed audit-blueprint") || g2.contains("Failed audit-blueprint"));

    // Gate 3 via interactive [a] prompt (confirm-blueprint).
    let g3 = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AwaitingBlueprintConfirm),
        true,
        &log_buf,
        &mut Cursor::new("\n"),
        &mut out,
    )
    .expect("gate 3");
    assert!(g3.contains("confirm-blueprint"));

    // Gate 4 via interactive [a] prompt (confirm-dag).
    let g4 = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AwaitingDagConfirm),
        true,
        &log_buf,
        &mut Cursor::new("\n"),
        &mut out,
    )
    .expect("gate 4");
    assert!(g4.contains("confirm-dag"));

    // Gate 5a via interactive [a] prompt (verify-work).
    let g5a = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AwaitingExternalVerification),
        true,
        &log_buf,
        &mut Cursor::new("\n\n"),
        &mut out,
    )
    .expect("gate 5a");
    assert!(g5a.contains("verify-work"));

    // Gate 5b via interactive [a] prompt (seal).
    let g5b = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AwaitingSeal),
        true,
        &log_buf,
        &mut Cursor::new(""),
        &mut out,
    )
    .expect("gate 5b");
    assert!(g5b.contains("seal"));

    // Default/Sealed branch prints Suggested hint.
    let sealed = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::Sealed),
        true,
        &log_buf,
        &mut Cursor::new(""),
        &mut out,
    )
    .expect("sealed hint");
    assert!(sealed.contains("Suggested:"));

    // Direct drag/paste artifact dispatch for Gate 2, Gate 4, and fallback phase.
    let a2 = submit_artifact_for_phase_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AwaitingBlueprintAudit),
        proj.join("audit.md"),
        true,
        &log_buf,
        &mut out,
    )
    .expect("artifact gate 2");
    assert!(a2.contains("audit-blueprint"));

    let a4 = submit_artifact_for_phase_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AwaitingDagConfirm),
        proj.join("dag.json"),
        true,
        &log_buf,
        &mut out,
    )
    .expect("artifact gate 4");
    assert!(a4.contains("confirm-dag"));

    let af = submit_artifact_for_phase_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::Sealed),
        proj.join("audit.md"),
        true,
        &log_buf,
        &mut out,
    )
    .expect("artifact fallback");
    assert!(af.contains("Selected"));

    // Dynamic recommendation honors selected harness & model (never hardcodes codex).
    use crate::wizard::recommended_command_for_project;
    assert_eq!(
        recommended_command_for_project(
            Some(WorkflowPhase::AutonomousExecution),
            "antigravity",
            "gemini-helium-medium"
        ),
        "axL wrap --harness antigravity --model gemini-helium-medium"
    );
    assert_eq!(
        recommended_command_for_project(Some(WorkflowPhase::AutonomousExecution), "unset", "unset"),
        "axL wrap --harness antigravity"
    );
    assert_eq!(
        recommended_command_for_project(Some(WorkflowPhase::AwaitingSeal), "ollama", "qwen3:8b"),
        "axL seal"
    );

    // AutonomousExecution [a] action dispatches wrap using selected project harness & model.
    let mut reg = crate::registry::ProjectRegistry::default();
    reg.upsert(
        crate::registry::ProjectEntry {
            name: "app".to_string(),
            path: proj.clone(),
            config_path: Some(loaded.config_path.clone()),
            agent_preset: Some("sidecar".to_string()),
            model: Some("none".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: None,
            endpoint_url: None,
        },
        true,
    );
    crate::registry::save_registry(&home, &reg).expect("save reg");
    let g4_exec = run_gate_prompt_in_tui(
        &home,
        &loaded,
        Some(WorkflowPhase::AutonomousExecution),
        true,
        &log_buf,
        &mut Cursor::new(""),
        &mut out,
    )
    .expect("autonomous wrap dispatch");
    assert!(g4_exec.contains("Failed to launch sidecar") || g4_exec.contains("Launched sidecar"));

    // Explicit command exercises the Ok(entry) event-logging path cleanly on both Windows & Unix.
    let ok_cmd = if cfg!(windows) {
        vec![
            "cmd".to_string(),
            "/C".to_string(),
            "exit".to_string(),
            "0".to_string(),
        ]
    } else {
        vec!["true".to_string()]
    };
    let ok_wrap = crate::tui::execute_wrap_with_events(
        &home,
        &loaded,
        &crate::wrap::WrapOptions {
            project_name: "app".to_string(),
            harness: crate::wrap::HarnessKind::Custom,
            model: Some("test-model".to_string()),
            worktree: proj.clone(),
            proxy_url: None,
            user_data_dir: None,
            force_gui: false,
            detach: true,
            dry_run: true,
            allow_env: Vec::new(),
            command: ok_cmd,
        },
        &log_buf,
        &mut out,
    )
    .expect("ok wrap");
    assert!(ok_wrap.contains("Launched custom (test-model)"));

    // build_wrap_plan picks the installed candidate binary (e.g. `agy`) instead of stopping at `.first()`.
    let fake_bin = tmp.path.join("fake-bin");
    fs::create_dir_all(&fake_bin).expect("mkdir fake-bin");
    let agy_name = if cfg!(windows) { "agy.exe" } else { "agy" };
    let agy_path = fake_bin.join(agy_name);
    fs::write(&agy_path, "").expect("write fake agy");
    let agy_plan = crate::wrap::build_wrap_plan(
        &crate::wrap::WrapOptions {
            project_name: "app".to_string(),
            harness: crate::wrap::HarnessKind::Antigravity,
            model: Some("gemini-helium-medium".to_string()),
            worktree: proj.clone(),
            proxy_url: None,
            user_data_dir: None,
            force_gui: true,
            detach: true,
            dry_run: true,
            allow_env: Vec::new(),
            command: Vec::new(),
        },
        &home,
        Some(&loaded),
        Some(fake_bin.as_os_str()),
    )
    .expect("build agy wrap plan");
    assert_eq!(agy_plan.program, agy_path);

    // build_tui_up_options wires swarm-runtime automatically for agy, codex, and opencode.
    use crate::tui::build_tui_up_options;
    let entry_for = |preset: &str, model: Option<&str>| crate::registry::ProjectEntry {
        name: "app".to_string(),
        path: proj.clone(),
        config_path: Some(loaded.config_path.clone()),
        agent_preset: Some(preset.to_string()),
        model: model.map(ToOwned::to_owned),
        sandbox: Some("none".to_string()),
        proxy_url: None,
        endpoint_url: None,
    };
    let agy_up = build_tui_up_options(
        Some(&entry_for("antigravity", Some("gemini-helium-medium"))),
        &loaded,
    );
    assert!(!agy_up.no_swarm);
    assert_eq!(agy_up.worker_cmd.as_deref(), Some("agy"));
    assert!(agy_up.worker_args.contains(&"--print".to_string()));
    assert!(agy_up
        .worker_args
        .contains(&"gemini-helium-medium".to_string()));
    assert_eq!(agy_up.workers, 4);
    assert_eq!(agy_up.http_addr.as_deref(), Some("127.0.0.1:8080"));

    // Pressing `o` in the TUI opens/announces the web dashboard URL cleanly.
    let mut web_out = Vec::new();
    crate::tui::run_tui(
        &home,
        Some(&loaded),
        false,
        true,
        &mut std::io::Cursor::new("o\nq\n"),
        &mut web_out,
    )
    .expect("tui o key");
    let web_text = String::from_utf8(web_out).expect("utf8 web_out");
    assert!(web_text.contains("[o] Web"));
    assert!(web_text.contains("http://127.0.0.1:8080"));

    let codex_up = build_tui_up_options(Some(&entry_for("codex", None)), &loaded);
    assert!(!codex_up.no_swarm);
    assert_eq!(codex_up.worker, Some(swarm_runtime::WorkerPreset::Codex));

    let oc_up = build_tui_up_options(Some(&entry_for("opencode", None)), &loaded);
    assert!(!oc_up.no_swarm);
    assert_eq!(oc_up.worker, Some(swarm_runtime::WorkerPreset::Opencode));

    let sc_up = build_tui_up_options(Some(&entry_for("sidecar", None)), &loaded);
    assert!(sc_up.no_swarm);

    // Re-running Command::Init preserves existing harness/model/sandbox/proxy/endpoint in projects.json.
    let mut pre_reg = crate::registry::ProjectRegistry::default();
    pre_reg.upsert(
        crate::registry::ProjectEntry {
            name: crate::registry::derive_project_name(&proj),
            path: proj.clone(),
            config_path: None,
            agent_preset: Some("antigravity".to_string()),
            model: Some("gemini-helium-medium".to_string()),
            sandbox: Some("none".to_string()),
            proxy_url: Some("http://127.0.0.1:8080".to_string()),
            endpoint_url: Some("http://127.0.0.1:11434".to_string()),
        },
        true,
    );
    crate::registry::save_registry(&home, &pre_reg).expect("save pre_reg");
    let mut init_out = Vec::new();
    let stop = std::sync::atomic::AtomicBool::new(false);
    crate::execute_command_with_home(
        crate::Command::Init {
            dir: Some(proj.clone()),
            repo: None,
            keys_dir: Some(tmp.path.join("init-keys")),
            propose_addr: "tcp://127.0.0.1:17100".to_string(),
            tip_addr: "tcp://127.0.0.1:17101".to_string(),
            force: true,
            unsafe_plaintext_keys: true,
            local: false,
            no_register: false,
        },
        None,
        true,
        &home,
        &stop,
        &mut init_out,
    )
    .expect("re-init preserves registry");
    let post_reg = crate::registry::load_registry(&home).expect("load post_reg");
    let preserved = post_reg.active_project().expect("active project");
    assert_eq!(preserved.agent_preset.as_deref(), Some("antigravity"));
    assert_eq!(preserved.model.as_deref(), Some("gemini-helium-medium"));
    assert_eq!(
        preserved.proxy_url.as_deref(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        preserved.endpoint_url.as_deref(),
        Some("http://127.0.0.1:11434")
    );
}
