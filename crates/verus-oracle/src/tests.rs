use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ledger_core::TaskStatus;
use ledger_proto::{sign_block, FileHash, SigningKey, TaskNode, Tx, GENESIS_PREV_HASH};
use ledgerd::{LedgerClient, ProposeResponse, SequencerConfig, SequencerServer};

use crate::audit::{audit_diff_added_lines, check_frozen_spec_manifest, run_mock_verus_scan};
use crate::cli::{load_signing_key, parse_config_from, run_with_args};
use crate::daemon::OracleDaemon;
use crate::error::OracleError;
use crate::git::{CheckoutOutcome, TempCheckout};
use crate::pipeline::{
    extract_state_snapshot, is_cas_conflict, submit_verdict_with_ops, verify_and_submit,
    verify_commit, OracleConfig, VerificationOutcome,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
    id: u64,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("verus-oracle-ut-{pid}-{id}-{label}"));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path, id }
    }

    fn propose_addr(&self) -> String {
        format!(
            "ipc://verus-oracle-ut-{}-{}-propose",
            std::process::id(),
            self.id
        )
    }

    fn tip_addr(&self) -> String {
        format!(
            "ipc://verus-oracle-ut-{}-{}-tip",
            std::process::id(),
            self.id
        )
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("invoke git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn init_test_repo(dir: &Path) -> (String, Vec<FileHash>) {
    run_git(dir, &["init"]);
    run_git(dir, &["config", "user.name", "Oracle Test"]);
    run_git(dir, &["config", "user.email", "oracle-test@example.com"]);

    let spec_dir = dir.join("specs");
    fs::create_dir_all(&spec_dir).expect("create specs dir");
    let spec_content = b"pub fn spec_invariant(x: u64) -> bool { x == x }\n";
    fs::write(spec_dir.join("core.rs"), spec_content).expect("write spec file");

    let src_dir = dir.join("src");
    fs::create_dir_all(&src_dir).expect("create src dir");
    fs::write(
        src_dir.join("lib.rs"),
        "pub fn add(a: u64, b: u64) -> u64 { a.wrapping_add(b) }\n",
    )
    .expect("write src file");

    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "initial commit"]);

    let commit = run_git(dir, &["rev-parse", "HEAD"]);
    let manifest = vec![FileHash {
        path: "specs/core.rs".to_string(),
        blake3: *blake3::hash(spec_content).as_bytes(),
    }];
    (commit, manifest)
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
) {
    let block = sign_block(signer, *height, *tip, timestamp_ns, tx).expect("sign block");
    match client.propose_block(*tip, block).expect("propose block") {
        ProposeResponse::Ack {
            height: ack_h,
            block_hash,
        } => {
            assert_eq!(ack_h, *height);
            *height += 1;
            *tip = block_hash;
        }
        other => panic!("expected Ack, got {other:?}"),
    }
}

fn bootstrap_ledger_to_execution(
    client: &LedgerClient,
    human: &SigningKey,
    auditor: &SigningKey,
    oracle: &SigningKey,
    coordinator: &SigningKey,
    manifest: Vec<FileHash>,
    tasks: Vec<TaskNode>,
) -> (u64, [u8; 32]) {
    let mut height = 0;
    let mut tip = GENESIS_PREV_HASH;

    submit_and_ack(
        client,
        human,
        &mut height,
        &mut tip,
        100,
        Tx::IntentSubmitted {
            instructions_hash: [1u8; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
    );
    submit_and_ack(
        client,
        auditor,
        &mut height,
        &mut tip,
        200,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: ledger_core::compute_blueprint_manifest_hash(&manifest),
            audit_report_hash: [3u8; 32],
        },
    );
    submit_and_ack(
        client,
        human,
        &mut height,
        &mut tip,
        300,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: manifest,
        },
    );
    submit_and_ack(
        client,
        human,
        &mut height,
        &mut tip,
        400,
        Tx::DagConfirmed { tasks },
    );

    (height, tip)
}

#[cfg(windows)]
fn write_mock_script(
    dir: &Path,
    name: &str,
    stdout_msg: &str,
    stderr_msg: &str,
    code: i32,
) -> PathBuf {
    let path = dir.join(format!("{name}.cmd"));
    let mut script = String::from("@echo off\r\n");
    if !stdout_msg.is_empty() {
        script.push_str(&format!("echo {stdout_msg}\r\n"));
    }
    if !stderr_msg.is_empty() {
        script.push_str(&format!("echo {stderr_msg} 1>&2\r\n"));
    }
    script.push_str(&format!("exit /b {code}\r\n"));
    fs::write(&path, script).expect("write mock cmd script");
    path
}

#[cfg(not(windows))]
fn write_mock_script(
    dir: &Path,
    name: &str,
    stdout_msg: &str,
    stderr_msg: &str,
    code: i32,
) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(format!("{name}.sh"));
    let mut script = String::from("#!/bin/sh\n");
    if !stdout_msg.is_empty() {
        script.push_str(&format!("echo '{stdout_msg}'\n"));
    }
    if !stderr_msg.is_empty() {
        script.push_str(&format!("echo '{stderr_msg}' >&2\n"));
    }
    script.push_str(&format!("exit {code}\n"));
    fs::write(&path, script).expect("write mock sh script");
    let mut perms = fs::metadata(&path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).expect("chmod");
    path
}

#[test]
fn spec_manifest_check_valid_missing_mismatch_and_invalid_paths() {
    let tmp = TempDir::new("spec-check");
    let spec_file = tmp.path.join("specs").join("inv.rs");
    fs::create_dir_all(spec_file.parent().expect("parent")).expect("mkdir");
    let bytes = b"pub fn ok() -> bool { true }\n";
    fs::write(&spec_file, bytes).expect("write spec");

    let valid_entry = FileHash {
        path: "specs/inv.rs".to_string(),
        blake3: *blake3::hash(bytes).as_bytes(),
    };
    check_frozen_spec_manifest(&tmp.path, std::slice::from_ref(&valid_entry))
        .expect("matching spec must pass");

    let mismatched = FileHash {
        path: "specs/inv.rs".to_string(),
        blake3: [0xaa; 32],
    };
    let err =
        check_frozen_spec_manifest(&tmp.path, &[mismatched]).expect_err("hash mismatch must fail");
    assert!(err.contains("hash mismatch"));

    let missing = FileHash {
        path: "specs/missing.rs".to_string(),
        blake3: [0u8; 32],
    };
    let err =
        check_frozen_spec_manifest(&tmp.path, &[missing]).expect_err("missing spec must fail");
    assert!(err.contains("missing or unreadable"));

    for bad_path in ["", "../escape.rs", "/etc/passwd"] {
        let entry = FileHash {
            path: bad_path.to_string(),
            blake3: [0u8; 32],
        };
        let err =
            check_frozen_spec_manifest(&tmp.path, &[entry]).expect_err("invalid path must fail");
        assert!(err.contains("invalid frozen spec path"));
    }
}

#[test]
fn diff_audit_detects_all_banned_patterns_and_allows_clean_rust() {
    let clean_diff = "\
+++ b/src/lib.rs
+pub fn my_assume_helper(x: u64) -> u64 { x }
+pub fn call_helper() -> u64 { my_assume_helper(1) }
+++ b/README.md
+documentation line
+++ /dev/null
+deleted
";
    audit_diff_added_lines(clean_diff).expect("clean diff must pass");

    let patterns = [
        concat!("#[", "verus::trusted]"),
        concat!("#[", "verus::trusted(spec)]"),
        concat!("#[ ", "verus::trusted ]"),
        concat!("#[", "verifier::external]"),
        concat!("#[", "verifier::external_body]"),
        concat!("assu", "me_specification"),
        concat!("assu", "me(false);"),
        concat!("adm", "it();"),
    ];

    for pat in patterns {
        let diff = format!("+++ b/src/proof.rs\n+{pat}\n");
        let violations = audit_diff_added_lines(&diff).expect_err("banned pattern must fail");
        assert_eq!(violations.len(), 1);
        assert!(violations[0].contains("src/proof.rs"));
    }

    // Raw diff without +++ header still scans added lines
    let raw = format!("+{}\n", concat!("adm", "it()"));
    let violations = audit_diff_added_lines(&raw).expect_err("raw diff violation must fail");
    assert!(violations[0].contains("<diff>"));
}

#[test]
fn mock_verus_scan_accepts_clean_and_rejects_proof_escapes() {
    let tmp = TempDir::new("mock-scan");
    fs::create_dir_all(tmp.path.join("src")).expect("mkdir src");
    fs::create_dir_all(tmp.path.join(".git")).expect("mkdir .git");
    fs::create_dir_all(tmp.path.join("target")).expect("mkdir target");

    // Ignored directories can contain anything
    fs::write(
        tmp.path.join(".git").join("ignored.rs"),
        concat!("adm", "it()"),
    )
    .expect("write");
    fs::write(
        tmp.path.join("target").join("ignored.rs"),
        concat!("assu", "me(false)"),
    )
    .expect("write");

    fs::write(
        tmp.path.join("src").join("lib.rs"),
        "pub fn double(x: u64) -> u64 { x.wrapping_mul(2) }\n",
    )
    .expect("write clean rs");

    let empty_tmp = TempDir::new("mock-scan-empty");
    let empty_outcome = run_mock_verus_scan(&empty_tmp.path).expect("scan empty dir");
    match &empty_outcome {
        VerificationOutcome::Verified {
            artifact_hash,
            log_bytes,
            ..
        } => {
            assert_eq!(*artifact_hash, *blake3::hash(log_bytes).as_bytes());
            assert!(String::from_utf8_lossy(log_bytes).contains("0 files"));
        }
        other => panic!("expected Verified for empty dir, got {other:?}"),
    }

    let first = run_mock_verus_scan(&tmp.path).expect("scan clean");
    let second = run_mock_verus_scan(&tmp.path).expect("rescan clean");
    assert_eq!(first, second, "artifact_hash must be deterministic");
    assert!(matches!(first, VerificationOutcome::Verified { .. }));

    let bad_cases = [
        concat!("fn f() { ", "assu", "me(false); }"),
        concat!("fn f() { ", "adm", "it(); }"),
        concat!("#[", "verifier::external_body]\nfn f() {}"),
        concat!("pub ", "assu", "me_specification [ foo ] ();"),
    ];

    for bad in bad_cases {
        fs::write(tmp.path.join("src").join("bad.rs"), bad).expect("write bad rs");
        let outcome = run_mock_verus_scan(&tmp.path).expect("scan bad");
        assert!(
            matches!(outcome, VerificationOutcome::Rejected { .. }),
            "expected Rejected for {bad}"
        );
    }
}

#[test]
fn verify_commit_end_to_end_with_mock_and_real_verus_scripts() {
    let repo = TempDir::new("repo");
    let (base_commit, manifest) = init_test_repo(&repo.path);

    // 1. Valid commit under mock_verus (empty base_commit_hash falls back to git show)
    let outcome = verify_commit(&repo.path, "", &base_commit, &manifest, true, None)
        .expect("verify valid commit");
    assert!(matches!(outcome, VerificationOutcome::Verified { .. }));

    // 2. Invalid commit references -> Rejected
    for bad_ref in [
        "",
        "--option-injection",
        "deadbeef00000000000000000000000000000000",
    ] {
        let outcome = verify_commit(&repo.path, &base_commit, bad_ref, &manifest, true, None)
            .expect("invalid commit should return Rejected");
        assert!(matches!(outcome, VerificationOutcome::Rejected { .. }));
    }

    // 3. Non-existent repo -> OracleError::Git
    let missing_repo = repo.path.join("no-such-repo");
    let err = verify_commit(&missing_repo, "", &base_commit, &manifest, true, None)
        .expect_err("missing repo must error");
    assert!(matches!(err, OracleError::Git(_)));

    // 4. Real verus execution via custom script (success, failure with stderr, failure silent, missing bin)
    let scripts = TempDir::new("scripts");
    let ok_bin = write_mock_script(&scripts.path, "verus_ok", "verification passed", "", 0);
    let outcome = verify_commit(
        &repo.path,
        "",
        &base_commit,
        &manifest,
        false,
        Some(&ok_bin),
    )
    .expect("verify with ok script");
    assert!(matches!(outcome, VerificationOutcome::Verified { .. }));

    let fail_bin = write_mock_script(
        &scripts.path,
        "verus_fail",
        "checking...",
        "assertion failed",
        1,
    );
    let outcome = verify_commit(
        &repo.path,
        "",
        &base_commit,
        &manifest,
        false,
        Some(&fail_bin),
    )
    .expect("verify with fail script");
    match outcome {
        VerificationOutcome::Rejected { reason, .. } => {
            assert!(reason.contains("assertion failed"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }

    let silent_fail = write_mock_script(&scripts.path, "verus_silent_fail", "", "", 2);
    let outcome = verify_commit(
        &repo.path,
        "",
        &base_commit,
        &manifest,
        false,
        Some(&silent_fail),
    )
    .expect("verify with silent fail script");
    assert!(matches!(outcome, VerificationOutcome::Rejected { .. }));

    let missing_bin = scripts.path.join("does_not_exist_verus_bin");
    let err = verify_commit(
        &repo.path,
        "",
        &base_commit,
        &manifest,
        false,
        Some(&missing_bin),
    )
    .expect_err("missing verus bin must error");
    assert!(matches!(err, OracleError::VerusExec(_)));

    // Also exercise the cargo-named binary branch
    let fake_cargo = scripts.path.join("cargo");
    let err = verify_commit(
        &repo.path,
        "",
        &base_commit,
        &manifest,
        false,
        Some(&fake_cargo),
    )
    .expect_err("missing fake cargo bin must error");
    assert!(matches!(err, OracleError::VerusExec(_)));

    // 5. Commit mutating frozen spec -> Rejected
    fs::write(
        repo.path.join("specs").join("core.rs"),
        "pub fn spec_invariant(x: u64) -> bool { x != x }\n",
    )
    .expect("mutate spec");
    run_git(&repo.path, &["add", "."]);
    run_git(&repo.path, &["commit", "-m", "mutate spec"]);
    let mutated_commit = run_git(&repo.path, &["rev-parse", "HEAD"]);
    let outcome = verify_commit(
        &repo.path,
        &base_commit,
        &mutated_commit,
        &manifest,
        true,
        None,
    )
    .expect("verify mutated spec commit");
    assert!(matches!(outcome, VerificationOutcome::Rejected { .. }));

    // 6. Commit with trusted attribute -> Rejected by diff audit
    run_git(&repo.path, &["checkout", &base_commit]);
    fs::write(
        repo.path.join("src").join("lib.rs"),
        format!(
            "{}\npub fn bypass() {{}}\n",
            concat!("#[", "verus::trusted]")
        ),
    )
    .expect("write trusted attr");
    run_git(&repo.path, &["add", "."]);
    run_git(&repo.path, &["commit", "-m", "add trusted"]);
    let trusted_commit = run_git(&repo.path, &["rev-parse", "HEAD"]);
    let outcome = verify_commit(
        &repo.path,
        &base_commit,
        &trusted_commit,
        &manifest,
        true,
        None,
    )
    .expect("verify trusted commit");
    match outcome {
        VerificationOutcome::Rejected { reason, .. } => {
            assert!(reason.contains("trusted-boundary audit failed"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }

    // 7. Multi-commit smuggling: commit 1 adds a trusted attribute, commit 2 adds benign comment.
    // Explicit base_commit_hash..head diff catches the earlier commit!
    fs::write(
        repo.path.join("src").join("notes.rs"),
        "// benign follow-up commit\npub fn helper() -> u64 { 1 }\n",
    )
    .expect("write benign followup");
    run_git(&repo.path, &["add", "."]);
    run_git(&repo.path, &["commit", "-m", "benign followup"]);
    let smuggled_head = run_git(&repo.path, &["rev-parse", "HEAD"]);
    let outcome = verify_commit(
        &repo.path,
        &base_commit,
        &smuggled_head,
        &manifest,
        true,
        None,
    )
    .expect("verify multi-commit smuggled branch");
    match outcome {
        VerificationOutcome::Rejected {
            reason,
            error_log_hash,
            log_bytes,
        } => {
            assert!(reason.contains("trusted-boundary audit failed"));
            assert_eq!(error_log_hash, *blake3::hash(&log_bytes).as_bytes());
        }
        other => panic!("expected Rejected for multi-commit smuggling, got {other:?}"),
    }
}

#[test]
fn cli_key_loading_parsing_and_run_with_args() {
    let tmp = TempDir::new("cli");
    let key_path = tmp.path.join("oracle.key");
    let hex_key = "0123456789abcdefABCDEF01234567890123456789abcdefABCDEF0123456789\n";
    fs::write(&key_path, hex_key).expect("write key");

    let loaded = load_signing_key(&key_path).expect("load valid key");
    assert_eq!(loaded.to_bytes()[0], 0x01);

    let short_key = tmp.path.join("short.key");
    fs::write(&short_key, "abcd").expect("write short");
    assert!(matches!(
        load_signing_key(&short_key),
        Err(OracleError::InvalidHexKey(_))
    ));

    let bad_hex = tmp.path.join("bad.key");
    fs::write(&bad_hex, "z".repeat(64)).expect("write bad hex");
    assert!(matches!(
        load_signing_key(&bad_hex),
        Err(OracleError::InvalidHexKey(_))
    ));

    let cfg = parse_config_from([
        "verus-oracle",
        "--repo",
        tmp.path.to_str().expect("utf8"),
        "--propose-addr",
        &tmp.propose_addr(),
        "--tip-addr",
        &tmp.tip_addr(),
        "--key",
        key_path.to_str().expect("utf8"),
        "--mock-verus",
    ])
    .expect("parse valid args");
    assert!(cfg.mock_verus);
    assert!(cfg.verus_bin.is_none());

    assert!(matches!(
        parse_config_from(["verus-oracle", "--unknown-flag"]),
        Err(OracleError::CliArgs(_))
    ));

    // run_with_args --help exits cleanly with SUCCESS
    let stop = AtomicBool::new(true);
    assert_eq!(
        run_with_args(["verus-oracle", "--help"], &stop),
        ExitCode::SUCCESS
    );

    // run_with_args failure on invalid args
    assert_eq!(
        run_with_args(["verus-oracle", "--bad"], &stop),
        ExitCode::FAILURE
    );

    // run_with_args failure on missing key file (into_config error)
    assert_eq!(
        run_with_args(
            [
                "verus-oracle",
                "--repo",
                tmp.path.to_str().expect("utf8"),
                "--propose-addr",
                &tmp.propose_addr(),
                "--tip-addr",
                &tmp.tip_addr(),
                "--key",
                tmp.path.join("no-such.key").to_str().expect("utf8"),
                "--mock-verus",
            ],
            &stop
        ),
        ExitCode::FAILURE
    );

    // run_with_args failure on invalid tip_addr scheme
    assert_eq!(
        run_with_args(
            [
                "verus-oracle",
                "--repo",
                tmp.path.to_str().expect("utf8"),
                "--propose-addr",
                &tmp.propose_addr(),
                "--tip-addr",
                "invalid://endpoint",
                "--key",
                key_path.to_str().expect("utf8"),
                "--mock-verus",
            ],
            &stop
        ),
        ExitCode::FAILURE
    );

    // run_with_args clean start and stop against live ledgerd
    let human = key_from_seed(1);
    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("bp.ledger"),
        meta_ledger_path: tmp.path.join("meta.ledger"),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start server");

    let stop_flag = AtomicBool::new(true);
    let code = run_with_args(
        [
            "verus-oracle",
            "--repo",
            tmp.path.to_str().expect("utf8"),
            "--propose-addr",
            server.propose_addr(),
            "--tip-addr",
            server.tip_addr(),
            "--key",
            key_path.to_str().expect("utf8"),
            "--mock-verus",
        ],
        &stop_flag,
    );
    assert_eq!(code, ExitCode::SUCCESS);
    server.shutdown().expect("shutdown server");
}

#[test]
fn verify_and_submit_and_daemon_catchup() {
    let tmp = TempDir::new("daemon-catchup");
    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let (valid_commit, manifest) = init_test_repo(&repo_dir);

    let human = key_from_seed(10);
    let auditor = key_from_seed(11);
    let oracle = key_from_seed(12);
    let coordinator = key_from_seed(13);
    let worker = key_from_seed(14);

    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("bp.ledger"),
        meta_ledger_path: tmp.path.join("meta.ledger"),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start server");

    let client = LedgerClient::connect(server.propose_addr()).expect("connect client");
    let tasks = vec![
        TaskNode {
            id: "task-1".to_string(),
            target_module: "src/lib.rs".to_string(),
            depends_on: vec![],
        },
        TaskNode {
            id: "task-2".to_string(),
            target_module: "src/lib.rs".to_string(),
            depends_on: vec!["task-1".to_string()],
        },
    ];
    let (mut height, mut tip) = bootstrap_ledger_to_execution(
        &client,
        &human,
        &auditor,
        &oracle,
        &coordinator,
        manifest,
        tasks,
    );

    // Worker claims task-1 and submits proofCandidate BEFORE oracle starts (tests catch-up!)
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        500,
        Tx::LockClaim {
            task_id: "task-1".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        600,
        Tx::ProofCandidate {
            task_id: "task-1".to_string(),
            base_commit_hash: valid_commit.clone(),
            git_commit_hash: valid_commit.clone(),
        },
    );

    let config = OracleConfig {
        repo_path: repo_dir,
        propose_addr: server.propose_addr().to_string(),
        tip_addr: server.tip_addr().to_string(),
        oracle_signing_key: oracle.clone(),
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        timeout_secs: 300,
        rlimit: None,
        hooks: crate::hooks::VerificationHooks::default(),
        bench_cmd: None,
        bench_args: Vec::new(),
    };

    let daemon = OracleDaemon::start(config.clone()).expect("start oracle daemon");

    // Wait for catch-up to verify task-1 and unlock task-2 to Ready
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let ProposeResponse::StateSnapshot { tasks, .. } = client.get_state().expect("get state")
        {
            let t1 = tasks.iter().find(|t| t.id == "task-1").expect("task-1");
            let t2 = tasks.iter().find(|t| t.id == "task-2").expect("task-2");
            if t1.status == TaskStatus::Completed && t2.status == TaskStatus::Ready {
                break;
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for catch-up");
        thread::sleep(Duration::from_millis(25));
    }

    // Verify the ProofVerified artifact log blob was stored in ledgerd's BlobStore
    let blocks = client.get_blocks(0).expect("get blocks");
    let artifact_hash = blocks
        .iter()
        .find_map(|b| match b.tx {
            Tx::ProofVerified { artifact_hash, .. } => Some(artifact_hash),
            _ => None,
        })
        .expect("ProofVerified block must exist");
    let stored_log = client
        .get_blob(artifact_hash)
        .expect("artifact log blob must be retrievable");
    assert!(String::from_utf8_lossy(&stored_log).contains("mock-verus verified"));

    // Calling verify_and_submit on an already-completed task skips submission cleanly
    let skipped = verify_and_submit(&config, "task-1", &valid_commit, &valid_commit)
        .expect("skipping already-verified task must succeed");
    assert!(matches!(skipped, VerificationOutcome::Verified { .. }));

    // Unauthorized oracle key must return ProposalRejected when task is pending
    // Refresh tip & submit task-2 candidate
    let (h, t) = match client.get_state().expect("get state") {
        ProposeResponse::StateSnapshot {
            height, tip_hash, ..
        } => (height, tip_hash),
        other => panic!("unexpected {other:?}"),
    };
    height = h;
    tip = t;
    daemon.shutdown().expect("shutdown oracle");

    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        700,
        Tx::LockClaim {
            task_id: "task-2".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        800,
        Tx::ProofCandidate {
            task_id: "task-2".to_string(),
            base_commit_hash: valid_commit.clone(),
            git_commit_hash: valid_commit.clone(),
        },
    );

    let wrong_key_cfg = OracleConfig {
        oracle_signing_key: key_from_seed(99),
        ..config
    };
    let err = verify_and_submit(&wrong_key_cfg, "task-2", &valid_commit, &valid_commit)
        .expect_err("wrong oracle key must be rejected by ledgerd");
    assert!(matches!(err, OracleError::ProposalRejected(_)));

    server.shutdown().expect("shutdown server");
}

#[test]
fn git_helpers_diff_error_and_default_cargo_verus_path() {
    // 1. diff_commit error on nonexistent rev + default cargo verus_bin=None path
    let repo = TempDir::new("git-extra");
    let (base_commit, manifest) = init_test_repo(&repo.path);
    let checkout = match TempCheckout::create(&repo.path, &base_commit).expect("checkout") {
        CheckoutOutcome::Ready(co) => co,
        CheckoutOutcome::InvalidCommit(msg) => panic!("unexpected invalid commit: {msg}"),
    };
    let err = checkout
        .diff_commit("", "nonexistent-rev-0000")
        .expect_err("diff_commit on unknown rev must fail");
    assert!(matches!(err, OracleError::Git(_)));
    let err = checkout
        .diff_commit("--option-injection", &base_commit)
        .expect_err("diff_commit on flag-like base must fail");
    assert!(matches!(err, OracleError::Git(_)));
    let err = checkout
        .diff_commit("nonexistent-base-0000", &base_commit)
        .expect_err("diff_commit on unknown base rev must fail");
    assert!(matches!(err, OracleError::Git(_)));
    drop(checkout);

    // Default verus_bin: None runs `cargo verus verify -- --no-cheating` (rejects because no Cargo.toml)
    let outcome = verify_commit(&repo.path, "", &base_commit, &manifest, false, None)
        .expect("cargo invocation should return Rejected on non-cargo dir");
    assert!(matches!(outcome, VerificationOutcome::Rejected { .. }));

    // Word-boundary scanner continues past non-bounded prefix and catches spaced assume/admit calls.
    let combined_line = format!(
        "+++ b/src/lib.rs\n+my_{}1); {}false);\n+{} (true);\n+{} ();\n",
        concat!("assu", "me("),
        concat!("assu", "me("),
        concat!("assu", "me"),
        concat!("adm", "it"),
    );
    let violations = audit_diff_added_lines(&combined_line)
        .expect_err("word-bounded and spaced calls must be caught");
    assert_eq!(violations.len(), 3);

    // CAS conflict helper classification
    assert!(is_cas_conflict("CAS prev_hash mismatch: height 5"));
    assert!(is_cas_conflict("prev_hash mismatch"));
    assert!(!is_cas_conflict("unauthorized signer"));

    // Frozen spec manifest rejects a directory path where a regular file is expected.
    let dir_spec_root = TempDir::new("dir-spec-check");
    fs::create_dir_all(dir_spec_root.path.join("specs/a.rs")).expect("mkdir fake spec dir");
    let dir_manifest = vec![FileHash {
        path: "specs/a.rs".to_string(),
        blake3: [0x11; 32],
    }];
    let dir_err = check_frozen_spec_manifest(&dir_spec_root.path, &dir_manifest)
        .expect_err("directory at frozen spec path must fail");
    assert!(dir_err.contains("missing or unreadable"));

    // verify_commit_with_cmd surfaces VerusExec when verify_cmd binary does not exist.
    let missing_cmd_err = crate::verify_commit_with_cmd(
        &repo.path,
        "",
        &base_commit,
        &manifest,
        false,
        None,
        Some("nonexistent-verify-bin-xyz-999"),
        &[],
    )
    .expect_err("missing verify_cmd must fail");
    assert!(matches!(missing_cmd_err, OracleError::VerusExec(_)));

    // run_cmd_with_timeout kills hung verification commands cleanly (SEC-H5).
    let mut hung = if cfg!(windows) {
        let mut c = Command::new("ping");
        c.args(["-n", "4", "127.0.0.1"]);
        c
    } else {
        let mut c = Command::new("sleep");
        c.arg("3");
        c
    };
    let timeout_err =
        crate::audit::run_cmd_with_timeout(&mut hung, Duration::from_millis(60), "hung-verify")
            .expect_err("hung verify command must time out");
    assert!(matches!(timeout_err, OracleError::VerusExec(_)));
}

#[test]
fn daemon_live_pub0_verifies_and_rejects_and_drops_cleanly() {
    let tmp = TempDir::new("daemon-live");
    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let (valid_commit, manifest) = init_test_repo(&repo_dir);

    // Create a second commit that violates mock-verus
    fs::write(
        repo_dir.join("src").join("lib.rs"),
        format!("pub fn cheat() {{ {}false); }}\n", concat!("assu", "me(")),
    )
    .expect("write cheat");
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "cheat commit"]);
    let bad_commit = run_git(&repo_dir, &["rev-parse", "HEAD"]);

    let human = key_from_seed(20);
    let auditor = key_from_seed(21);
    let oracle = key_from_seed(22);
    let coordinator = key_from_seed(23);
    let worker = key_from_seed(24);

    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("bp.ledger"),
        meta_ledger_path: tmp.path.join("meta.ledger"),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start server");

    let client = LedgerClient::connect(server.propose_addr()).expect("connect client");
    let tasks = vec![TaskNode {
        id: "task-live".to_string(),
        target_module: "src/lib.rs".to_string(),
        depends_on: vec![],
    }];
    let (mut height, mut tip) = bootstrap_ledger_to_execution(
        &client,
        &human,
        &auditor,
        &oracle,
        &coordinator,
        manifest,
        tasks,
    );

    let daemon = OracleDaemon::start(OracleConfig {
        repo_path: repo_dir.clone(),
        propose_addr: server.propose_addr().to_string(),
        tip_addr: server.tip_addr().to_string(),
        oracle_signing_key: oracle.clone(),
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        timeout_secs: 300,
        rlimit: None,
        hooks: crate::hooks::VerificationHooks::default(),
        bench_cmd: None,
        bench_args: Vec::new(),
    })
    .expect("start live daemon");
    thread::sleep(Duration::from_millis(100));

    // Submit bad commit over Pub0 -> ProofRejected
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        500,
        Tx::LockClaim {
            task_id: "task-live".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        600,
        Tx::ProofCandidate {
            task_id: "task-live".to_string(),
            base_commit_hash: valid_commit.clone(),
            git_commit_hash: bad_commit,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let ProposeResponse::StateSnapshot {
            height: h,
            tip_hash: t,
            tasks,
            ..
        } = client.get_state().expect("get state")
        {
            let task = tasks.iter().find(|x| x.id == "task-live").expect("task");
            if task.status == TaskStatus::Ready && task.retry_count == 1 {
                height = h;
                tip = t;
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for live reject"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Submit valid commit over Pub0 -> ProofVerified
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        700,
        Tx::LockClaim {
            task_id: "task-live".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        800,
        Tx::ProofCandidate {
            task_id: "task-live".to_string(),
            base_commit_hash: valid_commit.clone(),
            git_commit_hash: valid_commit,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let ProposeResponse::StateSnapshot { tasks, .. } = client.get_state().expect("get state")
        {
            let task = tasks.iter().find(|x| x.id == "task-live").expect("task");
            if task.status == TaskStatus::Completed {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for live verify"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Drop OracleHandle directly (exercises Drop impl)
    drop(daemon);

    // Exercise run_with_args sleep loop by flipping stop flag from another thread
    let key_path = tmp.path.join("oracle.key");
    let hex_key = "11".repeat(32);
    fs::write(&key_path, hex_key).expect("write key");
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let stop_clone = std::sync::Arc::clone(&stop);
    let flipper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        stop_clone.store(true, Ordering::Release);
    });
    let code = run_with_args(
        [
            "verus-oracle",
            "--repo",
            repo_dir.to_str().expect("utf8"),
            "--propose-addr",
            server.propose_addr(),
            "--tip-addr",
            server.tip_addr(),
            "--key",
            key_path.to_str().expect("utf8"),
            "--mock-verus",
        ],
        &stop,
    );
    flipper.join().expect("join flipper");
    assert_eq!(code, ExitCode::SUCCESS);

    // Exercise daemon resilience when initial catch-up fails (invalid propose_addr)
    let bad_catchup = OracleDaemon::start(OracleConfig {
        repo_path: repo_dir.clone(),
        propose_addr: "invalid://propose".to_string(),
        tip_addr: server.tip_addr().to_string(),
        oracle_signing_key: oracle.clone(),
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        timeout_secs: 300,
        rlimit: None,
        hooks: crate::hooks::VerificationHooks::default(),
        bench_cmd: None,
        bench_args: Vec::new(),
    })
    .expect("start daemon with invalid propose_addr");
    thread::sleep(Duration::from_millis(80));
    bad_catchup.shutdown().expect("shutdown bad catchup daemon");

    server.shutdown().expect("shutdown server");
}

#[test]
fn daemon_survives_verification_errors_in_catchup_and_pub0() {
    let tmp = TempDir::new("daemon-errors");
    let human = key_from_seed(30);
    let auditor = key_from_seed(31);
    let oracle = key_from_seed(32);
    let coordinator = key_from_seed(33);
    let worker = key_from_seed(34);

    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("bp.ledger"),
        meta_ledger_path: tmp.path.join("meta.ledger"),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start server");

    let client = LedgerClient::connect(server.propose_addr()).expect("connect");
    let tasks = vec![
        TaskNode {
            id: "err-1".to_string(),
            target_module: "src/a.rs".to_string(),
            depends_on: vec![],
        },
        TaskNode {
            id: "err-2".to_string(),
            target_module: "src/b.rs".to_string(),
            depends_on: vec![],
        },
    ];
    let (mut height, mut tip) = bootstrap_ledger_to_execution(
        &client,
        &human,
        &auditor,
        &oracle,
        &coordinator,
        vec![],
        tasks,
    );

    // Put err-1 in PendingVerification before daemon starts with missing repo_path
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        500,
        Tx::LockClaim {
            task_id: "err-1".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        510,
        Tx::ProofCandidate {
            task_id: "err-1".to_string(),
            base_commit_hash: "0000000000000000".to_string(),
            git_commit_hash: "0123456789abcdef".to_string(),
        },
    );

    let daemon = OracleDaemon::start(OracleConfig {
        repo_path: tmp.path.join("missing-repo"),
        propose_addr: server.propose_addr().to_string(),
        tip_addr: server.tip_addr().to_string(),
        oracle_signing_key: oracle,
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        timeout_secs: 300,
        rlimit: None,
        hooks: crate::hooks::VerificationHooks::default(),
        bench_cmd: None,
        bench_args: Vec::new(),
    })
    .expect("start daemon with missing repo");
    thread::sleep(Duration::from_millis(500));

    // Also trigger live Pub0 ProofCandidate error on err-2
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        600,
        Tx::LockClaim {
            task_id: "err-2".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        610,
        Tx::ProofCandidate {
            task_id: "err-2".to_string(),
            base_commit_hash: "0000000000000000".to_string(),
            git_commit_hash: "fedcba9876543210".to_string(),
        },
    );
    thread::sleep(Duration::from_millis(500));

    daemon.shutdown().expect("shutdown error daemon");
    server.shutdown().expect("shutdown server");
}

#[test]
fn cas_retry_and_unexpected_response_handling() {
    let key = key_from_seed(40);
    let outcome = VerificationOutcome::Verified {
        artifact_hash: [0x55; 32],
        log_bytes: b"verified".to_vec(),
        metrics: None,
    };

    let make_snapshot = |height: u64, tip: [u8; 32]| ProposeResponse::StateSnapshot {
        phase: ledger_core::WorkflowPhase::AutonomousExecution,
        height,
        tip_hash: tip,
        genesis_block_hash: None,
        blueprint_manifest_hash: None,
        tasks: vec![ledger_core::TaskState {
            id: "t-cas".to_string(),
            target_module: "src/lib.rs".to_string(),
            depends_on: vec![],
            status: TaskStatus::PendingVerification,
            locked_by: Some([1u8; 16]),
            lease_until_ns: Some(9_999_999),
            pending_base_commit: Some("000base".to_string()),
            pending_commit: Some("abc123".to_string()),
            retry_count: 0,
        }],
        swarm_board: vec![],
        frozen_spec_manifest: vec![],
    };

    // 1. Unexpected response in extract_state_snapshot
    let err = extract_state_snapshot(ProposeResponse::Blocks { blocks: vec![] })
        .err()
        .expect("non-snapshot must fail");
    assert!(matches!(err, OracleError::UnexpectedResponse(_)));

    // 2. CAS conflict on attempt 1, Ack on attempt 2
    let attempts = std::cell::Cell::new(0usize);
    submit_verdict_with_ops(
        &key,
        "t-cas",
        "abc123",
        &outcome,
        || {
            let n = attempts.get();
            Ok(make_snapshot(5 + n as u64, [n as u8; 32]))
        },
        |_prev, _blk| {
            let next = attempts.get() + 1;
            attempts.set(next);
            if next == 1 {
                Ok(ProposeResponse::Rejected {
                    reason: "CAS prev_hash mismatch: tip moved".to_string(),
                })
            } else {
                Ok(ProposeResponse::Ack {
                    height: 6,
                    block_hash: [0xaa; 32],
                })
            }
        },
    )
    .expect("CAS retry must succeed on second attempt");
    assert_eq!(attempts.get(), 2);

    // 3. Exhausted CAS retries
    let err = submit_verdict_with_ops(
        &key,
        "t-cas",
        "abc123",
        &outcome,
        || Ok(make_snapshot(10, [1u8; 32])),
        |_prev, _blk| {
            Ok(ProposeResponse::Rejected {
                reason: "CAS prev_hash mismatch".to_string(),
            })
        },
    )
    .expect_err("exhausted CAS retries must return error");
    assert!(matches!(
        err,
        OracleError::CasRetriesExhausted { attempts: 16 }
    ));

    // 4. Unexpected response from propose_block
    let err = submit_verdict_with_ops(
        &key,
        "t-cas",
        "abc123",
        &outcome,
        || Ok(make_snapshot(10, [1u8; 32])),
        |_prev, _blk| Ok(ProposeResponse::Blocks { blocks: vec![] }),
    )
    .expect_err("unexpected propose_block response must fail");
    assert!(matches!(err, OracleError::UnexpectedResponse(_)));
}

#[test]
fn hardened_manifest_wiring_mutation_rejected_and_stored_in_blob_store() {
    let tmp = TempDir::new("wiring-freeze");
    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let (base_commit, mut manifest) = init_test_repo(&repo_dir);

    // Freeze wiring files Cargo.toml and src/lib.rs alongside specs/core.rs
    let cargo_bytes = b"[package]\nname = \"target\"\nversion = \"0.1.0\"\n";
    let lib_bytes = b"pub fn add(a: u64, b: u64) -> u64 { a.wrapping_add(b) }\n";
    fs::write(repo_dir.join("Cargo.toml"), cargo_bytes).expect("write Cargo.toml");
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "add Cargo.toml"]);
    let wired_base = run_git(&repo_dir, &["rev-parse", "HEAD"]);
    manifest.push(FileHash {
        path: "Cargo.toml".to_string(),
        blake3: *blake3::hash(cargo_bytes).as_bytes(),
    });
    manifest.push(FileHash {
        path: "src/lib.rs".to_string(),
        blake3: *blake3::hash(lib_bytes).as_bytes(),
    });

    // Worker mutates frozen Cargo.toml
    fs::write(
        repo_dir.join("Cargo.toml"),
        b"[package]\nname = \"tampered\"\nversion = \"0.1.0\"\n",
    )
    .expect("mutate Cargo.toml");
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "mutate Cargo.toml"]);
    let bad_cargo_commit = run_git(&repo_dir, &["rev-parse", "HEAD"]);

    let human = key_from_seed(50);
    let auditor = key_from_seed(51);
    let oracle = key_from_seed(52);
    let coordinator = key_from_seed(53);
    let worker = key_from_seed(54);

    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("bp.ledger"),
        meta_ledger_path: tmp.path.join("meta.ledger"),
        blobs_dir: Some(tmp.path.join("blobs")),
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start server");

    let client = LedgerClient::connect(server.propose_addr()).expect("connect client");
    let tasks = vec![TaskNode {
        id: "task-wiring".to_string(),
        target_module: "src/impl.rs".to_string(),
        depends_on: vec![],
    }];
    let (mut height, mut tip) = bootstrap_ledger_to_execution(
        &client,
        &human,
        &auditor,
        &oracle,
        &coordinator,
        manifest,
        tasks,
    );

    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        500,
        Tx::LockClaim {
            task_id: "task-wiring".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_and_ack(
        &client,
        &worker,
        &mut height,
        &mut tip,
        600,
        Tx::ProofCandidate {
            task_id: "task-wiring".to_string(),
            base_commit_hash: wired_base.clone(),
            git_commit_hash: bad_cargo_commit.clone(),
        },
    );

    let config = OracleConfig {
        repo_path: repo_dir,
        propose_addr: server.propose_addr().to_string(),
        tip_addr: server.tip_addr().to_string(),
        oracle_signing_key: oracle,
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        timeout_secs: 300,
        rlimit: None,
        hooks: crate::hooks::VerificationHooks::default(),
        bench_cmd: None,
        bench_args: Vec::new(),
    };

    let outcome = verify_and_submit(&config, "task-wiring", &wired_base, &bad_cargo_commit)
        .expect("verify_and_submit must succeed");
    let error_log_hash = match outcome {
        VerificationOutcome::Rejected {
            reason,
            error_log_hash,
            ..
        } => {
            assert!(reason.contains("Cargo.toml"));
            error_log_hash
        }
        other => panic!("expected Rejected, got {other:?}"),
    };

    let stored = String::from_utf8(
        client
            .get_blob(error_log_hash)
            .expect("rejection blob must be stored in BlobStore"),
    )
    .expect("utf8 rejection log");
    assert!(stored.contains("frozen spec hash mismatch"));
    assert!(stored.contains("Cargo.toml"));
    assert_ne!(base_commit, bad_cargo_commit);

    server.shutdown().expect("shutdown server");
}

#[test]
fn custom_verify_cmd_verifies_and_rejects_and_parses_cli_args() {
    let dir = TempDir::new("custom-verify-cmd");
    let repo = dir.path.join("repo");
    fs::create_dir_all(&repo).expect("create repo dir");
    let (base_commit, manifest) = init_test_repo(&repo);

    fs::write(repo.join("src/extra.rs"), "pub fn ok() -> bool { true }\n").expect("write");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "add extra"]);
    let commit = run_git(&repo, &["rev-parse", "HEAD"]);

    let (pass_prog, pass_args) = if cfg!(windows) {
        (
            "cmd",
            vec!["/C".to_string(), "echo custom-check-passed".to_string()],
        )
    } else {
        (
            "sh",
            vec!["-c".to_string(), "echo custom-check-passed".to_string()],
        )
    };
    let pass_outcome = crate::pipeline::verify_commit_with_cmd(
        &repo,
        &base_commit,
        &commit,
        &manifest,
        false,
        None,
        Some(pass_prog),
        &pass_args,
    )
    .expect("pass verify_cmd");
    assert!(matches!(pass_outcome, VerificationOutcome::Verified { .. }));
    assert!(String::from_utf8_lossy(pass_outcome.log_bytes()).contains("custom-check-passed"));

    let (fail_prog, fail_args) = if cfg!(windows) {
        (
            "cmd",
            vec![
                "/C".to_string(),
                "echo compliance-violation 1>&2 && exit /b 1".to_string(),
            ],
        )
    } else {
        (
            "sh",
            vec![
                "-c".to_string(),
                "echo compliance-violation >&2; exit 1".to_string(),
            ],
        )
    };
    let fail_outcome = crate::pipeline::verify_commit_with_cmd(
        &repo,
        &base_commit,
        &commit,
        &manifest,
        false,
        None,
        Some(fail_prog),
        &fail_args,
    )
    .expect("fail verify_cmd");
    match fail_outcome {
        VerificationOutcome::Rejected { reason, .. } => {
            assert!(reason.contains("compliance-violation"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }

    // CLI parsing for --verify-cmd and --verify-arg
    let key_path = dir.path.join("oracle.key");
    let key_hex: String = key_from_seed(9)
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(&key_path, key_hex).expect("write key");
    let parsed = crate::cli::parse_config_from([
        "verus-oracle",
        "--repo",
        repo.to_str().expect("repo"),
        "--propose-addr",
        "tcp://127.0.0.1:7100",
        "--tip-addr",
        "tcp://127.0.0.1:7101",
        "--key",
        key_path.to_str().expect("key"),
        "--verify-cmd",
        "pytest",
        "--verify-arg",
        "-q",
    ])
    .expect("parse verify-cmd");
    assert_eq!(parsed.verify_cmd.as_deref(), Some("pytest"));
    assert_eq!(parsed.verify_args, vec!["-q".to_string()]);
}

#[test]
fn cli_rejects_zero_timeout_and_zero_rlimit_and_parses_hooks_and_bench() {
    let tmp = TempDir::new("hooks-cli");
    let key_path = tmp.path.join("oracle.key");
    fs::write(&key_path, "07".repeat(32)).expect("write key");
    let base_args = [
        "verus-oracle",
        "--repo",
        tmp.path.to_str().expect("repo"),
        "--propose-addr",
        "tcp://127.0.0.1:7100",
        "--tip-addr",
        "tcp://127.0.0.1:7101",
        "--key",
        key_path.to_str().expect("key"),
    ];

    let mut zero_to = base_args.to_vec();
    zero_to.extend(["--timeout-secs", "0"]);
    assert!(matches!(
        parse_config_from(zero_to),
        Err(OracleError::CliArgs(_))
    ));

    let mut zero_rl = base_args.to_vec();
    zero_rl.extend(["--rlimit", "0"]);
    assert!(matches!(
        parse_config_from(zero_rl),
        Err(OracleError::CliArgs(_))
    ));

    let mut full = base_args.to_vec();
    full.extend([
        "--timeout-secs",
        "45",
        "--rlimit",
        "250000",
        "--holdout-cmd",
        "h-cmd",
        "--holdout-arg",
        "-x",
        "--vacuity-cmd",
        "v-cmd",
        "--vacuity-arg",
        "-y",
        "--mutation-cmd",
        "m-cmd",
        "--mutation-arg",
        "-z",
        "--bench-cmd",
        "b-cmd",
        "--bench-arg",
        "--json",
    ]);
    let cfg = parse_config_from(full).expect("parse full config");
    assert_eq!(cfg.timeout_secs, 45);
    assert_eq!(cfg.rlimit, Some(250_000));
    assert_eq!(cfg.hooks.configured_hooks().len(), 3);
    assert_eq!(cfg.bench_cmd.as_deref(), Some("b-cmd"));
    assert_eq!(cfg.bench_args, vec!["--json".to_string()]);
}

#[test]
fn hooks_bench_and_verify_commit_with_options_cover_pass_and_fail_paths() {
    let tmp = TempDir::new("hooks-bench");
    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    let (commit, manifest) = init_test_repo(&repo_dir);

    let make_script = |name: &str, body_win: &str, body_unix: &str| -> (String, Vec<String>) {
        if cfg!(windows) {
            let p = tmp.path.join(format!("{name}.cmd"));
            fs::write(&p, format!("@echo off\r\n{body_win}\r\n")).expect("write cmd");
            (
                "cmd".to_string(),
                vec!["/C".to_string(), p.to_string_lossy().into_owned()],
            )
        } else {
            let p = tmp.path.join(format!("{name}.sh"));
            fs::write(&p, format!("#!/bin/sh\n{body_unix}\n")).expect("write sh");
            ("sh".to_string(), vec![p.to_string_lossy().into_owned()])
        }
    };

    let ok_hook = make_script(
        "ok",
        "echo hook-ok-%AXIOM_SOLVER_RLIMIT%",
        "echo hook-ok-$AXIOM_SOLVER_RLIMIT",
    );
    let fail_hook = make_script(
        "fail",
        "echo hook-err 1>&2\r\nexit /B 1",
        "echo hook-err >&2; exit 1",
    );
    let fail_quiet = make_script("fail_quiet", "exit /B 2", "exit 2");
    let bench_ok = make_script(
        "bench_ok",
        "echo {\"cycles\":1234,\"allocations\":2,\"wall_ms\":9,\"rlimit\":777,\"solver_version\":\"z3\"}",
        "echo '{\"cycles\":1234,\"allocations\":2,\"wall_ms\":9,\"rlimit\":777,\"solver_version\":\"z3\"}'",
    );
    let bench_bad = make_script("bench_bad", "echo not-json", "echo not-json");

    let verified = crate::pipeline::verify_commit_with_options(
        &repo_dir,
        &commit,
        &commit,
        &manifest,
        true,
        &crate::pipeline::VerifyOptions {
            timeout_secs: Some(30),
            rlimit: Some(500),
            hooks: crate::hooks::VerificationHooks {
                holdout: Some(ok_hook.clone()),
                vacuity: Some(ok_hook.clone()),
                mutation: Some(ok_hook.clone()),
            },
            bench_cmd: Some(bench_ok.0.clone()),
            bench_args: bench_ok.1.clone(),
            ..Default::default()
        },
    )
    .expect("verify with hooks and bench");
    match verified {
        VerificationOutcome::Verified {
            metrics: Some(m),
            log_bytes,
            ..
        } => {
            assert_eq!(m.cycles, 1234);
            assert_eq!(m.allocations, 2);
            assert_eq!(m.wall_ms, 9);
            assert_eq!(m.rlimit, Some(777));
            assert_eq!(m.solver_version.as_deref(), Some("z3"));
            assert!(String::from_utf8_lossy(&log_bytes).contains("hook-ok-500"));
        }
        other => panic!("expected Verified with metrics, got {other:?}"),
    }

    // Hook failure rejects commit cleanly.
    let hook_rej = crate::pipeline::verify_commit_with_options(
        &repo_dir,
        &commit,
        &commit,
        &manifest,
        true,
        &crate::pipeline::VerifyOptions {
            hooks: crate::hooks::VerificationHooks {
                holdout: Some(fail_hook),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .expect("hook failure");
    assert!(matches!(hook_rej, VerificationOutcome::Rejected { .. }));

    let quiet_rej = crate::hooks::run_verification_hooks(
        &repo_dir,
        &crate::hooks::VerificationHooks {
            vacuity: Some(fail_quiet.clone()),
            ..Default::default()
        },
        Duration::from_secs(10),
        None,
    )
    .expect("quiet hook fail");
    assert!(matches!(
        quiet_rej,
        crate::hooks::HooksOutcome::Failed { .. }
    ));

    // Benchmark failure rejects commit cleanly.
    let bench_rej = crate::pipeline::verify_commit_with_options(
        &repo_dir,
        &commit,
        &commit,
        &manifest,
        true,
        &crate::pipeline::VerifyOptions {
            bench_cmd: Some(bench_bad.0),
            bench_args: bench_bad.1,
            ..Default::default()
        },
    )
    .expect("bench failure");
    assert!(matches!(bench_rej, VerificationOutcome::Rejected { .. }));

    // Bench command non-zero exit returns OracleError.
    assert!(crate::bench::run_benchmark_cmd(
        &repo_dir,
        &fail_quiet.0,
        &fail_quiet.1,
        Duration::from_secs(10),
        None,
    )
    .is_err());

    // Zero timeout_secs rejected.
    assert!(matches!(
        crate::pipeline::verify_commit_with_options(
            &repo_dir,
            &commit,
            &commit,
            &manifest,
            true,
            &crate::pipeline::VerifyOptions {
                timeout_secs: Some(0),
                ..Default::default()
            },
        ),
        Err(OracleError::CliArgs(_))
    ));

    // Metrics JSON parser edge cases.
    assert!(crate::bench::parse_oracle_metrics_json("[]", None).is_err());
    assert!(crate::bench::parse_oracle_metrics_json("{\"bad\"}", None).is_err());
    assert!(crate::bench::parse_oracle_metrics_json("{\"unknown\":1}", None).is_err());
    assert!(
        crate::bench::parse_oracle_metrics_json("{\"cycles\":1,\"allocations\":2}", None).is_err()
    );
    assert!(crate::bench::parse_oracle_metrics_json(
        "{\"cycles\":\"x\",\"allocations\":2,\"wall_ms\":1}",
        None
    )
    .is_err());
    assert!(crate::bench::parse_oracle_metrics_json(
        "{\"cycles\":1,\"allocations\":2,\"wall_ms\":3,\"rlimit\":null,\"solver_version\":null}",
        Some(9)
    )
    .expect("nulls")
    .rlimit
    .is_none());
    assert!(crate::bench::parse_oracle_metrics_json("{\"cycles\":1,\"unterminated", None).is_err());
    assert!(crate::bench::parse_oracle_metrics_json("{cycles:1}", None).is_err());
    assert!(crate::bench::parse_oracle_metrics_json("{\"cycles\":1,\"wall_ms\":3}", None).is_err());
    assert!(
        crate::bench::parse_oracle_metrics_json("{\"allocations\":2,\"wall_ms\":3}", None).is_err()
    );
    let escaped = crate::bench::parse_oracle_metrics_json(
        "{\"cycles\":1,\"allocations\":2,\"wall_ms\":3,\"solver_version\":\"z3 \\\"4\\\"\"}",
        Some(9),
    )
    .expect("escaped");
    assert_eq!(escaped.rlimit, Some(9));
    assert!(escaped.solver_version.is_some());
    let bench_err_stderr = make_script(
        "bench_err",
        "echo bad-bench 1>&2\r\nexit /B 1",
        "echo bad-bench >&2; exit 1",
    );
    assert!(crate::bench::run_benchmark_cmd(
        &repo_dir,
        &bench_err_stderr.0,
        &bench_err_stderr.1,
        Duration::from_secs(10),
        Some(500),
    )
    .is_err());

    // Also exercise build_verdict_tx via pipeline with metrics present.
    let propose_addr = tmp.propose_addr();
    let tip_addr = tmp.tip_addr();
    let human = key_from_seed(11);
    let auditor = key_from_seed(12);
    let oracle = key_from_seed(13);
    let coord = key_from_seed(14);
    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("metrics.ledger"),
        meta_ledger_path: tmp.path.join("metrics-meta.ledger"),
        blobs_dir: Some(tmp.path.join("metrics-blobs")),
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start server");
    let client = LedgerClient::connect(&propose_addr).expect("connect");
    let submit = |key: &SigningKey, tx: Tx| {
        let (h, tip) = match client.get_state().expect("state") {
            ProposeResponse::StateSnapshot {
                height, tip_hash, ..
            } => (height, tip_hash),
            other => panic!("unexpected {other:?}"),
        };
        let blk = sign_block(key, h, tip, 1_000 + h as i64, tx).expect("sign");
        assert!(matches!(
            client.propose_block(tip, blk).expect("propose"),
            ProposeResponse::Ack { .. }
        ));
    };
    submit(
        &human,
        Tx::IntentSubmitted {
            instructions_hash: [1u8; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coord.verifying_key().to_bytes(),
        },
    );
    submit(
        &auditor,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: ledger_core::compute_blueprint_manifest_hash(&manifest),
            audit_report_hash: [2u8; 32],
        },
    );
    submit(
        &human,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: manifest.clone(),
        },
    );
    submit(
        &human,
        Tx::DagConfirmed {
            tasks: vec![ledger_proto::TaskNode {
                id: "t-bench".to_string(),
                target_module: "src/lib.rs".to_string(),
                depends_on: Vec::new(),
            }],
        },
    );
    submit(
        &key_from_seed(15),
        Tx::LockClaim {
            task_id: "t-bench".to_string(),
            lease_until_ns: 1_000_000_000,
        },
    );
    submit(
        &key_from_seed(15),
        Tx::ProofCandidate {
            task_id: "t-bench".to_string(),
            base_commit_hash: commit.clone(),
            git_commit_hash: commit.clone(),
        },
    );
    let metrics_cfg = OracleConfig {
        repo_path: repo_dir.clone(),
        propose_addr,
        tip_addr,
        oracle_signing_key: oracle,
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        timeout_secs: 30,
        rlimit: Some(500),
        hooks: crate::hooks::VerificationHooks {
            holdout: Some(ok_hook),
            ..Default::default()
        },
        bench_cmd: Some(bench_ok.0),
        bench_args: bench_ok.1,
    };
    let submit_outcome = verify_and_submit(&metrics_cfg, "t-bench", &commit, &commit)
        .expect("verify_and_submit with metrics");
    assert!(matches!(
        submit_outcome,
        VerificationOutcome::Verified {
            metrics: Some(_),
            ..
        }
    ));
    let blocks = client.get_blocks(0).expect("get blocks");
    assert!(blocks.iter().any(|b| matches!(
        &b.tx,
        Tx::ProofVerifiedWithMetrics { task_id, metrics, .. }
            if task_id == "t-bench" && metrics.cycles == 1234
    )));
    server.shutdown().expect("shutdown server");
}
