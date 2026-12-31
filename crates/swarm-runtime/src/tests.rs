use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ledger_core::{BoardEntry, TaskState, TaskStatus, WorkflowPhase};
use ledger_proto::{
    agent_uuid_from_pubkey, sign_block, Block, BoardPostKind, FileHash, SigningKey, TaskNode, Tx,
};
use ledgerd::{LedgerClient, ProposeResponse, SequencerConfig, SequencerServer, ServerHandle};

use crate::cli::{parse_config_from, run_with_args};
use crate::coordinator::{
    action_still_applicable, plan_coordinator_actions, run_coordinator_cycle, Coordinator,
    CoordinatorConfig, DEFAULT_ESCALATION_THRESHOLD, DEFAULT_SPLIT_THRESHOLD,
};
use crate::error::SwarmError;
use crate::executor::{
    CommandWorkerExecutor, MockWorkerExecutor, TaskExecutionContext, TaskOutput, WorkerExecutor,
};
use crate::rpc::{
    current_timestamp_ns, extract_state_snapshot, fetch_state_snapshot, generate_ephemeral_keypair,
    load_signing_key, propose_tx_with_ops, timestamp_ns_from_system_time, CasOutcome,
    StateSnapshot,
};
use crate::worker::{
    collect_parent_handoffs, collect_verified_parent_commits, integration_branch_name,
    is_post_execution_phase, prepare_task_worktree, WorkerPool, WorkerPoolConfig,
};
use crate::worktree::{
    ensure_integration_branch, merge_commit_into_branch, resolve_ref, sanitize_task_id,
    WorktreeManager,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("swarm-runtime-unit-{pid}-{seq}-{label}"));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn unique_ipc_addrs(label: &str) -> (String, String) {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    (
        format!("ipc:///tmp/verus-swarm-unit-{pid}-{seq}-{label}-propose.ipc"),
        format!("ipc:///tmp/verus-swarm-unit-{pid}-{seq}-{label}-tip.ipc"),
    )
}

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn write_hex_key(path: &Path, key: &SigningKey) {
    let hex: String = key
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    fs::write(path, hex).expect("write hex key");
}

fn init_test_git_repo(dir: &Path) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("init")
        .status()
        .expect("git init");
    assert!(status.success(), "git init must succeed");

    fs::create_dir_all(dir.join("specs")).expect("create specs dir");
    fs::write(
        dir.join("specs/core.rs"),
        "pub fn spec_ok() -> bool { true }\n",
    )
    .expect("write spec");

    let add = Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("add")
        .arg("-A")
        .status()
        .expect("git add");
    assert!(add.success(), "git add must succeed");

    let commit = Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("-c")
        .arg("user.name=test")
        .arg("-c")
        .arg("user.email=test@example.com")
        .arg("commit")
        .arg("-m")
        .arg("initial")
        .status()
        .expect("git commit");
    assert!(commit.success(), "git commit must succeed");
}

struct TestKeys {
    human: SigningKey,
    auditor: SigningKey,
    oracle: SigningKey,
    coordinator: SigningKey,
}

impl TestKeys {
    fn from_base(base: u8) -> Self {
        Self {
            human: key_from_seed(base),
            auditor: key_from_seed(base + 1),
            oracle: key_from_seed(base + 2),
            coordinator: key_from_seed(base + 3),
        }
    }
}

fn start_sequencer_at_autonomous(
    dir: &Path,
    label: &str,
    keys: &TestKeys,
    tasks: Vec<TaskNode>,
    frozen_specs: Vec<FileHash>,
) -> (ServerHandle, LedgerClient) {
    let (propose_addr, tip_addr) = unique_ipc_addrs(label);
    let server = SequencerServer::start(SequencerConfig {
        ledger_path: dir.join("test.ledger"),
        meta_ledger_path: dir.join("meta.ledger"),
        blobs_dir: None,
        human_root_pubkey: keys.human.verifying_key().to_bytes(),
        propose_addr: propose_addr.clone(),
        tip_addr,
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start sequencer");

    let client = LedgerClient::connect(&propose_addr).expect("connect client");

    let submit = |key: &SigningKey, tx: Tx| {
        let snap = fetch_state_snapshot(&client).expect("get state");
        let now = current_timestamp_ns().expect("clock");
        let block = sign_block(key, snap.height, snap.tip_hash, now, tx).expect("sign block");
        match client.propose_block(snap.tip_hash, block).expect("propose") {
            ProposeResponse::Ack { .. } => {}
            other => panic!("expected Ack, got {other:?}"),
        }
    };

    submit(
        &keys.human,
        Tx::IntentSubmitted {
            instructions_hash: [0x11; 32],
            external_auditor_pubkey: keys.auditor.verifying_key().to_bytes(),
            oracle_pubkey: keys.oracle.verifying_key().to_bytes(),
            coordinator_pubkey: keys.coordinator.verifying_key().to_bytes(),
        },
    );
    submit(
        &keys.auditor,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: ledger_core::compute_blueprint_manifest_hash(&frozen_specs),
            audit_report_hash: [0x33; 32],
        },
    );
    submit(
        &keys.human,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: frozen_specs,
        },
    );
    submit(&keys.human, Tx::DagConfirmed { tasks });

    (server, client)
}

#[test]
fn sanitize_task_id_and_worktree_lifecycle() {
    assert_eq!(sanitize_task_id("task/a:1"), "task_a_1");
    assert_eq!(sanitize_task_id(""), "task");
    assert_eq!(sanitize_task_id("task-b_2"), "task-b_2");

    let tmp = TempTestDir::new("worktree");
    init_test_git_repo(&tmp.path);

    let manager = WorktreeManager::new(tmp.path.clone());
    assert_eq!(manager.repo_path(), tmp.path.as_path());

    let wt = manager.create_worktree("task/a").expect("create worktree");
    let wt_path = wt.path().to_path_buf();
    assert!(wt_path.exists());
    assert!(wt_path.ends_with("wt-task_a"));

    fs::write(wt_path.join("hello.txt"), "hello world\n").expect("write file");
    let commit_hash = wt.commit_all("test commit").expect("commit");
    assert_eq!(commit_hash.len(), 40);

    // Explicit cleanup removes directory.
    wt.cleanup().expect("cleanup worktree");
    assert!(!wt_path.exists());

    // Creating again and dropping cleans up via Drop.
    let wt2 = manager
        .create_worktree("task-drop")
        .expect("create second worktree");
    let wt2_path = wt2.path().to_path_buf();
    assert!(wt2_path.exists());
    drop(wt2);
    assert!(!wt2_path.exists());

    // Pre-existing leftover directory is cleaned and replaced cleanly.
    let stale_path = manager.worktree_path_for("task-stale");
    fs::create_dir_all(&stale_path).expect("create stale dir");
    fs::write(stale_path.join("junk.txt"), "stale").expect("write stale file");
    let wt3 = manager
        .create_worktree("task-stale")
        .expect("recreate over stale");
    assert!(wt3.path().join("specs/core.rs").exists());
    wt3.cleanup().expect("cleanup stale replacement");

    // Non-git directory fails cleanly with SwarmError::Git.
    let non_git = TempTestDir::new("non-git");
    let bad_mgr = WorktreeManager::new(non_git.path.clone());
    assert!(matches!(
        bad_mgr.create_worktree("t1"),
        Err(SwarmError::Git(_))
    ));
}

#[test]
fn integration_branch_and_diamond_merge_work_without_touching_main_tree() {
    let tmp = TempTestDir::new("diamond-merge");
    init_test_git_repo(&tmp.path);

    let initial_head = resolve_ref(&tmp.path, "HEAD").expect("resolve HEAD");
    assert_eq!(initial_head.len(), 40);

    let branch = "swarm/abcdef012345";
    let created = ensure_integration_branch(&tmp.path, branch).expect("create integration branch");
    assert_eq!(created, initial_head);
    // Idempotent when branch already exists.
    let existing =
        ensure_integration_branch(&tmp.path, branch).expect("idempotent integration branch");
    assert_eq!(existing, initial_head);

    let manager = WorktreeManager::new(tmp.path.clone());
    assert_eq!(
        manager
            .ensure_integration_branch(branch)
            .expect("manager ensure"),
        initial_head
    );

    // Parallel workers branch from integration branch and commit disjoint files.
    let wt_b = manager
        .create_worktree_from("task_b", branch)
        .expect("wt_b");
    assert_eq!(wt_b.base_commit_hash(), initial_head);
    fs::write(wt_b.path().join("file_b.rs"), "pub fn b() -> u32 { 1 }\n").expect("write b");
    let commit_b = wt_b.commit_all("task_b commit").expect("commit b");

    let wt_c = manager
        .create_worktree_from("task_c", branch)
        .expect("wt_c");
    assert_eq!(wt_c.base_commit_hash(), initial_head);
    fs::write(wt_c.path().join("file_c.rs"), "pub fn c() -> u32 { 2 }\n").expect("write c");
    let commit_c = wt_c.commit_all("task_c commit").expect("commit c");

    // First merge fast-forwards the integration branch.
    let after_b = manager
        .merge_commit_into_branch(branch, &commit_b)
        .expect("ff merge b");
    assert_eq!(after_b, commit_b);
    // Merging commit_b again is a no-op (already ancestor).
    let after_b_again =
        merge_commit_into_branch(&tmp.path, branch, &commit_b).expect("idempotent merge b");
    assert_eq!(after_b_again, commit_b);

    // Second merge diverges from commit_b and creates a --no-ff merge commit.
    let after_c = manager
        .merge_commit_into_branch(branch, &commit_c)
        .expect("no-ff merge c");
    assert_ne!(after_c, commit_b);
    assert_ne!(after_c, commit_c);
    assert_eq!(
        resolve_ref(&tmp.path, branch).expect("resolve merged branch"),
        after_c
    );

    // Downstream worktree created from integration branch sees BOTH files on disk.
    let wt_d = manager
        .create_worktree_from("task_d", branch)
        .expect("wt_d");
    assert_eq!(wt_d.base_commit_hash(), after_c);
    assert!(wt_d.path().join("file_b.rs").exists());
    assert!(wt_d.path().join("file_c.rs").exists());

    // Main working tree was never mutated by integration merges.
    assert!(!tmp.path.join("file_b.rs").exists());
    assert!(!tmp.path.join("file_c.rs").exists());

    // Invalid ref/commit fails cleanly.
    assert!(matches!(
        merge_commit_into_branch(
            &tmp.path,
            branch,
            "0000000000000000000000000000000000000000"
        ),
        Err(SwarmError::Git(_))
    ));

    // Conflicting merge fails cleanly with SwarmError::MergeConflict and removes the temporary merge worktree.
    let wt_conflict = manager
        .create_worktree_from("task_conflict", &initial_head)
        .expect("wt_conflict");
    fs::write(
        wt_conflict.path().join("file_b.rs"),
        "pub fn b() -> u32 { 999 }\n",
    )
    .expect("write conflicting file_b");
    let conflict_commit = wt_conflict
        .commit_all("conflicting file_b")
        .expect("commit conflict");
    assert!(matches!(
        manager.merge_commit_into_branch(branch, &conflict_commit),
        Err(SwarmError::MergeConflict { .. })
    ));
    let remaining_merge_wts: Vec<_> = fs::read_dir(tmp.path.join(".worktrees"))
        .expect("read .worktrees")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("wt-merge-"))
        .collect();
    assert!(
        remaining_merge_wts.is_empty(),
        "failed merge must clean up temporary merge worktree"
    );

    wt_conflict.cleanup().expect("cleanup conflict");
    wt_b.cleanup().expect("cleanup b");
    wt_c.cleanup().expect("cleanup c");
    wt_d.cleanup().expect("cleanup d");

    // prepare_task_worktree falls back cleanly to HEAD when no integration branch is configured.
    let wt_fallback =
        prepare_task_worktree(&manager, "task_fallback", &[], None, || Ok(Vec::new()))
            .expect("fallback worktree");
    assert_eq!(wt_fallback.base_commit_hash(), initial_head);
    wt_fallback.cleanup().expect("cleanup fallback");
}

#[test]
fn mock_and_command_executors_work_and_report_failures() {
    let tmp = TempTestDir::new("executor");
    init_test_git_repo(&tmp.path);
    let manager = WorktreeManager::new(tmp.path.clone());

    let wt = manager.create_worktree("task_x").expect("create wt");
    let ctx = TaskExecutionContext {
        task_id: "task_x".to_string(),
        target_module: "crates::mod_x".to_string(),
        worktree_path: wt.path().to_path_buf(),
        parent_handoffs: vec![BoardEntry {
            height: 5,
            timestamp_ns: 100,
            signer_uuid: [1u8; 16],
            task_id: "task_prev".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: [2u8; 32],
        }],
        parent_handoff_blobs: vec![b"handoff:task=task_prev".to_vec()],
        intent_text: None,
        last_rejection_log: None,
    };

    let mock_exec = MockWorkerExecutor::new();
    let output = mock_exec.execute(&ctx).expect("mock execute");
    assert_eq!(output.git_commit_hash.len(), 40);
    let payload_str = String::from_utf8(output.handoff_payload).expect("utf8");
    assert!(payload_str.contains("task=task_x"));
    assert!(payload_str.contains("task_prev@5"));

    // CommandWorkerExecutor success path (using `git --version` which exists everywhere).
    let cmd_ok = CommandWorkerExecutor::new("git".to_string(), vec!["--version".to_string()]);
    let cmd_out = cmd_ok.execute(&ctx).expect("command executor ok");
    assert_eq!(cmd_out.git_commit_hash.len(), 40);
    assert!(!cmd_out.handoff_payload.is_empty());

    // CommandWorkerExecutor empty stdout fallback (`git diff` produces empty stdout on clean tree).
    let cmd_empty = CommandWorkerExecutor::new("git".to_string(), vec!["diff".to_string()]);
    let empty_out = cmd_empty
        .execute(&ctx)
        .expect("command executor empty stdout");
    assert!(String::from_utf8(empty_out.handoff_payload)
        .expect("utf8")
        .starts_with("handoff:task=task_x;commit="));

    // CommandWorkerExecutor non-zero exit path.
    let cmd_fail = CommandWorkerExecutor::new(
        "git".to_string(),
        vec!["rev-parse".to_string(), "does-not-exist-ref".to_string()],
    );
    let err = cmd_fail.execute(&ctx).expect_err("must fail on bad exit");
    assert!(matches!(err, SwarmError::Execution { .. }));

    // CommandWorkerExecutor non-zero exit with empty stderr falls back to stdout detail.
    let cmd_fail_stdout = if cfg!(windows) {
        CommandWorkerExecutor::new(
            "cmd".to_string(),
            vec![
                "/C".to_string(),
                "echo stdout-fallback-detail & exit /B 1".to_string(),
            ],
        )
    } else {
        CommandWorkerExecutor::new(
            "sh".to_string(),
            vec![
                "-c".to_string(),
                "echo stdout-fallback-detail; exit 1".to_string(),
            ],
        )
    };
    let err = cmd_fail_stdout
        .execute(&ctx)
        .expect_err("must fail on stdout-only non-zero exit");
    assert!(
        matches!(&err, SwarmError::Execution { message, .. } if message.contains("stdout-fallback-detail")),
        "expected stdout fallback detail in error message, got: {err:?}"
    );

    // CommandWorkerExecutor missing binary path.
    let cmd_missing = CommandWorkerExecutor::new(
        "nonexistent-binary-swarm-runtime-test".to_string(),
        Vec::new(),
    );
    let err = cmd_missing
        .execute(&ctx)
        .expect_err("must fail on missing binary");
    assert!(matches!(err, SwarmError::Execution { .. }));

    // CommandWorkerExecutor terminates runaway worker when timeout expires.
    let cmd_timeout = if cfg!(windows) {
        CommandWorkerExecutor::new(
            "powershell.exe".to_string(),
            vec![
                "-NoProfile".to_string(),
                "-Command".to_string(),
                "Start-Sleep -Seconds 5".to_string(),
            ],
        )
    } else {
        CommandWorkerExecutor::new("sleep".to_string(), vec!["5".to_string()])
    }
    .with_timeout(Duration::from_millis(200));
    let timeout_err = cmd_timeout
        .execute(&ctx)
        .expect_err("timed-out worker must fail");
    assert!(
        matches!(&timeout_err, SwarmError::Execution { message, .. } if message.contains("timed out")),
        "expected timeout error, got {timeout_err:?}"
    );

    wt.cleanup().expect("cleanup wt");
}

#[test]
fn rpc_helpers_cover_cas_retry_skip_reject_exhaust_and_keys() {
    let key = generate_ephemeral_keypair().expect("generate key");
    let key2 = generate_ephemeral_keypair().expect("generate key2");
    assert_ne!(key.to_bytes(), key2.to_bytes());

    let tmp = TempTestDir::new("keys");
    let key_path = tmp.path.join("coord.key");
    write_hex_key(&key_path, &key);
    let loaded = load_signing_key(&key_path).expect("load key");
    assert_eq!(loaded.to_bytes(), key.to_bytes());

    let upper_path = tmp.path.join("coord-upper.key");
    let upper_hex: String = key
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    fs::write(&upper_path, upper_hex).expect("write upper hex key");
    assert_eq!(
        load_signing_key(&upper_path)
            .expect("load upper hex")
            .to_bytes(),
        key.to_bytes()
    );

    let bad_len = tmp.path.join("short.key");
    fs::write(&bad_len, "abcd").expect("write short");
    assert!(matches!(
        load_signing_key(&bad_len),
        Err(SwarmError::InvalidHexKey(_))
    ));

    let bad_hex = tmp.path.join("badhex.key");
    fs::write(&bad_hex, "z".repeat(64)).expect("write bad hex");
    assert!(matches!(
        load_signing_key(&bad_hex),
        Err(SwarmError::InvalidHexKey(_))
    ));

    assert!(matches!(
        extract_state_snapshot(ProposeResponse::Rejected {
            reason: "nope".to_string()
        }),
        Err(SwarmError::UnexpectedResponse(_))
    ));

    let dummy_snapshot = || {
        Ok(ProposeResponse::StateSnapshot {
            phase: WorkflowPhase::AutonomousExecution,
            height: 4,
            tip_hash: [0xaa; 32],
            genesis_block_hash: Some([0x12; 32]),
            blueprint_manifest_hash: Some([0x34; 32]),
            tasks: Vec::new(),
            swarm_board: Vec::new(),
            frozen_spec_manifest: Vec::new(),
        })
    };

    // Retry once on CAS conflict then commit.
    let attempts = AtomicUsize::new(0);
    let outcome = propose_tx_with_ops(
        &key,
        4,
        dummy_snapshot,
        |_prev, _block: Block| {
            let n = attempts.fetch_add(1, Ordering::Relaxed);
            if n == 0 {
                Ok(ProposeResponse::Rejected {
                    reason: "CAS prev_hash mismatch".to_string(),
                })
            } else {
                Ok(ProposeResponse::Ack {
                    height: 4,
                    block_hash: [0xbb; 32],
                })
            }
        },
        |_snap, _now| {
            Some(Tx::LeaseExpire {
                task_id: "t1".to_string(),
            })
        },
    )
    .expect("retry succeeds");
    assert_eq!(
        outcome,
        CasOutcome::Committed {
            height: 4,
            block_hash: [0xbb; 32]
        }
    );

    // Exhaust retries.
    let err = propose_tx_with_ops(
        &key,
        2,
        dummy_snapshot,
        |_prev, _block| {
            Ok(ProposeResponse::Rejected {
                reason: "prev_hash mismatch".to_string(),
            })
        },
        |_snap, _now| {
            Some(Tx::LeaseExpire {
                task_id: "t1".to_string(),
            })
        },
    )
    .expect_err("exhaust retries");
    assert!(matches!(
        err,
        SwarmError::CasRetriesExhausted { attempts: 2 }
    ));

    // Skipped when builder returns None.
    let skipped = propose_tx_with_ops(
        &key,
        2,
        dummy_snapshot,
        |_prev, _block| unreachable!("should not propose"),
        |_snap, _now| None,
    )
    .expect("skipped");
    assert_eq!(skipped, CasOutcome::Skipped);

    // Non-CAS rejection returns CasOutcome::Rejected.
    let rejected = propose_tx_with_ops(
        &key,
        2,
        dummy_snapshot,
        |_prev, _block| {
            Ok(ProposeResponse::Rejected {
                reason: "unauthorized signer".to_string(),
            })
        },
        |_snap, _now| {
            Some(Tx::LeaseExpire {
                task_id: "t1".to_string(),
            })
        },
    )
    .expect("rejected");
    assert_eq!(
        rejected,
        CasOutcome::Rejected("unauthorized signer".to_string())
    );

    // Unexpected response returns SwarmError::UnexpectedResponse.
    let unexpected = propose_tx_with_ops(
        &key,
        2,
        dummy_snapshot,
        |_prev, _block| Ok(ProposeResponse::Blocks { blocks: Vec::new() }),
        |_snap, _now| {
            Some(Tx::LeaseExpire {
                task_id: "t1".to_string(),
            })
        },
    )
    .expect_err("unexpected response");
    assert!(matches!(unexpected, SwarmError::UnexpectedResponse(_)));

    // Pre-epoch system clock returns SwarmError::Clock.
    let pre_epoch = std::time::UNIX_EPOCH - Duration::from_secs(1);
    assert!(matches!(
        timestamp_ns_from_system_time(pre_epoch),
        Err(SwarmError::Clock(_))
    ));
}

#[test]
fn plan_coordinator_actions_covers_lease_escalation_and_split() {
    let base_snapshot = StateSnapshot {
        phase: WorkflowPhase::AutonomousExecution,
        height: 10,
        tip_hash: [1u8; 32],
        genesis_block_hash: Some([0xab; 32]),
        blueprint_manifest_hash: Some([0xcd; 32]),
        tasks: vec![
            TaskState {
                id: "t_expired".to_string(),
                target_module: "m1".to_string(),
                depends_on: Vec::new(),
                status: TaskStatus::Locked,
                locked_by: Some([9u8; 16]),
                lease_until_ns: Some(1_000),
                pending_base_commit: None,
                pending_commit: None,
                retry_count: 0,
            },
            TaskState {
                id: "t_escalate".to_string(),
                target_module: "m2".to_string(),
                depends_on: Vec::new(),
                status: TaskStatus::Ready,
                locked_by: None,
                lease_until_ns: None,
                pending_base_commit: None,
                pending_commit: None,
                retry_count: 3,
            },
            TaskState {
                id: "t_already_escalated".to_string(),
                target_module: "m3".to_string(),
                depends_on: Vec::new(),
                status: TaskStatus::Ready,
                locked_by: None,
                lease_until_ns: None,
                pending_base_commit: None,
                pending_commit: None,
                retry_count: 4,
            },
            TaskState {
                id: "t_split".to_string(),
                target_module: "m4".to_string(),
                depends_on: Vec::new(),
                status: TaskStatus::Ready,
                locked_by: None,
                lease_until_ns: None,
                pending_base_commit: None,
                pending_commit: None,
                retry_count: 6,
            },
            TaskState {
                id: "t_done".to_string(),
                target_module: "m5".to_string(),
                depends_on: Vec::new(),
                status: TaskStatus::Completed,
                locked_by: None,
                lease_until_ns: None,
                pending_base_commit: None,
                pending_commit: None,
                retry_count: 10,
            },
        ],
        swarm_board: vec![BoardEntry {
            height: 8,
            timestamp_ns: 900,
            signer_uuid: [2u8; 16],
            task_id: "t_already_escalated".to_string(),
            kind: BoardPostKind::Escalation,
            payload_hash: [3u8; 32],
        }],
        frozen_spec_manifest: Vec::new(),
    };

    let actions = plan_coordinator_actions(
        &base_snapshot,
        2_000,
        DEFAULT_ESCALATION_THRESHOLD,
        DEFAULT_SPLIT_THRESHOLD,
    );
    assert_eq!(actions.len(), 3);
    assert!(matches!(
        &actions[0],
        Tx::LeaseExpire { task_id } if task_id == "t_expired"
    ));
    assert!(matches!(
        &actions[1],
        Tx::BoardPost {
            task_id,
            kind: BoardPostKind::Escalation,
            ..
        } if task_id == "t_escalate"
    ));
    assert!(matches!(
        &actions[2],
        Tx::TaskSplit {
            parent_task_id,
            subtasks
        } if parent_task_id == "t_split" && subtasks.len() == 2
    ));

    // Existing __part1 collision falls back to __split2_part1 / __split2_part2.
    let mut collision_snap = base_snapshot.clone();
    collision_snap.tasks.push(TaskState {
        id: "t_split__part1".to_string(),
        target_module: "m4::part1".to_string(),
        depends_on: Vec::new(),
        status: TaskStatus::Completed,
        locked_by: None,
        lease_until_ns: None,
        pending_base_commit: None,
        pending_commit: None,
        retry_count: 0,
    });
    let collision_actions = plan_coordinator_actions(
        &collision_snap,
        2_000,
        DEFAULT_ESCALATION_THRESHOLD,
        DEFAULT_SPLIT_THRESHOLD,
    );
    assert!(collision_actions.iter().any(|tx| matches!(
        tx,
        Tx::TaskSplit { parent_task_id, subtasks }
            if parent_task_id == "t_split" && subtasks[0].id == "t_split__split2_part1"
    )));

    // action_still_applicable checks phase, escalation idempotency, split threshold, and unsupported tx variants.
    assert!(action_still_applicable(
        &base_snapshot,
        2_000,
        &Tx::LeaseExpire {
            task_id: "t_expired".to_string(),
        },
        3,
        6,
    ));
    assert!(!action_still_applicable(
        &base_snapshot,
        500,
        &Tx::LeaseExpire {
            task_id: "t_expired".to_string(),
        },
        3,
        6,
    ));
    assert!(action_still_applicable(
        &base_snapshot,
        2_000,
        &Tx::BoardPost {
            task_id: "t_escalate".to_string(),
            kind: BoardPostKind::Escalation,
            payload_hash: [0u8; 32],
        },
        3,
        6,
    ));
    assert!(!action_still_applicable(
        &base_snapshot,
        2_000,
        &Tx::BoardPost {
            task_id: "t_already_escalated".to_string(),
            kind: BoardPostKind::Escalation,
            payload_hash: [0u8; 32],
        },
        3,
        6,
    ));
    assert!(action_still_applicable(
        &base_snapshot,
        2_000,
        &Tx::TaskSplit {
            parent_task_id: "t_split".to_string(),
            subtasks: Vec::new(),
        },
        3,
        6,
    ));
    assert!(!action_still_applicable(
        &base_snapshot,
        2_000,
        &Tx::ProofCandidate {
            task_id: "t_expired".to_string(),
            base_commit_hash: "000".to_string(),
            git_commit_hash: "abc".to_string(),
        },
        3,
        6,
    ));

    // Non-autonomous phase produces no actions.
    let mut non_auto = base_snapshot;
    non_auto.phase = WorkflowPhase::AwaitingExternalVerification;
    assert!(plan_coordinator_actions(&non_auto, 2_000, 3, 6).is_empty());
    assert!(!action_still_applicable(
        &non_auto,
        2_000,
        &Tx::LeaseExpire {
            task_id: "t_expired".to_string(),
        },
        3,
        6,
    ));
}

#[test]
fn coordinator_live_lease_expire_escalation_and_split_preserve_frozen_specs() {
    let tmp = TempTestDir::new("coord-live");
    let keys = TestKeys::from_base(1);
    let worker = key_from_seed(5);

    let frozen_specs = vec![FileHash {
        path: "specs/core.rs".to_string(),
        blake3: [0x99; 32],
    }];

    let tasks = vec![
        TaskNode {
            id: "task_lease".to_string(),
            target_module: "m_lease".to_string(),
            depends_on: Vec::new(),
        },
        TaskNode {
            id: "task_retry".to_string(),
            target_module: "m_retry".to_string(),
            depends_on: Vec::new(),
        },
    ];

    let (server, client) =
        start_sequencer_at_autonomous(&tmp.path, "coord-live", &keys, tasks, frozen_specs.clone());
    let oracle = &keys.oracle;
    let coordinator = keys.coordinator.clone();

    let submit = |key: &SigningKey, timestamp_ns: i64, tx: Tx| {
        let snap = fetch_state_snapshot(&client).expect("get state");
        let block = sign_block(key, snap.height, snap.tip_hash, timestamp_ns, tx).expect("sign");
        match client.propose_block(snap.tip_hash, block).expect("propose") {
            ProposeResponse::Ack { .. } => {}
            other => panic!("expected Ack, got {other:?}"),
        }
    };

    // 1. Lock task_lease with an already-expired timestamp (past epoch ns) so coordinator expires it.
    submit(
        &worker,
        1_000,
        Tx::LockClaim {
            task_id: "task_lease".to_string(),
            lease_until_ns: 2_000,
        },
    );

    let committed = run_coordinator_cycle(&client, &coordinator, 3, 6).expect("coord cycle 1");
    assert_eq!(committed, 1);

    let snap = fetch_state_snapshot(&client).expect("state after lease expire");
    let lease_task = snap
        .tasks
        .iter()
        .find(|t| t.id == "task_lease")
        .expect("task_lease exists");
    assert_eq!(lease_task.status, TaskStatus::Ready);

    // 2. Drive task_retry through 3 ProofRejected verdicts -> coordinator posts Escalation.
    for attempt in 0..3 {
        let now = current_timestamp_ns().expect("clock");
        let commit = format!("commit_{attempt:040}");
        submit(
            &worker,
            now,
            Tx::LockClaim {
                task_id: "task_retry".to_string(),
                lease_until_ns: now + 60_000_000_000,
            },
        );
        submit(
            &worker,
            now + 1,
            Tx::ProofCandidate {
                task_id: "task_retry".to_string(),
                base_commit_hash: "0000000000000000000000000000000000000000".to_string(),
                git_commit_hash: commit.clone(),
            },
        );
        submit(
            oracle,
            now + 2,
            Tx::ProofRejected {
                task_id: "task_retry".to_string(),
                git_commit_hash: commit,
                error_log_hash: [0xee; 32],
            },
        );
    }

    let committed = run_coordinator_cycle(&client, &coordinator, 3, 6).expect("coord cycle 2");
    assert_eq!(committed, 1);

    let snap = fetch_state_snapshot(&client).expect("state after escalation");
    let escalations: Vec<_> = snap
        .swarm_board
        .iter()
        .filter(|e| e.task_id == "task_retry" && e.kind == BoardPostKind::Escalation)
        .collect();
    assert_eq!(escalations.len(), 1);

    // Running again does not duplicate Escalation.
    let committed_again =
        run_coordinator_cycle(&client, &coordinator, 3, 6).expect("coord cycle 2b");
    assert_eq!(committed_again, 0);

    // 3. Drive task_retry to 6 rejections -> coordinator emits TaskSplit without mutating frozen specs.
    for attempt in 3..6 {
        let now = current_timestamp_ns().expect("clock");
        let commit = format!("commit_{attempt:040}");
        submit(
            &worker,
            now,
            Tx::LockClaim {
                task_id: "task_retry".to_string(),
                lease_until_ns: now + 60_000_000_000,
            },
        );
        submit(
            &worker,
            now + 1,
            Tx::ProofCandidate {
                task_id: "task_retry".to_string(),
                base_commit_hash: "0000000000000000000000000000000000000000".to_string(),
                git_commit_hash: commit.clone(),
            },
        );
        submit(
            oracle,
            now + 2,
            Tx::ProofRejected {
                task_id: "task_retry".to_string(),
                git_commit_hash: commit,
                error_log_hash: [0xef; 32],
            },
        );
    }

    // Unauthorized signer attempting TaskSplit is rejected cleanly without mutating state.
    let rogue = key_from_seed(88);
    let rogue_committed = run_coordinator_cycle(&client, &rogue, 3, 6).expect("rogue cycle");
    assert_eq!(rogue_committed, 0);

    let committed = run_coordinator_cycle(&client, &coordinator, 3, 6).expect("coord cycle 3");
    assert_eq!(committed, 1);

    let snap = fetch_state_snapshot(&client).expect("state after split");
    assert_eq!(snap.frozen_spec_manifest, frozen_specs);
    let parent = snap
        .tasks
        .iter()
        .find(|t| t.id == "task_retry")
        .expect("parent exists");
    assert_eq!(parent.status, TaskStatus::Split);
    assert!(snap.tasks.iter().any(|t| t.id == "task_retry__part1"));
    assert!(snap.tasks.iter().any(|t| t.id == "task_retry__part2"));

    // Also test Coordinator background daemon start + clean shutdown + Drop cleanup + bad propose_addr.
    let handle = Coordinator::start(CoordinatorConfig::new(
        server.propose_addr().to_string(),
        server.tip_addr().to_string(),
        coordinator.clone(),
    ))
    .expect("start coordinator daemon");
    std::thread::sleep(Duration::from_millis(80));
    handle.shutdown().expect("shutdown coordinator");

    let bad_propose_handle = Coordinator::start(CoordinatorConfig::new(
        "invalid-scheme://bad-propose".to_string(),
        server.tip_addr().to_string(),
        coordinator.clone(),
    ))
    .expect("start coordinator with bad propose_addr");
    std::thread::sleep(Duration::from_millis(50));
    bad_propose_handle
        .shutdown()
        .expect("shutdown bad propose coordinator");

    let dropped_handle = Coordinator::start(CoordinatorConfig::new(
        server.propose_addr().to_string(),
        server.tip_addr().to_string(),
        coordinator,
    ))
    .expect("start coordinator for drop");
    drop(dropped_handle);

    server.shutdown().expect("shutdown sequencer");
}

#[tokio::test]
async fn worker_pool_handles_cas_contention_and_helpers() {
    assert!(!is_post_execution_phase(WorkflowPhase::AutonomousExecution));
    assert!(is_post_execution_phase(
        WorkflowPhase::AwaitingExternalVerification
    ));
    assert!(is_post_execution_phase(WorkflowPhase::Sealed));

    assert_eq!(integration_branch_name(None), None);
    assert_eq!(
        integration_branch_name(Some([0xab; 32])),
        Some("swarm/abababababab".to_string())
    );

    let dummy_key = key_from_seed(77);
    let verified_block = sign_block(
        &dummy_key,
        5,
        [0u8; 32],
        100,
        Tx::ProofVerified {
            task_id: "t_p1".to_string(),
            git_commit_hash: "1111111111111111111111111111111111111111".to_string(),
            artifact_hash: [0x22; 32],
        },
    )
    .expect("sign verified block");
    assert_eq!(
        collect_verified_parent_commits(
            &["t_p1".to_string(), "t_p2".to_string()],
            &[verified_block]
        ),
        vec!["1111111111111111111111111111111111111111".to_string()]
    );

    let task = TaskState {
        id: "t_child".to_string(),
        target_module: "m".to_string(),
        depends_on: vec!["t_p1".to_string(), "t_p2".to_string()],
        status: TaskStatus::Ready,
        locked_by: None,
        lease_until_ns: None,
        pending_base_commit: None,
        pending_commit: None,
        retry_count: 0,
    };
    let board = vec![
        BoardEntry {
            height: 1,
            timestamp_ns: 10,
            signer_uuid: [1u8; 16],
            task_id: "t_p1".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: [1u8; 32],
        },
        BoardEntry {
            height: 2,
            timestamp_ns: 20,
            signer_uuid: [1u8; 16],
            task_id: "t_p1".to_string(),
            kind: BoardPostKind::Progress,
            payload_hash: [2u8; 32],
        },
        BoardEntry {
            height: 3,
            timestamp_ns: 30,
            signer_uuid: [2u8; 16],
            task_id: "t_other".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: [3u8; 32],
        },
    ];
    let handoffs = collect_parent_handoffs(&task, &board);
    assert_eq!(handoffs.len(), 1);
    assert_eq!(handoffs[0].task_id, "t_p1");

    let tmp = TempTestDir::new("worker-cas");
    init_test_git_repo(&tmp.path);
    let keys = TestKeys::from_base(10);
    let oracle = &keys.oracle;
    let coordinator = &keys.coordinator;

    // Zero worker_count is rejected.
    let zero_cfg = WorkerPoolConfig::new(
        tmp.path.clone(),
        "ipc:///tmp/unused-p.ipc".to_string(),
        "ipc:///tmp/unused-t.ipc".to_string(),
        coordinator.clone(),
        0,
    );
    assert!(matches!(
        WorkerPool::spawn(zero_cfg, Arc::new(MockWorkerExecutor::new())),
        Err(SwarmError::CliArgs(_))
    ));

    // 4 workers race on 2 independent tasks + 1 dependent child; oracle approves each PendingVerification.
    let tasks = vec![
        TaskNode {
            id: "race_1".to_string(),
            target_module: "m1".to_string(),
            depends_on: Vec::new(),
        },
        TaskNode {
            id: "race_2".to_string(),
            target_module: "m2".to_string(),
            depends_on: Vec::new(),
        },
        TaskNode {
            id: "race_join".to_string(),
            target_module: "m3".to_string(),
            depends_on: vec!["race_1".to_string(), "race_2".to_string()],
        },
    ];
    let (server, client) =
        start_sequencer_at_autonomous(&tmp.path, "worker-cas", &keys, tasks, Vec::new());

    let pool_cfg = WorkerPoolConfig::new(
        tmp.path.clone(),
        server.propose_addr().to_string(),
        server.tip_addr().to_string(),
        coordinator.clone(),
        4,
    );
    let pool =
        WorkerPool::spawn(pool_cfg, Arc::new(MockWorkerExecutor::new())).expect("spawn pool");

    // Approve candidates as they arrive (rejecting race_1's first attempt to verify retry + no premature merge)
    // until phase transitions to AwaitingExternalVerification.
    let mut rejected_race_1_once = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(45);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for workers"
        );
        let snap = fetch_state_snapshot(&client).expect("get state");
        if snap.phase == WorkflowPhase::AwaitingExternalVerification {
            break;
        }
        for task in snap.tasks {
            if task.status == TaskStatus::PendingVerification {
                if let Some(commit) = task.pending_commit {
                    let now = current_timestamp_ns().expect("clock");
                    let tx = if task.id == "race_1" && !rejected_race_1_once {
                        rejected_race_1_once = true;
                        Tx::ProofRejected {
                            task_id: task.id,
                            git_commit_hash: commit,
                            error_log_hash: [0xee; 32],
                        }
                    } else {
                        Tx::ProofVerified {
                            task_id: task.id,
                            git_commit_hash: commit,
                            artifact_hash: [0x55; 32],
                        }
                    };
                    let block = sign_block(oracle, snap.height, snap.tip_hash, now, tx)
                        .expect("sign oracle verdict");
                    let _ = client.propose_block(snap.tip_hash, block);
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    pool.wait().await.expect("workers exit cleanly");

    // Verify expected lock counts in committed block log (race_1 retried once after ProofRejected).
    let blocks = client.get_blocks(0).expect("get blocks");
    let mut lock_count = std::collections::BTreeMap::<String, usize>::new();
    for block in &blocks {
        if let Tx::LockClaim { task_id, .. } = &block.tx {
            *lock_count.entry(task_id.clone()).or_default() += 1;
        }
    }
    assert_eq!(lock_count.get("race_1"), Some(&2));
    assert_eq!(lock_count.get("race_2"), Some(&1));
    assert_eq!(lock_count.get("race_join"), Some(&1));

    // Verify worktrees were cleaned up.
    assert!(!tmp.path.join(".worktrees/wt-race_1").exists());
    assert!(!tmp.path.join(".worktrees/wt-race_2").exists());
    assert!(!tmp.path.join(".worktrees/wt-race_join").exists());

    server.shutdown().expect("shutdown server");
}

struct FailingExecutor;

impl WorkerExecutor for FailingExecutor {
    fn execute(&self, ctx: &TaskExecutionContext) -> Result<TaskOutput, SwarmError> {
        Err(SwarmError::Execution {
            task_id: ctx.task_id.clone(),
            message: "simulated failure".to_string(),
        })
    }
}

#[tokio::test]
async fn worker_cleans_worktree_on_executor_error() {
    let tmp = TempTestDir::new("worker-fail");
    init_test_git_repo(&tmp.path);
    let keys = TestKeys::from_base(20);

    let (server, _client) = start_sequencer_at_autonomous(
        &tmp.path,
        "worker-fail",
        &keys,
        vec![TaskNode {
            id: "failing_task".to_string(),
            target_module: "m_fail".to_string(),
            depends_on: Vec::new(),
        }],
        Vec::new(),
    );

    let pool_cfg = WorkerPoolConfig::new(
        tmp.path.clone(),
        server.propose_addr().to_string(),
        server.tip_addr().to_string(),
        keys.coordinator,
        1,
    );
    let pool = WorkerPool::spawn(pool_cfg, Arc::new(FailingExecutor)).expect("spawn");
    let err = pool
        .wait()
        .await
        .expect_err("must propagate executor error");
    assert!(matches!(err, SwarmError::Execution { .. }));
    assert!(!tmp.path.join(".worktrees/wt-failing_task").exists());

    server.shutdown().expect("shutdown server");
}

#[test]
fn cli_parsing_and_run_with_args_lifecycle() {
    let tmp = TempTestDir::new("cli");
    init_test_git_repo(&tmp.path);
    let keys = TestKeys::from_base(30);
    let coordinator = &keys.coordinator;

    let key_path = tmp.path.join("coordinator.key");
    write_hex_key(&key_path, coordinator);

    let cfg = parse_config_from([
        "swarm-runtime",
        "--repo",
        tmp.path.to_str().expect("utf8 path"),
        "--propose-addr",
        "ipc:///tmp/p.ipc",
        "--tip-addr",
        "ipc:///tmp/t.ipc",
        "--coordinator-key",
        key_path.to_str().expect("utf8 key"),
        "--workers",
        "3",
        "--mock",
    ])
    .expect("valid cli args");
    assert_eq!(cfg.workers, 3);
    assert!(cfg.mock);
    assert_eq!(
        agent_uuid_from_pubkey(&cfg.coordinator_signing_key.verifying_key().to_bytes()),
        agent_uuid_from_pubkey(&coordinator.verifying_key().to_bytes())
    );

    // Zero workers rejected.
    let err = match parse_config_from([
        "swarm-runtime",
        "--repo",
        tmp.path.to_str().expect("utf8 path"),
        "--propose-addr",
        "ipc:///tmp/p.ipc",
        "--tip-addr",
        "ipc:///tmp/t.ipc",
        "--coordinator-key",
        key_path.to_str().expect("utf8 key"),
        "--workers",
        "0",
    ]) {
        Ok(_) => panic!("zero workers must fail"),
        Err(err) => err,
    };
    assert!(matches!(err, SwarmError::CliArgs(_)));

    // --help exits cleanly with SUCCESS; missing required flags fails cleanly in run_with_args.
    let stop = AtomicBool::new(true);
    assert_eq!(
        run_with_args(["swarm-runtime", "--help"], &stop),
        ExitCode::SUCCESS
    );
    assert_eq!(run_with_args(["swarm-runtime"], &stop), ExitCode::FAILURE);

    // Invalid tip_addr fails cleanly when starting Coordinator.
    assert_eq!(
        run_with_args(
            [
                "swarm-runtime",
                "--repo",
                tmp.path.to_str().expect("utf8 path"),
                "--propose-addr",
                "invalid-scheme://bad",
                "--tip-addr",
                "invalid-scheme://bad",
                "--coordinator-key",
                key_path.to_str().expect("utf8 key"),
                "--workers",
                "1",
                "--mock",
            ],
            &stop,
        ),
        ExitCode::FAILURE
    );

    // Live run_with_args with stop signal exits cleanly with SUCCESS (both --mock and command mode).
    let (server, _client) = start_sequencer_at_autonomous(
        &tmp.path,
        "cli-live",
        &keys,
        vec![TaskNode {
            id: "cli_task".to_string(),
            target_module: "m_cli".to_string(),
            depends_on: Vec::new(),
        }],
        Vec::new(),
    );

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_trigger = Arc::clone(&stop_flag);
    let stopper = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(120));
        stop_trigger.store(true, Ordering::Release);
    });

    let code = run_with_args(
        [
            "swarm-runtime",
            "--repo",
            tmp.path.to_str().expect("utf8 path"),
            "--propose-addr",
            server.propose_addr(),
            "--tip-addr",
            server.tip_addr(),
            "--coordinator-key",
            key_path.to_str().expect("utf8 key"),
            "--workers",
            "1",
            "--mock",
        ],
        &stop_flag,
    );
    stopper.join().expect("join stopper");
    assert_eq!(code, ExitCode::SUCCESS);

    // Command mode (without --mock) with immediate stop also exits cleanly.
    let code_cmd = run_with_args(
        [
            "swarm-runtime",
            "--repo",
            tmp.path.to_str().expect("utf8 path"),
            "--propose-addr",
            server.propose_addr(),
            "--tip-addr",
            server.tip_addr(),
            "--coordinator-key",
            key_path.to_str().expect("utf8 key"),
            "--workers",
            "1",
            "--worker-cmd",
            "git",
            "--worker-arg",
            "--version",
        ],
        &AtomicBool::new(true),
    );
    assert_eq!(code_cmd, ExitCode::SUCCESS);

    // Unauthorized coordinator key causes worker registration rejection and FAILURE exit code.
    let rogue_key_path = tmp.path.join("rogue.key");
    write_hex_key(&rogue_key_path, &key_from_seed(99));
    let rogue_code = run_with_args(
        [
            "swarm-runtime",
            "--repo",
            tmp.path.to_str().expect("utf8 path"),
            "--propose-addr",
            server.propose_addr(),
            "--tip-addr",
            server.tip_addr(),
            "--coordinator-key",
            rogue_key_path.to_str().expect("utf8 key"),
            "--workers",
            "1",
            "--mock",
        ],
        &AtomicBool::new(false),
    );
    assert_eq!(rogue_code, ExitCode::FAILURE);

    // Pre-execution phase (Uninitialized) worker pool waits and shuts down cleanly.
    let (pre_propose, pre_tip) = unique_ipc_addrs("pre-exec");
    let pre_server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.path.join("pre.ledger"),
        meta_ledger_path: tmp.path.join("pre-meta.ledger"),
        blobs_dir: None,
        human_root_pubkey: keys.human.verifying_key().to_bytes(),
        propose_addr: pre_propose.clone(),
        tip_addr: pre_tip.clone(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start pre-exec server");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    rt.block_on(async {
        let pool = WorkerPool::spawn(
            WorkerPoolConfig::new(
                tmp.path.clone(),
                pre_propose,
                pre_tip,
                keys.coordinator.clone(),
                1,
            ),
            Arc::new(MockWorkerExecutor::new()),
        )
        .expect("spawn pre-exec pool");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!pool.is_finished());
        pool.shutdown().await.expect("shutdown pre-exec pool");
    });
    pre_server.shutdown().expect("shutdown pre-exec server");

    server.shutdown().expect("shutdown server");
}

struct SlowMockExecutor {
    delay: Duration,
}

impl WorkerExecutor for SlowMockExecutor {
    fn execute(&self, ctx: &TaskExecutionContext) -> Result<TaskOutput, SwarmError> {
        std::thread::sleep(self.delay);
        MockWorkerExecutor::new().execute(ctx)
    }
}

#[tokio::test]
async fn worker_skips_proof_candidate_when_lease_expires_mid_execution() {
    let tmp = TempTestDir::new("lease-race");
    init_test_git_repo(&tmp.path);
    let keys = TestKeys::from_base(40);

    let (server, client) = start_sequencer_at_autonomous(
        &tmp.path,
        "lease-race",
        &keys,
        vec![TaskNode {
            id: "slow_task".to_string(),
            target_module: "m_slow".to_string(),
            depends_on: Vec::new(),
        }],
        Vec::new(),
    );

    let mut pool_cfg = WorkerPoolConfig::new(
        tmp.path.clone(),
        server.propose_addr().to_string(),
        server.tip_addr().to_string(),
        keys.coordinator.clone(),
        1,
    );
    pool_cfg.lease_duration = Duration::from_millis(40);
    pool_cfg.poll_interval = Duration::from_millis(20);

    let pool = WorkerPool::spawn(
        pool_cfg,
        Arc::new(SlowMockExecutor {
            delay: Duration::from_millis(200),
        }),
    )
    .expect("spawn slow worker");

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for lock"
        );
        let snap = fetch_state_snapshot(&client).expect("get state");
        if snap
            .tasks
            .iter()
            .any(|t| t.id == "slow_task" && t.status == TaskStatus::Locked)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    let expired = run_coordinator_cycle(&client, &keys.coordinator, 3, 6).expect("expire lease");
    assert_eq!(expired, 1);

    tokio::time::sleep(Duration::from_millis(220)).await;
    pool.shutdown().await.expect("shutdown pool");

    let blocks = client.get_blocks(0).expect("get blocks");
    assert!(blocks
        .iter()
        .any(|b| matches!(b.tx, Tx::LeaseExpire { .. })));
    assert!(!tmp.path.join(".worktrees/wt-slow_task").exists());

    server.shutdown().expect("shutdown server");
}

#[test]
fn worker_presets_and_arg_templates_render_deterministically() {
    use crate::executor::{
        render_arg_template, render_default_worker_prompt, resolve_program_in_path, WorkerPreset,
    };

    assert_eq!(WorkerPreset::Codex.as_str(), "codex");
    assert_eq!(WorkerPreset::Opencode.as_str(), "opencode");
    assert_eq!(WorkerPreset::Mock.as_str(), "mock");

    let codex = CommandWorkerExecutor::from_preset(WorkerPreset::Codex).expect("codex preset");
    assert_eq!(codex.program(), "codex");
    assert_eq!(codex.args(), &["exec", "--full-auto", "{prompt}"]);

    let opencode =
        CommandWorkerExecutor::from_preset(WorkerPreset::Opencode).expect("opencode preset");
    assert_eq!(opencode.program(), "opencode");
    assert_eq!(opencode.args(), &["run", "{prompt}"]);

    assert!(CommandWorkerExecutor::from_preset(WorkerPreset::Mock).is_none());

    let ctx = TaskExecutionContext {
        task_id: "task_alpha".to_string(),
        target_module: "crates/demo/src/lib.rs".to_string(),
        worktree_path: PathBuf::from("/tmp/wt-task_alpha"),
        parent_handoffs: Vec::new(),
        parent_handoff_blobs: Vec::new(),
        intent_text: None,
        last_rejection_log: None,
    };

    let prompt = render_default_worker_prompt(&ctx);
    assert!(prompt.contains("task_alpha"));
    assert!(prompt.contains("crates/demo/src/lib.rs"));
    assert!(prompt.contains("frozen spec files"));

    let rendered = render_arg_template(
        "id={task_id};mod={target_module};wt={worktree_path};n={parent_handoff_count}",
        &ctx,
    );
    assert!(rendered.contains("id=task_alpha"));
    assert!(rendered.contains("mod=crates/demo/src/lib.rs"));
    assert!(rendered.contains("n=0"));

    let with_prompt = render_arg_template("{prompt}", &ctx);
    assert_eq!(with_prompt, prompt);

    assert_eq!(
        resolve_program_in_path("./custom/bin", None),
        PathBuf::from("./custom/bin")
    );
    assert_eq!(
        resolve_program_in_path("tool.exe", None),
        PathBuf::from("tool.exe")
    );
    assert_eq!(
        resolve_program_in_path("nonexistent_tool_xyz", None),
        PathBuf::from("nonexistent_tool_xyz")
    );

    let tmp = TempTestDir::new("resolve-path");
    let fake_bin = if cfg!(windows) {
        tmp.path.join("myagent.cmd")
    } else {
        tmp.path.join("myagent")
    };
    fs::write(&fake_bin, "echo ok").expect("write fake bin");
    let path_env = std::env::join_paths([&tmp.path]).expect("join paths");
    assert_eq!(
        resolve_program_in_path("myagent", Some(path_env.as_os_str())),
        fake_bin
    );
}

#[test]
fn cli_parses_worker_preset_flag() {
    use crate::executor::WorkerPreset;

    let tmp = TempTestDir::new("cli-preset");
    let key_path = tmp.path.join("coord.key");
    write_hex_key(&key_path, &key_from_seed(42));

    let cfg = parse_config_from([
        "swarm-runtime",
        "--repo",
        tmp.path.to_str().expect("utf8 path"),
        "--propose-addr",
        "tcp://127.0.0.1:7100",
        "--tip-addr",
        "tcp://127.0.0.1:7101",
        "--coordinator-key",
        key_path.to_str().expect("utf8 key"),
        "--worker",
        "codex",
    ])
    .expect("parse codex preset");
    assert_eq!(cfg.worker_preset, Some(WorkerPreset::Codex));
    assert!(!cfg.mock);
    assert_eq!(cfg.lease_duration, Duration::from_secs(900));
    assert_eq!(cfg.sandbox, crate::sandbox::SandboxMode::None);

    let custom_lease = parse_config_from([
        "swarm-runtime",
        "--repo",
        tmp.path.to_str().expect("utf8 path"),
        "--propose-addr",
        "tcp://127.0.0.1:7100",
        "--tip-addr",
        "tcp://127.0.0.1:7101",
        "--coordinator-key",
        key_path.to_str().expect("utf8 key"),
        "--lease-secs",
        "1800",
        "--sandbox",
        "bwrap",
        "--deny-read",
        "/var/keys",
    ])
    .expect("parse custom lease and sandbox");
    assert_eq!(custom_lease.lease_duration, Duration::from_secs(1800));
    assert_eq!(custom_lease.sandbox, crate::sandbox::SandboxMode::Bwrap);
    assert_eq!(
        custom_lease.deny_read_paths,
        vec![PathBuf::from("/var/keys")]
    );

    let bad_lease = parse_config_from([
        "swarm-runtime",
        "--repo",
        tmp.path.to_str().expect("utf8 path"),
        "--propose-addr",
        "tcp://127.0.0.1:7100",
        "--tip-addr",
        "tcp://127.0.0.1:7101",
        "--coordinator-key",
        key_path.to_str().expect("utf8 key"),
        "--lease-secs",
        "3601",
    ]);
    assert!(bad_lease.is_err());
}

#[test]
fn sandbox_policy_validation_and_wrappers_enforce_invariants() {
    use crate::sandbox::{
        build_bwrap_args, build_srt_settings_json, validate_policy, wrap_command, SandboxMode,
        SandboxPolicy,
    };

    assert_eq!(SandboxMode::None.as_str(), "none");
    assert_eq!(SandboxMode::Srt.as_str(), "srt");
    assert_eq!(SandboxMode::Bwrap.as_str(), "bwrap");

    let valid = SandboxPolicy {
        worktree_path: PathBuf::from("/work/wt-task_1"),
        deny_read_paths: vec![PathBuf::from("/secure/keys")],
        allow_network: false,
    };
    validate_policy(&valid).expect("valid policy");

    // Prefix-similar paths (/work/wt-1 vs /work/wt-10) must NOT falsely collide.
    let sibling = SandboxPolicy {
        worktree_path: PathBuf::from("/work/wt-10"),
        deny_read_paths: vec![PathBuf::from("/work/wt-1")],
        allow_network: true,
    };
    validate_policy(&sibling).expect("sibling path must not collide");

    // Empty worktree, parent traversal, and overlapping denied path must fail.
    assert!(validate_policy(&SandboxPolicy {
        worktree_path: PathBuf::new(),
        deny_read_paths: Vec::new(),
        allow_network: false,
    })
    .is_err());
    assert!(validate_policy(&SandboxPolicy {
        worktree_path: PathBuf::from("/work/../escape"),
        deny_read_paths: Vec::new(),
        allow_network: false,
    })
    .is_err());
    assert!(validate_policy(&SandboxPolicy {
        worktree_path: PathBuf::from("/work/wt-1"),
        deny_read_paths: vec![PathBuf::from("/secure/../keys")],
        allow_network: false,
    })
    .is_err());
    assert!(validate_policy(&SandboxPolicy {
        worktree_path: PathBuf::from("/work/wt-1"),
        deny_read_paths: vec![PathBuf::from("/work")],
        allow_network: false,
    })
    .is_err());

    let srt_no_net = build_srt_settings_json(&valid);
    assert!(srt_no_net.contains("\"allowedDomains\": []"));
    assert!(srt_no_net.contains("/secure/keys"));

    let srt_net = build_srt_settings_json(&SandboxPolicy {
        worktree_path: PathBuf::from("/work/wt-\"quoted\"\n\r\t\\10"),
        deny_read_paths: vec![PathBuf::from("/work/wt-1")],
        allow_network: true,
    });
    assert!(srt_net.contains("\"allowedDomains\": [\"*\"]"));
    assert!(srt_net.contains("\\\"quoted\\\"\\n\\r\\t\\\\10"));

    let bwrap_args = build_bwrap_args(&valid, Path::new("codex"), &["exec".to_string()]);
    assert!(bwrap_args.contains(&"--unshare-net".to_string()));
    assert!(bwrap_args.contains(&"--tmpfs".to_string()));
    assert!(bwrap_args.contains(&"/secure/keys".to_string()));
    assert!(bwrap_args.contains(&"codex".to_string()));

    let tmp = TempTestDir::new("sandbox-wrap");
    let (p_none, a_none, f_none) = wrap_command(
        SandboxMode::None,
        &valid,
        Path::new("echo"),
        &["hi".to_string()],
        &tmp.path,
    )
    .expect("wrap none");
    assert_eq!(p_none, PathBuf::from("echo"));
    assert_eq!(a_none, vec!["hi".to_string()]);
    assert!(f_none.is_none());

    let (_p_srt, a_srt, f_srt) = wrap_command(
        SandboxMode::Srt,
        &valid,
        Path::new("codex"),
        &["exec".to_string()],
        &tmp.path,
    )
    .expect("wrap srt");
    let settings_file = f_srt.expect("srt writes settings file");
    assert!(settings_file.is_file());
    assert_eq!(a_srt[0], "--settings");

    let (_p_bwrap, a_bwrap, f_bwrap) = wrap_command(
        SandboxMode::Bwrap,
        &valid,
        Path::new("codex"),
        &["exec".to_string()],
        &tmp.path,
    )
    .expect("wrap bwrap");
    assert!(f_bwrap.is_none());
    assert!(a_bwrap.contains(&"--bind".to_string()));
}

#[test]
fn prompt_includes_intent_handoffs_and_rejection_log() {
    use crate::executor::render_default_worker_prompt;

    let ctx = TaskExecutionContext {
        task_id: "task_retry".to_string(),
        target_module: "src/ringbuf.rs".to_string(),
        worktree_path: PathBuf::from("/tmp/wt-task_retry"),
        parent_handoffs: vec![BoardEntry {
            height: 7,
            timestamp_ns: 100,
            signer_uuid: [1u8; 16],
            task_id: "task_base".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: [2u8; 32],
        }],
        parent_handoff_blobs: vec![b"Exposed RingBuf::capacity() -> usize".to_vec()],
        intent_text: Some(format!(
            "Build a panic-free bounded ring buffer. {}",
            "x".repeat(2100)
        )),
        last_rejection_log: Some("postcondition failed on line 42".to_string()),
    };

    let prompt = render_default_worker_prompt(&ctx);
    assert!(prompt.contains("--- Project Intent ---"));
    assert!(prompt.contains("panic-free bounded ring buffer"));
    assert!(prompt.contains("...[truncated]"));
    assert!(prompt.contains("--- Parent Handoffs ---"));
    assert!(prompt.contains("[task_base]: Exposed RingBuf::capacity()"));
    assert!(prompt.contains("--- Previous Attempt Rejected"));
    assert!(prompt.contains("postcondition failed on line 42"));
}

#[test]
fn merge_conflict_in_prepare_and_post_verify_escalates_instead_of_crashing() {
    use crate::worker::merge_completed_commit_or_escalate;

    let tmp = TempTestDir::new("merge-conflict-resilience");
    let repo_dir = tmp.path.join("repo");
    fs::create_dir_all(&repo_dir).expect("mkdir repo");
    init_test_git_repo(&repo_dir);
    let initial_head = resolve_ref(&repo_dir, "HEAD").expect("initial head");

    let manager = WorktreeManager::new(repo_dir.clone());
    let branch = "swarm/conflict-test";
    manager.ensure_integration_branch(branch).expect("branch");

    let wt_a = manager
        .create_worktree_from("t_a", &initial_head)
        .expect("wt_a");
    fs::write(wt_a.path().join("lib.rs"), "pub mod a;\n").expect("write a");
    let commit_a = wt_a.commit_all("add mod a").expect("commit a");
    manager
        .merge_commit_into_branch(branch, &commit_a)
        .expect("merge a");
    wt_a.cleanup().expect("cleanup a");

    let wt_b = manager
        .create_worktree_from("t_b", &initial_head)
        .expect("wt_b");
    fs::write(wt_b.path().join("lib.rs"), "pub mod b;\n").expect("write b");
    let commit_b = wt_b.commit_all("add mod b").expect("commit b");
    wt_b.cleanup().expect("cleanup b");

    let keys = TestKeys::from_base(140);
    let parent_blocks = vec![sign_block(
        &keys.oracle,
        5,
        [0u8; 32],
        100,
        Tx::ProofVerified {
            task_id: "t_b".to_string(),
            git_commit_hash: commit_b.clone(),
            artifact_hash: [0u8; 32],
        },
    )
    .expect("sign parent proof verified block")];
    let wt_child = prepare_task_worktree(
        &manager,
        "t_child",
        &["t_b".to_string()],
        Some(branch),
        || Ok(parent_blocks),
    )
    .expect("prepare_task_worktree survives parent merge conflict");
    assert_eq!(wt_child.base_commit_hash(), commit_a);
    wt_child.cleanup().expect("cleanup child");

    let tasks = vec![TaskNode {
        id: "t_b".to_string(),
        target_module: "lib.rs".to_string(),
        depends_on: Vec::new(),
    }];
    let (_server, client) =
        start_sequencer_at_autonomous(&tmp.path, "conflict-esc", &keys, tasks, Vec::new());

    merge_completed_commit_or_escalate(
        0,
        &client,
        &keys.coordinator,
        &manager,
        "t_b",
        branch,
        &commit_b,
    )
    .expect("merge conflict must escalate instead of failing");

    let snap = fetch_state_snapshot(&client).expect("snapshot");
    let esc = snap
        .swarm_board
        .iter()
        .find(|e| e.task_id == "t_b" && e.kind == BoardPostKind::Escalation)
        .expect("escalation posted");
    let body = String::from_utf8(client.get_blob(esc.payload_hash).expect("esc blob"))
        .expect("utf8 esc blob");
    assert!(body.contains("merge conflict"));
    assert!(body.contains("lib.rs"));

    // Fast path: already-merged commit returns Ok(()) without posting an escalation.
    merge_completed_commit_or_escalate(
        0,
        &client,
        &keys.coordinator,
        &manager,
        "t_a",
        branch,
        &commit_a,
    )
    .expect("idempotent merge ok");

    // Non-conflict git error still propagates as Err.
    assert!(matches!(
        merge_completed_commit_or_escalate(
            0,
            &client,
            &keys.coordinator,
            &manager,
            "t_b",
            branch,
            "0000000000000000000000000000000000000000",
        ),
        Err(SwarmError::Git(_))
    ));

    // classify_merge_failure covers CONFLICT-text fallback and non-conflict errors.
    assert!(matches!(
        crate::worktree::classify_merge_failure(
            &repo_dir,
            branch,
            &commit_b,
            b"CONFLICT (content): Merge conflict in lib.rs",
            b"",
        ),
        SwarmError::MergeConflict { .. }
    ));
    assert!(matches!(
        crate::worktree::classify_merge_failure(&repo_dir, branch, &commit_b, b"", b"fatal: bad"),
        SwarmError::Git(_)
    ));
}
