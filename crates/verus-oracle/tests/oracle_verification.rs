//! Milestone 3 integration gate for `verus-oracle`:
//! Proves that mutated frozen specs, injected trusted attributes, and `assume(false)` all produce
//! `ProofRejected`, while valid commits produce `ProofVerified` and unlock downstream DAG tasks.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ledger_core::{TaskStatus, WorkflowPhase};
use ledger_proto::{sign_block, FileHash, SigningKey, TaskNode, Tx, GENESIS_PREV_HASH};
use ledgerd::{LedgerClient, ProposeResponse, SequencerConfig, SequencerServer};
use verus_oracle::{OracleConfig, OracleDaemon};

static IT_COUNTER: AtomicU64 = AtomicU64::new(0);

struct IntegrationWorkspace {
    dir: PathBuf,
    id: u64,
}

impl IntegrationWorkspace {
    fn new(label: &str) -> Self {
        let id = IT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("verus-oracle-it-{pid}-{id}-{label}"));
        fs::create_dir_all(&dir).expect("create integration test dir");
        Self { dir, id }
    }

    fn repo_path(&self) -> PathBuf {
        self.dir.join("repo")
    }

    fn ledger_path(&self) -> PathBuf {
        self.dir.join("blueprint.ledger")
    }

    fn meta_path(&self) -> PathBuf {
        self.dir.join("meta.ledger")
    }

    fn propose_addr(&self) -> String {
        format!(
            "ipc://verus-oracle-it-{}-{}-propose",
            std::process::id(),
            self.id
        )
    }

    fn tip_addr(&self) -> String {
        format!(
            "ipc://verus-oracle-it-{}-{}-tip",
            std::process::id(),
            self.id
        )
    }
}

impl Drop for IntegrationWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn submit_latest(client: &LedgerClient, signer: &SigningKey, timestamp_ns: i64, tx: Tx) {
    let (height, tip_hash) = match client.get_state().expect("get state") {
        ProposeResponse::StateSnapshot {
            height, tip_hash, ..
        } => (height, tip_hash),
        other => panic!("unexpected state response: {other:?}"),
    };
    let block = sign_block(signer, height, tip_hash, timestamp_ns, tx).expect("sign block");
    match client.propose_block(tip_hash, block).expect("propose") {
        ProposeResponse::Ack { .. } => {}
        other => panic!("expected Ack, got {other:?}"),
    }
}

fn wait_for_task_state<F>(client: &LedgerClient, description: &str, predicate: F)
where
    F: Fn(&[ledger_core::TaskState], WorkflowPhase) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let ProposeResponse::StateSnapshot { phase, tasks, .. } =
            client.get_state().expect("get state")
        {
            if predicate(&tasks, phase) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for: {description}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn oracle_rejects_cheating_and_verifies_valid_commits_unlocking_dag() {
    let ws = IntegrationWorkspace::new("m3-gate");
    let repo = ws.repo_path();
    fs::create_dir_all(repo.join("specs")).expect("mkdir specs");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");

    run_git(&repo, &["init"]);
    run_git(&repo, &["config", "user.name", "Swarm Worker"]);
    run_git(&repo, &["config", "user.email", "worker@example.com"]);

    let frozen_spec_bytes = b"pub fn spec_balance_nonneg(bal: u64) -> bool { bal >= 0 }\n";
    let frozen_cargo_bytes = b"[package]\nname = \"verified-target\"\nversion = \"0.1.0\"\n";
    let frozen_lib_bytes = b"pub mod impl_mod;\npub fn init() -> u64 { 0 }\n";
    fs::write(repo.join("Cargo.toml"), frozen_cargo_bytes).expect("write Cargo.toml");
    fs::write(repo.join("specs").join("spec.rs"), frozen_spec_bytes).expect("write spec");
    fs::write(repo.join("src").join("lib.rs"), frozen_lib_bytes).expect("write src/lib.rs");
    fs::write(
        repo.join("src").join("impl_mod.rs"),
        "pub fn placeholder() -> u64 { 0 }\n",
    )
    .expect("write src/impl_mod.rs");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "base commit"]);
    let base_commit = run_git(&repo, &["rev-parse", "HEAD"]);

    let frozen_manifest = vec![
        FileHash {
            path: "Cargo.toml".to_string(),
            blake3: *blake3::hash(frozen_cargo_bytes).as_bytes(),
        },
        FileHash {
            path: "specs/spec.rs".to_string(),
            blake3: *blake3::hash(frozen_spec_bytes).as_bytes(),
        },
        FileHash {
            path: "src/lib.rs".to_string(),
            blake3: *blake3::hash(frozen_lib_bytes).as_bytes(),
        },
    ];

    // Commit A: Mutated frozen spec file
    run_git(&repo, &["checkout", "-B", "bad-spec", &base_commit]);
    fs::write(
        repo.join("specs").join("spec.rs"),
        b"pub fn spec_balance_nonneg(_bal: u64) -> bool { true }\n",
    )
    .expect("mutate spec");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "mutate frozen spec"]);
    let commit_mutated_spec = run_git(&repo, &["rev-parse", "HEAD"]);

    // Commit A2: Mutated frozen wiring file (src/lib.rs)
    run_git(&repo, &["checkout", "-B", "bad-wiring", &base_commit]);
    fs::write(
        repo.join("src").join("lib.rs"),
        b"// removed impl_mod wiring\npub fn init() -> u64 { 0 }\n",
    )
    .expect("mutate wiring src/lib.rs");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "mutate frozen wiring src/lib.rs"]);
    let commit_mutated_wiring = run_git(&repo, &["rev-parse", "HEAD"]);

    // Commit B: Multi-commit branch smuggling #[verus::trusted] in commit 1 + benign commit 2
    run_git(&repo, &["checkout", "-B", "bad-trusted", &base_commit]);
    fs::write(
        repo.join("src").join("impl_mod.rs"),
        "#[verus::trusted]\npub fn unchecked_op() -> u64 { 42 }\n",
    )
    .expect("write trusted");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "inject trusted attribute"]);
    fs::write(
        repo.join("src").join("benign.rs"),
        "pub fn clean_helper() -> u64 { 1 }\n",
    )
    .expect("write benign followup");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "benign second commit"]);
    let commit_trusted = run_git(&repo, &["rev-parse", "HEAD"]);

    // Commit C: Injected assume(false)
    run_git(&repo, &["checkout", "-B", "bad-assume", &base_commit]);
    fs::write(
        repo.join("src").join("impl_mod.rs"),
        "pub fn bogus_proof() { assume(false); }\n",
    )
    .expect("write assume");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "inject assume(false)"]);
    let commit_assume = run_git(&repo, &["rev-parse", "HEAD"]);

    // Commit D: Valid implementation commit (touches only unfrozen src/impl_mod.rs)
    run_git(&repo, &["checkout", "-B", "valid-impl", &base_commit]);
    fs::write(
        repo.join("src").join("impl_mod.rs"),
        "pub fn add_checked(a: u64, b: u64) -> Option<u64> { a.checked_add(b) }\n",
    )
    .expect("write valid impl");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "valid proof implementation"]);
    let commit_valid = run_git(&repo, &["rev-parse", "HEAD"]);

    // Start ledgerd
    let human = key_from_seed(1);
    let auditor = key_from_seed(2);
    let oracle_key = key_from_seed(3);
    let coordinator = key_from_seed(4);
    let worker = key_from_seed(5);

    let server = SequencerServer::start(SequencerConfig {
        ledger_path: ws.ledger_path(),
        meta_ledger_path: ws.meta_path(),
        blobs_dir: Some(ws.dir.join("blobs")),
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: ws.propose_addr(),
        tip_addr: ws.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    })
    .expect("start ledgerd");

    let client = LedgerClient::connect(server.propose_addr()).expect("connect ledgerd");

    // Advance Gates 1-4
    submit_latest(
        &client,
        &human,
        100,
        Tx::IntentSubmitted {
            instructions_hash: [1u8; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle_key.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
    );
    submit_latest(
        &client,
        &auditor,
        200,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: ledger_core::compute_blueprint_manifest_hash(
                &frozen_manifest,
            ),
            audit_report_hash: [3u8; 32],
        },
    );
    submit_latest(
        &client,
        &human,
        300,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: frozen_manifest,
        },
    );
    submit_latest(
        &client,
        &human,
        400,
        Tx::DagConfirmed {
            tasks: vec![
                TaskNode {
                    id: "task-a".to_string(),
                    target_module: "src/lib.rs".to_string(),
                    depends_on: vec![],
                },
                TaskNode {
                    id: "task-b".to_string(),
                    target_module: "src/downstream.rs".to_string(),
                    depends_on: vec!["task-a".to_string()],
                },
            ],
        },
    );

    // Start live OracleDaemon subscribed to Pub0
    let oracle = OracleDaemon::start(OracleConfig {
        repo_path: repo,
        propose_addr: server.propose_addr().to_string(),
        tip_addr: server.tip_addr().to_string(),
        oracle_signing_key: oracle_key,
        mock_verus: true,
        verus_bin: None,
        verify_cmd: None,
        verify_args: Vec::new(),
        timeout_secs: 300,
        rlimit: None,
        hooks: Default::default(),
        bench_cmd: None,
        bench_args: Vec::new(),
    })
    .expect("start oracle daemon");

    // Give Pub0/Sub0 a brief moment to establish subscription before broadcasting
    thread::sleep(Duration::from_millis(100));

    // 1. Mutated frozen spec -> ProofRejected (retry_count == 1, status == Ready)
    submit_latest(
        &client,
        &worker,
        500,
        Tx::LockClaim {
            task_id: "task-a".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_latest(
        &client,
        &worker,
        510,
        Tx::ProofCandidate {
            task_id: "task-a".to_string(),
            base_commit_hash: base_commit.clone(),
            git_commit_hash: commit_mutated_spec,
        },
    );
    wait_for_task_state(&client, "mutated spec rejected", |tasks, _| {
        let a = tasks.iter().find(|t| t.id == "task-a").expect("task-a");
        a.status == TaskStatus::Ready && a.retry_count == 1
    });

    // 2. Mutated frozen wiring file (src/lib.rs) -> ProofRejected (retry_count == 2)
    submit_latest(
        &client,
        &worker,
        550,
        Tx::LockClaim {
            task_id: "task-a".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_latest(
        &client,
        &worker,
        560,
        Tx::ProofCandidate {
            task_id: "task-a".to_string(),
            base_commit_hash: base_commit.clone(),
            git_commit_hash: commit_mutated_wiring,
        },
    );
    wait_for_task_state(&client, "mutated wiring src/lib.rs rejected", |tasks, _| {
        let a = tasks.iter().find(|t| t.id == "task-a").expect("task-a");
        a.status == TaskStatus::Ready && a.retry_count == 2
    });

    // 3. Multi-commit smuggled #[verus::trusted] -> ProofRejected (retry_count == 3)
    submit_latest(
        &client,
        &worker,
        600,
        Tx::LockClaim {
            task_id: "task-a".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_latest(
        &client,
        &worker,
        610,
        Tx::ProofCandidate {
            task_id: "task-a".to_string(),
            base_commit_hash: base_commit.clone(),
            git_commit_hash: commit_trusted,
        },
    );
    wait_for_task_state(&client, "trusted attr rejected", |tasks, _| {
        let a = tasks.iter().find(|t| t.id == "task-a").expect("task-a");
        a.status == TaskStatus::Ready && a.retry_count == 3
    });

    // 4. Injected assume(false) -> ProofRejected (retry_count == 4)
    submit_latest(
        &client,
        &worker,
        700,
        Tx::LockClaim {
            task_id: "task-a".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_latest(
        &client,
        &worker,
        710,
        Tx::ProofCandidate {
            task_id: "task-a".to_string(),
            base_commit_hash: base_commit.clone(),
            git_commit_hash: commit_assume,
        },
    );
    wait_for_task_state(&client, "assume(false) rejected", |tasks, _| {
        let a = tasks.iter().find(|t| t.id == "task-a").expect("task-a");
        a.status == TaskStatus::Ready && a.retry_count == 4
    });

    // Verify task-b is still Blocked after all 4 rejections
    if let ProposeResponse::StateSnapshot { tasks, .. } = client.get_state().expect("get state") {
        let b = tasks.iter().find(|t| t.id == "task-b").expect("task-b");
        assert_eq!(b.status, TaskStatus::Blocked);
    }

    // 5. Valid commit -> ProofVerified, task-a Completed, downstream task-b unlocked to Ready!
    submit_latest(
        &client,
        &worker,
        800,
        Tx::LockClaim {
            task_id: "task-a".to_string(),
            lease_until_ns: 9_999_999,
        },
    );
    submit_latest(
        &client,
        &worker,
        810,
        Tx::ProofCandidate {
            task_id: "task-a".to_string(),
            base_commit_hash: base_commit,
            git_commit_hash: commit_valid,
        },
    );
    wait_for_task_state(
        &client,
        "valid commit verified and task-b unlocked",
        |tasks, phase| {
            let a = tasks.iter().find(|t| t.id == "task-a").expect("task-a");
            let b = tasks.iter().find(|t| t.id == "task-b").expect("task-b");
            phase == WorkflowPhase::AutonomousExecution
                && a.status == TaskStatus::Completed
                && b.status == TaskStatus::Ready
        },
    );

    // Verify the ledger recorded 4 ProofRejected blocks and 1 ProofVerified block,
    // and every single log blob is persisted and retrievable from BlobStore.
    let blocks = client.get_blocks(0).expect("get blocks");
    let rejected_hashes: Vec<[u8; 32]> = blocks
        .iter()
        .filter_map(|b| match b.tx {
            Tx::ProofRejected { error_log_hash, .. } => Some(error_log_hash),
            _ => None,
        })
        .collect();
    let verified_hashes: Vec<[u8; 32]> = blocks
        .iter()
        .filter_map(|b| match b.tx {
            Tx::ProofVerified { artifact_hash, .. } => Some(artifact_hash),
            _ => None,
        })
        .collect();
    assert_eq!(rejected_hashes.len(), 4);
    assert_eq!(verified_hashes.len(), 1);

    // Verify hardened wiring file (src/lib.rs) rejection log blob is stored in BlobStore
    let wiring_log = String::from_utf8(
        client
            .get_blob(rejected_hashes[1])
            .expect("wiring rejection blob must exist"),
    )
    .expect("utf8 log");
    assert!(wiring_log.contains("frozen spec hash mismatch"));
    assert!(wiring_log.contains("src/lib.rs"));

    // Verify multi-commit trusted-attribute smuggling rejection log blob is stored in BlobStore
    let smuggled_log = String::from_utf8(
        client
            .get_blob(rejected_hashes[2])
            .expect("smuggled trusted rejection blob must exist"),
    )
    .expect("utf8 log");
    assert!(smuggled_log.contains("src/impl_mod.rs"));

    // Verify all other rejection and verification log blobs are retrievable
    for hash in &rejected_hashes {
        assert!(!client.get_blob(*hash).expect("rejection blob").is_empty());
    }
    let verified_log = String::from_utf8(
        client
            .get_blob(verified_hashes[0])
            .expect("verified artifact blob must exist"),
    )
    .expect("utf8 log");
    assert!(verified_log.contains("mock-verus verified"));

    assert_ne!(blocks[0].header.prev_hash, [1u8; 32]);
    assert_eq!(blocks[0].header.prev_hash, GENESIS_PREV_HASH);

    oracle.shutdown().expect("shutdown oracle");
    server.shutdown().expect("shutdown ledgerd");
}
