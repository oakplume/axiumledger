use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ledger_core::{
    compute_blueprint_manifest_hash, BoardEntry, TaskState, TaskStatus, WorkflowPhase,
    MAX_LEASE_DURATION_NS,
};
use ledger_proto::{
    agent_uuid_from_pubkey, block_hash, sign_block, AgentRole, BoardPostKind, FileHash,
    FrameWriter, SigningKey, TaskNode, Tx, GENESIS_PREV_HASH,
};

use crate::meta::append_meta_anchor;
use crate::{
    decode_request, decode_response, encode_request, encode_response, genesis_ledger_filename,
    parse_config_from, parse_hex_pubkey, read_meta_anchors, run_with_args, BlobStore, LedgerClient,
    LedgerdError, MetaAnchor, ProposeRequest, ProposeResponse, SequencerConfig, SequencerServer,
    TipSubscriber,
};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    dir: PathBuf,
    id: u64,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("ledgerd-unit-{pid}-{id}-{label}"));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { dir, id }
    }

    fn ledger_path(&self) -> PathBuf {
        self.dir.join("active.ledger")
    }

    fn meta_path(&self) -> PathBuf {
        self.dir.join("meta.ledger")
    }

    fn propose_addr(&self) -> String {
        format!(
            "inproc://ledgerd-unit-{}-{}-propose",
            std::process::id(),
            self.id
        )
    }

    fn tip_addr(&self) -> String {
        format!(
            "inproc://ledgerd-unit-{}-{}-tip",
            std::process::id(),
            self.id
        )
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn rpc_roundtrip_all_variants_and_rejects_trailing_bytes() {
    let key = key_from_seed(1);
    let block = sign_block(
        &key,
        0,
        GENESIS_PREV_HASH,
        1_000,
        Tx::LeaseExpire {
            task_id: "t1".to_string(),
        },
    )
    .expect("sign");

    let requests = vec![
        ProposeRequest::GetState,
        ProposeRequest::GetBlocks { from_height: 3 },
        ProposeRequest::PutBlob {
            data: b"hello blob".to_vec(),
        },
        ProposeRequest::GetBlob { hash: [0x12; 32] },
        ProposeRequest::ProposeBlock {
            expected_prev_hash: [0x11; 32],
            block: block.clone(),
        },
    ];
    for req in requests {
        let mut bytes = encode_request(&req).expect("encode req");
        assert_eq!(decode_request(&bytes).expect("decode req"), req);
        bytes.push(0x99);
        assert!(matches!(
            decode_request(&bytes),
            Err(LedgerdError::Serialization(_))
        ));
    }

    let responses = vec![
        ProposeResponse::Ack {
            height: 7,
            block_hash: [0x22; 32],
        },
        ProposeResponse::Rejected {
            reason: "stale tip".to_string(),
        },
        ProposeResponse::StateSnapshot {
            phase: WorkflowPhase::AutonomousExecution,
            height: 5,
            tip_hash: [0x33; 32],
            genesis_block_hash: Some([0x10; 32]),
            blueprint_manifest_hash: Some([0x20; 32]),
            tasks: vec![TaskState {
                id: "task-a".to_string(),
                target_module: "mod_a".to_string(),
                depends_on: vec![],
                status: TaskStatus::Locked,
                locked_by: Some([0x44; 16]),
                lease_until_ns: Some(9_999),
                pending_base_commit: Some("base000".to_string()),
                pending_commit: Some("abc123".to_string()),
                retry_count: 1,
            }],
            swarm_board: vec![BoardEntry {
                height: 4,
                timestamp_ns: 2_000,
                signer_uuid: [0x55; 16],
                task_id: "task-a".to_string(),
                kind: BoardPostKind::Progress,
                payload_hash: [0x66; 32],
            }],
            frozen_spec_manifest: vec![FileHash {
                path: "specs/core.rs".to_string(),
                blake3: [0x77; 32],
            }],
        },
        ProposeResponse::Blocks {
            blocks: vec![block],
        },
        ProposeResponse::BlobStored { hash: [0x88; 32] },
        ProposeResponse::BlobData {
            data: b"blob bytes".to_vec(),
        },
    ];
    for resp in responses {
        let mut bytes = encode_response(&resp).expect("encode resp");
        assert_eq!(decode_response(&bytes).expect("decode resp"), resp);
        bytes.push(0xee);
        assert!(matches!(
            decode_response(&bytes),
            Err(LedgerdError::Serialization(_))
        ));
    }
}

#[test]
fn meta_anchor_framing_recovery_and_corruption_detection() {
    let tmp = TempDirGuard::new("meta");
    let path = tmp.meta_path();

    assert!(matches!(read_meta_anchors(&path), Err(LedgerdError::Io(_))));

    let a0 = MetaAnchor {
        genesis_hash: [0xaa; 32],
        blueprint_manifest_hash: [0xab; 32],
        final_tip_hash: [0xbb; 32],
        sealed_at_ns: 1_000,
    };
    let a1 = MetaAnchor {
        genesis_hash: [0xcc; 32],
        blueprint_manifest_hash: [0xcd; 32],
        final_tip_hash: [0xdd; 32],
        sealed_at_ns: 2_000,
    };

    assert_eq!(
        genesis_ledger_filename(&a0.genesis_hash),
        format!("{}.ledger", "aa".repeat(32))
    );

    append_meta_anchor(&path, &a0).expect("append a0");
    let after_a0 = fs::metadata(&path).expect("meta").len();
    append_meta_anchor(&path, &a1).expect("append a1");
    let valid_len = fs::metadata(&path).expect("meta").len();

    assert_eq!(
        read_meta_anchors(&path).expect("read"),
        vec![a0.clone(), a1.clone()]
    );

    // Case 1: Incomplete 3-byte header tail at EOF
    {
        let mut f = OpenOptions::new().append(true).open(&path).expect("open");
        f.write_all(&[1, 2, 3]).expect("write tail");
    }
    assert_eq!(
        read_meta_anchors(&path).expect("recover header"),
        vec![a0.clone(), a1.clone()]
    );
    assert_eq!(fs::metadata(&path).expect("meta").len(), valid_len);

    // Case 2: Incomplete payload tail at EOF
    {
        let mut f = OpenOptions::new().append(true).open(&path).expect("open");
        f.write_all(&128u32.to_le_bytes()).expect("len");
        f.write_all(&0xdead_beefu32.to_le_bytes()).expect("crc");
        f.write_all(&[0x55; 12]).expect("partial payload");
    }
    assert_eq!(
        read_meta_anchors(&path).expect("recover payload"),
        vec![a0.clone(), a1]
    );
    assert_eq!(fs::metadata(&path).expect("meta").len(), valid_len);

    // Case 3: Mid-file CRC32 corruption
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open rw");
        f.seek(SeekFrom::Start(after_a0 + 8)).expect("seek");
        let mut byte = [0u8; 1];
        f.read_exact(&mut byte).expect("read");
        byte[0] ^= 0xff;
        f.seek(SeekFrom::Start(after_a0 + 8)).expect("seek");
        f.write_all(&byte).expect("write");
    }
    assert!(matches!(
        read_meta_anchors(&path),
        Err(LedgerdError::CorruptedMetaFrame { offset, .. }) if offset == after_a0
    ));

    // Case 4: Frame with valid CRC32 but trailing garbage after postcard MetaAnchor
    let bad_path = tmp.dir.join("meta-trailing.ledger");
    let mut payload = postcard::to_allocvec(&a0).expect("encode");
    payload.push(0x42);
    let crc = crc32fast::hash(&payload);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&bad_path)
            .expect("open");
        f.write_all(&(payload.len() as u32).to_le_bytes())
            .expect("len");
        f.write_all(&crc.to_le_bytes()).expect("crc");
        f.write_all(&payload).expect("payload");
    }
    assert!(matches!(
        read_meta_anchors(&bad_path),
        Err(LedgerdError::Serialization(_))
    ));
}

#[test]
fn parse_hex_pubkey_and_cli_config_validation() {
    let key = key_from_seed(42);
    let pubkey = key.verifying_key().to_bytes();
    let hex_lower = hex_encode_32(&pubkey);
    let hex_upper = hex_lower.to_uppercase();

    assert_eq!(parse_hex_pubkey(&hex_lower).expect("lower"), pubkey);
    assert_eq!(parse_hex_pubkey(&hex_upper).expect("upper"), pubkey);
    assert!(matches!(
        parse_hex_pubkey("abcd"),
        Err(LedgerdError::InvalidHexKey(_))
    ));
    assert!(matches!(
        parse_hex_pubkey(&"zz".repeat(32)),
        Err(LedgerdError::InvalidHexKey(_))
    ));

    let cfg = parse_config_from([
        "ledgerd",
        "--ledger",
        "active.ledger",
        "--meta-ledger",
        "meta.ledger",
        "--human-root-pubkey",
        &hex_lower,
        "--propose-addr",
        "inproc://cli-propose",
        "--tip-addr",
        "inproc://cli-tip",
    ])
    .expect("parse config");
    assert_eq!(cfg.human_root_pubkey, pubkey);
    assert_eq!(cfg.propose_addr, "inproc://cli-propose");
    assert_eq!(cfg.tip_addr, "inproc://cli-tip");
    assert_eq!(cfg.blobs_dir, None);
    assert_eq!(cfg.max_clock_skew_ns, Some(300_000_000_000));

    let cfg_custom = parse_config_from([
        "ledgerd",
        "--ledger",
        "active.ledger",
        "--meta-ledger",
        "meta.ledger",
        "--blobs-dir",
        "custom-blobs",
        "--human-root-pubkey",
        &hex_lower,
        "--propose-addr",
        "inproc://cli-propose",
        "--tip-addr",
        "inproc://cli-tip",
        "--max-clock-skew-secs",
        "0",
    ])
    .expect("parse custom config");
    assert_eq!(cfg_custom.blobs_dir, Some(PathBuf::from("custom-blobs")));
    assert_eq!(cfg_custom.max_clock_skew_ns, None);

    assert!(matches!(
        parse_config_from(["ledgerd", "--unknown-flag"]),
        Err(LedgerdError::InvalidHexKey(_))
    ));

    let cli_parsed = <crate::CliArgs as clap::Parser>::try_parse_from([
        "ledgerd",
        "--ledger",
        "active.ledger",
        "--meta-ledger",
        "meta.ledger",
        "--human-root-pubkey",
        &hex_lower,
        "--propose-addr",
        "inproc://cli-propose",
        "--tip-addr",
        "inproc://cli-tip",
    ])
    .expect("parse CliArgs");
    assert!(format!("{cli_parsed:?}").contains("active.ledger"));
}

#[test]
fn full_five_gate_lifecycle_pub0_broadcast_replay_and_meta_sealing() {
    let tmp = TempDirGuard::new("five-gates");
    let human = key_from_seed(10);
    let auditor = key_from_seed(11);
    let oracle = key_from_seed(12);
    let coordinator = key_from_seed(13);
    let worker = key_from_seed(14);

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

    let server = SequencerServer::start(config.clone()).expect("start server");
    assert_eq!(server.propose_addr(), config.propose_addr);
    assert_eq!(server.tip_addr(), config.tip_addr);

    let client = LedgerClient::connect(server.propose_addr()).expect("connect client");
    let subscriber = TipSubscriber::connect(server.tip_addr()).expect("connect sub");

    // Subscriber returns None on timeout when no blocks are broadcast
    assert_eq!(
        subscriber
            .recv_block(Duration::from_millis(30))
            .expect("recv timeout"),
        None
    );

    // Initial state is Uninitialized at height 0
    let snap = client.get_state().expect("get state");
    assert!(matches!(
        snap,
        ProposeResponse::StateSnapshot {
            phase: WorkflowPhase::Uninitialized,
            height: 0,
            tip_hash,
            ..
        } if tip_hash == GENESIS_PREV_HASH
    ));
    assert!(client.get_blocks(0).expect("get blocks").is_empty());

    let mut height = 0u64;
    let mut tip = GENESIS_PREV_HASH;
    fn propose_ok(
        client: &LedgerClient,
        subscriber: &TipSubscriber,
        height: &mut u64,
        tip: &mut [u8; 32],
        signer: &SigningKey,
        ts: i64,
        tx: Tx,
    ) -> [u8; 32] {
        let block = sign_block(signer, *height, *tip, ts, tx).expect("sign");
        let resp = client.propose_block(*tip, block.clone()).expect("propose");
        let (ack_height, ack_hash) = match resp {
            ProposeResponse::Ack { height, block_hash } => (height, block_hash),
            other => panic!("expected Ack, got {other:?}"),
        };
        assert_eq!(ack_height, *height);
        assert_eq!(ack_hash, block_hash(&block).expect("hash"));

        // Verify Pub0 broadcast arrives for the committed block
        let broadcast = subscriber
            .recv_block(Duration::from_secs(2))
            .expect("sub recv")
            .expect("expected broadcast block");
        assert_eq!(broadcast, block);

        *height += 1;
        *tip = ack_hash;
        ack_hash
    }

    // Gate 1: IntentSubmitted
    let instructions_hash = [0x11; 32];
    let genesis_hash = propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &human,
        100,
        Tx::IntentSubmitted {
            instructions_hash,
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
    );

    // CAS mismatch rejection leaves tip unchanged
    let stale_block = sign_block(
        &auditor,
        height,
        tip,
        150,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: [0x22; 32],
            audit_report_hash: [0x23; 32],
        },
    )
    .expect("sign");
    let rejected = client
        .propose_block(GENESIS_PREV_HASH, stale_block)
        .expect("propose stale");
    assert!(matches!(rejected, ProposeResponse::Rejected { .. }));

    // Unauthorized signer rejection (worker trying Gate 2)
    let bad_signer_block = sign_block(
        &worker,
        height,
        tip,
        160,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: [0x22; 32],
            audit_report_hash: [0x23; 32],
        },
    )
    .expect("sign");
    let rejected = client
        .propose_block(tip, bad_signer_block)
        .expect("propose unauthorized");
    assert!(matches!(rejected, ProposeResponse::Rejected { .. }));

    // Gate 2: BlueprintValidated & Gate 3: BlueprintConfirmed
    let frozen_manifest = vec![FileHash {
        path: "specs/ledger.rs".to_string(),
        blake3: [0x31; 32],
    }];
    let expected_manifest_hash = compute_blueprint_manifest_hash(&frozen_manifest);
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &auditor,
        200,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: expected_manifest_hash,
            audit_report_hash: [0x23; 32],
        },
    );
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &human,
        300,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: frozen_manifest,
        },
    );

    // Gate 4: DagConfirmed
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &human,
        400,
        Tx::DagConfirmed {
            tasks: vec![TaskNode {
                id: "task-1".to_string(),
                target_module: "crates/mod".to_string(),
                depends_on: vec![],
            }],
        },
    );

    // Register worker, lock, board post, candidate, verify
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &coordinator,
        450,
        Tx::AgentRegister {
            worker_pubkey: worker.verifying_key().to_bytes(),
            role: AgentRole::Worker,
            model_tier: "tier-1".to_string(),
        },
    );
    // Excessively long lease exceeding MAX_LEASE_DURATION_NS is rejected
    let too_long_lease = sign_block(
        &worker,
        height,
        tip,
        500,
        Tx::LockClaim {
            task_id: "task-1".to_string(),
            lease_until_ns: 500 + MAX_LEASE_DURATION_NS + 1,
        },
    )
    .expect("sign too-long lease");
    assert!(matches!(
        client.propose_block(tip, too_long_lease).expect("propose"),
        ProposeResponse::Rejected { .. }
    ));

    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &worker,
        500,
        Tx::LockClaim {
            task_id: "task-1".to_string(),
            lease_until_ns: 9_000,
        },
    );

    // Unauthorized worker cannot invoke LeaseExpire even after expiry
    let unauth_expire = sign_block(
        &worker,
        height,
        tip,
        9_500,
        Tx::LeaseExpire {
            task_id: "task-1".to_string(),
        },
    )
    .expect("sign unauth expire");
    assert!(matches!(
        client.propose_block(tip, unauth_expire).expect("propose"),
        ProposeResponse::Rejected { .. }
    ));

    // Coordinator can expire the lease after lease_until_ns, and worker can re-claim
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &coordinator,
        9_500,
        Tx::LeaseExpire {
            task_id: "task-1".to_string(),
        },
    );
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &worker,
        9_600,
        Tx::LockClaim {
            task_id: "task-1".to_string(),
            lease_until_ns: 19_000,
        },
    );

    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &worker,
        9_650,
        Tx::BoardPost {
            task_id: "task-1".to_string(),
            kind: BoardPostKind::Progress,
            payload_hash: [0x55; 32],
        },
    );
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &worker,
        9_700,
        Tx::ProofCandidate {
            task_id: "task-1".to_string(),
            base_commit_hash: "base0000".to_string(),
            git_commit_hash: "abc12345".to_string(),
        },
    );
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &oracle,
        9_800,
        Tx::ProofVerified {
            task_id: "task-1".to_string(),
            git_commit_hash: "abc12345".to_string(),
            artifact_hash: [0x70; 32],
        },
    );

    // Gate 5a: WorkVerified
    propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &auditor,
        9_900,
        Tx::WorkVerified {
            final_commit_hash: "abc12345".to_string(),
            test_report_hash: [0x80; 32],
        },
    );

    // Gate 5b: BlueprintSealed
    let pre_seal_tip = tip;
    let sealed_tip = propose_ok(
        &client,
        &subscriber,
        &mut height,
        &mut tip,
        &human,
        10_000,
        Tx::BlueprintSealed {
            final_tip_hash: pre_seal_tip,
        },
    );

    // Verify GetBlocks slice
    let tail_blocks = client.get_blocks(height - 2).expect("get tail blocks");
    assert_eq!(tail_blocks.len(), 2);
    assert_eq!(tail_blocks[0].header.height, height - 2);
    assert_eq!(tail_blocks[1].header.height, height - 1);

    // Verify meta.ledger anchor
    let anchors = read_meta_anchors(&config.meta_ledger_path).expect("read meta anchors");
    assert_eq!(
        anchors,
        vec![MetaAnchor {
            genesis_hash,
            blueprint_manifest_hash: expected_manifest_hash,
            final_tip_hash: sealed_tip,
            sealed_at_ns: 10_000,
        }]
    );

    server.shutdown().expect("shutdown");

    // Restart server against the same ledger and verify exact state replay
    let restarted = SequencerServer::start(config).expect("restart server");
    let client2 = LedgerClient::connect(restarted.propose_addr()).expect("reconnect");
    let snap2 = client2.get_state().expect("get state after restart");
    match snap2 {
        ProposeResponse::StateSnapshot {
            phase,
            height: h2,
            tip_hash: tip2,
            genesis_block_hash,
            blueprint_manifest_hash,
            tasks,
            swarm_board,
            frozen_spec_manifest,
        } => {
            assert_eq!(phase, WorkflowPhase::Sealed);
            assert_eq!(h2, height);
            assert_eq!(tip2, sealed_tip);
            assert_eq!(genesis_block_hash, Some(genesis_hash));
            assert_eq!(blueprint_manifest_hash, Some(expected_manifest_hash));
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0].status, TaskStatus::Completed);
            assert_eq!(swarm_board.len(), 1);
            assert_eq!(
                swarm_board[0].signer_uuid,
                agent_uuid_from_pubkey(&worker.verifying_key().to_bytes())
            );
            assert_eq!(frozen_spec_manifest.len(), 1);
        }
        other => panic!("expected StateSnapshot, got {other:?}"),
    }
    restarted.shutdown().expect("shutdown restarted");
}

#[test]
fn replay_failure_returns_structured_error() {
    let tmp = TempDirGuard::new("bad-replay");
    let human = key_from_seed(50);
    let wrong_signer = key_from_seed(51);

    // Write a block signed by wrong_signer at height 0 (human_root_pubkey mismatch)
    let bad_genesis = sign_block(
        &wrong_signer,
        0,
        GENESIS_PREV_HASH,
        10,
        Tx::IntentSubmitted {
            instructions_hash: [1; 32],
            external_auditor_pubkey: [2; 32],
            oracle_pubkey: [3; 32],
            coordinator_pubkey: [4; 32],
        },
    )
    .expect("sign");

    let mut writer = FrameWriter::open(tmp.ledger_path()).expect("open");
    writer.append_block(&bad_genesis).expect("append");
    drop(writer);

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

    assert!(matches!(
        SequencerServer::start(config),
        Err(LedgerdError::ReplayFailed { height: 0, .. })
    ));
}

#[test]
fn run_with_args_handles_valid_and_invalid_invocations() {
    let tmp = TempDirGuard::new("cli-run");
    let human = key_from_seed(60);
    let pubkey_hex = hex_encode_32(&human.verifying_key().to_bytes());

    // --help -> SUCCESS
    let stop = AtomicBool::new(true);
    assert_eq!(
        run_with_args(["ledgerd", "--help"], &stop),
        ExitCode::SUCCESS
    );

    // Invalid args -> FAILURE
    assert_eq!(
        run_with_args(["ledgerd", "--bad-flag"], &stop),
        ExitCode::FAILURE
    );

    // Invalid hex pubkey -> FAILURE
    assert_eq!(
        run_with_args(
            [
                "ledgerd",
                "--ledger",
                tmp.ledger_path().to_str().expect("utf8"),
                "--meta-ledger",
                tmp.meta_path().to_str().expect("utf8"),
                "--human-root-pubkey",
                "not-a-valid-hex-key",
                "--propose-addr",
                &tmp.propose_addr(),
                "--tip-addr",
                &tmp.tip_addr(),
            ],
            &stop,
        ),
        ExitCode::FAILURE
    );

    // Invalid bind address -> FAILURE
    assert_eq!(
        run_with_args(
            [
                "ledgerd",
                "--ledger",
                tmp.ledger_path().to_str().expect("utf8"),
                "--meta-ledger",
                tmp.meta_path().to_str().expect("utf8"),
                "--human-root-pubkey",
                &pubkey_hex,
                "--propose-addr",
                "invalid-scheme://bad",
                "--tip-addr",
                &tmp.tip_addr(),
            ],
            &stop,
        ),
        ExitCode::FAILURE
    );

    // Calling run_from_args() under cargo test lacks required --ledger flags and exits cleanly with FAILURE
    assert_eq!(crate::run_from_args(), ExitCode::FAILURE);

    // Valid args with delayed stop (exercises the run loop sleep + clean shutdown) -> SUCCESS
    let delayed_stop = std::sync::Arc::new(AtomicBool::new(false));
    let stopper = std::sync::Arc::clone(&delayed_stop);
    let stop_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        stopper.store(true, Ordering::Release);
    });
    assert_eq!(
        run_with_args(
            [
                "ledgerd",
                "--ledger",
                tmp.ledger_path().to_str().expect("utf8"),
                "--meta-ledger",
                tmp.meta_path().to_str().expect("utf8"),
                "--human-root-pubkey",
                &pubkey_hex,
                "--propose-addr",
                &tmp.propose_addr(),
                "--tip-addr",
                &tmp.tip_addr(),
            ],
            &delayed_stop,
        ),
        ExitCode::SUCCESS
    );
    stop_thread.join().expect("join stopper");
}

#[test]
fn negative_probes_malformed_rpc_unexpected_response_and_drop_cleanup() {
    let tmp = TempDirGuard::new("neg-probes");
    let human = key_from_seed(70);

    // Malformed postcard bytes trigger From<postcard::Error>
    assert!(matches!(
        decode_request(&[0xff, 0xff, 0xff]),
        Err(LedgerdError::Serialization(_))
    ));
    assert!(matches!(
        decode_response(&[0xff, 0xff, 0xff]),
        Err(LedgerdError::Serialization(_))
    ));

    // Start server, send raw garbage over Req0 -> server returns Rejected, then drop handle without shutdown()
    let propose_addr = tmp.propose_addr();
    let tip_addr = tmp.tip_addr();
    let config = SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: propose_addr.clone(),
        tip_addr: tip_addr.clone(),
        max_clock_skew_ns: None,
        http: None,
    };
    {
        let _server = SequencerServer::start(config).expect("start server");
        let raw_req = nng::Socket::new(nng::Protocol::Req0).expect("req0");
        raw_req.dial(&propose_addr).expect("dial");
        raw_req
            .send(nng::Message::from(&[0xffu8, 0xfe, 0xfd][..]))
            .expect("send garbage");
        let reply = raw_req.recv().expect("recv reply");
        let decoded = decode_response(reply.as_slice()).expect("decode rejected");
        assert!(matches!(decoded, ProposeResponse::Rejected { .. }));
        // `_server` is dropped here without calling `.shutdown()`, exercising `Drop for ServerHandle`.
    }

    // Mock Rep0 returning Ack to GetBlocks/PutBlob/GetBlob and Rejected to PutBlob
    let mock_addr = format!("inproc://ledgerd-mock-rep-{}", std::process::id());
    let mock_rep = nng::Socket::new(nng::Protocol::Rep0).expect("mock rep");
    mock_rep.listen(&mock_addr).expect("listen mock");
    let responder = std::thread::spawn(move || {
        let replies = [
            ProposeResponse::Ack {
                height: 0,
                block_hash: [0u8; 32],
            },
            ProposeResponse::Rejected {
                reason: "disk full".to_string(),
            },
            ProposeResponse::Ack {
                height: 0,
                block_hash: [0u8; 32],
            },
            ProposeResponse::Ack {
                height: 0,
                block_hash: [0u8; 32],
            },
        ];
        for reply in replies {
            let _req = mock_rep.recv().expect("mock recv");
            let bad_resp = encode_response(&reply).expect("encode");
            mock_rep
                .send(nng::Message::from(bad_resp.as_slice()))
                .expect("mock send");
        }
    });

    let client = LedgerClient::connect(&mock_addr).expect("connect mock");
    assert!(matches!(
        client.get_blocks(0),
        Err(LedgerdError::UnexpectedResponse(_))
    ));
    assert!(matches!(
        client.put_blob(b"data"),
        Err(LedgerdError::UnexpectedResponse(msg)) if msg == "disk full"
    ));
    assert!(matches!(
        client.put_blob(b"data"),
        Err(LedgerdError::UnexpectedResponse(_))
    ));
    assert!(matches!(
        client.get_blob([0u8; 32]),
        Err(LedgerdError::UnexpectedResponse(_))
    ));
    responder.join().expect("join mock responder");

    // Mock Pub0 broadcasting garbage bytes -> TipSubscriber::recv_block returns Proto error.
    // Publish periodically until Sub0 finishes subscribing to avoid Pub0/Sub0 slow-joiner races.
    let mock_pub_addr = format!("inproc://ledgerd-mock-pub-{}", std::process::id());
    let mock_pub = nng::Socket::new(nng::Protocol::Pub0).expect("mock pub");
    mock_pub.listen(&mock_pub_addr).expect("listen mock pub");
    let sub = TipSubscriber::connect(&mock_pub_addr).expect("connect mock sub");
    let stop_pub = std::sync::Arc::new(AtomicBool::new(false));
    let stop_pub_flag = std::sync::Arc::clone(&stop_pub);
    let publisher = std::thread::spawn(move || {
        while !stop_pub_flag.load(Ordering::Acquire) {
            let _ = mock_pub.send(nng::Message::from(&b"not-a-block"[..]));
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let recv_result = sub.recv_block(Duration::from_secs(2));
    stop_pub.store(true, Ordering::Release);
    publisher.join().expect("join mock publisher");
    assert!(matches!(recv_result, Err(LedgerdError::Proto(_))));

    // Invalid addresses fail cleanly on connect
    assert!(matches!(
        LedgerClient::connect("invalid-scheme://bad"),
        Err(LedgerdError::Transport(_))
    ));
    assert!(matches!(
        TipSubscriber::connect("invalid-scheme://bad"),
        Err(LedgerdError::Transport(_))
    ));

    // Request against an unserved inproc address returns a Transport error
    let dead_req = nng::Socket::new(nng::Protocol::Req0).expect("req0");
    dead_req.close();
    let closed_client = LedgerClient::from_nng_socket(dead_req);
    assert!(matches!(
        closed_client.get_state(),
        Err(LedgerdError::Transport(_))
    ));

    let dead_sub = nng::Socket::new(nng::Protocol::Sub0).expect("sub0");
    dead_sub.close();
    let closed_subscriber = TipSubscriber { socket: dead_sub };
    assert!(matches!(
        closed_subscriber.recv_block(Duration::from_millis(10)),
        Err(LedgerdError::Transport(_))
    ));
}

#[test]
fn sealing_with_unwritable_meta_path_still_acks_and_does_not_panic() {
    let tmp = TempDirGuard::new("bad-meta-dir");
    let human = key_from_seed(80);
    let auditor = key_from_seed(81);
    let oracle = key_from_seed(82);
    let coordinator = key_from_seed(83);
    let worker = key_from_seed(84);

    // Point meta_ledger_path at an existing directory so append_meta_anchor fails with an I/O error
    let meta_as_dir = tmp.dir.join("meta-is-a-dir");
    fs::create_dir_all(&meta_as_dir).expect("create dir");

    let config = SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: meta_as_dir,
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    };

    let server = SequencerServer::start(config).expect("start");
    let client = LedgerClient::connect(server.propose_addr()).expect("connect");

    let mut height = 0u64;
    let mut tip = GENESIS_PREV_HASH;
    let mut submit = |signer: &SigningKey, ts: i64, tx: Tx| -> [u8; 32] {
        let block = sign_block(signer, height, tip, ts, tx).expect("sign");
        match client.propose_block(tip, block).expect("propose") {
            ProposeResponse::Ack { block_hash, .. } => {
                height += 1;
                tip = block_hash;
                block_hash
            }
            other => panic!("expected Ack, got {other:?}"),
        }
    };

    submit(
        &human,
        1,
        Tx::IntentSubmitted {
            instructions_hash: [1; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
    );
    submit(
        &auditor,
        2,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: compute_blueprint_manifest_hash(&[]),
            audit_report_hash: [3; 32],
        },
    );
    submit(
        &human,
        3,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![],
        },
    );
    submit(
        &human,
        4,
        Tx::DagConfirmed {
            tasks: vec![TaskNode {
                id: "t".to_string(),
                target_module: "m".to_string(),
                depends_on: vec![],
            }],
        },
    );
    submit(
        &worker,
        5,
        Tx::LockClaim {
            task_id: "t".to_string(),
            lease_until_ns: 100,
        },
    );
    submit(
        &worker,
        6,
        Tx::ProofCandidate {
            task_id: "t".to_string(),
            base_commit_hash: "base0".to_string(),
            git_commit_hash: "c1".to_string(),
        },
    );
    submit(
        &oracle,
        7,
        Tx::ProofVerified {
            task_id: "t".to_string(),
            git_commit_hash: "c1".to_string(),
            artifact_hash: [4; 32],
        },
    );
    let pre_seal = submit(
        &auditor,
        8,
        Tx::WorkVerified {
            final_commit_hash: "c1".to_string(),
            test_report_hash: [5; 32],
        },
    );
    submit(
        &human,
        9,
        Tx::BlueprintSealed {
            final_tip_hash: pre_seal,
        },
    );

    server.shutdown().expect("shutdown");

    // Exercise tx_kind_name and tx_summary across all 5 ADR-0001 Tx variants.
    for tx in [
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
        Tx::ProofVerifiedWithMetrics {
            task_id: "task-m".to_string(),
            git_commit_hash: "abc123".to_string(),
            artifact_hash: [0x4b; 32],
            metrics: ledger_proto::OracleMetrics {
                cycles: 100,
                allocations: 1,
                wall_ms: 2,
                rlimit: Some(500),
                solver_version: None,
            },
        },
    ] {
        assert!(!crate::query::tx_kind_name(&tx).is_empty());
        assert!(!crate::query::tx_summary(&tx).is_empty());
    }
}

#[test]
fn transport_error_paths_on_closed_sockets_are_handled_gracefully() {
    let tmp = TempDirGuard::new("closed-sockets");
    let human = key_from_seed(90);
    let block = sign_block(
        &human,
        0,
        GENESIS_PREV_HASH,
        10,
        Tx::IntentSubmitted {
            instructions_hash: [1; 32],
            external_auditor_pubkey: [2; 32],
            oracle_pubkey: [3; 32],
            coordinator_pubkey: [4; 32],
        },
    )
    .expect("sign");

    // Closed Pub0 socket causes broadcast_block to return Transport error
    let closed_pub = nng::Socket::new(nng::Protocol::Pub0).expect("pub0");
    closed_pub.close();
    assert!(matches!(
        crate::server::broadcast_block(&closed_pub, &block),
        Err(LedgerdError::Transport(_))
    ));

    // Rep0 socket without a received request causes send_reply to return Transport error
    let rep = nng::Socket::new(nng::Protocol::Rep0).expect("rep0");
    assert!(matches!(
        crate::server::send_reply(
            &rep,
            &ProposeResponse::Ack {
                height: 0,
                block_hash: [0; 32],
            }
        ),
        Err(LedgerdError::Transport(_))
    ));

    // Closed Rep0 socket causes run_sequencer_loop to exit cleanly
    rep.close();
    let writer = FrameWriter::open(tmp.ledger_path()).expect("open writer");
    let blobs = BlobStore::open(tmp.dir.join("blobs")).expect("open blobs");
    let engine = std::sync::Arc::new(std::sync::Mutex::new(crate::server::SequencerEngine {
        state: ledger_core::LedgerState::new(human.verifying_key().to_bytes()),
        blocks: Vec::new(),
        writer,
        blobs,
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        max_clock_skew_ns: None,
        pub_socket: Some(closed_pub),
        events: std::sync::Arc::new(crate::http::EventHub::default()),
    }));
    let shutdown = AtomicBool::new(false);
    crate::server::run_sequencer_loop(&engine, &rep, &shutdown);

    // Handle ProposeBlock with closed Pub0 logs warning and still Acks
    let resp = engine
        .lock()
        .expect("lock")
        .handle_request(ProposeRequest::ProposeBlock {
            expected_prev_hash: GENESIS_PREV_HASH,
            block,
        });
    assert!(matches!(resp, ProposeResponse::Ack { height: 0, .. }));
}

#[test]
fn blob_store_put_get_idempotency_missing_and_tampered_detection() {
    let tmp = TempDirGuard::new("blobs");
    let blobs_dir = tmp.dir.join("custom-blobs");
    let store = BlobStore::open(blobs_dir.clone()).expect("open blob store");

    let payload = b"audit report: all Verus specs verified";
    let h1 = store.put(payload).expect("put blob");
    let h2 = store.put(payload).expect("idempotent re-put");
    assert_eq!(h1, h2);
    assert_eq!(h1, *blake3::hash(payload).as_bytes());
    assert_eq!(store.get(&h1).expect("get blob"), payload);

    // Oversized blob exceeding MAX_BLOB_SIZE_BYTES is rejected before touching disk
    let oversized = vec![0u8; crate::MAX_BLOB_SIZE_BYTES + 1];
    assert!(matches!(
        store.put(&oversized),
        Err(LedgerdError::BlobTooLarge { size, max })
            if size == crate::MAX_BLOB_SIZE_BYTES + 1 && max == crate::MAX_BLOB_SIZE_BYTES
    ));

    // Missing blob returns BlobNotFound
    assert!(matches!(
        store.get(&[0xff; 32]),
        Err(LedgerdError::BlobNotFound { .. })
    ));

    // Directory at blob path returns Io error on get
    let dir_hash = [0xfe; 32];
    fs::create_dir_all(blobs_dir.join(hex_encode_32(&dir_hash))).expect("create dir at blob path");
    assert!(matches!(store.get(&dir_hash), Err(LedgerdError::Io(_))));

    // finalize_temp_blob handles concurrent-race destination collision and missing source error
    let race_tmp = blobs_dir.join(".tmp-race");
    let race_dst = blobs_dir.join("race-dst");
    fs::write(&race_tmp, b"tmp").expect("write race tmp");
    fs::write(&race_dst, b"dst").expect("write race dst");
    crate::blobs::finalize_temp_blob(&race_tmp, &race_dst).expect("idempotent race finalize");
    assert!(!race_tmp.exists());
    assert!(matches!(
        crate::blobs::finalize_temp_blob(
            &blobs_dir.join(".tmp-missing"),
            &blobs_dir.join("missing-dst")
        ),
        Err(LedgerdError::Io(_))
    ));

    // Tamper blob on disk -> CorruptedBlob
    let hex = hex_encode_32(&h1);
    let blob_path = blobs_dir.join(&hex);
    fs::write(&blob_path, b"tampered contents").expect("tamper blob");
    assert!(matches!(
        store.get(&h1),
        Err(LedgerdError::CorruptedBlob { .. })
    ));

    // End-to-end RPC PutBlob / GetBlob via LedgerClient
    let human = key_from_seed(91);
    let rpc_blobs_dir = tmp.dir.join("rpc-blobs");
    let config = SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: Some(rpc_blobs_dir.clone()),
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    };
    let server = SequencerServer::start(config).expect("start server");
    let client = LedgerClient::connect(server.propose_addr()).expect("connect");

    let rpc_data = b"swarm board payload text";
    let rpc_hash = client.put_blob(rpc_data).expect("rpc put_blob");
    assert_eq!(rpc_hash, *blake3::hash(rpc_data).as_bytes());
    assert_eq!(client.get_blob(rpc_hash).expect("rpc get_blob"), rpc_data);

    // Missing blob via RPC returns UnexpectedResponse (from Rejected)
    assert!(matches!(
        client.get_blob([0xee; 32]),
        Err(LedgerdError::UnexpectedResponse(_))
    ));

    // Tampered blob on disk is also rejected via RPC
    let rpc_blob_path = rpc_blobs_dir.join(hex_encode_32(&rpc_hash));
    fs::write(&rpc_blob_path, b"corrupted over rpc").expect("tamper rpc blob");
    assert!(matches!(
        client.get_blob(rpc_hash),
        Err(LedgerdError::UnexpectedResponse(msg)) if msg.contains("corrupted blob")
    ));

    // Blob write error on SequencerEngine returns Rejected (when blobs dir is removed/unwritable)
    fs::remove_dir_all(&rpc_blobs_dir).expect("remove rpc blobs dir");
    fs::write(&rpc_blobs_dir, b"file-blocking-dir").expect("replace dir with file");
    assert!(matches!(
        client.put_blob(b"cannot write here"),
        Err(LedgerdError::UnexpectedResponse(msg)) if msg.contains("blob store write error")
    ));

    // resolve_blobs_dir handles relative filename without parent directory
    assert_eq!(
        crate::server::resolve_blobs_dir(std::path::Path::new("active.ledger"), None),
        PathBuf::from("blobs")
    );

    server.shutdown().expect("shutdown");

    // Exercise tx_kind_name and tx_summary across all 5 ADR-0001 Tx variants.
    for tx in [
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
        Tx::ProofVerifiedWithMetrics {
            task_id: "task-m".to_string(),
            git_commit_hash: "abc123".to_string(),
            artifact_hash: [0x4b; 32],
            metrics: ledger_proto::OracleMetrics {
                cycles: 100,
                allocations: 1,
                wall_ms: 2,
                rlimit: Some(500),
                solver_version: None,
            },
        },
    ] {
        assert!(!crate::query::tx_kind_name(&tx).is_empty());
        assert!(!crate::query::tx_summary(&tx).is_empty());
    }
}

#[test]
fn clock_skew_bounds_reject_out_of_window_blocks_and_accept_current_time() {
    let tmp = TempDirGuard::new("clock-skew");
    let human = key_from_seed(92);
    let auditor = key_from_seed(93);
    let oracle = key_from_seed(94);
    let coordinator = key_from_seed(95);

    let max_skew_ns = 60_000_000_000i64; // 60 seconds
    let config = SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: Some(max_skew_ns),
        http: None,
    };

    let server = SequencerServer::start(config).expect("start");
    let client = LedgerClient::connect(server.propose_addr()).expect("connect");

    let now_ns = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("unix epoch")
            .as_nanos(),
    )
    .expect("i64 nanos");

    let make_intent = |ts: i64| {
        sign_block(
            &human,
            0,
            GENESIS_PREV_HASH,
            ts,
            Tx::IntentSubmitted {
                instructions_hash: [0x42; 32],
                external_auditor_pubkey: auditor.verifying_key().to_bytes(),
                oracle_pubkey: oracle.verifying_key().to_bytes(),
                coordinator_pubkey: coordinator.verifying_key().to_bytes(),
            },
        )
        .expect("sign")
    };

    // Far in the past -> rejected
    let past_block = make_intent(now_ns - max_skew_ns - 10_000_000_000);
    assert!(matches!(
        client
            .propose_block(GENESIS_PREV_HASH, past_block)
            .expect("propose past"),
        ProposeResponse::Rejected { reason } if reason.contains("skew")
    ));

    // Far in the future -> rejected
    let future_block = make_intent(now_ns + max_skew_ns + 10_000_000_000);
    assert!(matches!(
        client
            .propose_block(GENESIS_PREV_HASH, future_block)
            .expect("propose future"),
        ProposeResponse::Rejected { reason } if reason.contains("skew")
    ));

    // Within skew window -> accepted
    let current_block = make_intent(now_ns);
    assert!(matches!(
        client
            .propose_block(GENESIS_PREV_HASH, current_block)
            .expect("propose current"),
        ProposeResponse::Ack { height: 0, .. }
    ));

    server.shutdown().expect("shutdown");

    // Exercise tx_kind_name and tx_summary across all 5 ADR-0001 Tx variants.
    for tx in [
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
        Tx::ProofVerifiedWithMetrics {
            task_id: "task-m".to_string(),
            git_commit_hash: "abc123".to_string(),
            artifact_hash: [0x4b; 32],
            metrics: ledger_proto::OracleMetrics {
                cycles: 100,
                allocations: 1,
                wall_ms: 2,
                rlimit: Some(500),
                solver_version: None,
            },
        },
    ] {
        assert!(!crate::query::tx_kind_name(&tx).is_empty());
        assert!(!crate::query::tx_summary(&tx).is_empty());
    }
}

#[test]
fn deferred_truncation_recovery_invokes_remove_append_only_path() {
    let tmp = TempDirGuard::new("deferred-trunc");
    let human = key_from_seed(96);
    let ledger_path = tmp.ledger_path();

    let genesis = sign_block(
        &human,
        0,
        GENESIS_PREV_HASH,
        1_000,
        Tx::IntentSubmitted {
            instructions_hash: [0x11; 32],
            external_auditor_pubkey: [0x22; 32],
            oracle_pubkey: [0x33; 32],
            coordinator_pubkey: [0x44; 32],
        },
    )
    .expect("sign");

    let mut writer = FrameWriter::open(&ledger_path).expect("open writer");
    writer.append_block(&genesis).expect("append genesis");
    drop(writer);

    // Append an incomplete 4-byte EOF tail and mark read-only to simulate chattr +a PermissionDenied
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&ledger_path)
            .expect("open append");
        f.write_all(&[0xde, 0xad, 0xbe, 0xef]).expect("write tail");
    }
    let mut perms = fs::metadata(&ledger_path).expect("meta").permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ledger_path, perms).expect("set readonly");

    let config = SequencerConfig {
        ledger_path: ledger_path.clone(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: None,
    };

    // On non-Linux (no chattr -a), the deferred-truncation path runs remove_append_only + re-read,
    // and then FrameWriter::open fails cleanly with Proto(Io(PermissionDenied)).
    let res = SequencerServer::start(config);
    assert!(matches!(res, Err(LedgerdError::Proto(_))));

    // Restore write permission so TempDirGuard can remove the directory cleanly on Windows.
    let mut perms = fs::metadata(&ledger_path).expect("meta").permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&ledger_path, perms).expect("clear readonly");
}

fn http_raw_request(addr: &str, request: &str) -> String {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set timeout");
    stream
        .write_all(request.as_bytes())
        .expect("write http request");
    stream.flush().expect("flush");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn query_engine_prometheus_metrics_and_evidence_cover_all_filters() {
    let human = key_from_seed(51);
    let auditor = key_from_seed(52);
    let oracle = key_from_seed(53);
    let coordinator = key_from_seed(54);
    let worker = key_from_seed(55);

    let mut state = ledger_core::LedgerState::new(human.verifying_key().to_bytes());
    let mut blocks = Vec::new();

    let mut push = |signer: &SigningKey, ts: i64, tx: Tx| {
        let blk = sign_block(signer, state.height, state.tip_hash, ts, tx).expect("sign");
        ledger_core::apply_block(&mut state, &blk).expect("apply");
        blocks.push(blk);
    };

    push(
        &human,
        100,
        Tx::IntentSubmitted {
            instructions_hash: [0x11; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
    );
    let specs = vec![FileHash {
        path: "specs/core.rs".to_string(),
        blake3: [0x22; 32],
    }];
    let manifest_hash = ledger_core::compute_blueprint_manifest_hash(&specs);
    push(
        &auditor,
        110,
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: manifest_hash,
            audit_report_hash: [0x23; 32],
        },
    );
    push(
        &human,
        120,
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: specs,
        },
    );
    push(
        &human,
        130,
        Tx::DagConfirmed {
            tasks: vec![
                TaskNode {
                    id: "t1".to_string(),
                    target_module: "mod_a".to_string(),
                    depends_on: vec![],
                },
                TaskNode {
                    id: "t2".to_string(),
                    target_module: "mod_b".to_string(),
                    depends_on: vec!["t1".to_string()],
                },
            ],
        },
    );
    push(
        &coordinator,
        140,
        Tx::AgentRegister {
            worker_pubkey: worker.verifying_key().to_bytes(),
            role: AgentRole::Worker,
            model_tier: "tier-1".to_string(),
        },
    );
    push(
        &worker,
        150,
        Tx::LockClaim {
            task_id: "t1".to_string(),
            lease_until_ns: 200,
        },
    );
    push(
        &worker,
        160,
        Tx::ProofCandidate {
            task_id: "t1".to_string(),
            base_commit_hash: "base00".to_string(),
            git_commit_hash: "deadbeef".to_string(),
        },
    );
    push(
        &oracle,
        170,
        Tx::ProofVerified {
            task_id: "t1".to_string(),
            git_commit_hash: "deadbeef".to_string(),
            artifact_hash: [0x44; 32],
        },
    );

    let st_json = crate::state_to_json(&state, &blocks, 300);
    assert_eq!(st_json["phase"], "AutonomousExecution");
    assert_eq!(st_json["metrics"]["total_blocks"], 8);
    assert_eq!(st_json["metrics"]["task_status_counts"]["Completed"], 1);

    let q1 = crate::execute_query(
        &state,
        &blocks,
        "tx=ProofVerified task=t1 commit=deadbeef height>=1 height<=10 limit=5",
        300,
    );
    assert_eq!(q1["matched_block_count"], 1);
    assert_eq!(q1["matched_task_count"], 1);

    let q2 = crate::execute_query(&state, &blocks, "tx!=ProofVerified status=Ready mod_b", 300);
    assert_eq!(q2["matched_task_count"], 1);

    let signer_prefix =
        crate::query::encode_hex(&oracle.verifying_key().to_bytes())[..8].to_string();
    let q3 = crate::execute_query(&state, &blocks, &format!("signer={signer_prefix}"), 300);
    assert_eq!(q3["matched_block_count"], 1);

    let metrics = crate::render_prometheus_metrics(&state, &blocks, 300);
    assert!(metrics.contains("axiomledger_height 8"));
    assert!(metrics.contains("axiomledger_tasks_total{status=\"Completed\"} 1"));
    assert!(metrics.contains("axiomledger_blocks_total{tx=\"ProofVerified\"} 1"));

    let slsa = crate::build_evidence_json(&state, &blocks, true);
    assert_eq!(slsa["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(slsa["predicateType"], "https://slsa.dev/provenance/v1");
    let json_ev = crate::build_evidence_json(&state, &blocks, false);
    assert_eq!(json_ev["schema"], "axiomledger.compliance-evidence.v1");
}

#[test]
fn http_control_plane_ui_query_sse_bearer_auth_and_http_rpc_client() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    let tmp = TempDirGuard::new("http-control-plane");
    let human = key_from_seed(61);
    let auditor = key_from_seed(62);
    let oracle = key_from_seed(63);
    let coordinator = key_from_seed(64);

    let config = SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: Some(crate::HttpServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            api_token: Some("enterprise-secret-42".to_string()),
            session_issuer_pubkey: None,
            session_aud: "axiomledger-local".to_string(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant: None,
        }),
    };

    let server = SequencerServer::start(config).expect("start server with http");
    let http_addr = server.http_addr().expect("http addr").to_string();

    // GET / serves embedded Grafana-style Control Plane SPA without auth.
    let ui_resp = http_raw_request(&http_addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(ui_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(ui_resp.contains("AxiomLedger Control Plane"));

    // GET /healthz succeeds without auth.
    let health_resp = http_raw_request(
        &http_addr,
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(health_resp.contains("\"status\":\"ok\""));

    // GET /api/v1/state without Bearer token returns 401 Unauthorized.
    let unauth = http_raw_request(
        &http_addr,
        "GET /api/v1/state HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

    // GET /api/v1/state with ?token= in URL query string must be rejected (OWASP ASVS V3.1.1).
    let query_token_unauth = http_raw_request(
        &http_addr,
        "GET /api/v1/state?token=enterprise-secret-42 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(query_token_unauth.starts_with("HTTP/1.1 401 Unauthorized"));

    // GET /api/v1/state with valid Bearer token returns 200 OK with strict security headers.
    let auth_state = http_raw_request(
        &http_addr,
        "GET /api/v1/state HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer enterprise-secret-42\r\n\r\n",
    );
    assert!(auth_state.starts_with("HTTP/1.1 200 OK"));
    assert!(auth_state.contains("X-Content-Type-Options: nosniff"));
    assert!(auth_state.contains("X-Frame-Options: DENY"));
    assert!(auth_state.contains("Referrer-Policy: no-referrer"));
    assert!(auth_state.contains("Content-Security-Policy:"));
    assert!(auth_state.contains("\"phase\":\"Uninitialized\""));

    // Oversized header count (>64 headers) is rejected cleanly to prevent DoS.
    let mut header_flood = String::from("GET /healthz HTTP/1.1\r\nHost: localhost\r\n");
    for idx in 0..70 {
        header_flood.push_str(&format!("X-Flood-{idx}: v\r\n"));
    }
    header_flood.push_str("\r\n");
    let flood_resp = http_raw_request(&http_addr, &header_flood);
    assert!(flood_resp.is_empty());

    // Connect SSE listener using Authorization: Bearer header before proposing a block over HTTP RPC.
    let mut sse_stream = TcpStream::connect(&http_addr).expect("connect sse");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("sse timeout");
    sse_stream
        .write_all(
            b"GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer enterprise-secret-42\r\n\r\n",
        )
        .expect("write sse req");
    sse_stream.flush().expect("flush sse");
    let mut sse_reader = BufReader::new(sse_stream);
    let mut line = String::new();
    loop {
        line.clear();
        sse_reader.read_line(&mut line).expect("read sse header");
        if line.contains(": connected") {
            break;
        }
    }

    // Use LedgerClient::connect_http over HTTP with Bearer token to propose Block 0!
    let http_client = LedgerClient::connect_http(crate::HttpClientConfig {
        base_url: format!("http://{http_addr}"),
        api_token: Some("enterprise-secret-42".to_string()),
        ca_cert: None,
        client_cert: None,
        client_key: None,
    })
    .expect("connect http client");

    let blk0 = sign_block(
        &human,
        0,
        GENESIS_PREV_HASH,
        1000,
        Tx::IntentSubmitted {
            instructions_hash: [0xaa; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
    )
    .expect("sign blk0");
    let ack = http_client
        .propose_block(GENESIS_PREV_HASH, blk0)
        .expect("propose over http");
    assert!(matches!(ack, ProposeResponse::Ack { height: 0, .. }));

    // SSE stream immediately receives the committed block event!
    let mut received_event = false;
    for _ in 0..20 {
        line.clear();
        sse_reader.read_line(&mut line).expect("read sse line");
        if line.starts_with("data:") && line.contains("IntentSubmitted") {
            received_event = true;
            break;
        }
    }
    assert!(received_event, "SSE stream must push committed block event");

    // Verify /metrics, /api/v1/blocks, /api/v1/query, /api/v1/evidence, and 404.
    for (path, needle) in [
        ("/metrics", "axiomledger_height 1"),
        ("/api/v1/blocks?from=0&limit=10", "IntentSubmitted"),
        (
            "/api/v1/query?q=tx%3DIntentSubmitted",
            "\"matched_block_count\":1",
        ),
        (
            "/api/v1/evidence?format=slsa",
            "https://slsa.dev/provenance/v1",
        ),
        (
            "/api/v1/evidence?format=json",
            "axiomledger.compliance-evidence.v1",
        ),
    ] {
        let resp = http_raw_request(
            &http_addr,
            &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer enterprise-secret-42\r\n\r\n"),
        );
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "failed on {path}: {resp}"
        );
        assert!(resp.contains(needle), "missing {needle} on {path}: {resp}");
    }

    let not_found = http_raw_request(
        &http_addr,
        "GET /nope HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer enterprise-secret-42\r\n\r\n",
    );
    assert!(not_found.starts_with("HTTP/1.1 404 Not Found"));

    // POST /api/v1/assistant returns structured investigation response, chart, and executed query.
    let asst_body = r#"{"question":"Check Gate 5 readiness and rejections"}"#;
    let asst_resp = http_raw_request(
        &http_addr,
        &format!(
            "POST /api/v1/assistant HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer enterprise-secret-42\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            asst_body.len(),
            asst_body
        ),
    );
    assert!(asst_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(asst_resp.contains("\"executed_query\""));
    assert!(asst_resp.contains("\"mode\":\"local-nl\""));

    // Wrong Bearer token (both same-length and different-length) on HTTP RPC client fails cleanly.
    for tok in ["wrong-token", "short"] {
        let bad_client = LedgerClient::connect_http(crate::HttpClientConfig {
            base_url: format!("http://{http_addr}"),
            api_token: Some(tok.to_string()),
            ca_cert: None,
            client_cert: None,
            client_key: None,
        })
        .expect("construct bad token client");
        assert!(matches!(
            bad_client.get_state(),
            Err(LedgerdError::Transport(_))
        ));
    }

    // Blob put/get roundtrip over HTTP RPC.
    let blob_hash = http_client
        .put_blob(b"distributed-blob-payload")
        .expect("put_blob over http");
    assert_eq!(
        http_client.get_blob(blob_hash).expect("get_blob over http"),
        b"distributed-blob-payload"
    );

    server.shutdown().expect("shutdown");

    // Exercise tx_kind_name and tx_summary across all 5 ADR-0001 Tx variants.
    for tx in [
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
        Tx::ProofVerifiedWithMetrics {
            task_id: "task-m".to_string(),
            git_commit_hash: "abc123".to_string(),
            artifact_hash: [0x4b; 32],
            metrics: ledger_proto::OracleMetrics {
                cycles: 100,
                allocations: 1,
                wall_ms: 2,
                rlimit: Some(500),
                solver_version: None,
            },
        },
    ] {
        assert!(!crate::query::tx_kind_name(&tx).is_empty());
        assert!(!crate::query::tx_summary(&tx).is_empty());
    }
}

#[test]
fn native_rustls_mtls_enforces_client_certificates_and_cli_flags() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    let tmp = TempDirGuard::new("mtls-server");
    let human = key_from_seed(71);

    // 1. Generate ephemeral CA + Server cert (SAN 127.0.0.1 / localhost) + valid Client cert + rogue Client cert.
    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "AxiomLedger Test CA");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let mut srv_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("srv params");
    srv_params
        .distinguished_name
        .push(DnType::CommonName, "ledgerd");
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("srv cert");

    let cli_params = CertificateParams::new(vec!["oracle-1".to_string()]).expect("cli params");
    let cli_key = KeyPair::generate().expect("cli key");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_cert, &ca_key)
        .expect("cli cert");

    let ca_path = tmp.dir.join("ca.crt");
    let srv_cert_path = tmp.dir.join("server.crt");
    let srv_key_path = tmp.dir.join("server.key");
    let cli_cert_path = tmp.dir.join("client.crt");
    let cli_key_path = tmp.dir.join("client.key");
    fs::write(&ca_path, ca_cert.pem()).expect("write ca");
    fs::write(&srv_cert_path, srv_cert.pem()).expect("write srv cert");
    fs::write(&srv_key_path, srv_key.serialize_pem()).expect("write srv key");
    fs::write(&cli_cert_path, cli_cert.pem()).expect("write cli cert");
    fs::write(&cli_key_path, cli_key.serialize_pem()).expect("write cli key");

    // 2. CLI parser parses all enterprise HTTP/TLS/mTLS flags.
    let parsed_cfg = crate::parse_config_from([
        "ledgerd",
        "--ledger",
        tmp.ledger_path().to_str().expect("ledger"),
        "--meta-ledger",
        tmp.meta_path().to_str().expect("meta"),
        "--human-root-pubkey",
        &crate::query::encode_hex(&human.verifying_key().to_bytes()),
        "--propose-addr",
        &tmp.propose_addr(),
        "--tip-addr",
        &tmp.tip_addr(),
        "--http-addr",
        "127.0.0.1:0",
        "--api-token",
        "tok123",
        "--tls-cert",
        srv_cert_path.to_str().expect("cert"),
        "--tls-key",
        srv_key_path.to_str().expect("key"),
        "--tls-client-ca",
        ca_path.to_str().expect("ca"),
    ])
    .expect("parse tls cli");
    assert!(parsed_cfg.http.is_some());

    // 3. Start strict mTLS SequencerServer.
    let server = SequencerServer::start(parsed_cfg).expect("start mtls server");
    let https_addr = server.http_addr().expect("https addr").to_string();

    // Valid mTLS client with CA + client cert + Bearer token succeeds!
    let mtls_client = LedgerClient::connect_http(crate::HttpClientConfig {
        base_url: format!("https://{https_addr}"),
        api_token: Some("tok123".to_string()),
        ca_cert: Some(ca_path.clone()),
        client_cert: Some(cli_cert_path.clone()),
        client_key: Some(cli_key_path.clone()),
    })
    .expect("connect mtls client");
    let snap = mtls_client.get_state().expect("get_state over mTLS");
    assert!(matches!(
        snap,
        ProposeResponse::StateSnapshot {
            phase: WorkflowPhase::Uninitialized,
            height: 0,
            ..
        }
    ));

    // Client WITHOUT a client cert is rejected by strict mTLS!
    let no_cert_client = LedgerClient::connect_http(crate::HttpClientConfig {
        base_url: format!("https://{https_addr}"),
        api_token: Some("tok123".to_string()),
        ca_cert: Some(ca_path.clone()),
        client_cert: None,
        client_key: None,
    })
    .expect("construct no-cert client");
    assert!(matches!(
        no_cert_client.get_state(),
        Err(LedgerdError::Transport(_))
    ));

    // Validation errors for mismatched TLS flags.
    assert!(matches!(
        LedgerClient::connect_http(crate::HttpClientConfig {
            base_url: format!("https://{https_addr}"),
            api_token: None,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        }),
        Err(LedgerdError::Transport(_))
    ));
    assert!(matches!(
        LedgerClient::connect_http(crate::HttpClientConfig {
            base_url: "ftp://invalid".to_string(),
            api_token: None,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        }),
        Err(LedgerdError::Transport(_))
    ));

    server.shutdown().expect("shutdown mtls server");
}

#[test]
fn query_projections_cover_all_tx_variants_phases_board_and_leases() {
    let human = key_from_seed(81);
    let auditor = key_from_seed(82);
    let oracle = key_from_seed(83);
    let coordinator = key_from_seed(84);
    let worker = key_from_seed(85);

    // Exercise tx_kind_name, tx_task_id, tx_commit_hash, and tx_summary across every Tx variant.
    let all_txs = vec![
        Tx::IntentSubmitted {
            instructions_hash: [1; 32],
            external_auditor_pubkey: auditor.verifying_key().to_bytes(),
            oracle_pubkey: oracle.verifying_key().to_bytes(),
            coordinator_pubkey: coordinator.verifying_key().to_bytes(),
        },
        Tx::BlueprintValidated {
            draft_spec_manifest_hash: [2; 32],
            audit_report_hash: [3; 32],
        },
        Tx::BlueprintRejected {
            audit_report_hash: [4; 32],
        },
        Tx::BlueprintConfirmed {
            frozen_spec_manifest: vec![FileHash {
                path: "specs/a.rs".to_string(),
                blake3: [5; 32],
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
            final_commit_hash: "c0ffee".to_string(),
            test_report_hash: [6; 32],
        },
        Tx::WorkRejected {
            test_report_hash: [7; 32],
            reopen_tasks: vec!["t1".to_string()],
        },
        Tx::BlueprintSealed {
            final_tip_hash: [8; 32],
        },
        Tx::AgentRegister {
            worker_pubkey: worker.verifying_key().to_bytes(),
            role: AgentRole::Worker,
            model_tier: "t".to_string(),
        },
        Tx::LockClaim {
            task_id: "t1".to_string(),
            lease_until_ns: 500,
        },
        Tx::BoardPost {
            task_id: "t1".to_string(),
            kind: BoardPostKind::Handoff,
            payload_hash: [9; 32],
        },
        Tx::TaskSplit {
            parent_task_id: "t1".to_string(),
            subtasks: vec![],
        },
        Tx::ProofCandidate {
            task_id: "t1".to_string(),
            base_commit_hash: "b0".to_string(),
            git_commit_hash: "c1".to_string(),
        },
        Tx::ProofVerified {
            task_id: "t1".to_string(),
            git_commit_hash: "c1".to_string(),
            artifact_hash: [10; 32],
        },
        Tx::ProofRejected {
            task_id: "t1".to_string(),
            git_commit_hash: "c1".to_string(),
            error_log_hash: [11; 32],
        },
        Tx::LeaseExpire {
            task_id: "t1".to_string(),
        },
        Tx::IntentUpdated {
            instructions_hash: [12; 32],
        },
        Tx::BlueprintRevisionRequested {
            reason_hash: [13; 32],
        },
        Tx::DagAmended { tasks: vec![] },
        Tx::OrgPolicySet {
            required_auditor_approvals: 2,
            additional_auditor_pubkeys: vec![],
            protected_paths: vec!["auth/".to_string()],
        },
    ];
    let mut blocks = Vec::new();
    for (idx, tx) in all_txs.into_iter().enumerate() {
        let blk =
            sign_block(&human, idx as u64, GENESIS_PREV_HASH, 100 + idx as i64, tx).expect("sign");
        let j = crate::block_to_json(&blk);
        assert!(!j["tx_kind"].as_str().expect("kind").is_empty());
        assert!(!j["summary"].as_str().expect("summary").is_empty());
        blocks.push(blk);
    }

    // Build a state covering all task statuses (Blocked, Ready, Locked active, Locked expired,
    // PendingVerification, Completed, Split) + swarm_board entry + multiple WorkflowPhases.
    let mut state = ledger_core::LedgerState::new(human.verifying_key().to_bytes());
    state.swarm_board.push(ledger_core::BoardEntry {
        height: 10,
        timestamp_ns: 200,
        signer_uuid: [0xaa; 16],
        task_id: "t1".to_string(),
        kind: BoardPostKind::Handoff,
        payload_hash: [0xbb; 32],
    });
    for (id, status, lease) in [
        ("t_blocked", ledger_core::TaskStatus::Blocked, None),
        ("t_ready", ledger_core::TaskStatus::Ready, None),
        (
            "t_locked_active",
            ledger_core::TaskStatus::Locked,
            Some(5_000_000_000),
        ),
        (
            "t_locked_expired",
            ledger_core::TaskStatus::Locked,
            Some(100),
        ),
        (
            "t_pending",
            ledger_core::TaskStatus::PendingVerification,
            None,
        ),
        ("t_done", ledger_core::TaskStatus::Completed, None),
        ("t_split", ledger_core::TaskStatus::Split, None),
    ] {
        state.tasks.insert(
            id.to_string(),
            ledger_core::TaskState {
                id: id.to_string(),
                target_module: format!("mod_{id}"),
                depends_on: Vec::new(),
                status,
                locked_by: Some([0x11; 16]),
                lease_until_ns: lease,
                pending_base_commit: None,
                pending_commit: Some("abc123".to_string()),
                retry_count: 0,
            },
        );
    }

    for phase in [
        WorkflowPhase::Uninitialized,
        WorkflowPhase::AwaitingBlueprintAudit,
        WorkflowPhase::AwaitingBlueprintRevision,
        WorkflowPhase::AwaitingBlueprintConfirm,
        WorkflowPhase::AwaitingDagConfirm,
        WorkflowPhase::AutonomousExecution,
        WorkflowPhase::AwaitingExternalVerification,
        WorkflowPhase::AwaitingSeal,
        WorkflowPhase::Sealed,
    ] {
        state.phase = phase;
        let st = crate::state_to_json(&state, &blocks, 1_000_000_000);
        assert_eq!(st["metrics"]["active_leases"], 1);
        assert_eq!(st["metrics"]["expired_leases"], 1);
        let prom = crate::render_prometheus_metrics(&state, &blocks, 1_000_000_000);
        assert!(prom.contains("axiomledger_expired_leases 1"));
    }

    // Exercise each individual non-matching query filter branch without short-circuiting.
    for q in [
        "height>=100",
        "height<=0",
        "tx=NoSuch",
        "tx!=IntentSubmitted",
        "task=missing",
        "signer=ffffffff",
        "commit=zzzzzzzz",
        "status=NoSuch",
        "unmatched_free_term",
    ] {
        let _ = crate::execute_query(&state, &blocks, q, 1_000_000_000);
    }

    let commit_hit = crate::execute_query(&state, &blocks, "commit=abc123", 1_000_000_000);
    assert_eq!(commit_hit["matched_task_count"], 7);
}

#[test]
fn http_tls_client_and_server_error_paths_and_server_only_tls() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let tmp = TempDirGuard::new("http-tls-errors");
    let human = key_from_seed(91);

    let empty_pem = tmp.dir.join("empty.pem");
    let bad_pem = tmp.dir.join("bad.pem");
    fs::write(&empty_pem, "").expect("write empty pem");
    fs::write(
        &bad_pem,
        "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
    )
    .expect("write bad pem");
    let missing = tmp.dir.join("missing.pem");

    // Server TLS config error paths: missing cert, empty cert, invalid PEM, invalid key, missing/empty/bad client CA.
    assert!(crate::build_rustls_server_config(&missing, &missing, None).is_err());
    assert!(crate::build_rustls_server_config(&empty_pem, &empty_pem, None).is_err());
    assert!(crate::build_rustls_server_config(&bad_pem, &bad_pem, None).is_err());

    let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Test CA 2");
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let srv_params = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("srv params");
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("srv cert");

    let ca_path = tmp.dir.join("ca.crt");
    let srv_cert_path = tmp.dir.join("srv.crt");
    let srv_key_path = tmp.dir.join("srv.key");
    fs::write(&ca_path, ca_cert.pem()).expect("write ca");
    fs::write(&srv_cert_path, srv_cert.pem()).expect("write srv cert");
    fs::write(&srv_key_path, srv_key.serialize_pem()).expect("write srv key");

    assert!(crate::build_rustls_server_config(&srv_cert_path, &missing, None).is_err());
    assert!(
        crate::build_rustls_server_config(&srv_cert_path, &srv_key_path, Some(&missing)).is_err()
    );
    assert!(
        crate::build_rustls_server_config(&srv_cert_path, &srv_key_path, Some(&empty_pem)).is_err()
    );
    assert!(
        crate::build_rustls_server_config(&srv_cert_path, &srv_key_path, Some(&bad_pem)).is_err()
    );
    assert!(crate::build_rustls_server_config(&srv_cert_path, &srv_key_path, None).is_ok());

    // Mismatched TLS flags on SequencerServer::start fail cleanly.
    for http_cfg in [
        crate::HttpServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            api_token: None,
            session_issuer_pubkey: None,
            session_aud: "axiomledger-local".to_string(),
            tls_cert: Some(srv_cert_path.clone()),
            tls_key: None,
            tls_client_ca: None,
            assistant: None,
        },
        crate::HttpServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            api_token: None,
            session_issuer_pubkey: None,
            session_aud: "axiomledger-local".to_string(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: Some(ca_path.clone()),
            assistant: None,
        },
    ] {
        let cfg = SequencerConfig {
            ledger_path: tmp.ledger_path(),
            meta_ledger_path: tmp.meta_path(),
            blobs_dir: None,
            human_root_pubkey: human.verifying_key().to_bytes(),
            propose_addr: tmp.propose_addr(),
            tip_addr: tmp.tip_addr(),
            max_clock_skew_ns: None,
            http: Some(http_cfg),
        };
        assert!(SequencerServer::start(cfg).is_err());
    }

    // Start plain HTTP server (no token) to test LedgerClient::connect("http://..."),
    // malformed HTTP requests, oversized Content-Length, and invalid RPC payload.
    let plain_cfg = SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: Some(crate::HttpServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            api_token: None,
            session_issuer_pubkey: None,
            session_aud: "axiomledger-local".to_string(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant: None,
        }),
    };
    let server = SequencerServer::start(plain_cfg).expect("start plain http server");
    let http_addr = server.http_addr().expect("http addr").to_string();

    let via_connect = LedgerClient::connect(&format!("http://{http_addr}")).expect("connect http");
    assert!(matches!(
        via_connect.get_state().expect("get_state"),
        ProposeResponse::StateSnapshot { height: 0, .. }
    ));

    // Empty TCP connection (EOF before request line) and SSE heartbeat ping.
    drop(std::net::TcpStream::connect(&http_addr).expect("connect eof"));
    {
        let mut sse = std::net::TcpStream::connect(&http_addr).expect("connect sse ping");
        sse.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        sse.write_all(b"GET /api/v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("write sse");
        sse.flush().expect("flush");
        let mut buf = [0u8; 256];
        let mut total = String::new();
        for _ in 0..4 {
            if let Ok(n) = sse.read(&mut buf) {
                total.push_str(&String::from_utf8_lossy(&buf[..n]));
                if total.contains(": ping") {
                    break;
                }
            }
        }
        assert!(total.contains(": ping"));
    }

    // Malformed HTTP request line, oversized Content-Length, and invalid postcard body on /api/v1/rpc.
    let _ = http_raw_request(&http_addr, "BADLINE\r\n\r\n");
    let _ = http_raw_request(
        &http_addr,
        "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\n\r\n",
    );
    let bad_rpc = http_raw_request(
        &http_addr,
        "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nxyz",
    );
    assert!(bad_rpc.starts_with("HTTP/1.1 200 OK"));

    // URL query parser handles bare flags, '+', valid %xx, and invalid %zz.
    let qp = crate::http::parse_query_params("flag&q=a+b%20%ZZ%2f");
    assert_eq!(qp.get("flag").map(String::as_str), Some(""));
    assert_eq!(qp.get("q").map(String::as_str), Some("a b %ZZ/"));

    server.shutdown().expect("shutdown plain http");

    // Client config validation errors: empty host, bad port, missing/empty CA, half mTLS.
    for bad in [
        crate::HttpClientConfig {
            base_url: "http://".to_string(),
            api_token: None,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        },
        crate::HttpClientConfig {
            base_url: "http://localhost:notaport".to_string(),
            api_token: None,
            ca_cert: None,
            client_cert: None,
            client_key: None,
        },
        crate::HttpClientConfig {
            base_url: "https://localhost".to_string(),
            api_token: None,
            ca_cert: Some(missing.clone()),
            client_cert: None,
            client_key: None,
        },
        crate::HttpClientConfig {
            base_url: "https://localhost".to_string(),
            api_token: None,
            ca_cert: Some(empty_pem.clone()),
            client_cert: None,
            client_key: None,
        },
        crate::HttpClientConfig {
            base_url: "https://localhost".to_string(),
            api_token: None,
            ca_cert: Some(ca_path.clone()),
            client_cert: Some(srv_cert_path.clone()),
            client_key: None,
        },
        crate::HttpClientConfig {
            base_url: "https://localhost".to_string(),
            api_token: None,
            ca_cert: Some(ca_path.clone()),
            client_cert: Some(missing.clone()),
            client_key: Some(srv_key_path.clone()),
        },
        crate::HttpClientConfig {
            base_url: "https://localhost".to_string(),
            api_token: None,
            ca_cert: Some(bad_pem.clone()),
            client_cert: None,
            client_key: None,
        },
        crate::HttpClientConfig {
            base_url: "https://localhost".to_string(),
            api_token: None,
            ca_cert: Some(ca_path.clone()),
            client_cert: Some(bad_pem),
            client_key: Some(srv_key_path.clone()),
        },
        crate::HttpClientConfig {
            base_url: "https://localhost".to_string(),
            api_token: None,
            ca_cert: Some(ca_path.clone()),
            client_cert: Some(srv_cert_path.clone()),
            client_key: Some(missing),
        },
    ] {
        assert!(LedgerClient::connect_http(bad).is_err());
    }

    // Unreachable HTTP port fails cleanly with Transport error.
    let unreachable_client = LedgerClient::connect_http(crate::HttpClientConfig {
        base_url: "http://127.0.0.1:1".to_string(),
        api_token: None,
        ca_cert: None,
        client_cert: None,
        client_key: None,
    })
    .expect("construct unreachable client");
    assert!(matches!(
        unreachable_client.get_state(),
        Err(LedgerdError::Transport(_))
    ));

    // Mock TCP server returning a response without Content-Length and a malformed status line.
    let mock_listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    let mock_thread = std::thread::spawn(move || {
        for (idx, stream_res) in mock_listener.incoming().take(2).enumerate() {
            let mut s = stream_res.expect("accept mock");
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf);
            if idx == 0 {
                let _ = s.write_all(b"GARBAGE_STATUS\r\n\r\n");
            } else {
                let resp = crate::encode_response(&ProposeResponse::Blocks { blocks: Vec::new() })
                    .expect("encode");
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(&resp);
                let _ = s.flush();
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        }
    });
    let mock_client = LedgerClient::connect_http(crate::HttpClientConfig {
        base_url: format!("http://{mock_addr}"),
        api_token: None,
        ca_cert: None,
        client_cert: None,
        client_key: None,
    })
    .expect("connect mock");
    assert!(mock_client.get_state().is_err());
    assert!(mock_client
        .get_blocks(0)
        .expect("eof body blocks")
        .is_empty());
    mock_thread.join().expect("join mock");
}

#[test]
fn assistant_engine_nl_routing_wrapped_llm_invocation_and_fallback() {
    let tmp = TempDirGuard::new("assistant-blobs");
    let blob_store = BlobStore::open(tmp.dir.join("blobs")).expect("open blobs");
    let err_hash = blob_store
        .put(b"Oracle rejected: frozen spec hash mismatch on specs/core.rs")
        .expect("put rejection log");

    let human = key_from_seed(95);
    let mut state = ledger_core::LedgerState::new(human.verifying_key().to_bytes());
    state.tasks.insert(
        "task_pay".to_string(),
        ledger_core::TaskState {
            id: "task_pay".to_string(),
            target_module: "src/pay.rs".to_string(),
            depends_on: Vec::new(),
            status: ledger_core::TaskStatus::Locked,
            locked_by: Some([0x11; 16]),
            lease_until_ns: Some(10),
            pending_base_commit: None,
            pending_commit: None,
            retry_count: 0,
        },
    );
    let blocks = vec![sign_block(
        &human,
        0,
        GENESIS_PREV_HASH,
        100,
        Tx::ProofRejected {
            task_id: "task_pay".to_string(),
            git_commit_hash: "bad123".to_string(),
            error_log_hash: err_hash,
        },
    )
    .expect("sign")];

    assert!(
        crate::translate_nl_to_query("show rejections for task_pay", &state)
            .contains("tx=Rejected task=task_pay")
    );
    assert!(crate::translate_nl_to_query("show verified proofs", &state).contains("tx=Verified"));
    assert!(crate::translate_nl_to_query("show auditor policy", &state).contains("tx=OrgPolicySet"));
    assert!(crate::translate_nl_to_query("check expired leases", &state).contains("status=Locked"));
    assert!(crate::translate_nl_to_query("show blocked tasks", &state).contains("status=Blocked"));
    assert!(crate::translate_nl_to_query("ready tasks", &state).contains("status=Ready"));
    assert!(crate::translate_nl_to_query("completed tasks", &state).contains("status=Completed"));

    for q in [
        "Why did task_pay fail?",
        "Check Gate 5 seal readiness",
        "Summarize overall status",
    ] {
        let res = crate::run_assistant_query(&state, &blocks, Some(&blob_store), q, 1_000, None);
        assert_eq!(res["mode"], "local-nl");
        assert_eq!(res["ledger_context"]["verified_blob_count"], 1);
        assert!(!res["answer"].as_str().expect("answer").is_empty());
    }
    let fail_res = crate::run_assistant_query(
        &state,
        &blocks,
        Some(&blob_store),
        "Why did task_pay fail?",
        1_000,
        None,
    );
    assert!(fail_res["answer"]
        .as_str()
        .expect("answer")
        .contains("frozen spec hash mismatch"));

    let (echo_cmd, echo_args) = if cfg!(windows) {
        (
            "cmd".to_string(),
            vec!["/C".to_string(), "echo".to_string(), "LLM_OK".to_string()],
        )
    } else {
        ("echo".to_string(), vec!["LLM_OK".to_string()])
    };
    let llm_ok = crate::run_assistant_query(
        &state,
        &blocks,
        Some(&blob_store),
        "summarize",
        1_000,
        Some(&crate::AssistantConfig {
            cmd: echo_cmd,
            args: echo_args,
        }),
    );
    assert_eq!(llm_ok["mode"], "llm");
    assert!(llm_ok["answer"]
        .as_str()
        .expect("llm answer")
        .contains("LLM_OK"));

    let fallback = crate::run_assistant_query(
        &state,
        &blocks,
        None,
        "summarize",
        1_000,
        Some(&crate::AssistantConfig {
            cmd: "nonexistent-wrapped-llm-bin-xyz".to_string(),
            args: vec!["{prompt}".to_string()],
        }),
    );
    assert_eq!(fallback["mode"], "local-nl-fallback");
    assert!(fallback["provider_error"].as_str().is_some());

    // Non-zero exit and empty stdout from wrapped LLM both trigger clean fallback.
    let (fail_cmd, fail_args, empty_args) = if cfg!(windows) {
        (
            "cmd".to_string(),
            vec!["/C".to_string(), "exit".to_string(), "1".to_string()],
            vec!["/C".to_string(), "rem".to_string()],
        )
    } else {
        (
            "sh".to_string(),
            vec!["-c".to_string(), "exit 1".to_string()],
            vec!["-c".to_string(), "true".to_string()],
        )
    };
    let nonzero_res = crate::run_assistant_query(
        &state,
        &blocks,
        Some(&blob_store),
        "summarize",
        1_000,
        Some(&crate::AssistantConfig {
            cmd: fail_cmd.clone(),
            args: fail_args,
        }),
    );
    assert_eq!(nonzero_res["mode"], "local-nl-fallback");
    let empty_res = crate::run_assistant_query(
        &state,
        &blocks,
        Some(&blob_store),
        "summarize",
        1_000,
        Some(&crate::AssistantConfig {
            cmd: fail_cmd,
            args: empty_args,
        }),
    );
    assert_eq!(empty_res["mode"], "local-nl-fallback");
}

#[test]
fn sprint1_http_dos_caps_sse_limit_and_assistant_timeout_sanitization() {
    // 1. Assistant timeout kills hung process and returns sanitized error without leaking stderr.
    let (sleep_cmd, sleep_args, secret_err_cmd, secret_err_args) = if cfg!(windows) {
        (
            "ping".to_string(),
            vec!["-n".to_string(), "4".to_string(), "127.0.0.1".to_string()],
            "cmd".to_string(),
            vec![
                "/C".to_string(),
                "echo TOP_SECRET_LEAK 1>&2 && exit 1".to_string(),
            ],
        )
    } else {
        (
            "sleep".to_string(),
            vec!["3".to_string()],
            "sh".to_string(),
            vec![
                "-c".to_string(),
                "echo TOP_SECRET_LEAK >&2; exit 1".to_string(),
            ],
        )
    };
    let timeout_err = crate::assistant::invoke_wrapped_llm_with_timeout(
        &crate::AssistantConfig {
            cmd: sleep_cmd,
            args: sleep_args,
        },
        "hello",
        Duration::from_millis(60),
    )
    .expect_err("hung assistant must time out");
    assert!(timeout_err.contains("timed out"));

    let sanitized_err = crate::assistant::invoke_wrapped_llm_with_timeout(
        &crate::AssistantConfig {
            cmd: secret_err_cmd,
            args: secret_err_args,
        },
        "hello",
        Duration::from_secs(5),
    )
    .expect_err("failing assistant must return sanitized error");
    assert!(!sanitized_err.contains("TOP_SECRET_LEAK"));
    assert!(sanitized_err.contains("exited with status"));

    // 2. EventHub enforces MAX_SSE_SUBSCRIBERS cap cleanly and stream_sse returns 503 when full.
    let hub = std::sync::Arc::new(crate::http::EventHub::default());
    let mut live_subs = Vec::new();
    for _ in 0..64 {
        live_subs.push(hub.subscribe().expect("within subscriber cap"));
    }
    assert!(
        hub.subscribe().is_none(),
        "65th subscriber must be rejected"
    );
    let mut sse_503_buf = Vec::new();
    let shutdown_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    crate::http::stream_sse(&mut sse_503_buf, &hub, &shutdown_flag)
        .expect("stream_sse returns 503 cleanly when full");
    let sse_503_text = String::from_utf8(sse_503_buf).expect("utf8");
    assert!(sse_503_text.starts_with("HTTP/1.1 503 Service Unavailable"));
    assert!(sse_503_text.contains("too many concurrent SSE subscribers"));
    drop(live_subs);
    assert!(
        hub.subscribe().is_some(),
        "dropped subscribers must be pruned so new ones succeed"
    );

    // 2b. try_acquire_connection enforces concurrency cap and releases on Drop.
    let conn_counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let g1 = crate::http::try_acquire_connection(&conn_counter, 1).expect("first conn allowed");
    assert!(crate::http::try_acquire_connection(&conn_counter, 1).is_none());
    drop(g1);
    assert!(crate::http::try_acquire_connection(&conn_counter, 1).is_some());

    // 3. Oversized HTTP header line (> 8192 bytes) and non-loopback 0.0.0.0 bind warning.
    let tmp = TempDirGuard::new("sprint1-http-limits");
    let human = key_from_seed(97);
    let server = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: human.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: Some(crate::HttpServerConfig {
            bind_addr: "0.0.0.0:0".to_string(),
            api_token: None,
            session_issuer_pubkey: None,
            session_aud: "axiomledger-local".to_string(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant: None,
        }),
    })
    .expect("start non-loopback server");
    let port = server
        .http_addr()
        .expect("http addr")
        .rsplit(':')
        .next()
        .expect("port");
    let local_target = format!("127.0.0.1:{port}");
    let huge_header = format!(
        "GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Huge: {}\r\n\r\n",
        "A".repeat(9000)
    );
    let huge_resp = http_raw_request(&local_target, &huge_header);
    assert!(huge_resp.is_empty());

    // Malformed request line, oversized Content-Length, and invalid postcard /api/v1/rpc body.
    assert!(http_raw_request(&local_target, "MALFORMED\r\n\r\n").is_empty());
    assert!(http_raw_request(
        &local_target,
        "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999\r\n\r\n"
    )
    .is_empty());
    let bad_rpc = http_raw_request(
        &local_target,
        "POST /api/v1/rpc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n\x01\x02\x03",
    );
    assert!(bad_rpc.starts_with("HTTP/1.1 200 OK"));

    // Non-UTF8 header bytes are rejected cleanly.
    {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(&local_target).expect("connect non-utf8");
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        s.write_all(b"GET /healthz HTTP/1.1\r\nX-Bad: \xff\xfe\r\n\r\n")
            .expect("write");
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        assert!(buf.is_empty());
    }

    // stream_sse delivers broadcast events and exits cleanly when EventHub drops (Disconnected).
    let sse_hub = std::sync::Arc::new(crate::http::EventHub::default());
    let sse_hub_clone = std::sync::Arc::clone(&sse_hub);
    let sse_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sse_stop_clone = std::sync::Arc::clone(&sse_stop);
    let sse_thread = std::thread::spawn(move || {
        let mut out = Vec::new();
        crate::http::stream_sse(&mut out, &sse_hub_clone, &sse_stop_clone).expect("sse");
        String::from_utf8(out).expect("utf8")
    });
    std::thread::sleep(Duration::from_millis(30));
    sse_hub.broadcast("{\"height\":99}");
    std::thread::sleep(Duration::from_millis(30));
    drop(sse_hub);
    sse_stop.store(true, std::sync::atomic::Ordering::Release);
    let sse_text = sse_thread.join().expect("join sse");
    assert!(sse_text.contains("data: {\"height\":99}"));

    // Stage A T1.2-T1.6: /api/v1/proposals, /api/v1/profiles, secret redaction, OIDC session tokens,
    // --airgap endpoint enforcement, and cryptographic Read-Replica sync.
    let props_resp = http_raw_request(
        &local_target,
        "GET /api/v1/proposals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(props_resp.starts_with("HTTP/1.1 200 OK"));
    let profs_resp = http_raw_request(
        &local_target,
        "GET /api/v1/profiles HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(profs_resp.starts_with("HTTP/1.1 200 OK"));

    // Secret redaction in assistant context.
    let redacted = crate::redact_sensitive_text(
        "ok ghp_secret123 sk-openai999 github_pat_abc AIzaSyD123 AKIAIOSFODNN7 AXIOMLEDGER-ENC-KEY-V1:a:b:c safe",
    );
    assert!(!redacted.contains("ghp_secret123"));
    assert!(!redacted.contains("sk-openai999"));
    assert!(!redacted.contains("github_pat_abc"));
    assert!(!redacted.contains("AIzaSyD123"));
    assert!(!redacted.contains("AKIAIOSFODNN7"));
    assert!(!redacted.contains("AXIOMLEDGER-ENC-KEY-V1"));
    assert!(redacted.contains("ok"));
    assert!(redacted.contains("safe"));

    // OAuth 2.1 / OIDC short-lived session token signing & verification (valid, expired, wrong aud, forged).
    let issuer = key_from_seed(88);
    let issuer_pub = issuer.verifying_key().to_bytes();
    let claims = crate::SessionClaims {
        sub: "alice@oakplume.com".to_string(),
        org_id: "org-acme".to_string(),
        aud: "inst-prod-1".to_string(),
        role: "org_admin".to_string(),
        permissions: vec!["ledger:approve:gate3".to_string()],
        iat: 1_000,
        exp: 2_000,
    };
    let tok = crate::sign_session_token(&claims, &issuer).expect("sign session");
    let verified = crate::verify_session_token(&tok, &issuer_pub, "inst-prod-1", 1_500)
        .expect("verify session");
    assert_eq!(verified, claims);
    assert!(crate::verify_session_token(
        &tok.to_ascii_uppercase().replace("AXSESS.", "axsess."),
        &issuer_pub,
        "inst-prod-1",
        1_500
    )
    .is_ok());
    assert!(crate::verify_session_token(&tok, &issuer_pub, "inst-other", 1_500).is_err());
    assert!(crate::verify_session_token(&tok, &issuer_pub, "inst-prod-1", 2_001).is_err());
    assert!(crate::verify_session_token("bad-prefix", &issuer_pub, "inst-prod-1", 1_500).is_err());
    assert!(
        crate::verify_session_token("axsess.nodot", &issuer_pub, "inst-prod-1", 1_500).is_err()
    );
    assert!(crate::verify_session_token("axsess.a.bb", &issuer_pub, "inst-prod-1", 1_500).is_err());
    assert!(
        crate::verify_session_token("axsess.aa.bb", &issuer_pub, "inst-prod-1", 1_500).is_err()
    );
    assert!(
        crate::verify_session_token("axsess.zz.yy", &issuer_pub, "inst-prod-1", 1_500).is_err()
    );
    let mut bad_pub = [0u8; 32];
    bad_pub[0] = 2;
    assert!(crate::verify_session_token(&tok, &bad_pub, "inst-prod-1", 1_500).is_err());
    let mut tampered = tok.clone();
    tampered.pop();
    tampered.push(if tok.ends_with('0') { '1' } else { '0' });
    assert!(crate::verify_session_token(&tampered, &issuer_pub, "inst-prod-1", 1_500).is_err());
    let mut bad_claims = claims.clone();
    bad_claims.exp = 500;
    assert!(crate::sign_session_token(&bad_claims, &issuer).is_err());

    // --airgap endpoint validation allows local/RFC1918/allowlisted and rejects public internet hosts.
    assert!(crate::validate_airgap_endpoint("ipc:///tmp/ledger.ipc", &[]).is_ok());
    assert!(crate::validate_airgap_endpoint("inproc://test", &[]).is_ok());
    assert!(crate::validate_airgap_endpoint("http://localhost:8443", &[]).is_ok());
    assert!(crate::validate_airgap_endpoint("http://127.0.0.1:8443", &[]).is_ok());
    assert!(crate::validate_airgap_endpoint("https://10.20.0.5:8443/api", &[]).is_ok());
    assert!(crate::validate_airgap_endpoint("https://192.168.1.50:8443", &[]).is_ok());
    assert!(crate::validate_airgap_endpoint("http://[::1]:8443", &[]).is_ok());
    assert!(crate::validate_airgap_endpoint(
        "https://git.internal.corp/repo",
        &["git.internal.corp".to_string()]
    )
    .is_ok());
    assert!(crate::validate_airgap_endpoint("https://api.openai.com/v1", &[]).is_err());
    assert!(crate::validate_airgap_endpoint("https://8.8.8.8:443", &[]).is_err());

    // Commit AgentProfileRegistered + ProposalSubmitted, then verify /api/v1/proposals, /api/v1/profiles,
    // and Read-Replica cryptographic sync from primary ledgerd.
    let primary_client = LedgerClient::connect(server.propose_addr()).expect("connect primary");
    let prop_blk = sign_block(
        &human,
        0,
        GENESIS_PREV_HASH,
        100,
        Tx::AgentProfileRegistered {
            manifest: ledger_proto::SpawnPolicyManifest {
                agent_pubkey: key_from_seed(77).verifying_key().to_bytes(),
                profile: ledger_proto::AgentProfile::EnterpriseAutomation,
                approval_policy: ledger_proto::ApprovalPolicy::HitlStep,
                allowed_tools: vec!["query_ledger".to_string()],
                read_only: true,
                max_steps: 10,
            },
        },
    )
    .expect("sign profile blk");
    let tip0 = match primary_client
        .propose_block(GENESIS_PREV_HASH, prop_blk)
        .expect("propose")
    {
        ProposeResponse::Ack { block_hash, .. } => block_hash,
        other => panic!("expected ack, got {other:?}"),
    };
    let sub_blk = sign_block(
        &human,
        1,
        tip0,
        200,
        Tx::ProposalSubmitted {
            proposal_id: "prop-ui-1".to_string(),
            kind: ledger_proto::ProposalKind::IntentDraft,
            summary: "Draft v0.8 intent".to_string(),
            payload_hash: [0x55; 32],
        },
    )
    .expect("sign proposal blk");
    assert!(matches!(
        primary_client
            .propose_block(tip0, sub_blk)
            .expect("propose"),
        ProposeResponse::Ack { height: 1, .. }
    ));

    let props_filled = http_raw_request(
        &local_target,
        "GET /api/v1/proposals HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(props_filled.contains("prop-ui-1"));
    let profs_filled = http_raw_request(
        &local_target,
        "GET /api/v1/profiles HTTP/1.1\r\nHost: localhost\r\n\r\n",
    );
    assert!(profs_filled.contains("EnterpriseAutomation"));

    let replica_path = tmp.dir.join("replica.ledger");
    let synced = crate::sync_replica_from_primary(
        &primary_client,
        &replica_path,
        human.verifying_key().to_bytes(),
    )
    .expect("sync replica");
    assert_eq!(synced, 2);
    let synced_again = crate::sync_replica_from_primary(
        &primary_client,
        &replica_path,
        human.verifying_key().to_bytes(),
    )
    .expect("sync replica idempotent");
    assert_eq!(synced_again, 0);
    let wrong_root_replica = tmp.dir.join("wrong-root-replica.ledger");
    assert!(
        crate::sync_replica_from_primary(&primary_client, &wrong_root_replica, [0x99; 32]).is_err()
    );

    server.shutdown().expect("shutdown");

    // Exercise tx_kind_name and tx_summary across all 5 ADR-0001 Tx variants.
    for tx in [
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
        Tx::ProofVerifiedWithMetrics {
            task_id: "task-m".to_string(),
            git_commit_hash: "abc123".to_string(),
            artifact_hash: [0x4b; 32],
            metrics: ledger_proto::OracleMetrics {
                cycles: 100,
                allocations: 1,
                wall_ms: 2,
                rlimit: Some(500),
                solver_version: None,
            },
        },
    ] {
        assert!(!crate::query::tx_kind_name(&tx).is_empty());
        assert!(!crate::query::tx_summary(&tx).is_empty());
    }
}

#[test]
fn f2_f4_f6_airgap_cli_session_auth_redaction_and_assistant_400() {
    let issuer = SigningKey::from_bytes(&[0x51; 32]);
    let issuer_hex = crate::query::encode_hex(&issuer.verifying_key().to_bytes());

    assert!(crate::cli::parse_config_from([
        "ledgerd",
        "--ledger",
        "a.ledger",
        "--meta-ledger",
        "m.ledger",
        "--human-root-pubkey",
        &issuer_hex,
        "--propose-addr",
        "tcp://8.8.8.8:7000",
        "--tip-addr",
        "ipc:///tmp/ok.ipc",
        "--airgap",
    ])
    .is_err());

    let parsed = crate::cli::parse_config_from([
        "ledgerd",
        "--ledger",
        "a.ledger",
        "--meta-ledger",
        "m.ledger",
        "--human-root-pubkey",
        &issuer_hex,
        "--propose-addr",
        "ipc:///tmp/p.ipc",
        "--tip-addr",
        "ipc:///tmp/t.ipc",
        "--http-addr",
        "127.0.0.1:0",
        "--airgap",
        "--allow-host",
        "internal.local",
        "--session-issuer-pubkey",
        &issuer_hex,
        "--session-aud",
        "aud-local",
    ])
    .expect("airgap local config ok");
    assert!(parsed.http.expect("http").session_issuer_pubkey.is_some());

    let pem_begin = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
    let pem_end = concat!("-----END ", "RSA PRIVATE KEY-----");
    let sample = format!(
        "Bearer mytok \"ghp_abc123\" token=AKIA999 sk-live999 key 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef eyJhbGciOi.payload.sig {pem_begin}\nabc\n{pem_end}"
    );
    let redacted = crate::assistant::redact_sensitive_text(&sample);
    assert!(!redacted.contains("mytok"));
    assert!(!redacted.contains("ghp_abc123"));
    assert!(!redacted.contains("AKIA999"));
    assert!(!redacted.contains("sk-live999"));
    assert!(!redacted.contains("eyJhbGciOi"));
    assert!(!redacted.contains("0123456789abcdef0123456789abcdef"));
    assert!(redacted.contains("[REDACTED_PRIVATE_KEY]"));

    let tmp = TempDirGuard::new("f2-f6-http");
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let token = crate::session::sign_session_token(
        &crate::session::SessionClaims {
            sub: "auditor@local".to_string(),
            org_id: "org1".to_string(),
            aud: "aud-local".to_string(),
            role: "auditor".to_string(),
            permissions: vec!["read".to_string()],
            iat: now_secs.saturating_sub(10),
            exp: now_secs.saturating_add(600),
        },
        &issuer,
    )
    .expect("sign session");

    let srv = SequencerServer::start(SequencerConfig {
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        blobs_dir: None,
        human_root_pubkey: issuer.verifying_key().to_bytes(),
        propose_addr: tmp.propose_addr(),
        tip_addr: tmp.tip_addr(),
        max_clock_skew_ns: None,
        http: Some(crate::HttpServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            api_token: None,
            session_issuer_pubkey: Some(issuer.verifying_key().to_bytes()),
            session_aud: "aud-local".to_string(),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            assistant: None,
        }),
    })
    .expect("start server");
    let addr = srv.http_addr().expect("http addr").to_string();

    let send_raw = |req: &str| -> String {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(&addr).expect("connect");
        stream.write_all(req.as_bytes()).expect("write");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read");
        resp
    };

    assert!(
        send_raw("GET /api/v1/state HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .starts_with("HTTP/1.1 401")
    );
    assert!(send_raw(&format!(
        "GET /api/v1/state HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
    ))
    .starts_with("HTTP/1.1 200"));
    assert!(send_raw(&format!(
        "POST /api/v1/assistant HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Length: 4\r\n\r\n{{bad"
    ))
    .starts_with("HTTP/1.1 400"));

    srv.shutdown().expect("shutdown");
}
