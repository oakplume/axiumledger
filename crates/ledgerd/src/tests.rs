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
    let closed_client = LedgerClient { socket: dead_req };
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
    let mut engine = crate::server::SequencerEngine {
        state: ledger_core::LedgerState::new(human.verifying_key().to_bytes()),
        blocks: Vec::new(),
        writer,
        blobs,
        ledger_path: tmp.ledger_path(),
        meta_ledger_path: tmp.meta_path(),
        max_clock_skew_ns: None,
    };
    let shutdown = AtomicBool::new(false);
    crate::server::run_sequencer_loop(&mut engine, &rep, &closed_pub, &shutdown);

    // Handle ProposeBlock with closed Pub0 logs warning and still Acks
    let resp = engine.handle_request(
        ProposeRequest::ProposeBlock {
            expected_prev_hash: GENESIS_PREV_HASH,
            block,
        },
        Some(&closed_pub),
    );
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
