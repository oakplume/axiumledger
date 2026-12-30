//! Protocol types, canonical binary encoding, framing, and cryptographic primitives for `verus-harness`.

mod crypto;
mod error;
mod framing;
mod pregate;
mod types;

/// Protocol format version.
pub const PROTOCOL_VERSION: u32 = 1;

pub use ed25519_dalek::SigningKey;

pub use crypto::{
    agent_uuid_from_pubkey, block_hash, decode_block, decode_versioned_block, encode_block,
    encode_versioned_block, sign_block, sign_block_with_signer, signing_digest,
    verify_block_signature, BlockSigner, LocalKeySigner,
};
pub use error::ProtoError;
pub use framing::{FrameReader, FrameWriter, RecoveryReport};
pub use pregate::{
    compute_module_spec_hash, decode_pregate_postcard, encode_pregate_postcard, AuditReport,
    AuditVerdict, BlueprintManifest, ContractPredicate, DeterministicChecks, ExtendedDag,
    ExtendedDagNode, FuelCap, GlobalInvariant, HoldoutProperty, IntentCoverageEntry,
    LoopholeFinding, LoopholeSeverity, ModuleSignature, ModuleSpec, OracleMetrics,
    SubsystemContract, TierHint, TypedParam, PREGATE_SCHEMA_VERSION,
};
pub use types::{
    AgentProfile, AgentRole, AgentUuid, ApprovalPolicy, Block, BlockHeader, BoardPostKind,
    FileHash, Hash32, ProposalDecision, ProposalKind, PubKey32, Signature64, SpawnPolicyManifest,
    TaskId, TaskNode, Tx, VersionedBlock, GENESIS_PREV_HASH,
};

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempLedgerPath {
        path: PathBuf,
    }

    impl TempLedgerPath {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path =
                std::env::temp_dir().join(format!("ledger-proto-test-{pid}-{id}-{label}.ledger"));
            Self { path }
        }
    }

    impl Drop for TempLedgerPath {
        fn drop(&mut self) {
            if let Ok(meta) = fs::metadata(&self.path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    // Required on Windows so fs::remove_file can delete read-only test fixtures.
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&self.path, perms);
                }
            }
            let _ = fs::remove_file(&self.path);
        }
    }

    fn key_from_seed(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sample_hash(tag: u8) -> Hash32 {
        [tag; 32]
    }

    fn all_tx_variants() -> Vec<Tx> {
        vec![
            Tx::IntentSubmitted {
                instructions_hash: sample_hash(1),
                external_auditor_pubkey: sample_hash(2),
                oracle_pubkey: sample_hash(3),
                coordinator_pubkey: sample_hash(4),
            },
            Tx::BlueprintValidated {
                draft_spec_manifest_hash: sample_hash(5),
                audit_report_hash: sample_hash(6),
            },
            Tx::BlueprintRejected {
                audit_report_hash: sample_hash(15),
            },
            Tx::BlueprintConfirmed {
                frozen_spec_manifest: vec![
                    FileHash {
                        path: "specs/core.rs".to_string(),
                        blake3: sample_hash(7),
                    },
                    FileHash {
                        path: "specs/invariants.rs".to_string(),
                        blake3: sample_hash(8),
                    },
                ],
            },
            Tx::DagConfirmed {
                tasks: vec![
                    TaskNode {
                        id: "task-a".to_string(),
                        target_module: "crates/mod_a".to_string(),
                        depends_on: vec![],
                    },
                    TaskNode {
                        id: "task-b".to_string(),
                        target_module: "crates/mod_b".to_string(),
                        depends_on: vec!["task-a".to_string()],
                    },
                ],
            },
            Tx::WorkVerified {
                final_commit_hash: "deadbeef1234567890".to_string(),
                test_report_hash: sample_hash(9),
            },
            Tx::WorkRejected {
                test_report_hash: sample_hash(16),
                reopen_tasks: vec!["task-a".to_string(), "task-b".to_string()],
            },
            Tx::BlueprintSealed {
                final_tip_hash: sample_hash(10),
            },
            Tx::AgentRegister {
                worker_pubkey: sample_hash(11),
                role: AgentRole::Worker,
                model_tier: "tier-2".to_string(),
            },
            Tx::LockClaim {
                task_id: "task-a".to_string(),
                lease_until_ns: 1_700_000_000_000_000_000,
            },
            Tx::BoardPost {
                task_id: "task-a".to_string(),
                kind: BoardPostKind::Handoff,
                payload_hash: sample_hash(12),
            },
            Tx::TaskSplit {
                parent_task_id: "task-b".to_string(),
                subtasks: vec![TaskNode {
                    id: "task-b-1".to_string(),
                    target_module: "crates/mod_b::part1".to_string(),
                    depends_on: vec!["task-a".to_string()],
                }],
            },
            Tx::ProofCandidate {
                task_id: "task-a".to_string(),
                base_commit_hash: "1111222233334444".to_string(),
                git_commit_hash: "cafebabe01234567".to_string(),
            },
            Tx::ProofVerified {
                task_id: "task-a".to_string(),
                git_commit_hash: "cafebabe01234567".to_string(),
                artifact_hash: sample_hash(13),
            },
            Tx::ProofRejected {
                task_id: "task-a".to_string(),
                git_commit_hash: "cafebabe01234567".to_string(),
                error_log_hash: sample_hash(14),
            },
            Tx::LeaseExpire {
                task_id: "task-a".to_string(),
            },
            Tx::IntentUpdated {
                instructions_hash: sample_hash(17),
            },
            Tx::BlueprintRevisionRequested {
                reason_hash: sample_hash(18),
            },
            Tx::DagAmended {
                tasks: vec![TaskNode {
                    id: "task-a".to_string(),
                    target_module: "crates/mod_a".to_string(),
                    depends_on: vec![],
                }],
            },
            Tx::OrgPolicySet {
                required_auditor_approvals: 2,
                additional_auditor_pubkeys: vec![sample_hash(19)],
                protected_paths: vec!["auth/".to_string()],
            },
            Tx::AgentProfileRegistered {
                manifest: SpawnPolicyManifest {
                    agent_pubkey: sample_hash(20),
                    profile: AgentProfile::EnterpriseAutomation,
                    approval_policy: ApprovalPolicy::HitlStep,
                    allowed_tools: vec!["query_ledger".to_string()],
                    read_only: true,
                    max_steps: 10,
                },
            },
            Tx::ProposalSubmitted {
                proposal_id: "prop-1".to_string(),
                kind: ProposalKind::IntentDraft,
                summary: "Draft intent for v0.8".to_string(),
                payload_hash: sample_hash(21),
            },
            Tx::ProposalDecided {
                proposal_id: "prop-1".to_string(),
                decision: ProposalDecision::Approved,
                note_hash: sample_hash(22),
            },
            Tx::ActionAudit {
                profile: AgentProfile::ConversationalExternal,
                action: "get_order_status".to_string(),
                context_hash: sample_hash(23),
                input_hash: sample_hash(24),
                output_hash: sample_hash(25),
            },
            Tx::PolicyDenied {
                profile: AgentProfile::ConversationalExternal,
                action: "export_customers".to_string(),
                reason: "disallowed tool".to_string(),
                input_hash: sample_hash(26),
            },
        ]
    }

    #[test]
    fn roundtrip_all_tx_variants_and_canonical_hashes() {
        let key = key_from_seed(42);
        let mut prev_hash = GENESIS_PREV_HASH;

        for (idx, tx) in all_tx_variants().into_iter().enumerate() {
            let block = sign_block(&key, idx as u64, prev_hash, 1_000 + idx as i64, tx)
                .expect("signing must succeed");
            verify_block_signature(&block).expect("signature must verify");

            let encoded_first = encode_block(&block).expect("encode must succeed");
            let encoded_second = encode_block(&block).expect("re-encode must succeed");
            assert_eq!(
                encoded_first, encoded_second,
                "encoding must be deterministic"
            );

            let decoded = decode_block(&encoded_first).expect("decode must succeed");
            assert_eq!(decoded, block);

            let hash = block_hash(&block).expect("block_hash must succeed");
            assert_ne!(hash, prev_hash);
            prev_hash = hash;
        }
    }

    #[test]
    fn agent_uuid_matches_blake3_prefix() {
        let key = key_from_seed(7);
        let pubkey = key.verifying_key().to_bytes();
        let digest = blake3::hash(&pubkey);
        let expected = &digest.as_bytes()[..16];
        assert_eq!(agent_uuid_from_pubkey(&pubkey), expected);
    }

    #[test]
    fn signature_verification_rejects_tampering_and_wrong_identity() {
        let key = key_from_seed(99);
        let block = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            123_456,
            Tx::LeaseExpire {
                task_id: "task-1".to_string(),
            },
        )
        .expect("signing must succeed");

        verify_block_signature(&block).expect("original block must verify");

        // Tampered transaction payload
        let mut tampered_tx = block.clone();
        tampered_tx.tx = Tx::LeaseExpire {
            task_id: "task-2".to_string(),
        };
        assert!(matches!(
            verify_block_signature(&tampered_tx),
            Err(ProtoError::InvalidSignature)
        ));

        // Tampered header field
        let mut tampered_header = block.clone();
        tampered_header.header.height = 1;
        assert!(matches!(
            verify_block_signature(&tampered_header),
            Err(ProtoError::InvalidSignature)
        ));

        // Tampered signature byte
        let mut tampered_sig = block.clone();
        tampered_sig.signature[0] ^= 0x01;
        assert!(matches!(
            verify_block_signature(&tampered_sig),
            Err(ProtoError::InvalidSignature)
        ));

        // Wrong signer_uuid
        let mut wrong_uuid = block.clone();
        wrong_uuid.header.signer_uuid[0] ^= 0xff;
        assert!(matches!(
            verify_block_signature(&wrong_uuid),
            Err(ProtoError::SignerUuidMismatch)
        ));

        // Invalid Ed25519 public key (y = 2 is not a valid compressed Edwards point)
        let mut invalid_pubkey = [0u8; 32];
        invalid_pubkey[0] = 2;
        let mut bad_pubkey_block = block;
        bad_pubkey_block.header.signer_pubkey = invalid_pubkey;
        bad_pubkey_block.header.signer_uuid = agent_uuid_from_pubkey(&invalid_pubkey);
        assert!(matches!(
            verify_block_signature(&bad_pubkey_block),
            Err(ProtoError::InvalidPublicKey)
        ));
    }

    #[test]
    fn decode_block_rejects_truncated_and_trailing_bytes() {
        let key = key_from_seed(5);
        let block = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            10,
            Tx::BoardPost {
                task_id: "t".to_string(),
                kind: BoardPostKind::Progress,
                payload_hash: sample_hash(3),
            },
        )
        .expect("signing must succeed");

        let mut encoded = encode_block(&block).expect("encode must succeed");

        // Truncated inside the 64-byte signature tail
        let truncated = &encoded[..encoded.len() - 5];
        assert!(matches!(
            decode_block(truncated),
            Err(ProtoError::Decode(_))
        ));

        // Trailing extra bytes
        encoded.extend_from_slice(&[0xaa, 0xbb]);
        assert!(matches!(
            decode_block(&encoded),
            Err(ProtoError::TrailingBytes { remaining: 2 })
        ));

        // Short signature slice triggers Sig64Visitor invalid_length / expecting error path.
        let mut short_sig_bytes = encode_block(&block).expect("encode");
        short_sig_bytes.truncate(short_sig_bytes.len() - 60);
        assert!(decode_block(&short_sig_bytes).is_err());
    }

    #[test]
    fn framing_roundtrip_and_empty_file() {
        let tmp = TempLedgerPath::new("roundtrip");
        let key = key_from_seed(11);

        let mut writer = FrameWriter::open(&tmp.path).expect("open writer");
        assert!(FrameReader::read_all_and_recover(&tmp.path)
            .expect("read empty")
            .is_empty());

        let b0 = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            100,
            Tx::LeaseExpire {
                task_id: "a".to_string(),
            },
        )
        .expect("sign b0");
        let h0 = block_hash(&b0).expect("hash b0");
        let b1 = sign_block(
            &key,
            1,
            h0,
            200,
            Tx::LeaseExpire {
                task_id: "b".to_string(),
            },
        )
        .expect("sign b1");

        writer.append_block(&b0).expect("append b0");
        writer.append_block(&b1).expect("append b1");
        drop(writer);

        let recovered = FrameReader::read_all_and_recover(&tmp.path).expect("read blocks");
        assert_eq!(recovered, vec![b0, b1]);
    }

    #[test]
    fn framing_recovers_truncated_eof_header_and_payload() {
        let tmp = TempLedgerPath::new("eof-recovery");
        let key = key_from_seed(21);

        let b0 = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            100,
            Tx::LockClaim {
                task_id: "task-1".to_string(),
                lease_until_ns: 999,
            },
        )
        .expect("sign b0");

        let mut writer = FrameWriter::open(&tmp.path).expect("open writer");
        writer.append_block(&b0).expect("append b0");
        drop(writer);

        let valid_len = fs::metadata(&tmp.path).expect("metadata").len();

        // Case 1: Incomplete 3-byte header tail at EOF
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&tmp.path)
                .expect("open");
            f.write_all(&[0x01, 0x02, 0x03]).expect("write tail");
        }
        let recovered = FrameReader::read_all_and_recover(&tmp.path).expect("recover header tail");
        assert_eq!(recovered, vec![b0.clone()]);
        assert_eq!(fs::metadata(&tmp.path).expect("metadata").len(), valid_len);

        // Case 2: Valid 8-byte header claiming 64 payload bytes, but only 10 bytes written before crash
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&tmp.path)
                .expect("open");
            f.write_all(&64u32.to_le_bytes()).expect("write len");
            f.write_all(&0x1234_5678u32.to_le_bytes())
                .expect("write crc");
            f.write_all(&[0xde; 10]).expect("write partial payload");
        }
        let recovered = FrameReader::read_all_and_recover(&tmp.path).expect("recover payload tail");
        assert_eq!(recovered, vec![b0]);
        assert_eq!(fs::metadata(&tmp.path).expect("metadata").len(), valid_len);
    }

    #[test]
    fn framing_rejects_mid_file_crc32_corruption_without_truncating() {
        let tmp = TempLedgerPath::new("mid-corrupt");
        let key = key_from_seed(33);

        let b0 = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            10,
            Tx::LeaseExpire {
                task_id: "t0".to_string(),
            },
        )
        .expect("sign b0");
        let h0 = block_hash(&b0).expect("hash b0");
        let b1 = sign_block(
            &key,
            1,
            h0,
            20,
            Tx::LeaseExpire {
                task_id: "t1".to_string(),
            },
        )
        .expect("sign b1");
        let h1 = block_hash(&b1).expect("hash b1");
        let b2 = sign_block(
            &key,
            2,
            h1,
            30,
            Tx::LeaseExpire {
                task_id: "t2".to_string(),
            },
        )
        .expect("sign b2");

        let mut writer = FrameWriter::open(&tmp.path).expect("open writer");
        writer.append_block(&b0).expect("append b0");
        let frame1_offset = fs::metadata(&tmp.path).expect("metadata").len();
        writer.append_block(&b1).expect("append b1");
        writer.append_block(&b2).expect("append b2");
        drop(writer);

        let original_len = fs::metadata(&tmp.path).expect("metadata").len();

        // Flip one bit inside frame 1's payload (after its 8-byte header)
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&tmp.path)
                .expect("open rw");
            f.seek(SeekFrom::Start(frame1_offset + 8)).expect("seek");
            let mut byte = [0u8; 1];
            f.read_exact(&mut byte).expect("read byte");
            byte[0] ^= 0x80;
            f.seek(SeekFrom::Start(frame1_offset + 8))
                .expect("seek back");
            f.write_all(&byte).expect("write flipped byte");
        }

        let err = FrameReader::read_all_and_recover(&tmp.path).expect_err("must detect corruption");
        assert!(matches!(
            err,
            ProtoError::CorruptedFrame { offset, expected, actual }
                if offset == frame1_offset && expected != actual
        ));
        assert_eq!(
            fs::metadata(&tmp.path).expect("metadata").len(),
            original_len,
            "mid-file corruption must not truncate the file"
        );
    }

    #[test]
    fn framing_rejects_corrupt_payload_with_matching_crc_and_missing_file() {
        let tmp = TempLedgerPath::new("bad-payload");
        let garbage = b"not-a-valid-postcard-block";
        let crc = crc32fast::hash(garbage);

        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp.path)
                .expect("create");
            f.write_all(&(garbage.len() as u32).to_le_bytes())
                .expect("len");
            f.write_all(&crc.to_le_bytes()).expect("crc");
            f.write_all(garbage).expect("payload");
        }

        assert!(matches!(
            FrameReader::read_all_and_recover(&tmp.path),
            Err(ProtoError::Decode(_))
        ));

        let missing = TempLedgerPath::new("does-not-exist");
        assert!(matches!(
            FrameReader::read_all_and_recover(&missing.path),
            Err(ProtoError::Io(_))
        ));
    }

    #[test]
    fn versioned_block_roundtrip_accessors_and_error_paths() {
        let key = key_from_seed(55);
        let block = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            42_000,
            Tx::BlueprintRejected {
                audit_report_hash: sample_hash(77),
            },
        )
        .expect("sign block");

        let wrapped = VersionedBlock::V1(block.clone());
        assert_eq!(wrapped.as_block(), &block);

        let mut encoded = encode_versioned_block(&wrapped).expect("encode versioned");
        let decoded = decode_versioned_block(&encoded).expect("decode versioned");
        assert_eq!(decoded, wrapped);
        assert_eq!(decoded.into_block(), block);

        // Truncated bytes fail to decode
        assert!(matches!(
            decode_versioned_block(&encoded[..encoded.len() - 4]),
            Err(ProtoError::Decode(_))
        ));

        // Trailing bytes rejected
        encoded.push(0xff);
        assert!(matches!(
            decode_versioned_block(&encoded),
            Err(ProtoError::TrailingBytes { remaining: 1 })
        ));
    }

    #[test]
    fn framing_reads_legacy_unversioned_and_versioned_frames_together() {
        let tmp = TempLedgerPath::new("legacy-fallback");
        let key = key_from_seed(66);

        let b0 = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            100,
            Tx::ProofCandidate {
                task_id: "t0".to_string(),
                base_commit_hash: "base0000".to_string(),
                git_commit_hash: "head0000".to_string(),
            },
        )
        .expect("sign b0");
        let h0 = block_hash(&b0).expect("hash b0");
        let b1 = sign_block(
            &key,
            1,
            h0,
            200,
            Tx::WorkRejected {
                test_report_hash: sample_hash(88),
                reopen_tasks: vec!["t0".to_string()],
            },
        )
        .expect("sign b1");

        let h1 = block_hash(&b1).expect("hash b1");
        let b2 = sign_block(
            &key,
            2,
            h1,
            300,
            Tx::BlueprintRejected {
                audit_report_hash: sample_hash(89),
            },
        )
        .expect("sign b2");

        // Write b0 (height 0, starts with 0x00) and b1 (height 1, starts with 0x01) as legacy raw frames
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp.path)
                .expect("create legacy file");
            for legacy in [&b0, &b1] {
                let raw_payload = encode_block(legacy).expect("encode raw legacy block");
                let crc = crc32fast::hash(&raw_payload);
                f.write_all(&(raw_payload.len() as u32).to_le_bytes())
                    .expect("write len");
                f.write_all(&crc.to_le_bytes()).expect("write crc");
                f.write_all(&raw_payload).expect("write raw payload");
            }
        }

        // Append b2 via FrameWriter (writes VersionedBlock::V1)
        let mut writer = FrameWriter::open(&tmp.path).expect("open writer");
        writer.append_block(&b2).expect("append b2");
        drop(writer);

        let report = FrameReader::read_all_with_report(&tmp.path).expect("read mixed frames");
        assert_eq!(
            report,
            RecoveryReport {
                blocks: vec![b0, b1, b2],
                truncated_tail_bytes: 0,
                truncation_deferred: false,
            }
        );
    }

    #[test]
    fn read_all_with_report_handles_clean_truncation_and_permission_denied_fallback() {
        let tmp = TempLedgerPath::new("recovery-report");
        let key = key_from_seed(77);

        let b0 = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            500,
            Tx::LeaseExpire {
                task_id: "task-r".to_string(),
            },
        )
        .expect("sign b0");

        let mut writer = FrameWriter::open(&tmp.path).expect("open writer");
        writer.append_block(&b0).expect("append b0");
        drop(writer);

        let valid_len = fs::metadata(&tmp.path).expect("metadata").len();

        // Clean EOF truncation reports exact truncated byte count and truncation_deferred = false
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&tmp.path)
                .expect("open append");
            f.write_all(&[0xaa, 0xbb, 0xcc, 0xdd]).expect("write tail");
        }
        let report = FrameReader::read_all_with_report(&tmp.path).expect("clean truncate report");
        assert_eq!(report.blocks, vec![b0.clone()]);
        assert_eq!(report.truncated_tail_bytes, 4);
        assert!(!report.truncation_deferred);
        assert_eq!(fs::metadata(&tmp.path).expect("metadata").len(), valid_len);

        // Append another partial frame, then mark file read-only to simulate PermissionDenied (chattr +a)
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&tmp.path)
                .expect("open append");
            f.write_all(&64u32.to_le_bytes()).expect("write len");
            f.write_all(&0xdead_beefu32.to_le_bytes())
                .expect("write crc");
            f.write_all(&[0x11; 6]).expect("write partial payload");
        }
        let tail_len = 8 + 6;
        let pre_readonly_len = fs::metadata(&tmp.path).expect("metadata").len();
        assert_eq!(pre_readonly_len, valid_len + tail_len);

        let mut perms = fs::metadata(&tmp.path).expect("metadata").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&tmp.path, perms).expect("set readonly");

        let deferred = FrameReader::read_all_with_report(&tmp.path)
            .expect("permission denied must defer truncation cleanly");
        assert_eq!(deferred.blocks, vec![b0]);
        assert_eq!(deferred.truncated_tail_bytes, tail_len);
        assert!(deferred.truncation_deferred);
        assert_eq!(
            fs::metadata(&tmp.path).expect("metadata").len(),
            pre_readonly_len,
            "deferred truncation must leave file length untouched"
        );
    }

    #[test]
    fn pregate_schemas_and_proof_verified_with_metrics_roundtrip() {
        let metrics = OracleMetrics {
            cycles: 42_000,
            allocations: 3,
            wall_ms: 17,
            rlimit: Some(500_000),
            solver_version: Some("z3-4.13".to_string()),
        };
        let tx_with_metrics = Tx::ProofVerifiedWithMetrics {
            task_id: "task-m".to_string(),
            git_commit_hash: "abc123".to_string(),
            artifact_hash: sample_hash(0x44),
            metrics: metrics.clone(),
        };
        let key = key_from_seed(55);
        let blk = sign_block(&key, 0, GENESIS_PREV_HASH, 1_000, tx_with_metrics).expect("sign");
        let encoded = encode_versioned_block(&VersionedBlock::V1(blk.clone())).expect("encode");
        let decoded = decode_versioned_block(&encoded)
            .expect("decode")
            .into_block();
        assert_eq!(decoded, blk);

        // V1 ProofVerified block still decodes identically.
        let v1_blk = sign_block(
            &key,
            0,
            GENESIS_PREV_HASH,
            1_000,
            Tx::ProofVerified {
                task_id: "task-v1".to_string(),
                git_commit_hash: "def456".to_string(),
                artifact_hash: sample_hash(0x45),
            },
        )
        .expect("sign v1");
        let v1_bytes = encode_versioned_block(&VersionedBlock::V1(v1_blk.clone())).expect("encode");
        let v1_decoded = decode_versioned_block(&v1_bytes)
            .expect("decode v1")
            .into_block();
        assert_eq!(v1_decoded, v1_blk);

        // Read-only frame reading never truncates a trailing partial frame.
        let tmp = TempLedgerPath::new("readonly-frames");
        let mut writer = FrameWriter::open(&tmp.path).expect("open writer");
        writer.append_block(&v1_blk).expect("append v1");
        drop(writer);
        let mut raw = OpenOptions::new()
            .append(true)
            .open(&tmp.path)
            .expect("open append");
        raw.write_all(&[0x01, 0x02, 0x03]).expect("append tail");
        drop(raw);
        let len_before = fs::metadata(&tmp.path).expect("meta").len();
        let read_blocks = FrameReader::read_all_readonly(&tmp.path).expect("readonly read");
        assert_eq!(read_blocks, vec![v1_blk]);
        assert_eq!(fs::metadata(&tmp.path).expect("meta").len(), len_before);

        // Also exercise short header truncated tail read-only (10 bytes > 8 byte header).
        let mut raw2 = OpenOptions::new()
            .append(true)
            .open(&tmp.path)
            .expect("open append 2");
        raw2.write_all(&[100, 0, 0, 0, 0, 0, 0, 0, 1, 2])
            .expect("append partial body");
        drop(raw2);
        let len_before2 = fs::metadata(&tmp.path).expect("meta").len();
        let read_blocks2 = FrameReader::read_all_readonly(&tmp.path).expect("readonly read 2");
        assert_eq!(read_blocks2.len(), 1);
        assert_eq!(fs::metadata(&tmp.path).expect("meta").len(), len_before2);

        // Pre-gate schema postcard roundtrip and spec hash determinism.
        let spec = ModuleSpec {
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
            requires: vec![ContractPredicate {
                id: "pre1".to_string(),
                expression: "x > 0".to_string(),
                smtlib2: Some("(declare-const x Int)(assert (> x 0))".to_string()),
            }],
            ensures: vec![ContractPredicate {
                id: "post1".to_string(),
                expression: "result >= x".to_string(),
                smtlib2: None,
            }],
            termination_measure: Some("x".to_string()),
            called_effects: vec!["log".to_string()],
            holdout_properties: vec![HoldoutProperty {
                id: "hp1".to_string(),
                description: "monotonic".to_string(),
                oracle_check: "f(x+1) >= f(x)".to_string(),
            }],
        };
        let spec_bytes = encode_pregate_postcard(&spec).expect("encode spec");
        let spec_back: ModuleSpec = decode_pregate_postcard(&spec_bytes).expect("decode spec");
        assert_eq!(spec_back, spec);
        let h1 = compute_module_spec_hash(&spec).expect("hash 1");
        let h2 = compute_module_spec_hash(&spec_back).expect("hash 2");
        assert_eq!(h1, h2);
        assert!(decode_pregate_postcard::<ModuleSpec>(&[0xff, 0xff]).is_err());

        let node = ExtendedDagNode {
            id: "t1".to_string(),
            target_module: "src/a.rs".to_string(),
            depends_on: Vec::new(),
            spec_hash: h1,
            isomorphism_group: Some("iso_math".to_string()),
            tier_hint: TierHint::Batched1p5b,
            initial_k: 4,
            fuel_cap: FuelCap {
                max_repair_rounds: 2,
                max_tokens: 512,
                rlimit: 100_000,
                timeout_secs: 60,
            },
        };
        assert_eq!(
            node.to_task_node(),
            TaskNode {
                id: "t1".to_string(),
                target_module: "src/a.rs".to_string(),
                depends_on: Vec::new(),
            }
        );

        let bp = BlueprintManifest {
            schema_version: PREGATE_SCHEMA_VERSION,
            project_id: "proj".to_string(),
            version: "0.1.0".to_string(),
            intent_hash: sample_hash(1),
            intent_requirements: vec!["req-1".to_string()],
            subsystems: vec![SubsystemContract {
                subsystem_id: "core".to_string(),
                crate_path: "crates/core".to_string(),
                exported_interfaces: vec!["fn f".to_string()],
                allowed_effects: vec!["log".to_string()],
                depends_on: Vec::new(),
            }],
            global_invariants: vec![GlobalInvariant {
                id: "inv-1".to_string(),
                rule: "no_unsafe".to_string(),
            }],
            frozen_manifest: vec![FileHash {
                path: "specs/a.json".to_string(),
                blake3: h1,
            }],
        };
        let bp_bytes = encode_pregate_postcard(&bp).expect("encode bp");
        assert_eq!(
            decode_pregate_postcard::<BlueprintManifest>(&bp_bytes).expect("decode bp"),
            bp
        );

        let dag = ExtendedDag {
            schema_version: PREGATE_SCHEMA_VERSION,
            tasks: vec![node],
        };
        let dag_bytes = encode_pregate_postcard(&dag).expect("encode dag");
        assert_eq!(
            decode_pregate_postcard::<ExtendedDag>(&dag_bytes).expect("decode dag"),
            dag
        );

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
            loophole_findings: vec![LoopholeFinding {
                spec_id: "spec_a".to_string(),
                severity: LoopholeSeverity::Low,
                code: "NOTE".to_string(),
                cheat_example: "n/a".to_string(),
                required_fix: "n/a".to_string(),
            }],
        };
        let audit_bytes = encode_pregate_postcard(&audit).expect("encode audit");
        assert_eq!(
            decode_pregate_postcard::<AuditReport>(&audit_bytes).expect("decode audit"),
            audit
        );
    }
}
