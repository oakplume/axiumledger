# BLUEPRINT.md — Rust + Verus Structured Swarm Dev Harness

## 1. Objective & Architecture Model: Structured Swarm
Build a local-first, autonomous software development harness in Rust that combines the **parallelism and role specialization of `/swarm`** with the **deterministic phase gates of `/run-workflow`**.

- **The Workflow Spine (Macro-Control):** A strict 5-Gate lifecycle and DAG dependency engine (`ledger-core`). No phase or dependent task can advance until its cryptographic gate or Verus proof passes.
- **The Swarm Engine (Micro-Execution):** Inside `AutonomousExecution`, a live team of named, specialized agents (`@coordinator`, `@worker-*`, `@verifier`) operates concurrently in isolated `git worktree`s.
- **The Ledger-Backed Swarm Board:** The append-only binary Task Ledger *is* the shared swarm message board. Every lock claim, progress note, handoff, and verification verdict is a signed block broadcast in real time over `nng` `Pub0`.

### Hard Invariants (Do Not Violate)
1. **No SQL / No Mutable Database:** DAG status, active locks, swarm board state, and phase gates MUST be derived deterministically by replaying `<bp_hash>.ledger` from Block 0.
2. **ACID Task Locking via CAS:** Locks are acquired via Optimistic Concurrency Control (`expected_prev_hash == current_tip_hash`) enforced by a single-writer sequencer (`ledgerd`).
3. **Cryptographic Identity:** Every participant (Human, External Auditor, Coordinator, Verifier, Worker) has an **Ed25519** keypair. `agent_uuid = BLAKE3(public_key)[0..16]`. Every block MUST be signed and verified.
4. **5-Gate Human/External Control:** The swarm is cryptographically locked out of claiming tasks until Gate 4 (`DAG_CONFIRMED`) is signed by `HUMAN_ROOT_KEY`. Between Gate 4 and Gate 5, execution is 100% autonomous.
5. **Immutable History:** Each Project Blueprint spawns a new `<blueprint_hash>.ledger` file anchored in `meta.ledger`. Active ledgers use `chattr +a`; sealed ledgers use `chattr +i`.
6. **Non-Blocking Verification:** Never run `cargo verus` inside `ledgerd`'s write loop. Fresh-context verification runs asynchronously in `@verifier` (`verus-oracle`).

---

## 2. Tech Stack & Dependencies
- **Language:** Rust (2021 edition, Cargo workspace)
- **Serialization:** Canonical binary encoding via `serde` + `postcard` (pure Rust, deterministic preimage for BLAKE3/Ed25519 signing, zero external schema compiler)
- **IPC Transport:** `nng` (`Rep0`/`Req0` for atomic proposals; `Pub0`/`Sub0` for live swarm board broadcasts)
- **Cryptography & Integrity:** `ed25519-dalek` (signatures), `blake3` (block/artifact hashing), `crc32fast` (frame checksums)
- **Async & CLI:** `tokio`, `clap` (derive), `thiserror`, `tracing`
- **Verification Oracle:** `cargo verus` with `--no-cheating` mode
- **Filesystem Isolation:** `git worktree` per locked task

---

## 3. Cargo Workspace Layout
```text
.
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── deny.toml
├── .githooks/            # Local pre-commit and pre-push Q1 quality gates
├── tools/hygiene.sh      # Q1.7 repository hygiene wrapper (is-this-vibecoded@0.2.0)
├── crates/
│   ├── ledger-proto/     # Block/Tx types, canonical postcard codec, framing, BLAKE3 & Ed25519
│   ├── ledger-core/      # Pure deterministic LedgerState, SwarmBoard & apply_block()
│   ├── ledgerd/          # Single-writer sequencer daemon (nng + sync_data + meta.ledger)
│   ├── verus-oracle/     # @verifier daemon (fresh-context spec freeze + --no-cheating)
│   ├── swarm-runtime/    # @coordinator + @worker-* pool (worktrees, board sync, escalation)
│   └── harness-cli/      # Human Root Key & External Auditor CLI + live `swarm-board` view
└── ledgers/
    └── .gitkeep          # Runtime storage for meta.ledger and <bp_hash>.ledger
```

---

## 4. Swarm Roles & Ledger-Backed Board

| Role | Key / Identity | Responsibilities |
| :--- | :--- | :--- |
| **`@coordinator`** | `COORDINATOR_KEY` | Watches `Pub0` board; spawns/assigns `@worker-*` tiers; appends `taskSplit` if a node is too large; appends `leaseExpire` on dead workers; escalates model tier after N `proofRejected` blocks. |
| **`@worker-<n>`** | Ephemeral `WORKER_KEY` | Subscribes to `Pub0`; claims unblocked `READY` DAG nodes via `lockClaim`; writes code/proofs in isolated `git worktree`; posts `boardPost` handoffs; submits `proofCandidate`. |
| **`@verifier`** | `ORACLE_KEY` | Fresh-context `verus-oracle` daemon; checks out `git_commit_hash`; enforces frozen spec manifest + `--no-cheating`; signs `proofVerified` or `proofRejected`. |
| **Human / Auditor** | `HUMAN_ROOT_KEY` / `EXTERNAL_AUDITOR_KEY` | Signs Gates 1–4 and Gate 5 only. Zero involvement during `AutonomousExecution`. |

---

## 5. Crate-by-Crate Technical Specification

### Crate 1: `ledger-proto`
- **Canonical Binary Schema (`src/types.rs`, `serde` + `postcard`):**
  Define `VersionedBlock::V1(Block)` (`Block` containing `header: BlockHeader`, `tx: Tx`, and `signature: [u8; 64]`, Ed25519 over domain-separated BLAKE3 of canonical `postcard` bytes of `(header, tx)`):
  - `BlockHeader`:
    - `height: u64` (0 = Genesis)
    - `prev_hash: [u8; 32]` (all zeros for Block 0)
    - `timestamp_ns: i64`
    - `signer_uuid: [u8; 16]` (`BLAKE3(signer_pubkey)[0..16]`)
    - `signer_pubkey: [u8; 32]`
  - `Tx` enum:
    - **Workflow Gates:**
      - `IntentSubmitted { instructions_hash, external_auditor_pubkey, oracle_pubkey, coordinator_pubkey }`
      - `BlueprintValidated { draft_spec_manifest_hash, audit_report_hash }`
      - `BlueprintRejected { audit_report_hash }` *(Auditor-only -> `AwaitingBlueprintRevision`)*
      - `BlueprintConfirmed { frozen_spec_manifest: Vec<FileHash> }`
      - `DagConfirmed { tasks: Vec<TaskNode { id, target_module, depends_on: Vec<TaskId> }> }`
      - `WorkVerified { final_commit_hash, test_report_hash }`
      - `WorkRejected { test_report_hash, reopen_tasks: Vec<TaskId> }` *(Auditor-only -> `AutonomousExecution`)*
      - `BlueprintSealed { final_tip_hash }`
    - **Swarm Coordination & Execution:**
      - `AgentRegister { worker_pubkey, role, model_tier }`
      - `LockClaim { task_id, lease_until_ns: i64 }` *(bounded by `MAX_LEASE_DURATION_NS`)*
      - `BoardPost { task_id, kind: BoardPostKind { Progress, Handoff, Blocker, Escalation }, payload_hash }`
      - `TaskSplit { parent_task_id, subtasks: Vec<TaskNode> }` *(Coordinator-only; cannot mutate frozen specs)*
      - `ProofCandidate { task_id, base_commit_hash, git_commit_hash }`
      - `ProofVerified { task_id, git_commit_hash, artifact_hash }`
      - `ProofRejected { task_id, git_commit_hash, error_log_hash }`
      - `LeaseExpire { task_id }` *(Coordinator/Human-only)*
- **Binary Log Framing (`src/framing.rs`):**
  `[u32 LE payload_len][u32 LE crc32][canonical postcard VersionedBlock bytes]`
  Implement `FrameReader` (validates CRC32, decodes `VersionedBlock` with legacy raw `Block` fallback, truncates incomplete EOF tail frame on crash recovery or defers truncation gracefully on `PermissionDenied` / `chattr +a`, errors on mid-file corruption) and `FrameWriter` (writes frame + `File::sync_data()`).

### Crate 2: `ledger-core`
- **Pure State Machine (zero I/O):**
  ```rust
  pub fn apply_block(state: &mut LedgerState, block: &Block) -> Result<(), RejectReason>
  ```
- **Enforced Workflow Phases:**
  1. `AwaitingBlueprintAudit` (after Block 0 `intentSubmitted` by `HUMAN_ROOT_KEY`)
  2. `AwaitingBlueprintConfirm` (after `blueprintValidated` by `EXTERNAL_AUDITOR_KEY`)
  3. `AwaitingDagConfirm` (after `blueprintConfirmed` by `HUMAN_ROOT_KEY`)
  4. `AutonomousExecution` (after `dagConfirmed` by `HUMAN_ROOT_KEY`)
  5. `AwaitingExternalVerification` (auto-entered when all DAG tasks reach `COMPLETED`)
  6. `AwaitingSeal` (after `workVerified` by `EXTERNAL_AUDITOR_KEY`)
  7. `Sealed` (after `blueprintSealed` by `HUMAN_ROOT_KEY` — rejects all further blocks)
- **ACID Swarm Rules (in `AutonomousExecution`):**
  - `lockClaim`: Reject unless all `dependsOn` tasks are `COMPLETED` AND task is `READY`.
  - `taskSplit`: Reject unless `signerPubkey == coordinatorPubkey` AND `parentTaskId` is not `COMPLETED`. Replaces parent dependencies with subtasks in the DAG without altering `frozenSpecManifest`.
  - `boardPost`: Allowed for any registered swarm agent; appended to `state.swarm_board` for live inspection and agent context.
  - `proofCandidate`: Reject unless `signerUuid == task.locked_by`.
  - `proofVerified` / `proofRejected`: Reject unless `signerPubkey == oraclePubkey`. On `proofVerified`, mark `COMPLETED` and unlock dependents. On `proofRejected`, increment `retry_count` and return task to `READY`.
  - `leaseExpire`: Reject unless `block.timestampNs > task.leaseUntilNs`. Returns task to `READY`.

### Crate 3: `ledgerd`
- Single-writer Rust daemon owning `<bp_hash>.ledger` and `meta.ledger`.
- **Startup:** Replay `<bp_hash>.ledger` through `ledger-core::apply_block()` to reconstruct `LedgerState`, `SwarmBoard`, and `current_tip_hash`.
- **`nng` Sockets (configurable via CLI `--propose-addr` / `--tip-addr`, supporting `ipc://` and `tcp://` on Linux & Windows):**
  - `Rep0`: Supports `ProposeBlock` (atomic CAS on `expected_prev_hash == current_tip_hash`, wall-clock skew bound `--max-clock-skew-secs`, verify Ed25519 signature, run `apply_block()`, append frame + `File::sync_data()`, broadcast on `Pub0`, reply `Ack`), `GetState` (snapshot including `genesis_block_hash` and `blueprint_manifest_hash`), `GetBlocks(from_height)`, and content-addressed blob RPCs `PutBlob(bytes) -> Hash32` / `GetBlob(hash) -> bytes` backed by `<blobs_dir>/<blake3_hex>` with BLAKE3 read verification.
  - `Pub0`: Broadcasts every committed block immediately after `sync_data()` to power the live swarm board.
- **Immutability & Genesis Naming:** Run `FrameReader::read_all_with_report` before applying `chattr +a` on Linux (clearing `-a` if deferred truncation is needed, then re-applying `+a`; graceful structured warning on Windows or without `CAP_LINUX_IMMUTABLE`). Active ledgers use deterministic `<genesis_block_hash>.ledger` naming; on `BlueprintSealed`, anchor `(genesis_hash, blueprint_manifest_hash, final_tip_hash, sealed_at_ns)` in `meta.ledger` and apply `chattr +i` (best-effort on Linux).

### Crate 4: `verus-oracle` (`@verifier`)
- Fresh-context daemon holding `ORACLE_KEY`. Subscribes to `Pub0`.
- On `proofCandidate(task_id, git_commit_hash)`:
  1. Check out `git_commit_hash` into a clean temporary directory.
  2. **Spec Freeze Check:** Re-hash every file in `frozenSpecManifest` with BLAKE3. Any mismatch -> `proofRejected`.
  3. **Trusted-Boundary Audit:** Scan git diff to ensure zero new `#[verus::trusted]`, `#[verus::trusted(spec)]`, or `#[verifier::external]` attributes.
  4. **Verus Execution:** Run `cargo verus verify -- --no-cheating` (rejects `assume`, `admit`, `#[verifier::external_body]`, `assume_specification`).
  5. Submit signed `proofVerified` or `proofRejected` (with error log BLAKE3 hash) to `ledgerd`.

### Crate 5: `swarm-runtime` (`@coordinator` + `@worker-*`)
- **`@coordinator` loop:**
  - Subscribes to `Pub0`, monitors `retry_count` and `leaseUntilNs` across all DAG nodes.
  - Emits `leaseExpire` for stalled workers, `boardPost(Escalation)` when routing a task to a higher model tier after 3 `proofRejected` verdicts, or `taskSplit` when a task hits its retry ceiling.
- **`@worker-*` pool:**
  - Configurable concurrency (`--workers N`). Each worker has an ephemeral Ed25519 keypair and local `LedgerState` cache.
  - Claims `READY` tasks via `lockClaim`, creates `git worktree add .worktrees/wt-<task_id> HEAD`, reads recent `boardPost` handoffs for its `dependsOn` parents, iterates locally with `cargo verus verify`, commits, and submits `proofCandidate`.
  - Cleans up worktree upon `proofVerified`.

### Crate 6: `harness-cli`
- `clap` CLI (`harness-cli`) for keys, the 5 human/external gates, and live swarm inspection:
  - `harness-cli keygen --role <human|auditor|oracle|coordinator> --out <path>`
  - `harness-cli submit-intent --file <instructions.md> --key <path> --auditor-pubkey <hex> --oracle-pubkey <hex> --coordinator-pubkey <hex> --propose-addr <addr>` (Gate 1)
  - `harness-cli audit-blueprint --report <audit.md> --specs <dir> --key <path> --propose-addr <addr>` (Gate 2)
  - `harness-cli confirm-blueprint --specs <dir> --key <path> --propose-addr <addr>` (Gate 3)
  - `harness-cli confirm-dag --dag <dag.json> --key <path> --propose-addr <addr>` (Gate 4 — starts swarm)
  - `harness-cli swarm-board --propose-addr <addr> [--tip-addr <addr>] [--follow]` (queries `GetState`, renders live DAG locks, worker statuses, and `boardPost` feed; tails `Pub0` with `--follow`)
  - `harness-cli verify-work --report <test.md> --commit <hash> --key <path> --propose-addr <addr>` (Gate 5a)
  - `harness-cli seal --key <path> --propose-addr <addr>` (Gate 5b)

---

## 6. Structured Swarm Build Plan (For Antigravity)
Execute Milestones 1 through 4 **sequentially** (workflow gates). Within each milestone, spawn **parallel swarm workers** in isolated worktrees and require a fresh-context **`@verifier`** pass before advancing.

### Milestone 1: Protocol & State Machine
- **Parallel Workers:** `@worker-proto` (`ledger-proto`) + `@worker-core` (`ledger-core`).
- **Gate (`@verifier`):** `cargo test -p ledger-proto -p ledger-core` must verify CRC32 crash recovery, Ed25519 rejection, 5-gate phase enforcement, ACID lock collision, `taskSplit`, and `leaseExpire`.

### Milestone 2: Sequencer & CLI
- **Parallel Workers:** `@worker-ledgerd` (`ledgerd`) + `@worker-cli` (`harness-cli`).
- **Gate (`@verifier`):** `cargo test -p ledgerd --test concurrency` must pass 16 concurrent threads racing to lock 50 DAG nodes over `nng` with zero double-locks and exact state recovery after restart.

### Milestone 3: Verus Oracle (`@verifier` Daemon)
- **Worker:** `@worker-oracle` (`verus-oracle`, including a `--mock-verus` flag for CI).
- **Gate (`@verifier`):** `cargo test -p verus-oracle` must prove that mutated frozen specs, injected `#[verus::trusted]`, and `assume(false)` all produce `proofRejected`, while valid commits produce `proofVerified` and unlock downstream tasks.

### Milestone 4: Swarm Runtime & End-to-End Integration
- **Worker:** `@worker-swarm` (`swarm-runtime` + `e2e_five_gates` test).
- **Gate (`@verifier`):** `cargo test --workspace --test e2e_five_gates` must run a full 5-gate lifecycle with 4 parallel mock workers on a diamond DAG (`task_a` -> [`task_b`, `task_c`] -> `task_d`), verifying parallel lock acquisition, `boardPost` handoffs, zero human interaction between Gate 4 and Gate 5, and `meta.ledger` sealing.