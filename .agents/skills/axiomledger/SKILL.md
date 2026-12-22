---
name: axiomledger
description: >-
  Operate the AxiomLedger (`axiomledger`) autonomous swarm harness on Linux and
  Windows. Use when initializing a ledger workspace, drafting `intent.md`,
  structuring `specs/` blueprints or `dag.json` task graphs, advancing or
  rejecting Gates 1–5, launching isolated daemon processes (`ledgerd`, `oracle`,
  `swarm`) with Codex, Claude Code, OpenCode, Antigravity, or mock workers,
  monitoring `swarm-board`, or implementing a locked DAG task inside a git
  worktree.
---

# AxiomLedger Agent Skill

AxiomLedger is a local-first, cryptographically gated software development
harness. All workflow phases, ACID task locks, handoff notes, and verification
verdicts are stored in an append-only, Ed25519-signed binary `.ledger` file and
replayed deterministically from Block 0.

## Core Invariants (Never Violate)

1. **Never edit frozen specs after Gate 3:** `confirm-blueprint` freezes BLAKE3
   hashes of every file in `specs/` plus hardened root files (`Cargo.toml`,
   `Cargo.lock`, `build.rs`, `src/lib.rs`). Any diff touching a frozen file is
   automatically rejected by `verus-oracle`.
2. **Never add proof escapes or trusted bypasses:** Do not introduce
   `#[verus::trusted]`, `#[verus::trusted(spec)]`, `#[verifier::external]`,
   `#[verifier::external_body]`, `assume()`, or `admit()`.
3. **Never skip gates or fabricate approvals:** Gates 1, 3, 4, and 5b require
   Human sign-off; Gates 2 and 5a require External Auditor sign-off.
4. **Keep `.axiomledger/` untracked:** Never commit `.axiomledger/`, `*.key`,
   or `.worktrees/`.

## 1. Initialize & Launch Isolated Subprocesses

Run inside the target Git repository (must have at least one commit):

```bash
axiomledger init
```

This creates `.axiomledger/` with `keys/{human,auditor,oracle,coordinator}.key`,
`ledgers/`, and `config.json` (paths, endpoints, and public keys only). Every
subsequent `axiomledger` command auto-discovers `.axiomledger/config.json`.

Start all 3 isolated OS child processes (`ledgerd`, `oracle`, `swarm`):

```bash
# OpenAI Codex CLI workers
axiomledger up --worker codex --workers 4

# Claude Code workers (choose model via --model)
axiomledger up --workers 2 \
  --worker-cmd claude --worker-arg -p --worker-arg "{prompt}" \
  --worker-arg --model --worker-arg claude-sonnet-4-5 \
  --worker-arg --dangerously-skip-permissions

# OpenCode with a local model (Ollama / LM Studio / vLLM via opencode.json)
axiomledger up --worker opencode --workers 1

# Deterministic dry run (mock workers + mock verifier)
axiomledger up --worker mock --workers 4 --mock-verus

# Interactive mode (Antigravity / Antigravity /swarm writes code directly)
axiomledger up --no-swarm
```

## 2. Author the Required Gate Files

### `intent.md` (Gate 1)
Plain Markdown stating the objective, constraints, target crates/modules, and
acceptance criteria.

### `specs/` Blueprint (Gates 2 & 3)
Directory containing the formal specifications or contract files (nested
directories allowed). Files are hashed recursively with BLAKE3 and sorted by
normalized `/` relative paths.

### `dag.json` Task Graph (Gate 4)
JSON array of `TaskNode` objects (or `{ "tasks": [...] }`). Must be acyclic
with unique IDs:

```json
[
  { "id": "task_a", "target_module": "src/parser.rs", "depends_on": [] },
  { "id": "task_b", "target_module": "src/engine.rs", "depends_on": ["task_a"] },
  { "id": "task_c", "target_module": "src/cli.rs", "depends_on": ["task_a"] },
  { "id": "task_d", "target_module": "src/lib.rs", "depends_on": ["task_b", "task_c"] }
]
```

## 3. Advance, Reject, and Monitor the 5-Gate Lifecycle

```bash
# Gate 1 (Human): register intent and authorize role public keys
axiomledger submit-intent --file ./intent.md

# Gate 2 (Auditor): approve draft specs OR reject to revise
axiomledger audit-blueprint --report ./audit.md --specs ./specs
# axiomledger reject-blueprint --report ./audit.md

# Gate 3 (Human): freeze BLAKE3 manifest of specs/ + hardened repo root files
axiomledger confirm-blueprint --specs ./specs

# Gate 4 (Human): commit dag.json and unlock AutonomousExecution
axiomledger confirm-dag --dag ./dag.json

# Monitor live progress (Ctrl+C to stop, or pass --max-events N)
axiomledger swarm-board --follow

# Gate 5a (Auditor): approve final commit OR reopen specific tasks
axiomledger verify-work --report ./test.md --commit <FINAL_COMMIT_HASH>
# axiomledger reject-work --report ./test.md --reopen task_b

# Gate 5b (Human): seal the ledger and anchor it in meta.ledger
axiomledger seal
```

## 4. Operating as a Worker Inside a Locked Worktree

When invoked by `axiomledger daemon swarm` (`CommandWorkerExecutor`), your
working directory is `.worktrees/wt-<task_id>` and these environment variables
are set:
- `SWARM_TASK_ID`
- `SWARM_TARGET_MODULE`
- `SWARM_WORKTREE_PATH`
- `SWARM_PARENT_HANDOFF_COUNT`

Procedure for a worker:
1. Read the frozen specs in `specs/` (read-only!) and implement only
   `SWARM_TARGET_MODULE` for `SWARM_TASK_ID`.
2. Run local verification (`cargo test` / `cargo verus verify`) before exiting.
3. Print a concise handoff summary to `stdout` (captured as a `BoardPost::Handoff`
   blob for downstream tasks) and exit `0` — `swarm-runtime` commits the
   worktree and submits `ProofCandidate` automatically.

## 5. Subprocess Reference

- `axiomledger daemon ledgerd`: Single-writer sequencer (`Rep0`/`Pub0`), CAS
  lock engine, Ed25519 signature verifier, BLAKE3 blob store, `meta.ledger`
  sealing. Holds no signing keys.
- `axiomledger daemon oracle`: Fresh-context `@verifier` holding `oracle.key`.
  Checks out each `ProofCandidate` in a clean temp directory, checks frozen
  BLAKE3 hashes, audits diffs for forbidden attributes, runs `cargo verus
  verify -- --no-cheating`, and signs `ProofVerified` / `ProofRejected`.
- `axiomledger daemon swarm`: Runs `@coordinator` (`LeaseExpire`, `Escalation`,
  `TaskSplit`) and `@worker-*` pool with per-task `git worktree` isolation.
