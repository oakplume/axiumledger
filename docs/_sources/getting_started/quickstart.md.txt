# Your first ledger run

This walkthrough runs a complete 5-Gate AxiomLedger lifecycle against a local Git repository using the single `axiomledger` binary. Every command below is identical on Linux and Windows.

## 1. Initialize the workspace

Inside your target Git repository (must have at least one commit), run:

```console
axiomledger init
```

`axiomledger init` creates `.axiomledger/` (gitignored) containing:

- `keys/{human,auditor,oracle,coordinator}.key` — four Ed25519 32-byte hex seed files generated from OS entropy
- `ledgers/` — storage directory for `active.ledger` and `meta.ledger`
- `config.json` — paths, `tcp://127.0.0.1:7100` / `7101` endpoints, and hex public keys only (never private keys)

Every subsequent `axiomledger` command auto-discovers `.axiomledger/config.json` by walking upward from the current directory.

## 2. Start all three isolated daemons in one command

In Terminal 1, launch `axiomledger up` (add `--mock-verus` if `cargo verus` is not installed yet):

```console
# Smoke test with built-in mock workers, or substitute --worker codex / --worker opencode
axiomledger up --worker mock --workers 4 --mock-verus
```

`axiomledger up` spawns three **separate OS child processes** (`axiomledger daemon ledgerd`, `axiomledger daemon oracle`, and `axiomledger daemon swarm`) so keys, memory, and untrusted agent execution remain isolated, and shuts all three down cleanly on `Ctrl+C`.

## 3. Prepare `intent.md`, `specs/`, `audit.md`, and `dag.json`

Create your project intent (`intent.md`), specification directory (`specs/`), auditor review (`audit.md`), and acyclic task DAG (`dag.json`):

```json
[
  { "id": "task_a", "target_module": "crates/app/src/core.rs", "depends_on": [] },
  { "id": "task_b", "target_module": "crates/app/src/parser.rs", "depends_on": ["task_a"] },
  { "id": "task_c", "target_module": "crates/app/src/writer.rs", "depends_on": ["task_a"] },
  { "id": "task_d", "target_module": "crates/app/src/lib.rs", "depends_on": ["task_b", "task_c"] }
]
```

## 4. Advance Gates 1 through 4

In Terminal 2, submit each signed gate block (keys, public keys, repo root, and endpoints are auto-loaded from `.axiomledger/config.json`):

```console
# Gate 1 (Human): submit intent and authorize role public keys
axiomledger submit-intent --file ./intent.md

# Gate 2 (External Auditor): validate draft blueprint (or reject-blueprint --report ./audit.md)
axiomledger audit-blueprint --report ./audit.md --specs ./specs

# Gate 3 (Human): freeze BLAKE3 hashes of specs/ and hardened root files
axiomledger confirm-blueprint --specs ./specs

# Gate 4 (Human): confirm DAG and unlock AutonomousExecution
axiomledger confirm-dag --dag ./dag.json
```

## 5. Monitor the live swarm board

Tail live DAG locks, worker statuses, and `BoardPost::Handoff` entries over `nng` `Pub0`:

```console
axiomledger swarm-board --follow
```

Workers immediately claim `task_a`, then `task_b` and `task_c` in parallel inside isolated `.worktrees/wt-<task_id>` directories, then `task_d`. Each commit is independently checked by `axiomledger daemon oracle`.

## 6. Verify and seal (Gate 5)

Once every task reaches `Completed`, the ledger automatically transitions to `AwaitingExternalVerification`. Record the External Auditor's verification report and seal the ledger:

```console
# Gate 5a (External Auditor): approve final commit (or reject-work --report ./test.md --reopen task_b)
axiomledger verify-work --report ./test-report.md --commit <FINAL_GIT_COMMIT_HASH>

# Gate 5b (Human): seal the ledger and anchor it in meta.ledger
axiomledger seal
```

Once sealed, `ledgerd` rejects all subsequent blocks and anchors `(genesis_hash, blueprint_manifest_hash, final_tip_hash, sealed_at_ns)` in `meta.ledger`. Press `Ctrl+C` in Terminal 1 to stop all three daemons.
