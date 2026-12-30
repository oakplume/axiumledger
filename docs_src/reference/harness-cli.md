# `axiomledger` CLI

Unified single release binary (`crates/harness-cli`) providing workspace initialization, process-isolated daemon supervision (`init`, `up`, `daemon`), 5-Gate workflow transitions, and live `swarm-board` inspection.

Every gate and inspection subcommand auto-discovers `.axiomledger/config.json` from the current or any ancestor directory (or via the global `--config <PATH>` flag). All explicit flags remain available as overrides.

## `init`

Initialize `.axiomledger/` with all four Ed25519 role keys, `ledgers/`, and `config.json`.

```console
axiomledger init \
  [--dir <PROJECT_ROOT>] \
  [--repo <TARGET_GIT_REPO>] \
  [--propose-addr <NNG_REP_ADDR>] \
  [--tip-addr <NNG_PUB_ADDR>] \
  [--force]
```

## `up`

Spawn `axiomledger daemon ledgerd`, `axiomledger daemon oracle`, and (unless `--no-swarm` is set) `axiomledger daemon swarm` as **separate OS child processes** and shut them all down cleanly on `Ctrl+C`.

```console
axiomledger up \
  [--worker <codex|opencode|mock>] \
  [--workers <N>] \
  [--worker-cmd <PROGRAM>] \
  [--worker-arg <ARG> ...] \
  [--mock-verus] \
  [--verus-bin <PATH>] \
  [--no-swarm]
```

## `daemon`

Run any single isolated daemon process directly (also used internally by `axiomledger up`):

```console
axiomledger daemon ledgerd [LEDGERD_ARGS...]
axiomledger daemon oracle [ORACLE_ARGS...]
axiomledger daemon swarm [SWARM_ARGS...]
```

## `keygen`

Generate a standalone Ed25519 keypair from OS entropy and save the 32-byte hex seed file.

```console
axiomledger keygen --role <human|auditor|oracle|coordinator> --out <PATH>
```

## `submit-intent` (Gate 1)

Submit Block 0 project intent and authorize the External Auditor, Verification Oracle, and Coordinator public keys (auto-loaded from `.axiomledger/config.json` when omitted).

```console
axiomledger submit-intent \
  --file <INTENT_PATH> \
  [--key <HUMAN_KEY_PATH>] \
  [--auditor-pubkey <HEX64>] \
  [--oracle-pubkey <HEX64>] \
  [--coordinator-pubkey <HEX64>] \
  [--propose-addr <NNG_ADDR>]
```

## `audit-blueprint` / `reject-blueprint` (Gate 2)

Record an External Auditor validation or rejection report.

```console
axiomledger audit-blueprint --report <AUDIT_REPORT_PATH> --specs <SPECS_DIR> [--key <AUDITOR_KEY_PATH>] [--propose-addr <NNG_ADDR>]
axiomledger reject-blueprint --report <AUDIT_REPORT_PATH> [--key <AUDITOR_KEY_PATH>] [--propose-addr <NNG_ADDR>]
```

## `confirm-blueprint` (Gate 3)

Freeze the deterministic sorted BLAKE3 hash manifest for every file under `--specs` (plus `Cargo.toml`, `Cargo.lock`, `build.rs`, and `src/lib.rs` from `--repo-root` or `.axiomledger/config.json`).

```console
axiomledger confirm-blueprint --specs <SPECS_DIR> [--repo-root <REPO_DIR>] [--key <HUMAN_KEY_PATH>] [--propose-addr <NNG_ADDR>]
```

## `confirm-dag` (Gate 4)

Commit a JSON DAG file (`[TaskNode, ...]` or `{"tasks": [TaskNode, ...]}`) and unlock `AutonomousExecution`.

```console
axiomledger confirm-dag --dag <DAG_JSON_PATH> [--key <HUMAN_KEY_PATH>] [--propose-addr <NNG_ADDR>]
```

## `swarm-board`

Query `GetState` to render the live workflow phase, DAG task locks, and `BoardPost` feed. Pass `--follow` to stream live blocks from `Pub0`.

```console
axiomledger swarm-board [--propose-addr <NNG_ADDR>] [--tip-addr <NNG_ADDR>] [--follow] [--max-events <N>]
```

## `verify-work` / `reject-work` (Gate 5a)

Record the External Auditor's final verification verdict or reopen specific tasks to `Ready`.

```console
axiomledger verify-work --report <TEST_REPORT_PATH> --commit <GIT_COMMIT_HASH> [--key <AUDITOR_KEY_PATH>] [--propose-addr <NNG_ADDR>]
axiomledger reject-work --report <TEST_REPORT_PATH> --reopen <TASK_ID> [--reopen <TASK_ID> ...] [--key <AUDITOR_KEY_PATH>] [--propose-addr <NNG_ADDR>]
```

## `seal` (Gate 5b)

Seal the ledger at its current tip hash and write a permanent anchor record to `meta.ledger`.

```console
axiomledger seal [--key <HUMAN_KEY_PATH>] [--propose-addr <NNG_ADDR>]
```

## `export-traces`

Read-only Block-0 replay of a sealed `.ledger` file into JSONL training traces `(frozen_specs, rejected_diff, oracle_diagnostic, verified_diff, metrics)` for offline SFT/GRPO pipelines.

```console
axiomledger export-traces \
  --ledger <SEALED_LEDGER_PATH> \
  --out <TRACES_JSONL_PATH> \
  [--blobs-dir <BLOBS_DIR>] \
  [--repo <GIT_REPO_PATH>] \
  [--include-unverified]
```

## `pre-audit`, `render-summary`, and `pregate-schema`

Deterministic CPU pre-auditor, Gate 3/4 executive summary renderer, and Draft 2020-12 JSON Schema emitter for the typed pre-gate artifacts (`blueprint`, `spec`, `dag`, `audit`). Accepts JSON or `.postcard`/`.bin` inputs.

```console
axiomledger pre-audit \
  --blueprint <BLUEPRINT_PATH> \
  --specs <SPECS_PATH> \
  --dag <EXTENDED_DAG_PATH> \
  [--audit <AUDIT_PATH>] \
  [--out <REPORT_JSON_PATH>] \
  [--summary-out <SUMMARY_MD_PATH>] \
  [--z3-bin <Z3_PATH>] \
  [--z3-timeout-ms <MS>] \
  [--require-z3]

axiomledger render-summary \
  --blueprint <BLUEPRINT_PATH> \
  --specs <SPECS_PATH> \
  --dag <EXTENDED_DAG_PATH> \
  --audit <AUDIT_PATH> \
  [--out <SUMMARY_MD_PATH>]

axiomledger pregate-schema --kind <blueprint|spec|dag|audit> [--out <SCHEMA_JSON_PATH>]
```
