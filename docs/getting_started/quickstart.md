# Your first ledger run

This walkthrough runs a complete 5-Gate AxiomLedger lifecycle against a local Git repository using `harness-cli`, `ledgerd`, `verus-oracle`, and `swarm-runtime`.

:::{note}
On Windows, use `tcp://127.0.0.1:<port>` addresses for `--propose-addr` and `--tip-addr`. On Linux and macOS, you may use either `ipc:///tmp/<name>.ipc` or `tcp://127.0.0.1:<port>`.
:::

## 1. Generate Ed25519 role keys

Create a dedicated key directory outside your tracked Git repository and generate one keypair per cryptographic role:

```powershell
mkdir .\keys
.\target\release\harness-cli.exe keygen --role human --out .\keys\human.key
.\target\release\harness-cli.exe keygen --role auditor --out .\keys\auditor.key
.\target\release\harness-cli.exe keygen --role oracle --out .\keys\oracle.key
.\target\release\harness-cli.exe keygen --role coordinator --out .\keys\coordinator.key
```

Each command writes a 32-byte hex seed file and prints the corresponding 64-character hex public key and 16-byte `agent_uuid` (`BLAKE3(pubkey)[0..16]`). Keep the printed public keys handy for the next steps.

## 2. Start `ledgerd` and `verus-oracle`

In Terminal 1, start the single-writer sequencer daemon:

```powershell
.\target\release\ledgerd.exe `
  --ledger .\ledgers\active.ledger `
  --meta-ledger .\ledgers\meta.ledger `
  --human-root-pubkey <HUMAN_PUBKEY_HEX> `
  --propose-addr tcp://127.0.0.1:7100 `
  --tip-addr tcp://127.0.0.1:7101
```

In Terminal 2, start the fresh-context verification oracle pointing at your target Git repository (add `--mock-verus` if you want to test the full pipeline without `cargo verus` installed):

```powershell
.\target\release\verus-oracle.exe `
  --repo C:\path\to\target-repo `
  --propose-addr tcp://127.0.0.1:7100 `
  --tip-addr tcp://127.0.0.1:7101 `
  --key .\keys\oracle.key `
  --mock-verus
```

## 3. Prepare `intent.md`, `specs/`, and `dag.json`

Create a project intent file (`intent.md`), a directory of specification files (`specs/`), an auditor report (`audit.md`), and a task DAG (`dag.json`):

```json
{
  "tasks": [
    { "id": "task_a", "target_module": "crates/app/src/core.rs", "depends_on": [] },
    { "id": "task_b", "target_module": "crates/app/src/parser.rs", "depends_on": ["task_a"] },
    { "id": "task_c", "target_module": "crates/app/src/writer.rs", "depends_on": ["task_a"] },
    { "id": "task_d", "target_module": "crates/app/src/lib.rs", "depends_on": ["task_b", "task_c"] }
  ]
}
```

## 4. Advance Gates 1 through 4

Submit each signed gate block through `harness-cli`:

```powershell
# Gate 1: Submit intent and authorize role public keys (Human)
.\target\release\harness-cli.exe submit-intent `
  --file .\intent.md `
  --key .\keys\human.key `
  --auditor-pubkey <AUDITOR_PUBKEY_HEX> `
  --oracle-pubkey <ORACLE_PUBKEY_HEX> `
  --coordinator-pubkey <COORDINATOR_PUBKEY_HEX> `
  --propose-addr tcp://127.0.0.1:7100

# Gate 2: Validate draft blueprint (External Auditor)
.\target\release\harness-cli.exe audit-blueprint `
  --report .\audit.md `
  --specs C:\path\to\target-repo\specs `
  --key .\keys\auditor.key `
  --propose-addr tcp://127.0.0.1:7100

# Gate 3: Freeze BLAKE3 hashes of specs and hardened root files (Human)
.\target\release\harness-cli.exe confirm-blueprint `
  --specs C:\path\to\target-repo\specs `
  --repo-root C:\path\to\target-repo `
  --key .\keys\human.key `
  --propose-addr tcp://127.0.0.1:7100

# Gate 4: Confirm DAG and unlock AutonomousExecution (Human)
.\target\release\harness-cli.exe confirm-dag `
  --dag .\dag.json `
  --key .\keys\human.key `
  --propose-addr tcp://127.0.0.1:7100
```

## 5. Run the swarm and watch the live board

In Terminal 3, tail the live swarm board:

```powershell
.\target\release\harness-cli.exe swarm-board `
  --propose-addr tcp://127.0.0.1:7100 `
  --tip-addr tcp://127.0.0.1:7101 `
  --follow
```

In Terminal 4, start `swarm-runtime` (using `--mock` for a smoke test, or `--worker-cmd` with Codex / OpenCode as described in the {doc}`../user_guide/index`):

```powershell
.\target\release\swarm-runtime.exe `
  --repo C:\path\to\target-repo `
  --propose-addr tcp://127.0.0.1:7100 `
  --tip-addr tcp://127.0.0.1:7101 `
  --coordinator-key .\keys\coordinator.key `
  --workers 4 `
  --mock
```

## 6. Verify and seal (Gate 5)

Once every task in the DAG reaches `COMPLETED`, the ledger automatically transitions to `AwaitingExternalVerification`. Record the External Auditor's verification report and seal the ledger:

```powershell
# Gate 5a: External Auditor signs off on the final commit
.\target\release\harness-cli.exe verify-work `
  --report .\test-report.md `
  --commit <FINAL_GIT_COMMIT_HASH> `
  --key .\keys\auditor.key `
  --propose-addr tcp://127.0.0.1:7100

# Gate 5b: Human seals the ledger and anchors it in meta.ledger
.\target\release\harness-cli.exe seal `
  --key .\keys\human.key `
  --propose-addr tcp://127.0.0.1:7100
```

Once sealed, `ledgerd` rejects all subsequent blocks and records the `(genesis_hash, blueprint_manifest_hash, final_tip_hash, sealed_at_ns)` anchor in `meta.ledger`.
