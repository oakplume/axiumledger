# Using AxiomLedger with Antigravity Swarm

Pairing Antigravity's native `/swarm` with AxiomLedger combines interactive multi-agent collaboration with cryptographic phase gates and fresh-context verification.

## Division of responsibilities

- **AxiomLedger (`ledgerd` + `verus-oracle` + `harness-cli`)** acts as the immutable **workflow spine**: it freezes specifications at Gate 3, tracks DAG dependencies, verifies commits in a clean checkout, and seals completed milestones into `meta.ledger`.
- **Antigravity `/swarm`** acts as the interactive **execution team**: the coordinator assigns `READY` tasks from the ledger to parallel swarm workers in isolated workspaces (`workspace: "share"`).

## Recommended workflow

1. **Bootstrap the ledger (Coordinator):**
   Start `ledgerd` and `verus-oracle`, then complete Gates 1–4 using `harness-cli`. Confirm the unlocked `READY` tasks with `harness-cli swarm-board`.
2. **Spawn parallel workers (`/swarm`):**
   In Antigravity, start `/swarm` and spawn one worker per independent `READY` DAG node with `workspace: "share"` so each worker edits its own working copy without file collisions. Include the task ID, target module, frozen spec constraint, and verification command in each worker's brief.
3. **Verify each milestone (`@verifier`):**
   As workers finish and land their commits, verify each commit through `verus-oracle` (or assign a dedicated fresh-context `@verifier` member in `/swarm` to run `cargo test` / `cargo verus verify -- --no-cheating` and check `harness-cli swarm-board`).
4. **Audit and seal (Gate 5):**
   Once all DAG nodes reach `COMPLETED`, have the External Auditor run `harness-cli verify-work`, then have the coordinator run `harness-cli seal`.

## Hybrid mode

For large DAGs, you can also run `swarm-runtime` with headless CLI workers (Codex or OpenCode) for bulk task execution while using an Antigravity `/swarm` to author specs, resolve `BoardPost::Escalation` items surfaced on `swarm-board`, and conduct Gate 2 and Gate 5 audits.
