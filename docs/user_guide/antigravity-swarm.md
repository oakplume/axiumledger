# Using AxiomLedger with Antigravity Swarm

Pairing Antigravity's native `/swarm` with `axiomledger` combines interactive multi-agent collaboration with cryptographic phase gates and fresh-context verification.

## Division of responsibilities

- **`axiomledger up --no-swarm`** runs `axiomledger daemon ledgerd` and `axiomledger daemon oracle` as isolated OS processes acting as the immutable **workflow spine**: freezing specifications at Gate 3, tracking DAG dependencies, verifying commits in a clean checkout, and sealing completed milestones into `meta.ledger`.
- **Antigravity `/swarm`** acts as the interactive **execution team**: the coordinator assigns `READY` tasks from the ledger to parallel swarm workers in isolated workspaces (`workspace: "share"`).

## Recommended workflow

1. **Bootstrap the ledger (Coordinator):**
   Run `axiomledger init` and `axiomledger up --no-swarm`, then complete Gates 1–4 (`submit-intent`, `audit-blueprint`, `confirm-blueprint`, `confirm-dag`). Confirm the unlocked `READY` tasks with `axiomledger swarm-board`.
2. **Spawn parallel workers (`/swarm`):**
   In Antigravity, start `/swarm` and spawn one worker per independent `READY` DAG node with `workspace: "share"` so each worker edits its own working copy without file collisions. Include the task ID, target module, frozen spec constraint, and verification command in each worker's brief.
3. **Verify each milestone (`@verifier`):**
   As workers finish and land their commits, verify each commit through `axiomledger daemon oracle` (or assign a dedicated fresh-context `@verifier` member in `/swarm` to run `cargo test` / `cargo verus verify -- --no-cheating` and check `axiomledger swarm-board`).
4. **Audit and seal (Gate 5):**
   Once all DAG nodes reach `Completed`, have the External Auditor run `axiomledger verify-work`, then have the coordinator run `axiomledger seal`.

## Hybrid mode

For large DAGs, run `axiomledger up --worker codex` (or `--worker opencode`) for bulk autonomous execution while using an Antigravity `/swarm` to author specs, resolve `BoardPost::Escalation` items surfaced on `axiomledger swarm-board`, and conduct Gate 2 and Gate 5 audits.
