# Using AxiomLedger with Antigravity

Because Antigravity is an interactive coding agent rather than a headless CLI subprocess, pair it with `axiomledger` as either the **workflow operator** driving headless CLI workers or the **fresh-context external auditor** around the ledger.

## Operator workflow (Gates 1–4)

In your primary Antigravity session inside the target repository:

1. Ask Antigravity to run `axiomledger init` and author `intent.md`, the specification files under `specs/`, and the dependency graph in `dag.json`.
2. Have Antigravity start the isolated daemons with `axiomledger up --worker codex` (or `--worker opencode` / `--worker-cmd claude ...`) and advance Gates 1–4 (`submit-intent`, `audit-blueprint`, `confirm-blueprint`, `confirm-dag`).
3. During `AutonomousExecution`, either:
   - Have Antigravity monitor `axiomledger swarm-board --follow` for escalations or proof rejections while headless workers execute the DAG, or
   - Start `axiomledger up --no-swarm` and have Antigravity implement tasks directly while `axiomledger daemon oracle` enforces the frozen specification manifest on every commit.

## Fresh-context External Auditor (Gate 2 & Gate 5a)

To preserve strict separation between authoring and auditing, open a **separate, clean Antigravity conversation** for Gate 2 and Gate 5a:

1. Provide the new session only the repository path and the specs directory (or final commit hash).
2. Instruct it to review the blueprint or final commit independently, write `audit.md` or `test-report.md`, and run `axiomledger audit-blueprint` / `axiomledger reject-blueprint` (Gate 2) or `axiomledger verify-work` / `axiomledger reject-work` (Gate 5a).
3. Return to the primary session to run `axiomledger seal` (Gate 5b) once verification passes.
