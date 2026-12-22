# Using AxiomLedger with Antigravity

Because Antigravity is an interactive coding agent rather than a headless CLI worker, the most effective way to pair it with AxiomLedger is as the **workflow operator** and **fresh-context external auditor** around the ledger daemons.

## Operator workflow (Gates 1–4)

In your primary Antigravity session inside the target repository:

1. Ask Antigravity to author `intent.md`, the specification files under `specs/`, and the dependency graph in `dag.json`.
2. Have Antigravity start `ledgerd` and `verus-oracle` in the background and advance Gates 1–4 with `harness-cli` (`submit-intent`, `audit-blueprint`, `confirm-blueprint`, `confirm-dag`).
3. During `AutonomousExecution`, either:
   - Have Antigravity launch `swarm-runtime` backed by headless workers (see {doc}`codex` or {doc}`opencode-local`) and monitor `harness-cli swarm-board` for escalations or rejections, or
   - Have Antigravity implement tasks directly in the repository while `verus-oracle` enforces the frozen specification manifest on every commit.

## Fresh-context External Auditor (Gate 2 & Gate 5a)

To preserve strict separation between authoring and auditing, open a **separate, clean Antigravity conversation** for Gate 2 and Gate 5a:

1. Provide the new session only the repository path, the specs directory (or final commit hash), and the path to `auditor.key`.
2. Instruct it to review the blueprint or final commit independently, write `audit.md` or `test-report.md`, and run `harness-cli audit-blueprint` / `harness-cli reject-blueprint` (Gate 2) or `harness-cli verify-work` / `harness-cli reject-work` (Gate 5a).
3. Return to the primary session to run `harness-cli seal` (Gate 5b) once verification passes.
