# AGENTS.md — AxiomLedger Target-Repository Rules

> Copy this file to the root of any project repository governed by
> **AxiomLedger** (`axiomledger`) to teach Claude Code, Codex, Antigravity,
> and OpenCode how to operate inside the 5-Gate workflow.

## 1. Mandatory Invariants

1. **Frozen Blueprint Is Read-Only After Gate 3:** Never modify any file under
   `specs/` or any hardened root file (`Cargo.toml`, `Cargo.lock`, `build.rs`,
   `src/lib.rs`) once `axiomledger confirm-blueprint` has been committed.
   `verus-oracle` re-hashes every frozen file with BLAKE3 and will reject the
   commit.
2. **Zero Proof Escapes:** Never add `#[verus::trusted]`,
   `#[verus::trusted(spec)]`, `#[verifier::external]`,
   `#[verifier::external_body]`, `assume()`, or `admit()`.
3. **Never Commit Secrets or Runtime State:** Keep `.axiomledger/`, `*.key`,
   and `.worktrees/` out of Git commits.
4. **Respect Role Separation:**
   - **Human (`human.key`)** signs Gate 1 (`submit-intent`), Gate 3
     (`confirm-blueprint`), Gate 4 (`confirm-dag`), and Gate 5b (`seal`).
   - **External Auditor (`auditor.key`)** reviews in a clean context and signs
     Gate 2 (`audit-blueprint` / `reject-blueprint`) and Gate 5a
     (`verify-work` / `reject-work`).
   - **Oracle (`oracle.key`)** runs automatically in `axiomledger daemon oracle`.
   - **Workers** execute only after Gate 4 inside isolated `.worktrees/wt-<task_id>`.

## 2. Standard Command Flow (Identical on Linux & Windows)

```bash
# One-time workspace setup
axiomledger init

# Terminal 1: start isolated ledgerd + oracle + swarm processes
axiomledger up --worker codex --workers 4       # or: --worker opencode | --worker mock | --no-swarm

# Terminal 2: 5-Gate workflow (auto-discovers .axiomledger/config.json)
axiomledger submit-intent --file ./intent.md
axiomledger audit-blueprint --report ./audit.md --specs ./specs
axiomledger confirm-blueprint --specs ./specs
axiomledger confirm-dag --dag ./dag.json
axiomledger swarm-board --follow
axiomledger verify-work --report ./test.md --commit <FINAL_COMMIT_HASH>
axiomledger seal
```

To use **Claude Code** as the worker pool:
```bash
axiomledger up --workers 2 \
  --worker-cmd claude --worker-arg -p --worker-arg "{prompt}" \
  --worker-arg --model --worker-arg claude-sonnet-4-5 \
  --worker-arg --dangerously-skip-permissions
```

## 3. Required Input Schemas

- **`intent.md`:** Plain Markdown describing project scope, constraints, and
  acceptance criteria.
- **`specs/`:** Directory of specification files frozen by BLAKE3 hash at Gate 3.
- **`dag.json`:** Acyclic JSON array of `{ "id", "target_module", "depends_on" }`
  objects (or `{ "tasks": [...] }`).

## 4. Worker Execution Contract

When running inside a task worktree (`.worktrees/wt-<task_id>`):
- Read `SWARM_TASK_ID`, `SWARM_TARGET_MODULE`, `SWARM_WORKTREE_PATH`, and
  `SWARM_PARENT_HANDOFF_COUNT`.
- Scope edits strictly to `SWARM_TARGET_MODULE` and its tests.
- Run local verification before exiting.
- Print a concise handoff note to `stdout` describing public interfaces,
  invariants proved, and any caveats for downstream tasks, then exit `0`.
  `swarm-runtime` commits the worktree and submits `ProofCandidate` to `ledgerd`.
