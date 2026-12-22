# Using AxiomLedger with Codex

`swarm-runtime` integrates directly with the OpenAI Codex CLI via `CommandWorkerExecutor` (`--worker-cmd` and `--worker-arg`). Each worker receives an isolated `git worktree`, invokes Codex non-interactively, commits the result on exit `0`, and submits `ProofCandidate` to `ledgerd`.

## Environment variables injected per task

When `swarm-runtime` executes `--worker-cmd`, its working directory is set to the task's isolated worktree and the following environment variables are exported:

- `SWARM_TASK_ID` — The claimed DAG task identifier
- `SWARM_TARGET_MODULE` — The target module or file path from `dag.json`
- `SWARM_WORKTREE_PATH` — Absolute path to the isolated `git worktree`
- `SWARM_PARENT_HANDOFF_COUNT` — Number of parent `BoardPost::Handoff` entries observed for this task's dependencies

Whatever the worker command writes to `stdout` is automatically stored in `ledgerd`'s BLAKE3 blob store and attached to the task's `BoardPost::Handoff` block.

## Worker wrapper script

Create `run-codex-worker.ps1` (Windows) or `run-codex-worker.sh` (Linux/macOS):

```powershell
# run-codex-worker.ps1
$prompt = @"
You are an AxiomLedger swarm worker operating inside an isolated git worktree ($env:SWARM_WORKTREE_PATH).
Implement task '$env:SWARM_TASK_ID' for target module '$env:SWARM_TARGET_MODULE'.
Rules:
- Do NOT modify any frozen specification files.
- Do NOT add #[verus::trusted], #[verus::trusted(spec)], #[verifier::external], assume(), or admit().
- Run local tests or cargo verus verify before exiting.
- Print a concise handoff summary for downstream tasks to stdout.
"@

codex exec --full-auto $prompt
exit $LASTEXITCODE
```

```console
#!/usr/bin/env bash
# run-codex-worker.sh
set -euo pipefail
PROMPT="Implement task '${SWARM_TASK_ID}' for module '${SWARM_TARGET_MODULE}' in worktree '${SWARM_WORKTREE_PATH}'. Do not modify frozen spec files or introduce #[verus::trusted], assume(), or admit(). Print a concise handoff summary to stdout."
exec codex exec --full-auto "${PROMPT}"
```

## Launch `swarm-runtime` with Codex workers

After completing Gates 1–4 (see {doc}`../getting_started/quickstart`), start `swarm-runtime`:

```powershell
.\target\release\swarm-runtime.exe `
  --repo C:\path\to\target-repo `
  --propose-addr tcp://127.0.0.1:7100 `
  --tip-addr tcp://127.0.0.1:7101 `
  --coordinator-key .\keys\coordinator.key `
  --workers 4 `
  --worker-cmd powershell `
  --worker-arg -NoProfile `
  --worker-arg -File `
  --worker-arg .\run-codex-worker.ps1
```

If `verus-oracle` rejects a Codex worker's commit, `swarm-runtime` automatically re-queues the task to `READY`. After three consecutive rejections, `@coordinator` publishes an `Escalation` block on the swarm board.
