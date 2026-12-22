# `axiomledger daemon swarm`

Autonomous swarm coordinator (`@coordinator`) and parallel worker pool (`@worker-*`) runtime (`crates/swarm-runtime`). Spawned automatically as an isolated child OS process by `axiomledger up`, or runnable standalone.

## Command-line options

```console
axiomledger daemon swarm \
  --repo <TARGET_GIT_REPO_PATH> \
  --propose-addr <NNG_REP_ADDR> \
  --tip-addr <NNG_PUB_ADDR> \
  --coordinator-key <COORDINATOR_KEY_PATH> \
  [--workers <N>] \
  [--worker <codex|opencode|mock>] \
  [--mock] \
  [--worker-cmd <PROGRAM>] \
  [--worker-arg <ARG> ...]
```

- `--repo` — Local Git repository where per-task isolated `git worktree`s are created.
- `--propose-addr` — `ledgerd`'s `Rep0` proposal socket address.
- `--tip-addr` — `ledgerd`'s `Pub0` tip broadcast socket address.
- `--coordinator-key` — Path to the 32-byte hex Ed25519 seed file for `COORDINATOR_KEY`.
- `--workers` — Number of concurrent workers in the pool (default `4`, minimum `1`).
- `--worker` — Built-in cross-platform worker preset: `codex` (`codex exec --full-auto "{prompt}"`), `opencode` (`opencode run "{prompt}"`), or `mock`.
- `--mock` — Uses `MockWorkerExecutor` instead of spawning an external command (default `false`).
- `--worker-cmd` — External program executed inside each task's worktree when `--mock` and `--worker` are not set (default `"cargo"`). Automatically resolves `.exe`/`.cmd`/`.bat` shims on Windows.
- `--worker-arg` — Repeatable argument passed to `--worker-cmd`; supports `{task_id}`, `{target_module}`, `{worktree_path}`, `{parent_handoff_count}`, and `{prompt}` template placeholders.

## Coordinator automation

`@coordinator` monitors `Pub0` and automatically submits:

- `LeaseExpire` when a locked task exceeds `lease_until_ns`
- `BoardPost(Escalation)` when a task's `retry_count` reaches the escalation threshold (default `3`)
- `TaskSplit` when a task reaches its retry ceiling
