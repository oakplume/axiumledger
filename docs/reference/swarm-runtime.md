# `swarm-runtime`

Autonomous swarm coordinator (`@coordinator`) and parallel worker pool (`@worker-*`) runtime.

## Command-line options

```console
swarm-runtime \
  --repo <TARGET_GIT_REPO_PATH> \
  --propose-addr <NNG_REP_ADDR> \
  --tip-addr <NNG_PUB_ADDR> \
  --coordinator-key <COORDINATOR_KEY_PATH> \
  [--workers <N>] \
  [--mock] \
  [--worker-cmd <PROGRAM>] \
  [--worker-arg <ARG> ...]
```

- `--repo` — Local Git repository where per-task isolated `git worktree`s are created.
- `--propose-addr` — `ledgerd`'s `Rep0` proposal socket address.
- `--tip-addr` — `ledgerd`'s `Pub0` tip broadcast socket address.
- `--coordinator-key` — Path to the 32-byte hex Ed25519 seed file for `COORDINATOR_KEY`.
- `--workers` — Number of concurrent workers in the pool (default `4`, minimum `1`).
- `--mock` — Uses `MockWorkerExecutor` instead of spawning an external command (default `false`).
- `--worker-cmd` — External program executed inside each task's worktree when `--mock` is `false` (default `"cargo"`).
- `--worker-arg` — Repeatable argument passed to `--worker-cmd` (supports hyphen-prefixed values).

## Coordinator automation

`@coordinator` monitors `Pub0` and automatically submits:

- `LeaseExpire` when a locked task exceeds `lease_until_ns`
- `BoardPost(Escalation)` when a task's `retry_count` reaches the escalation threshold (default `3`)
- `TaskSplit` when a task reaches its retry ceiling
