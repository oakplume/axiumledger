# Using AxiomLedger with Codex (and Claude Code)

`axiomledger` includes a built-in cross-platform `--worker codex` preset and template placeholders for custom CLIs like Claude Code — no `.ps1` or `.sh` wrapper scripts are required.

## Prerequisites (Codex)

Install and sign in to OpenAI Codex CLI (uses your ChatGPT Plus/Pro/Team login or `OPENAI_API_KEY`):

```console
npm install -g @openai/codex
codex login
```

## Launch AxiomLedger with Codex workers

Initialize your target Git repository and start all three isolated daemons with `--worker codex`:

```console
axiomledger init
axiomledger up --worker codex --workers 4
```

*(Add `--mock-verus` if testing on a repository without `cargo verus` installed.)*

When a worker claims a `READY` DAG node, `axiomledger daemon swarm` creates `.worktrees/wt-<task_id>`, resolves `codex` (including `codex.cmd` on Windows), and runs `codex exec --full-auto "<prompt>"` inside that isolated worktree while exporting:

- `SWARM_TASK_ID` — claimed DAG task identifier
- `SWARM_TARGET_MODULE` — target module path from `dag.json`
- `SWARM_WORKTREE_PATH` — path to the isolated `git worktree`
- `SWARM_PARENT_HANDOFF_COUNT` — number of parent `BoardPost::Handoff` entries observed

When Codex exits `0`, `axiomledger` automatically commits the worktree, stores `stdout` in the BLAKE3 blob store as a `BoardPost::Handoff`, and submits `ProofCandidate` for `axiomledger daemon oracle` to verify.

## Using Claude Code workers

Any CLI agent can be invoked with `--worker-cmd` and repeatable `--worker-arg` flags using `{task_id}`, `{target_module}`, `{worktree_path}`, `{parent_handoff_count}`, and `{prompt}` placeholders:

```console
axiomledger up --workers 2 \
  --worker-cmd claude \
  --worker-arg -p \
  --worker-arg "{prompt}" \
  --worker-arg --model \
  --worker-arg claude-sonnet-4-5 \
  --worker-arg --dangerously-skip-permissions
```

If `verus-oracle` rejects a worker's commit, `swarm-runtime` automatically re-queues the task to `READY`. After three consecutive rejections, `@coordinator` publishes a `BoardPost::Escalation` block on the swarm board.
