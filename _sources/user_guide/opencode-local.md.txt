# Using AxiomLedger with OpenCode and a Local Model

OpenCode supports non-interactive execution via `opencode run`, allowing local models served by Ollama, LM Studio, or vLLM to act as `swarm-runtime` workers inside isolated `git worktree`s.

## 1. Configure OpenCode for a local model

Add or update `opencode.json` in your target repository (or global OpenCode configuration) to point at your local OpenAI-compatible inference server. Example using Ollama on loopback:

```json
{
  "provider": {
    "ollama": {
      "npm": "@ai-sdk/openai-compatible",
      "options": {
        "baseURL": "http://127.0.0.1:11434/v1"
      },
      "models": {
        "qwen2.5-coder:32b": {
          "name": "Qwen 2.5 Coder 32B"
        }
      }
    }
  },
  "model": "ollama/qwen2.5-coder:32b"
}
```

## 2. Create the OpenCode worker wrapper

Create `run-opencode-worker.ps1` (Windows) or `run-opencode-worker.sh` (Linux/macOS):

```powershell
# run-opencode-worker.ps1
$prompt = @"
Task ID: $env:SWARM_TASK_ID
Target module: $env:SWARM_TARGET_MODULE
Worktree: $env:SWARM_WORKTREE_PATH
Implement this task without modifying any frozen specification files and without adding #[verus::trusted], #[verus::trusted(spec)], #[verifier::external], assume(), or admit().
Run local verification before exiting and print a brief handoff summary to stdout.
"@

opencode run $prompt
exit $LASTEXITCODE
```

```console
#!/usr/bin/env bash
# run-opencode-worker.sh
set -euo pipefail
PROMPT="Task ID: ${SWARM_TASK_ID}. Target module: ${SWARM_TARGET_MODULE}. Worktree: ${SWARM_WORKTREE_PATH}. Implement without modifying frozen specs or adding #[verus::trusted], assume(), or admit(). Print a concise handoff summary to stdout."
exec opencode run "${PROMPT}"
```

## 3. Launch `swarm-runtime`

Start `swarm-runtime` with `--workers` matched to your local GPU concurrency:

```powershell
.\target\release\swarm-runtime.exe `
  --repo C:\path\to\target-repo `
  --propose-addr tcp://127.0.0.1:7100 `
  --tip-addr tcp://127.0.0.1:7101 `
  --coordinator-key .\keys\coordinator.key `
  --workers 1 `
  --worker-cmd powershell `
  --worker-arg -NoProfile `
  --worker-arg -File `
  --worker-arg .\run-opencode-worker.ps1
```

:::{note}
Start with `--workers 1` (or `2` if your local inference server is configured for parallel request slots). Because `verus-oracle` deterministically rejects spec tampering or invalid proofs and `@coordinator` automatically re-queues failed tasks, local models benefit from a tight, automated verification feedback loop without saturating VRAM.
:::
