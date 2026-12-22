# Using AxiomLedger with OpenCode and a Local Model

`axiomledger` includes a built-in cross-platform `--worker opencode` preset that invokes `opencode run "<prompt>"` directly inside each task's isolated `git worktree` — no `.ps1` or `.sh` wrapper scripts needed.

## 1. Configure OpenCode for a local model

Add or update `opencode.json` in your target repository (or global OpenCode configuration) to point at your local OpenAI-compatible inference server (Ollama, LM Studio, or vLLM):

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

## 2. Initialize and launch with `--worker opencode`

Start `axiomledger up` with `--workers` matched to your local GPU concurrency:

```console
axiomledger init
axiomledger up --worker opencode --workers 1
```

*(Add `--mock-verus` if testing on a repository without `cargo verus` installed.)*

:::{note}
Start with `--workers 1` (or `2` if your local inference server is configured for parallel request slots). Because `axiomledger daemon oracle` deterministically rejects spec tampering or invalid proofs and `@coordinator` automatically re-queues failed tasks, local models get a tight verification feedback loop without saturating VRAM.
:::
