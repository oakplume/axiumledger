<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/_static/logo-dark.svg">
    <img src="docs/_static/logo-light.svg" alt="AxiomLedger" width="280">
  </picture>
</div>

# AxiomLedger: verifiable autonomous swarm harness

**Freeze the spec. Isolate the swarm. Verify every proof.**

AxiomLedger replaces chat-history coordination and mutable task databases with
an append-only, Ed25519-signed binary `.ledger` log. Every DAG task lock,
handoff note, proof candidate, and phase gate is deterministically replayed
from Block 0. A single release binary (`axiomledger`) supervises three isolated
OS processes (`ledgerd`, `oracle`, `swarm`) with identical commands on Linux
and Windows.

### AxiomLedger Repositories (Open-Core Split)

| Repository | Purpose |
| :--- | :--- |
| **`oakplume/axiumledger`** *(This Repo — Local / Core)* | Open-source Rust workspace, single `axiomledger` binary (`ledgerd`, `oracle`, `swarm`, CLI), encrypted local key custody, and core docs. |
| **`oakplume/axiumledger-server`** *(Self-Hosted Enterprise)* | Hardened container image, Kubernetes `StatefulSet`, Helm chart, AWS/GCP/Azure customer-VPC Terraform, and mTLS/OIDC/KMS/WORM configs. |
| **`oakplume/axiumledger-cloud`** *(Managed SaaS)* | Public signup website (Local / Cloud / Server), GCP Well-Architected multi-tenant control plane, and automated GCP tenant provisioner. |

---

## 1. Install the `axiomledger` executable

### Option A: Download a prebuilt release (no Rust or CMake required)

Download the latest binary or installer from
[GitHub Releases (`latest`)](https://github.com/oakplume/axiumledger/releases/tag/latest):

| Platform | Artifacts | Quick install |
| :--- | :--- | :--- |
| **Windows (`x86_64`)** | `axiomledger-0.1.0-x86_64.msi`, `axiomledger-windows-x86_64.exe`, `axiomledger-windows-x86_64.zip` | Run the `.msi` installer (adds `axiomledger.exe` to `PATH`) or drop the standalone `.exe` on `PATH` |
| **Linux (`x86_64` / `arm64`)** | `axiomledger_0.1.0_amd64.deb`, `axiomledger_0.1.0_arm64.deb`, `axiomledger-linux-x86_64.tar.gz`, `axiomledger-linux-aarch64.tar.gz` | `sudo dpkg -i axiomledger_0.1.0_amd64.deb` (or extract the `.tar.gz` to `/usr/local/bin`) |
| **macOS (Apple Silicon / Intel)** | `axiomledger-macos-aarch64.tar.gz`, `axiomledger-macos-x86_64.tar.gz` | `tar -xzf axiomledger-macos-aarch64.tar.gz && sudo mv axiomledger /usr/local/bin/` |

Verify checksums with `SHA256SUMS-*.txt`, then check your install:

```console
axiomledger --help
```

### Option B: Build from source

Prerequisites: Rust matching `rust-toolchain.toml`, `cmake` (for `nng-sys`),
and `git`. Install `cargo verus` for formal verification (or pass
`--mock-verus` for dry runs and non-Verus repositories).

```console
git clone https://github.com/oakplume/axiumledger.git
cd axiumledger
cargo build --workspace --release --locked
```

Copy `target/release/axiomledger` (or `target\release\axiomledger.exe` on
Windows) onto your `PATH`.

---

## 2. Tell Claude, Codex, or Antigravity to run AxiomLedger

AxiomLedger does not embed an LLM — it governs **your** AI coding agent inside
isolated `git worktree`s and independently verifies every commit.

Initialize your target Git repository once (creates `.axiomledger/` with all 4
Ed25519 role keys, `ledgers/`, and `.axiomledger/config.json`):

```console
cd /path/to/your-target-repo
axiomledger init
```

### With Codex (OpenAI)
Install and sign in (`npm install -g @openai/codex && codex login`), then start
the harness or tell Codex: *"Run `axiomledger up --worker codex --workers 4` in
this repo and advance Gates 1–4."*

```console
axiomledger up --worker codex --workers 4
```

### With Claude Code (Anthropic)
Install and sign in (`npm install -g @anthropic-ai/claude-code`), then start
the harness with Claude Code as the worker (pass `--model` to pick your model,
e.g. `claude-sonnet-4-5` or `claude-opus-4-1`), or tell Claude: *"Run
AxiomLedger using Claude Code workers with `<model>`."*

```console
axiomledger up --workers 2 \
  --worker-cmd claude \
  --worker-arg -p \
  --worker-arg "{prompt}" \
  --worker-arg --model \
  --worker-arg claude-sonnet-4-5 \
  --worker-arg --dangerously-skip-permissions
```

### With Antigravity (Single Agent or `/swarm`)
- **Driver mode (Antigravity orchestrates, CLI workers code):** Tell
  Antigravity: *"Run `axiomledger init`, draft `intent.md`, `specs/`, and
  `dag.json`, run Gates 1–4, and start `axiomledger up --worker codex` (or
  `--worker opencode` / `--worker-cmd claude ...`)."*
- **Coder mode (Antigravity or `/swarm` writes the code directly):** Start only
  the ledger and oracle, then have Antigravity `/swarm` workers implement each
  `READY` task and let `verus-oracle` verify every commit:

```console
axiomledger up --no-swarm
```

### With OpenCode (Local Models: Ollama / LM Studio / vLLM) or Mock
Configure `opencode.json` with your local provider and run `--worker opencode`
(use `--workers 1` for single-GPU setups), or test end-to-end with `--worker
mock`:

```console
axiomledger up --worker opencode --workers 1
axiomledger up --worker mock --workers 4 --mock-verus
```

*(Any custom CLI can be plugged in via `--worker-cmd` and `--worker-arg` using
`{task_id}`, `{target_module}`, `{worktree_path}`, `{parent_handoff_count}`,
and `{prompt}`, plus `SWARM_*` environment variables.)*

---

## 3. Create `intent.md` (Gate 1)

Write a plain Markdown file describing the goal, constraints, and acceptance
criteria:

```markdown
# Project Intent: Safe Ring Buffer
Build a bounded, panic-free ring buffer in `crates/ringbuf` with Verus proofs
for capacity bounds and FIFO ordering. No unsafe code or trusted escapes.
```

Submit it with your Human key (auto-loaded from `.axiomledger/config.json`
along with all authorized Auditor, Oracle, and Coordinator public keys):

```console
axiomledger submit-intent --file ./intent.md
```

---

## 4. Structure the Blueprint (`specs/`) and Approve or Disapprove (Gates 2 & 3)

### Blueprint layout & schema
Place all specification files under a `specs/` directory (nested folders are
allowed). When Gate 3 freezes the blueprint, AxiomLedger recursively hashes
every file in `specs/` with BLAKE3 and sorts them into a deterministic
`Vec<FileHash>` (`{ path, blake3 }`) using normalized `/` separators. When
`--repo-root` is set (automatic when using `.axiomledger/config.json`),
`Cargo.toml`, `Cargo.lock`, `build.rs`, and `src/lib.rs` are also frozen into
the manifest so workers cannot tamper with build wiring.

```text
your-target-repo/
├── intent.md
├── audit.md
├── dag.json
└── specs/
    ├── core.rs
    └── invariants.rs
```

### Approve or disapprove the blueprint (Gate 2 — Auditor)
Write your review in `audit.md`, then either approve or reject:

```console
# Approve draft specs -> advances to AwaitingBlueprintConfirm
axiomledger audit-blueprint --report ./audit.md --specs ./specs

# Disapprove draft specs -> moves to AwaitingBlueprintRevision so specs can be revised
axiomledger reject-blueprint --report ./audit.md
```

### Freeze the approved blueprint (Gate 3 — Human)

```console
axiomledger confirm-blueprint --specs ./specs
```

After Gate 3, any commit that modifies even one byte of a frozen spec file is
automatically rejected by `verus-oracle`.

---

## 5. Review and Approve the Tasks (`dag.json`, Gate 4)

Define the parallel task DAG in `dag.json` as either a JSON array of `TaskNode`
objects or `{ "tasks": [...] }`. Each node has `id`, `target_module`, and
`depends_on` (must be acyclic with no duplicate IDs):

```json
[
  { "id": "task_a", "target_module": "src/parser.rs", "depends_on": [] },
  { "id": "task_b", "target_module": "src/engine.rs", "depends_on": ["task_a"] },
  { "id": "task_c", "target_module": "src/cli.rs", "depends_on": ["task_a"] },
  { "id": "task_d", "target_module": "src/lib.rs", "depends_on": ["task_b", "task_c"] }
]
```

Review `dag.json`, then sign Gate 4 to unlock `AutonomousExecution`:

```console
axiomledger confirm-dag --dag ./dag.json
```

Workers immediately begin claiming `READY` tasks in parallel (`task_a` first,
then `task_b` and `task_c` concurrently, then `task_d`).

---

## 6. Monitor Work & Final Approval / Disapproval (Gate 5)

Inspect the live ledger state, task locks, and worker handoffs at any time:

```console
# One-shot snapshot
axiomledger swarm-board

# Live stream over nng Pub0 (optionally stop after N events with --max-events 10)
axiomledger swarm-board --follow
```

`swarm-board` displays the current `Phase`, block `Height`, tip hash, every
task's status (`Pending`, `Ready`, `Locked`, `PendingVerification`,
`Completed`) with retry counts, and all `BoardPost` entries (`Progress`,
`Handoff`, `Blocker`, `Escalation`).

When all tasks reach `Completed`, the ledger enters
`AwaitingExternalVerification`. Review the final commit and either approve or
reopen specific tasks:

```console
# Approve final work (Gate 5a — Auditor) and seal ledger into meta.ledger (Gate 5b — Human)
axiomledger verify-work --report ./test.md --commit <FINAL_COMMIT_HASH>
axiomledger seal

# Or disapprove and reopen specific tasks back into AutonomousExecution
axiomledger reject-work --report ./test.md --reopen task_b --reopen task_d
```

---

## 7. What Each Isolated Subprocess Does

`axiomledger up` spawns three **separate OS child processes** from the same
binary (so keys, memory, and untrusted agent execution stay isolated) and shuts
them all down on `Ctrl+C`:

| Subprocess | Role | What it does |
| :--- | :--- | :--- |
| **`axiomledger daemon ledgerd`** | Single-writer sequencer | Owns `active.ledger`, `meta.ledger`, and the BLAKE3 blob store. Enforces Ed25519 signatures, optimistic CAS locks (`expected_prev_hash == tip_hash`), `sync_data()` durability, and broadcasts committed blocks over `nng` `Pub0`. Holds **no** signing keys. |
| **`axiomledger daemon oracle`** | Fresh-context `@verifier` | Holds `oracle.key`. Subscribes to `Pub0`, checks out every `ProofCandidate` commit into a clean temp directory, verifies all Gate 3 frozen spec hashes are untouched, scans diffs for forbidden trusted/cheat attributes, runs `cargo verus verify -- --no-cheating` (or `--mock-verus`), and signs `ProofVerified` or `ProofRejected`. |
| **`axiomledger daemon swarm`** | `@coordinator` + `@worker-*` pool | Holds `coordinator.key`. `@coordinator` expires stalled leases, escalates after repeated rejections, and splits stuck tasks. `@worker-*` acquires ACID `LockClaim`s, creates isolated `.worktrees/wt-<task_id>`, runs your AI CLI (`codex`, `claude`, `opencode`, `mock`, or custom), auto-commits, posts `BoardPost::Handoff`, and submits `ProofCandidate`. |

Each daemon can also be run standalone (e.g. in separate containers or hosts)
with explicit flags, and any command can target a specific config file via
`--config <path>` or standalone keys via `axiomledger keygen --role <role> --out <path>`:

```console
axiomledger init --dir ./ws --repo ./target --propose-addr tcp://127.0.0.1:7200 --tip-addr tcp://127.0.0.1:7201 --force
axiomledger --config ./ws/.axiomledger/config.json up --worker codex --verus-bin /path/to/cargo-verus
axiomledger daemon ledgerd --ledger ./active.ledger --meta-ledger ./meta.ledger --human-root-pubkey <HEX> --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101
axiomledger daemon oracle --repo ./target --key ./keys/oracle.key --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101
axiomledger daemon swarm --repo ./target --coordinator-key ./keys/coordinator.key --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101 --worker codex --workers 4
```

---

## Explore & Work on the Project

- Browse the [live documentation](https://oakplume.github.io/axiumledger/)
  (hosted from `docs/` on `master`) or the Markdown sources under `docs_src/`:
  [quickstart](docs_src/getting_started/quickstart.md),
  [user guide](docs_src/user_guide/index.md),
  [CLI reference](docs_src/reference/index.md), and
  [architecture overview](docs_src/development/architecture.md).
- Rebuild `docs/` from `docs_src/` with `sphinx-build -b html docs_src docs`.
- Enable Policy Q1 Git hooks with `git config core.hooksPath .githooks`. See
  [quality gates](docs_src/development/quality-gates.md) for `rustfmt`,
  `clippy -D warnings`, `cargo machete`, `cargo deny`, and the >= 95.00%
  unit-coverage gate.
- Source: [Forgejo](http://127.0.0.1:3000/oakplume/axiumledger) ·
  [GitHub](https://github.com/oakplume/axiumledger)

## License

Dual-licensed under `MIT OR Apache-2.0`.
