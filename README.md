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
from Block 0. A single release binary (`axiomledger`) supervises isolated OS
processes for sequencing (`ledgerd`), fresh-context Verus verification
(`verus-oracle`), and parallel `git worktree` execution (`swarm-runtime`) with
identical commands on Linux and Windows.

## Start a ledger

Rust matching `rust-toolchain.toml`, `cmake` (for `nng-sys`), and `git` are
required. `cargo verus` is required for formal verification (`--mock-verus`
runs the deterministic scanner for dry runs or non-Verus repositories).

```console
cargo build --workspace --release --locked
./target/release/axiomledger --help
axiomledger init
axiomledger up --worker codex
```

`axiomledger init` creates `.axiomledger/` (gitignored) with all four Ed25519
role keys (`human`, `auditor`, `oracle`, `coordinator`), `ledgers/`, and
`.axiomledger/config.json` (paths, endpoints, and public keys only). Every
subcommand auto-discovers `.axiomledger/config.json` from the current or any
parent directory. Start with the [quickstart](docs/getting_started/quickstart.md)
or [installation guide](docs/getting_started/installation.md).

## How to use

Run the 5-Gate workflow in a second terminal after `axiomledger up`:

```console
# Gates 1–4 (Human + Auditor sign-off, then autonomous execution)
axiomledger submit-intent --file ./intent.md
axiomledger audit-blueprint --report ./audit.md --specs ./specs        # or: reject-blueprint --report ./audit.md
axiomledger confirm-blueprint --specs ./specs
axiomledger confirm-dag --dag ./dag.json

# Watch live DAG locks, worker statuses, and board handoffs
axiomledger swarm-board --follow                                        # optional: --max-events 10

# Gate 5 (once all DAG tasks reach COMPLETED)
axiomledger verify-work --report ./test.md --commit <FINAL_COMMIT_HASH> # or: reject-work --report ./test.md --reopen task_a
axiomledger seal
```

## Worker & CLI demos

`axiomledger up` ships cross-platform presets and argument templates
(`{task_id}`, `{target_module}`, `{worktree_path}`, `{parent_handoff_count}`,
`{prompt}`) plus `SWARM_*` environment variables — no `.sh` or `.ps1` wrapper
scripts required:

```console
# Built-in worker presets
axiomledger up --worker codex --workers 4                               # OpenAI Codex CLI (codex exec --full-auto)
axiomledger up --worker opencode --workers 1                            # OpenCode (local Ollama / LM Studio / vLLM via opencode.json)
axiomledger up --worker mock --workers 4 --mock-verus                   # Deterministic mock workers + mock verifier
axiomledger up --no-swarm                                               # Ledger + Oracle only (interactive Antigravity /swarm)

# Custom worker CLI with template placeholders
axiomledger up --workers 2 --worker-cmd my-agent \
  --worker-arg --task --worker-arg "{task_id}" \
  --worker-arg --module --worker-arg "{target_module}" \
  --worker-arg --prompt --worker-arg "{prompt}"

# All other init, config, keygen, and standalone isolated daemon args
axiomledger init --dir ./ws --repo ./target --propose-addr tcp://127.0.0.1:7200 --tip-addr tcp://127.0.0.1:7201 --force
axiomledger --config ./ws/.axiomledger/config.json up --worker codex --verus-bin /path/to/cargo-verus
axiomledger keygen --role human --out ./keys/human.key
axiomledger daemon ledgerd --ledger ./active.ledger --meta-ledger ./meta.ledger --human-root-pubkey <HEX> --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101
axiomledger daemon oracle --repo ./target --key ./keys/oracle.key --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101
axiomledger daemon swarm --repo ./target --coordinator-key ./keys/coordinator.key --propose-addr tcp://127.0.0.1:7100 --tip-addr tcp://127.0.0.1:7101 --worker codex --workers 4
```

## Explore the architecture

- Pure zero-I/O state machine (`ledger-core`) and canonical `postcard` + CRC32 + BLAKE3 + Ed25519 framing (`ledger-proto`).
- Single-writer optimistic CAS sequencer (`ledgerd`) with `sync_data()` durability, BLAKE3 blob store, and `meta.ledger` sealing.
- Fresh-context verification oracle (`verus-oracle`) enforcing frozen specs, diff audits, and `cargo verus verify -- --no-cheating`.
- Parallel `git worktree` worker pool and retry/split/escalation coordinator (`swarm-runtime`).

Read the [user guide](docs/user_guide/index.md), [CLI reference](docs/reference/index.md), and [architecture overview](docs/development/architecture.md).

## Work on the project

Enable Policy Q1 hooks with `git config core.hooksPath .githooks`. The
[quality gates guide](docs/development/quality-gates.md) covers `rustfmt`,
`clippy -D warnings`, `cargo machete`, `cargo deny`, repository hygiene, and
the >= 95.00% unit-coverage requirement. See
[building docs](docs/development/documentation.md) for Sphinx previews.

[Source and issues](http://127.0.0.1:3000/oakplume/axiumledger) are maintained
in the private project.

## License

Dual-licensed under `MIT OR Apache-2.0`.
