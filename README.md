# verus-harness

Local-first autonomous software development harness in Rust combining a deterministic 5-Gate workflow spine (`ledger-core`) with parallel swarm execution (`swarm-runtime`), single-writer CAS sequencing (`ledgerd`), and fresh-context verification (`verus-oracle`).

## Architecture

- **No SQL / No Mutable DB:** All DAG status, ACID task locks, swarm board entries, and workflow phases are derived deterministically by replaying the append-only binary `.ledger` file from Block 0.
- **Cryptographic Identity:** Every participant signs blocks with Ed25519; `agent_uuid = BLAKE3(public_key)[0..16]`.
- **Canonical Binary Framing:** Blocks are serialized canonically via `serde` + `postcard` and framed as `[u32 LE len][u32 LE crc32][payload]` with `sync_data()` durability and EOF crash-tail recovery.

## Workspace Crates

- `crates/ledger-proto` — Block/Tx protocol types, canonical binary codec, BLAKE3/Ed25519 helpers, CRC32 framing.
- `crates/ledger-core` — Pure, zero-I/O deterministic `LedgerState`, DAG validator, and `apply_block()`.
- `crates/ledgerd` — Single-writer sequencer daemon (Milestone 2).
- `crates/harness-cli` — Human Root Key & External Auditor CLI + live swarm board (Milestone 2).
- `crates/verus-oracle` — Fresh-context `@verifier` daemon (Milestone 3).
- `crates/swarm-runtime` — `@coordinator` + `@worker-*` pool with worktree isolation (Milestone 4).

## Git Hooks Setup (Fresh Clones)

Enable the tracked Policy Q1 hooks immediately after cloning:

```bash
git config core.hooksPath .githooks
```

## Quality Gates (`AGENTS.md` Policy Q1 v1.0)

```bash
./tools/hygiene.sh . --report .artifacts/quality/repository-hygiene.json
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo machete
cargo deny check
cargo llvm-cov clean --workspace
cargo llvm-cov --workspace --lib --locked --json --output-path .artifacts/quality/coverage-unit.json --fail-under-lines 95
cargo llvm-cov report --lcov --output-path .artifacts/quality/coverage-unit.lcov
cargo test --workspace --tests --locked
cargo build --workspace --release --locked
```
