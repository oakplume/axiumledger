# Architecture and invariants

AxiomLedger is organized as a six-crate Cargo workspace with strict separation between pure state transitions, single-writer persistence, asynchronous verification, and parallel worker execution.

## Workspace crates

- `crates/ledger-proto` — Canonical `VersionedBlock` / `Tx` types, `postcard` codec, Ed25519 signing/verification, BLAKE3 hashing, and CRC32 log framing.
- `crates/ledger-core` — Zero-I/O deterministic `LedgerState`, DAG validator, `SwarmBoard`, and `apply_block()`.
- `crates/ledgerd` — Single-writer sequencer daemon owning `<genesis_hash>.ledger`, `meta.ledger`, BLAKE3 blob store, and `nng` `Rep0`/`Pub0` sockets.
- `crates/verus-oracle` — Fresh-context `@verifier` daemon enforcing frozen spec manifests, trusted-boundary diff audits, and `cargo verus verify -- --no-cheating`.
- `crates/swarm-runtime` — `@coordinator` and `@worker-*` pool managing isolated `git worktree`s and pluggable `WorkerExecutor` commands.
- `crates/harness-cli` — Single release binary (`axiomledger`), workspace `init` + `.axiomledger/config.json` auto-discovery, process-isolated `up` / `daemon` supervisor, 5-Gate workflow submissions, and live `swarm-board` inspection.

## Hard invariants

1. **No SQL or mutable database:** All state is derived solely by replaying the append-only `.ledger` file from Block 0.
2. **ACID task locking via CAS:** `ledgerd` enforces `expected_prev_hash == current_tip_hash` on every proposal so two concurrent workers can never double-lock the same DAG node.
3. **Cryptographic identity:** Every block is signed with Ed25519 and checked against the role public keys anchored at Gate 1.
4. **Non-blocking verification:** `cargo verus` never runs inside `ledgerd`'s write loop; verification executes asynchronously in `verus-oracle`.
5. **Immutable history:** Active ledgers use `chattr +a` and sealed ledgers use `chattr +i` on Linux (with structured warnings on Windows or without `CAP_LINUX_IMMUTABLE`).
6. **Zero `.unwrap()` / `.expect()` in production:** Production daemon and CLI paths propagate structured `thiserror` errors and `RejectReason` responses.
