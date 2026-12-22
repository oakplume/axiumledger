# Installation

AxiomLedger is distributed as a pure Rust Cargo workspace (`verus-harness`) with a pinned `rust-toolchain.toml` and authoritative `Cargo.lock`.

## Prerequisites

Before building from source, verify that the following tools are available on your `PATH`:

- **Rust toolchain** matching `rust-toolchain.toml` (`cargo`, `rustc`, `rustfmt`, `clippy`)
- **CMake** (required by `nng-sys` when compiling the `nng` IPC transport; on Windows with Visual Studio Build Tools, ensure the Visual Studio bundled CMake precedes any older CMake installation on `PATH`)
- **Git** (used by `swarm-runtime` for isolated `git worktree` execution and by `verus-oracle` for clean-room commit checkouts)
- **`cargo verus`** (required for production Verus proof verification; optional when running `verus-oracle --mock-verus` for CI or non-Verus repositories)

## Build from the source checkout

Clone the repository, enable the tracked Git hooks, and compile all workspace binaries with `--locked` so your dependency graph matches `Cargo.lock` exactly:

```console
git clone http://127.0.0.1:3000/oakplume/verus-harness.git
cd verus-harness
git config core.hooksPath .githooks
cargo build --workspace --release --locked
```

On Windows PowerShell:

```powershell
cargo build --workspace --release --locked
Get-ChildItem .\target\release\*.exe | Select-Object Name
```

The release build produces four standalone binaries under `target/release/`:

- `ledgerd` — single-writer append-only sequencer daemon
- `verus-oracle` — fresh-context `@verifier` daemon
- `swarm-runtime` — `@coordinator` and parallel `@worker-*` pool
- `harness-cli` — Human Root Key, External Auditor, and live `swarm-board` CLI

## Verify the binaries

Confirm each binary starts and prints its CLI usage from any working directory outside the repository checkout:

```console
./target/release/harness-cli --help
./target/release/ledgerd --help
./target/release/verus-oracle --help
./target/release/swarm-runtime --help
```

All binaries are self-contained and do not rely on repository-relative paths.
