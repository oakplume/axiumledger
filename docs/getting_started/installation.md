# Installation

AxiomLedger is distributed as a pure Rust Cargo workspace with a pinned `rust-toolchain.toml` and authoritative `Cargo.lock`, producing a **single release binary** (`axiomledger` / `axiomledger.exe`) that spawns isolated child OS processes for each daemon.

## Option 1: Download a prebuilt release binary

Download the latest Linux (`axiomledger-linux-x86_64.tar.gz`) or Windows (`axiomledger-windows-x86_64.zip`) archive from [GitHub Releases](https://github.com/oakplume/axiumledger/releases/tag/latest), extract `axiomledger` (or `axiomledger.exe`), and place it on your `PATH`.

## Option 2: Build from source

Before building from source, verify that the following tools are available on your `PATH`:

- **Rust toolchain** matching `rust-toolchain.toml` (`cargo`, `rustc`, `rustfmt`, `clippy`)
- **CMake** (required by `nng-sys` when compiling the `nng` IPC transport; on Windows with Visual Studio Build Tools, ensure the Visual Studio bundled CMake precedes any older CMake installation on `PATH`)
- **Git** (used for isolated `git worktree` execution and clean-room oracle checkouts)
- **`cargo verus`** (required for production Verus proof verification; optional when running `axiomledger up --mock-verus` for CI or non-Verus repositories)

Clone the repository, enable the tracked Git hooks, and build the single release binary with `--locked`:

```console
git clone https://github.com/oakplume/axiumledger.git
cd axiumledger
git config core.hooksPath .githooks
cargo build --workspace --release --locked
```

This produces one self-contained executable under `target/release/`:

- `target/release/axiomledger` (Linux / macOS)
- `target\release\axiomledger.exe` (Windows)

## Verify the binary

Confirm `axiomledger` and its isolated daemon subcommands print usage from any directory outside the repository checkout:

```console
axiomledger --help
axiomledger daemon ledgerd --help
axiomledger daemon oracle --help
axiomledger daemon swarm --help
```

The binary is self-contained and does not rely on repository-relative paths.
