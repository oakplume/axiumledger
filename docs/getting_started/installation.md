# Installation

AxiomLedger is distributed as a pure Rust Cargo workspace with a pinned `rust-toolchain.toml` and authoritative `Cargo.lock`, producing a **single release binary** (`axiomledger` / `axiomledger.exe`) that spawns isolated child OS processes for each daemon.

## Option 1: Download a prebuilt release binary or installer

Download prebuilt binaries and native installers from [GitHub Releases (`latest`)](https://github.com/oakplume/axiumledger/releases/tag/latest) — no Rust toolchain or CMake required:

| Platform & Architecture | Available Artifacts | Install |
| :--- | :--- | :--- |
| **Windows (`x86_64`)** | `axiomledger-0.1.0-x86_64.msi`, `axiomledger-windows-x86_64.exe`, `axiomledger-windows-x86_64.zip` | Run the `.msi` installer (installs to `Program Files\AxiomLedger\bin` and adds to `PATH`), or place the standalone `.exe` on `PATH` |
| **Linux (`x86_64` / `amd64`)** | `axiomledger_0.1.0_amd64.deb`, `axiomledger-linux-x86_64.tar.gz` | `sudo dpkg -i axiomledger_0.1.0_amd64.deb` or extract the `.tar.gz` to `/usr/local/bin` |
| **Linux (`aarch64` / `arm64`)** | `axiomledger_0.1.0_arm64.deb`, `axiomledger-linux-aarch64.tar.gz` | `sudo dpkg -i axiomledger_0.1.0_arm64.deb` or extract the `.tar.gz` to `/usr/local/bin` |
| **macOS Apple Silicon (`aarch64`)** | `axiomledger-macos-aarch64.tar.gz` | `tar -xzf axiomledger-macos-aarch64.tar.gz && sudo mv axiomledger /usr/local/bin/` |
| **macOS Intel (`x86_64`)** | `axiomledger-macos-x86_64.tar.gz` | `tar -xzf axiomledger-macos-x86_64.tar.gz && sudo mv axiomledger /usr/local/bin/` |

SHA-256 checksums (`SHA256SUMS-*.txt`) and an offline Sphinx HTML documentation archive (`axiomledger-docs-html.tar.gz`) are published alongside every release.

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
