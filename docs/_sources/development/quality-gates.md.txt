# Quality gates (Policy Q1 v1.0)

All changes in `verus-harness` must satisfy the mandatory engineering requirements defined in `AGENTS.md` (Policy Q1 v1.0).

## Enable local Git hooks

Enable the tracked pre-commit and pre-push hooks immediately after cloning:

```console
git config core.hooksPath .githooks
```

## Canonical verification suite

Run all commands with `--locked` so local and CI runs use the exact `Cargo.lock` dependency graph:

```console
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

## Threshold requirements

- **Unit-only line coverage:** At least `95.00%` across all six first-party production crates verified without rounding (`covered_lines * 100 >= 95 * total_lines`).
- **Repository hygiene:** `is-this-vibecoded@0.2.0` must exit `0`, emit valid JSON, report `risk_level == "low"`, and score `0..=49`.
- **Clean-room binary check:** The single release binary (`axiomledger` / `axiomledger.exe`) and its daemon subcommands (`daemon ledgerd|oracle|swarm --help`) must run cleanly from a directory outside the repository checkout.
