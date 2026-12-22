# Verus Harness Mandatory Engineering Requirements (`AGENTS.md`)
**Policy Q1 version 1.0**
Applies to all milestones, swarm tasks, DAG subtasks, future tasks, and release checks in `verus-harness`.

This policy is part of every task's definition of done, in addition to its own acceptance criteria and Verus contracts. A task or swarm agent cannot waive these requirements by omitting them from its description. Record compliance and evidence in its completion report (and ledger `boardPost` / `PROOF_CANDIDATE` metadata).

---

## Q1.1 Repository and Delivery

Host this repository in the existing local Docker Forgejo instance:
- **Expected service:** `oakplume-forgejo-local`, `http://127.0.0.1:3000`
- **Canonical repository:** `http://127.0.0.1:3000/oakplume/verus-harness`

Before delivery:
1. Check Docker service health and HTTP health.
2. Inspect remote refs and push the intended reviewed commits to the confirmed `verus-harness` remote.
3. Verify the remote branch resolves to the local commit after pushing.

Preserve existing remote history; do not force-push or rewrite history to fabricate granular work. Keep credentials and Ed25519 private keys out of Git configuration URLs, tracked files, and command output. Host-local loopback addresses and IPC socket paths (`ipc:///tmp/...`) are deployment configuration, not hardcoded package constants.

---

## Q1.2 Cargo Workspace, Toolchain, and Release Packaging

The workspace is a pure Rust Cargo workspace (`crates/ledger-proto`, `crates/ledger-core`, `crates/ledgerd`, `crates/verus-oracle`, `crates/swarm-runtime`, `crates/harness-cli`).

- **Authoritative Lockfile & Toolchain:** `Cargo.lock` and a pinned `rust-toolchain.toml` are authoritative. Do not introduce a second package manager or unpinned `git` dependencies. Keep `target/`, `.worktrees/`, generated `.ledger` test artifacts, and private keys untracked.
- **Locked Execution:** Run all development, CI, and verification commands with `--locked` (e.g., `cargo test --locked`, `cargo build --release --locked`) so CI and local workstations use identical dependency graphs.
- **Native / System Prerequisites (Linux & Windows):** Verify `cmake` (required to compile `nng-sys`; on Windows with Visual Studio 2026 / VS 18 BuildTools, ensure VS 18's bundled CMake is ahead of older CMake versions on `PATH`) and `cargo verus` availability explicitly before production Verus runs. Pure-Rust canonical `serde` + `postcard` encoding is used (no external `capnp` compiler required). Do not silently fall back to mock verifiers in production runs.
- **Clean-Room Binary Verification:** Build release binaries (`cargo build --workspace --release --locked`), inspect the produced binaries and workspace package manifests (`cargo package --list`), and execute `harness-cli`, `ledgerd`, and `verus-oracle` from a separate clean directory outside the repository checkout to verify zero reliance on repository-relative paths. Every declared dependency in `Cargo.toml` must have a documented real use.

---

## Q1.3 Unit Tests, Verus Proofs, and >= 95% Line Coverage

Use `cargo test` for meaningful unit tests and `cargo-llvm-cov` for coverage measurement and threshold enforcement.

- **95.00% Unit-Only Denominator:** Unit tests alone must achieve at least **95.00% line coverage** across all first-party production Rust crates (`ledger-proto`, `ledger-core`, `ledgerd`, `verus-oracle`, `swarm-runtime`, `harness-cli`), including unexercised modules. Test files (`tests/`, `#[cfg(test)]`) do not count as production source in that denominator. Integration and e2e tests (`e2e_five_gates`, concurrency stress tests) remain required by their milestones but cannot inflate or substitute for the unit-only measurement.
- **Exact Threshold Gate (No Rounding Up):** Configure `cargo-llvm-cov` with `--fail-under-lines 95`. Also emit the JSON summary and verify without display rounding:
  ```text
  covered_lines * 100 >= 95 * total_lines
  ```
  The report must contain measured executable production lines; a no-data or zero-code report cannot establish 95% compliance.
- **No Coverage Gaming:** Do not omit untested crates/modules, use broad `#[coverage(off)]` exclusions, count merely imported declarations as tested behavior, or add vacuous assertions (`assert!(true)`) to manufacture a passing number. Tests must fail for plausible regressions (e.g., forged Ed25519 signatures, stale `prev_hash`, corrupted CRC32 tails, phase-skipping attempts, double-lock races).
- **Verus Proof Separation:** `cargo-llvm-cov` measures compiled Rust execution, not Verus ghost/spec proof obligations. Record instrumentation limitations honestly; maintain `cargo verus verify -- --no-cheating` evidence independently. Missing coverage on ghost code is not permission to omit runtime code from the required denominator.

### Canonical Quality Commands (Post-Milestone 1)
```bash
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

If any gate fails, CI must fail and subsequent artifact-publishing commands must not mask the non-zero exit. Publish diagnostics even on failure, without changing the failed outcome.

---

## Q1.4 Formatting and Static Analysis (`rustfmt` & `clippy`)

- `cargo fmt --all -- --check` must pass across all tracked first-party Rust: workspace crates, integration tests, build scripts (`build.rs`), and examples.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` must pass with zero warnings and no blanket crate-level `#![allow(...)]` suppressions.
- Any narrow `#[allow(clippy::...)]` requires a concrete inline justification and maintained verification evidence.
- **Strict Verus Boundary:** In Verus-verified targets, `#[verus::trusted]`, `#[verus::trusted(spec)]`, `#[verifier::external]`, `assume()`, and `admit()` are strictly forbidden outside the frozen Gate 3 `BLUEPRINT_CONFIRMED` spec manifest.

---

## Q1.5 Code, Architecture, and Review Rules

1. **No Redundant Comments:** Do not add repetitive comments that restate obvious operations. Explain non-obvious constraints, cryptographic invariants, concurrency/CAS ordering, or ownership rationale only where useful.
2. **One Pattern Per Concern:** Do not solve one concern through competing libraries or incompatible patterns. Use canonical `serde` + `postcard` for binary serialization, `nng` for IPC, `blake3` for hashing, `ed25519-dalek` for signatures, `thiserror` for errors, and `tracing` for structured logs across all crates.
3. **Zero Unused Dependencies or Imports:** Remove unused imports, crates, and feature flags immediately (`cargo machete` and `cargo deny` must pass). Review `Cargo.toml` and `Cargo.lock` on every change.
4. **Meaningful Naming:** Do not use generic numbered names such as `data2`, `result_final`, `handler2`, or `temp_state`. Names must express domain meaning, units (e.g., `lease_until_ns`), or cryptographic role.
5. **No Vacuous Tests:** Coverage must be backed by observable behavior assertions, independent oracles, and negative probes (invalid signatures, stale tips, tampered specs, expired leases).
6. **No Stubbed Production Behavior:** Do not ship unfinished `todo!()`, `unimplemented!()`, fake signature checks, or placeholder verifiers in production code paths. Keep unimplemented features outside shipped scope.
7. **Cohesive Commits:** Do not batch unrelated changes into giant commits or use vague `fixes`/`updates` messages. Make cohesive, reviewable commits with specific intent and verification. Never invent past history.
8. **No Dead Code:** Do not add unused structs, RPC variants, helpers, or speculative future machinery. Production code must be reachable through a supported interface or real internal use.
9. **No Swallowed Errors:** Never use `.unwrap()` or `.expect()` in production daemon or CLI paths (allowed only in `#[cfg(test)]`). Catch specific errors, preserve context with `thiserror`, and propagate structured `RejectReason` or exit codes.
10. **Intent-Bearing Doc Comments:** Document public traits, state-machine invariants, wire formats, and surprising behavior (`///`); omit redundant boilerplate docstrings on trivial getters.
11. **Deterministic State Machine:** `ledger-core` must remain pure and side-effect-free (no filesystem, clock, or network I/O). Timestamps and hashes are passed in via `Block`.
12. **Single Lockfile:** `Cargo.lock` is authoritative. Do not maintain duplicate dependency lists or unpinned scripts.
13. **No Silent Catch-Alls:** Never write `let _ = ...;` to discard `Result` values on I/O, `fdatasync()`, lock acquisition, or network sends. Handle best-effort operations (such as optional `chattr +a` without `CAP_LINUX_IMMUTABLE`) explicitly with structured warnings.
14. **Clean Crate Boundaries:** Do not add `src/main.rs` to library crates (`ledger-proto`, `ledger-core`). Binaries live only in `ledgerd`, `verus-oracle`, `swarm-runtime`, and `harness-cli`.

A reviewer (`@verifier` / External Auditor) verifies these rules; a formatting/clippy/coverage pass alone cannot prove semantic compliance.

---

## Q1.6 Every Task's Completion Evidence

Each task (and milestone gate) must record:
- Policy version (`Q1 v1.0`)
- Changed files and cohesive commit hashes
- `cargo test` unit and integration results
- Measured line coverage from `coverage-unit.json` (exact `covered_lines` / `total_lines` integer check) and `.lcov` artifact
- `cargo fmt` and `cargo clippy` exit codes
- `cargo machete` and `cargo deny` exit codes
- `cargo verus verify -- --no-cheating` results (for Verus-verified targets)
- Dependency, pattern, dead-code, and error-handling review notes
- Clean-room release binary verification (where affected)
- Forgejo service health, remote branch, and verified pushed commit hash
- Any unresolved failures

A documentation-only or decision-only task records relevant review and Git evidence and explicitly states that Rust/Verus checks are not applicable. This does not waive code gates for later tasks.

Milestone 1 must prove that a below-threshold coverage run, a `rustfmt` failure, a `clippy` warning, and a `cargo machete` violation all cause CI to fail.

---

## Q1.7 Repository Hygiene Analyzer (`is-this-vibecoded`)

Every code-bearing task and release candidate must pass `is-this-vibecoded` in addition to all Rust, Verus, coverage, dependency, and packaging gates.

- **Tooling:** Use Node.js >= 18 and the pinned analyzer version `0.2.0` through `npx` (`npx --yes is-this-vibecoded@0.2.0`). This is an isolated development CLI; **do not** add a `package.json` or `package-lock.json` to the repository.
- **Full History Required:** Run from the actual repository checkout with its full Git history. CI must fetch full history (`fetch-depth: 0`) before this check. Keep upstream analyzer configuration unchanged.
- **Execution Gate:** Run the shared hygiene wrapper before the Rust quality gates, capturing stdout JSON to `.artifacts/quality/repository-hygiene.json` and stderr diagnostics separately:
  ```bash
  ./tools/hygiene.sh . --report .artifacts/quality/repository-hygiene.json
  ```
- **Pass Criteria:** A pass requires:
  1. Successful analyzer execution (exit 0)
  2. Valid JSON output
  3. `risk_level == "low"`
  4. Integer `confidence_score` from `0` through `49`

  *(Note: The upstream CLI returns exit 0 for `medium`/`high` results too; exit 0 alone is not a pass. Tool errors, missing/malformed reports, invalid score types, and `medium`/`high` results must fail the gate.)*
- **Honest Remediation:** Record analyzer version (`0.2.0`), checked branch/commit, raw JSON, score/classification, findings, and command exits in the task's acceptance evidence. Review findings for real defects. Do not fabricate contributors or dates, rewrite history, omit source, alter analyzer weights, or delete requested documentation/features merely to game the score. No failure may be relabeled as a pass without an explicit user policy change.