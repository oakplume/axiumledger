# `axiomledger daemon oracle`

Fresh-context `@verifier` daemon (`crates/verus-oracle`) holding `ORACLE_KEY`. Subscribes to `ledgerd`'s `Pub0` socket and verifies every `ProofCandidate` commit asynchronously. Spawned automatically as an isolated child OS process by `axiomledger up`, or runnable standalone.

## Command-line options

```console
axiomledger daemon oracle \
  --repo <TARGET_GIT_REPO_PATH> \
  --propose-addr <NNG_REP_ADDR> \
  --tip-addr <NNG_PUB_ADDR> \
  --key <ORACLE_KEY_PATH> \
  [--mock-verus] \
  [--verus-bin <PATH>] \
  [--verify-cmd <PROGRAM> --verify-arg <ARG> ...] \
  [--timeout-secs <SECS>] \
  [--rlimit <LIMIT>] \
  [--holdout-cmd <PROGRAM> --holdout-arg <ARG> ...] \
  [--vacuity-cmd <PROGRAM> --vacuity-arg <ARG> ...] \
  [--mutation-cmd <PROGRAM> --mutation-arg <ARG> ...] \
  [--bench-cmd <PROGRAM> --bench-arg <ARG> ...]
```

- `--repo` — Local Git repository containing worker candidate commits.
- `--propose-addr` — `ledgerd`'s `Rep0` proposal socket address.
- `--tip-addr` — `ledgerd`'s `Pub0` tip broadcast socket address.
- `--key` — Path to the 32-byte hex Ed25519 seed file for `ORACLE_KEY`.
- `--mock-verus` — Enables the deterministic CI static scanner instead of invoking `cargo verus`. Defaults to `false`.
- `--verus-bin` — Explicit path to the `cargo` or `verus` binary when `--mock-verus` is `false`.
- `--verify-cmd` / `--verify-arg` — Pluggable verification command executed in the fresh checkout.
- `--timeout-secs` — Per-subprocess timeout in seconds (default `300`, must be `> 0`).
- `--rlimit` — Explicit solver fuel limit passed to Verus (`--rlimit`) or exposed as `AXIOM_SOLVER_RLIMIT`.
- `--holdout-cmd` / `--vacuity-cmd` / `--mutation-cmd` — Optional fresh-checkout anti-reward-hacking hooks executed sequentially after primary verification passes.
- `--bench-cmd` — Optional deterministic benchmark runner emitting JSON metrics (`cycles`, `allocations`, `wall_ms`, optional `rlimit` and `solver_version`); attaches metrics via `Tx::ProofVerifiedWithMetrics` while preserving V1 `Tx::ProofVerified` compatibility.
