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
  [--verus-bin <PATH>]
```

- `--repo` — Local Git repository containing worker candidate commits.
- `--propose-addr` — `ledgerd`'s `Rep0` proposal socket address.
- `--tip-addr` — `ledgerd`'s `Pub0` tip broadcast socket address.
- `--key` — Path to the 32-byte hex Ed25519 seed file for `ORACLE_KEY`.
- `--mock-verus` — Enables the deterministic CI static scanner instead of invoking `cargo verus`. Defaults to `false`.
- `--verus-bin` — Explicit path to the `cargo` or `verus` binary when `--mock-verus` is `false`.
