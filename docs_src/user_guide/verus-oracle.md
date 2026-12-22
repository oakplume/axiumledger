# Fresh-context Verus verification

`verus-oracle` (`@verifier`) runs as an isolated daemon holding `ORACLE_KEY`. It never executes inside `ledgerd`'s single-writer loop, ensuring long verification runs never block task locking or swarm board broadcasts.

## Verification pipeline

Whenever a worker commits a `ProofCandidate(task_id, base_commit_hash, git_commit_hash)` block, `verus-oracle` receives the broadcast on `Pub0` and runs a four-stage audit:

1. **Clean checkout:** Checks out `git_commit_hash` into a fresh temporary directory so untracked files or dirty worktrees cannot influence the result.
2. **Frozen specification check:** Re-hashes every file listed in Gate 3's `frozen_spec_manifest` using BLAKE3. Any missing file or hash mismatch immediately produces `ProofRejected`.
3. **Trusted-boundary audit:** Inspects added lines in the Git diff between `base_commit_hash` and `git_commit_hash` and rejects any introduction of `#[verus::trusted]`, `#[verus::trusted(spec)]`, or `#[verifier::external]`.
4. **Verifier execution:** Runs `cargo verus verify -- --no-cheating` (which forbids `assume()`, `admit()`, `#[verifier::external_body]`, and `assume_specification`). On pass, the oracle signs `ProofVerified`; on failure, it uploads the diagnostic log to `ledgerd`'s BLAKE3 blob store and signs `ProofRejected`.

## Mock mode for CI and non-Verus repositories

Passing `--mock-verus` to `verus-oracle` keeps stages 1–3 active (clean checkout, BLAKE3 spec-freeze enforcement, and trusted-boundary diff audit) while replacing `cargo verus` with a deterministic static scanner that checks for forbidden proof-bypass tokens.

:::{note}
Never enable `--mock-verus` for production formal verification runs. Use `--verus-bin <PATH>` when `cargo` or `verus` is not on the default `PATH`.
:::
