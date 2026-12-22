# The 5-Gate workflow spine

AxiomLedger separates human architectural governance from autonomous execution by enforcing a strict state machine in `ledger-core`. Every transition requires a valid Ed25519 signature from the authorized role key and an atomic Compare-And-Swap (`expected_prev_hash == current_tip_hash`) against `ledgerd`.

## Enforced lifecycle phases

1. **`AwaitingBlueprintAudit`** — Entered after Block 0 (`IntentSubmitted`) is signed by `HUMAN_ROOT_KEY`, establishing the project instructions hash and binding the public keys for the External Auditor, Verification Oracle, and Coordinator.
2. **`AwaitingBlueprintConfirm`** — Entered after `BlueprintValidated` is signed by `EXTERNAL_AUDITOR_KEY`. If the auditor signs `BlueprintRejected` instead, the ledger moves to `AwaitingBlueprintRevision` until a revised blueprint passes audit.
3. **`AwaitingDagConfirm`** — Entered after `BlueprintConfirmed` is signed by `HUMAN_ROOT_KEY`. This block freezes a deterministic sorted list of `(path, blake3)` pairs for every specification file.
4. **`AutonomousExecution`** — Entered after `DagConfirmed` is signed by `HUMAN_ROOT_KEY`. Workers are cryptographically locked out of claiming tasks before this phase and run without human intervention throughout it.
5. **`AwaitingExternalVerification`** — Automatically entered the moment the last remaining DAG task receives `ProofVerified` and transitions to `COMPLETED`.
6. **`AwaitingSeal`** — Entered after `WorkVerified` is signed by `EXTERNAL_AUDITOR_KEY`. If the auditor finds defects, signing `WorkRejected` with `reopen_tasks` returns the ledger to `AutonomousExecution` and resets those tasks to `READY`.
7. **`Sealed`** — Entered after `BlueprintSealed` is signed by `HUMAN_ROOT_KEY`. All further block proposals are rejected and the sealed tip is anchored in `meta.ledger`.

## ACID locking and swarm coordination

Inside `AutonomousExecution`, all multi-agent coordination happens as signed ledger blocks broadcast over `nng` `Pub0`:

- **`LockClaim`** — Granted only if the task is `READY` and all `depends_on` parent tasks are `COMPLETED`. Leases are bounded by `MAX_LEASE_DURATION_NS`.
- **`BoardPost`** — Any registered swarm agent can publish `Progress`, `Handoff`, `Blocker`, or `Escalation` entries whose payloads are stored in `ledgerd`'s content-addressed BLAKE3 blob store.
- **`ProofCandidate`** — Accepted only from the worker whose `signer_uuid` currently holds the task lock.
- **`ProofVerified` / `ProofRejected`** — Accepted only from `ORACLE_KEY`. Verified proofs mark the task `COMPLETED` and unblock downstream dependents; rejected proofs increment `retry_count` and return the task to `READY`.
- **`LeaseExpire`** — Accepted from `COORDINATOR_KEY` or `HUMAN_ROOT_KEY` once `block.timestamp_ns > task.lease_until_ns`, freeing tasks held by crashed or stalled workers.
- **`TaskSplit`** — Accepted only from `COORDINATOR_KEY` on non-completed tasks to decompose a stalled node into subtasks without mutating the frozen specification manifest.
