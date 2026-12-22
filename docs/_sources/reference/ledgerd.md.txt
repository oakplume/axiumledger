# `axiomledger daemon ledgerd`

Single-writer append-only ledger sequencer daemon (`crates/ledgerd`). Owns the active `.ledger` file, `meta.ledger`, and the content-addressed BLAKE3 blob store. Spawned automatically as an isolated child OS process by `axiomledger up`, or runnable standalone.

## Command-line options

```console
axiomledger daemon ledgerd \
  --ledger <ACTIVE_LEDGER_PATH> \
  --meta-ledger <META_LEDGER_PATH> \
  [--blobs-dir <BLOBS_DIR>] \
  --human-root-pubkey <HEX64> \
  --propose-addr <NNG_REP_ADDR> \
  --tip-addr <NNG_PUB_ADDR> \
  [--max-clock-skew-secs <SECONDS>]
```

- `--ledger` — Path to the active append-only `.ledger` file. Replayed from Block 0 on startup.
- `--meta-ledger` — Path to `meta.ledger` where sealed blueprint anchors are appended.
- `--blobs-dir` — Optional directory for BLAKE3 content-addressed blobs (defaults to `<ledger_dir>/blobs`).
- `--human-root-pubkey` — 64-character hex Ed25519 public key for `HUMAN_ROOT_KEY`.
- `--propose-addr` — `nng` `Rep0` socket address for atomic RPC proposals (for example `tcp://127.0.0.1:7100` or `ipc:///tmp/ledgerd-propose.ipc`).
- `--tip-addr` — `nng` `Pub0` socket address broadcasting every committed block after `sync_data()`.
- `--max-clock-skew-secs` — Maximum allowed wall-clock skew in seconds for proposed blocks (default `300`; `0` disables skew checks).

## RPC operations (`Rep0`)

- `ProposeBlock` — Verifies `expected_prev_hash == current_tip_hash`, wall-clock skew, Ed25519 signature, and `ledger_core::apply_block()`, appends the CRC32 frame, calls `File::sync_data()`, broadcasts on `Pub0`, and returns `Ack`.
- `GetState` — Returns the current `LedgerState` snapshot, including `genesis_block_hash` and `blueprint_manifest_hash`.
- `GetBlocks(from_height)` — Streams committed blocks starting at `from_height`.
- `PutBlob(bytes)` / `GetBlob(hash)` — Content-addressed blob storage backed by `<blobs_dir>/<blake3_hex>` with BLAKE3 integrity verification on read.
