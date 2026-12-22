# Wire protocol & state machine

## Binary framing (`ledger-proto`)

Every block written to `<genesis_hash>.ledger` is encoded canonically with `serde` + `postcard` as `VersionedBlock::V1(Block)` and framed on disk as:

```text
[u32 LE payload_len][u32 LE crc32][canonical postcard VersionedBlock bytes]
```

- `FrameReader` validates every CRC32 checksum, truncates incomplete EOF tail frames after crashes (deferring gracefully on `PermissionDenied` / `chattr +a`), and errors on mid-file corruption.
- `FrameWriter` writes the complete frame and flushes with `File::sync_data()`.

## Cryptographic identity

Every participant signs `(BlockHeader, Tx)` with Ed25519 over a domain-separated BLAKE3 digest of the canonical `postcard` bytes. Each participant's 16-byte identifier is derived deterministically:

```text
agent_uuid = BLAKE3(signer_pubkey)[0..16]
```

## Pure state machine (`ledger-core`)

`ledger-core` is strictly side-effect-free (no filesystem, system clock, or network I/O). All timestamps and hashes enter through `Block`:

```rust
pub fn apply_block(state: &mut LedgerState, block: &Block) -> Result<(), RejectReason>
```

Replaying the same sequence of framed blocks always yields the exact same `LedgerState`, `SwarmBoard`, and tip hash.
