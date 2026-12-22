//! Pure deterministic state machine and swarm board for `verus-harness`.

/// Returns the protocol version supported by `ledger-core`.
pub const fn supported_protocol_version() -> u32 {
    ledger_proto::PROTOCOL_VERSION
}
