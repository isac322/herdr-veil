//! Agent-host ephemeral memory daemon listening on a mode `0600` Unix domain socket.

use std::process::ExitCode;

/// Default TTL in seconds for an unused in-memory `ref_id`.
pub const DEFAULT_TTL_SECS: u64 = 60;

/// Maximum allowed TTL in seconds for an unused in-memory `ref_id`.
pub const MAX_TTL_SECS: u64 = 300;

pub fn run_stub() -> ExitCode {
    eprintln!("herdr-veil daemon: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_bounds_are_sane() {
        const { assert!(DEFAULT_TTL_SECS <= MAX_TTL_SECS) };
    }
}
