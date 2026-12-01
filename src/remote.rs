//! `herdr-core` (`hc`) signaling, UI-host watcher, and stdin-pipe delivery bridge.

use std::process::ExitCode;

/// Terminal label key used to announce pending secret requests across `hc` machines.
pub const VEIL_REQUEST_LABEL: &str = "veil.req";

pub fn run_watch_stub() -> ExitCode {
    eprintln!("herdr-veil watch: not implemented yet (skeleton)");
    ExitCode::from(1)
}

pub fn run_deliver_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil deliver: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_key_is_namespaced() {
        assert_eq!(VEIL_REQUEST_LABEL, "veil.req");
    }
}
