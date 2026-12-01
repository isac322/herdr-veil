//! Ephemeral, single-use in-memory secret store with TTL and optional command binding.
//!
//! Secrets are never persisted to disk or OS keychains, and agent hosts run zero
//! persistent daemons: `MemoryVault` lives strictly inside the session-scoped
//! `herdr-veil mcp` process (or a short-lived `ask` process).

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// Default TTL in seconds for an unused in-memory `ref_id`.
pub const DEFAULT_TTL_SECS: u64 = 60;

/// Maximum allowed TTL in seconds for an unused in-memory `ref_id`.
pub const MAX_TTL_SECS: u64 = 300;

/// Optional restriction pinning a secret ref to an exact command argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandBinding {
    pub argv: Vec<String>,
}

impl CommandBinding {
    /// Returns `true` when the invoked command matches the approved binding.
    pub fn matches(&self, invoked: &[String]) -> bool {
        self.argv == invoked
    }
}

/// Single-use in-memory entry holding secret bytes until consumed or expired.
#[derive(Debug)]
pub struct EphemeralEntry {
    pub fields: BTreeMap<String, Vec<u8>>,
    pub bind_command: Option<CommandBinding>,
    pub expires_at: Instant,
}

/// In-memory map of `ref_id` -> `EphemeralEntry`.
#[derive(Debug, Default)]
pub struct MemoryVault {
    entries: BTreeMap<String, EphemeralEntry>,
}

impl MemoryVault {
    pub fn insert(
        &mut self,
        ref_id: String,
        fields: BTreeMap<String, Vec<u8>>,
        bind_command: Option<CommandBinding>,
        ttl: Duration,
    ) {
        self.entries.insert(
            ref_id,
            EphemeralEntry {
                fields,
                bind_command,
                expires_at: Instant::now() + ttl,
            },
        );
    }

    /// Atomically removes `ref_id`, enforcing expiration and optional command binding.
    pub fn take(
        &mut self,
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
        let Some(mut entry) = self.entries.remove(ref_id) else {
            return Err("missing or already consumed ref_id");
        };
        if Instant::now() > entry.expires_at {
            zeroize_map(&mut entry.fields);
            return Err("expired ref_id");
        }
        if let Some(binding) = &entry.bind_command
            && !binding.matches(invoked_argv)
        {
            zeroize_map(&mut entry.fields);
            return Err("command binding mismatch");
        }
        Ok(entry.fields)
    }
}

fn zeroize_map(fields: &mut BTreeMap<String, Vec<u8>>) {
    for val in fields.values_mut() {
        val.fill(0);
    }
    fields.clear();
}

pub fn run_ask_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil ask: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_bounds_are_sane() {
        const { assert!(DEFAULT_TTL_SECS <= MAX_TTL_SECS) };
    }

    #[test]
    fn take_is_single_use_and_enforces_binding() {
        let mut vault = MemoryVault::default();
        let mut fields = BTreeMap::new();
        fields.insert("token".into(), b"super-secret".to_vec());
        vault.insert(
            "ref_1".into(),
            fields,
            Some(CommandBinding {
                argv: vec!["curl".into(), "https://example.com".into()],
            }),
            Duration::from_secs(60),
        );

        let mismatch = vault.take("ref_1", &["env".into()]);
        assert!(mismatch.is_err());
        // Entry must stay destroyed after mismatch.
        assert!(
            vault
                .take("ref_1", &["curl".into(), "https://example.com".into()])
                .is_err()
        );
    }
}
