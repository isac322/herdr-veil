//! Child process execution wrapper with isolated secret injection and streaming redaction.

use std::process::ExitCode;

/// Replacement marker emitted whenever a secret pattern appears in wrapped output.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Target channel for injecting a secret field into the child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectionTarget {
    Env { field: String, var_name: String },
    Stdin { field: String },
    Fd { field: String, fd: i32 },
}

/// Placeholder redactor helper (full streaming chunk-boundary implementation in Phase 1).
pub fn redact_slice(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, REDACTED_MARKER);
        }
    }
    out
}

pub fn run_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil exec: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_slice_masks_secret_occurrences() {
        let masked = redact_slice(
            "header Authorization: Bearer tok_12345 failed",
            &["tok_12345"],
        );
        assert_eq!(masked, "header Authorization: Bearer [REDACTED] failed");
    }
}
