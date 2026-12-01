//! Wire protocol types and non-secret request metadata shared across agent and UI hosts.

use std::process::ExitCode;

/// Non-secret description of an active secret request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestMetadata {
    pub req_id: String,
    pub machine: Option<String>,
    pub terminal: Option<String>,
    pub purpose: String,
    pub fields: Vec<FieldSpec>,
    pub bind_command: Option<Vec<String>>,
    pub ttl_secs: u64,
}

/// Field descriptor shown in the Herdr.app dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldSpec {
    pub name: String,
    pub label: String,
    pub masked: bool,
}

/// Outcome returned to a waiting `askpass` or `ask` caller without secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Ok,
    Cancelled,
    Timeout,
    Failed(String),
}

pub fn run_meta_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil meta: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_contains_no_secret_fields() {
        let meta = RequestMetadata {
            req_id: "req_test".into(),
            machine: Some("mac-mini".into()),
            terminal: Some("t5j".into()),
            purpose: "Sudo package install".into(),
            fields: vec![FieldSpec {
                name: "password".into(),
                label: "Password".into(),
                masked: true,
            }],
            bind_command: Some(vec!["sudo".into(), "-A".into(), "true".into()]),
            ttl_secs: 60,
        };
        assert!(meta.fields[0].masked);
        assert_eq!(meta.ttl_secs, 60);
    }
}
