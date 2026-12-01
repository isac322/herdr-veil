//! `SUDO_ASKPASS`, `SSH_ASKPASS`, and `GIT_ASKPASS` entrypoint.

use std::process::ExitCode;

/// Context extracted from the askpass invocation (prompt text + parent command hint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskpassContext {
    pub prompt: String,
    pub caller_command: Option<String>,
}

pub fn run_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil askpass: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn askpass_context_holds_prompt() {
        let ctx = AskpassContext {
            prompt: "[sudo] password for user:".into(),
            caller_command: Some("sudo -A nixos-rebuild switch".into()),
        };
        assert!(ctx.prompt.contains("sudo"));
    }
}
