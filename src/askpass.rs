//! `SUDO_ASKPASS`, `SSH_ASKPASS`, and `GIT_ASKPASS` entrypoint.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zeroize::{Zeroize, Zeroizing};

use crate::ipc::{self, RequestListener};
use crate::protocol::{DeliverMessage, FieldSpec, RequestMetadata, generate_req_id};
use crate::remote::{HcClient, VEIL_REQUEST_LABEL};

/// Default timeout in seconds for an `askpass` prompt.
pub const DEFAULT_ASKPASS_TIMEOUT_SECS: u64 = 300;
/// Maximum timeout in seconds allowed for an `askpass` prompt.
pub const MAX_ASKPASS_TIMEOUT_SECS: u64 = 600;
/// Environment variable overriding the `askpass` timeout in seconds.
pub const ASKPASS_TIMEOUT_ENV: &str = "HERDR_VEIL_ASKPASS_TIMEOUT_SECS";

/// Context extracted from the askpass invocation (prompt text + parent command hint).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskpassContext {
    pub prompt: String,
    pub caller_command: Option<String>,
}

/// Resolves the `askpass` timeout from [`ASKPASS_TIMEOUT_ENV`] (default 300s, clamped to `1..=600`).
pub fn askpass_timeout() -> Duration {
    let secs = std::env::var(ASKPASS_TIMEOUT_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, MAX_ASKPASS_TIMEOUT_SECS))
        .unwrap_or(DEFAULT_ASKPASS_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

#[cfg(target_os = "linux")]
fn read_parent_cmdline_os() -> Option<String> {
    let ppid = unsafe { libc::getppid() };
    if ppid <= 1 {
        return None;
    }
    let bytes = std::fs::read(format!("/proc/{ppid}/cmdline")).ok()?;
    let args: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if args.is_empty() {
        None
    } else {
        Some(args.join(" "))
    }
}

#[cfg(target_os = "macos")]
fn read_parent_cmdline_os() -> Option<String> {
    let ppid = unsafe { libc::getppid() };
    if ppid <= 1 {
        return None;
    }
    let out = std::process::Command::new("ps")
        .args(["-o", "args=", "-p", &ppid.to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if line.is_empty() { None } else { Some(line) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_parent_cmdline_os() -> Option<String> {
    None
}

/// Extracts prompt text and caller command hint (`SUDO_COMMAND` or parent process cmdline).
pub fn extract_askpass_context(prompt_args: &[String]) -> AskpassContext {
    let joined = prompt_args.join(" ");
    let trimmed = joined.trim();
    let prompt = if trimmed.is_empty() {
        "Authentication required".to_owned()
    } else {
        trimmed.to_owned()
    };

    let caller_command = std::env::var("SUDO_COMMAND")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(read_parent_cmdline_os);

    AskpassContext {
        prompt,
        caller_command,
    }
}

/// Builds a non-secret purpose line for the Herdr.app dialog from [`AskpassContext`].
pub fn build_purpose(ctx: &AskpassContext) -> String {
    match &ctx.caller_command {
        Some(cmd) if !cmd.is_empty() => format!("{} — {}", ctx.prompt, cmd),
        _ => ctx.prompt.clone(),
    }
}

/// RAII guard ensuring `veil.req=` label and non-secret metadata are always cleaned up.
pub struct RequestCleanupGuard {
    runtime_dir: PathBuf,
    req_id: String,
    terminal: String,
    hc: HcClient,
    label_set: bool,
    cleaned: bool,
}

impl RequestCleanupGuard {
    /// Creates a new cleanup guard before announcing the request label.
    pub fn new(runtime_dir: PathBuf, req_id: String, terminal: String, hc: HcClient) -> Self {
        Self {
            runtime_dir,
            req_id,
            terminal,
            hc,
            label_set: false,
            cleaned: false,
        }
    }

    /// Marks that `veil.req=<req_id>` was set and must be cleared on cleanup.
    pub fn mark_label_set(&mut self) {
        self.label_set = true;
    }

    /// Performs async cleanup of metadata and `veil.req=` label (idempotent).
    pub async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        let _ = ipc::remove_metadata(&self.runtime_dir, &self.req_id);
        if self.label_set {
            let _ = self
                .hc
                .clear_label(&self.terminal, VEIL_REQUEST_LABEL)
                .await;
        }
    }
}

impl Drop for RequestCleanupGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        let _ = ipc::remove_metadata(&self.runtime_dir, &self.req_id);
        if self.label_set {
            let _ = self
                .hc
                .clear_label_blocking(&self.terminal, VEIL_REQUEST_LABEL);
        }
    }
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).ok();
        let mut sigterm = signal(SignalKind::terminate()).ok();

        match (sigint.as_mut(), sigterm.as_mut()) {
            (Some(i), Some(t)) => {
                tokio::select! {
                    _ = i.recv() => {}
                    _ = t.recv() => {}
                }
            }
            (Some(i), None) => {
                let _ = i.recv().await;
            }
            (None, Some(t)) => {
                let _ = t.recv().await;
            }
            (None, None) => std::future::pending::<()>().await,
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Executes the `herdr-veil askpass` lifecycle and writes the secret once to `stdout` on success.
pub async fn run_askpass(prompt_args: Vec<String>) -> ExitCode {
    let Some(terminal) = HcClient::current_terminal_id() else {
        eprintln!("herdr-veil askpass: HC_TERMINAL_ID is not set");
        return ExitCode::from(1);
    };

    let ctx = extract_askpass_context(&prompt_args);
    let timeout = askpass_timeout();
    let req_id = match generate_req_id() {
        Ok(id) => id,
        Err(err) => {
            eprintln!("herdr-veil askpass: {err}");
            return ExitCode::from(1);
        }
    };
    let runtime_dir = match ipc::runtime_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("herdr-veil askpass: {err}");
            return ExitCode::from(1);
        }
    };

    // Bind local IPC and write non-secret metadata BEFORE announcing the label.
    let mut listener = match RequestListener::bind(&runtime_dir, &req_id) {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("herdr-veil askpass: failed to bind IPC: {err}");
            return ExitCode::from(1);
        }
    };

    let expires_at_ms =
        current_unix_ms().saturating_add(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX));
    let meta = RequestMetadata {
        req_id: req_id.clone(),
        machine: None,
        terminal: Some(terminal.clone()),
        purpose: build_purpose(&ctx),
        fields: vec![FieldSpec::secret("password", &ctx.prompt)],
        bind_command: None,
        ttl_secs: timeout.as_secs(),
        expires_at_ms,
    };

    let hc = HcClient::from_env();
    let mut guard = RequestCleanupGuard::new(
        runtime_dir.clone(),
        req_id.clone(),
        terminal.clone(),
        hc.clone(),
    );

    if let Err(err) = ipc::write_metadata(&runtime_dir, &meta) {
        eprintln!("herdr-veil askpass: failed to write metadata: {err}");
        guard.cleanup().await;
        return ExitCode::from(1);
    }

    if let Err(err) = hc.set_label(&terminal, VEIL_REQUEST_LABEL, &req_id).await {
        eprintln!("herdr-veil askpass: {err}");
        guard.cleanup().await;
        return ExitCode::from(1);
    }
    guard.mark_label_set();

    let delivery_result = tokio::select! {
        res = listener.accept_delivery(timeout) => Some(res),
        _ = wait_for_termination_signal() => None,
    };

    guard.cleanup().await;
    drop(listener);

    let Some(res) = delivery_result else {
        return ExitCode::from(1);
    };

    let msg = match res {
        Ok(msg) => msg,
        Err(err) => {
            eprintln!("herdr-veil askpass: {err}");
            return ExitCode::from(1);
        }
    };

    match msg {
        DeliverMessage::Submit { mut fields, .. } => {
            let extracted: Option<Zeroizing<String>> = if let Some(val) = fields.remove("password")
            {
                Some(val)
            } else if fields.len() == 1 {
                fields.pop_first().map(|(_k, v)| v)
            } else {
                None
            };

            for val in fields.values_mut() {
                val.zeroize();
            }
            fields.clear();

            let Some(mut secret) = extracted else {
                eprintln!("herdr-veil askpass: missing 'password' field in delivery");
                return ExitCode::from(1);
            };

            let write_ok = {
                let mut stdout = std::io::stdout().lock();
                let r1 = stdout.write_all(secret.as_bytes());
                let r2 = stdout.write_all(b"\n");
                let r3 = stdout.flush();
                r1.and(r2).and(r3)
            };
            secret.zeroize();

            if let Err(err) = write_ok {
                eprintln!("herdr-veil askpass: failed writing stdout: {err}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        DeliverMessage::Cancel { .. } | DeliverMessage::Timeout { .. } => ExitCode::from(1),
    }
}

pub fn run_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil askpass: use CLI askpass subcommand");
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
        let purpose = build_purpose(&ctx);
        assert!(purpose.contains("[sudo] password for user:"));
        assert!(purpose.contains("sudo -A nixos-rebuild switch"));
    }

    #[test]
    fn extract_context_uses_default_prompt_when_empty() {
        let ctx = extract_askpass_context(&[]);
        assert_eq!(ctx.prompt, "Authentication required");

        let ctx_with_args = extract_askpass_context(&[
            "Password".into(),
            "for".into(),
            "https://git.local:".into(),
        ]);
        assert_eq!(ctx_with_args.prompt, "Password for https://git.local:");
    }
}
