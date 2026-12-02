//! `SUDO_ASKPASS`, `SSH_ASKPASS`, `GIT_ASKPASS`, and shared dialog request lifecycle.

use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::ipc::{self, IpcError, RequestListener};
use crate::protocol::{DeliverMessage, FieldSpec, ProtocolError, RequestMetadata, generate_req_id};
use crate::remote::{HcClient, RemoteError, VEIL_REQUEST_LABEL};
use crate::status::{SavedLabel, StatusTakeover};

/// Default timeout in seconds for an `askpass` prompt.
pub const DEFAULT_ASKPASS_TIMEOUT_SECS: u64 = 300;
/// Maximum timeout in seconds allowed for an `askpass` prompt.
pub const MAX_ASKPASS_TIMEOUT_SECS: u64 = 600;
/// Environment variable overriding the `askpass` timeout in seconds.
pub const ASKPASS_TIMEOUT_ENV: &str = "HERDR_VEIL_ASKPASS_TIMEOUT_SECS";

/// Errors produced while requesting a secret via the Herdr.app dialog.
#[derive(Debug, Error)]
pub enum DialogError {
    #[error("HC_TERMINAL_ID is not set")]
    MissingTerminalId,
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Ipc(#[from] IpcError),
    #[error(transparent)]
    Remote(#[from] RemoteError),
}

/// Outcome of waiting on a per-request dialog delivery.
pub enum DialogRequestOutcome {
    Message(DeliverMessage),
    TimedOut,
    Interrupted,
}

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
    let ppid = crate::os_priv::parent_pid();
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
    let ppid = crate::os_priv::parent_pid();
    if ppid <= 1 {
        return None;
    }
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "args=", "-p", &ppid.to_string()])
        .stdin(std::process::Stdio::null())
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

/// RAII guard ensuring `veil.req=` label, non-secret metadata, and any OSC 7501 status
/// takeover are always cleaned up.
pub struct RequestCleanupGuard {
    runtime_dir: PathBuf,
    req_id: String,
    terminal: String,
    hc: HcClient,
    label_set: bool,
    status: Option<StatusTakeover>,
    /// Whether the takeover (or, without one, healing) has been settled.
    status_settled: bool,
    /// Backup labels still to retire; kept until each clear completes.
    retire: Vec<SavedLabel>,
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
            status: None,
            status_settled: false,
            retire: Vec::new(),
            cleaned: false,
        }
    }

    /// Marks that `veil.req=<req_id>` was set and must be cleared on cleanup.
    pub fn mark_label_set(&mut self) {
        self.label_set = true;
    }

    /// Records an OSC 7501 takeover that must be restored on cleanup.
    pub fn set_status_takeover(&mut self, takeover: Option<StatusTakeover>) {
        self.status = takeover;
    }

    /// Performs async compare-and-clear cleanup of metadata and `veil.req=` label (idempotent).
    /// Marks `cleaned = true` only after every step finishes so async cancellation mid-RPC still
    /// falls back to `Drop` cleanup of what remains.
    pub async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        let _ = ipc::remove_metadata(&self.runtime_dir, &self.req_id);
        if self.label_set {
            let _ = self
                .hc
                .clear_label_if_matching(&self.terminal, VEIL_REQUEST_LABEL, &self.req_id)
                .await;
        }
        if !self.status_settled {
            // Keep the takeover in the guard while awaiting, so an aborted cleanup still leaves
            // it to `Drop`; only the final, synchronous write moves it out.
            if let Some(takeover) = &self.status {
                let observed = takeover.observe(&self.hc).await;
                if let Some(takeover) = self.status.take() {
                    self.retire = takeover.finish(observed);
                }
            } else if self.label_set {
                // Without a takeover of its own, settle one an earlier request left behind.
                self.retire = StatusTakeover::heal(&self.hc, &self.terminal, &self.req_id).await;
            }
            self.status_settled = true;
        }
        while let Some(label) = self.retire.last() {
            label.clear(&self.hc).await;
            self.retire.pop();
        }
        self.cleaned = true;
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
            let _ =
                self.hc
                    .clear_label_nonblocking(&self.terminal, VEIL_REQUEST_LABEL, &self.req_id);
        }
        // Synchronous and bounded (one `hc` call each), so the restore and the retirement land
        // before the process exits even when the MCP supervisor aborts the request.
        if !self.status_settled {
            if let Some(takeover) = self.status.take() {
                takeover.restore_blocking(&self.hc);
            } else if self.label_set {
                self.retire = StatusTakeover::heal_blocking(&self.hc, &self.terminal, &self.req_id);
            }
        }
        for label in self.retire.drain(..) {
            label.clear_blocking(&self.hc);
        }
    }
}

/// Waits for `SIGINT` or `SIGTERM` (Ctrl-C on Windows).
pub async fn wait_for_termination_signal() {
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

/// Non-secret caller context surfaced in the Herdr.app dialog header and command block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestContext {
    pub trigger_kind: Option<String>,
    pub caller_command: Option<String>,
    pub agent: Option<String>,
    pub cwd: Option<String>,
}

/// Returns the current working directory formatted with a leading `~` when under `$HOME`.
pub fn current_display_cwd() -> Option<String> {
    let dir = std::env::current_dir().ok()?;
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    if let Some(home_dir) = home {
        if dir == home_dir {
            return Some("~".to_owned());
        }
        if let Ok(rel) = dir.strip_prefix(&home_dir) {
            return Some(format!("~/{}", rel.to_string_lossy()));
        }
    }
    Some(dir.to_string_lossy().into_owned())
}

/// Normalizes a raw harness/binary identifier into a human-friendly coding agent name,
/// returning `None` for plain interactive shells.
pub fn normalize_agent_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lc = trimmed.to_ascii_lowercase();
    let base = lc
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&lc)
        .trim_end_matches(".exe");
    match base {
        "sh" | "bash" | "zsh" | "fish" | "dash" | "ksh" | "nu" | "pwsh" | "powershell" | "cmd" => {
            None
        }
        "claude" | "claude-code" | "claude code" => Some("Claude Code".to_owned()),
        "codex" => Some("Codex".to_owned()),
        "omp" | "pi" | "oh-my-pi" => Some("OMP".to_owned()),
        "omo" | "oh-my-opencode" | "opencode" => Some("OMO".to_owned()),
        "agy" | "antigravity" | "antigravity-cli" => Some("Antigravity".to_owned()),
        _ => Some(trimmed.to_owned()),
    }
}

/// Detects the active AI coding agent from standard harness environment variables.
pub fn detect_agent_from_env() -> Option<String> {
    if let Ok(explicit) = std::env::var("HERDR_VEIL_AGENT")
        && let Some(norm) = normalize_agent_name(&explicit)
    {
        return Some(norm);
    }
    let checks: &[(&[&str], &str)] = &[
        (&["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"], "Claude Code"),
        (&["CODEX_SANDBOX", "CODEX_THREAD_ID"], "Codex"),
        (&["PI_SESSION_ID", "OMP_SESSION_ID"], "OMP"),
        (&["ANTIGRAVITY_CLI", "AGY_CONVERSATION_ID"], "Antigravity"),
    ];
    for (vars, label) in checks {
        if vars
            .iter()
            .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
        {
            return Some((*label).to_owned());
        }
    }
    None
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Shared dialog request lifecycle with explicit non-secret caller context.
#[allow(clippy::too_many_arguments)]
pub async fn request_dialog_delivery_with_context<F>(
    runtime_dir: &Path,
    hc: &HcClient,
    terminal: &str,
    purpose: String,
    fields: Vec<FieldSpec>,
    bind_command: Option<Vec<String>>,
    context: RequestContext,
    ttl_secs: u64,
    timeout: Duration,
    shutdown: F,
) -> Result<DialogRequestOutcome, DialogError>
where
    F: Future<Output = ()>,
{
    let req_id = generate_req_id()?;
    let mut listener = RequestListener::bind(runtime_dir, &req_id)?;

    let timeout_secs_rel = timeout.as_secs().max(1);
    let expires_at_ms =
        current_unix_ms().saturating_add(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX));
    let meta = RequestMetadata {
        req_id: req_id.clone(),
        machine: None,
        terminal: Some(terminal.to_owned()),
        purpose,
        fields,
        bind_command,
        trigger_kind: context.trigger_kind,
        caller_command: context.caller_command,
        agent: context.agent,
        cwd: context.cwd,
        ttl_secs,
        timeout_secs: Some(timeout_secs_rel),
        expires_at_ms,
    };

    let mut guard = RequestCleanupGuard::new(
        runtime_dir.to_path_buf(),
        req_id.clone(),
        terminal.to_owned(),
        hc.clone(),
    );

    // Poll `shutdown` once so signal handlers are armed before the request is announced.
    tokio::pin!(shutdown);
    let already_stopped = tokio::select! {
        biased;
        _ = &mut shutdown => true,
        _ = std::future::ready(()) => false,
    };
    if already_stopped {
        return Ok(DialogRequestOutcome::Interrupted);
    }

    ipc::write_metadata(runtime_dir, &meta)?;
    // Arm label cleanup before `set_label` so an early cancellation/drop mid-RPC still clears it
    // (and heals a takeover left for this request when it ends without one of its own).
    guard.mark_label_set();
    hc.set_label(terminal, VEIL_REQUEST_LABEL, &req_id).await?;
    let interrupted = tokio::select! {
        biased;
        _ = &mut shutdown => true,
        takeover = StatusTakeover::begin(hc, terminal, &req_id) => {
            guard.set_status_takeover(takeover);
            false
        }
    };

    let delivery_result = if interrupted {
        None
    } else {
        tokio::select! {
            res = listener.accept_delivery(timeout) => Some(res),
            _ = &mut shutdown => None,
        }
    };

    guard.cleanup().await;
    drop(listener);

    match delivery_result {
        None => Ok(DialogRequestOutcome::Interrupted),
        Some(Ok(msg)) => Ok(DialogRequestOutcome::Message(msg)),
        Some(Err(IpcError::Timeout)) => Ok(DialogRequestOutcome::TimedOut),
        Some(Err(err)) => Err(err.into()),
    }
}

/// Shared dialog request lifecycle used by `askpass`, `mcp`, and standalone `ask`.
///
/// Binds local IPC and writes non-secret metadata before setting `veil.req=<req_id>`,
/// and guarantees metadata + label cleanup via [`RequestCleanupGuard`].
#[allow(clippy::too_many_arguments)]
pub async fn request_dialog_delivery<F>(
    runtime_dir: &Path,
    hc: &HcClient,
    terminal: &str,
    purpose: String,
    fields: Vec<FieldSpec>,
    bind_command: Option<Vec<String>>,
    ttl_secs: u64,
    timeout: Duration,
    shutdown: F,
) -> Result<DialogRequestOutcome, DialogError>
where
    F: Future<Output = ()>,
{
    request_dialog_delivery_with_context(
        runtime_dir,
        hc,
        terminal,
        purpose,
        fields,
        bind_command,
        RequestContext::default(),
        ttl_secs,
        timeout,
        shutdown,
    )
    .await
}

/// Executes the `herdr-veil askpass` lifecycle and writes the secret once to `stdout` on success.
pub async fn run_askpass(prompt_args: Vec<String>) -> ExitCode {
    let hc = HcClient::from_env();
    let Some(terminal) = hc.resolve_terminal_id().await else {
        eprintln!(
            "herdr-veil askpass: unable to determine terminal id (HC_TERMINAL_ID unset and ancestor PID lookup failed)"
        );
        return ExitCode::from(1);
    };

    let ctx = extract_askpass_context(&prompt_args);
    let timeout = askpass_timeout();
    let runtime_dir = match ipc::runtime_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("herdr-veil askpass: {err}");
            return ExitCode::from(1);
        }
    };

    let req_ctx = RequestContext {
        trigger_kind: Some("askpass".to_owned()),
        caller_command: ctx.caller_command.clone(),
        agent: detect_agent_from_env(),
        cwd: current_display_cwd(),
    };

    let outcome = match request_dialog_delivery_with_context(
        &runtime_dir,
        &hc,
        &terminal,
        build_purpose(&ctx),
        vec![FieldSpec::secret("password", &ctx.prompt)],
        None,
        req_ctx,
        timeout.as_secs(),
        timeout,
        wait_for_termination_signal(),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("herdr-veil askpass: {err}");
            return ExitCode::from(1);
        }
    };

    let msg = match outcome {
        DialogRequestOutcome::Message(msg) => msg,
        DialogRequestOutcome::TimedOut | DialogRequestOutcome::Interrupted => {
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

    #[test]
    fn normalize_agent_name_maps_harnesses_and_skips_shells() {
        assert_eq!(
            normalize_agent_name("claude").as_deref(),
            Some("Claude Code")
        );
        assert_eq!(
            normalize_agent_name("/usr/bin/codex").as_deref(),
            Some("Codex")
        );
        assert_eq!(normalize_agent_name("agy").as_deref(), Some("Antigravity"));
        assert_eq!(normalize_agent_name("pi").as_deref(), Some("OMP"));
        assert_eq!(normalize_agent_name("opencode").as_deref(), Some("OMO"));
        assert_eq!(normalize_agent_name("zsh"), None);
        assert_eq!(normalize_agent_name("/bin/bash"), None);
        assert_eq!(normalize_agent_name(""), None);
    }
}
