//! Best-effort OSC 7501 "needs you" signal while a dialog waits on the user.
//!
//! Coding agents report their own status to `herdr-core` with OSC 7501 root records, and
//! `herdr-app` raises "Needs you" only from that root record. While a `herdr-veil` dialog is
//! open, the agent is blocked on a tool call but still reports `working`. This module briefly
//! takes over the root record of the requesting terminal:
//!
//! 1. Only when the root currently reports `working`, write `state=blocked:kind=auth` with the
//!    agent's own `app` and a fixed, non-secret message to the terminal's PTY.
//! 2. When the request ends, restore the exact previous record, but only if the root still
//!    holds the record written here. Any report the agent made in between wins.
//!
//! The PTY is located through the terminal's root process (`hc get <terminal>` → `pid` → its
//! stdin/stdout/stderr), because `mcp`, `ask`, and `askpass` often run without a controlling
//! terminal. Every failure is silent and never affects the secret request.

use std::fs::File;
use std::io::Write as _;
use std::process::Stdio;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use crate::remote::{HcClient, parse_terminal_address};

/// Fixed, non-secret message carried by the `blocked` record.
pub const BLOCKED_MSG: &str = "Waiting for secret input in Herdr (herdr-veil)";

const OSC_PREFIX: &str = "\x1b]7501;";
const OSC_SUFFIX: &str = "\x1b\\";
const MAX_APP_LEN: usize = 32;
const MAX_KIND_LEN: usize = 16;
const MAX_MSG_LEN: usize = 2048;
const MAX_TITLE_LEN: usize = 192;
/// Upper bound for one `hc get` so a stuck core never delays the request or its cleanup.
const HC_GET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// One OSC 7501 record as `hc get <terminal> --json` reports it (`msg`/`title` decoded).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgramStatus {
    pub state: String,
    pub kind: Option<String>,
    pub app: Option<String>,
    pub msg: Option<String>,
    pub title: Option<String>,
    pub progress: Option<u8>,
}

/// The subset of `hc get <terminal> --json` needed for the takeover.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TerminalStatusSnapshot {
    pub live: bool,
    pub pid: Option<u32>,
    pub status: Option<ProgramStatus>,
}

fn opt_str(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Parses `hc get <terminal> --json` output.
pub fn parse_terminal_status(bytes: &[u8]) -> Option<TerminalStatusSnapshot> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let obj = value.as_object()?;
    let status = obj.get("status").and_then(Value::as_object).and_then(|s| {
        Some(ProgramStatus {
            state: opt_str(s, "state")?,
            kind: opt_str(s, "kind"),
            app: opt_str(s, "app"),
            msg: opt_str(s, "msg"),
            title: opt_str(s, "title"),
            progress: s
                .get("progress")
                .and_then(Value::as_u64)
                .and_then(|p| u8::try_from(p).ok()),
        })
    });
    Some(TerminalStatusSnapshot {
        live: obj.get("state").and_then(Value::as_str) == Some("live"),
        pid: obj
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok()),
        status,
    })
}

fn is_word(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.,+/=-".contains(&b))
}

fn is_display_text(value: &str, max: usize) -> bool {
    value.len() <= max && !value.chars().any(char::is_control)
}

/// Encodes `status` as one OSC 7501 root report, or `None` when it cannot be represented
/// exactly (so a restore never writes a different record than the one it replaces).
pub fn encode_report(status: &ProgramStatus) -> Option<String> {
    if !matches!(
        status.state.as_str(),
        "idle" | "working" | "blocked" | "done" | "error"
    ) {
        return None;
    }
    let mut out = format!("{OSC_PREFIX}state={}", status.state);
    if let Some(kind) = &status.kind {
        if !is_word(kind, MAX_KIND_LEN) {
            return None;
        }
        out.push_str(":kind=");
        out.push_str(kind);
    }
    if let Some(progress) = status.progress {
        if progress > 100 {
            return None;
        }
        out.push_str(&format!(":progress={progress}"));
    }
    if let Some(app) = &status.app {
        if !is_word(app, MAX_APP_LEN) {
            return None;
        }
        out.push_str(":app=");
        out.push_str(app);
    }
    for (key, text, max) in [
        ("msg", &status.msg, MAX_MSG_LEN),
        ("title", &status.title, MAX_TITLE_LEN),
    ] {
        if let Some(text) = text {
            if !is_display_text(text, max) {
                return None;
            }
            out.push(':');
            out.push_str(key);
            out.push('=');
            out.push_str(&STANDARD.encode(text.as_bytes()));
        }
    }
    out.push_str(OSC_SUFFIX);
    Some(out)
}

/// The record written while the dialog is open: the agent's own `app`, `blocked` on `auth`.
pub fn blocked_record(previous: &ProgramStatus) -> ProgramStatus {
    ProgramStatus {
        state: "blocked".to_owned(),
        kind: Some("auth".to_owned()),
        app: previous.app.clone(),
        msg: Some(BLOCKED_MSG.to_owned()),
        title: None,
        progress: None,
    }
}

/// Returns `(blocked, restore)` reports when `snapshot` is a live terminal whose agent
/// currently reports `working`; `None` otherwise (shells, idle/blocked/done agents).
pub fn plan_takeover(snapshot: &TerminalStatusSnapshot) -> Option<(ProgramStatus, String, String)> {
    if !snapshot.live {
        return None;
    }
    let previous = snapshot.status.as_ref()?;
    if previous.state != "working" {
        return None;
    }
    let blocked = blocked_record(previous);
    let blocked_report = encode_report(&blocked)?;
    let restore_report = encode_report(previous)?;
    Some((blocked, blocked_report, restore_report))
}

/// An active takeover of a terminal's OSC 7501 root record.
///
/// The PTY stays open until the restore, so both reports land in order on the same terminal.
#[derive(Debug)]
pub struct StatusTakeover {
    terminal: String,
    pty: File,
    previous: ProgramStatus,
    blocked: ProgramStatus,
    restore_report: String,
}

async fn hc_get(hc: &HcClient, terminal: &str) -> Option<Vec<u8>> {
    let child = tokio::process::Command::new(hc.bin())
        .args(["get", terminal, "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    let out = tokio::time::timeout(HC_GET_TIMEOUT, child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    out.status.success().then_some(out.stdout)
}

impl StatusTakeover {
    /// Marks `terminal` as needing the user when its agent reports `working`. Best-effort.
    pub async fn begin(hc: &HcClient, terminal: &str) -> Option<Self> {
        let addr = parse_terminal_address(terminal).ok()?;
        if addr.machine.is_some() {
            return None;
        }
        let snapshot = parse_terminal_status(&hc_get(hc, terminal).await?)?;
        let (blocked, blocked_report, restore_report) = plan_takeover(&snapshot)?;
        let mut pty = open_terminal_pty(snapshot.pid?)?;
        if !write_report(&mut pty, &blocked_report) {
            return None;
        }
        Some(Self {
            terminal: terminal.to_owned(),
            pty,
            previous: snapshot.status?,
            blocked,
            restore_report,
        })
    }

    /// Writes the previous record back when the root still shows the record written by
    /// [`Self::begin`], or the previous record itself (`herdr-core` may not have parsed the
    /// takeover yet; rewriting an identical record changes nothing). Any other report wins.
    ///
    /// `observed` is the output of [`Self::observe`]; this step never awaits, so an owner can
    /// keep the takeover until the observation finished and a cancelled cleanup still has it.
    pub fn finish(mut self, observed: Option<Vec<u8>>) {
        let current = observed.as_deref().and_then(parse_terminal_status);
        let unchanged = current.is_some_and(|s| {
            s.live
                && s.status
                    .as_ref()
                    .is_some_and(|st| *st == self.blocked || *st == self.previous)
        });
        if unchanged {
            let _ = write_report(&mut self.pty, &self.restore_report);
        }
    }

    /// Reads the terminal's current status for [`Self::finish`] (bounded `hc get`).
    pub async fn observe(&self, hc: &HcClient) -> Option<Vec<u8>> {
        hc_get(hc, &self.terminal).await
    }

    /// Restores the previous record unless the agent reported anything since [`Self::begin`].
    pub async fn restore(self, hc: &HcClient) {
        let observed = self.observe(hc).await;
        self.finish(observed);
    }

    /// Synchronous [`Self::restore`] for `Drop` cleanup paths, bounded like the async one.
    pub fn restore_blocking(self, hc: &HcClient) {
        let out = hc_get_blocking(hc, &self.terminal);
        self.finish(out);
    }
}

/// Writes one report in a single `write`. The PTY is non-blocking so a stalled reader never
/// hangs the request; if only part of the report fits, the OSC is terminated so the
/// terminal's parser never swallows later output, and the report counts as not written.
fn write_report(pty: &mut File, report: &str) -> bool {
    match pty.write(report.as_bytes()) {
        Ok(n) if n == report.len() => true,
        Ok(n) if n > 0 => {
            terminate_osc(pty);
            false
        }
        _ => false,
    }
}

/// Writes ST after a torn report, retrying while the PTY buffer is full for up to one second.
fn terminate_osc(pty: &mut File) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let mut rest = OSC_SUFFIX.as_bytes();
    while !rest.is_empty() && std::time::Instant::now() < deadline {
        match pty.write(rest) {
            Ok(n) if n > 0 => rest = &rest[n..],
            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// `hc get <terminal> --json` from synchronous code, killed after [`HC_GET_TIMEOUT`].
fn hc_get_blocking(hc: &HcClient, terminal: &str) -> Option<Vec<u8>> {
    use std::io::Read as _;

    let mut child = std::process::Command::new(hc.bin())
        .args(["get", terminal, "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let ok = stdout.read_to_end(&mut buf).is_ok();
        let _ = tx.send(ok.then_some(buf));
    });
    let Ok(read) = rx.recv_timeout(HC_GET_TIMEOUT) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let status = child.wait().ok()?;
    status.success().then_some(read?)
}

/// Opens the PTY of process `pid` (its stdin, stdout, or stderr) for writing, accepting only a
/// terminal character device owned by the current user. Never becomes the controlling terminal.
#[cfg(unix)]
pub fn open_terminal_pty(pid: u32) -> Option<File> {
    use std::io::IsTerminal as _;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};

    for fd in 0..=2 {
        let Some(path) = crate::os_priv::process_fd_path(pid, fd) else {
            continue;
        };
        if !path.starts_with("/dev/") {
            continue;
        }
        let Ok(file) = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if meta.file_type().is_char_device()
            && meta.uid() == crate::os_priv::effective_uid()
            && file.is_terminal()
        {
            return Some(file);
        }
    }
    None
}

/// PTY lookup is not available on this platform.
#[cfg(not(unix))]
pub fn open_terminal_pty(_pid: u32) -> Option<File> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn working(app: &str) -> ProgramStatus {
        ProgramStatus {
            state: "working".to_owned(),
            app: Some(app.to_owned()),
            ..ProgramStatus::default()
        }
    }

    #[test]
    fn parses_hc_get_status_with_decoded_text() {
        let json = br#"{"address":"t7","state":"live","pid":4242,"status":{"app":"claude-code","msg":"1 shell still running","state":"working","progress":40},"status_ms":1}"#;
        let snap = parse_terminal_status(json).unwrap();
        assert!(snap.live);
        assert_eq!(snap.pid, Some(4242));
        assert_eq!(
            snap.status,
            Some(ProgramStatus {
                state: "working".into(),
                app: Some("claude-code".into()),
                msg: Some("1 shell still running".into()),
                progress: Some(40),
                ..ProgramStatus::default()
            })
        );
    }

    #[test]
    fn takeover_only_for_live_working_agents() {
        let live = |status: Option<ProgramStatus>| TerminalStatusSnapshot {
            live: true,
            pid: Some(1),
            status,
        };
        assert!(
            plan_takeover(&live(None)).is_none(),
            "plain shells are left alone"
        );
        for state in ["idle", "blocked", "done", "error"] {
            let mut st = working("codex");
            st.state = state.to_owned();
            assert!(plan_takeover(&live(Some(st))).is_none(), "{state}");
        }
        let finished = TerminalStatusSnapshot {
            live: false,
            ..live(Some(working("codex")))
        };
        assert!(plan_takeover(&finished).is_none());
        assert!(plan_takeover(&live(Some(working("codex")))).is_some());
    }

    #[test]
    fn blocked_report_keeps_agent_app_and_carries_no_request_data() {
        let (blocked, report, _) = plan_takeover(&TerminalStatusSnapshot {
            live: true,
            pid: Some(1),
            status: Some(working("antigravity")),
        })
        .unwrap();
        assert_eq!(blocked.app.as_deref(), Some("antigravity"));
        assert_eq!(
            report,
            format!(
                "\x1b]7501;state=blocked:kind=auth:app=antigravity:msg={}\x1b\\",
                STANDARD.encode(BLOCKED_MSG)
            )
        );
    }

    #[test]
    fn restore_report_reproduces_every_previous_field() {
        let previous = ProgramStatus {
            state: "working".into(),
            kind: None,
            app: Some("claude-code".into()),
            msg: Some("1 shell still running".into()),
            title: Some("Fix: auth".into()),
            progress: Some(7),
        };
        let (_, _, restore) = plan_takeover(&TerminalStatusSnapshot {
            live: true,
            pid: Some(1),
            status: Some(previous),
        })
        .unwrap();
        assert_eq!(
            restore,
            format!(
                "\x1b]7501;state=working:progress=7:app=claude-code:msg={}:title={}\x1b\\",
                STANDARD.encode("1 shell still running"),
                STANDARD.encode("Fix: auth")
            )
        );
    }

    #[test]
    fn unrepresentable_previous_record_skips_takeover() {
        for bad in [
            ProgramStatus {
                app: Some("bad app".into()),
                ..working("x")
            },
            ProgramStatus {
                msg: Some("line\nbreak".into()),
                ..working("x")
            },
            ProgramStatus {
                app: Some("a".repeat(MAX_APP_LEN + 1)),
                ..working("x")
            },
        ] {
            let snap = TerminalStatusSnapshot {
                live: true,
                pid: Some(1),
                status: Some(bad),
            };
            assert!(plan_takeover(&snap).is_none());
        }
    }
}
