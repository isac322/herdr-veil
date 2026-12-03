//! Best-effort OSC 7501 "needs you" signal while a dialog waits on the user.
//!
//! Coding agents report their own status to `herdr-core` with OSC 7501 root records, and
//! `herdr-app` raises "Needs you" only from that root record. While a `herdr-veil` dialog is
//! open, the agent is blocked on a tool call but still reports `working`. This module briefly
//! takes over the root record of the requesting terminal:
//!
//! 1. Only when the root reports `working` and no other `herdr-veil` request or takeover is on
//!    the terminal (single flight), save that record in the request's `veil.status.<req_id>`
//!    label, confirm nothing changed, and write `blocked` (`kind=auth`, the agent's own `app`, a
//!    fixed non-secret message) to the terminal's PTY.
//! 2. When the request ends, write the saved record back if, at that check, the root still shows
//!    the takeover, then retire the label. `herdr-core` offers no compare-and-set, so a report the
//!    agent makes between that check and the write is overwritten (see `docs/ARCHITECTURE.md`).
//!
//! Overlapping requests on one terminal skip the signal. A request that ends without a takeover
//! of its own, while no other request owns the terminal, settles leftovers of a request that
//! died: it restores a stranded takeover from its saved record and retires stale labels.
//!
//! The PTY is located through the terminal's root process (`hc get <terminal>` → `pid` → its
//! controlling terminal), because `mcp`, `ask`, and `askpass` often run without a controlling
//! terminal. Linux and macOS only. Every failure is silent and never affects the request.

use std::fs::File;
use std::process::Stdio;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::remote::{HcClient, parse_terminal_address};

/// Fixed, non-secret message carried by the `blocked` record.
pub const BLOCKED_MSG: &str = "Waiting for secret input in Herdr (herdr-veil)";

/// Prefix of the terminal labels holding the record a takeover replaced, one per request
/// (`veil.status.<req_id>`; base64 JSON of the agent's own status words).
pub const STATUS_LABEL_PREFIX: &str = "veil.status.";

/// The backup label key owned by request `req_id`.
pub fn status_label(req_id: &str) -> String {
    format!("{STATUS_LABEL_PREFIX}{req_id}")
}

const OSC_PREFIX: &str = "\x1b]7501;";
/// BEL: a one-byte OSC terminator, so a short write can never split it.
const OSC_TERMINATOR: &str = "\x07";
/// CAN, sent before a restore only while a takeover report may still be unterminated (the root
/// does not show it yet): it discards that report, so the terminal never applies an obsolete
/// `blocked` and `herdr-core` emits no turn for it. Outside a control string it is ignored.
const OSC_CANCEL: &str = "\x18";
const MAX_APP_LEN: usize = 32;
const MAX_KIND_LEN: usize = 16;
const MAX_MSG_LEN: usize = 2048;
const MAX_TITLE_LEN: usize = 192;
/// Upper bound for one `hc get`, well inside the MCP shutdown budget for request cleanup.
const HC_GET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
/// Terminal label naming the request that currently owns the dialog.
const VEIL_REQUEST_LABEL: &str = crate::remote::VEIL_REQUEST_LABEL;

/// One OSC 7501 record as `hc get <terminal> --json` reports it (`msg`/`title` decoded).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// The terminal's `veil.req` label (the request currently owning the dialog).
    pub veil_req: Option<String>,
    /// The `veil.status.<req_id>` labels (records earlier takeovers replaced), key and value.
    pub saved: Vec<(String, String)>,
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
    let labels = obj.get("labels").and_then(Value::as_object);
    let label = |key: &str| {
        labels
            .and_then(|l| opt_str(l, key))
            .filter(|v| !v.is_empty())
    };
    Some(TerminalStatusSnapshot {
        live: obj.get("state").and_then(Value::as_str) == Some("live"),
        pid: obj
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok()),
        status,
        veil_req: label(VEIL_REQUEST_LABEL),
        saved: labels
            .into_iter()
            .flatten()
            .filter(|(key, _)| key.starts_with(STATUS_LABEL_PREFIX))
            .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
            .filter(|(_, value)| !value.is_empty())
            .collect(),
    })
}

/// Encodes a record for a `veil.status.<req_id>` label (URL-safe base64 of JSON, no padding).
pub fn encode_saved(status: &ProgramStatus) -> Option<String> {
    Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(status).ok()?))
}

/// Decodes a `veil.status.<req_id>` label written by [`encode_saved`].
pub fn decode_saved(value: &str) -> Option<ProgramStatus> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(value).ok()?).ok()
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
///
/// `state` is the last pair and BEL the one-byte terminator: any truncated prefix of the
/// report lacks a valid `state` (no state word is a prefix of another), so a terminal ignores
/// it whole, and a terminator can never be split.
pub fn encode_report(status: &ProgramStatus) -> Option<String> {
    if !matches!(
        status.state.as_str(),
        "idle" | "working" | "blocked" | "done" | "error"
    ) {
        return None;
    }
    let mut pairs: Vec<String> = Vec::new();
    if let Some(kind) = &status.kind {
        if !is_word(kind, MAX_KIND_LEN) {
            return None;
        }
        pairs.push(format!("kind={kind}"));
    }
    if let Some(progress) = status.progress {
        if progress > 100 {
            return None;
        }
        pairs.push(format!("progress={progress}"));
    }
    if let Some(app) = &status.app {
        if !is_word(app, MAX_APP_LEN) {
            return None;
        }
        pairs.push(format!("app={app}"));
    }
    for (key, text, max) in [
        ("msg", &status.msg, MAX_MSG_LEN),
        ("title", &status.title, MAX_TITLE_LEN),
    ] {
        if let Some(text) = text {
            if !is_display_text(text, max) {
                return None;
            }
            pairs.push(format!("{key}={}", STANDARD.encode(text.as_bytes())));
        }
    }
    pairs.push(format!("state={}", status.state));
    Some(format!("{OSC_PREFIX}{}{OSC_TERMINATOR}", pairs.join(":")))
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

fn is_takeover_record(status: &ProgramStatus) -> bool {
    status.state == "blocked"
        && status.kind.as_deref() == Some("auth")
        && status.msg.as_deref() == Some(BLOCKED_MSG)
        && status.title.is_none()
        && status.progress.is_none()
}

/// Whether `terminal` can carry a takeover from this host: a local terminal on Linux or macOS.
fn eligible(terminal: &str) -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
        && parse_terminal_address(terminal).is_ok_and(|addr| addr.machine.is_none())
}

/// Whether `snapshot` lets request `req_id` take the terminal over: live, owned by `req_id`,
/// no takeover label of any request on it, and the agent reports `working`.
pub fn may_take_over(snapshot: &TerminalStatusSnapshot, req_id: &str) -> bool {
    snapshot.live
        && snapshot.veil_req.as_deref() == Some(req_id)
        && snapshot.saved.is_empty()
        && snapshot
            .status
            .as_ref()
            .is_some_and(|st| st.state == "working")
}

/// How much of a report reached the terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Written {
    /// The whole report, terminator included.
    Complete,
    /// Every byte but the terminator: the record may still apply once a terminator follows.
    Uncertain,
    /// Nothing that can apply.
    Failed,
}

/// `veil.status.<req_id>` labels to retire, removed together in one bounded `hc label`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retire {
    terminal: String,
    keys: Vec<String>,
}

impl Retire {
    fn args(&self) -> Vec<String> {
        let mut args = vec!["label".to_owned(), self.terminal.clone()];
        args.extend(self.keys.iter().map(|key| format!("{key}=")));
        args
    }

    /// Removes the labels (one `hc label`, bounded).
    pub async fn clear(&self, hc: &HcClient) {
        if self.keys.is_empty() {
            return;
        }
        let args = self.args();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let _ = run_hc(hc, &args).await;
    }

    /// Synchronous [`Self::clear`] for `Drop` cleanup paths: waits for `hc` up to the same
    /// bound, so process exit can't overtake it.
    pub fn clear_blocking(&self, hc: &HcClient) {
        if self.keys.is_empty() {
            return;
        }
        let args = self.args();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let _ = run_hc_blocking(hc, &args);
    }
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
    /// This takeover's backup label.
    saved: Retire,
}

async fn hc_get(hc: &HcClient, terminal: &str) -> Option<Vec<u8>> {
    run_hc(hc, &["get", terminal, "--json"]).await
}

/// Runs `hc <args>` and returns its stdout on success, killed after [`HC_GET_TIMEOUT`].
async fn run_hc(hc: &HcClient, args: &[&str]) -> Option<Vec<u8>> {
    let child = tokio::process::Command::new(hc.bin())
        .args(args)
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

/// Writes `previous` back when the root shows `blocked` (the takeover applied) or `previous`
/// itself (the takeover may still be unterminated, so CAN first discards it). Anything else is
/// the agent's newer report and is left alone. Returns whether the backup can be retired.
fn settle(
    pty: &mut File,
    current: &TerminalStatusSnapshot,
    blocked: &ProgramStatus,
    previous: &ProgramStatus,
    restore_report: &str,
) -> bool {
    let applied = current.status.as_ref() == Some(blocked);
    let pending = current.status.as_ref() == Some(previous);
    if !(current.live && (applied || pending)) {
        return true;
    }
    let frame = if applied {
        restore_report.to_owned()
    } else {
        format!("{OSC_CANCEL}{restore_report}")
    };
    // An incomplete restore may still apply: keep the backup for a later settler.
    write_report(pty, &frame) == Written::Complete
}

impl StatusTakeover {
    /// Marks `terminal` as needing the user for request `req_id` when its agent reports
    /// `working` and no other request or takeover is on it. Best-effort; local terminals on
    /// Linux and macOS only.
    pub async fn begin(hc: &HcClient, terminal: &str, req_id: &str) -> Option<Self> {
        if !eligible(terminal) {
            return None;
        }
        let first = parse_terminal_status(&hc_get(hc, terminal).await?)?;
        if !may_take_over(&first, req_id) {
            return None;
        }
        let previous = first.status.clone()?;
        let blocked = blocked_record(&previous);
        let blocked_report = encode_report(&blocked)?;
        let restore_report = encode_report(&previous)?;
        let mut pty = open_terminal_pty(first.pid?)?;

        // Save the replaced record first and require it, so a request that settles leftovers
        // can restore it exactly if this one dies.
        let value = encode_saved(&previous)?;
        let key = status_label(req_id);
        let saved =
            tokio::time::timeout(HC_GET_TIMEOUT, hc.set_label(terminal, &key, &value)).await;
        let retire = Retire {
            terminal: terminal.to_owned(),
            keys: vec![key.clone()],
        };
        if !matches!(saved, Ok(Ok(()))) {
            retire.clear(hc).await;
            return None;
        }
        // Saving took a round trip: write only if nothing changed and no other request got in.
        let second = hc_get(hc, terminal)
            .await
            .and_then(|b| parse_terminal_status(&b));
        let unchanged = second.is_some_and(|s| {
            s.live
                && s.veil_req.as_deref() == Some(req_id)
                && s.status.as_ref() == Some(&previous)
                && s.saved.iter().all(|(k, _)| *k == key)
        });
        if !unchanged || write_report(&mut pty, &blocked_report) == Written::Failed {
            retire.clear(hc).await;
            return None;
        }
        Some(Self {
            terminal: terminal.to_owned(),
            pty,
            previous,
            blocked,
            restore_report,
            saved: retire,
        })
    }

    /// Settles the takeover from `observed` (the output of [`Self::observe`]). While this
    /// takeover's backup is still on the terminal: writes the previous record back if, at this
    /// check, the root shows this takeover or the previous record (see [`settle`]), and returns
    /// the backup to retire unless that restore is uncertain. Once the backup is gone, a healer
    /// has settled this takeover and a later one may own the root, so nothing is written.
    /// This step never awaits, so an owner can keep the takeover until the observation
    /// finished and a cancelled cleanup still has it.
    pub fn finish(mut self, observed: Option<Vec<u8>>) -> Option<Retire> {
        let current = observed.as_deref().and_then(parse_terminal_status)?;
        if !current
            .saved
            .iter()
            .any(|(key, _)| self.saved.keys.contains(key))
        {
            return None;
        }
        settle(
            &mut self.pty,
            &current,
            &self.blocked,
            &self.previous,
            &self.restore_report,
        )
        .then_some(self.saved)
    }

    /// Reads the terminal's current status for [`Self::finish`] (bounded `hc get`).
    pub async fn observe(&self, hc: &HcClient) -> Option<Vec<u8>> {
        hc_get(hc, &self.terminal).await
    }

    /// Restores and retires the takeover (see [`Self::finish`]).
    pub async fn restore(self, hc: &HcClient) {
        let observed = self.observe(hc).await;
        if let Some(retire) = self.finish(observed) {
            retire.clear(hc).await;
        }
    }

    /// Synchronous [`Self::restore`] for `Drop` cleanup paths, bounded like the async one.
    pub fn restore_blocking(self, hc: &HcClient) {
        let observed = run_hc_blocking(hc, &["get", &self.terminal, "--json"]);
        if let Some(retire) = self.finish(observed) {
            retire.clear_blocking(hc);
        }
    }

    /// Settles leftovers of a request that died, for a request that ended without a takeover
    /// of its own, while no other request owns the terminal: a stranded takeover is restored
    /// from its single saved record (or `working` with the agent's `app` if that is missing or
    /// ambiguous), and the stale labels are returned for retirement.
    pub async fn heal(hc: &HcClient, terminal: &str, req_id: &str) -> Option<Retire> {
        if !eligible(terminal) {
            return None;
        }
        Self::heal_from(terminal, req_id, hc_get(hc, terminal).await?)
    }

    /// Synchronous [`Self::heal`] for `Drop` cleanup paths.
    pub fn heal_blocking(hc: &HcClient, terminal: &str, req_id: &str) -> Option<Retire> {
        if !eligible(terminal) {
            return None;
        }
        Self::heal_from(
            terminal,
            req_id,
            run_hc_blocking(hc, &["get", terminal, "--json"])?,
        )
    }

    fn heal_from(terminal: &str, req_id: &str, observed: Vec<u8>) -> Option<Retire> {
        let snapshot = parse_terminal_status(&observed)?;
        if snapshot.saved.is_empty()
            || !snapshot
                .veil_req
                .as_ref()
                .is_none_or(|owner| owner == req_id)
        {
            return None;
        }
        let retire = Retire {
            terminal: terminal.to_owned(),
            keys: snapshot.saved.iter().map(|(key, _)| key.clone()).collect(),
        };
        let Some(current) = snapshot.status.as_ref() else {
            return Some(retire);
        };
        let saved: Vec<ProgramStatus> = snapshot
            .saved
            .iter()
            .filter_map(|(_, value)| decode_saved(value))
            .collect();
        let (blocked, previous) = if is_takeover_record(current) {
            let single = match saved.as_slice() {
                [only] if only.state == "working" && only.app == current.app => only.clone(),
                _ => ProgramStatus {
                    state: "working".to_owned(),
                    app: current.app.clone(),
                    ..ProgramStatus::default()
                },
            };
            (current.clone(), single)
        } else if current.state == "working" && saved.contains(current) {
            // A takeover of this record may still sit unterminated in the relay.
            (blocked_record(current), current.clone())
        } else {
            return Some(retire);
        };
        let restore_report = encode_report(&previous)?;
        let mut pty = snapshot.pid.and_then(open_terminal_pty)?;
        settle(&mut pty, &snapshot, &blocked, &previous, &restore_report).then_some(retire)
    }
}

/// Writes one report in a single non-blocking `write` (never stopped by `SIGTTOU`), so a
/// stalled reader never hangs the request. If only part of the report fits after its OSC began
/// (`ESC ]`), the BEL terminator is appended so the relay and the terminal end the sequence: a
/// report missing more than its terminator lacks a valid `state` and is ignored whole. If the OSC
/// never began, no BEL is written (it would ring): a lone `ESC` is cancelled with CAN, and a
/// lone leading CAN needs nothing.
fn write_report(pty: &mut File, report: &str) -> Written {
    let bytes = report.as_bytes();
    // A restore starts with CAN; the OSC itself starts after it.
    let osc_start = report.find(OSC_PREFIX).unwrap_or(0);
    match write_tty(pty, bytes) {
        Ok(n) if n == bytes.len() => Written::Complete,
        // Only the leading CAN landed: the parser is in ground state, where BEL would ring.
        Ok(n) if n <= osc_start => Written::Failed,
        // Only `ESC` landed: cancel the escape instead of terminating an OSC that never began.
        Ok(n) if n < osc_start + 2 => {
            write_control(pty, OSC_CANCEL);
            Written::Failed
        }
        Ok(n) => {
            let terminated = write_control(pty, OSC_TERMINATOR);
            match (n + OSC_TERMINATOR.len() == bytes.len(), terminated) {
                (true, true) => Written::Complete,
                (true, false) => Written::Uncertain,
                (false, _) => Written::Failed,
            }
        }
        _ => Written::Failed,
    }
}

/// Writes one control byte after a torn report, retrying while the PTY buffer is full for up to
/// one second. Returns whether it was written.
fn write_control(pty: &mut File, control: &str) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while std::time::Instant::now() < deadline {
        match write_tty(pty, control.as_bytes()) {
            Ok(n) if n > 0 => return true,
            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    false
}

#[cfg(unix)]
fn write_tty(pty: &File, bytes: &[u8]) -> std::io::Result<usize> {
    use std::os::fd::AsFd as _;

    crate::os_priv::write_tty_without_stop(pty.as_fd(), bytes)
}

#[cfg(not(unix))]
fn write_tty(mut pty: &File, bytes: &[u8]) -> std::io::Result<usize> {
    use std::io::Write as _;

    pty.write(bytes)
}

/// Runs `hc <args>` from synchronous code and returns its stdout on success. One deadline
/// covers reading the output (non-blocking, no helper thread) and the process exit; on expiry
/// the child is killed and reaped, and the read end is closed even if a descendant still holds
/// the pipe.
#[cfg(unix)]
fn run_hc_blocking(hc: &HcClient, args: &[&str]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;

    let deadline = std::time::Instant::now() + HC_GET_TIMEOUT;
    let mut child = std::process::Command::new(hc.bin())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let read = child.stdout.take().and_then(|mut stdout| {
        crate::os_priv::set_nonblocking(stdout.as_fd()).ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while std::time::Instant::now() < deadline {
            match stdout.read(&mut chunk) {
                Ok(0) => return Some(buf),
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        None
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if read.is_some() && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    status?.success().then_some(read?)
}

/// Synchronous `hc` calls are only used for the Linux/macOS PTY takeover.
#[cfg(not(unix))]
fn run_hc_blocking(_hc: &HcClient, _args: &[&str]) -> Option<Vec<u8>> {
    None
}

/// Opens the PTY of process `pid` for writing. The device must be `pid`'s controlling
/// terminal (for a `herdr-core` terminal's root process, that terminal's own PTY), and every
/// terminal among `pid`'s stdin, stdout, and stderr must be that same device; otherwise the
/// identity is ambiguous and nothing is opened. Each descriptor is reopened through the
/// process's own file (Linux `/proc/<pid>/fd/<n>`), so another devpts instance with the same
/// device number can't be picked up. It must also be a TTY character device owned by the
/// current user. Opened `O_NOCTTY`, so it never becomes our controlling terminal.
#[cfg(unix)]
pub fn open_terminal_pty(pid: u32) -> Option<File> {
    use std::io::IsTerminal as _;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};

    let ctty = crate::os_priv::process_controlling_tty(pid)?;
    let mut chosen: Option<File> = None;
    for fd in 0..=2 {
        let Some(path) = crate::os_priv::process_tty_open_path(pid, fd) else {
            continue;
        };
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
        if !(meta.file_type().is_char_device() && file.is_terminal()) {
            continue;
        }
        if meta.rdev() != ctty || meta.uid() != crate::os_priv::effective_uid() {
            return None;
        }
        if chosen.is_none() {
            chosen = Some(file);
        }
    }
    chosen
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

    fn live(status: Option<ProgramStatus>) -> TerminalStatusSnapshot {
        TerminalStatusSnapshot {
            live: true,
            pid: Some(1),
            status,
            veil_req: None,
            saved: Vec::new(),
        }
    }

    #[test]
    fn parses_hc_get_status_with_decoded_text_and_owner_label() {
        let json = br#"{"address":"t7","state":"live","pid":4242,"labels":{"veil.req":"req_ab","where":"x"},"status":{"app":"claude-code","msg":"1 shell still running","state":"working","progress":40},"status_ms":1}"#;
        let snap = parse_terminal_status(json).unwrap();
        assert!(snap.live);
        assert_eq!(snap.pid, Some(4242));
        assert_eq!(snap.veil_req.as_deref(), Some("req_ab"));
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

    fn owned(status: Option<ProgramStatus>) -> TerminalStatusSnapshot {
        TerminalStatusSnapshot {
            veil_req: Some("req_a".into()),
            ..live(status)
        }
    }

    #[test]
    fn takeover_only_for_a_single_request_on_a_live_working_agent() {
        assert!(!may_take_over(&owned(None), "req_a"), "plain shells");
        for state in ["idle", "blocked", "done", "error"] {
            let mut st = working("codex");
            st.state = state.to_owned();
            assert!(!may_take_over(&owned(Some(st)), "req_a"), "{state}");
        }
        let finished = TerminalStatusSnapshot {
            live: false,
            ..owned(Some(working("codex")))
        };
        assert!(!may_take_over(&finished, "req_a"));
        assert!(
            !may_take_over(&owned(Some(working("codex"))), "req_b"),
            "another request owns the terminal"
        );
        let overlapping = TerminalStatusSnapshot {
            saved: vec![(status_label("req_z"), "x".into())],
            ..owned(Some(working("codex")))
        };
        assert!(
            !may_take_over(&overlapping, "req_a"),
            "another takeover is on the terminal"
        );
        assert!(may_take_over(&owned(Some(working("codex"))), "req_a"));
    }

    #[test]
    fn blocked_report_keeps_agent_app_and_carries_no_request_data() {
        let blocked = blocked_record(&working("antigravity"));
        assert_eq!(
            encode_report(&blocked).unwrap(),
            format!(
                "\x1b]7501;kind=auth:app=antigravity:msg={}:state=blocked\x07",
                STANDARD.encode(BLOCKED_MSG)
            )
        );
        assert!(is_takeover_record(&blocked));
        let agent_own_auth = ProgramStatus {
            msg: Some("Sign in to continue".into()),
            ..blocked
        };
        assert!(
            !is_takeover_record(&agent_own_auth),
            "an agent's own auth dialog is not ours"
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
        assert_eq!(
            decode_saved(&encode_saved(&previous).unwrap()),
            Some(previous.clone())
        );
        assert_eq!(
            encode_report(&previous).unwrap(),
            format!(
                "\x1b]7501;progress=7:app=claude-code:msg={}:title={}:state=working\x07",
                STANDARD.encode("1 shell still running"),
                STANDARD.encode("Fix: auth")
            )
        );
    }

    #[test]
    fn every_truncated_report_lacks_a_valid_state() {
        let reports = [
            encode_report(&blocked_record(&working("claude-code"))).unwrap(),
            encode_report(&ProgramStatus {
                progress: Some(7),
                msg: Some("1 shell still running".into()),
                title: Some("Fix".into()),
                ..working("codex")
            })
            .unwrap(),
        ];
        for report in reports {
            let body = report
                .strip_prefix(OSC_PREFIX)
                .and_then(|r| r.strip_suffix(OSC_TERMINATOR))
                .unwrap();
            for cut in 0..body.len() {
                let state = body[..cut]
                    .split(':')
                    .rev()
                    .find_map(|pair| pair.strip_prefix("state="));
                assert!(
                    !matches!(
                        state,
                        Some("idle" | "working" | "blocked" | "done" | "error")
                    ),
                    "prefix {:?} would apply",
                    &body[..cut]
                );
            }
        }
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
            assert!(encode_report(&bad).is_none());
        }
    }
}
