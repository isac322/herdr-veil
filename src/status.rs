//! Best-effort OSC 7501 "needs you" signal while a dialog waits on the user.
//!
//! Coding agents report their own status to `herdr-core` with OSC 7501 root records, and
//! `herdr-app` raises "Needs you" only from that root record. While a `herdr-veil` dialog is
//! open, the agent is blocked on a tool call but still reports `working`. This module briefly
//! takes over the root record of the requesting terminal:
//!
//! 1. Only when the root currently reports `working`, save that record in the terminal's
//!    request-specific `veil.status.<req_id>` label, confirm the root is unchanged, and write
//!    `blocked` (`kind=auth`, the agent's own `app`, a fixed non-secret message) to the
//!    terminal's PTY.
//! 2. When the request ends and no other `herdr-veil` request owns the terminal (`veil.req`),
//!    write the saved record back if, at that check, the root still shows the takeover, then
//!    retire the saved record. `herdr-core` offers no compare-and-set, so a report the agent makes
//!    between that check and the write is overwritten (see `docs/ARCHITECTURE.md`).
//!
//! A request that finds another request's takeover adopts it (and its backups), and a request
//! that ends without owning a takeover settles one nobody owns anymore, so "Needs you" ends with
//! the last request.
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

/// The saved records on `snapshot` that a takeover by its agent can have replaced: `working`,
/// the same `app`, and representable as a report.
fn saved_records<'a>(
    snapshot: &'a TerminalStatusSnapshot,
    app: Option<&'a String>,
) -> impl Iterator<Item = ProgramStatus> + 'a {
    snapshot
        .saved
        .iter()
        .filter_map(|(_, value)| decode_saved(value))
        .filter(move |saved| {
            saved.state == "working" && saved.app.as_ref() == app && encode_report(saved).is_some()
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

/// What [`StatusTakeover::begin`] does for a terminal snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakeoverPlan {
    /// The record the root shows while the dialog is open.
    pub blocked: ProgramStatus,
    /// The record written back at the end.
    pub previous: ProgramStatus,
    /// Report to write now; `None` when adopting another request's takeover.
    pub blocked_report: Option<String>,
    pub restore_report: String,
}

fn is_takeover_record(status: &ProgramStatus) -> bool {
    status.state == "blocked"
        && status.kind.as_deref() == Some("auth")
        && status.msg.as_deref() == Some(BLOCKED_MSG)
        && status.title.is_none()
        && status.progress.is_none()
}

/// Plans a takeover when `snapshot` is a live terminal whose agent reports `working`, or
/// adopts the takeover of another `herdr-veil` request on it (restoring the record saved in
/// `veil.status`, else `working` with the agent's `app`); `None` otherwise (shells and agents
/// that are idle, done, or blocked on their own dialog).
pub fn plan_takeover(snapshot: &TerminalStatusSnapshot) -> Option<TakeoverPlan> {
    if !snapshot.live {
        return None;
    }
    let current = snapshot.status.as_ref()?;
    if is_takeover_record(current) {
        let fallback = ProgramStatus {
            state: "working".to_owned(),
            app: current.app.clone(),
            ..ProgramStatus::default()
        };
        // Restore a saved record only when every candidate agrees; otherwise the original is
        // ambiguous and only `working` with the agent's `app` is certain.
        let mut candidates = saved_records(snapshot, current.app.as_ref());
        let previous = match candidates.next() {
            Some(first) if candidates.all(|other| other == first) => first,
            _ => fallback,
        };
        return Some(TakeoverPlan {
            restore_report: encode_report(&previous)?,
            blocked: current.clone(),
            previous,
            blocked_report: None,
        });
    }
    if current.state != "working" {
        return None;
    }
    let blocked = blocked_record(current);
    Some(TakeoverPlan {
        blocked_report: Some(encode_report(&blocked)?),
        restore_report: encode_report(current)?,
        blocked,
        previous: current.clone(),
    })
}

/// Whether `terminal` can carry a takeover from this host: a local terminal on Linux or macOS.
fn eligible(terminal: &str) -> bool {
    cfg!(any(target_os = "linux", target_os = "macos"))
        && parse_terminal_address(terminal).is_ok_and(|addr| addr.machine.is_none())
}

fn owner_free(snapshot: &TerminalStatusSnapshot, req_id: &str) -> bool {
    snapshot
        .veil_req
        .as_ref()
        .is_none_or(|owner| owner == req_id)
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

/// `veil.status.<req_id>` backup labels to retire, removed together in one bounded `hc label`.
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

fn retire_all(terminal: &str, snapshot: &TerminalStatusSnapshot) -> Retire {
    Retire {
        terminal: terminal.to_owned(),
        keys: snapshot.saved.iter().map(|(key, _)| key.clone()).collect(),
    }
}

/// An active takeover of a terminal's OSC 7501 root record.
///
/// The PTY stays open until the restore, so both reports land in order on the same terminal.
#[derive(Debug)]
pub struct StatusTakeover {
    terminal: String,
    req_id: String,
    pty: File,
    previous: ProgramStatus,
    blocked: ProgramStatus,
    restore_report: String,
    /// The backup labels this takeover is responsible for retiring.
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

impl StatusTakeover {
    fn from_plan(
        terminal: &str,
        req_id: &str,
        pty: File,
        plan: TakeoverPlan,
        saved: Retire,
    ) -> Self {
        Self {
            terminal: terminal.to_owned(),
            req_id: req_id.to_owned(),
            pty,
            previous: plan.previous,
            blocked: plan.blocked,
            restore_report: plan.restore_report,
            saved,
        }
    }

    /// Marks `terminal` as needing the user for request `req_id` when its agent reports
    /// `working`, or adopts another request's takeover. Best-effort; local terminals on Linux
    /// and macOS only.
    pub async fn begin(hc: &HcClient, terminal: &str, req_id: &str) -> Option<Self> {
        if !eligible(terminal) {
            return None;
        }
        let first = parse_terminal_status(&hc_get(hc, terminal).await?)?;
        let plan = plan_takeover(&first)?;
        let mut pty = open_terminal_pty(first.pid?)?;
        let Some(report) = plan.blocked_report.clone() else {
            // Adopting: take over responsibility for the earlier requests' saved records.
            let saved = retire_all(terminal, &first);
            return Some(Self::from_plan(terminal, req_id, pty, plan, saved));
        };
        // Save the replaced record under this request's own key first and require it, so an
        // adopter or healer can always restore it exactly and no other request can erase it.
        let value = encode_saved(&plan.previous)?;
        let key = status_label(req_id);
        let saved =
            tokio::time::timeout(HC_GET_TIMEOUT, hc.set_label(terminal, &key, &value)).await;
        let retire = Retire {
            terminal: terminal.to_owned(),
            keys: vec![key],
        };
        if !matches!(saved, Ok(Ok(()))) {
            retire.clear(hc).await;
            return None;
        }
        // Saving took a round trip: write only if the root and the owner are still as planned.
        let second = hc_get(hc, terminal)
            .await
            .and_then(|b| parse_terminal_status(&b));
        let unchanged = second.is_some_and(|s| {
            s.live && owner_free(&s, req_id) && s.status.as_ref() == Some(&plan.previous)
        });
        if !unchanged || write_report(&mut pty, &report) == Written::Failed {
            retire.clear(hc).await;
            return None;
        }
        // Backups already on the terminal predate this takeover; it settles them with its own.
        let mut settles = retire_all(terminal, &first);
        settles.keys.extend(retire.keys);
        Some(Self::from_plan(terminal, req_id, pty, plan, settles))
    }

    /// Settles the takeover from `observed` (the output of [`Self::observe`]). When no other
    /// request owns the terminal: writes the previous record back if, at this check, the root
    /// shows the record written by [`Self::begin`] or the previous record itself (`herdr-core`
    /// may not have parsed the takeover yet, so CAN first discards it; rewriting an identical
    /// record changes nothing), and retires this takeover's backups unless that restore is
    /// uncertain. A backup that appeared after [`Self::begin`] may mean a newer takeover owns
    /// the root, so nothing is written or retired. When another request owns the
    /// terminal, it has adopted the takeover and its backups, so nothing changes.
    ///
    /// This step never awaits, so an owner can keep the takeover until the observation finished
    /// and a cancelled cleanup still has it.
    pub fn finish(mut self, observed: Option<Vec<u8>>) -> Option<Retire> {
        let current = observed.as_deref().and_then(parse_terminal_status)?;
        if !owner_free(&current, &self.req_id) {
            return None;
        }
        // A backup that appeared after this takeover began may belong to a newer takeover of the
        // same terminal. Leave the root and every backup to whoever settles last (that takeover,
        // or a healer), so the exact record that applies is never lost.
        let superseded = current
            .saved
            .iter()
            .any(|(key, _)| !self.saved.keys.contains(key));
        if superseded {
            return None;
        }
        let applied = current.status.as_ref() == Some(&self.blocked);
        let pending = current.status.as_ref() == Some(&self.previous);
        if current.live && (applied || pending) {
            // While the takeover may still be unterminated, discard it before restoring.
            let frame = if applied {
                self.restore_report.clone()
            } else {
                format!("{OSC_CANCEL}{}", self.restore_report)
            };
            if write_report(&mut self.pty, &frame) != Written::Complete {
                // The restore may still be pending or failed: keep the backups for a healer.
                return None;
            }
        }
        Some(self.saved)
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

    /// For a request that ended without owning a takeover, when no other request owns the
    /// terminal: restores a `herdr-veil` takeover nobody owns anymore from its saved record, and
    /// returns the backups to retire. A root that equals a saved record may hide a takeover the
    /// relay still buffers, so it is restored the same way (rewriting an identical record changes
    /// nothing and ends any pending report) before its backup is retired. This closes the
    /// handoffs where an earlier request skipped its restore because this request's label was
    /// set at the time, or a request stopped between saving its record and writing `blocked`.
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
        if !owner_free(&snapshot, req_id) {
            return None;
        }
        let retire = retire_all(terminal, &snapshot);
        let Some(current) = snapshot.status.clone() else {
            return Some(retire);
        };
        let restore = if is_takeover_record(&current) {
            plan_takeover(&snapshot)
        } else if current.state == "working"
            && saved_records(&snapshot, current.app.as_ref()).any(|saved| saved == current)
        {
            // Possibly a takeover still pending in the relay: settle it on the saved record.
            encode_report(&current).map(|restore_report| TakeoverPlan {
                blocked: blocked_record(&current),
                previous: current.clone(),
                blocked_report: None,
                restore_report,
            })
        } else {
            None
        };
        let Some(plan) = restore else {
            return Some(retire);
        };
        let pty = snapshot.pid.and_then(open_terminal_pty)?;
        Self::from_plan(terminal, req_id, pty, plan, retire).finish(Some(observed))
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

    #[test]
    fn takeover_only_for_live_working_agents() {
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
        let plan = plan_takeover(&live(Some(working("antigravity")))).unwrap();
        assert_eq!(plan.blocked.app.as_deref(), Some("antigravity"));
        assert_eq!(
            plan.blocked_report.as_deref(),
            Some(
                format!(
                    "\x1b]7501;kind=auth:app=antigravity:msg={}:state=blocked\x07",
                    STANDARD.encode(BLOCKED_MSG)
                )
                .as_str()
            )
        );
    }

    #[test]
    fn adopts_another_requests_takeover_without_writing() {
        let theirs = blocked_record(&working("omp"));
        let plan = plan_takeover(&live(Some(theirs.clone()))).unwrap();
        assert_eq!(plan.blocked_report, None);
        assert_eq!(plan.blocked, theirs);
        assert_eq!(plan.restore_report, "\x1b]7501;app=omp:state=working\x07");

        let agent_own_auth = ProgramStatus {
            msg: Some("Sign in to continue".into()),
            ..theirs
        };
        assert!(
            plan_takeover(&live(Some(agent_own_auth))).is_none(),
            "an agent's own auth dialog is not ours to adopt"
        );
    }

    #[test]
    fn adoption_restores_the_exact_record_saved_by_the_first_request() {
        let original = ProgramStatus {
            msg: Some("1 shell still running".into()),
            progress: Some(40),
            ..working("claude-code")
        };
        let snapshot = TerminalStatusSnapshot {
            saved: vec![(status_label("req_a"), encode_saved(&original).unwrap())],
            ..live(Some(blocked_record(&original)))
        };
        let plan = plan_takeover(&snapshot).unwrap();
        assert_eq!(plan.previous, original);
        assert_eq!(plan.restore_report, encode_report(&original).unwrap());

        let other_agent = TerminalStatusSnapshot {
            saved: vec![(
                status_label("req_a"),
                encode_saved(&working("codex")).unwrap(),
            )],
            ..live(Some(blocked_record(&original)))
        };
        assert_eq!(
            plan_takeover(&other_agent).unwrap().previous,
            working("claude-code"),
            "a saved record from another agent is not trusted"
        );
    }

    #[test]
    fn adoption_falls_back_when_saved_records_disagree() {
        let older = ProgramStatus {
            msg: Some("old".into()),
            ..working("codex")
        };
        let newer = ProgramStatus {
            msg: Some("new".into()),
            ..working("codex")
        };
        let snapshot = TerminalStatusSnapshot {
            saved: vec![
                (status_label("req_a"), encode_saved(&older).unwrap()),
                (status_label("req_b"), encode_saved(&newer).unwrap()),
            ],
            ..live(Some(blocked_record(&newer)))
        };
        assert_eq!(
            plan_takeover(&snapshot).unwrap().previous,
            working("codex"),
            "an ambiguous original is never restored as if it were certain"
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
        let plan = plan_takeover(&live(Some(previous))).unwrap();
        assert_eq!(
            plan.restore_report,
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
            assert!(plan_takeover(&live(Some(bad))).is_none());
        }
    }
}
