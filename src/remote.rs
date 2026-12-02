//! `herdr-core` (`hc`) signaling, event/snapshot parsing, and stdin-pipe delivery bridge.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::HashSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, BufReader,
};
use tokio::process::Command;
use zeroize::{Zeroize, Zeroizing};

use crate::ipc::{self, IpcError, MAX_IPC_MESSAGE_BYTES};
use crate::protocol::{DeliverMessage, DeliveryOutcome, ProtocolError, is_valid_req_id};

/// Terminal label key used to announce pending secret requests across `hc` machines.
pub const VEIL_REQUEST_LABEL: &str = "veil.req";

/// Environment variable overriding the `hc` CLI binary path (useful for tests).
pub const HC_BIN_ENV: &str = "HERDR_VEIL_HC_BIN";

/// Environment variable set by `herdr-core` identifying the current terminal address.
pub const HC_TERMINAL_ID_ENV: &str = "HC_TERMINAL_ID";

/// Errors produced by `hc` CLI interactions, event parsing, or secret delivery.
#[derive(Debug, Error)]
pub enum RemoteError {
    #[error("invalid terminal address '{0}'")]
    InvalidAddress(String),
    #[error("invalid hc event JSON: {0}")]
    InvalidEventJson(String),
    #[error("empty command argv for hc exec")]
    EmptyCommand,
    #[error("empty fields in submit delivery payload")]
    EmptyFields,
    #[error("delivered payload exceeds {MAX_IPC_MESSAGE_BYTES} byte limit")]
    PayloadTooLarge,
    #[error("delivered req_id does not match target req_id")]
    RequestIdMismatch,
    #[error("hc command '{command}' failed (status={status:?}): {stderr}")]
    CommandFailed {
        command: String,
        status: Option<i32>,
        stderr: String,
    },
    #[error("remote delivery failed: {0}")]
    DeliveryFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Ipc(#[from] IpcError),
}

/// Parsed `herdr-core` terminal address (`t5m` or `machine/t7`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TerminalAddress {
    pub machine: Option<String>,
    pub terminal: String,
}

impl TerminalAddress {
    /// Returns the canonical wire string (`t5m` or `machine/t7`).
    pub fn to_wire(&self) -> String {
        match &self.machine {
            Some(machine) => format!("{machine}/{}", self.terminal),
            None => self.terminal.clone(),
        }
    }
}

impl fmt::Display for TerminalAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.machine {
            Some(machine) => write!(f, "{machine}/{}", self.terminal),
            None => write!(f, "{}", self.terminal),
        }
    }
}

/// Splits a terminal address into optional machine name and local terminal ID.
pub fn parse_terminal_address(raw: &str) -> Result<TerminalAddress, RemoteError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(RemoteError::InvalidAddress(raw.to_owned()));
    }
    if let Some((machine, terminal)) = raw.rsplit_once('/') {
        if machine.is_empty()
            || machine.contains('/')
            || machine.starts_with('-')
            || terminal.is_empty()
            || terminal.starts_with('-')
        {
            return Err(RemoteError::InvalidAddress(raw.to_owned()));
        }
        Ok(TerminalAddress {
            machine: Some(machine.to_owned()),
            terminal: terminal.to_owned(),
        })
    } else {
        if raw.starts_with('-') {
            return Err(RemoteError::InvalidAddress(raw.to_owned()));
        }
        Ok(TerminalAddress {
            machine: None,
            terminal: raw.to_owned(),
        })
    }
}

/// Terminal entry embedded in `hc events --json` `SubscribeResult` and `missed` snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HcTerminalSnapshot {
    pub address: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Typed event parsed from one JSON line of `hc events --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HcEvent {
    Snapshot {
        seq: u64,
        terminals: Vec<HcTerminalSnapshot>,
    },
    Labels {
        seq: u64,
        terminal: String,
        labels: BTreeMap<String, String>,
    },
    TerminalCreated {
        seq: u64,
        terminal: String,
        labels: BTreeMap<String, String>,
    },
    TerminalEnded {
        seq: u64,
        terminal: String,
        kind: String,
    },
    Missed {
        seq: Option<u64>,
        terminals: Option<Vec<HcTerminalSnapshot>>,
    },
    Heartbeat,
    Other {
        seq: Option<u64>,
        event_type: String,
    },
}

#[derive(Debug, Deserialize)]
struct SubscribeSnapshotWire {
    seq: u64,
    terminals: Vec<HcTerminalSnapshot>,
}

/// Parses a single JSON line emitted by `hc events --json`.
pub fn parse_hc_event_line(line: &str) -> Result<Option<HcEvent>, RemoteError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let value: Value = serde_json::from_str(trimmed)
        .map_err(|err| RemoteError::InvalidEventJson(err.to_string()))?;
    let obj = value
        .as_object()
        .ok_or_else(|| RemoteError::InvalidEventJson("expected JSON object".into()))?;

    if obj.contains_key("terminals") && !obj.contains_key("method") {
        let snap: SubscribeSnapshotWire = serde_json::from_value(value)
            .map_err(|err| RemoteError::InvalidEventJson(err.to_string()))?;
        return Ok(Some(HcEvent::Snapshot {
            seq: snap.seq,
            terminals: snap.terminals,
        }));
    }

    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| RemoteError::InvalidEventJson("missing 'method' or 'terminals'".into()))?;

    match method {
        "heartbeat" => Ok(Some(HcEvent::Heartbeat)),
        "missed" => {
            let params = obj.get("params");
            let seq = params.and_then(|p| p.get("seq")).and_then(Value::as_u64);
            let terminals = match params.and_then(|p| p.get("terminals")) {
                Some(v) if !v.is_null() => Some(
                    serde_json::from_value::<Vec<HcTerminalSnapshot>>(v.clone())
                        .map_err(|err| RemoteError::InvalidEventJson(err.to_string()))?,
                ),
                _ => None,
            };
            Ok(Some(HcEvent::Missed { seq, terminals }))
        }
        "event" => {
            let params = obj
                .get("params")
                .and_then(Value::as_object)
                .ok_or_else(|| RemoteError::InvalidEventJson("missing event params".into()))?;
            let event_type = params
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(|| RemoteError::InvalidEventJson("missing params.type".into()))?;
            let seq = params.get("seq").and_then(Value::as_u64);
            let data = params.get("data");

            match event_type {
                "labels" => {
                    let seq = seq.ok_or_else(|| {
                        RemoteError::InvalidEventJson("labels event missing seq".into())
                    })?;
                    let terminal = params
                        .get("terminal")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            RemoteError::InvalidEventJson("labels event missing terminal".into())
                        })?
                        .to_owned();
                    let labels = match data.and_then(|d| d.get("labels")) {
                        Some(v) => serde_json::from_value::<BTreeMap<String, String>>(v.clone())
                            .map_err(|err| RemoteError::InvalidEventJson(err.to_string()))?,
                        None => BTreeMap::new(),
                    };
                    Ok(Some(HcEvent::Labels {
                        seq,
                        terminal,
                        labels,
                    }))
                }
                "created" => {
                    let seq = seq.ok_or_else(|| {
                        RemoteError::InvalidEventJson("created event missing seq".into())
                    })?;
                    let terminal = params
                        .get("terminal")
                        .and_then(Value::as_str)
                        .or_else(|| {
                            data.and_then(|d| d.get("terminal"))
                                .and_then(|t| t.get("address"))
                                .and_then(Value::as_str)
                        })
                        .ok_or_else(|| {
                            RemoteError::InvalidEventJson("created event missing terminal".into())
                        })?
                        .to_owned();
                    let labels_val = data
                        .and_then(|d| d.get("terminal"))
                        .and_then(|t| t.get("labels"))
                        .or_else(|| data.and_then(|d| d.get("labels")));
                    let labels = match labels_val {
                        Some(v) => serde_json::from_value::<BTreeMap<String, String>>(v.clone())
                            .map_err(|err| RemoteError::InvalidEventJson(err.to_string()))?,
                        None => BTreeMap::new(),
                    };
                    Ok(Some(HcEvent::TerminalCreated {
                        seq,
                        terminal,
                        labels,
                    }))
                }
                "removed" | "finished" => {
                    let seq = seq.ok_or_else(|| {
                        RemoteError::InvalidEventJson("ended event missing seq".into())
                    })?;
                    let terminal = params
                        .get("terminal")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            RemoteError::InvalidEventJson("ended event missing terminal".into())
                        })?
                        .to_owned();
                    Ok(Some(HcEvent::TerminalEnded {
                        seq,
                        terminal,
                        kind: event_type.to_owned(),
                    }))
                }
                "missed" => {
                    let terminals = match data
                        .and_then(|d| d.get("terminals"))
                        .or_else(|| params.get("terminals"))
                    {
                        Some(v) if !v.is_null() => Some(
                            serde_json::from_value::<Vec<HcTerminalSnapshot>>(v.clone())
                                .map_err(|err| RemoteError::InvalidEventJson(err.to_string()))?,
                        ),
                        _ => None,
                    };
                    Ok(Some(HcEvent::Missed { seq, terminals }))
                }
                other => Ok(Some(HcEvent::Other {
                    seq,
                    event_type: other.to_owned(),
                })),
            }
        }
        other => {
            let seq = obj
                .get("params")
                .and_then(|p| p.get("seq"))
                .and_then(Value::as_u64);
            Ok(Some(HcEvent::Other {
                seq,
                event_type: other.to_owned(),
            }))
        }
    }
}

/// High-level `veil.req` state transitions emitted by [`VeilLabelTracker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VeilSignal {
    Requested {
        address: TerminalAddress,
        req_id: String,
    },
    Cleared {
        address: TerminalAddress,
        req_id: String,
        replaced: bool,
    },
}

/// Stateful tracker that reconciles `hc events --json` snapshots, `missed` resyncs,
/// and `labels` events into [`VeilSignal`] transitions while honoring sequence floors.
#[derive(Debug, Default)]
pub struct VeilLabelTracker {
    min_seq: Option<u64>,
    active: BTreeMap<String, String>,
}

impl VeilLabelTracker {
    /// Creates an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets the sequence floor across an `hc events --json` stream reconnect while
    /// retaining previously active requests so the next `Snapshot` can detect disappeared labels.
    pub fn reset_seq_for_reconnect(&mut self) {
        self.min_seq = None;
    }

    /// Returns currently tracked `(terminal_address, req_id)` entries.
    pub fn active_requests(&self) -> &BTreeMap<String, String> {
        &self.active
    }

    fn apply_labels_state(
        &mut self,
        terminal: &str,
        labels: &BTreeMap<String, String>,
    ) -> Vec<VeilSignal> {
        let Ok(address) = parse_terminal_address(terminal) else {
            return Vec::new();
        };
        let next_req = labels
            .get(VEIL_REQUEST_LABEL)
            .filter(|id| is_valid_req_id(id))
            .cloned();

        let mut signals = Vec::new();
        match (self.active.get(terminal).cloned(), next_req) {
            (Some(prev), Some(next)) if prev == next => {}
            (Some(prev), Some(next)) => {
                signals.push(VeilSignal::Cleared {
                    address: address.clone(),
                    req_id: prev,
                    replaced: true,
                });
                self.active.insert(terminal.to_owned(), next.clone());
                signals.push(VeilSignal::Requested {
                    address,
                    req_id: next,
                });
            }
            (None, Some(next)) => {
                self.active.insert(terminal.to_owned(), next.clone());
                signals.push(VeilSignal::Requested {
                    address,
                    req_id: next,
                });
            }
            (Some(prev), None) => {
                self.active.remove(terminal);
                signals.push(VeilSignal::Cleared {
                    address,
                    req_id: prev,
                    replaced: false,
                });
            }
            (None, None) => {}
        }
        signals
    }

    fn reconcile_snapshot(
        &mut self,
        seq: Option<u64>,
        terminals: &[HcTerminalSnapshot],
    ) -> Vec<VeilSignal> {
        if let Some(s) = seq {
            self.min_seq = Some(self.min_seq.map_or(s, |cur| cur.max(s)));
        }

        let mut next_active = BTreeMap::new();
        for term in terminals {
            if parse_terminal_address(&term.address).is_ok()
                && let Some(req_id) = term.labels.get(VEIL_REQUEST_LABEL)
                && is_valid_req_id(req_id)
            {
                next_active.insert(term.address.clone(), req_id.clone());
            }
        }

        let mut signals = Vec::new();
        for (term, prev_req) in &self.active {
            if next_active.get(term) != Some(prev_req)
                && let Ok(address) = parse_terminal_address(term)
            {
                signals.push(VeilSignal::Cleared {
                    address,
                    req_id: prev_req.clone(),
                    replaced: next_active.contains_key(term),
                });
            }
        }
        for (term, new_req) in &next_active {
            if self.active.get(term) != Some(new_req)
                && let Ok(address) = parse_terminal_address(term)
            {
                signals.push(VeilSignal::Requested {
                    address,
                    req_id: new_req.clone(),
                });
            }
        }

        self.active = next_active;
        signals
    }

    /// Processes a single parsed [`HcEvent`] and emits resulting [`VeilSignal`] transitions.
    pub fn apply(&mut self, event: &HcEvent) -> Vec<VeilSignal> {
        match event {
            HcEvent::Snapshot { seq, terminals } => self.reconcile_snapshot(Some(*seq), terminals),
            HcEvent::Missed { seq, terminals } => {
                if let Some(terms) = terminals {
                    self.reconcile_snapshot(*seq, terms)
                } else {
                    if let Some(s) = seq {
                        self.min_seq = Some(self.min_seq.map_or(*s, |cur| cur.max(*s)));
                    }
                    Vec::new()
                }
            }
            HcEvent::Labels {
                seq,
                terminal,
                labels,
            }
            | HcEvent::TerminalCreated {
                seq,
                terminal,
                labels,
            } => {
                if self.min_seq.is_some_and(|min| *seq <= min) {
                    return Vec::new();
                }
                self.apply_labels_state(terminal, labels)
            }
            HcEvent::TerminalEnded { seq, terminal, .. } => {
                if self.min_seq.is_some_and(|min| *seq <= min) {
                    return Vec::new();
                }
                let Some(prev) = self.active.remove(terminal) else {
                    return Vec::new();
                };
                match parse_terminal_address(terminal) {
                    Ok(address) => vec![VeilSignal::Cleared {
                        address,
                        req_id: prev,
                        replaced: false,
                    }],
                    Err(_) => Vec::new(),
                }
            }
            HcEvent::Heartbeat | HcEvent::Other { .. } => Vec::new(),
        }
    }
}

/// Minimal terminal identity/PID record parsed from `hc ls --json`,
/// `hc events --json` snapshots, or `hc get --json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalPidInfo {
    pub address: String,
    pub state: Option<String>,
    pub pid: Option<u32>,
    pub foreground_pid: Option<u32>,
}

fn parse_one_terminal_pid(obj: &serde_json::Map<String, Value>) -> Option<TerminalPidInfo> {
    let address = obj.get("address").and_then(Value::as_str)?.to_owned();
    let state = obj.get("state").and_then(Value::as_str).map(str::to_owned);
    let pid = obj
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let foreground_pid = obj
        .get("foreground")
        .and_then(Value::as_object)
        .and_then(|fg| fg.get("pid"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    Some(TerminalPidInfo {
        address,
        state,
        pid,
        foreground_pid,
    })
}

/// Parses terminal PID descriptors from `hc ls --json`, `hc events --json` snapshots,
/// bare arrays, or `hc get <terminal> --json`.
pub fn parse_terminals_pid_json(bytes: &[u8]) -> Result<Vec<TerminalPidInfo>, RemoteError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|err| RemoteError::InvalidEventJson(err.to_string()))?;
    match value {
        Value::Array(items) => Ok(items
            .iter()
            .filter_map(Value::as_object)
            .filter_map(parse_one_terminal_pid)
            .collect()),
        Value::Object(ref obj) => {
            if let Some(terms) = obj.get("terminals").and_then(Value::as_array) {
                Ok(terms
                    .iter()
                    .filter_map(Value::as_object)
                    .filter_map(parse_one_terminal_pid)
                    .collect())
            } else if let Some(single) = parse_one_terminal_pid(obj) {
                Ok(vec![single])
            } else {
                Err(RemoteError::InvalidEventJson(
                    "expected `terminals` array or terminal object".into(),
                ))
            }
        }
        _ => Err(RemoteError::InvalidEventJson(
            "expected JSON array or object".into(),
        )),
    }
}

/// Selects the best matching local terminal for an ordered ancestor PID list
/// (closest ancestor first), preferring `live` terminals.
pub fn match_terminal_by_ancestor_pids(
    terminals: &[TerminalPidInfo],
    ancestors: &[u32],
) -> Option<String> {
    let mut best: Option<(u8, usize, &str)> = None;
    for term in terminals {
        if term.address.contains('/') {
            continue;
        }
        let rank = [term.foreground_pid, term.pid]
            .into_iter()
            .flatten()
            .filter_map(|tpid| ancestors.iter().position(|&anc| anc == tpid))
            .min();
        let Some(anc_idx) = rank else {
            continue;
        };
        let state_tier = if term.state.as_deref() == Some("live") {
            0u8
        } else {
            1u8
        };
        let candidate = (state_tier, anc_idx, term.address.as_str());
        if best.is_none_or(|cur| candidate < cur) {
            best = Some(candidate);
        }
    }
    best.map(|(_, _, addr)| addr.to_owned())
}

#[cfg(target_os = "linux")]
fn read_ppid_proc(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let rest = stat.get(rparen + 1..)?.trim_start();
    // Fields after `(comm)`: state ppid ...
    let ppid_str = rest.split_whitespace().nth(1)?;
    ppid_str.parse::<u32>().ok()
}

/// Parses `ps -axo pid=,ppid=` output into a `pid -> ppid` map.
pub fn parse_ps_ppid_table(stdout: &str) -> BTreeMap<u32, u32> {
    let mut table = BTreeMap::new();
    for line in stdout.lines() {
        let mut cols = line.split_whitespace();
        if let (Some(p_str), Some(pp_str)) = (cols.next(), cols.next())
            && let (Ok(p), Ok(pp)) = (p_str.parse::<u32>(), pp_str.parse::<u32>())
        {
            table.insert(p, pp);
        }
    }
    table
}

#[cfg(all(unix, not(target_os = "linux")))]
fn load_ppid_snapshot() -> BTreeMap<u32, u32> {
    let ps_bin = if cfg!(target_os = "macos") {
        "/bin/ps"
    } else {
        "ps"
    };
    let Ok(out) = std::process::Command::new(ps_bin)
        .args(["-axo", "pid=,ppid="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return BTreeMap::new();
    };
    if !out.status.success() {
        return BTreeMap::new();
    }
    parse_ps_ppid_table(&String::from_utf8_lossy(&out.stdout))
}

/// Collects the current process PID and its ancestor PIDs up to PID 1.
pub fn collect_ancestor_pids() -> Vec<u32> {
    let mut ancestors = Vec::new();

    #[cfg(target_os = "linux")]
    {
        let mut seen = HashSet::new();
        let mut pid = std::process::id();
        for _ in 0..64 {
            if pid == 0 || !seen.insert(pid) {
                break;
            }
            ancestors.push(pid);
            if pid == 1 {
                break;
            }
            let Some(ppid) = read_ppid_proc(pid) else {
                break;
            };
            if ppid <= 1 || ppid == pid {
                break;
            }
            pid = ppid;
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let snapshot = load_ppid_snapshot();
        let mut seen = HashSet::new();
        let mut pid = std::process::id();
        for _ in 0..64 {
            if pid == 0 || !seen.insert(pid) {
                break;
            }
            ancestors.push(pid);
            if pid == 1 {
                break;
            }
            let Some(&ppid) = snapshot.get(&pid) else {
                break;
            };
            if ppid <= 1 || ppid == pid {
                break;
            }
            pid = ppid;
        }
    }

    #[cfg(not(unix))]
    {
        ancestors.push(std::process::id());
    }

    ancestors
}

/// Extracts `(agent, cwd)` from `hc get <terminal> --json` output, normalizing known
/// coding-agent names while ignoring plain interactive shells.
pub fn parse_terminal_context_json(bytes: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let val: Value = serde_json::from_slice(bytes).ok()?;
    let obj = val.as_object()?;

    let raw_agent = obj
        .get("labels")
        .and_then(Value::as_object)
        .and_then(|l| l.get("t3.agent"))
        .and_then(Value::as_str)
        .or_else(|| obj.get("agent").and_then(Value::as_str))
        .or_else(|| {
            obj.get("foreground")
                .and_then(Value::as_object)
                .and_then(|fg| fg.get("name"))
                .and_then(Value::as_str)
        });
    let agent = raw_agent.and_then(crate::askpass::normalize_agent_name);

    let cwd = obj
        .get("foreground")
        .and_then(Value::as_object)
        .and_then(|fg| fg.get("cwd"))
        .and_then(Value::as_str)
        .or_else(|| obj.get("cwd").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Some((agent, cwd))
}

fn resolve_hc_binary() -> PathBuf {
    if let Some(path) = std::env::var_os(HC_BIN_ENV)
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        let exe_name = if cfg!(windows) { "hc.exe" } else { "hc" };
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(exe_name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    #[cfg(unix)]
    {
        let mut candidates: Vec<PathBuf> = vec![
            PathBuf::from("/run/current-system/sw/bin/hc"),
            PathBuf::from("/opt/homebrew/bin/hc"),
            PathBuf::from("/usr/local/bin/hc"),
        ];
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let h = PathBuf::from(home);
            candidates.push(h.join(".nix-profile/bin/hc"));
            candidates.push(h.join(".local/bin/hc"));
        }
        if let Some(user) = std::env::var_os("USER")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("SUDO_USER").filter(|v| !v.is_empty()))
        {
            candidates.push(PathBuf::from(format!(
                "/etc/profiles/per-user/{}/bin/hc",
                user.to_string_lossy()
            )));
        }
        for cand in candidates {
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from("hc")
}

const HC_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const HC_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

async fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    label: &str,
) -> Result<std::process::Output, RemoteError> {
    cmd.kill_on_drop(true);
    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(res) => res.map_err(RemoteError::Io),
        Err(_) => Err(RemoteError::CommandFailed {
            command: label.to_owned(),
            status: None,
            stderr: format!("timed out after {}s", timeout.as_secs()),
        }),
    }
}

/// Thin wrapper around the `hc` (`herdr-core`) CLI.
#[derive(Debug, Clone)]
pub struct HcClient {
    bin: PathBuf,
}

impl HcClient {
    /// Creates a client invoking the provided `hc` executable path or command name.
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    /// Resolves the `hc` binary from `HERDR_VEIL_HC_BIN`, `PATH`, or standard Nix/Homebrew directories.
    pub fn from_env() -> Self {
        Self::new(resolve_hc_binary())
    }

    /// Returns `$HC_TERMINAL_ID` when running inside a `herdr-core` terminal.
    pub fn current_terminal_id() -> Option<String> {
        std::env::var(HC_TERMINAL_ID_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
    }

    /// Resolves the current terminal ID from `$HC_TERMINAL_ID`, falling back to
    /// walking ancestor PIDs against `hc` terminal metadata when stripped by a harness.
    pub async fn resolve_terminal_id(&self) -> Option<String> {
        if let Some(id) = Self::current_terminal_id() {
            return Some(id);
        }
        let ancestors = tokio::task::spawn_blocking(collect_ancestor_pids)
            .await
            .ok()?;
        self.resolve_terminal_id_for_ancestors(&ancestors).await
    }

    /// Resolves a local terminal matching `ancestors` via `hc ls --json`,
    /// `hc events --json` initial snapshot, or `hc get <addr> --json`.
    pub async fn resolve_terminal_id_for_ancestors(&self, ancestors: &[u32]) -> Option<String> {
        if ancestors.is_empty() {
            return None;
        }

        let mut ls_live_addrs: Vec<String> = Vec::new();
        let mut ls_cmd = Command::new(&self.bin);
        ls_cmd.args(["ls", "--json"]).stdin(Stdio::null());
        if let Ok(out) = run_command_with_timeout(ls_cmd, HC_QUERY_TIMEOUT, "hc ls --json").await
            && out.status.success()
            && let Ok(terms) = parse_terminals_pid_json(&out.stdout)
        {
            if let Some(matched) = match_terminal_by_ancestor_pids(&terms, ancestors) {
                return Some(matched);
            }
            ls_live_addrs = terms
                .into_iter()
                .filter(|t| !t.address.contains('/') && t.state.as_deref() == Some("live"))
                .map(|t| t.address)
                .collect();
        }

        // `hc ls --json` may omit `pid`/`foreground`; read the first snapshot line from `hc events --json`.
        if let Some(matched) = self.match_from_events_snapshot(ancestors).await {
            return Some(matched);
        }

        // Last-resort fallback: inspect individual live terminals via `hc get <addr> --json`.
        for addr in ls_live_addrs {
            let mut get_cmd = Command::new(&self.bin);
            get_cmd.args(["get", &addr, "--json"]).stdin(Stdio::null());
            if let Ok(out) =
                run_command_with_timeout(get_cmd, HC_QUERY_TIMEOUT, "hc get --json").await
                && out.status.success()
                && let Ok(terms) = parse_terminals_pid_json(&out.stdout)
                && let Some(matched) = match_terminal_by_ancestor_pids(&terms, ancestors)
            {
                return Some(matched);
            }
        }

        None
    }

    async fn match_from_events_snapshot(&self, ancestors: &[u32]) -> Option<String> {
        let mut child = Command::new(&self.bin)
            .args(["events", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;

        let stdout = child.stdout.take()?;
        let mut lines = BufReader::new(stdout).lines();

        let matched = tokio::time::timeout(Duration::from_secs(2), async {
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(terms) = parse_terminals_pid_json(trimmed.as_bytes()) {
                    return match_terminal_by_ancestor_pids(&terms, ancestors);
                }
                break;
            }
            None
        })
        .await
        .ok()
        .flatten();

        let _ = child.kill().await;
        let _ = child.wait().await;
        matched
    }

    /// Returns the configured executable path.
    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// Best-effort lookup of non-secret terminal context (`agent`, `cwd`) from `hc get <terminal> --json`.
    pub async fn get_terminal_context(
        &self,
        terminal_wire: &str,
    ) -> (Option<String>, Option<String>) {
        if parse_terminal_address(terminal_wire).is_err() {
            return (None, None);
        }
        let mut cmd = Command::new(&self.bin);
        cmd.args(["get", terminal_wire, "--json"])
            .stdin(Stdio::null());
        let Ok(out) = run_command_with_timeout(cmd, HC_QUERY_TIMEOUT, "hc get").await else {
            return (None, None);
        };
        if !out.status.success() {
            return (None, None);
        }
        parse_terminal_context_json(&out.stdout).unwrap_or((None, None))
    }

    /// Queries `key` on `terminal` via `hc get <terminal> --json`.
    /// Returns `Some(Some(val))` when set, `Some(None)` when absent on a valid terminal JSON
    /// response, or `None` if `hc get` failed or returned non-JSON.
    pub async fn try_get_terminal_label(
        &self,
        terminal: &str,
        key: &str,
    ) -> Option<Option<String>> {
        if parse_terminal_address(terminal).is_err() {
            return None;
        }
        let mut cmd = Command::new(&self.bin);
        cmd.args(["get", terminal, "--json"]).stdin(Stdio::null());
        let out = run_command_with_timeout(cmd, HC_QUERY_TIMEOUT, "hc get")
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let val: Value = serde_json::from_slice(&out.stdout).ok()?;
        let found = val
            .get("labels")
            .and_then(Value::as_object)
            .and_then(|m| m.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned);
        Some(found)
    }

    /// Reads the current label value `key` on `terminal`, if set.
    pub async fn get_terminal_label(&self, terminal: &str, key: &str) -> Option<String> {
        self.try_get_terminal_label(terminal, key).await.flatten()
    }

    /// Sets `key=value` on `terminal` via `hc label <terminal> <key>=<value>`.
    pub async fn set_label(
        &self,
        terminal: &str,
        key: &str,
        value: &str,
    ) -> Result<(), RemoteError> {
        let _ = parse_terminal_address(terminal)?;
        let arg = format!("{key}={value}");
        let mut cmd = Command::new(&self.bin);
        cmd.args(["label", terminal, &arg]).stdin(Stdio::null());
        let output = run_command_with_timeout(
            cmd,
            HC_QUERY_TIMEOUT,
            &format!("{} label", self.bin.display()),
        )
        .await?;
        if !output.status.success() {
            return Err(RemoteError::CommandFailed {
                command: format!("{} label {terminal} {key}=...", self.bin.display()),
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(())
    }

    /// Removes `key` on `terminal` via `hc label <terminal> <key>=`.
    pub async fn clear_label(&self, terminal: &str, key: &str) -> Result<(), RemoteError> {
        let _ = parse_terminal_address(terminal)?;
        let arg = format!("{key}=");
        let mut cmd = Command::new(&self.bin);
        cmd.args(["label", terminal, &arg]).stdin(Stdio::null());
        let output = run_command_with_timeout(
            cmd,
            HC_QUERY_TIMEOUT,
            &format!("{} label", self.bin.display()),
        )
        .await?;
        if !output.status.success() {
            return Err(RemoteError::CommandFailed {
                command: format!("{} label {terminal} {key}=", self.bin.display()),
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(())
    }

    /// Removes `key` on `terminal` only when `hc get` proves the label currently holds `expected_value`.
    pub async fn clear_label_if_matching(
        &self,
        terminal: &str,
        key: &str,
        expected_value: &str,
    ) -> Result<(), RemoteError> {
        let Some(Some(current)) = self.try_get_terminal_label(terminal, key).await else {
            return Ok(());
        };
        if current != expected_value {
            return Ok(());
        }
        self.clear_label(terminal, key).await
    }

    /// Best-effort non-blocking compare-and-clear label removal safe for RAII `Drop`,
    /// running `clear_label_if_matching` in a detached bounded runtime thread.
    pub fn clear_label_nonblocking(
        &self,
        terminal: &str,
        key: &str,
        expected_value: &str,
    ) -> Result<(), RemoteError> {
        let _ = parse_terminal_address(terminal)?;
        let hc = self.clone();
        let term = terminal.to_owned();
        let k = key.to_owned();
        let expected = expected_value.to_owned();

        std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(12),
                        hc.clear_label_if_matching(&term, &k, &expected),
                    )
                    .await;
                });
            }
        });
        Ok(())
    }

    /// Runs `<argv...>` locally or on `machine` via `hc exec [--on <machine>] -- <argv...>`
    /// and returns its raw stdout bytes.
    pub async fn exec_stdout(
        &self,
        machine: Option<&str>,
        argv: &[String],
    ) -> Result<Vec<u8>, RemoteError> {
        if argv.is_empty() {
            return Err(RemoteError::EmptyCommand);
        }
        let mut cmd = Command::new(&self.bin);
        cmd.arg("exec");
        if let Some(m) = machine {
            cmd.args(["--on", m]);
        }
        cmd.arg("--");
        cmd.args(argv);
        cmd.stdin(Stdio::null());

        let output = run_command_with_timeout(
            cmd,
            HC_RPC_TIMEOUT,
            &format!("{} exec {}", self.bin.display(), argv[0]),
        )
        .await?;
        if !output.status.success() {
            return Err(RemoteError::CommandFailed {
                command: format!("{} exec {}", self.bin.display(), argv[0]),
                status: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(output.stdout)
    }

    /// Runs `<argv...>` locally or on `machine` via `hc exec [--on <machine>] -i -- <argv...>`,
    /// streaming `stdin_bytes` strictly through stdin without ever placing them in `argv`.
    pub async fn exec_stdin(
        &self,
        machine: Option<&str>,
        argv: &[String],
        stdin_bytes: &[u8],
    ) -> Result<Vec<u8>, RemoteError> {
        if argv.is_empty() {
            return Err(RemoteError::EmptyCommand);
        }
        let mut cmd = Command::new(&self.bin);
        cmd.arg("exec");
        if let Some(m) = machine {
            cmd.args(["--on", m]);
        }
        cmd.args(["-i", "--"]);
        cmd.args(argv);
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);

        let mut child = cmd.spawn()?;
        let label = format!("{} exec -i {}", self.bin.display(), argv[0]);
        let mut child_stdin = child.stdin.take();
        let mut child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| RemoteError::Io(io::Error::other("missing child stdout")))?;
        let mut child_stderr = child
            .stderr
            .take()
            .ok_or_else(|| RemoteError::Io(io::Error::other("missing child stderr")))?;

        let (status, stdout, stderr) = match tokio::time::timeout(HC_RPC_TIMEOUT, async {
            let write_fut = async {
                if let Some(mut sin) = child_stdin.take() {
                    let write_res = sin.write_all(stdin_bytes).await;
                    let shut_res = sin.shutdown().await;
                    if let Err(err) = write_res
                        && err.kind() != io::ErrorKind::BrokenPipe
                    {
                        return Err(RemoteError::Io(err));
                    }
                    if let Err(err) = shut_res
                        && err.kind() != io::ErrorKind::BrokenPipe
                    {
                        return Err(RemoteError::Io(err));
                    }
                }
                Ok::<(), RemoteError>(())
            };
            let out_fut = async {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    let n = child_stdout
                        .read(&mut chunk)
                        .await
                        .map_err(RemoteError::Io)?;
                    if n == 0 {
                        break;
                    }
                    if buf.len().saturating_add(n) > MAX_IPC_MESSAGE_BYTES.saturating_mul(4) {
                        return Err(RemoteError::PayloadTooLarge);
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Ok::<Vec<u8>, RemoteError>(buf)
            };
            let err_fut = async {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = child_stderr
                        .read(&mut chunk)
                        .await
                        .map_err(RemoteError::Io)?;
                    if n == 0 {
                        break;
                    }
                    let take = n.min(65_536usize.saturating_sub(buf.len()));
                    buf.extend_from_slice(&chunk[..take]);
                }
                Ok::<Vec<u8>, RemoteError>(buf)
            };
            let wait_fut = async { child.wait().await.map_err(RemoteError::Io) };

            let ((), out, err, st) = tokio::try_join!(write_fut, out_fut, err_fut, wait_fut)?;
            Ok::<_, RemoteError>((st, out, err))
        })
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(RemoteError::CommandFailed {
                    command: label,
                    status: None,
                    stderr: format!("timed out after {}s", HC_RPC_TIMEOUT.as_secs()),
                });
            }
        };

        if !status.success() {
            return Err(RemoteError::CommandFailed {
                command: label,
                status: status.code(),
                stderr: String::from_utf8_lossy(&stderr).trim().to_owned(),
            });
        }
        Ok(stdout)
    }
}

/// Mode for `herdr-veil deliver`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliverMode {
    Stdin,
    Cancel { reason: String },
    Timeout,
}

#[derive(Deserialize)]
struct SubmitShorthand {
    #[serde(default)]
    req_id: Option<String>,
    fields: BTreeMap<String, Zeroizing<String>>,
}

async fn read_deliver_message_from_reader<R>(
    req_id: &str,
    mut reader: R,
) -> Result<DeliverMessage, RemoteError>
where
    R: AsyncRead + Unpin,
{
    let mut raw = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = reader.read(&mut *chunk).await?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_IPC_MESSAGE_BYTES {
            raw.zeroize();
            chunk.zeroize();
            return Err(RemoteError::PayloadTooLarge);
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    chunk.zeroize();

    let parse_res: Result<DeliverMessage, RemoteError> = (|| {
        if let Ok(mut msg) = serde_json::from_slice::<DeliverMessage>(&raw) {
            if msg.req_id() != req_id {
                msg.zeroize_secrets();
                return Err(RemoteError::RequestIdMismatch);
            }
            if let DeliverMessage::Submit { fields, .. } = &msg
                && fields.is_empty()
            {
                return Err(RemoteError::EmptyFields);
            }
            return Ok(msg);
        }

        let mut shorthand: SubmitShorthand =
            serde_json::from_slice(&raw).map_err(ProtocolError::from)?;
        if let Some(ref payload_id) = shorthand.req_id
            && payload_id != req_id
        {
            for v in shorthand.fields.values_mut() {
                v.zeroize();
            }
            return Err(RemoteError::RequestIdMismatch);
        }
        if shorthand.fields.is_empty() {
            return Err(RemoteError::EmptyFields);
        }
        Ok(DeliverMessage::Submit {
            req_id: req_id.to_owned(),
            fields: shorthand.fields,
        })
    })();

    raw.zeroize();
    parse_res
}

/// Executes `deliver` using `runtime_dir`, `hc`, and `reader` for stdin payload input.
pub async fn deliver_from_reader<R>(
    runtime_dir: &Path,
    hc: &HcClient,
    req_id: &str,
    mode: DeliverMode,
    reader: R,
) -> Result<DeliveryOutcome, RemoteError>
where
    R: AsyncRead + Unpin,
{
    if !is_valid_req_id(req_id) {
        return Err(RemoteError::Ipc(IpcError::InvalidRequestId));
    }

    let mut msg = match mode {
        DeliverMode::Stdin => read_deliver_message_from_reader(req_id, reader).await?,
        DeliverMode::Cancel { reason } => DeliverMessage::Cancel {
            req_id: req_id.to_owned(),
            reason,
        },
        DeliverMode::Timeout => DeliverMessage::Timeout {
            req_id: req_id.to_owned(),
        },
    };

    let terminal_hint = match ipc::read_metadata(runtime_dir, req_id)
        .ok()
        .and_then(|meta| meta.terminal)
    {
        Some(t) => Some(t),
        None => hc.resolve_terminal_id().await,
    };

    let send_res = ipc::send_delivery(runtime_dir, req_id, &msg).await;
    msg.zeroize_secrets();

    // Waiter cleans its own label via `RequestCleanupGuard`; only clear orphaned labels when delivery
    // failed to reach any waiter AND the label still carries this exact `req_id`.
    if send_res.is_err()
        && let Some(ref terminal) = terminal_hint
        && hc
            .get_terminal_label(terminal, VEIL_REQUEST_LABEL)
            .await
            .as_deref()
            == Some(req_id)
    {
        let _ = hc.clear_label(terminal, VEIL_REQUEST_LABEL).await;
    }

    let outcome = send_res?;
    if let DeliveryOutcome::Failed { ref message } = outcome {
        return Err(RemoteError::DeliveryFailed(message.clone()));
    }
    Ok(outcome)
}

/// CLI entrypoint for `herdr-veil deliver <req_id> [--cancel | --timeout]`.
pub async fn run_deliver(req_id: String, mode: DeliverMode) -> ExitCode {
    if !is_valid_req_id(&req_id) {
        eprintln!("herdr-veil deliver: invalid req_id '{req_id}'");
        return ExitCode::from(2);
    }

    let runtime_dir = match ipc::find_request_dir(&req_id) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("herdr-veil deliver: {err}");
            return ExitCode::from(1);
        }
    };
    let hc = HcClient::from_env();
    match deliver_from_reader(&runtime_dir, &hc, &req_id, mode, tokio::io::stdin()).await {
        Ok(DeliveryOutcome::Ok) => ExitCode::SUCCESS,
        Ok(other) => {
            eprintln!("herdr-veil deliver: unexpected outcome {other:?}");
            ExitCode::from(1)
        }
        Err(err) => {
            eprintln!("herdr-veil deliver: {err}");
            ExitCode::from(1)
        }
    }
}

pub fn run_watch_stub() -> ExitCode {
    eprintln!("herdr-veil watch: not implemented yet (skeleton)");
    ExitCode::from(1)
}

pub fn run_deliver_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil deliver: use CLI deliver subcommand");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ_A: &str = "req_0123456789abcdef0123456789abcdef";
    const REQ_B: &str = "req_fedcba9876543210fedcba9876543210";

    #[test]
    fn label_key_is_namespaced() {
        assert_eq!(VEIL_REQUEST_LABEL, "veil.req");
    }

    #[test]
    fn terminal_address_parses_local_and_remote_forms() {
        assert_eq!(
            parse_terminal_address("t5m").unwrap(),
            TerminalAddress {
                machine: None,
                terminal: "t5m".into(),
            }
        );
        assert_eq!(
            parse_terminal_address("mac-mini/t7").unwrap(),
            TerminalAddress {
                machine: Some("mac-mini".into()),
                terminal: "t7".into(),
            }
        );

        for bad in [
            "",
            "t5 m",
            "/t7",
            "mac/",
            "a/b/t7",
            "mac/t 7",
            "-t5m",
            "-mac/t7",
            "mac/-t7",
            "mac/t\x007",
        ] {
            assert!(parse_terminal_address(bad).is_err(), "bad={bad:?}");
        }
    }

    #[test]
    fn parses_real_hc_snapshot_labels_heartbeat_and_missed_lines() {
        let snapshot_line = format!(
            r#"{{"channel":null,"seq":67431,"terminals":[{{"address":"t3w","labels":{{"herdr.seen":"2"}}}},{{"address":"mac-mini/t7","labels":{{"{VEIL_REQUEST_LABEL}":"{REQ_A}"}}}}]}}"#
        );
        let snap = parse_hc_event_line(&snapshot_line).unwrap().unwrap();
        assert!(matches!(snap, HcEvent::Snapshot { seq: 67431, .. }));

        let labels_line = format!(
            r#"{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{"{VEIL_REQUEST_LABEL}":"{REQ_B}"}}}},"seq":67439,"terminal":"t3w","type":"labels"}}}}"#
        );
        let lbl = parse_hc_event_line(&labels_line).unwrap().unwrap();
        assert!(matches!(lbl, HcEvent::Labels { seq: 67439, .. }));

        let hb_line = r#"{"jsonrpc":"2.0","method":"heartbeat","params":{}}"#;
        assert_eq!(
            parse_hc_event_line(hb_line).unwrap().unwrap(),
            HcEvent::Heartbeat
        );

        let missed_inline = r#"{"jsonrpc":"2.0","method":"missed","params":{"seq":67500,"terminals":[{"address":"t3w","labels":{}}]}}"#;
        let missed = parse_hc_event_line(missed_inline).unwrap().unwrap();
        assert!(matches!(
            missed,
            HcEvent::Missed {
                seq: Some(67500),
                terminals: Some(_)
            }
        ));

        let missed_bare = r#"{"jsonrpc":"2.0","method":"missed","params":{}}"#;
        assert_eq!(
            parse_hc_event_line(missed_bare).unwrap().unwrap(),
            HcEvent::Missed {
                seq: None,
                terminals: None
            }
        );
    }

    #[test]
    fn tracker_reconciles_snapshots_ignores_stale_seq_after_missed_and_tracks_transitions() {
        let mut tracker = VeilLabelTracker::new();

        // Initial snapshot: remote terminal already holds REQ_A.
        let snap1 = HcEvent::Snapshot {
            seq: 100,
            terminals: vec![
                HcTerminalSnapshot {
                    address: "t3w".into(),
                    labels: BTreeMap::new(),
                },
                HcTerminalSnapshot {
                    address: "mac-mini/t7".into(),
                    labels: BTreeMap::from([(VEIL_REQUEST_LABEL.into(), REQ_A.into())]),
                },
            ],
        };
        assert_eq!(
            tracker.apply(&snap1),
            vec![VeilSignal::Requested {
                address: TerminalAddress {
                    machine: Some("mac-mini".into()),
                    terminal: "t7".into(),
                },
                req_id: REQ_A.into(),
            }]
        );

        // Stale event at seq <= 100 must be ignored.
        let stale = HcEvent::Labels {
            seq: 100,
            terminal: "t3w".into(),
            labels: BTreeMap::from([(VEIL_REQUEST_LABEL.into(), REQ_B.into())]),
        };
        assert!(tracker.apply(&stale).is_empty());

        // Fresh label on local t3w.
        let fresh = HcEvent::Labels {
            seq: 101,
            terminal: "t3w".into(),
            labels: BTreeMap::from([(VEIL_REQUEST_LABEL.into(), REQ_B.into())]),
        };
        assert_eq!(
            tracker.apply(&fresh),
            vec![VeilSignal::Requested {
                address: TerminalAddress {
                    machine: None,
                    terminal: "t3w".into(),
                },
                req_id: REQ_B.into(),
            }]
        );

        // Missed resync at seq 150 where t3w cleared REQ_B and mac-mini/t7 kept REQ_A.
        let missed = HcEvent::Missed {
            seq: Some(150),
            terminals: Some(vec![
                HcTerminalSnapshot {
                    address: "t3w".into(),
                    labels: BTreeMap::new(),
                },
                HcTerminalSnapshot {
                    address: "mac-mini/t7".into(),
                    labels: BTreeMap::from([(VEIL_REQUEST_LABEL.into(), REQ_A.into())]),
                },
            ]),
        };
        assert_eq!(
            tracker.apply(&missed),
            vec![VeilSignal::Cleared {
                address: TerminalAddress {
                    machine: None,
                    terminal: "t3w".into(),
                },
                req_id: REQ_B.into(),
                replaced: false,
            }]
        );

        // Stale event <= 150 after missed resync is ignored.
        let stale_after_miss = HcEvent::Labels {
            seq: 150,
            terminal: "t3w".into(),
            labels: BTreeMap::from([(VEIL_REQUEST_LABEL.into(), REQ_B.into())]),
        };
        assert!(tracker.apply(&stale_after_miss).is_empty());

        // Terminal removed clears active request.
        let ended = HcEvent::TerminalEnded {
            seq: 151,
            terminal: "mac-mini/t7".into(),
            kind: "removed".into(),
        };
        assert_eq!(
            tracker.apply(&ended),
            vec![VeilSignal::Cleared {
                address: TerminalAddress {
                    machine: Some("mac-mini".into()),
                    terminal: "t7".into(),
                },
                req_id: REQ_A.into(),
                replaced: false,
            }]
        );
        assert!(tracker.active_requests().is_empty());
    }

    #[test]
    fn ancestor_pid_matcher_handles_ls_events_get_and_prefers_live_local_closest() {
        let payload = br#"{
          "channel": null,
          "seq": 67431,
          "terminals": [
            {"address": "mac-mini/t7", "state": "live", "pid": 4000, "foreground": {"pid": 4100}},
            {"address": "t1old", "state": "finished", "pid": 4100, "foreground": null},
            {"address": "t2parent", "state": "live", "pid": 3000, "foreground": {"pid": 3000}},
            {"address": "t5m", "state": "live", "pid": 3000, "foreground": {"pid": 4100}}
          ]
        }"#;
        let terms = parse_terminals_pid_json(payload).unwrap();
        // Ancestors ordered child -> parent -> grandparent: [4200, 4100, 3000].
        // t1old is finished, mac-mini/t7 is remote, t5m matches closer ancestor 4100 (idx 1) vs t2parent (idx 2).
        let matched = match_terminal_by_ancestor_pids(&terms, &[4200, 4100, 3000]);
        assert_eq!(matched.as_deref(), Some("t5m"));

        // Single object `hc get --json` payload works too.
        let get_payload = br#"{"address":"t9","state":"live","pid":111,"foreground":{"pid":222}}"#;
        let get_terms = parse_terminals_pid_json(get_payload).unwrap();
        assert_eq!(
            match_terminal_by_ancestor_pids(&get_terms, &[222, 111]).as_deref(),
            Some("t9")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resolve_terminal_id_falls_back_from_summary_ls_to_events_snapshot() {
        use std::os::unix::fs::PermissionsExt as _;

        let pid = std::process::id();
        let dir = PathBuf::from(format!("/tmp/hv-anc-test-{pid}"));
        std::fs::create_dir_all(&dir).unwrap();
        let hc_bin = dir.join("hc");

        let script = r#"#!/bin/sh
case "$1" in
  ls)
    printf '{"hidden_finished":0,"terminals":[{"address":"t3w","state":"live"},{"address":"t5m","state":"live"}]}\n'
    ;;
  events)
    printf '{"channel":null,"seq":10,"terminals":[{"address":"t3w","state":"live","pid":11111,"foreground":null},{"address":"t5m","state":"live","pid":22222,"foreground":{"pid":33333}}]}\n'
    ;;
  *)
    exit 1
    ;;
esac
"#;
        std::fs::write(&hc_bin, script).unwrap();
        std::fs::set_permissions(&hc_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let client = HcClient::new(&hc_bin);
        let resolved = client
            .resolve_terminal_id_for_ancestors(&[44444, 33333, 22222])
            .await;
        assert_eq!(resolved.as_deref(), Some("t5m"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_context_parser_extracts_agent_and_cwd_and_ignores_plain_shell() {
        let agent_json = br#"{
            "address": "t4p",
            "cwd": "/home/user/repo",
            "foreground": {"name": "bash", "cwd": "/home/user/repo/api", "pid": 123},
            "labels": {"t3.agent": "claude"}
        }"#;
        assert_eq!(
            parse_terminal_context_json(agent_json),
            Some((
                Some("Claude Code".into()),
                Some("/home/user/repo/api".into())
            ))
        );

        let shell_only_json = br#"{
            "address": "t1",
            "cwd": "/tmp/work",
            "foreground": {"name": "zsh", "cwd": "/tmp/work", "pid": 456},
            "labels": {}
        }"#;
        assert_eq!(
            parse_terminal_context_json(shell_only_json),
            Some((None, Some("/tmp/work".into())))
        );
    }

    #[test]
    fn ps_ppid_snapshot_parser_extracts_pid_parent_pairs() {
        let sample = "  PID  PPID\n    1     0\n  421     1\n 1002   421\n";
        let map = parse_ps_ppid_table(sample);
        assert_eq!(map.get(&1), Some(&0));
        assert_eq!(map.get(&421), Some(&1));
        assert_eq!(map.get(&1002), Some(&421));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deliver_from_reader_preserves_waiter_label_on_success() {
        use std::os::unix::fs::PermissionsExt as _;

        let pid = std::process::id();
        let dir = PathBuf::from(format!("/tmp/hv-deliv-test-{pid}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rt_dir = dir.join("rt");
        let log_path = dir.join("hc.log");
        let hc_bin = dir.join("hc");

        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nexit 0\n",
            log_path.display()
        );
        std::fs::write(&hc_bin, script).unwrap();
        std::fs::set_permissions(&hc_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let req_id = crate::protocol::generate_req_id().unwrap();
        let mut listener = ipc::RequestListener::bind(&rt_dir, &req_id).unwrap();
        let rt_c = rt_dir.clone();
        let hc_c = HcClient::new(&hc_bin);
        let id_c = req_id.clone();

        let deliver_task = tokio::spawn(async move {
            let body = r#"{"fields":{"tok":"secret-val"}}"#;
            deliver_from_reader(&rt_c, &hc_c, &id_c, DeliverMode::Stdin, body.as_bytes()).await
        });
        let msg = listener
            .accept_delivery(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(matches!(msg, DeliverMessage::Submit { .. }));
        assert_eq!(deliver_task.await.unwrap().unwrap(), DeliveryOutcome::Ok);

        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            !log.contains("veil.req="),
            "deliver must not race-clear waiter label on successful delivery: {log}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
