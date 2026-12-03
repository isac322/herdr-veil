#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use herdr_veil::protocol::is_valid_req_id;
use herdr_veil::remote::VEIL_REQUEST_LABEL;
use herdr_veil::watch::{
    HERDR_APP_BIN_ENV, REMOTE_VEIL_BIN_ENV, STATE_DIR_ENV, UI_REQUEST_FILENAME,
};

static P3_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct MockWatchHarness {
    root: PathBuf,
    runtime_dir: PathBuf,
    state_dir: PathBuf,
    hc_bin: PathBuf,
    herdr_app_bin: PathBuf,
    log_file: PathBuf,
    feed_file: PathBuf,
    captured_bridge_addr_file: PathBuf,
    overlays_file: PathBuf,
    actions_file: PathBuf,
    rules_file: PathBuf,
}

impl MockWatchHarness {
    fn new(name: &str, app_mode: &str, secret_to_submit: &str) -> Self {
        let seq = P3_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = PathBuf::from(format!("/tmp/hv-p3-{name}-{pid}-{seq}"));
        let runtime_dir = root.join("run");
        let state_dir = root.join("state");
        let hc_bin = root.join("hc");
        let herdr_app_bin = root.join("herdr-app");
        let log_file = root.join("hc.log");
        let feed_file = root.join("events-feed.jsonl");
        let seq_file = root.join("events-seq.txt");
        let captured_bridge_addr_file = root.join("bridge-addr.txt");
        let app_calls_file = root.join("app-calls.txt");
        let overlays_file = root.join("overlays.json");
        let actions_file = root.join("app-actions.jsonl");
        let rules_file = root.join("app-rules.json");

        fs::create_dir_all(&runtime_dir).unwrap();
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        fs::write(&log_file, "").unwrap();
        fs::write(&seq_file, "1\n").unwrap();
        fs::write(
            &feed_file,
            "{\"channel\":null,\"seq\":1,\"terminals\":[]}\n",
        )
        .unwrap();
        fs::write(&overlays_file, "[]").unwrap();
        fs::write(&actions_file, "").unwrap();
        fs::write(&rules_file, "{}").unwrap();

        let hc_script = format!(
            r#"#!/bin/sh
set -eu
LOG_FILE="{log_path}"
FEED_FILE="{feed_path}"
SEQ_FILE="{seq_path}"

line="ARGV:"
for a in "$@"; do
  line="$line [$a]"
done
printf '%s\n' "$line" >> "$LOG_FILE"

cmd="${{1:-}}"
shift || true
case "$cmd" in
  events)
    exec tail -n +1 -f "$FEED_FILE"
    ;;
  label)
    term="${{1:?}}"
    kv="${{2:?}}"
    key="${{kv%%=*}}"
    val="${{kv#*=}}"
    safe_term="$(printf '%s' "$term" | tr '/' '_')"
    lbl_file="${{LOG_FILE}}.${{safe_term}}.lbl"
    # Bump seq atomically enough for single-machine tests.
    cur="$(cat "$SEQ_FILE" 2>/dev/null || echo 1)"
    next=$((cur + 1))
    printf '%s\n' "$next" > "$SEQ_FILE"
    if [ -n "$val" ]; then
      printf '%s\n' "$key=$val" > "$lbl_file"
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{"%s":"%s"}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$key" "$val" "$next" "$term" >> "$FEED_FILE"
    else
      rm -f "$lbl_file"
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$next" "$term" >> "$FEED_FILE"
    fi
    exit 0
    ;;
  get)
    term="${{1:?}}"
    safe_term="$(printf '%s' "$term" | tr '/' '_')"
    lbl="$(cat "${{LOG_FILE}}.${{safe_term}}.lbl" 2>/dev/null || true)"
    case "$lbl" in
      *=*)
        k="${{lbl%%=*}}"
        v="${{lbl#*=}}"
        printf '{{"labels":{{"%s":"%s"}}}}\n' "$k" "$v"
        ;;
      *)
        printf '{{"labels":{{}}}}\n'
        ;;
    esac
    exit 0
    ;;
  exec)
    stdin_mode=0
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --on)
          shift 2
          ;;
        -i)
          stdin_mode=1
          shift
          ;;
        --)
          shift
          break
          ;;
        *)
          shift
          ;;
      esac
    done
    if [ "$stdin_mode" -eq 1 ]; then
      exec "$@"
    else
      exec "$@" </dev/null
    fi
    ;;
  *)
    echo "mock hc: unsupported command $cmd" >&2
    exit 2
    ;;
esac
"#,
            log_path = log_file.display(),
            feed_path = feed_file.display(),
            seq_path = seq_file.display(),
        );
        fs::write(&hc_bin, hc_script).unwrap();
        fs::set_permissions(&hc_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let app_script = format!(
            r#"#!/usr/bin/env python3
import fcntl
import json
import os
import stat
import subprocess
import sys

STATE_FILE = {state_file:?}
ADDR_FILE = {addr_file:?}
CALLS_FILE = {calls_file:?}
OVERLAYS_FILE = {overlays_file:?}
ACTIONS_FILE = {actions_file:?}
RULES_FILE = {rules_file:?}
MODE = {app_mode:?}
SECRET = {secret_to_submit:?}

with open(CALLS_FILE, "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")

if MODE == "fail":
    sys.stderr.write("mock herdr-app: ui unavailable\n")
    sys.exit(1)

args = sys.argv[1:]

def record_action(obj):
    with open(ACTIONS_FILE, "a") as f:
        f.write(json.dumps(obj) + "\n")

def update_overlays(fn):
    lock_path = OVERLAYS_FILE + ".lock"
    with open(lock_path, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        with open(OVERLAYS_FILE, "r") as f:
            cur = set(json.load(f))
        res = fn(cur)
        with open(OVERLAYS_FILE, "w") as f:
            json.dump(sorted(cur), f)
        return res

if len(args) >= 4 and args[0] == "do" and args[1] == "overlay.close" and args[2] == "--id":
    target_id = args[3]
    was_open = update_overlays(lambda s: (target_id in s, s.discard(target_id))[0])
    record_action({{"action": "overlay_close", "id": target_id, "was_open": was_open}})
    sys.exit(0)

if not (len(args) >= 4 and args[0] == "do" and args[1] == "mod.open" and args[2] == "--name"):
    sys.stderr.write(f"unexpected herdr-app args: {{args!r}}\n")
    sys.exit(4)

oid = f"mod-{{args[3]}}"
toggled_closed = update_overlays(lambda s: (True, s.remove(oid))[0] if oid in s else (False, s.add(oid))[0])
if toggled_closed:
    record_action({{"action": "toggled_closed", "id": oid}})
    sys.exit(0)

st = os.stat(STATE_FILE)
if stat.S_IMODE(st.st_mode) != 0o600:
    sys.stderr.write(f"expected 0600 on {{STATE_FILE}}, got {{oct(stat.S_IMODE(st.st_mode))}}\n")
    sys.exit(2)

with open(STATE_FILE, "r") as f:
    desc = json.load(f)

with open(ADDR_FILE, "w") as f:
    f.write(desc["bridge_url"])

purpose = desc.get("purpose", "")
record_action({{"action": "opened", "id": oid, "req_id": desc["req_id"], "purpose": purpose}})

action_mode = MODE
if MODE == "rules":
    with open(RULES_FILE, "r") as rf:
        rules = json.load(rf)
    action_mode = rules.get(purpose, "stall")

if action_mode == "stall":
    sys.exit(0)

close_delay = 0.0
if action_mode == "submit":
    url = desc["bridge_url"] + "/submit"
    body = json.dumps({{"req_id": desc["req_id"], "fields": {{"password": SECRET}}}})
elif action_mode == "slow_submit":
    url = desc["bridge_url"] + "/submit"
    body = json.dumps({{"req_id": desc["req_id"], "fields": {{"password": SECRET}}}})
    close_delay = 0.25
elif action_mode == "cancel":
    url = desc["bridge_url"] + "/cancel"
    body = json.dumps({{"req_id": desc["req_id"], "reason": "user_cancelled"}})
else:
    sys.stderr.write(f"unknown mode {{action_mode}}\n")
    sys.exit(3)

poster = """
import fcntl, json, sys, time, urllib.request
url, token, body, ov_path, oid, delay = sys.argv[1], sys.argv[2], sys.argv[3].encode(), sys.argv[4], sys.argv[5], float(sys.argv[6])
req = urllib.request.Request(
    url,
    data=body,
    method="POST",
    headers={{"Content-Type": "application/json", "Authorization": "Bearer " + token}},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200
if delay > 0:
    time.sleep(delay)
with open(ov_path + ".lock", "w") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    with open(ov_path, "r") as f:
        s = set(json.load(f))
    s.discard(oid)
    with open(ov_path, "w") as f:
        json.dump(sorted(s), f)
"""

subprocess.Popen(
    [sys.executable, "-c", poster, url, desc["token"], body, OVERLAYS_FILE, oid, str(close_delay)],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)
"#,
            state_file = state_dir.join(UI_REQUEST_FILENAME).to_string_lossy(),
            addr_file = captured_bridge_addr_file.to_string_lossy(),
            calls_file = app_calls_file.to_string_lossy(),
            overlays_file = overlays_file.to_string_lossy(),
            actions_file = actions_file.to_string_lossy(),
            rules_file = rules_file.to_string_lossy(),
        );
        fs::write(&herdr_app_bin, app_script).unwrap();
        fs::set_permissions(&herdr_app_bin, fs::Permissions::from_mode(0o755)).unwrap();

        Self {
            root,
            runtime_dir,
            state_dir,
            hc_bin,
            herdr_app_bin,
            log_file,
            feed_file,
            captured_bridge_addr_file,
            overlays_file,
            actions_file,
            rules_file,
        }
    }

    fn set_rules(&self, rules: &str) {
        fs::write(&self.rules_file, rules).unwrap();
    }

    fn read_actions(&self) -> String {
        fs::read_to_string(&self.actions_file).unwrap_or_default()
    }

    fn read_overlays(&self) -> String {
        fs::read_to_string(&self.overlays_file).unwrap_or_default()
    }

    fn wait_for_watch_ready(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.read_log().contains("ARGV: [events] [--json]") {
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        panic!(
            "watch never started hc events; hc.log:\n{}",
            self.read_log()
        );
    }

    fn wait_for_action(&self, needle: &str, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.read_actions().contains(needle) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "timed out waiting for app action {needle:?}; actions:\n{}",
            self.read_actions()
        );
    }

    fn wait_for_feed_req_count(&self, term: &str, count: usize, timeout: Duration) -> Vec<String> {
        let deadline = Instant::now() + timeout;
        let term_marker = format!(r#""terminal":"{term}""#);
        let req_marker = r#""veil.req":""#;
        loop {
            let feed = fs::read_to_string(&self.feed_file).unwrap_or_default();
            let req_ids: Vec<String> = feed
                .lines()
                .filter(|line| line.contains(&term_marker) && line.contains(req_marker))
                .filter_map(|line| {
                    let after = line.split(req_marker).nth(1)?;
                    let id = after.split('"').next()?;
                    (!id.is_empty()).then(|| id.to_owned())
                })
                .collect();
            if req_ids.len() >= count {
                return req_ids;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {count} feed events for {term}; feed:\n{feed}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Creates a `HERDR_VEIL_REMOTE_BIN` wrapper that rewrites `meta` `timeout_secs` (and
    /// `expires_at_ms`) when the metadata response matches `purpose_needle`.
    fn write_meta_timeout_override_bin(
        &self,
        name: &str,
        purpose_needle: &str,
        timeout_secs: u64,
    ) -> PathBuf {
        let wrapper = self.root.join(name);
        let script = format!(
            r#"#!/usr/bin/env python3
import json, os, subprocess, sys, time

REAL = {real:?}
PURPOSE = {purpose:?}
OVERRIDE_SECS = {secs}

proc = subprocess.run([REAL] + sys.argv[1:], stdout=subprocess.PIPE)
stdout = proc.stdout
if proc.returncode == 0 and len(sys.argv) >= 2 and sys.argv[1] == "meta":
    try:
        doc = json.loads(stdout.decode("utf-8"))
    except Exception:
        doc = None
    if isinstance(doc, dict) and doc.get("purpose") == PURPOSE:
        doc["timeout_secs"] = OVERRIDE_SECS
        doc["expires_at_ms"] = int(time.time() * 1000) + OVERRIDE_SECS * 1000
        stdout = json.dumps(doc).encode("utf-8")

sys.stdout.buffer.write(stdout)
sys.stdout.buffer.flush()
sys.exit(proc.returncode)
"#,
            real = herdr_veil_bin().to_string_lossy(),
            purpose = purpose_needle,
            secs = timeout_secs,
        );
        fs::write(&wrapper, script).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        wrapper
    }

    fn apply_env(&self, cmd: &mut StdCommand) {
        cmd.env("HERDR_VEIL_HC_BIN", &self.hc_bin)
            .env(HERDR_APP_BIN_ENV, &self.herdr_app_bin)
            .env("HERDR_APP_HOME", self.root.join("herdr-app-home"))
            .env(REMOTE_VEIL_BIN_ENV, herdr_veil_bin())
            .env("HERDR_VEIL_RUNTIME_DIR", &self.runtime_dir)
            .env(STATE_DIR_ENV, &self.state_dir);
    }

    fn read_log(&self) -> String {
        fs::read_to_string(&self.log_file).unwrap_or_default()
    }

    fn ui_request_path(&self) -> PathBuf {
        self.state_dir.join(UI_REQUEST_FILENAME)
    }

    fn wait_until_clean(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !self.ui_request_path().exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "ui-request.json still present at {}",
            self.ui_request_path().display()
        );
    }

    fn assert_bridge_port_closed(&self) {
        let url = fs::read_to_string(&self.captured_bridge_addr_file).unwrap();
        let host_port = url.strip_prefix("http://").unwrap();
        let addr: SocketAddr = host_port.parse().unwrap();
        assert!(
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err(),
            "expected ephemeral bridge at {addr} to be closed"
        );
    }
}

impl Drop for MockWatchHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn spawn(mut cmd: StdCommand) -> Self {
        Self(Some(cmd.spawn().unwrap()))
    }

    fn terminate(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn herdr_veil_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_herdr-veil"))
}

#[test]
fn watch_e2e_askpass_submit_delivers_secret_closes_port_and_cleans_handoff() {
    let h = MockWatchHarness::new("submit", "submit", "p3-watch-secret!@#");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    // Give `watch` a moment to attach to `hc events --json`.
    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t71")
        .env("SUDO_COMMAND", "nixos-rebuild switch")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "[sudo] password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_out = askpass_cmd.output().unwrap();
    assert!(
        askpass_out.status.success(),
        "askpass stderr: {}",
        String::from_utf8_lossy(&askpass_out.stderr)
    );
    assert_eq!(
        String::from_utf8(askpass_out.stdout).unwrap(),
        "p3-watch-secret!@#\n"
    );

    h.wait_until_clean(Duration::from_secs(3));
    h.assert_bridge_port_closed();

    let log = h.read_log();
    assert!(!log.contains("p3-watch-secret!@#"));
    assert!(log.contains("[exec] [--]"));
    assert!(log.contains("[meta]"));
    assert!(log.contains("[exec] [-i] [--]"));
    assert!(log.contains("[deliver]"));

    watch_child.terminate();
}

#[test]
fn watch_e2e_askpass_cancel_closes_port_and_exits_askpass_nonzero() {
    let h = MockWatchHarness::new("cancel", "cancel", "");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t72")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "SSH passphrase:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_out = askpass_cmd.output().unwrap();
    assert_eq!(askpass_out.status.code(), Some(1));
    assert!(askpass_out.stdout.is_empty());

    h.wait_until_clean(Duration::from_secs(3));
    h.assert_bridge_port_closed();

    watch_child.terminate();
}

#[test]
fn watch_e2e_herdr_app_failure_cancels_request_immediately_without_hanging() {
    let h = MockWatchHarness::new("appfail", "fail", "");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t73")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "30")
        .args(["askpass", "Git password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let started = Instant::now();
    let askpass_out = askpass_cmd.output().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "askpass should abort promptly when herdr-app fails"
    );
    assert_eq!(askpass_out.status.code(), Some(1));
    assert!(askpass_out.stdout.is_empty());

    h.wait_until_clean(Duration::from_secs(3));
    let log = h.read_log();
    assert!(log.contains("[--cancel] [--reason] [herdr_app_unavailable]"));

    watch_child.terminate();
}

#[test]
fn watch_deduplicates_repeated_events_for_same_req_id() {
    let h = MockWatchHarness::new("dedupe", "submit", "dedupe-secret");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t74")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "Password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_child = askpass_cmd.spawn().unwrap();

    // Wait until label is recorded, then inject a duplicate label event for the same req_id.
    let deadline = Instant::now() + Duration::from_secs(5);
    let req_id = loop {
        let log = h.read_log();
        if let Some(rest) = log
            .split(&format!("[label] [t74] [{VEIL_REQUEST_LABEL}="))
            .nth(1)
            && let Some(id) = rest.split(']').next()
            && is_valid_req_id(id)
        {
            break id.to_owned();
        }
        assert!(Instant::now() < deadline, "label never observed");
        std::thread::sleep(Duration::from_millis(20));
    };

    let dup_event = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{{\"data\":{{\"labels\":{{\"{VEIL_REQUEST_LABEL}\":\"{req_id}\"}}}},\"seq\":999,\"terminal\":\"t74\",\"type\":\"labels\"}}}}\n"
    );
    fs::OpenOptions::new()
        .append(true)
        .open(&h.feed_file)
        .unwrap()
        .write_all(dup_event.as_bytes())
        .unwrap();

    let askpass_out = askpass_child.wait_with_output().unwrap();
    assert!(askpass_out.status.success());
    assert_eq!(
        String::from_utf8(askpass_out.stdout).unwrap(),
        "dedupe-secret\n"
    );

    // Give watcher a brief moment to process the duplicate event and verify mod.open was called only once.
    std::thread::sleep(Duration::from_millis(150));
    let calls = fs::read_to_string(h.root.join("app-calls.txt")).unwrap();
    let open_calls: Vec<&str> = calls
        .lines()
        .filter(|line| line.starts_with("do mod.open "))
        .collect();
    assert_eq!(open_calls.len(), 1, "app calls:\n{calls}");

    watch_child.terminate();
}

#[test]
fn watch_auto_discovers_herdr_veil_under_local_bin_when_hc_path_is_minimal() {
    let h = MockWatchHarness::new("minpath", "submit", "min-path-secret-42");

    let fake_home = h.root.join("fake-home");
    let local_bin = fake_home.join(".local").join("bin");
    fs::create_dir_all(&local_bin).unwrap();
    std::os::unix::fs::symlink(herdr_veil_bin(), local_bin.join("herdr-veil")).unwrap();

    // Replace mock hc with one whose `exec` strips PATH to `/usr/bin:/bin` and sets HOME=fake_home.
    let min_hc = h.root.join("hc-minpath");
    let hc_script = format!(
        r#"#!/bin/sh
set -eu
LOG_FILE="{log_path}"
FEED_FILE="{feed_path}"
SEQ_FILE="{seq_path}"

line="ARGV:"
for a in "$@"; do
  line="$line [$a]"
done
printf '%s\n' "$line" >> "$LOG_FILE"

cmd="${{1:-}}"
shift || true
case "$cmd" in
  events)
    exec tail -n +1 -f "$FEED_FILE"
    ;;
  label)
    term="${{1:?}}"
    kv="${{2:?}}"
    key="${{kv%%=*}}"
    val="${{kv#*=}}"
    cur="$(cat "$SEQ_FILE" 2>/dev/null || echo 1)"
    next=$((cur + 1))
    printf '%s\n' "$next" > "$SEQ_FILE"
    if [ -n "$val" ]; then
      printf '%s\n' "$key=$val" > "${{LOG_FILE}}.lbl"
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{"%s":"%s"}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$key" "$val" "$next" "$term" >> "$FEED_FILE"
    else
      rm -f "${{LOG_FILE}}.lbl"
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$next" "$term" >> "$FEED_FILE"
    fi
    exit 0
    ;;
  get)
    lbl="$(cat "${{LOG_FILE}}.lbl" 2>/dev/null || true)"
    case "$lbl" in
      *=*)
        k="${{lbl%%=*}}"
        v="${{lbl#*=}}"
        printf '{{"labels":{{"%s":"%s"}}}}\n' "$k" "$v"
        ;;
      *)
        printf '{{"labels":{{}}}}\n'
        ;;
    esac
    exit 0
    ;;
  exec)
    stdin_mode=0
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --on) shift 2 ;;
        -i) stdin_mode=1; shift ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    export PATH="/usr/bin:/bin"
    export HOME="{fake_home}"
    if [ "$stdin_mode" -eq 1 ]; then
      exec "$@"
    else
      exec "$@" </dev/null
    fi
    ;;
  *)
    exit 2
    ;;
esac
"#,
        log_path = h.log_file.display(),
        feed_path = h.feed_file.display(),
        seq_path = h.root.join("events-seq.txt").display(),
        fake_home = fake_home.display(),
    );
    fs::write(&min_hc, hc_script).unwrap();
    fs::set_permissions(&min_hc, fs::Permissions::from_mode(0o755)).unwrap();

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HERDR_VEIL_HC_BIN", &min_hc)
        .env_remove(REMOTE_VEIL_BIN_ENV)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HERDR_VEIL_HC_BIN", &min_hc)
        .env("HC_TERMINAL_ID", "t75")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "Sudo password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = askpass_cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "min-path-secret-42\n"
    );
    h.wait_until_clean(Duration::from_secs(3));
    assert!(!h.read_log().contains("min-path-secret-42"));

    watch_child.terminate();
}

#[test]
fn watch_survives_stderr_flood_and_cancels_active_dialog_on_label_cleared() {
    let h = MockWatchHarness::new("flood", "submit", "flood-secret");
    let flood_hc = h.root.join("hc-flood");
    let orig_hc = fs::read_to_string(&h.hc_bin).unwrap();
    let patched = orig_hc.replace(
        "  events)\n    exec tail -n +1 -f \"$FEED_FILE\"",
        "  events)\n    python3 -c 'import sys; sys.stderr.write(\"E\"*200000+\"\\n\"); sys.stderr.flush()'\n    exec tail -n +1 -f \"$FEED_FILE\"",
    );
    fs::write(&flood_hc, patched).unwrap();
    fs::set_permissions(&flood_hc, fs::Permissions::from_mode(0o755)).unwrap();

    // Test 1: stderr flood must not deadlock `hc events` delivery.
    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HERDR_VEIL_HC_BIN", &flood_hc)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(200));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HERDR_VEIL_HC_BIN", &flood_hc)
        .env("HC_TERMINAL_ID", "t76")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "Flood test:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = askpass_cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "flood-secret\n");
    watch_child.terminate();

    // Test 2: VeilSignal::Cleared cancels an active stalled dialog & removes ui-request.json.
    let hc_stall = MockWatchHarness::new("cleared", "submit", "unused");
    fs::write(&hc_stall.herdr_app_bin, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&hc_stall.herdr_app_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let mut watch_cmd2 = StdCommand::new(herdr_veil_bin());
    hc_stall.apply_env(&mut watch_cmd2);
    watch_cmd2
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child2 = ChildGuard::spawn(watch_cmd2);
    std::thread::sleep(Duration::from_millis(150));

    let fake_req = "req_0123456789abcdef0123456789abcdef";
    let mut listener = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let l =
                herdr_veil::ipc::RequestListener::bind(&hc_stall.runtime_dir, fake_req).unwrap();
            let meta = herdr_veil::protocol::RequestMetadata {
                req_id: fake_req.into(),
                machine: None,
                terminal: Some("t77".into()),
                purpose: "Cleared cancellation test".into(),
                fields: vec![herdr_veil::protocol::FieldSpec::secret("pw", "Password")],
                bind_command: None,
                trigger_kind: None,
                caller_command: None,
                agent: None,
                cwd: None,
                ttl_secs: 60,
                timeout_secs: Some(60),
                expires_at_ms: 0,
            };
            herdr_veil::ipc::write_metadata(&hc_stall.runtime_dir, &meta).unwrap();
            l
        });

    fs::OpenOptions::new()
        .append(true)
        .open(&hc_stall.feed_file)
        .unwrap()
        .write_all(
            format!("{{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{{\"data\":{{\"labels\":{{\"{VEIL_REQUEST_LABEL}\":\"{fake_req}\"}}}},\"seq\":2,\"terminal\":\"t77\",\"type\":\"labels\"}}}}\n").as_bytes(),
        )
        .unwrap();

    let d1 = Instant::now() + Duration::from_secs(3);
    while !hc_stall.ui_request_path().exists() {
        assert!(Instant::now() < d1, "ui-request.json never appeared");
        std::thread::sleep(Duration::from_millis(20));
    }

    fs::OpenOptions::new()
        .append(true)
        .open(&hc_stall.feed_file)
        .unwrap()
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"data\":{\"labels\":{}},\"seq\":3,\"terminal\":\"t77\",\"type\":\"labels\"}}\n",
        )
        .unwrap();
    hc_stall.wait_until_clean(Duration::from_secs(3));
    let _ = &mut listener;
    watch_child2.terminate();
}

#[test]
fn standalone_ask_forwards_sigterm_without_orphan_and_preserves_signal_exit() {
    use std::os::unix::process::ExitStatusExt as _;

    let h = MockWatchHarness::new("ask_sigterm", "submit", "ask-sig-secret");
    let pid_file = h.root.join("ask-child.pid");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(150));

    let mut ask_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_cmd);
    ask_cmd
        .env("HC_TERMINAL_ID", "t78")
        .args([
            "ask",
            "--purpose",
            "Ask SIGTERM orphan check",
            "--tty=never",
            "--env",
            "TOK",
            "--",
            "sh",
            "-c",
            &format!("echo $$ > '{}'; exec sleep 25", pid_file.display()),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut ask_child = ask_cmd.spawn().unwrap();

    let deadline = Instant::now() + Duration::from_secs(12);
    let target_pid: i32 = loop {
        if let Ok(s) = fs::read_to_string(&pid_file)
            && let Ok(p) = s.trim().parse::<i32>()
        {
            break p;
        }
        if let Some(status) = ask_child.try_wait().unwrap() {
            panic!("ask child exited early with {status} before starting target");
        }
        assert!(Instant::now() < deadline, "ask child never started");
        std::thread::sleep(Duration::from_millis(20));
    };

    let _ = StdCommand::new("kill")
        .args(["-TERM", &ask_child.id().to_string()])
        .status();
    let status = ask_child.wait().unwrap();
    assert_eq!(status.signal(), Some(15));

    std::thread::sleep(Duration::from_millis(100));
    let alive = StdCommand::new("kill")
        .args(["-0", &target_pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(
        !alive,
        "orphan child PID {target_pid} remained alive after ask SIGTERM!"
    );

    watch_child.terminate();
}

#[test]
fn watch_reconnect_snapshot_cancels_disappeared_active_dialog() {
    let h = MockWatchHarness::new("reconnect_clear", "submit", "unused");
    fs::write(&h.herdr_app_bin, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&h.herdr_app_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let count_file = h.root.join("events_count.txt");
    let fake_req = "req_fedcba9876543210fedcba9876543210";
    let recon_hc = h.root.join("hc-recon");
    let hc_script = format!(
        r#"#!/bin/sh
set -eu
COUNT_FILE="{count_file}"
FEED_FILE="{feed_path}"
REQ_ID="{fake_req}"

cmd="${{1:-}}"
shift || true
case "$cmd" in
  events)
    cur="$(cat "$COUNT_FILE" 2>/dev/null || echo 0)"
    next=$((cur + 1))
    printf '%s\n' "$next" > "$COUNT_FILE"
    if [ "$next" -eq 1 ]; then
      printf '{{"seq":1,"terminals":[{{"address":"t79","labels":{{"{label}":"%s"}}}}]}}\n' "$REQ_ID"
      # Wait until ui-request.json exists, then simulate unexpected disconnect before Cleared.
      i=0
      while [ ! -f "{ui_req}" ] && [ "$i" -lt 100 ]; do
        sleep 0.02
        i=$((i + 1))
      done
      exit 0
    else
      printf '{{"seq":1,"terminals":[{{"address":"t79","labels":{{}}}}]}}\n'
      exec tail -n +1 -f "$FEED_FILE"
    fi
    ;;
  exec)
    exec "{veil}" meta "$REQ_ID"
    ;;
  ls)
    printf '[]\n'
    ;;
  *)
    exit 0
    ;;
esac
"#,
        count_file = count_file.display(),
        feed_path = h.feed_file.display(),
        fake_req = fake_req,
        label = VEIL_REQUEST_LABEL,
        ui_req = h.ui_request_path().display(),
        veil = herdr_veil_bin().display(),
    );
    fs::write(&recon_hc, hc_script).unwrap();
    fs::set_permissions(&recon_hc, fs::Permissions::from_mode(0o755)).unwrap();

    let mut listener = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let l = herdr_veil::ipc::RequestListener::bind(&h.runtime_dir, fake_req).unwrap();
            let meta = herdr_veil::protocol::RequestMetadata {
                req_id: fake_req.into(),
                machine: None,
                terminal: Some("t79".into()),
                purpose: "Reconnect snapshot cleanup test".into(),
                fields: vec![herdr_veil::protocol::FieldSpec::secret("pw", "Password")],
                bind_command: None,
                trigger_kind: None,
                caller_command: None,
                agent: None,
                cwd: None,
                ttl_secs: 60,
                timeout_secs: Some(60),
                expires_at_ms: 0,
            };
            herdr_veil::ipc::write_metadata(&h.runtime_dir, &meta).unwrap();
            l
        });

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HERDR_VEIL_HC_BIN", &recon_hc)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    let d1 = Instant::now() + Duration::from_secs(3);
    while !h.ui_request_path().exists() {
        assert!(Instant::now() < d1, "ui-request.json never appeared");
        std::thread::sleep(Duration::from_millis(20));
    }

    h.wait_until_clean(Duration::from_secs(5));
    let _ = &mut listener;
    watch_child.terminate();
}

#[test]
fn watch_e2e_same_terminal_replacement_closes_overlay_and_opens_replacement() {
    let h = MockWatchHarness::new("replace_ab", "rules", "replace-secret-b");
    h.set_rules(r#"{"Prompt A":"stall","Prompt B":"submit"}"#);

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    let mut ask_a = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_a);
    ask_a
        .env("HC_TERMINAL_ID", "t90")
        .args([
            "ask",
            "--purpose",
            "Prompt A",
            "--field",
            "password",
            "--timeout",
            "15",
            "--env",
            "password=PW",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child_a = ask_a.spawn().unwrap();

    h.wait_for_action(r#""purpose": "Prompt A""#, Duration::from_secs(10));

    let mut ask_b = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_b);
    ask_b
        .env("HC_TERMINAL_ID", "t90")
        .args([
            "ask",
            "--purpose",
            "Prompt B",
            "--field",
            "password",
            "--timeout",
            "10",
            "--env",
            "password=PW",
            "--",
            "sh",
            "-c",
            "printf 'got=%s\\n' \"$PW\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out_b = ask_b.output().unwrap();
    let out_a = child_a.wait_with_output().unwrap();

    assert_eq!(out_a.status.code(), Some(1));
    assert!(
        out_b.status.success(),
        "ask B failed: stderr={}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(String::from_utf8(out_b.stdout).unwrap(), "got=[REDACTED]\n");

    h.wait_until_clean(Duration::from_secs(3));
    let actions = h.read_actions();
    assert!(
        !actions.contains("toggled_closed"),
        "mod.open toggled overlay closed:\n{actions}"
    );
    assert!(
        actions.contains(r#""purpose": "Prompt B""#),
        "Prompt B never opened:\n{actions}"
    );
    assert_eq!(h.read_overlays(), "[]");
    assert!(h.read_log().contains("[--cancel] [--reason] [superseded]"));

    watch_child.terminate();
}

#[test]
fn watch_e2e_rapid_multi_replacement_settles_on_latest_request() {
    let h = MockWatchHarness::new("replace_abc", "rules", "replace-secret-c");
    h.set_rules(r#"{"Prompt A":"stall","Prompt B":"stall","Prompt C":"submit"}"#);

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    let spawn_ask = |purpose: &str, timeout: &str, cmd: &[&str]| {
        let mut c = StdCommand::new(herdr_veil_bin());
        h.apply_env(&mut c);
        c.env("HC_TERMINAL_ID", "t91")
            .args([
                "ask",
                "--purpose",
                purpose,
                "--field",
                "password",
                "--timeout",
                timeout,
                "--env",
                "password=PW",
                "--",
            ])
            .args(cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.spawn().unwrap()
    };

    let child_a = spawn_ask("Prompt A", "15", &["true"]);
    h.wait_for_action(r#""purpose": "Prompt A""#, Duration::from_secs(10));

    let child_b = spawn_ask("Prompt B", "15", &["true"]);
    // Wait until B's event has actually been appended to FEED_FILE before firing C.
    h.wait_for_feed_req_count("t91", 2, Duration::from_secs(10));

    let child_c = spawn_ask("Prompt C", "10", &["sh", "-c", "printf 'c=%s\\n' \"$PW\""]);

    let out_c = child_c.wait_with_output().unwrap();
    let out_b = child_b.wait_with_output().unwrap();
    let out_a = child_a.wait_with_output().unwrap();

    assert_eq!(out_a.status.code(), Some(1));
    assert_eq!(out_b.status.code(), Some(1));
    assert!(
        out_c.status.success(),
        "ask C failed: stderr={}",
        String::from_utf8_lossy(&out_c.stderr)
    );
    assert_eq!(String::from_utf8(out_c.stdout).unwrap(), "c=[REDACTED]\n");

    h.wait_until_clean(Duration::from_secs(3));
    let actions = h.read_actions();
    assert!(!actions.contains("toggled_closed"), "{actions}");
    assert!(actions.contains(r#""purpose": "Prompt C""#), "{actions}");
    assert_eq!(h.read_overlays(), "[]");

    watch_child.terminate();
}

#[test]
fn watch_e2e_replaced_dialog_supports_cancel_and_timeout() {
    let h = MockWatchHarness::new("replace_cancel_to", "rules", "unused");
    h.set_rules(r#"{"A1":"stall","B1":"cancel","A2":"stall","B2":"stall"}"#);
    // Keep B2's ask requester alive for 10s while watch sees a 1s metadata timeout for B2,
    // ensuring watcher BridgeResolution::Timeout fires rather than requester label_cleared.
    let b2_remote_bin = h.write_meta_timeout_override_bin("remote-b2-timeout", "B2", 1);

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env(REMOTE_VEIL_BIN_ENV, &b2_remote_bin)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    let spawn_ask = |purpose: &str, timeout: &str| {
        let mut c = StdCommand::new(herdr_veil_bin());
        h.apply_env(&mut c);
        c.env("HC_TERMINAL_ID", "t92")
            .args([
                "ask",
                "--purpose",
                purpose,
                "--field",
                "password",
                "--timeout",
                timeout,
                "--env",
                "password=PW",
                "--",
                "true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.spawn().unwrap()
    };

    // 1. Replacement dialog B1 cancelled by user.
    let a1 = spawn_ask("A1", "15");
    h.wait_for_action(r#""purpose": "A1""#, Duration::from_secs(10));
    let b1 = spawn_ask("B1", "10");
    assert_eq!(a1.wait_with_output().unwrap().status.code(), Some(1));
    assert_eq!(b1.wait_with_output().unwrap().status.code(), Some(1));
    h.wait_until_clean(Duration::from_secs(5));
    assert_eq!(h.read_overlays(), "[]");

    // 2. Replacement dialog B2 reaches watcher deadline before requester expires.
    let a2 = spawn_ask("A2", "15");
    h.wait_for_action(r#""purpose": "A2""#, Duration::from_secs(10));
    let b2_started = Instant::now();
    let b2 = spawn_ask("B2", "10");
    let feed_reqs = h.wait_for_feed_req_count("t92", 4, Duration::from_secs(10));
    let req_b2 = &feed_reqs[3];
    assert_eq!(a2.wait_with_output().unwrap().status.code(), Some(1));
    assert_eq!(b2.wait_with_output().unwrap().status.code(), Some(1));
    assert!(
        b2_started.elapsed() < Duration::from_secs(6),
        "expected watcher 1s timeout before 10s requester deadline"
    );

    h.wait_until_clean(Duration::from_secs(5));
    assert_eq!(h.read_overlays(), "[]");
    let log = h.read_log();
    assert!(
        log.contains(&format!("[deliver] [{req_b2}] [--timeout]")),
        "expected watcher timeout delivery for {req_b2}; log:\n{log}"
    );
    assert!(
        !log.contains(&format!("[deliver] [{req_b2}] [--cancel]")),
        "unexpected cancel delivery instead of timeout for {req_b2}; log:\n{log}"
    );
    let actions = h.read_actions();
    assert!(!actions.contains("toggled_closed"), "{actions}");
    assert!(actions.contains(r#""purpose": "B1""#), "{actions}");
    assert!(actions.contains(r#""purpose": "B2""#), "{actions}");

    watch_child.terminate();
}

#[test]
fn watch_e2e_label_cleared_and_stale_overlay_close_cleanly() {
    let h = MockWatchHarness::new("stale_and_clear", "rules", "after-clear-secret");
    h.set_rules(r#"{"Prompt A":"stall","Prompt B":"submit"}"#);
    // Simulate a leftover mod-herdr-veil overlay already open in herdr-app.
    fs::write(&h.overlays_file, r#"["mod-herdr-veil"]"#).unwrap();

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    let mut ask_a_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_a_cmd);
    ask_a_cmd
        .env("HC_TERMINAL_ID", "t93")
        .args([
            "ask",
            "--purpose",
            "Prompt A",
            "--field",
            "password",
            "--timeout",
            "15",
            "--env",
            "password=PW",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child_a = ask_a_cmd.spawn().unwrap();
    h.wait_for_action(r#""purpose": "Prompt A""#, Duration::from_secs(10));

    // Terminate A (simulating Ctrl+C), triggering Cleard { replaced: false }.
    let _ = StdCommand::new("kill")
        .args(["-TERM", &child_a.id().to_string()])
        .status();
    let _ = child_a.wait();

    h.wait_until_clean(Duration::from_secs(5));
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.read_overlays() != "[]" && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(h.read_overlays(), "[]");

    let mut ask_b = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_b);
    ask_b
        .env("HC_TERMINAL_ID", "t93")
        .args([
            "ask",
            "--purpose",
            "Prompt B",
            "--field",
            "password",
            "--timeout",
            "10",
            "--env",
            "password=PW",
            "--",
            "sh",
            "-c",
            "printf 'ok=%s\\n' \"$PW\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out_b = ask_b.output().unwrap();
    assert!(out_b.status.success());
    assert_eq!(String::from_utf8(out_b.stdout).unwrap(), "ok=[REDACTED]\n");
    assert!(!h.read_actions().contains("toggled_closed"));

    watch_child.terminate();
}

#[test]
fn watch_e2e_pre_dialog_replacement_aborts_without_opening_or_retrying_old() {
    let h = MockWatchHarness::new("predialog", "rules", "predialog-secret");
    h.set_rules(r#"{"Prompt A":"submit","Prompt B":"submit"}"#);

    let meta_started = h.root.join("meta-a-started");
    let meta_release = h.root.join("meta-a-release");
    let meta_auto_released = h.root.join("meta-a-auto-released");
    let slow_hc = h.root.join("hc-slow-meta");
    let orig_hc = fs::read_to_string(&h.hc_bin).unwrap();
    let patched = orig_hc.replace(
        "    if [ \"$stdin_mode\" -eq 1 ]; then\n      exec \"$@\"\n    else\n      exec \"$@\" </dev/null\n    fi",
        &format!(
            r#"    if [ "${{2:-}}" = "meta" ] && [ ! -f "{started}" ]; then
      touch "{started}"
      i=0
      while [ ! -f "{release}" ]; do
        if [ "$i" -ge 1500 ]; then
          touch "{auto_released}"
          exit 1
        fi
        sleep 0.02
        i=$((i + 1))
      done
    fi
    if [ "$stdin_mode" -eq 1 ]; then
      exec "$@"
    else
      exec "$@" </dev/null
    fi"#,
            started = meta_started.display(),
            release = meta_release.display(),
            auto_released = meta_auto_released.display(),
        ),
    );
    fs::write(&slow_hc, patched).unwrap();
    fs::set_permissions(&slow_hc, fs::Permissions::from_mode(0o755)).unwrap();

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HERDR_VEIL_HC_BIN", &slow_hc)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    let mut ask_a = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_a);
    ask_a
        .env("HERDR_VEIL_HC_BIN", &slow_hc)
        .env("HC_TERMINAL_ID", "t94")
        .args([
            "ask",
            "--purpose",
            "Prompt A",
            "--field",
            "password",
            "--timeout",
            "15",
            "--env",
            "password=PW",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child_a = ask_a.spawn().unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    while !meta_started.exists() {
        assert!(Instant::now() < deadline, "meta A never started");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Fire B while A's meta lookup is still in flight, then release A's meta.
    let mut ask_b = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_b);
    ask_b
        .env("HERDR_VEIL_HC_BIN", &slow_hc)
        .env("HC_TERMINAL_ID", "t94")
        .args([
            "ask",
            "--purpose",
            "Prompt B",
            "--field",
            "password",
            "--timeout",
            "10",
            "--env",
            "password=PW",
            "--",
            "sh",
            "-c",
            "printf 'b=%s\\n' \"$PW\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child_b = ask_b.spawn().unwrap();

    let feed_reqs = h.wait_for_feed_req_count("t94", 2, Duration::from_secs(10));
    let req_a = &feed_reqs[0];

    // Keep A's metadata lookup blocked until watch aborts A on B's feed event,
    // proving replacement cancels the in-flight setup without waiting on meta.
    let out_a = child_a.wait_with_output().unwrap();
    assert_eq!(out_a.status.code(), Some(1));
    assert!(
        !meta_auto_released.exists(),
        "meta gate auto-released before supersession was observed"
    );
    fs::write(&meta_release, "1").unwrap();

    let out_b = child_b.wait_with_output().unwrap();
    assert!(out_b.status.success());
    assert_eq!(String::from_utf8(out_b.stdout).unwrap(), "b=[REDACTED]\n");

    // Wait past the 300ms retry window and verify Prompt A was never opened or retried.
    std::thread::sleep(Duration::from_millis(450));
    let actions = h.read_actions();
    assert!(
        !actions.contains(r#""purpose": "Prompt A""#),
        "Prompt A should not have opened:\n{actions}"
    );
    assert!(actions.contains(r#""purpose": "Prompt B""#), "{actions}");

    let log = h.read_log();
    let meta_calls_for_a = log
        .lines()
        .filter(|l| {
            l.contains("[exec]") && l.contains("[meta]") && l.contains(&format!("[{req_a}]"))
        })
        .count();
    assert_eq!(
        meta_calls_for_a, 1,
        "Prompt A meta should run exactly once with no retry; log:\n{log}"
    );
    assert!(
        log.contains(&format!(
            "[deliver] [{req_a}] [--cancel] [--reason] [superseded]"
        )),
        "expected superseded cancel for {req_a}; log:\n{log}"
    );

    watch_child.terminate();
}

#[test]
fn watch_e2e_queued_request_after_slow_submit_close_opens_cleanly() {
    let h = MockWatchHarness::new("slow_close_queue", "rules", "queued-secret");
    let submit_gate = h.root.join("submit-a-gate");
    let app_bin = h.herdr_app_bin.clone();
    let orig_app = fs::read_to_string(&app_bin).unwrap();
    let patched_app = orig_app.replace(
        "if action_mode == \"slow_submit\":\n    url = desc[\"bridge_url\"] + \"/submit\"\n    body = json.dumps({\"req_id\": desc[\"req_id\"], \"fields\": {\"password\": SECRET}})\n    close_delay = 0.25",
        &format!(
            r#"if action_mode == "slow_submit":
    url = desc["bridge_url"] + "/submit"
    body = json.dumps({{"req_id": desc["req_id"], "fields": {{"password": SECRET}}}})
    close_delay = 0.35
    import time as _t
    while not os.path.exists({gate:?}):
        _t.sleep(0.01)"#,
            gate = submit_gate.to_string_lossy(),
        ),
    );
    fs::write(&app_bin, patched_app).unwrap();
    h.set_rules(r#"{"Prompt A":"slow_submit","Prompt B":"submit"}"#);

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    let mut ask_a = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_a);
    ask_a
        .env("HC_TERMINAL_ID", "t95")
        .args([
            "ask",
            "--purpose",
            "Prompt A",
            "--field",
            "password",
            "--timeout",
            "15",
            "--env",
            "password=PW",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child_a = ask_a.spawn().unwrap();
    h.wait_for_action(r#""purpose": "Prompt A""#, Duration::from_secs(10));

    // Queue B on a second terminal t96 while A's dialog is open, then release A's slow submit.
    let mut ask_b = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_b);
    ask_b
        .env("HC_TERMINAL_ID", "t96")
        .args([
            "ask",
            "--purpose",
            "Prompt B",
            "--field",
            "password",
            "--timeout",
            "10",
            "--env",
            "password=PW",
            "--",
            "sh",
            "-c",
            "printf 'q=%s\\n' \"$PW\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child_b = ask_b.spawn().unwrap();

    h.wait_for_feed_req_count("t96", 1, Duration::from_secs(10));
    fs::write(&submit_gate, "go").unwrap();

    let out_a = child_a.wait_with_output().unwrap();
    let out_b = child_b.wait_with_output().unwrap();
    assert!(out_a.status.success());
    assert!(
        out_b.status.success(),
        "queued B failed: stderr={}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(String::from_utf8(out_b.stdout).unwrap(), "q=[REDACTED]\n");
    assert!(!h.read_actions().contains("toggled_closed"));

    watch_child.terminate();
}

#[test]
fn watch_e2e_unacknowledged_overlay_close_aborts_without_opening_dialog() {
    let h = MockWatchHarness::new("close_ack", "submit", "ack-secret");
    let mode_file = h.root.join("close-mode.txt");
    let calls_file = h.root.join("app-calls.txt");
    let mock_app = h.root.join("mock-ack-herdr-app");
    let orig_app = fs::read_to_string(&h.herdr_app_bin).unwrap();

    let custom_app = orig_app.replace(
        "if len(args) >= 4 and args[0] == \"do\" and args[1] == \"overlay.close\" and args[2] == \"--id\":",
        &format!(
            r#"if len(args) >= 4 and args[0] == "do" and args[1] == "overlay.close" and args[2] == "--id":
    with open({mode:?}, "r") as mf:
        cmode = mf.read().strip()
    if cmode == "no_answer":
        print(json.dumps({{"error": "the window did not answer"}}))
        sys.exit(1)
    if cmode == "no_answer_stderr_noise":
        sys.stderr.write('wrapper warning: unknown command "overlay.close"\n')
        print(json.dumps({{"error": "the window did not answer"}}))
        sys.exit(1)
    if cmode == "path_collision":
        sys.stderr.write("herdr-app: no Herdr window at /tmp/unknown command overlay.close archive/herdr-app.sock: Connection refused\n")
        sys.exit(2)
    if cmode == "unknown_other_arg":
        print(json.dumps({{"error": "overlay.close: unknown argument(s): bogus; valid arguments: id"}}))
        sys.exit(1)
    if cmode == "unsupported":
        print(json.dumps({{"error": 'unknown command "overlay.close": see `herdr-app commands`'}}))
        sys.exit(1)"#,
            mode = mode_file.to_string_lossy(),
        ),
    );
    fs::write(&mock_app, custom_app).unwrap();
    fs::set_permissions(&mock_app, fs::Permissions::from_mode(0o755)).unwrap();

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env(HERDR_APP_BIN_ENV, &mock_app)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    // 1. "the window did not answer" exit 1 must abort BEFORE mod.open runs.
    fs::write(&mode_file, "no_answer").unwrap();
    let mut ask_fail = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_fail);
    ask_fail
        .env("HC_TERMINAL_ID", "t97")
        .args([
            "ask",
            "--purpose",
            "Close No Answer",
            "--field",
            "password",
            "--timeout",
            "10",
            "--env",
            "password=PW",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out_fail = ask_fail.output().unwrap();
    assert_eq!(out_fail.status.code(), Some(1));
    assert!(!h.ui_request_path().exists());
    let calls_after_fail = fs::read_to_string(&calls_file).unwrap_or_default();
    assert!(
        calls_after_fail.contains("do overlay.close --id mod-herdr-veil"),
        "{calls_after_fail}"
    );
    assert!(
        !calls_after_fail.contains("do mod.open"),
        "mod.open must not be queued when overlay.close fails:\n{calls_after_fail}"
    );
    let log = h.read_log();
    assert!(log.contains("[--cancel] [--reason] [herdr_app_unavailable]"));

    // 2. Structured JSON close error on stdout must not be masked by wrapper noise on stderr.
    fs::write(&mode_file, "no_answer_stderr_noise").unwrap();
    let mut ask_noise = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_noise);
    ask_noise
        .env("HC_TERMINAL_ID", "t97")
        .args([
            "ask",
            "--purpose",
            "Close No Answer Noise",
            "--field",
            "password",
            "--timeout",
            "10",
            "--env",
            "password=PW",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out_noise = ask_noise.output().unwrap();
    assert_eq!(out_noise.status.code(), Some(1));
    let calls_after_noise = fs::read_to_string(&calls_file).unwrap_or_default();
    assert!(
        !calls_after_noise.contains("do mod.open"),
        "wrapper stderr noise must not bypass failed close:\n{calls_after_noise}"
    );

    // 2b. Path/argument false positives must also abort before mod.open.
    for (mode_name, purpose) in [
        ("path_collision", "Close Path Collision"),
        ("unknown_other_arg", "Close Other Arg"),
    ] {
        fs::write(&mode_file, mode_name).unwrap();
        let mut ask_bad = StdCommand::new(herdr_veil_bin());
        h.apply_env(&mut ask_bad);
        ask_bad
            .env("HC_TERMINAL_ID", "t97")
            .args([
                "ask",
                "--purpose",
                purpose,
                "--field",
                "password",
                "--timeout",
                "10",
                "--env",
                "password=PW",
                "--",
                "true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out_bad = ask_bad.output().unwrap();
        assert_eq!(out_bad.status.code(), Some(1), "{mode_name}");
    }
    let calls_before_compat = fs::read_to_string(&calls_file).unwrap_or_default();
    assert!(
        !calls_before_compat.contains("do mod.open"),
        "false-positive error strings must not open mod.open:\n{calls_before_compat}"
    );

    // 3. Explicit unsupported-command reply preserves older herdr-app compatibility fallback.
    fs::write(&mode_file, "unsupported").unwrap();
    let mut ask_compat = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_compat);
    ask_compat
        .env("HC_TERMINAL_ID", "t97")
        .args([
            "ask",
            "--purpose",
            "Old Herdr App Compat",
            "--field",
            "password",
            "--timeout",
            "10",
            "--env",
            "password=PW",
            "--",
            "sh",
            "-c",
            "printf 'ok=%s\\n' \"$PW\"",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out_compat = ask_compat.output().unwrap();
    assert!(
        out_compat.status.success(),
        "compat fallback failed: stderr={}",
        String::from_utf8_lossy(&out_compat.stderr)
    );
    assert_eq!(
        String::from_utf8(out_compat.stdout).unwrap(),
        "ok=[REDACTED]\n"
    );

    watch_child.terminate();
}

#[test]
fn watch_e2e_pre_close_race_orders_handoff_aborts_replacement_and_carries_deadline() {
    let h = MockWatchHarness::new("preclose_lifecycle", "rules", "lifecycle-secret");
    h.set_rules(
        r#"{"Prompt A":"submit","Prompt B":"submit","Prompt C":"submit","Prompt D":"submit","Prompt E":"submit","Prompt F":"submit","Prompt G":"submit","Prompt H":"submit","Prompt I":"stall","Prompt J":"submit","Prompt K":"submit"}"#,
    );

    let app_home = h.root.join("herdr-app-home");
    fs::create_dir_all(&app_home).unwrap();
    let sock_path = app_home.join("herdr-app.sock");
    let sock_ready_file = h.root.join("sock-server-ready");

    struct SocketServerGuard(Option<std::process::Child>);
    impl Drop for SocketServerGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let close_started = h.root.join("close-started");
    let close_release = h.root.join("close-release");
    let close_finished_a = h.root.join("close-finished-a");
    let close_delay_secs = h.root.join("close-delay-secs");
    let close_fail_after_delay = h.root.join("close-fail-after-delay");
    let close_ambiguous_flag = h.root.join("close-ambiguous-hung-up");
    let host_hung_release = h.root.join("host-hung-release");
    let host_hung_finished = h.root.join("host-hung-finished");
    let handoff_during_close = h.root.join("handoff-seen-during-close");
    let mock_app = h.root.join("mock-gated-close-app");
    let orig_app = fs::read_to_string(&h.herdr_app_bin).unwrap();

    let gated_app = orig_app.replace(
        "if len(args) >= 4 and args[0] == \"do\" and args[1] == \"overlay.close\" and args[2] == \"--id\":",
        &format!(
            r#"if len(args) >= 4 and args[0] == "do" and args[1] == "overlay.close" and args[2] == "--id":
    if os.path.exists(STATE_FILE):
        with open({handoff_flag:?}, "a") as hf:
            hf.write("existed\n")
    if os.path.exists({ambiguous_flag:?}):
        # Spawn a detached host close action that outlives the CLI's "the window hung up" exit.
        host_worker = """
import fcntl, json, os, sys, time
ov_path, oid, rel, done = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
for _ in range(1500):
    if os.path.exists(rel):
        break
    time.sleep(0.02)
with open(ov_path + ".lock", "w") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    with open(ov_path, "r") as f:
        s = set(json.load(f))
    s.discard(oid)
    with open(ov_path, "w") as f:
        json.dump(sorted(s), f)
open(done, "w").close()
"""
        subprocess.Popen(
            [sys.executable, "-c", host_worker, OVERLAYS_FILE, args[3], {hung_rel:?}, {hung_done:?}],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        sys.stderr.write("the window hung up\n")
        sys.exit(1)
    if not os.path.exists({started:?}):
        open({started:?}, "w").close()
        import time as _t
        for _ in range(1500):
            if os.path.exists({release:?}):
                break
            _t.sleep(0.02)
        open({finished_a:?}, "w").close()
    elif os.path.exists({delay_file:?}):
        should_fail = os.path.exists({fail_flag:?})
        with open({delay_file:?}, "r") as df:
            _d = float(df.read().strip() or "0")
        if _d > 0:
            import time as _t
            _t.sleep(_d)
        if should_fail:
            print(json.dumps({{"error": "the window did not answer"}}))
            sys.exit(1)"#,
            handoff_flag = handoff_during_close.to_string_lossy(),
            ambiguous_flag = close_ambiguous_flag.to_string_lossy(),
            hung_rel = host_hung_release.to_string_lossy(),
            hung_done = host_hung_finished.to_string_lossy(),
            started = close_started.to_string_lossy(),
            release = close_release.to_string_lossy(),
            finished_a = close_finished_a.to_string_lossy(),
            delay_file = close_delay_secs.to_string_lossy(),
            fail_flag = close_fail_after_delay.to_string_lossy(),
        ),
    );
    fs::write(&mock_app, gated_app).unwrap();
    fs::set_permissions(&mock_app, fs::Permissions::from_mode(0o755)).unwrap();

    // Override metadata timeout to 1s for Prompt C (slow close) and Prompt I (post-dialog timeout).
    let remote_override = h.root.join("remote-timeout-ci");
    let override_script = format!(
        r#"#!/usr/bin/env python3
import json, subprocess, sys, time

REAL = {real:?}
TARGETS = {{"Prompt C", "Prompt I"}}

proc = subprocess.run([REAL] + sys.argv[1:], stdout=subprocess.PIPE)
stdout = proc.stdout
if proc.returncode == 0 and len(sys.argv) >= 2 and sys.argv[1] == "meta":
    try:
        doc = json.loads(stdout.decode("utf-8"))
    except Exception:
        doc = None
    if isinstance(doc, dict) and doc.get("purpose") in TARGETS:
        doc["timeout_secs"] = 1
        doc["expires_at_ms"] = int(time.time() * 1000) + 1000
        stdout = json.dumps(doc).encode("utf-8")

sys.stdout.buffer.write(stdout)
sys.stdout.buffer.flush()
sys.exit(proc.returncode)
"#,
        real = herdr_veil_bin().to_string_lossy(),
    );
    fs::write(&remote_override, override_script).unwrap();
    fs::set_permissions(&remote_override, fs::Permissions::from_mode(0o755)).unwrap();

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HERDR_APP_HOME", &app_home)
        .env(HERDR_APP_BIN_ENV, &mock_app)
        .env(REMOTE_VEIL_BIN_ENV, &remote_override)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    h.wait_for_watch_ready(Duration::from_secs(10));

    let spawn_prompt = |purpose: &str, cmd: &[&str]| {
        let mut c = StdCommand::new(herdr_veil_bin());
        h.apply_env(&mut c);
        c.env("HC_TERMINAL_ID", "t98")
            .args([
                "ask",
                "--purpose",
                purpose,
                "--field",
                "password",
                "--timeout",
                "10",
                "--env",
                "password=PW",
                "--",
            ])
            .args(cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c.spawn().unwrap()
    };

    // 1. Replacement during pre-close aborts A immediately while keeping A's in-flight close owned;
    //    B waits for A's host close to settle before creating handoff and calling mod.open.
    let child_a = spawn_prompt("Prompt A", &["true"]);
    let d1 = Instant::now() + Duration::from_secs(10);
    while !close_started.exists() {
        assert!(Instant::now() < d1, "Prompt A never reached pre-close");
        std::thread::sleep(Duration::from_millis(10));
    }

    let child_b = spawn_prompt("Prompt B", &["sh", "-c", "printf 'b=%s\\n' \"$PW\""]);
    let feed_ab = h.wait_for_feed_req_count("t98", 2, Duration::from_secs(10));
    let req_a = &feed_ab[0];
    let out_a = child_a.wait_with_output().unwrap();
    assert_eq!(out_a.status.code(), Some(1));
    assert!(!close_finished_a.exists());
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        !h.read_actions().contains(r#""purpose": "Prompt B""#),
        "Prompt B must wait for A's in-flight overlay.close before opening"
    );

    fs::write(&close_release, "go").unwrap();
    let out_b = child_b.wait_with_output().unwrap();
    assert!(
        out_b.status.success(),
        "Prompt B failed: stderr={}",
        String::from_utf8_lossy(&out_b.stderr)
    );
    assert_eq!(String::from_utf8(out_b.stdout).unwrap(), "b=[REDACTED]\n");
    assert!(close_finished_a.exists());

    // 2. Request whose single deadline (1s) expires BEFORE a confirmed watchdog error (2s)
    //    times out cleanly (`--timeout`). Once C's confirmed rejection settles, D tries a fresh
    //    close on the recovered GUI and succeeds.
    fs::write(&close_delay_secs, "2.0").unwrap();
    fs::write(&close_fail_after_delay, "1").unwrap();
    let c_started = Instant::now();
    let child_c = spawn_prompt("Prompt C", &["true"]);
    let feed_abc = h.wait_for_feed_req_count("t98", 3, Duration::from_secs(10));
    let req_c = &feed_abc[2];
    let out_c = child_c.wait_with_output().unwrap();
    assert_eq!(out_c.status.code(), Some(1));
    assert!(
        c_started.elapsed() < Duration::from_millis(1900),
        "Prompt C should time out at ~1s before the 2s close error"
    );

    fs::write(&close_delay_secs, "0").unwrap();
    let _ = fs::remove_file(&close_fail_after_delay);
    let child_d = spawn_prompt("Prompt D", &["sh", "-c", "printf 'd=%s\\n' \"$PW\""]);
    let out_d = child_d.wait_with_output().unwrap();
    assert!(
        out_d.status.success(),
        "Prompt D should recover after confirmed watchdog reply: stderr={}",
        String::from_utf8_lossy(&out_d.stderr)
    );
    assert_eq!(String::from_utf8(out_d.stdout).unwrap(), "d=[REDACTED]\n");

    // 3. Switch watcher to default production DirectSocket transport (`HERDR_VEIL_HERDR_APP_BIN=herdr-app`)
    //    talking directly to `HERDR_APP_HOME/herdr-app.sock` for both `overlay.close` and `mod.open`.
    //    Ambiguous failure ("the window hung up" with detached host close outliving hangup)
    //    captures H1's peer PID, stays sticky across successors F and G while H1 stays alive
    //    (even after chmod), then H recovers once H1 exits and H2 starts.
    watch_child.terminate();
    let mut watch_direct_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_direct_cmd);
    watch_direct_cmd
        .env("HERDR_APP_HOME", &app_home)
        .env(HERDR_APP_BIN_ENV, "herdr-app")
        .env(REMOTE_VEIL_BIN_ENV, &remote_override)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_direct = ChildGuard::spawn(watch_direct_cmd);
    let d_watch2 = Instant::now() + Duration::from_secs(10);
    while h.read_log().matches("ARGV: [events] [--json]").count() < 2 && Instant::now() < d_watch2 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        h.read_log().matches("ARGV: [events] [--json]").count() >= 2,
        "direct-socket watcher never started hc events"
    );

    let spawn_control_server = || {
        let _ = fs::remove_file(&sock_ready_file);
        let server_py = r#"
import fcntl, json, os, socket, subprocess, sys, time, urllib.request
sock_path, ov_path, act_path, state_file, addr_file, rules_file, secret, amb_flag, rel_path, done_path, ready_path = sys.argv[1:12]
try:
    os.unlink(sock_path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
srv.settimeout(0.05)
with open(ready_path, "w") as f:
    f.write("ready\n")
while True:
    try:
        conn, _ = srv.accept()
    except TimeoutError:
        continue
    with conn:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if not data:
            continue
        cmd = json.loads(data.decode("utf-8").strip())
        op = cmd.get("do")
        if op == "overlay.close":
            oid = (cmd.get("args") or {}).get("id", "mod-herdr-veil")
            if os.path.exists(amb_flag):
                host_worker = """
import fcntl, json, os, sys, time
ov_p, oid, r_p, d_p = sys.argv[1:5]
for _ in range(1500):
    if os.path.exists(r_p):
        break
    time.sleep(0.02)
with open(ov_p + ".lock", "w") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    with open(ov_p, "r") as f:
        s = set(json.load(f))
    s.discard(oid)
    with open(ov_p, "w") as f:
        json.dump(sorted(s), f)
open(d_p, "w").close()
"""
                subprocess.Popen(
                    [sys.executable, "-c", host_worker, ov_path, oid, rel_path, done_path],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                # Hang up without writing a JSON reply while server PID stays alive.
            else:
                with open(ov_path + ".lock", "w") as lf:
                    fcntl.flock(lf, fcntl.LOCK_EX)
                    with open(ov_path, "r") as f:
                        s = set(json.load(f))
                    s.discard(oid)
                    with open(ov_path, "w") as f:
                        json.dump(sorted(s), f)
                conn.sendall(b'{"ok":true}\n')
        elif op == "mod.open":
            name = (cmd.get("args") or {}).get("name", "herdr-veil")
            oid = f"mod-{name}"
            with open(ov_path + ".lock", "w") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX)
                with open(ov_path, "r") as f:
                    cur = set(json.load(f))
                toggled = oid in cur
                if toggled:
                    cur.remove(oid)
                else:
                    cur.add(oid)
                with open(ov_path, "w") as f:
                    json.dump(sorted(cur), f)
            if toggled:
                with open(act_path, "a") as af:
                    af.write(json.dumps({"action": "toggled_closed", "id": oid}) + "\n")
                conn.sendall(b'{"ok":true}\n')
                continue
            with open(state_file, "r") as sf:
                desc = json.load(sf)
            with open(addr_file, "w") as af:
                af.write(desc["bridge_url"])
            purpose = desc.get("purpose", "")
            with open(act_path, "a") as af:
                af.write(json.dumps({"action": "opened", "id": oid, "req_id": desc["req_id"], "purpose": purpose}) + "\n")
            with open(rules_file, "r") as rf:
                rules = json.load(rf)
            if rules.get(purpose, "stall") == "submit":
                poster = """
import fcntl, json, sys, urllib.request
url, token, body, ov_p, oid = sys.argv[1:6]
req = urllib.request.Request(
    url, data=body.encode(), method="POST",
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200
with open(ov_p + ".lock", "w") as lf:
    fcntl.flock(lf, fcntl.LOCK_EX)
    with open(ov_p, "r") as f:
        s = set(json.load(f))
    s.discard(oid)
    with open(ov_p, "w") as f:
        json.dump(sorted(s), f)
"""
                body = json.dumps({"req_id": desc["req_id"], "fields": {"password": secret}})
                subprocess.Popen(
                    [sys.executable, "-c", poster, desc["bridge_url"] + "/submit", desc["token"], body, ov_path, oid],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
            conn.sendall(b'{"ok":true}\n')
"#;
        let child = StdCommand::new("python3")
            .args([
                "-c",
                server_py,
                &sock_path.to_string_lossy(),
                &h.overlays_file.to_string_lossy(),
                &h.actions_file.to_string_lossy(),
                &h.ui_request_path().to_string_lossy(),
                &h.captured_bridge_addr_file.to_string_lossy(),
                &h.rules_file.to_string_lossy(),
                "lifecycle-secret",
                &close_ambiguous_flag.to_string_lossy(),
                &host_hung_release.to_string_lossy(),
                &host_hung_finished.to_string_lossy(),
                &sock_ready_file.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn control server");
        let d_srv = Instant::now() + Duration::from_secs(5);
        while !sock_ready_file.exists() && Instant::now() < d_srv {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            sock_ready_file.exists(),
            "control server never bound socket"
        );
        SocketServerGuard(Some(child))
    };

    let mut host_server = Some(spawn_control_server());
    fs::write(&close_ambiguous_flag, "1").unwrap();
    let child_e = spawn_prompt("Prompt E", &["true"]);
    let feed_e = h.wait_for_feed_req_count("t98", 5, Duration::from_secs(10));
    let req_e = &feed_e[4];
    let out_e = child_e.wait_with_output().unwrap();
    assert_eq!(out_e.status.code(), Some(1));

    let _ = fs::remove_file(&close_ambiguous_flag);
    let child_f = spawn_prompt("Prompt F", &["true"]);
    let feed_f = h.wait_for_feed_req_count("t98", 6, Duration::from_secs(10));
    let req_f = &feed_f[5];
    let out_f = child_f.wait_with_output().unwrap();
    assert_eq!(out_f.status.code(), Some(1));

    // Changing socket permissions (ctime) must not falsely retire the live host for successor G.
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let child_g = spawn_prompt("Prompt G", &["true"]);
    let feed_g = h.wait_for_feed_req_count("t98", 7, Duration::from_secs(10));
    let req_g = &feed_g[6];
    let out_g = child_g.wait_with_output().unwrap();
    assert_eq!(out_g.status.code(), Some(1));

    // Allow the detached host close spawned during E to finish, stop old host H1, and start H2.
    fs::write(&host_hung_release, "1").unwrap();
    let d_hung = Instant::now() + Duration::from_secs(5);
    while !host_hung_finished.exists() && Instant::now() < d_hung {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(host_hung_finished.exists());
    drop(host_server.take());
    host_server = Some(spawn_control_server());

    let child_h = spawn_prompt("Prompt H", &["sh", "-c", "printf 'h=%s\\n' \"$PW\""]);
    let out_h = child_h.wait_with_output().unwrap();
    assert!(
        out_h.status.success(),
        "Prompt H should recover after old host socket exits: stderr={}",
        String::from_utf8_lossy(&out_h.stderr)
    );
    assert_eq!(String::from_utf8(out_h.stdout).unwrap(), "h=[REDACTED]\n");

    // 4. Post-dialog timeout cleanup returning an ambiguous close also blocks successor J while the
    //    current host H2 stays alive, then K recovers after H2 exits and H3 starts.
    let child_i = spawn_prompt("Prompt I", &["true"]);
    h.wait_for_action(r#""purpose": "Prompt I""#, Duration::from_secs(10));
    let _ = fs::remove_file(&host_hung_finished);
    let _ = fs::remove_file(&host_hung_release);
    fs::write(&close_ambiguous_flag, "1").unwrap();
    let feed_i = h.wait_for_feed_req_count("t98", 9, Duration::from_secs(10));
    let req_i = &feed_i[8];
    let out_i = child_i.wait_with_output().unwrap();
    assert_eq!(out_i.status.code(), Some(1));

    let _ = fs::remove_file(&close_ambiguous_flag);
    let child_j = spawn_prompt("Prompt J", &["true"]);
    let feed_j = h.wait_for_feed_req_count("t98", 10, Duration::from_secs(10));
    let req_j = &feed_j[9];
    let out_j = child_j.wait_with_output().unwrap();
    assert_eq!(out_j.status.code(), Some(1));

    fs::write(&host_hung_release, "1").unwrap();
    let d_hung2 = Instant::now() + Duration::from_secs(5);
    while !host_hung_finished.exists() && Instant::now() < d_hung2 {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(host_hung_finished.exists());
    drop(host_server.take());
    let _restarted_host = spawn_control_server();

    let child_k = spawn_prompt("Prompt K", &["sh", "-c", "printf 'k=%s\\n' \"$PW\""]);
    let out_k = child_k.wait_with_output().unwrap();
    assert!(
        out_k.status.success(),
        "Prompt K should recover after post-dialog host exits: stderr={}",
        String::from_utf8_lossy(&out_k.stderr)
    );
    assert_eq!(String::from_utf8(out_k.stdout).unwrap(), "k=[REDACTED]\n");

    h.wait_until_clean(Duration::from_secs(5));
    assert!(
        !handoff_during_close.exists(),
        "ui-request.json must never precede pre-close"
    );
    let actions = h.read_actions();
    assert!(!actions.contains(r#""purpose": "Prompt A""#), "{actions}");
    assert!(actions.contains(r#""purpose": "Prompt B""#), "{actions}");
    assert!(
        !actions.contains(r#""purpose": "Prompt C""#),
        "expired Prompt C should not open mod.open:\n{actions}"
    );
    assert!(actions.contains(r#""purpose": "Prompt D""#), "{actions}");
    assert!(!actions.contains(r#""purpose": "Prompt E""#), "{actions}");
    assert!(
        !actions.contains(r#""purpose": "Prompt F""#),
        "Prompt F must not open after ambiguous close E:\n{actions}"
    );
    assert!(
        !actions.contains(r#""purpose": "Prompt G""#),
        "Prompt G must not open after ambiguous close E:\n{actions}"
    );
    assert!(actions.contains(r#""purpose": "Prompt H""#), "{actions}");
    assert!(
        !actions.contains(r#""purpose": "Prompt J""#),
        "Prompt J must not open after ambiguous post-dialog cleanup I:\n{actions}"
    );
    assert!(actions.contains(r#""purpose": "Prompt K""#), "{actions}");
    let log = h.read_log();
    assert!(log.contains(&format!(
        "[deliver] [{req_a}] [--cancel] [--reason] [superseded]"
    )));
    assert!(log.contains(&format!("[deliver] [{req_c}] [--timeout]")));
    assert!(!log.contains(&format!(
        "[deliver] [{req_c}] [--cancel] [--reason] [herdr_app_unavailable]"
    )));
    assert!(log.contains(&format!(
        "[deliver] [{req_e}] [--cancel] [--reason] [herdr_app_unavailable]"
    )));
    assert!(log.contains(&format!(
        "[deliver] [{req_f}] [--cancel] [--reason] [herdr_app_unavailable]"
    )));
    assert!(log.contains(&format!(
        "[deliver] [{req_g}] [--cancel] [--reason] [herdr_app_unavailable]"
    )));
    assert!(log.contains(&format!("[deliver] [{req_i}] [--timeout]")));
    assert!(log.contains(&format!(
        "[deliver] [{req_j}] [--cancel] [--reason] [herdr_app_unavailable]"
    )));

    watch_direct.terminate();
}
