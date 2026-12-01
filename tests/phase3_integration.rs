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
    # Bump seq atomically enough for single-machine tests.
    cur="$(cat "$SEQ_FILE" 2>/dev/null || echo 1)"
    next=$((cur + 1))
    printf '%s\n' "$next" > "$SEQ_FILE"
    if [ -n "$val" ]; then
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{"%s":"%s"}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$key" "$val" "$next" "$term" >> "$FEED_FILE"
    else
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$next" "$term" >> "$FEED_FILE"
    fi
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
import json
import os
import stat
import subprocess
import sys

STATE_FILE = {state_file:?}
ADDR_FILE = {addr_file:?}
CALLS_FILE = {calls_file:?}
MODE = {app_mode:?}
SECRET = {secret_to_submit:?}

with open(CALLS_FILE, "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")

if MODE == "fail":
    sys.stderr.write("mock herdr-app: ui unavailable\n")
    sys.exit(1)

st = os.stat(STATE_FILE)
if stat.S_IMODE(st.st_mode) != 0o600:
    sys.stderr.write(f"expected 0600 on {{STATE_FILE}}, got {{oct(stat.S_IMODE(st.st_mode))}}\n")
    sys.exit(2)

with open(STATE_FILE, "r") as f:
    desc = json.load(f)

with open(ADDR_FILE, "w") as f:
    f.write(desc["bridge_url"])

if MODE == "submit":
    url = desc["bridge_url"] + "/submit"
    body = json.dumps({{"req_id": desc["req_id"], "fields": {{"password": SECRET}}}})
elif MODE == "cancel":
    url = desc["bridge_url"] + "/cancel"
    body = json.dumps({{"req_id": desc["req_id"], "reason": "user_cancelled"}})
else:
    sys.stderr.write(f"unknown mode {{MODE}}\n")
    sys.exit(3)

poster = """
import sys, urllib.request
url, token, body = sys.argv[1], sys.argv[2], sys.argv[3].encode()
req = urllib.request.Request(
    url,
    data=body,
    method="POST",
    headers={{"Content-Type": "application/json", "Authorization": "Bearer " + token}},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200
"""

subprocess.Popen(
    [sys.executable, "-c", poster, url, desc["token"], body],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)
"#,
            state_file = state_dir.join(UI_REQUEST_FILENAME).to_string_lossy(),
            addr_file = captured_bridge_addr_file.to_string_lossy(),
            calls_file = app_calls_file.to_string_lossy(),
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
        }
    }

    fn apply_env(&self, cmd: &mut StdCommand) {
        cmd.env("HERDR_VEIL_HC_BIN", &self.hc_bin)
            .env(HERDR_APP_BIN_ENV, &self.herdr_app_bin)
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

    // Give watcher a brief moment to process the duplicate event and verify herdr-app was called only once.
    std::thread::sleep(Duration::from_millis(150));
    let calls = fs::read_to_string(h.root.join("app-calls.txt")).unwrap();
    assert_eq!(calls.lines().count(), 1, "app calls:\n{calls}");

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
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{"%s":"%s"}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$key" "$val" "$next" "$term" >> "$FEED_FILE"
    else
      printf '{{"jsonrpc":"2.0","method":"event","params":{{"data":{{"labels":{{}}}},"seq":%s,"terminal":"%s","type":"labels"}}}}\n' "$next" "$term" >> "$FEED_FILE"
    fi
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
