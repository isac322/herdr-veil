//! Real-PTY tests for the OSC 7501 "needs you" takeover (`herdr_veil::status`).
#![cfg(any(target_os = "linux", target_os = "macos"))]
#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use herdr_veil::askpass::RequestCleanupGuard;
use herdr_veil::os_priv::{open_pty_pair, set_nonblocking};
use herdr_veil::remote::HcClient;
use herdr_veil::status::{
    BLOCKED_MSG, ProgramStatus, StatusTakeover, encode_saved, open_terminal_pty, status_label,
};

static SEQ: AtomicU64 = AtomicU64::new(0);
const REQ_A: &str = "req_0000000000000000000000000000000a";
const REQ_B: &str = "req_0000000000000000000000000000000b";

/// Serializes these tests: on macOS, pipes get `FD_CLOEXEC` only after creation, so a child
/// spawned by a parallel test can inherit another test's `hc get` stdout and delay its EOF.
static SERIAL: Mutex<()> = Mutex::new(());

/// A PTY whose slave is held only by a child process, like a `herdr-core` terminal.
struct Terminal {
    master: File,
    child: Child,
    _serial: MutexGuard<'static, ()>,
}

impl Terminal {
    /// Spawns a session leader whose controlling terminal is the PTY slave, like the root
    /// process of a `herdr-core` terminal, and waits until it has acquired it.
    fn spawn() -> Self {
        Self::spawn_with(true)
    }

    /// Like [`Self::spawn`], but the child only holds the slave as stdin, without making it
    /// its controlling terminal.
    fn spawn_without_ctty() -> Self {
        Self::spawn_with(false)
    }

    fn spawn_with(ctty: bool) -> Self {
        use std::io::BufRead as _;

        let serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (master, slave) = open_pty_pair().expect("pty pair");
        set_nonblocking(master.as_fd()).unwrap();
        let script = if ctty {
            "import fcntl, os, termios, time\nos.setsid()\nfcntl.ioctl(0, termios.TIOCSCTTY, 0)\nprint('ready', flush=True)\ntime.sleep(60)\n"
        } else {
            "import time\nprint('ready', flush=True)\ntime.sleep(60)\n"
        };
        let mut child = Command::new("python3")
            .args(["-c", script])
            .stdin(Stdio::from(slave))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("python3");
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "ready");
        Self {
            master: File::from(master),
            child,
            _serial: serial,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Everything written to the terminal so far.
    fn drain(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => panic!("read master: {e}"),
            }
        }
        out
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Mock `hc` (Python): `get` prints `state.json`, `label` stores labels in it like
/// `herdr-core`. Every call is logged. `stall` makes calls hang, `slow` delays them, and
/// `fail_labels` makes `label` fail.
struct MockHc {
    root: PathBuf,
    state: PathBuf,
    client: HcClient,
}

const MOCK_HC: &str = r#"import json, os, sys, time
root = sys.argv[1]
args = sys.argv[2:]
with open(os.path.join(root, "calls"), "a") as f:
    f.write(" ".join(args) + "\n")
if os.path.exists(os.path.join(root, "stall")):
    time.sleep(60)
if os.path.exists(os.path.join(root, "slow")):
    time.sleep(0.4)
path = os.path.join(root, "state.json")
with open(path) as f:
    state = json.load(f)
if args[:1] == ["get"] and args[2:3] == ["--json"]:
    print(json.dumps(state))
    sys.exit(0)
if args[:1] == ["label"]:
    if os.path.exists(os.path.join(root, "fail_labels")):
        sys.exit(1)
    labels = state.setdefault("labels", {})
    for pair in args[2:]:
        key, value = pair.split("=", 1)
        if value:
            labels[key] = value
        else:
            labels.pop(key, None)
    with open(path + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(path + ".tmp", path)
    sys.exit(0)
sys.exit(2)
"#;

impl MockHc {
    fn new() -> Self {
        let root = PathBuf::from(format!(
            "/tmp/hv-status-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let state = root.join("state.json");
        fs::write(&state, "{}").unwrap();
        fs::write(root.join("mock_hc.py"), MOCK_HC).unwrap();
        let bin = root.join("hc");
        let script = format!(
            "#!/bin/sh\nexec python3 '{root}/mock_hc.py' '{root}' \"$@\"\n",
            root = root.display()
        );
        // Write from a child process so parallel test forks never inherit a writable FD (ETXTBSY).
        let mut writer = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 0755 \"$1\"", "sh"])
            .arg(&bin)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(writer.wait().unwrap().success());
        Self {
            root,
            state,
            client: HcClient::new(bin),
        }
    }

    fn read_state(&self) -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(&self.state).unwrap()).unwrap()
    }

    /// Sets the terminal's pid and root status, keeping its labels except `veil.req`.
    fn set(&self, pid: u32, status: &str) {
        self.set_owned(pid, status, Some(REQ_A));
    }

    /// Like [`Self::set`], with the terminal's `veil.req` label naming `owner` (or none).
    fn set_owned(&self, pid: u32, status: &str, owner: Option<&str>) {
        let mut labels = self.read_state()["labels"].clone();
        if !labels.is_object() {
            labels = serde_json::json!({});
        }
        let map = labels.as_object_mut().unwrap();
        match owner {
            Some(o) => map.insert("veil.req".into(), o.into()),
            None => map.remove("veil.req"),
        };
        let state = serde_json::json!({
            "address": "t7",
            "state": "live",
            "pid": pid,
            "status": serde_json::from_str::<serde_json::Value>(status).unwrap(),
            "labels": labels,
        });
        fs::write(&self.state, state.to_string()).unwrap();
    }

    fn put_label(&self, key: &str, value: &str) {
        let mut state = self.read_state();
        state["labels"][key] = value.into();
        fs::write(&self.state, state.to_string()).unwrap();
    }

    fn label(&self, key: &str) -> Option<String> {
        self.read_state()["labels"][key].as_str().map(str::to_owned)
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.root.join("calls")).unwrap_or_default()
    }

    fn stall(&self) {
        fs::write(self.root.join("stall"), "").unwrap();
    }

    fn slow(&self) {
        fs::write(self.root.join("slow"), "").unwrap();
    }

    fn fail_labels(&self) {
        fs::write(self.root.join("fail_labels"), "").unwrap();
    }
}

impl Drop for MockHc {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Runs [`StatusTakeover::heal`] and retires what it returns, like request cleanup does.
async fn heal(hc: &MockHc, req_id: &str) {
    if let Some(retire) = StatusTakeover::heal(&hc.client, "t7", req_id).await {
        retire.clear(&hc.client).await;
    }
}

fn blocked_report(app: &str) -> String {
    format!(
        "\x1b]7501;kind=auth:app={app}:msg={}:state=blocked\x07",
        STANDARD.encode(BLOCKED_MSG)
    )
}

fn blocked_status(app: &str) -> String {
    format!(r#"{{"app":"{app}","kind":"auth","msg":"{BLOCKED_MSG}","state":"blocked"}}"#)
}

#[test]
fn opens_the_terminal_of_a_process_this_process_does_not_share() {
    let mut term = Terminal::spawn();
    let mut pty = open_terminal_pty(term.pid()).expect("pty of child");
    pty.write_all(b"\x1b]7501;state=working\x07").unwrap();
    assert_eq!(term.drain(), b"\x1b]7501;state=working\x07");
}

#[test]
fn rejects_processes_without_a_terminal() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut child = Command::new("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(open_terminal_pty(child.id()).is_none());
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn marks_working_agent_blocked_then_restores_its_exact_record() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set(
        term.pid(),
        r#"{"app":"claude-code","msg":"1 shell still running","state":"working"}"#,
    );

    let takeover = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        blocked_report("claude-code")
    );

    hc.set(term.pid(), &blocked_status("claude-code"));
    takeover.restore(&hc.client).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        format!(
            "\x1b]7501;app=claude-code:msg={}:state=working\x07",
            STANDARD.encode("1 shell still running")
        )
    );
}

#[tokio::test]
async fn never_overwrites_a_report_the_agent_made_meanwhile() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set(term.pid(), r#"{"app":"omp","state":"working"}"#);
    let takeover = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        blocked_report("omp")
    );

    // The user pressed Esc: the agent reported idle after our blocked record.
    hc.set(term.pid(), r#"{"app":"omp","state":"idle"}"#);
    takeover.restore_blocking(&hc.client);
    assert!(term.drain().is_empty());
}
#[tokio::test]
async fn restores_even_when_the_core_has_not_parsed_the_takeover_yet() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    let working = r#"{"app":"codex","state":"working"}"#;
    hc.set(term.pid(), working);
    let takeover = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        blocked_report("codex")
    );

    // `hc get` still shows the pre-takeover record: the restore must follow the blocked
    // report on the PTY, or the core would end on `blocked` after parsing both.
    takeover.restore(&hc.client).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        "\x18\x1b]7501;app=codex:state=working\x07"
    );
}

#[tokio::test]
async fn leaves_shells_and_non_working_agents_alone() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    for status in [
        "null",
        r#"{"app":"codex","state":"idle"}"#,
        r#"{"app":"codex","kind":"permission","state":"blocked"}"#,
        r#"{"app":"codex","state":"done"}"#,
    ] {
        hc.set(term.pid(), status);
        assert!(
            StatusTakeover::begin(&hc.client, "t7", REQ_A)
                .await
                .is_none(),
            "{status}"
        );
    }
    hc.set(term.pid(), r#"{"app":"codex","state":"working"}"#);
    let calls_before = hc.calls().lines().count();
    assert!(
        StatusTakeover::begin(&hc.client, "peer/t7", REQ_A)
            .await
            .is_none(),
        "remote addresses are never local PTYs"
    );
    assert_eq!(
        hc.calls().lines().count(),
        calls_before,
        "no hc get for remote terminals"
    );
    assert!(term.drain().is_empty());
}

#[tokio::test]
async fn a_takeover_restores_even_after_another_request_took_the_terminal() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set_owned(
        term.pid(),
        r#"{"app":"codex","state":"working"}"#,
        Some(REQ_A),
    );
    let a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    term.drain();

    // Request B replaced A's label; with A's takeover on the terminal it takes nothing over.
    hc.set_owned(term.pid(), &blocked_status("codex"), Some(REQ_B));
    assert!(
        StatusTakeover::begin(&hc.client, "t7", REQ_B)
            .await
            .is_none()
    );
    assert!(term.drain().is_empty(), "single flight: B writes nothing");
    a.restore(&hc.client).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        "\x1b]7501;app=codex:state=working\x07"
    );
    assert_eq!(hc.label(&status_label(REQ_A)), None);
}

#[tokio::test]
async fn drop_path_restore_gives_up_on_a_stuck_core() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set(term.pid(), r#"{"app":"codex","state":"working"}"#);
    let takeover = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    term.drain();

    hc.stall();
    let started = std::time::Instant::now();
    takeover.restore_blocking(&hc.client);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "Drop cleanup must not hang on hc"
    );
    assert!(
        term.drain().is_empty(),
        "unknown state is never overwritten"
    );
}

#[tokio::test]
async fn aborted_cleanup_still_restores_from_drop() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set(term.pid(), r#"{"app":"codex","state":"working"}"#);
    let mut guard = RequestCleanupGuard::new(
        hc.root.join("run"),
        REQ_A.to_owned(),
        "t7".to_owned(),
        hc.client.clone(),
    );
    guard.set_status_takeover(StatusTakeover::begin(&hc.client, "t7", REQ_A).await);
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        blocked_report("codex")
    );

    // The MCP shutdown path aborts a cleanup that is still waiting on `hc get`.
    hc.slow();
    let aborted =
        tokio::time::timeout(std::time::Duration::from_millis(100), guard.cleanup()).await;
    assert!(aborted.is_err(), "cleanup was still awaiting hc get");
    drop(guard);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut out = Vec::new();
    while std::time::Instant::now() < deadline && out.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(50));
        out = term.drain();
    }
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "\x18\x1b]7501;app=codex:state=working\x07"
    );
}

#[test]
fn rejects_a_terminal_that_is_not_the_roots_controlling_terminal() {
    let term = Terminal::spawn_without_ctty();
    assert!(
        open_terminal_pty(term.pid()).is_none(),
        "a tty the root merely holds is not proven to be its terminal"
    );
}

#[tokio::test]
async fn an_interrupted_request_heals_a_takeover_left_for_it() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set_owned(
        term.pid(),
        r#"{"app":"codex","state":"working"}"#,
        Some(REQ_A),
    );
    let a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover A");
    term.drain();

    // A dies without restoring (its takeover is never settled); B then ends without one.
    drop(a);
    assert!(term.drain().is_empty());

    // B's cleanup cleared its label and heals the takeover A left behind.
    hc.set_owned(term.pid(), &blocked_status("codex"), None);
    heal(&hc, REQ_B).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        "\x1b]7501;app=codex:state=working\x07"
    );
    assert_eq!(hc.label(&status_label(REQ_A)), None);

    // Healing never touches a root that shows anything else.
    hc.set_owned(term.pid(), r#"{"app":"codex","state":"idle"}"#, None);
    heal(&hc, REQ_B).await;
    assert!(term.drain().is_empty());
}

#[tokio::test]
async fn a_takeover_saves_the_replaced_record_and_retires_it_after_restoring() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    let working = r#"{"app":"claude-code","msg":"1 shell still running","state":"working"}"#;
    hc.set_owned(term.pid(), working, Some(REQ_A));
    let a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    term.drain();
    let saved = encode_saved(&ProgramStatus {
        state: "working".into(),
        app: Some("claude-code".into()),
        msg: Some("1 shell still running".into()),
        ..ProgramStatus::default()
    });
    assert_eq!(hc.label(&status_label(REQ_A)), saved);

    hc.set_owned(term.pid(), &blocked_status("claude-code"), None);
    a.restore(&hc.client).await;
    assert!(!term.drain().is_empty(), "restored");
    assert_eq!(
        hc.label(&status_label(REQ_A)),
        None,
        "retired after the restore"
    );
}

#[tokio::test]
async fn a_skipped_restore_still_retires_the_saved_record() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set_owned(
        term.pid(),
        r#"{"app":"omp","state":"working"}"#,
        Some(REQ_A),
    );
    let a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    term.drain();
    assert!(hc.label(&status_label(REQ_A)).is_some());

    // The user interrupted the agent: it reported idle, which wins.
    hc.set_owned(term.pid(), r#"{"app":"omp","state":"idle"}"#, None);
    a.restore(&hc.client).await;
    assert!(term.drain().is_empty());
    assert_eq!(hc.label(&status_label(REQ_A)), None);
}

#[tokio::test]
async fn a_failed_save_takes_nothing_over() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set_owned(
        term.pid(),
        r#"{"app":"codex","state":"working"}"#,
        Some(REQ_A),
    );
    hc.fail_labels();
    assert!(
        StatusTakeover::begin(&hc.client, "t7", REQ_A)
            .await
            .is_none()
    );
    assert!(
        term.drain().is_empty(),
        "no blocked record without a backup"
    );
}

#[tokio::test]
async fn healing_retires_a_saved_record_whose_takeover_is_gone() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set_owned(
        term.pid(),
        r#"{"app":"codex","state":"working"}"#,
        Some(REQ_A),
    );
    let _a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    term.drain();

    // The agent reported again and the owner went away without retiring its backup.
    hc.set_owned(term.pid(), r#"{"app":"codex","state":"done"}"#, None);
    heal(&hc, REQ_B).await;
    assert!(term.drain().is_empty());
    assert_eq!(hc.label(&status_label(REQ_A)), None);
}

#[tokio::test]
async fn a_stale_request_never_erases_another_requests_backup() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    let working = r#"{"app":"codex","state":"working"}"#;
    // B owns the terminal and its backup; A's lookup only now catches up.
    hc.set_owned(term.pid(), working, Some(REQ_B));
    let backup_b = encode_saved(&serde_json::from_str::<ProgramStatus>(working).unwrap()).unwrap();
    hc.put_label(&status_label(REQ_B), &backup_b);

    assert!(
        StatusTakeover::begin(&hc.client, "t7", REQ_A)
            .await
            .is_none()
    );
    assert!(term.drain().is_empty());
    assert_eq!(
        hc.label(&status_label(REQ_A)),
        None,
        "A retired its own backup"
    );
    assert_eq!(
        hc.label(&status_label(REQ_B)),
        Some(backup_b),
        "B's is untouched"
    );
}

#[tokio::test]
async fn healing_settles_a_takeover_that_may_still_be_pending() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    // The root still shows the saved record: a takeover may sit unterminated in the relay.
    let working = r#"{"app":"codex","msg":"1 shell still running","state":"working"}"#;
    hc.set_owned(term.pid(), working, None);
    let saved = encode_saved(&serde_json::from_str::<ProgramStatus>(working).unwrap()).unwrap();
    hc.put_label(&status_label(REQ_A), &saved);

    heal(&hc, REQ_B).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        format!(
            "\x18\x1b]7501;app=codex:msg={}:state=working\x07",
            STANDARD.encode("1 shell still running")
        ),
        "the saved record is asserted again, ending any pending report"
    );
    assert_eq!(hc.label(&status_label(REQ_A)), None);
}

#[tokio::test]
async fn a_leftover_backup_skips_the_signal_and_is_retired_at_cleanup() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    let working = r#"{"app":"codex","state":"working"}"#;
    hc.set_owned(term.pid(), working, Some(REQ_A));
    hc.put_label(&status_label(REQ_B), "stale");
    assert!(
        StatusTakeover::begin(&hc.client, "t7", REQ_A)
            .await
            .is_none()
    );
    assert!(term.drain().is_empty());
    assert_eq!(hc.label(&status_label(REQ_A)), None, "no backup was saved");

    heal(&hc, REQ_A).await;
    assert!(term.drain().is_empty(), "the root never showed a takeover");
    assert_eq!(
        hc.label(&status_label(REQ_B)),
        None,
        "the leftover is retired"
    );
}

#[tokio::test]
async fn an_overlapping_request_never_touches_the_active_takeover() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    let working = r#"{"app":"codex","msg":"exact","state":"working"}"#;
    hc.set_owned(term.pid(), working, Some(REQ_A));
    let a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover A");
    term.drain();

    // B arrives while A's dialog is open and the agent briefly reports `working` again.
    hc.set_owned(term.pid(), working, Some(REQ_B));
    assert!(
        StatusTakeover::begin(&hc.client, "t7", REQ_B)
            .await
            .is_none()
    );
    assert!(term.drain().is_empty(), "B writes nothing");
    assert_eq!(hc.label(&status_label(REQ_B)), None, "B saves nothing");
    assert!(
        hc.label(&status_label(REQ_A)).is_some(),
        "A's backup is kept"
    );

    // B ends while A still owns a takeover: B's cleanup leaves it alone.
    hc.set_owned(term.pid(), &blocked_status("codex"), Some(REQ_A));
    heal(&hc, REQ_B).await;
    assert!(term.drain().is_empty());
    assert!(hc.label(&status_label(REQ_A)).is_some());

    a.restore(&hc.client).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        format!(
            "\x1b]7501;app=codex:msg={}:state=working\x07",
            STANDARD.encode("exact")
        )
    );
    assert_eq!(hc.label(&status_label(REQ_A)), None);
}

#[tokio::test]
async fn a_takeover_settled_by_a_healer_never_restores_again() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    let old = r#"{"app":"codex","msg":"old","state":"working"}"#;
    hc.set_owned(term.pid(), old, Some(REQ_A));
    let a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover A");
    term.drain();

    // B replaced and then cleared `veil.req`; its healer settled A's takeover.
    hc.set_owned(term.pid(), &blocked_status("codex"), None);
    heal(&hc, REQ_B).await;
    term.drain();
    assert_eq!(hc.label(&status_label(REQ_A)), None);

    // C took over a newer record; A must not write its stale one over C's marker.
    let new = r#"{"app":"codex","msg":"new","state":"working"}"#;
    hc.set_owned(term.pid(), new, Some("req_c"));
    let c = StatusTakeover::begin(&hc.client, "t7", "req_c")
        .await
        .expect("takeover C");
    term.drain();
    hc.set_owned(term.pid(), &blocked_status("codex"), Some("req_c"));
    a.restore(&hc.client).await;
    assert!(term.drain().is_empty(), "A writes nothing once healed");

    c.restore(&hc.client).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        format!(
            "\x1b]7501;app=codex:msg={}:state=working\x07",
            STANDARD.encode("new")
        )
    );
}

#[tokio::test]
async fn healing_reasserts_a_pending_record_among_several_backups() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    let working = r#"{"app":"codex","msg":"cur","state":"working"}"#;
    hc.set_owned(term.pid(), working, None);
    let cur = serde_json::from_str::<ProgramStatus>(working).unwrap();
    let other =
        serde_json::from_str::<ProgramStatus>(r#"{"app":"codex","msg":"late","state":"working"}"#)
            .unwrap();
    hc.put_label(&status_label(REQ_A), &encode_saved(&cur).unwrap());
    hc.put_label(&status_label(REQ_B), &encode_saved(&other).unwrap());

    heal(&hc, "req_c").await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        format!(
            "\x18\x1b]7501;app=codex:msg={}:state=working\x07",
            STANDARD.encode("cur")
        ),
        "CAN discards a takeover that may still be pending"
    );
    assert_eq!(hc.label(&status_label(REQ_A)), None);
    assert_eq!(hc.label(&status_label(REQ_B)), None);
}
