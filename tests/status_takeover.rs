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
    BLOCKED_MSG, ProgramStatus, STATUS_LABEL, StatusTakeover, encode_saved, open_terminal_pty,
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

/// Mock `hc` whose `get` prints the JSON currently stored in `state.json`, or hangs once
/// [`MockHc::stall`] was called.
struct MockHc {
    root: PathBuf,
    state: PathBuf,
    client: HcClient,
}

impl MockHc {
    fn new() -> Self {
        let root = PathBuf::from(format!(
            "/tmp/hv-status-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let state = root.join("state.json");
        let bin = root.join("hc");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{root}/calls'\n[ \"$1\" = get ] && [ \"$3\" = --json ] || exit 2\n[ -e '{root}/stall' ] && exec sleep 60\n[ -e '{root}/slow' ] && sleep 0.4\ncat '{state}'\n",
            root = root.display(),
            state = state.display()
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

    fn set(&self, pid: u32, status: &str) {
        self.set_owned(pid, status, None);
    }

    /// Like [`Self::set`], with the terminal's `veil.req` label naming the owning request.
    fn set_owned(&self, pid: u32, status: &str, owner: Option<&str>) {
        let labels = owner.map_or_else(String::new, |o| {
            format!(r#","labels":{{"veil.req":"{o}"}}"#)
        });
        fs::write(
            &self.state,
            format!(r#"{{"address":"t7","state":"live","pid":{pid},"status":{status}{labels}}}"#),
        )
        .unwrap();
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
}

impl Drop for MockHc {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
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
        "\x1b]7501;app=codex:state=working\x07"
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
async fn restore_is_skipped_while_another_request_owns_the_terminal() {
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

    // Request B replaced A's label while A's dialog was cancelled.
    hc.set_owned(term.pid(), &blocked_status("codex"), Some(REQ_B));
    a.restore(&hc.client).await;
    assert!(term.drain().is_empty(), "B still needs the user");
}

#[tokio::test]
async fn a_superseding_request_adopts_the_takeover_and_restores_last() {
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
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        blocked_report("codex")
    );

    hc.set_owned(term.pid(), &blocked_status("codex"), Some(REQ_B));
    let b = StatusTakeover::begin(&hc.client, "t7", REQ_B)
        .await
        .expect("B adopts A's takeover");
    assert!(term.drain().is_empty(), "adopting writes nothing");

    a.restore(&hc.client).await;
    assert!(term.drain().is_empty());

    hc.set_owned(term.pid(), &blocked_status("codex"), None);
    b.restore(&hc.client).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        "\x1b]7501;app=codex:state=working\x07"
    );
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
        "\x1b]7501;app=codex:state=working\x07"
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

    // B published its label, so A skips its restore; B is then cancelled before its lookup.
    hc.set_owned(term.pid(), &blocked_status("codex"), Some(REQ_B));
    a.restore(&hc.client).await;
    assert!(term.drain().is_empty());

    // B's cleanup cleared its label and heals the takeover nobody owns anymore.
    hc.set_owned(term.pid(), &blocked_status("codex"), None);
    StatusTakeover::heal(&hc.client, "t7", REQ_B).await;
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        "\x1b]7501;app=codex:state=working\x07"
    );

    // Healing never touches a root that shows anything else.
    hc.set_owned(term.pid(), r#"{"app":"codex","state":"idle"}"#, None);
    StatusTakeover::heal(&hc.client, "t7", REQ_B).await;
    assert!(term.drain().is_empty());
}

#[tokio::test]
async fn a_takeover_saves_the_replaced_record_for_adopters() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set(
        term.pid(),
        r#"{"app":"claude-code","msg":"1 shell still running","state":"working"}"#,
    );
    let _a = StatusTakeover::begin(&hc.client, "t7", REQ_A)
        .await
        .expect("takeover");
    term.drain();
    let saved = encode_saved(&ProgramStatus {
        state: "working".into(),
        app: Some("claude-code".into()),
        msg: Some("1 shell still running".into()),
        ..ProgramStatus::default()
    })
    .unwrap();
    assert!(
        hc.calls()
            .lines()
            .any(|l| l == format!("label t7 {STATUS_LABEL}={saved}")),
        "calls: {}",
        hc.calls()
    );
}
