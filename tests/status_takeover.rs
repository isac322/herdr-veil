//! Real-PTY tests for the OSC 7501 "needs you" takeover (`herdr_veil::status`).
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs::{self, File};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use herdr_veil::askpass::RequestCleanupGuard;
use herdr_veil::remote::HcClient;
use herdr_veil::status::{BLOCKED_MSG, StatusTakeover, open_terminal_pty};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A PTY whose slave is held only by a child process, like a `herdr-core` terminal.
struct Terminal {
    master: File,
    child: Child,
}

impl Terminal {
    fn spawn() -> Self {
        let mut master = -1;
        let mut slave = -1;
        // SAFETY: valid out-pointers; null name/termios/winsize are allowed.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        // SAFETY: `openpty` returned two fresh descriptors owned here.
        let (master, slave) = unsafe { (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // SAFETY: `master` is a valid open descriptor.
        unsafe {
            let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        let child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::from(slave))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self { master, child }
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
            "#!/bin/sh\n[ \"$1\" = get ] && [ \"$3\" = --json ] || exit 2\n[ -e '{root}/stall' ] && exec sleep 60\n[ -e '{root}/slow' ] && sleep 1\ncat '{state}'\n",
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
        fs::write(
            &self.state,
            format!(r#"{{"address":"t7","state":"live","pid":{pid},"status":{status}}}"#),
        )
        .unwrap();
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
        "\x1b]7501;state=blocked:kind=auth:app={app}:msg={}\x1b\\",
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
    pty.write_all(b"\x1b]7501;state=working\x1b\\").unwrap();
    assert_eq!(term.drain(), b"\x1b]7501;state=working\x1b\\");
}

#[test]
fn rejects_processes_without_a_terminal() {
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

    let takeover = StatusTakeover::begin(&hc.client, "t7")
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
            "\x1b]7501;state=working:app=claude-code:msg={}\x1b\\",
            STANDARD.encode("1 shell still running")
        )
    );
}

#[tokio::test]
async fn never_overwrites_a_report_the_agent_made_meanwhile() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set(term.pid(), r#"{"app":"omp","state":"working"}"#);
    let takeover = StatusTakeover::begin(&hc.client, "t7")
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
    let takeover = StatusTakeover::begin(&hc.client, "t7")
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
        "\x1b]7501;state=working:app=codex\x1b\\"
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
            StatusTakeover::begin(&hc.client, "t7").await.is_none(),
            "{status}"
        );
    }
    assert!(
        StatusTakeover::begin(&hc.client, "peer/t7").await.is_none(),
        "remote addresses are never local PTYs"
    );
    assert!(term.drain().is_empty());
}

#[tokio::test]
async fn drop_path_restore_gives_up_on_a_stuck_core() {
    let mut term = Terminal::spawn();
    let hc = MockHc::new();
    hc.set(term.pid(), r#"{"app":"codex","state":"working"}"#);
    let takeover = StatusTakeover::begin(&hc.client, "t7")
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
        "req_00000000000000000000000000000000".to_owned(),
        "t7".to_owned(),
        hc.client.clone(),
    );
    guard.set_status_takeover(StatusTakeover::begin(&hc.client, "t7").await);
    assert_eq!(
        String::from_utf8(term.drain()).unwrap(),
        blocked_report("codex")
    );

    // The MCP shutdown path aborts a cleanup that is still waiting on `hc get`.
    hc.slow();
    let aborted =
        tokio::time::timeout(std::time::Duration::from_millis(200), guard.cleanup()).await;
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
        "\x1b]7501;state=working:app=codex\x1b\\"
    );
}
