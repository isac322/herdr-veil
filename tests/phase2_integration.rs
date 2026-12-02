#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use herdr_veil::protocol::{RequestMetadata, is_valid_req_id};
use herdr_veil::remote::{HcClient, VEIL_REQUEST_LABEL};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct MockHcHarness {
    root: PathBuf,
    runtime_dir: PathBuf,
    hc_bin: PathBuf,
    log_file: PathBuf,
}

impl MockHcHarness {
    fn new(name: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        // Keep path short so Unix domain sockets inside runtime_dir stay well under 100 bytes.
        let root = PathBuf::from(format!("/tmp/hv-p2-{name}-{pid}-{seq}"));
        let runtime_dir = root.join("run");
        let hc_bin = root.join("hc");
        let log_file = root.join("hc.log");

        fs::create_dir_all(&runtime_dir).unwrap();
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let script = format!(
            r#"#!/bin/sh
set -eu
LOG_FILE="{log_path}"
line="ARGV:"
for a in "$@"; do
  line="$line [$a]"
done
printf '%s\n' "$line" >> "$LOG_FILE"

cmd="${{1:-}}"
shift || true
case "$cmd" in
  label)
    term="${{1:?}}"
    kv="${{2:?}}"
    key="${{kv%%=*}}"
    val="${{kv#*=}}"
    if [ -n "$val" ]; then
      printf '%s\n' "$key=$val" > "${{LOG_FILE}}.lbl"
    else
      rm -f "${{LOG_FILE}}.lbl"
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
            log_path = log_file.display()
        );

        // Write executable script in an isolated child process so parallel test
        // forks never inherit a writable FD to `hc_bin` (prevents Linux ETXTBSY).
        let mut writer = StdCommand::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 0755 \"$1\"", "sh"])
            .arg(&hc_bin)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let status = writer.wait().unwrap();
        assert!(status.success(), "failed to write mock hc script: {status}");
        fs::write(&log_file, "").unwrap();

        Self {
            root,
            runtime_dir,
            hc_bin,
            log_file,
        }
    }

    fn read_log(&self) -> String {
        fs::read_to_string(&self.log_file).unwrap_or_default()
    }

    fn wait_for_req_id(&self, terminal: &str, timeout: Duration) -> String {
        let needle = format!("[label] [{terminal}] [{VEIL_REQUEST_LABEL}=");
        let deadline = Instant::now() + timeout;
        loop {
            let log = self.read_log();
            for line in log.lines() {
                if let Some(rest) = line.split(&needle).nth(1)
                    && let Some(req_id) = rest.strip_suffix(']')
                    && is_valid_req_id(req_id)
                {
                    return req_id.to_owned();
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for mock hc label in log:\n{log}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn assert_runtime_clean(&self) {
        let entries: Vec<_> = fs::read_dir(&self.runtime_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.is_empty(),
            "expected clean runtime dir {}, found: {entries:?}",
            self.runtime_dir.display()
        );
    }

    fn apply_env(&self, cmd: &mut StdCommand) {
        cmd.env("HERDR_VEIL_HC_BIN", &self.hc_bin)
            .env("HERDR_VEIL_RUNTIME_DIR", &self.runtime_dir);
    }
}

impl Drop for MockHcHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn herdr_veil_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_herdr-veil"))
}

#[test]
fn mock_hc_e2e_askpass_meta_deliver_ok_cleans_labels_and_keeps_secret_off_argv_and_disk() {
    let h = MockHcHarness::new("ok");
    let secret = "s3cr3t-sudo-pw-!@#";

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t99")
        .env("SUDO_COMMAND", "nixos-rebuild switch")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "[sudo] password for alice:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_child = askpass_cmd.spawn().unwrap();
    let req_id = h.wait_for_req_id("t99", Duration::from_secs(5));

    // Fetch non-secret metadata via `herdr-veil meta <req_id>`.
    let mut meta_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut meta_cmd);
    let meta_out = meta_cmd.args(["meta", &req_id]).output().unwrap();
    assert!(
        meta_out.status.success(),
        "meta stderr: {}",
        String::from_utf8_lossy(&meta_out.stderr)
    );
    let meta_json = String::from_utf8(meta_out.stdout).unwrap();
    assert!(!meta_json.contains(secret));
    let meta: RequestMetadata = serde_json::from_str(&meta_json).unwrap();
    assert_eq!(meta.req_id, req_id);
    assert_eq!(meta.terminal.as_deref(), Some("t99"));
    assert!(meta.purpose.contains("nixos-rebuild switch"));
    assert_eq!(meta.fields.len(), 1);
    assert_eq!(meta.fields[0].name, "password");
    assert!(meta.fields[0].masked);

    // Deliver secret strictly over stdin.
    let mut deliver_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut deliver_cmd);
    deliver_cmd
        .args(["deliver", &req_id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut deliver_child = deliver_cmd.spawn().unwrap();
    {
        let payload = serde_json::json!({
            "kind": "submit",
            "req_id": req_id,
            "fields": { "password": secret }
        });
        let mut sin = deliver_child.stdin.take().unwrap();
        sin.write_all(payload.to_string().as_bytes()).unwrap();
    }
    let deliver_out = deliver_child.wait_with_output().unwrap();
    assert!(
        deliver_out.status.success(),
        "deliver stderr: {}",
        String::from_utf8_lossy(&deliver_out.stderr)
    );

    let askpass_out = askpass_child.wait_with_output().unwrap();
    assert!(
        askpass_out.status.success(),
        "askpass stderr: {}",
        String::from_utf8_lossy(&askpass_out.stderr)
    );
    assert_eq!(
        String::from_utf8(askpass_out.stdout).unwrap(),
        format!("{secret}\n")
    );
    assert!(!String::from_utf8_lossy(&askpass_out.stderr).contains(secret));

    let log = h.read_log();
    assert!(
        log.contains(&format!("[label] [t99] [{VEIL_REQUEST_LABEL}={req_id}]")),
        "log:\n{log}"
    );
    assert!(
        log.contains(&format!("[label] [t99] [{VEIL_REQUEST_LABEL}=]")),
        "log:\n{log}"
    );
    assert!(!log.contains(secret));
    h.assert_runtime_clean();
}

#[test]
fn mock_hc_e2e_askpass_deliver_cancel_exits_nonzero_and_cleans_up() {
    let h = MockHcHarness::new("cancel");

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t42")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "SSH passphrase:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_child = askpass_cmd.spawn().unwrap();
    let req_id = h.wait_for_req_id("t42", Duration::from_secs(5));

    let mut deliver_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut deliver_cmd);
    let deliver_out = deliver_cmd
        .args(["deliver", &req_id, "--cancel", "--reason", "user_cancelled"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(deliver_out.status.success());

    let askpass_out = askpass_child.wait_with_output().unwrap();
    assert_eq!(askpass_out.status.code(), Some(1));
    assert!(askpass_out.stdout.is_empty());

    let log = h.read_log();
    assert!(log.contains("[label] [t42] [veil.req=]"));
    h.assert_runtime_clean();
}

#[test]
fn mock_hc_e2e_askpass_deliver_timeout_and_natural_timeout_exit_nonzero_and_clean_up() {
    // Case A: explicit `deliver <req_id> --timeout`
    let h1 = MockHcHarness::new("to_msg");
    let mut cmd1 = StdCommand::new(herdr_veil_bin());
    h1.apply_env(&mut cmd1);
    cmd1.env("HC_TERMINAL_ID", "t11")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "Git password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let child1 = cmd1.spawn().unwrap();
    let req1 = h1.wait_for_req_id("t11", Duration::from_secs(5));

    let mut deliver_cmd = StdCommand::new(herdr_veil_bin());
    h1.apply_env(&mut deliver_cmd);
    let deliver_out = deliver_cmd
        .args(["deliver", &req1, "--timeout"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(deliver_out.status.success());

    let out1 = child1.wait_with_output().unwrap();
    assert_eq!(out1.status.code(), Some(1));
    assert!(out1.stdout.is_empty());
    assert!(h1.read_log().contains("[label] [t11] [veil.req=]"));
    h1.assert_runtime_clean();

    // Case B: natural 1s timeout in askpass with no delivery
    let h2 = MockHcHarness::new("to_nat");
    let mut cmd2 = StdCommand::new(herdr_veil_bin());
    h2.apply_env(&mut cmd2);
    cmd2.env("HC_TERMINAL_ID", "t12")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "1")
        .args(["askpass", "Git password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out2 = cmd2.output().unwrap();
    assert_eq!(out2.status.code(), Some(1));
    assert!(out2.stdout.is_empty());
    assert!(h2.read_log().contains("[label] [t12] [veil.req=]"));
    h2.assert_runtime_clean();
}

#[tokio::test]
async fn hc_client_exec_stdout_and_exec_stdin_remote_preserve_secret_boundary() {
    let h = MockHcHarness::new("hc_exec");
    let client = HcClient::new(&h.hc_bin);

    let out = client
        .exec_stdout(
            Some("mac-mini"),
            &["printf".into(), "%s".into(), "meta-ok".into()],
        )
        .await
        .unwrap();
    assert_eq!(out, b"meta-ok");

    let secret_payload = b"remote-secret-stdin-payload";
    let piped = client
        .exec_stdin(Some("mac-mini"), &["cat".into()], secret_payload)
        .await
        .unwrap();
    assert_eq!(piped, secret_payload);

    let log = h.read_log();
    assert!(log.contains("[exec] [--on] [mac-mini] [--] [printf] [%s] [meta-ok]"));
    assert!(log.contains("[exec] [--on] [mac-mini] [-i] [--] [cat]"));
    assert!(!log.contains("remote-secret-stdin-payload"));
}
