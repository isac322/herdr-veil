use std::process::Command as StdCommand;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use base64::Engine as _;
#[cfg(unix)]
use base64::engine::general_purpose::STANDARD as B64_STD;

#[cfg(unix)]
use herdr_veil::exec_wrap::{
    ExecError, ExecSpec, InjectionTarget, RedactorConfig, execute_from_vault, execute_with_secrets,
};
#[cfg(unix)]
use herdr_veil::protocol::SecretBundle;
#[cfg(unix)]
use herdr_veil::vault_mem::{CommandBinding, SharedMemoryVault, VaultError};

#[cfg(unix)]
fn make_bundle(pairs: &[(&str, &[u8])]) -> SecretBundle {
    let mut bundle = SecretBundle::new();
    for &(name, value) in pairs {
        bundle.insert(name, value.to_vec());
    }
    bundle
}

#[cfg(unix)]
#[tokio::test]
async fn env_injection_isolates_parent_and_redacts_stdout_and_stderr() {
    let var_name = "HERDR_VEIL_TEST_ENV_SECRET_XYZ";
    assert!(std::env::var_os(var_name).is_none());

    let secret = b"s3cr3t/tok+val=1";
    let bundle = make_bundle(&[("api_token", secret)]);

    let spec = ExecSpec {
        injections: vec![InjectionTarget::Env {
            field: Some("api_token".into()),
            var_name: var_name.into(),
        }],
        command: vec![
            "sh".into(),
            "-c".into(),
            format!(
                "printf 'out:%s\\n' \"${var_name}\"; printf 'err:%s\\n' \"${var_name}\" >&2; printf 'len:%s\\n' \"${{#{var_name}}}\""
            ),
        ],
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = execute_with_secrets(&spec, bundle, &mut stdout, &mut stderr)
        .await
        .unwrap();

    assert_eq!(outcome.exit_code, 0);
    assert!(std::env::var_os(var_name).is_none());

    let out_str = String::from_utf8(stdout).unwrap();
    let err_str = String::from_utf8(stderr).unwrap();
    assert_eq!(out_str, format!("out:[REDACTED]\nlen:{}\n", secret.len()));
    assert_eq!(err_str, "err:[REDACTED]\n");
}

#[cfg(unix)]
#[tokio::test]
async fn env_fallback_matches_field_by_var_name_and_redacts_derived_encodings() {
    let secret = b"my super secret/token";
    let b64 = B64_STD.encode(secret);
    let bundle = make_bundle(&[("API_KEY", secret), ("OTHER_FIELD", b"unused-secret")]);

    let spec = ExecSpec {
        injections: vec![InjectionTarget::Env {
            field: None,
            var_name: "API_KEY".into(),
        }],
        command: vec![
            "sh".into(),
            "-c".into(),
            format!("printf 'raw=%s b64=%s\\n' \"$API_KEY\" '{b64}'"),
        ],
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = execute_with_secrets(&spec, bundle, &mut stdout, &mut stderr)
        .await
        .unwrap();

    assert_eq!(outcome.exit_code, 0);
    assert!(stderr.is_empty());
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        "raw=[REDACTED] b64=[REDACTED]\n"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn stdin_injection_delivers_secret_and_closes_eof() {
    let secret = b"stdin-secret-payload-99";
    let bundle = make_bundle(&[("password", secret)]);

    let spec = ExecSpec {
        injections: vec![InjectionTarget::Stdin {
            field: Some("password".into()),
        }],
        command: vec![
            "sh".into(),
            "-c".into(),
            "val=$(cat); printf 'got=%s len=%s\\n' \"$val\" \"${#val}\"".into(),
        ],
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = execute_with_secrets(&spec, bundle, &mut stdout, &mut stderr)
        .await
        .unwrap();

    assert_eq!(outcome.exit_code, 0);
    assert!(stderr.is_empty());
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        format!("got=[REDACTED] len={}\n", secret.len())
    );
}

#[cfg(unix)]
#[tokio::test]
async fn fd_injection_supports_single_multi_and_high_fds() {
    let secret_a = b"alpha-fd-secret";
    let secret_b = b"beta-fd-secret";
    let secret_high = b"high-fd-seven-secret";
    let bundle = make_bundle(&[("a", secret_a), ("b", secret_b), ("high", secret_high)]);

    let spec = ExecSpec {
        injections: vec![
            InjectionTarget::Fd {
                field: Some("a".into()),
                fd: 3,
            },
            InjectionTarget::Fd {
                field: Some("b".into()),
                fd: 4,
            },
            InjectionTarget::Fd {
                field: Some("high".into()),
                fd: 7,
            },
        ],
        command: vec![
            "sh".into(),
            "-c".into(),
            "a=$(cat /dev/fd/3); b=$(cat /dev/fd/4); h=$(cat /dev/fd/7); printf 'a=%s(%s) b=%s(%s) h=%s(%s)\\n' \"$a\" \"${#a}\" \"$b\" \"${#b}\" \"$h\" \"${#h}\"".into(),
        ],
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = execute_with_secrets(&spec, bundle, &mut stdout, &mut stderr)
        .await
        .unwrap();

    assert_eq!(outcome.exit_code, 0);
    assert!(stderr.is_empty());
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        format!(
            "a=[REDACTED]({}) b=[REDACTED]({}) h=[REDACTED]({})\n",
            secret_a.len(),
            secret_b.len(),
            secret_high.len()
        )
    );
}

#[cfg(unix)]
#[tokio::test]
async fn concurrent_chunked_stdout_stderr_and_exit_code_propagation() {
    let secret = b"concurrent-secret-xyz";
    let bundle = make_bundle(&[("tok", secret)]);

    let spec = ExecSpec {
        injections: vec![InjectionTarget::Env {
            field: None,
            var_name: "TOK".into(),
        }],
        command: vec![
            "sh".into(),
            "-c".into(),
            "i=0; while [ $i -lt 5 ]; do printf 'O:%s\\n' \"$TOK\"; printf 'E:%s\\n' \"$TOK\" >&2; i=$((i+1)); done; exit 42".into(),
        ],
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = execute_with_secrets(&spec, bundle, &mut stdout, &mut stderr)
        .await
        .unwrap();

    assert_eq!(outcome.exit_code, 42);
    let out_str = String::from_utf8(stdout).unwrap();
    let err_str = String::from_utf8(stderr).unwrap();
    assert!(!out_str.contains("concurrent-secret-xyz"));
    assert!(!err_str.contains("concurrent-secret-xyz"));
    assert_eq!(out_str.matches("O:[REDACTED]").count(), 5);
    assert_eq!(err_str.matches("E:[REDACTED]").count(), 5);
}

#[cfg(unix)]
#[tokio::test]
async fn execute_from_vault_enforces_single_use_and_binding_before_spawn() {
    let vault = SharedMemoryVault::new();
    let secret = b"vault-bound-secret";

    let bound_cmd = vec!["sh".into(), "-c".into(), "printf '%s' \"$TOK\"".into()];
    let (ref_ok, _) = vault
        .insert_generated(
            make_bundle(&[("tok", secret)]),
            Some(CommandBinding::new(bound_cmd.clone()).unwrap()),
            Some(60),
        )
        .unwrap();

    let spec_ok = ExecSpec {
        injections: vec![InjectionTarget::Env {
            field: None,
            var_name: "TOK".into(),
        }],
        command: bound_cmd,
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = execute_from_vault(&vault, &ref_ok, &spec_ok, &mut stdout, &mut stderr)
        .await
        .unwrap();
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(String::from_utf8(stdout).unwrap(), "[REDACTED]");

    // Second use of the same ref_id must fail without spawning.
    let mut stdout2 = Vec::new();
    let mut stderr2 = Vec::new();
    let second = execute_from_vault(&vault, &ref_ok, &spec_ok, &mut stdout2, &mut stderr2).await;
    assert!(matches!(
        second,
        Err(ExecError::Vault(VaultError::MissingOrConsumed))
    ));

    // Command binding mismatch must not spawn the child process and must destroy the ref_id.
    let marker_path =
        std::env::temp_dir().join(format!("herdr-veil-mismatch-test-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker_path);

    let (ref_bound, _) = vault
        .insert_generated(
            make_bundle(&[("tok", secret)]),
            Some(CommandBinding::new(vec!["echo".into(), "safe".into()]).unwrap()),
            Some(60),
        )
        .unwrap();

    let mismatched_spec = ExecSpec {
        injections: vec![],
        command: vec![
            "sh".into(),
            "-c".into(),
            format!("touch '{}'", marker_path.display()),
        ],
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut out_m = Vec::new();
    let mut err_m = Vec::new();
    let mismatch_res =
        execute_from_vault(&vault, &ref_bound, &mismatched_spec, &mut out_m, &mut err_m).await;
    assert!(matches!(
        mismatch_res,
        Err(ExecError::Vault(VaultError::CommandBindingMismatch { .. }))
    ));
    assert!(!marker_path.exists());
    assert!(vault.is_empty());
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn execute_from_vault_rejects_expired_ref_without_spawning() {
    let vault = SharedMemoryVault::new();
    let (ref_id, _) = vault
        .insert_generated(make_bundle(&[("tok", b"expiring")]), None, Some(2))
        .unwrap();

    tokio::time::advance(Duration::from_secs(3)).await;

    let marker_path =
        std::env::temp_dir().join(format!("herdr-veil-expired-test-{}", std::process::id()));
    let _ = std::fs::remove_file(&marker_path);

    let spec = ExecSpec {
        injections: vec![],
        command: vec![
            "sh".into(),
            "-c".into(),
            format!("touch '{}'", marker_path.display()),
        ],
        inherit_stdin: false,
        tty_mode: herdr_veil::exec_wrap::TtyMode::Never,
        redactor_config: RedactorConfig::default(),
    };

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let res = execute_from_vault(&vault, &ref_id, &spec, &mut stdout, &mut stderr).await;
    assert!(matches!(res, Err(ExecError::Vault(VaultError::Expired))));
    assert!(!marker_path.exists());
}

#[test]
fn binary_cli_validates_exec_arguments() {
    let bin = env!("CARGO_BIN_EXE_herdr-veil");

    let help = StdCommand::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());

    let bad_ref = StdCommand::new(bin)
        .args(["exec", "--ref", "not-a-valid-ref", "--", "true"])
        .output()
        .unwrap();
    assert_eq!(bad_ref.status.code(), Some(2));

    let bad_fd = StdCommand::new(bin)
        .args([
            "exec",
            "--ref",
            "ref_0123456789abcdef_0123456789abcdef0123456789abcdef",
            "--fd",
            "0",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_fd.status.code(), Some(2));

    let valid_syntax = StdCommand::new(bin)
        .env("HERDR_VEIL_RUNTIME_DIR", "/tmp/hv-missing-runtime-dir")
        .env_remove("HERDR_VEIL_IPC")
        .args([
            "exec",
            "--ref",
            "ref_0123456789abcdef_0123456789abcdef0123456789abcdef",
            "--env",
            "TOK",
            "--",
            "true",
        ])
        .output()
        .unwrap();
    assert_eq!(valid_syntax.status.code(), Some(1));
    assert!(!valid_syntax.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn make_cloexec_pipe_guarantees_descriptors_ge_3() {
    use std::os::fd::AsRawFd as _;
    let (r, w) = herdr_veil::os_priv::make_cloexec_pipe().unwrap();
    assert!(r.as_raw_fd() >= 3);
    assert!(w.as_raw_fd() >= 3);
}

#[cfg(unix)]
fn with_single_secret_ref<F>(tag: &str, secret_key: &str, secret_val: &[u8], f: F)
where
    F: FnOnce(std::path::PathBuf, String),
{
    use herdr_veil::ipc::{VaultIpcServer, mcp_socket_path};
    use herdr_veil::protocol::generate_instance_id;

    let instance_id = generate_instance_id().unwrap();
    let dir = std::path::PathBuf::from(format!("/tmp/hv-p1-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let vault = SharedMemoryVault::with_instance_id(&instance_id).unwrap();
    let (ref_id, _) = vault
        .insert_generated(make_bundle(&[(secret_key, secret_val)]), None, Some(60))
        .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt
        .block_on(async { VaultIpcServer::bind(&dir, &instance_id) })
        .unwrap();
    let sock_path = mcp_socket_path(&dir, &instance_id).unwrap();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let srv_thread = std::thread::spawn(move || {
        rt.block_on(async move {
            server
                .serve(vault, async move {
                    let _ = stop_rx.wait_for(|v| *v).await;
                })
                .await
        })
    });

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(sock_path, ref_id)));
    let _ = stop_tx.send(true);
    let srv_res = srv_thread.join();
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(payload) = res {
        std::panic::resume_unwind(payload);
    }
    srv_res.unwrap().unwrap();
}

#[cfg(unix)]
#[test]
fn exec_preflight_typo_preserves_ref_and_binary_blocks_fd0_dev_tty_bypasses() {
    use std::os::unix::process::ExitStatusExt as _;

    let bin = env!("CARGO_BIN_EXE_herdr-veil");
    let secret = b"TOP_SECRET_BYPASS_TOKEN_987";

    with_single_secret_ref("bypass", "TOK", secret, |sock, ref_id| {
        // 1. Typo in nonexistent command must fail BEFORE burning the single-use ref_id.
        let bad_cmd = StdCommand::new(bin)
            .env("HERDR_VEIL_IPC", &sock)
            .args([
                "exec",
                "--ref",
                &ref_id,
                "--env",
                "TOK",
                "--",
                "/nonexistent-herdr-veil-cmd-xyz",
            ])
            .output()
            .unwrap();
        assert_eq!(bad_cmd.status.code(), Some(1));

        // 2. Now run inside a real Python PTY; verify `--tty=never` blocks `>&0` AND `> /dev/tty`,
        // while `Auto` PTY mode preserves `isatty == True` and STILL redacts `> /dev/tty` + `>&0`.
        let py_probe = r#"
import os, pty, select, subprocess, sys
bin_path, sock, ref_id, secret = sys.argv[1:5]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "exec", "--ref", ref_id, "--tty=never", "--env", "TOK", "--",
     "sh", "-c", 'printf "%s" "$TOK" >&0 2>/dev/null || printf "fd0_blocked\\n"; printf "%s" "$TOK" >/dev/tty 2>/dev/null || printf "tty_blocked\\n"'],
    stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
)
os.close(slave)
pty_out = bytearray()
while True:
    if select.select([master], [], [], 0.05)[0]:
        try:
            d = os.read(master, 4096)
            if not d:
                break
            pty_out.extend(d)
        except OSError:
            break
    elif proc.poll() is not None:
        while select.select([master], [], [], 0.01)[0]:
            try:
                d = os.read(master, 4096)
                if not d:
                    break
                pty_out.extend(d)
            except OSError:
                break
        break
out, err = proc.communicate(timeout=5)
os.close(master)
assert proc.returncode == 0, (proc.returncode, out, err)
assert secret.encode() not in pty_out, f"leaked on pty master: {pty_out!r}"
assert secret.encode() not in out, f"leaked on stdout: {out!r}"
assert secret.encode() not in err, f"leaked on stderr: {err!r}"
assert b"fd0_blocked" in out and b"tty_blocked" in out, out
"#;
        let out = StdCommand::new("python3")
            .args([
                "-c",
                py_probe,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
                "TOP_SECRET_BYPASS_TOKEN_987",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });

    // 3. Auto PTY preserves isatty(0/1/2) & redacts master; piped stdout gives isatty(1)==False + binary clean.
    with_single_secret_ref("pty_auto", "TOK", secret, |sock, ref_id| {
        let py_pty = r#"
import os, pty, select, subprocess, sys
bin_path, sock, ref_id, secret = sys.argv[1:5]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "exec", "--ref", ref_id, "--env", "TOK", "--",
     "python3", "-c", "import os,sys; print([os.isatty(0),os.isatty(1),os.isatty(2)], os.environ['TOK'], flush=True)"],
    stdin=slave, stdout=slave, stderr=slave,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
)
os.close(slave)
buf = bytearray()
while True:
    if select.select([master], [], [], 0.05)[0]:
        try:
            d = os.read(master, 4096)
            if not d:
                break
            buf.extend(d)
        except OSError:
            break
    elif proc.poll() is not None:
        while select.select([master], [], [], 0.01)[0]:
            try:
                d = os.read(master, 4096)
                if not d:
                    break
                buf.extend(d)
            except OSError:
                break
        break
rc = proc.wait(timeout=5)
os.close(master)
assert rc == 0, (rc, buf)
assert b"[True, True, True]" in buf, buf
assert b"[REDACTED]" in buf, buf
assert secret.encode() not in buf, buf
"#;
        let out = StdCommand::new("python3")
            .args([
                "-c",
                py_pty,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
                "TOP_SECRET_BYPASS_TOKEN_987",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });

    // 3b. Auto mode with PTY stdin+stderr and PIPED stdout preserves isatty(1)==False and binary LF.
    with_single_secret_ref("pty_piped_stdout", "TOK", secret, |sock, ref_id| {
        let py_piped = r#"
import os, pty, select, subprocess, sys
bin_path, sock, ref_id = sys.argv[1:4]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "exec", "--ref", ref_id, "--env", "TOK", "--",
     "python3", "-c", "import os,sys; sys.stdout.buffer.write(b'tty=' + str(os.isatty(1)).encode() + b'\\n\\x00\\xff'); sys.stdout.buffer.flush()"],
    stdin=slave, stdout=subprocess.PIPE, stderr=slave,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
)
os.close(slave)
out, _ = proc.communicate(timeout=5)
os.close(master)
assert proc.returncode == 0, (proc.returncode, out)
assert out == b"tty=False\n\x00\xff", f"unexpected stdout bytes: {out!r}"
"#;
        let out = StdCommand::new("python3")
            .args(["-c", py_piped, bin, sock.to_str().unwrap(), &ref_id])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });

    // 4. SIGPIPE propagation: downstream closes -> `exec` dies with SIGPIPE.
    with_single_secret_ref("sigpipe", "TOK", secret, |sock, ref_id| {
        let py_sigpipe = r#"
import os, signal, subprocess, sys
bin_path, sock, ref_id = sys.argv[1:4]
proc = subprocess.Popen(
    [bin_path, "exec", "--ref", ref_id, "--env", "TOK", "--",
     "python3", "-c", "import sys\nfor _ in range(100000):\n sys.stdout.write('line-data-' + 'A'*64 + '\\n')\n"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
)
first = proc.stdout.readline()
assert first.startswith(b"line-data-"), first
proc.stdout.close()
rc = proc.wait(timeout=5)
assert rc == -signal.SIGPIPE, f"expected -SIGPIPE ({-signal.SIGPIPE}), got {rc}"
"#;
        let out = StdCommand::new("python3")
            .args(["-c", py_sigpipe, bin, sock.to_str().unwrap(), &ref_id])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });

    // 5. PID-tracked SIGTERM leaves zero orphan children and preserves WIFSIGNALED(SIGTERM).
    with_single_secret_ref("sigterm", "TOK", secret, |sock, ref_id| {
        let pid_file = std::path::PathBuf::from(format!("/tmp/hv-p1-pid-{}", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);

        let mut child = StdCommand::new(bin)
            .env("HERDR_VEIL_IPC", &sock)
            .args([
                "exec",
                "--ref",
                &ref_id,
                "--tty=never",
                "--env",
                "TOK",
                "--",
                "sh",
                "-c",
                &format!("echo $$ > '{}'; exec sleep 25", pid_file.display()),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let target_pid: i32 = loop {
            if let Ok(s) = std::fs::read_to_string(&pid_file)
                && let Ok(p) = s.trim().parse::<i32>()
            {
                break p;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "pid_file never written"
            );
            std::thread::sleep(Duration::from_millis(20));
        };

        let _ = StdCommand::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(15));

        std::thread::sleep(Duration::from_millis(100));
        let alive = StdCommand::new("kill")
            .args(["-0", &target_pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success();
        let _ = std::fs::remove_file(&pid_file);
        assert!(!alive, "orphan child PID {target_pid} remained alive!");
    });
}

#[cfg(unix)]
#[test]
fn pty_multiline_pem_redacts_completely_and_tty_always_epipe_exits_cleanly() {
    let bin = env!("CARGO_BIN_EXE_herdr-veil");
    let pem = b"-----BEGIN PRIVATE KEY-----\nLINE1_SECRET_XYZ\nLINE2_SECRET_ABC\n-----END PRIVATE KEY-----";

    with_single_secret_ref("pty_pem", "PEM", pem, |sock, ref_id| {
        let py_pem_pty = r#"
import os, pty, select, subprocess, sys
bin_path, sock, ref_id, pem = sys.argv[1:5]
master, slave = pty.openpty()
proc = subprocess.Popen(
    [bin_path, "exec", "--ref", ref_id, "--env", "PEM", "--",
     sys.executable, "-c", "import os,sys; sys.stdout.write('HDR\\n' + os.environ['PEM'] + '\\nTRL\\n'); sys.stdout.flush()"],
    stdin=slave, stdout=slave, stderr=slave,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
)
os.close(slave)
buf = bytearray()
while True:
    if select.select([master], [], [], 0.05)[0]:
        try:
            d = os.read(master, 4096)
            if not d:
                break
            buf.extend(d)
        except OSError:
            break
    elif proc.poll() is not None:
        while select.select([master], [], [], 0.01)[0]:
            try:
                d = os.read(master, 4096)
                if not d:
                    break
                buf.extend(d)
            except OSError:
                break
        break
rc = proc.wait(timeout=5)
os.close(master)
assert rc == 0, (rc, buf)
assert b"[REDACTED]" in buf, buf
for needle in [b"LINE1_SECRET_XYZ", b"LINE2_SECRET_ABC", b"BEGIN PRIVATE KEY"]:
    assert needle not in buf, f"leaked {needle!r} in PTY output: {buf!r}"
"#;
        let out = StdCommand::new("python3")
            .args([
                "-c",
                py_pem_pty,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
                std::str::from_utf8(pem).unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });

    // Forced `--tty=always` with a Python child ignoring SIGPIPE must terminate promptly on EPIPE.
    with_single_secret_ref(
        "pty_epipe",
        "TOK",
        b"SECRET_PTY_EPIPE_12345",
        |sock, ref_id| {
            let py_epipe = r#"
import signal, subprocess, sys, time
bin_path, sock, ref_id = sys.argv[1:4]
t0 = time.monotonic()
proc = subprocess.Popen(
    [bin_path, "exec", "--ref", ref_id, "--tty=always", "--env", "TOK", "--",
     sys.executable, "-c", "while True:\n print('stream-line-' + 'Z'*40, flush=True)\n"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={**__import__("os").environ, "HERDR_VEIL_IPC": sock},
)
line = proc.stdout.readline()
assert b"stream-line-" in line, line
proc.stdout.close()
rc = proc.wait(timeout=3)
dt = time.monotonic() - t0
assert rc == -signal.SIGPIPE, f"expected -SIGPIPE, got {rc} in {dt:.2f}s"
"#;
            let out = StdCommand::new("python3")
                .args(["-c", py_epipe, bin, sock.to_str().unwrap(), &ref_id])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        },
    );
}

#[cfg(unix)]
#[test]
fn non_allowlisted_inherited_fd_is_blocked_and_fd_collision_reports_spawn_error() {
    let bin = env!("CARGO_BIN_EXE_herdr-veil");
    let secret = b"FD7_LEAK_GUARD_SECRET_999";

    with_single_secret_ref("fd7_block", "TOK", secret, |sock, ref_id| {
        let py_fd_leak = r#"
import os, subprocess, sys
bin_path, sock, ref_id, secret = sys.argv[1:5]
r_fd, w_fd = os.pipe()
os.dup2(w_fd, 7)
os.close(w_fd)
os.set_inheritable(7, True)
proc = subprocess.Popen(
    [bin_path, "exec", "--ref", ref_id, "--tty=never", "--env", "TOK", "--",
     "sh", "-c", 'printf "%s" "$TOK" >&7 2>/dev/null || printf "fd7_blocked\\n"'],
    pass_fds=[7],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
)
os.close(7)
out, err = proc.communicate(timeout=5)
leaked = os.read(r_fd, 4096)
os.close(r_fd)
assert secret.encode() not in leaked and leaked == b"", f"fd7 leaked: {leaked!r}"
assert b"fd7_blocked" in out, (proc.returncode, out, err)
"#;
        let out = StdCommand::new("python3")
            .args([
                "-c",
                py_fd_leak,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
                std::str::from_utf8(secret).unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });

    // Reserve high-probability `std` internal error pipe FDs (`--fd 3` & `--fd 4`) with nonexistent cmd.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let res = rt.block_on(async {
        let spec = ExecSpec {
            injections: vec![
                InjectionTarget::Fd {
                    field: Some("a".into()),
                    fd: 3,
                },
                InjectionTarget::Fd {
                    field: Some("b".into()),
                    fd: 4,
                },
            ],
            command: vec!["/nonexistent-herdr-veil-fd-collision-xyz".into()],
            ..Default::default()
        };
        let bundle = make_bundle(&[("a", b"secret_a"), ("b", b"secret_b")]);
        execute_with_secrets(&spec, bundle, tokio::io::sink(), tokio::io::sink()).await
    });
    assert!(
        matches!(res, Err(ExecError::SpawnFailed(_))),
        "expected SpawnFailed, got {res:?}"
    );
}

#[cfg(unix)]
#[test]
fn tty_always_flushes_finite_stdin_without_newline_and_handles_ignored_sigchld_and_open_target_fd()
{
    let bin = env!("CARGO_BIN_EXE_herdr-veil");

    // 1. Finite non-TTY stdin without trailing `\n` under `--tty=always` must flush via double-VEOF and exit 0.
    with_single_secret_ref(
        "tty_eof_no_nl",
        "TOK",
        b"SECRET_TTY_EOF_999",
        |sock, ref_id| {
            let out = StdCommand::new("python3")
                .args([
                    "-c",
                    r#"
import os, subprocess, sys
bin_path, sock, ref_id = sys.argv[1:4]
proc = subprocess.run(
    [bin_path, "exec", "--ref", ref_id, "--tty=always", "--env", "TOK", "--", "cat"],
    input=b"abc",
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
    timeout=5,
)
assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
assert b"abc" in proc.stdout, proc.stdout
"#,
                    bin,
                    sock.to_str().unwrap(),
                    &ref_id,
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "tty_always_no_nl stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        },
    );

    // 2. Inherited SIGCHLD = SIG_IGN in wrapper parent must not cause ECHILD / hang.
    with_single_secret_ref(
        "sigchld_ign",
        "TOK",
        b"SECRET_SIGCHLD_999",
        |sock, ref_id| {
            let out = StdCommand::new("python3")
            .args([
                "-c",
                r#"
import os, signal, subprocess, sys
bin_path, sock, ref_id = sys.argv[1:4]
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
proc = subprocess.run(
    [bin_path, "exec", "--ref", ref_id, "--tty=never", "--env", "TOK", "--", "sh", "-c", "printf ok_chld"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
    timeout=5,
)
assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
assert proc.stdout == b"ok_chld", proc.stdout
"#,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
            ])
            .output()
            .unwrap();
            assert!(
                out.status.success(),
                "sigchld_ign stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        },
    );

    // 3. Atomic FD slot reservation with pre-opened inherited FD 7 and free FD 8 simultaneously.
    with_single_secret_ref(
        "fd_reserve_open",
        "TOK",
        b"SECRET_FD7_8_RESERVE",
        |sock, ref_id| {
            let out = StdCommand::new("python3")
            .args([
                "-c",
                r#"
import os, subprocess, sys
bin_path, sock, ref_id = sys.argv[1:4]
r_fd, w_fd = os.pipe()
os.dup2(r_fd, 7)
os.close(r_fd)
os.set_inheritable(7, True)
os.write(w_fd, b"STALE_FD7")
os.close(w_fd)
proc = subprocess.run(
    [bin_path, "exec", "--ref", ref_id, "--tty=never", "--fd", "7:TOK", "--fd", "8:TOK", "--",
     "python3", "-c", "import os; a = os.read(7, 256); b = os.read(8, 256); assert a == b and len(a) > 0, (a, b); print('fd_ok', len(a))"],
    pass_fds=[7],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
    timeout=5,
)
os.close(7)
assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
assert b"fd_ok" in proc.stdout, proc.stdout
"#,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
            ])
            .output()
            .unwrap();
            assert!(
                out.status.success(),
                "fd_reserve_open stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        },
    );
}

#[cfg(unix)]
#[test]
fn shared_sink_split_secret_across_stdout_and_stderr_is_redacted_cleanly() {
    let bin = env!("CARGO_BIN_EXE_herdr-veil");
    let secret = b"SPLIT_SINK_SECRET_1234567890_XYZ";

    with_single_secret_ref("shared_sink_split", "TOK", secret, |sock, ref_id| {
        let out = StdCommand::new("python3")
            .args([
                "-c",
                r#"
import os, subprocess, sys
bin_path, sock, ref_id, secret = sys.argv[1:5]
child_code = (
    "import os, sys; s = os.environ['TOK']; "
    "sys.stdout.write('pre:' + s[:10]); sys.stdout.flush(); sys.stdout.close(); "
    "sys.stderr.write(s[10:] + ':post\\n'); sys.stderr.flush()"
)
proc = subprocess.run(
    [bin_path, "exec", "--ref", ref_id, "--tty=never", "--env", "TOK", "--",
     "python3", "-c", child_code],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
    timeout=5,
)
assert proc.returncode == 0, (proc.returncode, proc.stdout)
assert secret.encode() not in proc.stdout, proc.stdout
assert secret[:10].encode() not in proc.stdout, proc.stdout
assert secret[10:].encode() not in proc.stdout, proc.stdout
assert proc.stdout == b"pre:[REDACTED]:post\n", proc.stdout
"#,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
                std::str::from_utf8(secret).unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "shared_sink_split stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

#[cfg(unix)]
#[test]
fn concurrent_stdout_secret_prefix_with_stderr_noise_does_not_leak_when_separate_sinks() {
    let bin = env!("CARGO_BIN_EXE_herdr-veil");
    let secret = b"CONCURRENT_OUT_PREFIX_987654321";

    with_single_secret_ref("sep_sink_concurrent", "TOK", secret, |sock, ref_id| {
        let out = StdCommand::new("python3")
            .args([
                "-c",
                r#"
import os, subprocess, sys
bin_path, sock, ref_id, secret = sys.argv[1:5]
child_code = (
    "import os, sys, time; s = os.environ['TOK']; "
    "sys.stdout.write('out:' + s[:12]); sys.stdout.flush(); "
    "sys.stderr.write('err:noise\\n'); sys.stderr.flush(); "
    "time.sleep(0.03); "
    "sys.stdout.write(s[12:] + ':end\\n'); sys.stdout.flush()"
)
proc = subprocess.run(
    [bin_path, "exec", "--ref", ref_id, "--tty=never", "--env", "TOK", "--",
     "python3", "-c", child_code],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    env={**os.environ, "HERDR_VEIL_IPC": sock},
    timeout=5,
)
assert proc.returncode == 0, (proc.returncode, proc.stdout, proc.stderr)
assert proc.stderr == b"err:noise\n", proc.stderr
assert proc.stdout == b"out:[REDACTED]:end\n", proc.stdout
"#,
                bin,
                sock.to_str().unwrap(),
                &ref_id,
                std::str::from_utf8(secret).unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sep_sink_concurrent stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    });
}
