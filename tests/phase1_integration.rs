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
