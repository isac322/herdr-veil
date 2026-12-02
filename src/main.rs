#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};

use herdr_veil::exec_wrap::{
    ExecError, ExecSpec, InjectionTarget, RedactorConfig, TtyMode, execute_with_secrets_os,
    parse_env_spec, parse_fd_spec, parse_stdin_spec, preflight_command_exists,
};
use herdr_veil::protocol::{FieldSpec, is_valid_ref_id};
use herdr_veil::remote::DeliverMode;
use herdr_veil::service::{ServiceAction, ServiceTarget};
use herdr_veil::vault_mem::parse_field_spec;
use herdr_veil::{askpass, ipc, mcp, os_priv, protocol, remote, service, vault_mem, watch};

#[derive(Debug, Parser)]
#[command(
    name = "herdr-veil",
    version,
    about = "Ephemeral, zero-storage blind secret handoff for Herdr (herdr-app + herdr-core)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// SUDO_ASKPASS / SSH_ASKPASS / GIT_ASKPASS entrypoint
    Askpass {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        prompt: Vec<String>,
    },
    /// Request ephemeral secret(s) via Herdr.app and inject directly into a child command
    Ask(AskArgs),
    /// Inject a one-time ref into a child process with output redaction
    Exec(ExecArgs),
    /// Run the MCP stdio server (session-scoped in-memory vault + request_secret)
    Mcp,
    /// Run the UI-host hc events watcher and on-demand loopback bridge
    Watch,
    /// Deliver stdin payload from UI host to waiting agent-host request
    Deliver(DeliverArgs),
    /// Print non-secret request metadata JSON by req_id
    Meta {
        /// Request identifier (`req_<32-hex>`)
        req_id: String,
    },
    /// Install, uninstall, or inspect UI-host watcher user service
    Service(ServiceArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ServiceCliAction {
    Install,
    Uninstall,
    Status,
}

impl From<ServiceCliAction> for ServiceAction {
    fn from(value: ServiceCliAction) -> Self {
        match value {
            ServiceCliAction::Install => Self::Install,
            ServiceCliAction::Uninstall => Self::Uninstall,
            ServiceCliAction::Status => Self::Status,
        }
    }
}

#[derive(Debug, Args, PartialEq, Eq)]
struct ServiceArgs {
    /// Service lifecycle action
    #[arg(value_enum)]
    action: ServiceCliAction,

    /// Print planned manifest and commands without modifying disk or OS services
    #[arg(long)]
    dry_run: bool,

    /// Target OS service manager (defaults to current host OS)
    #[arg(long, value_enum)]
    target: Option<ServiceTarget>,

    /// Explicit path to herdr-veil binary recorded in the service manifest
    #[arg(long, value_name = "PATH")]
    bin: Option<PathBuf>,

    /// Override base directory for writing/inspecting manifests (skips OS service registration)
    #[arg(long, value_name = "DIR")]
    base_dir: Option<PathBuf>,
}

#[derive(Debug, Args, PartialEq, Eq)]
struct DeliverArgs {
    /// Request identifier (`req_<32-hex>`)
    req_id: String,

    /// Cancel the pending request without delivering secrets
    #[arg(long, conflicts_with = "timeout")]
    cancel: bool,

    /// Optional cancellation reason (used with --cancel)
    #[arg(long, requires = "cancel", default_value = "cancelled")]
    reason: String,

    /// Mark the pending request as timed out without delivering secrets
    #[arg(long, conflicts_with = "cancel")]
    timeout: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
enum TtyCliMode {
    #[default]
    Auto,
    Always,
    Never,
}

impl From<TtyCliMode> for TtyMode {
    fn from(value: TtyCliMode) -> Self {
        match value {
            TtyCliMode::Auto => Self::Auto,
            TtyCliMode::Always => Self::Always,
            TtyCliMode::Never => Self::Never,
        }
    }
}

#[derive(Debug, Args, PartialEq, Eq)]
struct InjectionFlags {
    /// Inject secret into child environment (`FIELD=VAR` or `VAR`)
    #[arg(long = "env", value_name = "FIELD=VAR|VAR")]
    env: Vec<String>,

    /// Stream secret field to child stdin (`--stdin` or `--stdin=FIELD`)
    #[arg(
        long = "stdin",
        value_name = "FIELD",
        num_args = 0..=1,
        default_missing_value = "",
        require_equals = true
    )]
    stdin: Option<String>,

    /// Stream secret field to Unix child file descriptor (`N` or `N:FIELD`)
    #[arg(long = "fd", value_name = "N[:FIELD]")]
    fd: Vec<String>,

    /// PTY allocation policy (`auto` attaches PTY only when all stdio FDs share one TTY)
    #[arg(long = "tty", value_enum, default_value_t = TtyCliMode::Auto)]
    tty: TtyCliMode,

    /// Command and arguments to execute
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Args, PartialEq, Eq)]
struct ExecArgs {
    /// One-time secret reference handle (`ref_<instance_id>_<32hex>`)
    #[arg(long = "ref", value_name = "REF_ID")]
    ref_id: String,

    #[command(flatten)]
    target: InjectionFlags,
}

#[derive(Debug, Args, PartialEq, Eq)]
struct AskArgs {
    /// Human-readable purpose displayed in the Herdr.app prompt dialog
    #[arg(long, value_name = "TEXT")]
    purpose: String,

    /// Requested secret field (`NAME`, `NAME:masked`, or `NAME:plain`)
    #[arg(long = "field", value_name = "NAME[:plain|masked]")]
    fields: Vec<String>,

    /// In-memory TTL metadata in seconds (1..=300)
    #[arg(long, value_name = "SECS")]
    ttl: Option<u64>,

    /// Seconds to wait for the user to complete the dialog (1..=600)
    #[arg(long, value_name = "SECS")]
    timeout: Option<u64>,

    #[command(flatten)]
    target: InjectionFlags,
}

fn build_exec_spec(target: &InjectionFlags) -> Result<ExecSpec, ExecError> {
    let mut injections: Vec<InjectionTarget> = Vec::with_capacity(
        target.env.len() + target.fd.len() + usize::from(target.stdin.is_some()),
    );

    for spec in &target.env {
        injections.push(parse_env_spec(spec)?);
    }
    if let Some(stdin_field) = &target.stdin {
        injections.push(parse_stdin_spec(Some(stdin_field.as_str()))?);
    }
    for spec in &target.fd {
        injections.push(parse_fd_spec(spec)?);
    }

    let spec = ExecSpec {
        injections,
        command: target.command.clone(),
        inherit_stdin: target.stdin.is_none(),
        tty_mode: target.tty.into(),
        redactor_config: RedactorConfig::default(),
    };
    spec.validate()?;
    Ok(spec)
}

fn run_exec_cli(args: ExecArgs) -> ExitCode {
    if !is_valid_ref_id(&args.ref_id) {
        eprintln!(
            "herdr-veil exec: invalid --ref '{}': expected ref_<16-hex>_<32-hex>",
            args.ref_id
        );
        return ExitCode::from(2);
    }

    let spec = match build_exec_spec(&args.target) {
        Ok(spec) => spec,
        Err(err) => {
            eprintln!("herdr-veil exec: {err}");
            return ExitCode::from(2);
        }
    };

    if let Err(err) = preflight_command_exists(&spec.command[0]) {
        eprintln!("herdr-veil exec: {err}");
        return ExitCode::from(1);
    }

    let reqs = spec.field_requirements();
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("herdr-veil: failed to initialize async runtime: {err}");
            return ExitCode::from(1);
        }
    };
    let secrets_res = rt.block_on(ipc::take_from_vault_ipc_with_requirements(
        &args.ref_id,
        &spec.command,
        &reqs,
    ));
    drop(rt);

    let secrets = match secrets_res {
        Ok(secrets) => secrets,
        Err(err) => {
            eprintln!("herdr-veil exec: {err}");
            return ExitCode::from(1);
        }
    };

    match execute_with_secrets_os(&spec, secrets) {
        Ok(outcome) => {
            #[cfg(unix)]
            if let Some(sig) = outcome.terminating_signal {
                os_priv::reraise_signal(sig);
            }
            if outcome.exit_code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(u8::try_from(outcome.exit_code).unwrap_or(1))
            }
        }
        Err(err) => {
            eprintln!("herdr-veil exec: {err}");
            ExitCode::from(1)
        }
    }
}

async fn run_ask_cli(args: AskArgs) -> ExitCode {
    let spec = match build_exec_spec(&args.target) {
        Ok(spec) => spec,
        Err(err) => {
            eprintln!("herdr-veil ask: {err}");
            return ExitCode::from(2);
        }
    };

    let mut fields: Vec<FieldSpec> = Vec::with_capacity(args.fields.len());
    for raw in &args.fields {
        match parse_field_spec(raw) {
            Ok(field) => fields.push(field),
            Err(err) => {
                eprintln!("herdr-veil ask: {err}");
                return ExitCode::from(2);
            }
        }
    }

    vault_mem::run_ask(args.purpose, fields, args.ttl, args.timeout, spec).await
}

fn run_with_tokio<F: std::future::Future<Output = ExitCode>>(fut: F) -> ExitCode {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(fut),
        Err(err) => {
            eprintln!("herdr-veil: failed to initialize async runtime: {err}");
            ExitCode::from(1)
        }
    }
}

fn is_askpass_multicall(arg0: &std::ffi::OsStr) -> bool {
    Path::new(arg0)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| stem == "herdr-veil-askpass")
}

fn main() -> ExitCode {
    if let Some(arg0) = std::env::args_os().next()
        && is_askpass_multicall(&arg0)
    {
        os_priv::harden_process(false);
        let prompt: Vec<String> = std::env::args().skip(1).collect();
        return run_with_tokio(askpass::run_askpass(prompt));
    }

    let cli = Cli::parse();
    match cli.command {
        Commands::Askpass { prompt } => {
            os_priv::harden_process(false);
            run_with_tokio(askpass::run_askpass(prompt))
        }
        Commands::Ask(args) => {
            os_priv::harden_process(false);
            run_with_tokio(run_ask_cli(args))
        }
        Commands::Exec(args) => {
            os_priv::harden_process(false);
            run_exec_cli(args)
        }
        Commands::Mcp => {
            os_priv::harden_process(true);
            run_with_tokio(mcp::run_mcp())
        }
        Commands::Watch => {
            os_priv::harden_process(true);
            run_with_tokio(watch::run_watch())
        }
        Commands::Deliver(args) => {
            os_priv::harden_process(true);
            let mode = if args.cancel {
                DeliverMode::Cancel {
                    reason: args.reason,
                }
            } else if args.timeout {
                DeliverMode::Timeout
            } else {
                DeliverMode::Stdin
            };
            run_with_tokio(remote::run_deliver(args.req_id, mode))
        }
        Commands::Meta { req_id } => {
            os_priv::harden_process(true);
            protocol::run_meta(&req_id)
        }
        Commands::Service(args) => {
            os_priv::harden_process(true);
            service::run_service(
                args.action.into(),
                args.dry_run,
                args.target,
                args.bin,
                args.base_dir,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_REF: &str = "ref_0123456789abcdef_0123456789abcdef0123456789abcdef";

    fn parse_exec(argv: &[&str]) -> Result<ExecArgs, clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        match cli.command {
            Commands::Exec(args) => Ok(args),
            other => panic!("expected exec subcommand, got {other:?}"),
        }
    }

    #[test]
    fn parses_exec_with_and_without_double_dash() {
        let with_dash = parse_exec(&[
            "herdr-veil",
            "exec",
            "--ref",
            SAMPLE_REF,
            "--env",
            "token=API_TOKEN",
            "--",
            "curl",
            "-H",
            "Accept: application/json",
        ])
        .unwrap();
        assert_eq!(
            with_dash.target.command,
            vec!["curl", "-H", "Accept: application/json"]
        );

        let without_dash = parse_exec(&[
            "herdr-veil",
            "exec",
            "--ref",
            SAMPLE_REF,
            "--stdin",
            "sudo",
            "-S",
            "id",
        ])
        .unwrap();
        assert_eq!(without_dash.target.stdin.as_deref(), Some(""));
        assert_eq!(without_dash.target.command, vec!["sudo", "-S", "id"]);

        let spec = build_exec_spec(&without_dash.target).unwrap();
        assert!(!spec.inherit_stdin);
        assert_eq!(
            spec.injections,
            vec![InjectionTarget::Stdin { field: None }]
        );
    }

    #[test]
    fn parses_stdin_with_explicit_field_and_multiple_fds() {
        let args = parse_exec(&[
            "herdr-veil",
            "exec",
            "--ref",
            SAMPLE_REF,
            "--stdin=passphrase",
            "--fd",
            "3:key",
            "--fd",
            "4",
            "--",
            "gpg",
            "--batch",
        ])
        .unwrap();
        #[cfg(unix)]
        {
            let spec = build_exec_spec(&args.target).unwrap();
            assert_eq!(
                spec.injections,
                vec![
                    InjectionTarget::Stdin {
                        field: Some("passphrase".into()),
                    },
                    InjectionTarget::Fd {
                        field: Some("key".into()),
                        fd: 3,
                    },
                    InjectionTarget::Fd { field: None, fd: 4 },
                ]
            );
        }
        #[cfg(not(unix))]
        {
            assert_eq!(args.target.stdin.as_deref(), Some("passphrase"));
            assert_eq!(args.target.fd, vec!["3:key", "4"]);
            assert!(matches!(
                build_exec_spec(&args.target),
                Err(ExecError::UnsupportedPlatform(_))
            ));
        }
    }

    #[test]
    fn build_exec_spec_rejects_invalid_and_duplicate_fds() {
        for bad_fd in ["0", "1", "2", "1025"] {
            let args = parse_exec(&[
                "herdr-veil",
                "exec",
                "--ref",
                SAMPLE_REF,
                "--fd",
                bad_fd,
                "true",
            ])
            .unwrap();
            assert!(build_exec_spec(&args.target).is_err(), "fd={bad_fd}");
        }

        let dup_args = parse_exec(&[
            "herdr-veil",
            "exec",
            "--ref",
            SAMPLE_REF,
            "--fd",
            "3",
            "--fd",
            "3:other",
            "true",
        ])
        .unwrap();
        assert!(build_exec_spec(&dup_args.target).is_err());
    }

    #[test]
    fn parses_deliver_and_meta_cli_arguments() {
        let cli = Cli::try_parse_from([
            "herdr-veil",
            "deliver",
            "req_0123456789abcdef0123456789abcdef",
            "--cancel",
            "--reason",
            "user_aborted",
        ])
        .unwrap();
        match cli.command {
            Commands::Deliver(args) => {
                assert!(args.cancel);
                assert!(!args.timeout);
                assert_eq!(args.reason, "user_aborted");
            }
            other => panic!("expected deliver, got {other:?}"),
        }

        // --cancel and --timeout are mutually exclusive.
        assert!(
            Cli::try_parse_from([
                "herdr-veil",
                "deliver",
                "req_0123456789abcdef0123456789abcdef",
                "--cancel",
                "--timeout",
            ])
            .is_err()
        );

        let meta_cli =
            Cli::try_parse_from(["herdr-veil", "meta", "req_0123456789abcdef0123456789abcdef"])
                .unwrap();
        assert!(matches!(meta_cli.command, Commands::Meta { .. }));
    }

    #[test]
    fn parses_service_watch_mcp_and_ask_cli_arguments() {
        let watch_cli = Cli::try_parse_from(["herdr-veil", "watch"]).unwrap();
        assert!(matches!(watch_cli.command, Commands::Watch));

        let mcp_cli = Cli::try_parse_from(["herdr-veil", "mcp"]).unwrap();
        assert!(matches!(mcp_cli.command, Commands::Mcp));

        let ask_cli = Cli::try_parse_from([
            "herdr-veil",
            "ask",
            "--purpose",
            "Run authenticated API call",
            "--field",
            "user:plain",
            "--field",
            "token:masked",
            "--ttl",
            "45",
            "--timeout",
            "120",
            "--env",
            "token=API_TOKEN",
            "--",
            "curl",
            "-fsS",
            "https://example.com",
        ])
        .unwrap();
        match ask_cli.command {
            Commands::Ask(args) => {
                assert_eq!(args.purpose, "Run authenticated API call");
                assert_eq!(args.fields, vec!["user:plain", "token:masked"]);
                assert_eq!(args.ttl, Some(45));
                assert_eq!(args.timeout, Some(120));
                assert_eq!(
                    args.target.command,
                    vec!["curl", "-fsS", "https://example.com"]
                );
            }
            other => panic!("expected ask, got {other:?}"),
        }

        let svc_cli = Cli::try_parse_from([
            "herdr-veil",
            "service",
            "install",
            "--dry-run",
            "--target",
            "linux",
            "--bin",
            "/usr/local/bin/herdr-veil",
            "--base-dir",
            "/tmp/svc-test",
        ])
        .unwrap();
        match svc_cli.command {
            Commands::Service(args) => {
                assert_eq!(args.action, ServiceCliAction::Install);
                assert!(args.dry_run);
                assert_eq!(args.target, Some(ServiceTarget::LinuxSystemdUser));
                assert_eq!(args.bin, Some(PathBuf::from("/usr/local/bin/herdr-veil")));
                assert_eq!(args.base_dir, Some(PathBuf::from("/tmp/svc-test")));
            }
            other => panic!("expected service, got {other:?}"),
        }

        let svc_status =
            Cli::try_parse_from(["herdr-veil", "service", "--dry-run", "status"]).unwrap();
        assert!(matches!(
            svc_status.command,
            Commands::Service(ServiceArgs {
                action: ServiceCliAction::Status,
                dry_run: true,
                ..
            })
        ));
    }

    #[test]
    fn detects_askpass_multicall_argv0() {
        use std::ffi::OsStr;
        assert!(is_askpass_multicall(OsStr::new(
            "/usr/local/bin/herdr-veil-askpass"
        )));
        assert!(is_askpass_multicall(OsStr::new("herdr-veil-askpass.exe")));
        assert!(!is_askpass_multicall(OsStr::new(
            "/usr/local/bin/herdr-veil"
        )));
    }
}
