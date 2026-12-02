//! UI-host watcher user-service lifecycle (`systemd --user`, `launchd`, Windows Task Scheduler).
//!
//! Only the UI host (`herdr-app`) registers a lightweight `herdr-veil watch` service;
//! agent hosts (`herdr-core`) run zero persistent daemons.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::ValueEnum;
use thiserror::Error;

/// Launchd label on macOS.
pub const MACOS_LAUNCHD_LABEL: &str = "io.herdr.veil.watch";
/// systemd user unit name on Linux.
pub const LINUX_SYSTEMD_UNIT: &str = "herdr-veil-watch.service";
/// Windows Task Scheduler task name.
pub const WINDOWS_TASK_NAME: &str = "HerdrVeilWatch";

/// Supported host operating systems for UI-host watcher service installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServiceTarget {
    #[value(name = "linux")]
    LinuxSystemdUser,
    #[value(name = "macos")]
    MacOsLaunchd,
    #[value(name = "windows")]
    WindowsTaskScheduler,
}

impl ServiceTarget {
    /// Returns the service target matching the current compile-time host OS.
    pub const fn current() -> Option<Self> {
        if cfg!(target_os = "linux") {
            Some(Self::LinuxSystemdUser)
        } else if cfg!(target_os = "macos") {
            Some(Self::MacOsLaunchd)
        } else if cfg!(target_os = "windows") {
            Some(Self::WindowsTaskScheduler)
        } else {
            None
        }
    }
}

impl fmt::Display for ServiceTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LinuxSystemdUser => f.write_str("linux (systemd --user)"),
            Self::MacOsLaunchd => f.write_str("macos (launchd)"),
            Self::WindowsTaskScheduler => f.write_str("windows (Task Scheduler)"),
        }
    }
}

/// Service subcommand action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Status,
}

/// Options controlling service manifest generation and registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceOptions {
    pub target: ServiceTarget,
    pub dry_run: bool,
    pub binary_path: PathBuf,
    pub base_dir: Option<PathBuf>,
    pub apply_os_commands: bool,
}

/// Result returned by [`install_service`], [`uninstall_service`], and [`service_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceReport {
    pub target: ServiceTarget,
    pub action: ServiceAction,
    pub manifest_path: PathBuf,
    pub manifest_present: bool,
    pub manifest_contents: Option<String>,
    pub commands: Vec<Vec<String>>,
    pub os_applied: bool,
    pub active: Option<bool>,
    pub detail: String,
}

/// Errors produced during service manifest management or OS registration.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("unsupported host operating system")]
    UnsupportedTarget,
    #[error("unable to resolve home or config directory")]
    DirectoryUnavailable,
    #[error("unable to resolve current herdr-veil binary path: {0}")]
    BinaryUnavailable(io::Error),
    #[error("service command '{command}' failed (status={status:?}): {stderr}")]
    CommandFailed {
        command: String,
        status: Option<i32>,
        stderr: String,
    },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn systemd_escape_arg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Renders the Linux `systemd --user` service unit file for `herdr-veil watch`.
pub fn render_linux_systemd_unit(binary_path: &Path) -> String {
    let escaped_bin = systemd_escape_arg(&binary_path.to_string_lossy());
    format!(
        "[Unit]\n\
Description=Herdr Veil UI-host secret handoff watcher\n\
After=default.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={escaped_bin} watch\n\
Restart=on-failure\n\
RestartSec=2\n\
LimitCORE=0\n\
UMask=0077\n\
NoNewPrivileges=yes\n\
\n\
[Install]\n\
WantedBy=default.target\n"
    )
}

/// Renders the macOS `launchd` LaunchAgent plist for `herdr-veil watch`.
pub fn render_macos_launchd_plist(binary_path: &Path) -> String {
    let escaped_bin = xml_escape(&binary_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{MACOS_LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{escaped_bin}</string>
    <string>watch</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
"#
    )
}

/// Renders the Windows Task Scheduler XML definition for `herdr-veil watch`.
pub fn render_windows_task_xml(binary_path: &Path) -> String {
    let escaped_bin = xml_escape(&binary_path.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Herdr Veil UI-host secret handoff watcher</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escaped_bin}</Command>
      <Arguments>watch</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// Resolves the manifest path for `target` (optionally rooted under `base_dir` for testing).
pub fn manifest_path(
    target: ServiceTarget,
    base_dir: Option<&Path>,
) -> Result<PathBuf, ServiceError> {
    if let Some(base) = base_dir {
        return Ok(match target {
            ServiceTarget::LinuxSystemdUser => {
                base.join("systemd").join("user").join(LINUX_SYSTEMD_UNIT)
            }
            ServiceTarget::MacOsLaunchd => base
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{MACOS_LAUNCHD_LABEL}.plist")),
            ServiceTarget::WindowsTaskScheduler => {
                base.join("herdr-veil").join("herdr-veil-watch-task.xml")
            }
        });
    }

    match target {
        ServiceTarget::LinuxSystemdUser => {
            let cfg = std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .filter(|v| !v.is_empty())
                        .map(|h| PathBuf::from(h).join(".config"))
                })
                .ok_or(ServiceError::DirectoryUnavailable)?;
            Ok(cfg.join("systemd").join("user").join(LINUX_SYSTEMD_UNIT))
        }
        ServiceTarget::MacOsLaunchd => {
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .ok_or(ServiceError::DirectoryUnavailable)?;
            Ok(home
                .join("Library")
                .join("LaunchAgents")
                .join(format!("{MACOS_LAUNCHD_LABEL}.plist")))
        }
        ServiceTarget::WindowsTaskScheduler => {
            let base = std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("USERPROFILE")
                        .filter(|v| !v.is_empty())
                        .map(|p| PathBuf::from(p).join("AppData").join("Local"))
                })
                .ok_or(ServiceError::DirectoryUnavailable)?;
            Ok(base.join("herdr-veil").join("herdr-veil-watch-task.xml"))
        }
    }
}

/// Renders the target-appropriate manifest contents.
pub fn render_manifest(target: ServiceTarget, binary_path: &Path) -> String {
    match target {
        ServiceTarget::LinuxSystemdUser => render_linux_systemd_unit(binary_path),
        ServiceTarget::MacOsLaunchd => render_macos_launchd_plist(binary_path),
        ServiceTarget::WindowsTaskScheduler => render_windows_task_xml(binary_path),
    }
}

fn current_uid_domain() -> String {
    format!("gui/{}", crate::os_priv::effective_uid())
}

fn planned_commands(
    target: ServiceTarget,
    action: ServiceAction,
    manifest: &Path,
) -> Vec<Vec<String>> {
    let manifest_str = manifest.to_string_lossy().into_owned();
    match (target, action) {
        (ServiceTarget::LinuxSystemdUser, ServiceAction::Install) => vec![
            vec!["systemctl".into(), "--user".into(), "daemon-reload".into()],
            vec![
                "systemctl".into(),
                "--user".into(),
                "enable".into(),
                "--now".into(),
                LINUX_SYSTEMD_UNIT.into(),
            ],
        ],
        (ServiceTarget::LinuxSystemdUser, ServiceAction::Uninstall) => vec![
            vec![
                "systemctl".into(),
                "--user".into(),
                "disable".into(),
                "--now".into(),
                LINUX_SYSTEMD_UNIT.into(),
            ],
            vec!["systemctl".into(), "--user".into(), "daemon-reload".into()],
        ],
        (ServiceTarget::LinuxSystemdUser, ServiceAction::Status) => vec![vec![
            "systemctl".into(),
            "--user".into(),
            "is-active".into(),
            LINUX_SYSTEMD_UNIT.into(),
        ]],
        (ServiceTarget::MacOsLaunchd, ServiceAction::Install) => {
            let domain = current_uid_domain();
            vec![
                vec![
                    "launchctl".into(),
                    "bootout".into(),
                    format!("{domain}/{MACOS_LAUNCHD_LABEL}"),
                ],
                vec!["launchctl".into(), "bootstrap".into(), domain, manifest_str],
            ]
        }
        (ServiceTarget::MacOsLaunchd, ServiceAction::Uninstall) => {
            let domain = current_uid_domain();
            vec![vec![
                "launchctl".into(),
                "bootout".into(),
                format!("{domain}/{MACOS_LAUNCHD_LABEL}"),
            ]]
        }
        (ServiceTarget::MacOsLaunchd, ServiceAction::Status) => {
            let domain = current_uid_domain();
            vec![vec![
                "launchctl".into(),
                "print".into(),
                format!("{domain}/{MACOS_LAUNCHD_LABEL}"),
            ]]
        }
        (ServiceTarget::WindowsTaskScheduler, ServiceAction::Install) => vec![
            vec![
                "schtasks".into(),
                "/Create".into(),
                "/TN".into(),
                WINDOWS_TASK_NAME.into(),
                "/XML".into(),
                manifest_str,
                "/F".into(),
            ],
            vec![
                "schtasks".into(),
                "/Run".into(),
                "/TN".into(),
                WINDOWS_TASK_NAME.into(),
            ],
        ],
        (ServiceTarget::WindowsTaskScheduler, ServiceAction::Uninstall) => vec![
            vec![
                "schtasks".into(),
                "/End".into(),
                "/TN".into(),
                WINDOWS_TASK_NAME.into(),
            ],
            vec![
                "schtasks".into(),
                "/Delete".into(),
                "/TN".into(),
                WINDOWS_TASK_NAME.into(),
                "/F".into(),
            ],
        ],
        (ServiceTarget::WindowsTaskScheduler, ServiceAction::Status) => vec![vec![
            "schtasks".into(),
            "/Query".into(),
            "/TN".into(),
            WINDOWS_TASK_NAME.into(),
        ]],
    }
}

fn should_execute_os(opts: &ServiceOptions) -> bool {
    !opts.dry_run
        && opts.base_dir.is_none()
        && opts.apply_os_commands
        && Some(opts.target) == ServiceTarget::current()
}

fn run_os_cmd(argv: &[String], ignore_failure: bool) -> Result<(bool, String), ServiceError> {
    let output = Command::new(&argv[0]).args(&argv[1..]).output()?;
    if output.status.success() {
        Ok((
            true,
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        ))
    } else if ignore_failure {
        Ok((
            false,
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    } else {
        Err(ServiceError::CommandFailed {
            command: argv.join(" "),
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

/// Installs the UI-host watcher user service manifest and optionally registers it with the OS.
pub fn install_service(opts: &ServiceOptions) -> Result<ServiceReport, ServiceError> {
    let path = manifest_path(opts.target, opts.base_dir.as_deref())?;
    let contents = render_manifest(opts.target, &opts.binary_path);
    let commands = planned_commands(opts.target, ServiceAction::Install, &path);

    if !opts.dry_run {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, &contents)?;
    }

    let apply = should_execute_os(opts);
    if apply {
        for (idx, argv) in commands.iter().enumerate() {
            // `launchctl bootout` before `bootstrap` may return non-zero when not previously loaded.
            let best_effort = opts.target == ServiceTarget::MacOsLaunchd && idx == 0;
            run_os_cmd(argv, best_effort)?;
        }
    }

    Ok(ServiceReport {
        target: opts.target,
        action: ServiceAction::Install,
        manifest_present: if opts.dry_run { path.exists() } else { true },
        manifest_path: path,
        manifest_contents: Some(contents),
        commands,
        os_applied: apply,
        active: if apply { Some(true) } else { None },
        detail: if opts.dry_run {
            "dry-run: no files or OS services modified".into()
        } else if apply {
            "installed and registered user service".into()
        } else {
            "wrote service manifest (OS registration skipped)".into()
        },
    })
}

/// Uninstalls the UI-host watcher user service manifest and optionally unregisters it from the OS.
pub fn uninstall_service(opts: &ServiceOptions) -> Result<ServiceReport, ServiceError> {
    let path = manifest_path(opts.target, opts.base_dir.as_deref())?;
    let commands = planned_commands(opts.target, ServiceAction::Uninstall, &path);

    let apply = should_execute_os(opts);
    if apply {
        for (idx, argv) in commands.iter().enumerate() {
            let best_effort = (opts.target == ServiceTarget::MacOsLaunchd)
                || (opts.target == ServiceTarget::WindowsTaskScheduler && idx == 0)
                || (opts.target == ServiceTarget::LinuxSystemdUser && idx == 0);
            run_os_cmd(argv, best_effort)?;
        }
    }

    if !opts.dry_run {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }

    Ok(ServiceReport {
        target: opts.target,
        action: ServiceAction::Uninstall,
        manifest_present: path.exists(),
        manifest_path: path,
        manifest_contents: None,
        commands,
        os_applied: apply,
        active: if apply { Some(false) } else { None },
        detail: if opts.dry_run {
            "dry-run: no files or OS services modified".into()
        } else if apply {
            "unregistered and removed user service".into()
        } else {
            "removed service manifest (OS unregistration skipped)".into()
        },
    })
}

/// Inspects the UI-host watcher user service manifest and optionally queries the OS service manager.
pub fn service_status(opts: &ServiceOptions) -> Result<ServiceReport, ServiceError> {
    let path = manifest_path(opts.target, opts.base_dir.as_deref())?;
    let commands = planned_commands(opts.target, ServiceAction::Status, &path);
    let manifest_present = path.is_file();

    let apply = should_execute_os(opts);
    let (active, detail) = if apply {
        let (ok, out) = run_os_cmd(&commands[0], true)?;
        (
            Some(ok),
            if ok {
                if out.is_empty() { "active".into() } else { out }
            } else if out.is_empty() {
                "inactive".into()
            } else {
                out
            },
        )
    } else {
        (
            None,
            if manifest_present {
                "manifest present (OS query skipped)".into()
            } else {
                "manifest absent (OS query skipped)".into()
            },
        )
    };

    Ok(ServiceReport {
        target: opts.target,
        action: ServiceAction::Status,
        manifest_path: path,
        manifest_present,
        manifest_contents: None,
        commands,
        os_applied: apply,
        active,
        detail,
    })
}

/// CLI entrypoint for `herdr-veil service`.
pub fn run_service(
    action: ServiceAction,
    dry_run: bool,
    target: Option<ServiceTarget>,
    binary_path: Option<PathBuf>,
    base_dir: Option<PathBuf>,
) -> ExitCode {
    let Some(target) = target.or_else(ServiceTarget::current) else {
        eprintln!("herdr-veil service: unsupported host OS");
        return ExitCode::from(1);
    };

    let binary_path = match binary_path {
        Some(path) => path,
        None => match std::env::current_exe() {
            Ok(exe) => exe,
            Err(err) => {
                eprintln!("herdr-veil service: {err}");
                return ExitCode::from(1);
            }
        },
    };

    let opts = ServiceOptions {
        target,
        dry_run,
        binary_path,
        base_dir,
        apply_os_commands: true,
    };

    let result = match action {
        ServiceAction::Install => install_service(&opts),
        ServiceAction::Uninstall => uninstall_service(&opts),
        ServiceAction::Status => service_status(&opts),
    };

    match result {
        Ok(report) => {
            println!("Target: {}", report.target);
            println!(
                "Manifest: {} ({})",
                report.manifest_path.display(),
                if report.manifest_present {
                    "present"
                } else {
                    "absent"
                }
            );
            if let Some(active) = report.active {
                println!("Active: {active}");
            }
            println!("Status: {}", report.detail);
            if report.dry_run_commands_hint() {
                for cmd in &report.commands {
                    println!("Command: {}", cmd.join(" "));
                }
                if let Some(contents) = &report.manifest_contents {
                    println!("--- Manifest ---\n{contents}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("herdr-veil service: {err}");
            ExitCode::from(1)
        }
    }
}

impl ServiceReport {
    const fn dry_run_commands_hint(&self) -> bool {
        !self.os_applied
            && matches!(
                self.action,
                ServiceAction::Install | ServiceAction::Uninstall
            )
    }
}

pub fn run_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil service: use CLI service subcommand");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SVC_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempServiceDir {
        path: PathBuf,
    }

    impl TempServiceDir {
        fn new(tag: &str) -> Self {
            let n = SVC_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("herdr-veil-svc-{tag}-{}-{n}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempServiceDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn current_platform_has_service_target() {
        assert!(ServiceTarget::current().is_some());
    }

    #[test]
    fn renders_escaped_manifests_for_all_three_platforms() {
        let bin = PathBuf::from(r#"/opt/herdr&veil/"bin"/herdr-veil"#);

        let linux = render_manifest(ServiceTarget::LinuxSystemdUser, &bin);
        assert!(linux.contains(r#"ExecStart="/opt/herdr&veil/\"bin\"/herdr-veil" watch"#));
        assert!(linux.contains("Restart=on-failure"));
        assert!(linux.contains("LimitCORE=0"));
        assert!(linux.contains("UMask=0077"));
        assert!(linux.contains("NoNewPrivileges=yes"));
        assert!(linux.contains("WantedBy=default.target"));

        let macos = render_manifest(ServiceTarget::MacOsLaunchd, &bin);
        assert!(macos.contains(MACOS_LAUNCHD_LABEL));
        assert!(macos.contains("<string>/opt/herdr&amp;veil/&quot;bin&quot;/herdr-veil</string>"));
        assert!(macos.contains("<string>watch</string>"));
        assert!(macos.contains("<key>RunAtLoad</key>"));

        let windows = render_manifest(ServiceTarget::WindowsTaskScheduler, &bin);
        assert!(windows.contains(r#"encoding="UTF-8""#));
        assert!(windows.contains("<LogonTrigger>"));
        assert!(
            windows.contains("<Command>/opt/herdr&amp;veil/&quot;bin&quot;/herdr-veil</Command>")
        );
        assert!(windows.contains("<Arguments>watch</Arguments>"));
        assert!(windows.contains("<Hidden>true</Hidden>"));
    }

    #[test]
    fn install_status_uninstall_lifecycle_works_in_temp_dirs_for_all_targets() {
        let targets = [
            ServiceTarget::LinuxSystemdUser,
            ServiceTarget::MacOsLaunchd,
            ServiceTarget::WindowsTaskScheduler,
        ];

        for target in targets {
            let tmp = TempServiceDir::new("life");
            let opts = ServiceOptions {
                target,
                dry_run: false,
                binary_path: PathBuf::from("/usr/local/bin/herdr-veil"),
                base_dir: Some(tmp.path.clone()),
                apply_os_commands: false,
            };

            let status_before = service_status(&opts).unwrap();
            assert!(!status_before.manifest_present);
            assert!(!status_before.os_applied);

            // Dry run must not write the manifest.
            let dry_opts = ServiceOptions {
                dry_run: true,
                ..opts.clone()
            };
            let dry_report = install_service(&dry_opts).unwrap();
            assert!(!dry_report.manifest_path.exists());
            assert!(dry_report.manifest_contents.is_some());

            // Real write into temp dir.
            let installed = install_service(&opts).unwrap();
            assert!(installed.manifest_present);
            assert!(installed.manifest_path.is_file());
            assert!(!installed.os_applied);

            let status_after = service_status(&opts).unwrap();
            assert!(status_after.manifest_present);

            let uninstalled = uninstall_service(&opts).unwrap();
            assert!(!uninstalled.manifest_present);
            assert!(!uninstalled.manifest_path.exists());
        }
    }
}
