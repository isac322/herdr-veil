//! UI-host watcher user-service lifecycle (`systemd --user`, `launchd`, Windows Task Scheduler).
//!
//! Only the UI host (`herdr-app`) registers a lightweight `herdr-veil watch` service;
//! agent hosts (`herdr-core`) run zero persistent daemons.

use std::process::ExitCode;

/// Supported host operating systems for UI-host watcher service installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceTarget {
    LinuxSystemdUser,
    MacOsLaunchd,
    WindowsTaskScheduler,
}

impl ServiceTarget {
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

pub fn run_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil service: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_platform_has_service_target() {
        assert!(ServiceTarget::current().is_some());
    }
}
