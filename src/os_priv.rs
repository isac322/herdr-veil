//! Isolated OS privilege, DACL, process-hardening, and FD-remapping FFI boundary.
//!
//! All other library modules and the binary crate enforce `#[forbid(unsafe_code)]`.

#[cfg(unix)]
use std::fs;
use std::fs::File;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::io;
use std::mem::MaybeUninit;
use std::path::Path;
#[cfg(any(miri, not(any(target_os = "linux", target_os = "macos", windows))))]
use std::sync::OnceLock;
#[cfg(unix)]
use std::sync::atomic::{AtomicI32, Ordering};

use zeroize::Zeroize as _;

/// Global allocator delegating to [`std::alloc::System`] while volatile-zeroizing freed blocks.
pub struct ZeroizingSystemAlloc;

// SAFETY: Delegates layout/pointer invariants directly to `std::alloc::System` and overwrites
// `layout.size()` bytes via `zeroize` before returning blocks to the system allocator.
// Uses default `realloc` (never forwarding directly to `System::realloc` without wiping moved blocks).
unsafe impl std::alloc::GlobalAlloc for ZeroizingSystemAlloc {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        // SAFETY: Forwarded to `System::alloc`.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        // SAFETY: Forwarded to `System::alloc_zeroed`.
        unsafe { std::alloc::System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        if !ptr.is_null() && layout.size() > 0 {
            // SAFETY: Caller guarantees `ptr` is valid for `layout.size()` bytes until `dealloc`.
            // Viewing freed allocation as `[MaybeUninit<u8>]` avoids UB on uninitialized capacity bytes
            // and delegates to `zeroize`'s bulk SIMD + compiler-barrier wipe.
            unsafe {
                let slice =
                    std::slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), layout.size());
                slice.zeroize();
            }
        }
        // SAFETY: `ptr` and `layout` match the `System` allocation being freed.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

/// Applies OS-level process hardening against core dumps, ptrace inspection,
/// and (when `allow_no_new_privs` is true) setuid privilege escalation.
pub fn harden_process(allow_no_new_privs: bool) {
    #[cfg(unix)]
    {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `lim` is a valid initialized `libc::rlimit` struct.
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &lim);
        }

        #[cfg(all(target_os = "macos", not(debug_assertions)))]
        // SAFETY: `PT_DENY_ATTACH` takes scalar/null arguments only and is not inherited by child processes.
        unsafe {
            let _ = libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
        }

        #[cfg(target_os = "linux")]
        {
            #[cfg(not(debug_assertions))]
            // SAFETY: `PR_SET_DUMPABLE` takes scalar arguments only.
            unsafe {
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            }
            if allow_no_new_privs {
                // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar arguments only.
                unsafe {
                    let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = allow_no_new_privs;
    }

    #[cfg(windows)]
    {
        let _ = allow_no_new_privs;
        platform_win::exclude_from_wer();
    }

    #[cfg(not(any(unix, windows)))]
    let _ = allow_no_new_privs;
}

/// Returns milliseconds elapsed from a suspend-aware monotonic clock
/// (`CLOCK_BOOTTIME` on Linux, `CLOCK_MONOTONIC` on macOS, `GetTickCount64` on Windows).
pub fn monotonic_boot_ms() -> u64 {
    #[cfg(miri)]
    {
        static MIRI_START: OnceLock<std::time::Instant> = OnceLock::new();
        let elapsed = MIRI_START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis();
        return u64::try_from(elapsed).unwrap_or(u64::MAX);
    }

    #[cfg(all(not(miri), any(target_os = "linux", target_os = "macos")))]
    {
        #[cfg(target_os = "linux")]
        const CLOCK_ID: libc::clockid_t = libc::CLOCK_BOOTTIME;
        #[cfg(target_os = "macos")]
        const CLOCK_ID: libc::clockid_t = libc::CLOCK_MONOTONIC;

        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid initialized `libc::timespec` out-parameter.
        if unsafe { libc::clock_gettime(CLOCK_ID, &mut ts) } == 0 {
            let secs_ms = u64::try_from(ts.tv_sec).unwrap_or(0).saturating_mul(1000);
            let nsec_ms = u64::try_from(ts.tv_nsec).unwrap_or(0) / 1_000_000;
            return secs_ms.saturating_add(nsec_ms);
        }
        0
    }

    #[cfg(all(not(miri), windows))]
    {
        // SAFETY: `GetTickCount64` takes no arguments and returns monotonic uptime including sleep.
        unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
    }

    #[cfg(all(not(miri), not(any(target_os = "linux", target_os = "macos", windows))))]
    {
        static FALLBACK_START: OnceLock<std::time::Instant> = OnceLock::new();
        let elapsed = FALLBACK_START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis();
        u64::try_from(elapsed).unwrap_or(u64::MAX)
    }
}

/// Opens a brand-new private file without following symlinks (`O_NOFOLLOW` on Unix)
/// and restricts access strictly to the current user at creation time.
pub fn open_exclusive_private(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    #[cfg(windows)]
    {
        platform_win::open_exclusive_private(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        opts.open(path)
    }
}

/// Returns the current process effective user ID on Unix, or `0` elsewhere.
pub fn effective_uid() -> u32 {
    #[cfg(unix)]
    // SAFETY: `geteuid()` takes no pointers and never fails.
    unsafe {
        libc::geteuid()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Returns the parent process ID on Unix, or `0` elsewhere.
#[cfg(unix)]
pub fn parent_pid() -> i32 {
    // SAFETY: `getppid()` takes no pointers and never fails.
    unsafe { libc::getppid() }
}

/// Returns the device number (`st_rdev`) of process `pid`'s controlling terminal, or `None`
/// when it has none or the OS does not expose it (Linux `/proc/<pid>/stat` `tty_nr`, macOS
/// `proc_pidinfo(PROC_PIDTBSDINFO).e_tdev`).
pub fn process_controlling_tty(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Fields after the parenthesized command: state, ppid, pgrp, session, tty_nr, ...
        let tty_nr: u32 = stat
            .rsplit_once(')')?
            .1
            .split_whitespace()
            .nth(4)?
            .parse()
            .ok()?;
        if tty_nr == 0 {
            return None;
        }
        // Kernel `new_encode_dev` layout.
        let major = (tty_nr >> 8) & 0xfff;
        let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
        Some(libc::makedev(major, minor))
    }

    #[cfg(target_os = "macos")]
    {
        let pid = libc::c_int::try_from(pid).ok()?;
        // SAFETY: `proc_bsdinfo` is a plain C struct; zeroed is a valid initial value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
        // SAFETY: `info` is a writable buffer of exactly `size` bytes for this flavor.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                std::ptr::addr_of_mut!(info).cast(),
                size,
            )
        };
        // `NODEV` (all bits set) means no controlling terminal.
        if written != size || info.e_tdev == u32::MAX {
            return None;
        }
        Some(u64::from(info.e_tdev))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

/// Process identity captured from a control-socket peer connection to detect whether
/// that exact peer process has exited (immune to socket inode reuse and PID recycling).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerProcessIdentity {
    #[cfg(unix)]
    pid: i32,
    #[cfg(unix)]
    start_time: Option<u128>,
    #[cfg(windows)]
    pid: u32,
    #[cfg(windows)]
    creation_time: Option<(u32, u32)>,
    already_exited: bool,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnixProcessState {
    Alive(Option<u128>),
    Exited,
}

#[cfg(unix)]
fn probe_unix_process_state(pid: i32) -> UnixProcessState {
    if pid <= 0 {
        return UnixProcessState::Exited;
    }
    // SAFETY: `kill(pid, 0)` delivers no signal and only queries process table existence.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return UnixProcessState::Exited;
    }

    #[cfg(target_os = "linux")]
    {
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => {
                if let Some((_, after_comm)) = stat.rsplit_once(')') {
                    let mut fields = after_comm.split_whitespace();
                    let state = fields.next();
                    if matches!(state, Some("Z" | "X")) {
                        return UnixProcessState::Exited;
                    }
                    // Field 3 (`state`) was consumed above, so field 22 (`starttime`) is 18 items later.
                    if let Some(starttime) = fields.nth(18).and_then(|v| v.parse::<u128>().ok()) {
                        return UnixProcessState::Alive(Some(starttime));
                    }
                }
                UnixProcessState::Alive(None)
            }
            Err(_) => {
                // `/proc/<pid>/stat` can fail with `ENOENT` both when `pid` exits mid-probe
                // (`ESRCH`) and in a Linux chroot without procfs mounted (where `kill` still
                // succeeds). Re-check `kill(pid, 0)` before concluding exit.
                // SAFETY: `kill(pid, 0)` delivers no signal and only queries PID existence.
                let recheck = unsafe { libc::kill(pid, 0) };
                if recheck == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    UnixProcessState::Exited
                } else {
                    UnixProcessState::Alive(None)
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        const MACOS_SZOMB: u32 = 5;
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).unwrap_or(0);
        // SAFETY: `info` is writable and `size` matches `sizeof(proc_bsdinfo)`.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                std::ptr::addr_of_mut!(info).cast(),
                size,
            )
        };
        if written <= 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return UnixProcessState::Exited;
            }
            return UnixProcessState::Alive(None);
        }
        if written == size {
            if info.pbi_status == MACOS_SZOMB {
                return UnixProcessState::Exited;
            }
            let stamp =
                (u128::from(info.pbi_start_tvsec) << 64) | u128::from(info.pbi_start_tvusec);
            return UnixProcessState::Alive(Some(stamp));
        }
        UnixProcessState::Alive(None)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        UnixProcessState::Alive(None)
    }
}

impl PeerProcessIdentity {
    /// Captures the current identity of Unix peer `pid` from a connected socket credential.
    #[cfg(unix)]
    pub fn capture_unix_peer(pid: i32) -> Self {
        match probe_unix_process_state(pid) {
            UnixProcessState::Exited => Self {
                pid,
                start_time: None,
                already_exited: true,
            },
            UnixProcessState::Alive(start_time) => Self {
                pid,
                start_time,
                already_exited: false,
            },
        }
    }

    /// Captures the current identity of Windows peer `pid` from `SIO_AF_UNIX_GETPEERPID`.
    #[cfg(windows)]
    pub fn capture_windows_peer(pid: u32) -> Self {
        match windows_peer::probe_windows_process_state(pid) {
            windows_peer::WinProcessState::Exited => Self {
                pid,
                creation_time: None,
                already_exited: true,
            },
            windows_peer::WinProcessState::Alive(creation_time) => Self {
                pid,
                creation_time,
                already_exited: false,
            },
        }
    }

    /// Returns `true` when the originally captured process is proven to have terminated.
    pub fn has_exited(&self) -> bool {
        if self.already_exited {
            return true;
        }
        #[cfg(unix)]
        {
            match probe_unix_process_state(self.pid) {
                UnixProcessState::Exited => true,
                UnixProcessState::Alive(now_start) => match (self.start_time, now_start) {
                    (Some(before), Some(now)) => before != now,
                    _ => false,
                },
            }
        }
        #[cfg(windows)]
        {
            match windows_peer::probe_windows_process_state(self.pid) {
                windows_peer::WinProcessState::Exited => true,
                windows_peer::WinProcessState::Alive(now_ct) => {
                    match (self.creation_time, now_ct) {
                        (Some(before), Some(now)) => before != now,
                        _ => false,
                    }
                }
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }
}

/// Writes `bytes` to terminal `fd` in one `write` with `SIGTTOU` blocked for the calling
/// thread only, so a background process group with `TOSTOP` is never stopped by it (Linux and
/// XNU allow the write when the signal is blocked). The previous signal mask is restored
/// before returning; other threads and child processes are unaffected.
#[cfg(unix)]
pub fn write_tty_without_stop(fd: std::os::fd::BorrowedFd<'_>, bytes: &[u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd as _;

    // SAFETY: `sigset_t` is a plain C type; `sigemptyset`/`sigaddset` initialize it in place.
    let mut block: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: As above.
    let mut previous: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `block` is a valid, writable `sigset_t`.
    unsafe {
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, libc::SIGTTOU);
    }
    // SAFETY: Both sets are valid for the call; only this thread's mask changes.
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut previous) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    // SAFETY: `fd` is a valid open descriptor and `bytes` is readable for `bytes.len()` bytes.
    let written = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
    let result = if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(written.unsigned_abs())
    };
    // SAFETY: Restores the mask saved above for this thread.
    unsafe {
        libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
    }
    result
}

/// Sets `O_NONBLOCK` on `fd`.
#[cfg(unix)]
pub fn set_nonblocking(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is a valid open descriptor borrowed for these scalar `fcntl` calls.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: As above.
    if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Returns a path that opens the terminal behind descriptor `fd` of process `pid`, when it is a
/// device under `/dev/` the OS exposes to the current user: on Linux the process's own file
/// (`/proc/<pid>/fd/<fd>`, immune to other devpts mounts), on macOS the device path from
/// `proc_pidfdinfo`. Used only to locate the PTY of a `herdr-core` terminal; `None` elsewhere.
pub fn process_tty_open_path(pid: u32, fd: i32) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let link = std::path::PathBuf::from(format!("/proc/{pid}/fd/{fd}"));
        fs::read_link(&link)
            .ok()?
            .starts_with("/dev/")
            .then_some(link)
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt as _;

        /// `PROC_PIDFDVNODEPATHINFO` flavor of `proc_pidfdinfo` (`<sys/proc_info.h>`).
        const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;

        /// Layout of `struct vnode_fdinfowithpath`: `proc_fileinfo` (24 bytes),
        /// `vnode_info` (152 bytes), then `vip_path[MAXPATHLEN]`.
        #[repr(C)]
        struct VnodeFdInfoWithPath {
            pfi: [u8; 24],
            vip: [u8; 152],
            path: [u8; libc::PATH_MAX as usize],
        }

        let pid = libc::c_int::try_from(pid).ok()?;
        let mut info = VnodeFdInfoWithPath {
            pfi: [0; 24],
            vip: [0; 152],
            path: [0; libc::PATH_MAX as usize],
        };
        let size = libc::c_int::try_from(std::mem::size_of::<VnodeFdInfoWithPath>()).ok()?;
        // SAFETY: `info` is a writable, properly sized buffer for this flavor and lives for the call.
        let written = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                PROC_PIDFDVNODEPATHINFO,
                std::ptr::addr_of_mut!(info).cast(),
                size,
            )
        };
        if written != size {
            return None;
        }
        let len = info.path.iter().position(|&b| b == 0)?;
        if len == 0 {
            return None;
        }
        let path = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&info.path[..len]));
        path.starts_with("/dev/").then_some(path)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (pid, fd);
        None
    }
}

#[cfg(unix)]
fn ensure_fd_ge_3(fd: std::os::fd::OwnedFd) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    let raw = fd.as_raw_fd();
    if raw >= 3 {
        return Ok(fd);
    }
    // SAFETY: `raw` is a valid open descriptor owned by `fd`; `F_DUPFD_CLOEXEC` duplicates
    // it onto the lowest available descriptor `>= 3` with `FD_CLOEXEC` set.
    let moved = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
    if moved < 0 {
        return Err(io::Error::last_os_error());
    }
    drop(fd);
    // SAFETY: `moved` is a newly duplicated open descriptor `>= 3`.
    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

/// Duplicates `fd` onto a descriptor `>= 3` with `FD_CLOEXEC` set.
#[cfg(unix)]
pub fn dup_fd_cloexec_ge_3(fd: std::os::fd::RawFd) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd as _, OwnedFd};

    // SAFETY: Caller passes an open FD; `F_DUPFD_CLOEXEC` creates an independent `OwnedFd >= 3`.
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duped` is a newly created descriptor owned exclusively by this wrapper.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
}

/// Creates a close-on-exec pipe whose descriptors are guaranteed `>= 3`.
#[cfg(unix)]
pub fn make_cloexec_pipe() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};

    let mut fds = [-1 as RawFd; 2];

    #[cfg(target_os = "linux")]
    let (r, w) = {
        // SAFETY: `fds` points to a valid 2-element `c_int` array.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Kernel initialized both FDs with `O_CLOEXEC` on success.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    };

    #[cfg(not(target_os = "linux"))]
    let (r, w) = {
        fn set_cloexec(fd: RawFd) -> io::Result<()> {
            // SAFETY: `fd` is a valid open descriptor owned by this function.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        // SAFETY: `fds` points to a valid 2-element `c_int` array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // Wrap immediately so any early error closes both ends.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_cloexec(fds[0])?;
        set_cloexec(fds[1])?;
        (read_fd, write_fd)
    };

    Ok((ensure_fd_ge_3(r)?, ensure_fd_ge_3(w)?))
}

#[cfg(unix)]
fn fstat_identity(fd: std::os::fd::RawFd) -> Option<(u64, u64, u64)> {
    // SAFETY: `std::mem::zeroed()` is valid for `libc::stat` and `fstat` writes all fields on success.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some((st.st_dev as u64, st.st_ino as u64, st.st_rdev as u64))
}

/// Returns `true` when `fd` refers to an open descriptor in the current process.
#[cfg(unix)]
pub fn fd_is_open(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: `fcntl(F_GETFD)` inspects the descriptor table entry without side effects.
    unsafe { libc::fcntl(fd, libc::F_GETFD) >= 0 }
}

/// Returns `true` when `fd` is connected to a terminal device (`isatty == 1`).
#[cfg(unix)]
pub fn fd_is_tty(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: `isatty` checks descriptor flags/ioctl safely.
    unsafe { libc::isatty(fd) == 1 }
}

/// Returns `true` when `STDIN_FILENO` is open, not a TTY, and opened strictly `O_RDONLY`.
#[cfg(unix)]
pub fn stdin_is_readonly_non_tty() -> bool {
    if !fd_is_open(libc::STDIN_FILENO) || fd_is_tty(libc::STDIN_FILENO) {
        return false;
    }
    // SAFETY: `fcntl(F_GETFL)` returns the file status flags for valid `STDIN_FILENO`.
    let flags = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFL) };
    flags >= 0 && (flags & libc::O_ACCMODE) == libc::O_RDONLY
}

/// Returns `true` when `(stdout, stderr [, stdin if check_stdin])` are all TTYs referring to the
/// exact same terminal device, indicating an interactive terminal session rather than a pipe or redirect.
#[cfg(unix)]
pub fn stdio_shares_same_tty(check_stdin: bool) -> bool {
    if !fd_is_tty(libc::STDOUT_FILENO) || !fd_is_tty(libc::STDERR_FILENO) {
        return false;
    }
    let (Some(out_id), Some(err_id)) = (
        fstat_identity(libc::STDOUT_FILENO),
        fstat_identity(libc::STDERR_FILENO),
    ) else {
        return false;
    };
    if out_id != err_id {
        return false;
    }
    if check_stdin {
        if !fd_is_tty(libc::STDIN_FILENO) {
            return false;
        }
        let Some(in_id) = fstat_identity(libc::STDIN_FILENO) else {
            return false;
        };
        if in_id != out_id {
            return false;
        }
    }
    true
}

/// Returns `true` when stdout and stderr resolve to the same open file/device sink (`2>&1`, shared log, etc.).
#[cfg(unix)]
pub fn stdout_stderr_same_sink() -> bool {
    match (
        fstat_identity(libc::STDOUT_FILENO),
        fstat_identity(libc::STDERR_FILENO),
    ) {
        (Some(out_id), Some(err_id)) => out_id == err_id,
        _ => false,
    }
}

/// Returns `true` when stdout and stderr resolve to the same Windows handle or underlying file object (`2>&1`, shared log).
#[cfg(windows)]
pub fn stdout_stderr_same_sink() -> bool {
    platform_win::stdout_stderr_same_sink()
}

#[cfg(target_os = "linux")]
type IoctlReq = libc::Ioctl;
#[cfg(all(unix, not(target_os = "linux")))]
type IoctlReq = libc::c_ulong;

#[cfg(unix)]
fn tiocgwinsz_req() -> IoctlReq {
    libc::TIOCGWINSZ
}

#[cfg(unix)]
fn tiocswinsz_req() -> IoctlReq {
    libc::TIOCSWINSZ
}

#[cfg(unix)]
fn tiocsctty_req() -> IoctlReq {
    #[cfg(target_os = "macos")]
    {
        libc::TIOCSCTTY as IoctlReq
    }
    #[cfg(not(target_os = "macos"))]
    {
        libc::TIOCSCTTY
    }
}

/// Copies terminal window dimensions from `src_tty_fd` to `pty_master_fd`.
#[cfg(unix)]
pub fn sync_pty_winsize(src_tty_fd: std::os::fd::RawFd, pty_master_fd: std::os::fd::RawFd) {
    // SAFETY: `libc::winsize` is a plain POD struct.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `TIOCGWINSZ`/`TIOCSWINSZ` take a `*mut`/`*const libc::winsize` pointer.
    unsafe {
        if libc::ioctl(src_tty_fd, tiocgwinsz_req(), &mut ws) == 0 {
            let _ = libc::ioctl(pty_master_fd, tiocswinsz_req(), &ws);
        }
    }
}

/// Allocates a POSIX pseudoterminal `(master, slave)` pair without `-lutil`, sets `FD_CLOEXEC`
/// on both descriptors (`>= 3`), and mirrors the parent's `termios` and window size if present.
#[cfg(unix)]
pub fn open_pty_pair() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    // SAFETY: `posix_openpt` opens a fresh pseudoterminal master device.
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `master_raw` is a valid newly opened descriptor.
    let master_init = unsafe { OwnedFd::from_raw_fd(master_raw) };
    // Set FD_CLOEXEC and ensure FD >= 3.
    let flags = unsafe { libc::fcntl(master_init.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        libc::fcntl(
            master_init.as_raw_fd(),
            libc::F_SETFD,
            flags | libc::FD_CLOEXEC,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let master = ensure_fd_ge_3(master_init)?;

    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let slave_raw = {
        #[cfg(target_os = "macos")]
        {
            let mut name_buf = [0 as libc::c_char; 128];
            // SAFETY: `TIOCPTYGNAME` writes a NUL-terminated slave PTY path into the 128-byte buffer.
            if unsafe {
                libc::ioctl(
                    master.as_raw_fd(),
                    libc::TIOCPTYGNAME as IoctlReq,
                    name_buf.as_mut_ptr(),
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `name_buf` is NUL-terminated by `TIOCPTYGNAME`.
            unsafe {
                libc::open(
                    name_buf.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mut pty_num: libc::c_int = -1;
            // SAFETY: `TIOCGPTN` writes the allocated PTY slave index into `pty_num`.
            if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut pty_num) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let slave_path = std::ffi::CString::new(format!("/dev/pts/{pty_num}"))
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            // SAFETY: `slave_path` is a valid C string naming the newly unlocked slave device.
            unsafe {
                libc::open(
                    slave_path.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            // SAFETY: `ptsname` resolves the slave device path for `master`.
            let name_ptr = unsafe { libc::ptsname(master.as_raw_fd()) };
            if name_ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `name_ptr` points to a NUL-terminated string.
            unsafe { libc::open(name_ptr, libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) }
        }
    };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `slave_raw` is a newly opened slave TTY descriptor.
    let slave = ensure_fd_ge_3(unsafe { OwnedFd::from_raw_fd(slave_raw) })?;

    // SAFETY: `libc::termios` is POD and initialized by `tcgetattr`.
    let mut tios: libc::termios = unsafe { std::mem::zeroed() };
    let have_tios = if fd_is_tty(libc::STDIN_FILENO) {
        sync_pty_winsize(libc::STDIN_FILENO, master.as_raw_fd());
        unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut tios) == 0 }
    } else {
        unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut tios) == 0 }
    };
    if have_tios {
        // Disable kernel OPOST/ONLCR translation on the inner PTY slave so child output
        // reaches `StreamingRedactor` verbatim without breaking multiline secrets (`\n` -> `\r\n`).
        // The host TTY's original `c_oflag` handles output translation *after* redaction.
        tios.c_oflag &= !libc::OPOST;
        let _ = unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &tios) };
    }

    Ok((master, slave))
}

/// RAII guard placing a host TTY descriptor into raw mode and restoring its `termios` on drop.
#[cfg(unix)]
pub struct RawTtyGuard {
    fd: std::os::fd::RawFd,
    orig: libc::termios,
    raw: libc::termios,
    had_isig: bool,
}

#[cfg(unix)]
impl RawTtyGuard {
    /// Puts `fd` into raw mode when `fd` is a TTY whose attributes can be saved/updated.
    pub fn enter_if_tty(fd: std::os::fd::RawFd) -> Option<Self> {
        if !fd_is_tty(fd) {
            return None;
        }
        // SAFETY: `libc::termios` is POD and initialized by `tcgetattr`.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return None;
        }
        let had_isig = (orig.c_lflag & libc::ISIG) != 0;
        let mut raw = orig;
        // SAFETY: `raw` is an initialized `termios` struct.
        unsafe { libc::cfmakeraw(&mut raw) };
        // Keep the host TTY's original post-processing (`OPOST`/`ONLCR`) so lines emitted
        // by `StreamingRedactor` render properly after redaction.
        raw.c_oflag = orig.c_oflag;
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &raw) } != 0 {
            return None;
        }
        Some(Self {
            fd,
            orig,
            raw,
            had_isig,
        })
    }

    /// Returns `true` when the original host terminal had `ISIG` enabled.
    pub fn had_isig(&self) -> bool {
        self.had_isig
    }

    /// Temporarily restores the host terminal's original attributes (e.g. before `SIGTSTP`).
    pub fn pause_and_restore(&self) {
        // SAFETY: `self.orig` holds the original saved `termios` for `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }

    /// Re-enters raw mode on the host terminal (e.g. after `SIGCONT`).
    pub fn resume_raw(&self) {
        // SAFETY: `self.raw` holds the configured raw `termios` for `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.raw);
        }
    }
}

#[cfg(unix)]
impl Drop for RawTtyGuard {
    fn drop(&mut self) {
        // SAFETY: `self.orig` holds the original saved `termios` for `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.orig);
        }
    }
}

#[cfg(unix)]
unsafe fn remap_fds_async_signal_safe(mapping: &mut [(std::os::fd::RawFd, i32)]) -> io::Result<()> {
    if mapping.is_empty() {
        return Ok(());
    }
    let max_dst = mapping.iter().map(|&(_, dst)| dst).max().unwrap_or(0);
    for i in 0..mapping.len() {
        let src = mapping[i].0;
        let self_dst = mapping[i].1;
        let collides = src != self_dst && mapping.iter().any(|&(_, dst)| dst == src);
        if collides {
            // SAFETY: Async-signal-safe `fcntl` moving colliding FD above `max_dst`.
            let moved = unsafe { libc::fcntl(src, libc::F_DUPFD_CLOEXEC, max_dst + 1) };
            if moved < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: Closing replaced source FD after successful dup.
            unsafe {
                let _ = libc::close(src);
            }
            mapping[i].0 = moved;
        }
    }

    for &(src, dst) in mapping.iter() {
        if src == dst {
            // SAFETY: Async-signal-safe `fcntl` clearing `FD_CLOEXEC` on target FD.
            let flags = unsafe { libc::fcntl(dst, libc::F_GETFD) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { libc::fcntl(dst, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            loop {
                // SAFETY: Async-signal-safe `dup2` duplicating `src` onto `dst`.
                if unsafe { libc::dup2(src, dst) } >= 0 {
                    break;
                }
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINTR) {
                    return Err(err);
                }
            }
            // SAFETY: Closing original `src` FD after `dup2`.
            unsafe {
                let _ = libc::close(src);
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn collect_open_fds_ge_3() -> Vec<i32> {
    let mut fds = Vec::new();
    #[cfg(target_os = "linux")]
    let fd_dir = "/proc/self/fd";
    #[cfg(not(target_os = "linux"))]
    let fd_dir = "/dev/fd";

    if let Ok(entries) = fs::read_dir(fd_dir) {
        for ent in entries.flatten() {
            if let Some(name) = ent.file_name().to_str()
                && let Ok(fd) = name.parse::<i32>()
                && fd >= 3
            {
                fds.push(fd);
            }
        }
    }
    fds
}

#[cfg(unix)]
unsafe fn enforce_cloexec_allowlist_async_signal_safe(
    mapping: &[(std::os::fd::RawFd, i32)],
    extra_open_fds: &[i32],
) {
    #[cfg(target_os = "linux")]
    {
        // O(1) whole-table CLOEXEC mark on Linux >= 5.11 before destination FDs are dup2'd (or
        // skipping via full table check; `close_range` errors with ENOSYS on older kernels).
        // Note: any `FD_CLOEXEC` flag set on an already-mapped target is cleared below only if run
        // before `remap_fds_async_signal_safe`; when run *after* remap, re-clear allowed targets.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3usize,
                libc::c_uint::MAX as usize,
                libc::CLOSE_RANGE_CLOEXEC as usize,
            )
        };
        if rc == 0 {
            for &(_, dst) in mapping {
                let flags = unsafe { libc::fcntl(dst, libc::F_GETFD) };
                if flags >= 0 && (flags & libc::FD_CLOEXEC) != 0 {
                    let _ = unsafe { libc::fcntl(dst, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
                }
            }
            return;
        }
    }

    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let fallback_cap = if extra_open_fds.is_empty() {
        65_536
    } else {
        4096
    };
    let max_fd = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
        i32::try_from(rlim.rlim_cur)
            .unwrap_or(fallback_cap)
            .clamp(3, fallback_cap)
    } else {
        1024
    };
    for fd in 3..max_fd {
        if mapping.iter().any(|&(_, dst)| dst == fd) {
            continue;
        }
        // SAFETY: Async-signal-safe `fcntl` marking non-allowlisted descriptors `FD_CLOEXEC`.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
    for &fd in extra_open_fds {
        if fd < max_fd || mapping.iter().any(|&(_, dst)| dst == fd) {
            continue;
        }
        // SAFETY: Async-signal-safe `fcntl` marking enumerated open descriptors >= `max_fd` CLOEXEC.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
}

/// Atomically occupies any currently unused target descriptor slots (`3..=4096`) with `/dev/null`
/// `FD_CLOEXEC` placeholders across `Command::spawn()` via `F_DUPFD_CLOEXEC` so Rust's internal
/// error pipe cannot pick a requested `--fd N` slot without ever overwriting another thread's FD.
#[cfg(unix)]
pub fn reserve_fd_slots(targets: &[i32]) -> io::Result<Vec<std::os::fd::OwnedFd>> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    if targets.is_empty() {
        return Ok(Vec::new());
    }
    // SAFETY: Opening `/dev/null` read-only with `O_CLOEXEC`.
    let devnull_raw =
        unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if devnull_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `devnull_raw` is a newly opened descriptor.
    let mut devnull = Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(devnull_raw) });
    let mut reserved = Vec::new();
    let mut sorted_targets: Vec<i32> = targets
        .iter()
        .copied()
        .filter(|fd| (3..=4096).contains(fd))
        .collect();
    sorted_targets.sort_unstable();
    sorted_targets.dedup();

    for dst in sorted_targets {
        if devnull.as_ref().is_some_and(|d| d.as_raw_fd() == dst) {
            reserved.push(devnull.take().expect("checked is_some"));
            continue;
        }
        // SAFETY: `F_DUPFD_CLOEXEC` atomically allocates the lowest unused FD `>= dst` without
        // disturbing an already-open descriptor at `dst`.
        let allocated = unsafe { libc::fcntl(devnull_raw, libc::F_DUPFD_CLOEXEC, dst) };
        if allocated == dst {
            // SAFETY: `allocated` is a brand-new FD exclusively owned by us at slot `dst`.
            reserved.push(unsafe { std::os::fd::OwnedFd::from_raw_fd(allocated) });
        } else if allocated >= 0 {
            // `dst` was already open, so `F_DUPFD_CLOEXEC` allocated a higher FD; close that copy.
            // SAFETY: `allocated` was just opened exclusively by us above.
            drop(unsafe { std::os::fd::OwnedFd::from_raw_fd(allocated) });
        }
    }
    drop(devnull);
    Ok(reserved)
}

/// Registers `pre_exec` session isolation and FD remapping using async-signal-safe `libc` calls.
#[cfg(unix)]
pub fn install_fd_remap(
    cmd: &mut tokio::process::Command,
    mut mapping: Vec<(std::os::fd::RawFd, i32)>,
) {
    let extra_open_fds = collect_open_fds_ge_3();
    // SAFETY: Closure performs only async-signal-safe setsid/fcntl/dup2/close/close_range calls.
    unsafe {
        cmd.pre_exec(move || {
            let _ = libc::setsid();
            remap_fds_async_signal_safe(&mut mapping)?;
            enforce_cloexec_allowlist_async_signal_safe(&mapping, &extra_open_fds);
            Ok(())
        });
    }
}

/// Child setup applied atomically in `pre_exec` before `execve`.
#[cfg(unix)]
pub struct ChildPreExecConfig {
    pub pty_slave_fd: Option<std::os::fd::RawFd>,
    pub fd_mapping: Vec<(std::os::fd::RawFd, i32)>,
    pub parent_pid: i32,
}

/// Installs `setsid()` (isolating `/dev/tty` and giving the child its own process group),
/// optional PTY controlling-terminal binding, Linux `PR_SET_PDEATHSIG`, custom `--fd` remapping,
/// and `FD_CLOEXEC` closure on all non-allowlisted host FDs `>= 3`.
#[cfg(unix)]
pub fn install_child_pre_exec(cmd: &mut std::process::Command, mut cfg: ChildPreExecConfig) {
    use std::os::unix::process::CommandExt as _;

    let extra_open_fds = collect_open_fds_ge_3();
    // SAFETY: Every call inside this closure is async-signal-safe POSIX/Linux syscall glue.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }

            if let Some(slave) = cfg.pty_slave_fd {
                if libc::ioctl(slave, tiocsctty_req(), 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                for dst in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
                    loop {
                        if libc::dup2(slave, dst) >= 0 {
                            break;
                        }
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() != Some(libc::EINTR) {
                            return Err(err);
                        }
                    }
                }
                if slave > 2 {
                    let _ = libc::close(slave);
                }
            }

            #[cfg(target_os = "linux")]
            {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                if cfg.parent_pid > 0 && libc::getppid() != cfg.parent_pid {
                    libc::_exit(128 + libc::SIGKILL);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = cfg.parent_pid;

            remap_fds_async_signal_safe(&mut cfg.fd_mapping)?;
            enforce_cloexec_allowlist_async_signal_safe(&cfg.fd_mapping, &extra_open_fds);
            Ok(())
        });
    }
}

#[cfg(unix)]
fn write_polled_with_cancel(
    target_fd: std::os::fd::RawFd,
    cancel_read_fd: std::os::fd::RawFd,
    bytes: &[u8],
) -> bool {
    let mut written = 0usize;
    while written < bytes.len() {
        let mut wp = [
            libc::pollfd {
                fd: target_fd,
                events: libc::POLLOUT,
                revents: 0,
            },
            libc::pollfd {
                fd: cancel_read_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: `wp` references valid open descriptors `target_fd` and `cancel_read_fd`.
        let pr = unsafe { libc::poll(wp.as_mut_ptr(), 2, -1) };
        if pr < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
        if wp[1].revents != 0 || (wp[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            return false;
        }
        if (wp[0].revents & libc::POLLOUT) == 0 {
            return false;
        }
        let chunk_len = (bytes.len() - written).min(512);
        // SAFETY: `bytes[written..written + chunk_len]` is valid and `POLLOUT` is ready.
        let w = unsafe {
            libc::write(
                target_fd,
                bytes[written..written + chunk_len].as_ptr().cast(),
                chunk_len,
            )
        };
        if w < 0 {
            let code = io::Error::last_os_error().raw_os_error();
            if code == Some(libc::EINTR)
                || code == Some(libc::EAGAIN)
                || code == Some(libc::EWOULDBLOCK)
            {
                continue;
            }
            return false;
        }
        if w == 0 {
            return false;
        }
        written += w as usize;
    }
    true
}

/// Copies `stdin_fd` to `target_fd` until EOF, pipe closure, or `cancel_read_fd` becoming
/// readable/closed, polling `POLLOUT` on `target_fd` so full buffers cannot stall cancellation.
#[cfg(unix)]
pub fn poll_copy_stdin_until_cancel(
    stdin_fd: std::os::fd::RawFd,
    target_fd: std::os::fd::RawFd,
    cancel_read_fd: std::os::fd::RawFd,
    send_veof_if_canon: bool,
    vsusp_pgid_if_isig: Option<i32>,
) {
    let mut buf = [0u8; 8192];
    let mut last_byte_was_eol = true;
    let mut pfds = [
        libc::pollfd {
            fd: stdin_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: cancel_read_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        // SAFETY: `pfds` is a valid 2-element `pollfd` array referencing open descriptors.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if pfds[1].revents != 0 {
            break;
        }
        if pfds[0].revents != 0 {
            // Note: on macOS `/dev/null` reports `POLLNVAL`; attempting `read` yields 0 (EOF).
            // SAFETY: `buf` is a writable 8192-byte buffer on the stack.
            let n = unsafe { libc::read(stdin_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if n == 0 {
                if send_veof_if_canon {
                    // SAFETY: Query PTY slave attributes to synthesize VEOF on finite piped stdin.
                    // In canonical mode, a line without trailing `\n` requires two VEOF bytes: the
                    // first flushes the partial line to `read()`, the second signals EOF (`0`).
                    let mut tios: libc::termios = unsafe { std::mem::zeroed() };
                    if unsafe { libc::tcgetattr(target_fd, &mut tios) } == 0
                        && (tios.c_lflag & libc::ICANON) != 0
                    {
                        let veof = tios.c_cc[libc::VEOF];
                        if last_byte_was_eol {
                            let _ = write_polled_with_cancel(target_fd, cancel_read_fd, &[veof]);
                        } else {
                            let _ =
                                write_polled_with_cancel(target_fd, cancel_read_fd, &[veof, veof]);
                        }
                    }
                }
                break;
            }
            let n = n as usize;
            let mut handled_vsusp = false;
            if let Some(pgid) = vsusp_pgid_if_isig {
                // SAFETY: Check if slave currently accepts `VSUSP` under `ISIG` and the session
                // leader itself (`pgid`) owns the PTY foreground group (`tcgetpgrp <= 0 || == pgid`).
                // Because a `setsid()` session leader's pgrp is orphaned, the kernel ignores terminal
                // `SIGTSTP`, so we forward `SIGSTOP` to `pgid`. If a nested shell started a child
                // job (`fg != pgid`), let the raw `vsusp` byte flow so kernel PTY delivers native `SIGTSTP`.
                let mut tios: libc::termios = unsafe { std::mem::zeroed() };
                let fg = unsafe { libc::tcgetpgrp(target_fd) };
                if (fg <= 0 || fg == pgid)
                    && unsafe { libc::tcgetattr(target_fd, &mut tios) } == 0
                    && (tios.c_lflag & libc::ISIG) != 0
                {
                    let vsusp = tios.c_cc[libc::VSUSP];
                    if vsusp != 0 && vsusp != 0xff && buf[..n].contains(&vsusp) {
                        handled_vsusp = true;
                        let mut start = 0usize;
                        let mut aborted = false;
                        for i in 0..n {
                            if buf[i] == vsusp {
                                if i > start
                                    && !write_polled_with_cancel(
                                        target_fd,
                                        cancel_read_fd,
                                        &buf[start..i],
                                    )
                                {
                                    aborted = true;
                                    break;
                                }
                                signal_process_group(pgid, libc::SIGSTOP);
                                start = i + 1;
                            }
                        }
                        if aborted {
                            break;
                        }
                        if start < n {
                            if !write_polled_with_cancel(target_fd, cancel_read_fd, &buf[start..n])
                            {
                                break;
                            }
                            last_byte_was_eol = buf[n - 1] == b'\n' || buf[n - 1] == b'\r';
                        }
                    }
                }
            }
            if !handled_vsusp {
                if !write_polled_with_cancel(target_fd, cancel_read_fd, &buf[..n]) {
                    break;
                }
                last_byte_was_eol = buf[n - 1] == b'\n' || buf[n - 1] == b'\r';
            }
        }
    }
    buf.zeroize();
}

/// Waits for `child` in PTY mode while forwarding `WUNTRACED` stop/continue job control
/// transitions cleanly between the host TTY and the child process group.
#[cfg(unix)]
pub fn wait_child_with_pty_job_control(
    child_pid: i32,
    child_pgid: i32,
    raw_tty: Option<&RawTtyGuard>,
    master_weak: &std::sync::Weak<std::os::fd::OwnedFd>,
) -> io::Result<std::process::ExitStatus> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::ExitStatusExt;

    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `status` is a valid out-parameter and `child_pid` is our un-reaped child.
        let pid = unsafe { libc::waitpid(child_pid, &mut status, libc::WUNTRACED) };
        if pid < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if libc::WIFSTOPPED(status) {
            if let Some(guard) = raw_tty {
                guard.pause_and_restore();
            }
            // SAFETY: Temporarily raise `SIGTSTP` with default disposition so the user's shell
            // regains job control until `fg` resumes this wrapper with `SIGCONT`.
            unsafe {
                let mut dfl: libc::sigaction = std::mem::zeroed();
                dfl.sa_sigaction = libc::SIG_DFL;
                libc::sigemptyset(&mut dfl.sa_mask);
                let mut prev: libc::sigaction = std::mem::zeroed();
                let _ = libc::sigaction(libc::SIGTSTP, &dfl, &mut prev);
                let _ = libc::raise(libc::SIGTSTP);
                let _ = libc::sigaction(libc::SIGTSTP, &prev, std::ptr::null_mut());
            }
            if let Some(guard) = raw_tty {
                guard.resume_raw();
            }
            if let Some(master_fd) = master_weak.upgrade() {
                sync_pty_winsize(libc::STDIN_FILENO, master_fd.as_raw_fd());
            }
            signal_process_group(child_pgid, libc::SIGCONT);
            continue;
        }
        return Ok(ExitStatusExt::from_raw(status));
    }
}

/// Polls `sig_fd` and `cancel_fd` indefinitely until either `sig_fd` becomes readable (`Ok(true)`)
/// or `cancel_fd` is signaled/closed (`Ok(false)`).
#[cfg(unix)]
pub fn poll_wait_sig_or_cancel(
    sig_fd: std::os::fd::RawFd,
    cancel_fd: std::os::fd::RawFd,
) -> io::Result<bool> {
    let mut pfds = [
        libc::pollfd {
            fd: sig_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: cancel_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        // SAFETY: `pfds` references valid open pipe descriptors held alive by the caller.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if pfds[1].revents != 0 {
            return Ok(false);
        }
        if pfds[0].revents != 0 {
            return Ok(true);
        }
    }
}

#[cfg(unix)]
static SIGNAL_PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(unix)]
#[inline]
unsafe fn errno_ptr() -> Option<*mut libc::c_int> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `__errno_location` returns the thread-local errno pointer.
        Some(unsafe { libc::__errno_location() })
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        // SAFETY: `__error` returns the thread-local errno pointer.
        Some(unsafe { libc::__error() })
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        None
    }
}

#[cfg(unix)]
extern "C" fn exec_signal_trampoline(sig: libc::c_int) {
    // SAFETY: Save/restore thread-local `errno` across async-signal-safe `write`.
    let errno_p = unsafe { errno_ptr() };
    let saved_errno = errno_p.map(|p| unsafe { *p });
    let fd = SIGNAL_PIPE_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0
        && let Ok(byte) = u8::try_from(sig)
    {
        let buf = [byte];
        // SAFETY: `libc::write` to an `O_NONBLOCK` pipe FD is POSIX async-signal-safe.
        unsafe {
            let _ = libc::write(fd, buf.as_ptr().cast(), 1);
        }
    }
    if let (Some(p), Some(saved)) = (errno_p, saved_errno) {
        // SAFETY: Restores original `errno` on return from signal handler.
        unsafe {
            *p = saved;
        }
    }
}

/// Installs async-signal-safe `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGQUIT`/`SIGWINCH` self-pipe handlers
/// for the lifetime of a wrapped command and restores previous signal dispositions on drop.
#[cfg(unix)]
pub struct ExecSignalGuard {
    read_fd: std::os::fd::OwnedFd,
    _write_fd: std::os::fd::OwnedFd,
    saved: Vec<(libc::c_int, libc::sigaction)>,
    owns_global_slot: bool,
}

#[cfg(unix)]
impl ExecSignalGuard {
    /// Installs handlers forwarding signals into an internal self-pipe.
    pub fn install(forward_winch: bool) -> io::Result<Self> {
        use std::os::fd::AsRawFd as _;

        let (read_fd, write_fd) = make_cloexec_pipe()?;
        // SAFETY: `F_GETFL`/`F_SETFL` with `O_NONBLOCK` ensures signal handler writes never block.
        let fl = unsafe { libc::fcntl(write_fd.as_raw_fd(), libc::F_GETFL) };
        if fl < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(write_fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let owns_global_slot = SIGNAL_PIPE_WRITE_FD
            .compare_exchange(-1, write_fd.as_raw_fd(), Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();

        let mut saved = Vec::new();
        if owns_global_slot {
            let mut chld_prev: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut chld_prev) } == 0
                && chld_prev.sa_sigaction == libc::SIG_IGN
            {
                let mut chld_dfl: libc::sigaction = unsafe { std::mem::zeroed() };
                chld_dfl.sa_sigaction = libc::SIG_DFL;
                unsafe {
                    libc::sigemptyset(&mut chld_dfl.sa_mask);
                }
                if unsafe { libc::sigaction(libc::SIGCHLD, &chld_dfl, &mut chld_prev) } == 0 {
                    saved.push((libc::SIGCHLD, chld_prev));
                }
            }

            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = exec_signal_trampoline as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
            }

            let mut sigs = vec![libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];
            if forward_winch {
                sigs.push(libc::SIGWINCH);
            }

            for sig in sigs {
                let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
                // SAFETY: Reading old action without modifying it yet.
                if unsafe { libc::sigaction(sig, std::ptr::null(), &mut prev) } == 0
                    && prev.sa_sigaction != libc::SIG_IGN
                {
                    // SAFETY: Replacing handler with async-signal-safe `exec_signal_trampoline`.
                    if unsafe { libc::sigaction(sig, &action, &mut prev) } == 0 {
                        saved.push((sig, prev));
                    }
                }
            }
        }

        Ok(Self {
            read_fd,
            _write_fd: write_fd,
            saved,
            owns_global_slot,
        })
    }

    /// Returns a cloned descriptor (`FD_CLOEXEC`) for reading signal bytes inside a worker thread.
    pub fn try_clone_reader(&self) -> io::Result<std::os::fd::OwnedFd> {
        self.read_fd.try_clone()
    }
}

#[cfg(unix)]
impl Drop for ExecSignalGuard {
    fn drop(&mut self) {
        for &(sig, ref prev) in &self.saved {
            // SAFETY: Restores the exact previously installed `sigaction`.
            unsafe {
                let _ = libc::sigaction(sig, prev, std::ptr::null_mut());
            }
        }
        if self.owns_global_slot {
            SIGNAL_PIPE_WRITE_FD.store(-1, Ordering::SeqCst);
        }
    }
}

/// Sends `sig` to the entire child process group (`kill(-pgid, sig)`).
#[cfg(unix)]
pub fn signal_process_group(pgid: i32, sig: i32) {
    if pgid > 1 {
        // SAFETY: `pgid > 1` avoids broadcasting to init/current process group unexpectedly.
        unsafe {
            let _ = libc::kill(-pgid, sig);
        }
    }
}

/// Returns `true` if `errno` on PTY master read represents normal slave-close EOF on Linux (`EIO`).
#[cfg(unix)]
pub fn is_pty_eof_error(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::EIO)
}

/// Resets `sig` to `SIG_DFL`, unblocks it, and re-raises `sig` so the parent observes `WIFSIGNALED`.
#[cfg(unix)]
pub fn reraise_signal(sig: i32) -> ! {
    // SAFETY: Unblocking `sig`, resetting disposition to `SIG_DFL`, and raising `sig` on self.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        let _ = libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());

        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut dfl.sa_mask);
        let _ = libc::sigaction(sig, &dfl, std::ptr::null_mut());
        let _ = libc::raise(sig);
    }
    std::process::exit(128 + sig);
}

/// Unbuffered `std::io::Write` wrapper over a standard file descriptor (`1` or `2`),
/// bypassing Rust's `LineWriter` so partial prompts and `\r` updates flush in one syscall.
#[cfg(unix)]
pub struct UnbufferedStdioWriter {
    fd: std::os::fd::RawFd,
}

#[cfg(unix)]
impl UnbufferedStdioWriter {
    /// Returns an unbuffered raw writer for `STDOUT_FILENO`.
    pub fn stdout() -> Self {
        Self {
            fd: libc::STDOUT_FILENO,
        }
    }

    /// Returns an unbuffered raw writer for `STDERR_FILENO`.
    pub fn stderr() -> Self {
        Self {
            fd: libc::STDERR_FILENO,
        }
    }
}

#[cfg(unix)]
impl io::Write for UnbufferedStdioWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: `buf` is valid for `buf.len()` bytes and `self.fd` is stdio `1` or `2`.
        let n = unsafe { libc::write(self.fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Binds a Windows Named Pipe server whose DACL grants access exclusively to the current user SID.
#[cfg(windows)]
pub fn create_owner_only_named_pipe(
    opts: &tokio::net::windows::named_pipe::ServerOptions,
    name: &str,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    platform_win::create_owner_only_named_pipe(opts, name)
}

/// Replaces the DACL on a Windows file or directory with an explicit current-user-only protected DACL.
#[cfg(windows)]
pub fn restrict_path_owner_only(path: &Path) -> io::Result<()> {
    platform_win::restrict_path_owner_only(path)
}

/// Verifies that a connected Windows Named Pipe server object's owner SID matches the current user SID.
#[cfg(windows)]
pub fn verify_named_pipe_server_is_current_user(
    handle: std::os::windows::raw::HANDLE,
) -> io::Result<()> {
    platform_win::verify_named_pipe_server_is_current_user(handle)
}

/// Creates a non-inheritable Windows anonymous pipe `(read_end, write_end)`.
#[cfg(windows)]
pub fn make_anon_pipe() -> io::Result<(File, File)> {
    platform_win::make_anon_pipe()
}

#[cfg(windows)]
mod platform_win {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _};
    use std::os::windows::raw::HANDLE as StdRawHandle;
    use std::path::Path;
    use std::ptr;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{
        CloseHandle, CompareObjectHandles, ERROR_SUCCESS, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
        LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_SHARE_NONE, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType,
    };
    use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an open Win32 token handle owned by `OwnedHandle`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalAllocPtr(*mut c_void);
    impl Drop for LocalAllocPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `LocalAlloc` (`Convert*`).
                unsafe {
                    let _ = LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    fn current_user_token_buf() -> io::Result<Vec<u64>> {
        let mut token_raw: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token_raw` is valid out-param.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle(token_raw);

        let mut needed: u32 = 0;
        // SAFETY: Probing required buffer size with null pointer and length 0.
        unsafe {
            let _ = GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
        // SAFETY: `buf` is aligned to `u64` (sufficient for `TOKEN_USER`) and at least `needed` bytes.
        if unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    struct OwnerOnlySecurityDescriptor {
        sd: LocalAllocPtr,
    }

    impl OwnerOnlySecurityDescriptor {
        fn for_current_user() -> io::Result<Self> {
            let buf = current_user_token_buf()?;

            // SAFETY: `GetTokenInformation(TokenUser)` initializes `TOKEN_USER` at start of `buf`.
            let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
            let mut raw_sid_str: *mut u16 = ptr::null_mut();
            // SAFETY: `user.User.Sid` points into `buf`; `raw_sid_str` is freed via `LocalAllocPtr`.
            if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut raw_sid_str) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let _sid_guard = LocalAllocPtr(raw_sid_str.cast::<c_void>());

            let mut sid_len = 0usize;
            // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
            while unsafe { *raw_sid_str.add(sid_len) } != 0 {
                sid_len += 1;
            }
            // SAFETY: `raw_sid_str` is valid for `sid_len` u16 code units.
            let sid_slice = unsafe { std::slice::from_raw_parts(raw_sid_str, sid_len) };
            let sid_string = String::from_utf16_lossy(sid_slice);

            // `O:<SID>D:P(A;;GA;;;<SID>)` sets object owner explicitly to the token user SID
            // (so elevated admin sessions still match `TokenUser`) and grants exclusive Generic All.
            let sddl = format!("O:{sid_string}D:P(A;;GA;;;{sid_string})");
            let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: `sddl_wide` is NUL-terminated; `sd` is freed via `OwnerOnlySecurityDescriptor`.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_wide.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                sd: LocalAllocPtr(sd),
            })
        }

        fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
            self.sd.0
        }
    }

    pub fn exclude_from_wer() {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let wide: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated; `ballusers = 0` registers per-user WER exclusion.
        unsafe {
            let _ = WerAddExcludedApplication(wide.as_ptr(), 0);
        }
    }

    pub fn create_owner_only_named_pipe(
        opts: &ServerOptions,
        name: &str,
    ) -> io::Result<NamedPipeServer> {
        let sd = OwnerOnlySecurityDescriptor::for_current_user()?;
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
                .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size overflow"))?,
            lpSecurityDescriptor: sd.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: `attrs` points to a valid `SECURITY_ATTRIBUTES` and `OwnerOnlySecurityDescriptor`
        // that both remain alive for the entire synchronous `CreateNamedPipeW` call inside `tokio`.
        unsafe { opts.create_with_security_attributes_raw(name, (&raw mut attrs).cast::<c_void>()) }
    }

    pub fn make_anon_pipe() -> io::Result<(File, File)> {
        let mut read_h: HANDLE = ptr::null_mut();
        let mut write_h: HANDLE = ptr::null_mut();
        let attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
                .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size overflow"))?,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 0,
        };
        // SAFETY: `read_h` and `write_h` receive newly created non-inheritable anonymous pipe handles.
        if unsafe { CreatePipe(&mut read_h, &mut write_h, &raw const attrs, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `read_h` and `write_h` are valid, exclusively owned handles returned by `CreatePipe`.
        let read_file = unsafe { File::from_raw_handle(read_h) };
        // SAFETY: `write_h` is valid and exclusively owned.
        let write_file = unsafe { File::from_raw_handle(write_h) };
        Ok((read_file, write_file))
    }

    pub fn open_exclusive_private(path: &Path) -> io::Result<File> {
        let sd = OwnerOnlySecurityDescriptor::for_current_user()?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
                .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size overflow"))?,
            lpSecurityDescriptor: sd.as_ptr(),
            bInheritHandle: 0,
        };
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated and `attrs`/`sd` remain alive across `CreateFileW`.
        // Using `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` with explicit `SECURITY_ATTRIBUTES`
        // enforces an exclusive, symlink-safe, owner-only file atomically at creation time.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_WRITE,
                FILE_SHARE_NONE,
                &raw const attrs,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `handle` is an exclusive newly opened valid file handle owned by this `File`.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    pub fn stdout_stderr_same_sink() -> bool {
        let out_h = io::stdout().as_raw_handle();
        let err_h = io::stderr().as_raw_handle();
        if out_h.is_null()
            || err_h.is_null()
            || out_h == INVALID_HANDLE_VALUE
            || err_h == INVALID_HANDLE_VALUE
        {
            return false;
        }
        if out_h == err_h {
            return true;
        }
        // SAFETY: `CompareObjectHandles`, `GetFileType`, and `GetFileInformationByHandle` inspect
        // open kernel handles safely; `FILE_TYPE_DISK` + non-zero IDs exclude zero-ID pipe handles.
        unsafe {
            if CompareObjectHandles(out_h, err_h) != 0 {
                return true;
            }
            if GetFileType(out_h) != FILE_TYPE_DISK || GetFileType(err_h) != FILE_TYPE_DISK {
                return false;
            }
            let mut out_info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            let mut err_info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(out_h, &mut out_info) != 0
                && GetFileInformationByHandle(err_h, &mut err_info) != 0
            {
                let non_zero = (out_info.dwVolumeSerialNumber
                    | out_info.nFileIndexHigh
                    | out_info.nFileIndexLow)
                    != 0;
                return non_zero
                    && out_info.dwVolumeSerialNumber == err_info.dwVolumeSerialNumber
                    && out_info.nFileIndexHigh == err_info.nFileIndexHigh
                    && out_info.nFileIndexLow == err_info.nFileIndexLow;
            }
        }
        false
    }

    pub fn verify_named_pipe_server_is_current_user(handle: StdRawHandle) -> io::Result<()> {
        let buf = current_user_token_buf()?;
        // SAFETY: `GetTokenInformation(TokenUser)` initializes `TOKEN_USER` at start of `buf`.
        let current_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut owner_sid: PSID = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `handle` is an open Win32 kernel handle (`NamedPipeClient`); `sd` is freed via `LocalAllocPtr`.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let _sd_guard = LocalAllocPtr(sd);
        if owner_sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "named pipe server missing owner SID",
            ));
        }
        // SAFETY: Both `owner_sid` (inside live `sd`) and `current_user.User.Sid` (inside `buf`) are valid SIDs.
        if unsafe { EqualSid(owner_sid, current_user.User.Sid) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "named pipe server is not owned by current user",
            ));
        }
        Ok(())
    }

    pub fn restrict_path_owner_only(path: &Path) -> io::Result<()> {
        let sd = OwnerOnlySecurityDescriptor::for_current_user()?;
        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();

        // SAFETY: `sd.as_ptr()` is a valid security descriptor owned by `sd`.
        if unsafe {
            GetSecurityDescriptorDacl(
                sd.as_ptr(),
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if dacl_present == 0 || dacl.is_null() {
            return Err(io::Error::other("security descriptor missing DACL"));
        }

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated and `dacl` points inside `sd`, alive for this call.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use windows_peer::{WinControlSocketOutcome, win_af_unix_send_line};

#[cfg(windows)]
mod windows_peer {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::path::Path;
    use std::ptr;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, GetLastError, HANDLE,
        STILL_ACTIVE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_UNIX, FD_SET, FIONBIO, INVALID_SOCKET, SIO_AF_UNIX_GETPEERPID, SO_ERROR, SOCK_STREAM,
        SOCKADDR, SOCKADDR_UN, SOCKET, SOCKET_ERROR, SOL_SOCKET, TIMEVAL,
        WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADATA, WSAEALREADY, WSAECONNREFUSED,
        WSAEINPROGRESS, WSAEWOULDBLOCK, WSAGetLastError, WSAIoctl, WSASocketW, WSAStartup,
        closesocket, connect, getsockopt, ioctlsocket, recv, select, send,
    };
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        WaitForSingleObject,
    };

    use super::PeerProcessIdentity;

    const MAX_REPLY_BYTES: usize = 64 * 1024;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum WinProcessState {
        Alive(Option<(u32, u32)>),
        Exited,
    }

    struct OwnedProcHandle(HANDLE);
    impl Drop for OwnedProcHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an open Win32 process handle owned by `OwnedProcHandle`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedSocket(SOCKET);
    impl Drop for OwnedSocket {
        fn drop(&mut self) {
            if self.0 != INVALID_SOCKET {
                // SAFETY: `self.0` is a valid Winsock socket owned by `OwnedSocket`.
                unsafe {
                    let _ = closesocket(self.0);
                }
            }
        }
    }

    fn ensure_winsock_initialized() -> bool {
        static INIT: OnceLock<bool> = OnceLock::new();
        *INIT.get_or_init(|| {
            // SAFETY: `WSADATA` is plain data and `WSAStartup` initializes Winsock 2.2 once.
            unsafe {
                let mut data: WSADATA = zeroed();
                WSAStartup(0x0202, &raw mut data) == 0
            }
        })
    }

    pub(super) fn probe_windows_process_state(pid: u32) -> WinProcessState {
        if pid == 0 {
            return WinProcessState::Exited;
        }
        // SAFETY: `OpenProcess` takes plain integer flags and returns NULL or an owned handle.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
        if raw.is_null() {
            // SAFETY: `GetLastError` reads thread-local Win32 error after failed `OpenProcess`.
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                return WinProcessState::Alive(None);
            }
            if err == ERROR_INVALID_PARAMETER {
                return WinProcessState::Exited;
            }
            return WinProcessState::Alive(None);
        }
        let handle = OwnedProcHandle(raw);

        // SAFETY: `handle.0` is a valid handle opened with `SYNCHRONIZE`.
        if unsafe { WaitForSingleObject(handle.0, 0) } == WAIT_OBJECT_0 {
            return WinProcessState::Exited;
        }

        let mut exit_code: u32 = 0;
        // SAFETY: `handle.0` is valid with `PROCESS_QUERY_LIMITED_INFORMATION`.
        if unsafe { GetExitCodeProcess(handle.0, &raw mut exit_code) } != 0
            && exit_code != STILL_ACTIVE.cast_unsigned()
        {
            return WinProcessState::Exited;
        }

        let mut creation: FILETIME = unsafe { zeroed() };
        let mut exit: FILETIME = unsafe { zeroed() };
        let mut kernel: FILETIME = unsafe { zeroed() };
        let mut user: FILETIME = unsafe { zeroed() };
        // SAFETY: All four `FILETIME` pointers point to initialized stack storage.
        let times_ok = unsafe {
            GetProcessTimes(
                handle.0,
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        };
        if times_ok != 0 {
            WinProcessState::Alive(Some((creation.dwLowDateTime, creation.dwHighDateTime)))
        } else {
            WinProcessState::Alive(None)
        }
    }

    /// Outcome of sending one JSON control line directly over `herdr-app.sock` on Windows.
    pub enum WinControlSocketOutcome {
        NoWindow,
        WouldBlock,
        Replied {
            peer: Option<PeerProcessIdentity>,
            line: String,
        },
        HungUpOrFailed {
            peer: Option<PeerProcessIdentity>,
            detail: String,
        },
    }

    enum PollReady {
        Ready,
        Failed(i32),
        TimedOut,
        Cancelled,
    }

    fn poll_socket_ready(
        sock: SOCKET,
        want_write: bool,
        check_connect_error: bool,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> PollReady {
        loop {
            if cancel.load(Ordering::Acquire) {
                return PollReady::Cancelled;
            }
            let now = Instant::now();
            if now >= deadline {
                return PollReady::TimedOut;
            }
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(25));
            let usec = i32::try_from(slice.as_micros().clamp(1_000, 25_000)).unwrap_or(25_000);
            let tv = TIMEVAL {
                tv_sec: 0,
                tv_usec: usec,
            };
            let mut rset = FD_SET {
                fd_count: u32::from(!want_write),
                fd_array: [0; 64],
            };
            let mut wset = FD_SET {
                fd_count: u32::from(want_write),
                fd_array: [0; 64],
            };
            let mut eset = FD_SET {
                fd_count: u32::from(check_connect_error),
                fd_array: [0; 64],
            };
            if !want_write {
                rset.fd_array[0] = sock;
            } else {
                wset.fd_array[0] = sock;
            }
            if check_connect_error {
                eset.fd_array[0] = sock;
            }
            // SAFETY: Valid `FD_SET` and `TIMEVAL` pointers for one nonblocking Winsock socket.
            let rc = unsafe {
                select(
                    0,
                    if want_write {
                        ptr::null_mut()
                    } else {
                        &raw mut rset
                    },
                    if want_write {
                        &raw mut wset
                    } else {
                        ptr::null_mut()
                    },
                    if check_connect_error {
                        &raw mut eset
                    } else {
                        ptr::null_mut()
                    },
                    &raw const tv,
                )
            };
            if rc < 0 {
                // SAFETY: Reads last Winsock error on current thread.
                return PollReady::Failed(unsafe { WSAGetLastError() });
            }
            if rc > 0 {
                if check_connect_error {
                    let mut so_err: i32 = 0;
                    let mut optlen: i32 = i32::try_from(size_of::<i32>()).unwrap_or(4);
                    // SAFETY: `so_err` is writable `i32` (`optlen` bytes).
                    let gs = unsafe {
                        getsockopt(
                            sock,
                            SOL_SOCKET,
                            SO_ERROR,
                            (&raw mut so_err).cast::<u8>(),
                            &raw mut optlen,
                        )
                    };
                    if gs == SOCKET_ERROR {
                        // SAFETY: Reads last Winsock error on current thread.
                        return PollReady::Failed(unsafe { WSAGetLastError() });
                    }
                    if so_err != 0 {
                        return PollReady::Failed(so_err);
                    }
                }
                return PollReady::Ready;
            }
        }
    }

    type WinPeerIoctlDiag = (i32, i32, u32, u32);

    fn build_win_sockaddr_un(path: &Path) -> Option<(SOCKADDR_UN, i32)> {
        let path_str = path.to_str()?;
        let path_bytes = path_str.as_bytes();
        // `SOCKADDR_UN::sun_path` holds 108 bytes including the trailing NUL byte.
        if path_bytes.is_empty() || path_bytes.len() >= 108 || path_bytes.contains(&0) {
            return None;
        }
        let mut addr = SOCKADDR_UN {
            sun_family: AF_UNIX,
            sun_path: [0; 108],
        };
        for (dst, &byte) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
            *dst = i8::from_ne_bytes([byte]);
        }
        let addr_len =
            i32::try_from(std::mem::offset_of!(SOCKADDR_UN, sun_path) + path_bytes.len() + 1)
                .ok()?;
        Some((addr, addr_len))
    }

    fn refresh_win_peer_identity(
        sock: SOCKET,
        peer: &mut Option<PeerProcessIdentity>,
        last_diag: &mut Option<WinPeerIoctlDiag>,
    ) {
        if peer.is_some() {
            return;
        }
        let mut peer_pid: u32 = 0;
        let mut bytes_returned: u32 = 0;
        // SAFETY: `peer_pid` is writable `u32` (4 bytes) and `bytes_returned` receives output size.
        let ioctl_rc = unsafe {
            WSAIoctl(
                sock,
                SIO_AF_UNIX_GETPEERPID,
                ptr::null(),
                0,
                (&raw mut peer_pid).cast::<c_void>(),
                u32::try_from(size_of::<u32>()).unwrap_or(4),
                &raw mut bytes_returned,
                ptr::null_mut(),
                None,
            )
        };
        // Windows `afunix.sys` can return `0` and write `peer_pid` while leaving `bytes_returned == 0`.
        if ioctl_rc == 0 && (bytes_returned == 0 || bytes_returned == 4) && peer_pid != 0 {
            *peer = Some(PeerProcessIdentity::capture_windows_peer(peer_pid));
        } else {
            // SAFETY: Reads last Winsock error on current thread immediately after `WSAIoctl`.
            let err = unsafe { WSAGetLastError() };
            *last_diag = Some((ioctl_rc, err, bytes_returned, peer_pid));
        }
    }

    /// Connects to an `AF_UNIX` `herdr-app.sock`, captures peer PID via `SIO_AF_UNIX_GETPEERPID`,
    /// writes `line`, and reads one newline-delimited response under a single cancellable `deadline`.
    pub fn win_af_unix_send_line(
        path: &Path,
        line: &[u8],
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> WinControlSocketOutcome {
        win_af_unix_send_line_inner(path, line, deadline, cancel).0
    }

    fn win_af_unix_send_line_inner(
        path: &Path,
        line: &[u8],
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> (WinControlSocketOutcome, Option<WinPeerIoctlDiag>) {
        if cancel.load(Ordering::Acquire) {
            return (
                WinControlSocketOutcome::HungUpOrFailed {
                    peer: None,
                    detail: "overlay.close cancelled".to_owned(),
                },
                None,
            );
        }
        if !path.exists() {
            return (WinControlSocketOutcome::NoWindow, None);
        }
        let Some((addr, addr_len)) = build_win_sockaddr_un(path) else {
            return (WinControlSocketOutcome::NoWindow, None);
        };
        if !ensure_winsock_initialized() {
            return (WinControlSocketOutcome::NoWindow, None);
        }

        // SAFETY: Winsock was initialized above; `WSASocketW` creates an overlapped, non-inheritable
        // `AF_UNIX` stream socket (avoiding synchronous NT file-object lock contention).
        let raw_sock = unsafe {
            WSASocketW(
                i32::from(AF_UNIX),
                SOCK_STREAM,
                0,
                ptr::null(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw_sock == INVALID_SOCKET {
            return (WinControlSocketOutcome::NoWindow, None);
        }
        let sock = OwnedSocket(raw_sock);

        let mut nonblocking: u32 = 1;
        // SAFETY: `nonblocking` points to a 4-byte `u_long` enabling `FIONBIO`.
        if unsafe { ioctlsocket(sock.0, FIONBIO, &raw mut nonblocking) } == SOCKET_ERROR {
            return (WinControlSocketOutcome::NoWindow, None);
        }

        // SAFETY: `addr` is a properly initialized `SOCKADDR_UN` of `addr_len` bytes.
        let conn_rc = unsafe { connect(sock.0, (&raw const addr).cast::<SOCKADDR>(), addr_len) };
        if conn_rc == SOCKET_ERROR {
            // SAFETY: Reads last Winsock error on the current thread.
            let err = unsafe { WSAGetLastError() };
            match err {
                WSAEWOULDBLOCK | WSAEINPROGRESS | WSAEALREADY => {
                    let connect_deadline =
                        deadline.min(Instant::now() + Duration::from_millis(200));
                    match poll_socket_ready(sock.0, true, true, connect_deadline, cancel) {
                        PollReady::Ready => {}
                        PollReady::TimedOut => return (WinControlSocketOutcome::WouldBlock, None),
                        PollReady::Cancelled => {
                            return (
                                WinControlSocketOutcome::HungUpOrFailed {
                                    peer: None,
                                    detail: "overlay.close cancelled".to_owned(),
                                },
                                None,
                            );
                        }
                        PollReady::Failed(_) => return (WinControlSocketOutcome::NoWindow, None),
                    }
                }
                WSAECONNREFUSED => return (WinControlSocketOutcome::NoWindow, None),
                _ => return (WinControlSocketOutcome::NoWindow, None),
            }
        }

        let mut peer = None;
        let mut last_diag = None;
        refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);

        let mut sent = 0usize;
        while sent < line.len() {
            let chunk = &line[sent..];
            let chunk_len = i32::try_from(chunk.len()).unwrap_or(i32::MAX);
            // SAFETY: `chunk` is valid for `chunk_len` bytes.
            let n = unsafe { send(sock.0, chunk.as_ptr(), chunk_len, 0) };
            if n > 0 {
                sent += usize::try_from(n).unwrap_or(0);
                refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                continue;
            }
            if n == 0 {
                return (
                    WinControlSocketOutcome::HungUpOrFailed {
                        peer,
                        detail: "overlay.close socket write failed".to_owned(),
                    },
                    last_diag,
                );
            }
            // SAFETY: Reads last Winsock error on the current thread.
            let err = unsafe { WSAGetLastError() };
            if err == WSAEWOULDBLOCK {
                match poll_socket_ready(sock.0, true, false, deadline, cancel) {
                    PollReady::Ready => continue,
                    PollReady::TimedOut => {
                        refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                        return (
                            WinControlSocketOutcome::HungUpOrFailed {
                                peer,
                                detail: "timed out waiting to write overlay.close".to_owned(),
                            },
                            last_diag,
                        );
                    }
                    PollReady::Cancelled => {
                        refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                        return (
                            WinControlSocketOutcome::HungUpOrFailed {
                                peer,
                                detail: "overlay.close cancelled".to_owned(),
                            },
                            last_diag,
                        );
                    }
                    PollReady::Failed(e) => {
                        return (
                            WinControlSocketOutcome::HungUpOrFailed {
                                peer,
                                detail: format!("overlay.close socket write error {e}"),
                            },
                            last_diag,
                        );
                    }
                }
            }
            return (
                WinControlSocketOutcome::HungUpOrFailed {
                    peer,
                    detail: format!("overlay.close socket write error {err}"),
                },
                last_diag,
            );
        }

        let mut buf = Vec::with_capacity(256);
        let mut chunk = [0u8; 1024];
        loop {
            // SAFETY: `chunk` is a writable 1024-byte buffer.
            let n = unsafe {
                recv(
                    sock.0,
                    chunk.as_mut_ptr(),
                    i32::try_from(chunk.len()).unwrap_or(1024),
                    0,
                )
            };
            if n == 0 {
                refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                return (
                    WinControlSocketOutcome::HungUpOrFailed {
                        peer,
                        detail: "the window hung up".to_owned(),
                    },
                    last_diag,
                );
            }
            if n > 0 {
                refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                let len = usize::try_from(n).unwrap_or(0);
                let slice = &chunk[..len];
                if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                    if buf.len() + pos > MAX_REPLY_BYTES {
                        return (
                            WinControlSocketOutcome::HungUpOrFailed {
                                peer,
                                detail: "overlay.close reply exceeded size limit".to_owned(),
                            },
                            last_diag,
                        );
                    }
                    buf.extend_from_slice(&slice[..pos]);
                    break;
                }
                if buf.len() + slice.len() > MAX_REPLY_BYTES {
                    return (
                        WinControlSocketOutcome::HungUpOrFailed {
                            peer,
                            detail: "overlay.close reply exceeded size limit".to_owned(),
                        },
                        last_diag,
                    );
                }
                buf.extend_from_slice(slice);
                continue;
            }
            // SAFETY: Reads last Winsock error on the current thread.
            let err = unsafe { WSAGetLastError() };
            if err == WSAEWOULDBLOCK {
                refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                match poll_socket_ready(sock.0, false, false, deadline, cancel) {
                    PollReady::Ready => {
                        refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                        continue;
                    }
                    PollReady::TimedOut => {
                        refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                        return (
                            WinControlSocketOutcome::HungUpOrFailed {
                                peer,
                                detail: "timed out waiting for overlay.close socket reply"
                                    .to_owned(),
                            },
                            last_diag,
                        );
                    }
                    PollReady::Cancelled => {
                        refresh_win_peer_identity(sock.0, &mut peer, &mut last_diag);
                        return (
                            WinControlSocketOutcome::HungUpOrFailed {
                                peer,
                                detail: "overlay.close cancelled".to_owned(),
                            },
                            last_diag,
                        );
                    }
                    PollReady::Failed(e) => {
                        return (
                            WinControlSocketOutcome::HungUpOrFailed {
                                peer,
                                detail: format!("overlay.close socket read error {e}"),
                            },
                            last_diag,
                        );
                    }
                }
            }
            return (
                WinControlSocketOutcome::HungUpOrFailed {
                    peer,
                    detail: format!("overlay.close socket read error {err}"),
                },
                last_diag,
            );
        }

        let reply = String::from_utf8_lossy(&buf).into_owned();
        (
            WinControlSocketOutcome::Replied { peer, line: reply },
            last_diag,
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::path::PathBuf;
        use std::process::Command;
        use std::sync::Arc;
        use windows_sys::Win32::Networking::WinSock::{
            SO_RCVTIMEO, accept, bind, listen, setsockopt,
        };

        #[test]
        fn windows_peer_identity_detects_child_exit_and_live_self() {
            let self_id = PeerProcessIdentity::capture_windows_peer(std::process::id());
            assert!(!self_id.has_exited());

            let mut child = Command::new("cmd")
                .args(["/C", "exit", "0"])
                .spawn()
                .expect("spawn cmd child");
            let child_id = child.id();
            let status = child.wait().expect("wait cmd child");
            assert!(status.success());

            let exited = PeerProcessIdentity::capture_windows_peer(child_id);
            assert!(exited.has_exited());
        }

        #[test]
        fn win_af_unix_send_line_captures_peer_pid_and_aborts_promptly_on_cancel() {
            assert!(ensure_winsock_initialized());
            let dir_name = format!("hv-win-uds-{}", std::process::id());
            let candidate_dir = std::env::temp_dir().join(&dir_name);
            let dir = if build_win_sockaddr_un(&candidate_dir.join("herdr-app.sock")).is_some() {
                candidate_dir
            } else {
                PathBuf::from(r"C:\Temp").join(&dir_name)
            };
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let sock_path = dir.join("herdr-app.sock");
            let (addr, addr_len) = build_win_sockaddr_un(&sock_path)
                .expect("fixture AF_UNIX socket path must fit inside SOCKADDR_UN::sun_path");

            // SAFETY: Valid `AF_UNIX` stream socket for test server.
            let raw_srv = unsafe {
                WSASocketW(
                    i32::from(AF_UNIX),
                    SOCK_STREAM,
                    0,
                    ptr::null(),
                    0,
                    WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
                )
            };
            assert_ne!(raw_srv, INVALID_SOCKET);
            let srv = OwnedSocket(raw_srv);
            assert_eq!(
                unsafe { bind(srv.0, (&raw const addr).cast::<SOCKADDR>(), addr_len) },
                0
            );
            assert_eq!(unsafe { listen(srv.0, 4) }, 0);

            let (req_seen_tx, req_seen_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let srv_fd = srv.0;
            let srv_thread = std::thread::spawn(move || {
                let rcv_timeout_ms: u32 = 5_000;
                // Conn 1: return JSON reply immediately.
                let c1 = OwnedSocket(unsafe { accept(srv_fd, ptr::null_mut(), ptr::null_mut()) });
                assert_ne!(c1.0, INVALID_SOCKET);
                // SAFETY: `rcv_timeout_ms` is a 4-byte `DWORD` timeout in milliseconds.
                unsafe {
                    let _ = setsockopt(
                        c1.0,
                        SOL_SOCKET,
                        SO_RCVTIMEO,
                        (&raw const rcv_timeout_ms).cast::<u8>(),
                        4,
                    );
                }
                let mut rbuf = [0u8; 256];
                let mut seen1 = Vec::new();
                while !seen1.contains(&b'\n') {
                    let n = unsafe { recv(c1.0, rbuf.as_mut_ptr(), 256, 0) };
                    assert!(n > 0, "c1 recv failed: {n}");
                    seen1.extend_from_slice(&rbuf[..usize::try_from(n).unwrap()]);
                }
                let reply = b"{\"ok\":true}\n";
                let _ =
                    unsafe { send(c1.0, reply.as_ptr(), i32::try_from(reply.len()).unwrap(), 0) };
                drop(c1);

                // Conn 2: read full request, notify test, and keep `c2` open until client cancels.
                let c2 = OwnedSocket(unsafe { accept(srv_fd, ptr::null_mut(), ptr::null_mut()) });
                assert_ne!(c2.0, INVALID_SOCKET);
                // SAFETY: `rcv_timeout_ms` is a 4-byte `DWORD` timeout in milliseconds.
                unsafe {
                    let _ = setsockopt(
                        c2.0,
                        SOL_SOCKET,
                        SO_RCVTIMEO,
                        (&raw const rcv_timeout_ms).cast::<u8>(),
                        4,
                    );
                }
                let mut tmp = [0u8; 256];
                let mut seen = Vec::new();
                while !seen.contains(&b'\n') {
                    let n = unsafe { recv(c2.0, tmp.as_mut_ptr(), 256, 0) };
                    assert!(n > 0, "c2 recv failed: {n}");
                    seen.extend_from_slice(&tmp[..usize::try_from(n).unwrap()]);
                }
                let _ = req_seen_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
                drop(c2);
            });

            // 1. Live reply captures peer PID cleanly.
            let cancel1 = AtomicBool::new(false);
            let (out1, diag1) = win_af_unix_send_line_inner(
                &sock_path,
                b"{\"do\":\"overlay.close\"}\n",
                Instant::now() + Duration::from_secs(5),
                &cancel1,
            );
            match out1 {
                WinControlSocketOutcome::Replied { peer, line } => {
                    let peer = peer.unwrap_or_else(|| {
                        panic!("peer PID should be captured; last WSAIoctl={diag1:?}")
                    });
                    assert!(!peer.has_exited());
                    assert_eq!(line.trim(), "{\"ok\":true}");
                }
                _ => panic!("expected Replied from Winsock AF_UNIX server"),
            }

            // 2. Cancelling stops a hung silent read promptly without waiting 5s, while `c2` stays open.
            let cancel2 = Arc::new(AtomicBool::new(false));
            let cancel2_trigger = Arc::clone(&cancel2);
            let canceller = std::thread::spawn(move || {
                req_seen_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("server should observe Conn 2 request");
                std::thread::sleep(Duration::from_millis(50));
                cancel2_trigger.store(true, Ordering::Release);
            });
            let t0 = Instant::now();
            let (out2, diag2) = win_af_unix_send_line_inner(
                &sock_path,
                b"{\"do\":\"overlay.close\"}\n",
                Instant::now() + Duration::from_secs(5),
                &cancel2,
            );
            assert!(t0.elapsed() < Duration::from_secs(1));
            match out2 {
                WinControlSocketOutcome::HungUpOrFailed { peer, detail } => {
                    assert!(
                        peer.is_some(),
                        "expected cancellation outcome with captured peer; last WSAIoctl={diag2:?}"
                    );
                    assert_eq!(detail, "overlay.close cancelled");
                }
                _ => panic!("expected cancellation outcome with captured peer"),
            }

            let _ = release_tx.send(());
            canceller.join().unwrap();
            srv_thread.join().unwrap();
            drop(srv);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
