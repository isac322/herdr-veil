//! Isolated OS privilege, DACL, process-hardening, and FD-remapping FFI boundary.
//!
//! All other library modules and the binary crate enforce `#[forbid(unsafe_code)]`.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// Global allocator delegating to [`std::alloc::System`] while volatile-zeroizing freed blocks.
pub struct ZeroizingSystemAlloc;

// SAFETY: Delegates layout/pointer invariants directly to `std::alloc::System` and overwrites
// `layout.size()` bytes before returning blocks to the system allocator. Uses default `realloc`.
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
            unsafe {
                for i in 0..layout.size() {
                    std::ptr::write_volatile(ptr.add(i), 0);
                }
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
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

/// Opens a brand-new private file without following symlinks (`O_NOFOLLOW` on Unix)
/// and restricts access strictly to the current user.
pub fn open_exclusive_private(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    #[cfg(windows)]
    {
        let file = opts.open(path)?;
        if let Err(err) = restrict_path_owner_only(path) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(err);
        }
        Ok(file)
    }

    #[cfg(not(any(unix, windows)))]
    {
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

/// Creates a close-on-exec pipe (`pipe2(O_CLOEXEC)` on Linux, `pipe` + `FD_CLOEXEC` elsewhere).
#[cfg(unix)]
pub fn make_cloexec_pipe() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};

    let mut fds = [-1 as RawFd; 2];

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `fds` points to a valid 2-element `c_int` array.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Kernel initialized both FDs with `O_CLOEXEC` on success.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok((read_fd, write_fd))
    }

    #[cfg(not(target_os = "linux"))]
    {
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
        Ok((read_fd, write_fd))
    }
}

/// Registers `pre_exec` FD remapping using strictly async-signal-safe `libc` calls.
#[cfg(unix)]
pub fn install_fd_remap(
    cmd: &mut tokio::process::Command,
    mut mapping: Vec<(std::os::fd::RawFd, i32)>,
) {
    if mapping.is_empty() {
        return;
    }
    let max_dst = mapping.iter().map(|&(_, dst)| dst).max().unwrap_or(0);
    // SAFETY: Closure performs only async-signal-safe fcntl/dup2/close calls
    // on valid pipe FDs held open in the parent until spawn returns.
    unsafe {
        cmd.pre_exec(move || {
            for i in 0..mapping.len() {
                let src = mapping[i].0;
                let self_dst = mapping[i].1;
                let collides = src != self_dst && mapping.iter().any(|&(_, dst)| dst == src);
                if collides {
                    let moved = libc::fcntl(src, libc::F_DUPFD_CLOEXEC, max_dst + 1);
                    if moved < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let _ = libc::close(src);
                    mapping[i].0 = moved;
                }
            }

            for &(src, dst) in &mapping {
                if src == dst {
                    let flags = libc::fcntl(dst, libc::F_GETFD);
                    if flags < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::fcntl(dst, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                } else {
                    loop {
                        if libc::dup2(src, dst) >= 0 {
                            break;
                        }
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() != Some(libc::EINTR) {
                            return Err(err);
                        }
                    }
                    let _ = libc::close(src);
                }
            }
            Ok(())
        });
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

#[cfg(windows)]
mod platform_win {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;
    use std::ptr;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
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

    struct OwnerOnlySecurityDescriptor {
        sd: LocalAllocPtr,
    }

    impl OwnerOnlySecurityDescriptor {
        fn for_current_user() -> io::Result<Self> {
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

            // `D:P(A;;GA;;;<SID>)` protects the DACL from parent inheritance and
            // grants Generic All exclusively to the current process token user SID.
            let sddl = format!("D:P(A;;GA;;;{sid_string})");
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
            || dacl_present == 0
        {
            return Err(io::Error::last_os_error());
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
