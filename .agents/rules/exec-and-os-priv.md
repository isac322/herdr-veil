---
description: "Security, cross-platform pipe/PTY/signal correctness, unsafe isolation, and performance invariants for herdr-veil exec, OS privilege wrappers, and local IPC"
globs:
  - "src/exec_wrap.rs"
  - "src/os_priv.rs"
  - "src/ipc.rs"
  - "Cargo.toml"
paths:
  - "src/exec_wrap.rs"
  - "src/os_priv.rs"
  - "src/ipc.rs"
  - "Cargo.toml"
---

# Exec Wrapper, OS Isolation & IPC Invariants

## 1. Root-Cause Discipline & Memory Safety

- **No benchmark/probe special-casing**: Fix underlying structural flaws across all platforms rather than tuning around specific test inputs or delays.
- **Strict `unsafe` confinement**: Keep `#![forbid(unsafe_code)]` / `#[forbid(unsafe_code)]` on `src/main.rs`, `src/lib.rs` non-`os_priv` modules, and all integration tests. Every Win32/libc FFI call belongs in `src/os_priv.rs` with safe abstractions exposed upward.
- **Zeroizing allocator & secret scrubbing**: Preserve `ZeroizingSystemAlloc` and `Zeroizing` buffers/payloads (`stdin`, `env`, redactor scratch buffers); never downgrade `min_secret_len = 4` (owner-settled).

## 2. Single Kernel Pipe `2>&1` & Stream Redaction

- When parent `stdout` and `stderr` resolve to the same sink (`stdout_stderr_same_sink` — Unix `(st_dev, st_ino, st_rdev)`, Windows `CompareObjectHandles` / `GetFileType == FILE_TYPE_DISK` + non-zero file index):
  - **Attach both child `stdout` and `stderr` to one single kernel pipe write-end** (`make_cloexec_pipe()` on Unix, non-inheritable `make_anon_pipe()` / `CreatePipe` on Windows) and drain via **one** reader thread with **one** `StreamingRedactor`.
  - Never split `same_sink` across two pipes with a mutex-guarded shared redactor (mutex acquisition order diverges from child write syscalls and breaks split-secret holding/redaction).
- Flush unbuffered chunks immediately without waiting for `\n` or 64 KiB fills.
- Redact raw, standard/URL-safe Base64, URL-encoded, and multiline PEM secrets (including `ONLCR` under `--tty always`) using geometric coalescing in `MatchSink` so dense overlaps stay bounded in time and memory.

## 3. Signals, FD Hygiene & Windows ACLs

- **Async-signal safety**: Preserve thread-local `errno` (`__errno_location` / `__error`) inside `exec_signal_trampoline`; reset `SIGCHLD = SIG_DFL` before child `exec`.
- **PTY job control**: Forward `VSUSP` (`SIGSTOP`) to `pgid` only when `tcgetpgrp(target_fd) <= 0 || fg == pgid` so nested background jobs are handled safely. Keep `SigHandle` alive via `PtyCancelPipes` until PTY output finishes draining.
- **Write errors vs downstream `BrokenPipe`**:
  - On `Ok(true)` (`BrokenPipe`): propagate `SIGPIPE` so downstream pipelines (`| head`) terminate cleanly under POSIX semantics (never `SIGKILL` normal `EPIPE` children).
  - On fatal write `Err(_)`: send `SIGKILL` (`signal_process_group(child_pgid, libc::SIGKILL)`) so a child trapping `SIGHUP` cannot deadlock the sibling stream's `.join()`.
  - Keep `ChildReapGuard` / `PtyScopeGuard` / `NonUnixScopeGuard` armed until normal reap so aborts/cancellations leave **0 orphan processes**.
- **FD isolation**: Reserve target FDs atomically (`F_DUPFD_CLOEXEC`), prefer `CLOSE_RANGE_CLOEXEC` with `/proc/self/fd` (or `65_536` fallback), guarantee `FD >= 3`, and block `fd 0` `O_RDWR` / `/dev/tty` bypasses unless inherent non-TTY read-only.
- **IPC endpoints**: Unix uses `0700` dir + `0600` UDS + peer UID check; Windows uses `O:<SID>D:P(A;;GA;;;<SID>)` SDDL, `verify_named_pipe_server_is_current_user` (`GetSecurityInfo(SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION)` + `EqualSid`), and `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT`.

## 4. Performance Baselines (Verify on Changes)

Maintain release parity on macOS ARM64 (or equivalent baseline):
- Exec startup & no-newline first-byte overhead vs bare command: **single-digit ms** (~+3–5 ms).
- Clean bulk throughput: **~1.5 GiB/s** range (pipe, no full-buffer stalls).
- Peak RSS across 0–128 MiB output: **O(1)** (~3.5 MiB constant).
