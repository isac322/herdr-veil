//! Child process execution wrapper with isolated secret injection and streaming redaction.

use std::collections::HashSet;
use std::fmt;
use std::io;
#[cfg(unix)]
use std::io::Write as _;
use std::process::{ExitCode, Stdio};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD, URL_SAFE as B64_URL,
    URL_SAFE_NO_PAD as B64_URL_NO_PAD,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_encode};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::process::Command;
use tokio::sync::Mutex;
#[cfg(unix)]
use tokio::task::JoinSet;
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::SecretBundle;
use crate::vault_mem::{SharedMemoryVault, VaultError};

/// Replacement marker emitted whenever a secret pattern appears in wrapped output.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Minimum secret byte length redacted by default to avoid masking trivial substrings.
pub const DEFAULT_MIN_REDACT_LEN: usize = 4;

const MIN_CUSTOM_FD: i32 = 3;
const MAX_CUSTOM_FD: i32 = 1024;
const STREAM_CHUNK_BYTES: usize = 8192;
const MAX_LINE_BUFFER_BYTES: usize = 64 * 1024;

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
const RFC3986_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Errors returned while validating, injecting, or executing a wrapped child command.
#[derive(Debug, Error)]
pub enum ExecError {
    #[error("command must not be empty")]
    EmptyCommand,
    #[error("invalid --env specification '{0}': expected VAR or FIELD=VAR")]
    InvalidEnvSpec(String),
    #[error(
        "invalid --fd specification '{0}': expected N or N:FIELD with N in {MIN_CUSTOM_FD}..={MAX_CUSTOM_FD}"
    )]
    InvalidFdSpec(String),
    #[error("duplicate injection target: {0}")]
    DuplicateTarget(String),
    #[error("unsupported on this platform: {0}")]
    UnsupportedPlatform(&'static str),
    #[error("missing secret field '{0}'")]
    MissingField(String),
    #[error("ambiguous secret field: bundle has multiple fields, specify field name explicitly")]
    AmbiguousField,
    #[error("invalid environment value: {0}")]
    InvalidEnvValue(String),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("failed to build redactor automaton: {0}")]
    RedactorBuild(String),
    #[error("failed to spawn child process: {0}")]
    SpawnFailed(#[source] io::Error),
    #[error("child I/O failed: {0}")]
    Io(#[from] io::Error),
}

/// Configuration controlling which secret representations the redactor masks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactorConfig {
    pub min_secret_len: usize,
    pub include_base64: bool,
    pub include_url_encoded: bool,
}

impl Default for RedactorConfig {
    fn default() -> Self {
        Self {
            min_secret_len: DEFAULT_MIN_REDACT_LEN,
            include_base64: true,
            include_url_encoded: true,
        }
    }
}

fn push_unique_pattern(patterns: &mut Vec<Zeroizing<Vec<u8>>>, candidate: Zeroizing<Vec<u8>>) {
    if candidate.is_empty() {
        return;
    }
    if !patterns
        .iter()
        .any(|existing| existing.as_slice() == candidate.as_slice())
    {
        patterns.push(candidate);
    }
}

fn lowercase_percent_escapes(encoded: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(encoded.len()));
    let mut i = 0;
    while i < encoded.len() {
        out.push(encoded[i]);
        if encoded[i] == b'%' && i + 2 < encoded.len() {
            out.push(encoded[i + 1].to_ascii_lowercase());
            out.push(encoded[i + 2].to_ascii_lowercase());
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

fn replace_space_escape_with_plus(encoded: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(encoded.len()));
    let mut i = 0;
    while i < encoded.len() {
        if i + 2 < encoded.len()
            && encoded[i] == b'%'
            && encoded[i + 1] == b'2'
            && encoded[i + 2] == b'0'
        {
            out.push(b'+');
            i += 3;
        } else {
            out.push(encoded[i]);
            i += 1;
        }
    }
    out
}

/// Derives deduplicated raw and encoded byte patterns for streaming redaction.
pub fn derive_redaction_patterns<'a>(
    secrets: impl IntoIterator<Item = &'a [u8]>,
    config: &RedactorConfig,
) -> Vec<Zeroizing<Vec<u8>>> {
    let mut patterns = Vec::new();
    for secret in secrets {
        if secret.is_empty() || secret.len() < config.min_secret_len {
            continue;
        }

        push_unique_pattern(&mut patterns, Zeroizing::new(secret.to_vec()));

        if config.include_base64 {
            for engine in [&B64_STD, &B64_STD_NO_PAD, &B64_URL, &B64_URL_NO_PAD] {
                let encoded = Zeroizing::new(engine.encode(secret).into_bytes());
                push_unique_pattern(&mut patterns, encoded);
            }
        }

        if config.include_url_encoded {
            for charset in [RFC3986_UNRESERVED, NON_ALPHANUMERIC] {
                let upper =
                    Zeroizing::new(percent_encode(secret, charset).to_string().into_bytes());
                let lower = lowercase_percent_escapes(&upper);
                if secret.contains(&b' ') {
                    let plus_upper = replace_space_escape_with_plus(&upper);
                    let plus_lower = replace_space_escape_with_plus(&lower);
                    push_unique_pattern(&mut patterns, plus_upper);
                    push_unique_pattern(&mut patterns, plus_lower);
                }
                push_unique_pattern(&mut patterns, upper);
                push_unique_pattern(&mut patterns, lower);
            }
        }
    }
    patterns
}

/// Chunk-boundary-safe streaming multi-pattern redactor.
pub struct StreamingRedactor {
    automaton: Option<AhoCorasick>,
    max_pattern_len: usize,
    pending: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for StreamingRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingRedactor")
            .field("active", &self.automaton.is_some())
            .field("max_pattern_len", &self.max_pattern_len)
            .field("pending_len", &self.pending.len())
            .finish()
    }
}

impl StreamingRedactor {
    /// Builds a streaming redactor for `secrets` under `config`.
    pub fn new<'a>(
        secrets: impl IntoIterator<Item = &'a [u8]>,
        config: &RedactorConfig,
    ) -> Result<Self, ExecError> {
        let mut patterns = derive_redaction_patterns(secrets, config);
        if patterns.is_empty() {
            return Ok(Self {
                automaton: None,
                max_pattern_len: 0,
                pending: Zeroizing::new(Vec::new()),
            });
        }

        let max_pattern_len = patterns.iter().map(|p| p.len()).max().unwrap_or(0);
        let automaton = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns.iter().map(|p| p.as_slice()))
            .map_err(|err| ExecError::RedactorBuild(err.to_string()))?;

        for pat in &mut patterns {
            pat.zeroize();
        }
        patterns.clear();

        Ok(Self {
            automaton: Some(automaton),
            max_pattern_len,
            pending: Zeroizing::new(Vec::with_capacity(max_pattern_len * 2)),
        })
    }

    /// Processes an incoming chunk and appends guaranteed-safe redacted bytes to `out`.
    pub fn push_chunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        let Some(automaton) = &self.automaton else {
            out.extend_from_slice(chunk);
            return;
        };

        if chunk.is_empty() {
            return;
        }

        self.pending.extend_from_slice(chunk);
        let holdback = self.max_pattern_len.saturating_sub(1);
        let safe_start_limit = self.pending.len().saturating_sub(holdback);
        if safe_start_limit == 0 {
            return;
        }

        let mut cursor = 0;
        for mat in automaton.find_iter(&self.pending) {
            if mat.start() >= safe_start_limit {
                break;
            }
            out.extend_from_slice(&self.pending[cursor..mat.start()]);
            out.extend_from_slice(REDACTED_MARKER.as_bytes());
            cursor = mat.end();
        }

        let emit_end = safe_start_limit.max(cursor);
        out.extend_from_slice(&self.pending[cursor..emit_end]);
        self.pending.drain(..emit_end);
    }

    /// Flushes and zeroizes any buffered tail bytes at EOF.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if let Some(automaton) = &self.automaton {
            let mut cursor = 0;
            for mat in automaton.find_iter(&self.pending) {
                out.extend_from_slice(&self.pending[cursor..mat.start()]);
                out.extend_from_slice(REDACTED_MARKER.as_bytes());
                cursor = mat.end();
            }
            out.extend_from_slice(&self.pending[cursor..]);
        } else if !self.pending.is_empty() {
            out.extend_from_slice(&self.pending);
        }
        self.pending.zeroize();
        self.pending.clear();
    }
}

async fn write_redacted_segment<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    write_lock: Option<&Mutex<()>>,
) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if let Some(lock) = write_lock {
        let _guard = lock.lock().await;
        writer.write_all(bytes).await?;
        writer.flush().await?;
    } else {
        writer.write_all(bytes).await?;
        writer.flush().await?;
    }
    Ok(())
}

/// Streams `reader` through `redactor` into `writer` until EOF, flushing redacted output on
/// line boundaries (and synchronizing writes with `write_lock` when sharing a parent PTY/console).
pub async fn pipe_redacted_synced<R, W>(
    mut reader: R,
    mut writer: W,
    mut redactor: StreamingRedactor,
    write_lock: Option<Arc<Mutex<()>>>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut read_buf = Zeroizing::new(vec![0u8; STREAM_CHUNK_BYTES]);
    let mut line_buf = Vec::with_capacity(STREAM_CHUNK_BYTES);

    loop {
        let n = reader.read(&mut read_buf).await?;
        if n == 0 {
            redactor.finish(&mut line_buf);
            if !line_buf.is_empty() {
                write_redacted_segment(&mut writer, &line_buf, write_lock.as_deref()).await?;
                line_buf.clear();
            } else {
                writer.flush().await?;
            }
            break;
        }

        redactor.push_chunk(&read_buf[..n], &mut line_buf);
        if let Some(last_nl) = line_buf.iter().rposition(|&b| b == b'\n') {
            let split = last_nl + 1;
            write_redacted_segment(&mut writer, &line_buf[..split], write_lock.as_deref()).await?;
            line_buf.drain(..split);
        }
        if line_buf.len() >= MAX_LINE_BUFFER_BYTES {
            write_redacted_segment(&mut writer, &line_buf, write_lock.as_deref()).await?;
            line_buf.clear();
        }
    }

    read_buf.zeroize();
    Ok(())
}

/// Streams `reader` through `redactor` into `writer` until EOF.
pub async fn pipe_redacted<R, W>(
    reader: R,
    writer: W,
    redactor: StreamingRedactor,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pipe_redacted_synced(reader, writer, redactor, None).await
}

/// Masks exact occurrences of each non-empty string in `secrets`.
pub fn redact_slice(input: &str, secrets: &[&str]) -> String {
    let config = RedactorConfig {
        min_secret_len: 1,
        include_base64: false,
        include_url_encoded: false,
    };
    let Ok(mut redactor) = StreamingRedactor::new(secrets.iter().map(|s| s.as_bytes()), &config)
    else {
        return input.to_owned();
    };
    let mut out = Vec::with_capacity(input.len());
    redactor.push_chunk(input.as_bytes(), &mut out);
    redactor.finish(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// Target channel for injecting a secret field into the child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectionTarget {
    Env {
        field: Option<String>,
        var_name: String,
    },
    Stdin {
        field: Option<String>,
    },
    Fd {
        field: Option<String>,
        fd: i32,
    },
}

/// Parses `--env FIELD=VAR` or `--env VAR`.
pub fn parse_env_spec(spec: &str) -> Result<InjectionTarget, ExecError> {
    if spec.is_empty() || spec.contains('\0') {
        return Err(ExecError::InvalidEnvSpec(spec.to_owned()));
    }
    if let Some((field, var_name)) = spec.split_once('=') {
        if field.is_empty() || var_name.is_empty() || var_name.contains('=') {
            return Err(ExecError::InvalidEnvSpec(spec.to_owned()));
        }
        Ok(InjectionTarget::Env {
            field: Some(field.to_owned()),
            var_name: var_name.to_owned(),
        })
    } else {
        Ok(InjectionTarget::Env {
            field: None,
            var_name: spec.to_owned(),
        })
    }
}

/// Parses `--stdin` or `--stdin=FIELD`.
pub fn parse_stdin_spec(spec: Option<&str>) -> Result<InjectionTarget, ExecError> {
    match spec {
        None | Some("") => Ok(InjectionTarget::Stdin { field: None }),
        Some(field) => Ok(InjectionTarget::Stdin {
            field: Some(field.to_owned()),
        }),
    }
}

/// Parses `--fd N` or `--fd N:FIELD` (`N` in `3..=1024`).
pub fn parse_fd_spec(spec: &str) -> Result<InjectionTarget, ExecError> {
    let (fd_str, field) = match spec.split_once(':') {
        Some((fd_part, field_part)) => {
            if field_part.is_empty() {
                return Err(ExecError::InvalidFdSpec(spec.to_owned()));
            }
            (fd_part, Some(field_part.to_owned()))
        }
        None => (spec, None),
    };

    let fd: i32 = fd_str
        .parse()
        .map_err(|_| ExecError::InvalidFdSpec(spec.to_owned()))?;
    if !(MIN_CUSTOM_FD..=MAX_CUSTOM_FD).contains(&fd) {
        return Err(ExecError::InvalidFdSpec(spec.to_owned()));
    }
    Ok(InjectionTarget::Fd { field, fd })
}

/// Full specification for executing a command with secret injection and output redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSpec {
    pub injections: Vec<InjectionTarget>,
    pub command: Vec<String>,
    pub inherit_stdin: bool,
    pub redactor_config: RedactorConfig,
}

impl ExecSpec {
    /// Validates command non-emptiness, duplicate target rules, and platform capabilities.
    pub fn validate(&self) -> Result<(), ExecError> {
        if self.command.first().is_none_or(String::is_empty) {
            return Err(ExecError::EmptyCommand);
        }

        let mut seen_stdin = false;
        let mut seen_envs = HashSet::new();
        let mut seen_fds = HashSet::new();

        for target in &self.injections {
            match target {
                InjectionTarget::Env { var_name, .. } => {
                    if !seen_envs.insert(var_name.as_str()) {
                        return Err(ExecError::DuplicateTarget(format!("env:{var_name}")));
                    }
                }
                InjectionTarget::Stdin { .. } => {
                    if seen_stdin {
                        return Err(ExecError::DuplicateTarget("stdin".into()));
                    }
                    seen_stdin = true;
                }
                InjectionTarget::Fd { fd, .. } => {
                    if cfg!(not(unix)) {
                        return Err(ExecError::UnsupportedPlatform(
                            "unix fd injection (--fd) is only supported on Unix",
                        ));
                    }
                    if !seen_fds.insert(*fd) {
                        return Err(ExecError::DuplicateTarget(format!("fd:{fd}")));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Result of executing a wrapped child command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecOutcome {
    pub exit_code: i32,
}

fn resolve_field(
    bundle: &SecretBundle,
    explicit: Option<&str>,
    fallback_name: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, ExecError> {
    if let Some(name) = explicit {
        return bundle
            .get(name)
            .map(|bytes| Zeroizing::new(bytes.to_vec()))
            .ok_or_else(|| ExecError::MissingField(name.to_owned()));
    }
    if let Some(name) = fallback_name
        && let Some(bytes) = bundle.get(name)
    {
        return Ok(Zeroizing::new(bytes.to_vec()));
    }
    match bundle.len() {
        0 => Err(ExecError::MissingField("<any>".into())),
        1 => {
            let (_name, bytes) = bundle
                .iter()
                .next()
                .ok_or_else(|| ExecError::MissingField("<any>".into()))?;
            Ok(Zeroizing::new(bytes.to_vec()))
        }
        _ => Err(ExecError::AmbiguousField),
    }
}

#[cfg(unix)]
fn validate_env_bytes(bytes: &[u8]) -> Result<(), ExecError> {
    if bytes.contains(&0) {
        return Err(ExecError::InvalidEnvValue(
            "environment variable values cannot contain NUL bytes".into(),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_env_bytes(bytes: &[u8]) -> Result<(), ExecError> {
    if bytes.contains(&0) {
        return Err(ExecError::InvalidEnvValue(
            "environment variable values cannot contain NUL bytes".into(),
        ));
    }
    if std::str::from_utf8(bytes).is_err() {
        return Err(ExecError::InvalidEnvValue(
            "environment variable values must be valid UTF-8 on this platform".into(),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn env_value_os_string(bytes: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt as _;
    std::ffi::OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn env_value_os_string(bytes: &[u8]) -> std::ffi::OsString {
    let s = std::str::from_utf8(bytes).expect("validated UTF-8");
    std::ffi::OsString::from(s)
}

#[cfg(unix)]
mod unix_fd {
    use std::io;
    use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};

    use tokio::process::Command;

    fn set_cloexec(fd: RawFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn make_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1 as RawFd; 2];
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

    /// Registers `pre_exec` FD remapping using strictly async-signal-safe `libc` calls.
    pub(super) fn install_fd_remap(cmd: &mut Command, mut mapping: Vec<(RawFd, i32)>) {
        if mapping.is_empty() {
            return;
        }
        let max_dst = mapping.iter().map(|&(_, dst)| dst).max().unwrap_or(0);
        // SAFETY: Closure performs only async-signal-safe fcntl/dup2/close calls
        // on valid pipe FDs held open in the parent until spawn returns.
        unsafe {
            cmd.pre_exec(move || {
                // First move any source FD that collides with another target FD
                // above `max_dst` so subsequent `dup2` calls cannot clobber it.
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
}

/// Executes `spec` with secrets from `secrets`, injecting only into the child and
/// streaming `stdout`/`stderr` through chunk-boundary-safe redactors.
pub async fn execute_with_secrets<WOut, WErr>(
    spec: &ExecSpec,
    secrets: SecretBundle,
    stdout_sink: WOut,
    stderr_sink: WErr,
) -> Result<ExecOutcome, ExecError>
where
    WOut: AsyncWrite + Unpin,
    WErr: AsyncWrite + Unpin,
{
    spec.validate()?;

    let mut env_pairs: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    let mut stdin_payload: Option<Zeroizing<Vec<u8>>> = None;
    let mut fd_payloads: Vec<(i32, Zeroizing<Vec<u8>>)> = Vec::new();

    for target in &spec.injections {
        match target {
            InjectionTarget::Env { field, var_name } => {
                let val = resolve_field(&secrets, field.as_deref(), Some(var_name.as_str()))?;
                validate_env_bytes(&val)?;
                env_pairs.push((var_name.clone(), val));
            }
            InjectionTarget::Stdin { field } => {
                let val = resolve_field(&secrets, field.as_deref(), None)?;
                stdin_payload = Some(val);
            }
            InjectionTarget::Fd { field, fd } => {
                let val = resolve_field(&secrets, field.as_deref(), None)?;
                fd_payloads.push((*fd, val));
            }
        }
    }

    let stdout_redactor = StreamingRedactor::new(secrets.values(), &spec.redactor_config)?;
    let stderr_redactor = StreamingRedactor::new(secrets.values(), &spec.redactor_config)?;
    drop(secrets);

    let mut cmd = Command::new(&spec.command[0]);
    cmd.args(&spec.command[1..]);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else if spec.inherit_stdin {
        cmd.stdin(Stdio::inherit());
    } else {
        cmd.stdin(Stdio::null());
    }

    for (var_name, val) in &env_pairs {
        cmd.env(var_name, env_value_os_string(val));
    }

    #[cfg(unix)]
    let (read_fds_to_drop, fd_writers) = {
        use std::os::fd::AsRawFd as _;

        let mut read_fds = Vec::with_capacity(fd_payloads.len());
        let mut mapping = Vec::with_capacity(fd_payloads.len());
        let mut writers = Vec::with_capacity(fd_payloads.len());

        for (target_fd, payload) in fd_payloads {
            let (read_fd, write_fd) = unix_fd::make_cloexec_pipe()?;
            mapping.push((read_fd.as_raw_fd(), target_fd));
            read_fds.push(read_fd);
            writers.push((write_fd, payload));
        }
        unix_fd::install_fd_remap(&mut cmd, mapping);
        (read_fds, writers)
    };

    #[cfg(not(unix))]
    let fd_writers: Vec<((), Zeroizing<Vec<u8>>)> = {
        let _ = fd_payloads;
        Vec::new()
    };

    let mut child = cmd.spawn().map_err(ExecError::SpawnFailed)?;

    #[cfg(unix)]
    drop(read_fds_to_drop);

    for (_var, mut val) in env_pairs {
        val.zeroize();
    }

    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| ExecError::Io(io::Error::other("missing piped child stdout")))?;
    let child_stderr = child
        .stderr
        .take()
        .ok_or_else(|| ExecError::Io(io::Error::other("missing piped child stderr")))?;
    let child_stdin = child.stdin.take();

    let stdin_fut = async move {
        match (child_stdin, stdin_payload) {
            (Some(mut sin), Some(mut payload)) => {
                let write_res = sin.write_all(&payload).await;
                payload.zeroize();
                drop(payload);
                match write_res {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {}
                    Err(err) => return Err(err),
                }
                match sin.shutdown().await {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {}
                    Err(err) => return Err(err),
                }
            }
            (_, Some(mut payload)) => {
                payload.zeroize();
            }
            _ => {}
        }
        Ok(())
    };

    let fd_fut = async move {
        #[cfg(unix)]
        {
            let mut join_set = JoinSet::new();
            for (write_fd, mut payload) in fd_writers {
                join_set.spawn_blocking(move || {
                    let mut file = std::fs::File::from(write_fd);
                    let res = file.write_all(&payload);
                    payload.zeroize();
                    drop(file);
                    match res {
                        Ok(()) => Ok(()),
                        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
                        Err(err) => Err(err),
                    }
                });
            }
            while let Some(joined) = join_set.join_next().await {
                let res = joined.map_err(|err| io::Error::other(err.to_string()))?;
                res?;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = fd_writers;
        }
        Ok::<(), io::Error>(())
    };

    let output_lock = Arc::new(Mutex::new(()));
    let stdout_fut = pipe_redacted_synced(
        child_stdout,
        stdout_sink,
        stdout_redactor,
        Some(output_lock.clone()),
    );
    let stderr_fut = pipe_redacted_synced(
        child_stderr,
        stderr_sink,
        stderr_redactor,
        Some(output_lock),
    );
    let wait_fut = child.wait();

    let ((), (), (), (), status) =
        tokio::try_join!(stdin_fut, fd_fut, stdout_fut, stderr_fut, wait_fut)?;

    let exit_code = match status.code() {
        Some(code) => code,
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt as _;
                status.signal().map_or(1, |sig| 128 + sig)
            }
            #[cfg(not(unix))]
            {
                1
            }
        }
    };

    Ok(ExecOutcome { exit_code })
}

/// Atomically takes `ref_id` from `vault` (enforcing TTL and `bind_command`) and runs `spec`.
pub async fn execute_from_vault<WOut, WErr>(
    vault: &SharedMemoryVault,
    ref_id: &str,
    spec: &ExecSpec,
    stdout_sink: WOut,
    stderr_sink: WErr,
) -> Result<ExecOutcome, ExecError>
where
    WOut: AsyncWrite + Unpin,
    WErr: AsyncWrite + Unpin,
{
    spec.validate()?;
    let secrets = vault.take(ref_id, &spec.command)?;
    execute_with_secrets(spec, secrets, stdout_sink, stderr_sink).await
}

pub fn run_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil exec: not implemented yet (skeleton)");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_slice_masks_secret_occurrences() {
        let masked = redact_slice(
            "header Authorization: Bearer tok_12345 failed",
            &["tok_12345"],
        );
        assert_eq!(masked, "header Authorization: Bearer [REDACTED] failed");
    }

    #[test]
    fn spec_parsers_validate_inputs() {
        assert_eq!(
            parse_env_spec("TOKEN").unwrap(),
            InjectionTarget::Env {
                field: None,
                var_name: "TOKEN".into(),
            }
        );
        assert_eq!(
            parse_env_spec("api_key=MY_KEY").unwrap(),
            InjectionTarget::Env {
                field: Some("api_key".into()),
                var_name: "MY_KEY".into(),
            }
        );
        assert!(parse_env_spec("").is_err());
        assert!(parse_env_spec("=VAR").is_err());
        assert!(parse_env_spec("A=").is_err());
        assert!(parse_env_spec("A=B=C").is_err());

        assert_eq!(
            parse_stdin_spec(None).unwrap(),
            InjectionTarget::Stdin { field: None }
        );
        assert_eq!(
            parse_stdin_spec(Some("")).unwrap(),
            InjectionTarget::Stdin { field: None }
        );
        assert_eq!(
            parse_stdin_spec(Some("pw")).unwrap(),
            InjectionTarget::Stdin {
                field: Some("pw".into()),
            }
        );

        assert_eq!(
            parse_fd_spec("3").unwrap(),
            InjectionTarget::Fd { field: None, fd: 3 }
        );
        assert_eq!(
            parse_fd_spec("4:key").unwrap(),
            InjectionTarget::Fd {
                field: Some("key".into()),
                fd: 4,
            }
        );
        assert!(parse_fd_spec("0").is_err());
        assert!(parse_fd_spec("1").is_err());
        assert!(parse_fd_spec("2").is_err());
        assert!(parse_fd_spec("-1").is_err());
        assert!(parse_fd_spec("1025").is_err());
        assert!(parse_fd_spec("3:").is_err());
    }

    #[test]
    fn exec_spec_rejects_duplicates_and_empty_command() {
        let base = ExecSpec {
            injections: vec![
                InjectionTarget::Env {
                    field: None,
                    var_name: "TOK".into(),
                },
                InjectionTarget::Env {
                    field: Some("a".into()),
                    var_name: "TOK".into(),
                },
            ],
            command: vec!["true".into()],
            inherit_stdin: false,
            redactor_config: RedactorConfig::default(),
        };
        assert!(matches!(
            base.validate(),
            Err(ExecError::DuplicateTarget(_))
        ));

        let dup_stdin = ExecSpec {
            injections: vec![
                InjectionTarget::Stdin { field: None },
                InjectionTarget::Stdin {
                    field: Some("pw".into()),
                },
            ],
            command: vec!["cat".into()],
            inherit_stdin: false,
            redactor_config: RedactorConfig::default(),
        };
        assert!(matches!(
            dup_stdin.validate(),
            Err(ExecError::DuplicateTarget(_))
        ));

        let dup_fd = ExecSpec {
            injections: vec![
                InjectionTarget::Fd { field: None, fd: 3 },
                InjectionTarget::Fd {
                    field: Some("b".into()),
                    fd: 3,
                },
            ],
            command: vec!["cat".into()],
            inherit_stdin: false,
            redactor_config: RedactorConfig::default(),
        };
        assert!(dup_fd.validate().is_err());

        let empty_cmd = ExecSpec {
            injections: vec![],
            command: vec![],
            inherit_stdin: false,
            redactor_config: RedactorConfig::default(),
        };
        assert!(matches!(empty_cmd.validate(), Err(ExecError::EmptyCommand)));
    }

    #[test]
    fn streaming_redactor_handles_chunk_splits_and_derived_encodings() {
        let secret = b"p@ss word/123+";
        let b64_std = B64_STD.encode(secret);
        let b64_std_np = B64_STD_NO_PAD.encode(secret);
        let b64_url = B64_URL.encode(secret);
        let b64_url_np = B64_URL_NO_PAD.encode(secret);
        let url_upper = percent_encode(secret, RFC3986_UNRESERVED).to_string();
        let url_lower =
            String::from_utf8(lowercase_percent_escapes(url_upper.as_bytes()).to_vec()).unwrap();
        let url_plus = url_upper.replace("%20", "+");

        let payload = format!(
            "raw={} | std={} | std_np={} | url={} | url_np={} | pctU={} | pctL={} | plus={} | tail",
            String::from_utf8_lossy(secret),
            b64_std,
            b64_std_np,
            b64_url,
            b64_url_np,
            url_upper,
            url_lower,
            url_plus
        );

        let config = RedactorConfig::default();
        for chunk_size in [1usize, 2, 3, 5, 7, 13, 64] {
            let mut redactor = StreamingRedactor::new([secret.as_slice()], &config).unwrap();
            let mut out = Vec::new();
            for chunk in payload.as_bytes().chunks(chunk_size) {
                redactor.push_chunk(chunk, &mut out);
            }
            redactor.finish(&mut out);

            let rendered = String::from_utf8(out).unwrap();
            assert_eq!(
                rendered,
                "raw=[REDACTED] | std=[REDACTED] | std_np=[REDACTED] | url=[REDACTED] | url_np=[REDACTED] | pctU=[REDACTED] | pctL=[REDACTED] | plus=[REDACTED] | tail",
                "chunk_size={chunk_size}"
            );
        }
    }

    #[test]
    fn streaming_redactor_prefers_leftmost_longest_for_overlapping_prefixes() {
        let config = RedactorConfig {
            min_secret_len: 4,
            include_base64: false,
            include_url_encoded: false,
        };
        let secrets: [&[u8]; 2] = [b"abcd", b"abcdefghij"];
        let input = b"prefix-abcdefghij-abcd-suffix";

        for chunk_size in 1..=12 {
            let mut redactor = StreamingRedactor::new(secrets, &config).unwrap();
            let mut out = Vec::new();
            for chunk in input.chunks(chunk_size) {
                redactor.push_chunk(chunk, &mut out);
            }
            redactor.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "prefix-[REDACTED]-[REDACTED]-suffix",
                "chunk_size={chunk_size}"
            );
        }
    }

    #[test]
    fn streaming_redactor_ignores_short_secrets_and_preserves_binary_bytes() {
        let mut redactor =
            StreamingRedactor::new([b"abc".as_slice()], &RedactorConfig::default()).unwrap();
        let binary = [0x00u8, b'a', b'b', b'c', 0xff, 0xfe, b'\n'];
        let mut out = Vec::new();
        redactor.push_chunk(&binary, &mut out);
        redactor.finish(&mut out);
        assert_eq!(out, binary);

        let dbg = format!("{redactor:?}");
        assert!(!dbg.contains("abc"));
    }

    #[tokio::test]
    async fn pipe_redacted_synced_prevents_mid_line_interleaving_across_concurrent_streams() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct SharedSink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl AsyncWrite for SharedSink {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        struct ChunkedReader {
            data: Vec<u8>,
            pos: usize,
            step: usize,
        }
        impl AsyncRead for ChunkedReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.pos >= self.data.len() {
                    return Poll::Ready(Ok(()));
                }
                let end = (self.pos + self.step).min(self.data.len());
                let take = (end - self.pos).min(buf.remaining());
                buf.put_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                cx.waker().wake_by_ref();
                Poll::Ready(Ok(()))
            }
        }

        let secret = b"top-secret-xyz";
        let b64 = B64_STD.encode(secret);
        let mut stdout_data = Vec::new();
        let mut stderr_data = Vec::new();
        for _ in 0..40 {
            stdout_data.extend_from_slice(format!("B64_LEAK={b64}\n").as_bytes());
            stderr_data.extend_from_slice(format!("STDERR_LEAK={}\n", "top-secret-xyz").as_bytes());
        }

        let merged = Arc::new(std::sync::Mutex::new(Vec::new()));
        let lock = Arc::new(Mutex::new(()));
        let r1 = StreamingRedactor::new([secret.as_slice()], &RedactorConfig::default()).unwrap();
        let r2 = StreamingRedactor::new([secret.as_slice()], &RedactorConfig::default()).unwrap();

        let f1 = pipe_redacted_synced(
            ChunkedReader {
                data: stdout_data,
                pos: 0,
                step: 3,
            },
            SharedSink(merged.clone()),
            r1,
            Some(lock.clone()),
        );
        let f2 = pipe_redacted_synced(
            ChunkedReader {
                data: stderr_data,
                pos: 0,
                step: 5,
            },
            SharedSink(merged.clone()),
            r2,
            Some(lock),
        );
        tokio::try_join!(f1, f2).unwrap();

        let out = String::from_utf8(merged.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 80);
        for line in lines {
            assert!(
                line == "B64_LEAK=[REDACTED]" || line == "STDERR_LEAK=[REDACTED]",
                "unexpected interleaved line: {line:?}"
            );
        }
    }
}
