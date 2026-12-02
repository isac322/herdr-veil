//! Cross-platform, OS-restricted local IPC and non-secret request metadata store.
//!
//! - Unix (Linux/macOS): mode `0700` runtime directory + mode `0600` Unix Domain Socket
//!   with peer UID verification.
//! - Windows: current-session Named Pipe (`reject_remote_clients(true)`).

use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::{
    DeliverMessage, DeliveryOutcome, FieldRequirement, MAX_RAW_SECRET_BUNDLE_BYTES, ProtocolError,
    RequestMetadata, SecretBundle, VaultErrorCode, VaultIpcRequest, VaultIpcResponse,
    is_valid_instance_id, is_valid_ref_id, is_valid_req_id, parse_ref_id_instance,
};
use crate::vault_mem::SharedMemoryVault;

/// Environment variable overriding the default per-user runtime directory.
pub const RUNTIME_DIR_ENV: &str = "HERDR_VEIL_RUNTIME_DIR";

/// Optional environment variable overriding the session vault IPC endpoint (for tests).
pub const VAULT_IPC_ENV: &str = "HERDR_VEIL_IPC";

/// Maximum serialized IPC message size (1 MiB).
pub const MAX_IPC_MESSAGE_BYTES: usize = 1024 * 1024;

#[cfg(unix)]
const MAX_UNIX_SOCK_PATH_BYTES: usize = 100;
const MAX_OUTCOME_BYTES: usize = 64 * 1024;

/// Errors returned by local IPC transport and metadata operations.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("invalid request id")]
    InvalidRequestId,
    #[error("invalid ref id")]
    InvalidRefId,
    #[error("invalid mcp instance id")]
    InvalidInstanceId,
    #[error("unable to determine per-user runtime directory")]
    RuntimeDirUnavailable,
    #[error("insecure filesystem or peer permissions: {0}")]
    InsecurePermissions(String),
    #[error("IPC socket path exceeds OS length limit: {0}")]
    PathTooLong(String),
    #[error("timed out waiting for delivery over local IPC")]
    Timeout,
    #[error("delivered message req_id does not match expected listener req_id")]
    RequestIdMismatch,
    #[error("IPC payload exceeds {MAX_IPC_MESSAGE_BYTES} byte limit")]
    PayloadTooLarge,
    #[error("vault rejected request ({code:?}): {message}")]
    VaultRejected {
        code: VaultErrorCode,
        message: String,
    },
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),
}

fn validate_req_id(req_id: &str) -> Result<(), IpcError> {
    if !is_valid_req_id(req_id) {
        return Err(IpcError::InvalidRequestId);
    }
    Ok(())
}

#[cfg(unix)]
fn push_unix_candidate_if_fits(out: &mut Vec<PathBuf>, candidate: PathBuf) {
    // Account for "/req_<32hex>.sock" (42 bytes) when enforcing Unix sun_path limits.
    const SOCK_SUFFIX_BYTES: usize = 42;
    if candidate.as_os_str().len() + SOCK_SUFFIX_BYTES <= MAX_UNIX_SOCK_PATH_BYTES
        && !out.contains(&candidate)
    {
        out.push(candidate);
    }
}

/// Pure helper computing ordered runtime directory candidates from explicit environment values.
pub fn runtime_dir_candidates_from(
    override_dir: Option<&std::ffi::OsStr>,
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    home_dir: Option<&std::ffi::OsStr>,
    local_app_data: Option<&std::ffi::OsStr>,
    euid: u32,
) -> Result<Vec<PathBuf>, IpcError> {
    if let Some(dir) = override_dir
        && !dir.is_empty()
    {
        return Ok(vec![PathBuf::from(dir)]);
    }

    #[cfg(unix)]
    {
        let _ = local_app_data;
        let mut candidates = Vec::new();
        if let Some(xdg) = xdg_runtime_dir
            && !xdg.is_empty()
        {
            push_unix_candidate_if_fits(&mut candidates, PathBuf::from(xdg).join("herdr-veil"));
        }
        if let Some(home) = home_dir
            && !home.is_empty()
        {
            push_unix_candidate_if_fits(
                &mut candidates,
                PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("herdr-veil")
                    .join("run"),
            );
        }
        let tmp_fallback = PathBuf::from(format!("/tmp/herdr-veil-{euid}"));
        if !candidates.contains(&tmp_fallback) {
            candidates.push(tmp_fallback);
        }
        Ok(candidates)
    }

    #[cfg(windows)]
    {
        let _ = (xdg_runtime_dir, home_dir, euid);
        let mut candidates = Vec::new();
        if let Some(local) = local_app_data
            && !local.is_empty()
        {
            candidates.push(PathBuf::from(local).join("herdr-veil").join("run"));
        }
        let temp_fallback = std::env::temp_dir().join("herdr-veil");
        if !candidates.contains(&temp_fallback) {
            candidates.push(temp_fallback);
        }
        Ok(candidates)
    }
}

/// Returns ordered candidate per-user runtime directories for IPC/metadata fallback probing.
pub fn runtime_dir_candidates() -> Result<Vec<PathBuf>, IpcError> {
    let override_dir = std::env::var_os(RUNTIME_DIR_ENV);
    let xdg = std::env::var_os("XDG_RUNTIME_DIR");
    let home = std::env::var_os("HOME");
    let local_app_data = std::env::var_os("LOCALAPPDATA");
    #[cfg(unix)]
    let euid = crate::os_priv::effective_uid();
    #[cfg(not(unix))]
    let euid = 0;

    runtime_dir_candidates_from(
        override_dir.as_deref(),
        xdg.as_deref(),
        home.as_deref(),
        local_app_data.as_deref(),
        euid,
    )
}

/// Resolves the primary per-user runtime directory for non-secret metadata and local sockets.
pub fn runtime_dir() -> Result<PathBuf, IpcError> {
    runtime_dir_candidates()?
        .into_iter()
        .next()
        .ok_or(IpcError::RuntimeDirUnavailable)
}

/// Ensures `dir` exists as a non-symlink directory owned by the current user with `0700` mode on Unix.
pub fn ensure_runtime_dir(dir: &Path) -> Result<(), IpcError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(IpcError::InsecurePermissions(format!(
                        "{} is not a real directory",
                        dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
            Err(err) => return Err(err.into()),
        }

        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(IpcError::InsecurePermissions(format!(
                "{} is not a real directory",
                dir.display()
            )));
        }
        let euid = crate::os_priv::effective_uid();
        if meta.uid() != euid {
            return Err(IpcError::InsecurePermissions(format!(
                "{} is owned by uid {}, expected {euid}",
                dir.display(),
                meta.uid()
            )));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let updated = fs::symlink_metadata(dir)?;
        if (updated.mode() & 0o777) != 0o700 {
            return Err(IpcError::InsecurePermissions(format!(
                "{} permissions {:o} != 0700",
                dir.display(),
                updated.mode() & 0o777
            )));
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        fs::create_dir_all(dir)?;
        crate::os_priv::restrict_path_owner_only(dir)?;
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir_all(dir)?;
        Ok(())
    }
}

/// Atomically writes `bytes` to `final_path` through an exclusive private temp file.
pub(crate) fn write_private_file_atomic(final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::fmt::Write as _;
    use std::io::Write as _;

    let mut rand = [0u8; 8];
    getrandom::fill(&mut rand).map_err(|err| io::Error::other(err.to_string()))?;
    let mut suffix = String::with_capacity(16);
    for b in rand {
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp_name = format!(
        "{}.{suffix}.tmp",
        final_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("veil")
    );
    let tmp_path = final_path.with_file_name(tmp_name);

    let res: io::Result<()> = (|| {
        let mut file = crate::os_priv::open_exclusive_private(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        drop(file);
        fs::rename(&tmp_path, final_path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Reads a single UTF-8 line capped at `max_bytes` so malformed peers cannot trigger OOM.
pub(crate) async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    use tokio::io::AsyncBufReadExt as _;

    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                String::from_utf8(out)
                    .map(Some)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(pos) > max_bytes {
                reader.consume(pos + 1);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "input line exceeds maximum size",
                ));
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return String::from_utf8(out)
                .map(Some)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err));
        }
        if out.len().saturating_add(buf.len()) > max_bytes {
            let len = buf.len();
            reader.consume(len);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "input line exceeds maximum size",
            ));
        }
        let len = buf.len();
        out.extend_from_slice(buf);
        reader.consume(len);
    }
}

/// Returns the non-secret metadata file path for `req_id` inside `dir`.
pub fn metadata_path(dir: &Path, req_id: &str) -> Result<PathBuf, IpcError> {
    validate_req_id(req_id)?;
    Ok(dir.join(format!("{req_id}.meta.json")))
}

/// Atomically writes non-secret [`RequestMetadata`] to `<dir>/<req_id>.meta.json`.
pub fn write_metadata(dir: &Path, meta: &RequestMetadata) -> Result<PathBuf, IpcError> {
    validate_req_id(&meta.req_id)?;
    ensure_runtime_dir(dir)?;

    let final_path = metadata_path(dir, &meta.req_id)?;
    let bytes = serde_json::to_vec(meta).map_err(ProtocolError::from)?;
    write_private_file_atomic(&final_path, &bytes)?;
    Ok(final_path)
}

/// Reads non-secret [`RequestMetadata`] for `req_id` from `dir`.
pub fn read_metadata(dir: &Path, req_id: &str) -> Result<RequestMetadata, IpcError> {
    let path = metadata_path(dir, req_id)?;

    let meta = fs::symlink_metadata(&path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(IpcError::InsecurePermissions(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let euid = crate::os_priv::effective_uid();
        if meta.uid() != euid {
            return Err(IpcError::InsecurePermissions(format!(
                "{} is owned by uid {}, expected {euid}",
                path.display(),
                meta.uid()
            )));
        }
    }
    if meta.len() > MAX_IPC_MESSAGE_BYTES as u64 {
        return Err(IpcError::PayloadTooLarge);
    }

    let bytes = fs::read(&path)?;
    if bytes.len() > MAX_IPC_MESSAGE_BYTES {
        return Err(IpcError::PayloadTooLarge);
    }
    let parsed: RequestMetadata = serde_json::from_slice(&bytes).map_err(ProtocolError::from)?;
    if parsed.req_id != req_id {
        return Err(IpcError::RequestIdMismatch);
    }
    Ok(parsed)
}

/// Reads non-secret [`RequestMetadata`] for `req_id` by probing `dirs` in order.
pub fn read_metadata_in_candidates(
    dirs: &[PathBuf],
    req_id: &str,
) -> Result<RequestMetadata, IpcError> {
    validate_req_id(req_id)?;
    let mut last_err: Option<IpcError> = None;
    for dir in dirs {
        match read_metadata(dir, req_id) {
            Ok(meta) => return Ok(meta),
            Err(IpcError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                last_err = Some(IpcError::Io(err));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or(IpcError::RuntimeDirUnavailable))
}

/// Reads non-secret [`RequestMetadata`] for `req_id` across [`runtime_dir_candidates`].
pub fn read_metadata_from_candidates(req_id: &str) -> Result<RequestMetadata, IpcError> {
    let dirs = runtime_dir_candidates()?;
    read_metadata_in_candidates(&dirs, req_id)
}

/// Finds the runtime directory holding `req_id`'s socket or metadata across `dirs`.
pub fn find_request_dir_in_candidates(dirs: &[PathBuf], req_id: &str) -> Result<PathBuf, IpcError> {
    validate_req_id(req_id)?;
    for dir in dirs {
        #[cfg(unix)]
        if let Ok(sock) = socket_path(dir, req_id)
            && sock.exists()
        {
            return Ok(dir.clone());
        }
        if let Ok(meta) = metadata_path(dir, req_id)
            && meta.exists()
        {
            return Ok(dir.clone());
        }
    }
    dirs.first().cloned().ok_or(IpcError::RuntimeDirUnavailable)
}

/// Finds the runtime directory holding `req_id` across [`runtime_dir_candidates`].
pub fn find_request_dir(req_id: &str) -> Result<PathBuf, IpcError> {
    let dirs = runtime_dir_candidates()?;
    find_request_dir_in_candidates(&dirs, req_id)
}

/// Removes the metadata file for `req_id`, ignoring missing files.
pub fn remove_metadata(dir: &Path, req_id: &str) -> Result<(), IpcError> {
    let path = metadata_path(dir, req_id)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

async fn read_bounded_zeroizing<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, IpcError>
where
    R: AsyncRead + Unpin,
{
    let mut out = Zeroizing::new(Vec::with_capacity(max_bytes.min(4096)));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = reader.read(&mut *chunk).await?;
        if n == 0 {
            break;
        }
        let slice = &chunk[..n];
        let (payload_part, saw_newline) = match slice.iter().position(|&b| b == b'\n') {
            Some(pos) => (&slice[..pos], true),
            None => (slice, false),
        };
        if out.len().saturating_add(payload_part.len()) > max_bytes {
            out.zeroize();
            chunk.zeroize();
            return Err(IpcError::PayloadTooLarge);
        }
        out.extend_from_slice(payload_part);
        if saw_newline {
            break;
        }
    }
    chunk.zeroize();
    Ok(out)
}

async fn write_framed_message<S>(stream: &mut S, bytes: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(bytes).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await
}

async fn shutdown_ignoring_disconnect<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    match stream.shutdown().await {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

async fn write_delivery_outcome<S>(
    stream: &mut S,
    outcome: &DeliveryOutcome,
) -> Result<(), IpcError>
where
    S: AsyncWrite + Unpin,
{
    let ack = serde_json::to_vec(outcome).map_err(ProtocolError::from)?;
    write_framed_message(stream, &ack).await?;
    shutdown_ignoring_disconnect(stream).await?;
    Ok(())
}

async fn read_valid_delivery<S>(
    stream: &mut S,
    expected_req_id: &str,
) -> Result<DeliverMessage, IpcError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw = read_bounded_zeroizing(stream, MAX_IPC_MESSAGE_BYTES).await?;
    let parsed = serde_json::from_slice::<DeliverMessage>(&raw).map_err(ProtocolError::from);
    raw.zeroize();
    drop(raw);

    let mut msg = match parsed {
        Ok(msg) => msg,
        Err(err) => {
            let outcome = DeliveryOutcome::Failed {
                message: "invalid delivery payload".into(),
            };
            let _ = write_delivery_outcome(stream, &outcome).await;
            return Err(err.into());
        }
    };

    if msg.req_id() != expected_req_id {
        msg.zeroize_secrets();
        let outcome = DeliveryOutcome::Failed {
            message: "request id mismatch".into(),
        };
        let _ = write_delivery_outcome(stream, &outcome).await;
        return Err(IpcError::RequestIdMismatch);
    }

    if msg.total_secret_bytes() > MAX_RAW_SECRET_BUNDLE_BYTES {
        msg.zeroize_secrets();
        let outcome = DeliveryOutcome::Failed {
            message: format!(
                "secret bundle exceeds maximum {MAX_RAW_SECRET_BUNDLE_BYTES} byte limit"
            ),
        };
        let _ = write_delivery_outcome(stream, &outcome).await;
        return Err(IpcError::PayloadTooLarge);
    }

    Ok(msg)
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use tokio::net::{UnixListener, UnixStream};

    /// Computes and validates the UDS path for `req_id` inside `dir`.
    pub fn socket_path(dir: &Path, req_id: &str) -> Result<PathBuf, IpcError> {
        validate_req_id(req_id)?;
        let path = dir.join(format!("{req_id}.sock"));
        let len = path.as_os_str().len();
        if len > MAX_UNIX_SOCK_PATH_BYTES {
            return Err(IpcError::PathTooLong(format!(
                "{} ({len} bytes > {MAX_UNIX_SOCK_PATH_BYTES})",
                path.display()
            )));
        }
        Ok(path)
    }

    /// Single-request local IPC listener bound to a mode `0600` Unix Domain Socket.
    pub struct RequestListener {
        listener: UnixListener,
        path: PathBuf,
        req_id: String,
    }

    impl RequestListener {
        /// Creates `dir` (`0700`) and binds `<dir>/<req_id>.sock` (`0600`).
        pub fn bind(dir: &Path, req_id: &str) -> Result<Self, IpcError> {
            ensure_runtime_dir(dir)?;
            let path = socket_path(dir, req_id)?;
            let listener = UnixListener::bind(&path)?;
            if let Err(err) = fs::set_permissions(&path, fs::Permissions::from_mode(0o600)) {
                drop(listener);
                let _ = fs::remove_file(&path);
                return Err(err.into());
            }
            Ok(Self {
                listener,
                path,
                req_id: req_id.to_owned(),
            })
        }

        /// Returns the bound UDS path.
        pub fn socket_path(&self) -> &Path {
            &self.path
        }

        /// Waits up to `timeout` for a single valid same-UID delivery message,
        /// handling up to 4 concurrent local attempts so one stalled peer cannot block a valid sender.
        pub async fn accept_delivery(
            &mut self,
            timeout: Duration,
        ) -> Result<DeliverMessage, IpcError> {
            const MAX_INFLIGHT: usize = 4;
            let deadline = tokio::time::Instant::now() + timeout;
            let expected_uid = crate::os_priv::effective_uid();
            let mut inflight = tokio::task::JoinSet::new();

            loop {
                tokio::select! {
                    accept_res = tokio::time::timeout_at(deadline, self.listener.accept()), if inflight.len() < MAX_INFLIGHT => {
                        let Ok(accepted) = accept_res else {
                            return Err(IpcError::Timeout);
                        };
                        let (stream, _addr) = accepted?;
                        let Ok(cred) = stream.peer_cred() else {
                            continue;
                        };
                        if cred.uid() != expected_uid {
                            continue;
                        }
                        let req_id = self.req_id.clone();
                        let conn_deadline =
                            deadline.min(tokio::time::Instant::now() + Duration::from_secs(5));
                        inflight.spawn(async move {
                            let mut stream = stream;
                            let res = tokio::time::timeout_at(
                                conn_deadline,
                                read_valid_delivery(&mut stream, &req_id),
                            )
                            .await;
                            match res {
                                Ok(Ok(msg)) => Ok((stream, msg)),
                                Ok(Err(err)) => Err(err),
                                Err(_) => Err(IpcError::Timeout),
                            }
                        });
                    }
                    Some(joined) = inflight.join_next(), if !inflight.is_empty() => {
                        if let Ok(Ok((mut win_stream, mut msg))) = joined {
                            if write_delivery_outcome(&mut win_stream, &DeliveryOutcome::Ok)
                                .await
                                .is_err()
                            {
                                msg.zeroize_secrets();
                                if tokio::time::Instant::now() >= deadline && inflight.is_empty() {
                                    return Err(IpcError::Timeout);
                                }
                                continue;
                            }
                            while let Some(loser) = inflight.try_join_next() {
                                if let Ok(Ok((mut lose_stream, mut lose_msg))) = loser {
                                    lose_msg.zeroize_secrets();
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(200),
                                        write_delivery_outcome(
                                            &mut lose_stream,
                                            &DeliveryOutcome::Failed {
                                                message: "request already resolved".into(),
                                            },
                                        ),
                                    )
                                    .await;
                                }
                            }
                            inflight.abort_all();
                            return Ok(msg);
                        }
                        if tokio::time::Instant::now() >= deadline && inflight.is_empty() {
                            return Err(IpcError::Timeout);
                        }
                    }
                }
            }
        }
    }

    impl Drop for RequestListener {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    /// Sends `msg` over the local UDS for `req_id` and returns the non-secret outcome.
    pub async fn send_delivery(
        dir: &Path,
        req_id: &str,
        msg: &DeliverMessage,
    ) -> Result<DeliveryOutcome, IpcError> {
        validate_req_id(req_id)?;
        if msg.req_id() != req_id {
            return Err(IpcError::RequestIdMismatch);
        }
        let path = socket_path(dir, req_id)?;

        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(IpcError::InsecurePermissions(format!(
                "socket path {} is a symlink",
                path.display()
            )));
        }
        let expected_uid = crate::os_priv::effective_uid();
        if meta.uid() != expected_uid {
            return Err(IpcError::InsecurePermissions(format!(
                "socket {} owned by uid {}, expected {expected_uid}",
                path.display(),
                meta.uid()
            )));
        }

        let mut stream = UnixStream::connect(&path).await?;
        let cred = stream.peer_cred()?;
        if cred.uid() != expected_uid {
            return Err(IpcError::InsecurePermissions(format!(
                "listener peer uid {} != expected {expected_uid}",
                cred.uid()
            )));
        }

        let mut payload = Zeroizing::new(serde_json::to_vec(msg).map_err(ProtocolError::from)?);
        let write_res = write_framed_message(&mut stream, &payload).await;
        payload.zeroize();
        drop(payload);
        write_res?;
        shutdown_ignoring_disconnect(&mut stream).await?;

        let ack_bytes = read_bounded_zeroizing(&mut stream, MAX_OUTCOME_BYTES).await?;
        let outcome: DeliveryOutcome =
            serde_json::from_slice(&ack_bytes).map_err(ProtocolError::from)?;
        Ok(outcome)
    }

    /// Computes and validates the session-scoped MCP vault UDS path `<dir>/mcp-<instance_id>.sock`.
    pub fn mcp_socket_path(dir: &Path, instance_id: &str) -> Result<PathBuf, IpcError> {
        if !is_valid_instance_id(instance_id) {
            return Err(IpcError::InvalidInstanceId);
        }
        let path = dir.join(format!("mcp-{instance_id}.sock"));
        let len = path.as_os_str().len();
        if len > MAX_UNIX_SOCK_PATH_BYTES {
            return Err(IpcError::PathTooLong(format!(
                "{} ({len} bytes > {MAX_UNIX_SOCK_PATH_BYTES})",
                path.display()
            )));
        }
        Ok(path)
    }

    /// Session-scoped MCP vault IPC server bound to `<dir>/mcp-<instance_id>.sock` (`0600`).
    pub struct VaultIpcServer {
        listener: UnixListener,
        path: PathBuf,
    }

    impl VaultIpcServer {
        /// Creates `dir` (`0700`) and binds `<dir>/mcp-<instance_id>.sock` (`0600`).
        pub fn bind(dir: &Path, instance_id: &str) -> Result<Self, IpcError> {
            ensure_runtime_dir(dir)?;
            let path = mcp_socket_path(dir, instance_id)?;
            Self::bind_path_inner(path)
        }

        /// Binds an explicit UDS path (ensuring its parent directory is `0700` and socket `0600`).
        pub fn bind_path(path: &Path) -> Result<Self, IpcError> {
            let parent = path.parent().ok_or(IpcError::RuntimeDirUnavailable)?;
            ensure_runtime_dir(parent)?;
            let len = path.as_os_str().len();
            if len > MAX_UNIX_SOCK_PATH_BYTES {
                return Err(IpcError::PathTooLong(format!(
                    "{} ({len} bytes > {MAX_UNIX_SOCK_PATH_BYTES})",
                    path.display()
                )));
            }
            Self::bind_path_inner(path.to_path_buf())
        }

        fn bind_path_inner(path: PathBuf) -> Result<Self, IpcError> {
            let listener = UnixListener::bind(&path)?;
            if let Err(err) = fs::set_permissions(&path, fs::Permissions::from_mode(0o600)) {
                drop(listener);
                let _ = fs::remove_file(&path);
                return Err(err.into());
            }
            Ok(Self { listener, path })
        }

        /// Returns the bound UDS path.
        pub fn socket_path(&self) -> &Path {
            &self.path
        }

        /// Serves `take` requests against `vault` until `shutdown` resolves.
        pub async fn serve<F>(self, vault: SharedMemoryVault, shutdown: F) -> io::Result<()>
        where
            F: Future<Output = ()>,
        {
            const MAX_CONCURRENT_IPC_CONNS: usize = 16;
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
            let expected_uid = crate::os_priv::effective_uid();
            tokio::pin!(shutdown);
            loop {
                let accepted = tokio::select! {
                    _ = &mut shutdown => break,
                    res = self.listener.accept() => res,
                };
                let (stream, _addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let vault_clone = vault.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(cred) = stream.peer_cred() else {
                        return;
                    };
                    if cred.uid() != expected_uid {
                        return;
                    }
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        handle_vault_stream(stream, &vault_clone),
                    )
                    .await;
                });
            }
            Ok(())
        }
    }

    impl Drop for VaultIpcServer {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    async fn connect_and_take_path(
        path: &Path,
        ref_id: &str,
        invoked_argv: &[String],
        required_fields: &[FieldRequirement],
    ) -> Result<SecretBundle, IpcError> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(IpcError::InsecurePermissions(format!(
                "vault socket {} is a symlink",
                path.display()
            )));
        }
        let expected_uid = crate::os_priv::effective_uid();
        if meta.uid() != expected_uid {
            return Err(IpcError::InsecurePermissions(format!(
                "vault socket {} owned by uid {}, expected {expected_uid}",
                path.display(),
                meta.uid()
            )));
        }

        let mut stream = UnixStream::connect(path).await?;
        let cred = stream.peer_cred()?;
        if cred.uid() != expected_uid {
            return Err(IpcError::InsecurePermissions(format!(
                "vault peer uid {} != expected {expected_uid}",
                cred.uid()
            )));
        }

        send_vault_take_request(&mut stream, ref_id, invoked_argv, required_fields).await
    }

    /// Takes `ref_id` from the session vault IPC endpoint inside `dir`.
    pub async fn take_from_vault_ipc_in_dir(
        dir: &Path,
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<SecretBundle, IpcError> {
        let instance_id = parse_ref_id_instance(ref_id).ok_or(IpcError::InvalidRefId)?;
        let path = mcp_socket_path(dir, instance_id)?;
        connect_and_take_path(&path, ref_id, invoked_argv, &[]).await
    }

    /// Takes `ref_id` by probing `dirs` in order for `mcp-<instance_id>.sock`.
    pub async fn take_from_vault_ipc_in_candidates(
        dirs: &[PathBuf],
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<SecretBundle, IpcError> {
        take_from_vault_ipc_in_candidates_with_requirements(dirs, ref_id, invoked_argv, &[]).await
    }

    async fn take_from_vault_ipc_in_candidates_with_requirements(
        dirs: &[PathBuf],
        ref_id: &str,
        invoked_argv: &[String],
        required_fields: &[FieldRequirement],
    ) -> Result<SecretBundle, IpcError> {
        let instance_id = parse_ref_id_instance(ref_id).ok_or(IpcError::InvalidRefId)?;
        for dir in dirs {
            if let Ok(path) = mcp_socket_path(dir, instance_id)
                && path.exists()
            {
                return connect_and_take_path(&path, ref_id, invoked_argv, required_fields).await;
            }
        }
        let first = dirs.first().ok_or(IpcError::RuntimeDirUnavailable)?;
        let path = mcp_socket_path(first, instance_id)?;
        connect_and_take_path(&path, ref_id, invoked_argv, required_fields).await
    }

    /// Takes `ref_id` from the vault IPC endpoint (`HERDR_VEIL_IPC` override or auto-discovered
    /// from `<instance_id>` embedded in `ref_<instance_id>_<32hex>`), validating `required_fields`.
    pub async fn take_from_vault_ipc_with_requirements(
        ref_id: &str,
        invoked_argv: &[String],
        required_fields: &[FieldRequirement],
    ) -> Result<SecretBundle, IpcError> {
        if !is_valid_ref_id(ref_id) {
            return Err(IpcError::InvalidRefId);
        }
        if let Some(override_path) = std::env::var_os(VAULT_IPC_ENV)
            && !override_path.is_empty()
        {
            return connect_and_take_path(
                Path::new(&override_path),
                ref_id,
                invoked_argv,
                required_fields,
            )
            .await;
        }
        let dirs = runtime_dir_candidates()?;
        take_from_vault_ipc_in_candidates_with_requirements(
            &dirs,
            ref_id,
            invoked_argv,
            required_fields,
        )
        .await
    }

    /// Takes `ref_id` from the vault IPC endpoint (`HERDR_VEIL_IPC` override or auto-discovered
    /// from `<instance_id>` embedded in `ref_<instance_id>_<32hex>` across candidate runtime dirs).
    pub async fn take_from_vault_ipc(
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<SecretBundle, IpcError> {
        take_from_vault_ipc_with_requirements(ref_id, invoked_argv, &[]).await
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::io::AsRawHandle as _;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    async fn open_named_pipe(pipe: &str) -> io::Result<NamedPipeClient> {
        const ERROR_PIPE_BUSY: i32 = 231;
        let mut attempts = 0usize;
        loop {
            match ClientOptions::new().open(pipe) {
                Ok(client) => {
                    crate::os_priv::verify_named_pipe_server_is_current_user(
                        client.as_raw_handle(),
                    )?;
                    return Ok(client);
                }
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn pipe_name(req_id: &str) -> Result<String, IpcError> {
        validate_req_id(req_id)?;
        Ok(format!(r"\\.\pipe\herdr-veil-{req_id}"))
    }

    /// Computes and validates the Windows Named Pipe path for an MCP session vault.
    pub fn mcp_pipe_name(instance_id: &str) -> Result<String, IpcError> {
        if !is_valid_instance_id(instance_id) {
            return Err(IpcError::InvalidInstanceId);
        }
        Ok(format!(r"\\.\pipe\herdr-veil-mcp-{instance_id}"))
    }

    /// Single-request local IPC listener backed by a Windows Named Pipe.
    pub struct RequestListener {
        server: NamedPipeServer,
        req_id: String,
    }

    impl RequestListener {
        /// Creates `dir` and binds a local-only, current-user-DACL Named Pipe for `req_id`.
        pub fn bind(dir: &Path, req_id: &str) -> Result<Self, IpcError> {
            ensure_runtime_dir(dir)?;
            let name = pipe_name(req_id)?;
            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(true).reject_remote_clients(true);
            let server = crate::os_priv::create_owner_only_named_pipe(&opts, &name)?;
            Ok(Self {
                server,
                req_id: req_id.to_owned(),
            })
        }

        /// Waits up to `timeout` for a single valid delivery message over the Named Pipe,
        /// backing off and recovering the pipe instance on transient accept failures.
        pub async fn accept_delivery(
            &mut self,
            timeout: Duration,
        ) -> Result<DeliverMessage, IpcError> {
            let deadline = tokio::time::Instant::now() + timeout;
            let name = pipe_name(&self.req_id)?;
            let mut consecutive_errs = 0u32;
            loop {
                match tokio::time::timeout_at(deadline, self.server.connect()).await {
                    Ok(Ok(())) => {
                        consecutive_errs = 0;
                    }
                    Ok(Err(_)) => {
                        let _ = self.server.disconnect();
                        consecutive_errs = consecutive_errs.saturating_add(1);
                        if consecutive_errs >= 5 {
                            let mut opts = ServerOptions::new();
                            opts.reject_remote_clients(true);
                            if let Ok(fresh) =
                                crate::os_priv::create_owner_only_named_pipe(&opts, &name)
                            {
                                self.server = fresh;
                                consecutive_errs = 0;
                            }
                        }
                        if tokio::time::Instant::now() >= deadline {
                            return Err(IpcError::Timeout);
                        }
                        let sleep_until =
                            deadline.min(tokio::time::Instant::now() + Duration::from_millis(25));
                        tokio::time::sleep_until(sleep_until).await;
                        if tokio::time::Instant::now() >= deadline {
                            return Err(IpcError::Timeout);
                        }
                        continue;
                    }
                    Err(_) => return Err(IpcError::Timeout),
                }
                let conn_deadline =
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(5));
                match tokio::time::timeout_at(
                    conn_deadline,
                    read_valid_delivery(&mut self.server, &self.req_id),
                )
                .await
                {
                    Ok(Ok(mut msg)) => {
                        if write_delivery_outcome(&mut self.server, &DeliveryOutcome::Ok)
                            .await
                            .is_ok()
                        {
                            return Ok(msg);
                        }
                        msg.zeroize_secrets();
                        let _ = self.server.disconnect();
                        if tokio::time::Instant::now() >= deadline {
                            return Err(IpcError::Timeout);
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        let _ = self.server.disconnect();
                        if tokio::time::Instant::now() >= deadline {
                            return Err(IpcError::Timeout);
                        }
                    }
                }
            }
        }
    }

    /// Sends `msg` over the Windows Named Pipe for `req_id`.
    pub async fn send_delivery(
        _dir: &Path,
        req_id: &str,
        msg: &DeliverMessage,
    ) -> Result<DeliveryOutcome, IpcError> {
        validate_req_id(req_id)?;
        if msg.req_id() != req_id {
            return Err(IpcError::RequestIdMismatch);
        }
        let name = pipe_name(req_id)?;
        let mut client = open_named_pipe(&name).await?;

        let mut payload = Zeroizing::new(serde_json::to_vec(msg).map_err(ProtocolError::from)?);
        let write_res = write_framed_message(&mut client, &payload).await;
        payload.zeroize();
        drop(payload);
        write_res?;

        let ack_bytes = read_bounded_zeroizing(&mut client, MAX_OUTCOME_BYTES).await?;
        let outcome: DeliveryOutcome =
            serde_json::from_slice(&ack_bytes).map_err(ProtocolError::from)?;
        Ok(outcome)
    }

    /// Session-scoped MCP vault IPC server backed by a local Windows Named Pipe.
    pub struct VaultIpcServer {
        server: NamedPipeServer,
        pipe: String,
    }

    impl VaultIpcServer {
        /// Creates `dir` and binds `\\.\pipe\herdr-veil-mcp-<instance_id>` with a current-user DACL.
        pub fn bind(dir: &Path, instance_id: &str) -> Result<Self, IpcError> {
            ensure_runtime_dir(dir)?;
            let pipe = mcp_pipe_name(instance_id)?;
            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(true).reject_remote_clients(true);
            let server = crate::os_priv::create_owner_only_named_pipe(&opts, &pipe)?;
            Ok(Self { server, pipe })
        }

        /// Returns the bound pipe name.
        pub fn pipe_name(&self) -> &str {
            &self.pipe
        }

        /// Serves `take` requests against `vault` until `shutdown` resolves.
        pub async fn serve<F>(mut self, vault: SharedMemoryVault, shutdown: F) -> io::Result<()>
        where
            F: Future<Output = ()>,
        {
            const MAX_CONCURRENT_IPC_CONNS: usize = 16;
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_IPC_CONNS));
            let mut consecutive_errs = 0u32;
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    _ = &mut shutdown => break,
                    res = self.server.connect() => {
                        if let Err(err) = res {
                            consecutive_errs = consecutive_errs.saturating_add(1);
                            if consecutive_errs == 1 || consecutive_errs.is_multiple_of(16) {
                                eprintln!("herdr-veil ipc: named pipe connect failed: {err}");
                            }
                            let _ = self.server.disconnect();
                            if consecutive_errs >= 5 {
                                let mut opts = ServerOptions::new();
                                opts.reject_remote_clients(true);
                                self.server = crate::os_priv::create_owner_only_named_pipe(&opts, &self.pipe)?;
                                consecutive_errs = 0;
                            }
                            tokio::select! {
                                _ = &mut shutdown => break,
                                _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                            }
                            continue;
                        }
                        consecutive_errs = 0;
                    }
                }
                let mut opts = ServerOptions::new();
                opts.reject_remote_clients(true);
                let next = crate::os_priv::create_owner_only_named_pipe(&opts, &self.pipe)?;
                let connected = std::mem::replace(&mut self.server, next);
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(connected);
                    continue;
                };
                let vault_clone = vault.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        handle_vault_stream(connected, &vault_clone),
                    )
                    .await;
                });
            }
            Ok(())
        }
    }

    /// Takes `ref_id` from the session vault Named Pipe associated with `ref_id`.
    pub async fn take_from_vault_ipc_in_candidates(
        dirs: &[PathBuf],
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<SecretBundle, IpcError> {
        let first = dirs.first().ok_or(IpcError::RuntimeDirUnavailable)?;
        take_from_vault_ipc_in_dir(first, ref_id, invoked_argv).await
    }

    /// Takes `ref_id` from the session vault Named Pipe associated with `ref_id`.
    pub async fn take_from_vault_ipc_in_dir(
        _dir: &Path,
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<SecretBundle, IpcError> {
        let instance_id = parse_ref_id_instance(ref_id).ok_or(IpcError::InvalidRefId)?;
        let pipe = mcp_pipe_name(instance_id)?;
        let mut client = open_named_pipe(&pipe).await?;
        send_vault_take_request(&mut client, ref_id, invoked_argv, &[]).await
    }

    /// Takes `ref_id` from the vault IPC endpoint (`HERDR_VEIL_IPC` override or auto-discovered
    /// from `<instance_id>` embedded in `ref_<instance_id>_<32hex>`), validating `required_fields`.
    pub async fn take_from_vault_ipc_with_requirements(
        ref_id: &str,
        invoked_argv: &[String],
        required_fields: &[FieldRequirement],
    ) -> Result<SecretBundle, IpcError> {
        if !is_valid_ref_id(ref_id) {
            return Err(IpcError::InvalidRefId);
        }
        let pipe = if let Some(override_pipe) = std::env::var_os(VAULT_IPC_ENV)
            && !override_pipe.is_empty()
        {
            override_pipe.to_string_lossy().into_owned()
        } else {
            let instance_id = parse_ref_id_instance(ref_id).ok_or(IpcError::InvalidRefId)?;
            mcp_pipe_name(instance_id)?
        };
        let mut client = open_named_pipe(&pipe).await?;
        send_vault_take_request(&mut client, ref_id, invoked_argv, required_fields).await
    }

    /// Takes `ref_id` from the vault IPC endpoint.
    pub async fn take_from_vault_ipc(
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<SecretBundle, IpcError> {
        take_from_vault_ipc_with_requirements(ref_id, invoked_argv, &[]).await
    }
}

async fn handle_vault_stream<S>(mut stream: S, vault: &SharedMemoryVault) -> Result<(), IpcError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw = read_bounded_zeroizing(&mut stream, MAX_IPC_MESSAGE_BYTES).await?;
    let parsed = serde_json::from_slice::<VaultIpcRequest>(&raw).map_err(ProtocolError::from);
    raw.zeroize();
    drop(raw);

    let resp = match parsed {
        Ok(VaultIpcRequest::Take {
            ref_id,
            invoked_argv,
            required_fields,
        }) => {
            if !is_valid_ref_id(&ref_id) {
                VaultIpcResponse::Err {
                    code: VaultErrorCode::InvalidRequest,
                    message: "invalid ref_id".into(),
                }
            } else {
                match vault.take_with_requirements(&ref_id, &invoked_argv, &required_fields) {
                    Ok(mut bundle) => {
                        let resp = VaultIpcResponse::from_bundle(&bundle);
                        bundle.clear();
                        resp
                    }
                    Err(err) => VaultIpcResponse::Err {
                        code: err.error_code(),
                        message: err.to_string(),
                    },
                }
            }
        }
        Err(err) => VaultIpcResponse::Err {
            code: VaultErrorCode::InvalidRequest,
            message: err.to_string(),
        },
    };

    let mut out = Zeroizing::new(serde_json::to_vec(&resp).map_err(ProtocolError::from)?);
    drop(resp);
    let write_res = write_framed_message(&mut stream, &out).await;
    out.zeroize();
    drop(out);
    write_res?;
    shutdown_ignoring_disconnect(&mut stream).await?;
    Ok(())
}

async fn send_vault_take_request<S>(
    stream: &mut S,
    ref_id: &str,
    invoked_argv: &[String],
    required_fields: &[FieldRequirement],
) -> Result<SecretBundle, IpcError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = VaultIpcRequest::Take {
        ref_id: ref_id.to_owned(),
        invoked_argv: invoked_argv.to_vec(),
        required_fields: required_fields.to_vec(),
    };
    let req_bytes = serde_json::to_vec(&req).map_err(ProtocolError::from)?;
    let mut raw_resp = tokio::time::timeout(Duration::from_secs(10), async {
        write_framed_message(stream, &req_bytes).await?;
        shutdown_ignoring_disconnect(stream).await?;
        read_bounded_zeroizing(stream, MAX_IPC_MESSAGE_BYTES).await
    })
    .await
    .map_err(|_| IpcError::Timeout)??;
    let parsed = serde_json::from_slice::<VaultIpcResponse>(&raw_resp).map_err(ProtocolError::from);
    raw_resp.zeroize();
    drop(raw_resp);

    match parsed? {
        ok @ VaultIpcResponse::Ok { .. } => {
            let mut bundle = ok.into_bundle().map_err(IpcError::Protocol)?;
            if bundle.total_secret_bytes() > MAX_RAW_SECRET_BUNDLE_BYTES {
                bundle.clear();
                return Err(IpcError::PayloadTooLarge);
            }
            Ok(bundle)
        }
        VaultIpcResponse::Err { code, message } => Err(IpcError::VaultRejected { code, message }),
    }
}

pub use platform::{
    RequestListener, VaultIpcServer, send_delivery, take_from_vault_ipc,
    take_from_vault_ipc_in_candidates, take_from_vault_ipc_in_dir,
    take_from_vault_ipc_with_requirements,
};

#[cfg(unix)]
pub use platform::{mcp_socket_path, socket_path};

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::protocol::FieldSpec;
    use crate::protocol::generate_req_id;
    use std::collections::BTreeMap;

    struct TempRuntimeDir {
        path: PathBuf,
    }

    impl TempRuntimeDir {
        fn new(tag: &str) -> Self {
            let pid = std::process::id();
            let req = generate_req_id().unwrap();
            let short = &req[..12];
            let path = if cfg!(unix) {
                PathBuf::from(format!("/tmp/hv-ipc-{tag}-{pid}-{short}"))
            } else {
                std::env::temp_dir().join(format!("hv-ipc-{tag}-{pid}-{short}"))
            };
            Self { path }
        }
    }

    impl Drop for TempRuntimeDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_runtime_dir_and_metadata_enforce_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = TempRuntimeDir::new("perms");
        let req_id = generate_req_id().unwrap();
        let meta = RequestMetadata {
            req_id: req_id.clone(),
            machine: None,
            terminal: Some("t5m".into()),
            purpose: "Sudo test".into(),
            fields: vec![FieldSpec::secret("password", "Password")],
            bind_command: None,
            trigger_kind: None,
            caller_command: None,
            agent: None,
            cwd: None,
            ttl_secs: 60,
            timeout_secs: None,
            expires_at_ms: 1_700_000_000_000,
        };

        let meta_path = write_metadata(&tmp.path, &meta).unwrap();
        let dir_mode = fs::symlink_metadata(&tmp.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::symlink_metadata(&meta_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let loaded = read_metadata(&tmp.path, &req_id).unwrap();
        assert_eq!(loaded, meta);

        remove_metadata(&tmp.path, &req_id).unwrap();
        assert!(!meta_path.exists());
    }

    #[test]
    fn metadata_and_ipc_reject_path_traversal_req_ids() {
        let tmp = TempRuntimeDir::new("badid");
        assert!(matches!(
            metadata_path(&tmp.path, "../escape"),
            Err(IpcError::InvalidRequestId)
        ));
        assert!(matches!(
            read_metadata(&tmp.path, "req_short"),
            Err(IpcError::InvalidRequestId)
        ));
        assert!(matches!(
            RequestListener::bind(&tmp.path, "../req_bad"),
            Err(IpcError::InvalidRequestId)
        ));
    }

    #[tokio::test]
    async fn listener_and_send_delivery_roundtrip_submit_cancel_and_timeout() {
        let tmp = TempRuntimeDir::new("rt");

        // 1. Submit
        let req_submit = generate_req_id().unwrap();
        let mut listener = RequestListener::bind(&tmp.path, &req_submit).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::symlink_metadata(listener.socket_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let mut fields = BTreeMap::new();
        fields.insert("password".into(), Zeroizing::new("hunter2!".into()));
        let msg = DeliverMessage::Submit {
            req_id: req_submit.clone(),
            fields,
        };

        let dir_clone = tmp.path.clone();
        let id_clone = req_submit.clone();
        let sender = tokio::spawn(async move { send_delivery(&dir_clone, &id_clone, &msg).await });

        let received = listener
            .accept_delivery(Duration::from_secs(5))
            .await
            .unwrap();
        let outcome = sender.await.unwrap().unwrap();
        assert_eq!(outcome, DeliveryOutcome::Ok);
        match received {
            DeliverMessage::Submit { req_id, fields } => {
                assert_eq!(req_id, req_submit);
                assert_eq!(fields.get("password").map(|s| s.as_str()), Some("hunter2!"));
            }
            other => panic!("expected Submit, got {other:?}"),
        }

        #[cfg(unix)]
        let sock = listener.socket_path().to_path_buf();
        drop(listener);
        #[cfg(unix)]
        assert!(!sock.exists());

        // 2. Cancel
        let req_cancel = generate_req_id().unwrap();
        let mut listener_c = RequestListener::bind(&tmp.path, &req_cancel).unwrap();
        let cancel_msg = DeliverMessage::Cancel {
            req_id: req_cancel.clone(),
            reason: "user_cancelled".into(),
        };
        let dir_c = tmp.path.clone();
        let id_c = req_cancel.clone();
        let sender_c = tokio::spawn(async move { send_delivery(&dir_c, &id_c, &cancel_msg).await });
        let recv_c = listener_c
            .accept_delivery(Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(sender_c.await.unwrap().unwrap(), DeliveryOutcome::Ok);
        assert!(matches!(recv_c, DeliverMessage::Cancel { .. }));

        // 3. Timeout message
        let req_to = generate_req_id().unwrap();
        let mut listener_t = RequestListener::bind(&tmp.path, &req_to).unwrap();
        let to_msg = DeliverMessage::Timeout {
            req_id: req_to.clone(),
        };
        let dir_t = tmp.path.clone();
        let id_t = req_to.clone();
        let sender_t = tokio::spawn(async move { send_delivery(&dir_t, &id_t, &to_msg).await });
        let recv_t = listener_t
            .accept_delivery(Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(sender_t.await.unwrap().unwrap(), DeliveryOutcome::Ok);
        assert!(matches!(recv_t, DeliverMessage::Timeout { .. }));
    }

    #[tokio::test]
    async fn listener_times_out_when_no_delivery_arrives() {
        let tmp = TempRuntimeDir::new("timeout");
        let req_id = generate_req_id().unwrap();
        let mut listener = RequestListener::bind(&tmp.path, &req_id).unwrap();
        let res = listener.accept_delivery(Duration::from_millis(30)).await;
        assert!(matches!(res, Err(IpcError::Timeout)));
    }

    #[tokio::test]
    async fn vault_ipc_server_auto_discovers_by_instance_id_and_enforces_single_use_and_binding() {
        use crate::protocol::generate_instance_id;
        use crate::vault_mem::CommandBinding;

        let tmp = TempRuntimeDir::new("vault_ipc");
        let instance_id = generate_instance_id().unwrap();
        let vault = SharedMemoryVault::with_instance_id(&instance_id).unwrap();

        let mut bundle = SecretBundle::new();
        bundle.insert("api_key", b"vault-ipc-secret-99".to_vec());
        let (ref_id, _) = vault
            .insert_generated(
                bundle,
                Some(CommandBinding::new(vec!["curl".into(), "https://api.test".into()]).unwrap()),
                Some(60),
            )
            .unwrap();

        let server = VaultIpcServer::bind(&tmp.path, &instance_id).unwrap();
        #[cfg(unix)]
        let sock_path = server.socket_path().to_path_buf();

        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let vault_srv = vault.clone();
        let srv_handle = tokio::spawn(async move {
            server
                .serve(vault_srv, async move {
                    let _ = rx.wait_for(|v| *v).await;
                })
                .await
        });

        // Wrong command binding fails and destroys ref_id.
        let bad = take_from_vault_ipc_in_dir(&tmp.path, &ref_id, &["env".into()]).await;
        assert!(matches!(
            bad,
            Err(IpcError::VaultRejected {
                code: VaultErrorCode::CommandBindingMismatch,
                ..
            })
        ));
        let second_after_mismatch = take_from_vault_ipc_in_dir(
            &tmp.path,
            &ref_id,
            &["curl".into(), "https://api.test".into()],
        )
        .await;
        assert!(matches!(
            second_after_mismatch,
            Err(IpcError::VaultRejected {
                code: VaultErrorCode::MissingOrConsumed,
                ..
            })
        ));

        // Valid take returns secret once, then rejects second take.
        let mut bundle2 = SecretBundle::new();
        bundle2.insert("api_key", b"vault-ipc-secret-100".to_vec());
        let (ref_id2, _) = vault
            .insert_generated(
                bundle2,
                Some(CommandBinding::new(vec!["echo".into(), "ok".into()]).unwrap()),
                Some(60),
            )
            .unwrap();
        let taken = take_from_vault_ipc_in_dir(&tmp.path, &ref_id2, &["echo".into(), "ok".into()])
            .await
            .unwrap();
        assert_eq!(
            taken.get("api_key"),
            Some(b"vault-ipc-secret-100".as_slice())
        );

        let reused =
            take_from_vault_ipc_in_dir(&tmp.path, &ref_id2, &["echo".into(), "ok".into()]).await;
        assert!(matches!(
            reused,
            Err(IpcError::VaultRejected {
                code: VaultErrorCode::MissingOrConsumed,
                ..
            })
        ));

        let _ = tx.send(true);
        srv_handle.await.unwrap().unwrap();
        #[cfg(unix)]
        assert!(!sock_path.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn candidate_probing_recovers_from_xdg_runtime_dir_mismatch() {
        use crate::protocol::generate_instance_id;
        use std::ffi::OsStr;

        let xdg_dir = TempRuntimeDir::new("xdg_miss");
        let home_fallback = TempRuntimeDir::new("home_hit");
        ensure_runtime_dir(&xdg_dir.path).unwrap();
        ensure_runtime_dir(&home_fallback.path).unwrap();

        let dirs = runtime_dir_candidates_from(
            None,
            Some(OsStr::new("/tmp/xdg-short")),
            Some(OsStr::new("/tmp/h-short")),
            None,
            501,
        )
        .unwrap();
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/tmp/xdg-short/herdr-veil"),
                PathBuf::from("/tmp/h-short/.local/state/herdr-veil/run"),
                PathBuf::from("/tmp/herdr-veil-501"),
            ]
        );

        // Bind vault & metadata only in the second candidate (e.g. XDG_RUNTIME_DIR was stripped).
        let instance_id = generate_instance_id().unwrap();
        let vault = SharedMemoryVault::with_instance_id(&instance_id).unwrap();
        let mut bundle = SecretBundle::new();
        bundle.insert("tok", b"fallback-secret".to_vec());
        let (ref_id, _) = vault.insert_generated(bundle, None, Some(60)).unwrap();

        let server = VaultIpcServer::bind(&home_fallback.path, &instance_id).unwrap();
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let vault_srv = vault.clone();
        let srv_handle = tokio::spawn(async move {
            server
                .serve(vault_srv, async move {
                    let _ = rx.wait_for(|v| *v).await;
                })
                .await
        });

        let candidates = vec![xdg_dir.path.clone(), home_fallback.path.clone()];
        let taken = take_from_vault_ipc_in_candidates(&candidates, &ref_id, &[])
            .await
            .unwrap();
        assert_eq!(taken.get("tok"), Some(b"fallback-secret".as_slice()));

        // Metadata and request dir probing also fall back across candidates.
        let req_id = generate_req_id().unwrap();
        let meta = RequestMetadata {
            req_id: req_id.clone(),
            machine: None,
            terminal: Some("t5m".into()),
            purpose: "Fallback probe".into(),
            fields: vec![FieldSpec::secret("password", "Password")],
            bind_command: None,
            trigger_kind: None,
            caller_command: None,
            agent: None,
            cwd: None,
            ttl_secs: 60,
            timeout_secs: None,
            expires_at_ms: 1_700_000_000_000,
        };
        write_metadata(&home_fallback.path, &meta).unwrap();
        let loaded = read_metadata_in_candidates(&candidates, &req_id).unwrap();
        assert_eq!(loaded, meta);
        assert_eq!(
            find_request_dir_in_candidates(&candidates, &req_id).unwrap(),
            home_fallback.path
        );

        let _ = tx.send(true);
        srv_handle.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn accept_delivery_survives_malformed_first_connection_and_read_metadata_caps_size() {
        let tmp = TempRuntimeDir::new("dos_meta");
        let req_id = generate_req_id().unwrap();
        let mut listener = RequestListener::bind(&tmp.path, &req_id).unwrap();

        // Send a malformed payload first; listener must reject it to the sender
        // without aborting before a legitimate delivery arrives.
        let bad_dir = tmp.path.clone();
        let bad_id = req_id.clone();
        let wrong_id = generate_req_id().unwrap();
        let bad_sender = tokio::spawn(async move {
            let bad_msg = DeliverMessage::Cancel {
                req_id: bad_id.clone(),
                reason: "bad".into(),
            };
            let _ = bad_msg;
            // Mismatched req_id in payload (send_delivery checks msg.req_id == req_id, so trigger mismatch cleanly):
            let _ = (&bad_dir, &wrong_id);
        });
        let _ = bad_sender.await;

        #[cfg(unix)]
        {
            use tokio::io::AsyncWriteExt as _;
            let sock = socket_path(&tmp.path, &req_id).unwrap();
            let mut raw_client = tokio::net::UnixStream::connect(&sock).await.unwrap();
            raw_client.write_all(b"not-valid-json\n").await.unwrap();
            raw_client.flush().await.unwrap();
            let _ = raw_client.shutdown().await;
        }

        let dir_ok = tmp.path.clone();
        let id_ok = req_id.clone();
        let ok_sender = tokio::spawn(async move {
            let msg = DeliverMessage::Cancel {
                req_id: id_ok.clone(),
                reason: "recovered".into(),
            };
            send_delivery(&dir_ok, &id_ok, &msg).await
        });

        let delivered = listener
            .accept_delivery(Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(ok_sender.await.unwrap().unwrap(), DeliveryOutcome::Ok);
        assert!(
            matches!(delivered, DeliverMessage::Cancel { reason, .. } if reason == "recovered")
        );

        // read_metadata must reject oversized metadata files before reading into memory.
        ensure_runtime_dir(&tmp.path).unwrap();
        let oversized_id = generate_req_id().unwrap();
        let oversized_path = metadata_path(&tmp.path, &oversized_id).unwrap();
        let huge = vec![b'a'; MAX_IPC_MESSAGE_BYTES + 16];
        write_private_file_atomic(&oversized_path, &huge).unwrap();
        assert!(matches!(
            read_metadata(&tmp.path, &oversized_id),
            Err(IpcError::PayloadTooLarge)
        ));
    }
}
