//! UI-host `hc events --json` watcher, queue, and on-demand loopback HTTP bridge.
//!
//! Normally `herdr-veil watch` blocks passively on `hc events --json` with zero
//! open TCP ports. Only while a secret prompt is active does it bind an ephemeral
//! `127.0.0.1:0` listener authenticated by a per-request 256-bit Bearer token.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{Semaphore, mpsc};
use zeroize::{Zeroize, Zeroizing};

use crate::askpass::wait_for_termination_signal;
use crate::ipc::{self, IpcError, MAX_IPC_MESSAGE_BYTES};
use crate::protocol::{
    CancelPayload, DeliverMessage, MAX_RAW_SECRET_BUNDLE_BYTES, ProtocolError, RequestMetadata,
    SecretBundle, UiHandoffDescriptor, VaultIpcResponse, generate_bearer_token, is_valid_req_id,
};
use crate::remote::{
    HcClient, RemoteError, TerminalAddress, VeilLabelTracker, VeilSignal, parse_hc_event_line,
};

/// Environment variable overriding the UI-host state directory holding `ui-request.json`.
pub const STATE_DIR_ENV: &str = "HERDR_VEIL_STATE_DIR";

/// Environment variable overriding the `herdr-app` CLI executable.
pub const HERDR_APP_BIN_ENV: &str = "HERDR_VEIL_HERDR_APP_BIN";

/// Environment variable overriding the `herdr-veil` binary path invoked on target hosts.
pub const REMOTE_VEIL_BIN_ENV: &str = "HERDR_VEIL_REMOTE_BIN";

/// Filename of the mode-`0600` UI-host handoff descriptor read by `mods/herdr-veil/main.js`.
pub const UI_REQUEST_FILENAME: &str = "ui-request.json";

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_RECENT_REQ_IDS: usize = 1024;
const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(15);

/// Errors returned by the UI watcher and on-demand loopback HTTP bridge.
#[derive(Debug, Error)]
pub enum WatchError {
    #[error("unable to determine UI state directory")]
    StateDirUnavailable,
    #[error("timed out waiting for UI dialog submission")]
    Timeout,
    #[error("watch cancelled by shutdown")]
    Shutdown,
    #[error("failed to spawn or run herdr-app: {0}")]
    HerdrAppFailed(String),
    #[error("invalid metadata returned for {0}: {1}")]
    InvalidMetadata(String, String),
    #[error("malformed HTTP request: {0}")]
    InvalidHttp(String),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Ipc(#[from] IpcError),
    #[error(transparent)]
    Remote(#[from] RemoteError),
    #[error("remote secret delivery failed: {0}")]
    DeliveryFailed(RemoteError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Constant-time equality comparison over byte slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = std::hint::black_box(a.len() ^ b.len());
    for i in 0..max_len {
        let x = std::hint::black_box(*a.get(i).unwrap_or(&0));
        let y = std::hint::black_box(*b.get(i).unwrap_or(&0));
        diff |= usize::from(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Resolves the UI-host state directory where `ui-request.json` is written.
pub fn ui_state_dir() -> Result<PathBuf, WatchError> {
    if let Some(dir) = std::env::var_os(STATE_DIR_ENV)
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }

    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .ok_or(WatchError::StateDirUnavailable)?;

    Ok(PathBuf::from(home)
        .join(".local")
        .join("state")
        .join("herdr-veil"))
}

/// Writes the UI handoff descriptor atomically via an exclusive private temp file.
pub fn write_handoff_descriptor(
    state_dir: &Path,
    descriptor: &UiHandoffDescriptor,
) -> Result<PathBuf, WatchError> {
    ipc::ensure_runtime_dir(state_dir)?;
    let final_path = state_dir.join(UI_REQUEST_FILENAME);
    let mut bytes = Zeroizing::new(serde_json::to_vec(descriptor).map_err(ProtocolError::from)?);
    let write_res = ipc::write_private_file_atomic(&final_path, &bytes);
    bytes.zeroize();
    write_res?;
    Ok(final_path)
}

/// RAII guard ensuring `ui-request.json` is removed when a dialog completes or aborts.
pub struct HandoffFileGuard {
    path: PathBuf,
    removed: bool,
}

impl HandoffFileGuard {
    /// Creates `ui-request.json` and returns a guard that removes it on drop.
    pub fn create(state_dir: &Path, descriptor: &UiHandoffDescriptor) -> Result<Self, WatchError> {
        let path = write_handoff_descriptor(state_dir, descriptor)?;
        Ok(Self {
            path,
            removed: false,
        })
    }

    /// Returns the path of the handoff descriptor file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the handoff descriptor immediately (idempotent).
    pub fn remove_now(&mut self) {
        if self.removed {
            return;
        }
        self.removed = true;
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for HandoffFileGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Outcome produced by [`EphemeralHttpBridge`].
#[derive(Clone, PartialEq, Eq)]
pub enum BridgeResolution {
    Submit {
        fields: BTreeMap<String, Zeroizing<String>>,
    },
    Cancel {
        reason: String,
    },
    Timeout,
}

impl fmt::Debug for BridgeResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Submit { fields } => {
                let names: Vec<&str> = fields.keys().map(String::as_str).collect();
                f.debug_struct("Submit").field("fields", &names).finish()
            }
            Self::Cancel { reason } => f.debug_struct("Cancel").field("reason", reason).finish(),
            Self::Timeout => f.write_str("Timeout"),
        }
    }
}

/// Deferred HTTP response handle held while `herdr-veil watch` delivers a submitted secret
/// bundle over `hc exec ... herdr-veil deliver`, ensuring the UI learns true delivery outcome.
pub struct SubmitResponder(TcpStream);

impl SubmitResponder {
    /// Completes the deferred `/submit` request with HTTP `200 OK`.
    pub async fn send_ok(mut self) {
        let _ = write_http_response(&mut self.0, "200 OK", r#"{"status":"ok"}"#).await;
    }

    /// Completes the deferred `/submit` request with HTTP `502 Bad Gateway` when remote delivery fails.
    pub async fn send_bad_gateway(mut self) {
        let _ = write_http_response(
            &mut self.0,
            "502 Bad Gateway",
            r#"{"error":"remote delivery failed"}"#,
        )
        .await;
    }
}

/// On-demand local `127.0.0.1:0` HTTP bridge authenticated by a per-request 256-bit Bearer token.
pub struct EphemeralHttpBridge {
    listener: TcpListener,
    addr: SocketAddr,
    req_id: String,
    token: Zeroizing<String>,
}

impl EphemeralHttpBridge {
    /// Binds a fresh loopback listener and generates a 256-bit Bearer token for `req_id`.
    pub async fn bind(req_id: &str) -> Result<Self, WatchError> {
        if !is_valid_req_id(req_id) {
            return Err(WatchError::Ipc(IpcError::InvalidRequestId));
        }
        let token = generate_bearer_token()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        Ok(Self {
            listener,
            addr,
            req_id: req_id.to_owned(),
            token,
        })
    }

    /// Returns the base HTTP URL (`http://127.0.0.1:<port>`).
    pub fn bridge_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the per-request Bearer token.
    pub fn token(&self) -> &str {
        &self.token
    }

    async fn wait_inner<F>(
        self,
        timeout: Duration,
        shutdown: F,
        defer_submit_ack: bool,
    ) -> Result<(BridgeResolution, Option<SubmitResponder>), WatchError>
    where
        F: Future<Output = ()>,
    {
        const MAX_CONCURRENT_HTTP_CONNS: usize = 16;
        let deadline = tokio::time::Instant::now() + timeout;
        let expected_port = self.addr.port();
        let req_id = Arc::new(self.req_id.clone());
        let token = Arc::new(Zeroizing::new(self.token.as_str().to_owned()));
        let claimed = Arc::new(AtomicBool::new(false));
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
        let (res_tx, mut res_rx) = mpsc::channel::<(BridgeResolution, Option<SubmitResponder>)>(1);
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Err(WatchError::Shutdown),
                maybe_res = res_rx.recv() => {
                    if let Some(pair) = maybe_res {
                        return Ok(pair);
                    }
                    return Err(WatchError::Shutdown);
                }
                accept_res = tokio::time::timeout_at(deadline, self.listener.accept()) => {
                    let (stream, _peer) = match accept_res {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(_)) => continue,
                        Err(_) => return Ok((BridgeResolution::Timeout, None)),
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let io_timeout = remaining.min(Duration::from_secs(5));
                    let req_id_c = req_id.clone();
                    let token_c = token.clone();
                    let claimed_c = claimed.clone();
                    let tx_c = res_tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(Ok(Some(pair))) = tokio::time::timeout(
                            io_timeout,
                            handle_http_connection_inner(
                                stream,
                                expected_port,
                                &req_id_c,
                                &token_c,
                                &claimed_c,
                                defer_submit_ack,
                            ),
                        )
                        .await
                        {
                            let _ = tx_c.try_send(pair);
                        }
                    });
                }
            }
        }
    }

    /// Serves requests until one valid single-use `/submit` or `/cancel` arrives,
    /// `timeout` expires, or `shutdown` completes. Consumes `self` so the listener
    /// closes and the Bearer token is zeroized immediately upon return.
    pub async fn wait_for_resolution_with_shutdown<F>(
        self,
        timeout: Duration,
        shutdown: F,
    ) -> Result<BridgeResolution, WatchError>
    where
        F: Future<Output = ()>,
    {
        self.wait_inner(timeout, shutdown, false)
            .await
            .map(|(res, _)| res)
    }

    /// Serves requests while returning a [`SubmitResponder`] on `/submit` so the caller can
    /// defer the HTTP `200 OK` / `502 Bad Gateway` response until remote delivery completes.
    pub async fn wait_for_resolution_with_deferred_submit_ack<F>(
        self,
        timeout: Duration,
        shutdown: F,
    ) -> Result<(BridgeResolution, Option<SubmitResponder>), WatchError>
    where
        F: Future<Output = ()>,
    {
        self.wait_inner(timeout, shutdown, true).await
    }

    /// Waits up to `timeout` for a valid single-use submission or cancellation.
    pub async fn wait_for_resolution(
        self,
        timeout: Duration,
    ) -> Result<BridgeResolution, WatchError> {
        self.wait_for_resolution_with_shutdown(timeout, std::future::pending())
            .await
    }
}

#[derive(Deserialize)]
struct SubmitHttpPayload {
    req_id: String,
    fields: BTreeMap<String, Zeroizing<String>>,
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    initial: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WatchError> {
    const MAX_CHUNKED_RAW_BYTES: usize = MAX_IPC_MESSAGE_BYTES + 2048;
    let mut raw = Zeroizing::new(initial.to_vec());
    if raw.len() > MAX_CHUNKED_RAW_BYTES {
        raw.zeroize();
        return Err(WatchError::Ipc(IpcError::PayloadTooLarge));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(initial.len().min(MAX_IPC_MESSAGE_BYTES)));
    let mut scratch = Zeroizing::new([0u8; 4096]);

    loop {
        let line_end = loop {
            if let Some(rel) = raw.windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if raw.len() > 1024 {
                raw.zeroize();
                out.zeroize();
                scratch.zeroize();
                return Err(WatchError::InvalidHttp("chunk header too long".into()));
            }
            let n = stream.read(&mut *scratch).await?;
            if n == 0 {
                raw.zeroize();
                out.zeroize();
                scratch.zeroize();
                return Err(WatchError::InvalidHttp(
                    "unexpected EOF in chunked body".into(),
                ));
            }
            if raw.len().saturating_add(n) > MAX_CHUNKED_RAW_BYTES {
                raw.zeroize();
                out.zeroize();
                scratch.zeroize();
                return Err(WatchError::Ipc(IpcError::PayloadTooLarge));
            }
            raw.extend_from_slice(&scratch[..n]);
        };

        let size_line = std::str::from_utf8(&raw[..line_end])
            .map_err(|_| WatchError::InvalidHttp("non-UTF-8 chunk size".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| WatchError::InvalidHttp("invalid chunk size".into()))?;
        let mut pos = line_end + 2;

        if chunk_len == 0 {
            raw.zeroize();
            scratch.zeroize();
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > MAX_IPC_MESSAGE_BYTES {
            raw.zeroize();
            out.zeroize();
            scratch.zeroize();
            return Err(WatchError::Ipc(IpcError::PayloadTooLarge));
        }

        while raw.len() < pos + chunk_len + 2 {
            let n = stream.read(&mut *scratch).await?;
            if n == 0 {
                raw.zeroize();
                out.zeroize();
                scratch.zeroize();
                return Err(WatchError::InvalidHttp(
                    "unexpected EOF in chunk data".into(),
                ));
            }
            if raw.len().saturating_add(n) > MAX_CHUNKED_RAW_BYTES {
                raw.zeroize();
                out.zeroize();
                scratch.zeroize();
                return Err(WatchError::Ipc(IpcError::PayloadTooLarge));
            }
            raw.extend_from_slice(&scratch[..n]);
        }

        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        if &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            raw.zeroize();
            out.zeroize();
            scratch.zeroize();
            return Err(WatchError::InvalidHttp("missing CRLF after chunk".into()));
        }
        pos += chunk_len + 2;
        raw[..pos].zeroize();
        raw.drain(..pos);
    }
}

fn is_valid_loopback_host(val: &str, expected_port: u16) -> bool {
    let trimmed = val.trim();
    trimmed == "127.0.0.1" || trimmed == format!("127.0.0.1:{expected_port}")
}

fn sanitize_cancel_reason(raw: &str) -> String {
    const MAX_REASON_BYTES: usize = 128;
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let stripped = cleaned.trim().trim_start_matches('-').trim();
    if stripped.is_empty() {
        return "cancelled".to_owned();
    }
    let mut end = stripped.len().min(MAX_REASON_BYTES);
    while !stripped.is_char_boundary(end) {
        end -= 1;
    }
    let slice = stripped[..end].trim();
    if slice.is_empty() {
        "cancelled".to_owned()
    } else {
        slice.to_owned()
    }
}

#[cfg(test)]
async fn handle_http_connection(
    stream: TcpStream,
    expected_port: u16,
    expected_req_id: &str,
    expected_token: &str,
    claimed: &AtomicBool,
) -> Result<Option<BridgeResolution>, WatchError> {
    handle_http_connection_inner(
        stream,
        expected_port,
        expected_req_id,
        expected_token,
        claimed,
        false,
    )
    .await
    .map(|opt| opt.map(|(res, _)| res))
}

async fn handle_http_connection_inner(
    mut stream: TcpStream,
    expected_port: u16,
    expected_req_id: &str,
    expected_token: &str,
    claimed: &AtomicBool,
    defer_submit_ack: bool,
) -> Result<Option<(BridgeResolution, Option<SubmitResponder>)>, WatchError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(2048));
    let mut chunk = Zeroizing::new([0u8; 2048]);
    let header_end = match tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(idx) = find_header_end(&buf) {
                return Ok::<usize, io::Error>(idx);
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "headers too large",
                ));
            }
            let n = stream.read(&mut *chunk).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    {
        Ok(Ok(idx)) => idx,
        Ok(Err(err)) if err.kind() == io::ErrorKind::InvalidData => {
            buf.zeroize();
            chunk.zeroize();
            let _ = write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                r#"{"error":"headers too large"}"#,
            )
            .await;
            return Ok(None);
        }
        Ok(Err(_)) | Err(_) => {
            buf.zeroize();
            chunk.zeroize();
            return Ok(None);
        }
    };
    chunk.zeroize();

    let header_bytes = &buf[..header_end];
    let header_str = match std::str::from_utf8(header_bytes) {
        Ok(s) => s,
        Err(_) => {
            buf.zeroize();
            let _ =
                write_http_response(&mut stream, "400 Bad Request", r#"{"error":"bad headers"}"#)
                    .await;
            return Ok(None);
        }
    };

    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let path = raw_target.split('?').next().unwrap_or(raw_target);

    if method != "POST" {
        buf.zeroize();
        let _ = write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            r#"{"error":"method not allowed"}"#,
        )
        .await;
        return Ok(None);
    }

    if path != "/submit" && path != "/cancel" {
        buf.zeroize();
        let _ = write_http_response(&mut stream, "404 Not Found", r#"{"error":"not found"}"#).await;
        return Ok(None);
    }
    let is_submit = path == "/submit";

    let mut auth_header: Option<Zeroizing<String>> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut expect_continue = false;
    let mut host_invalid = false;

    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name_lc = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            match name_lc.as_str() {
                "host" => {
                    if !is_valid_loopback_host(val_trimmed, expected_port) {
                        host_invalid = true;
                    }
                }
                "authorization" => {
                    auth_header = Some(Zeroizing::new(val_trimmed.to_owned()));
                }
                "content-length" => {
                    if content_length.is_some() {
                        buf.zeroize();
                        let _ = write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"error":"duplicate content-length"}"#,
                        )
                        .await;
                        return Ok(None);
                    }
                    if let Ok(len) = val_trimmed.parse::<usize>() {
                        content_length = Some(len);
                    } else {
                        buf.zeroize();
                        let _ = write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"error":"invalid content-length"}"#,
                        )
                        .await;
                        return Ok(None);
                    }
                }
                "transfer-encoding" if val_trimmed.to_ascii_lowercase().contains("chunked") => {
                    is_chunked = true;
                }
                "expect" if val_trimmed.eq_ignore_ascii_case("100-continue") => {
                    expect_continue = true;
                }
                _ => {}
            }
        }
    }

    if host_invalid {
        buf.zeroize();
        let _ =
            write_http_response(&mut stream, "403 Forbidden", r#"{"error":"invalid host"}"#).await;
        return Ok(None);
    }

    if is_chunked && content_length.is_some() {
        buf.zeroize();
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"conflicting framing headers"}"#,
        )
        .await;
        return Ok(None);
    }

    let authorized = auth_header
        .as_ref()
        .and_then(|hdr| {
            let (scheme, tok) = hdr.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(constant_time_eq(
                    tok.trim().as_bytes(),
                    expected_token.as_bytes(),
                ))
            } else {
                None
            }
        })
        .unwrap_or(false);
    drop(auth_header);

    if !authorized {
        buf.zeroize();
        let _ = write_http_response(
            &mut stream,
            "401 Unauthorized",
            r#"{"error":"unauthorized"}"#,
        )
        .await;
        return Ok(None);
    }

    if let Some(len) = content_length
        && len > MAX_IPC_MESSAGE_BYTES
    {
        buf.zeroize();
        let _ = write_http_response(
            &mut stream,
            "413 Payload Too Large",
            r#"{"error":"payload too large"}"#,
        )
        .await;
        return Ok(None);
    }

    if expect_continue {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }

    let body_start = header_end + 4;
    let initial_body = &buf[body_start..];
    let mut body = if is_chunked {
        let res = read_chunked_body(&mut stream, initial_body).await;
        buf.zeroize();
        res?
    } else {
        let Some(len) = content_length else {
            buf.zeroize();
            let _ = write_http_response(
                &mut stream,
                "411 Length Required",
                r#"{"error":"content-length required"}"#,
            )
            .await;
            return Ok(None);
        };
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        let take_initial = initial_body.len().min(len);
        out.extend_from_slice(&initial_body[..take_initial]);
        buf.zeroize();
        if out.len() < len {
            let remaining = len - out.len();
            let start = out.len();
            out.resize(len, 0);
            stream
                .read_exact(&mut out[start..start + remaining])
                .await?;
        }
        out
    };

    if is_submit {
        let parsed = serde_json::from_slice::<SubmitHttpPayload>(&body);
        body.zeroize();
        drop(body);

        let Ok(mut payload) = parsed else {
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                r#"{"error":"invalid submit payload"}"#,
            )
            .await;
            return Ok(None);
        };

        if payload.req_id != expected_req_id
            || payload.fields.is_empty()
            || payload.fields.values().any(|v| v.is_empty())
        {
            for v in payload.fields.values_mut() {
                v.zeroize();
            }
            payload.fields.clear();
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                r#"{"error":"req_id mismatch or empty fields"}"#,
            )
            .await;
            return Ok(None);
        }

        let mut bundle_check = SecretBundle::from_utf8_map(payload.fields.clone());
        let raw_bytes = bundle_check.total_secret_bytes();
        let ipc_resp_check = VaultIpcResponse::from_bundle(&bundle_check);
        bundle_check.clear();
        let mut resp_json = Zeroizing::new(serde_json::to_vec(&ipc_resp_check).unwrap_or_default());
        drop(ipc_resp_check);
        let resp_len = resp_json.len();
        resp_json.zeroize();

        let mut deliver_check = DeliverMessage::Submit {
            req_id: expected_req_id.to_owned(),
            fields: payload.fields.clone(),
        };
        let mut deliver_json =
            Zeroizing::new(serde_json::to_vec(&deliver_check).unwrap_or_default());
        deliver_check.zeroize_secrets();
        let deliver_len = deliver_json.len();
        deliver_json.zeroize();

        if raw_bytes > MAX_RAW_SECRET_BUNDLE_BYTES
            || resp_len > MAX_IPC_MESSAGE_BYTES
            || deliver_len > MAX_IPC_MESSAGE_BYTES
        {
            for v in payload.fields.values_mut() {
                v.zeroize();
            }
            payload.fields.clear();
            let _ = write_http_response(
                &mut stream,
                "413 Payload Too Large",
                r#"{"error":"secret bundle exceeds receiver capacity"}"#,
            )
            .await;
            return Ok(None);
        }

        if claimed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            for v in payload.fields.values_mut() {
                v.zeroize();
            }
            payload.fields.clear();
            let _ = write_http_response(
                &mut stream,
                "409 Conflict",
                r#"{"error":"request already resolved"}"#,
            )
            .await;
            return Ok(None);
        }

        let responder = if defer_submit_ack {
            Some(SubmitResponder(stream))
        } else {
            let _ = write_http_response(&mut stream, "200 OK", r#"{"status":"ok"}"#).await;
            None
        };
        return Ok(Some((
            BridgeResolution::Submit {
                fields: payload.fields,
            },
            responder,
        )));
    }

    // /cancel
    let parsed = serde_json::from_slice::<CancelPayload>(&body);
    body.zeroize();
    drop(body);

    let Ok(payload) = parsed else {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"invalid cancel payload"}"#,
        )
        .await;
        return Ok(None);
    };

    if payload.req_id != expected_req_id {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"req_id mismatch"}"#,
        )
        .await;
        return Ok(None);
    }

    if claimed
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        let _ = write_http_response(
            &mut stream,
            "409 Conflict",
            r#"{"error":"request already resolved"}"#,
        )
        .await;
        return Ok(None);
    }

    let _ = write_http_response(&mut stream, "200 OK", r#"{"status":"ok"}"#).await;
    let sanitized_reason = sanitize_cancel_reason(&payload.reason);
    if sanitized_reason == "timeout" {
        Ok(Some((BridgeResolution::Timeout, None)))
    } else {
        Ok(Some((
            BridgeResolution::Cancel {
                reason: sanitized_reason,
            },
            None,
        )))
    }
}

const REMOTE_VEIL_SH_RESOLVER: &str = r#"p=""
u=${USER:-$(id -un 2>/dev/null || true)}
for d in "$HOME/.local/bin" "$HOME/.nix-profile/bin" "/etc/profiles/per-user/$u/bin" /usr/local/bin /opt/homebrew/bin; do
  if [ -n "$d" ] && [ -x "$d/herdr-veil" ]; then
    p="$d/herdr-veil"
    break
  fi
done
if [ -z "$p" ]; then
  p=$(command -v herdr-veil 2>/dev/null || true)
fi
if [ -z "$p" ]; then
  echo "herdr-veil: binary not found in standard user bin directories or PATH" >&2
  exit 127
fi
exec "$p" "$@""#;

/// Configuration for [`run_watch_loop`] and [`handle_veil_request`].
#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub hc: HcClient,
    pub herdr_app_bin: PathBuf,
    pub remote_veil_bin: Option<String>,
    pub state_dir: PathBuf,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

#[derive(Debug, Clone)]
struct WatchRuntimeConfig {
    config: WatchConfig,
    explicit_herdr_app_bin: bool,
}

impl WatchRuntimeConfig {
    fn resolve_app_bin(explicit_env: Option<&std::ffi::OsStr>) -> (PathBuf, bool) {
        match explicit_env.filter(|v| !v.is_empty()) {
            Some(v) => (PathBuf::from(v), true),
            None => (PathBuf::from("herdr-app"), false),
        }
    }

    fn from_env() -> Result<Self, WatchError> {
        let env_val = std::env::var_os(HERDR_APP_BIN_ENV);
        let (herdr_app_bin, explicit_herdr_app_bin) = Self::resolve_app_bin(env_val.as_deref());
        let mut config = WatchConfig::from_env()?;
        config.herdr_app_bin = herdr_app_bin;
        Ok(Self {
            config,
            explicit_herdr_app_bin,
        })
    }

    fn from_public_config(config: WatchConfig) -> Self {
        // Public `WatchConfig` callers cannot distinguish an implicit default from an explicit
        // `HERDR_VEIL_HERDR_APP_BIN=herdr-app`, so always honor `config.herdr_app_bin`.
        Self {
            config,
            explicit_herdr_app_bin: true,
        }
    }
}

impl WatchConfig {
    /// Resolves watcher configuration from environment variables and defaults.
    pub fn from_env() -> Result<Self, WatchError> {
        let herdr_app_bin = std::env::var_os(HERDR_APP_BIN_ENV)
            .filter(|v| !v.is_empty())
            .map_or_else(|| PathBuf::from("herdr-app"), PathBuf::from);
        let remote_veil_bin = std::env::var(REMOTE_VEIL_BIN_ENV)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());

        Ok(Self {
            hc: HcClient::from_env(),
            herdr_app_bin,
            remote_veil_bin,
            state_dir: ui_state_dir()?,
            initial_backoff: INITIAL_BACKOFF,
            max_backoff: MAX_BACKOFF,
        })
    }

    fn build_sh_resolved_argv(&self, args: &[String]) -> Vec<String> {
        let mut argv = Vec::with_capacity(4 + args.len());
        argv.push("sh".to_owned());
        argv.push("-c".to_owned());
        argv.push(REMOTE_VEIL_SH_RESOLVER.to_owned());
        argv.push("herdr-veil-resolve".to_owned());
        argv.extend(args.iter().cloned());
        argv
    }

    fn build_bare_argv(&self, args: &[String]) -> Vec<String> {
        let bin = self
            .remote_veil_bin
            .as_deref()
            .unwrap_or("herdr-veil")
            .to_owned();
        let mut argv = Vec::with_capacity(1 + args.len());
        argv.push(bin);
        argv.extend(args.iter().cloned());
        argv
    }

    fn should_fallback_from_sh(err: &RemoteError) -> bool {
        match err {
            RemoteError::CommandFailed { status, stderr, .. } => {
                if stderr.contains("herdr-veil: binary not found") {
                    return false;
                }
                let lc = stderr.to_ascii_lowercase();
                status.is_none()
                    || lc.contains("spawn_failed")
                    || lc.contains("no such file")
                    || lc.contains("cannot find the file")
                    || (lc.contains("sh") && lc.contains("not found"))
            }
            _ => false,
        }
    }

    async fn exec_remote_stdout(
        &self,
        machine: Option<&str>,
        args: &[String],
    ) -> Result<Vec<u8>, RemoteError> {
        if self.remote_veil_bin.is_some() {
            let argv = self.build_bare_argv(args);
            return self.hc.exec_stdout(machine, &argv).await;
        }
        let sh_argv = self.build_sh_resolved_argv(args);
        match self.hc.exec_stdout(machine, &sh_argv).await {
            Ok(out) => Ok(out),
            Err(err) if Self::should_fallback_from_sh(&err) => {
                let bare = self.build_bare_argv(args);
                self.hc.exec_stdout(machine, &bare).await
            }
            Err(err) => Err(err),
        }
    }

    async fn exec_remote_stdin(
        &self,
        machine: Option<&str>,
        args: &[String],
        stdin_bytes: &[u8],
    ) -> Result<Vec<u8>, RemoteError> {
        if self.remote_veil_bin.is_some() {
            let argv = self.build_bare_argv(args);
            return self.hc.exec_stdin(machine, &argv, stdin_bytes).await;
        }
        let sh_argv = self.build_sh_resolved_argv(args);
        match self.hc.exec_stdin(machine, &sh_argv, stdin_bytes).await {
            Ok(out) => Ok(out),
            Err(err) if Self::should_fallback_from_sh(&err) => {
                let bare = self.build_bare_argv(args);
                self.hc.exec_stdin(machine, &bare, stdin_bytes).await
            }
            Err(err) => Err(err),
        }
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

const MAX_DIALOG_TIMEOUT_SECS: u64 = 600;

fn compute_deadline_and_timeout(meta: &RequestMetadata) -> (u64, Duration) {
    let now_ms = current_unix_ms();
    if let Some(secs) = meta.timeout_secs {
        let clamped_secs = secs.clamp(1, MAX_DIALOG_TIMEOUT_SECS);
        let rem_ms = clamped_secs.saturating_mul(1000);
        return (now_ms.saturating_add(rem_ms), Duration::from_millis(rem_ms));
    }
    if meta.expires_at_ms > 0 {
        let rem_ms = meta
            .expires_at_ms
            .saturating_sub(now_ms)
            .min(MAX_DIALOG_TIMEOUT_SECS * 1000);
        (now_ms.saturating_add(rem_ms), Duration::from_millis(rem_ms))
    } else {
        let ttl_ms = meta
            .ttl_secs
            .clamp(1, MAX_DIALOG_TIMEOUT_SECS)
            .saturating_mul(1000);
        (now_ms.saturating_add(ttl_ms), Duration::from_millis(ttl_ms))
    }
}

async fn send_remote_cancel(
    config: &WatchConfig,
    machine: Option<&str>,
    req_id: &str,
    reason: &str,
) {
    let clean_reason = sanitize_cancel_reason(reason);
    let args = vec![
        "deliver".into(),
        req_id.to_owned(),
        "--cancel".into(),
        "--reason".into(),
        clean_reason,
    ];
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        config.exec_remote_stdout(machine, &args),
    )
    .await;
}

async fn send_remote_timeout(config: &WatchConfig, machine: Option<&str>, req_id: &str) {
    let args = vec!["deliver".into(), req_id.to_owned(), "--timeout".into()];
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        config.exec_remote_stdout(machine, &args),
    )
    .await;
}

const HERDR_VEIL_OVERLAY_ID: &str = "mod-herdr-veil";
const HERDR_APP_CMD_TIMEOUT: Duration = Duration::from_secs(10);
const HERDR_APP_SHUTDOWN_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const HERDR_APP_CLOSE_STDIO_LIMIT: usize = 64 * 1024;

async fn read_bounded_stream<R: tokio::io::AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> Vec<u8> {
    let Some(mut reader) = reader else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let avail = limit.saturating_sub(out.len());
        if avail > 0 {
            out.extend_from_slice(&buf[..n.min(avail)]);
        }
    }
    out
}

fn extract_herdr_app_error(stdout: &[u8], stderr: &[u8]) -> String {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(stdout)
        && let Some(err) = map.get("error").and_then(serde_json::Value::as_str)
    {
        return err.trim().to_owned();
    }
    let stderr_s = String::from_utf8_lossy(stderr).trim().to_owned();
    if !stderr_s.is_empty() {
        return stderr_s;
    }
    String::from_utf8_lossy(stdout).trim().to_owned()
}

fn strip_exact_diagnostic_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.strip_prefix(prefix)
        .filter(|rest| rest.is_empty() || rest.starts_with(':') || rest.starts_with(';'))
}

fn matches_unsupported_overlay_close_diagnostic(text: &str) -> bool {
    let trimmed = text.trim();
    let normalized = trimmed
        .strip_prefix("herdr-app:")
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let lower = normalized.to_ascii_lowercase();

    if strip_exact_diagnostic_prefix(&lower, r#"unknown command "overlay.close""#).is_some()
        || strip_exact_diagnostic_prefix(&lower, "unknown command 'overlay.close'").is_some()
        || strip_exact_diagnostic_prefix(&lower, "unknown command overlay.close").is_some()
    {
        return true;
    }

    if let Some(rest) = lower
        .strip_prefix("overlay.close: unknown argument(s):")
        .or_else(|| lower.strip_prefix("overlay.close: unknown argument:"))
    {
        let arg_list = rest.split(';').next().unwrap_or("").trim();
        return arg_list == "id";
    }

    false
}

fn is_unsupported_overlay_close_error(stdout: &[u8], stderr: &[u8]) -> bool {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(stdout)
        && let Some(err) = map.get("error").and_then(serde_json::Value::as_str)
    {
        return matches_unsupported_overlay_close_diagnostic(err);
    }
    let stdout_s = String::from_utf8_lossy(stdout);
    let stderr_s = String::from_utf8_lossy(stderr);
    stdout_s
        .lines()
        .chain(stderr_s.lines())
        .any(matches_unsupported_overlay_close_diagnostic)
}

fn strip_herdr_app_prefix(text: &str) -> &str {
    let trimmed = text.trim();
    trimmed
        .strip_prefix("herdr-app:")
        .map(str::trim_start)
        .unwrap_or(trimmed)
}

fn is_confirmed_no_window_diagnostic(text: &str) -> bool {
    strip_herdr_app_prefix(text)
        .to_ascii_lowercase()
        .starts_with("no herdr window at ")
}

fn is_confirmed_overlay_close_rejection(stdout: &[u8], stderr: &[u8]) -> bool {
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(stdout)
        && map
            .get("error")
            .and_then(serde_json::Value::as_str)
            .is_some()
    {
        return true;
    }
    let stderr_s = String::from_utf8_lossy(stderr);
    if stderr_s.lines().any(is_confirmed_no_window_diagnostic) {
        return true;
    }
    let detail = extract_herdr_app_error(stdout, stderr);
    is_confirmed_no_window_diagnostic(&detail)
}

fn resolve_herdr_app_socket_path(app_home_override: Option<&Path>) -> PathBuf {
    if let Some(dir) = app_home_override {
        return dir.join("herdr-app.sock");
    }
    let env_dir = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(app_home) = env_dir("HERDR_APP_HOME") {
        return app_home.join("herdr-app.sock");
    }
    if let Some(xdg) = env_dir("XDG_CONFIG_HOME") {
        return xdg.join("herdr-app").join("herdr-app.sock");
    }
    // Matches `herdr-app` `mods::os_home()` (`std::env::home_dir()`).
    let home = std::env::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    home.join(".config")
        .join("herdr-app")
        .join("herdr-app.sock")
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HostSocketFingerprint {
    path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    modified: Option<SystemTime>,
}

#[cfg(unix)]
fn unix_probe_connect_proves_exit(
    res: Result<io::Result<tokio::net::UnixStream>, tokio::time::error::Elapsed>,
) -> bool {
    // On Linux, `EAGAIN` (`WouldBlock`) reports a full accept backlog, so `ConnectionRefused` /
    // `NotFound` prove no live listener owns the socket. On macOS/BSD, `connect()` returns
    // `ECONNREFUSED` even when a live listener's accept queue is full, so only `NotFound`
    // (`ENOENT`) can prove exit without a peer PID.
    #[cfg(target_os = "linux")]
    {
        matches!(
            res,
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                )
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        matches!(
            res,
            Ok(Err(err)) if err.kind() == io::ErrorKind::NotFound
        )
    }
}

impl HostSocketFingerprint {
    fn capture_at_path(path: PathBuf) -> Option<Self> {
        let meta = fs::metadata(&path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                path,
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                path,
                modified: meta.modified().ok(),
            })
        }
    }

    fn matches_current_metadata(&self) -> bool {
        let Ok(meta) = fs::metadata(&self.path) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            meta.dev() == self.dev && meta.ino() == self.ino
        }
        #[cfg(not(unix))]
        {
            self.modified.is_some() && meta.modified().ok() == self.modified
        }
    }

    async fn host_exited(&self) -> bool {
        #[cfg(unix)]
        {
            if !self.matches_current_metadata() {
                return true;
            }
            let res = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::net::UnixStream::connect(&self.path),
            )
            .await;
            unix_probe_connect_proves_exit(res)
        }
        #[cfg(not(unix))]
        {
            !self.matches_current_metadata()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostExitEvidence {
    PeerProcess(crate::os_priv::PeerProcessIdentity),
    SocketFingerprint(HostSocketFingerprint),
    LauncherStatus {
        bin: PathBuf,
        state_dir: PathBuf,
        app_home_override: Option<PathBuf>,
    },
}

/// Best-effort close of any active `mod-herdr-veil` overlay only on final daemon exit
/// (`WatchError::Shutdown` when no replacement/successor can run).
async fn close_herdr_app_dialog_best_effort(app: HerdrAppTarget<'_>, timeout: Duration) {
    match app.transport {
        HerdrAppTransport::DirectSocket { sock_dir } => {
            let sock_path = resolve_herdr_app_socket_path(sock_dir);
            let cmd_line = format!(
                "{}\n",
                serde_json::json!({
                    "do": "overlay.close",
                    "args": { "id": HERDR_VEIL_OVERLAY_ID }
                })
            );
            let cancel = Arc::new(AtomicBool::new(false));
            let _ = try_direct_control_command(&sock_path, &cmd_line, timeout, &cancel).await;
        }
        HerdrAppTransport::LauncherCli {
            bin,
            state_dir,
            app_home_override,
        } => {
            let mut cmd = Command::new(bin);
            cmd.args(["do", "overlay.close", "--id", HERDR_VEIL_OVERLAY_ID])
                .env(STATE_DIR_ENV, state_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            if let Some(dir) = app_home_override {
                cmd.env("HERDR_APP_HOME", dir);
            }
            if let Ok(mut child) = cmd.spawn()
                && tokio::time::timeout(timeout, child.wait()).await.is_err()
            {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
    }
}

const HERDR_APP_CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Clone, Debug)]
enum AckCloseOutcome {
    Ok,
    ConfirmedFailure(String),
    AmbiguousFailure {
        msg: String,
        host_evidence: Option<HostExitEvidence>,
    },
}

#[derive(Debug)]
enum DirectSocketResult {
    NoWindow(String),
    WouldBlock,
    Replied {
        line: String,
        host_evidence: Option<HostExitEvidence>,
    },
    HungUpOrFailed {
        detail: String,
        host_evidence: Option<HostExitEvidence>,
    },
}

fn classify_control_socket_outcome(outcome: DirectSocketResult) -> AckCloseOutcome {
    let (line, host_evidence) = match outcome {
        DirectSocketResult::NoWindow(detail) => {
            return AckCloseOutcome::ConfirmedFailure(detail);
        }
        DirectSocketResult::WouldBlock => {
            // `connect()` never entered the listener's accept queue, so nothing was sent.
            return AckCloseOutcome::ConfirmedFailure(
                "overlay.close connect would block (accept queue full)".into(),
            );
        }
        DirectSocketResult::HungUpOrFailed {
            detail,
            host_evidence,
        } => {
            return AckCloseOutcome::AmbiguousFailure {
                msg: format!("overlay.close: {detail}"),
                host_evidence,
            };
        }
        DirectSocketResult::Replied {
            line,
            host_evidence,
        } => (line, host_evidence),
    };

    let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
        return AckCloseOutcome::AmbiguousFailure {
            msg: format!("overlay.close malformed reply: {}", line.trim()),
            host_evidence,
        };
    };
    let Some(err_val) = val.get("error") else {
        return AckCloseOutcome::Ok;
    };
    let line_bytes = line.as_bytes();
    if is_unsupported_overlay_close_error(line_bytes, b"") {
        return AckCloseOutcome::Ok;
    }
    if is_confirmed_overlay_close_rejection(line_bytes, b"") {
        let err_str = err_val
            .as_str()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| err_val.to_string());
        return AckCloseOutcome::ConfirmedFailure(format!("herdr-app: {err_str}"));
    }
    let err_str = err_val
        .as_str()
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| err_val.to_string());
    AckCloseOutcome::AmbiguousFailure {
        msg: format!("overlay.close error: {err_str}"),
        host_evidence,
    }
}

#[cfg(unix)]
async fn read_control_socket_line(stream: &mut tokio::net::UnixStream) -> Result<String, String> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|err| format!("socket read failed: {err}"))?;
        if n == 0 {
            return Err("the window hung up".to_owned());
        }
        let slice = &chunk[..n];
        if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > HERDR_APP_CLOSE_STDIO_LIMIT {
                return Err("overlay.close reply exceeded size limit".to_owned());
            }
            buf.extend_from_slice(&slice[..pos]);
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        if buf.len() + slice.len() > HERDR_APP_CLOSE_STDIO_LIMIT {
            return Err("overlay.close reply exceeded size limit".to_owned());
        }
        buf.extend_from_slice(slice);
    }
}

struct CancelFlagOnDrop(Arc<AtomicBool>);
impl Drop for CancelFlagOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

async fn try_direct_control_command(
    sock_path: &Path,
    cmd_line: &str,
    timeout: Duration,
    cancel: &Arc<AtomicBool>,
) -> DirectSocketResult {
    let _cancel_guard = CancelFlagOnDrop(Arc::clone(cancel));
    #[cfg(unix)]
    {
        let _ = cancel;
        let sock_display = sock_path.display().to_string();
        let mut captured_evidence: Option<HostExitEvidence> = None;
        let fut = async {
            let connect_deadline =
                tokio::time::Instant::now() + timeout.min(Duration::from_millis(200));
            let mut stream = loop {
                match tokio::net::UnixStream::connect(sock_path).await {
                    Ok(stream) => break stream,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if tokio::time::Instant::now() >= connect_deadline {
                            return DirectSocketResult::WouldBlock;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(err) => {
                        return DirectSocketResult::NoWindow(format!(
                            "no Herdr window at {sock_display}: {err}"
                        ));
                    }
                }
            };

            // Capture peer process identity directly from this connected socket BEFORE sending
            // the command, eliminating races from restarts before connect or exit before cleanup.
            let peer_pid = stream
                .peer_cred()
                .ok()
                .and_then(|cred| cred.pid())
                .filter(|&pid| pid > 0);
            let host_evidence = match peer_pid {
                Some(pid) => Some(HostExitEvidence::PeerProcess(
                    crate::os_priv::PeerProcessIdentity::capture_unix_peer(pid),
                )),
                None => HostSocketFingerprint::capture_at_path(sock_path.to_path_buf())
                    .map(HostExitEvidence::SocketFingerprint),
            };
            captured_evidence = host_evidence.clone();

            if let Err(err) = stream.write_all(cmd_line.as_bytes()).await {
                return DirectSocketResult::HungUpOrFailed {
                    detail: format!("socket write failed: {err}"),
                    host_evidence,
                };
            }
            if let Err(err) = stream.flush().await {
                return DirectSocketResult::HungUpOrFailed {
                    detail: format!("socket flush failed: {err}"),
                    host_evidence,
                };
            }
            match read_control_socket_line(&mut stream).await {
                Ok(line) => DirectSocketResult::Replied {
                    line,
                    host_evidence,
                },
                Err(detail) => DirectSocketResult::HungUpOrFailed {
                    detail,
                    host_evidence,
                },
            }
        };
        let timeout_res = tokio::time::timeout(timeout, fut).await;
        match timeout_res {
            Ok(res) => res,
            Err(_) => DirectSocketResult::HungUpOrFailed {
                detail: "timed out waiting for control socket reply".to_owned(),
                host_evidence: captured_evidence,
            },
        }
    }
    #[cfg(windows)]
    {
        let sock_owned = sock_path.to_path_buf();
        let line_bytes = cmd_line.as_bytes().to_vec();
        let deadline = std::time::Instant::now() + timeout;
        let cancel_w = Arc::clone(cancel);
        let outcome = tokio::task::spawn_blocking(move || {
            crate::os_priv::win_af_unix_send_line(&sock_owned, &line_bytes, deadline, &cancel_w)
        })
        .await;
        match outcome {
            Ok(crate::os_priv::WinControlSocketOutcome::NoWindow) => {
                DirectSocketResult::NoWindow(format!("no Herdr window at {}", sock_path.display()))
            }
            Ok(crate::os_priv::WinControlSocketOutcome::WouldBlock) => {
                DirectSocketResult::WouldBlock
            }
            Ok(crate::os_priv::WinControlSocketOutcome::Replied { peer, line }) => {
                let host_evidence = peer.map(HostExitEvidence::PeerProcess).or_else(|| {
                    HostSocketFingerprint::capture_at_path(sock_path.to_path_buf())
                        .map(HostExitEvidence::SocketFingerprint)
                });
                DirectSocketResult::Replied {
                    line,
                    host_evidence,
                }
            }
            Ok(crate::os_priv::WinControlSocketOutcome::HungUpOrFailed { peer, detail }) => {
                let host_evidence = peer.map(HostExitEvidence::PeerProcess).or_else(|| {
                    HostSocketFingerprint::capture_at_path(sock_path.to_path_buf())
                        .map(HostExitEvidence::SocketFingerprint)
                });
                DirectSocketResult::HungUpOrFailed {
                    detail,
                    host_evidence,
                }
            }
            Err(err) => DirectSocketResult::HungUpOrFailed {
                detail: format!("control socket task error: {err}"),
                host_evidence: HostSocketFingerprint::capture_at_path(sock_path.to_path_buf())
                    .map(HostExitEvidence::SocketFingerprint),
            },
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (cmd_line, timeout);
        DirectSocketResult::NoWindow(format!("no Herdr window at {}", sock_path.display()))
    }
}

async fn run_acknowledged_overlay_close_via_cli(
    herdr_app_bin: &Path,
    state_dir: &Path,
    app_home_override: Option<&Path>,
) -> AckCloseOutcome {
    let launcher_evidence = || HostExitEvidence::LauncherStatus {
        bin: herdr_app_bin.to_path_buf(),
        state_dir: state_dir.to_path_buf(),
        app_home_override: app_home_override.map(Path::to_path_buf),
    };

    let mut cmd = Command::new(herdr_app_bin);
    cmd.args(["do", "overlay.close", "--id", HERDR_VEIL_OVERLAY_ID])
        .env(STATE_DIR_ENV, state_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(dir) = app_home_override {
        cmd.env("HERDR_APP_HOME", dir);
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => return AckCloseOutcome::ConfirmedFailure(err.to_string()),
    };
    let out_fut = read_bounded_stream(child.stdout.take(), HERDR_APP_CLOSE_STDIO_LIMIT);
    let err_fut = read_bounded_stream(child.stderr.take(), HERDR_APP_CLOSE_STDIO_LIMIT);
    let (status_res, stdout, stderr) = tokio::join!(child.wait(), out_fut, err_fut);
    let status = match status_res {
        Ok(status) => status,
        Err(err) => {
            return AckCloseOutcome::AmbiguousFailure {
                msg: err.to_string(),
                host_evidence: Some(launcher_evidence()),
            };
        }
    };
    if status.success() || is_unsupported_overlay_close_error(&stdout, &stderr) {
        return AckCloseOutcome::Ok;
    }
    let detail = extract_herdr_app_error(&stdout, &stderr);
    let msg = format!("overlay.close exit {:?}: {detail}", status.code());
    if is_confirmed_overlay_close_rejection(&stdout, &stderr) {
        AckCloseOutcome::ConfirmedFailure(msg)
    } else {
        AckCloseOutcome::AmbiguousFailure {
            msg,
            host_evidence: Some(launcher_evidence()),
        }
    }
}

async fn run_acknowledged_overlay_close(
    transport: OwnedHerdrAppTransport,
    cancel: Arc<AtomicBool>,
) -> AckCloseOutcome {
    match transport {
        OwnedHerdrAppTransport::DirectSocket { sock_dir } => {
            let sock_path = resolve_herdr_app_socket_path(sock_dir.as_deref());
            let cmd_line = format!(
                "{}\n",
                serde_json::json!({
                    "do": "overlay.close",
                    "args": { "id": HERDR_VEIL_OVERLAY_ID }
                })
            );
            let res = try_direct_control_command(
                &sock_path,
                &cmd_line,
                HERDR_APP_CONTROL_READ_TIMEOUT,
                &cancel,
            )
            .await;
            classify_control_socket_outcome(res)
        }
        OwnedHerdrAppTransport::LauncherCli {
            bin,
            state_dir,
            app_home_override,
        } => {
            run_acknowledged_overlay_close_via_cli(&bin, &state_dir, app_home_override.as_deref())
                .await
        }
    }
}

struct InFlightOverlayClose {
    rx: tokio::sync::watch::Receiver<Option<AckCloseOutcome>>,
    cancel: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl InFlightOverlayClose {
    fn spawn(target: HerdrAppTarget<'_>) -> Self {
        let owned = target.transport.to_owned_transport();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_w = Arc::clone(&cancel);
        let (tx, rx) = tokio::sync::watch::channel(None);
        let task = tokio::spawn(async move {
            let outcome = run_acknowledged_overlay_close(owned, cancel_w).await;
            let _ = tx.send(Some(outcome));
        });
        Self { rx, cancel, task }
    }

    async fn wait_settled(&mut self) -> AckCloseOutcome {
        if self.rx.borrow().is_none() && self.rx.wait_for(|val| val.is_some()).await.is_err() {
            return AckCloseOutcome::AmbiguousFailure {
                msg: "overlay close task exited without result".into(),
                host_evidence: None,
            };
        }
        self.rx
            .borrow()
            .clone()
            .unwrap_or_else(|| AckCloseOutcome::AmbiguousFailure {
                msg: "overlay close task exited without result".into(),
                host_evidence: None,
            })
    }

    async fn shutdown_drain(mut self, timeout: Duration) {
        if tokio::time::timeout(timeout, &mut self.task).await.is_err() {
            self.cancel.store(true, Ordering::Release);
            self.task.abort();
            let _ = self.task.await;
        }
    }
}

async fn launcher_status_confirms_overlay_absent(
    herdr_app_bin: &Path,
    state_dir: &Path,
    app_home_override: Option<&Path>,
) -> bool {
    let mut cmd = Command::new(herdr_app_bin);
    cmd.arg("status")
        .env(STATE_DIR_ENV, state_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(dir) = app_home_override {
        cmd.env("HERDR_APP_HOME", dir);
    }
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let out_fut = read_bounded_stream(child.stdout.take(), HERDR_APP_CLOSE_STDIO_LIMIT);
    let wait_and_read = async { tokio::join!(child.wait(), out_fut) };
    let Ok((status_res, stdout)) =
        tokio::time::timeout(HERDR_APP_SHUTDOWN_CLOSE_TIMEOUT, wait_and_read).await
    else {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return false;
    };
    let Ok(status) = status_res else {
        return false;
    };
    if !status.success() {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice::<serde_json::Value>(&stdout)
    else {
        return false;
    };
    if map.contains_key("error") {
        return false;
    }
    let Some(overlays) = map.get("overlays").and_then(serde_json::Value::as_array) else {
        return false;
    };
    !overlays
        .iter()
        .any(|entry| matches!(entry.as_str(), Some("herdr-veil" | HERDR_VEIL_OVERLAY_ID)))
}

async fn old_host_exited_for_outcome(host_evidence: Option<&HostExitEvidence>) -> bool {
    match host_evidence {
        Some(HostExitEvidence::PeerProcess(peer)) => peer.has_exited(),
        Some(HostExitEvidence::SocketFingerprint(fp)) => fp.host_exited().await,
        Some(HostExitEvidence::LauncherStatus {
            bin,
            state_dir,
            app_home_override,
        }) => {
            launcher_status_confirms_overlay_absent(bin, state_dir, app_home_override.as_deref())
                .await
        }
        // Preserve pending close whenever no evidence is tied to the peer that received the close.
        None => false,
    }
}

#[derive(Clone, Copy)]
enum HerdrAppTransport<'a> {
    DirectSocket {
        sock_dir: Option<&'a Path>,
    },
    LauncherCli {
        bin: &'a Path,
        state_dir: &'a Path,
        app_home_override: Option<&'a Path>,
    },
}

#[derive(Clone)]
enum OwnedHerdrAppTransport {
    DirectSocket {
        sock_dir: Option<PathBuf>,
    },
    LauncherCli {
        bin: PathBuf,
        state_dir: PathBuf,
        app_home_override: Option<PathBuf>,
    },
}

impl HerdrAppTransport<'_> {
    fn to_owned_transport(self) -> OwnedHerdrAppTransport {
        match self {
            Self::DirectSocket { sock_dir } => OwnedHerdrAppTransport::DirectSocket {
                sock_dir: sock_dir.map(Path::to_path_buf),
            },
            Self::LauncherCli {
                bin,
                state_dir,
                app_home_override,
            } => OwnedHerdrAppTransport::LauncherCli {
                bin: bin.to_path_buf(),
                state_dir: state_dir.to_path_buf(),
                app_home_override: app_home_override.map(Path::to_path_buf),
            },
        }
    }
}

#[derive(Clone, Copy)]
struct HerdrAppTarget<'a> {
    transport: HerdrAppTransport<'a>,
    close_wait_timeout: Duration,
}

impl<'a> HerdrAppTarget<'a> {
    fn from_runtime(runtime: &'a WatchRuntimeConfig) -> Self {
        let transport = if !runtime.explicit_herdr_app_bin
            && runtime.config.herdr_app_bin == Path::new("herdr-app")
        {
            HerdrAppTransport::DirectSocket { sock_dir: None }
        } else {
            HerdrAppTransport::LauncherCli {
                bin: &runtime.config.herdr_app_bin,
                state_dir: &runtime.config.state_dir,
                app_home_override: None,
            }
        };
        Self {
            transport,
            close_wait_timeout: HERDR_APP_CMD_TIMEOUT,
        }
    }
}

/// Closes an open dialog on post-dialog exit paths that can precede a successor request,
/// keeping `pending_close` owned across local timeouts or ambiguous failures.
async fn cleanup_open_dialog_with_timeout(
    app: HerdrAppTarget<'_>,
    pending_close: &mut Option<InFlightOverlayClose>,
) {
    // Any pre-close slot must already be empty before `mod.open`, but drain defensively if present.
    if pending_close.is_none() {
        *pending_close = Some(InFlightOverlayClose::spawn(app));
    }
    let Some(in_flight) = pending_close.as_mut() else {
        return;
    };
    let Ok(outcome) = tokio::time::timeout(app.close_wait_timeout, in_flight.wait_settled()).await
    else {
        return;
    };
    if matches!(
        outcome,
        AckCloseOutcome::Ok | AckCloseOutcome::ConfirmedFailure(_)
    ) {
        *pending_close = None;
    }
}

enum PreCloseOutcome {
    Ready,
    Expired,
    Aborted(Option<bool>),
    Failed(WatchError),
}

async fn await_pre_close_before_handoff<F>(
    app: HerdrAppTarget<'_>,
    pending_close: &mut Option<InFlightOverlayClose>,
    mut shutdown: Pin<&mut F>,
    mut pre_cleared: Option<&mut tokio::sync::watch::Receiver<Option<bool>>>,
    deadline_instant: tokio::time::Instant,
) -> PreCloseOutcome
where
    F: Future<Output = ()>,
{
    loop {
        let is_carried = pending_close.is_some();
        if !is_carried {
            *pending_close = Some(InFlightOverlayClose::spawn(app));
        }
        let wait_deadline = tokio::time::Instant::now() + app.close_wait_timeout;
        let outcome = {
            let Some(in_flight) = pending_close.as_mut() else {
                unreachable!("pending_close populated above");
            };
            tokio::select! {
                biased;
                cleared_val = wait_for_cancel_signal(shutdown.as_mut(), pre_cleared.as_deref_mut()) => {
                    return PreCloseOutcome::Aborted(cleared_val);
                }
                _ = tokio::time::sleep_until(deadline_instant) => {
                    return PreCloseOutcome::Expired;
                }
                _ = tokio::time::sleep_until(wait_deadline) => {
                    return PreCloseOutcome::Failed(WatchError::HerdrAppFailed(
                        "timed out closing herdr-veil overlay".into(),
                    ));
                }
                res = in_flight.wait_settled() => res,
            }
        };
        if deadline_instant
            .saturating_duration_since(tokio::time::Instant::now())
            .is_zero()
        {
            match outcome {
                AckCloseOutcome::Ok | AckCloseOutcome::ConfirmedFailure(_) => {
                    *pending_close = None;
                }
                AckCloseOutcome::AmbiguousFailure { .. } => {}
            }
            return PreCloseOutcome::Expired;
        }
        match outcome {
            AckCloseOutcome::Ok => {
                *pending_close = None;
                if !is_carried {
                    return PreCloseOutcome::Ready;
                }
            }
            AckCloseOutcome::ConfirmedFailure(msg) => {
                *pending_close = None;
                if !is_carried {
                    return PreCloseOutcome::Failed(WatchError::HerdrAppFailed(msg));
                }
            }
            AckCloseOutcome::AmbiguousFailure { msg, host_evidence } => {
                if is_carried {
                    let exited = tokio::select! {
                        biased;
                        cleared_val = wait_for_cancel_signal(shutdown.as_mut(), pre_cleared.as_deref_mut()) => {
                            return PreCloseOutcome::Aborted(cleared_val);
                        }
                        _ = tokio::time::sleep_until(deadline_instant) => {
                            return PreCloseOutcome::Expired;
                        }
                        exited = old_host_exited_for_outcome(host_evidence.as_ref()) => exited,
                    };
                    if deadline_instant
                        .saturating_duration_since(tokio::time::Instant::now())
                        .is_zero()
                    {
                        return PreCloseOutcome::Expired;
                    }
                    if exited {
                        *pending_close = None;
                        continue;
                    }
                }
                return PreCloseOutcome::Failed(WatchError::HerdrAppFailed(msg));
            }
        }
    }
}

async fn open_herdr_app_dialog(app: HerdrAppTarget<'_>) -> Result<(), WatchError> {
    match app.transport {
        HerdrAppTransport::DirectSocket { sock_dir } => {
            let sock_path = resolve_herdr_app_socket_path(sock_dir);
            let cmd_line = format!(
                "{}\n",
                serde_json::json!({
                    "do": "mod.open",
                    "args": { "name": "herdr-veil" }
                })
            );
            let cancel = Arc::new(AtomicBool::new(false));
            match try_direct_control_command(&sock_path, &cmd_line, HERDR_APP_CMD_TIMEOUT, &cancel)
                .await
            {
                DirectSocketResult::NoWindow(detail) => Err(WatchError::HerdrAppFailed(detail)),
                DirectSocketResult::WouldBlock => Err(WatchError::HerdrAppFailed(
                    "mod.open connect would block (accept queue full)".into(),
                )),
                DirectSocketResult::HungUpOrFailed { detail, .. } => {
                    Err(WatchError::HerdrAppFailed(detail))
                }
                DirectSocketResult::Replied { line, .. } => {
                    let val: serde_json::Value =
                        serde_json::from_str(line.trim()).map_err(|err| {
                            WatchError::HerdrAppFailed(format!("mod.open malformed reply: {err}"))
                        })?;
                    if let Some(err_val) = val.get("error") {
                        let msg = err_val
                            .as_str()
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| err_val.to_string());
                        return Err(WatchError::HerdrAppFailed(msg));
                    }
                    Ok(())
                }
            }
        }
        HerdrAppTransport::LauncherCli {
            bin,
            state_dir,
            app_home_override,
        } => {
            let mut cmd = Command::new(bin);
            cmd.args(["do", "mod.open", "--name", "herdr-veil"])
                .env(STATE_DIR_ENV, state_dir)
                .stdin(Stdio::null())
                .kill_on_drop(true);
            if let Some(dir) = app_home_override {
                cmd.env("HERDR_APP_HOME", dir);
            }
            let output = tokio::time::timeout(HERDR_APP_CMD_TIMEOUT, cmd.output())
                .await
                .map_err(|_| {
                    WatchError::HerdrAppFailed("timed out opening herdr-veil overlay".into())
                })?
                .map_err(|err| WatchError::HerdrAppFailed(err.to_string()))?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                return Err(WatchError::HerdrAppFailed(format!(
                    "exit {:?}: {stderr}",
                    output.status.code()
                )));
            }
            Ok(())
        }
    }
}

/// Handles one queued `veil.req=<req_id>` end-to-end (metadata -> HTTP bridge -> dialog -> deliver).
pub async fn handle_veil_request<F>(
    config: &WatchConfig,
    address: &TerminalAddress,
    req_id: &str,
    shutdown: F,
) -> Result<(), WatchError>
where
    F: Future<Output = ()>,
{
    let runtime = WatchRuntimeConfig::from_public_config(config.clone());
    let mut pending_close = None;
    let res = handle_veil_request_inner(
        &runtime,
        address,
        req_id,
        None,
        &mut pending_close,
        shutdown,
    )
    .await;
    if let Some(in_flight) = pending_close {
        in_flight
            .shutdown_drain(HERDR_APP_SHUTDOWN_CLOSE_TIMEOUT)
            .await;
    }
    res
}

#[derive(Default)]
struct RecentReqDeduper {
    seen: HashSet<String>,
    order: VecDeque<String>,
}

impl RecentReqDeduper {
    fn insert_if_new(&mut self, req_id: &str) -> bool {
        if self.seen.contains(req_id) {
            return false;
        }
        if self.order.len() >= MAX_RECENT_REQ_IDS
            && let Some(oldest) = self.order.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(req_id.to_owned());
        self.order.push_back(req_id.to_owned());
        true
    }

    fn release(&mut self, req_id: &str) {
        self.seen.remove(req_id);
    }
}

#[derive(Default)]
struct WatchQueueState {
    queue: VecDeque<(TerminalAddress, String, u8)>,
    active: Option<(
        TerminalAddress,
        String,
        tokio::sync::watch::Sender<Option<bool>>,
    )>,
    deduper: RecentReqDeduper,
    closed: bool,
}

async fn wait_for_cancel_signal<F>(
    shutdown: Pin<&mut F>,
    label_cleared: Option<&mut tokio::sync::watch::Receiver<Option<bool>>>,
) -> Option<bool>
where
    F: Future<Output = ()>,
{
    match label_cleared {
        Some(cleared_rx) => {
            tokio::select! {
                biased;
                _ = shutdown => None,
                res = cleared_rx.wait_for(|v| v.is_some()) => res.ok().and_then(|val| *val),
            }
        }
        None => {
            shutdown.await;
            None
        }
    }
}

async fn finish_aborted_request(
    config: &WatchConfig,
    machine: Option<&str>,
    req_id: &str,
    cleared_val: Option<bool>,
) -> Result<(), WatchError> {
    match cleared_val {
        None => {
            send_remote_cancel(config, machine, req_id, "watch_shutdown").await;
            Err(WatchError::Shutdown)
        }
        Some(true) => {
            send_remote_cancel(config, machine, req_id, "superseded").await;
            Ok(())
        }
        Some(false) => {
            send_remote_cancel(config, machine, req_id, "label_cleared").await;
            Ok(())
        }
    }
}

async fn handle_veil_request_inner<F>(
    runtime: &WatchRuntimeConfig,
    address: &TerminalAddress,
    req_id: &str,
    mut label_cleared: Option<tokio::sync::watch::Receiver<Option<bool>>>,
    pending_close: &mut Option<InFlightOverlayClose>,
    shutdown: F,
) -> Result<(), WatchError>
where
    F: Future<Output = ()>,
{
    let config = &runtime.config;
    if !is_valid_req_id(req_id) {
        return Err(WatchError::Ipc(IpcError::InvalidRequestId));
    }
    let machine = address.machine.as_deref();
    tokio::pin!(shutdown);
    let mut pre_cleared = label_cleared.clone();

    let meta_args = vec!["meta".into(), req_id.to_owned()];
    let meta_bytes = tokio::select! {
        biased;
        cleared_val = wait_for_cancel_signal(shutdown.as_mut(), pre_cleared.as_mut()) => {
            return finish_aborted_request(config, machine, req_id, cleared_val).await;
        }
        res = config.exec_remote_stdout(machine, &meta_args) => res?,
    };
    let meta: RequestMetadata = serde_json::from_slice(&meta_bytes)
        .map_err(|err| WatchError::InvalidMetadata(req_id.to_owned(), err.to_string()))?;
    if meta.req_id != req_id {
        return Err(WatchError::InvalidMetadata(
            req_id.to_owned(),
            "req_id mismatch".into(),
        ));
    }

    let (deadline_ms, initial_remaining) = compute_deadline_and_timeout(&meta);
    let deadline_instant = tokio::time::Instant::now() + initial_remaining;
    if initial_remaining.is_zero() {
        send_remote_timeout(config, machine, req_id).await;
        return Ok(());
    }

    let mut resolved_agent = meta.agent;
    let mut resolved_cwd = meta.cwd;
    if resolved_agent.is_none() || resolved_cwd.is_none() {
        let wire = address.to_wire();
        let (hc_agent, hc_cwd) = tokio::select! {
            biased;
            cleared_val = wait_for_cancel_signal(shutdown.as_mut(), pre_cleared.as_mut()) => {
                return finish_aborted_request(config, machine, req_id, cleared_val).await;
            }
            ctx = config.hc.get_terminal_context(&wire) => ctx,
        };
        if resolved_agent.is_none() {
            resolved_agent = hc_agent;
        }
        if resolved_cwd.is_none() {
            resolved_cwd = hc_cwd;
        }
    }

    // Close any active or loading `mod-herdr-veil` overlay BEFORE publishing `ui-request.json`
    // while keeping ownership of any in-flight `overlay.close` across supersession/expiry so
    // an out-of-order close cannot collide with a subsequent dialog's `mod.open`.
    match await_pre_close_before_handoff(
        HerdrAppTarget::from_runtime(runtime),
        pending_close,
        shutdown.as_mut(),
        pre_cleared.as_mut(),
        deadline_instant,
    )
    .await
    {
        PreCloseOutcome::Ready => {}
        PreCloseOutcome::Expired => {
            send_remote_timeout(config, machine, req_id).await;
            return Ok(());
        }
        PreCloseOutcome::Aborted(cleared_val) => {
            return finish_aborted_request(config, machine, req_id, cleared_val).await;
        }
        PreCloseOutcome::Failed(err) => {
            send_remote_cancel(config, machine, req_id, "herdr_app_unavailable").await;
            return Err(err);
        }
    }

    // Recheck cancellation and single request deadline after pre-close wait before handoff.
    tokio::select! {
        biased;
        cleared_val = wait_for_cancel_signal(shutdown.as_mut(), pre_cleared.as_mut()) => {
            return finish_aborted_request(config, machine, req_id, cleared_val).await;
        }
        _ = std::future::ready(()) => {}
    }
    if deadline_instant
        .saturating_duration_since(tokio::time::Instant::now())
        .is_zero()
    {
        send_remote_timeout(config, machine, req_id).await;
        return Ok(());
    }

    let bridge = EphemeralHttpBridge::bind(req_id).await?;
    let mut descriptor = UiHandoffDescriptor {
        req_id: req_id.to_owned(),
        machine: address.machine.clone(),
        terminal: meta.terminal.or_else(|| Some(address.terminal.clone())),
        purpose: meta.purpose,
        bind_command: meta.bind_command,
        trigger_kind: meta.trigger_kind,
        caller_command: meta.caller_command,
        agent: resolved_agent,
        cwd: resolved_cwd,
        fields: meta.fields,
        bridge_url: bridge.bridge_url(),
        token: Zeroizing::new(bridge.token().to_owned()),
        deadline_ms,
    };

    let mut handoff_guard = HandoffFileGuard::create(&config.state_dir, &descriptor)?;
    descriptor.token.zeroize();

    // Recheck cancellation and deadline immediately before dispatching `mod.open`.
    tokio::select! {
        biased;
        cleared_val = wait_for_cancel_signal(shutdown.as_mut(), pre_cleared.as_mut()) => {
            drop(bridge);
            handoff_guard.remove_now();
            return finish_aborted_request(config, machine, req_id, cleared_val).await;
        }
        _ = std::future::ready(()) => {}
    }
    if deadline_instant
        .saturating_duration_since(tokio::time::Instant::now())
        .is_zero()
    {
        drop(bridge);
        handoff_guard.remove_now();
        send_remote_timeout(config, machine, req_id).await;
        return Ok(());
    }

    if let Err(err) = open_herdr_app_dialog(HerdrAppTarget::from_runtime(runtime)).await {
        drop(bridge);
        handoff_guard.remove_now();
        send_remote_cancel(config, machine, req_id, "herdr_app_unavailable").await;
        return Err(err);
    }

    // Carry the remaining setup deadline into bridge resolution instead of restarting it.
    let remaining_for_bridge =
        deadline_instant.saturating_duration_since(tokio::time::Instant::now());
    // `cleared_state`: None = still active, Some(false) = cleared/aborted, Some(true) = superseded.
    let cleared_state = Arc::new(std::sync::Mutex::new(None::<bool>));
    let cleared_state_w = cleared_state.clone();
    let resolution_res = bridge
        .wait_for_resolution_with_deferred_submit_ack(remaining_for_bridge, async move {
            let cleared_val = wait_for_cancel_signal(shutdown, label_cleared.as_mut()).await;
            *cleared_state_w.lock().unwrap_or_else(|p| p.into_inner()) = cleared_val;
        })
        .await;
    handoff_guard.remove_now();

    match resolution_res {
        Ok((BridgeResolution::Submit { fields }, responder)) => {
            let mut msg = DeliverMessage::Submit {
                req_id: req_id.to_owned(),
                fields,
            };
            let mut payload =
                Zeroizing::new(serde_json::to_vec(&msg).map_err(ProtocolError::from)?);
            msg.zeroize_secrets();
            drop(msg);

            let deliver_args = vec!["deliver".into(), req_id.to_owned()];
            let res = config
                .exec_remote_stdin(machine, &deliver_args, &payload)
                .await;
            payload.zeroize();
            match res {
                Ok(_) => {
                    if let Some(r) = responder {
                        r.send_ok().await;
                    }
                    Ok(())
                }
                Err(err) => {
                    if let Some(r) = responder {
                        r.send_bad_gateway().await;
                    }
                    Err(WatchError::DeliveryFailed(err))
                }
            }
        }
        Ok((BridgeResolution::Cancel { reason }, _)) => {
            send_remote_cancel(config, machine, req_id, &reason).await;
            Ok(())
        }
        Ok((BridgeResolution::Timeout, _)) => {
            cleanup_open_dialog_with_timeout(HerdrAppTarget::from_runtime(runtime), pending_close)
                .await;
            send_remote_timeout(config, machine, req_id).await;
            Ok(())
        }
        Err(WatchError::Shutdown) => {
            let cleared_val = *cleared_state.lock().unwrap_or_else(|p| p.into_inner());
            if cleared_val.is_none() {
                close_herdr_app_dialog_best_effort(
                    HerdrAppTarget::from_runtime(runtime),
                    HERDR_APP_SHUTDOWN_CLOSE_TIMEOUT,
                )
                .await;
            } else {
                cleanup_open_dialog_with_timeout(
                    HerdrAppTarget::from_runtime(runtime),
                    pending_close,
                )
                .await;
            }
            finish_aborted_request(config, machine, req_id, cleared_val).await
        }
        Err(err) => {
            cleanup_open_dialog_with_timeout(HerdrAppTarget::from_runtime(runtime), pending_close)
                .await;
            send_remote_cancel(config, machine, req_id, "bridge_error").await;
            Err(err)
        }
    }
}

/// Runs the `hc events --json` watcher loop with exponential backoff reconnect and
/// serialized dialog processing until `shutdown` resolves.
pub async fn run_watch_loop<F>(config: WatchConfig, shutdown: F) -> Result<(), WatchError>
where
    F: Future<Output = ()>,
{
    run_watch_loop_with_runtime(WatchRuntimeConfig::from_public_config(config), shutdown).await
}

async fn run_watch_loop_with_runtime<F>(
    runtime: WatchRuntimeConfig,
    shutdown: F,
) -> Result<(), WatchError>
where
    F: Future<Output = ()>,
{
    let config = runtime.config.clone();
    let state = Arc::new(std::sync::Mutex::new(WatchQueueState::default()));
    let notify = Arc::new(tokio::sync::Notify::new());
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let worker_cfg = runtime;
    let worker_state = state.clone();
    let worker_notify = notify.clone();

    let worker = tokio::spawn(async move {
        let mut worker_stop = stop_rx;
        let mut pending_close: Option<InFlightOverlayClose> = None;
        loop {
            let next_job = {
                let mut guard = worker_state.lock().unwrap_or_else(|p| p.into_inner());
                if guard.closed || *worker_stop.borrow() {
                    None
                } else if let Some((addr, req_id, attempt)) = guard.queue.pop_front() {
                    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(None);
                    guard.active = Some((addr.clone(), req_id.clone(), cancel_tx));
                    Some((addr, req_id, attempt, cancel_rx))
                } else {
                    None
                }
            };

            let Some((address, req_id, attempt, cancel_rx)) = next_job else {
                let is_closed = {
                    let guard = worker_state.lock().unwrap_or_else(|p| p.into_inner());
                    guard.closed || *worker_stop.borrow()
                };
                if is_closed {
                    break;
                }
                tokio::select! {
                    _ = worker_stop.wait_for(|v| *v) => break,
                    _ = worker_notify.notified() => continue,
                }
            };

            let mut dialog_stop = worker_stop.clone();
            let res = handle_veil_request_inner(
                &worker_cfg,
                &address,
                &req_id,
                Some(cancel_rx),
                &mut pending_close,
                async move {
                    let _ = dialog_stop.wait_for(|v| *v).await;
                },
            )
            .await;

            let mut schedule_retry = false;
            {
                let mut guard = worker_state.lock().unwrap_or_else(|p| p.into_inner());
                let was_cleared = guard
                    .active
                    .as_ref()
                    .is_some_and(|(_, _, tx)| tx.borrow().is_some());
                guard.active = None;
                // Transient `hc meta` transport failure must allow bounded retry for the same req_id,
                // unless the label was already cleared or replaced while in flight.
                if matches!(res, Err(WatchError::Remote(_))) && !was_cleared {
                    guard.deduper.release(&req_id);
                    schedule_retry = attempt < 1 && !guard.closed;
                }
            }
            if schedule_retry {
                let retry_state = worker_state.clone();
                let retry_notify = worker_notify.clone();
                let retry_addr = address.clone();
                let retry_id = req_id.clone();
                let mut retry_stop = worker_stop.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = retry_stop.wait_for(|v| *v) => {}
                        _ = tokio::time::sleep(Duration::from_millis(300)) => {
                            let mut guard = retry_state.lock().unwrap_or_else(|p| p.into_inner());
                            if !guard.closed && guard.deduper.insert_if_new(&retry_id) {
                                guard.queue.push_back((retry_addr, retry_id, attempt + 1));
                                drop(guard);
                                retry_notify.notify_one();
                            }
                        }
                    }
                });
            }

            if let Err(WatchError::Shutdown) = res {
                break;
            }
            if let Err(err) = res {
                eprintln!("herdr-veil watch: request {req_id} on {address} failed: {err}");
            }
        }
        if let Some(in_flight) = pending_close.take() {
            in_flight
                .shutdown_drain(HERDR_APP_SHUTDOWN_CLOSE_TIMEOUT)
                .await;
        }
    });

    let mut backoff = config.initial_backoff;
    let mut tracker = VeilLabelTracker::new();
    let loop_shutdown = shutdown;
    tokio::pin!(loop_shutdown);

    'outer: loop {
        tracker.reset_seq_for_reconnect();
        let mut cmd = Command::new(config.hc.bin());
        cmd.args(["events", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                eprintln!("herdr-veil watch: failed spawning hc events: {err}");
                tokio::select! {
                    _ = &mut loop_shutdown => break 'outer,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(config.max_backoff);
                continue;
            }
        };

        const MAX_EVENT_LINE_BYTES: usize = 4 * 1024 * 1024;
        let Some(stdout) = child.stdout.take() else {
            break 'outer;
        };
        let mut lines = BufReader::new(stdout);

        loop {
            let line_res = tokio::select! {
                _ = &mut loop_shutdown => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    break 'outer;
                }
                res = ipc::read_bounded_line(&mut lines, MAX_EVENT_LINE_BYTES) => res,
            };

            match line_res {
                Ok(Some(line)) => match parse_hc_event_line(&line) {
                    Ok(Some(event)) => {
                        backoff = config.initial_backoff;
                        let signals = tracker.apply(&event);
                        if !signals.is_empty() {
                            let mut woke = false;
                            let mut superseded_queued = Vec::new();
                            let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
                            for signal in signals {
                                match signal {
                                    VeilSignal::Requested { address, req_id } => {
                                        if guard.deduper.insert_if_new(&req_id) {
                                            guard.queue.push_back((address, req_id, 0));
                                            woke = true;
                                        }
                                    }
                                    VeilSignal::Cleared {
                                        address,
                                        req_id,
                                        replaced,
                                    } => {
                                        let before = guard.queue.len();
                                        guard.queue.retain(|(addr, id, _)| {
                                            !(*addr == address && *id == req_id)
                                        });
                                        if replaced && guard.queue.len() < before {
                                            superseded_queued
                                                .push((address.clone(), req_id.clone()));
                                        }
                                        if let Some((ref act_addr, ref act_id, ref cancel_tx)) =
                                            guard.active
                                            && *act_addr == address
                                            && *act_id == req_id
                                        {
                                            let _ = cancel_tx.send(Some(replaced));
                                        }
                                    }
                                }
                            }
                            drop(guard);
                            for (sup_addr, sup_id) in superseded_queued {
                                let sup_cfg = config.clone();
                                tokio::spawn(async move {
                                    send_remote_cancel(
                                        &sup_cfg,
                                        sup_addr.machine.as_deref(),
                                        &sup_id,
                                        "superseded",
                                    )
                                    .await;
                                });
                            }
                            if woke {
                                notify.notify_one();
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        eprintln!("herdr-veil watch: ignoring malformed event line: {err}");
                    }
                },
                Ok(None) => {
                    let _ = child.wait().await;
                    break;
                }
                Err(err) => {
                    eprintln!("herdr-veil watch: error reading hc events stream: {err}");
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    break;
                }
            }
        }

        tokio::select! {
            _ = &mut loop_shutdown => break 'outer,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(config.max_backoff);
    }

    {
        let mut guard = state.lock().unwrap_or_else(|p| p.into_inner());
        guard.closed = true;
    }
    let _ = stop_tx.send(true);
    notify.notify_waiters();
    let _ = worker.await;
    Ok(())
}

/// CLI entrypoint for `herdr-veil watch`.
pub async fn run_watch() -> ExitCode {
    let runtime = match WatchRuntimeConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("herdr-veil watch: {err}");
            return ExitCode::from(1);
        }
    };

    let (tx, mut rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        wait_for_termination_signal().await;
        let _ = tx.send(true);
    });

    match run_watch_loop_with_runtime(runtime, async move {
        let _ = rx.wait_for(|v| *v).await;
    })
    .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("herdr-veil watch: {err}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::generate_req_id;

    async fn send_raw_http(addr: SocketAddr, req: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8(resp).unwrap();
        let status: u16 = resp_str
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, resp_str)
    }

    fn post_request(path: &str, token: Option<&str>, body: &str) -> String {
        let auth = token
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn constant_time_eq_compares_all_bytes_and_lengths() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn bridge_rejects_bad_auth_bad_req_id_and_closes_after_single_submit() {
        let req_id = generate_req_id().unwrap();
        let other_req = generate_req_id().unwrap();
        let bridge = EphemeralHttpBridge::bind(&req_id).await.unwrap();
        let addr = bridge.local_addr();
        let token = bridge.token().to_owned();

        let waiter =
            tokio::spawn(async move { bridge.wait_for_resolution(Duration::from_secs(5)).await });

        // Wrong method
        let (st_get, _) =
            send_raw_http(addr, "GET /submit HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert_eq!(st_get, 405);

        // Wrong path
        let (st_404, _) = send_raw_http(addr, &post_request("/unknown", Some(&token), "{}")).await;
        assert_eq!(st_404, 404);

        // Missing or wrong Bearer token
        let valid_body = format!(r#"{{"req_id":"{req_id}","fields":{{"password":"secret-1"}}}}"#);
        let (st_no_auth, _) =
            send_raw_http(addr, &post_request("/submit", None, &valid_body)).await;
        assert_eq!(st_no_auth, 401);

        let (st_bad_auth, _) = send_raw_http(
            addr,
            &post_request("/submit", Some("wrong-token"), &valid_body),
        )
        .await;
        assert_eq!(st_bad_auth, 401);

        // Wrong req_id
        let bad_req_body =
            format!(r#"{{"req_id":"{other_req}","fields":{{"password":"secret-1"}}}}"#);
        let (st_bad_req, _) =
            send_raw_http(addr, &post_request("/submit", Some(&token), &bad_req_body)).await;
        assert_eq!(st_bad_req, 400);

        // Valid single-use submit
        let (st_ok, _) =
            send_raw_http(addr, &post_request("/submit", Some(&token), &valid_body)).await;
        assert_eq!(st_ok, 200);

        let resolution = waiter.await.unwrap().unwrap();
        match &resolution {
            BridgeResolution::Submit { fields } => {
                assert_eq!(fields.get("password").map(|v| v.as_str()), Some("secret-1"));
                let dbg = format!("{resolution:?}");
                assert!(!dbg.contains("secret-1"));
            }
            other => panic!("expected Submit, got {other:?}"),
        }

        // Listener must now be closed so a second request fails to connect.
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[tokio::test]
    async fn bridge_handles_cancel_and_timeout() {
        let req_id = generate_req_id().unwrap();
        let bridge = EphemeralHttpBridge::bind(&req_id).await.unwrap();
        let addr = bridge.local_addr();
        let token = bridge.token().to_owned();
        let waiter =
            tokio::spawn(async move { bridge.wait_for_resolution(Duration::from_secs(5)).await });

        let cancel_body = format!(r#"{{"req_id":"{req_id}","reason":"user_cancelled"}}"#);
        let (st_ok, _) =
            send_raw_http(addr, &post_request("/cancel", Some(&token), &cancel_body)).await;
        assert_eq!(st_ok, 200);
        assert_eq!(
            waiter.await.unwrap().unwrap(),
            BridgeResolution::Cancel {
                reason: "user_cancelled".into()
            }
        );
        assert!(TcpStream::connect(addr).await.is_err());

        // Timeout case
        let req_to = generate_req_id().unwrap();
        let bridge_to = EphemeralHttpBridge::bind(&req_to).await.unwrap();
        let addr_to = bridge_to.local_addr();
        let res = bridge_to
            .wait_for_resolution(Duration::from_millis(30))
            .await
            .unwrap();
        assert_eq!(res, BridgeResolution::Timeout);
        assert!(TcpStream::connect(addr_to).await.is_err());
    }

    #[tokio::test]
    async fn bridge_hardens_host_framing_chunk_oom_hol_dos_and_reason() {
        let req_id = generate_req_id().unwrap();
        let bridge = EphemeralHttpBridge::bind(&req_id).await.unwrap();
        let addr = bridge.local_addr();
        let token = bridge.token().to_owned();
        let waiter =
            tokio::spawn(async move { bridge.wait_for_resolution(Duration::from_secs(5)).await });

        // 1. Wrong Host header rejected with 403.
        let bad_host = format!(
            "POST /submit HTTP/1.1\r\nHost: evil.example:{}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
            addr.port()
        );
        let (st_host, _) = send_raw_http(addr, &bad_host).await;
        assert_eq!(st_host, 403);

        // 2. Conflicting Transfer-Encoding + Content-Length rejected with 400.
        let te_cl = format!(
            "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n0\r\n\r\n",
            addr.port()
        );
        let (st_te_cl, _) = send_raw_http(addr, &te_cl).await;
        assert_eq!(st_te_cl, 400);

        // 3. Duplicate Content-Length rejected with 400.
        let dup_cl = format!(
            "POST /submit HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (st_dup, _) = send_raw_http(addr, &dup_cl).await;
        assert_eq!(st_dup, 400);

        // 4. Slow/stalled HoL connection must not block a concurrent valid /cancel.
        let stalled = TcpStream::connect(addr).await.unwrap();
        let evil_reason = format!("---evil\nflag-{}", "a".repeat(200));
        let cancel_body =
            serde_json::json!({ "req_id": req_id, "reason": evil_reason }).to_string();
        let req_port = format!(
            "POST /cancel HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cancel_body}",
            addr.port(),
            cancel_body.len()
        );
        let (st_cancel, _) = send_raw_http(addr, &req_port).await;
        assert_eq!(st_cancel, 200);
        drop(stalled);

        match waiter.await.unwrap().unwrap() {
            BridgeResolution::Cancel { reason } => {
                assert!(!reason.starts_with('-'));
                assert!(!reason.contains('\n'));
                assert!(reason.len() <= 128);
            }
            other => panic!("expected Cancel, got {other:?}"),
        }

        // 5. Large chunked payload with many small chunks + extensions must remain bounded
        // and succeed cleanly within MAX_IPC_MESSAGE_BYTES.
        let req_id2 = generate_req_id().unwrap();
        let bridge2 = EphemeralHttpBridge::bind(&req_id2).await.unwrap();
        let addr2 = bridge2.local_addr();
        let token2 = bridge2.token().to_owned();
        let waiter2 =
            tokio::spawn(async move { bridge2.wait_for_resolution(Duration::from_secs(5)).await });

        let val = "x".repeat(2048);
        let full_json = format!(r#"{{"req_id":"{req_id2}","fields":{{"tok":"{val}"}}}}"#);
        let mut chunked_body = String::new();
        for piece in full_json.as_bytes().chunks(64) {
            chunked_body.push_str(&format!("{:x};ext={}\r\n", piece.len(), "y".repeat(64)));
            chunked_body.push_str(std::str::from_utf8(piece).unwrap());
            chunked_body.push_str("\r\n");
        }
        chunked_body.push_str("0\r\n\r\n");
        let chunk_req = format!(
            "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token2}\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{chunked_body}",
            addr2.port()
        );
        let (st_chunk, _) = send_raw_http(addr2, &chunk_req).await;
        assert_eq!(st_chunk, 200);
        assert!(matches!(
            waiter2.await.unwrap().unwrap(),
            BridgeResolution::Submit { .. }
        ));
    }

    #[test]
    fn compute_deadline_prefers_relative_timeout_secs_over_skewed_expires_at() {
        let req_id = generate_req_id().unwrap();
        let meta = RequestMetadata {
            req_id,
            machine: Some("remote-linux".into()),
            terminal: Some("t1".into()),
            purpose: "Clock skew test".into(),
            fields: vec![crate::protocol::FieldSpec::secret("pw", "Password")],
            bind_command: None,
            trigger_kind: None,
            caller_command: None,
            agent: None,
            cwd: None,
            ttl_secs: 60,
            timeout_secs: Some(120),
            expires_at_ms: 1, // severely skewed far in the past vs UI host clock
        };
        let (deadline_ms, remaining) = compute_deadline_and_timeout(&meta);
        assert_eq!(remaining, Duration::from_secs(120));
        assert!(deadline_ms > current_unix_ms() + 110_000);
    }

    #[tokio::test]
    async fn bridge_returns_409_conflict_on_duplicate_claim() {
        let req_id = generate_req_id().unwrap();
        let bridge = EphemeralHttpBridge::bind(&req_id).await.unwrap();
        let addr = bridge.local_addr();
        let token = bridge.token().to_owned();
        let claimed = Arc::new(AtomicBool::new(false));
        let (stream1, _) = tokio::join!(TcpStream::connect(addr), async {
            let (s, _) = bridge.listener.accept().await.unwrap();
            let claimed_c = claimed.clone();
            let req_c = req_id.clone();
            let tok_c = token.clone();
            tokio::spawn(async move {
                handle_http_connection(s, addr.port(), &req_c, &tok_c, &claimed_c).await
            });
        });
        let body = format!(r#"{{"req_id":"{req_id}","fields":{{"pw":"s1"}}}}"#);
        let req1 = post_request("/submit", Some(&token), &body);
        let mut s1 = stream1.unwrap();
        s1.write_all(req1.as_bytes()).await.unwrap();
        let mut resp1 = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut s1, &mut resp1)
            .await
            .unwrap();
        assert!(resp1.contains("200 OK"));

        let (stream2, _) = tokio::join!(TcpStream::connect(addr), async {
            let (s, _) = bridge.listener.accept().await.unwrap();
            let claimed_c = claimed.clone();
            let req_c = req_id.clone();
            let tok_c = token.clone();
            tokio::spawn(async move {
                handle_http_connection(s, addr.port(), &req_c, &tok_c, &claimed_c).await
            });
        });
        let req2 = post_request("/submit", Some(&token), &body);
        let mut s2 = stream2.unwrap();
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut s2, &mut resp2)
            .await
            .unwrap();
        assert!(resp2.contains("409 Conflict"));
    }

    #[test]
    fn deduper_allows_retry_after_transient_release() {
        let mut d = RecentReqDeduper::default();
        assert!(d.insert_if_new("req_a"));
        assert!(!d.insert_if_new("req_a"));
        d.release("req_a");
        assert!(d.insert_if_new("req_a"));
    }

    #[tokio::test]
    async fn compute_deadline_clamps_extreme_timeout_and_bridge_returns_413_before_claim() {
        let req_id = generate_req_id().unwrap();
        let meta = RequestMetadata {
            req_id: req_id.clone(),
            machine: None,
            terminal: Some("t1".into()),
            purpose: "Clamp test".into(),
            fields: vec![crate::protocol::FieldSpec::secret("pw", "Password")],
            bind_command: None,
            trigger_kind: None,
            caller_command: None,
            agent: None,
            cwd: None,
            ttl_secs: u64::MAX,
            timeout_secs: Some(u64::MAX),
            expires_at_ms: u64::MAX,
        };
        let (_deadline_ms, remaining) = compute_deadline_and_timeout(&meta);
        assert_eq!(remaining, Duration::from_secs(MAX_DIALOG_TIMEOUT_SECS));
        let _ = tokio::time::Instant::now() + remaining;

        // Oversized secret exceeding 512 KiB must fail with 413 without consuming claim flag.
        let bridge = EphemeralHttpBridge::bind(&req_id).await.unwrap();
        let addr = bridge.local_addr();
        let token = bridge.token().to_owned();
        let claimed = Arc::new(AtomicBool::new(false));
        let (stream1, _) = tokio::join!(TcpStream::connect(addr), async {
            let (s, _) = bridge.listener.accept().await.unwrap();
            let claimed_c = claimed.clone();
            let req_c = req_id.clone();
            let tok_c = token.clone();
            tokio::spawn(async move {
                handle_http_connection(s, addr.port(), &req_c, &tok_c, &claimed_c).await
            });
        });
        let huge_val = "A".repeat(MAX_RAW_SECRET_BUNDLE_BYTES + 1024);
        let huge_body = format!(r#"{{"req_id":"{req_id}","fields":{{"pw":"{huge_val}"}}}}"#);
        let req1 = post_request("/submit", Some(&token), &huge_body);
        let mut s1 = stream1.unwrap();
        s1.write_all(req1.as_bytes()).await.unwrap();
        let mut resp1 = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut s1, &mut resp1)
            .await
            .unwrap();
        assert!(resp1.contains("413 Payload Too Large"), "{resp1}");
        assert!(!claimed.load(Ordering::SeqCst));

        // Subsequent normal submit must still succeed with 200 OK.
        let (stream2, _) = tokio::join!(TcpStream::connect(addr), async {
            let (s, _) = bridge.listener.accept().await.unwrap();
            let claimed_c = claimed.clone();
            let req_c = req_id.clone();
            let tok_c = token.clone();
            tokio::spawn(async move {
                handle_http_connection(s, addr.port(), &req_c, &tok_c, &claimed_c).await
            });
        });
        let ok_body = format!(r#"{{"req_id":"{req_id}","fields":{{"pw":"valid_secret"}}}}"#);
        let req2 = post_request("/submit", Some(&token), &ok_body);
        let mut s2 = stream2.unwrap();
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut s2, &mut resp2)
            .await
            .unwrap();
        assert!(resp2.contains("200 OK"), "{resp2}");
    }

    #[tokio::test]
    async fn deferred_submit_ack_returns_502_on_failure_and_200_on_success() {
        // 1. Remote delivery failure -> deferred responder sends HTTP 502 Bad Gateway.
        let req_id_fail = generate_req_id().unwrap();
        let bridge_fail = EphemeralHttpBridge::bind(&req_id_fail).await.unwrap();
        let addr_fail = bridge_fail.local_addr();
        let tok_fail = bridge_fail.token().to_owned();
        let drv_fail = tokio::spawn(async move {
            bridge_fail
                .wait_for_resolution_with_deferred_submit_ack(
                    Duration::from_secs(5),
                    std::future::pending(),
                )
                .await
        });

        let body_fail = format!(r#"{{"req_id":"{req_id_fail}","fields":{{"pw":"topsecret"}}}}"#);
        let req_fail = post_request("/submit", Some(&tok_fail), &body_fail);
        let mut s_fail = TcpStream::connect(addr_fail).await.unwrap();
        s_fail.write_all(req_fail.as_bytes()).await.unwrap();

        let (res_fail, resp_fail_opt) = drv_fail.await.unwrap().unwrap();
        assert!(matches!(res_fail, BridgeResolution::Submit { .. }));
        resp_fail_opt
            .expect("deferred submit responder for 502")
            .send_bad_gateway()
            .await;

        let mut raw_fail = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut s_fail, &mut raw_fail)
            .await
            .unwrap();
        assert!(raw_fail.contains("502 Bad Gateway"), "{raw_fail}");

        // 2. Remote delivery success -> deferred responder sends HTTP 200 OK.
        let req_id_ok = generate_req_id().unwrap();
        let bridge_ok = EphemeralHttpBridge::bind(&req_id_ok).await.unwrap();
        let addr_ok = bridge_ok.local_addr();
        let tok_ok = bridge_ok.token().to_owned();
        let drv_ok = tokio::spawn(async move {
            bridge_ok
                .wait_for_resolution_with_deferred_submit_ack(
                    Duration::from_secs(5),
                    std::future::pending(),
                )
                .await
        });

        let body_ok = format!(r#"{{"req_id":"{req_id_ok}","fields":{{"pw":"topsecret"}}}}"#);
        let req_ok = post_request("/submit", Some(&tok_ok), &body_ok);
        let mut s_ok = TcpStream::connect(addr_ok).await.unwrap();
        s_ok.write_all(req_ok.as_bytes()).await.unwrap();

        let (res_ok, resp_ok_opt) = drv_ok.await.unwrap().unwrap();
        assert!(matches!(res_ok, BridgeResolution::Submit { .. }));
        resp_ok_opt
            .expect("deferred submit responder for 200")
            .send_ok()
            .await;

        let mut raw_ok = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut s_ok, &mut raw_ok)
            .await
            .unwrap();
        assert!(raw_ok.contains("200 OK"), "{raw_ok}");
    }

    #[test]
    fn overlay_close_error_classifier_only_falls_back_on_unsupported_command() {
        assert!(is_unsupported_overlay_close_error(
            br#"{"error":"unknown command \"overlay.close\": see `herdr-app commands`"}"#,
            b""
        ));
        assert!(is_unsupported_overlay_close_error(
            br#"{"error":"overlay.close: unknown argument(s): id; valid arguments: none"}"#,
            b""
        ));
        assert!(!is_unsupported_overlay_close_error(
            br#"{"error":"the window did not answer"}"#,
            b""
        ));
        // Wrapper noise on stderr must not mask a structured JSON window error on stdout.
        assert!(!is_unsupported_overlay_close_error(
            br#"{"error":"the window did not answer"}"#,
            b"wrapper warning: unknown command \"overlay.close\""
        ));
        // App-home paths containing diagnostic words must not match connection errors.
        assert!(!is_unsupported_overlay_close_error(
            b"",
            b"no Herdr window at /tmp/unknown command overlay.close archive/herdr-app.sock: Connection refused"
        ));
        // Extra suffix tokens or unknown arguments other than `id` must be rejected.
        assert!(!is_unsupported_overlay_close_error(
            b"",
            b"error: unknown command overlay.close archive"
        ));
        assert!(!is_unsupported_overlay_close_error(
            br#"{"error":"overlay.close: unknown argument(s): bogus; valid arguments: id"}"#,
            b""
        ));
        assert!(!is_unsupported_overlay_close_error(
            br#"{"error":"overlay.close: unknown argument(s): id, extra; valid arguments: none"}"#,
            b""
        ));
        // Separated substrings across lines must not match as an unsupported-command diagnostic.
        assert!(!is_unsupported_overlay_close_error(
            b"",
            b"wrapper error: unknown command \"other\"\nwhile closing overlay.close"
        ));
        assert!(!is_unsupported_overlay_close_error(
            b"",
            b"no Herdr window at /tmp/herdr-app.sock: Connection refused"
        ));
        assert!(!is_unsupported_overlay_close_error(
            b"",
            b"the window hung up"
        ));

        // Confirmed vs ambiguous rejection classifier checks:
        assert!(is_confirmed_overlay_close_rejection(
            b"",
            b"herdr-app: no Herdr window at /tmp/herdr-app.sock: Connection refused\n"
        ));
        assert!(is_confirmed_overlay_close_rejection(
            br#"{"error":"the window did not answer"}"#,
            b""
        ));
        assert!(!is_confirmed_overlay_close_rejection(
            b"",
            b"the window hung up\n"
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn await_pre_close_retains_ambiguous_close_and_recovers_only_after_settlement() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!("hv-preclose-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let release = root.join("release");
        let calls = root.join("calls.log");
        let app_bin = root.join("fake-herdr-app");
        let script = format!(
            r#"#!/bin/sh
set -eu
printf 'call\n' >> '{calls}'
if [ ! -f '{release}' ]; then
  i=0
  while [ ! -f '{release}' ] && [ "$i" -lt 200 ]; do
    sleep 0.02
    i=$((i + 1))
  done
fi
exit 0
"#,
            calls = calls.display(),
            release = release.display(),
        );
        fs::write(&app_bin, script).unwrap();
        fs::set_permissions(&app_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut pending: Option<InFlightOverlayClose> = None;
        let app_target = |close_wait_timeout| HerdrAppTarget {
            transport: HerdrAppTransport::LauncherCli {
                bin: &app_bin,
                state_dir: &state_dir,
                app_home_override: Some(&root),
            },
            close_wait_timeout,
        };

        // 1. Local 350ms close timeout must fail WITHOUT killing the child or clearing `pending`.
        let shut1 = std::future::pending::<()>();
        tokio::pin!(shut1);
        let out1 = await_pre_close_before_handoff(
            app_target(Duration::from_millis(350)),
            &mut pending,
            shut1.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        match out1 {
            PreCloseOutcome::Failed(err) => assert!(
                err.to_string().contains("timed out closing"),
                "unexpected failure before timeout: {err}"
            ),
            PreCloseOutcome::Ready => panic!("expected Failed(timeout), got Ready"),
            PreCloseOutcome::Expired => panic!("expected Failed(timeout), got Expired"),
            PreCloseOutcome::Aborted(_) => panic!("expected Failed(timeout), got Aborted"),
        }
        assert!(
            pending.is_some(),
            "pending_close must stay owned after timeout"
        );

        // 2. Successor while child is STILL hung also fails and still keeps `pending` owned.
        let shut2 = std::future::pending::<()>();
        tokio::pin!(shut2);
        let out2 = await_pre_close_before_handoff(
            app_target(Duration::from_millis(250)),
            &mut pending,
            shut2.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        match out2 {
            PreCloseOutcome::Failed(err) => assert!(
                err.to_string().contains("timed out closing"),
                "unexpected successor failure: {err}"
            ),
            PreCloseOutcome::Ready => panic!("expected Failed(timeout), got Ready"),
            PreCloseOutcome::Expired => panic!("expected Failed(timeout), got Expired"),
            PreCloseOutcome::Aborted(_) => panic!("expected Failed(timeout), got Aborted"),
        }
        assert!(pending.is_some());
        let calls_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !calls.exists() && std::time::Instant::now() < calls_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 1);

        // 3. Once the hung child settles cleanly, the next request runs a fresh close and succeeds.
        fs::write(&release, "1").unwrap();
        let shut3 = std::future::pending::<()>();
        tokio::pin!(shut3);
        let out3 = await_pre_close_before_handoff(
            app_target(Duration::from_secs(2)),
            &mut pending,
            shut3.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out3, PreCloseOutcome::Ready));
        assert!(pending.is_none());
        assert_eq!(fs::read_to_string(&calls).unwrap().lines().count(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    struct TestChildGuard(Option<std::process::Child>);

    #[cfg(unix)]
    impl Drop for TestChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[cfg(unix)]
    fn spawn_mock_control_host(
        sock_path: &Path,
        mode_file: &Path,
        ready_file: &Path,
    ) -> TestChildGuard {
        let _ = fs::remove_file(ready_file);
        let server_py = r#"
import json, os, socket, sys, time
sock_path, mode_path, ready_path = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    os.unlink(sock_path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
srv.settimeout(0.05)
with open(ready_path, "w") as f:
    f.write("ready\n")
while True:
    try:
        conn, _ = srv.accept()
    except TimeoutError:
        continue
    with conn:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(1024)
            if not chunk:
                break
            data += chunk
        mode = open(mode_path).read().strip() if os.path.exists(mode_path) else "ok"
        if mode == "ok":
            conn.sendall(b'{"ok":true}\n')
        elif mode == "timeout":
            conn.sendall(b'{"error":"the window did not answer"}\n')
        elif mode == "hangup":
            pass
        elif mode == "silent":
            time.sleep(2.0)
        elif mode.startswith("handoff_then_exit:"):
            # Unlink + wait for external/child H2 marker while keeping conn open, then hangup & exit!
            marker = mode.split(":", 1)[1]
            try:
                os.unlink(sock_path)
            except FileNotFoundError:
                pass
            open(marker + ".need_h2", "w").close()
            deadline = time.monotonic() + 5.0
            while not os.path.exists(marker + ".h2_ready") and time.monotonic() < deadline:
                time.sleep(0.01)
            conn.close()
            os._exit(0)
"#;
        let child = std::process::Command::new("python3")
            .args([
                "-c",
                server_py,
                &sock_path.to_string_lossy(),
                &mode_file.to_string_lossy(),
                &ready_file.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock control host");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !ready_file.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            ready_file.exists(),
            "mock control host failed to bind socket"
        );
        TestChildGuard(Some(child))
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn await_pre_close_and_post_cleanup_recover_only_after_old_host_exits() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!("hv-host-recovery-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let sock_path = root.join("herdr-app.sock");
        let mode_file = root.join("mode.txt");
        let ready_file = root.join("ready.txt");

        fs::write(&mode_file, "hangup").unwrap();
        let mut host1 = Some(spawn_mock_control_host(&sock_path, &mode_file, &ready_file));
        let mut pending: Option<InFlightOverlayClose> = None;
        let target = HerdrAppTarget {
            transport: HerdrAppTransport::DirectSocket {
                sock_dir: Some(&root),
            },
            close_wait_timeout: Duration::from_secs(2),
        };

        // 1. Terminal ambiguous failure during pre-close while old host peer H1 is running.
        let shut1 = std::future::pending::<()>();
        tokio::pin!(shut1);
        let out1 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut1.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out1, PreCloseOutcome::Failed(_)));
        assert!(pending.is_some());

        // 2. While H1 is still alive (even after chmod + mode=ok), successor remains blocked.
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&mode_file, "ok").unwrap();
        let shut2 = std::future::pending::<()>();
        tokio::pin!(shut2);
        let out2 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut2.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out2, PreCloseOutcome::Failed(_)));
        assert!(pending.is_some());

        // 3. Once H1 exits and H2 (new PID) binds `herdr-app.sock`, recovery succeeds.
        drop(host1.take());
        let mut host2 = Some(spawn_mock_control_host(&sock_path, &mode_file, &ready_file));
        let shut3 = std::future::pending::<()>();
        tokio::pin!(shut3);
        let out3 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut3.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out3, PreCloseOutcome::Ready));
        assert!(pending.is_none());

        // 4. Post-dialog cleanup retaining an ambiguous close ("hangup") blocks until H2 exits
        //    and H3 starts.
        fs::write(&mode_file, "hangup").unwrap();
        cleanup_open_dialog_with_timeout(target, &mut pending).await;
        assert!(pending.is_some());

        fs::write(&mode_file, "ok").unwrap();
        let shut4 = std::future::pending::<()>();
        tokio::pin!(shut4);
        let out4 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut4.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out4, PreCloseOutcome::Failed(_)));

        drop(host2.take());
        let _host3 = spawn_mock_control_host(&sock_path, &mode_file, &ready_file);
        let shut5 = std::future::pending::<()>();
        tokio::pin!(shut5);
        let out5 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut5.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out5, PreCloseOutcome::Ready));
        assert!(pending.is_none());

        // 5. A structured GUI watchdog reply (`{"error":"the window did not answer"}`) is a
        //    confirmed rejection from the live server: it does NOT stay sticky, so the next
        //    request recovers on the SAME still-running host `_host3` without restarting it.
        fs::write(&mode_file, "timeout").unwrap();
        let shut6 = std::future::pending::<()>();
        tokio::pin!(shut6);
        let out6 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut6.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out6, PreCloseOutcome::Failed(_)));
        assert!(pending.is_none());

        fs::write(&mode_file, "ok").unwrap();
        let shut7 = std::future::pending::<()>();
        tokio::pin!(shut7);
        let out7 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut7.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(
            matches!(out7, PreCloseOutcome::Ready),
            "confirmed watchdog reply must allow same-host recovery once responsive"
        );
        assert!(pending.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn await_pre_close_probe_honors_request_deadline_and_backlog() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let root = std::env::temp_dir().join(format!("hv-probe-bounds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let app_bin = root.join("fake-herdr-app");
        let script = r#"#!/bin/sh
set -eu
if [ "${1:-}" = "status" ]; then
  sleep 2
  exit 1
fi
echo "the window hung up" >&2
exit 1
"#;
        fs::write(&app_bin, script).unwrap();
        fs::set_permissions(&app_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let empty_sock_home = root.join("no-sock-home");
        fs::create_dir_all(&empty_sock_home).unwrap();
        let no_sock_target = HerdrAppTarget {
            transport: HerdrAppTransport::LauncherCli {
                bin: &app_bin,
                state_dir: &state_dir,
                app_home_override: Some(&empty_sock_home),
            },
            close_wait_timeout: Duration::from_secs(2),
        };
        let mut pending: Option<InFlightOverlayClose> = None;

        // 1. Ambiguous launcher close has no peer-exit evidence, so pending_close stays sticky
        //    rather than calling `status` reachability (even if `status` would return an error).
        let shut1 = std::future::pending::<()>();
        tokio::pin!(shut1);
        let out1 = await_pre_close_before_handoff(
            no_sock_target,
            &mut pending,
            shut1.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out1, PreCloseOutcome::Failed(_)));
        assert!(pending.is_some());

        let shut_sticky = std::future::pending::<()>();
        tokio::pin!(shut_sticky);
        let out_sticky = await_pre_close_before_handoff(
            no_sock_target,
            &mut pending,
            shut_sticky.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out_sticky, PreCloseOutcome::Failed(_)));
        assert!(pending.is_some());

        // 2. Successor with a 250ms request deadline expires cleanly while waiting on a hung
        //    close rather than waiting for the longer close timeout.
        let mut hung_pending: Option<InFlightOverlayClose> = None;
        let hung_bin = root.join("hung-herdr-app");
        fs::write(&hung_bin, "#!/bin/sh\nsleep 2\nexit 0\n").unwrap();
        fs::set_permissions(&hung_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let hung_target = HerdrAppTarget {
            transport: HerdrAppTransport::LauncherCli {
                bin: &hung_bin,
                state_dir: &state_dir,
                app_home_override: Some(&empty_sock_home),
            },
            close_wait_timeout: Duration::from_secs(5),
        };
        let shut2 = std::future::pending::<()>();
        tokio::pin!(shut2);
        let started = std::time::Instant::now();
        let out2 = await_pre_close_before_handoff(
            hung_target,
            &mut hung_pending,
            shut2.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_millis(250),
        )
        .await;
        assert!(matches!(out2, PreCloseOutcome::Expired));
        assert!(started.elapsed() < Duration::from_secs(1));

        // 3. Cancellation signal wins immediately while waiting on the in-flight close.
        let (tx, mut rx) = tokio::sync::watch::channel(None);
        let cancel_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let _ = tx.send(Some(true));
        });
        let shut3 = std::future::pending::<()>();
        tokio::pin!(shut3);
        let out3 = await_pre_close_before_handoff(
            hung_target,
            &mut hung_pending,
            shut3.as_mut(),
            Some(&mut rx),
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out3, PreCloseOutcome::Aborted(Some(true))));
        let _ = cancel_handle.await;

        // 4. Fill the AF_UNIX accept backlog until `WouldBlock`/cap, then verify
        //    `HostSocketFingerprint::host_exited` treats a busy listener as indeterminate (`false`).
        let real_sock = root.join("herdr-app.sock");
        let _unaccepted_real = UnixListener::bind(&real_sock).unwrap();
        let fp_real = HostSocketFingerprint::capture_at_path(real_sock.clone()).unwrap();
        let mut backlog_clients = Vec::new();
        for _ in 0..256 {
            match tokio::time::timeout(
                Duration::from_millis(25),
                tokio::net::UnixStream::connect(&real_sock),
            )
            .await
            {
                Ok(Ok(stream)) => backlog_clients.push(stream),
                Ok(Err(err)) if err.kind() == io::ErrorKind::WouldBlock => break,
                Ok(Err(_)) | Err(_) => break,
            }
        }
        let t0 = std::time::Instant::now();
        assert!(!fp_real.host_exited().await);
        assert!(t0.elapsed() < Duration::from_millis(750));
        drop(backlog_clients);

        // 5. Classifier keeps `WouldBlock` and `PermissionDenied` false across all Unix targets,
        //    accepts `NotFound` everywhere, and accepts `ConnectionRefused` only on Linux (where
        //    a full accept backlog reports `EAGAIN`/`WouldBlock` instead of `ECONNREFUSED`).
        assert!(!unix_probe_connect_proves_exit(Ok(Err(io::Error::from(
            io::ErrorKind::WouldBlock
        )))));
        assert!(!unix_probe_connect_proves_exit(Ok(Err(io::Error::from(
            io::ErrorKind::PermissionDenied
        )))));
        #[cfg(target_os = "linux")]
        assert!(unix_probe_connect_proves_exit(Ok(Err(io::Error::from(
            io::ErrorKind::ConnectionRefused
        )))));
        #[cfg(not(target_os = "linux"))]
        assert!(!unix_probe_connect_proves_exit(Ok(Err(io::Error::from(
            io::ErrorKind::ConnectionRefused
        )))));
        assert!(unix_probe_connect_proves_exit(Ok(Err(io::Error::from(
            io::ErrorKind::NotFound
        )))));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn await_pre_close_reverse_handoff_tracks_peer_not_rebound_host() {
        let root = std::env::temp_dir().join(format!("hv-reverse-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let sock_path = root.join("herdr-app.sock");
        let mode_file = root.join("mode.txt");
        let ready_file = root.join("ready.txt");
        let marker = root.join("handoff");

        // H1 receives A's close, unlinks `herdr-app.sock`, waits for H2 to bind `herdr-app.sock`,
        // and ONLY THEN hangs up A's socket and exits. H2 is already bound BEFORE A's read sees EOF.
        fs::write(
            &mode_file,
            format!("handoff_then_exit:{}", marker.display()),
        )
        .unwrap();
        let mut host1 = Some(spawn_mock_control_host(&sock_path, &mode_file, &ready_file));

        let marker_clone = marker.clone();
        let sock_clone = sock_path.clone();
        let mode_clone = mode_file.clone();
        let ready_h2 = root.join("ready-h2.txt");
        let h2_spawner = std::thread::spawn(move || {
            let need = PathBuf::from(format!("{}.need_h2", marker_clone.display()));
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !need.exists() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(need.exists(), "H1 never unlinked for H2");
            fs::write(&mode_clone, "ok").unwrap();
            let host2 = spawn_mock_control_host(&sock_clone, &mode_clone, &ready_h2);
            fs::write(format!("{}.h2_ready", marker_clone.display()), "1").unwrap();
            host2
        });

        let target = HerdrAppTarget {
            transport: HerdrAppTransport::DirectSocket {
                sock_dir: Some(&root),
            },
            close_wait_timeout: Duration::from_secs(5),
        };
        let mut pending: Option<InFlightOverlayClose> = None;

        // 1. A fails ambiguously when H1 hangs up after H2 is already listening on `herdr-app.sock`.
        let shut1 = std::future::pending::<()>();
        tokio::pin!(shut1);
        let out1 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut1.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out1, PreCloseOutcome::Failed(_)));
        let _host2 = h2_spawner.join().unwrap();
        if let Some(mut h1) = host1.as_mut().and_then(|g| g.0.take()) {
            let status = h1.wait().unwrap();
            assert!(status.success());
        }
        drop(host1.take());

        // 2. Successor sees H1 (the peer on the connection that sent A's close) already exited,
        //    clears `pending`, sends close cleanly to healthy H2, and proceeds immediately.
        let shut2 = std::future::pending::<()>();
        tokio::pin!(shut2);
        let out2 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut2.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(
            matches!(out2, PreCloseOutcome::Ready),
            "healthy replacement H2 must not be blocked by exited peer H1"
        );
        assert!(pending.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_herdr_app_socket_path_uses_std_home_fallback() {
        let override_dir = PathBuf::from("/tmp/custom-app-home");
        assert_eq!(
            resolve_herdr_app_socket_path(Some(&override_dir)),
            override_dir.join("herdr-app.sock")
        );
        // When no override or env override is active, fallback matches `std::env::home_dir()`.
        if std::env::var_os("HERDR_APP_HOME")
            .filter(|v| !v.is_empty())
            .is_none()
            && std::env::var_os("XDG_CONFIG_HOME")
                .filter(|v| !v.is_empty())
                .is_none()
        {
            let expected = std::env::home_dir()
                .unwrap_or_else(|| PathBuf::from("/"))
                .join(".config")
                .join("herdr-app")
                .join("herdr-app.sock");
            assert_eq!(resolve_herdr_app_socket_path(None), expected);
        }
    }

    #[test]
    fn direct_socket_classifier_separates_watchdog_reply_from_local_timeout_and_splits_transport() {
        // Structured server watchdog reply is a confirmed rejection (clears sticky slot).
        assert!(matches!(
            classify_control_socket_outcome(DirectSocketResult::Replied {
                line: r#"{"error":"the window did not answer"}"#.into(),
                host_evidence: None,
            }),
            AckCloseOutcome::ConfirmedFailure(_)
        ));
        // Local socket timeout / hangup stays ambiguous (retains sticky slot).
        assert!(matches!(
            classify_control_socket_outcome(DirectSocketResult::HungUpOrFailed {
                detail: "timed out waiting for control socket reply".into(),
                host_evidence: None,
            }),
            AckCloseOutcome::AmbiguousFailure { .. }
        ));
        assert!(matches!(
            classify_control_socket_outcome(DirectSocketResult::NoWindow("missing".into())),
            AckCloseOutcome::ConfirmedFailure(_)
        ));

        let default_cfg = WatchConfig {
            hc: HcClient::from_env(),
            herdr_app_bin: PathBuf::from("herdr-app"),
            remote_veil_bin: None,
            state_dir: PathBuf::from("/tmp/state"),
            initial_backoff: INITIAL_BACKOFF,
            max_backoff: MAX_BACKOFF,
        };
        let default_runtime = WatchRuntimeConfig {
            config: default_cfg.clone(),
            explicit_herdr_app_bin: false,
        };
        assert!(matches!(
            HerdrAppTarget::from_runtime(&default_runtime).transport,
            HerdrAppTransport::DirectSocket { sock_dir: None }
        ));

        let basename_override_runtime = WatchRuntimeConfig {
            config: default_cfg.clone(),
            explicit_herdr_app_bin: true,
        };
        assert!(matches!(
            HerdrAppTarget::from_runtime(&basename_override_runtime).transport,
            HerdrAppTransport::LauncherCli { .. }
        ));

        // Public WatchConfig callers must honor `herdr_app_bin` even when set to `"herdr-app"`.
        let public_default_runtime = WatchRuntimeConfig::from_public_config(default_cfg.clone());
        assert!(matches!(
            HerdrAppTarget::from_runtime(&public_default_runtime).transport,
            HerdrAppTransport::LauncherCli { .. }
        ));
        assert_eq!(
            WatchRuntimeConfig::resolve_app_bin(None),
            (PathBuf::from("herdr-app"), false)
        );
        assert_eq!(
            WatchRuntimeConfig::resolve_app_bin(Some(std::ffi::OsStr::new(""))),
            (PathBuf::from("herdr-app"), false)
        );
        assert_eq!(
            WatchRuntimeConfig::resolve_app_bin(Some(std::ffi::OsStr::new("herdr-app"))),
            (PathBuf::from("herdr-app"), true)
        );

        let launcher_cfg = WatchConfig {
            herdr_app_bin: PathBuf::from("/custom/bin/herdr-launcher"),
            ..default_cfg
        };
        let launcher_runtime = WatchRuntimeConfig::from_public_config(launcher_cfg);
        assert!(matches!(
            HerdrAppTarget::from_runtime(&launcher_runtime).transport,
            HerdrAppTransport::LauncherCli { .. }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn await_pre_close_launcher_ambiguous_close_keeps_guard_until_healthy_replacement() {
        use std::os::unix::fs::PermissionsExt as _;

        let root =
            std::env::temp_dir().join(format!("hv-launcher-recovery-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let state_dir = root.join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let close_mode = root.join("close-mode");
        let status_mode = root.join("status-mode");
        let close_calls = root.join("close-calls.log");
        let app_bin = root.join("fake-herdr-app");
        let script = format!(
            r#"#!/bin/sh
set -eu
if [ "${{1:-}}" = "status" ]; then
  mode=$(cat '{status_mode}' 2>/dev/null || echo clear)
  case "$mode" in
    eacces)
      printf 'herdr-app: no Herdr window at /tmp/x.sock: Permission denied\n' >&2
      exit 1
      ;;
    open)
      printf '{{"zoom":1.0,"overlays":["herdr-veil"]}}\n'
      exit 0
      ;;
    err_json)
      printf '{{"error":"the window did not answer"}}\n'
      exit 0
      ;;
    clear)
      printf '{{"zoom":1.0,"overlays":[]}}\n'
      exit 0
      ;;
    *)
      exit 1
      ;;
  esac
fi
if [ "${{1:-}}" = "do" ] && [ "${{2:-}}" = "overlay.close" ]; then
  printf 'close\n' >> '{close_calls}'
  cmode=$(cat '{close_mode}' 2>/dev/null || echo ok)
  case "$cmode" in
    hung_up)
      printf 'herdr-app: the window hung up\n' >&2
      exit 1
      ;;
    ok)
      printf '{{"ok":true}}\n'
      exit 0
      ;;
    *)
      exit 1
      ;;
  esac
fi
exit 2
"#,
            status_mode = status_mode.display(),
            close_calls = close_calls.display(),
            close_mode = close_mode.display(),
        );
        fs::write(&app_bin, script).unwrap();
        fs::set_permissions(&app_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let target = HerdrAppTarget {
            transport: HerdrAppTransport::LauncherCli {
                bin: &app_bin,
                state_dir: &state_dir,
                app_home_override: Some(&root),
            },
            close_wait_timeout: Duration::from_secs(2),
        };
        let mut pending: Option<InFlightOverlayClose> = None;

        // 1. Ambiguous launcher hangup keeps `pending` owned with LauncherStatus evidence.
        fs::write(&close_mode, "hung_up").unwrap();
        let shut1 = std::future::pending::<()>();
        tokio::pin!(shut1);
        let out1 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut1.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out1, PreCloseOutcome::Failed(_)));
        assert!(pending.is_some());

        // 2. Reachability error, still-open overlay, and JSON status error all keep `pending` intact.
        for smode in ["eacces", "open", "err_json"] {
            fs::write(&status_mode, smode).unwrap();
            let shut = std::future::pending::<()>();
            tokio::pin!(shut);
            let out = await_pre_close_before_handoff(
                target,
                &mut pending,
                shut.as_mut(),
                None,
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await;
            assert!(
                matches!(out, PreCloseOutcome::Failed(_)),
                "status mode {smode} must preserve guard"
            );
            assert!(pending.is_some());
            assert_eq!(fs::read_to_string(&close_calls).unwrap().lines().count(), 1);
        }

        // 3. Once healthy replacement reports overlays=[], guard clears and fresh pre-close succeeds.
        fs::write(&status_mode, "clear").unwrap();
        fs::write(&close_mode, "ok").unwrap();
        let shut3 = std::future::pending::<()>();
        tokio::pin!(shut3);
        let out3 = await_pre_close_before_handoff(
            target,
            &mut pending,
            shut3.as_mut(),
            None,
            tokio::time::Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert!(matches!(out3, PreCloseOutcome::Ready));
        assert!(pending.is_none());
        assert_eq!(fs::read_to_string(&close_calls).unwrap().lines().count(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn direct_socket_exchange_timeout_preserves_peer_identity() {
        let root =
            std::env::temp_dir().join(format!("hv-sock-timeout-peer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let sock_path = root.join("herdr-app.sock");
        let mode_file = root.join("mode.txt");
        let ready_file = root.join("ready.txt");

        fs::write(&mode_file, "silent").unwrap();
        let mut host = Some(spawn_mock_control_host(&sock_path, &mode_file, &ready_file));
        let cancel = Arc::new(AtomicBool::new(false));
        let res = try_direct_control_command(
            &sock_path,
            "{\"do\":\"overlay.close\",\"args\":{\"id\":\"mod-herdr-veil\"}}\n",
            Duration::from_millis(150),
            &cancel,
        )
        .await;
        let peer = match res {
            DirectSocketResult::HungUpOrFailed {
                host_evidence: Some(HostExitEvidence::PeerProcess(peer)),
                ..
            } => peer,
            other => panic!("expected HungUpOrFailed with PeerProcess, got {other:?}"),
        };
        assert!(!peer.has_exited());
        drop(host.take());
        assert!(peer.has_exited());

        let _ = fs::remove_dir_all(&root);
    }
}
