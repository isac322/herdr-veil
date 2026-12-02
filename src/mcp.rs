//! MCP stdio JSON-RPC 2.0 server exposing the `request_secret` tool to coding agents.
//!
//! Coding agents (`agy`, `claude`, `codex`, `omp`) spawn and terminate this process
//! per session. It hosts the session-scoped [`SharedMemoryVault`] and local IPC server
//! (`mcp-<instance_id>.sock` on Unix, `\\.\pipe\herdr-veil-mcp-<instance_id>` on Windows)
//! so `herdr-veil exec --ref <ref_id>` auto-discovers the vault without env propagation.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};

use crate::askpass::{
    DialogRequestOutcome, RequestContext, current_display_cwd, detect_agent_from_env,
    request_dialog_delivery_with_context, wait_for_termination_signal,
};
use crate::ipc::{self, IpcError, VaultIpcServer};
use crate::protocol::{
    DeliverMessage, FieldSpec, ProtocolError, RequestSecretResult, SecretBundle,
    generate_instance_id,
};
use crate::remote::HcClient;
use crate::vault_mem::{
    CommandBinding, DEFAULT_TTL_SECS, MAX_TTL_SECS, SharedMemoryVault, VaultError, effective_ttl,
};

/// Name of the MCP tool exposed to agents.
pub const REQUEST_SECRET_TOOL: &str = "request_secret";

/// Supported MCP JSON-RPC protocol version.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Default UI dialog wait timeout in seconds for `request_secret`.
pub const DEFAULT_DIALOG_TIMEOUT_SECS: u64 = 300;
/// Maximum UI dialog wait timeout in seconds for `request_secret`.
pub const MAX_DIALOG_TIMEOUT_SECS: u64 = 600;

/// Errors raised during MCP server startup or transport I/O.
#[derive(Debug, Error)]
pub enum McpError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Ipc(#[from] IpcError),
    #[error("MCP I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

#[derive(Debug, Deserialize)]
struct RequestSecretArgs {
    purpose: String,
    #[serde(default)]
    fields: Option<Vec<FieldArg>>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    bind_command: Option<Vec<String>>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct FieldArg {
    name: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    masked: Option<bool>,
}

fn tool_definition() -> Value {
    json!({
        "name": REQUEST_SECRET_TOOL,
        "description": "Prompt the user via Herdr.app for ephemeral secrets without exposing values to the model or chat. Never ask for secrets in chat. Returns a single-use, auto-expiring ref_id; run the target command via `herdr-veil exec --ref <ref_id> --env FIELD=VAR -- <cmd> [args...]` (or `--stdin[=FIELD]` / Unix `--fd 3[:FIELD]`). Outputs (stdout/stderr) are automatically redacted for raw, Base64, and URL-encoded forms. Prefer setting `bind_command` when known. For sudo: use `SUDO_ASKPASS=herdr-veil-askpass sudo -A <cmd>` (no MCP call needed) or `herdr-veil exec --ref <ref_id> --stdin -- sudo -S <cmd>`.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "required": ["purpose"],
            "properties": {
                "purpose": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Human-readable reason shown in the Herdr.app prompt dialog."
                },
                "fields": {
                    "type": "array",
                    "minItems": 1,
                    "description": "Optional list of named input fields (defaults to one masked `secret` field).",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["name"],
                        "properties": {
                            "name": { "type": "string", "minLength": 1 },
                            "label": { "type": "string" },
                            "masked": { "type": "boolean", "default": true }
                        }
                    }
                },
                "ttl_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_TTL_SECS,
                    "default": DEFAULT_TTL_SECS,
                    "description": "In-memory TTL in seconds for the returned ref_id (1..=300)."
                },
                "bind_command": {
                    "type": "array",
                    "minItems": 1,
                    "items": { "type": "string" },
                    "description": "Optional exact argv command binding displayed in the dialog and enforced by `herdr-veil exec`."
                },
                "timeout_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_DIALOG_TIMEOUT_SECS,
                    "default": DEFAULT_DIALOG_TIMEOUT_SECS,
                    "description": "Seconds to wait for the user to respond in the dialog (1..=600)."
                }
            }
        }
    })
}

struct ParsedRequestSecret {
    purpose: String,
    fields: Vec<FieldSpec>,
    ttl: Duration,
    binding: Option<CommandBinding>,
    timeout: Duration,
}

fn parse_request_secret_args(raw: Value) -> Result<ParsedRequestSecret, String> {
    let args: RequestSecretArgs =
        serde_json::from_value(raw).map_err(|err| format!("invalid tool arguments: {err}"))?;

    let purpose = args.purpose.trim().to_owned();
    if purpose.is_empty() {
        return Err("`purpose` must not be empty".into());
    }

    let fields = match args.fields {
        None => vec![FieldSpec::secret("secret", "Secret")],
        Some(list) => {
            if list.is_empty() {
                return Err("`fields` must contain at least one field".into());
            }
            let mut seen = HashSet::new();
            let mut out = Vec::with_capacity(list.len());
            for item in list {
                let name = item.name.trim().to_owned();
                if name.is_empty() {
                    return Err("field `name` must not be empty".into());
                }
                if !seen.insert(name.clone()) {
                    return Err(format!("duplicate field `{name}`"));
                }
                let label = item
                    .label
                    .map(|l| l.trim().to_owned())
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| name.clone());
                let masked = item.masked.unwrap_or(true);
                out.push(FieldSpec {
                    name,
                    label,
                    masked,
                });
            }
            out
        }
    };

    let ttl = effective_ttl(args.ttl_secs).map_err(|err| err.to_string())?;
    let binding = match args.bind_command {
        Some(argv) => Some(CommandBinding::new(argv).map_err(|err| err.to_string())?),
        None => None,
    };
    let timeout_secs = match args.timeout_secs {
        None => DEFAULT_DIALOG_TIMEOUT_SECS,
        Some(0) => return Err("`timeout_secs` must be at least 1".into()),
        Some(s) => s.min(MAX_DIALOG_TIMEOUT_SECS),
    };

    Ok(ParsedRequestSecret {
        purpose,
        fields,
        ttl,
        binding,
        timeout: Duration::from_secs(timeout_secs),
    })
}

fn format_cancel_message(reason: &str) -> String {
    if matches!(reason.trim(), "" | "cancelled" | "closed") {
        "Cancelled by user. Stop and wait for the user's next instruction instead of retrying automatically.".to_owned()
    } else {
        reason.to_owned()
    }
}

fn format_tool_result(result: &RequestSecretResult, is_error: bool) -> Value {
    let text = serde_json::to_string(result).unwrap_or_else(|_| {
        r#"{"status":"error","message":"failed to serialize result"}"#.to_owned()
    });
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": result,
        "isError": is_error,
    })
}

struct CancelSignal<'a> {
    flag: &'a std::sync::atomic::AtomicBool,
    rx: &'a tokio::sync::watch::Receiver<bool>,
}

impl CancelSignal<'_> {
    fn is_cancelled(&self) -> bool {
        self.flag.load(std::sync::atomic::Ordering::SeqCst) || *self.rx.borrow()
    }
}

async fn handle_request_secret_for_terminal<F>(
    raw_args: Value,
    runtime_dir: &Path,
    hc: &HcClient,
    terminal: &str,
    vault: &SharedMemoryVault,
    cancel: CancelSignal<'_>,
    shutdown: F,
) -> Result<(Value, Option<String>), (i64, String)>
where
    F: Future<Output = ()>,
{
    let ParsedRequestSecret {
        purpose,
        fields,
        ttl,
        binding,
        timeout,
    } = parse_request_secret_args(raw_args).map_err(|msg| (-32602, msg))?;

    let bind_argv = binding.as_ref().map(|b| b.argv.clone());
    let req_ctx = RequestContext {
        trigger_kind: Some("mcp".to_owned()),
        caller_command: None,
        agent: detect_agent_from_env(),
        cwd: current_display_cwd(),
    };
    let outcome = request_dialog_delivery_with_context(
        runtime_dir,
        hc,
        terminal,
        purpose,
        fields,
        bind_argv.clone(),
        req_ctx,
        ttl.as_secs(),
        timeout,
        shutdown,
    )
    .await;

    match outcome {
        Ok(DialogRequestOutcome::Message(DeliverMessage::Submit { fields, .. })) => {
            let mut bundle = SecretBundle::from_utf8_map(fields);
            if cancel.is_cancelled() {
                bundle.clear();
                let res = RequestSecretResult::Cancelled {
                    message: format_cancel_message("cancelled"),
                };
                return Ok((format_tool_result(&res, true), None));
            }
            let field_names = bundle.field_names();
            match vault.insert_generated(bundle, binding, Some(ttl.as_secs())) {
                Ok((ref_id, applied_ttl)) => {
                    if cancel.is_cancelled() {
                        let _ = vault.revoke(&ref_id);
                        let res = RequestSecretResult::Cancelled {
                            message: format_cancel_message("cancelled"),
                        };
                        return Ok((format_tool_result(&res, true), None));
                    }
                    let created_ref = ref_id.clone();
                    let ok_res = RequestSecretResult::Ok {
                        ref_id,
                        expires_in_secs: applied_ttl.as_secs(),
                        fields: field_names,
                        bound_command: bind_argv,
                    };
                    Ok((format_tool_result(&ok_res, false), Some(created_ref)))
                }
                Err(err) => {
                    let err_res = RequestSecretResult::Error {
                        message: err.to_string(),
                    };
                    Ok((format_tool_result(&err_res, true), None))
                }
            }
        }
        Ok(DialogRequestOutcome::Message(DeliverMessage::Cancel { reason, .. })) => {
            let res = RequestSecretResult::Cancelled {
                message: format_cancel_message(&reason),
            };
            Ok((format_tool_result(&res, true), None))
        }
        Ok(DialogRequestOutcome::Message(DeliverMessage::Timeout { .. }))
        | Ok(DialogRequestOutcome::TimedOut) => {
            let res = RequestSecretResult::Timeout {
                message: "secret request timed out".into(),
            };
            Ok((format_tool_result(&res, true), None))
        }
        Ok(DialogRequestOutcome::Interrupted) => {
            let res = RequestSecretResult::Cancelled {
                message: "mcp server shutting down".into(),
            };
            Ok((format_tool_result(&res, true), None))
        }
        Err(err) => {
            let res = RequestSecretResult::Error {
                message: err.to_string(),
            };
            Ok((format_tool_result(&res, true), None))
        }
    }
}

struct ActiveMcpVault {
    terminal_id: String,
    vault: SharedMemoryVault,
    dialog_lock: Arc<tokio::sync::Mutex<()>>,
    sweeper: tokio::task::JoinHandle<()>,
    srv_stop_tx: tokio::sync::watch::Sender<bool>,
    srv_handle: tokio::task::JoinHandle<Result<(), std::io::Error>>,
}

struct LazyMcpVault {
    state: Arc<tokio::sync::Mutex<Option<Arc<ActiveMcpVault>>>>,
    runtime_dir: PathBuf,
    hc: HcClient,
}

impl LazyMcpVault {
    fn new(runtime_dir: PathBuf, hc: HcClient) -> Self {
        Self {
            state: Arc::new(tokio::sync::Mutex::new(None)),
            runtime_dir,
            hc,
        }
    }

    async fn get_or_init(&self) -> Result<Option<Arc<ActiveMcpVault>>, McpError> {
        let mut guard = self.state.lock().await;
        if let Some(ref existing) = *guard {
            return Ok(Some(existing.clone()));
        }

        // Only cache positive terminal discovery; transient failures remain retryable.
        let maybe_terminal =
            tokio::time::timeout(Duration::from_secs(5), self.hc.resolve_terminal_id())
                .await
                .ok()
                .flatten();
        let Some(terminal_id) = maybe_terminal else {
            return Ok(None);
        };
        let instance_id = generate_instance_id()?;
        let vault = SharedMemoryVault::with_instance_id(&instance_id)?;
        let server = VaultIpcServer::bind(&self.runtime_dir, &instance_id)?;
        let sweeper = vault.spawn_sweeper(Duration::from_secs(5));
        let (srv_stop_tx, mut srv_stop_rx) = tokio::sync::watch::channel(false);
        let vault_for_srv = vault.clone();
        let srv_handle = tokio::spawn(async move {
            server
                .serve(vault_for_srv, async move {
                    let _ = srv_stop_rx.wait_for(|v| *v).await;
                })
                .await
        });

        let active = Arc::new(ActiveMcpVault {
            terminal_id,
            vault,
            dialog_lock: Arc::new(tokio::sync::Mutex::new(())),
            sweeper,
            srv_stop_tx,
            srv_handle,
        });
        *guard = Some(active.clone());
        Ok(Some(active))
    }

    async fn take_active(&self) -> Option<Arc<ActiveMcpVault>> {
        self.state.lock().await.take()
    }
}

async fn read_bounded_line_cancel_safe<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            let out = std::mem::take(buf);
            let s = String::from_utf8(out)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 line"))?;
            return Ok(Some(s));
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len().saturating_add(take) > max_bytes {
                buf.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPC line exceeds maximum size",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            let out = std::mem::take(buf);
            let s = String::from_utf8(out)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 line"))?;
            return Ok(Some(s));
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            buf.clear();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC line exceeds maximum size",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

async fn write_json_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &JsonRpcResponse,
) -> io::Result<()> {
    let serialized = serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization error"}}"#
            .to_owned()
    });
    writer.write_all(serialized.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

fn canonical_json_id(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

/// Runs the MCP stdio server over `reader`/`writer` alongside a session-scoped [`VaultIpcServer`]
/// until `reader` reaches EOF or `shutdown` resolves.
///
/// Outside a `herdr-core` terminal (`hc.resolve_terminal_id()` returning `None`), runs in a
/// no-op mode that completes `initialize` and `ping` cleanly while skipping vault/IPC startup and
/// advertising zero tools so non-Herdr sessions stay silent.
pub async fn run_mcp_io<R, W, F>(
    reader: R,
    mut writer: W,
    runtime_dir: PathBuf,
    hc: HcClient,
    shutdown: F,
) -> Result<(), McpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: Future<Output = ()>,
{
    let lazy_vault = Arc::new(LazyMcpVault::new(runtime_dir.clone(), hc.clone()));

    const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;
    let mut lines = BufReader::new(reader);
    let mut line_buf: Vec<u8> = Vec::new();
    tokio::pin!(shutdown);

    let (resp_tx, mut resp_rx) =
        tokio::sync::mpsc::unbounded_channel::<(String, Option<JsonRpcResponse>)>();
    let mut in_flight: HashMap<
        String,
        (
            tokio::sync::watch::Sender<bool>,
            tokio::task::JoinHandle<()>,
        ),
    > = HashMap::new();

    let loop_res: Result<(), McpError> = loop {
        let next_event = tokio::select! {
            biased;
            _ = &mut shutdown => Ok(None),
            Some((id_key, maybe_resp)) = resp_rx.recv() => {
                in_flight.remove(&id_key);
                if let Some(resp) = maybe_resp
                    && let Err(err) = write_json_response(&mut writer, &resp).await
                {
                    break Err(err.into());
                }
                continue;
            }
            res = read_bounded_line_cancel_safe(&mut lines, &mut line_buf, MAX_MCP_LINE_BYTES) => res.map_err(McpError::Io),
        };

        let line_opt = match next_event {
            Ok(opt) => opt,
            Err(err) => break Err(err),
        };
        let Some(line) = line_opt else {
            break Ok(());
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(req) => req,
            Err(err) => {
                let resp = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}"));
                if let Err(w_err) = write_json_response(&mut writer, &resp).await {
                    break Err(w_err.into());
                }
                continue;
            }
        };

        let Some(id) = req.id else {
            if req.method == "notifications/cancelled"
                && let Some(req_id_val) = req.params.get("requestId")
            {
                let key = canonical_json_id(req_id_val);
                if let Some((cancel_tx, _handle)) = in_flight.get(&key) {
                    let _ = cancel_tx.send(true);
                }
            }
            continue;
        };

        match req.method.as_str() {
            "initialize" => {
                let resp = JsonRpcResponse::ok(
                    id,
                    json!({
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "herdr-veil",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                );
                if let Err(err) = write_json_response(&mut writer, &resp).await {
                    break Err(err.into());
                }
            }
            "ping" => {
                let resp = JsonRpcResponse::ok(id, json!({}));
                if let Err(err) = write_json_response(&mut writer, &resp).await {
                    break Err(err.into());
                }
            }
            "tools/list" => {
                let active = match lazy_vault.get_or_init().await {
                    Ok(a) => a,
                    Err(err) => break Err(err),
                };
                let tools = if active.is_some() {
                    vec![tool_definition()]
                } else {
                    Vec::new()
                };
                let resp = JsonRpcResponse::ok(id, json!({ "tools": tools }));
                if let Err(err) = write_json_response(&mut writer, &resp).await {
                    break Err(err.into());
                }
            }
            "tools/call" => match serde_json::from_value::<ToolCallParams>(req.params) {
                Ok(call) if call.name == REQUEST_SECRET_TOOL => {
                    let id_key = canonical_json_id(&id);
                    if in_flight.contains_key(&id_key) {
                        let resp =
                            JsonRpcResponse::err(id, -32600, "duplicate in-flight request id");
                        if let Err(err) = write_json_response(&mut writer, &resp).await {
                            break Err(err.into());
                        }
                        continue;
                    }

                    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
                    let lazy_c = lazy_vault.clone();
                    let runtime_c = runtime_dir.clone();
                    let hc_c = hc.clone();
                    let tx_c = resp_tx.clone();
                    let id_key_c = id_key.clone();

                    let handle = tokio::spawn(async move {
                        let active_res = tokio::select! {
                            _ = cancel_rx.wait_for(|v| *v) => {
                                let _ = tx_c.send((id_key_c, None));
                                return;
                            }
                            res = lazy_c.get_or_init() => res,
                        };
                        let active_vault = match active_res {
                            Ok(Some(v)) => v,
                            Ok(None) => {
                                let err_res = RequestSecretResult::Error {
                                    message: "unable to determine terminal id (HC_TERMINAL_ID unset and ancestor PID lookup found no hc terminal)".into(),
                                };
                                let resp =
                                    JsonRpcResponse::ok(id, format_tool_result(&err_res, true));
                                let _ = tx_c.send((id_key_c, Some(resp)));
                                return;
                            }
                            Err(err) => {
                                let resp = JsonRpcResponse::err(
                                    id,
                                    -32603,
                                    format!("vault initialization failed: {err}"),
                                );
                                let _ = tx_c.send((id_key_c, Some(resp)));
                                return;
                            }
                        };

                        // Serialize dialog requests on the same terminal so concurrent MCP calls
                        // cannot overwrite or clear one another's `veil.req` label.
                        let _dialog_guard = tokio::select! {
                            _ = cancel_rx.wait_for(|v| *v) => {
                                let _ = tx_c.send((id_key_c, None));
                                return;
                            }
                            g = active_vault.dialog_lock.lock() => g,
                        };

                        let client_cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let cancelled_flag = client_cancelled.clone();
                        let cancel_check = cancel_rx.clone();
                        let mut srv_stop_rx = active_vault.srv_stop_tx.subscribe();
                        let call_res = handle_request_secret_for_terminal(
                            call.arguments,
                            &runtime_c,
                            &hc_c,
                            &active_vault.terminal_id,
                            &active_vault.vault,
                            CancelSignal {
                                flag: &client_cancelled,
                                rx: &cancel_check,
                            },
                            async move {
                                tokio::select! {
                                    _ = cancel_rx.wait_for(|v| *v) => {
                                        cancelled_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                                    }
                                    _ = srv_stop_rx.wait_for(|v| *v) => {}
                                }
                            },
                        )
                        .await;

                        if client_cancelled.load(std::sync::atomic::Ordering::SeqCst)
                            || *cancel_check.borrow()
                        {
                            if let Ok((_, Some(ref_id))) = call_res {
                                let _ = active_vault.vault.revoke(&ref_id);
                            }
                            let _ = tx_c.send((id_key_c, None));
                            return;
                        }
                        let resp = match call_res {
                            Ok((result, _)) => JsonRpcResponse::ok(id, result),
                            Err((code, msg)) => JsonRpcResponse::err(id, code, msg),
                        };
                        let _ = tx_c.send((id_key_c, Some(resp)));
                    });

                    in_flight.insert(id_key, (cancel_tx, handle));
                }
                Ok(call) => {
                    let resp =
                        JsonRpcResponse::err(id, -32602, format!("unknown tool '{}'", call.name));
                    if let Err(err) = write_json_response(&mut writer, &resp).await {
                        break Err(err.into());
                    }
                }
                Err(err) => {
                    let resp = JsonRpcResponse::err(
                        id,
                        -32602,
                        format!("invalid tools/call params: {err}"),
                    );
                    if let Err(err) = write_json_response(&mut writer, &resp).await {
                        break Err(err.into());
                    }
                }
            },
            other => {
                let resp = JsonRpcResponse::err(id, -32601, format!("method not found: {other}"));
                if let Err(err) = write_json_response(&mut writer, &resp).await {
                    break Err(err.into());
                }
            }
        }
    };

    for (cancel_tx, _handle) in in_flight.values() {
        let _ = cancel_tx.send(true);
    }
    let active_opt = lazy_vault.take_active().await;
    if let Some(ref active_arc) = active_opt {
        let _ = active_arc.srv_stop_tx.send(true);
    }
    for (_id_key, (_cancel_tx, mut handle)) in in_flight {
        if tokio::time::timeout(Duration::from_secs(2), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
    let final_active = active_opt.or(lazy_vault.take_active().await);
    if let Some(active_arc) = final_active {
        let _ = active_arc.srv_stop_tx.send(true);
        active_arc.sweeper.abort();
        active_arc.vault.clear();
        if let Ok(active_vault) = Arc::try_unwrap(active_arc) {
            let _ = active_vault.srv_handle.await;
        }
    }

    loop_res
}

/// CLI entrypoint for `herdr-veil mcp`.
pub async fn run_mcp() -> ExitCode {
    let runtime_dir = match ipc::runtime_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("herdr-veil mcp: {err}");
            return ExitCode::from(1);
        }
    };
    let hc = HcClient::from_env();

    match run_mcp_io(
        tokio::io::stdin(),
        tokio::io::stdout(),
        runtime_dir,
        hc,
        wait_for_termination_signal(),
    )
    .await
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("herdr-veil mcp: {err}");
            ExitCode::from(1)
        }
    }
}

pub fn run_stub() -> ExitCode {
    eprintln!("herdr-veil mcp: use async run_mcp()");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_name_matches_spec() {
        assert_eq!(REQUEST_SECRET_TOOL, "request_secret");
    }

    #[test]
    fn request_secret_arg_parser_validates_defaults_and_constraints() {
        let parsed = parse_request_secret_args(json!({ "purpose": "Deploy prod" })).unwrap();
        assert_eq!(parsed.purpose, "Deploy prod");
        assert_eq!(parsed.fields, vec![FieldSpec::secret("secret", "Secret")]);
        assert_eq!(parsed.ttl, Duration::from_secs(DEFAULT_TTL_SECS));
        assert!(parsed.binding.is_none());
        assert_eq!(
            parsed.timeout,
            Duration::from_secs(DEFAULT_DIALOG_TIMEOUT_SECS)
        );

        // Duplicate field names and empty purpose are rejected.
        assert!(parse_request_secret_args(json!({ "purpose": "   " })).is_err());
        assert!(
            parse_request_secret_args(json!({
                "purpose": "test",
                "fields": [{ "name": "a" }, { "name": "a" }]
            }))
            .is_err()
        );
        assert!(
            parse_request_secret_args(json!({
                "purpose": "test",
                "ttl_secs": 0
            }))
            .is_err()
        );
        assert!(
            parse_request_secret_args(json!({
                "purpose": "test",
                "bind_command": []
            }))
            .is_err()
        );
    }

    #[test]
    fn plain_cancel_reason_instructs_agent_to_stop_and_wait() {
        assert!(format_cancel_message("cancelled").contains("Stop and wait"));
        assert!(format_cancel_message("closed").contains("Stop and wait"));
        assert!(format_cancel_message("").contains("Stop and wait"));
        assert_eq!(
            format_cancel_message("herdr_app_unavailable"),
            "herdr_app_unavailable"
        );
    }

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(tag: &str) -> Self {
            let id = crate::protocol::generate_instance_id().unwrap_or_else(|_| "0".into());
            let short = &id[..id.len().min(8)];
            let name = format!("hv-m-{tag}-{}-{short}", std::process::id());
            let path = if cfg!(unix) {
                PathBuf::from(format!("/tmp/{name}"))
            } else {
                std::env::temp_dir().join(name)
            };
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn oversized_mcp_request_line_fails_with_message_too_large() {
        let dir = TestDir::new("oversized");
        let big = vec![b'a'; (1024 * 1024) + 64];
        let mut out = Vec::new();
        let err = run_mcp_io(
            std::io::Cursor::new(big),
            &mut out,
            dir.0.clone(),
            HcClient::new("/nonexistent-hc-bin"),
            std::future::pending(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, McpError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidData),
            "unexpected error variant: {err:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_interrupts_pending_request_secret_promptly_and_cleans_label() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::AsyncWriteExt as _;

        let dir = TestDir::new("shutdown");
        let runtime_dir = dir.0.join("rt");
        let log_path = dir.0.join("hc.log");
        let hc_path = dir.0.join("hc");
        let ppid = crate::os_priv::parent_pid();
        let label_file = dir.0.join("label.txt");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               ls) printf '[{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid}}}]\\n' ;;\n\
               get)\n\
                 cur=\"$(cat '{}' 2>/dev/null || true)\"\n\
                 if [ -n \"$cur\" ]; then\n\
                   printf '{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid},\"labels\":{{\"veil.req\":\"%s\"}}}}\\n' \"$cur\"\n\
                 else\n\
                   printf '{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid},\"labels\":{{}}}}\\n'\n\
                 fi\n\
                 ;;\n\
               label)\n\
                 kv=\"$3\"; val=\"${{kv#*=}}\"\n\
                 if [ -n \"$val\" ]; then printf '%s' \"$val\" > '{}'; else rm -f '{}'; fi\n\
                 exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            log_path.display(),
            label_file.display(),
            label_file.display(),
            label_file.display(),
        );
        std::fs::write(&hc_path, script).unwrap();
        std::fs::set_permissions(&hc_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let (mut stdin_tx, stdin_rx) = tokio::io::duplex(4096);
        let (stdout_tx, _stdout_rx) = tokio::io::duplex(4096);
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let notify_wait = notify.clone();

        let srv_task = tokio::spawn(async move {
            run_mcp_io(
                stdin_rx,
                stdout_tx,
                runtime_dir,
                HcClient::new(hc_path),
                async move { notify_wait.notified().await },
            )
            .await
        });

        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_secret","arguments":{"purpose":"Interrupt test","timeout_secs":120}}}"#;
        stdin_tx.write_all(call.as_bytes()).await.unwrap();
        stdin_tx.write_all(b"\n").await.unwrap();
        stdin_tx.flush().await.unwrap();

        // Wait until mock hc logs `label <term> veil.req=`.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            assert!(
                !srv_task.is_finished(),
                "mcp task exited early before request_secret started"
            );
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            if log.contains("label ") && log.contains("veil.req=") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for veil.req label set; log={log}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let start = tokio::time::Instant::now();
        notify.notify_one();
        let res = tokio::time::timeout(Duration::from_secs(3), srv_task)
            .await
            .expect("shutdown should interrupt pending request_secret promptly")
            .unwrap();
        assert!(res.is_ok(), "unexpected mcp error: {res:?}");
        assert!(start.elapsed() < Duration::from_secs(3));

        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            log.lines().any(|line| line.ends_with("veil.req=")),
            "expected empty veil.req= cleanup in hc log, got:\n{log}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_responds_to_ping_and_initialize_while_request_secret_is_pending_and_handles_cancel()
     {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let dir = TestDir::new("concurrent");
        let runtime_dir = dir.0.join("rt");
        let log_path = dir.0.join("hc.log");
        let hc_path = dir.0.join("hc");
        let ppid = crate::os_priv::parent_pid();
        let label_file = dir.0.join("label.txt");
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               ls) sleep 0.2; printf '[{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid}}}]\\n' ;;\n\
               get)\n\
                 cur=\"$(cat '{}' 2>/dev/null || true)\"\n\
                 if [ -n \"$cur\" ]; then\n\
                   printf '{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid},\"labels\":{{\"veil.req\":\"%s\"}}}}\\n' \"$cur\"\n\
                 else\n\
                   printf '{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid},\"labels\":{{}}}}\\n'\n\
                 fi\n\
                 ;;\n\
               label)\n\
                 kv=\"$3\"; val=\"${{kv#*=}}\"\n\
                 if [ -n \"$val\" ]; then printf '%s' \"$val\" > '{}'; else rm -f '{}'; fi\n\
                 exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            log_path.display(),
            label_file.display(),
            label_file.display(),
            label_file.display(),
        );
        std::fs::write(&hc_path, script).unwrap();
        std::fs::set_permissions(&hc_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let (mut stdin_tx, stdin_rx) = tokio::io::duplex(8192);
        let (stdout_tx, stdout_rx) = tokio::io::duplex(8192);
        let notify = Arc::new(tokio::sync::Notify::new());
        let notify_wait = notify.clone();

        let srv_task = tokio::spawn(async move {
            run_mcp_io(
                stdin_rx,
                stdout_tx,
                runtime_dir,
                HcClient::new(hc_path),
                async move { notify_wait.notified().await },
            )
            .await
        });
        let mut out_lines = tokio::io::BufReader::new(stdout_rx).lines();

        // `initialize` must respond immediately without waiting 200ms on `hc ls`.
        let t_init = std::time::Instant::now();
        stdin_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"initialize\",\"params\":{}}\n")
            .await
            .unwrap();
        stdin_tx.flush().await.unwrap();
        let init_line = tokio::time::timeout(Duration::from_millis(150), out_lines.next_line())
            .await
            .expect("initialize should not block on resolve_terminal_id")
            .unwrap()
            .unwrap();
        assert!(init_line.contains("\"id\":10"));
        assert!(t_init.elapsed() < Duration::from_millis(150));

        // Start pending `tools/call` id=1, wait until `veil.req=` label is set.
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_secret","arguments":{"purpose":"Concurrent test","timeout_secs":120}}}"#;
        stdin_tx.write_all(call.as_bytes()).await.unwrap();
        stdin_tx.write_all(b"\n").await.unwrap();
        stdin_tx.flush().await.unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            if log.contains("label ") && log.contains("veil.req=") {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Send `ping` id=2 while request_secret is blocked; must answer promptly.
        stdin_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        stdin_tx.flush().await.unwrap();
        let ping_line = tokio::time::timeout(Duration::from_millis(300), out_lines.next_line())
            .await
            .expect("ping must respond while request_secret is pending")
            .unwrap()
            .unwrap();
        assert!(ping_line.contains("\"id\":2"));

        // Send `notifications/cancelled` for requestId=1; label must be cleaned up.
        stdin_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n")
            .await
            .unwrap();
        stdin_tx.flush().await.unwrap();

        let clean_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            if log.lines().any(|line| line.ends_with("veil.req=")) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < clean_deadline,
                "notifications/cancelled must clear label; log:\n{log}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        drop(stdin_tx);
        notify.notify_one();
        srv_task.await.unwrap().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_same_terminal_requests_serialize_and_compare_and_clear() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let dir = TestDir::new("serialize_same_term");
        let runtime_dir = dir.0.join("rt");
        let log_path = dir.0.join("hc.log");
        let state_file = dir.0.join("veil_req_label.txt");
        let hc_path = dir.0.join("hc");
        let ppid = crate::os_priv::parent_pid();
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               ls) printf '[{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid}}}]\\n' ;;\n\
               get)\n\
                 cur=\"$(cat '{}' 2>/dev/null || true)\"\n\
                 if [ -n \"$cur\" ]; then\n\
                   printf '{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid},\"labels\":{{\"veil.req\":\"%s\"}}}}\\n' \"$cur\"\n\
                 else\n\
                   printf '{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid},\"labels\":{{}}}}\\n'\n\
                 fi\n\
                 ;;\n\
               label)\n\
                 kv=\"$3\"\n\
                 val=\"${{kv#*=}}\"\n\
                 if [ -n \"$val\" ]; then\n\
                   printf '%s' \"$val\" > '{}'\n\
                 else\n\
                   rm -f '{}'\n\
                 fi\n\
                 exit 0\n\
                 ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            log_path.display(),
            state_file.display(),
            state_file.display(),
            state_file.display(),
        );
        std::fs::write(&hc_path, script).unwrap();
        std::fs::set_permissions(&hc_path, std::fs::Permissions::from_mode(0o700)).unwrap();

        let (mut stdin_tx, stdin_rx) = tokio::io::duplex(8192);
        let (stdout_tx, stdout_rx) = tokio::io::duplex(8192);
        let notify = Arc::new(tokio::sync::Notify::new());
        let notify_wait = notify.clone();

        let rt_c = runtime_dir.clone();
        let srv_task = tokio::spawn(async move {
            run_mcp_io(
                stdin_rx,
                stdout_tx,
                rt_c,
                HcClient::new(hc_path),
                async move { notify_wait.notified().await },
            )
            .await
        });
        let mut out_lines = tokio::io::BufReader::new(stdout_rx).lines();

        // Send two `tools/call request_secret` requests back-to-back on the same terminal.
        let call1 = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_secret","arguments":{"purpose":"First","timeout_secs":30}}}"#;
        let call2 = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"request_secret","arguments":{"purpose":"Second","timeout_secs":30}}}"#;
        stdin_tx
            .write_all(format!("{call1}\n{call2}\n").as_bytes())
            .await
            .unwrap();
        stdin_tx.flush().await.unwrap();

        // Wait until first `req_id` appears in `state_file`.
        let d1 = tokio::time::Instant::now() + Duration::from_secs(3);
        let req1 = loop {
            if let Ok(s) = std::fs::read_to_string(&state_file)
                && !s.trim().is_empty()
            {
                break s.trim().to_owned();
            }
            assert!(tokio::time::Instant::now() < d1);
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        // Give second worker time to queue; `state_file` MUST still hold `req1` without overwrite.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(std::fs::read_to_string(&state_file).unwrap().trim(), req1);

        // Deliver secret for `req1`.
        ipc::send_delivery(
            &runtime_dir,
            &req1,
            &DeliverMessage::Submit {
                req_id: req1.clone(),
                fields: std::collections::BTreeMap::from([(
                    "tok".into(),
                    zeroize::Zeroizing::new("secret-one".into()),
                )]),
            },
        )
        .await
        .unwrap();

        let resp1 = tokio::time::timeout(Duration::from_secs(3), out_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(resp1.contains("\"id\":1") && resp1.contains("ref_"));

        // Second request must now publish its own `req2 != req1`.
        let d2 = tokio::time::Instant::now() + Duration::from_secs(3);
        let req2 = loop {
            if let Ok(s) = std::fs::read_to_string(&state_file) {
                let t = s.trim();
                if !t.is_empty() && t != req1 {
                    break t.to_owned();
                }
            }
            assert!(tokio::time::Instant::now() < d2);
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_ne!(req1, req2);

        ipc::send_delivery(
            &runtime_dir,
            &req2,
            &DeliverMessage::Submit {
                req_id: req2.clone(),
                fields: std::collections::BTreeMap::from([(
                    "tok".into(),
                    zeroize::Zeroizing::new("secret-two".into()),
                )]),
            },
        )
        .await
        .unwrap();

        let resp2 = tokio::time::timeout(Duration::from_secs(3), out_lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(resp2.contains("\"id\":2") && resp2.contains("ref_"));

        drop(stdin_tx);
        notify.notify_one();
        srv_task.await.unwrap().unwrap();
    }
}
