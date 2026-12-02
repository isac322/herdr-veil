//! MCP stdio JSON-RPC 2.0 server exposing the `request_secret` tool to coding agents.
//!
//! Coding agents (`agy`, `claude`, `codex`, `omp`) spawn and terminate this process
//! per session. It hosts the session-scoped [`SharedMemoryVault`] and local IPC server
//! (`mcp-<instance_id>.sock` on Unix, `\\.\pipe\herdr-veil-mcp-<instance_id>` on Windows)
//! so `herdr-veil exec --ref <ref_id>` auto-discovers the vault without env propagation.

use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};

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

async fn handle_request_secret<F>(
    raw_args: Value,
    runtime_dir: &Path,
    hc: &HcClient,
    vault: &SharedMemoryVault,
    shutdown: F,
) -> Result<Value, (i64, String)>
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

    let Some(terminal) = hc.resolve_terminal_id().await else {
        let err_res = RequestSecretResult::Error {
            message: "unable to determine terminal id (HC_TERMINAL_ID unset and ancestor PID lookup found no hc terminal)".into(),
        };
        return Ok(format_tool_result(&err_res, true));
    };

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
        &terminal,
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
            let bundle = SecretBundle::from_utf8_map(fields);
            let field_names = bundle.field_names();
            match vault.insert_generated(bundle, binding, Some(ttl.as_secs())) {
                Ok((ref_id, applied_ttl)) => {
                    let ok_res = RequestSecretResult::Ok {
                        ref_id,
                        expires_in_secs: applied_ttl.as_secs(),
                        fields: field_names,
                        bound_command: bind_argv,
                    };
                    Ok(format_tool_result(&ok_res, false))
                }
                Err(err) => {
                    let err_res = RequestSecretResult::Error {
                        message: err.to_string(),
                    };
                    Ok(format_tool_result(&err_res, true))
                }
            }
        }
        Ok(DialogRequestOutcome::Message(DeliverMessage::Cancel { reason, .. })) => {
            let res = RequestSecretResult::Cancelled {
                message: format_cancel_message(&reason),
            };
            Ok(format_tool_result(&res, true))
        }
        Ok(DialogRequestOutcome::Message(DeliverMessage::Timeout { .. }))
        | Ok(DialogRequestOutcome::TimedOut) => {
            let res = RequestSecretResult::Timeout {
                message: "secret request timed out".into(),
            };
            Ok(format_tool_result(&res, true))
        }
        Ok(DialogRequestOutcome::Interrupted) => {
            let res = RequestSecretResult::Cancelled {
                message: "mcp server shutting down".into(),
            };
            Ok(format_tool_result(&res, true))
        }
        Err(err) => {
            let res = RequestSecretResult::Error {
                message: err.to_string(),
            };
            Ok(format_tool_result(&res, true))
        }
    }
}

struct ActiveMcpVault {
    vault: SharedMemoryVault,
    sweeper: tokio::task::JoinHandle<()>,
    srv_stop_tx: tokio::sync::watch::Sender<bool>,
    srv_handle: tokio::task::JoinHandle<Result<(), std::io::Error>>,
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
    let active = if hc.resolve_terminal_id().await.is_some() {
        let instance_id = generate_instance_id()?;
        let vault = SharedMemoryVault::with_instance_id(&instance_id)?;
        let sweeper = vault.spawn_sweeper(Duration::from_secs(5));

        let server = VaultIpcServer::bind(&runtime_dir, &instance_id)?;
        let (srv_stop_tx, mut srv_stop_rx) = tokio::sync::watch::channel(false);
        let vault_for_srv = vault.clone();
        let srv_handle = tokio::spawn(async move {
            server
                .serve(vault_for_srv, async move {
                    let _ = srv_stop_rx.wait_for(|v| *v).await;
                })
                .await
        });

        Some(ActiveMcpVault {
            vault,
            sweeper,
            srv_stop_tx,
            srv_handle,
        })
    } else {
        None
    };

    const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;
    let mut lines = BufReader::new(reader);
    tokio::pin!(shutdown);

    loop {
        let line_opt = tokio::select! {
            _ = &mut shutdown => None,
            res = ipc::read_bounded_line(&mut lines, MAX_MCP_LINE_BYTES) => res?,
        };
        let Some(line) = line_opt else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(req) => req,
            Err(err) => {
                let resp = JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}"));
                let out = serde_json::to_string(&resp).unwrap_or_default();
                writer.write_all(out.as_bytes()).await?;
                writer.write_all(b"\n").await?;
                writer.flush().await?;
                continue;
            }
        };

        let Some(id) = req.id else {
            // JSON-RPC 2.0 notifications (e.g. `notifications/initialized`) never receive a response.
            continue;
        };

        let response = match req.method.as_str() {
            "initialize" => JsonRpcResponse::ok(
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
            ),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => {
                let tools = if active.is_some() {
                    vec![tool_definition()]
                } else {
                    Vec::new()
                };
                JsonRpcResponse::ok(id, json!({ "tools": tools }))
            }
            "tools/call" => match serde_json::from_value::<ToolCallParams>(req.params) {
                Ok(call) if call.name == REQUEST_SECRET_TOOL => match active.as_ref() {
                    Some(active_vault) => {
                        let mut tool_stop = active_vault.srv_stop_tx.subscribe();
                        let call_fut = handle_request_secret(
                            call.arguments,
                            &runtime_dir,
                            &hc,
                            &active_vault.vault,
                            async move {
                                let _ = tool_stop.wait_for(|v| *v).await;
                            },
                        );
                        tokio::pin!(call_fut);
                        let call_res = tokio::select! {
                            res = &mut call_fut => res,
                            _ = &mut shutdown => {
                                let _ = active_vault.srv_stop_tx.send(true);
                                let _ = tokio::time::timeout(Duration::from_secs(2), &mut call_fut).await;
                                break;
                            }
                        };
                        match call_res {
                            Ok(result) => JsonRpcResponse::ok(id, result),
                            Err((code, msg)) => JsonRpcResponse::err(id, code, msg),
                        }
                    }
                    None => {
                        let err_res = RequestSecretResult::Error {
                            message: "unable to determine terminal id (HC_TERMINAL_ID unset and ancestor PID lookup found no hc terminal)".into(),
                        };
                        JsonRpcResponse::ok(id, format_tool_result(&err_res, true))
                    }
                },
                Ok(call) => {
                    JsonRpcResponse::err(id, -32602, format!("unknown tool '{}'", call.name))
                }
                Err(err) => {
                    JsonRpcResponse::err(id, -32602, format!("invalid tools/call params: {err}"))
                }
            },
            other => JsonRpcResponse::err(id, -32601, format!("method not found: {other}")),
        };

        let serialized = serde_json::to_string(&response).unwrap_or_else(|_| {
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization error"}}"#
                .to_owned()
        });
        writer.write_all(serialized.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }

    if let Some(active_vault) = active {
        let _ = active_vault.srv_stop_tx.send(true);
        let _ = active_vault.srv_handle.await;
        active_vault.sweeper.abort();
        active_vault.vault.clear();
    }
    Ok(())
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
        let script = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               ls) printf '[{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid}}}]\\n' ;;\n\
               get) printf '{{\"address\":\"t1\",\"state\":\"live\",\"pid\":{ppid},\"labels\":{{}}}}\\n' ;;\n\
               *) exit 0 ;;\n\
             esac\n",
            log_path.display()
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
}
