//! Wire protocol types, cryptographic ID/token generators, and non-secret request metadata
//! shared across agent and UI hosts.

use std::collections::BTreeMap;
use std::fmt;
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Prefix for ephemeral request identifiers.
pub const REQ_ID_PREFIX: &str = "req_";
/// Prefix for single-use secret reference handles.
pub const REF_ID_PREFIX: &str = "ref_";
/// Number of random bytes in `req_id` and the random suffix of `ref_id` (128-bit).
pub const ID_RANDOM_BYTES: usize = 16;
/// Number of random bytes in an MCP session `instance_id` (64-bit, 16 hex chars).
pub const INSTANCE_ID_BYTES: usize = 8;
/// Number of random bytes in per-request Bearer tokens (256-bit).
pub const BEARER_TOKEN_BYTES: usize = 32;
/// Maximum total plaintext secret + field-name byte budget accepted per bundle
/// so Base64 + JSON framing always remains below the 1 MiB IPC limit.
pub const MAX_RAW_SECRET_BUNDLE_BYTES: usize = 512 * 1024;

const REDACTED_DEBUG: &str = "[REDACTED]";

/// Errors produced when generating, validating, or encoding protocol messages.
#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("failed to read OS cryptographic randomness: {0}")]
    RandomGenerationFailed(String),
    #[error("invalid request id")]
    InvalidRequestId,
    #[error("invalid ref id")]
    InvalidRefId,
    #[error("invalid secret encoding: {0}")]
    InvalidEncoding(String),
    #[error("protocol serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

fn fill_random_hex(byte_len: usize, prefix: &str) -> Result<Zeroizing<String>, ProtocolError> {
    let mut bytes = Zeroizing::new(vec![0u8; byte_len]);
    getrandom::fill(&mut bytes)
        .map_err(|err| ProtocolError::RandomGenerationFailed(err.to_string()))?;

    let mut out = Zeroizing::new(String::with_capacity(prefix.len() + byte_len * 2));
    out.push_str(prefix);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes.iter() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Generates a new 128-bit random request identifier prefixed with `req_`.
pub fn generate_req_id() -> Result<String, ProtocolError> {
    let mut id = fill_random_hex(ID_RANDOM_BYTES, REQ_ID_PREFIX)?;
    Ok(std::mem::take(&mut *id))
}

/// Generates a 64-bit random MCP session instance identifier (16 lowercase hex chars).
pub fn generate_instance_id() -> Result<String, ProtocolError> {
    let mut id = fill_random_hex(INSTANCE_ID_BYTES, "")?;
    Ok(std::mem::take(&mut *id))
}

/// Validates that `instance_id` is exactly 16 lowercase ASCII hex characters.
pub fn is_valid_instance_id(instance_id: &str) -> bool {
    is_lowercase_hex(instance_id, INSTANCE_ID_BYTES * 2)
}

/// Generates a scoped 128-bit random secret reference handle (`ref_<instance_id>_<32hex>`).
pub fn generate_scoped_ref_id(instance_id: &str) -> Result<String, ProtocolError> {
    if !is_valid_instance_id(instance_id) {
        return Err(ProtocolError::InvalidRefId);
    }
    let prefix = format!("{REF_ID_PREFIX}{instance_id}_");
    let mut id = fill_random_hex(ID_RANDOM_BYTES, &prefix)?;
    Ok(std::mem::take(&mut *id))
}

/// Generates a new random secret reference handle (`ref_<16hex>_<32hex>`).
pub fn generate_ref_id() -> Result<String, ProtocolError> {
    let instance_id = generate_instance_id()?;
    generate_scoped_ref_id(&instance_id)
}

/// Generates a 256-bit random Bearer token for the on-demand loopback HTTP bridge.
pub fn generate_bearer_token() -> Result<Zeroizing<String>, ProtocolError> {
    fill_random_hex(BEARER_TOKEN_BYTES, "")
}

fn is_lowercase_hex(value: &str, hex_len: usize) -> bool {
    value.len() == hex_len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_prefixed_hex(value: &str, prefix: &str, hex_len: usize) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    is_lowercase_hex(rest, hex_len)
}

/// Validates that `req_id` matches `req_` followed by 32 lowercase ASCII hex characters.
pub fn is_valid_req_id(req_id: &str) -> bool {
    is_valid_prefixed_hex(req_id, REQ_ID_PREFIX, ID_RANDOM_BYTES * 2)
}

/// Extracts the 16-hex-char `<instance_id>` from a valid `ref_<instance_id>_<32hex>` handle.
pub fn parse_ref_id_instance(ref_id: &str) -> Option<&str> {
    let rest = ref_id.strip_prefix(REF_ID_PREFIX)?;
    let (instance_id, random_suffix) = rest.split_once('_')?;
    if is_valid_instance_id(instance_id) && is_lowercase_hex(random_suffix, ID_RANDOM_BYTES * 2) {
        Some(instance_id)
    } else {
        None
    }
}

/// Validates that `ref_id` matches `ref_<16hex>_<32hex>`.
pub fn is_valid_ref_id(ref_id: &str) -> bool {
    parse_ref_id_instance(ref_id).is_some()
}

const fn default_masked() -> bool {
    true
}

/// Field descriptor shown in the Herdr.app dialog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_masked")]
    pub masked: bool,
}

impl FieldSpec {
    /// Creates a masked secret field descriptor.
    pub fn secret(name: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            label: label.into(),
            masked: true,
        }
    }

    /// Returns the display label, falling back to `name` when `label` is empty.
    pub fn effective_label(&self) -> &str {
        if self.label.is_empty() {
            &self.name
        } else {
            &self.label
        }
    }
}

/// Non-secret description of an active secret request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestMetadata {
    pub req_id: String,
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub terminal: Option<String>,
    pub purpose: String,
    pub fields: Vec<FieldSpec>,
    #[serde(default)]
    pub bind_command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub expires_at_ms: u64,
}

/// UI-host handoff descriptor read by `mods/herdr-veil/main.js`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiHandoffDescriptor {
    pub req_id: String,
    #[serde(default)]
    pub machine: Option<String>,
    #[serde(default)]
    pub terminal: Option<String>,
    pub purpose: String,
    #[serde(default)]
    pub bind_command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    pub fields: Vec<FieldSpec>,
    pub bridge_url: String,
    pub token: Zeroizing<String>,
    pub deadline_ms: u64,
}

impl fmt::Debug for UiHandoffDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiHandoffDescriptor")
            .field("req_id", &self.req_id)
            .field("machine", &self.machine)
            .field("terminal", &self.terminal)
            .field("purpose", &self.purpose)
            .field("bind_command", &self.bind_command)
            .field("trigger_kind", &self.trigger_kind)
            .field("caller_command", &self.caller_command)
            .field("agent", &self.agent)
            .field("cwd", &self.cwd)
            .field("fields", &self.fields)
            .field("bridge_url", &self.bridge_url)
            .field("token", &REDACTED_DEBUG)
            .field("deadline_ms", &self.deadline_ms)
            .finish()
    }
}

/// Outcome returned to a waiting `askpass` or `ask` caller without secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeliveryOutcome {
    Ok,
    Cancelled,
    Timeout,
    Failed { message: String },
}

/// Request body sent by `mods/herdr-veil/main.js` to `/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelPayload {
    pub req_id: String,
    pub reason: String,
}

/// Model-blind response returned by `request_secret` and `herdr-veil ask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RequestSecretResult {
    Ok {
        ref_id: String,
        expires_in_secs: u64,
        fields: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bound_command: Option<Vec<String>>,
    },
    Cancelled {
        message: String,
    },
    Timeout {
        message: String,
    },
    Error {
        message: String,
    },
}

/// Zeroizing collection of named secret byte values.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretBundle {
    fields: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl SecretBundle {
    /// Creates an empty bundle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a named secret value.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<Vec<u8>>) {
        self.fields
            .insert(name.into(), Zeroizing::new(value.into()));
    }

    /// Converts a map of UTF-8 `Zeroizing<String>` field values into a `SecretBundle`.
    pub fn from_utf8_map(mut map: BTreeMap<String, Zeroizing<String>>) -> Self {
        let mut bundle = Self::new();
        while let Some((name, mut value)) = map.pop_first() {
            let bytes = std::mem::take(&mut *value).into_bytes();
            bundle.insert(name, bytes);
        }
        bundle
    }

    /// Returns the raw secret bytes for `name`, if present.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.fields.get(name).map(|v| v.as_slice())
    }

    /// Returns the number of stored secret fields.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Returns `true` when the bundle contains no secret fields.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Returns the non-secret list of field names in deterministic order.
    pub fn field_names(&self) -> Vec<String> {
        self.fields.keys().cloned().collect()
    }

    /// Iterates over `(field_name, secret_bytes)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.fields.iter().map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    /// Iterates over secret byte slices.
    pub fn values(&self) -> impl Iterator<Item = &[u8]> {
        self.fields.values().map(|v| v.as_slice())
    }

    /// Zeroizes and removes all secret entries.
    pub fn clear(&mut self) {
        self.zeroize();
    }

    /// Returns total bytes across field names and plaintext secret values.
    pub fn total_secret_bytes(&self) -> usize {
        self.fields.iter().fold(0usize, |acc, (k, v)| {
            acc.saturating_add(k.len()).saturating_add(v.len())
        })
    }

    /// Checks whether all injection field requirements can be resolved against this bundle.
    pub fn validate_requirements(&self, reqs: &[FieldRequirement]) -> Result<(), String> {
        for req in reqs {
            match req {
                FieldRequirement::Exact(name) => {
                    if self.get(name).is_none() {
                        return Err(format!("missing secret field '{name}'"));
                    }
                }
                FieldRequirement::SingleOrExact(fallback) => {
                    if self.get(fallback).is_none() && self.len() != 1 {
                        return Err(if self.is_empty() {
                            "missing secret field '<any>'".to_owned()
                        } else {
                            "ambiguous secret field: bundle has multiple fields, specify field name explicitly".to_owned()
                        });
                    }
                }
                FieldRequirement::Single => {
                    if self.len() != 1 {
                        return Err(if self.is_empty() {
                            "missing secret field '<any>'".to_owned()
                        } else {
                            "ambiguous secret field: bundle has multiple fields, specify field name explicitly".to_owned()
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

impl Zeroize for SecretBundle {
    fn zeroize(&mut self) {
        for value in self.fields.values_mut() {
            value.zeroize();
        }
        self.fields.clear();
    }
}

impl Drop for SecretBundle {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SecretBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let field_names: Vec<&str> = self.fields.keys().map(String::as_str).collect();
        f.debug_struct("SecretBundle")
            .field("fields", &field_names)
            .finish()
    }
}

/// Payload piped over stdin from `herdr-veil watch` to `herdr-veil deliver <req_id>`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeliverMessage {
    Submit {
        req_id: String,
        fields: BTreeMap<String, Zeroizing<String>>,
    },
    Cancel {
        req_id: String,
        reason: String,
    },
    Timeout {
        req_id: String,
    },
}

impl DeliverMessage {
    /// Returns the target request identifier carried by this message.
    pub fn req_id(&self) -> &str {
        match self {
            Self::Submit { req_id, .. }
            | Self::Cancel { req_id, .. }
            | Self::Timeout { req_id } => req_id,
        }
    }

    /// Explicitly zeroizes and clears any secret field values held by this message.
    pub fn zeroize_secrets(&mut self) {
        if let Self::Submit { fields, .. } = self {
            for val in fields.values_mut() {
                val.zeroize();
            }
            fields.clear();
        }
    }

    /// Returns total secret + field-name bytes carried by a `Submit` payload.
    pub fn total_secret_bytes(&self) -> usize {
        match self {
            Self::Submit { fields, .. } => fields.iter().fold(0usize, |acc, (k, v)| {
                acc.saturating_add(k.len()).saturating_add(v.len())
            }),
            Self::Cancel { .. } | Self::Timeout { .. } => 0,
        }
    }
}

impl fmt::Debug for DeliverMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Submit { req_id, fields } => {
                let names: Vec<&str> = fields.keys().map(String::as_str).collect();
                f.debug_struct("Submit")
                    .field("req_id", req_id)
                    .field("fields", &names)
                    .finish()
            }
            Self::Cancel { req_id, reason } => f
                .debug_struct("Cancel")
                .field("req_id", req_id)
                .field("reason", reason)
                .finish(),
            Self::Timeout { req_id } => f.debug_struct("Timeout").field("req_id", req_id).finish(),
        }
    }
}

/// Machine-readable error codes returned over local vault IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultErrorCode {
    MissingOrConsumed,
    Expired,
    CommandBindingMismatch,
    InvalidRequest,
    Internal,
}

/// Field resolution requirement pre-checked by the vault before burning a single-use `ref_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "name", rename_all = "snake_case")]
pub enum FieldRequirement {
    Exact(String),
    SingleOrExact(String),
    Single,
}

/// Request sent from `herdr-veil exec` to the session-scoped `mcp` / `ask` vault IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VaultIpcRequest {
    Take {
        ref_id: String,
        invoked_argv: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        required_fields: Vec<FieldRequirement>,
    },
}

/// Response returned from the session-scoped vault IPC to `herdr-veil exec`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VaultIpcResponse {
    Ok {
        fields_b64: BTreeMap<String, Zeroizing<String>>,
    },
    Err {
        code: VaultErrorCode,
        message: String,
    },
}

impl VaultIpcResponse {
    /// Encodes a `SecretBundle` as base64 strings inside a `VaultIpcResponse::Ok`.
    pub fn from_bundle(bundle: &SecretBundle) -> Self {
        let mut fields_b64 = BTreeMap::new();
        for (name, bytes) in bundle.iter() {
            let encoded = Zeroizing::new(BASE64_STANDARD.encode(bytes));
            fields_b64.insert(name.to_owned(), encoded);
        }
        Self::Ok { fields_b64 }
    }

    /// Consumes an `Ok` response and decodes its base64 fields into a `SecretBundle`.
    pub fn into_bundle(self) -> Result<SecretBundle, ProtocolError> {
        match self {
            Self::Ok { mut fields_b64 } => {
                let mut bundle = SecretBundle::new();
                while let Some((name, encoded)) = fields_b64.pop_first() {
                    let mut decoded = Zeroizing::new(
                        BASE64_STANDARD
                            .decode(encoded.as_bytes())
                            .map_err(|err| ProtocolError::InvalidEncoding(err.to_string()))?,
                    );
                    bundle.insert(name, std::mem::take(&mut *decoded));
                }
                Ok(bundle)
            }
            Self::Err { message, .. } => Err(ProtocolError::InvalidEncoding(message)),
        }
    }
}

impl fmt::Debug for VaultIpcResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok { fields_b64 } => {
                let names: Vec<&str> = fields_b64.keys().map(String::as_str).collect();
                f.debug_struct("Ok").field("fields", &names).finish()
            }
            Self::Err { code, message } => f
                .debug_struct("Err")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
}

/// Prints non-secret [`RequestMetadata`] JSON for `req_id` to stdout.
pub fn run_meta(req_id: &str) -> ExitCode {
    if !is_valid_req_id(req_id) {
        eprintln!("herdr-veil meta: invalid req_id '{req_id}'");
        return ExitCode::from(2);
    }

    let meta = match crate::ipc::read_metadata_from_candidates(req_id) {
        Ok(meta) => meta,
        Err(err) => {
            eprintln!("herdr-veil meta: {err}");
            return ExitCode::from(1);
        }
    };

    match serde_json::to_string(&meta) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("herdr-veil meta: failed to serialize metadata: {err}");
            ExitCode::from(1)
        }
    }
}

pub fn run_meta_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil meta: use CLI meta <req_id>");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn metadata_contains_no_secret_fields() {
        let meta = RequestMetadata {
            req_id: "req_0123456789abcdef0123456789abcdef".into(),
            machine: Some("mac-mini".into()),
            terminal: Some("t5j".into()),
            purpose: "Sudo package install".into(),
            fields: vec![FieldSpec::secret("password", "Password")],
            bind_command: Some(vec!["sudo".into(), "-A".into(), "true".into()]),
            trigger_kind: Some("askpass".into()),
            caller_command: Some("sudo -A true".into()),
            agent: Some("Claude Code".into()),
            cwd: Some("~/infra".into()),
            ttl_secs: 60,
            timeout_secs: Some(300),
            expires_at_ms: 1_700_000_060_000,
        };
        assert!(meta.fields[0].masked);
        assert_eq!(meta.ttl_secs, 60);

        let json = serde_json::to_string(&meta).unwrap();
        let parsed: RequestMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, meta);

        // Legacy v1 JSON without optional context fields must still deserialize cleanly.
        let legacy_json = r#"{"req_id":"req_0123456789abcdef0123456789abcdef","machine":null,"terminal":"t1","purpose":"Legacy prompt","fields":[{"name":"secret","label":"Secret","masked":true}],"bind_command":null,"ttl_secs":60,"expires_at_ms":1700000060000}"#;
        let legacy_parsed: RequestMetadata = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy_parsed.trigger_kind, None);
        assert_eq!(legacy_parsed.caller_command, None);
        assert_eq!(legacy_parsed.agent, None);
        assert_eq!(legacy_parsed.cwd, None);
        assert_eq!(legacy_parsed.timeout_secs, None);
    }

    #[test]
    fn generated_ids_and_tokens_have_expected_format_and_uniqueness() {
        let mut seen_req = HashSet::new();
        let mut seen_ref = HashSet::new();
        let mut seen_tok = HashSet::new();

        for _ in 0..32 {
            let req_id = generate_req_id().unwrap();
            let ref_id = generate_ref_id().unwrap();
            let token = generate_bearer_token().unwrap();

            assert!(is_valid_req_id(&req_id));
            assert!(!is_valid_ref_id(&req_id));
            assert_eq!(req_id.len(), 4 + 32);

            assert!(is_valid_ref_id(&ref_id));
            assert!(!is_valid_req_id(&ref_id));
            assert_eq!(ref_id.len(), 4 + 16 + 1 + 32);
            assert!(parse_ref_id_instance(&ref_id).is_some_and(is_valid_instance_id));

            assert_eq!(token.len(), 64);
            assert!(
                token
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );

            assert!(seen_req.insert(req_id));
            assert!(seen_ref.insert(ref_id));
            assert!(seen_tok.insert((*token).clone()));
        }
    }

    #[test]
    fn id_validators_reject_path_traversal_and_malformed_inputs() {
        assert!(!is_valid_req_id(""));
        assert!(!is_valid_req_id("req_../etc/passwd"));
        assert!(!is_valid_req_id("req_0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_valid_req_id("req_0123456789abcdef"));
        assert!(!is_valid_ref_id("ref_0123456789abcdef0123456789abcdeg"));
        assert!(!is_valid_ref_id("ref_0123456789abcdef0123456789abcdef"));
        assert!(!is_valid_ref_id(
            "../ref_0123456789abcdef_0123456789abcdef0123456789abcdef"
        ));
        assert_eq!(
            parse_ref_id_instance("ref_0123456789abcdef_fedcba9876543210fedcba9876543210"),
            Some("0123456789abcdef")
        );
    }

    #[test]
    fn handoff_descriptor_matches_mod_schema_and_redacts_debug() {
        let desc = UiHandoffDescriptor {
            req_id: "req_0123456789abcdef0123456789abcdef".into(),
            machine: Some("build-box".into()),
            terminal: Some("t3".into()),
            purpose: "Authenticate deploy".into(),
            bind_command: Some(vec!["deploy".into(), "--prod".into()]),
            trigger_kind: Some("mcp".into()),
            caller_command: None,
            agent: Some("Codex".into()),
            cwd: Some("/srv/deploy".into()),
            fields: vec![FieldSpec {
                name: "api_token".into(),
                label: "API Token".into(),
                masked: true,
            }],
            bridge_url: "http://127.0.0.1:45123".into(),
            token: Zeroizing::new("super-secret-bearer-token-value".into()),
            deadline_ms: 1_700_000_000_000,
        };

        let dbg = format!("{desc:?}");
        assert!(!dbg.contains("super-secret-bearer-token-value"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("Codex"));
        assert!(dbg.contains("/srv/deploy"));

        let json = serde_json::to_string(&desc).unwrap();
        let parsed: UiHandoffDescriptor = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, desc);
    }

    #[test]
    fn secret_types_never_leak_values_in_debug_and_roundtrip_binary() {
        let mut bundle = SecretBundle::new();
        bundle.insert("token", b"top-secret-token".to_vec());
        bundle.insert("raw_key", vec![0x00, 0xff, 0x10, 0x7f, b'X']);

        let bundle_dbg = format!("{bundle:?}");
        assert!(!bundle_dbg.contains("top-secret-token"));
        assert!(bundle_dbg.contains("token"));
        assert!(bundle_dbg.contains("raw_key"));

        let ipc_resp = VaultIpcResponse::from_bundle(&bundle);
        let resp_dbg = format!("{ipc_resp:?}");
        assert!(!resp_dbg.contains("dG9wLXNlY3JldC10b2tlbg"));
        assert!(!resp_dbg.contains("top-secret-token"));

        let json = serde_json::to_string(&ipc_resp).unwrap();
        let decoded_resp: VaultIpcResponse = serde_json::from_str(&json).unwrap();
        let decoded_bundle = decoded_resp.into_bundle().unwrap();
        assert_eq!(decoded_bundle, bundle);

        let mut submit_fields = BTreeMap::new();
        submit_fields.insert(
            "password".into(),
            Zeroizing::new("hunter2-very-secret".into()),
        );
        let msg = DeliverMessage::Submit {
            req_id: "req_0123456789abcdef0123456789abcdef".into(),
            fields: submit_fields,
        };
        let msg_dbg = format!("{msg:?}");
        assert!(!msg_dbg.contains("hunter2-very-secret"));
        assert!(msg_dbg.contains("password"));

        let msg_json = serde_json::to_string(&msg).unwrap();
        let parsed_msg: DeliverMessage = serde_json::from_str(&msg_json).unwrap();
        assert_eq!(parsed_msg, msg);
    }

    #[test]
    fn outcomes_and_request_secret_results_roundtrip() {
        let result = RequestSecretResult::Ok {
            ref_id: "ref_0123456789abcdef_0123456789abcdef0123456789abcdef".into(),
            expires_in_secs: 60,
            fields: vec!["password".into()],
            bound_command: Some(vec!["sudo".into(), "-S".into()]),
        };
        let json = serde_json::to_string(&result).unwrap();
        let parsed: RequestSecretResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, result);

        let outcome = DeliveryOutcome::Failed {
            message: "ipc closed".into(),
        };
        let outcome_json = serde_json::to_string(&outcome).unwrap();
        let parsed_outcome: DeliveryOutcome = serde_json::from_str(&outcome_json).unwrap();
        assert_eq!(parsed_outcome, outcome);
    }
}
