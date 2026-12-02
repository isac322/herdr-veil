//! Ephemeral, single-use in-memory secret store with TTL and optional command binding.
//!
//! Secrets are never persisted to disk or OS keychains, and agent hosts run zero
//! persistent daemons: `MemoryVault` lives strictly inside the session-scoped
//! `herdr-veil mcp` process (or a short-lived `ask` process).

use std::fmt;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use zeroize::{Zeroize as _, Zeroizing};

use crate::protocol::{
    FieldRequirement, MAX_RAW_SECRET_BUNDLE_BYTES, ProtocolError, SecretBundle, VaultErrorCode,
    generate_ref_id, generate_scoped_ref_id, is_valid_instance_id,
};

/// Minimum allowed TTL in seconds for an unused in-memory `ref_id`.
pub const MIN_TTL_SECS: u64 = 1;

/// Default TTL in seconds for an unused in-memory `ref_id`.
pub const DEFAULT_TTL_SECS: u64 = 60;

/// Maximum allowed TTL in seconds for an unused in-memory `ref_id`.
pub const MAX_TTL_SECS: u64 = 300;

/// Errors returned when inserting into or taking from [`MemoryVault`].
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("missing or already consumed ref_id")]
    MissingOrConsumed,
    #[error("expired ref_id")]
    Expired,
    #[error("command binding mismatch: expected {expected:?}, got {actual:?}")]
    CommandBindingMismatch {
        expected: Vec<String>,
        actual: Vec<String>,
    },
    #[error("secret bundle must contain at least one field")]
    EmptyFields,
    #[error("ttl must be at least {MIN_TTL_SECS} second(s)")]
    InvalidTtl,
    #[error("command binding argv must be non-empty with a non-empty program")]
    InvalidCommandBinding,
    #[error("secret payload exceeds maximum {MAX_RAW_SECRET_BUNDLE_BYTES} byte bundle limit")]
    PayloadTooLarge,
    #[error("{0}")]
    MissingRequiredField(String),
    #[error("failed to generate ref_id: {0}")]
    IdGenerationFailed(#[from] ProtocolError),
}

impl VaultError {
    /// Maps this error to its wire-level [`VaultErrorCode`].
    pub const fn error_code(&self) -> VaultErrorCode {
        match self {
            Self::MissingOrConsumed => VaultErrorCode::MissingOrConsumed,
            Self::Expired => VaultErrorCode::Expired,
            Self::CommandBindingMismatch { .. } => VaultErrorCode::CommandBindingMismatch,
            Self::EmptyFields
            | Self::InvalidTtl
            | Self::InvalidCommandBinding
            | Self::PayloadTooLarge
            | Self::MissingRequiredField(_) => VaultErrorCode::InvalidRequest,
            Self::IdGenerationFailed(_) => VaultErrorCode::Internal,
        }
    }
}

/// Computes the effective TTL duration, capping requested TTLs at [`MAX_TTL_SECS`].
pub fn effective_ttl(requested_secs: Option<u64>) -> Result<Duration, VaultError> {
    match requested_secs {
        None => Ok(Duration::from_secs(DEFAULT_TTL_SECS)),
        Some(0) => Err(VaultError::InvalidTtl),
        Some(secs) => Ok(Duration::from_secs(secs.min(MAX_TTL_SECS))),
    }
}

/// Optional restriction pinning a secret ref to an exact command argv.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandBinding {
    pub argv: Vec<String>,
}

impl CommandBinding {
    /// Validates and constructs a command binding.
    pub fn new(argv: Vec<String>) -> Result<Self, VaultError> {
        if argv.first().is_none_or(String::is_empty) {
            return Err(VaultError::InvalidCommandBinding);
        }
        Ok(Self { argv })
    }

    /// Returns `true` when the invoked command matches the approved binding.
    pub fn matches(&self, invoked: &[String]) -> bool {
        self.argv == invoked
    }
}

/// Single-use in-memory entry holding secret bytes until consumed or expired.
pub struct EphemeralEntry {
    pub fields: SecretBundle,
    pub bind_command: Option<CommandBinding>,
    pub expires_at: Instant,
    pub expires_at_boot_ms: u64,
}

impl EphemeralEntry {
    fn is_expired(&self, now: Instant, boot_now_ms: u64) -> bool {
        now >= self.expires_at || boot_now_ms >= self.expires_at_boot_ms
    }
}

impl fmt::Debug for EphemeralEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralEntry")
            .field("fields", &self.fields)
            .field("bind_command", &self.bind_command)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// In-memory map of `ref_id` -> `EphemeralEntry`.
#[derive(Default)]
pub struct MemoryVault {
    instance_id: Option<String>,
    entries: std::collections::BTreeMap<String, EphemeralEntry>,
}

impl fmt::Debug for MemoryVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.entries.keys().map(String::as_str).collect();
        f.debug_struct("MemoryVault")
            .field("instance_id", &self.instance_id)
            .field("entries_count", &self.entries.len())
            .field("ref_ids", &keys)
            .finish()
    }
}

impl MemoryVault {
    /// Creates an empty vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty vault scoped to `instance_id` so issued `ref_id`s carry it.
    pub fn with_instance_id(instance_id: impl Into<String>) -> Result<Self, VaultError> {
        let instance_id = instance_id.into();
        if !is_valid_instance_id(&instance_id) {
            return Err(VaultError::IdGenerationFailed(ProtocolError::InvalidRefId));
        }
        Ok(Self {
            instance_id: Some(instance_id),
            entries: std::collections::BTreeMap::new(),
        })
    }

    fn next_ref_id(&self) -> Result<String, VaultError> {
        match &self.instance_id {
            Some(inst) => Ok(generate_scoped_ref_id(inst)?),
            None => Ok(generate_ref_id()?),
        }
    }

    /// Inserts a secret bundle under `ref_id` using the current instant.
    pub fn insert(
        &mut self,
        ref_id: String,
        fields: SecretBundle,
        bind_command: Option<CommandBinding>,
        ttl: Duration,
    ) -> Result<Duration, VaultError> {
        self.insert_at(ref_id, fields, bind_command, ttl, Instant::now())
    }

    /// Inserts a secret bundle under `ref_id` relative to `now`, capping TTL at [`MAX_TTL_SECS`].
    pub fn insert_at(
        &mut self,
        ref_id: String,
        fields: SecretBundle,
        bind_command: Option<CommandBinding>,
        ttl: Duration,
        now: Instant,
    ) -> Result<Duration, VaultError> {
        if fields.is_empty() {
            return Err(VaultError::EmptyFields);
        }
        let raw_bytes = fields.total_secret_bytes();
        if raw_bytes > MAX_RAW_SECRET_BUNDLE_BYTES {
            return Err(VaultError::PayloadTooLarge);
        }
        let ipc_resp = crate::protocol::VaultIpcResponse::from_bundle(&fields);
        let mut serialized =
            Zeroizing::new(serde_json::to_vec(&ipc_resp).map_err(|_| VaultError::PayloadTooLarge)?);
        let serialized_len = serialized.len();
        serialized.zeroize();
        drop(ipc_resp);
        if serialized_len > crate::ipc::MAX_IPC_MESSAGE_BYTES {
            return Err(VaultError::PayloadTooLarge);
        }
        if ttl.is_zero() {
            return Err(VaultError::InvalidTtl);
        }
        let capped_ttl = ttl.min(Duration::from_secs(MAX_TTL_SECS));
        let expires_at = now
            .checked_add(capped_ttl)
            .unwrap_or_else(|| now + Duration::from_secs(MAX_TTL_SECS));
        let ttl_ms = u64::try_from(capped_ttl.as_millis()).unwrap_or(MAX_TTL_SECS * 1000);
        let expires_at_boot_ms = crate::os_priv::monotonic_boot_ms().saturating_add(ttl_ms);
        self.entries.insert(
            ref_id,
            EphemeralEntry {
                fields,
                bind_command,
                expires_at,
                expires_at_boot_ms,
            },
        );
        Ok(capped_ttl)
    }

    /// Generates a cryptographic `ref_id` and inserts the entry using the current instant.
    pub fn insert_generated(
        &mut self,
        fields: SecretBundle,
        bind_command: Option<CommandBinding>,
        requested_ttl_secs: Option<u64>,
    ) -> Result<(String, Duration), VaultError> {
        self.insert_generated_at(fields, bind_command, requested_ttl_secs, Instant::now())
    }

    /// Generates a cryptographic `ref_id` and inserts the entry relative to `now`.
    pub fn insert_generated_at(
        &mut self,
        fields: SecretBundle,
        bind_command: Option<CommandBinding>,
        requested_ttl_secs: Option<u64>,
        now: Instant,
    ) -> Result<(String, Duration), VaultError> {
        if fields.is_empty() {
            return Err(VaultError::EmptyFields);
        }
        let ttl = effective_ttl(requested_ttl_secs)?;
        let mut ref_id = self.next_ref_id()?;
        while self.entries.contains_key(&ref_id) {
            ref_id = self.next_ref_id()?;
        }
        let applied_ttl = self.insert_at(ref_id.clone(), fields, bind_command, ttl, now)?;
        Ok((ref_id, applied_ttl))
    }

    /// Atomically removes `ref_id` at `Instant::now()`, enforcing expiration and command binding.
    pub fn take(
        &mut self,
        ref_id: &str,
        invoked_argv: &[String],
    ) -> Result<SecretBundle, VaultError> {
        self.take_with_requirements_at(ref_id, invoked_argv, &[], Instant::now())
    }

    /// Atomically validates `required_fields` and takes `ref_id` at `Instant::now()`,
    /// preserving the entry if only `required_fields` validation fails after binding succeeds.
    pub fn take_with_requirements(
        &mut self,
        ref_id: &str,
        invoked_argv: &[String],
        required_fields: &[FieldRequirement],
    ) -> Result<SecretBundle, VaultError> {
        self.take_with_requirements_at(ref_id, invoked_argv, required_fields, Instant::now())
    }

    /// Atomically removes `ref_id` at `now`, enforcing expiration and optional command binding.
    pub fn take_at(
        &mut self,
        ref_id: &str,
        invoked_argv: &[String],
        now: Instant,
    ) -> Result<SecretBundle, VaultError> {
        self.take_with_requirements_at(ref_id, invoked_argv, &[], now)
    }

    fn take_with_requirements_at(
        &mut self,
        ref_id: &str,
        invoked_argv: &[String],
        required_fields: &[FieldRequirement],
        now: Instant,
    ) -> Result<SecretBundle, VaultError> {
        let Some(mut entry) = self.entries.remove(ref_id) else {
            return Err(VaultError::MissingOrConsumed);
        };
        let boot_now_ms = crate::os_priv::monotonic_boot_ms();
        if entry.is_expired(now, boot_now_ms) {
            entry.fields.clear();
            return Err(VaultError::Expired);
        }
        if let Some(binding) = &entry.bind_command
            && !binding.matches(invoked_argv)
        {
            let expected = binding.argv.clone();
            entry.fields.clear();
            return Err(VaultError::CommandBindingMismatch {
                expected,
                actual: invoked_argv.to_vec(),
            });
        }
        if let Err(err_msg) = entry.fields.validate_requirements(required_fields) {
            self.entries.insert(ref_id.to_owned(), entry);
            return Err(VaultError::MissingRequiredField(err_msg));
        }
        Ok(entry.fields)
    }

    /// Removes and zeroizes any entries expired at or before `Instant::now()`.
    pub fn sweep_expired(&mut self) -> usize {
        self.sweep_expired_at(Instant::now())
    }

    /// Removes and zeroizes any entries expired at or before `now`, returning the count removed.
    pub fn sweep_expired_at(&mut self, now: Instant) -> usize {
        let boot_now_ms = crate::os_priv::monotonic_boot_ms();
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|&(_k, entry)| entry.is_expired(now, boot_now_ms))
            .map(|(k, _entry)| k.clone())
            .collect();
        let count = expired_keys.len();
        for key in expired_keys {
            if let Some(mut entry) = self.entries.remove(&key) {
                entry.fields.clear();
            }
        }
        count
    }

    /// Immediately removes and zeroizes `ref_id` if present.
    pub fn revoke(&mut self, ref_id: &str) -> bool {
        if let Some(mut entry) = self.entries.remove(ref_id) {
            entry.fields.clear();
            true
        } else {
            false
        }
    }

    /// Immediately removes and zeroizes all stored entries.
    pub fn clear(&mut self) {
        while let Some((_k, mut entry)) = self.entries.pop_first() {
            entry.fields.clear();
        }
    }

    /// Returns the number of currently stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no entries are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Thread-safe shared wrapper around [`MemoryVault`] for session-scoped async servers.
#[derive(Debug, Clone, Default)]
pub struct SharedMemoryVault {
    inner: Arc<Mutex<MemoryVault>>,
}

impl SharedMemoryVault {
    /// Creates an empty shared vault.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty shared vault scoped to `instance_id`.
    pub fn with_instance_id(instance_id: impl Into<String>) -> Result<Self, VaultError> {
        Ok(Self {
            inner: Arc::new(Mutex::new(MemoryVault::with_instance_id(instance_id)?)),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryVault> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Generates a cryptographic `ref_id` and inserts a secret bundle.
    pub fn insert_generated(
        &self,
        fields: SecretBundle,
        bind_command: Option<CommandBinding>,
        requested_ttl_secs: Option<u64>,
    ) -> Result<(String, Duration), VaultError> {
        self.lock()
            .insert_generated(fields, bind_command, requested_ttl_secs)
    }

    /// Atomically removes and returns the secret bundle for `ref_id`, enforcing TTL and binding.
    pub fn take(&self, ref_id: &str, invoked_argv: &[String]) -> Result<SecretBundle, VaultError> {
        self.lock().take(ref_id, invoked_argv)
    }

    /// Validates `required_fields` and takes `ref_id`, leaving unused entries intact if field validation fails.
    pub fn take_with_requirements(
        &self,
        ref_id: &str,
        invoked_argv: &[String],
        required_fields: &[FieldRequirement],
    ) -> Result<SecretBundle, VaultError> {
        self.lock()
            .take_with_requirements(ref_id, invoked_argv, required_fields)
    }

    /// Revokes and zeroizes `ref_id` if present.
    pub fn revoke(&self, ref_id: &str) -> bool {
        self.lock().revoke(ref_id)
    }

    /// Sweeps expired entries and returns the number removed.
    pub fn sweep_expired(&self) -> usize {
        self.lock().sweep_expired()
    }

    /// Immediately removes and zeroizes all stored entries.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Returns the number of entries currently in the vault.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Returns `true` when the vault has no entries.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Spawns a periodic background sweeper that stops automatically once all
    /// [`SharedMemoryVault`] clones are dropped.
    pub fn spawn_sweeper(&self, interval: Duration) -> JoinHandle<()> {
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick so sweeping waits one interval.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(arc) = weak.upgrade() else {
                    break;
                };
                let mut guard = arc.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.sweep_expired();
            }
        })
    }
}

/// Parses `--field NAME[:plain|masked]` into a [`crate::protocol::FieldSpec`].
pub fn parse_field_spec(raw: &str) -> Result<crate::protocol::FieldSpec, String> {
    let (name_part, masked) = match raw.split_once(':') {
        Some((name, "plain")) => (name, false),
        Some((name, "masked")) => (name, true),
        Some((_name, mode)) => {
            return Err(format!(
                "invalid field mode '{mode}' in '{raw}': expected 'plain' or 'masked'"
            ));
        }
        None => (raw, true),
    };
    let name = name_part.trim();
    if name.is_empty() {
        return Err(format!("field name must not be empty in '{raw}'"));
    }
    Ok(crate::protocol::FieldSpec {
        name: name.to_owned(),
        label: name.to_owned(),
        masked,
    })
}

/// Runs standalone `herdr-veil ask` (single-process dialog -> child exec -> zeroize).
pub async fn run_ask(
    purpose: String,
    fields: Vec<crate::protocol::FieldSpec>,
    ttl_secs: Option<u64>,
    timeout_secs: Option<u64>,
    spec: crate::exec_wrap::ExecSpec,
) -> ExitCode {
    use crate::askpass::{
        DialogRequestOutcome, RequestContext, current_display_cwd, detect_agent_from_env,
        request_dialog_delivery_with_context, wait_for_termination_signal,
    };
    use crate::exec_wrap::{execute_with_secrets_os, preflight_command_exists};
    use crate::ipc;
    use crate::protocol::DeliverMessage;
    use crate::remote::HcClient;

    if let Err(err) = spec.validate() {
        eprintln!("herdr-veil ask: {err}");
        return ExitCode::from(2);
    }
    if let Err(err) = preflight_command_exists(&spec.command[0]) {
        eprintln!("herdr-veil ask: {err}");
        return ExitCode::from(1);
    }

    let purpose_trimmed = purpose.trim().to_owned();
    if purpose_trimmed.is_empty() {
        eprintln!("herdr-veil ask: --purpose must not be empty");
        return ExitCode::from(2);
    }

    let ttl = match effective_ttl(ttl_secs) {
        Ok(ttl) => ttl,
        Err(err) => {
            eprintln!("herdr-veil ask: {err}");
            return ExitCode::from(2);
        }
    };

    let timeout_secs = match timeout_secs {
        None => 300,
        Some(0) => {
            eprintln!("herdr-veil ask: --timeout must be at least 1 second");
            return ExitCode::from(2);
        }
        Some(s) => s.min(600),
    };

    let effective_fields = if fields.is_empty() {
        vec![crate::protocol::FieldSpec::secret("secret", "Secret")]
    } else {
        let mut seen = std::collections::HashSet::new();
        for f in &fields {
            if !seen.insert(f.name.as_str()) {
                eprintln!("herdr-veil ask: duplicate --field '{}'", f.name);
                return ExitCode::from(2);
            }
        }
        fields
    };

    let hc = HcClient::from_env();
    let Some(terminal) = hc.resolve_terminal_id().await else {
        eprintln!(
            "herdr-veil ask: unable to determine terminal id (HC_TERMINAL_ID unset and ancestor PID lookup failed)"
        );
        return ExitCode::from(1);
    };

    let runtime_dir = match ipc::runtime_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("herdr-veil ask: {err}");
            return ExitCode::from(1);
        }
    };

    let req_ctx = RequestContext {
        trigger_kind: Some("ask".to_owned()),
        caller_command: None,
        agent: detect_agent_from_env(),
        cwd: current_display_cwd(),
    };

    let outcome = match request_dialog_delivery_with_context(
        &runtime_dir,
        &hc,
        &terminal,
        purpose_trimmed,
        effective_fields,
        Some(spec.command.clone()),
        req_ctx,
        ttl.as_secs(),
        Duration::from_secs(timeout_secs),
        wait_for_termination_signal(),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            eprintln!("herdr-veil ask: {err}");
            return ExitCode::from(1);
        }
    };

    let fields_map = match outcome {
        DialogRequestOutcome::Message(DeliverMessage::Submit { fields, .. }) => fields,
        DialogRequestOutcome::Message(DeliverMessage::Cancel { .. })
        | DialogRequestOutcome::Message(DeliverMessage::Timeout { .. })
        | DialogRequestOutcome::TimedOut
        | DialogRequestOutcome::Interrupted => return ExitCode::from(1),
    };

    let bundle = SecretBundle::from_utf8_map(fields_map);
    match execute_with_secrets_os(&spec, bundle) {
        Ok(outcome) => {
            #[cfg(unix)]
            if let Some(sig) = outcome.terminating_signal {
                crate::os_priv::reraise_signal(sig);
            }
            if outcome.exit_code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(u8::try_from(outcome.exit_code).unwrap_or(1))
            }
        }
        Err(err) => {
            eprintln!("herdr-veil ask: {err}");
            ExitCode::from(1)
        }
    }
}

pub fn run_ask_stub(_args: impl Iterator<Item = String>) -> ExitCode {
    eprintln!("herdr-veil ask: use CLI ask subcommand");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::is_valid_ref_id;

    fn sample_bundle(secret: &[u8]) -> SecretBundle {
        let mut bundle = SecretBundle::new();
        bundle.insert("token", secret.to_vec());
        bundle
    }

    #[test]
    fn scoped_vault_embeds_instance_id_and_clear_zeroizes_entries() {
        use crate::protocol::parse_ref_id_instance;

        let vault = SharedMemoryVault::with_instance_id("0123456789abcdef").unwrap();
        let (ref_id, _) = vault
            .insert_generated(sample_bundle(b"scoped-secret"), None, Some(30))
            .unwrap();
        assert_eq!(parse_ref_id_instance(&ref_id), Some("0123456789abcdef"));
        assert_eq!(vault.len(), 1);
        vault.clear();
        assert!(vault.is_empty());
        assert!(matches!(
            vault.take(&ref_id, &[]),
            Err(VaultError::MissingOrConsumed)
        ));
    }

    #[test]
    fn ttl_bounds_are_sane() {
        const { assert!(MIN_TTL_SECS >= 1) };
        const { assert!(DEFAULT_TTL_SECS <= MAX_TTL_SECS) };

        assert_eq!(
            effective_ttl(None).unwrap(),
            Duration::from_secs(DEFAULT_TTL_SECS)
        );
        assert!(matches!(
            effective_ttl(Some(0)),
            Err(VaultError::InvalidTtl)
        ));
        assert_eq!(effective_ttl(Some(45)).unwrap(), Duration::from_secs(45));
        assert_eq!(
            effective_ttl(Some(9_999)).unwrap(),
            Duration::from_secs(MAX_TTL_SECS)
        );
    }

    #[test]
    fn take_is_single_use_and_enforces_binding() {
        let mut vault = MemoryVault::new();
        vault
            .insert(
                "ref_1".into(),
                sample_bundle(b"super-secret"),
                Some(
                    CommandBinding::new(vec!["curl".into(), "https://example.com".into()]).unwrap(),
                ),
                Duration::from_secs(60),
            )
            .unwrap();

        let mismatch = vault.take("ref_1", &["env".into()]);
        assert!(matches!(
            mismatch,
            Err(VaultError::CommandBindingMismatch { .. })
        ));
        // Entry must stay destroyed after mismatch.
        assert!(matches!(
            vault.take("ref_1", &["curl".into(), "https://example.com".into()]),
            Err(VaultError::MissingOrConsumed)
        ));
    }

    #[test]
    fn insert_generated_creates_valid_ref_and_single_use_take_succeeds() {
        let mut vault = MemoryVault::new();
        let (ref_id, ttl) = vault
            .insert_generated(
                sample_bundle(b"secret-value"),
                Some(CommandBinding::new(vec!["git".into(), "fetch".into()]).unwrap()),
                Some(900),
            )
            .unwrap();

        assert!(is_valid_ref_id(&ref_id));
        assert_eq!(ttl, Duration::from_secs(MAX_TTL_SECS));

        let taken = vault
            .take(&ref_id, &["git".into(), "fetch".into()])
            .unwrap();
        assert_eq!(taken.get("token"), Some(b"secret-value".as_slice()));

        assert!(matches!(
            vault.take(&ref_id, &["git".into(), "fetch".into()]),
            Err(VaultError::MissingOrConsumed)
        ));
    }

    #[test]
    fn expiration_and_sweep_remove_entries_deterministically() {
        let mut vault = MemoryVault::new();
        let t0 = Instant::now();

        vault
            .insert_at(
                "ref_short".into(),
                sample_bundle(b"short-secret"),
                None,
                Duration::from_secs(10),
                t0,
            )
            .unwrap();
        vault
            .insert_at(
                "ref_long".into(),
                sample_bundle(b"long-secret"),
                None,
                Duration::from_secs(60),
                t0,
            )
            .unwrap();

        // Exactly at deadline is expired.
        assert!(matches!(
            vault.take_at("ref_short", &[], t0 + Duration::from_secs(10)),
            Err(VaultError::Expired)
        ));
        assert!(matches!(
            vault.take_at("ref_short", &[], t0 + Duration::from_secs(10)),
            Err(VaultError::MissingOrConsumed)
        ));

        // Re-insert expired entry and verify sweep removes only expired ones.
        vault
            .insert_at(
                "ref_short2".into(),
                sample_bundle(b"short-secret-2"),
                None,
                Duration::from_secs(5),
                t0,
            )
            .unwrap();
        assert_eq!(vault.len(), 2);

        let swept = vault.sweep_expired_at(t0 + Duration::from_secs(20));
        assert_eq!(swept, 1);
        assert_eq!(vault.len(), 1);

        let remaining = vault.take_at("ref_long", &[], t0 + Duration::from_secs(20));
        assert!(remaining.is_ok());
        assert!(vault.is_empty());
    }

    #[test]
    fn validation_and_debug_safety() {
        let mut vault = MemoryVault::new();
        assert!(matches!(
            vault.insert(
                "ref_empty".into(),
                SecretBundle::new(),
                None,
                Duration::from_secs(10)
            ),
            Err(VaultError::EmptyFields)
        ));
        assert!(matches!(
            vault.insert(
                "ref_zero".into(),
                sample_bundle(b"val"),
                None,
                Duration::ZERO
            ),
            Err(VaultError::InvalidTtl)
        ));
        assert!(matches!(
            CommandBinding::new(vec![]),
            Err(VaultError::InvalidCommandBinding)
        ));
        assert!(matches!(
            CommandBinding::new(vec!["".into()]),
            Err(VaultError::InvalidCommandBinding)
        ));

        vault
            .insert(
                "ref_dbg".into(),
                sample_bundle(b"do-not-print-me"),
                None,
                Duration::from_secs(30),
            )
            .unwrap();
        let dbg = format!("{vault:?}");
        assert!(!dbg.contains("do-not-print-me"));
        assert!(dbg.contains("ref_dbg"));
    }

    #[tokio::test(start_paused = true)]
    async fn shared_vault_sweeper_expires_entries_and_stops_on_drop() {
        let vault = SharedMemoryVault::new();
        let (ref_id, _) = vault
            .insert_generated(sample_bundle(b"timed-secret"), None, Some(5))
            .unwrap();
        assert_eq!(vault.len(), 1);

        let handle = vault.spawn_sweeper(Duration::from_secs(2));
        // Let the spawned task register its interval at t=0 before advancing mock time.
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;

        assert!(vault.is_empty());
        assert!(matches!(
            vault.take(&ref_id, &[]),
            Err(VaultError::MissingOrConsumed)
        ));

        drop(vault);
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        handle.await.unwrap();
    }

    #[test]
    fn take_with_requirements_preserves_ref_on_field_typo_and_enforces_bundle_cap() {
        let mut vault = MemoryVault::new();
        let mut bundle = SecretBundle::new();
        bundle.insert("api_key", b"k12345".to_vec());
        let (ref_id, _) = vault.insert_generated(bundle, None, Some(60)).unwrap();

        let err = vault
            .take_with_requirements(
                &ref_id,
                &[],
                &[FieldRequirement::Exact("wrong_field".into())],
            )
            .unwrap_err();
        assert!(matches!(err, VaultError::MissingRequiredField(_)));
        assert_eq!(vault.len(), 1);

        let ok = vault
            .take_with_requirements(&ref_id, &[], &[FieldRequirement::Exact("api_key".into())])
            .unwrap();
        assert_eq!(ok.get("api_key"), Some(b"k12345".as_slice()));

        // Oversized > 512 KiB raw bundle rejected at insertion before Base64 IPC expansion.
        let mut too_big = SecretBundle::new();
        too_big.insert("huge", vec![b'X'; MAX_RAW_SECRET_BUNDLE_BYTES + 1]);
        assert!(matches!(
            vault.insert_generated(too_big, None, Some(30)),
            Err(VaultError::PayloadTooLarge)
        ));

        // Boot-clock expiration check independent of tokio Instant.
        let mut vault_boot = MemoryVault::new();
        vault_boot
            .insert(
                "ref_boot_exp".into(),
                sample_bundle(b"boot-secret"),
                None,
                Duration::from_secs(60),
            )
            .unwrap();
        if let Some(entry) = vault_boot.entries.get_mut("ref_boot_exp") {
            entry.expires_at_boot_ms = crate::os_priv::monotonic_boot_ms();
        }
        assert!(matches!(
            vault_boot.take("ref_boot_exp", &[]),
            Err(VaultError::Expired)
        ));
    }
}
