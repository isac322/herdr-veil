//! Child process execution wrapper with isolated secret injection and streaming redaction.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
#[cfg(unix)]
use std::io::Read as _;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::{Command as StdCommand, ExitCode, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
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

use crate::protocol::{FieldRequirement, SecretBundle};
use crate::vault_mem::{SharedMemoryVault, VaultError};

/// Replacement marker emitted whenever a secret pattern appears in wrapped output.
pub const REDACTED_MARKER: &str = "[REDACTED]";

/// Minimum secret byte length redacted by default to avoid masking trivial substrings.
pub const DEFAULT_MIN_REDACT_LEN: usize = 4;

const MIN_CUSTOM_FD: i32 = 3;
const MAX_CUSTOM_FD: i32 = 1024;
const STREAM_CHUNK_BYTES: usize = 8192;
const OS_STREAM_CHUNK_BYTES: usize = 128 * 1024;
const MAX_LINE_BUFFER_BYTES: usize = 64 * 1024;
const PREFIX_CAP: usize = 64;
const MAX_REDACTOR_PATTERNS: usize = 4096;
const MAX_REDACTOR_BYTES: usize = 32 * 1024 * 1024;
const DFA_MAX_UNIQUE_PREFIXES: usize = 64;
const DFA_MAX_PREFIX_BYTES: usize = 4096;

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

/// Controls whether a wrapped command runs inside a child PTY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TtyMode {
    /// Allocate a PTY only when all non-injected stdio descriptors share one TTY device.
    #[default]
    Auto,
    /// Always allocate a child PTY on Unix (unless `--stdin` is injected).
    Always,
    /// Never allocate a child PTY; use OS pipes and detach controlling terminal.
    Never,
}

fn push_unique_pattern(
    patterns: &mut Vec<Zeroizing<Vec<u8>>>,
    seen: &mut HashSet<Vec<u8>>,
    candidate: Zeroizing<Vec<u8>>,
) {
    if candidate.is_empty() {
        return;
    }
    if seen.insert(candidate.as_slice().to_vec()) {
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

fn replace_lf_with_crlf(bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if !bytes.contains(&b'\n') {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() + 8));
    let mut changed = false;
    let mut prev = 0u8;
    for &b in bytes {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
            changed = true;
        }
        out.push(b);
        prev = b;
    }
    if changed { Some(out) } else { None }
}

/// Derives deduplicated raw and encoded byte patterns for streaming redaction.
pub fn derive_redaction_patterns<'a>(
    secrets: impl IntoIterator<Item = &'a [u8]>,
    config: &RedactorConfig,
) -> Vec<Zeroizing<Vec<u8>>> {
    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    for secret in secrets {
        if secret.is_empty() || secret.len() < config.min_secret_len {
            continue;
        }

        if let Some(crlf) = replace_lf_with_crlf(secret) {
            push_unique_pattern(&mut patterns, &mut seen, crlf);
        }
        push_unique_pattern(&mut patterns, &mut seen, Zeroizing::new(secret.to_vec()));

        if config.include_base64 {
            for engine in [&B64_STD, &B64_STD_NO_PAD, &B64_URL, &B64_URL_NO_PAD] {
                let encoded = Zeroizing::new(engine.encode(secret).into_bytes());
                push_unique_pattern(&mut patterns, &mut seen, encoded);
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
                    push_unique_pattern(&mut patterns, &mut seen, plus_upper);
                    push_unique_pattern(&mut patterns, &mut seen, plus_lower);
                }
                push_unique_pattern(&mut patterns, &mut seen, upper);
                push_unique_pattern(&mut patterns, &mut seen, lower);
            }
        }
    }
    for mut key in seen {
        key.zeroize();
    }
    patterns
}

struct LongPattern {
    bytes: Zeroizing<Vec<u8>>,
    pi: OnceLock<Vec<u32>>,
}

impl LongPattern {
    fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self {
            bytes,
            pi: OnceLock::new(),
        }
    }

    fn prefix_table(&self) -> &[u32] {
        self.pi.get_or_init(|| compute_kmp_pi(&self.bytes))
    }
}

fn compute_kmp_pi(pat: &[u8]) -> Vec<u32> {
    let mut pi = vec![0u32; pat.len()];
    let mut j = 0usize;
    for i in 1..pat.len() {
        while j > 0 && pat[i] != pat[j] {
            j = pi[j - 1] as usize;
        }
        if pat[i] == pat[j] {
            j += 1;
        }
        pi[i] = u32::try_from(j).unwrap_or(u32::MAX);
    }
    pi
}

struct PrefixEntry {
    len: usize,
    is_short_match: bool,
    long_indices: Vec<usize>,
}

struct CompiledRedactor {
    automaton: AhoCorasick,
    prefix_entries: Vec<PrefixEntry>,
    unique_prefixes: Vec<Zeroizing<Vec<u8>>>,
    first_byte_lookup: Vec<Vec<usize>>,
    long_patterns: Vec<LongPattern>,
}

impl CompiledRedactor {
    fn build(mut patterns: Vec<Zeroizing<Vec<u8>>>) -> Result<Self, ExecError> {
        if patterns.len() > MAX_REDACTOR_PATTERNS {
            for pat in &mut patterns {
                pat.zeroize();
            }
            return Err(ExecError::RedactorBuild(format!(
                "pattern count {} exceeds limit {MAX_REDACTOR_PATTERNS}",
                patterns.len()
            )));
        }

        let total_bytes = patterns
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
            .unwrap_or(usize::MAX);
        if total_bytes > MAX_REDACTOR_BYTES {
            for pat in &mut patterns {
                pat.zeroize();
            }
            return Err(ExecError::RedactorBuild(format!(
                "total pattern size {total_bytes} exceeds limit {MAX_REDACTOR_BYTES}"
            )));
        }

        let mut unique_prefixes: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let mut prefix_entries: Vec<PrefixEntry> = Vec::new();
        let mut prefix_map: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut long_patterns: Vec<LongPattern> = Vec::new();
        let mut first_byte_lookup: Vec<Vec<usize>> = vec![Vec::new(); 256];

        for mut pat in patterns {
            let prefix_len = pat.len().min(PREFIX_CAP);
            let key = pat[..prefix_len].to_vec();
            let uid = if let Some(&existing_id) = prefix_map.get(&key) {
                existing_id
            } else {
                let id = unique_prefixes.len();
                first_byte_lookup[usize::from(key[0])].push(id);
                unique_prefixes.push(Zeroizing::new(key.clone()));
                prefix_entries.push(PrefixEntry {
                    len: prefix_len,
                    is_short_match: false,
                    long_indices: Vec::new(),
                });
                prefix_map.insert(key, id);
                id
            };

            if pat.len() <= PREFIX_CAP {
                prefix_entries[uid].is_short_match = true;
                pat.zeroize();
            } else {
                let long_idx = long_patterns.len();
                long_patterns.push(LongPattern::new(pat));
                prefix_entries[uid].long_indices.push(long_idx);
            }
        }
        for mut k in prefix_map.into_keys() {
            k.zeroize();
        }

        let total_prefix_bytes: usize = unique_prefixes.iter().map(|p| p.len()).sum();
        let kind = if unique_prefixes.len() <= DFA_MAX_UNIQUE_PREFIXES
            && total_prefix_bytes <= DFA_MAX_PREFIX_BYTES
        {
            AhoCorasickKind::DFA
        } else {
            AhoCorasickKind::ContiguousNFA
        };

        let automaton = AhoCorasickBuilder::new()
            .kind(Some(kind))
            .match_kind(MatchKind::Standard)
            .prefilter(true)
            .build(unique_prefixes.iter().map(|p| p.as_slice()))
            .map_err(|err| ExecError::RedactorBuild(err.to_string()))?;

        Ok(Self {
            automaton,
            prefix_entries,
            unique_prefixes,
            first_byte_lookup,
            long_patterns,
        })
    }

    fn exact_tail_holdback(&self, pending: &[u8]) -> usize {
        let max_tail = pending.len().min(PREFIX_CAP - 1);
        if max_tail == 0 {
            return 0;
        }
        let tail = &pending[pending.len() - max_tail..];
        for len in (1..=max_tail).rev() {
            let slice = &tail[max_tail - len..];
            for &uid in &self.first_byte_lookup[usize::from(slice[0])] {
                let pref = self.unique_prefixes[uid].as_slice();
                if pref.len() > len && pref[..len] == *slice {
                    return len;
                }
            }
        }
        0
    }
}

/// Chunk-boundary-safe, bounded-memory, union-interval streaming multi-pattern redactor.
#[derive(Clone)]
pub struct StreamingRedactor {
    compiled: Option<Arc<CompiledRedactor>>,
    pending: Zeroizing<Vec<u8>>,
    pending_base: u64,
    processed_up_to: u64,
    last_redacted_end: u64,
    last_prefix_scan_end: u64,
    active_long: Vec<(usize, usize)>,
    long_stepped: Vec<u8>,
    deferred_matches: Vec<(u64, u64)>,
    chunk_matches: Vec<(u64, u64)>,
    next_coalesce_at: usize,
}

struct MatchSink<'a> {
    intervals: &'a mut Vec<(u64, u64)>,
    next_coalesce_at: &'a mut usize,
    processed_up_to: u64,
}

impl fmt::Debug for StreamingRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamingRedactor")
            .field("active", &self.compiled.is_some())
            .field(
                "long_patterns",
                &self.compiled.as_ref().map_or(0, |c| c.long_patterns.len()),
            )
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
        let patterns = derive_redaction_patterns(secrets, config);
        if patterns.is_empty() {
            return Ok(Self {
                compiled: None,
                pending: Zeroizing::new(Vec::new()),
                pending_base: 0,
                processed_up_to: 0,
                last_redacted_end: 0,
                last_prefix_scan_end: 0,
                active_long: Vec::new(),
                long_stepped: Vec::new(),
                deferred_matches: Vec::new(),
                chunk_matches: Vec::new(),
                next_coalesce_at: 4096,
            });
        }

        let compiled = Arc::new(CompiledRedactor::build(patterns)?);
        let long_count = compiled.long_patterns.len();

        Ok(Self {
            compiled: Some(compiled),
            pending: Zeroizing::new(Vec::with_capacity(OS_STREAM_CHUNK_BYTES + PREFIX_CAP)),
            pending_base: 0,
            processed_up_to: 0,
            last_redacted_end: 0,
            last_prefix_scan_end: 0,
            active_long: Vec::new(),
            long_stepped: vec![0; long_count],
            deferred_matches: Vec::new(),
            chunk_matches: Vec::new(),
            next_coalesce_at: 4096,
        })
    }

    /// Builds a paired `(stdout, stderr)` redactor sharing a single compiled automaton.
    pub fn new_pair<'a>(
        secrets: impl IntoIterator<Item = &'a [u8]>,
        config: &RedactorConfig,
    ) -> Result<(Self, Self), ExecError> {
        let first = Self::new(secrets, config)?;
        let long_count = first.compiled.as_ref().map_or(0, |c| c.long_patterns.len());
        let second = Self {
            compiled: first.compiled.clone(),
            pending: Zeroizing::new(Vec::with_capacity(first.pending.capacity())),
            pending_base: 0,
            processed_up_to: 0,
            last_redacted_end: 0,
            last_prefix_scan_end: 0,
            active_long: Vec::new(),
            long_stepped: vec![0; long_count],
            deferred_matches: Vec::new(),
            chunk_matches: Vec::new(),
            next_coalesce_at: 4096,
        };
        Ok((first, second))
    }

    fn coalesce_intervals_in_place(intervals: &mut Vec<(u64, u64)>, processed_up_to: u64) {
        if intervals.is_empty() {
            return;
        }
        intervals.sort_unstable_by_key(|&(s, e)| (s, Reverse(e)));
        let mut merged_len = 0usize;
        for i in 0..intervals.len() {
            let (s, e) = intervals[i];
            if e <= processed_up_to {
                continue;
            }
            if merged_len == 0 || s >= intervals[merged_len - 1].1 {
                intervals[merged_len] = (s, e);
                merged_len += 1;
            } else {
                let prev_e = intervals[merged_len - 1].1;
                intervals[merged_len - 1].1 = prev_e.max(e);
            }
        }
        intervals.truncate(merged_len);
    }

    #[inline]
    fn push_match_interval(sink: &mut MatchSink<'_>, s: u64, e: u64) {
        const MATCH_COALESCE_WATERMARK: usize = 4096;
        if let Some((ps, pe)) = sink.intervals.last_mut() {
            if s < *pe && e > *ps && s >= *ps {
                *pe = (*pe).max(e);
                return;
            }
            if *pe == e && s <= *ps {
                *ps = s;
                return;
            }
        }
        sink.intervals.push((s, e));
        if sink.intervals.len() >= *sink.next_coalesce_at {
            Self::coalesce_intervals_in_place(sink.intervals, sink.processed_up_to);
            *sink.next_coalesce_at = sink
                .intervals
                .len()
                .saturating_mul(2)
                .max(MATCH_COALESCE_WATERMARK);
        }
    }

    fn advance_long_kmp(
        compiled: &CompiledRedactor,
        long_idx: usize,
        mut k: usize,
        slice: &[u8],
        slice_start_offset: u64,
        sink: &mut MatchSink<'_>,
    ) -> usize {
        let lp = &compiled.long_patterns[long_idx];
        let pat = lp.bytes.as_slice();
        let pi = lp.prefix_table();
        let pat_len_u64 = pat.len() as u64;

        for (i, &b) in slice.iter().enumerate() {
            while k > 0 && pat[k] != b {
                k = pi[k - 1] as usize;
            }
            if pat[k] == b {
                k += 1;
            }
            if k == pat.len() {
                let end_pos = slice_start_offset + i as u64 + 1;
                Self::push_match_interval(sink, end_pos - pat_len_u64, end_pos);
                k = pi[k - 1] as usize;
            }
        }
        k
    }

    fn emit_coalesced_matches(&mut self, safe_emit_end: u64, eof: bool, out: &mut Vec<u8>) {
        if self.chunk_matches.is_empty() {
            return;
        }
        Self::coalesce_intervals_in_place(&mut self.chunk_matches, self.processed_up_to);

        for i in 0..self.chunk_matches.len() {
            let (s, e) = self.chunk_matches[i];
            if s < self.last_redacted_end {
                self.processed_up_to = self.processed_up_to.max(e);
                self.last_redacted_end = self.last_redacted_end.max(e);
            } else if eof || s < safe_emit_end {
                if s > self.processed_up_to {
                    let from = (self.processed_up_to - self.pending_base) as usize;
                    let to = (s - self.pending_base) as usize;
                    out.extend_from_slice(&self.pending[from..to]);
                }
                out.extend_from_slice(REDACTED_MARKER.as_bytes());
                self.processed_up_to = e;
                self.last_redacted_end = e;
            } else {
                self.deferred_matches.push((s, e));
            }
        }
        self.chunk_matches.clear();
    }

    /// Processes an incoming chunk and appends guaranteed-safe redacted bytes to `out`.
    pub fn push_chunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        let Some(compiled) = &self.compiled else {
            out.extend_from_slice(chunk);
            return;
        };

        if chunk.is_empty() {
            return;
        }

        let prev_total_end = self.pending_base + self.pending.len() as u64;
        self.pending.extend_from_slice(chunk);
        let total_end = prev_total_end + chunk.len() as u64;
        self.chunk_matches.clear();
        self.chunk_matches.append(&mut self.deferred_matches);
        self.next_coalesce_at = self.chunk_matches.len().saturating_mul(2).max(4096);

        if !self.long_stepped.is_empty() {
            self.long_stepped.fill(0);
        }

        // 1. Continue any long-pattern KMP states already at `k >= PREFIX_CAP` across `chunk`.
        if !self.active_long.is_empty() {
            let mut sink = MatchSink {
                intervals: &mut self.chunk_matches,
                next_coalesce_at: &mut self.next_coalesce_at,
                processed_up_to: self.processed_up_to,
            };
            let prev_active = std::mem::take(&mut self.active_long);
            for (long_idx, k) in prev_active {
                self.long_stepped[long_idx] = 1;
                let end_k =
                    Self::advance_long_kmp(compiled, long_idx, k, chunk, prev_total_end, &mut sink);
                if end_k >= PREFIX_CAP {
                    self.active_long.push((long_idx, end_k));
                }
            }
        }

        // 2. Scan for short matches and 64-byte long-pattern prefix activations.
        let scan_start = self
            .last_prefix_scan_end
            .saturating_sub(PREFIX_CAP as u64 - 1)
            .max(self.pending_base);
        let scan_off = (scan_start - self.pending_base) as usize;
        let haystack = &self.pending[scan_off..];

        if compiled.automaton.find(haystack).is_some() {
            let mut sink = MatchSink {
                intervals: &mut self.chunk_matches,
                next_coalesce_at: &mut self.next_coalesce_at,
                processed_up_to: self.processed_up_to,
            };
            for mat in compiled.automaton.find_overlapping_iter(haystack) {
                let g_end = scan_start + mat.end() as u64;
                if g_end <= self.last_prefix_scan_end {
                    continue;
                }
                let entry = &compiled.prefix_entries[mat.pattern().as_usize()];
                let g_start = g_end - entry.len as u64;
                if entry.is_short_match {
                    Self::push_match_interval(&mut sink, g_start, g_end);
                }
                for &long_idx in &entry.long_indices {
                    if self.long_stepped[long_idx] != 0 {
                        continue;
                    }
                    self.long_stepped[long_idx] = 1;
                    let start_in_chunk = (g_end - prev_total_end) as usize;
                    let end_k = Self::advance_long_kmp(
                        compiled,
                        long_idx,
                        PREFIX_CAP,
                        &chunk[start_in_chunk..],
                        g_end,
                        &mut sink,
                    );
                    if end_k >= PREFIX_CAP {
                        self.active_long.push((long_idx, end_k));
                    }
                }
            }
        }
        self.last_prefix_scan_end = total_end;

        // 3. Compute exact minimal holdback from active long prefixes and trailing prefix bytes.
        let active_max_k = self.active_long.iter().map(|&(_, k)| k).max().unwrap_or(0);
        let tail_holdback = compiled.exact_tail_holdback(&self.pending);
        let holdback = active_max_k.max(tail_holdback) as u64;
        let safe_emit_end = total_end.saturating_sub(holdback);

        // 4. Coalesce overlapping intervals (union semantics) and emit confirmed bytes/markers.
        self.emit_coalesced_matches(safe_emit_end, false, out);

        let emit_limit = self
            .deferred_matches
            .first()
            .map_or(safe_emit_end, |&(s, _)| safe_emit_end.min(s));
        if self.processed_up_to < emit_limit {
            let from = (self.processed_up_to - self.pending_base) as usize;
            let to = (emit_limit - self.pending_base) as usize;
            out.extend_from_slice(&self.pending[from..to]);
            self.processed_up_to = emit_limit;
        }

        // 5. Retain only bytes needed for active prefix overlap recovery.
        let min_deferred_s = self.deferred_matches.first().map_or(u64::MAX, |&(s, _)| s);
        let anchor = self.processed_up_to.min(min_deferred_s);
        let keep_from =
            if holdback == 0 && self.active_long.is_empty() && self.deferred_matches.is_empty() {
                anchor
            } else {
                anchor.saturating_sub(PREFIX_CAP as u64 - 1)
            };
        let keep_from = keep_from.max(self.pending_base);
        let drain_len = (keep_from - self.pending_base) as usize;
        if drain_len == self.pending.len() {
            if self.last_redacted_end > self.pending_base {
                self.pending.zeroize();
            }
            self.pending.clear();
            self.pending_base = keep_from;
        } else if drain_len > 0 {
            self.pending[..drain_len].zeroize();
            self.pending.drain(..drain_len);
            self.pending_base = keep_from;
        }
    }

    /// Flushes and zeroizes any buffered tail bytes at EOF.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.compiled.is_some() {
            if !self.deferred_matches.is_empty() {
                self.chunk_matches.clear();
                self.chunk_matches.append(&mut self.deferred_matches);
                self.emit_coalesced_matches(u64::MAX, true, out);
            }
            let start = self.processed_up_to.saturating_sub(self.pending_base) as usize;
            if start < self.pending.len() {
                out.extend_from_slice(&self.pending[start..]);
            }
        } else if !self.pending.is_empty() {
            out.extend_from_slice(&self.pending);
        }
        self.pending.zeroize();
        self.pending.clear();
        self.pending_base = 0;
        self.processed_up_to = 0;
        self.last_redacted_end = 0;
        self.last_prefix_scan_end = 0;
        self.active_long.clear();
        self.deferred_matches.clear();
        self.chunk_matches.clear();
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

/// Streams `reader` through `redactor` into `writer` until EOF.
///
/// When `write_lock` is `None` (independent sinks), safe redacted bytes flush immediately on every
/// chunk without line buffering. When sharing a sink (`write_lock.is_some()`), lines flush on
/// `\n`, `\r`, 64 KiB cap, or whenever the stream pauses so prompts remain responsive without
/// mid-line interleaving.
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
    let mut out_buf = Zeroizing::new(Vec::with_capacity(STREAM_CHUNK_BYTES));
    let use_line_coalesce = write_lock.is_some();

    loop {
        let n = if use_line_coalesce && !out_buf.is_empty() {
            match tokio::time::timeout(Duration::from_millis(3), reader.read(&mut read_buf)).await {
                Ok(res) => res?,
                Err(_) => {
                    write_redacted_segment(&mut writer, &out_buf, write_lock.as_deref()).await?;
                    out_buf.zeroize();
                    out_buf.clear();
                    continue;
                }
            }
        } else {
            reader.read(&mut read_buf).await?
        };

        if n == 0 {
            redactor.finish(&mut out_buf);
            if !out_buf.is_empty() {
                write_redacted_segment(&mut writer, &out_buf, write_lock.as_deref()).await?;
                out_buf.zeroize();
                out_buf.clear();
            } else {
                writer.flush().await?;
            }
            break;
        }

        redactor.push_chunk(&read_buf[..n], &mut out_buf);
        if !use_line_coalesce {
            if !out_buf.is_empty() {
                writer.write_all(&out_buf).await?;
                writer.flush().await?;
                out_buf.clear();
            }
            continue;
        }

        if let Some(last_delim) = out_buf.iter().rposition(|&b| b == b'\n' || b == b'\r') {
            let split = last_delim + 1;
            write_redacted_segment(&mut writer, &out_buf[..split], write_lock.as_deref()).await?;
            out_buf[..split].zeroize();
            out_buf.drain(..split);
        }
        if out_buf.len() >= MAX_LINE_BUFFER_BYTES {
            write_redacted_segment(&mut writer, &out_buf, write_lock.as_deref()).await?;
            out_buf.zeroize();
            out_buf.clear();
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

/// Masks exact occurrences of each non-empty string in `secrets` (fail-closed on build error).
pub fn redact_slice(input: &str, secrets: &[&str]) -> String {
    let config = RedactorConfig {
        min_secret_len: 1,
        include_base64: false,
        include_url_encoded: false,
    };
    let Ok(mut redactor) = StreamingRedactor::new(secrets.iter().map(|s| s.as_bytes()), &config)
    else {
        return REDACTED_MARKER.to_owned();
    };
    let mut out = Zeroizing::new(Vec::with_capacity(input.len()));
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
    pub tty_mode: TtyMode,
    pub redactor_config: RedactorConfig,
}

impl Default for ExecSpec {
    fn default() -> Self {
        Self {
            injections: Vec::new(),
            command: Vec::new(),
            inherit_stdin: false,
            tty_mode: TtyMode::Auto,
            redactor_config: RedactorConfig::default(),
        }
    }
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
        if self.tty_mode == TtyMode::Always {
            if cfg!(not(unix)) {
                return Err(ExecError::UnsupportedPlatform(
                    "forced PTY (--tty=always) is only supported on Unix",
                ));
            }
            if seen_stdin {
                return Err(ExecError::UnsupportedPlatform(
                    "cannot combine --tty=always with --stdin secret injection",
                ));
            }
        }
        Ok(())
    }

    /// Returns field resolution requirements checked by `vault.take_with_requirements`
    /// before consuming a single-use `ref_id`.
    pub fn field_requirements(&self) -> Vec<FieldRequirement> {
        self.injections
            .iter()
            .map(|target| match target {
                InjectionTarget::Env { field, var_name } => match field {
                    Some(name) => FieldRequirement::Exact(name.clone()),
                    None => FieldRequirement::SingleOrExact(var_name.clone()),
                },
                InjectionTarget::Stdin { field } | InjectionTarget::Fd { field, .. } => match field
                {
                    Some(name) => FieldRequirement::Exact(name.clone()),
                    None => FieldRequirement::Single,
                },
            })
            .collect()
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        !meta.is_dir() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        !meta.is_dir()
    }
}

fn probe_executable(candidate: &Path) -> bool {
    #[cfg(not(windows))]
    {
        is_executable_file(candidate)
    }
    #[cfg(windows)]
    {
        if is_executable_file(candidate) {
            return true;
        }
        if candidate.extension().is_none() {
            let pathext =
                std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
            let base = candidate.as_os_str();
            for ext in pathext.split(';').filter(|e| !e.is_empty()) {
                let mut with_ext = std::ffi::OsString::with_capacity(base.len() + ext.len());
                with_ext.push(base);
                with_ext.push(ext);
                if is_executable_file(Path::new(&with_ext)) {
                    return true;
                }
            }
        }
        false
    }
}

/// Checks whether `program` exists before consuming a single-use vault `ref_id` or opening UI.
pub fn preflight_command_exists(program: &str) -> Result<(), ExecError> {
    if program.is_empty() {
        return Err(ExecError::EmptyCommand);
    }
    let has_sep = program.contains('/') || (cfg!(windows) && program.contains('\\'));
    if has_sep {
        if probe_executable(Path::new(program)) {
            return Ok(());
        }
        return Err(ExecError::SpawnFailed(io::Error::new(
            io::ErrorKind::NotFound,
            format!("command not found or not executable: {program}"),
        )));
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if probe_executable(&dir.join(program)) {
                return Ok(());
            }
        }
    }

    Err(ExecError::SpawnFailed(io::Error::new(
        io::ErrorKind::NotFound,
        format!("command not found in PATH: {program}"),
    )))
}

/// Result of executing a wrapped child command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecOutcome {
    pub exit_code: i32,
    pub terminating_signal: Option<i32>,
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

struct PreparedExecution {
    env_pairs: Vec<(String, Zeroizing<Vec<u8>>)>,
    stdin_payload: Option<Zeroizing<Vec<u8>>>,
    fd_payloads: Vec<(i32, Zeroizing<Vec<u8>>)>,
    stdout_redactor: StreamingRedactor,
    stderr_redactor: StreamingRedactor,
}

fn prepare_execution(
    spec: &ExecSpec,
    secrets: SecretBundle,
) -> Result<PreparedExecution, ExecError> {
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

    let (stdout_redactor, stderr_redactor) =
        StreamingRedactor::new_pair(secrets.values(), &spec.redactor_config)?;
    drop(secrets);

    Ok(PreparedExecution {
        env_pairs,
        stdin_payload,
        fd_payloads,
        stdout_redactor,
        stderr_redactor,
    })
}

#[cfg(unix)]
fn status_to_outcome_with_pipe(status: std::process::ExitStatus, broken_pipe: bool) -> ExecOutcome {
    let mut outcome = status_to_outcome(status);
    if broken_pipe && matches!(outcome.terminating_signal, None | Some(libc::SIGHUP)) {
        outcome.terminating_signal = Some(libc::SIGPIPE);
        outcome.exit_code = 128 + libc::SIGPIPE;
    }
    outcome
}

fn status_to_outcome(status: std::process::ExitStatus) -> ExecOutcome {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(sig) = status.signal() {
            return ExecOutcome {
                exit_code: 128 + sig,
                terminating_signal: Some(sig),
            };
        }
    }
    ExecOutcome {
        exit_code: status.code().unwrap_or(1),
        terminating_signal: None,
    }
}

/// Executes `spec` with secrets from `secrets`, injecting only into the child and
/// streaming `stdout`/`stderr` through chunk-boundary-safe redactors onto explicit async sinks.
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
    let PreparedExecution {
        mut env_pairs,
        stdin_payload,
        fd_payloads,
        stdout_redactor,
        stderr_redactor,
    } = prepare_execution(spec, secrets)?;

    let mut cmd = Command::new(&spec.command[0]);
    cmd.args(&spec.command[1..]);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.kill_on_drop(true);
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
    let (read_fds_to_drop, fd_writers, _reserved_fds) = {
        use std::os::fd::AsRawFd as _;

        let mut read_fds = Vec::with_capacity(fd_payloads.len());
        let mut mapping = Vec::with_capacity(fd_payloads.len());
        let mut writers = Vec::with_capacity(fd_payloads.len());
        let mut targets = Vec::with_capacity(fd_payloads.len());

        for (target_fd, payload) in fd_payloads {
            let (read_fd, write_fd) = crate::os_priv::make_cloexec_pipe()?;
            mapping.push((read_fd.as_raw_fd(), target_fd));
            targets.push(target_fd);
            read_fds.push(read_fd);
            writers.push((write_fd, payload));
        }
        let reserved = crate::os_priv::reserve_fd_slots(&targets)?;
        crate::os_priv::install_fd_remap(&mut cmd, mapping);
        (read_fds, writers, reserved)
    };

    #[cfg(not(unix))]
    let fd_writers: Vec<((), Zeroizing<Vec<u8>>)> = {
        let _ = fd_payloads;
        Vec::new()
    };

    let mut child = cmd.spawn().map_err(ExecError::SpawnFailed)?;
    drop(cmd);

    #[cfg(unix)]
    {
        drop(_reserved_fds);
        drop(read_fds_to_drop);
    }

    for (_var, mut val) in env_pairs.drain(..) {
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

    Ok(status_to_outcome(status))
}

#[cfg(unix)]
fn stream_pipe_redacted_os<R: io::Read, W: io::Write>(
    mut reader: R,
    mut writer: W,
    mut redactor: StreamingRedactor,
    pty_mode_eof: bool,
) -> Result<bool, io::Error> {
    let mut read_buf = Zeroizing::new(vec![0u8; OS_STREAM_CHUNK_BYTES]);
    let mut out_buf = Zeroizing::new(Vec::with_capacity(OS_STREAM_CHUNK_BYTES));

    let mut broken_pipe = false;
    loop {
        let n = match reader.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if pty_mode_eof && crate::os_priv::is_pty_eof_error(&err) => break,
            Err(err) => return Err(err),
        };

        redactor.push_chunk(&read_buf[..n], &mut out_buf);
        if !out_buf.is_empty() {
            match writer.write_all(&out_buf) {
                Ok(()) => {
                    out_buf.zeroize();
                    out_buf.clear();
                }
                Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                    broken_pipe = true;
                    break;
                }
                Err(err) => return Err(err),
            }
        }
    }

    if !broken_pipe {
        redactor.finish(&mut out_buf);
        if !out_buf.is_empty() {
            match writer.write_all(&out_buf) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                    broken_pipe = true;
                }
                Err(err) => return Err(err),
            }
        }
    }

    drop(reader);
    read_buf.zeroize();
    out_buf.zeroize();
    Ok(broken_pipe)
}

#[cfg(unix)]
fn write_all_raw_slice(
    file: &mut std::fs::File,
    payload: &mut Zeroizing<Vec<u8>>,
) -> io::Result<()> {
    let res = file.write_all(payload);
    payload.zeroize();
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

/// Executes `spec` directly over OS threads, raw stdio descriptors, optional conditional PTY,
/// `/dev/tty` + `fd 0` bypass isolation, `SIGPIPE` transparency, and pgrp signal forwarding.
pub fn execute_with_secrets_os(
    spec: &ExecSpec,
    secrets: SecretBundle,
) -> Result<ExecOutcome, ExecError> {
    #[cfg(unix)]
    {
        execute_with_secrets_unix_os(spec, secrets)
    }

    #[cfg(not(unix))]
    {
        execute_with_secrets_nonunix_os(spec, secrets)
    }
}

struct ChildReapGuard(Option<std::process::Child>);

impl ChildReapGuard {
    #[cfg(unix)]
    fn pid(&self) -> i32 {
        self.0.as_ref().map_or(0, |c| c.id() as i32)
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.0.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.0.as_mut().and_then(|c| c.stderr.take())
    }

    fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.0.as_mut().and_then(|c| c.stdin.take())
    }

    fn disarm(&mut self) -> Option<std::process::Child> {
        self.0.take()
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            #[cfg(unix)]
            crate::os_priv::signal_process_group(c.id() as i32, libc::SIGKILL);
            #[cfg(not(unix))]
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(unix)]
fn execute_with_secrets_unix_os(
    spec: &ExecSpec,
    secrets: SecretBundle,
) -> Result<ExecOutcome, ExecError> {
    use std::os::fd::{AsRawFd as _, OwnedFd};

    let PreparedExecution {
        mut env_pairs,
        stdin_payload,
        fd_payloads,
        stdout_redactor,
        stderr_redactor,
    } = prepare_execution(spec, secrets)?;

    let use_pty = match spec.tty_mode {
        TtyMode::Never => false,
        TtyMode::Always => stdin_payload.is_none(),
        TtyMode::Auto => {
            stdin_payload.is_none() && crate::os_priv::stdio_shares_same_tty(spec.inherit_stdin)
        }
    };

    let _sig_guard = crate::os_priv::ExecSignalGuard::install(use_pty)?;
    let sig_reader_fd = _sig_guard.try_clone_reader()?;
    let (sig_cancel_r, sig_cancel_w) = crate::os_priv::make_cloexec_pipe()?;
    let (stdin_cancel_r, stdin_cancel_w) = crate::os_priv::make_cloexec_pipe()?;

    let mut read_fds_to_drop: Vec<OwnedFd> = Vec::with_capacity(fd_payloads.len() + 1);
    let mut fd_mapping: Vec<(i32, i32)> = Vec::with_capacity(fd_payloads.len() + 1);
    let mut fd_targets: Vec<i32> = Vec::with_capacity(fd_payloads.len() + 1);
    let mut fd_writers: Vec<(OwnedFd, Zeroizing<Vec<u8>>)> = Vec::with_capacity(fd_payloads.len());

    for (target_fd, payload) in fd_payloads {
        let (read_fd, write_fd) = crate::os_priv::make_cloexec_pipe()?;
        fd_mapping.push((read_fd.as_raw_fd(), target_fd));
        fd_targets.push(target_fd);
        read_fds_to_drop.push(read_fd);
        fd_writers.push((write_fd, payload));
    }

    let mut cmd = StdCommand::new(&spec.command[0]);
    cmd.args(&spec.command[1..]);
    for (var_name, val) in &env_pairs {
        cmd.env(var_name, env_value_os_string(val));
    }

    if use_pty {
        drop(stderr_redactor);
        let (master_fd, slave_fd) = crate::os_priv::open_pty_pair()?;
        let dup_master_out = crate::os_priv::dup_fd_cloexec_ge_3(master_fd.as_raw_fd())?;
        let raw_tty = crate::os_priv::RawTtyGuard::enter_if_tty(libc::STDIN_FILENO);
        let stdin_is_tty = crate::os_priv::fd_is_tty(libc::STDIN_FILENO);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::null());

        let slave_raw = slave_fd.as_raw_fd();
        let _reserved_fds = crate::os_priv::reserve_fd_slots(&fd_targets)?;
        crate::os_priv::install_child_pre_exec(
            &mut cmd,
            crate::os_priv::ChildPreExecConfig {
                pty_slave_fd: Some(slave_raw),
                fd_mapping,
                parent_pid: std::process::id() as i32,
            },
        );

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                drop(_reserved_fds);
                for (_var, mut val) in env_pairs.drain(..) {
                    val.zeroize();
                }
                return Err(ExecError::SpawnFailed(err));
            }
        };
        drop(_reserved_fds);
        drop(cmd);
        drop(slave_fd);
        drop(read_fds_to_drop);
        for (_var, mut val) in env_pairs.drain(..) {
            val.zeroize();
        }

        let mut child_guard = ChildReapGuard(Some(child));
        let child_pgid = child_guard.pid();
        let master = Arc::new(master_fd);
        let master_weak = Arc::downgrade(&master);
        struct PtyCancelPipes {
            sig: Option<OwnedFd>,
            stdin: Option<OwnedFd>,
        }
        let cancels = Arc::new(std::sync::Mutex::new(PtyCancelPipes {
            sig: Some(sig_cancel_w),
            stdin: Some(stdin_cancel_w),
        }));
        let vsusp_pgid_if_isig = raw_tty
            .as_ref()
            .filter(|g| g.had_isig())
            .map(|_| child_pgid);

        struct PtyScopeGuard<'a> {
            cancels: &'a Arc<std::sync::Mutex<PtyCancelPipes>>,
            child_pgid: i32,
            armed: bool,
        }
        impl Drop for PtyScopeGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.cancels.lock() {
                    drop(g.stdin.take());
                    drop(g.sig.take());
                }
                if self.armed {
                    crate::os_priv::signal_process_group(self.child_pgid, libc::SIGKILL);
                }
            }
        }

        let scope_res = std::thread::scope(|s| -> Result<ExecOutcome, ExecError> {
            let mut scope_guard = PtyScopeGuard {
                cancels: &cancels,
                child_pgid,
                armed: true,
            };
            let master_sig = master.clone();
            let sig_handle = s.spawn(move || {
                let mut sig_file = std::fs::File::from(sig_reader_fd);
                let cancel_r = sig_cancel_r;
                let mut b = [0u8; 1];
                while let Ok(true) = crate::os_priv::poll_wait_sig_or_cancel(
                    sig_file.as_raw_fd(),
                    cancel_r.as_raw_fd(),
                ) {
                    if let Ok(1) = sig_file.read(&mut b) {
                        let sig = i32::from(b[0]);
                        if sig == libc::SIGWINCH {
                            crate::os_priv::sync_pty_winsize(
                                libc::STDIN_FILENO,
                                master_sig.as_raw_fd(),
                            );
                        } else {
                            crate::os_priv::signal_process_group(child_pgid, sig);
                        }
                    }
                }
                drop(cancel_r);
                drop(master_sig);
            });

            let stdin_handle =
                if spec.inherit_stdin && crate::os_priv::fd_is_open(libc::STDIN_FILENO) {
                    let master_in = master.clone();
                    Some(s.spawn(move || {
                        crate::os_priv::poll_copy_stdin_until_cancel(
                            libc::STDIN_FILENO,
                            master_in.as_raw_fd(),
                            stdin_cancel_r.as_raw_fd(),
                            !stdin_is_tty,
                            vsusp_pgid_if_isig,
                        );
                        drop(stdin_cancel_r);
                        drop(master_in);
                    }))
                } else {
                    drop(stdin_cancel_r);
                    None
                };

            let mut fd_handles = Vec::with_capacity(fd_writers.len());
            for (write_fd, mut payload) in fd_writers {
                fd_handles.push(s.spawn(move || {
                    let mut file = std::fs::File::from(write_fd);
                    write_all_raw_slice(&mut file, &mut payload)
                }));
            }

            let cancels_out = cancels.clone();
            let out_handle = s.spawn(move || {
                let file = std::fs::File::from(dup_master_out);
                let res = stream_pipe_redacted_os(
                    file,
                    crate::os_priv::UnbufferedStdioWriter::stdout(),
                    stdout_redactor,
                    true,
                );
                let broken = res.as_ref().copied().unwrap_or(false);
                if broken || res.is_err() {
                    if let Ok(mut g) = cancels_out.lock() {
                        drop(g.stdin.take());
                        drop(g.sig.take());
                    }
                    if broken {
                        crate::os_priv::signal_process_group(child_pgid, libc::SIGPIPE);
                        crate::os_priv::signal_process_group(child_pgid, libc::SIGHUP);
                    } else {
                        crate::os_priv::signal_process_group(child_pgid, libc::SIGKILL);
                    }
                }
                res
            });
            drop(master);

            let status = crate::os_priv::wait_child_with_pty_job_control(
                child_pgid,
                child_pgid,
                raw_tty.as_ref(),
                &master_weak,
            )?;
            scope_guard.armed = false;
            let _ = child_guard.disarm();
            // Stop copying stdin once the direct child exits, but keep `sig_handle` forwarding
            // signals to any surviving descendants in `child_pgid` while PTY output drains.
            if let Ok(mut g) = cancels.lock() {
                drop(g.stdin.take());
            }
            if let Some(h) = stdin_handle {
                let _ = h.join();
            }
            let out_res = out_handle
                .join()
                .map_err(|_| ExecError::Io(io::Error::other("PTY reader thread panicked")))?;
            if let Ok(mut g) = cancels.lock() {
                drop(g.sig.take());
            }
            let _ = sig_handle.join();

            for h in fd_handles {
                let res = h
                    .join()
                    .map_err(|_| ExecError::Io(io::Error::other("fd writer thread panicked")))?;
                res?;
            }
            let out_broken = out_res?;
            Ok(status_to_outcome_with_pipe(status, out_broken))
        });

        return scope_res;
    }

    // Pipe mode: isolate `fd 0` from O_RDWR bypasses and detach `/dev/tty` via `setsid()`.
    // When parent stdout & stderr resolve to the same sink (`2>&1`), attach child stdout & stderr
    // to the same kernel pipe write-end so writes preserve exact chronological order across a single redactor.
    let same_sink = crate::os_priv::stdout_stderr_same_sink();
    let merged_read_pipe = if same_sink {
        let (merged_r, merged_w) = crate::os_priv::make_cloexec_pipe()?;
        let merged_w_out = merged_w.try_clone()?;
        cmd.stdout(Stdio::from(merged_w_out));
        cmd.stderr(Stdio::from(merged_w));
        Some(merged_r)
    } else {
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        None
    };

    let stdin_proxy_pipe = if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
        None
    } else if !spec.inherit_stdin {
        cmd.stdin(Stdio::null());
        None
    } else if crate::os_priv::stdin_is_readonly_non_tty() {
        cmd.stdin(Stdio::inherit());
        None
    } else if crate::os_priv::fd_is_open(libc::STDIN_FILENO) {
        let (sin_r, sin_w) = crate::os_priv::make_cloexec_pipe()?;
        fd_mapping.push((sin_r.as_raw_fd(), libc::STDIN_FILENO));
        read_fds_to_drop.push(sin_r);
        cmd.stdin(Stdio::null());
        Some(sin_w)
    } else {
        cmd.stdin(Stdio::null());
        None
    };

    let _reserved_fds = crate::os_priv::reserve_fd_slots(&fd_targets)?;
    crate::os_priv::install_child_pre_exec(
        &mut cmd,
        crate::os_priv::ChildPreExecConfig {
            pty_slave_fd: None,
            fd_mapping,
            parent_pid: std::process::id() as i32,
        },
    );

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            drop(_reserved_fds);
            for (_var, mut val) in env_pairs.drain(..) {
                val.zeroize();
            }
            if let Some(mut p) = stdin_payload {
                p.zeroize();
            }
            for (_, mut p) in fd_writers {
                p.zeroize();
            }
            return Err(ExecError::SpawnFailed(err));
        }
    };
    drop(_reserved_fds);
    drop(cmd);
    drop(read_fds_to_drop);
    for (_var, mut val) in env_pairs.drain(..) {
        val.zeroize();
    }

    enum UnixChildOutputs {
        Merged(std::fs::File),
        Separate(std::process::ChildStdout, std::process::ChildStderr),
    }

    let mut child_guard = ChildReapGuard(Some(child));
    let child_pgid = child_guard.pid();
    let child_outputs = if let Some(merged_r) = merged_read_pipe {
        UnixChildOutputs::Merged(std::fs::File::from(merged_r))
    } else {
        let child_stdout = child_guard
            .take_stdout()
            .ok_or_else(|| ExecError::Io(io::Error::other("missing piped child stdout")))?;
        let child_stderr = child_guard
            .take_stderr()
            .ok_or_else(|| ExecError::Io(io::Error::other("missing piped child stderr")))?;
        UnixChildOutputs::Separate(child_stdout, child_stderr)
    };
    let child_stdin = child_guard.take_stdin();

    struct PipeScopeGuard {
        sig_cancel: Option<OwnedFd>,
        stdin_cancel: Option<OwnedFd>,
        child_pgid: i32,
        armed: bool,
    }
    impl Drop for PipeScopeGuard {
        fn drop(&mut self) {
            drop(self.sig_cancel.take());
            drop(self.stdin_cancel.take());
            if self.armed {
                crate::os_priv::signal_process_group(self.child_pgid, libc::SIGKILL);
            }
        }
    }

    std::thread::scope(|s| -> Result<ExecOutcome, ExecError> {
        let mut scope_guard = PipeScopeGuard {
            sig_cancel: Some(sig_cancel_w),
            stdin_cancel: Some(stdin_cancel_w),
            child_pgid,
            armed: true,
        };

        let sig_handle = s.spawn(move || {
            let mut sig_file = std::fs::File::from(sig_reader_fd);
            let cancel_r = sig_cancel_r;
            let mut b = [0u8; 1];
            while let Ok(true) =
                crate::os_priv::poll_wait_sig_or_cancel(sig_file.as_raw_fd(), cancel_r.as_raw_fd())
            {
                if let Ok(1) = sig_file.read(&mut b) {
                    let sig = i32::from(b[0]);
                    if sig != libc::SIGWINCH {
                        crate::os_priv::signal_process_group(child_pgid, sig);
                    }
                }
            }
            drop(cancel_r);
        });

        let stdin_secret_handle = match (child_stdin, stdin_payload) {
            (Some(mut sin), Some(mut payload)) => Some(s.spawn(move || {
                let res = sin.write_all(&payload);
                payload.zeroize();
                drop(sin);
                match res {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
                    Err(err) => Err(err),
                }
            })),
            (_, Some(mut payload)) => {
                payload.zeroize();
                None
            }
            _ => None,
        };

        let stdin_proxy_handle = if let Some(sin_w) = stdin_proxy_pipe {
            Some(s.spawn(move || {
                crate::os_priv::poll_copy_stdin_until_cancel(
                    libc::STDIN_FILENO,
                    sin_w.as_raw_fd(),
                    stdin_cancel_r.as_raw_fd(),
                    false,
                    None,
                );
                drop(sin_w);
                drop(stdin_cancel_r);
            }))
        } else {
            drop(stdin_cancel_r);
            None
        };

        let mut fd_handles = Vec::with_capacity(fd_writers.len());
        for (write_fd, mut payload) in fd_writers {
            fd_handles.push(s.spawn(move || {
                let mut file = std::fs::File::from(write_fd);
                write_all_raw_slice(&mut file, &mut payload)
            }));
        }

        let (out_broken, err_broken) = match child_outputs {
            UnixChildOutputs::Merged(merged_file) => {
                drop(stderr_redactor);
                let combined_handle = s.spawn(move || {
                    let res = stream_pipe_redacted_os(
                        merged_file,
                        crate::os_priv::UnbufferedStdioWriter::stdout(),
                        stdout_redactor,
                        false,
                    );
                    match &res {
                        Ok(true) => crate::os_priv::signal_process_group(child_pgid, libc::SIGPIPE),
                        Err(_) => crate::os_priv::signal_process_group(child_pgid, libc::SIGKILL),
                        Ok(false) => {}
                    }
                    res
                });
                let broken = combined_handle
                    .join()
                    .map_err(|_| ExecError::Io(io::Error::other("stdio thread panicked")))??;
                (broken, broken)
            }
            UnixChildOutputs::Separate(child_stdout, child_stderr) => {
                let out_handle = s.spawn(move || {
                    let res = stream_pipe_redacted_os(
                        child_stdout,
                        crate::os_priv::UnbufferedStdioWriter::stdout(),
                        stdout_redactor,
                        false,
                    );
                    match &res {
                        Ok(true) => crate::os_priv::signal_process_group(child_pgid, libc::SIGPIPE),
                        Err(_) => crate::os_priv::signal_process_group(child_pgid, libc::SIGKILL),
                        Ok(false) => {}
                    }
                    res
                });
                let err_handle = s.spawn(move || {
                    let res = stream_pipe_redacted_os(
                        child_stderr,
                        crate::os_priv::UnbufferedStdioWriter::stderr(),
                        stderr_redactor,
                        false,
                    );
                    match &res {
                        Ok(true) => crate::os_priv::signal_process_group(child_pgid, libc::SIGPIPE),
                        Err(_) => crate::os_priv::signal_process_group(child_pgid, libc::SIGKILL),
                        Ok(false) => {}
                    }
                    res
                });

                let out_res = out_handle
                    .join()
                    .map_err(|_| ExecError::Io(io::Error::other("stdout thread panicked")))?;
                let err_res = err_handle
                    .join()
                    .map_err(|_| ExecError::Io(io::Error::other("stderr thread panicked")))?;
                (out_res?, err_res?)
            }
        };

        let status = child_guard
            .disarm()
            .expect("child should still be armed until wait")
            .wait()?;
        scope_guard.armed = false;
        drop(scope_guard.sig_cancel.take());
        drop(scope_guard.stdin_cancel.take());

        let _ = sig_handle.join();
        if let Some(h) = stdin_proxy_handle {
            let _ = h.join();
        }
        if let Some(h) = stdin_secret_handle {
            let res = h
                .join()
                .map_err(|_| ExecError::Io(io::Error::other("stdin writer thread panicked")))?;
            res?;
        }
        for h in fd_handles {
            let res = h
                .join()
                .map_err(|_| ExecError::Io(io::Error::other("fd writer thread panicked")))?;
            res?;
        }

        Ok(status_to_outcome_with_pipe(
            status,
            out_broken || err_broken,
        ))
    })
}

#[cfg(not(unix))]
fn write_and_flush_nonunix<W: io::Write>(writer: &mut W, bytes: &[u8]) -> io::Result<bool> {
    if bytes.is_empty() {
        return Ok(false);
    }
    match writer.write_all(bytes).and_then(|()| writer.flush()) {
        Ok(()) => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(true),
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn stream_pipe_redacted_nonunix<R: io::Read, W: io::Write>(
    mut reader: R,
    mut writer: W,
    mut redactor: StreamingRedactor,
) -> io::Result<bool> {
    let mut read_buf = Zeroizing::new(vec![0u8; OS_STREAM_CHUNK_BYTES]);
    let mut out_buf = Zeroizing::new(Vec::with_capacity(OS_STREAM_CHUNK_BYTES));

    let mut broken_pipe = false;
    loop {
        let n = match reader.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        redactor.push_chunk(&read_buf[..n], &mut out_buf);
        if write_and_flush_nonunix(&mut writer, &out_buf)? {
            out_buf.zeroize();
            out_buf.clear();
            broken_pipe = true;
            break;
        }
        out_buf.zeroize();
        out_buf.clear();
    }

    if !broken_pipe {
        redactor.finish(&mut out_buf);
        if write_and_flush_nonunix(&mut writer, &out_buf)? {
            broken_pipe = true;
        }
    }

    drop(reader);
    read_buf.zeroize();
    out_buf.zeroize();
    Ok(broken_pipe)
}

#[cfg(not(unix))]
fn execute_with_secrets_nonunix_os(
    spec: &ExecSpec,
    secrets: SecretBundle,
) -> Result<ExecOutcome, ExecError> {
    let PreparedExecution {
        mut env_pairs,
        stdin_payload,
        fd_payloads: _,
        stdout_redactor,
        stderr_redactor,
    } = prepare_execution(spec, secrets)?;

    let mut cmd = StdCommand::new(&spec.command[0]);
    cmd.args(&spec.command[1..]);

    let same_sink = {
        #[cfg(windows)]
        {
            crate::os_priv::stdout_stderr_same_sink()
        }
        #[cfg(not(windows))]
        {
            false
        }
    };

    let mut merged_reader: Option<std::fs::File> = None;
    #[cfg(windows)]
    if same_sink {
        let (r, w) = crate::os_priv::make_anon_pipe()?;
        let w_err = w.try_clone()?;
        cmd.stdout(Stdio::from(w));
        cmd.stderr(Stdio::from(w_err));
        merged_reader = Some(r);
    }
    #[cfg(not(windows))]
    let _ = same_sink;
    if merged_reader.is_none() {
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
    }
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

    let child = cmd.spawn().map_err(ExecError::SpawnFailed)?;
    drop(cmd);
    for (_var, mut val) in env_pairs.drain(..) {
        val.zeroize();
    }

    let mut child_guard = ChildReapGuard(Some(child));
    let (child_stdout, child_stderr) =
        if merged_reader.is_some() {
            (None, None)
        } else {
            (
                Some(child_guard.take_stdout().ok_or_else(|| {
                    ExecError::Io(io::Error::other("missing piped child stdout"))
                })?),
                Some(child_guard.take_stderr().ok_or_else(|| {
                    ExecError::Io(io::Error::other("missing piped child stderr"))
                })?),
            )
        };
    let child_stdin = child_guard.take_stdin();
    let shared_child = std::sync::Mutex::new(child_guard.disarm());

    struct NonUnixScopeGuard<'a>(&'a std::sync::Mutex<Option<std::process::Child>>);
    impl Drop for NonUnixScopeGuard<'_> {
        fn drop(&mut self) {
            if let Ok(mut g) = self.0.lock()
                && let Some(mut c) = g.take()
            {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let kill_shared_child = || {
        if let Ok(mut g) = shared_child.lock()
            && let Some(c) = g.as_mut()
        {
            let _ = c.kill();
        }
    };

    std::thread::scope(|s| {
        let _reap_guard = NonUnixScopeGuard(&shared_child);
        let stdin_h = match (child_stdin, stdin_payload) {
            (Some(mut sin), Some(mut payload)) => Some(s.spawn(move || {
                let res = sin.write_all(&payload);
                payload.zeroize();
                drop(sin);
                match res {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
                    Err(err) => Err(err),
                }
            })),
            (_, Some(mut payload)) => {
                payload.zeroize();
                None
            }
            _ => None,
        };

        let (out_res, err_res) = if let Some(merged_r) = merged_reader {
            drop(stderr_redactor);
            let merged_h = s.spawn(move || {
                let res = stream_pipe_redacted_nonunix(merged_r, io::stdout(), stdout_redactor);
                if matches!(res, Ok(true) | Err(_)) {
                    kill_shared_child();
                }
                res
            });
            (
                merged_h
                    .join()
                    .map_err(|_| ExecError::Io(io::Error::other("stdio thread panicked")))?,
                Ok(false),
            )
        } else {
            let child_stdout = child_stdout.expect("stdout pipe present when not merged");
            let child_stderr = child_stderr.expect("stderr pipe present when not merged");
            let out_h = s.spawn(|| {
                let res = stream_pipe_redacted_nonunix(child_stdout, io::stdout(), stdout_redactor);
                if matches!(res, Ok(true) | Err(_)) {
                    kill_shared_child();
                }
                res
            });
            let err_h = s.spawn(|| {
                let res = stream_pipe_redacted_nonunix(child_stderr, io::stderr(), stderr_redactor);
                if matches!(res, Ok(true) | Err(_)) {
                    kill_shared_child();
                }
                res
            });
            (
                out_h
                    .join()
                    .map_err(|_| ExecError::Io(io::Error::other("stdout thread panicked")))?,
                err_h
                    .join()
                    .map_err(|_| ExecError::Io(io::Error::other("stderr thread panicked")))?,
            )
        };

        if let Some(h) = stdin_h {
            let res = h
                .join()
                .map_err(|_| ExecError::Io(io::Error::other("stdin thread panicked")))?;
            res?;
        }
        let mut child = shared_child
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .ok_or_else(|| ExecError::Io(io::Error::other("child handle missing before wait")))?;
        let status = child.wait()?;
        let _ = out_res?;
        let _ = err_res?;
        Ok(status_to_outcome(status))
    })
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
        };
        assert!(dup_fd.validate().is_err());

        let empty_cmd = ExecSpec::default();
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

    #[test]
    fn streaming_redactor_coalesces_overlapping_matches_without_suffix_leak() {
        let config = RedactorConfig {
            min_secret_len: 4,
            include_base64: false,
            include_url_encoded: false,
        };
        // Overlap case 1: "abcd" + "cdefgh" in "XXabcdefghYY" -> "XX[REDACTED]YY"
        for chunk_size in 1..=10 {
            let mut redactor =
                StreamingRedactor::new([b"abcd".as_slice(), b"cdefgh".as_slice()], &config)
                    .unwrap();
            let mut out = Vec::new();
            for chunk in b"XXabcdefghYY".chunks(chunk_size) {
                redactor.push_chunk(chunk, &mut out);
            }
            redactor.finish(&mut out);
            let s = String::from_utf8(out).unwrap();
            assert_eq!(s, "XX[REDACTED]YY", "chunk_size={chunk_size}");
            assert!(!s.contains("efgh"));
        }

        // Overlap case 2: shorter inner match must not leak leading prefix of longer secret
        for chunk_size in 1..=9 {
            let mut redactor =
                StreamingRedactor::new([b"bcde".as_slice(), b"abcdefgh".as_slice()], &config)
                    .unwrap();
            let mut out = Vec::new();
            for chunk in b"ZZabcdefghWW".chunks(chunk_size) {
                redactor.push_chunk(chunk, &mut out);
            }
            redactor.finish(&mut out);
            let s = String::from_utf8(out).unwrap();
            assert_eq!(s, "ZZ[REDACTED]WW", "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn redact_slice_fails_closed_when_redactor_build_fails() {
        let too_many: Vec<String> = (0..(MAX_REDACTOR_PATTERNS + 1))
            .map(|i| format!("sec_{i:05}"))
            .collect();
        let refs: Vec<&str> = too_many.iter().map(String::as_str).collect();
        let masked = redact_slice("sensitive-input-must-not-leak", &refs);
        assert_eq!(masked, REDACTED_MARKER);
    }

    #[cfg(not(miri))]
    #[test]
    fn streaming_redactor_handles_256kib_random_and_64kib_repetitive_secrets_fast() {
        // 1. Repetitive 64 KiB secret ("B" * 65536) must build rapidly without DFA blowup
        // and stream 128 KiB of 'B' in O(1) pending memory.
        let rep = vec![b'B'; 65_536];
        let cfg = RedactorConfig::default();
        let t0 = std::time::Instant::now();
        let mut r_rep = StreamingRedactor::new([rep.as_slice()], &cfg).unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "64 KiB repetitive build took {:?}",
            t0.elapsed()
        );
        let stream_b = vec![b'B'; 131_072];
        let mut out_rep = Vec::new();
        r_rep.push_chunk(&stream_b, &mut out_rep);
        r_rep.finish(&mut out_rep);
        assert_eq!(String::from_utf8(out_rep).unwrap(), REDACTED_MARKER);

        // 2. 256 KiB incompressible secret across derived encodings
        let mut rand_secret = vec![0u8; 262_144];
        for (i, b) in rand_secret.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(131).wrapping_add(17)) % 251) as u8;
        }
        let t1 = std::time::Instant::now();
        let mut r_rand = StreamingRedactor::new([rand_secret.as_slice()], &cfg).unwrap();
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "256 KiB random build took {:?}",
            t1.elapsed()
        );
        let mut out_rand = Vec::new();
        r_rand.push_chunk(b"lead-", &mut out_rand);
        r_rand.push_chunk(&rand_secret, &mut out_rand);
        r_rand.push_chunk(b"-tail", &mut out_rand);
        r_rand.finish(&mut out_rand);
        assert_eq!(out_rand, b"lead-[REDACTED]-tail");
    }

    #[tokio::test]
    async fn pipe_redacted_flushes_no_newline_and_cr_chunks_immediately() {
        let (mut writer_end, reader_end) = tokio::io::duplex(4096);
        let (sink_rx, mut sink_tx) = tokio::io::duplex(4096);

        let redactor =
            StreamingRedactor::new([b"supersecret".as_slice()], &RedactorConfig::default())
                .unwrap();
        let pump = tokio::spawn(async move {
            pipe_redacted(reader_end, sink_rx, redactor).await.unwrap();
        });

        writer_end.write_all(b"Password: ").await.unwrap();
        let mut got = [0u8; 64];
        let n1 = tokio::time::timeout(Duration::from_millis(300), sink_tx.read(&mut got))
            .await
            .expect("no-newline prompt must flush without EOF")
            .unwrap();
        assert_eq!(&got[..n1], b"Password: ");

        writer_end.write_all(b"\rprogress 50%").await.unwrap();
        let n2 = tokio::time::timeout(Duration::from_millis(300), sink_tx.read(&mut got))
            .await
            .expect("CR chunk must flush immediately without \\n or 64KiB")
            .unwrap();
        assert_eq!(&got[..n2], b"\rprogress 50%");

        drop(writer_end);
        pump.await.unwrap();
    }

    #[cfg(not(miri))]
    #[test]
    fn dense_overlapping_patterns_coalesce_with_bounded_memory() {
        let mut patterns: Vec<Vec<u8>> = Vec::with_capacity(200);
        for len in 4..204 {
            patterns.push(vec![b'a'; len]);
        }
        let refs: Vec<&[u8]> = patterns.iter().map(Vec::as_slice).collect();
        let mut redactor =
            StreamingRedactor::new(refs, &RedactorConfig::default()).expect("redactor build");

        let chunk = vec![b'a'; 64 * 1024];
        let mut out = Vec::new();
        let start = std::time::Instant::now();
        redactor.push_chunk(b"lead:", &mut out);
        redactor.push_chunk(&chunk, &mut out);
        redactor.push_chunk(b":tail", &mut out);
        redactor.finish(&mut out);

        assert_eq!(out, b"lead:[REDACTED]:tail");
        let budget = if cfg!(debug_assertions) {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(2)
        };
        assert!(
            start.elapsed() < budget,
            "200 overlapping patterns over 64 KiB took {:?}",
            start.elapsed()
        );
    }

    #[cfg(not(miri))]
    #[test]
    fn dense_disjoint_matches_avoid_quadratic_coalescing() {
        let mut redactor = StreamingRedactor::new([b"tok1".as_slice()], &RedactorConfig::default())
            .expect("redactor build");
        let chunk = b"tok1\n".repeat(10_000);
        let mut out = Vec::with_capacity(chunk.len() * 2);
        let start = std::time::Instant::now();
        redactor.push_chunk(&chunk, &mut out);
        redactor.finish(&mut out);

        assert_eq!(out, b"[REDACTED]\n".repeat(10_000));
        let budget = if cfg!(debug_assertions) {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(1)
        };
        assert!(
            start.elapsed() < budget,
            "10,000 disjoint matches in one chunk took {:?}",
            start.elapsed()
        );
    }
}
