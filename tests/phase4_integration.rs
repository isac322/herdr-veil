#![cfg(unix)]

use std::fs;
use std::io::{BufRead as _, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use herdr_veil::ipc::ensure_runtime_dir;
use herdr_veil::os_priv::effective_uid;
use herdr_veil::protocol::{RequestSecretResult, parse_ref_id_instance};
use herdr_veil::watch::{HERDR_APP_BIN_ENV, REMOTE_VEIL_BIN_ENV, STATE_DIR_ENV};

static P4_COUNTER: AtomicU64 = AtomicU64::new(0);

const SHARED_P4_HC_SCRIPT: &str = r#"#!/bin/sh
set -eu
if [ "${HV_MOCK_WARMUP:-0}" = "1" ]; then
  exit 0
fi

LOG_FILE="${HV_P4_LOG:?}"
FEED_FILE="${HV_P4_FEED:?}"
SEQ_FILE="${HV_P4_SEQ:?}"

line="ARGV:"
for a in "$@"; do
  line="$line [$a]"
done
printf '%s\n' "$line" >> "$LOG_FILE"

cmd="${1:-}"
shift || true
case "$cmd" in
  events)
    exec tail -n +1 -f "$FEED_FILE"
    ;;
  label)
    term="${1:?}"
    kv="${2:?}"
    key="${kv%%=*}"
    val="${kv#*=}"
    cur="$(cat "$SEQ_FILE" 2>/dev/null || echo 1)"
    next=$((cur + 1))
    printf '%s\n' "$next" > "$SEQ_FILE"
    if [ -n "$val" ]; then
      printf '%s\n' "$key=$val" > "${LOG_FILE}.lbl"
      printf '{"jsonrpc":"2.0","method":"event","params":{"data":{"labels":{"%s":"%s"}},"seq":%s,"terminal":"%s","type":"labels"}}\n' "$key" "$val" "$next" "$term" >> "$FEED_FILE"
    else
      rm -f "${LOG_FILE}.lbl"
      printf '{"jsonrpc":"2.0","method":"event","params":{"data":{"labels":{}},"seq":%s,"terminal":"%s","type":"labels"}}\n' "$next" "$term" >> "$FEED_FILE"
    fi
    exit 0
    ;;
  get)
    lbl="$(cat "${LOG_FILE}.lbl" 2>/dev/null || true)"
    case "$lbl" in
      *=*)
        k="${lbl%%=*}"
        v="${lbl#*=}"
        printf '{"labels":{"%s":"%s"}}\n' "$k" "$v"
        ;;
      *)
        printf '{"labels":{}}\n'
        ;;
    esac
    exit 0
    ;;
  exec)
    stdin_mode=0
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --on)
          shift 2
          ;;
        -i)
          stdin_mode=1
          shift
          ;;
        --)
          shift
          break
          ;;
        *)
          shift
          ;;
      esac
    done
    if [ "$stdin_mode" -eq 1 ]; then
      exec "$@"
    else
      exec "$@" </dev/null
    fi
    ;;
  *)
    echo "mock hc: unsupported command $cmd" >&2
    exit 2
    ;;
esac
"#;

const SHARED_P4_APP_SCRIPT: &str = r#"#!/usr/bin/env python3
import json
import os
import subprocess
import sys

if os.environ.get("HV_MOCK_WARMUP") == "1":
    sys.exit(0)

STATE_FILE = os.path.join(os.environ["HERDR_VEIL_STATE_DIR"], "ui-request.json")
MODE = os.environ["HV_P4_APP_MODE"]
FIELD = os.environ["HV_P4_APP_FIELD"]
SECRET = os.environ.get("HV_P4_APP_SECRET", "")

args = sys.argv[1:]
if len(args) >= 2 and args[0] == "do" and args[1] == "overlay.close":
    sys.exit(0)

with open(STATE_FILE, "r") as f:
    desc = json.load(f)

if MODE == "submit":
    url = desc["bridge_url"] + "/submit"
    body = json.dumps({"req_id": desc["req_id"], "fields": {FIELD: SECRET}})
elif MODE == "cancel":
    url = desc["bridge_url"] + "/cancel"
    body = json.dumps({"req_id": desc["req_id"], "reason": "user_cancelled"})
else:
    sys.exit(3)

poster = """
import sys, urllib.request
url, token, body = sys.argv[1], sys.argv[2], sys.argv[3].encode()
req = urllib.request.Request(
    url,
    data=body,
    method="POST",
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200
"""

subprocess.Popen(
    [sys.executable, "-c", poster, url, desc["token"], body],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)
"#;

struct SharedP4Scripts {
    hc_bin: PathBuf,
    herdr_app_bin: PathBuf,
}

fn fnv1a_64_pair(a: &[u8], b: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in a.iter().chain([0xffu8].iter()).chain(b.iter()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(target_os = "macos")]
fn dir_has_allow_acl(path: &Path) -> Result<bool, String> {
    let out = StdCommand::new("/bin/ls")
        .args(["-lde", "--"])
        .arg(path)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("ls -lde {}: {err}", path.display()))?;
    if !out.status.success() {
        return Err(format!("ls -lde {} failed: {}", path.display(), out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text
        .lines()
        .skip(1)
        .any(|line| line.split_whitespace().any(|tok| tok == "allow")))
}

#[cfg(not(target_os = "macos"))]
fn dir_has_allow_acl(_path: &Path) -> Result<bool, String> {
    Ok(false)
}

#[cfg(target_os = "macos")]
fn mount_enforces_ownership(path: &Path) -> Result<bool, String> {
    let df_out = StdCommand::new("/bin/df")
        .args(["-P", "--"])
        .arg(path)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("df -P {}: {err}", path.display()))?;
    if !df_out.status.success() {
        return Ok(false);
    }
    let df_text = String::from_utf8_lossy(&df_out.stdout);
    if df_text.lines().count() != 2 {
        return Ok(false);
    }
    let Some(line) = df_text.lines().nth(1) else {
        return Ok(false);
    };
    let trimmed = line.trim_start();
    let Some(fs_ws) = trimmed.find(char::is_whitespace) else {
        return Ok(false);
    };
    let fs_name = &trimmed[..fs_ws];
    let mut rest = trimmed;
    for _ in 0..5 {
        let Some(ws) = rest.find(char::is_whitespace) else {
            return Ok(false);
        };
        rest = rest[ws..].trim_start();
    }
    let mount_point = rest;
    if mount_point.is_empty() {
        return Ok(false);
    }

    let mount_out = StdCommand::new("/sbin/mount")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("mount: {err}"))?;
    if !mount_out.status.success() {
        return Ok(false);
    }
    let mount_text = String::from_utf8_lossy(&mount_out.stdout);
    let prefix = format!("{fs_name} on {mount_point} (");
    let Some(mount_line) = mount_text
        .lines()
        .find(|line| line.starts_with(&prefix) && line.ends_with(')'))
    else {
        return Ok(false);
    };
    let opts_start = prefix.len();
    let opts_end = mount_line.len().saturating_sub(1);
    let opts: Vec<&str> = mount_line[opts_start..opts_end]
        .split(',')
        .map(str::trim)
        .collect();
    if !opts.contains(&"local") || opts.contains(&"noowners") || opts.contains(&"noexec") {
        return Ok(false);
    }

    let du_out = StdCommand::new("/usr/sbin/diskutil")
        .args(["info", mount_point])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("diskutil info {mount_point}: {err}"))?;
    if !du_out.status.success() {
        return Ok(false);
    }
    let du_text = String::from_utf8_lossy(&du_out.stdout);
    let owners_enabled = du_text.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(k, v)| k.trim() == "Owners" && v.trim() == "Enabled")
    });
    Ok(owners_enabled)
}

#[cfg(not(target_os = "macos"))]
fn mount_enforces_ownership(_path: &Path) -> Result<bool, String> {
    Ok(true)
}

fn check_trusted_dir_meta(path: &Path, euid: u32) -> Result<Option<u64>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|err| format!("metadata {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(None);
    }
    let owner = meta.uid();
    let mode = meta.permissions().mode();
    let owner_trusted = owner == euid || owner == 0;
    let writers_protected = (mode & 0o022) == 0 || (mode & 0o1000) != 0;
    if owner_trusted && writers_protected && !dir_has_allow_acl(path)? {
        Ok(Some(meta.dev()))
    } else {
        Ok(None)
    }
}

fn check_trusted_dir_and_mount(
    path: &Path,
    euid: u32,
    checked_devs: &mut Vec<u64>,
) -> Result<bool, String> {
    let Some(dev) = check_trusted_dir_meta(path, euid)? else {
        return Ok(false);
    };
    if !checked_devs.contains(&dev) {
        if !mount_enforces_ownership(path)? {
            return Ok(false);
        }
        checked_devs.push(dev);
    }
    Ok(true)
}

fn verify_or_create_trusted_base(candidate: &Path, euid: u32) -> Option<PathBuf> {
    if !candidate.is_absolute() {
        return None;
    }
    let mut prefix = PathBuf::new();
    let mut deepest_existing = None;
    let mut missing_tail = Vec::new();
    let mut saw_missing = false;
    for comp in candidate.components() {
        prefix.push(comp);
        if saw_missing {
            missing_tail.push(comp);
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if meta.uid() != euid && meta.uid() != 0 {
                        return None;
                    }
                } else if !meta.is_dir() {
                    return None;
                }
                deepest_existing = Some(prefix.clone());
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                saw_missing = true;
                missing_tail.push(comp);
            }
            Err(_) => return None,
        }
    }
    let existing = deepest_existing?;
    let mut cur = fs::canonicalize(existing).ok()?;
    let mut checked_devs = Vec::new();
    for anc in cur.ancestors() {
        if !check_trusted_dir_and_mount(anc, euid, &mut checked_devs).ok()? {
            return None;
        }
    }
    for comp in missing_tail {
        cur.push(comp);
        match fs::DirBuilder::new().mode(0o700).create(&cur) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
        if !check_trusted_dir_and_mount(&cur, euid, &mut checked_devs).ok()? {
            return None;
        }
    }
    Some(cur)
}

fn trusted_cache_candidates(euid: u32) -> Vec<PathBuf> {
    let candidates = [
        option_env!("CARGO_TARGET_TMPDIR").map(PathBuf::from),
        Some(std::env::temp_dir()),
        Some(PathBuf::from("/tmp")),
    ];
    let mut out = Vec::new();
    for candidate in candidates.into_iter().flatten() {
        if let Some(trusted) = verify_or_create_trusted_base(&candidate, euid)
            && !out.contains(&trusted)
        {
            out.push(trusted);
        }
    }
    assert!(
        !out.is_empty(),
        "no trusted parent directory available for mock executable cache"
    );
    out
}

struct StageDirGuard(PathBuf);

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_exclusive_named_dir(
    parent: &Path,
    prefix: &str,
    expected_uid: u32,
) -> Result<PathBuf, String> {
    for _ in 0..64 {
        let seq = P4_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = parent.join(format!("{prefix}.{}.{}.{seq}", std::process::id(), nanos));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir)
                    .map_err(|err| format!("metadata {}: {err}", dir.display()))?;
                if meta.file_type().is_symlink()
                    || !meta.is_dir()
                    || meta.uid() != expected_uid
                    || (meta.permissions().mode() & 0o777) != 0o700
                {
                    return Err(format!(
                        "created dir {} has unexpected metadata",
                        dir.display()
                    ));
                }
                if check_trusted_dir_meta(&dir, expected_uid)?.is_none() {
                    return Err(format!("created dir {} failed trust checks", dir.display()));
                }
                return Ok(dir);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("failed to create dir {}: {err}", dir.display())),
        }
    }
    Err(format!(
        "exhausted retries creating exclusive dir under {}",
        parent.display()
    ))
}

fn write_isolated_executable(dst: &Path, content: &str) -> Result<(), String> {
    // Write via isolated child so concurrent test forks never inherit a writable FD (Linux ETXTBSY).
    let mut writer = StdCommand::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 0755 \"$1\"", "sh"])
        .arg(dst)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|err| format!("spawn writer for {}: {err}", dst.display()))?;
    writer
        .stdin
        .take()
        .ok_or_else(|| format!("missing writer stdin for {}", dst.display()))?
        .write_all(content.as_bytes())
        .map_err(|err| format!("write {}: {err}", dst.display()))?;
    let write_status = writer
        .wait()
        .map_err(|err| format!("wait writer {}: {err}", dst.display()))?;
    if !write_status.success() {
        return Err(format!(
            "writer exited {} for {}",
            write_status,
            dst.display()
        ));
    }
    Ok(())
}

fn verify_trusted_executable(dst: &Path, expected_content: &str, expected_uid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(dst) else {
        return false;
    };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != expected_uid
        || (meta.permissions().mode() & 0o022) != 0
    {
        panic!(
            "untrusted cached mock executable {}: uid={}, mode={:o}",
            dst.display(),
            meta.uid(),
            meta.permissions().mode() & 0o777
        );
    }
    fs::read(dst).ok().as_deref() == Some(expected_content.as_bytes())
}

fn warmup_executable(dst: &Path) -> Result<(), String> {
    let status = StdCommand::new(dst)
        .env("HV_MOCK_WARMUP", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|err| format!("warmup {}: {err}", dst.display()))?;
    if !status.success() {
        return Err(format!("warmup exited {} for {}", status, dst.display()));
    }
    Ok(())
}

fn try_install_shared_executable(
    dst: &Path,
    content: &str,
    expected_uid: u32,
) -> Result<(), String> {
    if !verify_trusted_executable(dst, content, expected_uid) {
        let parent = dst.parent().expect("script path has parent");
        let stage = StageDirGuard(create_exclusive_named_dir(parent, "stage", expected_uid)?);
        let tmp = stage.0.join("bin");
        write_isolated_executable(&tmp, content)?;
        warmup_executable(&tmp)?;
        match fs::hard_link(&tmp, dst) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if !verify_trusted_executable(dst, content, expected_uid) {
                    return Err(format!(
                        "existing cached mock executable {} failed verification",
                        dst.display()
                    ));
                }
            }
            Err(err) => return Err(format!("hard_link {}: {err}", dst.display())),
        }
    }
    warmup_executable(dst)
}

fn try_install_private_executable(
    dst: &Path,
    content: &str,
    expected_uid: u32,
) -> Result<(), String> {
    let parent = dst.parent().expect("script path has parent");
    let stage = StageDirGuard(create_exclusive_named_dir(parent, "stage", expected_uid)?);
    let tmp = stage.0.join("bin");
    write_isolated_executable(&tmp, content)?;
    fs::rename(&tmp, dst).map_err(|err| format!("rename {}: {err}", dst.display()))?;
    if !verify_trusted_executable(dst, content, expected_uid) {
        return Err(format!(
            "private mock executable {} failed verification",
            dst.display()
        ));
    }
    warmup_executable(dst)
}

fn try_init_shared_pair(
    base: &Path,
    euid: u32,
    tag: u64,
    hc_script: &str,
    app_script: &str,
) -> Result<SharedP4Scripts, String> {
    let dir = base.join(format!("hv-p4-scripts-{euid}-{tag:016x}"));
    ensure_runtime_dir(&dir).map_err(|err| format!("ensure {}: {err}", dir.display()))?;
    let mut checked_devs = Vec::new();
    if !check_trusted_dir_and_mount(&dir, euid, &mut checked_devs)? {
        return Err(format!("dir {} failed trust checks", dir.display()));
    }
    let hc_bin = dir.join("hc");
    let herdr_app_bin = dir.join("herdr-app");
    try_install_shared_executable(&hc_bin, hc_script, euid)?;
    try_install_shared_executable(&herdr_app_bin, app_script, euid)?;
    Ok(SharedP4Scripts {
        hc_bin,
        herdr_app_bin,
    })
}

fn try_init_private_pair(
    base: &Path,
    prefix: &str,
    euid: u32,
    hc_script: &str,
    app_script: &str,
) -> Result<(Arc<StageDirGuard>, PathBuf, PathBuf), String> {
    let priv_dir = create_exclusive_named_dir(base, prefix, euid)?;
    let guard = Arc::new(StageDirGuard(priv_dir));
    let hc_bin = guard.0.join("hc");
    let herdr_app_bin = guard.0.join("herdr-app");
    try_install_private_executable(&hc_bin, hc_script, euid)?;
    try_install_private_executable(&herdr_app_bin, app_script, euid)?;
    Ok((guard, hc_bin, herdr_app_bin))
}

struct AcquiredP4Scripts {
    hc_bin: PathBuf,
    herdr_app_bin: PathBuf,
    private_guard: Option<Arc<StageDirGuard>>,
}

fn acquire_p4_scripts() -> AcquiredP4Scripts {
    static SHARED_SCRIPTS: OnceLock<Option<SharedP4Scripts>> = OnceLock::new();
    type PrivateCacheSlot = Option<(Weak<StageDirGuard>, PathBuf, PathBuf)>;
    static PRIVATE_SCRIPTS: Mutex<PrivateCacheSlot> = Mutex::new(None);

    let euid = effective_uid();
    let tag = fnv1a_64_pair(
        SHARED_P4_HC_SCRIPT.as_bytes(),
        SHARED_P4_APP_SCRIPT.as_bytes(),
    );
    if let Some(shared) = SHARED_SCRIPTS.get_or_init(|| {
        let candidates = trusted_cache_candidates(euid);
        for base in &candidates {
            if let Ok(scripts) =
                try_init_shared_pair(base, euid, tag, SHARED_P4_HC_SCRIPT, SHARED_P4_APP_SCRIPT)
            {
                return Some(scripts);
            }
        }
        None
    }) {
        return AcquiredP4Scripts {
            hc_bin: shared.hc_bin.clone(),
            herdr_app_bin: shared.herdr_app_bin.clone(),
            private_guard: None,
        };
    }

    let mut slot = PRIVATE_SCRIPTS.lock().unwrap();
    if let Some((weak, hc_bin, herdr_app_bin)) = slot.as_ref()
        && let Some(guard) = weak.upgrade()
    {
        return AcquiredP4Scripts {
            hc_bin: hc_bin.clone(),
            herdr_app_bin: herdr_app_bin.clone(),
            private_guard: Some(guard),
        };
    }

    let candidates = trusted_cache_candidates(euid);
    let prefix = format!("hv-p4-priv-{euid}-{tag:016x}");
    let mut errors = Vec::new();
    for base in &candidates {
        match try_init_private_pair(
            base,
            &prefix,
            euid,
            SHARED_P4_HC_SCRIPT,
            SHARED_P4_APP_SCRIPT,
        ) {
            Ok((guard, hc_bin, herdr_app_bin)) => {
                *slot = Some((
                    Arc::downgrade(&guard),
                    hc_bin.clone(),
                    herdr_app_bin.clone(),
                ));
                return AcquiredP4Scripts {
                    hc_bin,
                    herdr_app_bin,
                    private_guard: Some(guard),
                };
            }
            Err(err) => errors.push(err),
        }
    }
    panic!(
        "failed to initialize mock scripts on any trusted candidate: {}",
        errors.join("; ")
    );
}

struct Phase4Harness {
    root: PathBuf,
    runtime_dir: PathBuf,
    state_dir: PathBuf,
    hc_bin: PathBuf,
    herdr_app_bin: PathBuf,
    log_file: PathBuf,
    feed_file: PathBuf,
    seq_file: PathBuf,
    app_mode: String,
    field_name: String,
    secret_val: String,
    _private_scripts_guard: Option<Arc<StageDirGuard>>,
}

impl Phase4Harness {
    fn new(name: &str, app_mode: &str, field_name: &str, secret_val: &str) -> Self {
        let scripts = acquire_p4_scripts();
        let seq = P4_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = PathBuf::from(format!("/tmp/hv-p4-{name}-{pid}-{seq}"));
        let runtime_dir = root.join("run");
        let state_dir = root.join("state");
        let log_file = root.join("hc.log");
        let feed_file = root.join("events-feed.jsonl");
        let seq_file = root.join("events-seq.txt");

        fs::create_dir_all(&runtime_dir).unwrap();
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&log_file, "").unwrap();
        fs::write(&seq_file, "1\n").unwrap();
        fs::write(
            &feed_file,
            "{\"channel\":null,\"seq\":1,\"terminals\":[]}\n",
        )
        .unwrap();

        Self {
            root,
            runtime_dir,
            state_dir,
            hc_bin: scripts.hc_bin,
            herdr_app_bin: scripts.herdr_app_bin,
            log_file,
            feed_file,
            seq_file,
            app_mode: app_mode.to_owned(),
            field_name: field_name.to_owned(),
            secret_val: secret_val.to_owned(),
            _private_scripts_guard: scripts.private_guard,
        }
    }

    fn apply_env(&self, cmd: &mut StdCommand) {
        cmd.env("HERDR_VEIL_HC_BIN", &self.hc_bin)
            .env(HERDR_APP_BIN_ENV, &self.herdr_app_bin)
            .env("HERDR_APP_HOME", self.root.join("herdr-app-home"))
            .env(REMOTE_VEIL_BIN_ENV, herdr_veil_bin())
            .env("HERDR_VEIL_RUNTIME_DIR", &self.runtime_dir)
            .env(STATE_DIR_ENV, &self.state_dir)
            .env("HV_P4_LOG", &self.log_file)
            .env("HV_P4_FEED", &self.feed_file)
            .env("HV_P4_SEQ", &self.seq_file)
            .env("HV_P4_APP_MODE", &self.app_mode)
            .env("HV_P4_APP_FIELD", &self.field_name)
            .env("HV_P4_APP_SECRET", &self.secret_val)
            .env_remove("HERDR_VEIL_IPC");
    }

    fn read_log(&self) -> String {
        fs::read_to_string(&self.log_file).unwrap_or_default()
    }
}

impl Drop for Phase4Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn send_signal(pid: u32, sig: &str) -> std::io::Result<std::process::ExitStatus> {
    StdCommand::new("/bin/sh")
        .args(["-c", "kill -\"$1\" \"$2\"", "sh", sig, &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
}

struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    fn spawn(mut cmd: StdCommand) -> Self {
        Self(Some(cmd.spawn().unwrap()))
    }

    fn terminate_inner(&mut self) -> Result<(), String> {
        let Some(mut child) = self.0.take() else {
            return Ok(());
        };
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("watched child exited prematurely with {status}"));
        }
        let pid = child.id();
        match send_signal(pid, "TERM") {
            Ok(st) if st.success() => {}
            Ok(st) => {
                if let Ok(Some(child_st)) = child.try_wait() {
                    return Err(format!("watched child exited prematurely with {child_st}"));
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to send SIGTERM to pid {pid}: {st}"));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to invoke kill for pid {pid}: {err}"));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => {
                    return Err(format!("watched child exited with {status} on SIGTERM"));
                }
                Ok(None) if Instant::now() >= deadline => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("try_wait failed for pid {pid}: {err}"));
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        Err("watched child did not exit cleanly on SIGTERM within 2s".to_owned())
    }

    fn terminate(&mut self) {
        if let Err(msg) = self.terminate_inner() {
            panic!("{msg}");
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.terminate_inner();
    }
}

fn herdr_veil_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_herdr-veil"))
}

fn send_jsonrpc(
    stdin: &mut impl Write,
    stdout: &mut BufReader<impl std::io::Read>,
    req: &Value,
) -> Value {
    let line = format!("{req}\n");
    stdin.write_all(line.as_bytes()).unwrap();
    stdin.flush().unwrap();

    let mut resp_line = String::new();
    stdout.read_line(&mut resp_line).unwrap();
    assert!(!resp_line.is_empty(), "unexpected EOF from mcp server");
    serde_json::from_str(&resp_line).unwrap()
}

#[test]
fn mcp_stdio_request_secret_to_auto_discovered_exec_and_cleanup_e2e() {
    let secret = "mcp-e2e-secret-value/42+";
    let h = Phase4Harness::new("mcp", "submit", "api_key", secret);

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(150));

    let mut mcp_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut mcp_cmd);
    mcp_cmd
        .env("HC_TERMINAL_ID", "t81")
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut mcp_child = mcp_cmd.spawn().unwrap();
    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());

    // 1. initialize
    let init_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }),
    );
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "herdr-veil");

    // 2. notifications/initialized (must not produce a response)
    mcp_in
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .unwrap();
    mcp_in.flush().unwrap();

    // 3. ping (proves notification was skipped cleanly)
    let ping_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], json!({}));

    // 4. tools/list
    let list_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    );
    assert_eq!(list_resp["result"]["tools"][0]["name"], "request_secret");

    // 5. tools/call request_secret with bind_command
    let bound_cmd = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "printf 'out:%s\\n' \"$API_KEY\"; printf 'err:%s\\n' \"$API_KEY\" >&2".to_owned(),
    ];
    let call_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "request_secret",
                "arguments": {
                    "purpose": "Call test API",
                    "fields": [{ "name": "api_key", "label": "API Key", "masked": true }],
                    "ttl_secs": 60,
                    "bind_command": bound_cmd
                }
            }
        }),
    );
    assert!(!call_resp.to_string().contains(secret));
    assert_eq!(call_resp["result"]["isError"], false);

    let parsed: RequestSecretResult =
        serde_json::from_value(call_resp["result"]["structuredContent"].clone()).unwrap();
    let ref_id = match parsed {
        RequestSecretResult::Ok {
            ref_id,
            expires_in_secs,
            fields,
            bound_command,
        } => {
            assert_eq!(expires_in_secs, 60);
            assert_eq!(fields, vec!["api_key"]);
            assert_eq!(bound_command, Some(bound_cmd.clone()));
            ref_id
        }
        other => panic!("expected Ok result, got {other:?}"),
    };

    let instance_id = parse_ref_id_instance(&ref_id).unwrap().to_owned();
    let sock_path = h.runtime_dir.join(format!("mcp-{instance_id}.sock"));
    assert!(sock_path.exists());
    let sock_mode = fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    // 6. Execute via `herdr-veil exec --ref <ref_id>` WITHOUT HERDR_VEIL_IPC (auto-discovery!).
    let mut exec_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut exec_cmd);
    exec_cmd
        .args(["exec", "--ref", &ref_id, "--env", "api_key=API_KEY", "--"])
        .args(&bound_cmd);
    let exec_out = exec_cmd.output().unwrap();
    assert!(
        exec_out.status.success(),
        "exec stderr: {}",
        String::from_utf8_lossy(&exec_out.stderr)
    );
    assert_eq!(
        String::from_utf8(exec_out.stdout).unwrap(),
        "out:[REDACTED]\n"
    );
    assert_eq!(
        String::from_utf8(exec_out.stderr).unwrap(),
        "err:[REDACTED]\n"
    );

    // 7. Second exec with same ref_id must fail (single-use).
    let mut exec_reuse = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut exec_reuse);
    exec_reuse
        .args(["exec", "--ref", &ref_id, "--env", "api_key=API_KEY", "--"])
        .args(&bound_cmd);
    let reuse_out = exec_reuse.output().unwrap();
    assert_eq!(reuse_out.status.code(), Some(1));

    // 8. Second request_secret with bind_command mismatch destroys ref_id and never spawns child.
    let marker = h.root.join("should-not-exist");
    let call_resp2 = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "request_secret",
                "arguments": {
                    "purpose": "Bound echo",
                    "fields": [{ "name": "api_key", "masked": true }],
                    "bind_command": ["echo", "allowed"]
                }
            }
        }),
    );
    let ref_id2 = match serde_json::from_value::<RequestSecretResult>(
        call_resp2["result"]["structuredContent"].clone(),
    )
    .unwrap()
    {
        RequestSecretResult::Ok { ref_id, .. } => ref_id,
        other => panic!("expected Ok, got {other:?}"),
    };

    let mut mismatch_exec = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut mismatch_exec);
    mismatch_exec.args([
        "exec",
        "--ref",
        &ref_id2,
        "--env",
        "api_key=API_KEY",
        "--",
        "sh",
        "-c",
        &format!("touch '{}'", marker.display()),
    ]);
    assert_eq!(mismatch_exec.output().unwrap().status.code(), Some(1));
    assert!(!marker.exists());

    // Even matching command fails after mismatch invalidated ref_id2.
    let mut post_mismatch = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut post_mismatch);
    post_mismatch.args(["exec", "--ref", &ref_id2, "--", "echo", "allowed"]);
    assert_eq!(post_mismatch.output().unwrap().status.code(), Some(1));

    // 9. Close mcp stdin (EOF) -> server shuts down cleanly and removes socket.
    drop(mcp_in);
    let mcp_status = mcp_child.wait().unwrap();
    assert!(mcp_status.success());
    assert!(!sock_path.exists());

    assert!(!h.read_log().contains(secret));
    watch_child.terminate();
}

#[test]
fn standalone_ask_submits_and_cancels_cleanly() {
    let secret = "standalone-ask-secret-99";
    let h_ok = Phase4Harness::new("ask_ok", "submit", "token", secret);

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h_ok.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_ok = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(150));

    let mut ask_ok = StdCommand::new(herdr_veil_bin());
    h_ok.apply_env(&mut ask_ok);
    ask_ok.env("HC_TERMINAL_ID", "t82").args([
        "ask",
        "--purpose",
        "Standalone publish",
        "--field",
        "token:masked",
        "--env",
        "token=NPM_TOK",
        "--",
        "sh",
        "-c",
        "printf 'tok=%s\\n' \"$NPM_TOK\"; exit 7",
    ]);
    let ok_out = ask_ok.output().unwrap();
    assert_eq!(ok_out.status.code(), Some(7));
    assert_eq!(
        String::from_utf8(ok_out.stdout).unwrap(),
        "tok=[REDACTED]\n"
    );
    assert!(!h_ok.read_log().contains(secret));
    watch_ok.terminate();

    // Cancel path must exit 1 and never spawn the child command.
    let h_cancel = Phase4Harness::new("ask_cancel", "cancel", "token", "");
    let mut watch_cancel_cmd = StdCommand::new(herdr_veil_bin());
    h_cancel.apply_env(&mut watch_cancel_cmd);
    watch_cancel_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_cancel = ChildGuard::spawn(watch_cancel_cmd);
    std::thread::sleep(Duration::from_millis(150));

    let marker = h_cancel.root.join("ask-cancel-marker");
    let mut ask_cancel = StdCommand::new(herdr_veil_bin());
    h_cancel.apply_env(&mut ask_cancel);
    ask_cancel.env("HC_TERMINAL_ID", "t83").args([
        "ask",
        "--purpose",
        "Cancelled publish",
        "--field",
        "token",
        "--env",
        "token=NPM_TOK",
        "--",
        "sh",
        "-c",
        &format!("touch '{}'", marker.display()),
    ]);
    let cancel_out = ask_cancel.output().unwrap();
    assert_eq!(cancel_out.status.code(), Some(1));
    assert!(!marker.exists());
    watch_cancel.terminate();
}

#[test]
fn mcp_stdio_noop_outside_herdr_exposes_no_tools_and_binds_no_socket() {
    let seq = P4_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let root = PathBuf::from(format!("/tmp/hv-p4-mcp-noop-{pid}-{seq}"));
    let runtime_dir = root.join("run");
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());

    let mut mcp_cmd = StdCommand::new(herdr_veil_bin());
    mcp_cmd
        .env_remove("HC_TERMINAL_ID")
        .env_remove("HERDR_VEIL_IPC")
        .env("HERDR_VEIL_HC_BIN", "/usr/bin/false")
        .env("HERDR_VEIL_RUNTIME_DIR", &runtime_dir)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut mcp_child = mcp_cmd.spawn().unwrap();
    let mut mcp_in = mcp_child.stdin.take().unwrap();
    let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap());

    // 1. initialize pins server's supported protocolVersion instead of echoing future client versions.
    let init_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2026-07-28" }
        }),
    );
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "herdr-veil");

    // 2. ping succeeds cleanly.
    let ping_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    assert_eq!(ping_resp["result"], json!({}));

    // 3. tools/list returns an empty tool array outside Herdr.
    let list_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    );
    assert_eq!(list_resp["result"]["tools"], json!([]));

    // 4. No MCP vault socket was created in runtime_dir.
    let entries: Vec<_> = fs::read_dir(&runtime_dir)
        .unwrap()
        .map(|res| res.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries.is_empty(),
        "expected no sockets in runtime_dir, found: {entries:?}"
    );

    // 5. Direct tools/call request_secret returns a clean tool error without crashing.
    let call_resp = send_jsonrpc(
        &mut mcp_in,
        &mut mcp_out,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "request_secret",
                "arguments": { "purpose": "Should fail outside Herdr" }
            }
        }),
    );
    assert_eq!(call_resp["result"]["isError"], true);
    let structured: RequestSecretResult =
        serde_json::from_value(call_resp["result"]["structuredContent"].clone()).unwrap();
    assert!(matches!(structured, RequestSecretResult::Error { .. }));

    // 6. EOF exits cleanly.
    drop(mcp_in);
    let status = mcp_child.wait().unwrap();
    assert!(status.success());
}
