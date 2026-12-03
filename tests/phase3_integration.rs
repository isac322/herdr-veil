#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use herdr_veil::ipc::ensure_runtime_dir;
use herdr_veil::os_priv::effective_uid;
use herdr_veil::protocol::is_valid_req_id;
use herdr_veil::remote::VEIL_REQUEST_LABEL;
use herdr_veil::watch::{
    HERDR_APP_BIN_ENV, REMOTE_VEIL_BIN_ENV, STATE_DIR_ENV, UI_REQUEST_FILENAME,
};

static P3_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

const SHARED_HC_SCRIPT: &str = r#"#!/bin/sh
set -eu
if [ "${HV_MOCK_WARMUP:-0}" = "1" ]; then
  exit 0
fi

LOG_FILE="${HV_MOCK_LOG:?}"
FEED_FILE="${HV_MOCK_FEED:?}"
SEQ_FILE="${HV_MOCK_SEQ:?}"
EVENTS_MODE="${HV_MOCK_EVENTS_MODE:-normal}"
EXEC_MODE="${HV_MOCK_EXEC_MODE:-normal}"

if [ "$EVENTS_MODE" != "reconnect" ]; then
  line="ARGV:"
  for a in "$@"; do
    line="$line [$a]"
  done
  printf '%s\n' "$line" >> "$LOG_FILE"
fi

cmd="${1:-}"
shift || true
case "$cmd" in
  events)
    case "$EVENTS_MODE" in
      normal)
        exec tail -n +1 -f "$FEED_FILE"
        ;;
      flood)
        awk 'BEGIN { s = ""; for (i = 0; i < 2000; i++) s = s "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"; print s }' >&2
        exec tail -n +1 -f "$FEED_FILE"
        ;;
      reconnect)
        COUNT_FILE="${HV_MOCK_COUNT_FILE:?}"
        REQ_ID="${HV_MOCK_RECON_REQ_ID:?}"
        TERM_ADDR="${HV_MOCK_RECON_TERM:?}"
        LABEL_KEY="${HV_MOCK_RECON_LABEL:?}"
        DISCONNECT_FILE="${HV_MOCK_DISCONNECT_FILE:?}"
        ACK_FILE="${HV_MOCK_DISCONNECT_ACK:?}"
        cur="$(cat "$COUNT_FILE" 2>/dev/null || echo 0)"
        next=$((cur + 1))
        printf '%s\n' "$next" > "$COUNT_FILE"
        if [ "$next" -eq 1 ]; then
          printf '{"seq":1,"terminals":[{"address":"%s","labels":{"%s":"%s"}}]}\n' "$TERM_ADDR" "$LABEL_KEY" "$REQ_ID"
          i=0
          while [ ! -f "$DISCONNECT_FILE" ] && [ "$i" -lt 750 ]; do
            sleep 0.02
            i=$((i + 1))
          done
          if [ -f "$DISCONNECT_FILE" ]; then
            printf '1\n' > "$ACK_FILE"
          fi
          exit 0
        else
          printf '{"seq":1,"terminals":[{"address":"%s","labels":{}}]}\n' "$TERM_ADDR"
          exec tail -n +1 -f "$FEED_FILE"
        fi
        ;;
      *)
        echo "mock hc: unsupported events mode $EVENTS_MODE" >&2
        exit 2
        ;;
    esac
    ;;
  label)
    if [ "${HV_MOCK_UNKNOWN_OK:-0}" = "1" ]; then
      exit 0
    fi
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
    if [ "${HV_MOCK_UNKNOWN_OK:-0}" = "1" ]; then
      exit 0
    fi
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
  ls)
    if [ "${HV_MOCK_LS_EMPTY:-0}" = "1" ]; then
      printf '[]\n'
      exit 0
    fi
    echo "mock hc: unsupported command ls" >&2
    exit 2
    ;;
  exec)
    if [ "$EXEC_MODE" = "recon_meta" ]; then
      exec "${HV_MOCK_VEIL_BIN:?}" meta "${HV_MOCK_RECON_REQ_ID:?}"
    fi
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
    if [ "$EXEC_MODE" = "minpath" ]; then
      export PATH="/usr/bin:/bin"
      export HOME="${HV_MOCK_FAKE_HOME:?}"
    fi
    if [ "$stdin_mode" -eq 1 ]; then
      exec "$@"
    else
      exec "$@" </dev/null
    fi
    ;;
  *)
    if [ "${HV_MOCK_UNKNOWN_OK:-0}" = "1" ]; then
      exit 0
    fi
    echo "mock hc: unsupported command $cmd" >&2
    exit 2
    ;;
esac
"#;

const SHARED_APP_SCRIPT: &str = r#"#!/usr/bin/env python3
import json
import os
import stat
import subprocess
import sys

if os.environ.get("HV_MOCK_WARMUP") == "1":
    sys.exit(0)

MODE = os.environ["HV_MOCK_APP_MODE"]
CALLS_FILE = os.environ.get("HV_MOCK_CALLS_FILE", "")
if CALLS_FILE:
    with open(CALLS_FILE, "a") as f:
        f.write(" ".join(sys.argv[1:]) + "\n")

if MODE == "noop":
    sys.exit(0)

if MODE == "fail":
    sys.stderr.write("mock herdr-app: ui unavailable\n")
    sys.exit(1)

STATE_DIR = os.environ["HERDR_VEIL_STATE_DIR"]
STATE_FILE = os.path.join(STATE_DIR, "ui-request.json")
ADDR_FILE = os.environ["HV_MOCK_ADDR_FILE"]
SECRET = os.environ.get("HV_MOCK_APP_SECRET", "")

st = os.stat(STATE_FILE)
if stat.S_IMODE(st.st_mode) != 0o600:
    sys.stderr.write(f"expected 0600 on {STATE_FILE}, got {oct(stat.S_IMODE(st.st_mode))}\n")
    sys.exit(2)

with open(STATE_FILE, "r") as f:
    desc = json.load(f)

with open(ADDR_FILE, "w") as f:
    f.write(desc["bridge_url"])

if MODE == "submit":
    url = desc["bridge_url"] + "/submit"
    body = json.dumps({"req_id": desc["req_id"], "fields": {"password": SECRET}})
elif MODE == "cancel":
    url = desc["bridge_url"] + "/cancel"
    body = json.dumps({"req_id": desc["req_id"], "reason": "user_cancelled"})
else:
    sys.stderr.write(f"unknown mode {MODE}\n")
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

struct SharedMockScripts {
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
        let seq = P3_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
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
) -> Result<SharedMockScripts, String> {
    let dir = base.join(format!("hv-p3-scripts-{euid}-{tag:016x}"));
    ensure_runtime_dir(&dir).map_err(|err| format!("ensure {}: {err}", dir.display()))?;
    let mut checked_devs = Vec::new();
    if !check_trusted_dir_and_mount(&dir, euid, &mut checked_devs)? {
        return Err(format!("dir {} failed trust checks", dir.display()));
    }
    let hc_bin = dir.join("hc");
    let herdr_app_bin = dir.join("herdr-app");
    try_install_shared_executable(&hc_bin, hc_script, euid)?;
    try_install_shared_executable(&herdr_app_bin, app_script, euid)?;
    Ok(SharedMockScripts {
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

struct AcquiredMockScripts {
    hc_bin: PathBuf,
    herdr_app_bin: PathBuf,
    private_guard: Option<Arc<StageDirGuard>>,
}

fn acquire_mock_scripts() -> AcquiredMockScripts {
    static SHARED_SCRIPTS: OnceLock<Option<SharedMockScripts>> = OnceLock::new();
    type PrivateCacheSlot = Option<(Weak<StageDirGuard>, PathBuf, PathBuf)>;
    static PRIVATE_SCRIPTS: Mutex<PrivateCacheSlot> = Mutex::new(None);

    let euid = effective_uid();
    let tag = fnv1a_64_pair(SHARED_HC_SCRIPT.as_bytes(), SHARED_APP_SCRIPT.as_bytes());
    if let Some(shared) = SHARED_SCRIPTS.get_or_init(|| {
        let candidates = trusted_cache_candidates(euid);
        for base in &candidates {
            if let Ok(scripts) =
                try_init_shared_pair(base, euid, tag, SHARED_HC_SCRIPT, SHARED_APP_SCRIPT)
            {
                return Some(scripts);
            }
        }
        None
    }) {
        return AcquiredMockScripts {
            hc_bin: shared.hc_bin.clone(),
            herdr_app_bin: shared.herdr_app_bin.clone(),
            private_guard: None,
        };
    }

    let mut slot = PRIVATE_SCRIPTS.lock().unwrap();
    if let Some((weak, hc_bin, herdr_app_bin)) = slot.as_ref()
        && let Some(guard) = weak.upgrade()
    {
        return AcquiredMockScripts {
            hc_bin: hc_bin.clone(),
            herdr_app_bin: herdr_app_bin.clone(),
            private_guard: Some(guard),
        };
    }

    let candidates = trusted_cache_candidates(euid);
    let prefix = format!("hv-p3-priv-{euid}-{tag:016x}");
    let mut errors = Vec::new();
    for base in &candidates {
        match try_init_private_pair(base, &prefix, euid, SHARED_HC_SCRIPT, SHARED_APP_SCRIPT) {
            Ok((guard, hc_bin, herdr_app_bin)) => {
                *slot = Some((
                    Arc::downgrade(&guard),
                    hc_bin.clone(),
                    herdr_app_bin.clone(),
                ));
                return AcquiredMockScripts {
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

struct MockWatchHarness {
    root: PathBuf,
    runtime_dir: PathBuf,
    state_dir: PathBuf,
    hc_bin: PathBuf,
    herdr_app_bin: PathBuf,
    log_file: PathBuf,
    feed_file: PathBuf,
    seq_file: PathBuf,
    captured_bridge_addr_file: PathBuf,
    app_calls_file: PathBuf,
    app_mode: String,
    secret_to_submit: String,
    _private_scripts_guard: Option<Arc<StageDirGuard>>,
}

impl MockWatchHarness {
    fn new(name: &str, app_mode: &str, secret_to_submit: &str) -> Self {
        let scripts = acquire_mock_scripts();
        let seq = P3_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = PathBuf::from(format!("/tmp/hv-p3-{name}-{pid}-{seq}"));
        let runtime_dir = root.join("run");
        let state_dir = root.join("state");
        let log_file = root.join("hc.log");
        let feed_file = root.join("events-feed.jsonl");
        let seq_file = root.join("events-seq.txt");
        let captured_bridge_addr_file = root.join("bridge-addr.txt");
        let app_calls_file = root.join("app-calls.txt");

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
            captured_bridge_addr_file,
            app_calls_file,
            app_mode: app_mode.to_owned(),
            secret_to_submit: secret_to_submit.to_owned(),
            _private_scripts_guard: scripts.private_guard,
        }
    }

    fn apply_env(&self, cmd: &mut StdCommand) {
        cmd.env("HERDR_VEIL_HC_BIN", &self.hc_bin)
            .env(HERDR_APP_BIN_ENV, &self.herdr_app_bin)
            .env(REMOTE_VEIL_BIN_ENV, herdr_veil_bin())
            .env("HERDR_VEIL_RUNTIME_DIR", &self.runtime_dir)
            .env(STATE_DIR_ENV, &self.state_dir)
            .env("HV_MOCK_LOG", &self.log_file)
            .env("HV_MOCK_FEED", &self.feed_file)
            .env("HV_MOCK_SEQ", &self.seq_file)
            .env("HV_MOCK_ADDR_FILE", &self.captured_bridge_addr_file)
            .env("HV_MOCK_CALLS_FILE", &self.app_calls_file)
            .env("HV_MOCK_APP_MODE", &self.app_mode)
            .env("HV_MOCK_APP_SECRET", &self.secret_to_submit);
    }

    fn read_log(&self) -> String {
        fs::read_to_string(&self.log_file).unwrap_or_default()
    }

    fn ui_request_path(&self) -> PathBuf {
        self.state_dir.join(UI_REQUEST_FILENAME)
    }

    fn wait_until_clean(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !self.ui_request_path().exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "ui-request.json still present at {}",
            self.ui_request_path().display()
        );
    }

    fn assert_bridge_port_closed(&self) {
        let url = fs::read_to_string(&self.captured_bridge_addr_file).unwrap();
        let host_port = url.strip_prefix("http://").unwrap();
        let addr: SocketAddr = host_port.parse().unwrap();
        assert!(
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err(),
            "expected ephemeral bridge at {addr} to be closed"
        );
    }
}

impl Drop for MockWatchHarness {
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

#[test]
fn watch_e2e_askpass_submit_delivers_secret_closes_port_and_cleans_handoff() {
    let h = MockWatchHarness::new("submit", "submit", "p3-watch-secret!@#");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    // Give `watch` a moment to attach to `hc events --json`.
    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t71")
        .env("SUDO_COMMAND", "nixos-rebuild switch")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "[sudo] password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_out = askpass_cmd.output().unwrap();
    assert!(
        askpass_out.status.success(),
        "askpass stderr: {}",
        String::from_utf8_lossy(&askpass_out.stderr)
    );
    assert_eq!(
        String::from_utf8(askpass_out.stdout).unwrap(),
        "p3-watch-secret!@#\n"
    );

    h.wait_until_clean(Duration::from_secs(3));
    h.assert_bridge_port_closed();

    let log = h.read_log();
    assert!(!log.contains("p3-watch-secret!@#"));
    assert!(log.contains("[exec] [--]"));
    assert!(log.contains("[meta]"));
    assert!(log.contains("[exec] [-i] [--]"));
    assert!(log.contains("[deliver]"));

    watch_child.terminate();
}

#[test]
fn watch_e2e_askpass_cancel_closes_port_and_exits_askpass_nonzero() {
    let h = MockWatchHarness::new("cancel", "cancel", "");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t72")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "SSH passphrase:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_out = askpass_cmd.output().unwrap();
    assert_eq!(askpass_out.status.code(), Some(1));
    assert!(askpass_out.stdout.is_empty());

    h.wait_until_clean(Duration::from_secs(3));
    h.assert_bridge_port_closed();

    watch_child.terminate();
}

#[test]
fn watch_e2e_herdr_app_failure_cancels_request_immediately_without_hanging() {
    let h = MockWatchHarness::new("appfail", "fail", "");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t73")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "30")
        .args(["askpass", "Git password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let started = Instant::now();
    let askpass_out = askpass_cmd.output().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "askpass should abort promptly when herdr-app fails"
    );
    assert_eq!(askpass_out.status.code(), Some(1));
    assert!(askpass_out.stdout.is_empty());

    h.wait_until_clean(Duration::from_secs(3));
    let log = h.read_log();
    assert!(log.contains("[--cancel] [--reason] [herdr_app_unavailable]"));

    watch_child.terminate();
}

#[test]
fn watch_deduplicates_repeated_events_for_same_req_id() {
    let h = MockWatchHarness::new("dedupe", "submit", "dedupe-secret");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HC_TERMINAL_ID", "t74")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "Password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let askpass_child = askpass_cmd.spawn().unwrap();

    // Wait until label is recorded, then inject a duplicate label event for the same req_id.
    let deadline = Instant::now() + Duration::from_secs(5);
    let req_id = loop {
        let log = h.read_log();
        if let Some(rest) = log
            .split(&format!("[label] [t74] [{VEIL_REQUEST_LABEL}="))
            .nth(1)
            && let Some(id) = rest.split(']').next()
            && is_valid_req_id(id)
        {
            break id.to_owned();
        }
        assert!(Instant::now() < deadline, "label never observed");
        std::thread::sleep(Duration::from_millis(20));
    };

    let dup_event = format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{{\"data\":{{\"labels\":{{\"{VEIL_REQUEST_LABEL}\":\"{req_id}\"}}}},\"seq\":999,\"terminal\":\"t74\",\"type\":\"labels\"}}}}\n"
    );
    fs::OpenOptions::new()
        .append(true)
        .open(&h.feed_file)
        .unwrap()
        .write_all(dup_event.as_bytes())
        .unwrap();

    let askpass_out = askpass_child.wait_with_output().unwrap();
    assert!(askpass_out.status.success());
    assert_eq!(
        String::from_utf8(askpass_out.stdout).unwrap(),
        "dedupe-secret\n"
    );

    // Give watcher a brief moment to process the duplicate event and verify herdr-app was called only once.
    std::thread::sleep(Duration::from_millis(150));
    let calls = fs::read_to_string(h.root.join("app-calls.txt")).unwrap();
    assert_eq!(calls.lines().count(), 1, "app calls:\n{calls}");

    watch_child.terminate();
}

#[test]
fn watch_auto_discovers_herdr_veil_under_local_bin_when_hc_path_is_minimal() {
    let h = MockWatchHarness::new("minpath", "submit", "min-path-secret-42");

    let fake_home = h.root.join("fake-home");
    let local_bin = fake_home.join(".local").join("bin");
    fs::create_dir_all(&local_bin).unwrap();
    std::os::unix::fs::symlink(herdr_veil_bin(), local_bin.join("herdr-veil")).unwrap();

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HV_MOCK_EXEC_MODE", "minpath")
        .env("HV_MOCK_FAKE_HOME", &fake_home)
        .env_remove(REMOTE_VEIL_BIN_ENV)
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(150));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HV_MOCK_EXEC_MODE", "minpath")
        .env("HV_MOCK_FAKE_HOME", &fake_home)
        .env("HC_TERMINAL_ID", "t75")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "Sudo password:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = askpass_cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "min-path-secret-42\n"
    );
    h.wait_until_clean(Duration::from_secs(3));
    let log = h.read_log();
    assert!(!log.contains("min-path-secret-42"));
    assert!(
        log.contains("[exec] [--] [sh] [-c]"),
        "expected REMOTE_VEIL_SH_RESOLVER path in hc.log:\n{log}"
    );

    watch_child.terminate();
}

#[test]
fn watch_survives_stderr_flood_and_cancels_active_dialog_on_label_cleared() {
    let h = MockWatchHarness::new("flood", "submit", "flood-secret");

    // Test 1: stderr flood must not deadlock `hc events` delivery.
    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HV_MOCK_EVENTS_MODE", "flood")
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(200));

    let mut askpass_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut askpass_cmd);
    askpass_cmd
        .env("HV_MOCK_EVENTS_MODE", "flood")
        .env("HC_TERMINAL_ID", "t76")
        .env("HERDR_VEIL_ASKPASS_TIMEOUT_SECS", "15")
        .args(["askpass", "Flood test:"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = askpass_cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "flood-secret\n");
    watch_child.terminate();

    // Test 2: VeilSignal::Cleared cancels an active stalled dialog & removes ui-request.json.
    let hc_stall = MockWatchHarness::new("cleared", "noop", "unused");

    let mut watch_cmd2 = StdCommand::new(herdr_veil_bin());
    hc_stall.apply_env(&mut watch_cmd2);
    watch_cmd2
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child2 = ChildGuard::spawn(watch_cmd2);
    std::thread::sleep(Duration::from_millis(150));

    let fake_req = "req_0123456789abcdef0123456789abcdef";
    let listener = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let l =
                herdr_veil::ipc::RequestListener::bind(&hc_stall.runtime_dir, fake_req).unwrap();
            let meta = herdr_veil::protocol::RequestMetadata {
                req_id: fake_req.into(),
                machine: None,
                terminal: Some("t77".into()),
                purpose: "Cleared cancellation test".into(),
                fields: vec![herdr_veil::protocol::FieldSpec::secret("pw", "Password")],
                bind_command: None,
                trigger_kind: None,
                caller_command: None,
                agent: None,
                cwd: None,
                ttl_secs: 60,
                timeout_secs: Some(60),
                expires_at_ms: 0,
            };
            herdr_veil::ipc::write_metadata(&hc_stall.runtime_dir, &meta).unwrap();
            l
        });

    fs::OpenOptions::new()
        .append(true)
        .open(&hc_stall.feed_file)
        .unwrap()
        .write_all(
            format!("{{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{{\"data\":{{\"labels\":{{\"{VEIL_REQUEST_LABEL}\":\"{fake_req}\"}}}},\"seq\":2,\"terminal\":\"t77\",\"type\":\"labels\"}}}}\n").as_bytes(),
        )
        .unwrap();

    let d1 = Instant::now() + Duration::from_secs(3);
    while !hc_stall.ui_request_path().exists() {
        assert!(Instant::now() < d1, "ui-request.json never appeared");
        std::thread::sleep(Duration::from_millis(20));
    }

    fs::OpenOptions::new()
        .append(true)
        .open(&hc_stall.feed_file)
        .unwrap()
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"data\":{\"labels\":{}},\"seq\":3,\"terminal\":\"t77\",\"type\":\"labels\"}}\n",
        )
        .unwrap();
    hc_stall.wait_until_clean(Duration::from_secs(3));
    drop(listener);
    watch_child2.terminate();
}

#[test]
fn standalone_ask_forwards_sigterm_without_orphan_and_preserves_signal_exit() {
    use std::os::unix::process::ExitStatusExt as _;

    let h = MockWatchHarness::new("ask_sigterm", "submit", "ask-sig-secret");
    let pid_file = h.root.join("ask-child.pid");

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child = ChildGuard::spawn(watch_cmd);
    std::thread::sleep(Duration::from_millis(150));

    let mut ask_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut ask_cmd);
    ask_cmd
        .env("HC_TERMINAL_ID", "t78")
        .args([
            "ask",
            "--purpose",
            "Ask SIGTERM orphan check",
            "--tty=never",
            "--env",
            "TOK",
            "--",
            "sh",
            "-c",
            &format!("echo $$ > '{}'; exec sleep 25", pid_file.display()),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut ask_child = ask_cmd.spawn().unwrap();

    let deadline = Instant::now() + Duration::from_secs(12);
    let target_pid: i32 = loop {
        if let Ok(s) = fs::read_to_string(&pid_file)
            && let Ok(p) = s.trim().parse::<i32>()
        {
            break p;
        }
        if let Some(status) = ask_child.try_wait().unwrap() {
            panic!("ask child exited early with {status} before starting target");
        }
        assert!(Instant::now() < deadline, "ask child never started");
        std::thread::sleep(Duration::from_millis(20));
    };

    assert!(send_signal(ask_child.id(), "TERM").unwrap().success());
    let status = ask_child.wait().unwrap();
    assert_eq!(status.signal(), Some(15));

    std::thread::sleep(Duration::from_millis(100));
    let alive = send_signal(target_pid as u32, "0").unwrap().success();
    assert!(
        !alive,
        "orphan child PID {target_pid} remained alive after ask SIGTERM!"
    );

    watch_child.terminate();
}

#[test]
fn watch_reconnect_snapshot_cancels_disappeared_active_dialog() {
    let h = MockWatchHarness::new("reconnect_clear", "noop", "unused");
    let count_file = h.root.join("events_count.txt");
    let disconnect_file = h.root.join("disconnect.flag");
    let ack_file = h.root.join("disconnect.ack");
    let fake_req = "req_fedcba9876543210fedcba9876543210";

    let listener = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let l = herdr_veil::ipc::RequestListener::bind(&h.runtime_dir, fake_req).unwrap();
            let meta = herdr_veil::protocol::RequestMetadata {
                req_id: fake_req.into(),
                machine: None,
                terminal: Some("t79".into()),
                purpose: "Reconnect snapshot cleanup test".into(),
                fields: vec![herdr_veil::protocol::FieldSpec::secret("pw", "Password")],
                bind_command: None,
                trigger_kind: None,
                caller_command: None,
                agent: None,
                cwd: None,
                ttl_secs: 60,
                timeout_secs: Some(60),
                expires_at_ms: 0,
            };
            herdr_veil::ipc::write_metadata(&h.runtime_dir, &meta).unwrap();
            l
        });

    let mut watch_cmd = StdCommand::new(herdr_veil_bin());
    h.apply_env(&mut watch_cmd);
    watch_cmd
        .env("HV_MOCK_EVENTS_MODE", "reconnect")
        .env("HV_MOCK_EXEC_MODE", "recon_meta")
        .env("HV_MOCK_LS_EMPTY", "1")
        .env("HV_MOCK_UNKNOWN_OK", "1")
        .env("HV_MOCK_COUNT_FILE", &count_file)
        .env("HV_MOCK_DISCONNECT_FILE", &disconnect_file)
        .env("HV_MOCK_DISCONNECT_ACK", &ack_file)
        .env("HV_MOCK_RECON_REQ_ID", fake_req)
        .env("HV_MOCK_RECON_TERM", "t79")
        .env("HV_MOCK_RECON_LABEL", VEIL_REQUEST_LABEL)
        .env("HV_MOCK_VEIL_BIN", herdr_veil_bin())
        .arg("watch")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut watch_child = ChildGuard::spawn(watch_cmd);

    let d1 = Instant::now() + Duration::from_secs(3);
    while !h.ui_request_path().exists() {
        assert!(Instant::now() < d1, "ui-request.json never appeared");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Trigger unexpected disconnect on stream #1 only after ui-request.json was observed.
    fs::write(&disconnect_file, "1").unwrap();
    h.wait_until_clean(Duration::from_secs(5));
    assert!(
        ack_file.exists(),
        "mock hc stream #1 must disconnect only after observing marker"
    );
    drop(listener);
    watch_child.terminate();
}
