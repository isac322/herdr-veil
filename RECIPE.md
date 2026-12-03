# herdr-veil Installation Recipe

Standalone, zero-storage blind secret handoff plugin for Herdr (`herdr-app` + `herdr-core`) on Linux, macOS, and Windows.

Always install from published **GitHub Releases** (`https://github.com/isac322/herdr-veil/releases/latest`), never from unreleased `main` commits.

## 1. Security Disclosure (Required Before Installing)

Tell the user what `herdr-veil` installs and how it handles credentials, then wait for confirmation:

- **Zero persistent storage**: Secrets are never written to disk, SQLite, `.env`, or OS keychains.
- **UI host (`herdr-app` machine)**: Installs `herdr-veil` (and `herdr-veil-askpass`), copies the standalone `"place": "none"` dialog mod into `~/.config/herdr-app/mods/herdr-veil/`, and optionally registers `herdr-veil watch` as a user service (`systemd --user`, `launchd`, or Windows Task Scheduler). Normally `watch` stays idle on `hc events --json` with zero open HTTP ports, opening an ephemeral `127.0.0.1` loopback bridge with a 256-bit Bearer token only while a dialog is open.
- **Agent host (`herdr-core` machine)**: Installs only the `herdr-veil` binary and `herdr-veil-askpass`. Runs **zero background daemons**. Secrets live only inside active `askpass` / `ask` invocations or the agent-managed `herdr-veil mcp` session process.
- **Non-destructive**: User configuration files (`claude`, `codex`, `omp`, shell rc files, `herdr-keep`) are not modified automatically.

## 2. UI Host Installation (`herdr-app` Machine)

Release archives (`herdr-veil-<os>-<arch>.tar.gz`) bundle the native/static `herdr-veil` Rust binary, the precompiled `mods/herdr-veil/` UI bundle (`main.js`, `mod.json`, `custom_skins.js`, `icons/*.svg`), `scripts/install.py`, `scripts/uninstall.py`, and `agents/SKILL.md`. End users do **not** need `cargo`, `rustup`, or `bun` installed.

After user approval, download the archive matching the host OS/architecture (`macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`) plus `SHA256SUMS.txt` from the latest GitHub Release, verify checksums (and build provenance via `gh attestation verify` when `gh` is available), and run the bundled installer:

```bash
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64|Darwin-aarch64) ASSET="herdr-veil-macos-aarch64.tar.gz" ;;
  Darwin-x86_64|Darwin-amd64)  ASSET="herdr-veil-macos-x86_64.tar.gz" ;;
  Linux-x86_64|Linux-amd64)    ASSET="herdr-veil-linux-x86_64.tar.gz" ;;
  Linux-aarch64|Linux-arm64)   ASSET="herdr-veil-linux-aarch64.tar.gz" ;;
  *) echo "Unsupported target: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
tmp="$(mktemp -d)"
curl -fsSL "https://github.com/isac322/herdr-veil/releases/latest/download/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
curl -fsSL "https://github.com/isac322/herdr-veil/releases/latest/download/$ASSET" -o "$tmp/$ASSET"
(cd "$tmp" && (sha256sum -c SHA256SUMS.txt --ignore-missing 2>/dev/null || shasum -a 256 -c SHA256SUMS.txt --ignore-missing))
if command -v gh >/dev/null 2>&1; then gh attestation verify "$tmp/$ASSET" --repo isac322/herdr-veil; fi
tar -xzf "$tmp/$ASSET" -C "$tmp"
python3 "$tmp/herdr-veil/scripts/install.py" --start-service --yes
rm -rf "$tmp"
```

*(Alternatively, extract `install.py` directly or pass `--release --require-attestation` to `scripts/install.py` to enforce SLSA provenance failure when `gh` is missing or unauthenticated.)*

On Windows PowerShell:

```powershell
$tmp = New-Item -ItemType Directory -Path ([IO.Path]::Combine([IO.Path]::GetTempPath(), "herdr-veil-" + [Guid]::NewGuid()))
Invoke-WebRequest -Uri "https://github.com/isac322/herdr-veil/releases/latest/download/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt"
Invoke-WebRequest -Uri "https://github.com/isac322/herdr-veil/releases/latest/download/herdr-veil-windows-x86_64.tar.gz" -OutFile "$tmp\herdr-veil-windows-x86_64.tar.gz"
$expected = (Select-String -Path "$tmp\SHA256SUMS.txt" -Pattern "herdr-veil-windows-x86_64\.tar\.gz$").Line.Split()[0].ToLower()
$actual = (Get-FileHash "$tmp\herdr-veil-windows-x86_64.tar.gz" -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA256 mismatch" }
if (Get-Command gh -ErrorAction SilentlyContinue) { gh attestation verify "$tmp\herdr-veil-windows-x86_64.tar.gz" --repo isac322/herdr-veil }
tar -xzf "$tmp\herdr-veil-windows-x86_64.tar.gz" -C "$tmp"
python "$tmp\herdr-veil\scripts\install.py" --start-service --yes
Remove-Item -Recurse -Force $tmp
```

Fallback on an unsupported OS/architecture (requires Rust `1.88+`; `mods/herdr-veil/main.js` is already precompiled in the repository so `bun` is still not needed — check out the latest release tag rather than `main`):

```bash
TAG="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/isac322/herdr-veil/releases/latest | xargs basename)"
git clone --branch "$TAG" --depth 1 https://github.com/isac322/herdr-veil.git
cd herdr-veil
python3 scripts/install.py --from-source --start-service --yes
```

(Pass `--prebuilt-bin <path>` instead of `--from-source` when deploying a standalone binary.)

## 3. Remote Agent Hosts (`hc machine ls --json`)

1. Inspect configured remote machines:
   ```bash
   hc machine ls --json
   ```
2. If any reachable remote machines exist, list them for the user and ask approval before installing remotely.
3. On each approved remote machine, download, verify, and install the matching latest release archive using `--agent-only` (installs only `herdr-veil` + `herdr-veil-askpass`, zero UI mods and zero background daemons, no `cargo` or `bun` required):
   ```bash
   case "$(uname -s)-$(uname -m)" in
     Darwin-arm64|Darwin-aarch64) ASSET="herdr-veil-macos-aarch64.tar.gz" ;;
     Darwin-x86_64|Darwin-amd64)  ASSET="herdr-veil-macos-x86_64.tar.gz" ;;
     Linux-x86_64|Linux-amd64)    ASSET="herdr-veil-linux-x86_64.tar.gz" ;;
     Linux-aarch64|Linux-arm64)   ASSET="herdr-veil-linux-aarch64.tar.gz" ;;
     *) echo "Unsupported target: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
   esac
   tmp="$(mktemp -d)"
   curl -fsSL "https://github.com/isac322/herdr-veil/releases/latest/download/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
   curl -fsSL "https://github.com/isac322/herdr-veil/releases/latest/download/$ASSET" -o "$tmp/$ASSET"
   (cd "$tmp" && (sha256sum -c SHA256SUMS.txt --ignore-missing 2>/dev/null || shasum -a 256 -c SHA256SUMS.txt --ignore-missing))
   tar -xzf "$tmp/$ASSET" -C "$tmp"
   python3 "$tmp/herdr-veil/scripts/install.py" --agent-only --yes
   rm -rf "$tmp"
   ```
   (If no release matches the remote host's OS/arch, resolve `TAG` from `https://github.com/isac322/herdr-veil/releases/latest` and run `git clone --branch "$TAG" --depth 1 https://github.com/isac322/herdr-veil.git && cd herdr-veil && python3 scripts/install.py --agent-only --from-source --yes`.)
   `herdr-veil watch` automatically probes standard user bin paths (`~/.local/bin`, `~/.nix-profile/bin`, `/etc/profiles/per-user/$USER/bin`, `/usr/local/bin`, `/opt/homebrew/bin`) when invoking `herdr-veil meta|deliver` over `hc exec`, so minimal-`PATH` `herdr-core` daemons work out of the box.

## 4. Verification

1. Check watcher service status on the UI host:
   ```bash
   herdr-veil service status
   ```
2. Validate the UI mod (when `herdr-app` is installed):
   ```bash
   herdr-app check ~/.config/herdr-app/mods/herdr-veil
   ```
3. Register `herdr-veil mcp` in your coding agent config (no `env_vars` overrides or `sudo` wrappers required; `SUDO_ASKPASS` / `SKILL.md` are optional). See the snippets printed by `install.py` or `README.md`.

## 5. Optional: Language & Custom Herdr Layout

Default Herdr and `herdr-keep` (automatic full-bleed detection) work out of the box. For UI language, `herdr-veil` follows `herdr-keep` settings (`keep.settings` / `keep.herdrLanguage` / `keep.systemLocale`) when Keep is active, and `~/.config/herdr-app/settings.json` (`"language": "ko"` or `"en"`) in standalone Herdr without Keep (defaulting to English otherwise).

If the user runs another third-party Herdr layout:

1. Inspect the active layout JSON under `~/.config/herdr-app/layouts/` and its mod UI styles under `~/.config/herdr-app/mods/`.
2. Add a pure GPUI JS view renderer for that layout name inside `~/.config/herdr-app/mods/herdr-veil/custom_skins.js` (`export const customSkins = { "<layout>": ({ c, sz, vm, slots, actions }) => ... };`). Keep `main.js` untouched so upgrades preserve your skin.
3. Verify the updated mod with:
   ```bash
   herdr-app check ~/.config/herdr-app/mods/herdr-veil
   ```

## 6. Uninstall

Download or extract the latest release archive (or use an existing checked-out release tag) and run `scripts/uninstall.py --yes` to remove installed binaries, the UI mod, and the watcher service without touching user configs:

```bash
python3 herdr-veil/scripts/uninstall.py --yes
```
