# herdr-veil Installation Recipe

Standalone, zero-storage blind secret handoff plugin for Herdr (`herdr-app` + `herdr-core`) on Linux, macOS, and Windows.

## 1. Security Disclosure (Required Before Installing)

Tell the user what `herdr-veil` installs and how it handles credentials, then wait for confirmation:

- **Zero persistent storage**: Secrets are never written to disk, SQLite, `.env`, or OS keychains.
- **UI host (`herdr-app` machine)**: Installs `herdr-veil` (and `herdr-veil-askpass`), copies the standalone `"place": "none"` dialog mod into `~/.config/herdr-app/mods/herdr-veil/`, and optionally registers `herdr-veil watch` as a user service (`systemd --user`, `launchd`, or Windows Task Scheduler). Normally `watch` stays idle on `hc events --json` with zero open HTTP ports, opening an ephemeral `127.0.0.1` loopback bridge with a 256-bit Bearer token only while a dialog is open.
- **Agent host (`herdr-core` machine)**: Installs only the `herdr-veil` binary and `herdr-veil-askpass`. Runs **zero background daemons**. Secrets live only inside active `askpass` / `ask` invocations or the agent-managed `herdr-veil mcp` session process.
- **Non-destructive**: User configuration files (`claude`, `codex`, `omp`, shell rc files, `herdr-keep`) are not modified automatically.

## 2. UI Host Installation (`herdr-app` Machine)

Release archives (`herdr-veil-<os>-<arch>.tar.gz`) bundle the native/static `herdr-veil` Rust binary alongside the precompiled `mods/herdr-veil/` UI bundle (`main.js`, `mod.json`, `custom_skins.js`). End users do **not** need `cargo`, `rustup`, or `bun` installed.

After user approval, download and install the latest verified GitHub Release (verifies `SHA256SUMS.txt` and checks SLSA provenance via `gh attestation verify` when `gh` is available; pass `--require-attestation` to enforce hard failure when `gh` is missing or unauthenticated):

```bash
curl -fsSLO https://raw.githubusercontent.com/isac322/herdr-veil/main/scripts/install.py
python3 install.py --release --start-service --yes
```

Or manually download and extract the archive matching the host OS/architecture (`macos-aarch64`, `macos-x86_64`, `linux-x86_64`, `linux-aarch64`, `windows-x86_64`), verify both `SHA256SUMS.txt` and build provenance **before** extracting, and run:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify herdr-veil-<os>-<arch>.tar.gz --repo isac322/herdr-veil  # optional if gh installed
tar -xzf herdr-veil-<os>-<arch>.tar.gz
cd herdr-veil
python3 scripts/install.py --start-service --yes
```

On Windows PowerShell:

```powershell
Invoke-WebRequest -Uri https://raw.githubusercontent.com/isac322/herdr-veil/main/scripts/install.py -OutFile install.py
python install.py --release --start-service --yes
```

Fallback when no release archive is published yet or on an unsupported OS/architecture (requires Rust `1.88+`; `mods/herdr-veil/main.js` is already precompiled in the repository so `bun` is still not needed):

```bash
git clone https://github.com/isac322/herdr-veil.git
cd herdr-veil
python3 scripts/install.py --from-source --start-service --yes
```

(Pass `--prebuilt-bin <path>` instead of `--release` or `--from-source` when deploying a standalone binary.)

## 3. Remote Agent Hosts (`hc machine ls --json`)

1. Inspect configured remote machines:
   ```bash
   hc machine ls --json
   ```
2. If any reachable remote machines exist, list them for the user and ask approval before installing remotely.
3. On each approved remote machine, install from the verified release archive using `--agent-only` (installs only `herdr-veil` + `herdr-veil-askpass`, zero UI mods and zero background daemons, no `cargo` or `bun` required):
   ```bash
   curl -fsSLO https://raw.githubusercontent.com/isac322/herdr-veil/main/scripts/install.py && python3 install.py --release --agent-only --yes && rm -f install.py
   ```
   (If no release matches the remote host's OS/arch, fall back to `git clone https://github.com/isac322/herdr-veil.git && cd herdr-veil && python3 scripts/install.py --agent-only --from-source --yes`.)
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
3. Register `herdr-veil mcp` in your coding agent config (no `env_vars` overrides or `sudo` wrappers required; `SUDO_ASKPASS` / `agents/SKILL.md` are optional). See the snippets printed by `install.py` or `README.md`.

## 5. Optional: Match a Custom Herdr Layout

Default Herdr and `herdr-keep` (automatic full-bleed detection) work out of the box. If the user runs another third-party Herdr layout:

1. Inspect the active layout JSON under `~/.config/herdr-app/layouts/` and its mod UI styles under `~/.config/herdr-app/mods/`.
2. Add a pure GPUI JS view renderer for that layout name inside `~/.config/herdr-app/mods/herdr-veil/custom_skins.js` (`export const customSkins = { "<layout>": ({ c, sz, vm, slots, actions }) => ... };`). Keep `main.js` untouched so upgrades preserve your skin.
3. Verify the updated mod with:
   ```bash
   herdr-app check ~/.config/herdr-app/mods/herdr-veil
   ```

## 6. Uninstall

To cleanly remove installed binaries, the UI mod, and the watcher service without touching user configs:

```bash
python3 scripts/uninstall.py --yes
```
