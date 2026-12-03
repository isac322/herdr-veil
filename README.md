# herdr-veil

Keep passwords, API tokens, and sudo passphrases out of AI coding agent prompts, transcripts, logs, and disk. When an agent (`claude`, `codex`, `omp`, `agy`) or command needs a credential, `herdr-veil` opens a masked input sheet inside [Herdr](https://herdr.dev) and injects the secret straight into the target child process (`--env`, `--stdin`, or Unix `--fd`), locally or on any remote `hc` host across Linux, macOS, and Windows.

![herdr-veil prompting from a coding agent inside Herdr.app and redacting secret output in the terminal](assets/media/clips/herdr-veil-demo.png)

*Recorded in `herdr-app`: a synthetic Claude Code session calls `herdr-veil mcp` (`request_secret`) for a bound `deploy-staging` command, takes a masked token through the Herdr dialog, executes `herdr-veil exec`, and redacts both raw and Base64 token values on `stdout`.*

## Install with an agent

Paste either prompt into your coding agent (`claude`, `codex`, `agy`, or `omp`):

- UI host (`herdr-app` desktop, plus any remote `hc` machines you approve):
  ```text
  Read ~/.config/herdr-app/AGENTS.md and https://github.com/isac322/herdr-veil/releases/latest/download/RECIPE.md, then install the latest release of herdr-veil from https://github.com/isac322/herdr-veil/releases/latest and verify with `herdr-veil service status`.
  ```
- Headless agent server (`herdr-core` only, zero background daemons):
  ```text
  Read https://github.com/isac322/herdr-veil/releases/latest/download/RECIPE.md and install the latest release of herdr-veil (--agent-only) from https://github.com/isac322/herdr-veil/releases/latest on this server, then verify with `herdr-veil --version`.
  ```

See [RECIPE.md](RECIPE.md) for the security disclosure, approval steps, and verification commands.

## When herdr-veil runs

`herdr-veil` triggers only when a credential is actually needed, across both local shells and remote `hc` machines:

| Trigger | How it is invoked | What the model sees |
|---|---|---|
| MCP tool call | Agent (`claude`, `codex`, `agy`, `omp`) calls `request_secret` and runs the command with `herdr-veil exec --ref ...` | Single-use `ref_id` handle, bound command, and redacted `stdout`/`stderr` |
| Askpass prompt | `sudo -A`, `ssh`, or `git` invokes `herdr-veil-askpass` via `SUDO_ASKPASS`, `SSH_ASKPASS`, or `GIT_ASKPASS` | Only the command's exit code and normal output |
| One-shot CLI | Non-MCP harness (`pi`) or shell script runs `herdr-veil ask --purpose ... -- <cmd>` | Only redacted child output and exit code |

On MCP calls, `request_secret` supports `bind_command`. The dialog shows the exact command you are authorizing, and `herdr-veil exec` destroys the `ref_id` immediately if an agent tries to run anything else.

## Inside Herdr

When a secret request arrives from a local or remote terminal, `herdr-veil watch` wakes on the `veil.req` terminal label, opens a one-shot `127.0.0.1` loopback listener with a per-request 256-bit Bearer token, and opens the `Herdr Veil` modal over the active workspace:

![Herdr Veil dialog showing agent name, working directory, bound command, and masked input](assets/media/stills/herdr-veil-dialog.png)

The dialog keeps only what you need to decide:

- **Origin header**: active agent (or terminal ID fallback) and working directory or remote `machine:cwd`, inheriting Herdr's current `theme()` palette and `settings()` typography. When the `herdr-keep` layout is active, it automatically switches to `herdr-keep`'s full-bleed header, sharp `0px` buttons, and flush close control. You can also customize any third-party layout cleanly through GPUI JS renderers in `~/.config/herdr-app/mods/herdr-veil/custom_skins.js` (preserved across upgrades, with safe automatic fallback on errors).
- **Purpose and command**: the stated `purpose` and locked `bind_command` (or askpass caller command), with a warning whenever an MCP call is not bound to a single command.
- **Calm controls**: masked input with an explicit `Show`/`Hide` toggle, a countdown badge shown only in the last 15 seconds, and two clean actions (`Cancel` returns `Esc` immediately and tells MCP agents to stop and wait for your next instruction instead of retrying).

After submission, `herdr-veil watch` closes the ephemeral HTTP port at once and streams the bytes through `hc exec [-i]`. Any accidental echo of the secret or its Base64 or URL-encoded form on `stdout` or `stderr` becomes `[REDACTED]`:

![Coding agent terminal after submission showing [REDACTED] stdout lines and the memory-only delivery toast](assets/media/stills/herdr-veil-redacted.png)

## Why herdr-veil

- Models never read plaintext credentials. Plaintext never enters prompts, transcripts, scrollback (`hc read`), CLI `argv` (`ps`), or tool responses.
- Zero persistent storage. `herdr-veil` never writes secrets to disk, `.env` files, shell history, or OS keychains, and clears memory buffers with `zeroize` on take, expiration, cancel, or exit.
- Zero agent-host daemons. `askpass` and `ask` live only for one command, and `herdr-veil mcp` starts and stops with its coding agent session.
- Zero extra SSH tunnels. Signaling reuses `hc label` and `hc events`, and secret delivery streams through `hc exec [--on <machine>] -i`.
- Minimal configuration. `herdr-veil mcp` discovers `HC_TERMINAL_ID` through ancestor PIDs, handles `XDG_RUNTIME_DIR` differences, and resolves user `bin` directories on remote hosts even when `herdr-core` has a minimal `PATH`.
- Independent from `herdr-keep`. Ships as a standalone `"place": "none"` overlay mod (`mods/herdr-veil`) that coexists with any Herdr layout.

## How it works

```text
Agent host (Linux / macOS / Windows)          UI host (Linux / macOS / Windows)
------------------------------------          ---------------------------------
1. askpass / mcp / ask opens restricted
   local IPC and publishes non-secret
   req_<id> on the Herdr terminal label  --->  2. `herdr-veil watch` wakes on
                                                  `veil.req`, fetches metadata via
                                                  `hc exec`, binds 127.0.0.1:0 with
                                                  a 256-bit Bearer token, and opens
                                                  the `herdr-veil` dialog in Herdr.

4. `deliver` pipes submitted bytes to    <---  3. User submits masked form; `watch`
   local IPC and clears the label;                closes the loopback HTTP port at
   `exec` injects into child process              once and pipes bytes over `hc exec`.
   memory and redacts stdout/stderr.
```

While idle, `herdr-veil watch` blocks on `hc events --json` with zero open HTTP ports.

## Usage

### MCP harnesses (`agy`, `claude`, `codex`, `omp`)

Register `herdr-veil mcp` as a stdio MCP server with no wrapper scripts or custom `env_vars` allowlists. Because `request_secret` waits up to 300 seconds by default for human input, raise the MCP tool timeout above 300 seconds in harnesses with shorter defaults.

Claude Code / Agy (`mcpServers` JSON):

```json
{
  "mcpServers": {
    "herdr-veil": {
      "command": "herdr-veil",
      "args": ["mcp"]
    }
  }
}
```

OMP (`~/.omp/agent/mcp.json`, raising `timeout` from the 120s default):

```json
{
  "mcpServers": {
    "herdr-veil": {
      "command": "herdr-veil",
      "args": ["mcp"],
      "timeout": 330000
    }
  }
}
```

Codex (`~/.codex/config.toml` or `/etc/codex/config.toml`):

```toml
[mcp_servers.herdr-veil]
command = "herdr-veil"
args = ["mcp"]
tool_timeout_sec = 330
```

In a session, the model calls `request_secret` (with `purpose`, optional `fields`, `ttl_secs` `1..=300`, and `bind_command`), receives `ref_<instance_id>_<hex>`, and invokes the target command once:

```sh
herdr-veil exec --ref <ref_id> --env secret=API_TOKEN -- curl -fsS https://api.example.com
herdr-veil exec --ref <ref_id> --stdin -- docker login ghcr.io -u octocat --password-stdin
herdr-veil exec --ref <ref_id> --fd 3 -- mytool --token-file /dev/fd/3
```

### Standalone CLI (`pi` and scripts)

```sh
herdr-veil ask \
  --purpose "Push container image" \
  --field password:masked \
  --stdin=password \
  -- docker login ghcr.io -u octocat --password-stdin
```

Add `--field NAME:plain` for non-secret inputs such as usernames, `--env FIELD=VAR`, or Unix `--fd N[:FIELD]`.

### Interactive prompts (`sudo`, `ssh`, `git`)

`scripts/install.py` installs `herdr-veil-askpass` next to `herdr-veil`. Agents can pass it per command without modifying shell startup files:

```sh
SUDO_ASKPASS=herdr-veil-askpass sudo -A id
SSH_ASKPASS=herdr-veil-askpass SSH_ASKPASS_REQUIRE=force ssh user@host
GIT_ASKPASS=herdr-veil-askpass GIT_TERMINAL_PROMPT=0 git fetch
```

## Manual installation

### Prebuilt release archive (recommended)

GitHub Releases (`herdr-veil-<os>-<arch>.tar.gz` + `SHA256SUMS.txt`) include both the platform-native/static `herdr-veil` Rust binary and the precompiled `mods/herdr-veil/` UI bundle, so only Python 3 and Herdr (`herdr-core`, plus `herdr-app` on the UI host) are needed — no `cargo` or `bun` required.

Supported release targets: `macos-aarch64`, `macos-x86_64`, `linux-x86_64` (static musl), `linux-aarch64` (static musl), and `windows-x86_64`.

UI host (Linux / macOS — verify `SHA256SUMS.txt` and SLSA provenance, then run the bundled installer):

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
python3 "$tmp/herdr-veil/scripts/install.py" --start-service
rm -rf "$tmp"
```

Windows PowerShell (UI host):

```powershell
$tmp = New-Item -ItemType Directory -Path ([IO.Path]::Combine([IO.Path]::GetTempPath(), "herdr-veil-" + [Guid]::NewGuid()))
Invoke-WebRequest -Uri "https://github.com/isac322/herdr-veil/releases/latest/download/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt"
Invoke-WebRequest -Uri "https://github.com/isac322/herdr-veil/releases/latest/download/herdr-veil-windows-x86_64.tar.gz" -OutFile "$tmp\herdr-veil-windows-x86_64.tar.gz"
$expected = (Select-String -Path "$tmp\SHA256SUMS.txt" -Pattern "herdr-veil-windows-x86_64\.tar\.gz$").Line.Split()[0].ToLower()
$actual = (Get-FileHash "$tmp\herdr-veil-windows-x86_64.tar.gz" -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA256 mismatch" }
if (Get-Command gh -ErrorAction SilentlyContinue) { gh attestation verify "$tmp\herdr-veil-windows-x86_64.tar.gz" --repo isac322/herdr-veil }
tar -xzf "$tmp\herdr-veil-windows-x86_64.tar.gz" -C "$tmp"
python "$tmp\herdr-veil\scripts\install.py" --start-service
Remove-Item -Recurse -Force $tmp
```

Remote agent-only host (installs only `herdr-veil` and `herdr-veil-askpass`, no UI mod or background service):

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
python3 "$tmp/herdr-veil/scripts/install.py" --agent-only
rm -rf "$tmp"
```

### Build from source (fallback)

Prerequisites: Rust 1.88+ (`cargo`), Python 3, and Herdr (`mods/herdr-veil/main.js` is committed precompiled, so `bun` is only needed when editing `ui/*.ts`). On macOS builds outside Nix, set `LIBRARY_PATH="$(xcrun --show-sdk-path)/usr/lib"` if the linker cannot locate system libraries.

```bash
TAG="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/isac322/herdr-veil/releases/latest | xargs basename)"
git clone --branch "$TAG" --depth 1 https://github.com/isac322/herdr-veil.git
cd herdr-veil
python3 scripts/install.py --from-source --start-service
```

Remote agent-only host from source:

```bash
TAG="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/isac322/herdr-veil/releases/latest | xargs basename)"
git clone --branch "$TAG" --depth 1 https://github.com/isac322/herdr-veil.git
cd herdr-veil
python3 scripts/install.py --agent-only --from-source
```

See [agents/SKILL.md](agents/SKILL.md) for optional coding-agent instructions.

## Uninstall

From your extracted release archive or checked-out `herdr-veil` release tag, run the manifest-based uninstaller to remove binaries, the `herdr-veil` UI mod, and the watcher service without altering unrelated files or `herdr-keep`:

```bash
python3 scripts/uninstall.py
```

## Security model

| Surface | Enforcement |
|---|---|
| Persistence | Zero disk writes for secrets; zero OS keychain usage; in-memory `Zeroizing` buffers |
| Local IPC | Unix `0700` directory and `0600` sockets; Windows current-user ACL Named Pipes |
| UI bridge | `127.0.0.1` loopback listener bound only while dialog is active; per-request 256-bit Bearer token |
| Remote hop | Non-secret metadata via `hc label` and `meta`; secret bytes via `hc exec [-i]` stdin pipe only |
| Execution | Single-use `ref_id`; optional `bind_command` argv verification; child-only `--env`, `--stdin`, `--fd` |
| Output | Chunk-safe streaming redaction of raw, Base64, and URL-encoded forms across `stdout` and `stderr` |

## Documentation and license

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): v1 protocol, cross-platform matrix, transport diagram, and security design.
- [RECIPE.md](RECIPE.md): Agent installation workflow, security disclosure, and remote deployment steps.
- [agents/SKILL.md](agents/SKILL.md): Concise usage rules for coding agents.
- [assets/media/capture/NOTES.md](assets/media/capture/NOTES.md): Demo capture script, frame checks, and timings.

Run the test suite after source edits:

```bash
cargo test
bun run check
python3 -m unittest tests/test_install_py.py
```

Licensed under the MIT License (see [Cargo.toml](Cargo.toml)).
