# herdr-veil

Keep passwords, API tokens, and sudo passphrases out of AI coding agent prompts, transcripts, logs, and disk. When an agent or command needs a credential, `herdr-veil` opens a masked input dialog inside [Herdr](https://herdr.dev) and injects the secret straight into the target child process (`--env`, `--stdin`, or Unix `--fd`), on the local machine or any remote `hc` host across Linux, macOS, and Windows.

![herdr-veil prompting in Herdr.app with a masked dialog and redacting secret output in the terminal](assets/media/clips/herdr-veil-demo.png)

*Recorded in `herdr-app`: requesting a staging deploy token, typing into the masked dialog, injecting via memory, and redacting both raw and Base64 output on `stdout`.*

## Install with an agent

Paste either prompt into your coding agent (`claude`, `codex`, `agy`, or `omp`):

- UI host (`herdr-app` desktop, plus any remote `hc` machines you approve):
  ```text
  Read ~/.config/herdr-app/AGENTS.md and https://raw.githubusercontent.com/isac322/herdr-veil/main/RECIPE.md, then install herdr-veil from https://github.com/isac322/herdr-veil and verify with `herdr-veil service status`.
  ```
- Headless agent server (`herdr-core` only, zero background daemons):
  ```text
  Read https://raw.githubusercontent.com/isac322/herdr-veil/main/RECIPE.md and install herdr-veil (--agent-only) from https://github.com/isac322/herdr-veil on this server, then verify with `herdr-veil --version`.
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

When a request arrives from any local or remote terminal, `herdr-veil watch` wakes on the `veil.req` terminal label, opens a one-shot loopback endpoint (`127.0.0.1` with a per-request 256-bit Bearer token), and pops the `Herdr Veil` dialog over the current workspace:

![Herdr Veil dialog showing source terminal, purpose, bound command, masked input, and countdown timer](assets/media/stills/herdr-veil-dialog.png)

The dialog displays the source terminal address (`t1`), the agent's stated `purpose`, the approved command binding, masked inputs with an explicit `Show` toggle, and a live countdown timer (up to 300 seconds by default).

As soon as you press Enter or click `Submit`, the dialog closes, `herdr-veil watch` shuts down the temporary HTTP listener and pipes the bytes straight to the waiting terminal via `hc exec [-i]`, and Herdr confirms delivery in memory. Any accidental echo of the secret or its Base64 or URL-encoded form in `stdout` or `stderr` is replaced with `[REDACTED]`:

![Terminal after submission showing redacted stdout lines and the memory-only delivery notification](assets/media/stills/herdr-veil-redacted.png)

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

Prerequisites: Rust 1.85+ (`cargo`), Python 3, and Herdr (`herdr-core`, plus `herdr-app` on the UI host). On macOS builds outside Nix, set `LIBRARY_PATH="$(xcrun --show-sdk-path)/usr/lib"` if the linker cannot locate system libraries.

UI host (Linux / macOS):

```bash
git clone https://github.com/isac322/herdr-veil.git
cd herdr-veil
python3 scripts/install.py --from-source --start-service
```

Windows PowerShell (UI host):

```powershell
git clone https://github.com/isac322/herdr-veil.git
cd herdr-veil
python scripts\install.py --from-source --start-service
```

Remote agent-only host (installs only `herdr-veil` and `herdr-veil-askpass`, no UI mod or background service):

```bash
git clone https://github.com/isac322/herdr-veil.git
cd herdr-veil
python3 scripts/install.py --agent-only --from-source
```

See [agents/SKILL.md](agents/SKILL.md) for optional coding-agent instructions.

## Uninstall

From your cloned `herdr-veil` directory, run the manifest-based uninstaller to remove binaries, the `herdr-veil` UI mod, and the watcher service without altering unrelated files or `herdr-keep`:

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
```

Licensed under the MIT License (see [Cargo.toml](Cargo.toml)).
