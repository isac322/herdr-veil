# herdr-veil

Keep passwords, API tokens, and sudo passphrases out of AI coding agent prompts, transcripts, logs, and disk. `herdr-veil` prompts you in a masked dialog inside [Herdr](https://herdr.dev) and injects secrets straight into the target command's memory (`--env`, `--stdin`, or Unix `--fd`), on both the local machine and remote `hc` hosts across Linux, macOS, and Windows.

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

See [RECIPE.md](RECIPE.md) for the security disclosure, approval checklist, and verification commands.

## Why herdr-veil

- Models never see plaintext secrets. `request_secret` returns an opaque, single-use handle (`ref_<instance_id>_<hex>`) instead of the credential.
- Secrets stay in memory only. `herdr-veil` writes nothing to disk, `.env` files, shell history, or OS keychains, and zeroizes secret buffers with `zeroize` on take, expiration, or exit.
- Agent hosts run no background daemon. `askpass` and `ask` exit when their command finishes, and `herdr-veil mcp` runs only for the lifetime of the coding agent session.
- Remote hosts need no extra SSH tunnels. `herdr-veil` signals across `hc label`, `hc events`, and `hc exec [--on <machine>] -i`.
- Minimal harness setup works out of the box. The MCP server resolves `HC_TERMINAL_ID` through ancestor PIDs, falls back across `XDG_RUNTIME_DIR` differences, and probes standard user `bin` directories on remote hosts even when `herdr-core` has a minimal `PATH`.
- Independent from `herdr-keep`. The UI side ships as a standalone `"place": "none"` dialog mod (`mods/herdr-veil`) that leaves existing layouts and mods untouched.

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

While idle, `herdr-veil watch` blocks on `hc events --json` with zero open HTTP ports. The loopback listener on `127.0.0.1` exists only while the dialog is open.

## Usage

### MCP harnesses (`agy`, `claude`, `codex`, `omp`)

Register `herdr-veil mcp` as a stdio MCP server. No wrapper scripts or custom `env_vars` allowlists are required. Because `request_secret` waits up to 300 seconds by default for human input, raise the MCP tool timeout above 300 seconds in harnesses with shorter defaults.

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

Typical agent flow:

1. The agent calls `request_secret` with `purpose`, optional `fields`, optional `ttl_secs` (`1..=300`, default `60`), and optional `bind_command` (for example `["curl", "-fsS", "https://api.example.com"]`).
2. You enter the credential in Herdr's masked dialog. The tool returns `{ "status": "ok", "ref_id": "ref_...", "expires_in_secs": 60, "fields": [...], "bound_command": [...] }`.
3. The agent runs the command through `herdr-veil exec`, which validates `bind_command`, destroys `ref_id` on single-use take, injects the secret only into the child, and replaces raw, Base64, and URL-encoded occurrences in `stdout` and `stderr` with `[REDACTED]` at synchronized line boundaries:

```sh
herdr-veil exec --ref <ref_id> --env secret=API_TOKEN -- curl -fsS https://api.example.com
herdr-veil exec --ref <ref_id> --stdin -- docker login ghcr.io -u octocat --password-stdin
herdr-veil exec --ref <ref_id> --fd 3 -- mytool --token-file /dev/fd/3
```

### Standalone CLI (`pi` and scripts)

When a harness has no MCP client, run `herdr-veil ask` to prompt and inject in one process:

```sh
herdr-veil ask \
  --purpose "Push container image" \
  --field password:masked \
  --stdin=password \
  -- docker login ghcr.io -u octocat --password-stdin
```

Add `--field NAME:plain` for non-secret inputs such as usernames, `--env FIELD=VAR`, or Unix `--fd N[:FIELD]`.

### Interactive prompts (`sudo`, `ssh`, `git`)

`scripts/install.py` installs a `herdr-veil-askpass` multicall alias next to `herdr-veil`. Agents can pass it per command without modifying shell startup files:

```sh
SUDO_ASKPASS=herdr-veil-askpass sudo -A id
SSH_ASKPASS=herdr-veil-askpass SSH_ASKPASS_REQUIRE=force ssh user@host
GIT_ASKPASS=herdr-veil-askpass GIT_TERMINAL_PROMPT=0 git fetch
```

To enable askpass globally in interactive shells, add those exports to your shell profile.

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

See [agents/SKILL.md](agents/SKILL.md) if you want to give agents explicit usage instructions.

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

Run the test suite after source edits:

```bash
cargo test
```

Licensed under the MIT License (see [Cargo.toml](Cargo.toml)).
