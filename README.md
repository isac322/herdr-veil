# herdr-veil

Cross-platform, ephemeral, zero-storage blind secret handoff for Herdr (`herdr-app` + `herdr-core`) on **Linux, macOS, and Windows**. It lets coding agents (`agy`, `claude`, `codex`, `omp`, `pi`) use passwords, tokens, and credentials without those values ever entering the model prompt, conversation transcript, terminal PTY, or persistent storage—across both same-host and remote setups.

## Core Invariants

1. **Zero persistent storage**: Secrets are never written to disk, environment files, or OS Keychain / Secret Service / Credential Manager.
2. **Model-blind**: Plaintext secrets never appear in model prompts, transcripts, terminal scrollback (`hc read`), CLI `argv` (`ps`), logs, or tool outputs.
3. **Zero agent-host daemon**: Agent hosts run no background daemon—`askpass` and `ask` run per invocation, and `mcp` is spawned/stopped by the coding agent session itself.
4. **Herdr-keep independent**: Uses a standalone `"place": "none"` dialog mod (`mods/herdr-veil`) that coexists with `herdr-keep` and any other layout without modifying them.

## Quickstart Installation

Install on the UI host (plus local agent usage) from source:

```bash
python3 scripts/install.py --from-source --start-service
```

Install on a remote agent-only host (no UI mod or background service):

```bash
python3 scripts/install.py --agent-only --from-source
```

See [RECIPE.md](RECIPE.md) for prompt-driven agent installation across local and remote `hc` machines, and [agents/SKILL.md](agents/SKILL.md) for agent usage rules.

To remove installed binaries, mod files, and the watcher service cleanly:

```bash
python3 scripts/uninstall.py
```

## Usage by Harness

### MCP Harnesses (`agy`, `claude`, `codex`, `omp`)

Register `herdr-veil mcp` as a stdio MCP server with no extra wrapper scripts or `env_vars` overrides (`HC_TERMINAL_ID` is auto-discovered via ancestor PIDs, and `XDG_RUNTIME_DIR` mismatches fall back automatically):

- **Claude Code / Agy / OMP (`mcpServers` JSON)**:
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
- **Codex (`~/.codex/config.toml`)**:
  ```toml
  [mcp_servers.herdr-veil]
  command = "herdr-veil"
  args = ["mcp"]
  ```

The model calls `request_secret` and receives a single-use `ref_<instance_id>_<hex>` handle, then runs commands via:

```sh
herdr-veil exec --ref <ref_id> --env secret=API_TOKEN -- curl -fsS https://api.example.com
```

`herdr-veil exec` auto-discovers the originating `mcp` session's restricted local IPC socket/pipe from `<instance_id>`, enforces any approved `bind_command`, injects secrets only into the child (`--env`, `--stdin`, or Unix `--fd`), and redacts raw, Base64, and URL-encoded forms from `stdout`/`stderr` with `[REDACTED]` at synchronized line boundaries.

### Standalone `ask` (for non-MCP harnesses like `pi`)

```sh
herdr-veil ask \
  --purpose "Push container image" \
  --field password:masked \
  --stdin=password \
  -- docker login ghcr.io -u octocat --password-stdin
```

### Interactive Prompts (`sudo`, `ssh`, `git`) — Optional Shell Setup

`scripts/install.py` installs `herdr-veil-askpass` alongside `herdr-veil`. Agents can pass it per command (`SUDO_ASKPASS=herdr-veil-askpass sudo -A ...`) without touching shell rc files, or you can export it globally:

```sh
export SUDO_ASKPASS="$HOME/.local/bin/herdr-veil-askpass"
export SSH_ASKPASS="$HOME/.local/bin/herdr-veil-askpass"
export SSH_ASKPASS_REQUIRE="force"
export GIT_ASKPASS="$HOME/.local/bin/herdr-veil-askpass"
export GIT_TERMINAL_PROMPT="0"
```

## Repository Layout

```text
herdr-veil/
├── Cargo.toml
├── AGENTS.md              # Agent development & security invariants
├── RECIPE.md              # Prompt-based installation recipe
├── README.md
├── agents/
│   └── SKILL.md           # Coding agent usage guide
├── docs/
│   └── ARCHITECTURE.md    # Detailed v1 protocol, transport, and milestone spec
├── mods/
│   └── herdr-veil/        # Standalone Herdr.app GPUI/QuickJS dialog mod
│       ├── main.js
│       └── mod.json
├── scripts/
│   ├── install.py         # Cross-platform non-destructive installer
│   └── uninstall.py       # Manifest-based uninstaller
├── src/                   # Single Rust binary (askpass, ask, exec, mcp, watch, deliver, meta, service)
│   ├── main.rs
│   ├── lib.rs
│   ├── protocol.rs
│   ├── vault_mem.rs
│   ├── ipc.rs
│   ├── askpass.rs
│   ├── exec_wrap.rs
│   ├── mcp.rs
│   ├── remote.rs
│   ├── watch.rs
│   └── service.rs
└── tests/                 # Phase 1-4 Rust integration tests + installer Python tests
```
