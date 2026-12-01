# herdr-veil

Ephemeral, zero-storage blind secret handoff for Herdr (`herdr-app` + `herdr-core`). It lets coding agents (`agy`, `claude`, `codex`, `omp`) use passwords, tokens, and credentials without those values ever entering the model prompt, conversation transcript, terminal PTY, or persistent storage—working seamlessly across local and remote machines (such as `herdr-app` on Linux and `herdr-core` on macOS).

## Core Invariants

1. **Zero persistent storage**: Secrets are never written to disk, environment files, or OS Keychain/Secret Service.
2. **Model-blind**: Plaintext secrets never appear in model prompts, transcripts, terminal scrollback (`hc read`), CLI `argv` (`ps`), logs, or tool outputs.
3. **Herdr-keep independent**: Uses a standalone `"place": "none"` dialog mod (`mods/herdr-veil`) that coexists with `herdr-keep` and any other Herdr layout without modifying them.

## Two Handoff Scenarios

### Scenario A: Interactive Command Prompts (`askpass`)
- Configure `SUDO_ASKPASS`, `SSH_ASKPASS`, or `GIT_ASKPASS` to point to `herdr-veil askpass`.
- When `sudo`, `ssh`, or `git` requests a credential in a non-TTY agent environment, `herdr-veil` opens a masked dialog in `herdr-app` showing the requesting host, terminal, and command context.
- The user input flows directly over stdin (`hc exec --on <machine> -i` when remote) to the waiting `askpass` process, prints once to the caller's stdout, and is zeroized immediately. The model never sees the secret or any intermediate path.

### Scenario B: Agent-Requested Ephemeral Secrets (`mcp` / `ask` + `exec`)
- The agent calls the `request_secret` MCP tool (or CLI) with a purpose, fields, optional TTL (default 60s, max 300s), and optional `bind_command`.
- The user enters the value in the `herdr-app` masked dialog. The agent host's `herdr-veil daemon` holds it strictly in memory (`zeroize`) and returns only a one-time handle (`ref_...`) to the model.
- The agent runs the target command via `herdr-veil exec --ref <ref_id> [--env VAR | --stdin | --fd N] [--] <cmd> [args...]`:
  - Consumes and destroys `ref_id` atomically before spawning the child process.
  - Enforces `bind_command` if one was approved in the dialog.
  - Injects the secret only into the target child process and streams `stdout`/`stderr` through a chunk-safe redactor replacing raw, base64, and URL-encoded forms with `[REDACTED]`.

## Repository Layout

```text
herdr-veil/
├── Cargo.toml
├── AGENTS.md              # Agent development & security invariants
├── README.md
├── docs/
│   └── ARCHITECTURE.md    # Detailed v1 protocol, transport, and milestone spec
├── mods/
│   └── herdr-veil/        # Standalone Herdr.app GPUI/QuickJS dialog mod
│       ├── main.js
│       └── mod.json
└── src/                   # Single Rust binary (askpass, daemon, exec, mcp, watch, deliver)
    ├── main.rs
    ├── lib.rs
    ├── protocol.rs
    ├── vault_mem.rs
    ├── askpass.rs
    ├── exec_wrap.rs
    ├── mcp.rs
    ├── remote.rs
    └── daemon.rs
```
