---
description: "Zero-daemon lifecycle, deferred /submit ACK, remote label CAS cleanup, and MCP/askpass contracts"
globs:
  - "src/watch.rs"
  - "src/mcp.rs"
  - "src/remote.rs"
  - "src/protocol.rs"
  - "src/vault_mem.rs"
  - "src/askpass.rs"
paths:
  - "src/watch.rs"
  - "src/mcp.rs"
  - "src/remote.rs"
  - "src/protocol.rs"
  - "src/vault_mem.rs"
  - "src/askpass.rs"
---

# Watch, MCP & Remote Handoff Rules

## 1. Ephemeral Vault & Request Lifecycle

- Keep `MemoryVault` strictly session-scoped inside `herdr-veil mcp` (or single-shot `ask`); never introduce an agent-host background daemon or persistent credential store.
- Enforce atomic single-use `take_with_requirements`:
  - Check `preflight_command_exists` **before** consuming `ref_id` so typos preserves the reference while mismatched real commands destroy it (owner-settled).
  - Serialize concurrent `request_secret` calls per terminal, and immediately `vault.revoke` any `ref_id` created for a request cancelled before reply.
- Zeroize secrets cleanly on `Drop`, timeout, cancellation, and delivery errors.

## 2. Deferred `/submit` ACK & Label Hygiene

- **`watch` HTTP `/submit` must defer response until `deliver` settles**:
  - Keep `SubmitResponder` open while `exec_remote_stdin` runs `hc exec [--on <machine>] -i -- herdr-veil deliver <req_id>`.
  - Return `200 OK` on success and `502 Bad Gateway` (`WatchError::DeliveryFailed`) on delivery failure. Never report premature `200`, and **never** re-queue or reopen the dialog after `DeliveryFailed`.
- **Safe label cleanup (`clear_label_if_matching`)**:
  - Read the terminal's current `veil.req` label via `hc get` and clear `veil.req=` only when the active value matches the owned `req_id`.
- Keep all cross-machine transfers strictly within `hc` (`label`, `events --json`, `exec [--on <machine>] -i`); never add extra SSH tunnels or open background listening ports when idle.
