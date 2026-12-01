# herdr-veil v1 Architecture Specification

## 1. Target Topologies

1. **Primary (Remote Agent <-> Local UI)**:
   - **UI Host (Linux)**: Runs `herdr-app` and `herdr-veil watch`.
   - **Agent Host (macOS)**: Runs `herdr-core` (`hc`), coding agents (`agy`, `claude`, `codex`, `omp`), `herdr-veil daemon`, `herdr-veil askpass`, `herdr-veil mcp`, `herdr-veil exec`, and `herdr-veil deliver`.
2. **Secondary (Same-Host)**:
   - Both `herdr-app` and `herdr-core` run on the same host (`machine == null`). The exact same `hc` signaling and stdin pipe flow applies without an `--on` flag.

## 2. Transport Architecture (Zero Extra SSH Tunnels)

`herdr-veil` reuses `herdr-core`'s existing machine channels (`hc label`, `hc events`, `hc exec --on <machine> -i`) so no custom SSH tunnels or port forwarding are required.

```text
[Agent Host: macOS]                                  [UI Host: Linux]
1. askpass / mcp / ask creates:
   - 0700 runtime dir, 0600 Unix socket
   - non-secret metadata JSON (req_id, terminal,
     machine, purpose, fields, bind_command, exp)
2. Sets terminal label:
   hc label $HC_TERMINAL_ID veil.req=<req_id>  ───▶  3. `herdr-veil watch` (`hc events --json`)
                                                        detects `veil.req=<req_id>` (local or remote).
                                                     4. Fetches non-secret metadata via
                                                        `hc exec [--on <machine>] -- herdr-veil meta <req_id>`.
                                                     5. Registers request + 256-bit Bearer token in
                                                        local loopback HTTP bridge (`127.0.0.1:<port>`),
                                                        writes UI-host 0600 handoff descriptor, and runs:
                                                        `herdr-app do mod.open --name herdr-veil`.
                                                     6. `mods/herdr-veil/main.js` renders masked dialog
                                                        (`InputState.set_masked(true)`).
                                                     7. User submits -> `fetch("http://127.0.0.1:<port>/submit")`
                                                        (memory-only; never CLI argv or disk).
9. `herdr-veil deliver <req_id>` reads stdin   ◀───  8. `herdr-veil watch` pipes secret bytes via:
   and writes to the waiting Unix socket,               `hc exec [--on <machine>] -i -- herdr-veil deliver <req_id>`
   then clears `veil.req=` and zeroizes.                (or `--cancel` / `--timeout`).
```

### Key Transport Rules
- **Metadata has no secrets**: `veil.req=<req_id>` and `herdr-veil meta <req_id>` expose only request ID, machine, terminal address, purpose, field descriptors (`name`, `label`, `masked`), optional `bind_command`, and expiration timestamp.
- **Secrets stay off disk and `argv`**:
  - From `mods/herdr-veil` to `herdr-veil watch`: HTTP `POST` body over `127.0.0.1` authenticated with a per-request 256-bit random Bearer token.
  - From `herdr-veil watch` to Agent Host: `stdin` pipe of `hc exec [--on <machine>] -i -- herdr-veil deliver <req_id>`.
  - From `herdr-veil deliver` to waiting `askpass` or `daemon`: mode `0600` Unix domain socket on the Agent Host.
- **Label cleanup**: Both `deliver` (or `askpass`/`ask` cleanup `Drop` guard) and timeout handlers clear `hc label <terminal> veil.req=`.

## 3. Scenario A: `askpass` Subcommand

Entrypoint for `SUDO_ASKPASS`, `SSH_ASKPASS`, and `GIT_ASKPASS`.

- **Invocation**: Standard askpass contract (`herdr-veil askpass [prompt_text]`).
- **Context enrichment**: Inspect parent process command line / environment (e.g., `SUDO_COMMAND`, parent PID args via `ps -o args= -p $PPID` on Unix) so the dialog clearly displays what command is requesting root/auth.
- **Behavior**:
  1. Opens a temporary mode `0600` Unix socket, writes metadata, sets `veil.req=<req_id>` on `$HC_TERMINAL_ID`.
  2. Waits up to timeout (default 300s) for `deliver` over the Unix socket.
  3. On `Ok(secret)`: writes secret + newline once to stdout, zeroizes buffer, exits `0`.
  4. On `Cancelled` / `Timeout` / `Error`: writes nothing secret, exits non-zero (`1`).
- **Model visibility**: Zero. `sudo`/`ssh`/`git` runs normally; the model only observes the command's exit status and non-secret output.

## 4. Scenario B: `daemon` + `mcp` / `ask` + `exec`

### 4.1 `herdr-veil daemon` (Agent Host)
- Lightweight background process (auto-started on demand or managed as a user service) listening on a mode `0600` Unix socket (`$XDG_RUNTIME_DIR/herdr-veil/daemon.sock` or `~/.local/state/herdr-veil/daemon.sock`).
- **In-memory store (`vault_mem`)**:
  - Keyed by `ref_<random_128bit_hex>`.
  - Holds `SecretEntry { fields: BTreeMap<String, Zeroizing<Vec<u8>>>, bind_command: Option<CommandBinding>, expires_at: Instant }`.
  - Background reaper sweeps expired entries and zeroizes memory.
  - `take(ref_id, invoked_argv)` performs an **atomic remove + binding check**: whether valid, expired, or mismatched, the `ref_id` cannot be reused.

### 4.2 `herdr-veil mcp` & `herdr-veil ask`
- **`herdr-veil mcp`**: Speaks MCP over stdio and exposes `request_secret`:
  - **Input schema**:
    - `purpose: string` (shown to the user in the dialog)
    - `fields: Array<{ name: string, label?: string, masked?: boolean }>` (defaults to `[{ name: "secret", masked: true }]`)
    - `ttl_secs?: number` (default `60`, max `300`)
    - `bind_command?: string[]` (optional exact argv or executable+prefix constraint shown to user for approval)
  - **Output**:
    - `{ status: "ok", ref_id, expires_in_secs, fields: [...], bound_command? }`
    - or `{ status: "cancelled" | "timeout" | "error", message }`
    - **Never** returns secret bytes.

### 4.3 `herdr-veil exec`
- **CLI**:
  ```sh
  herdr-veil exec --ref <ref_id> [--env FIELD=VAR | --env VAR] [--stdin [FIELD]] [--fd N[:FIELD]] [--] <cmd> [args...]
  ```
- **Injection modes**:
  - `--env`: injects into child environment only (`Command::env`), never mutates parent env.
  - `--stdin`: streams the secret field directly to child stdin via pipe.
  - `--fd N`: creates a pipe (cloexec cleared only on the read end mapped to FD `N`, e.g., for `--password-file /dev/fd/3`), writes secret bytes in a background thread, and closes write end.
- **Command Binding Validation**:
  - When `bind_command` was approved at request time, the daemon verifies `<cmd> [args...]` matches the approved binding before releasing the secret. On mismatch, the daemon destroys `ref_id` and returns a binding error.
- **Streaming Output Redactor**:
  - Wraps both child `stdout` and `stderr` pipes concurrently.
  - Builds a match set for every injected secret value (`raw`, `base64_std`, `base64_url`, `url_encoded`), ignoring trivially short inputs (< 4 bytes unless configured).
  - Maintains a tail buffer of length `max_pattern_len - 1` across `read()` chunks so secrets split across buffer boundaries cannot leak unredacted.

## 5. Implementation Milestones & Test Strategy

1. **Phase 1 — Core Memory Store, Protocol, Exec Wrapper & Redactor**
   - Implement `protocol` wire types, `vault_mem` (`Zeroizing`, TTL expiry, atomic single-use `take`, `bind_command` matching), and `exec_wrap` (env/stdin/fd injection + chunk-boundary-safe streaming redactor).
   - **Tests**: Unit & integration tests proving TTL expiry, single-use invalidation, binding rejection, FD injection, and chunk-split redaction across `stdout`/`stderr`.
2. **Phase 2 — `herdr-core` Bridge, `deliver`, and `askpass`**
   - Implement `remote` wrapper over `hc` (`label`, `events`, `exec --on -i`), `deliver`, and `askpass` (`SUDO_ASKPASS` context extraction + Unix socket wait).
   - **Tests**: Mock `hc` binary E2E tests + real `SUDO_ASKPASS` local test.
3. **Phase 3 — UI Watcher (`watch`) + Loopback HTTP Bridge + `mods/herdr-veil`**
   - Implement `herdr-veil watch` (`hc events --json` listener + ephemeral `127.0.0.1` HTTP server with 256-bit Bearer auth + `herdr-app do mod.open --name herdr-veil`).
   - Complete `mods/herdr-veil/main.js` (multi-field form, `bind_command` badge/preview, Show/Hide toggle, Tab/Enter/Esc handling, countdown timer, full handle release).
   - **Tests**: HTTP bridge auth/nonce tests, `node --check`, and `herdr-app check mods/herdr-veil` on Linux.
4. **Phase 4 — `mcp` Server, Packaging & Agent Skill**
   - Implement `herdr-veil mcp` (`request_secret` stdio JSON-RPC), agent skill/instructions (`agents/SKILL.md`), and installer/Nix packaging.
   - **Tests**: MCP protocol round-trip tests + Linux `herdr-app` <-> macOS `herdr-core` real cross-machine E2E test.

## 6. Recommended Crates (Verify Latest Stable Versions Before Adding)

- `clap` (derive CLI parsing)
- `serde`, `serde_json` (IPC, metadata, MCP JSON-RPC)
- `tokio` (async Unix sockets, child process streaming, loopback HTTP or `tiny_http` / `hyper`)
- `zeroize` (guaranteed memory scrubbing)
- `rand` (cryptographic `req_id`, `ref_id`, and Bearer tokens)
- `base64`, `percent-encoding` (derived secret encoding variants for redaction)
