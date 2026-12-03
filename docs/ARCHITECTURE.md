# herdr-veil v1 Architecture Specification

## 1. Target Topologies (Cross-Platform Matrix)

`herdr-veil` supports **Linux, macOS, and Windows** symmetrically on both sides of the bridge, covering both same-host and heterogeneous remote setups through the exact same `hc` protocol:

| UI Host (`herdr-app` + `watch`) | Agent Host (`herdr-core` + agents) | Transport |
|---|---|---|
| Linux / macOS / Windows | Same machine (`machine == null`) | `hc` local signaling + `hc exec -i` |
| Linux / macOS / Windows | Remote Linux / macOS / Windows (`--on <machine>`) | `hc events --json` + `hc exec --on <machine> -i` |

- **Agent Host runs zero persistent daemons**:
  - `herdr-veil askpass` runs only for the duration of a single `sudo`/`ssh`/`git` askpass prompt.
  - `herdr-veil mcp` is automatically started and terminated by the coding agent (`agy`, `claude`, `codex`, `omp`) for that session and hosts the session-scoped `MemoryVault`.
- **UI Host runs one lightweight watcher (`herdr-veil watch`)**:
  - Managed across OSes via `herdr-veil service install|uninstall|status` (`systemd --user` on Linux, `launchd` LaunchAgent on macOS, Windows Task Scheduler / Startup on Windows) and configured cleanly during prompt-based installation (`RECIPE.md`).
  - Stays asleep blocking on `hc events --json` with **zero open HTTP ports** until a `veil.req` event arrives.

## 2. Transport Architecture (Zero Extra SSH Tunnels)

`herdr-veil` reuses `herdr-core`'s existing machine channels (`hc label`, `hc events`, `hc exec [--on <machine>] -i`) so no custom SSH tunnels or port forwarding are required.

```text
[Agent Host: Linux / macOS / Windows]                [UI Host: Linux / macOS / Windows]
1. askpass / mcp / ask opens local IPC:
   - Unix: 0700 dir + 0600 UDS
   - Windows: current-user ACL Named Pipe
   - non-secret metadata JSON (req_id, terminal,
     machine, purpose, fields, bind_command, exp)
2. Sets terminal label:
   hc label $HC_TERMINAL_ID veil.req=<req_id>  ───▶  3. `herdr-veil watch` (`hc events --json`)
                                                        wakes on `veil.req=<req_id>` (local or remote).
                                                     4. Fetches non-secret metadata via
                                                        `hc exec [--on <machine>] -- herdr-veil meta <req_id>`.
                                                     5. Opens an ON-DEMAND loopback HTTP listener
                                                        (`127.0.0.1:<ephemeral_port>` + 256-bit Bearer token),
                                                        writes UI-host 0600 handoff descriptor, and runs:
                                                        `herdr-app do mod.open --name herdr-veil`.
                                                     6. `mods/herdr-veil/main.js` renders masked dialog
                                                        (`InputState.set_masked(true)`).
                                                     7. User submits -> `fetch("http://127.0.0.1:<port>/submit")`
                                                        (memory-only; never CLI argv or disk).
9. `herdr-veil deliver <req_id>` reads stdin   ◀───  8. `herdr-veil watch` immediately closes the
   and forwards to waiting local IPC,                   ephemeral HTTP listener and pipes secret bytes via:
   then clears `veil.req=` and zeroizes.                `hc exec [--on <machine>] -i -- herdr-veil deliver <req_id>`
                                                        (or `--cancel` / `--timeout`).
```

### Key Transport Rules
- **Metadata has no secrets**: `veil.req=<req_id>` and `herdr-veil meta <req_id>` expose only request ID, machine, terminal address, purpose, field descriptors (`name`, `label`, `masked`), optional `bind_command`, and expiration timestamp.
- **On-demand loopback HTTP lifecycle**: `herdr-veil watch` binds `127.0.0.1:0` only after a request arrives and closes the listener immediately once the request is submitted, cancelled, or timed out.
- **Secrets stay off disk and `argv`**:
  - From `mods/herdr-veil` to `herdr-veil watch`: HTTP `POST` body over `127.0.0.1` authenticated with a per-request 256-bit random Bearer token.
  - From `herdr-veil watch` to Agent Host: `stdin` pipe of `hc exec [--on <machine>] -i -- herdr-veil deliver <req_id>`.
  - From `herdr-veil deliver` to waiting `askpass` or `mcp`: local restricted IPC (mode `0600` UDS on Unix, current-user ACL Named Pipe on Windows).
- **Label cleanup**: Both `deliver` and request `Drop`/timeout handlers clear `hc label <terminal> veil.req=`.
- **Pre-dialog overlay close & manual recovery**: Before writing `ui-request.json` or opening the dialog (`mod.open --name herdr-veil`), `herdr-veil watch` closes any prior `mod-herdr-veil` overlay (`overlay.close`). By default (when `HERDR_VEIL_HERDR_APP_BIN` is unset), the CLI watcher connects directly over `herdr-app.sock` and records the connected GUI host's OS peer identity (`SO_PEERCRED` / `LOCAL_PEERPID` / `SIO_AF_UNIX_GETPEERPID`); an ambiguous close stays guarded while that host remains live and recovers automatically once that host process exits. When an explicit launcher (`HERDR_VEIL_HERDR_APP_BIN`) or public `WatchConfig` caller is used, commands go through that executable instead; if an opaque launcher fails `overlay.close` ambiguously (for example `the window hung up`) without command-settlement or host-exit proof, the watcher keeps its pending-close guard active and rejects subsequent requests with `pending overlay.close guard retained after ambiguous close without host-exit evidence (...); verify that the original Herdr GUI has exited before restarting herdr-veil watch`. Check the UI-host watcher's logs for the full diagnostic. Because `herdr-veil service` only provides `install`, `uninstall`, and `status`, recover safely by verifying that the original Herdr GUI process has exited and then restarting the watcher: foreground users should stop and start `herdr-veil watch`, while installed-service users should restart it through their platform service manager (Linux: `systemctl --user restart herdr-veil-watch.service`; macOS: `launchctl kickstart -k gui/$(id -u)/io.herdr.veil.watch`; Windows: `schtasks /End /TN HerdrVeilWatch && schtasks /Run /TN HerdrVeilWatch`).
- **"Needs you" status while a dialog is open**: Coding agents report their own OSC 7501 root status to `herdr-core`, and `herdr-app` raises "Needs you" (badge + toast) only from that root record; child `id=` records are ignored. While a request is open, the waiting `askpass` / `ask` / `mcp` process therefore briefly takes over the requesting terminal's root record (`src/status.rs`):
  - Agent hosts on Linux and macOS only (Windows has no PTY lookup; there the request runs without the signal). Only when the root currently reports `working` (shells and idle/blocked/done agents are untouched), only when this request owns `veil.req` and no `veil.status.*` backup of any request is on the terminal (single flight: overlapping requests skip the signal), and only for local terminals (a remote agent host runs its own `askpass` / `mcp`, which does this there).
  - Saves the replaced record in the terminal's request-specific `veil.status.<req_id>` label (the agent's own status words; no purpose, field, or secret data), then writes `kind=auth`, the agent's own `app`, a fixed non-secret message, and `state=blocked` (last) to the terminal's PTY, terminated by BEL. The PTY is the controlling terminal of the terminal's root process from `hc get` (Linux `/proc/<pid>/stat`, macOS `proc_pidinfo`), reopened through that process's own descriptor (Linux `/proc/<pid>/fd/<n>`, macOS `proc_pidfdinfo` path); every TTY among its stdin/stdout/stderr must be that device, owned by the current user. It is opened `O_NOCTTY | O_NONBLOCK`, and each write runs with `SIGTTOU` blocked for the writing thread, so a background request is never stopped. If only part of a report fits, BEL is appended: the relay ends the sequence, and a report missing more than its terminator lacks a valid `state`, so the terminal ignores it. Request purpose, fields, and secrets are never written.
  - The backup (base64 JSON of the replaced record, under the request's own key, so no other request can overwrite or erase it) must be stored before anything is written; then the root, `veil.req`, and the backups are read again, and `blocked` is written only if nothing changed and no other backup appeared. A failed save or a change skips the takeover and retires the backup.
  - On every exit path (submit, cancel, timeout, error, signal, aborted cleanup, `Drop`), while the request's own backup is still on the terminal (once a healer retired it, a later takeover may own the root, so nothing is written), the saved record is written back if, at that check, the root shows the takeover (or the not-yet-parsed previous record), and the backup is retired unless that restore may still be pending. While the root does not show the takeover yet (its report may still be unterminated), the restore starts with CAN, which discards that report, so `herdr-core` never applies an obsolete `blocked` or emits a turn for it (verified on 0.1.23); once the takeover is applied, no CAN is sent, so another writer's control string is never cut. If the root shows anything else, the restore is skipped and the backup is retired. The retirement is one bounded `hc label` call that stays owned by the request until it finishes (the `Drop` path waits for it), so process exit can't leave it behind. Each `hc get` is bounded to 1 s; every failure is silent and never affects the request.
  - A request that ends without a takeover of its own, while `veil.req` is empty or names it, settles leftovers of a request that died before cleanup: it restores a stranded takeover from its single saved record (or `working` with the agent's `app` if that is missing or the saved records disagree), re-asserts a `working` root that equals any saved record (a takeover may still sit unterminated in the relay; CAN plus the identical record ends it), and retires the backups. Until then, a leftover backup makes the next request skip the signal.
  - This is a real `blocked` transition, the same one an agent's own permission/question dialog produces: `herdr-core` bumps the terminal `turn`, a parent agent's `hc wait` / notes report the terminal as blocked, and `hc send` refuses (without `--force`) until the dialog ends.
  - Limit: `herdr-core` 0.1.23 applies root reports unconditionally and offers no compare-and-set, so each write follows a separate `hc get`. A report the agent makes between that check and the write (milliseconds; a local `hc get` takes about 10 ms) is overwritten. For example, if the user interrupts the agent at that moment, its `idle` can be replaced by the saved `working` until the agent reports again. Closing this window needs a conditional status update in `herdr-core`.

## 3. Scenario A: `askpass` Subcommand

Entrypoint for `SUDO_ASKPASS` (Unix), `SSH_ASKPASS`, and `GIT_ASKPASS` (Linux/macOS/Windows).

- **Invocation**: Standard askpass contract (`herdr-veil askpass [prompt_text]`).
- **Context enrichment**: Inspect parent process command line / environment (`SUDO_COMMAND`, parent PID args where available) so the dialog clearly displays what command is requesting auth.
- **Behavior**:
  1. Opens a temporary local IPC endpoint, writes non-secret metadata, sets `veil.req=<req_id>` on `$HC_TERMINAL_ID`.
  2. Waits up to timeout (default 300s) for `deliver`.
  3. On `Ok(secret)`: writes secret + newline once to stdout, zeroizes buffer, exits `0`.
  4. On `Cancelled` / `Timeout` / `Error`: writes nothing secret, exits non-zero (`1`).
- **Model visibility**: Zero. `sudo`/`ssh`/`git` runs normally; the model only observes exit status and non-secret output.

## 4. Scenario B: Session-Scoped `mcp` / `ask` + `exec`

### 4.1 `herdr-veil mcp` (Session-Scoped Memory Vault — No Persistent Daemon)
- Coding agents spawn `herdr-veil mcp` over stdio for the duration of an agent session and terminate it when the session ends.
- Inside that process:
  - Hosts `MemoryVault` keyed by `ref_<random_128bit_hex>`, storing `SecretEntry { fields: BTreeMap<String, Zeroizing<Vec<u8>>>, bind_command: Option<CommandBinding>, expires_at: Instant }`.
  - Default TTL 60s (max 300s); background task sweeps expired entries and zeroizes memory.
  - Listens on a session-scoped local IPC endpoint (Unix: `0600` UDS, Windows: current-user ACL Named Pipe), advertised to the agent's child shell commands via `HERDR_VEIL_IPC` (or session-PID lookup when spawned in the same terminal).
  - `take(ref_id, invoked_argv)` performs an **atomic remove + binding check**: whether valid, expired, or mismatched, `ref_id` cannot be reused.
- Exposes MCP tool `request_secret`:
  - **Input schema**: `purpose: string`, `fields: Array<{ name, label?, masked? }>`, `ttl_secs?: number`, `bind_command?: string[]`.
  - **Output**: `{ status: "ok", ref_id, expires_in_secs, fields, bound_command? }` or `{ status: "cancelled" | "timeout" | "error", message }` (**never** returns secret bytes).
- Standalone `herdr-veil ask` can similarly hold a short-lived local IPC endpoint if called outside MCP.

### 4.2 `herdr-veil exec`
- **CLI**:
  ```sh
  herdr-veil exec --ref <ref_id> [--env FIELD=VAR | --env VAR] [--stdin [FIELD]] [--fd N[:FIELD]] [--] <cmd> [args...]
  ```
- **Injection modes**:
  - `--env`: injects into child environment only (`Command::env`), never mutates parent env.
  - `--stdin`: streams the secret field directly to child stdin via pipe.
  - `--fd N` (Unix): creates a pipe mapped to FD `N` in the child (e.g. `--password-file /dev/fd/3`) and closes the write end after streaming.
- **Command Binding Validation**:
  - When `bind_command` was approved at request time, `mcp` verifies `<cmd> [args...]` matches before releasing the secret. On mismatch, `mcp` destroys `ref_id` and returns a binding error.
- **Streaming Output Redactor**:
  - Wraps both child `stdout` and `stderr` pipes concurrently.
  - Matches every injected secret value (`raw`, `base64_std`, `base64_url`, `url_encoded`), ignoring trivially short inputs (< 4 bytes unless configured).
  - Maintains a tail buffer of length `max_pattern_len - 1` across `read()` chunks so secrets split across buffer boundaries cannot leak unredacted.

## 5. Implementation Milestones & Test Strategy

1. **Phase 1 — Core Memory Store, Protocol, Exec Wrapper & Redactor**
   - Implement `protocol` wire types, `vault_mem` (`Zeroizing`, TTL expiry, atomic single-use `take`, `bind_command` matching), and `exec_wrap` (env/stdin/Unix-fd injection + chunk-boundary-safe streaming redactor).
   - **Tests**: Unit & integration tests proving TTL expiry, single-use invalidation, binding rejection, FD/env/stdin injection, and chunk-split redaction across `stdout`/`stderr`.
2. **Phase 2 — `herdr-core` Bridge, Local IPC, `deliver`, and `askpass`**
   - Implement `remote` wrapper over `hc` (`label`, `events`, `exec --on -i`), cross-platform local IPC (`0600` UDS on Unix, Named Pipe on Windows), `deliver`, and `askpass`.
   - **Tests**: Mock `hc` binary E2E tests + real `SUDO_ASKPASS` / `GIT_ASKPASS` test.
3. **Phase 3 — UI Watcher (`watch`), `service`, On-Demand Loopback Bridge & `mods/herdr-veil`**
   - Implement `herdr-veil watch` (`hc events --json` listener + on-demand `127.0.0.1` HTTP server with 256-bit Bearer auth + `herdr-app do mod.open --name herdr-veil`) and `herdr-veil service` (`systemd --user` / `launchd` / Windows Task Scheduler).
   - Complete `mods/herdr-veil/main.js` (multi-field form, `bind_command` preview, Show/Hide toggle, Tab/Enter/Esc handling, countdown timer, full handle release).
   - **Tests**: HTTP bridge auth/nonce/on-demand close tests, `bun run check`, and `herdr-app check mods/herdr-veil`.
4. **Phase 4 — `mcp` Server, Prompt-Based Installer (`RECIPE.md`) & Packaging**
   - Implement `herdr-veil mcp` (`request_secret` MCP stdio JSON-RPC + session-scoped IPC server), `agents/SKILL.md`, and `RECIPE.md` for prompt-driven agent installation across Linux/macOS/Windows (including non-destructive UI-host service registration and remote agent-host binary setup), plus release / Nix packaging.
   - **Tests**: MCP protocol round-trip tests + cross-machine real E2E tests (`herdr-app` <-> remote `herdr-core`).

## 6. Recommended Crates (Verify Latest Stable Versions Before Adding)

- `clap` (derive CLI parsing)
- `serde`, `serde_json` (IPC, metadata, MCP JSON-RPC)
- `tokio` (async IPC, child process streaming, on-demand loopback HTTP)
- `zeroize` (guaranteed memory scrubbing)
- `rand` (cryptographic `req_id`, `ref_id`, and Bearer tokens)
- `base64`, `percent-encoding` (derived secret encoding variants for redaction)
