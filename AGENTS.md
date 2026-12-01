# herdr-veil Agent Guide

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before implementing or modifying modules.

## Project Identity & Non-Goals

`herdr-veil` is an **ephemeral, zero-storage blind secret handoff** tool for Herdr (`herdr-app` + `herdr-core`).

- **Do NOT add persistent vault or storage features.** Never write secrets to disk, SQLite, `.env`, macOS Keychain, Linux Secret Service, or Windows Credential Manager.
- **Do NOT couple with `herdr-keep`.** The UI mod (`mods/herdr-veil`) must remain layout-agnostic (`"place": "none"`, `"overlay": { "kind": "dialog" }`).

## Security Invariants (Mandatory)

1. **No plaintext secrets in `argv`, disk, logs, or terminal PTYs**:
   - Never pass secrets as CLI arguments (not even XOR-obfuscated hex in `argv`).
   - On the UI host (`herdr-app`), the JS mod submits form values over local loopback HTTP (`127.0.0.1` + per-request 256-bit Bearer token) to `herdr-veil watch`.
   - Across machines (UI host -> Agent host), secrets travel strictly via **stdin pipe** (`hc exec [--on <machine>] -i -- herdr-veil deliver <req_id>`).
   - Runtime sockets and metadata files must reside under a mode `0700` directory with mode `0600` permissions, and metadata files must contain zero secret values.
2. **In-memory lifetime & `zeroize`**:
   - Store secrets in `zeroize::Zeroizing<Vec<u8>>` / `Zeroizing<String>`.
   - Zeroize and drop secrets immediately on consumption, expiration, cancellation, or error.
   - `ref_id` handles are strictly **single-use** and atomically removed on `take`.
3. **Output redaction in `herdr-veil exec`**:
   - Stream both `stdout` and `stderr` of the wrapped child process through a chunk-boundary-safe redactor before writing to the parent's output.
   - Redact the raw secret as well as common derived encodings (standard/URL-safe base64, URL-encoded) with `[REDACTED]`.
4. **Command binding (`bind_command`)**:
   - When a request specifies `bind_command`, display the exact approved command in the dialog UI and reject `exec` (while immediately invalidating the `ref_id`) if the invoked command does not match.
5. **Model blindness**:
   - MCP tools (`request_secret`) and CLI `ask` must return only status, `ref_id`, field names, and TTL metadata—never secret values.

## `herdr-app` Mod Rules (`mods/herdr-veil/`)

- **No global `setTimeout`**: Use `cx.timer.after` or `cx.sleep` bound to the view context.
- **Zero handle leaks**: Release every `InputState`, `FocusHandle`, and active timer inside `close()`.
- **Input masking & cleanup**: Call `InputState.set_masked(true)` by default for secret fields, and clear every input via `s.set_value("")` immediately on submit, cancel, or close.
- **Keep `checking()` side-effect-free**: Render a static sample state when `checking()` is `true`.

## Verification Gate

Run all applicable checks before committing any change:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
node --check mods/herdr-veil/main.js
```

When running on the `herdr-app` host (Linux), also run:

```bash
herdr-app check mods/herdr-veil
```
