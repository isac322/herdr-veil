# herdr-veil Agent Guide

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before implementing or modifying modules.

## 1. Project Identity & Core Goals

`herdr-veil` is a cross-platform (**Linux, macOS, Windows**) **ephemeral, zero-storage blind secret handoff** plugin and CLI wrapper for Herdr (`herdr-app` + `herdr-core`).

- **Model blindness first**: Credentials (`sudo`, `ssh`, `git`, API tokens) are entered only through a dedicated `herdr-app` dialog and never enter prompts, chats, session transcripts, CLI `argv`, disk files, or terminal PTY scrollback.
- **Standalone & `herdr-keep`-independent**: Must work symmetrically across Linux, macOS, and Windows (both local standalone and remote UI host <-> agent host over `hc label` / `hc events` / `hc exec --on -i`) without coupling to or requiring `herdr-keep`.
- **Zero persistent agent-host daemon & zero storage**: Never persist secrets on disk, SQLite, `.env`, macOS Keychain, Linux Secret Service, or Windows Credential Manager. Keep `MemoryVault` scoped to the `herdr-veil mcp` session (or single-invocation `ask`) and `askpass` per invocation; only the UI host runs `herdr-veil watch` via `herdr-veil service`.
- **Minimal harness intrusion**: Coding agents (`agy`, `claude`, `codex`, `omp`, `pi`) vary widely across environments; keep required harness wrappers and config changes minimal.
- **Minimal attack surface without custom rewrites**: Strip defaults (`default-features = false`), enforce `#[forbid(unsafe_code)]` everywhere except `src/os_priv.rs`, and apply nightly binary hardening (`release.yml`), **without** ripping out trusted core crates (`clap`, `tokio`, `aho-corasick`) in favor of ad-hoc hand-rolled parsers or runtimes.

## 2. Owner-Settled Baseline Contracts (Do Not Undo or Re-Flag)

1. **Same-UID Vault IPC boundary**: MCP/ask-to-`exec` communication uses single-use `ref_id` + `invoked_argv` binding + Base64 over `0700`/`0600` UDS (Unix) or `O:<SID>D:P(A;;GA;;;<SID>)` Named Pipe + `EqualSid` owner verification (Windows). No persistent agent-host daemon.
2. **`min_secret_len = 4`**: Intentionally ignores sub-4-byte values during output redaction so short everyday CLI output tokens are not masked.
3. **`preflight_command_exists` before `take_with_requirements`**: A nonexistent typo command preserves the `ref_id` for immediate retry, whereas an existing mismatched command consumes and invalidates `ref_id`.
4. **`--tty auto` uniform TTY policy**: Attaches a PTY only when all stdio FDs share one TTY (`stdin == stdout == stderr`). Mixed TTY + pipe setups use separate pipes so `stderr` cannot bypass redaction.

## 3. Distribution, Nix & Anti-Drift Quality Loop

- **Zero-toolchain prompt installation**: Precompiled `mods/herdr-veil/main.js` and 5-target release binaries let users install via a single prompt (`RECIPE.md`) with zero `cargo`, `bun`, or `node` prerequisites.
- **Release-only installation paths**: All installation docs and scripts ([RECIPE.md](RECIPE.md), [README.md](README.md), [scripts/install.py](scripts/install.py)) must follow GitHub Releases (`releases/latest` or release version tags) and must never reference `raw.githubusercontent.com/.../main/` or unpinned `git clone` URLs; CI enforces this invariant.
- **README positioning**: Keep [README.md](README.md) concise and anchored on safely entering `sudo`/secrets inside coding agents without model exposure—never frame it as a mere CLI wrapper demo.
- **Nix packaging**: Prefer consuming verified GitHub Release prebuilt archives over building from source in downstream Nix definitions.
- **MSRV synchronization**: Keep `package.rust-version` in [Cargo.toml](Cargo.toml) (`1.88`) synchronized with [README.md](README.md) and [RECIPE.md](RECIPE.md); CI enforces parity.
- **Zero-defect release discipline**: Never cut a release with open security/reliability issues. For non-trivial fixes or regressions, solve root causes structurally (never patch specific test/benchmark inputs) and iterate **`implement -> augmented probes -> multi-agent review -> fix`** until P0–P2 findings reach zero and every invariant here stays intact.

## 4. Scoped Rules (Read Before Editing Matching Files)

| Rule file | Applies to | Scope |
|---|---|---|
| [.agents/rules/exec-and-os-priv.md](.agents/rules/exec-and-os-priv.md) | `src/exec_wrap.rs`, `src/os_priv.rs`, `src/ipc.rs`, `Cargo.toml` | `unsafe` isolation, single kernel pipe `2>&1`, signals, FD/ACL hardening, perf baselines |
| [.agents/rules/watch-mcp-protocol.md](.agents/rules/watch-mcp-protocol.md) | `src/watch.rs`, `src/mcp.rs`, `src/remote.rs`, `src/protocol.rs`, `src/vault_mem.rs`, `src/askpass.rs` | Zero-daemon lifecycle, CAS label cleanup, deferred `/submit` ACK, `vault.revoke` |
| [.agents/rules/ui-mod-and-tooling.md](.agents/rules/ui-mod-and-tooling.md) | `ui/**`, `mods/**`, `tests/mod_dialog.test.ts`, `package.json`, `tsconfig.json`, `biome.json` | Minimal UX, 5-path `submitting` guard, `custom_skins.js` isolation, Bun+TS parity |

## 5. Verification Gate

Run before committing or tagging any release:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
bun run check
git diff --exit-code -- mods/herdr-veil/main.js
test -z "$(find . -path ./node_modules -prune -o -path ./target -prune -o -name '*.d.ts' -print)"
python3 -m py_compile scripts/install.py scripts/uninstall.py scripts/package_release.py
python3 -m unittest -v tests/test_install_py.py
```

Also verify MSRV documentation parity (`Cargo.toml` `rust-version` == `README.md` / `RECIPE.md` `Rust <ver>+`), and run `herdr-app check mods/herdr-veil` on hosts with `herdr-app` installed.
