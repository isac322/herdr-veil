---
description: "Dialog UX minimalism, submitting state guards, custom_skins.js isolation, QuickJS handle cleanup, and Bun/TypeScript tooling rules for herdr-veil UI"
globs:
  - "ui/**"
  - "mods/**"
  - "tests/mod_dialog.test.ts"
  - "package.json"
  - "tsconfig.json"
  - "biome.json"
paths:
  - "ui/**"
  - "mods/**"
  - "tests/mod_dialog.test.ts"
  - "package.json"
  - "tsconfig.json"
  - "biome.json"
---

# `herdr-veil` Dialog UI & Tooling Rules

## 1. Minimal UX & Safe Skin Extensibility

- **Minimal UI copy**: Do not clutter the prompt with low-level injection flags (`stdin`, FD details) or complex denial/counter-proposal inputs; keep `Cancel` simple so users direct follow-ups in their agent harness. Always populate a meaningful `purpose` (command/prompt context fallback, never blank).
- **Layout-agnostic with `custom_skins.js` extensibility**:
  - Auto-detect `herdr-keep` (`isKeep`) for full-bleed styling and adapt to active `theme()` / `settings()` elsewhere.
  - Keep `custom_skins.js` (`({ c, sz, layoutKey, vm, slots, actions }) => element`) as the skin extension point preserved across `scripts/install.py` upgrades. Never pass raw `token`, `bridge_url`, or input values in `vm`, and fall back cleanly to default rendering if a skin throws or returns non-object.

## 2. QuickJS / Security Lifecycle Invariants

- **Immediate scrub & prototype safety**: Assemble `/submit` payloads with `Object.create(null)` (`__proto__`-safe) and call `clearInputs()` synchronously right after serialization.
- **5-path `submitting` guard**: While `this.state === "submitting"`, ignore cancellation and close across all entry points—`Escape`, `cancel()`, header `#veil-close` click, `customSkins` `actions.close`, and `scheduleCountdownTick` expiration—so deferred `200 OK` / `502 Bad Gateway` notices reach the user instead of being dropped after `close()` sets `_closed = true`.
- **502 / error recovery**: Clear inputs and badge, mark `finished = true`, show error `notify()`, and close overlay cleanly.
- **No global `setTimeout` & zero leaked handles**: Always route timers via `cx.timer.after` / `cx.sleep` with generation tokens and release all timers, `InputState`s, and `FocusHandle`s inside `close()`. Keep `checking()` side-effect-free.

## 3. Bun + Biome + TypeScript Only

- Author UI strictly in `ui/*.ts` checked by `biome` + `bun check` + `bun build --check` + `bun test --check` (`bun run check`). **Never introduce Node.js tooling or commit local `*.d.ts` declaration files** (rely on `herdr` dependency types).
- After any `ui/*.ts` edit, run `bun run build:ui` and commit the updated precompiled [mods/herdr-veil/main.js](mods/herdr-veil/main.js) so zero-toolchain installs stay synchronized (`git diff --exit-code -- mods/herdr-veil/main.js` must pass).
