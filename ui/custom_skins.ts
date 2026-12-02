import type { VeilSkinRegistry } from "./types.ts";

// Built-time placeholder matched cleanly against `./custom_skins.js` (marked external in bun build
// so the QuickJS bundle loads runtime edits from `mods/herdr-veil/custom_skins.js`).
export const customSkins: VeilSkinRegistry = {};
