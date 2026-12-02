// User/agent-customized GPUI JS renderers for herdr-veil (preserved across upgrades).
//
// Export functions under `customSkins` keyed by layout name (e.g. "zen", "keep") or "*"
// as a fallback override. Built-in defaults handle Herdr and `herdr-keep` automatically.
//
// Renderer signature:
//   ({ c, sz, layoutKey, vm, slots, actions }) => GPUI element
//
// Safety contract:
// - Never receives bridge Bearer tokens, loopback URLs, InputState instances, or secret values.
// - Render masked inputs with `slots.input(idx)` and wire `actions.submit`, `actions.cancel`,
//   `actions.toggleMask(idx)`, and `actions.close`.
// - Optionally wrap your full canvas with `slots.backdrop(card)`; otherwise `main.js` wraps your
//   returned card in the modal scrim, focus handle, and Esc/Tab/Enter key handler.
// - Throwing or returning null falls back safely to the built-in renderer.
// - After editing, validate with: `herdr-app check ~/.config/herdr-app/mods/herdr-veil`.

export const customSkins = {};
