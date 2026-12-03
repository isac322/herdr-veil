// ui/main.ts
import { h_flex, Input, InputState, v_flex } from "gpui-base";
import {
  div,
  svg,
  View
} from "gpui-kit";
import {
  checking,
  closeOverlay,
  home as home2,
  settings as hostSettings2,
  layout,
  notify,
  props,
  readTextFile as readTextFile2,
  setBadge,
  shared as shared2
} from "herdr";
import { customSkins } from "./custom_skins.js";

// ui/i18n.ts
import { appHome, home, readTextFile, shared } from "herdr";
var VAR_RE = /\{([a-zA-Z0-9_]+)\}/g;
var TRAILING_SLASH_RE = /[\\/]+$/;
var cachedHostLocale;
var EN = {
  trustBanner: "Memory only · Never saved on disk or shown to the agent",
  memoryOnly: "Memory only",
  placeholderMasked: "Password / token",
  unboundWarning: "Not locked to a single command.",
  emptyState: "No active secret request.",
  requiredError: "All fields are required.",
  cancel: "Cancel",
  close: "Close",
  submit: "Submit",
  authorize: "Authorize",
  sending: "Sending...",
  show: "Show",
  hide: "Hide",
  kbdHint: "Esc Cancel · ↵ Submit",
  kbdHintNext: "Esc Cancel · ↵ Next",
  kbdHintElevated: "Esc Cancel · ↵ Authorize",
  remoteFallback: "remote",
  fieldFallback: "Field {index}",
  notifySuccessTitle: "Secret handed off",
  notifySuccessBody: "Delivered in memory only; never saved or shown to the model.",
  notifyErrorTitle: "Secret delivery failed",
  notifyErrorBody: "Could not deliver the secret ({err}). Re-run the command to request again."
};
var KO = {
  trustBanner: "메모리 전용 · 디스크 저장 및 에이전트 노출 차단",
  memoryOnly: "메모리 전용",
  placeholderMasked: "비밀번호 / 토큰",
  unboundWarning: "단일 명령에 잠기지 않은 요청입니다.",
  emptyState: "활성화된 비밀 입력 요청이 없습니다.",
  requiredError: "모든 입력 항목을 입력해야 합니다.",
  cancel: "취소",
  close: "닫기",
  submit: "전달",
  authorize: "승인",
  sending: "전달 중...",
  show: "보기",
  hide: "숨기기",
  kbdHint: "Esc 취소 · ↵ 전달",
  kbdHintNext: "Esc 취소 · ↵ 다음",
  kbdHintElevated: "Esc 취소 · ↵ 승인",
  remoteFallback: "원격",
  fieldFallback: "항목 {index}",
  notifySuccessTitle: "메모리 전용 전달 완료",
  notifySuccessBody: "메모리로만 전달되었으며 저장되거나 모델에 노출되지 않습니다.",
  notifyErrorTitle: "비밀 전달 실패",
  notifyErrorBody: "비밀값을 전달하지 못했습니다 ({err}). 명령을 다시 실행해 요청하세요."
};
var I18N_MESSAGES = {
  en: EN,
  ko: KO
};
function normalizeLocale(raw) {
  if (raw == null)
    return null;
  const s = String(raw).trim().toLowerCase();
  if (!s)
    return null;
  if (s === "ko" || s.startsWith("ko-") || s.startsWith("ko_") || s.includes("korean") || s.includes("한국")) {
    return "ko";
  }
  if (s === "en" || s.startsWith("en-") || s.startsWith("en_") || s.includes("english")) {
    return "en";
  }
  return null;
}
function resolveHerdrSettingsPath() {
  try {
    if (typeof appHome === "function") {
      const base = String(appHome() || "").replace(TRAILING_SLASH_RE, "");
      if (base)
        return `${base}/settings.json`;
    }
    if (typeof home === "function") {
      const h = String(home() || "").replace(TRAILING_SLASH_RE, "");
      if (h)
        return `${h}/.config/herdr-app/settings.json`;
    }
  } catch {}
  return null;
}
async function loadHostSettingsLocale() {
  try {
    const path = resolveHerdrSettingsPath();
    if (!path || typeof readTextFile !== "function") {
      cachedHostLocale = null;
      return null;
    }
    const raw = await readTextFile(path);
    if (!raw) {
      cachedHostLocale = null;
      return null;
    }
    const parsed = JSON.parse(raw);
    const found = normalizeLocale(parsed?.language ?? parsed?.locale ?? parsed?.ui_language);
    cachedHostLocale = found;
    return found;
  } catch {
    cachedHostLocale = null;
    return null;
  }
}
function detectLocale(opts) {
  try {
    const keepSettings = typeof shared === "function" ? shared("keep.settings") : null;
    const pref = normalizeLocale(keepSettings?.language);
    if (pref)
      return pref;
  } catch {}
  const hostPref = opts?.hostLocale !== undefined ? opts.hostLocale : cachedHostLocale ?? null;
  if (hostPref)
    return hostPref;
  try {
    if (typeof shared === "function") {
      const fromHerdr = normalizeLocale(shared("keep.herdrLanguage"));
      if (fromHerdr)
        return fromHerdr;
      const fromSys = normalizeLocale(shared("keep.systemLocale"));
      if (fromSys)
        return fromSys;
    }
  } catch {}
  return "en";
}
function t(locale, key, vars) {
  const dict = I18N_MESSAGES[locale] ?? EN;
  const template = dict[key] ?? EN[key];
  if (!vars)
    return template;
  return template.replace(VAR_RE, (full, name) => Object.hasOwn(vars, name) ? String(vars[name]) : full);
}

// ui/palette.ts
import { settings as hostSettings, theme } from "herdr";
var SHORT_HEX_RE = /^[0-9a-fA-F]{3,4}$/;
var HEX_LONG_RE = /^[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?$/;
function asHexColor(raw, fallback) {
  if (typeof raw !== "string")
    return fallback;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("#"))
    return fallback;
  const clean = trimmed.slice(1);
  if (SHORT_HEX_RE.test(clean) || HEX_LONG_RE.test(clean)) {
    return trimmed;
  }
  return fallback;
}
function hexToRgba(hex) {
  const clean = String(hex || "").replace(/^#/, "");
  const norm = clean.length === 3 || clean.length === 4 ? clean.split("").map((ch) => ch + ch).join("") : clean;
  if (norm.length !== 6 && norm.length !== 8) {
    return { r: 16, g: 185, b: 129, a: 1 };
  }
  const r = Number.parseInt(norm.slice(0, 2), 16);
  const g = Number.parseInt(norm.slice(2, 4), 16);
  const b = Number.parseInt(norm.slice(4, 6), 16);
  const a = norm.length === 8 ? Number.parseInt(norm.slice(6, 8), 16) / 255 : 1;
  if (![r, g, b, a].every(Number.isFinite)) {
    return { r: 16, g: 185, b: 129, a: 1 };
  }
  return { r, g, b, a: Math.max(0, Math.min(1, a)) };
}
function rgbToHex({ r, g, b }) {
  const clamp = (n) => Math.max(0, Math.min(255, Math.round(n))).toString(16).padStart(2, "0");
  return `#${clamp(r)}${clamp(g)}${clamp(b)}`;
}
function rgbaToHex({ r, g, b, a }) {
  const clampByte = (n) => Math.max(0, Math.min(255, Math.round(n))).toString(16).padStart(2, "0");
  const base = `#${clampByte(r)}${clampByte(g)}${clampByte(b)}`;
  if (a >= 0.996)
    return base;
  return `${base}${clampByte(a * 255)}`;
}
function compositeOver(fgHex, bgHex) {
  const fg = hexToRgba(fgHex);
  if (fg.a >= 0.996)
    return rgbToHex(fg);
  const bg = hexToRgba(bgHex);
  const a = fg.a;
  return rgbToHex({
    r: fg.r * a + bg.r * (1 - a),
    g: fg.g * a + bg.g * (1 - a),
    b: fg.b * a + bg.b * (1 - a)
  });
}
function rgbToHsl({ r, g, b }) {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const d = max - min;
  let h = 0;
  const l = (max + min) / 2;
  const s = d === 0 ? 0 : d / (1 - Math.abs(2 * l - 1));
  if (d !== 0) {
    if (max === rn)
      h = (gn - bn) / d % 6;
    else if (max === gn)
      h = (bn - rn) / d + 2;
    else
      h = (rn - gn) / d + 4;
    h *= 60;
    if (h < 0)
      h += 360;
  }
  return { h, s, l };
}
function hslToRgb({ h, s, l }) {
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(h / 60 % 2 - 1));
  const m = l - c / 2;
  let r1 = 0;
  let g1 = 0;
  let b1 = 0;
  if (h < 60) {
    r1 = c;
    g1 = x;
  } else if (h < 120) {
    r1 = x;
    g1 = c;
  } else if (h < 180) {
    g1 = c;
    b1 = x;
  } else if (h < 240) {
    g1 = x;
    b1 = c;
  } else if (h < 300) {
    r1 = x;
    b1 = c;
  } else {
    r1 = c;
    b1 = x;
  }
  return {
    r: (r1 + m) * 255,
    g: (g1 + m) * 255,
    b: (b1 + m) * 255
  };
}
function mixHex(aHex, bHex, weightB) {
  const a = hexToRgba(aHex);
  const b = hexToRgba(bHex);
  const w = Math.max(0, Math.min(1, weightB));
  return rgbToHex({
    r: a.r * (1 - w) + b.r * w,
    g: a.g * (1 - w) + b.g * w,
    b: a.b * (1 - w) + b.b * w
  });
}
function deriveBorderStrong(borderHex, fgHex, isDark) {
  const borderRgba = hexToRgba(borderHex);
  const fgRgba = hexToRgba(fgHex);
  if (borderRgba.a < 0.996) {
    return rgbaToHex({
      r: borderRgba.r * 0.85 + fgRgba.r * 0.15,
      g: borderRgba.g * 0.85 + fgRgba.g * 0.15,
      b: borderRgba.b * 0.85 + fgRgba.b * 0.15,
      a: Math.min(0.6, borderRgba.a + (isDark ? 0.12 : 0.16))
    });
  }
  return mixHex(borderHex, fgHex, isDark ? 0.14 : 0.18);
}
function relLum(hex) {
  const { r, g, b } = hexToRgba(hex);
  const lin = [r, g, b].map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * (lin[0] ?? 0) + 0.7152 * (lin[1] ?? 0) + 0.0722 * (lin[2] ?? 0);
}
function contrastRatio(hexA, hexB) {
  const l1 = relLum(hexA);
  const l2 = relLum(hexB);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}
function isHexDark(hex) {
  const { r, g, b } = hexToRgba(hex);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 140;
}
function opaqueHoverBg(bg, fg) {
  const fgLight = !isHexDark(fg);
  const primary = fgLight ? mixHex(bg, "#000000", 0.16) : mixHex(bg, "#ffffff", 0.16);
  if (contrastRatio(primary, fg) >= 4.5)
    return primary;
  const secondary = isHexDark(bg) ? mixHex(bg, "#ffffff", 0.14) : mixHex(bg, "#000000", 0.14);
  if (contrastRatio(secondary, fg) >= 4.5)
    return secondary;
  return bg;
}
function isGreenHue(hex) {
  if (!hex?.startsWith("#"))
    return false;
  const { h, s } = rgbToHsl(hexToRgba(hex));
  return s >= 0.16 && h >= 92 && h <= 176;
}
function tuneForContrast(seedHex, targetBg, minRatio, preferDarker, altBg) {
  const meets = (hex) => contrastRatio(hex, targetBg) >= minRatio && (!altBg || contrastRatio(hex, altBg) >= 4.5);
  const meetsAaDual = (hex) => contrastRatio(hex, targetBg) >= 4.5 && (!altBg || contrastRatio(hex, altBg) >= 4.5);
  if (meets(seedHex))
    return seedHex;
  const hsl = rgbToHsl(hexToRgba(seedHex));
  const s = Math.min(0.82, Math.max(0.45, hsl.s));
  const search = (darker, requireAlt) => {
    const step = darker ? -0.02 : 0.02;
    let l = hsl.l;
    for (let i = 0;i < 48; i++) {
      l = Math.max(0.02, Math.min(0.98, l + step));
      const cand = rgbToHex(hslToRgb({ h: hsl.h, s, l }));
      if (contrastRatio(cand, targetBg) >= minRatio && (!requireAlt || !altBg || contrastRatio(cand, altBg) >= 4.5)) {
        return cand;
      }
    }
    return null;
  };
  const dualMatch = search(preferDarker, true) ?? search(!preferDarker, true) ?? (meets("#051910") ? "#051910" : meets("#000000") ? "#000000" : meets("#ffffff") ? "#ffffff" : meetsAaDual("#000000") ? "#000000" : meetsAaDual("#ffffff") ? "#ffffff" : null);
  if (dualMatch)
    return dualMatch;
  return search(preferDarker, false) ?? search(!preferDarker, false) ?? (contrastRatio("#051910", targetBg) >= minRatio ? "#051910" : contrastRatio("#000000", targetBg) >= contrastRatio("#ffffff", targetBg) ? "#000000" : "#ffffff");
}
function resolvePalette(tTok, hs) {
  const tok = tTok ?? {};
  const fallbackBgGuess = hs?.dark === false ? "#ffffff" : "#09090b";
  const isDark = typeof hs?.dark === "boolean" ? hs.dark : isHexDark(compositeOver(asHexColor(tok.background ?? tok.popover, fallbackBgGuess), fallbackBgGuess));
  const defaultBg = isDark ? "#08090b" : "#ffffff";
  const appBg = compositeOver(asHexColor(tok.background, defaultBg), defaultBg);
  const popover = compositeOver(asHexColor(tok.popover, isDark ? "#141821" : "#ffffff"), appBg);
  const surfaceDark = isHexDark(popover);
  const canvas = compositeOver(asHexColor(tok.canvas ?? tok.background, appBg), appBg);
  const chrome = compositeOver(asHexColor(tok.chrome, surfaceDark ? "#0e1016" : "#f2f4f8"), popover);
  const raised = compositeOver(asHexColor(tok.raised, surfaceDark ? "#1a202d" : "#e6eaf1"), popover);
  const hover = compositeOver(asHexColor(tok.hover, surfaceDark ? "#212838" : "#dde3ed"), popover);
  const border = asHexColor(tok.border, surfaceDark ? "#1c212c" : "#dde2ec");
  const fg = compositeOver(asHexColor(tok.foreground, surfaceDark ? "#f3f4f6" : "#111827"), popover);
  const muted = compositeOver(asHexColor(tok.muted, surfaceDark ? "#9ca3af" : "#4b5563"), popover);
  const dim = compositeOver(asHexColor(tok.dim, surfaceDark ? "#9aa3b2" : "#525965"), popover);
  const accent = compositeOver(asHexColor(tok.accent, surfaceDark ? "#2563eb" : "#1d4ed8"), popover);
  const accentText = compositeOver(asHexColor(tok.accent_text, surfaceDark ? "#60a5fa" : "#1d4ed8"), popover);
  const solid = compositeOver(asHexColor(tok.solid, fg), popover);
  const solidFg = compositeOver(asHexColor(tok.solid_foreground, surfaceDark ? "#08090b" : "#ffffff"), solid);
  const blockedSeed = compositeOver(asHexColor(tok.blocked, surfaceDark ? "#f59e0b" : "#b45309"), popover);
  const dangerSeed = compositeOver(asHexColor(tok.ansi1, surfaceDark ? "#f87171" : "#b91c1c"), popover);
  const doneToken = asHexColor(tok.done, "");
  const doneRaw = doneToken ? compositeOver(doneToken, popover) : "";
  const ansi2Token = asHexColor(tok.ansi2, "");
  const ansi2Raw = ansi2Token ? compositeOver(ansi2Token, popover) : "";
  let trustSource = "fallback";
  let seedHex = surfaceDark ? "#34d399" : "#059669";
  if (doneRaw && isGreenHue(doneRaw)) {
    seedHex = doneRaw;
    trustSource = "done";
  } else if (ansi2Raw && isGreenHue(ansi2Raw)) {
    seedHex = ansi2Raw;
    trustSource = "ansi2";
  }
  const seedHsl = rgbToHsl(hexToRgba(seedHex));
  const baseH = seedHsl.h;
  const baseS = Math.max(0.48, Math.min(0.78, seedHsl.s));
  let trustPrimary = rgbToHex(hslToRgb({
    h: baseH,
    s: baseS,
    l: surfaceDark ? Math.max(0.56, Math.min(0.68, seedHsl.l)) : Math.min(0.36, Math.max(0.24, seedHsl.l))
  }));
  let trustFg = "#ffffff";
  const darkFg = "#051910";
  if (contrastRatio(trustPrimary, darkFg) >= contrastRatio(trustPrimary, "#ffffff")) {
    trustFg = darkFg;
    trustPrimary = tuneForContrast(trustPrimary, darkFg, 5.2, false);
  } else {
    trustPrimary = tuneForContrast(trustPrimary, "#ffffff", 4.8, true);
  }
  const midGrayNearPivot = Math.max(contrastRatio(popover, "#ffffff"), contrastRatio(popover, "#000000")) < 6.2;
  const trustSurface = mixHex(popover, seedHex, midGrayNearPivot ? 0 : surfaceDark ? 0.14 : 0.09);
  const trustBorder = mixHex(popover, seedHex, surfaceDark ? 0.34 : 0.28);
  const actualTrustSurfaceDark = isHexDark(trustSurface);
  const trustText = tuneForContrast(rgbToHex(hslToRgb({ h: baseH, s: Math.max(0.5, baseS), l: actualTrustSurfaceDark ? 0.68 : 0.28 })), trustSurface, 4.5, !actualTrustSurfaceDark, chrome);
  let codeBg = tok.canvas ? compositeOver(asHexColor(tok.canvas, popover), popover) : appBg;
  if (contrastRatio(codeBg, popover) < 1.08) {
    codeBg = isHexDark(popover) ? mixHex(popover, "#000000", 0.32) : mixHex(popover, chrome, 0.9);
  }
  if (contrastRatio(codeBg, popover) < 1.08) {
    if (isHexDark(popover)) {
      codeBg = contrastRatio(mixHex(popover, "#000000", 0.45), popover) >= 1.08 ? mixHex(popover, "#000000", 0.45) : mixHex(popover, "#ffffff", 0.09);
    } else {
      codeBg = mixHex(popover, "#0f172a", 0.055);
    }
  }
  const blockedWeight = midGrayNearPivot ? 0 : surfaceDark ? 0.14 : 0.11;
  const blockedSurface = mixHex(popover, blockedSeed, blockedWeight);
  const blockedBorder = mixHex(popover, blockedSeed, surfaceDark ? 0.38 : 0.34);
  const blockedSurfaceDark = isHexDark(blockedSurface);
  const blocked = tuneForContrast(blockedSeed, blockedSurface, 4.5, !blockedSurfaceDark, chrome);
  const blockedFg = contrastRatio(blocked, "#090b0f") >= 4.5 ? contrastRatio(blocked, "#090b0f") >= contrastRatio(blocked, "#ffffff") ? "#090b0f" : "#ffffff" : contrastRatio(blocked, "#000000") >= contrastRatio(blocked, "#ffffff") ? "#000000" : "#ffffff";
  const dangerWeight = midGrayNearPivot ? 0 : surfaceDark ? 0.14 : 0.1;
  const dangerSurface = mixHex(popover, dangerSeed, dangerWeight);
  const dangerSurfaceDark = isHexDark(dangerSurface);
  const danger = tuneForContrast(dangerSeed, dangerSurface, 4.5, !dangerSurfaceDark);
  return {
    isDark,
    canvas,
    chrome,
    popover,
    raised,
    hover,
    input: compositeOver(asHexColor(tok.input, raised), popover),
    codeBg,
    border,
    borderStrong: deriveBorderStrong(border, fg, surfaceDark),
    floatEdge: surfaceDark ? "#ffffff18" : "#0f172a1c",
    rimTop: surfaceDark ? "#ffffff20" : "#ffffffeb",
    scrim: surfaceDark ? "#020308a8" : "#0f172a4a",
    fg,
    muted,
    dim,
    accent,
    accentText,
    solid,
    solidFg,
    blocked,
    blockedFg,
    blockedSurface,
    blockedBorder,
    danger,
    dangerSurface,
    done: doneRaw && isGreenHue(doneRaw) ? doneRaw : seedHex,
    trustPrimary,
    trustFg,
    trustText,
    trustSurface,
    trustBorder,
    trustSource
  };
}
function derivePalette() {
  const tTok = typeof theme === "function" ? theme() : null;
  const hs = typeof hostSettings === "function" ? hostSettings() : null;
  return resolvePalette(tTok, hs);
}

// ui/main.ts
var HANDOFF_REL = "/.local/state/herdr-veil/ui-request.json";
var CANCEL_REASON = "cancelled";
var CLOSED_REASON = "closed";
var TRAILING_SLASH_RE2 = /[\\/]+$/;
var MOD_PREFIX_SPLIT_RE = /[-_]/;
function icon(name, size, color) {
  return svg(`mods/herdr-veil/icons/${name}.svg`).w(size).h(size).flex_none().text_color(color);
}
function resolveHandoffPath() {
  try {
    const p = props();
    if (p && typeof p.handoff_path === "string" && p.handoff_path.trim()) {
      return p.handoff_path.trim();
    }
    if (p && typeof p.state_dir === "string" && p.state_dir.trim()) {
      const base = p.state_dir.trim().replace(TRAILING_SLASH_RE2, "");
      return `${base}/ui-request.json`;
    }
  } catch {}
  return `${home2()}${HANDOFF_REL}`;
}
var SAMPLE = {
  req_id: "check",
  machine: null,
  terminal: "t1",
  agent: "Claude Code",
  cwd: "~/infra",
  trigger_kind: "askpass",
  caller_command: "sudo -A nixos-rebuild switch",
  purpose: "[sudo] password for user: — sudo -A nixos-rebuild switch",
  bind_command: null,
  fields: [{ name: "password", label: "[sudo] password for user:", masked: true }],
  bridge_url: "",
  token: "",
  deadline_ms: 0
};
function closeCurrentOverlay() {
  const ov = props()?.overlay;
  if (typeof ov === "string" && ov) {
    closeOverlay(ov);
  }
}
function uiSizes() {
  const hs = typeof hostSettings2 === "function" ? hostSettings2() : null;
  const raw = Number(hs?.ui_font_size);
  const body = Number.isFinite(raw) && raw >= 9 && raw <= 24 ? raw : 13;
  return {
    title: Math.round((body + 1.5) * 10) / 10,
    body,
    control: Math.round((body - 0.2) * 10) / 10,
    sub: Math.max(9.5, Math.round((body - 1) * 10) / 10),
    meta: Math.max(9, Math.round((body - 2) * 10) / 10),
    codeFamily: typeof hs?.font_family === "string" && hs.font_family ? hs.font_family : null
  };
}
function normalizeKey(ev) {
  const mods = ev.modifiers;
  const key = String(ev.key || "").toLowerCase();
  const unmodified = !mods.control && !mods.alt && !mods.platform && !mods.function;
  return {
    key,
    shift: Boolean(mods.shift),
    unmodified,
    noPrimaryMods: unmodified
  };
}
function asLayoutNode(val) {
  return val && typeof val === "object" ? val : null;
}
function hasKeepLayoutNode(node) {
  if (!node || typeof node !== "object")
    return false;
  if (node.toast === "keep-toast")
    return true;
  if (node.theme && (node.theme.dark === "keep" || node.theme.light === "keep-light"))
    return true;
  const modName = node.content?.mod;
  if (typeof modName === "string" && modName.startsWith("keep-"))
    return true;
  if (Array.isArray(node.children)) {
    for (const child of node.children) {
      if (hasKeepLayoutNode(child))
        return true;
    }
  }
  return false;
}
function isKeepLayoutActive() {
  try {
    if (typeof layout === "function") {
      const tree = asLayoutNode(layout());
      if (hasKeepLayoutNode(tree?.root ?? tree))
        return true;
    }
  } catch {}
  try {
    if (typeof shared2 === "function") {
      if (shared2("keep.settings") != null || shared2("keep.sideW") != null)
        return true;
    }
  } catch {}
  return false;
}
function collectLayoutModPrefixes(node, acc) {
  if (!node || typeof node !== "object")
    return;
  const modName = node.content?.mod;
  if (typeof modName === "string") {
    const prefix = modName.trim().split(MOD_PREFIX_SPLIT_RE)[0]?.toLowerCase();
    if (prefix)
      acc.push(prefix);
  }
  if (Array.isArray(node.children)) {
    for (const ch of node.children)
      collectLayoutModPrefixes(ch, acc);
  }
}
function detectActiveLayoutKeys(isKeep) {
  const keys = [];
  const pushKey = (k) => {
    const norm = typeof k === "string" ? k.trim().toLowerCase() : "";
    if (norm && !keys.includes(norm))
      keys.push(norm);
  };
  try {
    const hs = typeof hostSettings2 === "function" ? hostSettings2() : null;
    pushKey(hs?.layout);
  } catch {}
  let tree = null;
  try {
    if (typeof layout === "function") {
      tree = asLayoutNode(layout());
      const root = tree?.root ?? tree;
      pushKey(tree?.name);
      if (root?.id && root.id !== "root")
        pushKey(root.id);
    }
  } catch {}
  if (isKeep)
    pushKey("keep");
  if (tree) {
    const prefixes = [];
    collectLayoutModPrefixes(tree?.root ?? tree, prefixes);
    for (const p of prefixes)
      pushKey(p);
  }
  pushKey("*");
  return keys;
}
function resolveCustomSkin(keys) {
  if (!customSkins || typeof customSkins !== "object")
    return null;
  for (const key of keys) {
    if (!Object.hasOwn(customSkins, key))
      continue;
    const renderer = customSkins[key];
    if (typeof renderer === "function") {
      return { key, render: renderer };
    }
  }
  return null;
}
function resolveOrigin(req) {
  const machine = typeof req.machine === "string" && req.machine.trim() ? req.machine.trim() : null;
  const terminal = typeof req.terminal === "string" && req.terminal.trim() ? req.terminal.trim() : null;
  const agent = typeof req.agent === "string" && req.agent.trim() ? req.agent.trim() : null;
  const cwd = typeof req.cwd === "string" && req.cwd.trim() ? req.cwd.trim() : null;
  const isRemote = Boolean(machine);
  const who = agent || terminal || "local";
  let where = "local";
  if (machine && cwd) {
    where = `${machine}:${cwd}`;
  } else if (cwd) {
    where = cwd;
  } else if (machine && terminal) {
    where = `${machine} · ${terminal}`;
  } else if (agent && terminal) {
    where = terminal;
  } else if (machine) {
    where = machine;
  }
  let displayWhere = "local";
  if (cwd) {
    displayWhere = cwd;
  } else if (agent && terminal) {
    displayWhere = terminal;
  } else if (machine) {
    displayWhere = machine;
  }
  return { who, where, displayWhere, machine, isRemote };
}
function isSudoCommand(req, cmdText) {
  const text = `${req.purpose || ""} ${cmdText || ""}`.toLowerCase();
  return text.includes("sudo") || text.includes("[sudo]");
}
function buildActionButton(c, sz, {
  id,
  label,
  kbd = null,
  variant = "secondary",
  flush = false,
  minW = null,
  disabled = false,
  onClick
}) {
  let bg = c.raised;
  let fg = c.fg;
  const hovBg = c.hover;
  if (variant === "primary") {
    bg = c.solid;
    fg = c.solidFg;
  } else if (variant === "trust") {
    bg = c.trustPrimary;
    fg = c.trustFg;
  } else if (variant === "warn") {
    bg = c.blocked;
    fg = c.blockedFg;
  }
  if (disabled) {
    bg = c.raised;
    fg = c.dim;
  }
  let el = h_flex().flex_none().px(12).gap(5).rounded(flush ? 0 : 6).bg(bg).items_center().justify_center();
  if (id)
    el = el.id(id);
  el = flush ? el.h_full() : el.h(30);
  if (minW != null)
    el = el.min_w(minW);
  if (!disabled && variant === "secondary" && !flush) {
    el = el.border_1().border_color(c.borderStrong);
  }
  if (!disabled) {
    const activeHovBg = variant === "secondary" ? hovBg : opaqueHoverBg(bg, fg);
    el = el.cursor_pointer().hover((sh) => sh.bg(activeHovBg)).on_mouse_down("left", (_ev, cx) => cx.stop_propagation()).on_click((ev, cx) => {
      cx.stop_propagation();
      onClick(ev, cx);
    });
  } else {
    el = el.opacity(0.6);
  }
  let txt = div().text_size(sz.control).text_color(fg).child(label);
  txt = variant === "secondary" ? txt.font_medium() : txt.font_semibold();
  el = el.child(txt);
  if (kbd && !disabled) {
    el = el.child(div().text_size(sz.meta).text_color(fg).child(kbd));
  }
  return el;
}
function buildFloatingCard(c, {
  id,
  width,
  isKeep,
  child
}) {
  const radius = isKeep ? 0 : 8;
  let inner = v_flex().relative().w_full().bg(c.popover).rounded(radius).overflow_hidden().child(child);
  if (isKeep) {
    inner = inner.child(div().absolute().top(0).left(0).right(0).h(1).bg(c.rimTop));
  }
  let layer3 = div().w_full().rounded(radius).shadow_lg();
  if (!isKeep) {
    layer3 = layer3.border_1().border_color(c.border);
  }
  layer3 = layer3.child(inner);
  const layer2 = div().w_full().rounded(radius).shadow_xl().child(layer3);
  return div().id(id).relative().w(width).max_w("94%").rounded(radius).shadow_2xl().on_mouse_down("left", (_e, cx) => cx.stop_propagation()).child(layer2);
}

class HerdrVeilDialog extends View {
  state = "loading";
  req = null;
  inputs = [];
  revealed = [];
  hasValues = [];
  inputLocales = [];
  inputFocused = [];
  focusedIdx = 0;
  remainingSecs = null;
  errorKey = null;
  finished = false;
  _closed = false;
  _timerGen = 0;
  _activeTimers = [];
  handle = null;
  get error() {
    return this.errorKey ? t(detectLocale(), this.errorKey) : "";
  }
  init(_props, cx) {
    this.state = "loading";
    this.req = null;
    this.inputs = [];
    this.revealed = [];
    this.hasValues = [];
    this.inputLocales = [];
    this.inputFocused = [];
    this.focusedIdx = 0;
    this.remainingSecs = null;
    this.errorKey = null;
    this.finished = false;
    this._closed = false;
    this._timerGen = 0;
    this._activeTimers = [];
    this.handle = cx.focus_handle();
    const locale = detectLocale();
    if (checking()) {
      this.loadRequest(SAMPLE, locale);
      this.remainingSecs = 60;
      this.finished = true;
      return;
    }
    cx.spawn(async (c) => {
      if (this._closed)
        return;
      loadHostSettingsLocale().then((loc) => {
        if (!this._closed && loc) {
          this.refreshUntouchedLocale(c);
        }
      }).catch(() => {
        return;
      });
      let req = null;
      try {
        const raw = await readTextFile2(resolveHandoffPath());
        req = raw ? JSON.parse(raw) : null;
      } catch {
        req = null;
      }
      if (this._closed)
        return;
      if (!req || !Array.isArray(req.fields) || req.fields.length === 0 || req.deadline_ms && req.deadline_ms <= Date.now()) {
        this.state = "empty";
        this.finished = true;
        c.notify();
        this.handle?.focus();
        this.scheduleAfter(c, 2500, () => closeCurrentOverlay());
        return;
      }
      this.loadRequest(req, detectLocale());
      this.updateRemainingSecs();
      c.notify();
      setBadge("1");
      this.scheduleAfter(c, 80, () => {
        if (!this._closed && this.inputs[0]) {
          this.inputFocused[0] = true;
          this.inputs[0].focus();
        }
      });
      if (req.deadline_ms) {
        this.scheduleCountdownTick(c);
      }
    });
  }
  scheduleAfter(cx, delayMs, fn) {
    if (this._closed || !cx?.timer?.after)
      return;
    const gen = this._timerGen;
    const token = { cancelled: false };
    this._activeTimers.push(token);
    cx.timer.after(Math.max(0, delayMs), (c2) => {
      const idx = this._activeTimers.indexOf(token);
      if (idx >= 0)
        this._activeTimers.splice(idx, 1);
      if (this._closed || token.cancelled || gen !== this._timerGen)
        return;
      fn(c2 ?? cx);
    });
  }
  scheduleCountdownTick(cx) {
    if (this._closed || this.finished || this.state === "submitting" || !this.req?.deadline_ms) {
      return;
    }
    this.scheduleAfter(cx, 1000, (c2) => {
      if (this._closed || this.finished || this.state === "submitting")
        return;
      const rem = this.updateRemainingSecs();
      if (rem !== null && rem <= 0) {
        this.cancel("timeout", c2);
        return;
      }
      c2.notify();
      this.scheduleCountdownTick(c2);
    });
  }
  updateRemainingSecs() {
    if (!this.req?.deadline_ms) {
      this.remainingSecs = null;
      return null;
    }
    const rem = Math.max(0, Math.ceil((this.req.deadline_ms - Date.now()) / 1000));
    this.remainingSecs = rem;
    return rem;
  }
  createInputState(field, idx, locale) {
    const placeholder = field.masked === false ? field.label || field.name : t(locale, "placeholderMasked");
    const state = InputState.new({ placeholder });
    state.set_masked(this.revealed[idx] !== undefined ? !this.revealed[idx] : field.masked !== false);
    state.on("focus", (_ev, c) => {
      if (this.inputs[idx] !== state)
        return;
      const prevFocused = this.focusedIdx;
      let changed = !this.inputFocused[idx];
      this.inputFocused[idx] = true;
      if (prevFocused !== idx) {
        this.focusedIdx = idx;
        if (prevFocused >= 0 && prevFocused < this.inputs.length) {
          this.inputFocused[prevFocused] = false;
          this.syncInputLocaleIfSafe(prevFocused);
        }
        changed = true;
      }
      if (changed)
        c.notify();
    });
    state.on("blur", (_ev, c) => {
      if (this.inputs[idx] !== state)
        return;
      this.inputFocused[idx] = false;
      if (this.syncInputLocaleIfSafe(idx)) {
        c.notify();
      }
    });
    state.on("submit", (_ev, c) => {
      if (this.inputs[idx] !== state || this.state !== "form" || this.finished || this._closed) {
        return;
      }
      if (idx + 1 < this.inputs.length) {
        this.focusField(idx + 1, c);
      } else {
        this.submit(c);
      }
    });
    state.on("change", (_ev, c) => {
      if (this.inputs[idx] !== state)
        return;
      const nowNonEmpty = Boolean(state.value());
      const emptyChanged = Boolean(this.hasValues[idx]) !== nowNonEmpty;
      const hadErr = Boolean(this.errorKey);
      let replaced = false;
      if (emptyChanged || hadErr) {
        this.hasValues[idx] = nowNonEmpty;
        this.errorKey = null;
      }
      if (!nowNonEmpty && !this.inputFocused[idx]) {
        replaced = this.syncInputLocaleIfSafe(idx);
      }
      if (emptyChanged || hadErr || replaced) {
        c.notify();
      }
    });
    return state;
  }
  syncInputLocaleIfSafe(idx, targetLocale = detectLocale()) {
    if (this._closed || this.state !== "form" || !this.req)
      return false;
    if (this.inputLocales[idx] === targetLocale)
      return false;
    if (this.inputFocused[idx] || this.hasValues[idx])
      return false;
    const field = this.req.fields[idx];
    const prev = this.inputs[idx];
    if (!field || !prev)
      return false;
    if (prev.value()) {
      this.hasValues[idx] = true;
      return false;
    }
    const fresh = this.createInputState(field, idx, targetLocale);
    this.inputs[idx] = fresh;
    this.inputLocales[idx] = targetLocale;
    this.inputFocused[idx] = false;
    try {
      prev.release();
    } catch {}
    return true;
  }
  refreshUntouchedLocale(cx) {
    if (this._closed)
      return;
    const effLocale = detectLocale();
    for (let i = 0;i < this.inputs.length; i++) {
      this.syncInputLocaleIfSafe(i, effLocale);
    }
    cx?.notify();
  }
  loadRequest(req, locale = detectLocale()) {
    this.req = req;
    this.focusedIdx = 0;
    this.revealed = req.fields.map((field) => field.masked === false);
    this.hasValues = req.fields.map(() => false);
    this.inputLocales = req.fields.map(() => locale);
    this.inputFocused = req.fields.map(() => false);
    this.inputs = req.fields.map((field, idx) => this.createInputState(field, idx, locale));
    this.state = "form";
  }
  focusField(idx, cx) {
    if (this.inputs.length === 0)
      return;
    const bounded = (idx % this.inputs.length + this.inputs.length) % this.inputs.length;
    const prevFocused = this.focusedIdx;
    if (prevFocused !== bounded && prevFocused >= 0 && prevFocused < this.inputs.length) {
      this.inputFocused[prevFocused] = false;
      this.syncInputLocaleIfSafe(prevFocused);
    }
    this.focusedIdx = bounded;
    this.inputFocused[bounded] = true;
    this.inputs[bounded]?.focus();
    cx?.notify();
  }
  toggleMask(idx, cx) {
    const input = this.inputs[idx];
    if (!input)
      return;
    this.revealed[idx] = !this.revealed[idx];
    input.set_masked(!this.revealed[idx]);
    cx?.notify();
  }
  clearInputs() {
    this.hasValues = this.inputs.map(() => false);
    for (let i = 0;i < this.inputs.length; i++) {
      const s = this.inputs[i];
      if (!s)
        continue;
      try {
        s.set_value("");
      } catch {}
      this.syncInputLocaleIfSafe(i);
    }
  }
  postCancelBeacon(reason) {
    if (!this.req?.bridge_url || !this.req?.token)
      return Promise.resolve();
    return fetch(`${this.req.bridge_url}/cancel`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.req.token}`
      },
      body: JSON.stringify({ req_id: this.req.req_id, reason })
    }).then(() => {
      return;
    }, () => {
      return;
    });
  }
  submit(cx) {
    if (this._closed || this.finished || this.state !== "form" || !this.req)
      return;
    const locale = detectLocale();
    const payload = Object.create(null);
    for (let i = 0;i < this.req.fields.length; i++) {
      const field = this.req.fields[i];
      const input = this.inputs[i];
      if (!field || !input)
        continue;
      const val = input.value();
      if (!val) {
        this.errorKey = "requiredError";
        this.focusField(i, cx);
        return;
      }
      payload[field.name] = val;
    }
    this.state = "submitting";
    this.clearInputs();
    cx?.notify();
    const targetReq = this.req;
    const serializedBody = JSON.stringify({ req_id: targetReq.req_id, fields: payload });
    const runSubmit = async () => {
      try {
        const res = await fetch(`${targetReq.bridge_url}/submit`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${targetReq.token}`
          },
          body: serializedBody
        });
        if (!res.ok)
          throw new Error(`HTTP ${res.status}`);
        if (this._closed)
          return;
        this.finished = true;
        this.clearInputs();
        setBadge(null);
        notify({
          title: t(locale, "notifySuccessTitle"),
          body: t(locale, "notifySuccessBody"),
          level: "success"
        });
        closeCurrentOverlay();
      } catch (err) {
        if (this._closed)
          return;
        this.finished = true;
        this.clearInputs();
        setBadge(null);
        notify({
          title: t(locale, "notifyErrorTitle"),
          body: t(locale, "notifyErrorBody", { err: String(err) }),
          level: "error"
        });
        closeCurrentOverlay();
      }
    };
    if (cx?.spawn) {
      cx.spawn(async (_c) => {
        await runSubmit();
      });
    } else {
      runSubmit();
    }
  }
  cancel(reason = CANCEL_REASON, cx) {
    if (this.state === "submitting")
      return;
    if (this.finished || !this.req) {
      closeCurrentOverlay();
      return;
    }
    this.finished = true;
    this.clearInputs();
    setBadge(null);
    let closedOnce = false;
    const finishClose = () => {
      if (closedOnce || this._closed)
        return;
      closedOnce = true;
      closeCurrentOverlay();
    };
    const beacon = this.postCancelBeacon(reason);
    if (cx?.timer?.after) {
      this.scheduleAfter(cx, 250, finishClose);
      beacon.finally(finishClose);
    } else {
      beacon.finally(finishClose);
    }
  }
  close(_cx) {
    this._closed = true;
    this._timerGen += 1;
    for (const timer of this._activeTimers) {
      timer.cancelled = true;
    }
    this._activeTimers = [];
    if (!this.finished && this.req && !checking()) {
      this.finished = true;
      this.postCancelBeacon(CLOSED_REASON);
    }
    this.clearInputs();
    for (const s of this.inputs) {
      try {
        s.release();
      } catch {}
    }
    this.inputs = [];
    try {
      this.handle?.release();
    } catch {}
    this.handle = null;
    setBadge(null);
  }
  handleKeyDown(ev, cx) {
    const nk = normalizeKey(ev);
    if (nk.key === "escape" && nk.unmodified) {
      cx?.stop_propagation();
      if (this.state !== "submitting") {
        this.cancel(CANCEL_REASON, cx);
      }
    } else if (nk.key === "tab" && nk.noPrimaryMods && this.state === "form" && this.inputs.length > 0) {
      cx?.stop_propagation();
      const delta = nk.shift ? -1 : 1;
      this.focusField(this.focusedIdx + delta, cx);
    } else if (nk.key === "enter" && nk.unmodified && this.state === "empty") {
      cx?.stop_propagation();
      closeCurrentOverlay();
    }
  }
  renderHeader(c, sz, locale, opts) {
    const { who, where, machine, isRemote, isElevatedAction, urgentText, isKeep } = opts;
    const statusColor = isElevatedAction ? c.blocked : c.trustText;
    const headIcon = isElevatedAction ? "alert-triangle" : "shield-check";
    let head = h_flex().flex_none().w_full().min_w(0).bg(c.chrome).justify_between();
    head = isKeep ? head.h(36).pl(12).pr(0).items_stretch().gap(6) : head.px(14).py(10).items_center().gap(8).border_b(1).border_color(c.border);
    const left = h_flex().flex_1().min_w(96).overflow_hidden().items_center().gap(7).child(icon(headIcon, 14, statusColor)).child(div().flex_initial().min_w(0).max_w(130).truncate().text_size(sz.title).font_semibold().text_color(c.fg).child(who)).child(div().flex_1().min_w(0).overflow_hidden().text_size(sz.sub).text_color(c.muted).truncate().child(where));
    let right = h_flex().flex_initial().min_w(0).gap(0).items_stretch();
    right = isKeep ? right.h_full() : right.items_center().gap(6);
    if (isRemote) {
      const hostLabel = machine ? `@${machine}` : t(locale, "remoteFallback");
      const hostTag = h_flex().id("veil-remote-host").flex_initial().min_w(0).max_w(120).overflow_hidden().items_center().gap(5).px(isKeep ? 10 : 6).when(isKeep, (el) => el.h_full()).child(icon("server", 12, c.muted)).child(div().flex_1().min_w(0).truncate().text_size(sz.sub).font_medium().text_color(c.muted).child(hostLabel)).child(div().flex_none().w(5).h(5).rounded_full().bg(c.done));
      right = right.child(hostTag);
    }
    if (urgentText) {
      const pill = div().flex_none().px(7).py(2).rounded(isKeep ? 0 : 4).bg(c.blockedSurface).when(!isKeep, (el) => el.border_1().border_color(c.blockedBorder)).text_size(sz.meta).font_semibold().text_color(c.blocked).child(urgentText);
      right = right.child(isKeep ? h_flex().flex_none().h_full().items_center().pr(8).child(pill) : pill);
    }
    if (isKeep) {
      right = right.child(div().id("veil-close").flex_none().w(36).h_full().bg(c.raised).flex().items_center().justify_center().cursor_pointer().tooltip(t(locale, "close")).hover((sh) => sh.bg(c.hover)).on_mouse_down("left", (_e, cx) => cx.stop_propagation()).on_click((_e, cx) => {
        cx.stop_propagation();
        this.cancel(CANCEL_REASON, cx);
      }).child(icon("x", 14, c.muted)));
    }
    return head.child(left).child(right);
  }
  renderTrustStrip(c, sz, locale, isKeep) {
    return h_flex().id("veil-trust-strip").flex_none().w_full().min_h(28).px(12).py(5).gap(7).bg(c.trustSurface).items_center().when(!isKeep, (el) => el.border_b(1).border_color(c.trustBorder)).child(icon("lock", 12, c.trustText)).child(div().flex_1().min_w(0).text_size(sz.sub).font_medium().text_color(c.trustText).child(t(locale, "trustBanner")));
  }
  renderBody(c, sz, locale, req, opts) {
    const { cmdText, isUnboundMcp, isElevatedAction, isKeep } = opts;
    const showPurpose = req.trigger_kind !== "askpass" || !cmdText;
    const statusColor = isElevatedAction ? c.blocked : c.trustText;
    let body = v_flex().w_full().bg(c.popover).px(isKeep ? 14 : 16).py(isKeep ? 12 : 14).gap(10);
    if (this.state === "empty") {
      return body.child(div().text_size(sz.body).text_color(c.muted).child(t(locale, "emptyState")));
    }
    if (showPurpose && req.purpose) {
      body = body.child(div().text_size(sz.body).text_color(c.fg).child(req.purpose));
    }
    if (cmdText) {
      const cmdBox = div().w_full().bg(c.codeBg).rounded(isKeep ? 0 : 6).px(11).py(9).when(!isKeep, (el) => el.border_1().border_color(c.border)).child(div().text_size(sz.sub).text_color(c.fg).when(Boolean(sz.codeFamily), (el) => sz.codeFamily ? el.font_family(sz.codeFamily) : el).child(cmdText));
      body = body.child(cmdBox);
    }
    if (isUnboundMcp) {
      const warnBox = h_flex().w_full().bg(c.blockedSurface).rounded(isKeep ? 0 : 6).overflow_hidden().items_stretch().when(isKeep, (el) => el.child(div().w(3).flex_none().self_stretch().bg(c.blocked))).when(!isKeep, (el) => el.border_1().border_color(c.blockedBorder)).child(h_flex().flex_1().px(10).py(7).gap(7).items_center().child(icon("alert-triangle", 13, c.blocked)).child(div().flex_1().min_w(0).text_size(sz.sub).text_color(c.blocked).child(t(locale, "unboundWarning"))));
      body = body.child(warnBox);
    }
    if (!isKeep && this.inputs.length > 0) {
      body = body.children(this.inputs.map((inputState, idx) => {
        const field = req.fields[idx];
        const focused = this.focusedIdx === idx;
        const labelText = field?.label || field?.name || t(locale, "fieldFallback", { index: idx + 1 });
        const rowWrap = h_flex().w_full().bg(c.input).rounded(6).overflow_hidden().border_1().border_color(focused ? statusColor : c.borderStrong).pl(10).pr(6).py(4).gap(6).items_center().child(Input.new(inputState).flex_1().min_w(0)).child(h_flex().id(`veil-toggle-${idx}`).flex_none().px(8).py(3).gap(5).rounded(4).bg(c.raised).items_center().justify_center().cursor_pointer().hover((sh) => sh.bg(c.hover)).on_mouse_down("left", (_e, cx) => cx.stop_propagation()).on_click((_ev, c2) => {
          c2.stop_propagation();
          this.toggleMask(idx, c2);
        }).child(icon(this.revealed[idx] ? "eye-off" : "eye", 13, c.muted)).child(div().text_size(sz.meta).font_medium().text_color(c.fg).child(this.revealed[idx] ? t(locale, "hide") : t(locale, "show"))));
        return v_flex().gap(4).child(div().text_size(sz.sub).font_semibold().text_color(c.muted).child(labelText)).child(rowWrap);
      }));
    }
    const errorText = this.error;
    if (!isKeep && errorText) {
      body = body.child(h_flex().w_full().px(10).py(7).gap(6).rounded(6).bg(c.dangerSurface).border_1().border_color(c.danger).items_center().child(icon("alert-triangle", 12, c.danger)).child(div().flex_1().min_w(0).text_size(sz.sub).text_color(c.danger).child(errorText)));
    }
    return body;
  }
  renderKeepInputBands(c, sz, locale, req, isElevatedAction) {
    if (this.inputs.length === 0 && !this.error)
      return null;
    const statusColor = isElevatedAction ? c.blocked : c.trustText;
    const multiField = this.inputs.length > 1;
    let stack = v_flex().w_full().flex_none().gap(0);
    if (this.inputs.length > 0) {
      stack = stack.children(this.inputs.map((inputState, idx) => {
        const field = req.fields[idx];
        const fieldLabel = field?.label || field?.name || "";
        const focused = this.focusedIdx === idx;
        let band = h_flex().w_full().h(36).bg(c.raised).overflow_hidden().items_stretch();
        if (multiField) {
          band = band.border_t(idx > 0 ? 1 : 0).border_color(c.chrome);
        }
        if (multiField && focused) {
          band = band.child(div().w(3).h_full().flex_none().bg(statusColor));
        }
        band = band.child(h_flex().flex_none().w(34).h_full().items_center().justify_center().child(icon("key", 14, statusColor)));
        if (fieldLabel) {
          band = band.child(h_flex().flex_initial().min_w(0).max_w(180).h_full().overflow_hidden().items_center().pr(6).child(div().max_w_full().truncate().px(6).py(2).bg(c.chrome).text_size(sz.meta).font_semibold().text_color(c.muted).child(fieldLabel)));
        }
        band = band.child(h_flex().flex_1().min_w(0).items_center().child(Input.new(inputState).flex_1().min_w(0))).child(h_flex().id(`veil-toggle-${idx}`).flex_none().h_full().px(12).gap(5).bg(c.raised).items_center().justify_center().cursor_pointer().hover((sh) => sh.bg(c.hover)).on_mouse_down("left", (_e, cx) => cx.stop_propagation()).on_click((_ev, c2) => {
          c2.stop_propagation();
          this.toggleMask(idx, c2);
        }).child(icon(this.revealed[idx] ? "eye-off" : "eye", 14, c.muted)).child(div().text_size(sz.sub).font_medium().text_color(c.fg).child(this.revealed[idx] ? t(locale, "hide") : t(locale, "show"))));
        return band;
      }));
    }
    const keepErrorText = this.errorKey ? t(locale, this.errorKey) : "";
    if (keepErrorText) {
      stack = stack.child(h_flex().w_full().px(12).py(7).gap(6).bg(c.dangerSurface).items_center().child(icon("alert-triangle", 12, c.danger)).child(div().flex_1().min_w(0).text_size(sz.sub).text_color(c.danger).child(keepErrorText)));
    }
    return stack;
  }
  renderFooter(c, sz, locale, opts) {
    const { isKeep, isElevatedAction } = opts;
    let foot = h_flex().flex_none().w_full().min_w(0).bg(c.chrome).justify_between();
    foot = isKeep ? foot.h(36).pl(12).pr(0).items_stretch().gap(8) : foot.px(14).py(10).items_center().gap(8).border_t(1).border_color(c.border);
    const hasMoreFields = this.inputs.length > 1 && this.focusedIdx < this.inputs.length - 1;
    let leftText;
    if (this.state === "empty") {
      leftText = t(locale, "memoryOnly");
    } else if (this.state === "submitting") {
      leftText = t(locale, "sending");
    } else if (hasMoreFields) {
      leftText = t(locale, "kbdHintNext");
    } else {
      leftText = t(locale, isElevatedAction ? "kbdHintElevated" : "kbdHint");
    }
    const leftSlot = div().id("veil-footer-note").flex_1().min_w(0).flex().items_center().child(div().text_size(sz.meta).text_color(c.dim).child(leftText));
    let rightActions = h_flex().flex_none();
    rightActions = isKeep ? rightActions.h_full().gap(0).items_stretch() : rightActions.gap(8).items_center();
    if (this.state === "empty") {
      rightActions = rightActions.child(buildActionButton(c, sz, {
        id: "veil-cancel",
        label: t(locale, "close"),
        variant: "secondary",
        flush: isKeep,
        minW: isKeep ? 72 : null,
        onClick: () => closeCurrentOverlay()
      }));
      return foot.child(leftSlot).child(rightActions);
    }
    const isBusy = this.state === "submitting";
    const submitLabel = isBusy ? t(locale, "sending") : t(locale, isElevatedAction ? "authorize" : "submit");
    const submitVariant = isElevatedAction ? "warn" : "trust";
    rightActions = rightActions.child(buildActionButton(c, sz, {
      id: "veil-cancel",
      label: t(locale, "cancel"),
      variant: "secondary",
      flush: isKeep,
      minW: isKeep ? 72 : null,
      disabled: isBusy,
      onClick: (_ev, c2) => this.cancel(CANCEL_REASON, c2)
    })).child(buildActionButton(c, sz, {
      id: "veil-submit",
      label: submitLabel,
      kbd: isKeep ? "↵" : null,
      variant: submitVariant,
      flush: isKeep,
      minW: isKeep ? 86 : null,
      disabled: isBusy,
      onClick: (_ev, c2) => this.submit(c2)
    }));
    return foot.child(leftSlot).child(rightActions);
  }
  wrapFrame(c, content, customBackdrop = false) {
    let frame = div().id("herdr-veil-frame").relative().size_full().flex().items_center().justify_center().on_key_down((ev, c2) => this.handleKeyDown(ev, c2));
    if (this.handle) {
      frame = frame.track_focus(this.handle);
    }
    if (customBackdrop) {
      return frame.child(content);
    }
    return frame.p(24).child(div().id("herdr-veil-scrim").absolute().inset_0().bg(c.scrim).on_mouse_down("left", (_e, cx) => cx.stop_propagation())).child(content);
  }
  buildSafeViewModel(req, origin, locale, opts) {
    return {
      reqId: req.req_id,
      locale,
      state: this.state,
      submitting: this.state === "submitting",
      who: origin.who,
      where: origin.where,
      machine: req.machine || null,
      terminal: req.terminal || null,
      agent: req.agent || null,
      cwd: req.cwd || null,
      triggerKind: req.trigger_kind || null,
      purpose: req.purpose || "",
      cmdText: opts.cmdText,
      callerCommand: req.caller_command || null,
      bindCommand: Array.isArray(req.bind_command) ? [...req.bind_command] : null,
      isRemote: origin.isRemote,
      isUnboundMcp: opts.isUnboundMcp,
      isSudo: opts.isSudo,
      isElevated: opts.isElevated,
      isElevatedAction: opts.isElevatedAction,
      remainingSecs: this.remainingSecs,
      urgentText: opts.urgentText,
      error: this.errorKey ? t(locale, this.errorKey) : "",
      fields: this.inputs.map((_, idx) => ({
        name: req.fields[idx]?.name || `field_${idx}`,
        label: req.fields[idx]?.label || req.fields[idx]?.name || t(locale, "fieldFallback", { index: idx + 1 }),
        masked: req.fields[idx]?.masked !== false,
        revealed: Boolean(this.revealed[idx]),
        focused: this.focusedIdx === idx
      }))
    };
  }
  tryRenderCustomSkin(c, sz, isKeep, vm) {
    const keys = detectActiveLayoutKeys(isKeep);
    const matched = resolveCustomSkin(keys);
    if (!matched)
      return null;
    let usedCustomBackdrop = false;
    const ctx = {
      c,
      sz,
      layoutKey: matched.key,
      vm,
      slots: {
        input: (idx = 0) => {
          const inputState = this.inputs[idx];
          return inputState ? Input.new(inputState).flex_1().min_w(0) : div();
        },
        backdrop: (child, opts = {}) => {
          usedCustomBackdrop = true;
          return div().id("herdr-veil-custom-backdrop").relative().size_full().bg(opts.bg ?? c.scrim).on_mouse_down("left", (_e, cx) => cx.stop_propagation()).child(child);
        }
      },
      actions: {
        submit: (_ev, cx) => this.submit(cx),
        cancel: (_ev, cx) => this.cancel(CANCEL_REASON, cx),
        close: () => {
          if (this.state !== "submitting") {
            closeCurrentOverlay();
          }
        },
        toggleMask: (idx, cx) => this.toggleMask(idx, cx)
      }
    };
    try {
      const rendered = matched.render(ctx);
      if (!rendered || typeof rendered !== "object")
        return null;
      return this.wrapFrame(c, rendered, usedCustomBackdrop);
    } catch {
      return null;
    }
  }
  render(_cx) {
    const c = derivePalette();
    const sz = uiSizes();
    const locale = detectLocale();
    const isKeep = isKeepLayoutActive();
    const req = this.req ?? SAMPLE;
    const origin = resolveOrigin(req);
    const hasBind = Array.isArray(req.bind_command) && req.bind_command.length > 0;
    const cmdText = hasBind && req.bind_command ? req.bind_command.join(" ") : typeof req.caller_command === "string" && req.caller_command.trim() ? req.caller_command.trim() : "";
    const isUnboundMcp = req.trigger_kind === "mcp" && !hasBind;
    const isSudo = isSudoCommand(req, cmdText);
    const isElevated = origin.isRemote || isSudo || isUnboundMcp;
    const isElevatedAction = isSudo || isUnboundMcp;
    const urgentText = this.remainingSecs != null && this.remainingSecs <= 15 ? `${this.remainingSecs}s` : null;
    if (this.state !== "empty") {
      const vm = this.buildSafeViewModel(req, origin, locale, {
        cmdText,
        isUnboundMcp,
        isSudo,
        isElevated,
        isElevatedAction,
        urgentText
      });
      const customFrame = this.tryRenderCustomSkin(c, sz, isKeep, vm);
      if (customFrame)
        return customFrame;
    }
    let cardContent = v_flex().w_full().bg(c.popover).child(this.renderHeader(c, sz, locale, {
      who: origin.who,
      where: origin.displayWhere,
      machine: origin.machine,
      isRemote: origin.isRemote,
      isElevatedAction,
      urgentText,
      isKeep
    }));
    if (this.state !== "empty") {
      cardContent = cardContent.child(this.renderTrustStrip(c, sz, locale, isKeep));
    }
    cardContent = cardContent.child(this.renderBody(c, sz, locale, req, {
      cmdText,
      isUnboundMcp,
      isElevatedAction,
      isKeep
    }));
    if (isKeep && this.state !== "empty") {
      const keepInputs = this.renderKeepInputBands(c, sz, locale, req, isElevatedAction);
      if (keepInputs) {
        cardContent = cardContent.child(keepInputs);
      }
    }
    cardContent = cardContent.child(this.renderFooter(c, sz, locale, {
      isKeep,
      isElevatedAction
    }));
    const card = buildFloatingCard(c, {
      id: "herdr-veil-dialog",
      width: isKeep ? 520 : 480,
      isKeep,
      child: cardContent
    });
    return this.wrapFrame(c, card, false);
  }
}
export {
  HerdrVeilDialog as default
};
