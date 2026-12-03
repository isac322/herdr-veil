import { settings as hostSettings, theme } from "herdr";
import type { TrustSource, VeilColor, VeilPalette } from "./types.ts";

interface Rgb {
  r: number;
  g: number;
  b: number;
}

interface Hsl {
  h: number;
  s: number;
  l: number;
}

const SHORT_HEX_RE = /^[0-9a-fA-F]{3}$/;
const HEX6_RE = /^[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?$/;

function asHexColor(raw: unknown, fallback: VeilColor): VeilColor {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("#")) return fallback;
  const clean = trimmed.slice(1);
  if (SHORT_HEX_RE.test(clean) || HEX6_RE.test(clean)) {
    return trimmed as VeilColor;
  }
  return fallback;
}

function hexToRgb(hex: string): Rgb {
  const clean = String(hex || "").replace(/^#/, "");
  const norm =
    clean.length === 3
      ? clean
          .split("")
          .map((ch) => ch + ch)
          .join("")
      : clean.slice(0, 6);
  if (norm.length !== 6) return { r: 16, g: 185, b: 129 };
  const r = Number.parseInt(norm.slice(0, 2), 16);
  const g = Number.parseInt(norm.slice(2, 4), 16);
  const b = Number.parseInt(norm.slice(4, 6), 16);
  if (![r, g, b].every(Number.isFinite)) return { r: 16, g: 185, b: 129 };
  return { r, g, b };
}

function rgbToHex({ r, g, b }: Rgb): VeilColor {
  const clamp = (n: number) =>
    Math.max(0, Math.min(255, Math.round(n)))
      .toString(16)
      .padStart(2, "0");
  return `#${clamp(r)}${clamp(g)}${clamp(b)}`;
}

function rgbToHsl({ r, g, b }: Rgb): Hsl {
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
    if (max === rn) h = ((gn - bn) / d) % 6;
    else if (max === gn) h = (bn - rn) / d + 2;
    else h = (rn - gn) / d + 4;
    h *= 60;
    if (h < 0) h += 360;
  }
  return { h, s, l };
}

function hslToRgb({ h, s, l }: Hsl): Rgb {
  const c = (1 - Math.abs(2 * l - 1)) * s;
  const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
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
    b: (b1 + m) * 255,
  };
}

export function mixHex(aHex: VeilColor, bHex: VeilColor, weightB: number): VeilColor {
  const a = hexToRgb(aHex);
  const b = hexToRgb(bHex);
  const w = Math.max(0, Math.min(1, weightB));
  return rgbToHex({
    r: a.r * (1 - w) + b.r * w,
    g: a.g * (1 - w) + b.g * w,
    b: a.b * (1 - w) + b.b * w,
  });
}

function relLum(hex: string): number {
  const { r, g, b } = hexToRgb(hex);
  const lin = [r, g, b].map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * (lin[0] ?? 0) + 0.7152 * (lin[1] ?? 0) + 0.0722 * (lin[2] ?? 0);
}

export function contrastRatio(hexA: string, hexB: string): number {
  const l1 = relLum(hexA);
  const l2 = relLum(hexB);
  const hi = Math.max(l1, l2);
  const lo = Math.min(l1, l2);
  return (hi + 0.05) / (lo + 0.05);
}

export function isHexDark(hex: string): boolean {
  const { r, g, b } = hexToRgb(hex);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 140;
}

function isGreenHue(hex: string | null): hex is VeilColor {
  if (!hex?.startsWith("#")) return false;
  const { h, s } = rgbToHsl(hexToRgb(hex));
  return s >= 0.16 && h >= 92 && h <= 176;
}

function tuneForContrast(
  seedHex: VeilColor,
  targetBg: VeilColor,
  minRatio: number,
  preferDarker: boolean,
): VeilColor {
  const hsl = rgbToHsl(hexToRgb(seedHex));
  let best: VeilColor = seedHex;
  if (contrastRatio(best, targetBg) >= minRatio) return best;
  const step = preferDarker ? -0.02 : 0.02;
  let l = hsl.l;
  for (let i = 0; i < 45; i++) {
    l = Math.max(0.06, Math.min(0.92, l + step));
    const cand = rgbToHex(hslToRgb({ h: hsl.h, s: Math.min(0.82, Math.max(0.45, hsl.s)), l }));
    best = cand;
    if (contrastRatio(cand, targetBg) >= minRatio) return cand;
  }
  return best;
}

export function resolvePalette(
  tTok: Record<string, unknown> | null | undefined,
  hs: { dark?: unknown } | null | undefined,
): VeilPalette {
  const tok = tTok ?? {};
  const isDark =
    typeof hs?.dark === "boolean"
      ? hs.dark
      : isHexDark(asHexColor(tok.background ?? tok.popover, "#09090b"));

  const canvas = asHexColor(tok.canvas ?? tok.background, isDark ? "#08090b" : "#ffffff");
  const chrome = asHexColor(tok.chrome, isDark ? "#0e1016" : "#f2f4f8");
  const popover = asHexColor(tok.popover, isDark ? "#141821" : "#ffffff");
  const raised = asHexColor(tok.raised, isDark ? "#1a202d" : "#e6eaf1");
  const hover = asHexColor(tok.hover, isDark ? "#212838" : "#dde3ed");
  const border = asHexColor(tok.border, isDark ? "#1c212c" : "#dde2ec");
  const fg = asHexColor(tok.foreground, isDark ? "#f3f4f6" : "#111827");
  const muted = asHexColor(tok.muted, isDark ? "#9ca3af" : "#4b5563");
  const dim = asHexColor(tok.dim, isDark ? "#9aa3b2" : "#525965");
  const accent = asHexColor(tok.accent, isDark ? "#2563eb" : "#1d4ed8");
  const accentText = asHexColor(tok.accent_text, isDark ? "#60a5fa" : "#1d4ed8");
  const solid = asHexColor(tok.solid, fg);
  const solidFg = asHexColor(tok.solid_foreground, isDark ? "#08090b" : "#ffffff");
  const blocked = asHexColor(tok.blocked, isDark ? "#f59e0b" : "#b45309");
  const danger = asHexColor(tok.ansi1, isDark ? "#f87171" : "#b91c1c");

  const doneRaw = asHexColor(tok.done, "" as VeilColor);
  const ansi2Raw = asHexColor(tok.ansi2, "" as VeilColor);

  let trustSource: TrustSource = "fallback";
  let seedHex: VeilColor = isDark ? "#34d399" : "#059669";
  if (isGreenHue(doneRaw)) {
    seedHex = doneRaw;
    trustSource = "done";
  } else if (isGreenHue(ansi2Raw)) {
    seedHex = ansi2Raw;
    trustSource = "ansi2";
  }

  const seedHsl = rgbToHsl(hexToRgb(seedHex));
  const baseH = seedHsl.h;
  const baseS = Math.max(0.48, Math.min(0.78, seedHsl.s));

  let trustPrimary = rgbToHex(
    hslToRgb({
      h: baseH,
      s: baseS,
      l: isDark
        ? Math.max(0.56, Math.min(0.68, seedHsl.l))
        : Math.min(0.36, Math.max(0.24, seedHsl.l)),
    }),
  );

  let trustFg: VeilColor = "#ffffff";
  if (isDark) {
    const darkFg: VeilColor = "#051910";
    if (contrastRatio(trustPrimary, darkFg) >= contrastRatio(trustPrimary, "#ffffff")) {
      trustFg = darkFg;
      trustPrimary = tuneForContrast(trustPrimary, darkFg, 5.2, false);
    } else {
      trustPrimary = tuneForContrast(trustPrimary, "#ffffff", 4.6, true);
    }
  } else {
    trustPrimary = tuneForContrast(trustPrimary, "#ffffff", 4.8, true);
  }

  const trustSurface = mixHex(popover, seedHex, isDark ? 0.14 : 0.09);
  const trustBorder = mixHex(popover, seedHex, isDark ? 0.34 : 0.28);
  const trustText = tuneForContrast(
    rgbToHex(hslToRgb({ h: baseH, s: Math.max(0.5, baseS), l: isDark ? 0.68 : 0.3 })),
    trustSurface,
    4.6,
    !isDark,
  );

  let codeBg = canvas;
  if (contrastRatio(codeBg, popover) < 1.08) {
    codeBg = isDark ? mixHex(popover, "#000000", 0.32) : mixHex(popover, chrome, 0.9);
  }
  if (contrastRatio(codeBg, popover) < 1.08) {
    if (isDark) {
      codeBg =
        contrastRatio(mixHex(popover, "#000000", 0.45), popover) >= 1.08
          ? mixHex(popover, "#000000", 0.45)
          : mixHex(popover, "#ffffff", 0.09);
    } else {
      codeBg = mixHex(popover, "#0f172a", 0.055);
    }
  }

  const blockedFg: VeilColor =
    contrastRatio(blocked, "#090b0f") > contrastRatio(blocked, "#ffffff") ? "#090b0f" : "#ffffff";

  return {
    isDark,
    canvas,
    chrome,
    popover,
    raised,
    hover,
    input: asHexColor(tok.input, raised),
    codeBg,
    border,
    borderStrong: mixHex(border, fg, isDark ? 0.14 : 0.18),
    floatEdge: isDark ? "#ffffff18" : "#0f172a1c",
    rimTop: isDark ? "#ffffff20" : "#ffffffeb",
    scrim: isDark ? "#020308a8" : "#0f172a4a",
    fg,
    muted,
    dim,
    accent,
    accentText,
    solid,
    solidFg,
    blocked,
    blockedFg,
    blockedSurface: mixHex(popover, blocked, isDark ? 0.16 : 0.13),
    blockedBorder: mixHex(popover, blocked, isDark ? 0.42 : 0.36),
    danger,
    dangerSurface: mixHex(popover, danger, isDark ? 0.18 : 0.11),
    done: doneRaw && isGreenHue(doneRaw) ? doneRaw : seedHex,
    trustPrimary,
    trustFg,
    trustText,
    trustSurface,
    trustBorder,
    trustSource,
  };
}

export function derivePalette(): VeilPalette {
  const tTok =
    typeof theme === "function" ? (theme() as Record<string, unknown> | null | undefined) : null;
  const hs =
    typeof hostSettings === "function"
      ? (hostSettings() as { dark?: unknown } | null | undefined)
      : null;
  return resolvePalette(tTok, hs);
}
