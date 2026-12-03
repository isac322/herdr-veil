import { settings as hostSettings, theme } from "herdr";
import type { TrustSource, VeilColor, VeilPalette } from "./types.ts";

interface Rgba {
  r: number;
  g: number;
  b: number;
  a: number;
}

interface Hsl {
  h: number;
  s: number;
  l: number;
}

const SHORT_HEX_RE = /^[0-9a-fA-F]{3,4}$/;
const HEX_LONG_RE = /^[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?$/;

function asHexColor(raw: unknown, fallback: VeilColor): VeilColor {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("#")) return fallback;
  const clean = trimmed.slice(1);
  if (SHORT_HEX_RE.test(clean) || HEX_LONG_RE.test(clean)) {
    return trimmed as VeilColor;
  }
  return fallback;
}

function hexToRgba(hex: string): Rgba {
  const clean = String(hex || "").replace(/^#/, "");
  const norm =
    clean.length === 3 || clean.length === 4
      ? clean
          .split("")
          .map((ch) => ch + ch)
          .join("")
      : clean;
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

function rgbToHex({ r, g, b }: Pick<Rgba, "r" | "g" | "b">): VeilColor {
  const clamp = (n: number) =>
    Math.max(0, Math.min(255, Math.round(n)))
      .toString(16)
      .padStart(2, "0");
  return `#${clamp(r)}${clamp(g)}${clamp(b)}`;
}

function rgbaToHex({ r, g, b, a }: Rgba): VeilColor {
  const clampByte = (n: number) =>
    Math.max(0, Math.min(255, Math.round(n)))
      .toString(16)
      .padStart(2, "0");
  const base = `#${clampByte(r)}${clampByte(g)}${clampByte(b)}`;
  if (a >= 0.996) return base as VeilColor;
  return `${base}${clampByte(a * 255)}` as VeilColor;
}

export function compositeOver(fgHex: VeilColor, bgHex: VeilColor): VeilColor {
  const fg = hexToRgba(fgHex);
  if (fg.a >= 0.996) return rgbToHex(fg);
  const bg = hexToRgba(bgHex);
  const a = fg.a;
  return rgbToHex({
    r: fg.r * a + bg.r * (1 - a),
    g: fg.g * a + bg.g * (1 - a),
    b: fg.b * a + bg.b * (1 - a),
  });
}

function rgbToHsl({ r, g, b }: Pick<Rgba, "r" | "g" | "b">): Hsl {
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

function hslToRgb({ h, s, l }: Hsl): Pick<Rgba, "r" | "g" | "b"> {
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
  const a = hexToRgba(aHex);
  const b = hexToRgba(bHex);
  const w = Math.max(0, Math.min(1, weightB));
  return rgbToHex({
    r: a.r * (1 - w) + b.r * w,
    g: a.g * (1 - w) + b.g * w,
    b: a.b * (1 - w) + b.b * w,
  });
}

function deriveBorderStrong(borderHex: VeilColor, fgHex: VeilColor, isDark: boolean): VeilColor {
  const borderRgba = hexToRgba(borderHex);
  const fgRgba = hexToRgba(fgHex);
  if (borderRgba.a < 0.996) {
    return rgbaToHex({
      r: borderRgba.r * 0.85 + fgRgba.r * 0.15,
      g: borderRgba.g * 0.85 + fgRgba.g * 0.15,
      b: borderRgba.b * 0.85 + fgRgba.b * 0.15,
      a: Math.min(0.6, borderRgba.a + (isDark ? 0.12 : 0.16)),
    });
  }
  return mixHex(borderHex, fgHex, isDark ? 0.14 : 0.18);
}

function relLum(hex: string): number {
  const { r, g, b } = hexToRgba(hex);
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
  const { r, g, b } = hexToRgba(hex);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 140;
}

export function opaqueHoverBg(bg: VeilColor, fg: VeilColor): VeilColor {
  const fgLight = !isHexDark(fg);
  const primary = fgLight ? mixHex(bg, "#000000", 0.16) : mixHex(bg, "#ffffff", 0.16);
  if (contrastRatio(primary, fg) >= 4.5) return primary;
  const secondary = isHexDark(bg) ? mixHex(bg, "#ffffff", 0.14) : mixHex(bg, "#000000", 0.14);
  if (contrastRatio(secondary, fg) >= 4.5) return secondary;
  return bg;
}

function isGreenHue(hex: string | null): hex is VeilColor {
  if (!hex?.startsWith("#")) return false;
  const { h, s } = rgbToHsl(hexToRgba(hex));
  return s >= 0.16 && h >= 92 && h <= 176;
}

function tuneForContrast(
  seedHex: VeilColor,
  targetBg: VeilColor,
  minRatio: number,
  preferDarker: boolean,
  altBg?: VeilColor,
): VeilColor {
  const meets = (hex: VeilColor) =>
    contrastRatio(hex, targetBg) >= minRatio && (!altBg || contrastRatio(hex, altBg) >= 4.5);
  const meetsAaDual = (hex: VeilColor) =>
    contrastRatio(hex, targetBg) >= 4.5 && (!altBg || contrastRatio(hex, altBg) >= 4.5);

  if (meets(seedHex)) return seedHex;
  const hsl = rgbToHsl(hexToRgba(seedHex));
  const s = Math.min(0.82, Math.max(0.45, hsl.s));

  const search = (darker: boolean, requireAlt: boolean): VeilColor | null => {
    const step = darker ? -0.02 : 0.02;
    let l = hsl.l;
    for (let i = 0; i < 48; i++) {
      l = Math.max(0.02, Math.min(0.98, l + step));
      const cand = rgbToHex(hslToRgb({ h: hsl.h, s, l }));
      if (
        contrastRatio(cand, targetBg) >= minRatio &&
        (!requireAlt || !altBg || contrastRatio(cand, altBg) >= 4.5)
      ) {
        return cand;
      }
    }
    return null;
  };

  const dualMatch =
    search(preferDarker, true) ??
    search(!preferDarker, true) ??
    (meets("#051910")
      ? "#051910"
      : meets("#000000")
        ? "#000000"
        : meets("#ffffff")
          ? "#ffffff"
          : meetsAaDual("#000000")
            ? "#000000"
            : meetsAaDual("#ffffff")
              ? "#ffffff"
              : null);
  if (dualMatch) return dualMatch;

  return (
    search(preferDarker, false) ??
    search(!preferDarker, false) ??
    (contrastRatio("#051910", targetBg) >= minRatio
      ? "#051910"
      : contrastRatio("#000000", targetBg) >= contrastRatio("#ffffff", targetBg)
        ? "#000000"
        : "#ffffff")
  );
}

export function resolvePalette(
  tTok: Record<string, unknown> | null | undefined,
  hs: { dark?: unknown } | null | undefined,
): VeilPalette {
  const tok = tTok ?? {};
  const fallbackBgGuess: VeilColor = hs?.dark === false ? "#ffffff" : "#09090b";
  const isDark =
    typeof hs?.dark === "boolean"
      ? hs.dark
      : isHexDark(
          compositeOver(
            asHexColor(tok.background ?? tok.popover, fallbackBgGuess),
            fallbackBgGuess,
          ),
        );

  const defaultBg: VeilColor = isDark ? "#08090b" : "#ffffff";
  const appBg = compositeOver(asHexColor(tok.background, defaultBg), defaultBg);
  const popover = compositeOver(asHexColor(tok.popover, isDark ? "#141821" : "#ffffff"), appBg);
  const surfaceDark = isHexDark(popover);
  const canvas = compositeOver(asHexColor(tok.canvas ?? tok.background, appBg), appBg);
  const chrome = compositeOver(
    asHexColor(tok.chrome, surfaceDark ? "#0e1016" : "#f2f4f8"),
    popover,
  );
  const raised = compositeOver(
    asHexColor(tok.raised, surfaceDark ? "#1a202d" : "#e6eaf1"),
    popover,
  );
  const hover = compositeOver(asHexColor(tok.hover, surfaceDark ? "#212838" : "#dde3ed"), popover);
  const border = asHexColor(tok.border, surfaceDark ? "#1c212c" : "#dde2ec");
  const fg = compositeOver(
    asHexColor(tok.foreground, surfaceDark ? "#f3f4f6" : "#111827"),
    popover,
  );
  const muted = compositeOver(asHexColor(tok.muted, surfaceDark ? "#9ca3af" : "#4b5563"), popover);
  const dim = compositeOver(asHexColor(tok.dim, surfaceDark ? "#9aa3b2" : "#525965"), popover);
  const accent = compositeOver(
    asHexColor(tok.accent, surfaceDark ? "#2563eb" : "#1d4ed8"),
    popover,
  );
  const accentText = compositeOver(
    asHexColor(tok.accent_text, surfaceDark ? "#60a5fa" : "#1d4ed8"),
    popover,
  );
  const solid = compositeOver(asHexColor(tok.solid, fg), popover);
  const solidFg = compositeOver(
    asHexColor(tok.solid_foreground, surfaceDark ? "#08090b" : "#ffffff"),
    solid,
  );
  const blockedSeed = compositeOver(
    asHexColor(tok.blocked, surfaceDark ? "#f59e0b" : "#b45309"),
    popover,
  );
  const dangerSeed = compositeOver(
    asHexColor(tok.ansi1, surfaceDark ? "#f87171" : "#b91c1c"),
    popover,
  );

  const doneToken = asHexColor(tok.done, "" as VeilColor);
  const doneRaw = doneToken ? compositeOver(doneToken, popover) : ("" as VeilColor);
  const ansi2Token = asHexColor(tok.ansi2, "" as VeilColor);
  const ansi2Raw = ansi2Token ? compositeOver(ansi2Token, popover) : ("" as VeilColor);

  let trustSource: TrustSource = "fallback";
  let seedHex: VeilColor = surfaceDark ? "#34d399" : "#059669";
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

  let trustPrimary = rgbToHex(
    hslToRgb({
      h: baseH,
      s: baseS,
      l: surfaceDark
        ? Math.max(0.56, Math.min(0.68, seedHsl.l))
        : Math.min(0.36, Math.max(0.24, seedHsl.l)),
    }),
  );

  let trustFg: VeilColor = "#ffffff";
  const darkFg: VeilColor = "#051910";
  if (contrastRatio(trustPrimary, darkFg) >= contrastRatio(trustPrimary, "#ffffff")) {
    trustFg = darkFg;
    trustPrimary = tuneForContrast(trustPrimary, darkFg, 5.2, false);
  } else {
    trustPrimary = tuneForContrast(trustPrimary, "#ffffff", 4.8, true);
  }

  const midGrayNearPivot =
    Math.max(contrastRatio(popover, "#ffffff"), contrastRatio(popover, "#000000")) < 6.2;
  const trustSurface = mixHex(popover, seedHex, midGrayNearPivot ? 0 : surfaceDark ? 0.14 : 0.09);
  const trustBorder = mixHex(popover, seedHex, surfaceDark ? 0.34 : 0.28);
  const actualTrustSurfaceDark = isHexDark(trustSurface);
  const trustText = tuneForContrast(
    rgbToHex(
      hslToRgb({ h: baseH, s: Math.max(0.5, baseS), l: actualTrustSurfaceDark ? 0.68 : 0.28 }),
    ),
    trustSurface,
    4.5,
    !actualTrustSurfaceDark,
    chrome,
  );

  // Measure canvas composited directly over the popover card, so #00000000 triggers tinting.
  let codeBg = tok.canvas ? compositeOver(asHexColor(tok.canvas, popover), popover) : appBg;
  if (contrastRatio(codeBg, popover) < 1.08) {
    codeBg = isHexDark(popover) ? mixHex(popover, "#000000", 0.32) : mixHex(popover, chrome, 0.9);
  }
  if (contrastRatio(codeBg, popover) < 1.08) {
    if (isHexDark(popover)) {
      codeBg =
        contrastRatio(mixHex(popover, "#000000", 0.45), popover) >= 1.08
          ? mixHex(popover, "#000000", 0.45)
          : mixHex(popover, "#ffffff", 0.09);
    } else {
      codeBg = mixHex(popover, "#0f172a", 0.055);
    }
  }

  const blockedWeight = midGrayNearPivot ? 0 : surfaceDark ? 0.14 : 0.11;
  const blockedSurface = mixHex(popover, blockedSeed, blockedWeight);
  const blockedBorder = mixHex(popover, blockedSeed, surfaceDark ? 0.38 : 0.34);
  const blockedSurfaceDark = isHexDark(blockedSurface);
  const blocked = tuneForContrast(blockedSeed, blockedSurface, 4.5, !blockedSurfaceDark, chrome);
  const blockedFg: VeilColor =
    contrastRatio(blocked, "#090b0f") >= 4.5
      ? contrastRatio(blocked, "#090b0f") >= contrastRatio(blocked, "#ffffff")
        ? "#090b0f"
        : "#ffffff"
      : contrastRatio(blocked, "#000000") >= contrastRatio(blocked, "#ffffff")
        ? "#000000"
        : "#ffffff";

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
