import { appHome, home, readTextFile, shared } from "herdr";

export type SupportedLocale = "en" | "ko";

const VAR_RE = /\{([a-zA-Z0-9_]+)\}/g;
const TRAILING_SLASH_RE = /[\\/]+$/;

let cachedHostLocale: SupportedLocale | null | undefined;

const EN = {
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
  notifyErrorBody: "Could not deliver the secret ({err}). Re-run the command to request again.",
} as const;

export type I18nKey = keyof typeof EN;

const KO: Record<I18nKey, string> = {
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
  notifyErrorBody: "비밀값을 전달하지 못했습니다 ({err}). 명령을 다시 실행해 요청하세요.",
};

export const I18N_MESSAGES: Record<SupportedLocale, Record<I18nKey, string>> = {
  en: EN,
  ko: KO,
};

export function normalizeLocale(raw: unknown): SupportedLocale | null {
  if (raw == null) return null;
  const s = String(raw).trim().toLowerCase();
  if (!s) return null;
  if (
    s === "ko" ||
    s.startsWith("ko-") ||
    s.startsWith("ko_") ||
    s.includes("korean") ||
    s.includes("한국")
  ) {
    return "ko";
  }
  if (s === "en" || s.startsWith("en-") || s.startsWith("en_") || s.includes("english")) {
    return "en";
  }
  return null;
}

function resolveHerdrSettingsPath(): string | null {
  try {
    if (typeof appHome === "function") {
      const base = String(appHome() || "").replace(TRAILING_SLASH_RE, "");
      if (base) return `${base}/settings.json`;
    }
    if (typeof home === "function") {
      const h = String(home() || "").replace(TRAILING_SLASH_RE, "");
      if (h) return `${h}/.config/herdr-app/settings.json`;
    }
  } catch {}
  return null;
}

export function resetCachedHostLocale(): void {
  cachedHostLocale = undefined;
}

export async function loadHostSettingsLocale(): Promise<SupportedLocale | null> {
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
    const parsed = JSON.parse(raw) as Record<string, unknown> | null;
    const found = normalizeLocale(parsed?.language ?? parsed?.locale ?? parsed?.ui_language);
    cachedHostLocale = found;
    return found;
  } catch {
    cachedHostLocale = null;
    return null;
  }
}

export function detectLocale(opts?: {
  hostLocale?: SupportedLocale | null;
  systemLocale?: string | null;
}): SupportedLocale {
  try {
    const keepSettings =
      typeof shared === "function"
        ? (shared("keep.settings") as { language?: unknown } | null | undefined)
        : null;
    const pref = normalizeLocale(keepSettings?.language);
    if (pref) return pref;
  } catch {}

  const hostPref = opts?.hostLocale !== undefined ? opts.hostLocale : (cachedHostLocale ?? null);
  if (hostPref) return hostPref;

  try {
    if (typeof shared === "function") {
      const fromHerdr = normalizeLocale(shared("keep.herdrLanguage"));
      if (fromHerdr) return fromHerdr;
      const fromSys = normalizeLocale(shared("keep.systemLocale"));
      if (fromSys) return fromSys;
    }
  } catch {}

  try {
    const runtimeLocale =
      opts?.systemLocale !== undefined
        ? opts.systemLocale
        : Intl?.DateTimeFormat?.()?.resolvedOptions?.().locale;
    const fromIntl = normalizeLocale(runtimeLocale);
    if (fromIntl) return fromIntl;
  } catch {}

  return "en";
}

export function t(
  locale: SupportedLocale,
  key: I18nKey,
  vars?: Record<string, string | number>,
): string {
  const dict = I18N_MESSAGES[locale] ?? EN;
  const template = dict[key] ?? EN[key];
  if (!vars) return template;
  return template.replace(VAR_RE, (full, name: string) =>
    Object.hasOwn(vars, name) ? String(vars[name]) : full,
  );
}
