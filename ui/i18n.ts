import { settings as hostSettings, shared } from "herdr";

export type SupportedLocale = "en" | "ko";

const VAR_RE = /\{([a-zA-Z0-9_]+)\}/g;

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

export function detectLocale(): SupportedLocale {
  try {
    const keepSettings =
      typeof shared === "function"
        ? (shared("keep.settings") as { language?: unknown } | null | undefined)
        : null;
    const pref = normalizeLocale(keepSettings?.language);
    if (pref) return pref;
  } catch {}

  try {
    const hs =
      typeof hostSettings === "function"
        ? (hostSettings() as Record<string, unknown> | null | undefined)
        : null;
    const fromHost = normalizeLocale(hs?.language ?? hs?.locale ?? hs?.ui_language);
    if (fromHost) return fromHost;
  } catch {}

  try {
    if (typeof shared === "function") {
      const fromHerdr = normalizeLocale(shared("keep.herdrLanguage"));
      if (fromHerdr) return fromHerdr;
      const fromSys = normalizeLocale(shared("keep.systemLocale"));
      if (fromSys) return fromSys;
    }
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
