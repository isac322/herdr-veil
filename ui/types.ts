import type { Context, NativeElement } from "gpui-kit";
import type { SupportedLocale } from "./i18n.ts";

export type VeilColor = `#${string}`;
export type TrustSource = "done" | "ansi2" | "fallback";

export interface HerdrLayoutNode {
  id?: string;
  name?: string;
  toast?: string;
  theme?: { dark?: string; light?: string };
  content?: { mod?: string; tab?: string };
  root?: HerdrLayoutNode;
  children?: HerdrLayoutNode[];
}

export interface VeilPalette {
  isDark: boolean;
  canvas: VeilColor;
  chrome: VeilColor;
  popover: VeilColor;
  raised: VeilColor;
  hover: VeilColor;
  input: VeilColor;
  codeBg: VeilColor;
  border: VeilColor;
  borderStrong: VeilColor;
  floatEdge: VeilColor;
  rimTop: VeilColor;
  scrim: VeilColor;
  fg: VeilColor;
  muted: VeilColor;
  dim: VeilColor;
  accent: VeilColor;
  accentText: VeilColor;
  solid: VeilColor;
  solidFg: VeilColor;
  blocked: VeilColor;
  blockedFg: VeilColor;
  blockedSurface: VeilColor;
  blockedBorder: VeilColor;
  danger: VeilColor;
  dangerSurface: VeilColor;
  done: VeilColor;
  trustPrimary: VeilColor;
  trustFg: VeilColor;
  trustText: VeilColor;
  trustSurface: VeilColor;
  trustBorder: VeilColor;
  trustSource: TrustSource;
}

export interface VeilUiSizes {
  title: number;
  body: number;
  control: number;
  sub: number;
  meta: number;
  codeFamily: string | null;
}

export interface VeilFieldViewModel {
  name: string;
  label: string;
  masked: boolean;
  revealed: boolean;
  focused: boolean;
}

export interface VeilViewModel {
  reqId: string;
  locale: SupportedLocale;
  state: "loading" | "form" | "submitting" | "empty";
  submitting: boolean;
  who: string;
  where: string;
  machine: string | null;
  terminal: string | null;
  agent: string | null;
  cwd: string | null;
  triggerKind: string | null;
  purpose: string;
  cmdText: string;
  callerCommand: string | null;
  bindCommand: string[] | null;
  isRemote: boolean;
  isUnboundMcp: boolean;
  isSudo: boolean;
  isElevated: boolean;
  isElevatedAction: boolean;
  remainingSecs: number | null;
  urgentText: string | null;
  error: string;
  fields: VeilFieldViewModel[];
}

export interface VeilSkinSlots {
  input: (idx?: number) => NativeElement;
  backdrop: (child: NativeElement, opts?: { bg?: VeilColor }) => NativeElement;
}

export interface VeilSkinActions {
  submit: (ev?: unknown, cx?: Context) => void;
  cancel: (ev?: unknown, cx?: Context) => void;
  close: () => void;
  toggleMask: (idx: number, cx?: Context) => void;
}

export interface VeilSkinContext {
  c: VeilPalette;
  sz: VeilUiSizes;
  layoutKey: string;
  vm: VeilViewModel;
  slots: VeilSkinSlots;
  actions: VeilSkinActions;
}

export type VeilSkinRenderer = (ctx: VeilSkinContext) => NativeElement | null;
export type VeilSkinRegistry = Record<string, VeilSkinRenderer | undefined>;
