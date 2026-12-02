// Type declarations for user/agent-customized QuickJS GPUI skin renderers (`custom_skins.js`).

import type { GpuiElement } from "../../ui/types.ts";

export interface VeilPalette {
  isDark: boolean;
  canvas: string;
  chrome: string;
  popover: string;
  raised: string;
  hover: string;
  input: string;
  codeBg: string;
  border: string;
  borderStrong: string;
  floatEdge: string;
  rimTop: string;
  scrim: string;
  fg: string;
  muted: string;
  dim: string;
  accent: string;
  accentText: string;
  solid: string;
  solidFg: string;
  blocked: string;
  blockedFg: string;
  blockedSurface: string;
  blockedBorder: string;
  danger: string;
  dangerSurface: string;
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
  input: (idx?: number) => GpuiElement;
  backdrop: (child: GpuiElement, opts?: { bg?: string }) => GpuiElement;
}

export interface VeilSkinActions {
  submit: (ev?: unknown, cx?: unknown) => void;
  cancel: (ev?: unknown, cx?: unknown) => void;
  close: (ev?: unknown, cx?: unknown) => void;
  toggleMask: (idx: number, cx?: unknown) => void;
}

export interface VeilSkinContext {
  c: VeilPalette;
  sz: VeilUiSizes;
  layoutKey: string;
  vm: VeilViewModel;
  slots: VeilSkinSlots;
  actions: VeilSkinActions;
}

export type VeilSkinRenderer = (ctx: VeilSkinContext) => GpuiElement | null;
export type VeilSkinRegistry = Record<string, VeilSkinRenderer | undefined>;

export declare const customSkins: VeilSkinRegistry;
