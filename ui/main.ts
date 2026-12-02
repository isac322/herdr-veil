// Standalone Herdr.app dialog mod for herdr-veil (zero persistent storage).
// Submits masked inputs strictly over local loopback HTTP to herdr-veil watch.

import { h_flex, Input, InputState, v_flex } from "gpui-base";
import {
  type AsyncContext,
  type Context,
  div,
  type FocusHandle,
  type KeyEvent,
  type NativeElement,
  View,
} from "gpui-kit";
import {
  checking,
  closeOverlay,
  home,
  settings as hostSettings,
  layout,
  notify,
  props,
  readTextFile,
  setBadge,
  shared,
  theme,
} from "herdr";
import { customSkins } from "./custom_skins.js";
import type {
  HerdrLayoutNode,
  VeilColor,
  VeilPalette,
  VeilSkinContext,
  VeilSkinRenderer,
  VeilUiSizes,
  VeilViewModel,
} from "./types.ts";

const HANDOFF_REL = "/.local/state/herdr-veil/ui-request.json";
const CANCEL_REASON = "cancelled";
const CLOSED_REASON = "closed";

function resolveHandoffPath(): string {
  try {
    const p = props() as { handoff_path?: string; state_dir?: string } | null | undefined;
    if (p && typeof p.handoff_path === "string" && p.handoff_path.trim()) {
      return p.handoff_path.trim();
    }
    if (p && typeof p.state_dir === "string" && p.state_dir.trim()) {
      const base = p.state_dir.trim().replace(/[\\/]+$/, "");
      return `${base}/ui-request.json`;
    }
  } catch {}
  return `${home()}${HANDOFF_REL}`;
}

interface FieldSpec {
  name: string;
  label?: string;
  masked?: boolean;
}

interface UiHandoffDescriptor {
  req_id: string;
  machine?: string | null;
  terminal?: string | null;
  agent?: string | null;
  cwd?: string | null;
  trigger_kind?: string | null;
  caller_command?: string | null;
  purpose: string;
  bind_command?: string[] | null;
  fields: FieldSpec[];
  bridge_url: string;
  token: string;
  deadline_ms: number;
}

interface ActiveTimerToken {
  cancelled: boolean;
}

interface OriginSummary {
  who: string;
  where: string;
  isRemote: boolean;
}

const SAMPLE: UiHandoffDescriptor = {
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
  deadline_ms: 0,
};

function closeCurrentOverlay(): void {
  const ov = (props() as { overlay?: unknown } | null)?.overlay;
  if (typeof ov === "string" && ov) {
    closeOverlay(ov);
  }
}

function isHexDark(hex: string): boolean {
  const clean = String(hex || "").replace(/^#/, "");
  if (clean.length < 6) return true;
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  if (![r, g, b].every(Number.isFinite)) return true;
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 140;
}

function uiSizes(): VeilUiSizes {
  const hs = typeof hostSettings === "function" ? hostSettings() : null;
  const raw = Number(hs?.ui_font_size);
  const body = Number.isFinite(raw) && raw >= 9 && raw <= 24 ? raw : 13;
  return {
    title: Math.round((body + 0.5) * 10) / 10,
    body,
    control: Math.round((body - 0.5) * 10) / 10,
    sub: Math.max(10, Math.round((body - 1) * 10) / 10),
    meta: Math.max(9.5, Math.round((body - 2) * 10) / 10),
    codeFamily: typeof hs?.font_family === "string" && hs.font_family ? hs.font_family : null,
  };
}

function normalizeKey(ev: KeyEvent) {
  const mods = ev.modifiers;
  const key = String(ev.key || "").toLowerCase();
  const unmodified = !mods.control && !mods.alt && !mods.platform && !mods.function;
  return {
    key,
    shift: Boolean(mods.shift),
    unmodified,
    noPrimaryMods: unmodified,
  };
}

function asLayoutNode(val: unknown): HerdrLayoutNode | null {
  return val && typeof val === "object" ? (val as HerdrLayoutNode) : null;
}

function hasKeepLayoutNode(node: HerdrLayoutNode | null | undefined): boolean {
  if (!node || typeof node !== "object") return false;
  if (node.toast === "keep-toast") return true;
  if (node.theme && (node.theme.dark === "keep" || node.theme.light === "keep-light")) return true;
  const modName = node.content?.mod;
  if (typeof modName === "string" && modName.startsWith("keep-")) return true;
  if (Array.isArray(node.children)) {
    for (const child of node.children) {
      if (hasKeepLayoutNode(child)) return true;
    }
  }
  return false;
}

function isKeepLayoutActive(): boolean {
  try {
    if (typeof layout === "function") {
      const tree = asLayoutNode(layout());
      if (hasKeepLayoutNode(tree?.root ?? tree)) return true;
    }
  } catch {}
  try {
    if (typeof shared === "function") {
      if (shared("keep.settings") != null || shared("keep.sideW") != null) return true;
    }
  } catch {}
  return false;
}

function collectLayoutModPrefixes(node: HerdrLayoutNode | null | undefined, acc: string[]): void {
  if (!node || typeof node !== "object") return;
  const modName = node.content?.mod;
  if (typeof modName === "string") {
    const prefix = modName.trim().split(/[-_]/)[0]?.toLowerCase();
    if (prefix) acc.push(prefix);
  }
  if (Array.isArray(node.children)) {
    for (const ch of node.children) collectLayoutModPrefixes(ch, acc);
  }
}

function detectActiveLayoutKeys(isKeep: boolean): string[] {
  const keys: string[] = [];
  const pushKey = (k: unknown) => {
    const norm = typeof k === "string" ? k.trim().toLowerCase() : "";
    if (norm && !keys.includes(norm)) keys.push(norm);
  };

  try {
    const hs = typeof hostSettings === "function" ? hostSettings() : null;
    pushKey(hs?.layout);
  } catch {}

  let tree: HerdrLayoutNode | null = null;
  try {
    if (typeof layout === "function") {
      tree = asLayoutNode(layout());
      const root = tree?.root ?? tree;
      pushKey(tree?.name);
      if (root?.id && root.id !== "root") pushKey(root.id);
    }
  } catch {}

  if (isKeep) pushKey("keep");

  if (tree) {
    const prefixes: string[] = [];
    collectLayoutModPrefixes(tree?.root ?? tree, prefixes);
    for (const p of prefixes) pushKey(p);
  }

  pushKey("*");
  return keys;
}

function resolveCustomSkin(keys: string[]): { key: string; render: VeilSkinRenderer } | null {
  if (!customSkins || typeof customSkins !== "object") return null;
  for (const key of keys) {
    const renderer = customSkins[key];
    if (typeof renderer === "function") {
      return { key, render: renderer };
    }
  }
  return null;
}

function asHexColor(raw: unknown, fallback: VeilColor): VeilColor {
  return typeof raw === "string" && raw.startsWith("#") ? (raw as VeilColor) : fallback;
}

function palette(): VeilPalette {
  const tTok = (typeof theme === "function" ? theme() : null) ?? {};
  const hs = typeof hostSettings === "function" ? hostSettings() : null;
  const isDark =
    typeof hs?.dark === "boolean"
      ? hs.dark
      : isHexDark(tTok.background || tTok.popover || "#09090b");

  const canvas = asHexColor(tTok.canvas ?? tTok.background, isDark ? "#08090b" : "#ffffff");
  const chrome = asHexColor(tTok.chrome, isDark ? "#0e1016" : "#f2f4f8");
  const popover = asHexColor(tTok.popover, isDark ? "#141821" : "#ffffff");
  const raised = asHexColor(tTok.raised, isDark ? "#1a202d" : "#e6eaf1");
  const hover = asHexColor(tTok.hover, isDark ? "#212838" : "#dde3ed");
  const border = asHexColor(tTok.border, isDark ? "#1c212c" : "#dde2ec");
  const fg = asHexColor(tTok.foreground, isDark ? "#f3f4f6" : "#111827");
  const muted = asHexColor(tTok.muted, isDark ? "#9ca3af" : "#4b5563");
  const dim = asHexColor(tTok.dim, isDark ? "#8b95a7" : "#525965");
  const accent = asHexColor(tTok.accent, isDark ? "#2563eb" : "#1d4ed8");
  const accentText = asHexColor(tTok.accent_text, isDark ? "#60a5fa" : "#1d4ed8");
  const solid = asHexColor(tTok.solid, fg);
  const solidFg = asHexColor(tTok.solid_foreground, isDark ? "#08090b" : "#ffffff");
  const blocked = asHexColor(tTok.blocked, isDark ? "#f59e0b" : "#b45309");
  const danger = asHexColor(tTok.ansi1, isDark ? "#f87171" : "#b91c1c");

  return {
    isDark,
    canvas,
    chrome,
    popover,
    raised,
    hover,
    input: asHexColor(tTok.input, raised),
    codeBg: asHexColor(tTok.canvas ?? tTok.background, isDark ? "#08090b" : "#f6f8fb"),
    border,
    borderStrong: isDark ? "#2d3548" : "#c5cddc",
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
    blockedFg: "#ffffff",
    blockedSurface: isDark ? "#291e08" : "#fef3c7",
    blockedBorder: isDark ? "#5e4312" : "#fcd34d",
    danger,
    dangerSurface: isDark ? "#2e1215" : "#fee2e2",
  };
}

function resolveOrigin(req: UiHandoffDescriptor): OriginSummary {
  const machine = typeof req.machine === "string" && req.machine.trim() ? req.machine.trim() : null;
  const terminal =
    typeof req.terminal === "string" && req.terminal.trim() ? req.terminal.trim() : null;
  const agent = typeof req.agent === "string" && req.agent.trim() ? req.agent.trim() : null;
  const cwd = typeof req.cwd === "string" && req.cwd.trim() ? req.cwd.trim() : null;

  const isRemote = Boolean(machine);
  const who = agent || terminal || "local";
  let where = "local";
  if (isRemote && machine) {
    where = cwd ? `${machine}:${cwd}` : terminal ? `${machine} · ${terminal}` : machine;
  } else if (cwd) {
    where = cwd;
  } else if (agent) {
    where = terminal ? `local · ${terminal}` : "local";
  }

  return { who, where, isRemote };
}

function isSudoCommand(req: UiHandoffDescriptor, cmdText: string): boolean {
  const text = `${req.purpose || ""} ${cmdText || ""}`.toLowerCase();
  return text.includes("sudo") || text.includes("[sudo]");
}

interface ActionButtonOpts {
  id: string;
  label: string;
  variant?: "secondary" | "primary" | "warn";
  flush?: boolean;
  minW?: number | null;
  disabled?: boolean;
  onClick: (ev: unknown, cx?: Context) => void;
}

function buildActionButton(
  c: VeilPalette,
  sz: VeilUiSizes,
  {
    id,
    label,
    variant = "secondary",
    flush = false,
    minW = null,
    disabled = false,
    onClick,
  }: ActionButtonOpts,
): NativeElement {
  let bg = c.raised;
  let fg = c.fg;
  const hovBg = c.hover;

  if (variant === "primary") {
    bg = c.solid;
    fg = c.solidFg;
  } else if (variant === "warn") {
    bg = c.blocked;
    fg = c.blockedFg;
  }

  if (disabled) {
    bg = c.raised;
    fg = c.dim;
  }

  let el = h_flex()
    .flex_none()
    .px(flush ? 14 : 12)
    .rounded(flush ? 0 : 6)
    .bg(bg)
    .items_center()
    .justify_center();

  if (id) el = el.id(id);
  el = flush ? el.h_full() : el.h(30);
  if (minW != null) el = el.min_w(minW);

  if (!disabled && variant === "secondary" && !flush) {
    el = el.border_1().border_color(c.borderStrong);
  }

  if (!disabled) {
    el = el
      .cursor_pointer()
      .hover((sh) => (variant === "secondary" ? sh.bg(hovBg) : sh.opacity(0.9)))
      .on_mouse_down("left", (_ev, cx) => cx.stop_propagation())
      .on_click((ev, cx) => {
        cx.stop_propagation();
        onClick(ev, cx);
      });
  } else {
    el = el.opacity(0.6);
  }

  let txt = div().text_size(sz.control).text_color(fg).child(label);
  txt = variant === "secondary" ? txt.font_medium() : txt.font_semibold();
  return el.child(txt);
}

function buildFloatingCard(
  c: VeilPalette,
  {
    id,
    width,
    isKeep,
    child,
  }: { id: string; width: number; isKeep: boolean; child: NativeElement },
): NativeElement {
  let inner = v_flex().relative().w_full().bg(c.popover).rounded(8).overflow_hidden().child(child);

  if (isKeep) {
    inner = inner.child(div().absolute().top(0).left(0).right(0).h(1).bg(c.rimTop));
  }

  // Keep shadow_* on outer wrappers that do not clip with overflow_hidden.
  const edgeCol = isKeep ? c.floatEdge : c.border;
  const layer3 = div()
    .w_full()
    .rounded(8)
    .shadow_lg()
    .border_1()
    .border_color(edgeCol)
    .child(inner);
  const layer2 = div().w_full().rounded(8).shadow_xl().child(layer3);
  return div()
    .id(id)
    .relative()
    .w(width)
    .max_w("94%")
    .rounded(8)
    .shadow_2xl()
    .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
    .child(layer2);
}

export default class HerdrVeilDialog extends View {
  state: "loading" | "form" | "submitting" | "empty" = "loading";
  req: UiHandoffDescriptor | null = null;
  inputs: InputState[] = [];
  revealed: boolean[] = [];
  focusedIdx = 0;
  remainingSecs: number | null = null;
  error = "";
  finished = false;
  private _closed = false;
  private _timerGen = 0;
  private _activeTimers: ActiveTimerToken[] = [];
  handle: FocusHandle | null = null;

  override init(_props: unknown, cx: AsyncContext): void {
    this.state = "loading";
    this.req = null;
    this.inputs = [];
    this.revealed = [];
    this.focusedIdx = 0;
    this.remainingSecs = null;
    this.error = "";
    this.finished = false;
    this._closed = false;
    this._timerGen = 0;
    this._activeTimers = [];
    this.handle = cx.focus_handle();

    if (checking()) {
      this.loadRequest(SAMPLE);
      this.remainingSecs = 60;
      this.finished = true;
      return;
    }

    cx.spawn(async (c) => {
      if (this._closed) return;
      let req: UiHandoffDescriptor | null = null;
      try {
        const raw = await readTextFile(resolveHandoffPath());
        req = raw ? (JSON.parse(raw) as UiHandoffDescriptor) : null;
      } catch {
        req = null;
      }
      if (this._closed) return;

      if (
        !req ||
        !Array.isArray(req.fields) ||
        req.fields.length === 0 ||
        (req.deadline_ms && req.deadline_ms <= Date.now())
      ) {
        this.state = "empty";
        this.finished = true;
        c.notify();
        this.handle?.focus();
        this.scheduleAfter(c, 2500, () => closeCurrentOverlay());
        return;
      }

      this.loadRequest(req);
      this.updateRemainingSecs();
      c.notify();
      setBadge("1");
      this.scheduleAfter(c, 80, () => {
        if (!this._closed) this.inputs[0]?.focus();
      });
      if (req.deadline_ms) {
        this.scheduleCountdownTick(c);
      }
    });
  }

  scheduleAfter(cx: Context | undefined, delayMs: number, fn: (cx: Context) => void): void {
    if (this._closed || !cx?.timer?.after) return;
    const gen = this._timerGen;
    const token: ActiveTimerToken = { cancelled: false };
    this._activeTimers.push(token);
    cx.timer.after(Math.max(0, delayMs), (c2) => {
      const idx = this._activeTimers.indexOf(token);
      if (idx >= 0) this._activeTimers.splice(idx, 1);
      if (this._closed || token.cancelled || gen !== this._timerGen) return;
      fn(c2 ?? cx);
    });
  }

  scheduleCountdownTick(cx: Context | undefined): void {
    if (this._closed || this.finished || this.state === "submitting" || !this.req?.deadline_ms) {
      return;
    }
    this.scheduleAfter(cx, 1000, (c2) => {
      if (this._closed || this.finished || this.state === "submitting") return;
      const rem = this.updateRemainingSecs();
      if (rem !== null && rem <= 0) {
        this.cancel("timeout", c2);
        return;
      }
      c2.notify();
      this.scheduleCountdownTick(c2);
    });
  }

  updateRemainingSecs(): number | null {
    if (!this.req?.deadline_ms) {
      this.remainingSecs = null;
      return null;
    }
    const rem = Math.max(0, Math.ceil((this.req.deadline_ms - Date.now()) / 1000));
    this.remainingSecs = rem;
    return rem;
  }

  loadRequest(req: UiHandoffDescriptor): void {
    this.req = req;
    this.focusedIdx = 0;
    this.inputs = req.fields.map((field, idx) => {
      const placeholder = field.masked === false ? field.label || field.name : "Password / token";
      const state = InputState.new({ placeholder });
      state.set_masked(field.masked !== false);
      state.on("focus", (_ev, c) => {
        if (this.focusedIdx !== idx) {
          this.focusedIdx = idx;
          c.notify();
        }
      });
      state.on("submit", (_ev, c) => {
        if (this.state !== "form" || this.finished || this._closed) return;
        if (idx + 1 < this.inputs.length) {
          this.focusField(idx + 1, c);
        } else {
          this.submit(c);
        }
      });
      state.on("change", (_ev, c) => {
        if (this.error) {
          this.error = "";
          c.notify();
        }
      });
      return state;
    });
    this.revealed = req.fields.map((field) => field.masked === false);
    this.state = "form";
  }

  focusField(idx: number, cx?: Context): void {
    if (this.inputs.length === 0) return;
    const bounded = ((idx % this.inputs.length) + this.inputs.length) % this.inputs.length;
    this.focusedIdx = bounded;
    this.inputs[bounded]?.focus();
    cx?.notify();
  }

  toggleMask(idx: number, cx?: Context): void {
    const input = this.inputs[idx];
    if (!input) return;
    this.revealed[idx] = !this.revealed[idx];
    input.set_masked(!this.revealed[idx]);
    cx?.notify();
  }

  clearInputs(): void {
    for (const s of this.inputs) {
      try {
        s.set_value("");
      } catch {}
    }
  }

  postCancelBeacon(reason: string): Promise<void> {
    if (!this.req?.bridge_url || !this.req?.token) return Promise.resolve();
    return fetch(`${this.req.bridge_url}/cancel`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.req.token}`,
      },
      body: JSON.stringify({ req_id: this.req.req_id, reason }),
    }).then(
      () => undefined,
      () => undefined,
    );
  }

  submit(cx?: Context): void {
    if (this._closed || this.finished || this.state !== "form" || !this.req) return;
    const payload = Object.create(null) as Record<string, string>;
    for (let i = 0; i < this.req.fields.length; i++) {
      const field = this.req.fields[i];
      const input = this.inputs[i];
      if (!field || !input) continue;
      const val = input.value();
      if (!val) {
        this.error = "All fields are required.";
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
    cx?.spawn(async (_c) => {
      try {
        const res = await fetch(`${targetReq.bridge_url}/submit`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${targetReq.token}`,
          },
          body: serializedBody,
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        if (this._closed) return;
        this.finished = true;
        this.clearInputs();
        setBadge(null);
        notify({
          title: "Secret handed off",
          body: "Delivered in memory only; never saved or shown to the model.",
          level: "success",
        });
        closeCurrentOverlay();
      } catch (err) {
        if (this._closed) return;
        this.finished = true;
        this.clearInputs();
        setBadge(null);
        notify({
          title: "Secret delivery failed",
          body: `Could not deliver the secret (${String(err)}). Re-run the command to request again.`,
          level: "error",
        });
        closeCurrentOverlay();
      }
    });
  }

  cancel(reason = CANCEL_REASON, cx?: Context): void {
    if (this.state === "submitting") return;
    if (this.finished || !this.req) {
      closeCurrentOverlay();
      return;
    }
    this.finished = true;
    this.clearInputs();
    setBadge(null);

    let closedOnce = false;
    const finishClose = () => {
      if (closedOnce || this._closed) return;
      closedOnce = true;
      closeCurrentOverlay();
    };

    const beacon = this.postCancelBeacon(reason);
    if (cx?.timer?.after) {
      this.scheduleAfter(cx, 250, finishClose);
      void beacon.finally(finishClose);
    } else {
      void beacon.finally(finishClose);
    }
  }

  override close(_cx?: AsyncContext): void {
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

  handleKeyDown(ev: KeyEvent, cx?: Context): void {
    const nk = normalizeKey(ev);
    if (nk.key === "escape" && nk.unmodified) {
      cx?.stop_propagation();
      if (this.state !== "submitting") {
        this.cancel(CANCEL_REASON, cx);
      }
    } else if (
      nk.key === "tab" &&
      nk.noPrimaryMods &&
      this.state === "form" &&
      this.inputs.length > 0
    ) {
      cx?.stop_propagation();
      const delta = nk.shift ? -1 : 1;
      this.focusField(this.focusedIdx + delta, cx);
    } else if (nk.key === "enter" && nk.unmodified && this.state === "empty") {
      cx?.stop_propagation();
      closeCurrentOverlay();
    }
  }

  renderHeader(
    c: VeilPalette,
    sz: VeilUiSizes,
    opts: {
      who: string;
      where: string;
      isRemote: boolean;
      isElevated: boolean;
      urgentText: string | null;
      isKeep: boolean;
    },
  ): NativeElement {
    const { who, where, isRemote, isElevated, urgentText, isKeep } = opts;
    const indicatorColor = isElevated ? c.blocked : c.accentText;
    const badgeLabel = urgentText || (isRemote ? "Remote" : null);

    let head = h_flex().flex_none().w_full().min_w(0).bg(c.chrome).justify_between();
    head = isKeep
      ? head.h(36).pl(12).pr(0).items_stretch().gap(6)
      : head.px(14).py(10).items_center().gap(8).border_b(1).border_color(c.border);

    const left = h_flex()
      .flex_1()
      .min_w(0)
      .overflow_hidden()
      .items_center()
      .gap(7)
      .child(div().flex_none().w(7).h(7).rounded_full().bg(indicatorColor))
      .child(div().flex_none().text_size(sz.title).font_semibold().text_color(c.fg).child(who))
      .child(
        div()
          .flex_1()
          .min_w(0)
          .overflow_hidden()
          .text_size(sz.sub)
          .text_color(isRemote ? c.blocked : c.muted)
          .truncate()
          .child(where),
      );

    let right = h_flex().flex_none().gap(0).items_stretch();
    right = isKeep ? right.h_full() : right.items_center();

    if (badgeLabel) {
      const pill = div()
        .px(7)
        .py(2)
        .rounded(4)
        .bg(c.blockedSurface)
        .border_1()
        .border_color(c.blockedBorder)
        .text_size(sz.meta)
        .font_semibold()
        .text_color(c.blocked)
        .child(badgeLabel);
      right = right.child(isKeep ? h_flex().h_full().items_center().pr(8).child(pill) : pill);
    }

    if (isKeep) {
      right = right.child(
        div()
          .id("veil-close")
          .flex_none()
          .w(36)
          .h_full()
          .bg(c.raised)
          .flex()
          .items_center()
          .justify_center()
          .cursor_pointer()
          .hover((sh) => sh.bg(c.hover))
          .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
          .on_click((_e, cx) => {
            cx.stop_propagation();
            this.cancel(CANCEL_REASON, cx);
          })
          .child(div().text_size(sz.title).font_medium().text_color(c.muted).child("×")),
      );
    }

    return head.child(left).child(right);
  }

  renderBody(
    c: VeilPalette,
    sz: VeilUiSizes,
    req: UiHandoffDescriptor,
    opts: { cmdText: string; isUnboundMcp: boolean; isKeep: boolean },
  ): NativeElement {
    const { cmdText, isUnboundMcp, isKeep } = opts;
    const showPurpose = req.trigger_kind !== "askpass" || !cmdText;

    let body = v_flex()
      .w_full()
      .bg(c.popover)
      .px(isKeep ? 14 : 16)
      .py(14)
      .gap(11);

    if (this.state === "empty") {
      return body.child(
        div().text_size(sz.body).text_color(c.muted).child("No active secret request."),
      );
    }

    if (showPurpose && req.purpose) {
      body = body.child(div().text_size(sz.body).text_color(c.fg).child(req.purpose));
    }

    if (cmdText) {
      const cmdBox = div()
        .w_full()
        .bg(c.codeBg)
        .rounded(isKeep ? 0 : 6)
        .px(11)
        .py(9)
        .when(!isKeep, (el) => el.border_1().border_color(c.border))
        .child(
          div()
            .text_size(sz.sub)
            .text_color(c.fg)
            .when(Boolean(sz.codeFamily), (el) =>
              sz.codeFamily ? el.font_family(sz.codeFamily) : el,
            )
            .child(cmdText),
        );
      body = body.child(cmdBox);
    }

    if (isUnboundMcp) {
      const warnBox = h_flex()
        .w_full()
        .bg(c.blockedSurface)
        .rounded(isKeep ? 0 : 6)
        .overflow_hidden()
        .items_stretch()
        .when(isKeep, (el) => el.child(div().w(2).flex_none().self_stretch().bg(c.blocked)))
        .when(!isKeep, (el) => el.border_1().border_color(c.blockedBorder))
        .child(
          div()
            .flex_1()
            .px(10)
            .py(7)
            .text_size(sz.sub)
            .text_color(c.blocked)
            .child("Not locked to a single command."),
        );
      body = body.child(warnBox);
    }

    if (this.inputs.length > 0) {
      body = body.children(
        this.inputs.map((inputState, idx) => {
          const field = req.fields[idx];
          const focused = this.focusedIdx === idx;
          let rowWrap = h_flex()
            .w_full()
            .bg(c.input)
            .rounded(isKeep ? 0 : 6)
            .overflow_hidden()
            .border_1()
            .border_color(focused ? c.accent : isKeep ? "#00000000" : c.borderStrong);

          if (isKeep) {
            rowWrap = rowWrap
              .h(34)
              .pl(10)
              .pr(0)
              .gap(0)
              .items_stretch()
              .child(
                h_flex()
                  .flex_1()
                  .min_w(0)
                  .items_center()
                  .child(Input.new(inputState).flex_1().min_w(0)),
              )
              .child(
                div()
                  .id(`veil-toggle-${idx}`)
                  .flex_none()
                  .h_full()
                  .px(10)
                  .bg(c.raised)
                  .flex()
                  .items_center()
                  .justify_center()
                  .cursor_pointer()
                  .hover((sh) => sh.bg(c.hover))
                  .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
                  .on_click((_ev, c2) => {
                    c2.stop_propagation();
                    this.toggleMask(idx, c2);
                  })
                  .child(
                    div()
                      .text_size(sz.meta)
                      .font_medium()
                      .text_color(c.muted)
                      .child(this.revealed[idx] ? "Hide" : "Show"),
                  ),
              );
          } else {
            rowWrap = rowWrap
              .pl(10)
              .pr(6)
              .py(4)
              .gap(6)
              .items_center()
              .child(Input.new(inputState).flex_1().min_w(0))
              .child(
                div()
                  .id(`veil-toggle-${idx}`)
                  .flex_none()
                  .px(8)
                  .py(3)
                  .rounded(4)
                  .bg(c.raised)
                  .border_1()
                  .border_color(c.borderStrong)
                  .cursor_pointer()
                  .hover((sh) => sh.bg(c.hover))
                  .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
                  .on_click((_ev, c2) => {
                    c2.stop_propagation();
                    this.toggleMask(idx, c2);
                  })
                  .child(
                    div()
                      .text_size(sz.meta)
                      .font_medium()
                      .text_color(c.fg)
                      .child(this.revealed[idx] ? "Hide" : "Show"),
                  ),
              );
          }

          return v_flex()
            .gap(4)
            .child(
              div()
                .text_size(sz.sub)
                .font_semibold()
                .text_color(c.muted)
                .child(field?.label || field?.name || `Field ${idx + 1}`),
            )
            .child(rowWrap);
        }),
      );
    }

    if (this.error) {
      body = body.child(
        div()
          .w_full()
          .px(10)
          .py(7)
          .rounded(isKeep ? 0 : 6)
          .bg(c.dangerSurface)
          .when(!isKeep, (el) => el.border_1().border_color(c.danger))
          .text_size(sz.sub)
          .text_color(c.danger)
          .child(this.error),
      );
    }

    return body;
  }

  renderFooter(
    c: VeilPalette,
    sz: VeilUiSizes,
    opts: { isKeep: boolean; isElevatedAction: boolean },
  ): NativeElement {
    const { isKeep, isElevatedAction } = opts;
    let foot = h_flex().flex_none().w_full().min_w(0).bg(c.chrome).justify_between();
    foot = isKeep
      ? foot.h(36).pl(12).pr(0).items_stretch().gap(8)
      : foot.px(14).py(10).items_center().gap(8).border_t(1).border_color(c.border);

    const leftNote = div().text_size(sz.meta).text_color(c.dim).child("Memory only");

    let rightActions = h_flex().flex_none();
    rightActions = isKeep
      ? rightActions.h_full().gap(0).items_stretch()
      : rightActions.gap(8).items_center();

    if (this.state === "empty") {
      rightActions = rightActions.child(
        buildActionButton(c, sz, {
          id: "veil-cancel",
          label: "Close",
          variant: "secondary",
          flush: isKeep,
          minW: isKeep ? 78 : null,
          onClick: () => closeCurrentOverlay(),
        }),
      );
      return foot.child(leftNote).child(rightActions);
    }

    const isBusy = this.state === "submitting";
    const submitLabel = isBusy ? "Sending..." : isElevatedAction ? "Authorize" : "Submit";
    const submitVariant = isElevatedAction ? "warn" : "primary";

    rightActions = rightActions
      .child(
        buildActionButton(c, sz, {
          id: "veil-cancel",
          label: "Cancel",
          variant: "secondary",
          flush: isKeep,
          minW: isKeep ? 78 : null,
          disabled: isBusy,
          onClick: (_ev, c2) => this.cancel(CANCEL_REASON, c2),
        }),
      )
      .child(
        buildActionButton(c, sz, {
          id: "veil-submit",
          label: submitLabel,
          variant: submitVariant,
          flush: isKeep,
          minW: isKeep ? 90 : null,
          disabled: isBusy,
          onClick: (_ev, c2) => this.submit(c2),
        }),
      );

    return foot.child(leftNote).child(rightActions);
  }

  wrapFrame(c: VeilPalette, content: NativeElement, customBackdrop = false): NativeElement {
    let frame = div()
      .id("herdr-veil-frame")
      .relative()
      .size_full()
      .flex()
      .items_center()
      .justify_center()
      .on_key_down((ev, c2) => this.handleKeyDown(ev, c2));

    if (this.handle) {
      frame = frame.track_focus(this.handle);
    }

    if (customBackdrop) {
      return frame.child(content);
    }

    return frame
      .p(24)
      .child(
        div()
          .id("herdr-veil-scrim")
          .absolute()
          .inset_0()
          .bg(c.scrim)
          .on_mouse_down("left", (_e, cx) => cx.stop_propagation()),
      )
      .child(content);
  }

  buildSafeViewModel(
    req: UiHandoffDescriptor,
    origin: OriginSummary,
    opts: {
      cmdText: string;
      isUnboundMcp: boolean;
      isSudo: boolean;
      isElevated: boolean;
      isElevatedAction: boolean;
      urgentText: string | null;
    },
  ): VeilViewModel {
    return {
      reqId: req.req_id,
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
      error: this.error || "",
      fields: this.inputs.map((_, idx) => ({
        name: req.fields[idx]?.name || `field_${idx}`,
        label: req.fields[idx]?.label || req.fields[idx]?.name || `Field ${idx + 1}`,
        masked: req.fields[idx]?.masked !== false,
        revealed: Boolean(this.revealed[idx]),
        focused: this.focusedIdx === idx,
      })),
    };
  }

  tryRenderCustomSkin(
    c: VeilPalette,
    sz: VeilUiSizes,
    isKeep: boolean,
    vm: VeilViewModel,
  ): NativeElement | null {
    const keys = detectActiveLayoutKeys(isKeep);
    const matched = resolveCustomSkin(keys);
    if (!matched) return null;

    let usedCustomBackdrop = false;
    const ctx: VeilSkinContext = {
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
          return div()
            .id("herdr-veil-custom-backdrop")
            .relative()
            .size_full()
            .bg(opts.bg ?? c.scrim)
            .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
            .child(child);
        },
      },
      actions: {
        submit: (_ev, cx) => this.submit(cx),
        cancel: (_ev, cx) => this.cancel(CANCEL_REASON, cx),
        close: () => {
          if (this.state !== "submitting") {
            closeCurrentOverlay();
          }
        },
        toggleMask: (idx, cx) => this.toggleMask(idx, cx),
      },
    };

    try {
      const rendered = matched.render(ctx);
      if (!rendered || typeof rendered !== "object") return null;
      return this.wrapFrame(c, rendered, usedCustomBackdrop);
    } catch {
      return null;
    }
  }

  override render(_cx: Context): NativeElement {
    const c = palette();
    const sz = uiSizes();
    const isKeep = isKeepLayoutActive();
    const req = this.req ?? SAMPLE;
    const origin = resolveOrigin(req);

    const hasBind = Array.isArray(req.bind_command) && req.bind_command.length > 0;
    const cmdText =
      hasBind && req.bind_command
        ? req.bind_command.join(" ")
        : typeof req.caller_command === "string" && req.caller_command.trim()
          ? req.caller_command.trim()
          : "";
    const isUnboundMcp = req.trigger_kind === "mcp" && !hasBind;
    const isSudo = isSudoCommand(req, cmdText);
    const isElevated = origin.isRemote || isSudo || isUnboundMcp;
    const isElevatedAction = isSudo || isUnboundMcp;
    const urgentText =
      this.remainingSecs != null && this.remainingSecs <= 15 ? `${this.remainingSecs}s` : null;

    if (this.state !== "empty") {
      const vm = this.buildSafeViewModel(req, origin, {
        cmdText,
        isUnboundMcp,
        isSudo,
        isElevated,
        isElevatedAction,
        urgentText,
      });
      const customFrame = this.tryRenderCustomSkin(c, sz, isKeep, vm);
      if (customFrame) return customFrame;
    }

    const cardContent = v_flex()
      .w_full()
      .bg(c.popover)
      .child(
        this.renderHeader(c, sz, {
          who: origin.who,
          where: origin.where,
          isRemote: origin.isRemote,
          isElevated,
          urgentText,
          isKeep,
        }),
      )
      .child(this.renderBody(c, sz, req, { cmdText, isUnboundMcp, isKeep }))
      .child(this.renderFooter(c, sz, { isKeep, isElevatedAction }));

    return this.wrapFrame(
      c,
      buildFloatingCard(c, {
        id: "herdr-veil-dialog",
        width: 470,
        isKeep,
        child: cardContent,
      }),
    );
  }
}
