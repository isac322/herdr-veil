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
  svg,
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
} from "herdr";
import { customSkins } from "./custom_skins.js";
import {
  detectLocale,
  type I18nKey,
  loadHostSettingsLocale,
  type SupportedLocale,
  t,
} from "./i18n.ts";
import { derivePalette, opaqueHoverBg } from "./palette.ts";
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
const TRAILING_SLASH_RE = /[\\/]+$/;
const MOD_PREFIX_SPLIT_RE = /[-_]/;

type VeilIconName =
  | "shield-check"
  | "lock"
  | "key"
  | "eye"
  | "eye-off"
  | "server"
  | "alert-triangle"
  | "x";

function icon(name: VeilIconName, size: number, color: VeilColor): NativeElement {
  return svg(`mods/herdr-veil/icons/${name}.svg`).w(size).h(size).flex_none().text_color(color);
}

function resolveHandoffPath(): string {
  try {
    const p = props() as { handoff_path?: string; state_dir?: string } | null | undefined;
    if (p && typeof p.handoff_path === "string" && p.handoff_path.trim()) {
      return p.handoff_path.trim();
    }
    if (p && typeof p.state_dir === "string" && p.state_dir.trim()) {
      const base = p.state_dir.trim().replace(TRAILING_SLASH_RE, "");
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
  displayWhere: string;
  machine: string | null;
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

function uiSizes(): VeilUiSizes {
  const hs = typeof hostSettings === "function" ? hostSettings() : null;
  const raw = Number(hs?.ui_font_size);
  const body = Number.isFinite(raw) && raw >= 9 && raw <= 24 ? raw : 13;
  return {
    title: Math.round((body + 1.5) * 10) / 10,
    body,
    control: Math.round((body - 0.2) * 10) / 10,
    sub: Math.max(9.5, Math.round((body - 1) * 10) / 10),
    meta: Math.max(9, Math.round((body - 2) * 10) / 10),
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
    const prefix = modName.trim().split(MOD_PREFIX_SPLIT_RE)[0]?.toLowerCase();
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
    if (!Object.hasOwn(customSkins, key)) continue;
    const renderer = customSkins[key];
    if (typeof renderer === "function") {
      return { key, render: renderer };
    }
  }
  return null;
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

function isSudoCommand(req: UiHandoffDescriptor, cmdText: string): boolean {
  const text = `${req.purpose || ""} ${cmdText || ""}`.toLowerCase();
  return text.includes("sudo") || text.includes("[sudo]");
}

interface ActionButtonOpts {
  id: string;
  label: string;
  kbd?: string | null;
  variant?: "secondary" | "primary" | "trust" | "warn";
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
    kbd = null,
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

  let el = h_flex()
    .flex_none()
    .px(12)
    .gap(5)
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
    const activeHovBg = variant === "secondary" ? hovBg : opaqueHoverBg(bg, fg);
    el = el
      .cursor_pointer()
      .hover((sh) => sh.bg(activeHovBg))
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
  el = el.child(txt);

  if (kbd && !disabled) {
    el = el.child(div().text_size(sz.meta).text_color(fg).child(kbd));
  }
  return el;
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
  const radius = isKeep ? 0 : 8;
  let inner = v_flex()
    .relative()
    .w_full()
    .bg(c.popover)
    .rounded(radius)
    .overflow_hidden()
    .child(child);

  if (isKeep) {
    inner = inner.child(div().absolute().top(0).left(0).right(0).h(1).bg(c.rimTop));
  }

  // Keep shadow_* on outer wrappers that do not clip with overflow_hidden.
  let layer3 = div().w_full().rounded(radius).shadow_lg();
  if (!isKeep) {
    layer3 = layer3.border_1().border_color(c.border);
  }
  layer3 = layer3.child(inner);

  const layer2 = div().w_full().rounded(radius).shadow_xl().child(layer3);
  return div()
    .id(id)
    .relative()
    .w(width)
    .max_w("94%")
    .rounded(radius)
    .shadow_2xl()
    .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
    .child(layer2);
}

export default class HerdrVeilDialog extends View {
  state: "loading" | "form" | "submitting" | "empty" = "loading";
  req: UiHandoffDescriptor | null = null;
  inputs: InputState[] = [];
  revealed: boolean[] = [];
  hasValues: boolean[] = [];
  inputLocales: SupportedLocale[] = [];
  inputFocused: boolean[] = [];
  focusedIdx = 0;
  remainingSecs: number | null = null;
  errorKey: I18nKey | null = null;
  finished = false;
  private _closed = false;
  private _timerGen = 0;
  private _activeTimers: ActiveTimerToken[] = [];
  handle: FocusHandle | null = null;

  get error(): string {
    return this.errorKey ? t(detectLocale(), this.errorKey) : "";
  }

  override init(_props: unknown, cx: AsyncContext): void {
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
      if (this._closed) return;
      void loadHostSettingsLocale()
        .then((loc) => {
          if (!this._closed && loc) {
            this.refreshUntouchedLocale(c);
          }
        })
        .catch(() => undefined);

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

  createInputState(field: FieldSpec, idx: number, locale: SupportedLocale): InputState {
    const placeholder =
      field.masked === false ? field.label || field.name : t(locale, "placeholderMasked");
    const state = InputState.new({ placeholder });
    state.set_masked(
      this.revealed[idx] !== undefined ? !this.revealed[idx] : field.masked !== false,
    );
    state.on("focus", (_ev, c) => {
      if (this.inputs[idx] !== state) return;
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
      if (changed) c.notify();
    });
    state.on("blur", (_ev, c) => {
      if (this.inputs[idx] !== state) return;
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
      if (this.inputs[idx] !== state) return;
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

  syncInputLocaleIfSafe(idx: number, targetLocale: SupportedLocale = detectLocale()): boolean {
    if (this._closed || this.state !== "form" || !this.req) return false;
    if (this.inputLocales[idx] === targetLocale) return false;
    if (this.inputFocused[idx] || this.hasValues[idx]) return false;
    const field = this.req.fields[idx];
    const prev = this.inputs[idx];
    if (!field || !prev) return false;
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

  refreshUntouchedLocale(cx?: Context): void {
    if (this._closed) return;
    const effLocale = detectLocale();
    for (let i = 0; i < this.inputs.length; i++) {
      this.syncInputLocaleIfSafe(i, effLocale);
    }
    cx?.notify();
  }

  loadRequest(req: UiHandoffDescriptor, locale: SupportedLocale = detectLocale()): void {
    this.req = req;
    this.focusedIdx = 0;
    this.revealed = req.fields.map((field) => field.masked === false);
    this.hasValues = req.fields.map(() => false);
    this.inputLocales = req.fields.map(() => locale);
    this.inputFocused = req.fields.map(() => false);
    this.inputs = req.fields.map((field, idx) => this.createInputState(field, idx, locale));
    this.state = "form";
  }

  focusField(idx: number, cx?: Context): void {
    if (this.inputs.length === 0) return;
    const bounded = ((idx % this.inputs.length) + this.inputs.length) % this.inputs.length;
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

  toggleMask(idx: number, cx?: Context): void {
    const input = this.inputs[idx];
    if (!input) return;
    this.revealed[idx] = !this.revealed[idx];
    input.set_masked(!this.revealed[idx]);
    cx?.notify();
  }

  clearInputs(): void {
    this.hasValues = this.inputs.map(() => false);
    for (let i = 0; i < this.inputs.length; i++) {
      const s = this.inputs[i];
      if (!s) continue;
      try {
        s.set_value("");
      } catch {}
      this.syncInputLocaleIfSafe(i);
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
    const locale = detectLocale();
    const payload = Object.create(null) as Record<string, string>;
    for (let i = 0; i < this.req.fields.length; i++) {
      const field = this.req.fields[i];
      const input = this.inputs[i];
      if (!field || !input) continue;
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
          title: t(locale, "notifySuccessTitle"),
          body: t(locale, "notifySuccessBody"),
          level: "success",
        });
        closeCurrentOverlay();
      } catch (err) {
        if (this._closed) return;
        this.finished = true;
        this.clearInputs();
        setBadge(null);
        notify({
          title: t(locale, "notifyErrorTitle"),
          body: t(locale, "notifyErrorBody", { err: String(err) }),
          level: "error",
        });
        closeCurrentOverlay();
      }
    };
    if (cx?.spawn) {
      cx.spawn(async (_c) => {
        await runSubmit();
      });
    } else {
      void runSubmit();
    }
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
    locale: SupportedLocale,
    opts: {
      who: string;
      where: string;
      machine: string | null;
      isRemote: boolean;
      isElevatedAction: boolean;
      urgentText: string | null;
      isKeep: boolean;
    },
  ): NativeElement {
    const { who, where, machine, isRemote, isElevatedAction, urgentText, isKeep } = opts;
    const statusColor = isElevatedAction ? c.blocked : c.trustText;
    const headIcon: VeilIconName = isElevatedAction ? "alert-triangle" : "shield-check";

    let head = h_flex().flex_none().w_full().min_w(0).bg(c.chrome).justify_between();
    head = isKeep
      ? head.h(36).pl(12).pr(0).items_stretch().gap(6)
      : head.px(14).py(10).items_center().gap(8).border_b(1).border_color(c.border);

    const left = h_flex()
      .flex_1()
      .min_w(96)
      .overflow_hidden()
      .items_center()
      .gap(7)
      .child(icon(headIcon, 14, statusColor))
      .child(
        div()
          .flex_initial()
          .min_w(0)
          .max_w(130)
          .truncate()
          .text_size(sz.title)
          .font_semibold()
          .text_color(c.fg)
          .child(who),
      )
      .child(
        div()
          .flex_1()
          .min_w(0)
          .overflow_hidden()
          .text_size(sz.sub)
          .text_color(c.muted)
          .truncate()
          .child(where),
      );

    let right = h_flex().flex_initial().min_w(0).gap(0).items_stretch();
    right = isKeep ? right.h_full() : right.items_center().gap(6);

    if (isRemote) {
      const hostLabel = machine ? `@${machine}` : t(locale, "remoteFallback");
      const hostTag = h_flex()
        .id("veil-remote-host")
        .flex_initial()
        .min_w(0)
        .max_w(120)
        .overflow_hidden()
        .items_center()
        .gap(5)
        .px(isKeep ? 10 : 6)
        .when(isKeep, (el) => el.h_full())
        .child(icon("server", 12, c.muted))
        .child(
          div()
            .flex_1()
            .min_w(0)
            .truncate()
            .text_size(sz.sub)
            .font_medium()
            .text_color(c.muted)
            .child(hostLabel),
        )
        .child(div().flex_none().w(5).h(5).rounded_full().bg(c.done));
      right = right.child(hostTag);
    }

    if (urgentText) {
      const pill = div()
        .flex_none()
        .px(7)
        .py(2)
        .rounded(isKeep ? 0 : 4)
        .bg(c.blockedSurface)
        .when(!isKeep, (el) => el.border_1().border_color(c.blockedBorder))
        .text_size(sz.meta)
        .font_semibold()
        .text_color(c.blocked)
        .child(urgentText);
      right = right.child(
        isKeep ? h_flex().flex_none().h_full().items_center().pr(8).child(pill) : pill,
      );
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
          .tooltip(t(locale, "close"))
          .hover((sh) => sh.bg(c.hover))
          .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
          .on_click((_e, cx) => {
            cx.stop_propagation();
            this.cancel(CANCEL_REASON, cx);
          })
          .child(icon("x", 14, c.muted)),
      );
    }

    return head.child(left).child(right);
  }

  renderTrustStrip(
    c: VeilPalette,
    sz: VeilUiSizes,
    locale: SupportedLocale,
    isKeep: boolean,
  ): NativeElement {
    return h_flex()
      .id("veil-trust-strip")
      .flex_none()
      .w_full()
      .min_h(28)
      .px(12)
      .py(5)
      .gap(7)
      .bg(c.trustSurface)
      .items_center()
      .when(!isKeep, (el) => el.border_b(1).border_color(c.trustBorder))
      .child(icon("lock", 12, c.trustText))
      .child(
        div()
          .flex_1()
          .min_w(0)
          .text_size(sz.sub)
          .font_medium()
          .text_color(c.trustText)
          .child(t(locale, "trustBanner")),
      );
  }

  renderBody(
    c: VeilPalette,
    sz: VeilUiSizes,
    locale: SupportedLocale,
    req: UiHandoffDescriptor,
    opts: { cmdText: string; isUnboundMcp: boolean; isElevatedAction: boolean; isKeep: boolean },
  ): NativeElement {
    const { cmdText, isUnboundMcp, isElevatedAction, isKeep } = opts;
    const showPurpose = req.trigger_kind !== "askpass" || !cmdText;
    const statusColor = isElevatedAction ? c.blocked : c.trustText;

    let body = v_flex()
      .w_full()
      .bg(c.popover)
      .px(isKeep ? 14 : 16)
      .py(isKeep ? 12 : 14)
      .gap(10);

    if (this.state === "empty") {
      return body.child(
        div().text_size(sz.body).text_color(c.muted).child(t(locale, "emptyState")),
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
        .when(isKeep, (el) => el.child(div().w(3).flex_none().self_stretch().bg(c.blocked)))
        .when(!isKeep, (el) => el.border_1().border_color(c.blockedBorder))
        .child(
          h_flex()
            .flex_1()
            .px(10)
            .py(7)
            .gap(7)
            .items_center()
            .child(icon("alert-triangle", 13, c.blocked))
            .child(
              div()
                .flex_1()
                .min_w(0)
                .text_size(sz.sub)
                .text_color(c.blocked)
                .child(t(locale, "unboundWarning")),
            ),
        );
      body = body.child(warnBox);
    }

    if (!isKeep && this.inputs.length > 0) {
      body = body.children(
        this.inputs.map((inputState, idx) => {
          const field = req.fields[idx];
          const focused = this.focusedIdx === idx;
          const labelText =
            field?.label || field?.name || t(locale, "fieldFallback", { index: idx + 1 });
          const rowWrap = h_flex()
            .w_full()
            .bg(c.input)
            .rounded(6)
            .overflow_hidden()
            .border_1()
            .border_color(focused ? statusColor : c.borderStrong)
            .pl(10)
            .pr(6)
            .py(4)
            .gap(6)
            .items_center()
            .child(Input.new(inputState).flex_1().min_w(0))
            .child(
              h_flex()
                .id(`veil-toggle-${idx}`)
                .flex_none()
                .px(8)
                .py(3)
                .gap(5)
                .rounded(4)
                .bg(c.raised)
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover((sh) => sh.bg(c.hover))
                .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
                .on_click((_ev, c2) => {
                  c2.stop_propagation();
                  this.toggleMask(idx, c2);
                })
                .child(icon(this.revealed[idx] ? "eye-off" : "eye", 13, c.muted))
                .child(
                  div()
                    .text_size(sz.meta)
                    .font_medium()
                    .text_color(c.fg)
                    .child(this.revealed[idx] ? t(locale, "hide") : t(locale, "show")),
                ),
            );

          return v_flex()
            .gap(4)
            .child(div().text_size(sz.sub).font_semibold().text_color(c.muted).child(labelText))
            .child(rowWrap);
        }),
      );
    }

    const errorText = this.error;
    if (!isKeep && errorText) {
      body = body.child(
        h_flex()
          .w_full()
          .px(10)
          .py(7)
          .gap(6)
          .rounded(6)
          .bg(c.dangerSurface)
          .border_1()
          .border_color(c.danger)
          .items_center()
          .child(icon("alert-triangle", 12, c.danger))
          .child(div().flex_1().min_w(0).text_size(sz.sub).text_color(c.danger).child(errorText)),
      );
    }

    return body;
  }

  renderKeepInputBands(
    c: VeilPalette,
    sz: VeilUiSizes,
    locale: SupportedLocale,
    req: UiHandoffDescriptor,
    isElevatedAction: boolean,
  ): NativeElement | null {
    if (this.inputs.length === 0 && !this.error) return null;
    const statusColor = isElevatedAction ? c.blocked : c.trustText;
    const multiField = this.inputs.length > 1;

    let stack = v_flex().w_full().flex_none().gap(0);
    if (this.inputs.length > 0) {
      stack = stack.children(
        this.inputs.map((inputState, idx) => {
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

          band = band.child(
            h_flex()
              .flex_none()
              .w(34)
              .h_full()
              .items_center()
              .justify_center()
              .child(icon("key", 14, statusColor)),
          );

          if (fieldLabel) {
            band = band.child(
              h_flex()
                .flex_initial()
                .min_w(0)
                .max_w(180)
                .h_full()
                .overflow_hidden()
                .items_center()
                .pr(6)
                .child(
                  div()
                    .max_w_full()
                    .truncate()
                    .px(6)
                    .py(2)
                    .bg(c.chrome)
                    .text_size(sz.meta)
                    .font_semibold()
                    .text_color(c.muted)
                    .child(fieldLabel),
                ),
            );
          }

          band = band
            .child(
              h_flex()
                .flex_1()
                .min_w(0)
                .items_center()
                .child(Input.new(inputState).flex_1().min_w(0)),
            )
            .child(
              h_flex()
                .id(`veil-toggle-${idx}`)
                .flex_none()
                .h_full()
                .px(12)
                .gap(5)
                .bg(c.raised)
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover((sh) => sh.bg(c.hover))
                .on_mouse_down("left", (_e, cx) => cx.stop_propagation())
                .on_click((_ev, c2) => {
                  c2.stop_propagation();
                  this.toggleMask(idx, c2);
                })
                .child(icon(this.revealed[idx] ? "eye-off" : "eye", 14, c.muted))
                .child(
                  div()
                    .text_size(sz.sub)
                    .font_medium()
                    .text_color(c.fg)
                    .child(this.revealed[idx] ? t(locale, "hide") : t(locale, "show")),
                ),
            );

          return band;
        }),
      );
    }

    const keepErrorText = this.errorKey ? t(locale, this.errorKey) : "";
    if (keepErrorText) {
      stack = stack.child(
        h_flex()
          .w_full()
          .px(12)
          .py(7)
          .gap(6)
          .bg(c.dangerSurface)
          .items_center()
          .child(icon("alert-triangle", 12, c.danger))
          .child(
            div().flex_1().min_w(0).text_size(sz.sub).text_color(c.danger).child(keepErrorText),
          ),
      );
    }

    return stack;
  }

  renderFooter(
    c: VeilPalette,
    sz: VeilUiSizes,
    locale: SupportedLocale,
    opts: { isKeep: boolean; isElevatedAction: boolean },
  ): NativeElement {
    const { isKeep, isElevatedAction } = opts;
    let foot = h_flex().flex_none().w_full().min_w(0).bg(c.chrome).justify_between();
    foot = isKeep
      ? foot.h(36).pl(12).pr(0).items_stretch().gap(8)
      : foot.px(14).py(10).items_center().gap(8).border_t(1).border_color(c.border);

    const hasMoreFields = this.inputs.length > 1 && this.focusedIdx < this.inputs.length - 1;
    let leftText: string;
    if (this.state === "empty") {
      leftText = t(locale, "memoryOnly");
    } else if (this.state === "submitting") {
      leftText = t(locale, "sending");
    } else if (hasMoreFields) {
      leftText = t(locale, "kbdHintNext");
    } else {
      leftText = t(locale, isElevatedAction ? "kbdHintElevated" : "kbdHint");
    }
    const leftSlot = div()
      .id("veil-footer-note")
      .flex_1()
      .min_w(0)
      .flex()
      .items_center()
      .child(div().text_size(sz.meta).text_color(c.dim).child(leftText));

    let rightActions = h_flex().flex_none();
    rightActions = isKeep
      ? rightActions.h_full().gap(0).items_stretch()
      : rightActions.gap(8).items_center();

    if (this.state === "empty") {
      rightActions = rightActions.child(
        buildActionButton(c, sz, {
          id: "veil-cancel",
          label: t(locale, "close"),
          variant: "secondary",
          flush: isKeep,
          minW: isKeep ? 72 : null,
          onClick: () => closeCurrentOverlay(),
        }),
      );
      return foot.child(leftSlot).child(rightActions);
    }

    const isBusy = this.state === "submitting";
    const submitLabel = isBusy
      ? t(locale, "sending")
      : t(locale, isElevatedAction ? "authorize" : "submit");
    const submitVariant = isElevatedAction ? "warn" : "trust";

    rightActions = rightActions
      .child(
        buildActionButton(c, sz, {
          id: "veil-cancel",
          label: t(locale, "cancel"),
          variant: "secondary",
          flush: isKeep,
          minW: isKeep ? 72 : null,
          disabled: isBusy,
          onClick: (_ev, c2) => this.cancel(CANCEL_REASON, c2),
        }),
      )
      .child(
        buildActionButton(c, sz, {
          id: "veil-submit",
          label: submitLabel,
          kbd: isKeep ? "↵" : null,
          variant: submitVariant,
          flush: isKeep,
          minW: isKeep ? 86 : null,
          disabled: isBusy,
          onClick: (_ev, c2) => this.submit(c2),
        }),
      );

    return foot.child(leftSlot).child(rightActions);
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
    locale: SupportedLocale,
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
        label:
          req.fields[idx]?.label ||
          req.fields[idx]?.name ||
          t(locale, "fieldFallback", { index: idx + 1 }),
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
    const c = derivePalette();
    const sz = uiSizes();
    const locale = detectLocale();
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
      const vm = this.buildSafeViewModel(req, origin, locale, {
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

    let cardContent = v_flex()
      .w_full()
      .bg(c.popover)
      .child(
        this.renderHeader(c, sz, locale, {
          who: origin.who,
          where: origin.displayWhere,
          machine: origin.machine,
          isRemote: origin.isRemote,
          isElevatedAction,
          urgentText,
          isKeep,
        }),
      );

    if (this.state !== "empty") {
      cardContent = cardContent.child(this.renderTrustStrip(c, sz, locale, isKeep));
    }

    cardContent = cardContent.child(
      this.renderBody(c, sz, locale, req, {
        cmdText,
        isUnboundMcp,
        isElevatedAction,
        isKeep,
      }),
    );

    if (isKeep && this.state !== "empty") {
      const keepInputs = this.renderKeepInputBands(c, sz, locale, req, isElevatedAction);
      if (keepInputs) {
        cardContent = cardContent.child(keepInputs);
      }
    }

    cardContent = cardContent.child(
      this.renderFooter(c, sz, locale, {
        isKeep,
        isElevatedAction,
      }),
    );

    const card = buildFloatingCard(c, {
      id: "herdr-veil-dialog",
      width: isKeep ? 520 : 480,
      isKeep,
      child: cardContent,
    });

    return this.wrapFrame(c, card, false);
  }
}
