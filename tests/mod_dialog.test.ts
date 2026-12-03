import { describe, expect, mock, test } from "bun:test";
import type { AsyncContext, KeyEvent, NativeElement } from "gpui-kit";
import type { HerdrLayoutNode, VeilSkinContext } from "../ui/types.ts";

interface RecordedNode extends Record<string, unknown> {
  __kind: string;
  __ops: [string, unknown[]][];
  __children: unknown[];
}

const env = {
  checkingMode: false,
  layoutTree: {
    toast: "keep-toast",
    theme: { dark: "keep", light: "keep-light" },
  } as HerdrLayoutNode,
  sharedMap: {} as Record<string, unknown>,
  themeTokens: {
    canvas: "#08090b",
    chrome: "#0e1016",
    popover: "#141821",
    raised: "#1a202d",
    hover: "#212838",
    border: "#1c212c",
    foreground: "#f3f4f6",
    muted: "#9ca3af",
    dim: "#9aa3b2",
    accent: "#2563eb",
    accent_text: "#60a5fa",
    solid: "#f3f4f6",
    solid_foreground: "#08090b",
    blocked: "#f59e0b",
  },
  settingsObj: {
    dark: true,
    ui_font_size: 13,
    font_family: "JetBrains Mono",
  } as Record<string, unknown>,
  overlayCloses: 0,
  badges: [] as (string | null)[],
  notices: [] as { title: string; body?: string; level?: string }[],
  handoffRaw: null as string | null,
  hostSettingsRaw: null as string | null,
  hostSettingsPending: false,
  hostSettingsGate: null as Promise<void> | null,
  stats: {
    inputCreated: 0,
    inputReleased: 0,
    focusCreated: 0,
    focusReleased: 0,
    timersScheduled: 0,
    valueReads: 0,
  },
  pendingTimers: [] as { ms: number; cb: (cx: AsyncContext) => void }[],
};

function makeRecorder(kind: string, extra: Record<string, unknown> = {}): NativeElement {
  const ops: [string, unknown[]][] = [];
  const children: unknown[] = [];
  const base: RecordedNode = { __kind: kind, __ops: ops, __children: children, ...extra };
  const node = new Proxy(base, {
    get(target, prop) {
      if (prop in target) return target[prop as keyof RecordedNode];
      if (prop === "then") return undefined;
      return (...args: unknown[]) => {
        ops.push([String(prop), args]);
        if (prop === "child" && args[0] != null) children.push(args[0]);
        if (prop === "children" && Array.isArray(args[0])) children.push(...args[0]);
        if (prop === "when" && args[0] && typeof args[1] === "function") {
          const res = (args[1] as (el: NativeElement) => NativeElement)(
            node as unknown as NativeElement,
          );
          if (!res) throw new Error("when(...) must return the element");
          return res;
        }
        return node;
      };
    },
  });
  return node as unknown as NativeElement;
}

class MockView {}

class MockInputState {
  opts: { placeholder?: string };
  valueStr = "";
  masked = false;
  focused = false;
  released = false;
  handlers: Record<string, (ev: unknown, cx: AsyncContext) => void> = {};

  static new(opts: { placeholder?: string }) {
    env.stats.inputCreated += 1;
    return new MockInputState(opts);
  }
  constructor(opts: { placeholder?: string }) {
    this.opts = opts;
  }
  set_masked(v: boolean) {
    this.masked = Boolean(v);
  }
  set_value(v: string) {
    this.valueStr = String(v);
    this.handlers.change?.({}, makeCx());
  }
  value() {
    env.stats.valueReads += 1;
    return this.valueStr;
  }
  focus() {
    this.focused = true;
    this.handlers.focus?.({}, makeCx());
  }
  blur() {
    this.focused = false;
    this.handlers.blur?.({}, makeCx());
  }
  on(evt: string, fn: (ev: unknown, cx: AsyncContext) => void) {
    this.handlers[evt] = fn;
  }
  release() {
    if (!this.released) {
      this.released = true;
      env.stats.inputReleased += 1;
    }
  }
}

function makeCx(): AsyncContext {
  return {
    notify() {},
    stop_propagation() {},
    focus_handle() {
      env.stats.focusCreated += 1;
      let released = false;
      return {
        focus() {},
        release() {
          if (!released) {
            released = true;
            env.stats.focusReleased += 1;
          }
        },
      };
    },
    spawn(fn: (cx: AsyncContext) => unknown) {
      void Promise.resolve().then(() => fn(makeCx()));
    },
    timer: {
      after(ms: number, cb: (cx: AsyncContext) => void) {
        env.stats.timersScheduled += 1;
        env.pendingTimers.push({ ms, cb });
      },
    },
  } as unknown as AsyncContext;
}

function makeKeyEvent(key: string): KeyEvent {
  return {
    key,
    keystroke: key.toLowerCase(),
    modifiers: { shift: false, control: false, alt: false, platform: false, function: false },
  };
}

mock.module("gpui-kit", () => ({
  View: MockView,
  div: () => makeRecorder("div"),
  svg: (path: string) => makeRecorder("svg", { path }),
}));

mock.module("gpui-base", () => ({
  v_flex: () => makeRecorder("v_flex"),
  h_flex: () => makeRecorder("h_flex"),
  InputState: MockInputState,
  Input: { new: (state: MockInputState) => makeRecorder("input", { state }) },
}));

mock.module("herdr", () => ({
  props: () => ({ overlay: "veil-ov" }),
  closeOverlay: () => {
    env.overlayCloses += 1;
  },
  theme: () => env.themeTokens,
  settings: () => env.settingsObj,
  layout: () => env.layoutTree,
  shared: (k: string) => env.sharedMap[k],
  checking: () => env.checkingMode,
  setBadge: (v: string | null) => {
    env.badges.push(v);
  },
  notify: (n: { title: string; body?: string; level?: string }) => {
    env.notices.push(n);
  },
  readTextFile: async (p: string) => {
    if (String(p).endsWith("/settings.json")) {
      if (env.hostSettingsPending) return await new Promise<null>(() => {});
      if (env.hostSettingsGate) await env.hostSettingsGate;
      return env.hostSettingsRaw;
    }
    return env.handoffRaw;
  },
  appHome: () => "/tmp/mock-app-home",
  home: () => "/tmp/mock-home",
}));

const { default: HerdrVeilDialog } = await import("../ui/main.ts");
const { customSkins } = await import("../ui/custom_skins.ts");
const { I18N_MESSAGES, detectLocale, loadHostSettingsLocale, resetCachedHostLocale, t } =
  await import("../ui/i18n.ts");
const { contrastRatio, opaqueHoverBg, resolvePalette } = await import("../ui/palette.ts");

function findNodes(
  root: unknown,
  pred: (node: RecordedNode) => boolean,
  acc: RecordedNode[] = [],
): RecordedNode[] {
  if (!root || typeof root !== "object") return acc;
  const rec = root as RecordedNode;
  if (pred(rec)) acc.push(rec);
  for (const ch of rec.__children ?? []) {
    if (Array.isArray(ch)) {
      for (const x of ch) findNodes(x, pred, acc);
    } else {
      findNodes(ch, pred, acc);
    }
  }
  return acc;
}

function collectText(root: unknown, acc: string[] = []): string[] {
  if (typeof root === "string" || typeof root === "number") {
    acc.push(String(root));
    return acc;
  }
  if (!root || typeof root !== "object") return acc;
  const rec = root as RecordedNode;
  for (const ch of rec.__children ?? []) {
    if (Array.isArray(ch)) {
      for (const x of ch) collectText(x, acc);
    } else {
      collectText(ch, acc);
    }
  }
  return acc;
}

function getOp(node: RecordedNode, name: string): unknown[] | undefined {
  return (node.__ops ?? []).find(([k]) => k === name)?.[1];
}

function findById(root: unknown, id: string): RecordedNode | null {
  return findNodes(root, (n) => getOp(n, "id")?.[0] === id)[0] ?? null;
}

describe("herdr-veil dialog mod", () => {
  test("manifest and compiled QuickJS bundle preserve expected contracts", async () => {
    const modManifest = await Bun.file(
      new URL("../mods/herdr-veil/mod.json", import.meta.url),
    ).json();
    expect(modManifest).toEqual({
      place: "none",
      title: "Herdr Veil",
      overlay: {
        kind: "dialog",
        frame: "none",
        modal: true,
        width: 1,
        height: 1,
      },
    });

    const compiled = await Bun.file(new URL("../mods/herdr-veil/main.js", import.meta.url)).text();
    expect(compiled).toContain('from "gpui-kit"');
    expect(compiled).toContain('from "gpui-base"');
    expect(compiled).toContain('from "herdr"');
    expect(compiled).toContain('from "./custom_skins.js"');
  });

  test("switches cleanly between keep sharp borderless preset and default rounded layout", () => {
    env.checkingMode = true;
    env.layoutTree = { toast: "keep-toast" };
    const dlgKeep = new HerdrVeilDialog();
    dlgKeep.init(undefined, makeCx());
    const keepTree = dlgKeep.render(makeCx());
    const keepCard = findById(keepTree, "herdr-veil-dialog");
    const keepTrustStrip = findById(keepTree, "veil-trust-strip");
    const keepClose = findById(keepTree, "veil-close");
    const keepCancel = findById(keepTree, "veil-cancel");
    const keepSubmit = findById(keepTree, "veil-submit");
    expect(keepCard).not.toBeNull();
    if (keepCard) {
      expect(getOp(keepCard, "rounded")).toEqual([0]);
      expect(getOp(keepCard, "border_1")).toBeUndefined();
      const keepShadowLg = findNodes(keepCard, (n) => Boolean(getOp(n, "shadow_lg")))[0];
      expect(keepShadowLg).toBeDefined();
      if (keepShadowLg) {
        expect(getOp(keepShadowLg, "border_1")).toBeUndefined();
      }
    }
    expect(keepTrustStrip).not.toBeNull();
    expect(keepClose).not.toBeNull();
    expect(keepCancel).not.toBeNull();
    expect(keepSubmit).not.toBeNull();
    if (keepCancel && keepSubmit) {
      expect(getOp(keepCancel, "rounded")).toEqual([0]);
      expect(getOp(keepCancel, "h_full")).toBeDefined();
      expect(collectText(keepSubmit)).toContain("Authorize");
    }
    expect(collectText(keepTree).join(" ")).not.toContain("60s");
    dlgKeep.close(makeCx());

    env.layoutTree = { children: [{ id: "main", content: { tab: "active" } }] };
    const dlgDefault = new HerdrVeilDialog();
    dlgDefault.init(undefined, makeCx());
    const defTree = dlgDefault.render(makeCx());
    const defCard = findById(defTree, "herdr-veil-dialog");
    expect(defCard).not.toBeNull();
    if (defCard) {
      expect(getOp(defCard, "rounded")).toEqual([8]);
      const defShadowLg = findNodes(defCard, (n) => Boolean(getOp(n, "shadow_lg")))[0];
      expect(defShadowLg).toBeDefined();
      if (defShadowLg) {
        expect(getOp(defShadowLg, "border_1")).toBeDefined();
      }
    }
    expect(findById(defTree, "veil-close")).toBeNull();
    const defCancel = findById(defTree, "veil-cancel");
    expect(defCancel).not.toBeNull();
    if (defCancel) {
      expect(getOp(defCancel, "rounded")).toEqual([6]);
    }
    dlgDefault.close(makeCx());
  });

  test("renders unbound MCP warning, remote badge, urgent <=15s timer, submit, and Escape cancel", async () => {
    const fetchCalls: { url: string; method?: string; body: Record<string, unknown> }[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      fetchCalls.push({
        url: String(url),
        method: init?.method,
        body: JSON.parse(String(init?.body ?? "{}")),
      });
      return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
    }) as typeof fetch;

    try {
      env.checkingMode = false;
      env.layoutTree = { toast: "keep-toast" };
      env.handoffRaw = JSON.stringify({
        req_id: "req_0123456789abcdef0123456789abcdef",
        machine: "prod-eu-1",
        terminal: "t12",
        agent: "Codex",
        cwd: "/srv/edge",
        trigger_kind: "mcp",
        purpose: "Check billing state",
        bind_command: null,
        fields: [{ name: "api_key", label: "Stripe Key", masked: true }],
        bridge_url: "http://127.0.0.1:45555",
        token: "tok-secret-test",
        deadline_ms: Date.now() + 30_000,
      });

      const dlg = new HerdrVeilDialog();
      dlg.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));

      const text30 = collectText(dlg.render(makeCx())).join(" | ");
      expect(text30).toContain("Codex");
      expect(text30).toContain("/srv/edge");
      expect(text30).toContain("@prod-eu-1");
      expect(text30).toContain("Not locked to a single command.");

      dlg.remainingSecs = 12;
      const text12 = collectText(dlg.render(makeCx())).join(" | ");
      expect(text12).toContain("12s");
      expect(text12).toContain("@prod-eu-1");

      dlg.inputs[0]?.set_value("sk_live_dummy");
      dlg.submit(makeCx());
      await new Promise((r) => setTimeout(r, 20));
      expect(fetchCalls).toHaveLength(1);
      expect(fetchCalls[0]?.url).toBe("http://127.0.0.1:45555/submit");
      expect(dlg.inputs[0]?.value()).toBe("");
      expect(env.notices[0]?.title).toBe("Secret handed off");
      dlg.close(makeCx());

      env.handoffRaw = JSON.stringify({
        req_id: "req_fedcba9876543210fedcba9876543210",
        terminal: "t4",
        agent: "Claude Code",
        cwd: "~/payments-api",
        trigger_kind: "mcp",
        purpose: "Publish @acme/sdk",
        bind_command: ["npm", "publish"],
        fields: [{ name: "token", label: "NPM Token", masked: true }],
        bridge_url: "http://127.0.0.1:46666",
        token: "tok-cancel-test",
        deadline_ms: Date.now() + 60_000,
      });

      const dlgCancel = new HerdrVeilDialog();
      dlgCancel.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      dlgCancel.handleKeyDown(makeKeyEvent("Escape"), makeCx());
      await new Promise((r) => setTimeout(r, 10));
      const cancelPost = fetchCalls.find((c) => c.url.endsWith("/cancel"));
      expect(cancelPost).toBeDefined();
      expect(cancelPost?.body.reason).toBe("cancelled");
      dlgCancel.close(makeCx());
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("custom_skins.js isolates secrets, wraps missing backdrop, and falls back on throw", async () => {
    const capture: { ctx: VeilSkinContext | null } = { ctx: null };
    customSkins.zen = (ctx) => {
      capture.ctx = ctx;
      return makeRecorder("v_flex")
        .id("zen-custom-card")
        .child(makeRecorder("div").child(`${ctx.layoutKey}:${ctx.vm.agent ?? ctx.vm.who}`))
        .child(ctx.slots.input(0))
        .child(makeRecorder("div").id("zen-submit").on_click(ctx.actions.submit).child("Go"));
    };

    try {
      env.checkingMode = false;
      env.layoutTree = {
        children: [
          { id: "head", content: { mod: "zen-header" } },
          { id: "side", content: { mod: "zen-sidebar" } },
        ],
      };
      env.handoffRaw = JSON.stringify({
        req_id: "req_11112222333344445555666677778888",
        terminal: "t9",
        agent: "Claude Code",
        cwd: "~/zen-proj",
        trigger_kind: "mcp",
        purpose: "Deploy zen",
        bind_command: ["zen", "deploy"],
        fields: [{ name: "token", label: "Zen Token", masked: true }],
        bridge_url: "http://127.0.0.1:47777",
        token: "top-secret-bridge-token",
        deadline_ms: Date.now() + 60_000,
      });

      const dlg = new HerdrVeilDialog();
      dlg.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const customTree = dlg.render(makeCx());
      expect(findById(customTree, "zen-custom-card")).not.toBeNull();
      expect(findById(customTree, "herdr-veil-scrim")).not.toBeNull();
      expect(capture.ctx).not.toBeNull();
      if (capture.ctx) {
        const vm = capture.ctx.vm as unknown as Record<string, unknown>;
        expect(capture.ctx.layoutKey).toBe("zen");
        expect(vm.token).toBeUndefined();
        expect(vm.bridge_url).toBeUndefined();
        expect(JSON.stringify(capture.ctx.vm)).not.toContain("top-secret-bridge-token");
      }

      customSkins.zen = () => {
        throw new Error("custom renderer error");
      };
      const fallbackTree = dlg.render(makeCx());
      expect(findById(fallbackTree, "herdr-veil-dialog")).not.toBeNull();
      dlg.close(makeCx());
    } finally {
      delete customSkins.zen;
    }

    expect(env.stats.inputCreated).toBe(env.stats.inputReleased);
    expect(env.stats.focusCreated).toBe(env.stats.focusReleased);
  });

  test("prevents double-advance on multi-field Enter, guards submitting state, focuses empty state, and awaits cancel beacon", async () => {
    const fetchCalls: { url: string; body?: string; settled: boolean }[] = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      const rec = {
        url: String(url),
        body: typeof init?.body === "string" ? init.body : undefined,
        settled: false,
      };
      fetchCalls.push(rec);
      await new Promise((r) => setTimeout(r, 25));
      rec.settled = true;
      return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
    }) as typeof fetch;

    try {
      env.checkingMode = false;
      env.handoffRaw = JSON.stringify({
        req_id: "req_aaaa1111bbbb2222cccc3333dddd4444",
        terminal: "t2",
        trigger_kind: "ask",
        purpose: "Two field keyboard test",
        bind_command: ["cmd"],
        fields: [
          { name: "user", label: "User", masked: false },
          { name: "pass", label: "Password", masked: true },
        ],
        bridge_url: "http://127.0.0.1:48888",
        token: "tok-two-field",
        deadline_ms: Date.now() + 60_000,
      });

      const dlg = new HerdrVeilDialog();
      dlg.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      expect(dlg.focusedIdx).toBe(0);

      // 1. Triggering both InputState.submit and handleKeyDown(Enter) must advance ONLY 1 step to index 1.
      const i0 = dlg.inputs[0] as unknown as MockInputState;
      i0.handlers.submit?.({}, makeCx());
      dlg.handleKeyDown(makeKeyEvent("Enter"), makeCx());
      expect(dlg.focusedIdx).toBe(1);
      expect(dlg.state).toBe("form");
      expect(fetchCalls).toHaveLength(0);

      // 2. While state === "submitting", Tab and InputState.submit must be ignored.
      i0.set_value("alice");
      const i1 = dlg.inputs[1] as unknown as MockInputState;
      i1.set_value("s3cr3t");
      dlg.submit(makeCx());
      expect(dlg.state).toBe("submitting");
      dlg.handleKeyDown(makeKeyEvent("Tab"), makeCx());
      i1.handlers.submit?.({}, makeCx());
      expect(dlg.focusedIdx).toBe(1);
      await new Promise((r) => setTimeout(r, 40));
      expect(fetchCalls).toHaveLength(1);
      dlg.close(makeCx());

      // 3. `cancel()` must wait for beacon before closing overlay.
      const closesBefore = env.overlayCloses;
      env.handoffRaw = JSON.stringify({
        req_id: "req_bbbb1111cccc2222dddd3333eeee4444",
        terminal: "t3",
        purpose: "Cancel await test",
        fields: [{ name: "pass", label: "Password", masked: true }],
        bridge_url: "http://127.0.0.1:48889",
        token: "tok-cancel-wait",
        deadline_ms: Date.now() + 60_000,
      });
      const dlgC = new HerdrVeilDialog();
      dlgC.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      dlgC.cancel("cancelled", makeCx());
      expect(env.overlayCloses).toBe(closesBefore);
      await new Promise((r) => setTimeout(r, 40));
      expect(fetchCalls[1]?.settled).toBe(true);
      expect(env.overlayCloses).toBe(closesBefore + 1);
      dlgC.close(makeCx());

      // 4. `empty` state closes cleanly on Enter.
      env.handoffRaw = null;
      const dlgEmpty = new HerdrVeilDialog();
      dlgEmpty.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      expect(dlgEmpty.state).toBe("empty");
      const closesBeforeEmpty = env.overlayCloses;
      dlgEmpty.handleKeyDown(makeKeyEvent("Enter"), makeCx());
      expect(env.overlayCloses).toBe(closesBeforeEmpty + 1);
      dlgEmpty.close(makeCx());

      // 5. Delayed cancel beacon resolving AFTER view `close()` must not close a newer overlay.
      env.handoffRaw = JSON.stringify({
        req_id: "req_cccc1111dddd2222eeee3333ffff4444",
        terminal: "t4",
        purpose: "Stale beacon test",
        fields: [{ name: "pass", label: "Password", masked: true }],
        bridge_url: "http://127.0.0.1:48890",
        token: "tok-stale-beacon",
        deadline_ms: Date.now() + 60_000,
      });
      const dlgStale = new HerdrVeilDialog();
      dlgStale.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const closesBeforeStale = env.overlayCloses;
      dlgStale.cancel("cancelled"); // no cx -> relies solely on beacon .finally()
      dlgStale.close(makeCx()); // closes view before the 25ms fetch resolves
      await new Promise((r) => setTimeout(r, 45));
      expect(env.overlayCloses).toBe(closesBeforeStale);

      // 6. Delayed submit resolving AFTER view close() must not close a newer overlay.
      env.handoffRaw = JSON.stringify({
        req_id: "req_dddd1111eeee2222ffff333300004444",
        terminal: "t5",
        purpose: "Stale submit test",
        fields: [{ name: "pass", label: "Password", masked: true }],
        bridge_url: "http://127.0.0.1:48891",
        token: "tok-stale-submit",
        deadline_ms: Date.now() + 60_000,
      });
      const dlgSub = new HerdrVeilDialog();
      dlgSub.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const iSub = dlgSub.inputs[0] as unknown as MockInputState;
      iSub.set_value("delayed-secret");
      const closesBeforeSub = env.overlayCloses;
      dlgSub.submit(makeCx());
      dlgSub.close(makeCx()); // closes view while 25ms submit fetch is still in flight
      await new Promise((r) => setTimeout(r, 45));
      expect(env.overlayCloses).toBe(closesBeforeSub);

      // 7. "__proto__" field name must serialize into submit JSON payload via null-prototype map.
      env.handoffRaw = JSON.stringify({
        req_id: "req_eeee1111ffff22220000111122223333",
        terminal: "t6",
        purpose: "Proto field test",
        fields: [{ name: "__proto__", label: "Proto Secret", masked: true }],
        bridge_url: "http://127.0.0.1:48892",
        token: "tok-proto-submit",
        deadline_ms: Date.now() + 60_000,
      });
      const dlgProto = new HerdrVeilDialog();
      dlgProto.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const iProto = dlgProto.inputs[0] as unknown as MockInputState;
      iProto.set_value("proto-secret-val");
      dlgProto.submit(makeCx());
      await new Promise((r) => setTimeout(r, 45));
      const protoFetch = fetchCalls.find((c) => c.url.startsWith("http://127.0.0.1:48892/submit"));
      expect(protoFetch?.body).toContain('"__proto__":"proto-secret-val"');
      dlgProto.close(makeCx());

      // 8. HTTP 502 from deferred bridge must clear inputs, notify error, and close overlay cleanly.
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ error: "remote delivery failed" }), {
          status: 502,
        })) as unknown as typeof fetch;
      env.notices.length = 0;
      env.handoffRaw = JSON.stringify({
        req_id: "req_ffff1111000022223333444455556666",
        terminal: "t7",
        purpose: "Deferred 502 test",
        fields: [{ name: "api_key", label: "API Key", masked: true }],
        bridge_url: "http://127.0.0.1:48893",
        token: "tok-502-submit",
        deadline_ms: Date.now() + 60_000,
      });
      const dlg502 = new HerdrVeilDialog();
      dlg502.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const i502 = dlg502.inputs[0] as unknown as MockInputState;
      i502.set_value("sensitive-502-secret");
      const closesBefore502 = env.overlayCloses;
      dlg502.submit(makeCx());
      expect(i502.value()).toBe("");
      await new Promise((r) => setTimeout(r, 25));
      expect(dlg502.finished).toBe(true);
      expect(
        env.notices.some((n) => n.level === "error" && n.title === "Secret delivery failed"),
      ).toBe(true);
      expect(env.overlayCloses).toBe(closesBefore502 + 1);
      dlg502.close(makeCx());

      // 9. While state === "submitting", Escape, header #veil-close, customSkins actions.close, and countdown must not close before deferred ACK.
      const prevLayout = env.layoutTree;
      env.layoutTree = { toast: "keep-toast" };
      let capturedSkinClose: VeilSkinContext["actions"]["close"] | undefined;
      customSkins.keep = (ctx: VeilSkinContext) => {
        capturedSkinClose = ctx.actions.close;
        return null;
      };
      let releaseSlowFetch!: () => void;
      const slowGate = new Promise<void>((r) => {
        releaseSlowFetch = r;
      });
      globalThis.fetch = (async () => {
        await slowGate;
        return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
      }) as unknown as typeof fetch;
      env.notices.length = 0;
      env.pendingTimers.length = 0;
      env.handoffRaw = JSON.stringify({
        req_id: "req_11112222333344445555666677778888",
        terminal: "t8",
        purpose: "Submitting Escape/timer guard test",
        fields: [{ name: "tok", label: "Token", masked: true }],
        bridge_url: "http://127.0.0.1:48894",
        token: "tok-slow-submit",
        deadline_ms: Date.now() + 300,
      });
      const dlgWait = new HerdrVeilDialog();
      dlgWait.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const iWait = dlgWait.inputs[0] as unknown as MockInputState;
      iWait.set_value("slow-ack-secret");
      const closesBeforeWait = env.overlayCloses;
      dlgWait.submit(makeCx());
      dlgWait.handleKeyDown(makeKeyEvent("escape"), makeCx());
      dlgWait.cancel("user_cancelled", makeCx());
      // Render while Keep layout is active: exercises both customSkins actions.close and #veil-close click.
      const waitTree = dlgWait.render(makeCx());
      const veilCloseBtn = findById(waitTree, "veil-close");
      expect(veilCloseBtn).not.toBeNull();
      if (veilCloseBtn) {
        const onClick = getOp(veilCloseBtn, "on_click")?.[0] as
          | ((ev: unknown, cx: unknown) => void)
          | undefined;
        onClick?.({}, makeCx());
      }
      expect(capturedSkinClose).toBeDefined();
      capturedSkinClose?.();
      // Fire queued 1000ms countdown tick after deadline expires while still submitting.
      if (dlgWait.req) dlgWait.req.deadline_ms = Date.now() - 10;
      for (const t of env.pendingTimers.splice(0)) {
        t.cb(makeCx());
      }
      await new Promise((r) => setTimeout(r, 50));
      expect(dlgWait.finished).toBe(false);
      expect(env.overlayCloses).toBe(closesBeforeWait);
      releaseSlowFetch();
      await new Promise((r) => setTimeout(r, 25));
      expect(dlgWait.finished).toBe(true);
      expect(
        env.notices.some((n) => n.level === "success" && n.title === "Secret handed off"),
      ).toBe(true);
      expect(env.overlayCloses).toBe(closesBeforeWait + 1);
      dlgWait.close(makeCx());
      delete customSkins.keep;
      env.layoutTree = prevLayout;
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  test("derives trust green from theme done/ansi2 with WCAG AA contrast and light codeBg separation", () => {
    const keepLight = resolvePalette(
      {
        canvas: "#ffffff",
        chrome: "#f2f4f8",
        popover: "#ffffff",
        raised: "#e6eaf1",
        done: "#065f46",
        ansi2: "#15803d",
      },
      { dark: false },
    );
    expect(keepLight.trustSource).toBe("done");
    expect(keepLight.codeBg).not.toBe(keepLight.popover);
    expect(contrastRatio(keepLight.codeBg, keepLight.popover)).toBeGreaterThanOrEqual(1.08);
    expect(contrastRatio(keepLight.trustPrimary, keepLight.trustFg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(keepLight.trustText, keepLight.trustSurface)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(keepLight.trustText, keepLight.popover)).toBeGreaterThanOrEqual(4.5);

    const keepDark = resolvePalette(
      {
        canvas: "#08090b",
        chrome: "#0e1016",
        popover: "#141821",
        raised: "#1a202d",
        done: "#34d399",
      },
      { dark: true },
    );
    expect(keepDark.trustSource).toBe("done");
    expect(contrastRatio(keepDark.trustPrimary, keepDark.trustFg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(keepDark.trustText, keepDark.trustSurface)).toBeGreaterThanOrEqual(4.5);

    // Win98 theme defines blue `done` (#0000ff); derivation must skip it and use green `ansi2` (#00aa00).
    // Test both dark: false and dark: true (mixed appearance + light theme in Herdr).
    for (const darkFlag of [false, true]) {
      const win98 = resolvePalette(
        {
          background: "#c0c0c0",
          popover: "#d4d0c8",
          done: "#0000ff",
          ansi2: "#00aa00",
        },
        { dark: darkFlag },
      );
      expect(win98.trustSource).toBe("ansi2");
      expect(contrastRatio(win98.trustPrimary, win98.trustFg)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(win98.trustText, win98.trustSurface)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(win98.trustText, win98.chrome)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(win98.blocked, win98.blockedSurface)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(win98.blocked, win98.blockedFg)).toBeGreaterThanOrEqual(4.5);
      expect(contrastRatio(win98.danger, win98.dangerSurface)).toBeGreaterThanOrEqual(4.5);
      expect(
        contrastRatio(opaqueHoverBg(win98.trustPrimary, win98.trustFg), win98.trustFg),
      ).toBeGreaterThanOrEqual(4.5);
    }

    const atomOneDark = resolvePalette(
      {
        background: "#282c34",
        canvas: "#282c34",
        chrome: "#21252b",
        popover: "#282c34",
        raised: "#2c313c",
        done: "#98c379",
        blocked: "#e5c07b",
        ansi1: "#e06c75",
      },
      { dark: true },
    );
    expect(contrastRatio(atomOneDark.blocked, atomOneDark.blockedSurface)).toBeGreaterThanOrEqual(
      4.5,
    );
    expect(contrastRatio(atomOneDark.blocked, atomOneDark.blockedFg)).toBeGreaterThanOrEqual(4.5);
    expect(contrastRatio(atomOneDark.danger, atomOneDark.dangerSurface)).toBeGreaterThanOrEqual(
      4.5,
    );
    expect(contrastRatio(atomOneDark.trustText, atomOneDark.trustSurface)).toBeGreaterThanOrEqual(
      4.5,
    );

    // Translucent #rrggbbaa border & transparent #00000000 canvas must respect alpha compositing.
    const translucent = resolvePalette(
      {
        background: "#16181d",
        canvas: "#00000000",
        popover: "#202020",
        border: "#ffffff18",
        foreground: "#f3f4f6",
        done: "#00ff00",
      },
      { dark: true },
    );
    expect(contrastRatio(translucent.codeBg, translucent.popover)).toBeGreaterThanOrEqual(1.08);
    expect(translucent.borderStrong.length).toBe(9);
    expect(translucent.borderStrong).not.toBe("#fdfdfd");
    expect(contrastRatio(opaqueHoverBg("#107f10", "#ffffff"), "#ffffff")).toBeGreaterThanOrEqual(
      4.5,
    );

    for (const flatHex of [
      "#000000",
      "#696969",
      "#707070",
      "#737373",
      "#747474",
      "#767676",
      "#808080",
      "#ffffff",
      "#008080",
    ]) {
      for (const darkFlag of [false, true]) {
        for (const [doneHex, blkHex, errHex] of [
          ["#00aa00", "#f59e0b", "#f59e0b"],
          ["#00ff00", "#550000", "#dc2626"],
        ] as const) {
          const flat = resolvePalette(
            {
              background: flatHex,
              canvas: flatHex,
              chrome: flatHex,
              popover: flatHex,
              done: doneHex,
              blocked: blkHex,
              ansi1: errHex,
            },
            { dark: darkFlag },
          );
          expect(contrastRatio(flat.trustText, flat.trustSurface)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(flat.trustText, flat.chrome)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(flat.blocked, flat.blockedSurface)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(flat.blocked, flat.chrome)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(flat.blocked, flat.blockedFg)).toBeGreaterThanOrEqual(4.5);
          expect(contrastRatio(flat.danger, flat.dangerSurface)).toBeGreaterThanOrEqual(4.5);
        }
      }
    }

    const oledFlat = resolvePalette(
      { canvas: "#000000", chrome: "#000000", popover: "#000000" },
      undefined,
    );
    expect(oledFlat.isDark).toBe(true);
    expect(contrastRatio(oledFlat.codeBg, oledFlat.popover)).toBeGreaterThanOrEqual(1.08);

    const whiteFlat = resolvePalette(
      { canvas: "#ffffff", chrome: "#ffffff", popover: "#ffffff", done: "#123456oops" },
      undefined,
    );
    expect(whiteFlat.isDark).toBe(false);
    expect(whiteFlat.trustSource).toBe("fallback");
    expect(contrastRatio(whiteFlat.codeBg, whiteFlat.popover)).toBeGreaterThanOrEqual(1.08);

    const noGreen = resolvePalette({ background: "#111111", popover: "#1b1b1b" }, { dark: true });
    expect(noGreen.trustSource).toBe("fallback");
    expect(contrastRatio(noGreen.trustPrimary, noGreen.trustFg)).toBeGreaterThanOrEqual(4.5);
  });

  test("enforces EN/KO i18n parity, standalone settings.json & keep precedence, SVG assets, header truncation, and footer states", async () => {
    expect(Object.keys(I18N_MESSAGES.en).sort()).toEqual(Object.keys(I18N_MESSAGES.ko).sort());
    expect(t("en", "notifyErrorBody", { err: "HTTP 500" })).toContain("HTTP 500");
    expect(t("ko", "requiredError")).toBe(I18N_MESSAGES.ko.requiredError);

    const origSettings = { ...env.settingsObj };
    const origShared = { ...env.sharedMap };
    const origLayout = env.layoutTree;
    const origHandoff = env.handoffRaw;
    const origHostSettingsRaw = env.hostSettingsRaw;
    try {
      resetCachedHostLocale();
      env.sharedMap = {};
      env.hostSettingsRaw = JSON.stringify({ language: "ko" });
      await loadHostSettingsLocale();
      expect(detectLocale()).toBe("ko");

      resetCachedHostLocale();
      env.hostSettingsRaw = null;
      await loadHostSettingsLocale();
      env.sharedMap = { "keep.settings": { language: "system" }, "keep.systemLocale": "ko-KR" };
      expect(detectLocale()).toBe("ko");
      env.sharedMap = {
        "keep.settings": { language: "system" },
        "keep.herdrLanguage": "en",
        "keep.systemLocale": "ko-KR",
      };
      expect(detectLocale()).toBe("en");
      env.sharedMap = { "keep.settings": { language: "en" } };
      expect(detectLocale()).toBe("en");
      env.sharedMap = {};
      expect(detectLocale({ hostLocale: null })).toBe("en");

      // Hung settings.json read must NOT block handoff activation, focus, or countdown.
      env.hostSettingsPending = true;
      env.checkingMode = false;
      env.handoffRaw = JSON.stringify({
        req_id: "req_aaaa1111222233334444555566667777",
        agent: "codex",
        cwd: "~/proj",
        trigger_kind: "mcp",
        purpose: "Non-blocking locale read test",
        fields: [{ name: "tok", label: "tok", masked: true }],
        bridge_url: "http://127.0.0.1:49998",
        token: "tok-nonblock",
        deadline_ms: Date.now() + 30_000,
      });
      const dlgNonBlock = new HerdrVeilDialog();
      dlgNonBlock.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 15));
      expect(dlgNonBlock.state).toBe("form");
      dlgNonBlock.close(makeCx());
      env.hostSettingsPending = false;

      // Late-arriving settings.json updates button, placeholder, and validation error consistently without losing typed input.
      resetCachedHostLocale();
      let resolveGate!: () => void;
      env.hostSettingsGate = new Promise((r) => {
        resolveGate = r;
      });
      env.hostSettingsRaw = JSON.stringify({ language: "ko" });
      env.sharedMap = {};
      env.handoffRaw = JSON.stringify({
        req_id: "req_bbbb1111222233334444555566667777",
        agent: "codex",
        cwd: "~/proj",
        trigger_kind: "mcp",
        purpose: "Late locale consistency test",
        bind_command: ["echo", "ok"],
        fields: [
          { name: "f1", label: "First", masked: true },
          { name: "f2", label: "Second", masked: true },
        ],
        bridge_url: "http://127.0.0.1:49997",
        token: "tok-late-locale",
        deadline_ms: Date.now() + 30_000,
      });
      const dlgLate = new HerdrVeilDialog();
      dlgLate.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 15));
      expect(dlgLate.state).toBe("form");
      const initialInput0 = dlgLate.inputs[0];
      expect((dlgLate.inputs[1] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.en.placeholderMasked,
      );
      (dlgLate.inputs[0] as unknown as MockInputState).set_value("typed-secret");
      dlgLate.submit(makeCx());
      const enText = collectText(dlgLate.render(makeCx())).join(" | ");
      expect(enText).toContain(I18N_MESSAGES.en.submit);
      expect(enText).toContain(I18N_MESSAGES.en.requiredError);

      resolveGate();
      await new Promise((r) => setTimeout(r, 15));
      expect(dlgLate.inputs[0]).toBe(initialInput0);
      expect(dlgLate.inputs[0]?.value()).toBe("typed-secret");
      // submit() focused empty inputs[1], so replacement waits until inputs[1] blurs to protect active IME.
      expect((dlgLate.inputs[1] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.en.placeholderMasked,
      );
      const koLateText = collectText(dlgLate.render(makeCx())).join(" | ");
      expect(koLateText).toContain(I18N_MESSAGES.ko.submit);
      expect(koLateText).toContain(I18N_MESSAGES.ko.requiredError);

      (dlgLate.inputs[1] as unknown as MockInputState).blur();
      expect((dlgLate.inputs[1] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.ko.placeholderMasked,
      );

      // Clearing previously populated unfocused inputs[0] updates its pending placeholder to Korean immediately.
      (dlgLate.inputs[0] as unknown as MockInputState).set_value("");
      expect((dlgLate.inputs[0] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.ko.placeholderMasked,
      );
      dlgLate.close(makeCx());
      env.hostSettingsGate = null;
      env.hostSettingsRaw = null;
      resetCachedHostLocale();

      // Focused empty input (e.g., active IME composition before Change) is NOT replaced until blurred.
      let resolveImeGate!: () => void;
      env.hostSettingsGate = new Promise((r) => {
        resolveImeGate = r;
      });
      env.hostSettingsRaw = JSON.stringify({ language: "ko" });
      const dlgIme = new HerdrVeilDialog();
      dlgIme.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 15));
      expect(dlgIme.state).toBe("form");
      const initialIme0 = dlgIme.inputs[0];
      (initialIme0 as unknown as MockInputState).focus();
      resolveImeGate();
      await new Promise((r) => setTimeout(r, 15));
      expect(dlgIme.inputs[0]).toBe(initialIme0);
      expect((dlgIme.inputs[0] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.en.placeholderMasked,
      );
      expect((dlgIme.inputs[1] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.ko.placeholderMasked,
      );
      (dlgIme.inputs[0] as unknown as MockInputState).blur();
      expect((dlgIme.inputs[0] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.ko.placeholderMasked,
      );
      dlgIme.close(makeCx());
      env.hostSettingsGate = null;
      env.hostSettingsRaw = null;
      resetCachedHostLocale();

      // Custom skins using slots.input(0) receive native Input with placeholder without calling InputState.value() during render.
      let capturedSkinWhere = "";
      let skinSlotIsNativeInput = false;
      customSkins.keep = (ctx: VeilSkinContext) => {
        capturedSkinWhere = ctx.vm.where;
        const slotEl = ctx.slots.input(0) as unknown as RecordedNode;
        skinSlotIsNativeInput = slotEl.__kind === "input";
        return null;
      };
      env.sharedMap = { "keep.settings": { language: "ko" } };
      env.checkingMode = false;
      env.layoutTree = { toast: "keep-toast" };
      env.handoffRaw = JSON.stringify({
        req_id: "req_99998888777766665555444433332222",
        machine: "very-long-production-bastion-hostname-that-must-truncate-cleanly",
        terminal: "t9",
        agent: "herdr-veil",
        cwd: "~/workspace/project",
        trigger_kind: "mcp",
        purpose: "Herdr Veil test",
        bind_command: ["echo", "ok"],
        fields: [
          {
            name: "token",
            label:
              "Enter passphrase for a very long ssh identity key path '/home/user/.ssh/id_ed25519_very_long':",
            masked: true,
          },
          {
            name: "otp",
            label: "OTP",
            masked: true,
          },
        ],
        bridge_url: "http://127.0.0.1:49999",
        token: "tok-i18n-test",
        deadline_ms: Date.now() + 60_000,
      });

      const dlg = new HerdrVeilDialog();
      dlg.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const readsBeforeRender = env.stats.valueReads;
      const tree = dlg.render(makeCx());
      expect(env.stats.valueReads).toBe(readsBeforeRender);
      expect(skinSlotIsNativeInput).toBe(true);
      expect((dlg.inputs[0] as unknown as MockInputState).opts.placeholder).toBe(
        I18N_MESSAGES.ko.placeholderMasked,
      );
      expect(capturedSkinWhere).toBe(
        "very-long-production-bastion-hostname-that-must-truncate-cleanly:~/workspace/project",
      );
      delete customSkins.keep;

      const renderedText = collectText(tree).join(" | ");
      expect(renderedText).toContain(I18N_MESSAGES.ko.trustBanner);
      expect(renderedText).toContain(I18N_MESSAGES.ko.cancel);
      expect(renderedText).toContain(I18N_MESSAGES.ko.submit);
      expect(renderedText).toContain(I18N_MESSAGES.ko.show);
      expect(renderedText).toContain(I18N_MESSAGES.ko.kbdHintNext);

      // Remote host tag must be shrinkable (max_w 120 + min_w 0 + overflow_hidden) so narrow cards keep origin + close button.
      const hostTag = findById(tree, "veil-remote-host");
      expect(hostTag).not.toBeNull();
      if (hostTag) {
        expect(getOp(hostTag, "max_w")?.[0]).toBe(120);
        expect(getOp(hostTag, "min_w")?.[0]).toBe(0);
        expect(getOp(hostTag, "overflow_hidden")).toBeDefined();
        const hostTrunc = findNodes(hostTag, (n) => Boolean(getOp(n, "truncate")))[0];
        expect(hostTrunc).toBeDefined();
      }
      const closeBtn = findById(tree, "veil-close");
      expect(closeBtn).not.toBeNull();
      if (closeBtn) {
        expect(getOp(closeBtn, "flex_none")).toBeDefined();
      }

      // #veil-submit label and key glyph must remain opaque (zero opacity reduction on kbd child).
      const submitBtn = findById(tree, "veil-submit");
      expect(submitBtn).not.toBeNull();
      if (submitBtn) {
        const kbdChild = findNodes(
          submitBtn,
          (n) => collectText(n).includes("↵") && n !== submitBtn,
        )[0];
        expect(kbdChild).toBeDefined();
        if (kbdChild) {
          expect(getOp(kbdChild, "opacity")).toBeUndefined();
        }
      }

      // Focus last field -> footer hint advances from kbdHintNext to kbdHint.
      dlg.focusField(1, makeCx());
      const lastFieldTree = dlg.render(makeCx());
      expect(collectText(lastFieldTree).join(" | ")).toContain(I18N_MESSAGES.ko.kbdHint);

      // Clicking #veil-toggle-0 swaps eye.svg -> eye-off.svg and Show -> Hide label.
      const toggleBtn = findById(lastFieldTree, "veil-toggle-0");
      expect(toggleBtn).not.toBeNull();
      if (toggleBtn) {
        const onClick = getOp(toggleBtn, "on_click")?.[0] as
          | ((ev: unknown, cx: unknown) => void)
          | undefined;
        onClick?.({}, makeCx());
      }
      const toggledTree = dlg.render(makeCx());
      const toggledText = collectText(toggledTree).join(" | ");
      expect(toggledText).toContain(I18N_MESSAGES.ko.hide);

      // Assert exact field-label pill wrapper (contains fieldLabel directly) is max_w(180)+overflow_hidden+truncate.
      const fieldPillWrapper = findNodes(
        toggledTree,
        (n) =>
          getOp(n, "max_w")?.[0] === 180 &&
          Boolean(getOp(n, "overflow_hidden")) &&
          Boolean(findNodes(n, (c) => Boolean(getOp(c, "truncate")))[0]),
      )[0];
      expect(fieldPillWrapper).toBeDefined();

      // Footer #veil-footer-note wrapper must stay flex + items_center inside keep's stretched h(36) footer.
      const footerNote = findById(toggledTree, "veil-footer-note");
      expect(footerNote).not.toBeNull();
      if (footerNote) {
        expect(getOp(footerNote, "flex")).toBeDefined();
        expect(getOp(footerNote, "items_center")).toBeDefined();
      }

      // While state === "submitting", footer replaces shortcut hints with "sending".
      dlg.state = "submitting";
      const submittingTree = dlg.render(makeCx());
      const submittingText = collectText(submittingTree).join(" | ");
      expect(submittingText).toContain(I18N_MESSAGES.ko.sending);
      expect(submittingText).not.toContain(I18N_MESSAGES.ko.kbdHint);

      // Elevated sudo request switches header/CTA strings and alert-triangle.svg icon.
      env.handoffRaw = JSON.stringify({
        req_id: "req_99998888777766665555444433332223",
        machine: "mbp",
        terminal: "t9",
        agent: "herdr-veil",
        cwd: "~/workspace/project",
        trigger_kind: "askpass",
        purpose: "[sudo] password for isac:",
        bind_command: ["sudo", "systemctl", "restart", "nginx"],
        fields: [{ name: "password", label: "sudo password", masked: true }],
        bridge_url: "http://127.0.0.1:49999",
        token: "tok-i18n-sudo",
        deadline_ms: Date.now() + 60_000,
      });
      const sudoDlg = new HerdrVeilDialog();
      sudoDlg.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const sudoTree = sudoDlg.render(makeCx());
      const sudoText = collectText(sudoTree).join(" | ");
      expect(sudoText).toContain(I18N_MESSAGES.ko.authorize);
      expect(sudoText).toContain(I18N_MESSAGES.ko.kbdHintElevated);

      // Every SVG referenced across normal, toggled, and elevated renders must exist on disk.
      const svgPaths = [
        ...findNodes(tree, (n) => n.__kind === "svg").map((n) => String(n.path ?? "")),
        ...findNodes(toggledTree, (n) => n.__kind === "svg").map((n) => String(n.path ?? "")),
        ...findNodes(sudoTree, (n) => n.__kind === "svg").map((n) => String(n.path ?? "")),
      ];
      expect(svgPaths).toContain("mods/herdr-veil/icons/shield-check.svg");
      expect(svgPaths).toContain("mods/herdr-veil/icons/alert-triangle.svg");
      expect(svgPaths).toContain("mods/herdr-veil/icons/lock.svg");
      expect(svgPaths).toContain("mods/herdr-veil/icons/server.svg");
      expect(svgPaths).toContain("mods/herdr-veil/icons/key.svg");
      expect(svgPaths).toContain("mods/herdr-veil/icons/eye.svg");
      expect(svgPaths).toContain("mods/herdr-veil/icons/eye-off.svg");
      expect(svgPaths).toContain("mods/herdr-veil/icons/x.svg");
      for (const relPath of new Set(svgPaths)) {
        const exists = await Bun.file(new URL(`../${relPath}`, import.meta.url)).exists();
        expect(exists).toBe(true);
      }

      sudoDlg.close(makeCx());
      dlg.close(makeCx());
    } finally {
      delete customSkins.keep;
      resetCachedHostLocale();
      env.settingsObj = origSettings;
      env.sharedMap = origShared;
      env.layoutTree = origLayout;
      env.handoffRaw = origHandoff;
      env.hostSettingsRaw = origHostSettingsRaw;
    }
  });

  test("custom skin calling actions.submit() without cx completes cleanly and prototype keys are ignored", async () => {
    const origFetch = globalThis.fetch;
    const prevLayout = env.layoutTree;
    const prevHandoff = env.handoffRaw;
    let submittedUrl = "";
    globalThis.fetch = (async (url: RequestInfo | URL) => {
      submittedUrl = String(url);
      return new Response('{"ok":true}', { status: 200 });
    }) as typeof fetch;

    let capturedSubmitNoCx: (() => void) | undefined;
    try {
      // Prototype key like "constructor" must not resolve via customSkins lookup.
      env.layoutTree = { id: "constructor" } as HerdrLayoutNode;
      customSkins["*"] = (ctx) => {
        capturedSubmitNoCx = () => ctx.actions.submit();
        return null;
      };
      env.checkingMode = false;
      env.handoffRaw = JSON.stringify({
        req_id: "req_12341234123412341234123412341234",
        agent: "codex",
        cwd: "~/work",
        trigger_kind: "mcp",
        purpose: "No-cx submit regression",
        fields: [{ name: "tok", label: "tok", masked: true }],
        bridge_url: "http://127.0.0.1:48898",
        token: "tok-nocx",
        deadline_ms: Date.now() + 60_000,
      });

      const dlg = new HerdrVeilDialog();
      dlg.init(undefined, makeCx());
      await new Promise((r) => setTimeout(r, 20));
      const inp = dlg.inputs[0] as unknown as MockInputState;
      inp.set_value("secret-without-cx");
      const closesBefore = env.overlayCloses;
      dlg.render(makeCx());
      expect(capturedSubmitNoCx).toBeDefined();
      capturedSubmitNoCx?.();
      await new Promise((r) => setTimeout(r, 30));
      expect(submittedUrl).toBe("http://127.0.0.1:48898/submit");
      expect(dlg.finished).toBe(true);
      expect(env.overlayCloses).toBe(closesBefore + 1);
      dlg.close(makeCx());
    } finally {
      delete customSkins["*"];
      env.layoutTree = prevLayout;
      env.handoffRaw = prevHandoff;
      globalThis.fetch = origFetch;
    }
  });
});
