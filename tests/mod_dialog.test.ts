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
  settingsObj: { dark: true, ui_font_size: 13, font_family: "JetBrains Mono" },
  overlayCloses: 0,
  badges: [] as (string | null)[],
  notices: [] as { title: string; body?: string; level?: string }[],
  handoffRaw: null as string | null,
  stats: {
    inputCreated: 0,
    inputReleased: 0,
    focusCreated: 0,
    focusReleased: 0,
    timersScheduled: 0,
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
  }
  value() {
    return this.valueStr;
  }
  focus() {
    this.focused = true;
    this.handlers.focus?.({}, makeCx());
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
  readTextFile: async () => env.handoffRaw,
  home: () => "/tmp/mock-home",
}));

const { default: HerdrVeilDialog } = await import("../ui/main.ts");
const { customSkins } = await import("../ui/custom_skins.ts");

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

  test("switches cleanly between keep full-bleed preset and default rounded layout", () => {
    env.checkingMode = true;
    env.layoutTree = { toast: "keep-toast" };
    const dlgKeep = new HerdrVeilDialog();
    dlgKeep.init(undefined, makeCx());
    const keepTree = dlgKeep.render(makeCx());
    const keepClose = findById(keepTree, "veil-close");
    const keepCancel = findById(keepTree, "veil-cancel");
    const keepSubmit = findById(keepTree, "veil-submit");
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
      expect(text30).toContain("prod-eu-1:/srv/edge");
      expect(text30).toContain("Remote");
      expect(text30).toContain("Not locked to a single command.");

      dlg.remainingSecs = 12;
      const text12 = collectText(dlg.render(makeCx())).join(" | ");
      expect(text12).toContain("12s");
      expect(text12).not.toContain("Remote");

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
});
