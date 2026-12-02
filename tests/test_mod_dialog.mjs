import assert from "node:assert/strict";
import fs from "node:fs";
import { registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));
const MOD_DIR = path.join(REPO_ROOT, "mods", "herdr-veil");

// 1. Validate mod.json manifest matches frameless modal dialog contract.
const modManifest = JSON.parse(fs.readFileSync(path.join(MOD_DIR, "mod.json"), "utf8"));
assert.deepEqual(modManifest, {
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

// 2. Recording GPUI + Herdr runtime harness (tracks leaked handles & timers).
const env = {
  checkingMode: false,
  layoutTree: { toast: "keep-toast", theme: { dark: "keep", light: "keep-light" } },
  sharedMap: {},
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
  badges: [],
  notices: [],
  handoffRaw: null,
  stats: {
    inputCreated: 0,
    inputReleased: 0,
    focusCreated: 0,
    focusReleased: 0,
    timersScheduled: 0,
    timersFired: 0,
  },
  pendingTimers: [],
};

function makeRecorder(kind, extra = {}) {
  const ops = [];
  const children = [];
  const node = new Proxy(
    { __kind: kind, __ops: ops, __children: children, ...extra },
    {
      get(target, prop) {
        if (prop in target) return target[prop];
        if (prop === "then") return undefined;
        return (...args) => {
          ops.push([String(prop), args]);
          if (prop === "child" && args[0] != null) children.push(args[0]);
          if (prop === "children" && Array.isArray(args[0])) children.push(...args[0]);
          if (prop === "when" && args[0] && typeof args[1] === "function") {
            const res = args[1](node);
            return res || node;
          }
          return node;
        };
      },
    }
  );
  return node;
}

class MockView {}

class MockInputState {
  static new(opts) {
    env.stats.inputCreated += 1;
    return new MockInputState(opts);
  }
  constructor(opts) {
    this.opts = opts;
    this.valueStr = "";
    this.masked = false;
    this.focused = false;
    this.released = false;
    this.handlers = {};
  }
  set_masked(v) {
    this.masked = Boolean(v);
  }
  set_value(v) {
    this.valueStr = String(v);
  }
  value() {
    return this.valueStr;
  }
  focus() {
    this.focused = true;
    this.handlers.focus?.({}, makeCx());
  }
  on(evt, fn) {
    this.handlers[evt] = fn;
  }
  release() {
    if (!this.released) {
      this.released = true;
      env.stats.inputReleased += 1;
    }
  }
}

function makeCx() {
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
    spawn(fn) {
      const p = Promise.resolve().then(() => fn(makeCx()));
      return p;
    },
    timer: {
      after(ms, cb) {
        env.stats.timersScheduled += 1;
        env.pendingTimers.push({ ms, cb });
      },
    },
  };
}

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "gpui-kit" || specifier === "gpui-base" || specifier === "herdr") {
      return { shortCircuit: true, url: `mock:${specifier}` };
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === "mock:gpui-kit") {
      return {
        shortCircuit: true,
        format: "module",
        source: `
          const h = globalThis.__VEIL_TEST_ENV__;
          export const View = h.MockView;
          export const div = () => h.makeRecorder("div");
        `,
      };
    }
    if (url === "mock:gpui-base") {
      return {
        shortCircuit: true,
        format: "module",
        source: `
          const h = globalThis.__VEIL_TEST_ENV__;
          export const v_flex = () => h.makeRecorder("v_flex");
          export const h_flex = () => h.makeRecorder("h_flex");
          export const InputState = h.MockInputState;
          export const Input = { new: (state) => h.makeRecorder("input", { state }) };
        `,
      };
    }
    if (url === "mock:herdr") {
      return {
        shortCircuit: true,
        format: "module",
        source: `
          const h = globalThis.__VEIL_TEST_ENV__;
          export const props = () => ({ overlay: "veil-ov" });
          export const closeOverlay = () => { h.env.overlayCloses += 1; };
          export const theme = () => h.env.themeTokens;
          export const settings = () => h.env.settingsObj;
          export const layout = () => h.env.layoutTree;
          export const shared = (k) => h.env.sharedMap[k];
          export const checking = () => h.env.checkingMode;
          export const setBadge = (v) => { h.env.badges.push(v); };
          export const notify = (n) => { h.env.notices.push(n); };
          export const readTextFile = async () => h.env.handoffRaw;
          export const home = () => "/tmp/mock-home";
        `,
      };
    }
    return nextLoad(url, context);
  },
});

globalThis.__VEIL_TEST_ENV__ = {
  env,
  makeRecorder,
  MockView,
  MockInputState,
};

function findNodes(root, pred, acc = []) {
  if (!root || typeof root !== "object") return acc;
  if (pred(root)) acc.push(root);
  for (const ch of root.__children || []) {
    if (Array.isArray(ch)) ch.forEach((x) => findNodes(x, pred, acc));
    else findNodes(ch, pred, acc);
  }
  return acc;
}

function collectText(root, acc = []) {
  if (typeof root === "string" || typeof root === "number") {
    acc.push(String(root));
    return acc;
  }
  if (!root || typeof root !== "object") return acc;
  for (const ch of root.__children || []) {
    if (Array.isArray(ch)) ch.forEach((x) => collectText(x, acc));
    else collectText(ch, acc);
  }
  return acc;
}

function getOp(node, name) {
  return (node.__ops || []).find(([k]) => k === name)?.[1];
}

function findById(root, id) {
  return findNodes(root, (n) => getOp(n, "id")?.[0] === id)[0] || null;
}

const { default: HerdrVeilDialog } = await import(path.join(MOD_DIR, "main.js"));
const { customSkins } = await import(path.join(MOD_DIR, "custom_skins.js"));

// 3. Test keep full-bleed layout vs default rounded layout rendering
{
  env.checkingMode = true;
  env.layoutTree = { toast: "keep-toast" };
  const dlgKeep = new HerdrVeilDialog();
  dlgKeep.init({}, makeCx());
  const keepTree = dlgKeep.render(makeCx());
  const keepClose = findById(keepTree, "veil-close");
  const keepCancel = findById(keepTree, "veil-cancel");
  const keepSubmit = findById(keepTree, "veil-submit");
  assert.ok(keepClose, "keep layout renders flush x close button");
  assert.deepEqual(getOp(keepCancel, "rounded"), [0], "keep layout uses sharp rounded(0) buttons");
  assert.ok(getOp(keepCancel, "h_full"), "keep layout footer buttons fill 36px height");
  assert.ok(collectText(keepSubmit).includes("Authorize"), "sudo prompt uses Authorize label");
  assert.ok(!collectText(keepTree).join(" ").includes("60s"), ">15s countdown stays hidden");
  dlgKeep.close(makeCx());

  env.layoutTree = { children: [{ id: "main", content: { tab: "active" } }] };
  const dlgDefault = new HerdrVeilDialog();
  dlgDefault.init({}, makeCx());
  const defTree = dlgDefault.render(makeCx());
  assert.equal(findById(defTree, "veil-close"), null, "default layout omits keep flush close button");
  assert.deepEqual(getOp(findById(defTree, "veil-cancel"), "rounded"), [6], "default layout uses rounded(6) buttons");
  dlgDefault.close(makeCx());
}

// 4. Test unbound MCP warning, remote badge, <=15s urgent countdown, submit, cancel, zero leaks
const fetchCalls = [];
globalThis.fetch = async (url, init) => {
  fetchCalls.push({ url, method: init?.method, body: JSON.parse(init?.body || "{}") });
  return { ok: true, status: 200 };
};

{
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
  dlg.init({}, makeCx());
  await new Promise((r) => setTimeout(r, 20));

  const tree30 = dlg.render(makeCx());
  const text30 = collectText(tree30).join(" | ");
  assert.ok(text30.includes("Codex"), "header shows agent name");
  assert.ok(text30.includes("prod-eu-1:/srv/edge"), "header shows remote host:cwd");
  assert.ok(text30.includes("Remote"), "header shows Remote pill when >15s");
  assert.ok(text30.includes("Not locked to a single command."), "shows unbound MCP warning");

  dlg.remainingSecs = 12;
  const tree12 = dlg.render(makeCx());
  const text12 = collectText(tree12).join(" | ");
  assert.ok(text12.includes("12s"), "shows urgent countdown when <=15s");
  assert.ok(!text12.includes("Remote"), "replaces Remote pill with urgent 12s badge");

  // Submit flow
  dlg.inputs[0].set_value("sk_live_dummy");
  dlg.submit(makeCx());
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(fetchCalls.length, 1);
  assert.equal(fetchCalls[0].url, "http://127.0.0.1:45555/submit");
  assert.equal(dlg.inputs[0].value(), "", "input value cleared after submit");
  assert.equal(env.notices[0]?.title, "Secret handed off");
  dlg.close(makeCx());
}

{
  // Cancel via Escape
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

  const dlg = new HerdrVeilDialog();
  dlg.init({}, makeCx());
  await new Promise((r) => setTimeout(r, 20));
  dlg.handleKeyDown({ key: "Escape", modifiers: {} }, makeCx());
  await new Promise((r) => setTimeout(r, 10));
  const cancelPost = fetchCalls.find((c) => c.url.endsWith("/cancel"));
  assert.ok(cancelPost, "Escape posts /cancel beacon");
  assert.equal(cancelPost.body.reason, "cancelled");
  dlg.close(makeCx());
}

// 5. Test custom_skins.js headless contract (layout prefix matching, secret isolation, fallback on error)
{
  let capturedCtx = null;
  customSkins.zen = (ctx) => {
    capturedCtx = ctx;
    return makeRecorder("v_flex")
      .id("zen-custom-card")
      .child(makeRecorder("div").child(`${ctx.layoutKey}:${ctx.vm.agent || ctx.vm.who}`))
      .child(ctx.slots.input(0))
      .child(makeRecorder("div").id("zen-submit").on_click(ctx.actions.submit).child("Go"));
  };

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
  dlg.init({}, makeCx());
  await new Promise((r) => setTimeout(r, 20));
  const customTree = dlg.render(makeCx());
  assert.ok(findById(customTree, "zen-custom-card"), "customSkins.zen rendered when zen-* mods present");
  assert.ok(findById(customTree, "herdr-veil-scrim"), "main.js wraps custom card with modal scrim when slots.backdrop omitted");
  assert.equal(capturedCtx.layoutKey, "zen");
  assert.equal(capturedCtx.vm.token, undefined, "vm must never expose bridge token");
  assert.equal(capturedCtx.vm.bridge_url, undefined, "vm must never expose bridge_url");
  assert.ok(!JSON.stringify(capturedCtx.vm).includes("top-secret-bridge-token"), "serialized vm contains zero secrets/tokens");

  // Throwing custom skin must fall back cleanly to built-in dialog instead of crashing.
  customSkins.zen = () => {
    throw new Error("custom renderer error");
  };
  const fallbackTree = dlg.render(makeCx());
  assert.ok(findById(fallbackTree, "herdr-veil-dialog"), "broken custom skin safely falls back to built-in card");
  delete customSkins.zen;
  dlg.close(makeCx());
}

assert.equal(
  env.stats.inputCreated,
  env.stats.inputReleased,
  `InputState handles must not leak (${env.stats.inputCreated} created vs ${env.stats.inputReleased} released)`
);
assert.equal(
  env.stats.focusCreated,
  env.stats.focusReleased,
  `FocusHandle handles must not leak (${env.stats.focusCreated} created vs ${env.stats.focusReleased} released)`
);

console.log(
  `PASS mod dialog UI tests (keep full-bleed + default rounded + zero leaks: ${env.stats.inputReleased} InputState, ${env.stats.focusReleased} FocusHandle)`
);
