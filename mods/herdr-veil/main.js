// Standalone Herdr.app dialog mod for herdr-veil (zero persistent storage).
// Submits masked inputs strictly over local loopback HTTP to herdr-veil watch.

import { View, div } from "gpui-kit";
import { v_flex, h_flex, InputState, Input } from "gpui-base";
import { props, closeOverlay, theme, checking, setBadge, notify, readTextFile, home } from "herdr";

const HANDOFF_REL = "/.local/state/herdr-veil/ui-request.json";

const SAMPLE = {
  req_id: "check",
  machine: "mac-mini",
  terminal: "t1",
  purpose: "Run sudo nixos-rebuild switch",
  bind_command: ["sudo", "-A", "nixos-rebuild", "switch"],
  fields: [{ name: "password", label: "Password", masked: true }],
  bridge_url: "",
  token: "",
  deadline_ms: 0,
};

function normalizeKey(ev) {
  const ks = ev?.keystroke || ev || {};
  const mods = ks.modifiers || ev?.modifiers || {};
  const key = String(ks.key || ev?.key || "").toLowerCase();
  const control = Boolean(mods.control || mods.ctrl);
  const alt = Boolean(mods.alt || mods.option);
  const platform = Boolean(mods.platform || mods.cmd || mods.command || mods.meta || mods.super);
  const shift = Boolean(mods.shift);
  return {
    key,
    shift,
    unmodified: !control && !alt && !platform && !Boolean(mods.function),
    noPrimaryMods: !control && !alt && !platform && !Boolean(mods.function),
  };
}

function palette() {
  const t = theme() || {};
  return {
    popover: t.popover || "#141821",
    background: t.background || "#08090b",
    raised: t.raised || "#1a202d",
    input: t.input || t.raised || "#1a202d",
    border: t.border || "#2b3240",
    fg: t.foreground || "#e4e7ec",
    muted: t.muted || "#98a2b3",
    dim: t.dim || "#667085",
    accent: t.accent || "#2563eb",
    solid: t.solid || t.accent || "#2563eb",
    solidFg: t.solid_foreground || "#ffffff",
    blocked: t.blocked || "#f59e0b",
    danger: t.ansi1 || "#e06c75",
  };
}

export default class HerdrVeilDialog extends View {
  init(_props, cx) {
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
      let req = null;
      try {
        const raw = await readTextFile(home() + HANDOFF_REL);
        req = raw ? JSON.parse(raw) : null;
      } catch (_err) {
        req = null;
      }
      if (this._closed) return;

      if (!req || !Array.isArray(req.fields) || req.fields.length === 0 || (req.deadline_ms && req.deadline_ms <= Date.now())) {
        this.state = "empty";
        this.finished = true;
        c.notify();
        this.scheduleAfter(c, 2500, () => closeOverlay(props()?.overlay));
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

  scheduleAfter(cx, delayMs, fn) {
    if (this._closed || !cx?.timer?.after) return;
    const gen = this._timerGen;
    const token = { cancelled: false };
    this._activeTimers.push(token);
    cx.timer.after(Math.max(0, delayMs), (c2) => {
      const idx = this._activeTimers.indexOf(token);
      if (idx >= 0) this._activeTimers.splice(idx, 1);
      if (this._closed || token.cancelled || gen !== this._timerGen) return;
      fn(c2 || cx);
    });
  }

  scheduleCountdownTick(cx) {
    if (this._closed || this.finished || !this.req?.deadline_ms) return;
    this.scheduleAfter(cx, 1000, (c2) => {
      if (this._closed || this.finished) return;
      const rem = this.updateRemainingSecs();
      if (rem !== null && rem <= 0) {
        this.cancel("timeout", c2);
        return;
      }
      c2?.notify?.();
      this.scheduleCountdownTick(c2);
    });
  }

  updateRemainingSecs() {
    if (!this.req?.deadline_ms) {
      this.remainingSecs = null;
      return null;
    }
    const rem = Math.max(0, Math.ceil((this.req.deadline_ms - Date.now()) / 1000));
    this.remainingSecs = rem;
    return rem;
  }

  loadRequest(req) {
    this.req = req;
    this.focusedIdx = 0;
    this.inputs = req.fields.map((field, idx) => {
      const state = InputState.new({ placeholder: field.label || field.name });
      state.set_masked(field.masked !== false);
      state.on("focus", () => {
        this.focusedIdx = idx;
      });
      state.on("submit", (_ev, c) => {
        if (idx + 1 < this.inputs.length) {
          this.focusField(idx + 1);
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

  focusField(idx) {
    if (this.inputs.length === 0) return;
    const bounded = ((idx % this.inputs.length) + this.inputs.length) % this.inputs.length;
    this.focusedIdx = bounded;
    this.inputs[bounded]?.focus();
  }

  toggleMask(idx, cx) {
    this.revealed[idx] = !this.revealed[idx];
    this.inputs[idx]?.set_masked(!this.revealed[idx]);
    cx?.notify?.();
  }

  clearInputs() {
    for (const s of this.inputs) {
      try {
        s.set_value("");
      } catch {}
    }
  }

  postCancelBeacon(reason) {
    if (!this.req?.bridge_url || !this.req?.token) return;
    fetch(`${this.req.bridge_url}/cancel`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.req.token}`,
      },
      body: JSON.stringify({ req_id: this.req.req_id, reason }),
    }).catch(() => null);
  }

  submit(cx) {
    if (this._closed || this.finished || this.state !== "form" || !this.req) return;
    const payload = {};
    for (let i = 0; i < this.req.fields.length; i++) {
      const val = this.inputs[i].value();
      if (!val) {
        this.error = "All fields are required.";
        this.focusField(i);
        cx?.notify?.();
        return;
      }
      payload[this.req.fields[i].name] = val;
    }
    this.state = "submitting";
    cx?.notify?.();

    cx.spawn(async (c) => {
      try {
        const res = await fetch(`${this.req.bridge_url}/submit`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${this.req.token}`,
          },
          body: JSON.stringify({ req_id: this.req.req_id, fields: payload }),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        this.finished = true;
        this.clearInputs();
        setBadge(null);
        notify({
          title: "Secret handed off",
          body: "Delivered in memory only; never saved or shown to the model.",
          level: "success",
        });
        closeOverlay(props()?.overlay);
      } catch (err) {
        if (this._closed) return;
        this.state = "form";
        this.error = `Delivery failed: ${String(err)}`;
        c.notify();
      }
    });
  }

  cancel(reason, _cx) {
    if (this.finished || !this.req) {
      closeOverlay(props()?.overlay);
      return;
    }
    this.finished = true;
    this.clearInputs();
    setBadge(null);
    this.postCancelBeacon(reason);
    closeOverlay(props()?.overlay);
  }

  close(_cx) {
    this._closed = true;
    this._timerGen += 1;
    for (const timer of this._activeTimers) {
      timer.cancelled = true;
    }
    this._activeTimers = [];

    if (!this.finished && this.req && !checking()) {
      this.finished = true;
      this.postCancelBeacon("closed");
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

  handleKeyDown(ev, cx) {
    const nk = normalizeKey(ev);
    if (nk.key === "escape" && nk.unmodified) {
      cx?.stop_propagation?.();
      this.cancel("cancelled", cx);
    } else if (nk.key === "tab" && nk.noPrimaryMods && this.inputs.length > 0) {
      cx?.stop_propagation?.();
      const delta = nk.shift ? -1 : 1;
      this.focusField(this.focusedIdx + delta);
      cx?.notify?.();
    } else if (nk.key === "enter" && nk.unmodified && this.state === "form") {
      cx?.stop_propagation?.();
      if (this.focusedIdx + 1 < this.inputs.length) {
        this.focusField(this.focusedIdx + 1);
      } else {
        this.submit(cx);
      }
    }
  }

  render(_cx) {
    const c = palette();
    const req = this.req || SAMPLE;
    const hostLabel = req.machine
      ? `${req.machine}${req.terminal ? ` / ${req.terminal}` : ""}`
      : req.terminal || "local";
    const countdownText = this.remainingSecs != null ? `${this.remainingSecs}s` : null;
    const countdownUrgent = this.remainingSecs != null && this.remainingSecs <= 15;

    return v_flex()
      .id("herdr-veil-dialog")
      .p(16)
      .gap(12)
      .bg(c.popover)
      .border_1()
      .border_color(c.border)
      .rounded(8)
      .track_focus(this.handle)
      .on_key_down((ev, c2) => this.handleKeyDown(ev, c2))
      .child(
        h_flex()
          .items_center()
          .justify_between()
          .gap(8)
          .child(
            div()
              .text_size(15)
              .font_semibold()
              .text_color(c.fg)
              .child("Herdr Veil — Blind Secret Handoff")
          )
          .children(
            countdownText
              ? [
                  div()
                    .px(8)
                    .py(2)
                    .rounded(4)
                    .bg(c.raised)
                    .border_1()
                    .border_color(countdownUrgent ? c.blocked : c.border)
                    .text_size(11)
                    .font_medium()
                    .text_color(countdownUrgent ? c.blocked : c.muted)
                    .child(countdownText),
                ]
              : []
          )
      )
      .child(
        h_flex()
          .items_center()
          .gap(6)
          .child(div().text_size(12).text_color(c.dim).child("Source:"))
          .child(
            div()
              .px(6)
              .py(2)
              .rounded(4)
              .bg(c.raised)
              .text_size(11)
              .font_medium()
              .text_color(c.fg)
              .child(hostLabel)
          )
      )
      .child(
        this.state === "empty"
          ? div().text_size(13).text_color(c.muted).child("No active secret request.")
          : div().text_size(13).text_color(c.fg).child(req.purpose || "")
      )
      .children(
        req.bind_command?.length
          ? [
              v_flex()
                .p(10)
                .gap(4)
                .rounded(6)
                .bg(c.background)
                .border_1()
                .border_color(c.accent)
                .child(
                  div()
                    .text_size(11)
                    .font_semibold()
                    .text_color(c.muted)
                    .child("Approved command binding")
                )
                .child(
                  div()
                    .text_size(12)
                    .font_medium()
                    .text_color(c.fg)
                    .child(req.bind_command.join(" "))
                ),
            ]
          : []
      )
      .children(
        this.inputs.map((inputState, idx) => {
          const field = req.fields[idx];
          return v_flex()
            .gap(4)
            .child(
              div()
                .text_size(12)
                .font_medium()
                .text_color(c.muted)
                .child(field.label || field.name)
            )
            .child(
              h_flex()
                .gap(8)
                .items_center()
                .child(
                  div()
                    .flex_1()
                    .px(8)
                    .py(4)
                    .rounded(4)
                    .bg(c.input)
                    .border_1()
                    .border_color(this.focusedIdx === idx ? c.accent : c.border)
                    .child(Input.new(inputState))
                )
                .child(
                  div()
                    .id(`veil-toggle-${idx}`)
                    .px(8)
                    .py(5)
                    .rounded(4)
                    .bg(c.raised)
                    .border_1()
                    .border_color(c.border)
                    .text_size(11)
                    .font_medium()
                    .text_color(c.fg)
                    .cursor_pointer()
                    .on_click((_ev, c2) => this.toggleMask(idx, c2))
                    .child(this.revealed[idx] ? "Hide" : "Show")
                )
            );
        })
      )
      .children(
        this.error
          ? [
              div()
                .px(8)
                .py(6)
                .rounded(4)
                .bg(c.raised)
                .border_1()
                .border_color(c.danger)
                .text_size(12)
                .text_color(c.danger)
                .child(this.error),
            ]
          : []
      )
      .child(
        h_flex()
          .justify_end()
          .gap(8)
          .child(
            div()
              .id("veil-cancel")
              .px(12)
              .py(6)
              .rounded(4)
              .bg(c.raised)
              .border_1()
              .border_color(c.border)
              .text_size(12)
              .font_medium()
              .text_color(c.fg)
              .cursor_pointer()
              .on_click((_ev, c2) => this.cancel("cancelled", c2))
              .child("Cancel")
          )
          .child(
            div()
              .id("veil-submit")
              .px(12)
              .py(6)
              .rounded(4)
              .bg(c.solid)
              .text_size(12)
              .font_semibold()
              .text_color(c.solidFg)
              .cursor_pointer()
              .on_click((_ev, c2) => this.submit(c2))
              .child(this.state === "submitting" ? "Sending..." : "Submit")
          )
      );
  }
}
