// Standalone Herdr.app dialog mod for herdr-veil (zero persistent storage).
// Submits masked inputs strictly over local loopback HTTP to herdr-veil watch.

import { View, div } from "gpui-kit";
import { v_flex, h_flex, InputState, Input } from "gpui-base";
import { props, closeOverlay, theme, checking, playSound, setBadge, notify, readTextFile, home } from "herdr";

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

export default class HerdrVeilDialog extends View {
  init(_props, cx) {
    this.state = "loading";
    this.req = null;
    this.inputs = [];
    this.revealed = [];
    this.error = "";
    this.finished = false;
    this.handle = cx.focus_handle();

    if (checking()) {
      this.loadRequest(SAMPLE);
      this.finished = true;
      return;
    }

    cx.spawn(async (c) => {
      let req = null;
      try {
        const raw = await readTextFile(home() + HANDOFF_REL);
        req = raw ? JSON.parse(raw) : null;
      } catch (_err) {
        req = null;
      }
      if (!req || !Array.isArray(req.fields) || (req.deadline_ms && req.deadline_ms <= Date.now())) {
        this.state = "empty";
        c.notify();
        c.timer.after(2500, () => closeOverlay(props()?.overlay));
        return;
      }
      this.loadRequest(req);
      c.notify();
      playSound("blocked");
      setBadge("1");
      c.timer.after(80, () => this.inputs[0]?.focus());
      if (req.deadline_ms) {
        c.timer.after(Math.max(0, req.deadline_ms - Date.now()), (cx2) => this.cancel("timeout", cx2));
      }
    });
  }

  loadRequest(req) {
    this.req = req;
    this.inputs = req.fields.map((field, idx) => {
      const state = InputState.new({});
      state.set_masked(field.masked !== false);
      state.on("submit", (_ev, c) => {
        if (idx + 1 < this.inputs.length) this.inputs[idx + 1].focus();
        else this.submit(c);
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

  toggleMask(idx, cx) {
    this.revealed[idx] = !this.revealed[idx];
    this.inputs[idx]?.set_masked(!this.revealed[idx]);
    cx.notify();
  }

  clearInputs() {
    for (const s of this.inputs) {
      s.set_value("");
    }
  }

  submit(cx) {
    if (this.finished || this.state !== "form" || !this.req) return;
    const payload = {};
    for (let i = 0; i < this.req.fields.length; i++) {
      const val = this.inputs[i].value();
      if (!val) {
        this.error = "All fields are required.";
        this.inputs[i].focus();
        cx.notify();
        return;
      }
      payload[this.req.fields[i].name] = val;
    }
    this.state = "submitting";
    cx.notify();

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
    if (this.req.bridge_url && this.req.token) {
      fetch(`${this.req.bridge_url}/cancel`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.req.token}`,
        },
        body: JSON.stringify({ req_id: this.req.req_id, reason }),
      }).catch(() => null);
    }
    closeOverlay(props()?.overlay);
  }

  close(_cx) {
    this.clearInputs();
    for (const s of this.inputs) {
      s.release();
    }
    this.inputs = [];
    this.handle?.release();
    this.handle = null;
    setBadge(null);
  }

  render(cx) {
    const t = theme();
    const req = this.req || SAMPLE;
    const hostLabel = req.machine ? `${req.machine}${req.terminal ? ` / ${req.terminal}` : ""}` : req.terminal || "local";

    return v_flex()
      .p(16)
      .gap(12)
      .bg(t.popover)
      .border_1()
      .border_color(t.border)
      .rounded(8)
      .track_focus(this.handle)
      .child(div().text_size(15).font_weight(600).text_color(t.foreground).child("Herdr Veil — Blind Secret Handoff"))
      .child(div().text_size(12).text_color(t.muted).child(`Source: ${hostLabel}`))
      .child(div().text_size(13).text_color(t.foreground).child(req.purpose || ""))
      .children(
        req.bind_command?.length
          ? [div().text_size(11).text_color(t.muted).child(`Approved command: ${req.bind_command.join(" ")}`)]
          : []
      )
      .children(
        this.inputs.map((inputState, idx) => {
          const field = req.fields[idx];
          return v_flex()
            .gap(4)
            .child(div().text_size(12).text_color(t.muted).child(field.label || field.name))
            .child(
              h_flex()
                .gap(8)
                .items_center()
                .child(div().flex_1().child(Input(inputState)))
                .child(
                  div()
                    .id(`veil-toggle-${idx}`)
                    .px(8)
                    .py(4)
                    .rounded(4)
                    .border_1()
                    .border_color(t.border)
                    .text_size(11)
                    .text_color(t.foreground)
                    .on_click((_ev, c) => this.toggleMask(idx, c))
                    .child(this.revealed[idx] ? "Hide" : "Show")
                )
            );
        })
      )
      .children(this.error ? [div().text_size(12).text_color(t.danger).child(this.error)] : [])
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
              .border_1()
              .border_color(t.border)
              .on_click((_ev, c) => this.cancel("cancelled", c))
              .child("Cancel")
          )
          .child(
            div()
              .id("veil-submit")
              .px(12)
              .py(6)
              .rounded(4)
              .bg(t.accent)
              .on_click((_ev, c) => this.submit(c))
              .child(this.state === "submitting" ? "Sending..." : "Submit")
          )
      );
  }
}
