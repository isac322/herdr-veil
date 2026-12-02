export interface HerdrFocusHandle {
  focus(): void;
  release(): void;
}

export interface HerdrTimer {
  after(ms: number, cb: (cx?: HerdrCx) => void): void;
}

export interface HerdrCx {
  notify?(): void;
  stop_propagation?(): void;
  focus_handle(): HerdrFocusHandle;
  spawn(fn: (cx: HerdrCx) => Promise<void> | void): void;
  timer?: HerdrTimer;
}

export interface HerdrKeyModifiers {
  control?: boolean;
  ctrl?: boolean;
  alt?: boolean;
  option?: boolean;
  platform?: boolean;
  cmd?: boolean;
  command?: boolean;
  meta?: boolean;
  super?: boolean;
  shift?: boolean;
  function?: boolean;
}

export interface HerdrKeyEvent {
  key?: string;
  modifiers?: HerdrKeyModifiers;
  keystroke?: {
    key?: string;
    modifiers?: HerdrKeyModifiers;
  };
}

export interface GpuiElement {
  id(id: string): GpuiElement;
  relative(): GpuiElement;
  absolute(): GpuiElement;
  inset_0(): GpuiElement;
  top(v: number): GpuiElement;
  left(v: number): GpuiElement;
  right(v: number): GpuiElement;
  size_full(): GpuiElement;
  w(v: number | string): GpuiElement;
  w_full(): GpuiElement;
  max_w(v: number | string): GpuiElement;
  h(v: number | string): GpuiElement;
  h_full(): GpuiElement;
  min_w(v: number): GpuiElement;
  flex(): GpuiElement;
  flex_1(): GpuiElement;
  flex_none(): GpuiElement;
  self_stretch(): GpuiElement;
  items_center(): GpuiElement;
  items_stretch(): GpuiElement;
  justify_center(): GpuiElement;
  justify_between(): GpuiElement;
  p(v: number): GpuiElement;
  px(v: number): GpuiElement;
  py(v: number): GpuiElement;
  pl(v: number): GpuiElement;
  pr(v: number): GpuiElement;
  gap(v: number): GpuiElement;
  bg(color: string): GpuiElement;
  rounded(radius: number): GpuiElement;
  rounded_full(): GpuiElement;
  border_1(): GpuiElement;
  border_t(w: number): GpuiElement;
  border_b(w: number): GpuiElement;
  border_color(color: string): GpuiElement;
  overflow_hidden(): GpuiElement;
  shadow_lg(): GpuiElement;
  shadow_xl(): GpuiElement;
  shadow_2xl(): GpuiElement;
  opacity(v: number): GpuiElement;
  truncate(): GpuiElement;
  text_size(v: number): GpuiElement;
  text_color(color: string): GpuiElement;
  font_medium(): GpuiElement;
  font_semibold(): GpuiElement;
  font_family(family: string): GpuiElement;
  cursor_pointer(): GpuiElement;
  hover(fn: (sh: GpuiElement) => GpuiElement): GpuiElement;
  when(cond: boolean, fn: (el: GpuiElement) => GpuiElement): GpuiElement;
  track_focus(handle: HerdrFocusHandle | null): GpuiElement;
  on_key_down(fn: (ev: HerdrKeyEvent, cx?: HerdrCx) => void): GpuiElement;
  on_mouse_down(button: "left" | "right", fn: (ev: unknown, cx?: HerdrCx) => void): GpuiElement;
  on_click(fn: (ev: unknown, cx?: HerdrCx) => void): GpuiElement;
  child(child: GpuiElement | string): GpuiElement;
  children(children: GpuiElement[]): GpuiElement;
}

export interface HerdrTheme {
  canvas?: string;
  chrome?: string;
  background?: string;
  popover?: string;
  raised?: string;
  hover?: string;
  input?: string;
  border?: string;
  foreground?: string;
  muted?: string;
  dim?: string;
  accent?: string;
  accent_text?: string;
  solid?: string;
  solid_foreground?: string;
  blocked?: string;
  ansi1?: string;
}

export interface HerdrSettings {
  dark?: boolean;
  ui_font_size?: number;
  font_family?: string;
  layout?: string;
}

export interface HerdrLayoutNode {
  id?: string;
  name?: string;
  toast?: string;
  theme?: { dark?: string; light?: string };
  content?: { mod?: string; tab?: string };
  root?: HerdrLayoutNode;
  children?: HerdrLayoutNode[];
}

export interface OverlayProps {
  overlay?: unknown;
}
