// Ambient module declarations (no top-level imports/exports) for QuickJS host modules.

declare module "gpui-kit" {
  export class View {
    init(props: unknown, cx: import("./types.ts").HerdrCx): void;
    close(cx?: import("./types.ts").HerdrCx): void;
    render(cx?: import("./types.ts").HerdrCx): import("./types.ts").GpuiElement;
  }
  export function div(): import("./types.ts").GpuiElement;
}

declare module "gpui-base" {
  export function v_flex(): import("./types.ts").GpuiElement;
  export function h_flex(): import("./types.ts").GpuiElement;
  export class InputState {
    // biome-ignore lint/suspicious/noMisleadingInstantiator: QuickJS gpui-base binding exposes InputState.new()
    static new(opts: { placeholder?: string }): InputState;
    set_masked(masked: boolean): void;
    set_value(value: string): void;
    value(): string;
    focus(): void;
    on(
      event: "focus" | "submit" | "change",
      cb: (ev: unknown, cx: import("./types.ts").HerdrCx) => void,
    ): void;
    release(): void;
  }
  export interface InputConstructor {
    readonly new: (state: InputState) => import("./types.ts").GpuiElement;
  }
  export const Input: InputConstructor;
}

declare module "herdr" {
  export function props(): import("./types.ts").OverlayProps | null;
  export function closeOverlay(overlay: unknown, cx?: import("./types.ts").HerdrCx): void;
  export function theme(): import("./types.ts").HerdrTheme | null;
  export function settings(): import("./types.ts").HerdrSettings | null;
  export function layout(): import("./types.ts").HerdrLayoutNode | null;
  export function shared(key: string): unknown;
  export function checking(): boolean;
  export function setBadge(badge: string | null): void;
  export function notify(opts: { title: string; body: string; level?: string }): void;
  export function readTextFile(path: string): Promise<string>;
  export function home(): string;
}
