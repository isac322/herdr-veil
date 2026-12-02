import type { HerdrCx, HerdrKeyEvent } from "../../ui/types.ts";

export default class HerdrVeilDialog {
  inputs: { set_value(value: string): void; value(): string }[];
  remainingSecs: number | null;
  init(props: unknown, cx: HerdrCx): void;
  render(cx?: HerdrCx): unknown;
  submit(cx?: HerdrCx): void;
  cancel(reason?: string, cx?: HerdrCx): void;
  handleKeyDown(ev: HerdrKeyEvent, cx?: HerdrCx): void;
  close(cx?: HerdrCx): void;
}
