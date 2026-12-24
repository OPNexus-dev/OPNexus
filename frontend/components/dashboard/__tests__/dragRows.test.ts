import { afterEach, describe, expect, it, vi } from "vitest";
import type { PointerEvent as ReactPointerEvent } from "react";
import { startDrag } from "../dragRows";

// Three rows of 40 px at 0, 50 and 100 (gaps of 10 px between them).
function rows() {
  return [0, 50, 100].map((top) => {
    const el = document.createElement("li");
    el.getBoundingClientRect = () => ({ top, bottom: top + 40, height: 40, left: 0, right: 100, width: 100, x: 0, y: top, toJSON: () => ({}) });
    return el;
  });
}
const down = (handle: HTMLElement, extra: Partial<{ pointerType: string; button: number }> = {}) =>
  ({ currentTarget: handle, pointerId: 1, pointerType: "mouse", button: 0, ...extra }) as unknown as ReactPointerEvent<HTMLElement>;
const pointer = (type: string, clientY: number) => window.dispatchEvent(new MouseEvent(type, { clientY }));

afterEach(() => { vi.restoreAllMocks(); });

describe("dragging a row by its handle", () => {
  it("moves to the row under the pointer, stays in a gap, and stops at the end of the drag", () => {
    const list = rows();
    const onMove = vi.fn();
    startDrag(down(document.createElement("button")), { index: 0, count: 3, rowOf: (i) => list[i], onMove });
    pointer("pointermove", 20);                    // still over its own row
    expect(onMove).not.toHaveBeenCalled();
    pointer("pointermove", 95);                    // in the gap before row 3
    expect(onMove).not.toHaveBeenCalled();
    pointer("pointermove", 120);
    expect(onMove).toHaveBeenLastCalledWith(2);
    pointer("pointermove", 60);
    expect(onMove).toHaveBeenLastCalledWith(1);
    pointer("pointermove", 500);                   // below the last row: the last place
    expect(onMove).toHaveBeenLastCalledWith(2);
    pointer("pointerup", 500);
    onMove.mockClear();
    pointer("pointermove", 10);                    // after the drop nothing follows the pointer any more
    expect(onMove).not.toHaveBeenCalled();
  });

  it("above the first row means the first place", () => {
    const list = rows();
    const onMove = vi.fn();
    startDrag(down(document.createElement("button")), { index: 2, count: 3, rowOf: (i) => list[i], onMove });
    pointer("pointermove", -30);
    expect(onMove).toHaveBeenCalledWith(0);
    pointer("pointerup", -30);
  });

  it("Escape and a cancelled pointer put the row back where it started", () => {
    const list = rows();
    const onMove = vi.fn();
    startDrag(down(document.createElement("button")), { index: 1, count: 3, rowOf: (i) => list[i], onMove });
    pointer("pointermove", 110);
    expect(onMove).toHaveBeenLastCalledWith(2);
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    expect(onMove).toHaveBeenLastCalledWith(1);
    onMove.mockClear();
    pointer("pointermove", 10);
    expect(onMove).not.toHaveBeenCalled();
    startDrag(down(document.createElement("button")), { index: 0, count: 3, rowOf: (i) => list[i], onMove });
    pointer("pointermove", 110);
    pointer("pointercancel", 110);
    expect(onMove).toHaveBeenLastCalledWith(0);
  });

  it("only the primary mouse button starts a drag, a finger always does", () => {
    const list = rows();
    const onMove = vi.fn();
    startDrag(down(document.createElement("button"), { button: 2 }), { index: 0, count: 3, rowOf: (i) => list[i], onMove });
    pointer("pointermove", 110);
    expect(onMove).not.toHaveBeenCalled();
    startDrag(down(document.createElement("button"), { pointerType: "touch", button: -1 }), { index: 0, count: 3, rowOf: (i) => list[i], onMove });
    pointer("pointermove", 110);
    expect(onMove).toHaveBeenCalledWith(2);
    pointer("pointerup", 110);
  });
});
