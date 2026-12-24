import type { PointerEvent as ReactPointerEvent } from "react";

export interface DragOptions {
  /** Where the dragged row is when the drag starts. */
  index: number;
  count: number;
  /** The row element at a position (the list is re-rendered after each move, so ask again every time). */
  rowOf: (index: number) => HTMLElement | null;
  /** Called with the new position whenever the pointer is over another row, and with the old one when the drag is cancelled. */
  onMove: (to: number) => void;
}

/**
 * Dragging a row by its handle with mouse or finger (1.47, A-15, step D10): Pointer Events, no library, no native HTML5 drag and drop (that does not work
 * on touch). The row under the pointer is where the dragged one goes; in the gap between two rows it stays where it is. `Escape` and a cancelled pointer put it
 * back. The keyboard and the buttons stay the way that always works (WCAG 2.5.7): dragging is a convenience, never the only way.
 * `touch-action: none` is set on the handle only (class on the button), so the rest of the page keeps scrolling by touch.
 */
export function startDrag(event: ReactPointerEvent<HTMLElement>, options: DragOptions): void {
  if (event.pointerType === "mouse" && event.button !== 0) return;
  const handle = event.currentTarget;
  const original = options.index;
  let current = options.index;
  try { handle.setPointerCapture?.(event.pointerId); } catch { /* not every browser or test environment can */ }

  const rowAt = (y: number): number => {
    for (let i = 0; i < options.count; i++) {
      const box = options.rowOf(i)?.getBoundingClientRect();
      if (box && y >= box.top && y < box.bottom) return i;
    }
    const first = options.rowOf(0)?.getBoundingClientRect();
    if (first && y < first.top) return 0;
    const last = options.rowOf(options.count - 1)?.getBoundingClientRect();
    if (last && y >= last.bottom) return options.count - 1;
    return current;                                    // in a gap between two rows: stay
  };

  const move = (e: Event) => {
    const to = rowAt((e as PointerEvent).clientY);
    if (to !== current) { current = to; options.onMove(to); }
  };
  const stop = () => {
    window.removeEventListener("pointermove", move);
    window.removeEventListener("pointerup", stop);
    window.removeEventListener("pointercancel", cancel);
    window.removeEventListener("keydown", key);
  };
  const cancel = () => {
    stop();
    if (current !== original) { current = original; options.onMove(original); }
  };
  const key = (e: KeyboardEvent) => { if (e.key === "Escape") cancel(); };

  window.addEventListener("pointermove", move);
  window.addEventListener("pointerup", stop);
  window.addEventListener("pointercancel", cancel);
  window.addEventListener("keydown", key);
}
