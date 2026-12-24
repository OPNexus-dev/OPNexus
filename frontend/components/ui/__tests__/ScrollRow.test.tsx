import { act, render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ScrollRow } from "@/components/ui/ScrollRow";

function setGeometry(el: HTMLElement, { scrollWidth, clientWidth, scrollLeft = 0 }: { scrollWidth: number; clientWidth: number; scrollLeft?: number }) {
  Object.defineProperty(el, "scrollWidth", { configurable: true, value: scrollWidth });
  Object.defineProperty(el, "clientWidth", { configurable: true, value: clientWidth });
  Object.defineProperty(el, "scrollLeft", { configurable: true, writable: true, value: scrollLeft });
}

describe("ScrollRow", () => {
  it("shows no fade when everything fits", () => {
    const { container } = render(<ScrollRow><a href="/a">A</a></ScrollRow>);
    expect(container.querySelector("[data-fade]")).toBeNull();
  });

  it("shows a fade on the right when content is cut off, and on the left after scrolling", () => {
    const { container } = render(<ScrollRow><a href="/a">A</a></ScrollRow>);
    const row = container.querySelector<HTMLElement>("div.overflow-x-auto")!;
    setGeometry(row, { scrollWidth: 900, clientWidth: 300 });
    act(() => { row.dispatchEvent(new Event("scroll")); });
    expect(container.querySelector('[data-fade="right"]')).not.toBeNull();
    expect(container.querySelector('[data-fade="left"]')).toBeNull();
    setGeometry(row, { scrollWidth: 900, clientWidth: 300, scrollLeft: 200 });
    act(() => { row.dispatchEvent(new Event("scroll")); });
    expect(container.querySelector('[data-fade="left"]')).not.toBeNull();
    expect(container.querySelector('[data-fade="right"]')).not.toBeNull();
  });

  it("hides the fade at the end of the row", () => {
    const { container } = render(<ScrollRow><a href="/a">A</a></ScrollRow>);
    const row = container.querySelector<HTMLElement>("div.overflow-x-auto")!;
    setGeometry(row, { scrollWidth: 900, clientWidth: 300, scrollLeft: 600 });
    act(() => { row.dispatchEvent(new Event("scroll")); });
    expect(container.querySelector('[data-fade="right"]')).toBeNull();
  });

  it("the fade is decoration only (hidden from screen readers, no pointer events)", () => {
    const { container } = render(<ScrollRow><a href="/a">A</a></ScrollRow>);
    const row = container.querySelector<HTMLElement>("div.overflow-x-auto")!;
    setGeometry(row, { scrollWidth: 900, clientWidth: 300 });
    act(() => { row.dispatchEvent(new Event("scroll")); });
    const fade = container.querySelector('[data-fade="right"]')!;
    expect(fade).toHaveAttribute("aria-hidden", "true");
    expect(fade.className).toContain("pointer-events-none");
  });

  it("writes the hint line only while content is cut off (live test B F13)", () => {
    const { container, queryByTestId } = render(<ScrollRow hint="Scroll sideways"><a href="/a">A</a></ScrollRow>);
    expect(queryByTestId("scroll-hint")).toBeNull();                    // everything fits: no line
    const row = container.querySelector<HTMLElement>("div.overflow-x-auto")!;
    setGeometry(row, { scrollWidth: 900, clientWidth: 300 });
    act(() => { row.dispatchEvent(new Event("scroll")); });
    expect(queryByTestId("scroll-hint")).toHaveTextContent("Scroll sideways");
    setGeometry(row, { scrollWidth: 300, clientWidth: 300 });
    act(() => { row.dispatchEvent(new Event("scroll")); });
    expect(queryByTestId("scroll-hint")).toBeNull();
  });

  it("R-C C10: the hint can sit above the content (a tall matrix), before the scrolling area, with the fade still at the right edge", () => {
    const { container, getByTestId } = render(<ScrollRow hint="Scroll sideways" hintPosition="top"><table><tbody><tr><td>x</td></tr></tbody></table></ScrollRow>);
    const row = container.querySelector<HTMLElement>("div.overflow-x-auto")!;
    setGeometry(row, { scrollWidth: 900, clientWidth: 300 });
    act(() => { row.dispatchEvent(new Event("scroll")); });
    const hint = getByTestId("scroll-hint");
    expect(hint.compareDocumentPosition(row) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();         // the hint comes first in the document
    expect(container.querySelector('[data-fade="right"]')).not.toBeNull();
  });
});
