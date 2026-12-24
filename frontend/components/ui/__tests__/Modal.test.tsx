import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import React from "react";
import { describe, expect, it, vi } from "vitest";
import { Modal } from "@/components/ui/Modal";

describe("Modal", () => {
  it("is a named modal dialog and closes with Escape", () => {
    const onClose = vi.fn();
    render(<Modal title="Edit rule" onClose={onClose}><p>body</p></Modal>);
    expect(screen.getByRole("dialog", { name: "Edit rule" })).toHaveAttribute("aria-modal", "true");
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("is centred by default and sits at the bottom edge as a sheet on small screens when asked", () => {
    const { rerender, container } = render(<Modal title="A" onClose={() => {}}>x</Modal>);
    expect((container.firstChild as HTMLElement).className).toContain("items-center");
    expect((container.firstChild as HTMLElement).className).not.toContain("items-end");
    rerender(<Modal title="A" onClose={() => {}} sheet>x</Modal>);
    expect((container.firstChild as HTMLElement).className).toContain("items-end");
    expect(screen.getByRole("dialog").className).toContain("rounded-t-2xl");
  });

  it("closes a clean dialog at once with Escape and with the close button", () => {
    const onClose = vi.fn();
    render(<Modal title="A" onClose={onClose}><input aria-label="name" /></Modal>);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "common.close" }));
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("asks before Escape throws away what was typed, and keeps the form when told to keep editing", () => {
    const onClose = vi.fn();
    render(<Modal title="Add host" onClose={onClose}><input aria-label="name" /></Modal>);
    fireEvent.change(screen.getByLabelText("name"), { target: { value: "fw-1" } });
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog", { name: "common.discardTitle" })).toBeInTheDocument();
    // Escape on the question answers it with "keep editing" - the form below stays open and keeps its text.
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog", { name: "common.discardTitle" })).toBeNull();
    expect(screen.getByLabelText("name")).toHaveValue("fw-1");
  });

  it("asks for the X button too and closes only after Discard", () => {
    const onClose = vi.fn();
    render(<Modal title="Add host" onClose={onClose}><textarea aria-label="note" /></Modal>);
    fireEvent.input(screen.getByLabelText("note"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "common.close" }));
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "common.discard" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("Discard closes the question even when the parent's onClose does nothing (a busy dialog)", () => {
    const onClose = vi.fn();   // like RuleReview / HostMaintenance while a deploy runs: onClose is a no-op
    render(<Modal title="Busy" onClose={onClose}><input aria-label="name" /></Modal>);
    fireEvent.change(screen.getByLabelText("name"), { target: { value: "fw-1" } });
    fireEvent.keyDown(window, { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "common.discard" }));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("dialog", { name: "common.discardTitle" })).toBeNull();
    expect(screen.getByLabelText("name")).toHaveValue("fw-1");
  });

  it("does not count a search box as typed input and honours confirmDiscard=false", () => {
    const onClose = vi.fn();
    const { rerender } = render(<Modal title="Pick" onClose={onClose}><input type="search" aria-label="q" /></Modal>);
    fireEvent.change(screen.getByLabelText("q"), { target: { value: "abc" } });
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    rerender(<Modal title="Pick" onClose={onClose} confirmDiscard={false}><input aria-label="n" /></Modal>);
    fireEvent.change(screen.getByLabelText("n"), { target: { value: "abc" } });
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it("leaves Escape to the dialog on top: a confirmation over a dialog does not close the dialog below", () => {
    const below = vi.fn();
    const above = vi.fn();
    render(<><Modal title="Below" onClose={below}>x</Modal><Modal title="Above" onClose={above}>y</Modal></>);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(above).toHaveBeenCalledTimes(1);
    expect(below).not.toHaveBeenCalled();
  });

  it("has the close button first in the DOM, so it is not the last stop of the Tab cycle", () => {
    render(<Modal title="A" onClose={() => {}}><input aria-label="a" /><button>Save</button></Modal>);
    const buttons = within(screen.getByRole("dialog")).getAllByRole("button");
    expect(buttons[0]).toHaveAccessibleName("common.close");
    expect(buttons[buttons.length - 1]).toHaveTextContent("Save");
  });

  it("focuses the first field WITHOUT scrolling it into view: a long dialog opens at its top, intro and warning first (RV18a, F-6)", () => {
    const calls: unknown[] = [];
    const original = HTMLElement.prototype.focus;
    HTMLElement.prototype.focus = function (this: HTMLElement, options?: FocusOptions) { calls.push(options); return original.call(this, options); };
    try {
      render(<Modal title="Set up" onClose={() => {}}><p>intro</p><input aria-label="peer" /></Modal>);
      expect(screen.getByLabelText("peer")).toHaveFocus();
      expect(calls[0]).toEqual({ preventScroll: true });
    } finally {
      HTMLElement.prototype.focus = original;
    }
  });

  it("focuses the first field when the form appears after the dialog opened (read from the server first)", async () => {
    function Late() {
      const [ready, setReady] = React.useState(false);
      React.useEffect(() => { const id = setTimeout(() => setReady(true), 10); return () => clearTimeout(id); }, []);
      return <Modal title="Add VLAN" onClose={() => {}}>{ready ? <input aria-label="tag" /> : <p>loading</p>}</Modal>;
    }
    render(<Late />);
    expect(screen.getByRole("dialog")).toHaveFocus();
    await waitFor(() => expect(screen.getByLabelText("tag")).toHaveFocus());
  });

  describe("click on the dark area outside (R1-9)", () => {
    const backdrop = () => screen.getByRole("dialog").parentElement as HTMLElement;
    const clickOn = (el: Element) => { fireEvent.mouseDown(el); fireEvent.mouseUp(el); fireEvent.click(el); };

    it("closes a clean dialog at once", () => {
      const onClose = vi.fn();
      render(<Modal title="A" onClose={onClose}><input aria-label="name" /></Modal>);
      clickOn(backdrop());
      expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("asks 'Discard your changes?' on a dialog with typed input, and closes only after Discard", () => {
      const onClose = vi.fn();
      render(<Modal title="A" onClose={onClose}><input aria-label="name" /></Modal>);
      fireEvent.change(screen.getByLabelText("name"), { target: { value: "x" } });
      clickOn(backdrop());
      expect(onClose).not.toHaveBeenCalled();
      expect(screen.getByRole("dialog", { name: "common.discardTitle" })).toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "common.discard" }));
      expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("does not close when the mouse went down inside the dialog and was released on the backdrop (text selection drag)", () => {
      const onClose = vi.fn();
      render(<Modal title="A" onClose={onClose}><input aria-label="name" /></Modal>);
      fireEvent.mouseDown(screen.getByLabelText("name"));
      fireEvent.mouseUp(backdrop());
      fireEvent.click(backdrop());   // the browser fires the click on the common ancestor, which is the backdrop
      expect(onClose).not.toHaveBeenCalled();
      // and the stale press does not leak into the next, real click
      clickOn(backdrop());
      expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("a click inside the dialog never closes it", () => {
      const onClose = vi.fn();
      render(<Modal title="A" onClose={onClose}><p>text</p></Modal>);
      clickOn(screen.getByText("text"));
      clickOn(screen.getByRole("dialog"));
      expect(onClose).not.toHaveBeenCalled();
    });

    it("confirmDiscard={false} closes at once even when something was selected or typed", () => {
      const onClose = vi.fn();
      render(<Modal title="A" onClose={onClose} confirmDiscard={false}><input aria-label="name" /></Modal>);
      fireEvent.change(screen.getByLabelText("name"), { target: { value: "x" } });
      clickOn(backdrop());
      expect(onClose).toHaveBeenCalledTimes(1);
    });

    it("on the Discard question the backdrop means 'keep editing' and the form below stays", () => {
      const onClose = vi.fn();
      render(<Modal title="A" onClose={onClose}><input aria-label="name" /></Modal>);
      fireEvent.change(screen.getByLabelText("name"), { target: { value: "x" } });
      fireEvent.keyDown(window, { key: "Escape" });
      const question = screen.getByRole("dialog", { name: "common.discardTitle" });
      clickOn(question.parentElement as HTMLElement);
      expect(screen.queryByRole("dialog", { name: "common.discardTitle" })).toBeNull();
      expect(onClose).not.toHaveBeenCalled();
      expect(screen.getByLabelText("name")).toHaveValue("x");
    });

    it("a click on the backdrop of a dialog that is not on top does nothing", () => {
      const below = vi.fn();
      render(<><Modal title="Below" onClose={below}>x</Modal><Modal title="Above" onClose={() => {}}>y</Modal></>);
      clickOn(screen.getByRole("dialog", { name: "Below" }).parentElement as HTMLElement);
      expect(below).not.toHaveBeenCalled();
    });
  });
});
