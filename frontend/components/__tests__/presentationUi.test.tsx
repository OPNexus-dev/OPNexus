import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const me = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { me: () => me() } };
});

import { PresentationBanner, PresentationShortcut, PresentationToggle } from "@/components/Presentation";
import { PRESENTATION_STORAGE_KEY, resetPresentationForTests, setPresentationActive } from "@/lib/presentation";
import { forgetPermissions, usePermissions } from "@/lib/usePermissions";

const reload = vi.fn();
const realLocation = window.location;
beforeEach(() => {
  resetPresentationForTests();
  forgetPermissions();
  me.mockResolvedValue({ authenticated: true, role: "admin", permissions: ["hosts.read", "policy.write"], read_only: false });
  Object.defineProperty(window, "location", { configurable: true, value: { ...realLocation, reload } });
  reload.mockClear();
});
afterEach(() => {
  resetPresentationForTests();
  Object.defineProperty(window, "location", { configurable: true, value: realLocation });
});

function ReadOnlyProbe() {
  const held = usePermissions();
  return <p data-testid="ro">{String(held.readOnly)}</p>;
}

describe("presentation mode: banner, switch, shortcut", () => {
  it("shows no band while it is off and a band with a way out while it is on", () => {
    const view = render(<PresentationBanner />);
    expect(screen.queryByTestId("presentation-banner")).toBeNull();
    act(() => setPresentationActive(true));
    const band = screen.getByTestId("presentation-banner");
    expect(band).toHaveAttribute("role", "status");
    expect(band).toHaveTextContent("presentation.banner");
    fireEvent.click(screen.getByRole("button", { name: "presentation.turnOff" }));
    expect(localStorage.getItem(PRESENTATION_STORAGE_KEY)).toBeNull();
    expect(reload).toHaveBeenCalled();       // the page is drawn again with the real values
    view.unmount();
  });

  it("the menu button switches it on, says its state to assistive technology, and reloads", () => {
    render(<PresentationToggle />);
    const button = screen.getByRole("button", { name: "presentation.toggleOn" });
    expect(button).toHaveAttribute("aria-pressed", "false");
    expect(button).toHaveAttribute("aria-keyshortcuts", "Alt+Shift+P");
    fireEvent.click(button);
    expect(localStorage.getItem(PRESENTATION_STORAGE_KEY)).toBe("1");
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("Alt+Shift+P toggles, other combinations and plain letters do not", () => {
    render(<PresentationShortcut />);
    fireEvent.keyDown(window, { key: "p", code: "KeyP" });
    fireEvent.keyDown(window, { key: "P", code: "KeyP", shiftKey: true });
    fireEvent.keyDown(window, { key: "P", code: "KeyP", altKey: true });
    fireEvent.keyDown(window, { key: "P", code: "KeyP", ctrlKey: true, shiftKey: true });
    expect(localStorage.getItem(PRESENTATION_STORAGE_KEY)).toBeNull();
    fireEvent.keyDown(window, { key: "Ṗ", code: "KeyP", altKey: true, shiftKey: true });
    expect(localStorage.getItem(PRESENTATION_STORAGE_KEY)).toBe("1");
  });

  it("makes every page that greys out write controls for a read-only role grey them out", async () => {
    const view = render(<ReadOnlyProbe />);
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(screen.getByTestId("ro")).toHaveTextContent("false");
    act(() => setPresentationActive(true));
    expect(screen.getByTestId("ro")).toHaveTextContent("true");
    view.unmount();
  });
});
