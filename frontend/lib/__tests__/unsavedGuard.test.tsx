import { act, render, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { UnsavedLinkGuard } from "@/components/UnsavedGuard";
import { discardUnsaved, hasUnsaved, useDiscardResetKey, useUnsavedGuard } from "@/lib/unsavedGuard";

const nav = vi.hoisted(() => ({ push: vi.fn() }));
const ask = vi.hoisted(() => ({ confirm: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: nav.push }) }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/ui/Confirm", () => ({ useOptionalConfirm: () => ask.confirm }));

afterEach(() => discardUnsaved());

describe("useUnsavedGuard", () => {
  it("counts a form as unsaved while it is dirty and mounted", () => {
    const { rerender, unmount } = renderHook(({ dirty }) => useUnsavedGuard(dirty), { initialProps: { dirty: false } });
    expect(hasUnsaved()).toBe(false);
    rerender({ dirty: true });
    expect(hasUnsaved()).toBe(true);
    rerender({ dirty: false });
    expect(hasUnsaved()).toBe(false);
    rerender({ dirty: true });
    unmount();
    expect(hasUnsaved()).toBe(false);
  });

  it("is unsaved while any of several forms is", () => {
    const a = renderHook(() => useUnsavedGuard(true));
    const b = renderHook(() => useUnsavedGuard(true));
    a.unmount();
    expect(hasUnsaved()).toBe(true);
    b.unmount();
    expect(hasUnsaved()).toBe(false);
  });

  it("asks the browser before a reload or a closed tab only while something is unsaved", () => {
    const event = () => { const e = new Event("beforeunload", { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; };
    expect(event()).toBe(false);
    const form = renderHook(() => useUnsavedGuard(true));
    expect(event()).toBe(true);
    form.unmount();
    expect(event()).toBe(false);
  });

  it("registers a form again that stays mounted and still dirty after the input was discarded (RV2)", () => {
    const stays = renderHook(() => useUnsavedGuard(true));          // e.g. a link that only changes the query of the same page
    const goes = renderHook(() => useUnsavedGuard(true));
    expect(hasUnsaved()).toBe(true);
    act(() => discardUnsaved());
    expect(hasUnsaved()).toBe(true);                               // the mounted one is armed again: a later reload still asks
    goes.unmount();
    expect(hasUnsaved()).toBe(true);
    stays.unmount();
    expect(hasUnsaved()).toBe(false);
    const clean = renderHook(() => useUnsavedGuard(false));        // a form that is not dirty is never registered by a discard
    act(() => discardUnsaved());
    expect(hasUnsaved()).toBe(false);
    clean.unmount();
  });

  it("forgets a form that was discarded and then unmounted", () => {
    const form = renderHook(() => useUnsavedGuard(true));
    act(() => discardUnsaved());
    form.unmount();
    expect(hasUnsaved()).toBe(false);
  });
});

describe("UnsavedLinkGuard", () => {
  beforeEach(() => { nav.push.mockReset(); ask.confirm.mockReset(); });

  function Page() {
    useUnsavedGuard(true);
    return (
      <>
        <a href="/rules">Rules</a>
        <a href="/settings#x">Same page</a>
        <a href="https://example.org/">Other site</a>
        <a href="/audit" target="_blank">New tab</a>
        <UnsavedLinkGuard />
      </>
    );
  }

  it("asks before leaving through a link and stays when the answer is no", async () => {
    ask.confirm.mockResolvedValue(false);
    render(<Page />);
    await userEvent.click(screen.getByText("Rules"));
    expect(ask.confirm).toHaveBeenCalledTimes(1);
    expect(ask.confirm.mock.calls[0][0]).toContain("common.discardLeave");
    expect(nav.push).not.toHaveBeenCalled();
    expect(hasUnsaved()).toBe(true);
  });

  it("goes on after Discard, through the router", async () => {
    ask.confirm.mockResolvedValue(true);
    const { unmount } = render(<Page />);
    await userEvent.click(screen.getByText("Rules"));
    await waitFor(() => expect(nav.push).toHaveBeenCalledWith("/rules"));
    unmount();                                                      // the router leaves the page: its forms are gone
    expect(hasUnsaved()).toBe(false);
  });

  it("leaves links to the same page, to other sites and to a new tab alone", async () => {
    window.history.replaceState(null, "", "/settings");
    render(<Page />);
    for (const label of ["Same page", "Other site", "New tab"]) {
      await userEvent.click(screen.getByText(label));
    }
    expect(ask.confirm).not.toHaveBeenCalled();
  });

  it("resets the forms of the page after Discard when the link only changes the query of the same page (RV3, R8)", async () => {
    window.history.replaceState(null, "", "/settings?search=a");
    ask.confirm.mockResolvedValue(true);
    const key = renderHook(() => useDiscardResetKey());
    const first = key.result.current;
    render(<><Page /><a href="/settings">Query only</a></>);
    await userEvent.click(screen.getByText("Query only"));
    await waitFor(() => expect(nav.push).toHaveBeenCalledWith("/settings"));
    expect(key.result.current).not.toBe(first);
  });

  it("does not reset the forms when the link goes to another page", async () => {
    window.history.replaceState(null, "", "/settings");
    ask.confirm.mockResolvedValue(true);
    const key = renderHook(() => useDiscardResetKey());
    const first = key.result.current;
    render(<Page />);
    await userEvent.click(screen.getByText("Rules"));
    await waitFor(() => expect(nav.push).toHaveBeenCalledWith("/rules"));
    expect(key.result.current).toBe(first);
  });

  it("does not ask when nothing is unsaved", async () => {
    render(<><a href="/rules">Rules</a><UnsavedLinkGuard /></>);
    await userEvent.click(screen.getByText("Rules"));
    expect(ask.confirm).not.toHaveBeenCalled();
  });
});
