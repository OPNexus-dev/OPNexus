import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { usePollWhile } from "@/lib/usePollWhile";
import { useRequestSeq } from "@/lib/useRequestSeq";

// RV15a: the two shared hooks of the stale-state fixes.
describe("usePollWhile", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("keeps polling after a failed call (re-armed in finally)", async () => {
    const load = vi.fn().mockRejectedValueOnce(new Error("502")).mockResolvedValue(undefined);
    renderHook(() => usePollWhile(true, load, 5000));
    expect(load).not.toHaveBeenCalled();
    for (let i = 1; i <= 3; i++) await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(load).toHaveBeenCalledTimes(3);
  });

  it("does not poll while live is false and stops when it turns false", async () => {
    const load = vi.fn().mockResolvedValue(undefined);
    const { rerender } = renderHook(({ live }) => usePollWhile(live, load, 1000), { initialProps: { live: false } });
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    expect(load).not.toHaveBeenCalled();
    rerender({ live: true });
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    expect(load).toHaveBeenCalledTimes(2);
    rerender({ live: false });
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("waits for a slow call to end before it arms the next one and stops on unmount", async () => {
    let finish: () => void = () => {};
    const load = vi.fn(() => new Promise<void>((r) => { finish = r; }));
    const { unmount } = renderHook(() => usePollWhile(true, load, 1000));
    await act(async () => { await vi.advanceTimersByTimeAsync(1000); });
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(load).toHaveBeenCalledTimes(1);
    await act(async () => { finish(); });
    unmount();
    await act(async () => { await vi.advanceTimersByTimeAsync(5000); });
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("always calls the latest load", async () => {
    const first = vi.fn(); const second = vi.fn();
    const { rerender } = renderHook(({ fn }) => usePollWhile(true, fn, 1000), { initialProps: { fn: first } });
    rerender({ fn: second });
    await act(async () => { await vi.advanceTimersByTimeAsync(1000); });
    expect(first).not.toHaveBeenCalled();
    expect(second).toHaveBeenCalledTimes(1);
  });
});

describe("useRequestSeq", () => {
  it("only the latest request is current", () => {
    const { result } = renderHook(() => useRequestSeq());
    const a = result.current();
    const b = result.current();
    expect(a()).toBe(false);
    expect(b()).toBe(true);
  });

  it("nothing is current after unmount", () => {
    const { result, unmount } = renderHook(() => useRequestSeq());
    const a = result.current();
    unmount();
    expect(a()).toBe(false);
  });
});
