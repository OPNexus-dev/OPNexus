import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// 1.48 A1: the bar on every page. One line with the clock and the two decisions, the list only on request.
const sent: string[] = [];
let items: Record<string, unknown>[] = [];
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ errorMessage: () => "failed", t: (key: string, params?: { time?: string; n?: number }) => [key, params?.n, params?.time].filter(Boolean).join(" ") }) }));
vi.mock("@/lib/api", () => ({
  api: {
    pendingConfirmations: () => Promise.resolve({ now: new Date().toISOString(), items }),
    decidePending: (path: string) => { sent.push(path); items = items.filter((i) => i.confirm_path !== path && i.revert_path !== path); return Promise.resolve({}); },
  },
}));

import { PendingConfirmBar } from "@/components/PendingConfirmBar";
import { DECIDED_EVENT } from "@/lib/pendingConfirmations";

const item = (id: string, seconds: number, over: Record<string, unknown> = {}) => ({
  kind: "rule", id, name: `Rule ${id}`, hosts: ["fw1"], deadline: new Date(Date.now() + seconds * 1000).toISOString(), link: `/rules?rule=${id}`,
  confirm_path: `/rules/${id}/confirm`, revert_path: `/pending-confirmations/policy/rule/${id}/revert`, ...over,
});
const tick = async (ms = 0) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms); }); };

beforeEach(() => { vi.useFakeTimers(); sent.length = 0; items = []; document.title = "Rules · OPNexus"; });
afterEach(() => { vi.useRealTimers(); });

describe("PendingConfirmBar", () => {
  it("is not there when nothing waits", async () => {
    render(<PendingConfirmBar />);
    await tick();
    expect(screen.queryByRole("region")).toBeNull();
    expect(document.title).toBe("Rules · OPNexus");
  });

  it("counts down, names the number in the tab title and confirms all", async () => {
    items = [item("a", 134), item("b", 300)];
    const decided = vi.fn();
    window.addEventListener(DECIDED_EVENT, decided);
    render(<PendingConfirmBar />);
    await tick();
    expect(screen.getByRole("status")).toHaveTextContent("pendingBar.summary 2");
    expect(screen.getByText("pendingBar.left 2:14")).toBeInTheDocument();
    expect(document.title).toBe("2:14 (2) · Rules · OPNexus");
    await tick(2000);
    expect(screen.getByText("pendingBar.left 2:12")).toBeInTheDocument();
    expect(screen.queryByRole("link")).toBeNull();      // the list is closed
    fireEvent.click(screen.getByRole("button", { name: "pendingBar.confirmAll" }));
    await tick();
    expect(sent).toEqual(["/rules/a/confirm", "/rules/b/confirm"]);
    expect(screen.queryByRole("region")).toBeNull();
    expect(document.title).toBe("Rules · OPNexus");
    expect(decided).toHaveBeenCalled();
    window.removeEventListener(DECIDED_EVENT, decided);
  });

  it("takes one back from the opened list", async () => {
    items = [item("a", 60), item("b", 60)];
    render(<PendingConfirmBar />);
    await tick();
    fireEvent.click(screen.getByRole("button", { name: "pendingBar.details" }));
    expect(screen.getByRole("link", { name: "Rule b" })).toHaveAttribute("href", "/rules?rule=b");
    fireEvent.click(screen.getAllByRole("button", { name: "pendingBar.revert" }).at(-1)!);
    await tick();
    expect(sent).toEqual(["/pending-confirmations/policy/rule/b/revert"]);
  });

  it("offers no decision to an account that may not make it, and none when the time is up", async () => {
    items = [item("a", 60, { confirm_path: null, revert_path: null })];
    const view = render(<PendingConfirmBar />);
    await tick();
    expect(screen.queryByRole("button", { name: /pendingBar\.(confirm|revert)/ })).toBeNull();
    view.unmount();
    items = [item("a", -1)];
    render(<PendingConfirmBar />);
    await tick();
    expect(screen.getByText("pendingBar.expired")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /pendingBar\.(confirm|revert)/ })).toBeNull();
  });
});
