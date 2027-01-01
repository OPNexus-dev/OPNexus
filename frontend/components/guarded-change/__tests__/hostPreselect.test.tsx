import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The firewall the Guarded Change forms start with: ?host= wins, else the first one whose plugin is ready, else none; a late
// answer never replaces what the person picked.
const s = vi.hoisted(() => ({
  hosts: [] as { id: string; name: string }[], profiles: [] as unknown[],
  capability: vi.fn(), replace: vi.fn(),
}));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: s.replace }), usePathname: () => "/guarded-change/new/type" }));
vi.mock("@/lib/api", async (orig) => ({
  ...(await orig<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: ["guarded_change.read", "guarded_change.write", "guarded_change.operate"] }),
    listHosts: () => Promise.resolve(s.hosts),
    guardedChangeProfiles: () => Promise.resolve(s.profiles),
    guardedChangeCapability: (id: string) => s.capability(id),
    guardedChangeProtection: () => new Promise(() => {}),
  },
}));
vi.mock("@/lib/guardedChangeNav", () => ({ useGuardedChangeNav: () => ({ enabled: true, experimental: false, loaded: true }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
// the forms behind the picker have their own tests: here only which firewall they were given matters
vi.mock("@/components/guarded-change/ChangeTab", () => ({
  CHANGE_STEPS: ["type", "details", "test", "review"],
  ChangeTab: ({ hostId }: { hostId: string }) => <div data-testid="form">{hostId}</div>,
  CarpPair: () => null,
}));
vi.mock("@/components/guarded-change/Profiles", () => ({
  PROFILE_STEPS: ["interface", "targets", "trial"],
  ProfilesTab: ({ hostId }: { hostId: string }) => <div data-testid="form">{hostId}</div>,
  ProfileForm: ({ hostId }: { hostId: string }) => <div data-testid="form">{hostId}</div>,
}));

import NewChangeLayout from "@/app/guarded-change/new/layout";
import TestsPage from "@/app/guarded-change/tests/page";
import NewTestLayout from "@/app/guarded-change/tests/new/layout";
import { firstReadyHost, PRESELECT_CAP, PRESELECT_PARALLEL } from "@/components/guarded-change/pages";

const hosts = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `h${i + 1}`, name: `fw${i + 1}` }));
const ready = (...ids: string[]) => s.capability.mockImplementation((id: string) => Promise.resolve({ reachable: true, supported: ids.includes(id), problems: [] }));
const picker = () => screen.getByRole("combobox") as HTMLSelectElement;
const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 20)); });

beforeEach(() => {
  s.hosts = hosts(3);
  s.profiles = [];
  s.capability.mockReset();
  s.replace.mockReset();
  window.history.replaceState(null, "", "/guarded-change/new/type");
});

const pages: [string, () => React.ReactElement][] = [
  ["new change", () => <NewChangeLayout>{null}</NewChangeLayout>],
  ["test profiles", () => <TestsPage />],
  ["new test profile", () => <NewTestLayout>{null}</NewTestLayout>],
];

describe.each(pages)("preselected firewall: %s", (_name, page) => {
  it("skips an unsupported first firewall", async () => {
    ready("h2", "h3");
    render(page());
    expect(await screen.findByTestId("form")).toHaveTextContent("h2");
    expect(picker().value).toBe("h2");
    expect(screen.queryByTestId("gc-none-ready")).toBeNull();
  });

  it("selects none and says so when none is ready, also when asking fails", async () => {
    s.capability.mockImplementation((id: string) => (id === "h1" ? Promise.reject(new Error("403")) : Promise.resolve({ reachable: false, supported: false, problems: [] })));
    render(page());
    expect(await screen.findByTestId("gc-none-ready")).toHaveTextContent("guarded_change.preselect.none");
    expect(picker().value).toBe("");
    expect(screen.queryByTestId("form")).toBeNull();
  });

  it("keeps what the person picked while the answers are still out", async () => {
    const answers: (() => void)[] = [];
    s.capability.mockImplementation((id: string) => new Promise((resolve) => answers.push(() => resolve({ reachable: true, supported: id === "h1", problems: [] }))));
    render(page());
    await waitFor(() => expect(answers.length).toBeGreaterThanOrEqual(3));
    expect(picker().value).toBe("");
    expect(screen.getByRole("option", { name: "guarded_change.preselect.searching" })).toBeInTheDocument();
    fireEvent.change(picker(), { target: { value: "h3" } });
    await act(async () => { answers.forEach((a) => a()); });
    await settle();
    expect(picker().value).toBe("h3");
    expect(screen.getByTestId("form")).toHaveTextContent("h3");
  });

  it("takes the firewall of ?host= without asking any", async () => {
    window.history.replaceState(null, "", "/guarded-change/new/type?host=h3");
    ready("h1");
    render(page());
    expect(await screen.findByTestId("form")).toHaveTextContent("h3");
    await settle();
    // only the page's own read of the chosen firewall (the new-change page shows its state), never a search
    expect(s.capability.mock.calls.every(([id]) => id === "h3")).toBe(true);
  });
});

describe("the search", () => {
  const ids = (n: number) => hosts(n).map((h) => h.id);

  it("asks a few at a time and stops at the first ready one", async () => {
    let running = 0, most = 0;
    const asked: string[] = [];
    const found = await firstReadyHost(ids(10), async (id) => {
      asked.push(id);
      most = Math.max(most, ++running);
      await new Promise((r) => setTimeout(r, 5));
      running--;
      return id === "h2";
    }, () => false);
    await new Promise((r) => setTimeout(r, 30));
    expect(found).toBe("h2");
    expect(most).toBeLessThanOrEqual(PRESELECT_PARALLEL);
    expect(asked.length).toBeLessThanOrEqual(PRESELECT_PARALLEL + 1);
  });

  it("takes the first of the list, not the quickest answer", async () => {
    const found = await firstReadyHost(ids(3), async (id) => {
      await new Promise((r) => setTimeout(r, id === "h1" ? 30 : 1));
      return true;
    }, () => false);
    expect(found).toBe("h1");
  });

  it("asks at most the cap, and the page says that only so many were checked", async () => {
    s.hosts = hosts(PRESELECT_CAP + 5);
    ready(`h${PRESELECT_CAP + 1}`);
    render(<TestsPage />);
    expect(await screen.findByTestId("gc-none-ready")).toHaveTextContent("guarded_change.preselect.noneOfFirst");
    expect(s.capability).toHaveBeenCalledTimes(PRESELECT_CAP);
    expect(picker().value).toBe("");
  });
});
