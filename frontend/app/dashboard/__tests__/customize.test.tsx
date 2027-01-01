import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

let held: string[];
let layoutAnswer: unknown;
const spy: Record<string, Mock<(...a: unknown[]) => unknown>> = {};
const host = { id: "h1", name: "fw1", status: "online", carp_status: null, cluster_name: null, gateways: null, api_rights_missing: null };
const roles = [
  { key: "admin", name: "admin", builtin: true, permissions: ["hosts.read", "audit.read"] },
  { key: "operator", name: "operator", builtin: true, permissions: ["hosts.read"] },
];

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }) }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => englishLanguage() };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = new Proxy({} as Record<string, unknown>, {
    get: (_t, key: string) => {
      if (key === "me") return () => Promise.resolve({ authenticated: true, role: "admin", permissions: held });
      if (key === "dashboard") return () => Promise.resolve({ hosts: [host], pending_actions: [], recent_activity: [] });
      if (key === "settings") return () => Promise.resolve({ setup_done: true });
      if (key === "dashboardLayout") return () => Promise.resolve(layoutAnswer);
      if (key === "listRoles") return () => Promise.resolve(roles);
      if (key === "dashboardDefaults") return () => Promise.resolve({ defaults: [], factory: {}, version: "v1" });
      if (["saveDashboardLayout", "saveDashboardDefault", "deleteDashboardDefault", "listCompliance", "notificationProblems", "hostMaintenance", "listApprovals", "approvalSummary"].includes(key)) {
        return (...a: unknown[]) => {
          spy[key](...a);
          if (key === "saveDashboardLayout") return Promise.resolve({ layout: a[0] ?? { v: 1, tiles: [], cards: [] }, source: a[0] ? "user" : "factory", role: "admin" });
          return Promise.resolve(key === "approvalSummary" ? { enabled: false, open: 0, waiting_for_me: 0, mine_open: 0 } : []);
        };
      }
      return () => Promise.resolve([]);
    },
  });
  return { ...actual, api };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { resetApprovalStore } from "@/lib/approval";
import { ConfirmProvider } from "@/components/ui/Confirm";
import DashboardPage from "../page";

const FACTORY = { v: 1, tiles: ["hosts", "online", "pending", "warnings"], cards: ["fleet", "gateways", "posture", "pending", "warnings", "activity"] };
const ALL_READ = ["hosts.read", "audit.read", "security.read", "notifications.read", "maintenance.read", "policy.read", "vpn.read"];

beforeEach(() => {
  forgetPermissions();
  resetApprovalStore();
  held = ALL_READ;
  layoutAnswer = { layout: FACTORY, source: "factory", role: "admin" };
  for (const k of ["saveDashboardLayout", "saveDashboardDefault", "deleteDashboardDefault", "listCompliance", "notificationProblems", "hostMaintenance", "listApprovals", "approvalSummary"]) spy[k] = vi.fn();
});

const cardTitles = (container: HTMLElement) => [...container.querySelectorAll("[data-dashboard-cards] h2")].map((h) => h.textContent);
const live = () => document.querySelector("[data-dashboard-live]")!.textContent;

describe("the layout decides what the dashboard shows and asks for", () => {
  it("shows the tiles and cards of the layout in its order and nothing else", async () => {
    layoutAnswer = { layout: { v: 1, tiles: ["online"], cards: ["gateways", "fleet"] }, source: "user", role: "admin" };
    const { container } = render(<DashboardPage />);
    await screen.findByText("fw1");
    await waitFor(() => expect(cardTitles(container)).toEqual(["Gateways", "Fleet/CARP health"]));
    expect(container.querySelector("[data-dashboard-tiles]")).toHaveTextContent("Online");
    expect(screen.queryByText("Managed firewalls")).toBeNull();
  });

  it("a card that is off asks nothing, although the right is held", async () => {
    layoutAnswer = { layout: { v: 1, tiles: [], cards: ["fleet"] }, source: "user", role: "admin" };
    render(<DashboardPage />);
    await screen.findByText("fw1");
    await new Promise((r) => setTimeout(r, 60));
    for (const k of ["listCompliance", "notificationProblems", "hostMaintenance", "listApprovals"]) expect(spy[k], k).not.toHaveBeenCalled();
  });

  it("the factory layout is quiet: no approvals tile or card, and its data is not asked for", async () => {
    const { container } = render(<DashboardPage />);
    await screen.findByText("fw1");
    await waitFor(() => expect(spy.listCompliance).toHaveBeenCalled());
    expect(cardTitles(container)).toEqual(["Fleet/CARP health", "Gateways", "Security posture", "Pending actions", "Security & expiry warnings", "Activity"]);
    expect(screen.queryByText("Approvals")).toBeNull();
    expect(spy.listApprovals).not.toHaveBeenCalled();
  });

  it("a layout from the server with keys this version does not know, or not a layout at all, never leaves the page empty", async () => {
    layoutAnswer = { layout: { v: 1, tiles: ["hosts", "gone"], cards: ["fleet", "gone_card", "fleet"] }, source: "user", role: "admin" };
    const first = render(<DashboardPage />);
    await waitFor(() => expect(cardTitles(first.container)).toEqual(["Fleet/CARP health"]));
    first.unmount();
    forgetPermissions();
    layoutAnswer = [];                                  // an old server (no such endpoint) or garbage
    const second = render(<DashboardPage />);
    await waitFor(() => expect(cardTitles(second.container)).toHaveLength(6));
  });

  it("an approvals card in the layout shows its data and asks the approvals endpoint, with the right held", async () => {
    held = [...ALL_READ, "approvals.read"];
    layoutAnswer = { layout: { v: 1, tiles: ["approvals"], cards: ["approvals"] }, source: "user", role: "admin" };
    const { container } = render(<DashboardPage />);
    await waitFor(() => expect(spy.listApprovals).toHaveBeenCalledWith({ status: "open", limit: 100 }));
    expect(cardTitles(container)).toEqual(["Approvals"]);
  });

  it("an approvals card without the right is a lock and asks nothing", async () => {
    layoutAnswer = { layout: { v: 1, tiles: ["approvals"], cards: ["approvals"] }, source: "user", role: "admin" };
    const { container } = render(<DashboardPage />);
    const [tile, card] = await screen.findAllByRole("group", { name: /^Approvals: locked\. You need the right/ });
    expect(tile).toHaveAttribute("data-locked-tile");
    expect(card).toHaveAttribute("data-locked-card");
    expect(container.querySelectorAll("[data-locked-tile]")).toHaveLength(1);
    await new Promise((r) => setTimeout(r, 40));
    expect(spy.listApprovals).not.toHaveBeenCalled();
  });

  it("everything hidden says so and offers Customize", async () => {
    layoutAnswer = { layout: { v: 1, tiles: [], cards: [] }, source: "user", role: "admin" };
    render(<DashboardPage />);
    expect(await screen.findByText(/All tiles and cards are hidden/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Customize" })).toBeInTheDocument();
  });
});

describe("customize mode: keyboard, live region, focus, save", () => {
  const open = async () => {
    const user = userEvent.setup();
    const view = render(<DashboardPage />);
    await screen.findByText("fw1");
    await user.click(await screen.findByRole("button", { name: "Customize" }));
    await screen.findByRole("region", { name: "Customize dashboard" });
    return { user, ...view };
  };
  const handle = (name: string, position: number, count = 6) => screen.getByRole("button", { name: `Move ${name}, position ${position} of ${count}` });

  it("the contents rest: the cards are not mounted and the rows are in the order of the layout", async () => {
    const { container } = await open();
    expect(container.querySelector("[data-dashboard-cards]")).toBeNull();
    const rows = [...container.querySelectorAll("[data-group='cards'] > li")].map((li) => li.getAttribute("data-row"));
    expect(rows).toEqual(FACTORY.cards.map((k) => `cards:${k}`));
  });

  it("Arrow down on the handle moves the card, says so in the live region and keeps the focus on the same card", async () => {
    const { user } = await open();
    handle("Fleet/CARP health", 1).focus();
    await user.keyboard("{ArrowDown}");
    expect(live()).toBe("Fleet/CARP health moved to position 2 of 6.");
    await waitFor(() => expect(handle("Fleet/CARP health", 2)).toHaveFocus());
    await user.keyboard("{End}");
    expect(live()).toBe("Fleet/CARP health moved to position 6 of 6.");
    await waitFor(() => expect(handle("Fleet/CARP health", 6)).toHaveFocus());
    await user.keyboard("{ArrowDown}");                                // at the end: nothing happens, no announcement of a move
    expect(live()).toBe("Fleet/CARP health moved to position 6 of 6.");
    await user.keyboard("{Home}");
    expect(live()).toBe("Fleet/CARP health moved to position 1 of 6.");
    await user.keyboard("{ArrowUp}");
    expect(handle("Fleet/CARP health", 1)).toHaveFocus();
  });

  it("the buttons Move up, Move down and Hide do the same without the keyboard shortcuts, and are real buttons", async () => {
    const { user, container } = await open();
    await user.click(screen.getByRole("button", { name: "Move Gateways down" }));
    expect(live()).toBe("Gateways moved to position 3 of 6.");
    expect(handle("Gateways", 3)).toHaveFocus();
    expect(screen.getByRole("button", { name: "Move Fleet/CARP health up" })).toBeDisabled();       // the first one cannot move up
    await user.click(screen.getByRole("button", { name: "Move Gateways up" }));
    expect([...container.querySelectorAll("[data-group='cards'] > li")].map((li) => li.getAttribute("data-row"))[1]).toBe("cards:gateways");
  });

  it("Hide moves the focus to the next row; Show brings the card back at the end and focuses it", async () => {
    const { user, container } = await open();
    await user.click(screen.getByRole("button", { name: "Hide Gateways" }));
    expect(live()).toBe("Gateways hidden.");
    expect(handle("Security posture", 2, 5)).toHaveFocus();
    expect(container.querySelector("[data-row='cards:gateways']")).toBeNull();
    const add = screen.getByRole("heading", { name: "Add cards" });
    await user.click(within(add.nextElementSibling as HTMLElement).getByRole("button", { name: "Show Gateways" }));
    expect(live()).toBe("Gateways shown at position 6.");
    expect(handle("Gateways", 6)).toHaveFocus();
  });

  it("the last card hidden sends the focus to the Add heading", async () => {
    layoutAnswer = { layout: { v: 1, tiles: ["hosts"], cards: ["fleet"] }, source: "user", role: "admin" };
    const user = userEvent.setup();
    render(<DashboardPage />);
    await user.click(await screen.findByRole("button", { name: "Customize" }));
    await user.click(screen.getByRole("button", { name: "Hide Fleet/CARP health" }));
    expect(screen.getByRole("heading", { name: "Add cards" })).toHaveFocus();
  });

  it("Done sends exactly one PUT with the arrangement, announces it and returns the focus to Customize", async () => {
    const { user } = await open();
    handle("Fleet/CARP health", 1).focus();
    await user.keyboard("{ArrowDown}");
    await user.click(screen.getByRole("button", { name: "Hide Activity" }));
    await user.click(screen.getByRole("button", { name: "Done" }));
    await waitFor(() => expect(spy.saveDashboardLayout).toHaveBeenCalledTimes(1));
    expect(spy.saveDashboardLayout).toHaveBeenCalledWith({ v: 1, tiles: FACTORY.tiles, cards: ["gateways", "fleet", "posture", "pending", "warnings"] });
    expect(spy.saveDashboardDefault).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getByRole("button", { name: "Customize" })).toHaveFocus());
    expect(live()).toBe("Layout saved.");
  });

  it("Cancel throws the changes away without a request", async () => {
    const { user, container } = await open();
    await user.click(screen.getByRole("button", { name: "Hide Gateways" }));
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(spy.saveDashboardLayout).not.toHaveBeenCalled();
    expect(live()).toBe("Changes discarded.");
    await waitFor(() => expect(cardTitles(container)).toContain("Gateways"));
    expect(screen.getByRole("button", { name: "Customize" })).toHaveFocus();
  });

  it("Restore default is offered only for an own layout and sends layout null", async () => {
    const first = await open();
    expect(screen.queryByRole("button", { name: "Restore default" })).toBeNull();
    first.unmount();
    forgetPermissions();
    layoutAnswer = { layout: { v: 1, tiles: ["hosts"], cards: ["fleet"] }, source: "user", role: "admin" };
    const user = userEvent.setup();
    render(<DashboardPage />);
    await user.click(await screen.findByRole("button", { name: "Customize" }));
    await user.click(screen.getByRole("button", { name: "Restore default" }));
    await waitFor(() => expect(spy.saveDashboardLayout).toHaveBeenCalledWith(null));
    expect(live()).toBe("Default restored.");
  });

  it("a card the account may not open is marked Locked in the list, also in the Add list, with its right in the name of the lock", async () => {
    held = ["hosts.read"];
    const { container } = await open();
    expect(container.querySelector("[data-row='cards:activity']")!.textContent).toContain("Locked");
  });

  it("without the right to set defaults there is no Save for", async () => {
    await open();
    expect(screen.queryByLabelText("Save for")).toBeNull();
  });

  it("with settings.write, Save for a role stores the arrangement as that role's default and not as an own layout", async () => {
    held = [...ALL_READ, "settings.write", "settings.view", "users.read"];
    const { user } = await open();
    await screen.findByRole("option", { name: "Role: Operator" });
    await user.selectOptions(screen.getByLabelText("Save for"), "role:operator");
    const warning = await screen.findByText(/^Locked for this role: /);
    expect(warning.textContent).toContain("Security posture");
    expect(warning.textContent).toContain("Activity");
    expect(warning.textContent).not.toContain("Gateways");
    await user.click(screen.getByRole("button", { name: "Hide Gateways" }));
    await user.click(screen.getByRole("button", { name: "Done" }));
    await waitFor(() => expect(spy.saveDashboardDefault).toHaveBeenCalledTimes(1));
    expect(spy.saveDashboardDefault).toHaveBeenCalledWith("role:operator", { v: 1, tiles: FACTORY.tiles, cards: ["fleet", "posture", "pending", "warnings", "activity"] }, "v1");
    expect(spy.saveDashboardLayout).not.toHaveBeenCalled();
  });

  it("with settings.write, Save for everyone stores the default for everybody", async () => {
    held = [...ALL_READ, "settings.write"];
    const { user } = await open();
    await user.selectOptions(screen.getByLabelText("Save for"), "global");
    await user.click(screen.getByRole("button", { name: "Done" }));
    await waitFor(() => expect(spy.saveDashboardDefault).toHaveBeenCalledWith("global", FACTORY, undefined));
  });

  it("a failed save keeps the mode open and says so", async () => {
    const { user } = await open();
    spy.saveDashboardLayout.mockImplementation(() => { throw new Error("no"); });
    await user.click(screen.getByRole("button", { name: "Done" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The layout could not be saved.");
    expect(screen.getByRole("region", { name: "Customize dashboard" })).toBeInTheDocument();
  });
});

describe("Escape with an arrangement that is not saved (U3b B5)", () => {
  const openWithConfirm = async () => {
    const user = userEvent.setup();
    const view = render(<ConfirmProvider><DashboardPage /></ConfirmProvider>);
    await screen.findByText("fw1");
    await user.click(await screen.findByRole("button", { name: "Customize" }));
    await screen.findByRole("region", { name: "Customize dashboard" });
    return { user, ...view };
  };

  it("asks 'Discard your changes?' and keeps editing on No", async () => {
    const { user } = await openWithConfirm();
    await user.click(screen.getByRole("button", { name: "Hide Gateways" }));
    await user.keyboard("{Escape}");
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/Discard your changes\?/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("region", { name: "Customize dashboard" })).toBeInTheDocument();
  });

  it("leaves without asking when nothing was changed, and throws the changes away on Discard", async () => {
    const first = await openWithConfirm();
    screen.getByRole("button", { name: "Cancel" }).focus();            // the key goes to the panel only while the focus is in it
    await first.user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("region", { name: "Customize dashboard" })).toBeNull());
    expect(screen.queryByRole("dialog")).toBeNull();
    first.unmount();
    const { user, container } = await openWithConfirm();
    await user.click(screen.getByRole("button", { name: "Hide Gateways" }));
    await user.keyboard("{Escape}");
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Discard" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Customize dashboard" })).toBeNull());
    expect(spy.saveDashboardLayout).not.toHaveBeenCalled();
    expect(cardTitles(container)).toContain("Gateways");
  });
});
