import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The setup assistant (/setup) with its step bar. R20 moved the bar into components/ui/Stepper.tsx; this test pins what a person sees and
// does in the assistant (the bar, the current step, the focus on the heading after a step change), so the move cannot change it.
const m = vi.hoisted(() => ({ me: vi.fn(), settings: vi.fn(), listHosts: vi.fn(), twoFactorStatus: vi.fn(), saveSettings: vi.fn() }));
const push = vi.hoisted(() => vi.fn());
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, f?: string) => f ?? "?",
}));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push, replace: vi.fn() }), usePathname: () => "/setup" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/TwoFactorSection", () => ({ TwoFactorSection: () => <div>twofa</div> }));
vi.mock("@/components/TlsPinControl", () => ({ TlsPinControl: () => <div>pin</div> }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { SetupWizard } from "@/components/SetupWizard";

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  push.mockReset();
  m.me.mockResolvedValue({ authenticated: true, username: "admin", role: "admin" });
  m.settings.mockResolvedValue({ setup_done: false, language: "en", deploy_confirm_window_seconds: 60 });
  m.listHosts.mockResolvedValue([]);
  m.twoFactorStatus.mockResolvedValue({ enabled: false });
  m.saveSettings.mockResolvedValue({});
});

async function shown() {
  render(<SetupWizard />);
  await screen.findByRole("heading", { level: 1 });
  await act(async () => {});
}

describe("setup assistant: the step bar", () => {
  it("is a labelled list of four step buttons; the first is the current step", async () => {
    await shown();
    const bar = screen.getByRole("navigation", { name: "setup.stepsLabel" });
    const buttons = within(bar).getAllByRole("button");
    expect(buttons.map((b) => b.textContent)).toEqual(["1setup.steps.welcome", "2setup.steps.account", "3setup.steps.firewall", "4setup.steps.done"]);
    expect(buttons.map((b) => b.getAttribute("aria-current"))).toEqual(["step", null, null, null]);
    expect(within(bar).getAllByRole("listitem")).toHaveLength(4);
  });

  it("a click on a step goes there, marks it current and moves the focus to the step heading", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: /setup\.steps\.firewall/ }));
    const heading = await screen.findByRole("heading", { level: 2, name: "setup.firewall.title" });
    await waitFor(() => expect(heading).toHaveFocus());
    const bar = screen.getByRole("navigation", { name: "setup.stepsLabel" });
    expect(within(bar).getByRole("button", { name: /setup\.steps\.firewall/ })).toHaveAttribute("aria-current", "step");
    expect(within(bar).getByRole("button", { name: /setup\.steps\.welcome/ })).not.toHaveAttribute("aria-current");
  });

  it("Next and Back move one step; the first step cannot go back; steps before the current one show a check mark", async () => {
    await shown();
    expect(screen.getByRole("button", { name: /setup\.back/ })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /setup\.next/ }));
    await screen.findByRole("heading", { level: 2, name: "setup.account.title" });
    expect(screen.getByText(/setup\.stepOf/).textContent).toContain('"current":2');
    const first = within(screen.getByRole("navigation", { name: "setup.stepsLabel" })).getAllByRole("button")[0];
    expect(first.querySelector("svg")).not.toBeNull();   // the check mark replaces the number
    fireEvent.click(screen.getByRole("button", { name: /setup\.back/ }));
    await screen.findByRole("heading", { level: 2, name: "setup.welcome.title" });
  });

  it("the last step offers Finish instead of Next", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: /setup\.steps\.done/ }));
    await screen.findByRole("heading", { level: 2, name: "setup.done.title" });
    expect(screen.getByRole("button", { name: "setup.finish" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /setup\.next/ })).toBeNull();
  });
});
