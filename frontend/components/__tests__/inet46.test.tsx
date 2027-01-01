import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// IPv4+IPv6 (ipprotocol inet46): both rule forms offer it, the guarded dialogs say why they cannot start it, and the places that
// name a rule's IP version name it.
const s = vi.hoisted(() => ({ start: vi.fn(), rollout: vi.fn(), search: "" }));
const rule = (id: string, ipprotocol: string) => ({
  id, description: `rule ${id}`, interface: "lan", direction: "in", ipprotocol, protocol: "tcp", action: "pass", source_net: "any", source_port: null,
  destination_net: "any", destination_port: "443", enabled: true, log: false, placement: "end", created_at: "c", updated_at: "u",
  target_host_ids: ["h1"], target_group_ids: [], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments: [],
});

vi.mock("@/components/LanguageProvider", async () => { const lang = (await import("@/test/language")).englishLanguage(); return { useLanguage: () => lang, LanguageProvider: ({ children }: { children: React.ReactNode }) => children }; });
vi.mock("next/navigation", () => ({ usePathname: () => "/rules", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams(s.search) }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }), forgetPermissions: () => {} }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/approval", async (orig) => ({ ...(await orig<typeof import("@/lib/approval")>()), useApprovalSummary: () => ({ requires: () => false }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const hybridAt = (h: string) => (h === "h2" ? "inet46" : null);
  const known: Record<string, unknown> = {
    getHostProtocols: () => Promise.resolve([{ name: "IPV6-ICMP", label: "IPV6-ICMP" }]),
    guardedChangeProfiles: () => Promise.resolve([{ id: "p1", host_id: "h1", name: "A", is_default: true }, { id: "p2", host_id: "h2", name: "B", is_default: true }]),
    guardedChangeCapability: () => Promise.resolve({ reachable: true, supported: true, problems: [] }),
    guardedChangeStartNotes: () => Promise.resolve({ notes: [] }),
    guardedChangeRuleChange: (h: string) => Promise.resolve({ change: { op: "add", rule: { action: "block" } }, deployment: null, normal_deploy_open: false, suggested_sequence: "1", unsupported: hybridAt(h) }),
    guardedChangeRuleRemovalChange: (h: string) => Promise.resolve({ change: { op: "delete", uuid: "u-1" }, deployment: { status: "success", uuid: "u-1" }, normal_deploy_open: false, unsupported: hybridAt(h) }),
    guardedChangeStart: (...a: unknown[]) => { s.start(...a); return Promise.resolve({ id: "op1" }); },
    guardedChangeRolloutStart: (...a: unknown[]) => { s.rollout(...a); return Promise.resolve({ id: "ro1" }); },
    listRules: () => Promise.resolve([rule("a", "inet46")]),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    listPolicyHierarchyGroups: () => Promise.resolve([{ id: "g1", name: "Root", description: "", parent_id: null, host_ids: [] }]),
    listPolicyHierarchyRules: () => Promise.resolve([]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getBlocklist: () => Promise.resolve({ configured: true, rules: [{ ...rule("v4", "inet"), deployments: [] }, { ...rule("v6", "inet6"), deployments: [] }],
      hosts: [{ host_id: "h1", host_name: "fw1", status: "success", missing: [], extra: [], message: null }] }),
    blocklistShadowing: () => Promise.resolve({ hosts: [] }),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { GuardedDeployAll, GuardedDeployButton } from "@/components/guarded-change/GuardedDeploy";
import { GuardedRemoveButton } from "@/components/guarded-change/GuardedRemove";
import { describeAdoptItem } from "@/lib/adoptDescribe";
import { englishLanguage } from "@/test/language";
import { setViewport } from "@/test/viewport";
import RulesPage from "@/app/rules/page";
import HierarchyPage from "@/app/policy-hierarchy/page";
import BlocklistFirewallsPage from "@/app/blocklist/firewalls/page";

const hosts = [{ host_id: "h1", host_name: "fw1" }, { host_id: "h2", host_name: "fw2" }];
const options = () => Array.from(document.querySelectorAll("option")).map((o) => o.value);
const en = (key: string) => englishLanguage().t(key);
const HYBRID = "IPv4+IPv6: only without Guarded Change";

beforeEach(() => { s.start.mockReset(); s.rollout.mockReset(); document.body.replaceChildren(); s.search = ""; });

describe("IPv4+IPv6 and Guarded Change", () => {
  it("deploy guarded: that firewall is named, the others stay ready", async () => {
    render(<GuardedDeployAll ruleId="r1" hosts={hosts} />);
    expect(await screen.findByText((text) => text.includes(HYBRID))).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: en("guarded_change.guarded.allStart") }));
    await waitFor(() => expect(s.start).toHaveBeenCalledTimes(1));
    expect(s.start.mock.calls[0][0]).toBe("h1");
  });

  it("deploy guarded: nothing to start when the rule is for both everywhere, the normal way stays", async () => {
    render(<GuardedDeployAll ruleId="r1" hosts={[hosts[1]]} />);
    expect(await screen.findByText((text) => text.includes(HYBRID))).toBeTruthy();
    const start = screen.queryByRole("button", { name: en("guarded_change.guarded.allStart") }) as HTMLButtonElement | null;
    expect(start === null || start.disabled).toBe(true);
  });

  it("the dialog of one firewall shows the reason and no start button", async () => {
    render(<GuardedDeployButton ruleId="r1" hostId="h2" hostName="fw2" />);
    fireEvent.click(screen.getByRole("button", { name: en("guarded_change.guarded.button") }));
    expect((await screen.findByText(HYBRID)).getAttribute("role")).toBe("status");
    expect(screen.queryByRole("button", { name: en("guarded_change.guarded.start") })).toBeNull();
    expect(s.start).not.toHaveBeenCalled();
  });

  it("remove guarded: named, no start", async () => {
    render(<GuardedRemoveButton ruleId="r1" ruleName="x" hosts={[hosts[1]]} />);
    fireEvent.click(await screen.findByRole("button", { name: en("guarded_change.guardedRemove.button") }));
    expect(await screen.findByText((text) => text.includes(HYBRID), {}, { timeout: 5000 })).toBeTruthy();
    const start = screen.queryByRole("button", { name: en("guarded_change.guardedRemove.deleteStart") }) as HTMLButtonElement | null;
    expect(start === null || start.disabled).toBe(true);
  });
});

describe("IPv4+IPv6 in the forms and summaries", () => {
  it("the take-over line names the IP version", () => {
    const item = { interface_label: "LAN", direction: "in", action: "pass", ipprotocol: "inet46", protocol: "TCP", source_net: "lan", destination_net: "any" };
    expect(describeAdoptItem("rule", item, en)).toContain("· IPv4 and IPv6 ·");
  });

  it("the rule form offers it and the list names it", async () => {
    setViewport(1440);
    render(<RulesPage />);
    expect(await screen.findByText("rule a")).toBeTruthy();
    expect(document.body.textContent).toContain("· IPv4 and IPv6 ·");
    fireEvent.click(screen.getByRole("button", { name: en("rules.new") }));
    expect(options()).toContain("inet46");
  });

  it("the hierarchy rule form offers it", async () => {
    s.search = "group=g1";
    render(<HierarchyPage />);
    fireEvent.click((await screen.findAllByRole("button", { name: en("ph.addRule") }))[0]);
    expect(options()).toContain("inet46");
  });

  it("the rule form offers IPV6-ICMP for IPv6 only and says so when the version is switched back", async () => {
    setViewport(1440);
    render(<RulesPage />);
    fireEvent.click(await screen.findByRole("button", { name: en("rules.new") }));
    const family = () => screen.getByRole("option", { name: "IPv6" }).closest("select") as HTMLSelectElement;
    const protocol = () => screen.getByRole("option", { name: "TCP/UDP" }).closest("select") as HTMLSelectElement;
    expect(options()).not.toContain("IPV6-ICMP");
    fireEvent.change(family(), { target: { value: "inet6" } });
    await waitFor(() => expect(options()).toContain("IPV6-ICMP"));
    fireEvent.change(protocol(), { target: { value: "IPV6-ICMP" } });
    expect(screen.queryByText(en("rules.icmp6NeedsIpv6"))).toBeNull();
    fireEvent.change(family(), { target: { value: "inet" } });
    expect(screen.getByText(en("rules.icmp6NeedsIpv6")).parentElement).toContainElement(family());     // at the field that was changed, once
    expect(protocol().value).toBe("IPV6-ICMP");          // nothing is changed behind the person's back
    expect((screen.getByRole("button", { name: en("rules.saveDraft") }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("the block list names the IP version of its rules", async () => {
    render(<BlocklistFirewallsPage />);
    expect(await screen.findByText(/^IPv4: .* · IPv6: /)).toBeTruthy();
  });
});
