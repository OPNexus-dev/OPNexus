import { render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { DnsConsistency as Report } from "@/lib/dns";

const getDnsConsistency = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { getDnsConsistency: (...a: unknown[]) => getDnsConsistency(...a) },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

import { DnsConsistency } from "@/components/network/DnsConsistency";
import { ApiError } from "@/lib/api";

const report = (over: Partial<Report> = {}): Report => ({
  findings: [], checked: [{ host_id: "h1", host_name: "fw-a" }, { host_id: "h2", host_name: "fw-b" }], unchecked: [], ...over,
});

beforeEach(() => {
  setViewport(1440);
  getDnsConsistency.mockReset();
});

describe("DnsConsistency card", () => {
  it("lists a finding with its title, the explanation and one line per firewall", async () => {
    getDnsConsistency.mockResolvedValue(report({
      findings: [{ code: "name_different_targets", name: "host-a.example.test", rr: "A", entries: [{ host_id: "h2", value: "198.51.100.10" }, { host_id: "h1", value: "192.0.2.10" }] }],
    }));
    render(<DnsConsistency />);
    const item = await screen.findByTestId("dns-finding");
    expect(item).toHaveAttribute("data-code", "name_different_targets");
    expect(within(item).getByText("network.dns.consistency.finding.name_different_targets host-a.example.test|A")).toBeInTheDocument();
    expect(within(item).getByText("network.dns.consistency.hint")).toBeInTheDocument();
    const lines = within(item).getAllByText(/network\.dns\.consistency\.entry\./);
    expect(lines.map((l) => l.textContent)).toEqual([
      "network.dns.consistency.entry.name_different_targets fw-a|192.0.2.10",
      "network.dns.consistency.entry.name_different_targets fw-b|198.51.100.10",
    ]);
  });

  it("says that nothing was found and how many firewalls were checked", async () => {
    getDnsConsistency.mockResolvedValue(report());
    render(<DnsConsistency />);
    expect(await screen.findByTestId("dns-consistency-none")).toHaveTextContent("network.dns.consistency.none 2");
    expect(screen.queryByTestId("dns-finding")).toBeNull();
  });

  it("does not claim a clean result when no firewall was read", async () => {
    getDnsConsistency.mockResolvedValue(report({ checked: [], unchecked: [{ host_id: "h1", host_name: "fw-a" }] }));
    render(<DnsConsistency />);
    expect(await screen.findByTestId("dns-consistency-nothing-read")).toBeInTheDocument();
    expect(screen.queryByTestId("dns-consistency-none")).toBeNull();
    expect(screen.getByTestId("dns-consistency-unchecked")).toHaveTextContent("fw-a");
  });

  it("names the firewalls that were not checked next to the findings", async () => {
    getDnsConsistency.mockResolvedValue(report({ unchecked: [{ host_id: "h3", host_name: "fw-c" }] }));
    render(<DnsConsistency />);
    expect(await screen.findByTestId("dns-consistency-unchecked")).toHaveTextContent("fw-c");
  });

  it("shows an empty value of a forward as all domains", async () => {
    getDnsConsistency.mockResolvedValue(report({
      findings: [{ code: "forward_to_dnsmasq_dns_off", name: "127.0.0.1:53053", rr: "", entries: [{ host_id: "h1", value: "" }] }],
    }));
    render(<DnsConsistency />);
    expect(await screen.findByText("network.dns.consistency.entry.forward_to_dnsmasq_dns_off fw-a|network.dns.consistency.allDomains")).toBeInTheDocument();
  });

  it("answers 403 and another failure with their own note", async () => {
    getDnsConsistency.mockRejectedValue(new ApiError(403, "no", "PERMISSION_MISSING"));
    const { unmount } = render(<DnsConsistency />);
    expect(await screen.findByTestId("dns-consistency-forbidden")).toBeInTheDocument();
    unmount();
    getDnsConsistency.mockRejectedValue(new Error("boom"));
    render(<DnsConsistency />);
    await waitFor(() => expect(screen.getByTestId("dns-consistency-failed")).toBeInTheDocument());
  });
});

describe("DnsConsistency card without the right to see central aliases (review M-1)", () => {
  it("says that the central-alias rule was not checked, also when nothing else was found", async () => {
    getDnsConsistency.mockResolvedValue(report({ rules_not_checked: ["override_hits_central_alias"] }));
    render(<DnsConsistency />);
    expect(await screen.findByTestId("dns-consistency-rule-not-checked")).toHaveTextContent("network.dns.consistency.ruleNotChecked.override_hits_central_alias");
    expect(screen.getByTestId("dns-consistency-none")).toBeInTheDocument();
  });

  it("says nothing about it when every rule was checked, or when an older server sends no list", async () => {
    getDnsConsistency.mockResolvedValue(report({ rules_not_checked: [] }));
    const { unmount } = render(<DnsConsistency />);
    await screen.findByTestId("dns-consistency-none");
    expect(screen.queryByTestId("dns-consistency-rule-not-checked")).toBeNull();
    unmount();
    getDnsConsistency.mockResolvedValue(report());
    render(<DnsConsistency />);
    await screen.findByTestId("dns-consistency-none");
    expect(screen.queryByTestId("dns-consistency-rule-not-checked")).toBeNull();
  });
});
