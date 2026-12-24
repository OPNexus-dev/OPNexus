import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// "Fix in OPNexus" (P2-17): a failed DNS setting finding links to the DNS page of the firewall with the finding named; a passed one, a finding
// without a fix and a read-only account get no link.
const readOnlyFor = vi.hoisted(() => ({ value: false }));
const findings = vi.hoisted(() => ({ list: [] as { id: string; severity: string; passed: boolean | null; params: Record<string, unknown> }[] }));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    listCompliance: () => Promise.resolve([{ host_id: "h1", host_name: "fw-a", score: 50, findings: [] }]),
    getRuleHits: () => Promise.resolve([]),
    getHostCompliance: () => Promise.resolve({ host_id: "h1", host_name: "fw-a", score: 50, checked_at: null, findings: findings.list }),
  },
}));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => readOnlyFor.value }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string) => key,
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

import SecurityPage from "@/app/security/page";

const finding = (id: string, passed: boolean | null) => ({ id, severity: "info", passed, params: {} });

beforeEach(() => {
  readOnlyFor.value = false;
  findings.list = [finding("dns_dnssec", false), finding("dns_identity", true), finding("rules_unused", false)];
});

describe("Fix in OPNexus on the security page", () => {
  it("links a failed DNS setting finding to the DNS page of the firewall", async () => {
    render(<SecurityPage />);
    const link = await screen.findByTestId("fix-dns_dnssec");
    expect(link).toHaveAttribute("href", "/network/dns/settings?host=h1&fix=dns_dnssec");
    expect(link).toHaveTextContent("security.fixLink");
  });

  it("gives no link to a passed finding or to a finding that has no fix", async () => {
    render(<SecurityPage />);
    await screen.findByTestId("fix-dns_dnssec");
    expect(screen.queryByTestId("fix-dns_identity")).not.toBeInTheDocument();
    expect(screen.queryByTestId("fix-rules_unused")).not.toBeInTheDocument();
  });

  it("gives no link to an account without the right to prepare a change", async () => {
    readOnlyFor.value = true;
    render(<SecurityPage />);
    await screen.findAllByText("security.checks.dns_dnssec.title");
    expect(screen.queryByTestId("fix-dns_dnssec")).not.toBeInTheDocument();
  });
});
