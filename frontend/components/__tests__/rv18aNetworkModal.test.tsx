import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV18a (RV17a F-5, F-7): the DNS record type reads in the language of the page whatever the firewall calls it, and the dialog stops pointing at "the note above" once the
// sync has happened. The server is mocked, the language is real (German or English).
const lang = vi.hoisted(() => ({ code: "de" as "de" | "en" }));
const template = vi.hoisted(() => ({ current: {} as Record<string, unknown> }));
const notice = vi.hoisted(() => ({ onWaiting: null as null | ((waiting: boolean) => void) }));

vi.mock("@/components/LanguageProvider", async () => {
  const { translate, translateCount, translateServerText } = await import("@/lib/i18n");
  return {
    useLanguage: () => ({
      language: lang.code, locale: lang.code === "de" ? "de-DE" : "en-GB", setLanguage: () => {},
      t: (key: string, params?: Record<string, string | number>) => translate(lang.code, key, params),
      tn: (key: string, n: number, params?: Record<string, string | number>) => translateCount(lang.code, key, n, params),
      ts: (text: string) => translateServerText(lang.code, text),
      errorMessage: (_e: unknown, fallback = "common.requestFailed") => translate(lang.code, fallback),
    }),
  };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getNetworkTemplate: () => Promise.resolve(template.current),
    previewNetworkChange: () => Promise.resolve({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, risks: [], warnings: [], blocks: [], changes: [], ha_sync: { role: "source", source_host: null } }),
    executeNetworkChange: () => Promise.resolve({ status: "applied", uuid: "u1", verified: true, mismatches: [], backup_id: "b1.xml", ha_sync: [{ item: "unbound", receivers: ["fw-b"] }] }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/network/HaSyncNow", () => ({
  HaSyncNotice: ({ onWaiting }: { onWaiting?: (waiting: boolean) => void }) => { notice.onWaiting = onWaiting ?? null; return <button type="button" onClick={() => onWaiting?.(false)}>synced</button>; },
}));

import { NetworkChangeModal } from "@/components/NetworkChangeModal";

beforeEach(() => { document.body.replaceChildren(); lang.code = "de"; notice.onWaiting = null; });

const RR = { value: "A", options: [{ value: "A", label: "A (IPv4 address)" }, { value: "AAAA", label: "AAAA (IPv6 address)" }, { value: "MX", label: "MX (mail server)" }, { value: "TXT", label: "TXT (text)" }] };

describe("RV17a F-5: the record type of a DNS entry in the language of the page", () => {
  it("German: the choices are German although the firewall sends English labels", async () => {
    template.current = { rr: RR };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("option", { name: "A (IPv4-Adresse)" });
    expect(screen.getByRole("option", { name: "AAAA (IPv6-Adresse)" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "MX (Mailserver)" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "TXT (Text)" })).toBeInTheDocument();
    expect(screen.queryByRole("option", { name: /IPv4 address|mail server/ })).toBeNull();
  });

  it("English: the same words as the firewall's", async () => {
    lang.code = "en";
    template.current = { rr: RR };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("option", { name: "A (IPv4 address)" });
    expect(screen.getByRole("option", { name: "MX (mail server)" })).toBeInTheDocument();
  });

  it("a choice the catalog does not know keeps the firewall's own label", async () => {
    template.current = { rr: { value: "A", options: [{ value: "A", label: "A (IPv4 address)" }, { value: "SRV", label: "SRV (service)" }] } };
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("option", { name: "SRV (service)" });
  });
});

describe("RV17a F-7: 'use the button in the note above' goes once the sync happened", () => {
  async function applied() {
    template.current = {};
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_host" action="add" peers={[{ id: "h2", name: "fw-b" }]} onTransfer={() => {}} onClose={() => {}} onDone={() => {}} />);
    const toPreview = await screen.findByRole("button", { name: "Weiter zur Vorschau" });
    await waitFor(() => expect(toPreview).toBeEnabled());     // there from the start, disabled until the firewall has answered
    fireEvent.click(toPreview);
    fireEvent.click(await screen.findByRole("button", { name: /^Jetzt anwenden$/ }));
    await screen.findByRole("button", { name: "synced" });
  }

  it("is there while the sync waits and gone after it", async () => {
    await applied();
    expect(screen.getByText(/Sync with the partner now|Jetzt mit dem Partner abgleichen/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "synced" }));
    expect(screen.queryByText(/Jetzt mit dem Partner abgleichen/)).toBeNull();
  });
});
