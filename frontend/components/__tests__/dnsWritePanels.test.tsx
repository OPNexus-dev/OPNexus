import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const listNetworkObjects = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { listNetworkObjects: (...a: unknown[]) => listNetworkObjects(...a) },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string) => key,
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

import { DnsSettingsEdit, DnsWriteList, type DnsWriteKind } from "@/components/network/DnsWritePanels";
import type { HostNetwork } from "@/lib/api";

const network = { host_id: "h1", host_name: "fw" } as HostNetwork;
const rows = (kind: string) => ({ available: true, columns: ["name"], rows: [{ uuid: `${kind}-1`, name: `row of ${kind}` }] });

// Since 1.47 (A-16) the write panels are placed one by one on the sub-pages they belong to (DnsPanel.tsx); this mounts all of them like the old page did.
const KINDS: DnsWriteKind[] = ["dns_host_alias", "dns_acl", "dnsmasq_domain", "dns_dnsbl"];
function mount(onChange = vi.fn(), readOnly = false) {
  render(
    <>
      {KINDS.map((kind) => <DnsWriteList key={kind} network={network} onChange={onChange} readOnly={readOnly} reloadKey={0} kind={kind} />)}
      <DnsSettingsEdit onChange={onChange} readOnly={readOnly} />
    </>
  );
  return onChange;
}

describe("DnsWritePanels (P2-16/P2-17)", () => {
  beforeEach(() => {
    listNetworkObjects.mockReset();
    listNetworkObjects.mockImplementation((_host: string, kind: string) => Promise.resolve(rows(kind)));
  });

  it("lists host aliases, access lists, dnsmasq domain overrides and blocklist policies, each read through its own kind", async () => {
    mount();
    expect(await screen.findByText("row of dns_host_alias")).toBeInTheDocument();
    expect(screen.getByText("row of dns_acl")).toBeInTheDocument();
    expect(screen.getByText("row of dnsmasq_domain")).toBeInTheDocument();
    expect(screen.getByText("row of dns_dnsbl")).toBeInTheDocument();
    expect([...new Set(listNetworkObjects.mock.calls.map((c) => c[1]))].sort()).toEqual(["dns_acl", "dns_dnsbl", "dns_host_alias", "dnsmasq_domain"]);
    for (const kind of ["dns_host_alias", "dns_acl", "dnsmasq_domain", "dns_dnsbl"]) expect(screen.getByText(`network.dns.writeTitle.${kind}`)).toBeInTheDocument();
  });

  it("opens the settings of Unbound and of dnsmasq as a change of the one settings object (no uuid)", async () => {
    const onChange = mount();
    await screen.findByText("row of dns_acl");
    fireEvent.click(screen.getByTestId("edit-unbound_settings"));
    fireEvent.click(screen.getByTestId("edit-dnsmasq_settings"));
    expect(onChange.mock.calls).toEqual([[{ kind: "unbound_settings", action: "set" }], [{ kind: "dnsmasq_settings", action: "set" }]]);
  });

  it("greys out the write buttons for a read-only account", async () => {
    const onChange = mount(vi.fn(), true);
    await screen.findByText("row of dns_acl");
    expect(screen.getByTestId("edit-unbound_settings")).toBeDisabled();
    expect(screen.getByTestId("edit-dnsmasq_settings")).toBeDisabled();
    for (const add of screen.getAllByRole("button", { name: /network.rowAdd/ })) expect(add).toBeDisabled();
    expect(onChange).not.toHaveBeenCalled();
  });
});
