import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { translate } from "@/lib/i18n";

const lg = vi.hoisted(() => ({ language: "en" as "en" | "de" }));
vi.mock("@/components/LanguageProvider", () => {
  const useLanguage = () => ({
    language: lg.language, locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => translate(lg.language, key, params),
    tn: (key: string) => key, ts: (s: string) => s, errorMessage: () => "err",
  });
  return { useLanguage };
});

import { ApprovalChangeTable } from "@/components/ApprovalChangeTable";
import { AuditDetail } from "@/components/AuditDetail";
import { api, type AuditEvent } from "@/lib/api";

const nat = [
  { field: "descr", before: null, after: "rv-nat" }, { field: "interface", before: null, after: "wan" },
  { field: "source", before: null, after: { network: "any", port: "", not: "0" } },
  { field: "destination", before: null, after: { network: "198.51.100.88", port: "28443", not: "0" } },
  { field: "target", before: null, after: "192.0.2.50" },
];

describe("RV23 item 4: approver tables read in the words of the object", () => {
  it.each(["en", "de"] as const)("a port forward request shows Description and addresses as text, not Full name and JSON (%s)", (language) => {
    lg.language = language;
    setViewport(1440);
    render(<ApprovalChangeTable routeKey="port_forward.deploy" preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", changes: nat }] }} />);
    expect(screen.queryByText(translate(language, "accounts.field.descr"))).toBeNull();
    expect(screen.getByText(translate(language, "natReview.field.descr"))).toBeInTheDocument();
    expect(screen.getByText("198.51.100.88:28443")).toBeInTheDocument();
    expect(screen.getByText(translate(language, "natReview.anyAddress"))).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('"network"');
  });

  it("an alias request calls its type 'Type', not 'NAT type', and the description is a description", () => {
    lg.language = "en";
    setViewport(1440);
    render(<ApprovalChangeTable routeKey="aliases.deploy" preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", changes: [
      { field: "type", before: null, after: "host" }, { field: "descr", before: null, after: "web" }, { field: "name", before: null, after: "web" },
    ] }] }} />);
    expect(screen.queryByText("NAT type")).toBeNull();
    expect(screen.queryByText("Full name")).toBeNull();
    expect(screen.getByText("Type")).toBeInTheDocument();
    expect(screen.getByText("Description")).toBeInTheDocument();
  });

  it("an account request keeps the account words", () => {
    lg.language = "en";
    setViewport(1440);
    render(<ApprovalChangeTable routeKey="fw_accounts.deploy" preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", changes: [{ field: "descr", before: null, after: "Ann" }] }] }} />);
    expect(screen.getByText("Full name")).toBeInTheDocument();
  });
});

describe("RV25 item 3: a hidden secret reads in the language of the reader", () => {
  it.each(["en", "de"] as const)("shows a translated placeholder, never the English word [redacted] (%s)", (language) => {
    lg.language = language;
    setViewport(1440);
    render(<ApprovalChangeTable routeKey="aliases.deploy" preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", changes: [
      { field: "name", before: null, after: "web" }, { field: "psk", before: null, after: "[redacted]" },
    ] }] }} />);
    expect(document.body.textContent).not.toContain("[redacted]");
    expect(screen.getByText(translate(language, "approvals.diff.secretHidden"))).toBeInTheDocument();
  });
});

describe("RV23 item 5: the rights of an account in the audit list are named", () => {
  const event = (details: Record<string, unknown>) => ({ id: "e1", correlation_id: "c", entity_id: "x", host_id: "h", details } as unknown as AuditEvent);
  it("shows the name of the firewall's catalogue for a right, and the id when the catalogue does not know it", async () => {
    lg.language = "en";
    const spy = vi.spyOn(api, "fwPrivileges").mockResolvedValue({ privileges: [{ id: "page-diagnostics-ping", name: "Diagnostics: Ping" }] } as never);
    render(<AuditDetail event={event({ created: true, admin_only: { before_payload: null, after_payload: { name: "acct", priv: "page-diagnostics-ping,page-unknown" } } })} />);
    await waitFor(() => expect(screen.getByTestId("audit-created")).toHaveTextContent("Diagnostics: Ping, page-unknown"));
    expect(spy).toHaveBeenCalledWith("h");
    spy.mockRestore();
  });
  it("keeps the ids when the catalogue cannot be read", async () => {
    lg.language = "en";
    const spy = vi.spyOn(api, "fwPrivileges").mockRejectedValue(new Error("forbidden"));
    render(<AuditDetail event={event({ created: true, admin_only: { before_payload: null, after_payload: { name: "acct", priv: "page-diagnostics-ping" } } })} />);
    await waitFor(() => expect(spy).toHaveBeenCalled());
    expect(screen.getByTestId("audit-created")).toHaveTextContent("page-diagnostics-ping");
    spy.mockRestore();
  });
});
