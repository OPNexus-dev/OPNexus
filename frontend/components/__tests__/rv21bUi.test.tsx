import { render, screen } from "@testing-library/react";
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
import type { AuditEvent } from "@/lib/api";

const wg = [
  { field: "server.port", before: null, after: "51820" }, { field: "server.enabled", before: null, after: "1" },
  { field: "server.pubkey", before: null, after: "abc=" }, { field: "peer.tunneladdress", before: null, after: "10.9.0.2/32" },
  { field: "server.disableroutes", before: null, after: "0" }, { field: "peer.name", before: null, after: "laptop" },
];

describe("RV21b A2: the approver's table of a VPN request", () => {
  it.each(["en", "de"] as const)("shows the labels of the review dialog, never a dotted key (%s)", (language) => {
    lg.language = language;
    setViewport(1440);
    render(<ApprovalChangeTable routeKey="wireguard.deploy" preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", changes: wg }] }} />);
    for (const raw of ["server.port", "server.enabled", "server.pubkey", "peer.tunneladdress", "server.disableroutes", "peer.name"]) expect(screen.queryByText(raw)).toBeNull();
    expect(screen.getByText(translate(language, "review.vpnField.wireguard.server_port"))).toBeInTheDocument();
    expect(screen.getByText(translate(language, "review.vpnField.wireguard.peer_tunneladdress"))).toBeInTheDocument();
    // the switches are Yes/No, not 0/1
    expect(screen.getAllByText(translate(language, "review.yes")).length).toBeGreaterThan(0);
    expect(screen.getAllByText(translate(language, "review.no")).length).toBeGreaterThan(0);
  });

  it("finds the kind from the fields when the route is not at hand, and IPsec and OpenVPN values are words", () => {
    lg.language = "en";
    setViewport(1440);
    render(<ApprovalChangeTable preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", changes: [
      { field: "instance.role", before: "client", after: "server" }, { field: "instance.proto", before: "tcp", after: "udp" },
      { field: "statickey.mode", before: "auth", after: "crypt" }, { field: "instance.ca", before: "6ac90b77c02c2", after: "6ac8aa54744e9" },
    ] }] }} />);
    expect(screen.getByText("Server")).toBeInTheDocument();
    expect(screen.getByText("UDP")).toBeInTheDocument();
    expect(screen.getByText("Selected CA", { selector: "td:last-child" })).toBeInTheDocument();
    expect(screen.queryByText("6ac8aa54744e9")).toBeNull();
    expect(screen.queryByText("instance.role")).toBeNull();
  });

  it("an unknown dotted key is shown as its last part in words, not raw", () => {
    lg.language = "en";
    setViewport(1440);
    render(<ApprovalChangeTable routeKey="wireguard.deploy" preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", changes: [{ field: "server.future_option", before: "a", after: "b" }] }] }} />);
    expect(screen.queryByText("server.future_option")).toBeNull();
    expect(screen.getByText("Future option")).toBeInTheDocument();
  });
});

const event = (details: Record<string, unknown>) => ({ id: "e1", correlation_id: "c", entity_id: "x", host_id: "h", details } as unknown as AuditEvent);

describe("RV21b N1: the audit of a created NAT rule", () => {
  it("names the fields and writes the address objects as text, not as JSON", () => {
    lg.language = "en";
    const payload = { descr: "rv20a-nat1", interface: "wan", protocol: "tcp", source: { network: "any", port: "", not: "0" }, destination: { network: "198.51.100.88", port: "28443", not: "0" }, target: "192.0.2.50", disabled: "0", ipprotocol: "inet", "local-port": "443" };
    render(<AuditDetail event={event({ created: true, after_payload: payload })} />);
    const box = screen.getByTestId("audit-created");
    expect(box).not.toHaveTextContent("{");
    expect(box).not.toHaveTextContent("descr");
    expect(box).not.toHaveTextContent("local-port");
    expect(box).toHaveTextContent("198.51.100.88:28443");
    expect(box).toHaveTextContent("Redirect to port");
    expect(box).toHaveTextContent("IPv4");
  });
});

describe("RV21b F-12: the audit of a created firewall account", () => {
  const inner = { name: "rv20bacct", descr: "Test person", email: "person@example.com", comment: "private note", disabled: "0", shell: "/bin/sh", priv: "page-all", authorizedkeys: "ssh-ed25519 AAAA", group_memberships: "1999" };
  it("lists what the account is, without the mail address, the note, the keys or the numeric group ids", () => {
    lg.language = "en";
    render(<AuditDetail event={event({ created: true, admin_only: { before_payload: null, after_payload: inner } })} />);
    const box = screen.getByTestId("audit-created");
    expect(box).toHaveTextContent("rv20bacct");
    expect(box).toHaveTextContent("Full name");
    expect(box).toHaveTextContent("Test person");
    expect(box).toHaveTextContent("Login shell");
    expect(box).not.toHaveTextContent("person@example.com");
    expect(box).not.toHaveTextContent("private note");
    expect(box).not.toHaveTextContent("ssh-ed25519");
    expect(box).not.toHaveTextContent("1999");
  });
  it("says nothing for a reader to whom the payload is redacted", () => {
    render(<AuditDetail event={event({ created: true, admin_only: "redacted" })} />);
    expect(screen.queryByTestId("audit-created")).toBeNull();
  });
});
