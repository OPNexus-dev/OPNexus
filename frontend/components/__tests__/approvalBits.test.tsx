import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: () => "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { ApprovalExpiry, ApprovalStatusBadge, useDuration, useSummaryText } from "@/components/ApprovalBits";
import { ApprovalChangeTable } from "@/components/ApprovalChangeTable";

function Probe({ r }: { r: Parameters<ReturnType<typeof useSummaryText>>[0] }) { return <p>{useSummaryText()(r)}</p>; }
function Dur({ s }: { s: number }) { return <p>{useDuration()(s)}</p>; }

describe("the small pieces of the approvals pages", () => {
  it("the status badge carries the word and the tone of the state", () => {
    const { rerender } = render(<ApprovalStatusBadge status="executed" />);
    expect(screen.getByText("approvals.status.executed").className).toContain("tone-success");
    rerender(<ApprovalStatusBadge status="stale" />);
    expect(screen.getByText("approvals.status.stale").className).toContain("tone-danger");
    rerender(<ApprovalStatusBadge status="open" />);
    expect(screen.getByText("approvals.status.open").className).toContain("tone-warning");
  });

  it("a granted ticket for a secret action reads \"Permission granted\", not \"Rolled out\" (U1)", () => {
    render(<ApprovalStatusBadge status="executed" routeKey="fw_accounts.secret_ticket" />);
    expect(screen.getByText("approvals.status.ticketGranted")).toBeInTheDocument();
    expect(screen.queryByText("approvals.status.executed")).toBeNull();
  });

  it("the summary line is written from the code the server sent, and a kind this front end does not know still reads as a line", () => {
    const { rerender } = render(<Probe r={{ route_key: "rules.deploy", summary: { code: "approvals.summary.rules.deploy", params: { name: "Web" } } }} />);
    expect(screen.getByText(/approvals.summary.rules.deploy/)).toHaveTextContent('"name":"Web"');
    // the mock's t() answers with the key plus params, so an unknown key is recognised by the generic text it falls back to only in the real catalog:
    rerender(<Probe r={{ route_key: "future.thing", summary: null }} />);
    expect(screen.getByText(/approvals.summary.future.thing/)).toBeInTheDocument();
  });

  it("durations read in days and hours, hours and minutes, minutes, or 'less than a minute'", () => {
    const { rerender } = render(<Dur s={30} />);
    expect(screen.getByText("approvals.duration.lessThanMinute")).toBeInTheDocument();
    rerender(<Dur s={25 * 60} />);
    expect(screen.getByText(/approvals.duration.minutes.*25/)).toBeInTheDocument();
    rerender(<Dur s={3 * 3600 + 5 * 60} />);
    expect(screen.getByText(/approvals.duration.hoursMinutes.*"hours":3.*"minutes":5/)).toBeInTheDocument();
    rerender(<Dur s={2 * 86400 + 4 * 3600} />);
    expect(screen.getByText(/approvals.duration.daysHours.*"days":2.*"hours":4/)).toBeInTheDocument();
  });

  it("the expiry counts down for an open request, and is just the date for a closed one", () => {
    const soon = new Date(Date.now() + 90 * 60 * 1000).toISOString();
    const { rerender } = render(<ApprovalExpiry request={{ status: "open", expires_at: soon }} />);
    expect(screen.getByText(/approvals.expires.in/)).toBeInTheDocument();
    rerender(<ApprovalExpiry request={{ status: "open", expires_at: new Date(Date.now() - 1000).toISOString() }} />);
    expect(screen.getByText("approvals.expires.passed")).toBeInTheDocument();
    rerender(<ApprovalExpiry request={{ status: "executed", expires_at: soon }} />);
    expect(screen.queryByText(/approvals.expires/)).toBeNull();
  });

  it("the change table says so when there is nothing to show", () => {
    setViewport(1440);
    render(<ApprovalChangeTable preview={{}} />);
    expect(screen.getByText("approvals.diff.nothing")).toBeInTheDocument();
  });

  it("a firewall without field changes is just named, a firewall with a message shows it", () => {
    setViewport(1440);
    render(<ApprovalChangeTable preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "unchanged", message: "cannot be reached", changes: [] }, "fw-b"] }} />);
    expect(screen.getByText("fw-a")).toBeInTheDocument();
    expect(screen.getByText("cannot be reached")).toBeInTheDocument();
    expect(screen.getByText("fw-b")).toBeInTheDocument();
    expect(document.querySelector("table")).toBeNull();
  });

  it("an account roll-out shows its field table with the rights by name (R1-5, R1-1)", () => {
    setViewport(1440);
    render(<ApprovalChangeTable preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", message: null, changes: [
      { field: "comment", before: "old", after: "new" },
      { field: "priv", before: "", after: "page-diagnostics-ping,page-unknown", names: { "page-diagnostics-ping": "Diagnostics: Ping" } },
    ] }] }} />);
    expect(screen.getByText("new")).toBeInTheDocument();
    expect(screen.getByText("Diagnostics: Ping, page-unknown")).toBeInTheDocument();       // a known right by name, an unknown one as its id
    expect(screen.queryByText(/page-diagnostics-ping/)).toBeNull();
  });

  it("the disabled flag of an account is yes or no, not the raw 0 or 1 (T1)", () => {
    setViewport(1440);
    render(<ApprovalChangeTable preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "create", message: null, changes: [{ field: "disabled", before: null, after: "0" }] }] }} />);
    expect(screen.getByText("accounts.rollout.no")).toBeInTheDocument();
    expect(screen.queryByText("0")).toBeNull();
  });
  it("the switches of a policy change and of a network change read Yes/No, the numbers stay (RV12)", () => {
    setViewport(1440);
    const { unmount } = render(<ApprovalChangeTable preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", message: null, changes: [
      { field: "enabled", before: "0", after: "1" }, { field: "log", before: "1", after: "0" }, { field: "destination_port", before: "0", after: "1" },
    ] }] }} />);
    expect(screen.getAllByText("review.yes")).toHaveLength(2);
    expect(screen.getAllByText("review.no")).toHaveLength(2);
    expect(screen.getByText(/destination_port$/).closest("tr")?.textContent).toMatch(/01$/);          // the port is a port
    unmount();
    render(<ApprovalChangeTable preview={{ changes: [{ field: "general.dnssec", before: "0", after: "1" }, { field: "ttl", before: "1", after: "2" }], can_execute: true }} />);
    expect(screen.getByText("network.field.general.dnssec").closest("tr")?.textContent).toMatch(/review\.noreview\.yes$/);
    expect(screen.getByText("network.field.ttl").closest("tr")?.textContent).toMatch(/12$/);
  });
});
