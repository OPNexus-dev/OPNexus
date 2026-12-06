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
});
