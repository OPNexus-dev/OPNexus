import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

const op = (id: string, over: Record<string, unknown> = {}) => ({
  correlation_id: id, started_at: "2026-11-20T09:00:00Z", ended_at: "2026-11-20T09:00:05Z", actor: "anna", kind: "rule", action: "deploy",
  entity_id: "r1", entity_name: `Rule ${id}`, entities: 1, hosts: [{ id: "h1", name: "fw1" }], result: "success", message: null, steps: 4, comment: null, ...over,
});
const report = (over: Record<string, unknown> = {}) => ({ since: "x", until: null, total: 2, truncated: false, max_operations: 5000, skipped: { not_a_change: 0, refused: 0 }, items: [op("a"), op("b")], ...over });

let auditChanges: Mock<(...args: unknown[]) => unknown>;
let auditChangesCsv: Mock<(...args: unknown[]) => unknown>;
vi.mock("@/lib/api", () => ({
  api: {
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1" }, { id: "h2", name: "fw2" }]),
    auditChanges: (f: unknown) => auditChanges(f),
    auditChangesCsv: (f: unknown) => auditChangesCsv(f),
    audit: () => Promise.resolve({ items: [] }),
  },
}));

import { setViewport } from "@/test/viewport";
import ChangeReportPage from "../page";

const lastQuery = () => auditChanges.mock.calls[auditChanges.mock.calls.length - 1][0] as Record<string, unknown>;

describe("Change report page", () => {
  beforeEach(() => {
    auditChanges = vi.fn(() => Promise.resolve(report()));
    auditChangesCsv = vi.fn(() => Promise.resolve({ blob: new Blob(["x"]), filename: "opnexus-changes.csv" }));
  });

  it("asks for the last 30 days at first and lists one row per operation", async () => {
    render(<ChangeReportPage />);
    expect(await screen.findByText(/Rule a/)).toBeInTheDocument();
    expect(screen.getByText(/Rule b/)).toBeInTheDocument();
    const q = lastQuery();
    const days = (Date.now() - new Date(q.since as string).getTime()) / 86_400_000;
    expect(days).toBeGreaterThan(29); // start of the day 30 days ago, so a little over 30 days back
    expect(days).toBeLessThan(31.1);
    expect(q.until).toBe("");
    expect(q.include_refused).toBe(false);
  });

  it("sends the chosen filters to the server", async () => {
    render(<ChangeReportPage />);
    await screen.findByText(/Rule a/);
    fireEvent.change(screen.getByLabelText("audit.report.firewall"), { target: { value: "h2" } });
    await waitFor(() => expect(lastQuery().host_id).toBe("h2"));
    fireEvent.change(screen.getByLabelText("audit.report.user"), { target: { value: " bert " } });
    await waitFor(() => expect(lastQuery().actor).toBe("bert"));
    fireEvent.click(screen.getByLabelText("audit.report.includeRefused"));
    await waitFor(() => expect(lastQuery().include_refused).toBe(true));
    fireEvent.change(screen.getByLabelText("audit.report.until"), { target: { value: "2026-11-25" } });
    await waitFor(() => expect(String(lastQuery().until)).toMatch(/^2026-11-2[56]T/));
  });

  it("says when the list was cut and how many refused attempts are hidden", async () => {
    auditChanges = vi.fn(() => Promise.resolve(report({ truncated: true, max_operations: 5000, skipped: { not_a_change: 3, refused: 7 } })));
    render(<ChangeReportPage />);
    expect(await screen.findByText("audit.report.truncated")).toBeInTheDocument();
    expect(screen.getByText("audit.report.refusedHidden")).toBeInTheDocument();
  });

  it("names the rows of a batch of network changes instead of counting 'and N more' (1.46)", async () => {
    auditChanges = vi.fn(() => Promise.resolve(report({ total: 2, items: [op("a", { kind: "host", action: "apply", entities: 3, batch_rows: 3 }), op("b", { entities: 3 })] })));
    render(<ChangeReportPage />);
    await screen.findByText(/Rule a/);
    expect(screen.getAllByText(/audit\.batchRows/)).toHaveLength(1);
    expect(screen.getAllByText(/audit\.moreEntities/)).toHaveLength(1);       // only the ordinary operation keeps "and N more"
  });

  it("shows an empty state, not an empty table, when nothing changed", async () => {
    auditChanges = vi.fn(() => Promise.resolve(report({ total: 0, items: [] })));
    render(<ChangeReportPage />);
    expect(await screen.findByText("audit.report.empty")).toBeInTheDocument();
  });

  it("downloads the CSV with the same filters and reports a failure", async () => {
    HTMLAnchorElement.prototype.click = vi.fn();     // jsdom cannot navigate to a download
    URL.createObjectURL = vi.fn(() => "blob:x");
    URL.revokeObjectURL = vi.fn();
    render(<ChangeReportPage />);
    await screen.findByText(/Rule a/);
    fireEvent.change(screen.getByLabelText("audit.report.firewall"), { target: { value: "h1" } });
    await waitFor(() => expect(lastQuery().host_id).toBe("h1"));
    fireEvent.click(screen.getByRole("button", { name: /audit\.report\.csv/ }));
    await waitFor(() => expect(auditChangesCsv).toHaveBeenCalled());
    expect(auditChangesCsv.mock.calls[0][0]).toMatchObject({ host_id: "h1" });
    auditChangesCsv = vi.fn(() => Promise.reject(new Error("boom")));
    fireEvent.click(screen.getByRole("button", { name: /audit\.report\.csv/ }));
    expect(await screen.findByRole("alert")).toBeInTheDocument();
  });

  it("shows a server error instead of an endless loading text", async () => {
    auditChanges = vi.fn(() => Promise.reject(new Error("nope")));
    render(<ChangeReportPage />);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.queryByText("common.loading")).toBeNull();
  });

  it("asks for a date and does not query without one", async () => {
    render(<ChangeReportPage />);
    await screen.findByText(/Rule a/);
    const calls = auditChanges.mock.calls.length;
    fireEvent.change(screen.getByLabelText("audit.report.from"), { target: { value: "" } });
    expect(await screen.findByText("audit.report.needDate")).toBeInTheDocument();
    expect(auditChanges.mock.calls.length).toBe(calls);
    expect(screen.queryByText(/Rule a/)).toBeNull();
  });

  it("R-C C3: on a phone the operation is the title of the card and a long unbroken name wraps instead of pushing the page wide", async () => {
    setViewport(390);
    const long = 'Send - =HYPERLINK("http://example.com/very/long/unbroken/name/that/does/not/fit","x")';
    auditChanges = vi.fn(() => Promise.resolve(report({ items: [op("a", { entity_name: long })] })));
    render(<ChangeReportPage />);
    const name = await screen.findByText(new RegExp("HYPERLINK"));
    // the card title and every wrapper up to it may shrink and break anywhere (overflow-wrap: break-word would not lower the minimum width)
    expect(name.className).toContain("[overflow-wrap:anywhere]");
    const card = name.closest("li") as HTMLElement;
    const title = name.closest("div.min-w-0.flex-1 > div > div") as HTMLElement | null;
    expect(title?.className ?? "").toContain("[overflow-wrap:anywhere]");
    // the time is a detail line of the card, not a badge beside the title
    expect(card.querySelector("dl")?.textContent).toContain("audit.col.time");
    setViewport(1280);
  });

  it("RV38: a firewall name stays on one line (also on paper), only the count behind it may wrap", async () => {
    auditChanges = vi.fn(() => Promise.resolve(report({ items: [op("a", { hosts: [{ id: "h1", name: "test-fw-3" }] }), op("b", { hosts: [{ id: "h1", name: "test-fw-3" }, { id: "h2", name: "fw2" }] })] })));
    render(<ChangeReportPage />);
    const names = await screen.findAllByText("test-fw-3");
    expect(names).toHaveLength(2);
    for (const n of names) expect(n.className).toContain("whitespace-nowrap");
  });
});
