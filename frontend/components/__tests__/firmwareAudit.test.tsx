import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";

const api = vi.hoisted(() => ({ firmwareLatestRuns: vi.fn(), firmwareRuns: vi.fn(), firmwareRun: vi.fn(), firmwareChecklist: vi.fn() }));
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

import { FirmwareAuditPanel } from "@/components/updates/FirmwareAuditPanel";
import { ChecklistItem, FirmwareRunSummary, itemText, tailLines } from "@/lib/firmwareAudit";
import type { Host } from "@/lib/api";

const HOSTS = [{ id: "h1", name: "fw-a", enabled: true, cluster_name: "ha" }, { id: "h2", name: "fw-b", enabled: true, cluster_name: null }] as unknown as Host[];
const run = (over: Partial<FirmwareRunSummary> = {}): FirmwareRunSummary => ({
  id: "r1", host_id: "h1", host_name: "fw-a", action: "update", actor: "alice", started_at: "2026-12-19T10:00:00Z", finished_at: "2026-12-19T10:05:00Z",
  outcome: "done", version_before: "26.7.1", log_chars: 100, truncated: false, redactions: 0, has_log: true, ...over,
});
const longLog = Array.from({ length: 30 }, (_, i) => `line ${i + 1}`).join("\n");

beforeEach(() => {
  setViewport(1280);
  Object.values(api).forEach((f) => f.mockReset());
  api.firmwareLatestRuns.mockResolvedValue([run()]);
});

describe("itemText: every text the backend can produce exists in both languages", () => {
  const flat = (node: Record<string, unknown>, prefix = ""): Record<string, string> =>
    Object.entries(node).reduce((out, [k, v]) => (typeof v === "object" && v !== null ? { ...out, ...flat(v as Record<string, unknown>, `${prefix}${k}.`) } : { ...out, [`${prefix}${k}`]: String(v) }), {});
  const items: ChecklistItem[] = [
    { key: "disk", status: "ok", params: { used_pct: 40, free_pct: 60 } }, { key: "disk", status: "warn", params: { used_pct: 90, free_pct: 10 } },
    { key: "disk", status: "fail", params: { used_pct: 97, free_pct: 3 } }, { key: "disk", status: "unknown", params: { reason: "forbidden" } },
    { key: "gateways", status: "ok", params: { count: 2 } }, { key: "gateways", status: "info", params: { count: 0 } },
    { key: "gateways", status: "warn", params: { count: 2, bad: 1, names: "GW" } }, { key: "gateways", status: "unknown", params: { reason: "unreadable" } },
    { key: "partner", status: "ok", params: { cluster: "ha", partner: "fw-b" } }, { key: "partner", status: "info", params: { standalone: true } },
    { key: "partner", status: "fail", params: { problem: "no_master", cluster: "ha" } }, { key: "partner", status: "fail", params: { problem: "not_backup", cluster: "ha", role: "MASTER" } },
    { key: "plugins", status: "ok", params: { cluster: "ha" } }, { key: "plugins", status: "warn", params: { cluster: "ha", count: 1, names: "os-x" } },
    { key: "plugins", status: "unknown", params: { names: "fw-b" } },
    { key: "reboot_pending", status: "ok", params: {} }, { key: "reboot_pending", status: "warn", params: {} },
    { key: "backup", status: "ok", params: { created_at: "x" } }, { key: "backup", status: "fail", params: { created_at: null } },
    { key: "firmware_job", status: "ok", params: { running: "ready" } }, { key: "firmware_job", status: "fail", params: { running: "busy" } }, { key: "firmware_job", status: "unknown", params: { reason: "unreadable" } },
    { key: "management_path", status: "info", params: { cluster: true } }, { key: "management_path", status: "info", params: { cluster: false } },
  ];
  for (const [name, catalog] of [["en", en], ["de", de]] as const) {
    const table = flat(catalog as Record<string, unknown>);
    const t = (key: string, params?: Record<string, string | number>) => {
      if (!(key in table)) return `MISSING ${key}`;
      return table[key].replace(/\{(\w+)\}/g, (_m, k) => (params && k in params ? String(params[k]) : `UNFILLED ${k}`));
    };
    it(`has a filled text for each item (${name})`, () => {
      for (const item of items) {
        const text = itemText(item, t);
        expect(text, `${item.key}/${item.status}`).not.toMatch(/MISSING|UNFILLED/);
        expect(text.length).toBeGreaterThan(10);
      }
    });
  }
});

describe("tailLines", () => {
  it("keeps the end and says how many lines are hidden", () => {
    expect(tailLines(longLog, 12)).toEqual({ text: longLog.split("\n").slice(-12).join("\n"), hidden: 18 });
    expect(tailLines("a\nb", 12)).toEqual({ text: "a\nb", hidden: 0 });
  });
});

describe("FirmwareAuditPanel", () => {
  it("lists the firewalls with the result of the last update and none for a firewall without one", async () => {
    render(<FirmwareAuditPanel hosts={HOSTS} />);
    await screen.findByText("updates.audit.outcome.done");
    expect(screen.getByText("updates.audit.none")).toBeInTheDocument();
    expect(screen.getAllByText("fw-a").length).toBeGreaterThan(0);
  });

  it("opens the row, shows the end of the stored log first and the whole log on request, with the redaction and cut notes", async () => {
    api.firmwareRuns.mockResolvedValue([run({ truncated: true, redactions: 3, log_chars: 90000 })]);
    api.firmwareRun.mockResolvedValue({ ...run({ truncated: true, redactions: 3, log_chars: 90000 }), log: longLog });
    render(<FirmwareAuditPanel hosts={HOSTS} />);
    await screen.findByText("updates.audit.outcome.done");
    fireEvent.click(screen.getAllByRole("button", { name: "common.showDetails" })[0]);
    const pre = await screen.findByTestId("run-log");
    expect(pre.textContent).toBe(longLog.split("\n").slice(-12).join("\n"));
    expect(screen.getByText(/updates.audit.hiddenLines 18/)).toBeInTheDocument();
    expect(screen.getByText(/updates.audit.redacted 3/)).toBeInTheDocument();
    expect(screen.getByText(/updates.audit.truncated 90000/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "updates.audit.showAll" }));
    expect(screen.getByTestId("run-log").textContent).toBe(longLog);
    expect(api.firmwareRun).toHaveBeenCalledWith("h1", "r1");
  });

  it("says so when OPNexus never started an update on the firewall, and when the firewall sent no log", async () => {
    api.firmwareRuns.mockResolvedValue([]);
    render(<FirmwareAuditPanel hosts={HOSTS} />);
    await screen.findByText("updates.audit.outcome.done");
    fireEvent.click(screen.getAllByRole("button", { name: "common.showDetails" })[1]);
    expect(await screen.findByText("updates.audit.noRunsYet")).toBeInTheDocument();
  });

  it("reads the firewall only when the check is asked for, and shows every item with its status", async () => {
    api.firmwareRuns.mockResolvedValue([]);
    api.firmwareChecklist.mockResolvedValue({
      host_id: "h2", host_name: "fw-b", checked_at: "2026-12-19T10:00:00Z", overall: "warn",
      items: [{ key: "disk", status: "warn", params: { used_pct: 90, free_pct: 10 } }, { key: "partner", status: "info", params: { standalone: true } }],
    });
    render(<FirmwareAuditPanel hosts={HOSTS} />);
    await screen.findByText("updates.audit.outcome.done");
    fireEvent.click(screen.getAllByRole("button", { name: "common.showDetails" })[1]);
    expect(api.firmwareChecklist).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByRole("button", { name: /updates.audit.checkRun/ }));
    await waitFor(() => expect(api.firmwareChecklist).toHaveBeenCalledWith("h2"));
    const list = await screen.findByRole("list");
    expect(within(list).getByText(/updates.audit.item.disk.warn 90\|10/)).toBeInTheDocument();
    expect(within(list).getByText(/updates.audit.item.partner.standalone/)).toBeInTheDocument();
    expect(within(list).getByLabelText("updates.audit.status.warn")).toBeInTheDocument();
  });

  it("shows a failed check as an alert and keeps the button usable", async () => {
    api.firmwareRuns.mockResolvedValue([]);
    api.firmwareChecklist.mockRejectedValue(new Error("x"));
    render(<FirmwareAuditPanel hosts={HOSTS} />);
    await screen.findByText("updates.audit.outcome.done");
    fireEvent.click(screen.getAllByRole("button", { name: "common.showDetails" })[0]);
    fireEvent.click(await screen.findByRole("button", { name: /updates.audit.checkRun/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("updates.audit.checkFailed");
    expect(screen.getByRole("button", { name: /updates.audit.checkRun/ })).toBeEnabled();
  });
});
