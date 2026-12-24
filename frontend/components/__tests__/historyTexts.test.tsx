import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { englishLanguage } from "@/test/language";

// U1 (1.47): texts of the server in the history, the backup diff and the restore dialog read in the language of the page (an English page showed
// "Regel angelegt", "älter / neuer" and "WebGUI https:unbekannt").
const mocks = vi.hoisted(() => ({ history: vi.fn(), diff: vi.fn(), restore: vi.fn() }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { getRuleHistory: (...a: unknown[]) => mocks.history(...a), getBackupDiff: (...a: unknown[]) => mocks.diff(...a), previewRestore: (...a: unknown[]) => mocks.restore(...a) } };
});
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => englishLanguage() }));

import { BackupDiffModal } from "@/components/BackupDiffModal";
import { RestoreWizard } from "@/components/RestoreWizard";
import { RuleHistoryModal } from "@/components/RuleHistoryModal";

beforeEach(() => Object.values(mocks).forEach((m) => m.mockReset()));

describe("the history of a rule", () => {
  it("writes the note of a saved revision in English", async () => {
    mocks.history.mockResolvedValue({ watching_since: null, events: [
      { source: "revision", at: "2026-12-20T10:00:00Z", kind: "revision", origin: "opnexus", actor: null, note: "Regel angelegt", changes: [], message: null },
      { source: "revision", at: "2026-12-20T10:05:00Z", kind: "revision", origin: "opnexus", actor: null, note: "Entwurf gespeichert", changes: [], message: null },
    ] });
    render(<RuleHistoryModal title="u1 rule" targets={[{ hostId: "h1", hostName: "fw1", uuid: "u" }]} onClose={() => {}} />);
    expect(await screen.findByText("Rule created")).toBeInTheDocument();
    expect(screen.getByText("Draft saved")).toBeInTheDocument();
    expect(screen.queryByText("Regel angelegt")).not.toBeInTheDocument();
  });
});

describe("the comparison of two backups", () => {
  it("names the two sides in the language of the page", async () => {
    mocks.diff.mockResolvedValue({ identical: false, added: 1, removed: 1, truncated: false, lines: ["--- old", "+++ new", "@@ -1,2 +1,2 @@", "-a", "+b"] });
    render(<BackupDiffModal hostId="h1" older="a" newer="b" onClose={() => {}} />);
    expect(await screen.findByText("--- older")).toBeInTheDocument();
    expect(screen.getByText("+++ newer")).toBeInTheDocument();
  });
});

describe("the restore dialog", () => {
  const manifest = { hostname: "fw1", domain: "unbekannt", webgui_protocol: "https", webgui_port: "unbekannt", interfaces: [{ name: "lan", if: "unbekannt" }], hasync_enabled: false, synchronize_to_ip: null, secret_fields_redacted: 3 };
  it("does not show the German word for what the file does not hold", async () => {
    mocks.restore.mockResolvedValue({ id: "o1", host_id: "h1", host_name: "fw1", actor: "a", backup_id: "b", status: "preview", created_at: "", expires_at: "", manifest, warnings: [], handed_off_at: null, confirmed_at: null, cancelled_at: null, message: null });
    const { container } = render(<RestoreWizard hostId="h1" hostName="fw1" backupId="b" onClose={() => {}} onChanged={() => {}} />);
    await waitFor(() => expect(container.textContent).toContain("WebGUI"));
    expect(container.textContent).not.toContain("unbekannt");
    expect(container.textContent).toContain("https");
    expect(container.textContent).toContain("lan (unknown)");
  });
  it("shows unknown for null values of a manifest (since 1.47.0 the server sends null)", async () => {
    const empty = { ...manifest, hostname: null, domain: null, webgui_protocol: null, webgui_port: null, interfaces: [{ name: "lan", if: null }] };
    mocks.restore.mockResolvedValue({ id: "o2", host_id: "h1", host_name: "fw1", actor: "a", backup_id: "b", status: "preview", created_at: "", expires_at: "", manifest: empty, warnings: [], handed_off_at: null, confirmed_at: null, cancelled_at: null, message: null });
    const { container } = render(<RestoreWizard hostId="h1" hostName="fw1" backupId="b" onClose={() => {}} onChanged={() => {}} />);
    await waitFor(() => expect(container.textContent).toContain("WebGUI"));
    expect(container.textContent).toContain("lan (unknown)");
    expect(container.textContent).not.toContain("null");
  });
});
