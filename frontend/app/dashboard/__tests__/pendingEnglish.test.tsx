import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const host = { id: "h1", name: "fw1", status: "online", carp_status: null, cluster_name: null, gateways: null, api_rights_missing: null };
// What the server sends for the open actions: the German source text (a CARP window computes it, the operation label comes from
// OPERATION_LABELS, the failure text is stored with the window).
// the server sends the time as an ISO 8601 value (F-L1), not as a date in its own format
const REVERT_AT = "2026-12-17T22:14:00+00:00";
const pending = [
  { kind: "carp_auto_revert", status: "active", entity_name: "CARP-Wartungsmodus", host_name: "fw1", message: `Automatischer Rückschalt-Zeitpunkt: ${REVERT_AT}`, created_at: "2026-12-17T21:44:00Z", link: "/hosts/h1" },
  { kind: "carp_auto_revert", status: "revert_failed", entity_name: "CARP-Wartungsmodus", host_name: "fw2", message: "Automatischer Rückschalt-Versuch fehlgeschlagen: Timeout", created_at: "2026-12-17T21:44:00Z", link: "/hosts/h2" },
  { kind: "host_operation", status: "submitted", entity_name: "Neustart", host_name: "fw1", message: "", created_at: "2026-12-17T21:44:00Z", link: "/hosts/h1" },
];

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = new Proxy({} as Record<string, unknown>, {
    get: (_t, key: string) => {
      if (key === "me") return () => Promise.resolve({ authenticated: true, role: "admin" });
      if (key === "dashboard") return () => Promise.resolve({ hosts: [host], pending_actions: pending, recent_activity: [] });
      if (key === "settings") return () => Promise.resolve({ setup_done: true });
      return () => Promise.resolve([]);
    },
  });
  return { ...actual, api };
});
vi.mock("@/components/LanguageProvider", async () => {
  const { translateServerText } = await vi.importActual<typeof import("@/lib/i18n")>("@/lib/i18n");
  return {
    useLanguage: () => ({
      language: "en", locale: "en-GB", setLanguage: () => {},
      t: (key: string) => key, tn: (key: string) => key,
      ts: (s: string) => translateServerText("en", s),
      errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
    }),
  };
});

import DashboardPage from "../page";
import { whenText } from "@/lib/alarms";

describe("open actions on the dashboard in the English interface (F-K2)", () => {
  it("shows the title, the revert time, the failure text and the operation name in English", async () => {
    render(<DashboardPage />);
    // the time is written for the reader (language and time zone), never as the server's German "17.12. 22:14" (F-L1)
    await screen.findByText(`Automatic switch-back time: ${whenText(REVERT_AT, "en-GB")}`);
    expect(screen.queryByText(/2026-12-17T|17\.12\./)).toBeNull();
    expect(screen.getAllByText("CARP maintenance mode")).toHaveLength(2);
    expect(screen.getByText("Automatic switch-back attempt failed: Timeout")).toBeInTheDocument();
    expect(screen.getByText("Restart")).toBeInTheDocument();
    expect(screen.queryByText(/Wartungsmodus|Rückschalt|Neustart/)).toBeNull();
  });
});
