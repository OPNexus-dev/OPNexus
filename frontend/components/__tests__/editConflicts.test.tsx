import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

let setVariables: Mock<(...args: unknown[]) => unknown>;
let updateWindow: Mock<(...args: unknown[]) => unknown>;
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    api: {
      getHostVariables: () => Promise.resolve({ version: "v1", variables: [{ name: "LAN_NET", value: "192.168.1.0/24", used_by: [], missing: false, role: false }] }),
      getHostInterfaces: () => Promise.resolve([]),
      setHostVariables: (...a: unknown[]) => setVariables(...a),
      updateMaintenanceWindow: (...a: unknown[]) => updateWindow(...a),
      createMaintenanceWindow: () => Promise.resolve({}),
    },
  };
});
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }), forgetPermissions: () => {} }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { ApiError } from "@/lib/api";
import { HostVariables } from "@/components/HostVariables";
import { MaintenanceWindowEditor } from "@/components/MaintenanceWindowEditor";
import type { Host, MaintenanceWindow } from "@/lib/api";

const windowItem = {
  id: "w1", name: "Night", timezone: "Europe/Berlin", recurrence: "weekly", weekdays: [6], month_mode: "nth_weekday", month_nth: 1, month_weekday: 0, month_day: 1,
  start_time: "02:00", duration_minutes: 120, start_cutoff_minutes: 30, enabled: true, version: "w-v1",
  created_by: "x", created_at: "", open_now: false, next: [], exceptions: [], used_by: [],
} as unknown as MaintenanceWindow;

beforeEach(() => {
  setVariables = vi.fn(() => Promise.resolve({ version: "v2", variables: [{ name: "LAN_NET", value: "10.0.0.0/8", used_by: [], missing: false, role: false }] }));
  updateWindow = vi.fn(() => Promise.resolve({ ...windowItem, version: "w-v2" }));
});

describe("Editors send the version they were filled from (R23)", () => {
  it("host variables: the version goes with the save and the next save uses the new one", async () => {
    render(<HostVariables host={{ id: "h1", name: "fw" } as Host} />);
    const value = await screen.findByDisplayValue("192.168.1.0/24");
    fireEvent.change(value, { target: { value: "10.0.0.0/8" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" })[0]);
    await waitFor(() => expect(setVariables).toHaveBeenCalledTimes(1));
    expect(setVariables.mock.calls[0][2]).toBe("v1");
    fireEvent.change(screen.getByDisplayValue("10.0.0.0/8"), { target: { value: "172.16.0.0/12" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" })[0]);
    await waitFor(() => expect(setVariables).toHaveBeenCalledTimes(2));
    expect(setVariables.mock.calls[1][2]).toBe("v2");
  });

  it("host variables: a refusal because someone else saved first is shown and nothing is lost", async () => {
    setVariables = vi.fn(() => Promise.reject(new ApiError(409, "changed", "EINTRAG_WURDE_INZWISCHEN_GEAENDERT_NEU_LADEN_UND_AENDERUNGEN_B5A5CE87")));
    render(<HostVariables host={{ id: "h1", name: "fw" } as Host} />);
    fireEvent.change(await screen.findByDisplayValue("192.168.1.0/24"), { target: { value: "10.0.0.0/8" } });
    fireEvent.click(screen.getAllByRole("button", { name: "common.save" })[0]);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.getByDisplayValue("10.0.0.0/8")).toBeInTheDocument();      // what was typed stays
  });

  it("maintenance window: an update carries the version it was filled from", async () => {
    const onSaved = vi.fn();
    const { unmount } = render(<MaintenanceWindowEditor window={windowItem} onClose={() => {}} onSaved={onSaved} />);
    fireEvent.change(screen.getByDisplayValue("Night"), { target: { value: "Night 2" } });
    fireEvent.click(screen.getByRole("button", { name: "rollouts.plan.save" }));
    await waitFor(() => expect(updateWindow).toHaveBeenCalledTimes(1));
    expect(updateWindow.mock.calls[0][1]).toMatchObject({ name: "Night 2", expected_version: "w-v1" });
    unmount();
  });
});
