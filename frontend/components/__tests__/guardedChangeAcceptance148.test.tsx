import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Lab acceptance of 1.48: a firewall admitted by the self-test offers rules only (F1); after a start with basic protection
// "Keep" is said and offered in the dialog itself (F2); refusals read in one language (F7); no self-test where none can admit (F9).
const s = vi.hoisted(() => ({ state: "awaiting_keep", keep: vi.fn() }));
vi.mock("@/lib/api", () => ({
  api: {
    me: () => Promise.resolve({ authenticated: true, username: "x", role: "admin", permissions: ["guarded_change.read", "guarded_change.operate"] }),
    guardedChangeInterfaces: () => Promise.resolve({ supported: true, interfaces: [] }),
    getHostNetwork: () => Promise.reject(new Error("no right")),
    guardedChangeStartNotes: () => Promise.resolve({ notes: [] }),
    guardedChangeRollouts: () => Promise.resolve([]),
    guardedChangeOperations: () => Promise.resolve([{ id: "op1", host_name: "fw1", state: s.state, level: "basic", deadline_at: null,
      outcome: s.state === "done" ? "confirmed" : null, holds_lock: false }]),
    guardedChangeKeep: (id: string) => { s.keep(id); s.state = "done"; return Promise.resolve({}); },
    guardedChangeAbort: () => Promise.resolve({}),
  },
}));
vi.mock("@/lib/approval", async (orig) => ({ ...(await orig<typeof import("@/lib/approval")>()), useApprovalSummary: () => ({ requires: () => false }) }));

import { ChangeTab } from "@/components/guarded-change/ChangeTab";
import { CapabilityView } from "@/components/guarded-change/HostStatus";
import { StartedNotice } from "@/components/guarded-change/StartedNotice";
import { translateReasonParams, translateServerText } from "@/lib/i18n";
import { resetGuardedChangeSwitch, setGuardedChangeEnabled } from "@/lib/guardedChangeNav";

beforeEach(() => { s.state = "awaiting_keep"; s.keep.mockReset(); document.body.replaceChildren(); resetGuardedChangeSwitch(); setGuardedChangeEnabled(true); });

const PROTECTION = { plugin: "ready" as const, detail: null, plugin_version: "1", opnsense_version: "26.7.99", locked: false,
  default_profile_id: null, basic: { possible: true, blockers: [] }, full: { possible: false, blockers: [] } };

describe("a firewall admitted by the self-test", () => {
  it.each([[true, ["add", "set", "delete"]], [false, ["add", "set", "delete", "alias", "route"]]])("rules only: %s", (rulesOnly, kinds) => {
    render(<ChangeTab hostId="h1" profiles={[]} disabled={false} readOnlyProfiles onStarted={() => {}} onProfilesChanged={() => {}}
      protection={{ ...PROTECTION, rules_only: rulesOnly }} />);
    const select = screen.getByLabelText("guarded_change.ui.changeType") as HTMLSelectElement;
    expect(Array.from(select.querySelectorAll("option")).map(o => o.value)).toEqual(kinds);
    expect(!!screen.queryByText("guarded_change.ui.rulesOnly")).toBe(rulesOnly);
    expect(!!screen.queryByRole("button", { name: "guarded_change.pkgAdd" })).toBe(!rulesOnly);
  });

  it.each([["is not a tested version (tested: 26.7.10); a self-test can admit it", true],
           ["is not a tested version and a self-test cannot admit it: Guarded Change needs 26.7.9", false]])("self-test offered: %s", (reason, offered) => {
    render(<CapabilityView hostId="h1" ifaces={[]} readOnly={false} onRetest={() => {}}
      cap={{ reachable: true, supported: false, problems: [], info: { reasons: [`OPNsense 26.1 ${reason}`] } }} />);
    expect(!!screen.queryByText("guarded_change.selftestHint")).toBe(offered);
  });
});

describe("after a guarded start", () => {
  it("basic protection: Keep is offered in place and the result follows", async () => {
    render(<StartedNotice opId="op1" basic text="with tests" />);
    fireEvent.click(await screen.findByRole("button", { name: "guarded_change.basic.keep" }));
    await waitFor(() => expect(s.keep).toHaveBeenCalledWith("op1"));
    expect(await screen.findByText("guarded_change.result_.kept")).toBeTruthy();
  });

  it("basic protection before the firewall waits: says that Keep has to be pressed", () => {
    s.state = "applying";
    render(<StartedNotice opId="op1" basic text="with tests" />);
    expect(screen.getByRole("status").textContent).toContain("guarded_change.guarded.startedBasic");
  });

  it("with tests: nothing to press", () => {
    render(<StartedNotice opId="op1" basic={false} text="with tests" />);
    expect(screen.getByRole("status").textContent).toContain("with tests");
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("texts from the server in an English interface", () => {
  it("translates every one of several joined reasons", () => {
    const text = "Firewall für Guarded Change nicht geeignet: Plugin 1.0 kennt die Änderungsart route nicht (Plugin aktualisieren); "
      + "Plugin 1.0 kennt die Änderungsart alias nicht (Plugin aktualisieren)";
    expect(translateServerText("en", text)).toBe("Firewall not suitable for Guarded Change: Plugin 1.0 does not know the change type route (update the plugin); "
      + "Plugin 1.0 does not know the change type alias (update the plugin)");
  });

  it("names the field of an alias refusal", () => {
    expect(translateReasonParams("de", "ALIAS_NOT_AS_DEFINED", { field_label: "Source", alias: "A" })?.field_label).toBe("Quelle");
  });
});
