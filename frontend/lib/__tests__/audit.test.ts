import { describe, expect, it } from "vitest";
import { AUDIT_KINDS, activityStatusLabel, auditEntityLabel, auditLabel, auditTone, humanizeId, sinceFor } from "@/lib/audit";
import { translate, type Language } from "@/lib/i18n";

describe("auditTone", () => {
  it("marks failures red, in-progress states orange, success green", () => {
    for (const s of ["error", "revert_failed", "denied", "rejected"]) expect(auditTone(s)).toBe("danger");
    for (const s of ["pending", "starting", "submitted", "interrupted", "unknown"]) expect(auditTone(s)).toBe("warning");
    // R1-5: an action turned away by a rule (permission missing, HA receiver) is amber like "waiting for approval", not the red of a rejection
    for (const s of ["refused", "awaiting_approval"]) expect(auditTone(s)).toBe("warning");
    expect(auditTone("success")).toBe("success");
    for (const s of ["reverted", "removed", "acknowledged"]) expect(auditTone(s)).toBe("info");
    for (const s of ["requested", "accepted", "whatever"]) expect(auditTone(s)).toBe("neutral");
  });
});

describe("sinceFor", () => {
  const now = new Date("2026-11-26T12:00:00Z");
  it("returns the start of the range", () => {
    expect(sinceFor("24h", now)).toBe("2026-11-25T12:00:00.000Z");
    expect(sinceFor("7d", now)).toBe("2026-11-19T12:00:00.000Z");
    expect(sinceFor("30d", now)).toBe("2026-10-27T12:00:00.000Z");
  });
  it("returns nothing for no range or an unknown one", () => {
    expect(sinceFor("", now)).toBe("");
    expect(sinceFor("1y", now)).toBe("");
  });
});

// What the backend writes into audit_events (kind / action / status), found with `git grep -nE 'audit_service\.(persist|make_event)|audit_personal_view'` in backend/app.
// A value added there needs its text in de.json and en.json (audit.kind / audit.action / audit.status); the list below is the check.
const KINDS = ["network", "network_batch", "dns", "dhcp", "approval", "approval_settings", "rollout", "settings", "config", "ha", "diagnostic", "restore", "snapshot", "host_operation",
  "carp_auto_revert", "policy_hierarchy", "maintenance_window", "group", "api_token", "rule", "rule_cleanup", "rule_lifecycle", "rule_order", "alias", "port_forward", "one_to_one", "outbound_nat",
  "host", "user", "role", "auth", "backup", "ipsec_tunnel", "openvpn_instance", "wireguard_tunnel", "certificate", "acme", "notification", "gui_access", "system", "blueprint", "blueprint_run"];
const ACTIONS = ["batch.execute", "csv.export", "isc.view", "leases.view", "accounts.view", "addresses.search", "addresses.lease_search", "addresses.free", "migration.view", "migration.batch", "localdata.view",
  "snapshot.del", "diag.dns", "diag.dns_core_probe", "diag.ping", "diag.portprobe", "diag.traceroute", "activate", "deactivate", "approve", "reject", "required", "withdraw", "auto_start", "pause", "resume", "skip_host",
  "finish", "wave", "host", "cluster_gate", "resume_gate", "preflight", "waiting_window", "window_open", "promote", "import", "expire", "state_change", "system_settings", "gateway_alert_on",
  "gateway_alert_off", "alarm_ack", "alarm_unack", "alarm_mute", "alarm_unmute", "baseline_set", "baseline_off", "carp_auto_revert", "exception_skip", "exception_move", "create", "edit", "delete", "preview", "confirm", "revert", "restore", "cancel", "handoff", "carp_enter", "carp_leave",
  "start", "settings", "move", "reassert-ordering", "ticket", "redeem", "end", "ha_sync.restart", "lease.delete", "apply", "approval_requested"];
const STATUSES = ["requested", "accepted", "rejected", "denied", "interrupted", "success", "pending", "error", "reverted", "revert_failed", "removed", "submitted", "acknowledged", "starting", "unknown",
  "applied", "started", "unverified", "apply_uncertain", "apply_failed", "aborted", "rolled_back", "partial", "ok", "completed", "failed", "succeeded", "done", "confirmed", "verified", "cancelled",
  "saved", "skipped", "refused", "expired", "active", "open", "draft", "preview", "handed_off", "reverting", "running", "queued", "paused", "preflight", "resuming", "soaking", "gate", "waiting",
  "waiting_window", "wave_running", "awaiting_approval", "awaiting_confirm"];
// The change of a network object: `<kind>.<add|set|del>` for every kind the change dialog knows (network.kinds).
const NETWORK_KINDS = ["vlan", "vip", "gateway", "route", "interface", "dns_host", "dhcp_host", "kea_subnet", "kea_reservation", "dns_host_alias", "dhcp_range", "kea_option", "dnsmasq_tag", "kea_settings", "kea_ctrl_agent", "kea_ddns", "kea_subnet_ddns", "unbound_settings", "dhcrelay_relay", "dhcrelay_dest"];

describe.each<Language>(["de", "en"])("audit texts (%s)", (language) => {
  const t = (key: string, params?: Record<string, string | number>) => translate(language, key, params);
  // the catalog itself, not the readable fallback of auditLabel (which would make every id pass)
  const own = (ns: string, id: string) => [`audit.${ns}.${id}`, `audit.${ns}.${id}.self`].some((key) => t(key) !== key);
  it("every kind, action and status the backend writes has a text of its own", () => {
    for (const kind of KINDS) expect(own("kind", kind), `kind ${kind}`).toBe(true);
    for (const action of ACTIONS) expect(own("action", action), `action ${action}`).toBe(true);
    for (const status of STATUSES) expect(own("status", status), `status ${status}`).toBe(true);
  });
  it("names the actions the middleware writes from the path of a request (they were shown raw: fleet.view, api-keys, revoke, advance) and the result `advanced`", () => {
    for (const action of ["fleet.view", "list.view", "api_keys.view", "api-keys", "revoke", "advance", "batch", "login", "dns", "variables"]) {
      expect(own("action", action), `action ${action}`).toBe(true);
      expect(auditLabel(t, "action", action), action).not.toMatch(/[._]/);
    }
    expect(own("status", "advanced")).toBe(true);
    // an action word that is also the start of dotted ones keeps both texts
    expect(auditLabel(t, "action", "batch")).not.toBe(auditLabel(t, "action", "batch.execute"));
  });
  it("gives an id nobody wrote a text for readable words, never the raw id", () => {
    expect(auditLabel(t, "action", "some-new.thing_done")).toBe("Some new thing done");
    expect(auditLabel(t, "status", "half_done")).toBe("Half done");
    expect(auditLabel(t, "kind", "ids_widget")).toBe("Ids widget");
    expect(humanizeId("fleet.view")).toBe("Fleet view");
    expect(humanizeId("---")).toBe("---");
  });
  it("tells a saved network batch (not applied) from another saved event (P-2: one key was in the catalog twice)", () => {
    expect(auditLabel(t, "status", "saved", "network_batch")).toBe(t("audit.statusByKind.network_batch.saved"));
    expect(auditLabel(t, "status", "saved", "network_batch")).not.toBe(auditLabel(t, "status", "saved", "maintenance_window"));
    expect(auditLabel(t, "status", "saved", "maintenance_window")).toBe(auditLabel(t, "status", "saved"));
    expect(auditLabel(t, "status", "applied", "network_batch")).toBe(auditLabel(t, "status", "applied"));
  });
  it("shows the raw name of an object the audit keeps (1.45 rc2, F-F): the kind of an unnamed object and the Kea service as translated names, any other name untouched", () => {
    expect(auditEntityLabel(t, "kea_settings")).toBe(t("network.kinds.kea_settings"));
    expect(auditEntityLabel(t, "kea_settings")).not.toContain("kea_settings");
    expect(auditEntityLabel(t, "kea-dhcp")).toBe("Kea");
    expect(auditEntityLabel(t, "Rule A")).toBe("Rule A");
    expect(auditEntityLabel(t, "vlan")).toBe("vlan");               // a name a person chose is not read as a kind
    expect(auditEntityLabel(t, "192.0.2.1")).toBe("192.0.2.1");
    expect(auditEntityLabel(t, null)).toBeNull();
  });
  it("says 'completed automatically' for a CARP handover that OPNexus confirmed itself, and keeps every other label (F-I5)", () => {
    const manual = { status: "acknowledged", kind: "host" };
    expect(activityStatusLabel(t, { ...manual, automatic: true })).toBe(t("audit.status.acknowledgedAuto"));
    expect(activityStatusLabel(t, { ...manual, automatic: true })).not.toBe(activityStatusLabel(t, manual));
    expect(activityStatusLabel(t, manual)).toBe(t("audit.status.acknowledged"));
    expect(activityStatusLabel(t, { ...manual, automatic: false })).toBe(t("audit.status.acknowledged"));
    expect(activityStatusLabel(t, { status: "success", kind: "host", automatic: true })).toBe(t("audit.status.success"));
    expect(activityStatusLabel(t, { status: "saved", kind: "network_batch" })).toBe(t("audit.statusByKind.network_batch.saved"));
  });
  it("names the sync of the Kea configuration to the partner as such", () => {
    expect(auditLabel(t, "action", "ha_sync.restart")).not.toBe(auditLabel(t, "action", "restart"));
  });
  it("names a change of every network kind by verb and kind, without a key per kind", () => {
    for (const kind of NETWORK_KINDS) for (const verb of ["add", "set", "del"]) {
      const text = auditLabel(t, "action", `${kind}.${verb}`);
      expect(text, `${kind}.${verb}`).not.toBe(humanizeId(`${kind}.${verb}`));
      expect(text).toContain(t(`network.kinds.${kind}`));
    }
  });
  it("reads an unknown value as words, also an unknown kind with a known verb", () => {
    expect(auditLabel(t, "kind", "nothing_like_it")).toBe("Nothing like it");
    expect(auditLabel(t, "action", "nothing.set")).toBe("Nothing set");
    expect(auditLabel(t, "action", "dns_host.nothing")).toBe("Dns host nothing");
  });
  it("calls the DHCP kind address data, not leases, since exports and searches are recorded under it", () => {
    expect(auditLabel(t, "kind", "dhcp")).toMatch(language === "de" ? /Adressdaten/ : /address data/);
  });
});

describe.each<Language>(["de", "en"])("the audit filter (%s)", (language) => {
  it("offers the batch kind, and every kind it offers has a text", () => {
    expect(AUDIT_KINDS).toContain("network_batch");
    for (const kind of AUDIT_KINDS) expect(translate(language, `audit.kind.${kind}`), kind).not.toBe(`audit.kind.${kind}`);
  });
});

describe("auditTone of the states of a network change", () => {
  it("is green for an applied change, orange when it is not confirmed, red when it stopped", () => {
    expect(auditTone("applied")).toBe("success");
    for (const s of ["unverified", "apply_uncertain", "partial"]) expect(auditTone(s)).toBe("warning");
    for (const s of ["aborted", "failed", "apply_failed"]) expect(auditTone(s)).toBe("danger");
  });
});
