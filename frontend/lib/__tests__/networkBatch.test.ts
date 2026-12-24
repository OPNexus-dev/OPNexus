import { describe, expect, it } from "vitest";
import {
  BATCH_KINDS,
  BATCH_MAX_ITEMS,
  BatchPreview,
  batchParams,
  batchRef,
  batchTooBig,
  canApplyBatch,
  groupWhere,
  rowErrorText,
  rowNumber,
  rowSummary,
  shownRiskCodes,
  throttleWait,
} from "@/lib/networkBatch";
import { changeSections, isNetwork } from "@/lib/approvalView";
import { translateReasonParams } from "@/lib/i18n";

// The text of a key plus its parameters, so a test sees which values went into a sentence; an unknown key comes back as it is.
const t = (key: string, params?: Record<string, string>) => (params ? `${key} ${Object.values(params).join("|")}` : key);
const known = (known: string[]) => (key: string, params?: Record<string, string>) => (known.includes(key) ? `<${key}:${Object.values(params ?? {}).join("|")}>` : key);

const plan = (over: Partial<BatchPreview> = {}): BatchPreview => ({
  token: "a".repeat(64), can_execute: true, requires_acknowledgement: false, host_id: "h1", host_name: "host-a.example.test", management_device: null,
  rows: [], risks: [], warnings: [], blocks: [], services: ["unbound"], ha: {}, counts: { rows: 1, new: 1, change: 0, same: 0, error: 0, writes: 1 }, revisions_max: 2, budget_s: 270, ...over,
});

describe("batch limits", () => {
  it("knows the same limit and the same eight kinds as the server", () => {
    expect(BATCH_MAX_ITEMS).toBe(100);
    expect([...BATCH_KINDS].sort()).toEqual(["dhcp_host", "dhcp_range", "dns_dot", "dns_forward", "dns_host", "dnsmasq_settings", "kea_ctrl_agent", "kea_option", "kea_peer", "kea_reservation", "kea_settings", "kea_subnet", "unbound_settings"]);
    expect(BATCH_KINDS).not.toContain("vlan");
  });

  it("refuses an empty batch and one over 100 rows before any request, and lets exactly 100 through", () => {
    const row = { kind: "dns_host" as const, action: "add" as const, fields: {} };
    expect(batchTooBig([])).toBe("empty");
    expect(batchTooBig(Array(100).fill(row))).toBeNull();
    expect(batchTooBig(Array(101).fill(row))).toBe("too_many");
  });

  it("writes a reference to an earlier row the way the server reads it, and counts rows from 1 for people", () => {
    expect(batchRef(0)).toBe("$ref:0");
    expect(rowNumber(0)).toBe(1);
  });
});

describe("what a batch shows", () => {
  it("lists every risk code once, in the order the server named them (this is what the server wants back)", () => {
    expect(shownRiskCodes(plan({ risks: [{ code: "hostname_dns", params: {}, rows: [0] }, { code: "batch_del_not_restorable", params: {}, rows: [1] }, { code: "hostname_dns", params: {}, rows: [2] }] })))
      .toEqual(["hostname_dns", "batch_del_not_restorable"]);
    expect(shownRiskCodes(plan())).toEqual([]);
  });

  it("fills the parameters a code does not carry with a dash and writes a service like its name", () => {
    const names = (key: string) => (key === "network.service.kea" ? "Kea" : key);
    expect(batchParams(names, { params: { ip: "192.0.2.50" } })).toMatchObject({ ip: "192.0.2.50", mac: "–", subnet: "–" });
    expect(batchParams(names, { params: { service: "kea" } }).service).toBe("Kea");
    expect(batchParams(names, { params: { service: "other" } }).service).toBe("other");
  });

  it("says where a finding applies: rows counted from 1, a cut list, or the whole batch", () => {
    expect(groupWhere(t, { rows: [] })).toBe("network.batch.noRows");
    expect(groupWhere(t, { rows: [1, 4] })).toBe("network.batch.rows 2, 5|2");   // the count goes along: the text says "row" or "rows"
    expect(groupWhere(t, { rows: Array.from({ length: 12 }, (_, i) => i) })).toBe("network.batch.rows 1, 2, 3, 4, 5, 6, 7, 8 …|12");
  });

  it("explains a row's error with the single change's own text, or its own for a dependent row, or says it does not know the code", () => {
    const tr = known(["errors.KEA_IP_OUTSIDE_SUBNET", "network.batch.refTargetError", "network.batch.unknownError"]);
    expect(rowErrorText(tr, { code: "KEA_IP_OUTSIDE_SUBNET", params: { ip: "10.9.9.9" } })).toBe("<errors.KEA_IP_OUTSIDE_SUBNET:10.9.9.9>");
    expect(rowErrorText(tr, { code: "ref_target_error", params: { index: "0" } })).toBe("<network.batch.refTargetError:1>");
    expect(rowErrorText(tr, { code: "SOMETHING_NEW", params: {} })).toBe("<network.batch.unknownError:SOMETHING_NEW>");
  });

  it("summarises a row by its changed fields, a delete by what it removes, a reference by the name the server gave it", () => {
    const field = (f: string) => f;
    expect(rowSummary({ action: "add", changes: [{ field: "hostname", before: null, after: "host-a" }, { field: "server", before: null, after: "192.0.2.10" }], labels: {}, ref: null }, field)).toBe("hostname=host-a, server=192.0.2.10");
    expect(rowSummary({ action: "del", changes: [{ field: "hostname", before: "host-b", after: null }], labels: {}, ref: null }, field)).toBe("hostname=host-b");
    // a checkbox reads Yes/No (RV12), a number that happens to be 1 stays
    const flag = (f: string, v: string) => (f === "enabled" ? (v === "1" ? "Yes" : "No") : null);
    expect(rowSummary({ action: "add", changes: [{ field: "enabled", before: null, after: "0" }, { field: "ttl", before: null, after: "1" }], labels: {}, ref: null }, field, "–", flag)).toBe("enabled=No, ttl=1");
    expect(rowSummary({ action: "set", changes: [{ field: "subnet", before: "s1", after: "s2" }], labels: { subnet: { s2: "192.0.2.0/24" } }, ref: null }, field)).toBe("subnet=192.0.2.0/24");
    expect(rowSummary({ action: "add", changes: [], labels: {}, ref: null }, field)).toBe("");
  });
});

describe("the apply button", () => {
  const ok = { busy: false, acknowledged: false, typedHost: "", hostName: "host-a.example.test" };

  it("is on for a batch without risks, and off while busy, without a token, or when the server says it cannot run", () => {
    expect(canApplyBatch(plan(), ok)).toBe(true);
    expect(canApplyBatch(null, ok)).toBe(false);
    expect(canApplyBatch(plan(), { ...ok, busy: true })).toBe(false);
    expect(canApplyBatch(plan({ token: null }), ok)).toBe(false);
    expect(canApplyBatch(plan({ can_execute: false }), ok)).toBe(false);
  });

  it("needs the box ticked AND the firewall's name typed exactly when there is a risk", () => {
    const risky = plan({ requires_acknowledgement: true });
    expect(canApplyBatch(risky, ok)).toBe(false);
    expect(canApplyBatch(risky, { ...ok, acknowledged: true })).toBe(false);
    expect(canApplyBatch(risky, { ...ok, typedHost: "host-a.example.test" })).toBe(false);
    expect(canApplyBatch(risky, { ...ok, acknowledged: true, typedHost: "host-a.example.tes" })).toBe(false);
    expect(canApplyBatch(risky, { ...ok, acknowledged: true, typedHost: "host-a.example.test" })).toBe(true);
  });
});

describe("throttle", () => {
  it("reads the seconds to wait from the refusal, and only from that refusal", () => {
    expect(throttleWait({ code: "NETWORK_BATCH_THROTTLED", params: { wait: "3" } })).toBe(3);
    expect(throttleWait({ code: "NETWORK_BATCH_THROTTLED", params: {} })).toBe(5);
    expect(throttleWait({ code: "NETWORK_BATCH_INVALID", params: { wait: "3" } })).toBeNull();
    expect(throttleWait(null)).toBeNull();
  });
});

describe("the refusal of an invalid batch", () => {
  it("names the row as the reader counts it (from 1) and the rows it points to", () => {
    const out = translateReasonParams("en", "NETWORK_BATCH_INVALID", { reason: "ref_forward", index: "0", field: "subnet", target: "3" });
    expect(out?.reason).toBe("Row 1: “subnet” points to row 4, which does not come before it.");
    expect(translateReasonParams("de", "NETWORK_BATCH_INVALID", { reason: "duplicate_target", index: "4", other: "1" })?.reason).toBe("Zeile 5 ändert dasselbe Objekt wie Zeile 2.");
    expect(translateReasonParams("en", "NETWORK_BATCH_INVALID", { reason: "too_many", limit: "100" })?.reason).toBe("The batch has more than 100 rows.");
  });
});

describe("the approver's picture of a batch", () => {
  it("is a network request that needs the typed firewall name for a risk", () => {
    expect(isNetwork("network.execute")).toBe(true);
    expect(isNetwork("network.batch_execute")).toBe(true);
    expect(isNetwork("ha_sync.restart")).toBe(true);
    expect(isNetwork("rules.deploy")).toBe(false);
  });

  it("lists each row with its own changes, and keeps the risks and blocks of the whole batch", () => {
    const sections = changeSections({
      can_execute: true, requires_acknowledgement: true,
      rows: [
        { index: 0, kind: "dns_host", action: "add", changes: [{ field: "hostname", before: null, after: "host-a" }], error: null },
        { index: 1, kind: "kea_reservation", action: "add", changes: [], error: { code: "KEA_IP_OUTSIDE_SUBNET", params: {} } },
      ],
      risks: [{ code: "hostname_dns", params: { host: "x" }, rows: [0] }], blocks: [], warnings: [],
    });
    expect(sections).toHaveLength(1);
    const [section] = sections;
    expect(section.requiresAcknowledgement).toBe(true);
    expect(section.hosts.map((h) => h.name)).toEqual(["1 · dns_host · add", "2 · kea_reservation · add"]);
    expect(section.hosts[0].changes).toEqual([{ field: "hostname", before: null, after: "host-a" }]);
    expect(section.hosts[1].message).toBe("KEA_IP_OUTSIDE_SUBNET");
    expect(section.risks.map((r) => r.code)).toEqual(["hostname_dns"]);
  });
});
