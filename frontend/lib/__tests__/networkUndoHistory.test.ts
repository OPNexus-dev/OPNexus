import { describe, expect, it } from "vitest";
import { inverseBatch, type BatchPreview, type BatchResult } from "@/lib/networkBatch";
import { undoChangeOf, undoOffered, undoRefusalText, type UndoCandidate } from "@/lib/networkUndo";

// Undo from the change history (1.44 Phase 2, P2-21): which history entries offer it, how a refusal is worded, and the counter-batch of a batch just applied.
const step = (over: Partial<UndoCandidate> = {}): UndoCandidate => ({ kind: "network", action: "dns_host.set", status: "applied", host_id: "h1", details: {}, ...over });

describe("undoOffered", () => {
  it("offers undo for a finished change of a DNS or DHCP object and for the entry of a finished batch", () => {
    expect(undoOffered(step())).toBe(true);
    expect(undoOffered(step({ status: "unverified", action: "kea_reservation.del" }))).toBe(true);
    for (const action of ["dns_host_alias.add", "dns_acl.set", "dnsmasq_domain.del", "kea_option.del", "dnsmasq_option.set", "dnsmasq_boot.add", "dnsmasq_tag.del", "unbound_settings.set", "dnsmasq_settings.set", "kea_settings.set"]) {
      expect(undoOffered(step({ action })), action).toBe(true);
    }
    expect(undoOffered(step({ kind: "network_batch", action: "batch.execute" }))).toBe(true);
  });

  it("offers nothing for a step that did not finish, for another kind of object, a row of a batch or a step without a firewall", () => {
    for (const status of ["started", "rejected", "aborted", "apply_uncertain", "written", "rolled_back", "saved"]) expect(undoOffered(step({ status }))).toBe(false);
    expect(undoOffered(step({ action: "vlan.set" }))).toBe(false);
    expect(undoOffered(step({ action: "gateway_item.set" }))).toBe(false);
    expect(undoOffered(step({ action: "dns_host.zap" }))).toBe(false);
    expect(undoOffered(step({ kind: "rules", action: "dns_host.set" }))).toBe(false);
    expect(undoOffered(step({ details: { batch_id: "b1", index: 0 } }))).toBe(false);
    expect(undoOffered(step({ host_id: null }))).toBe(false);
    expect(undoOffered(step({ kind: "network_batch", action: "batch.other" }))).toBe(false);
    expect(undoOffered(step({ kind: "network_batch", action: "batch.execute", status: "partial" }))).toBe(false);
    expect(undoOffered(step({ action: "unbound_settings.add" }))).toBe(false);      // a settings object is only ever set
    expect(undoOffered(step({ action: "kea_settings.del" }))).toBe(false);
  });
});

describe("undoChangeOf", () => {
  it("is the start of the change dialog: no uuid for an add, the uuid for the rest", () => {
    expect(undoChangeOf({ kind: "dns_host", action: "add", uuid: null, fields: { hostname: "h" } })).toEqual({ kind: "dns_host", action: "add", uuid: undefined, fields: { hostname: "h" } });
    expect(undoChangeOf({ kind: "dns_host", action: "del", uuid: "u1", fields: {} }).uuid).toBe("u1");
  });
});

describe("undoRefusalText", () => {
  const t = (key: string, params?: Record<string, string>) => (params ? `${key} ${Object.values(params).join("|")}` : key);

  it("words each reason of the server and names the fields that changed", () => {
    expect(undoRefusalText(t, { code: "NETWORK_UNDO_REFUSED", params: { reason: "changed_since", fields: "server, domain" } })).toBe("network.undo.refused.changed_since server, domain");
    expect(undoRefusalText(t, { code: "NETWORK_UNDO_REFUSED", params: { reason: "gone" } })).toBe("network.undo.refused.gone ");
  });

  it("counts the row of a batch from 1", () => {
    expect(undoRefusalText(t, { code: "NETWORK_UNDO_REFUSED", params: { reason: "exists", row: 0 } })).toBe("network.undo.refusedRow 1 network.undo.refused.exists ");
  });

  it("words the reasons of the second round: already taken back, a value another object holds, reservations still using a subnet, a wrong marker", () => {
    for (const reason of ["already_undone", "value_taken", "referenced", "bad_marker", "marker_mismatch", "parent_gone"]) {
      expect(undoRefusalText(t, { code: "NETWORK_UNDO_REFUSED", params: { reason } })).toBe(`network.undo.refused.${reason} `);
    }
  });

  it("leaves every other error, and a reason this version does not know, to the generic text", () => {
    expect(undoRefusalText(t, new Error("x"))).toBeNull();
    expect(undoRefusalText(t, { code: "HOST_REQUEST_FAILED", params: {} })).toBeNull();
    expect(undoRefusalText(t, { code: "NETWORK_UNDO_REFUSED", params: { reason: "from_the_future" } })).toBeNull();
    expect(undoRefusalText(t, null)).toBeNull();
  });
});

const prow = (index: number, kind: string, action: string, uuid: string | null, changes: { field: string; before: string | null; after: string | null }[]) =>
  ({ index, kind, action, uuid, verdict: "change", changes, risks: [], warnings: [], blocks: [], error: null, ref: null, lossy_fields: [] }) as unknown as BatchPreview["rows"][number];
const rrow = (index: number, kind: string, action: string, uuid: string | null) => ({ index, kind, action, uuid, verified: true, mismatches: [] }) as unknown as BatchResult["rows"][number];

describe("inverseBatch", () => {
  it("takes the rows back last row first: add -> delete by the uuid the firewall made, set -> the changed fields back, delete -> add with the old values", () => {
    const plan = { rows: [
      prow(0, "dns_host", "add", null, [{ field: "hostname", before: null, after: "h" }]),
      prow(1, "dns_host", "set", "u-a", [{ field: "server", before: "192.0.2.10", after: "192.0.2.99" }, { field: "domain", before: "x", after: "x" }]),
      prow(2, "dns_host", "del", "u-b", [{ field: "hostname", before: "host-b", after: null }, { field: "description", before: "", after: null }]),
    ] };
    const result = { created: { "0": "u-new" }, rows: [rrow(0, "dns_host", "add", null), rrow(1, "dns_host", "set", "u-a"), rrow(2, "dns_host", "del", "u-b")] };
    expect(inverseBatch(plan, result, "Undo: import")).toEqual({
      source: "undo", label: "Undo: import",
      items: [
        { kind: "dns_host", action: "add", fields: { hostname: "host-b" } },
        { kind: "dns_host", action: "set", uuid: "u-a", fields: { server: "192.0.2.10" } },
        { kind: "dns_host", action: "del", uuid: "u-new", fields: {} },
      ],
    });
  });

  it("1.45 K2: takes a settings row back without a uuid and puts it LAST (the server wants the settings rows last), the table rows first", () => {
    const plan = { rows: [
      prow(0, "kea_peer", "add", null, [{ field: "name", before: null, after: "fw-a" }]),
      prow(1, "kea_settings", "set", null, [{ field: "ha.enabled", before: "0", after: "1" }]),
    ] };
    const out = inverseBatch(plan, { created: { "0": "p-new" }, rows: [rrow(0, "kea_peer", "add", null), rrow(1, "kea_settings", "set", null)] })!;
    expect(out.items).toEqual([
      { kind: "kea_peer", action: "del", uuid: "p-new", fields: {} },
      { kind: "kea_settings", action: "set", fields: { "ha.enabled": "0" } },
    ]);
  });

  it("only takes back what was written: a row the batch did not write (unchanged) is not in the result and not in the counter-batch", () => {
    const plan = { rows: [prow(0, "dns_host", "set", "u-a", [{ field: "server", before: "1", after: "2" }]), prow(1, "dns_host", "set", "u-b", [])] };
    const out = inverseBatch(plan, { created: {}, rows: [rrow(0, "dns_host", "set", "u-a")] });
    expect(out?.items).toEqual([{ kind: "dns_host", action: "set", uuid: "u-a", fields: { server: "1" } }]);
  });

  it("brings a deleted subnet back before its reservation, which then names the subnet's row", () => {
    const plan = { rows: [
      prow(0, "kea_reservation", "del", "r1", [{ field: "subnet", before: "s1", after: null }, { field: "ip_address", before: "192.0.2.50", after: null }]),
      prow(1, "kea_reservation", "del", "r2", [{ field: "subnet", before: "s-other", after: null }, { field: "ip_address", before: "192.0.2.51", after: null }]),
      prow(2, "kea_subnet", "del", "s1", [{ field: "subnet", before: "192.0.2.0/24", after: null }]),
    ] };
    const result = { created: {}, rows: [rrow(0, "kea_reservation", "del", "r1"), rrow(1, "kea_reservation", "del", "r2"), rrow(2, "kea_subnet", "del", "s1")] };
    const out = inverseBatch(plan, result)!;
    expect(out.items.map((i) => i.kind)).toEqual(["kea_subnet", "kea_reservation", "kea_reservation"]);
    expect(out.items[1].fields.subnet).toBe("s-other");     // the reservation written last comes back first; its subnet is none of this batch's
    expect(out.items[2].fields.subnet).toBe("$ref:0");
  });

  it("moves a subnet that comes back before a reservation that is only set back to it (it names the subnet's row, not the old uuid)", () => {
    const plan = { rows: [
      prow(0, "kea_reservation", "set", "r1", [{ field: "subnet", before: "s1", after: "s2" }]),
      prow(1, "kea_subnet", "del", "s1", [{ field: "subnet", before: "192.0.2.0/24", after: null }]),
    ] };
    const out = inverseBatch(plan, { created: {}, rows: [rrow(0, "kea_reservation", "set", "r1"), rrow(1, "kea_subnet", "del", "s1")] })!;
    expect(out.items.map((i) => `${i.kind}:${i.action}`)).toEqual(["kea_subnet:add", "kea_reservation:set"]);
    expect(out.items[1].fields.subnet).toBe("$ref:0");
  });

  it("leaves out a written set row that changed nothing, and is null when every written row is such a row", () => {
    const some = { rows: [prow(0, "dns_host", "set", "u-a", [{ field: "server", before: "1", after: "1" }]), prow(1, "dns_host", "set", "u-b", [{ field: "server", before: "1", after: "2" }])] };
    const out = inverseBatch(some, { created: {}, rows: [rrow(0, "dns_host", "set", "u-a"), rrow(1, "dns_host", "set", "u-b")] });
    expect(out?.items).toEqual([{ kind: "dns_host", action: "set", uuid: "u-b", fields: { server: "1" } }]);
    const none = { rows: [prow(0, "dns_host", "set", "u-a", [{ field: "server", before: "1", after: "1" }])] };
    expect(inverseBatch(none, { created: {}, rows: [rrow(0, "dns_host", "set", "u-a")] })).toBeNull();
  });

  it("is null when a written add has no uuid, when a delete has no values, when a kind is not allowed, and when nothing is left", () => {
    const add = prow(0, "dns_host", "add", null, [{ field: "hostname", before: null, after: "h" }]);
    expect(inverseBatch({ rows: [add] }, { created: {}, rows: [rrow(0, "dns_host", "add", null)] })).toBeNull();
    expect(inverseBatch({ rows: [prow(0, "dns_host", "del", "u", [])] }, { created: {}, rows: [rrow(0, "dns_host", "del", "u")] })).toBeNull();
    expect(inverseBatch({ rows: [prow(0, "vlan", "add", null, [])] }, { created: { "0": "u" }, rows: [rrow(0, "vlan", "add", "u")] })).toBeNull();
    expect(inverseBatch({ rows: [] }, { created: {}, rows: [] })).toBeNull();
  });

  it("keeps the label to the 120 characters a batch may carry", () => {
    const plan = { rows: [prow(0, "dns_host", "add", null, [])] };
    expect(inverseBatch(plan, { created: { "0": "u" }, rows: [rrow(0, "dns_host", "add", null)] }, "x".repeat(300))?.label).toHaveLength(120);
  });
});
