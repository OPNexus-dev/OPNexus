import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import type { HostVariable } from "@/lib/api";
import {
  announceMark, annotationsToSave, BlueprintPreview, BlueprintSchema, canStartRun, fieldsFromSchema, formatCountdown, initialValues, itemsByStage, KIND_ORDER, KNOWN_REASONS,
  mainAction, missingRequired, nameMatches, progressOf, reasonKnown, reasonParams, RunItem, secondsLeft, startBody, stepOfStatus, variablePayload,
} from "@/lib/blueprints";

// The rules of the blueprint pages, without React. The security-relevant ones (the name that must be typed, what is required, what stops the start,
// that an example is never a value) are asserted from both sides.
const schema: BlueprintSchema = {
  blueprint_id: "b1", objects: { total: 3, rule: 2, alias: 1 }, unused_annotations: [], version: "v",
  variables: [
    { name: "LAN_NET", role: false, label: "LAN network", help: "", kind: "network", example: "10.20.0.0/24", required: false, annotated: true, used_by: [{ kind: "rule", id: "r1", label: "Allow LAN" }, { kind: "alias", id: "a1", label: "Allow LAN" }] },
    { name: "IF_LAN", role: true, label: "IF_LAN", help: "", kind: "interface", example: "", required: true, annotated: true, used_by: [{ kind: "rule", id: "r1", label: "Allow LAN" }] },
    { name: "IF_GUEST", role: true, label: "Guest", help: "", kind: "interface", example: "", required: false, annotated: false, used_by: [{ kind: "rule", id: "r2", label: "Guest" }] },
  ],
};
const hv = (name: string, value: string | null, role = false): HostVariable => ({ name, value, used_by: [], missing: !value, role });

describe("values form rules", () => {
  const fields = fieldsFromSchema(schema);

  it("an ordinary variable is always required; a role only when the blueprint says so", () => {
    expect(fields.map((f) => [f.name, f.required])).toEqual([["LAN_NET", true], ["IF_LAN", true], ["IF_GUEST", false]]);
  });

  it("the example is kept for the placeholder and never becomes a value", () => {
    expect(fields[0].example).toBe("10.20.0.0/24");
    const values = initialValues(fields, []);
    expect(values).toEqual({ LAN_NET: "", IF_LAN: "", IF_GUEST: "" });
    expect(Object.values(values)).not.toContain("10.20.0.0/24");
  });

  it("starts with what the host already has for these names and nothing else", () => {
    expect(initialValues(fields, [hv("LAN_NET", "10.1.0.0/24"), hv("OTHER", "x")])).toEqual({ LAN_NET: "10.1.0.0/24", IF_LAN: "", IF_GUEST: "" });
  });

  it("missingRequired lists empty (or blank) required names and skips an optional role", () => {
    expect(missingRequired(fields, { LAN_NET: "", IF_LAN: "", IF_GUEST: "" })).toEqual(["LAN_NET", "IF_LAN"]);
    expect(missingRequired(fields, { LAN_NET: "   ", IF_LAN: "lan", IF_GUEST: "" })).toEqual(["LAN_NET"]);
    expect(missingRequired(fields, { LAN_NET: "10.0.0.0/24", IF_LAN: "lan", IF_GUEST: "" })).toEqual([]);
  });

  it("the payload keeps values of other names, trims, and drops emptied ones", () => {
    const payload = variablePayload([hv("LAN_NET", "old"), hv("KEEP", " keep "), hv("IF_GUEST", "opt1"), hv("EMPTY", "")], fields, { LAN_NET: " 10.0.0.0/24 ", IF_LAN: "lan", IF_GUEST: "" });
    expect(payload).toEqual({ KEEP: "keep", LAN_NET: "10.0.0.0/24", IF_LAN: "lan" });
  });
});

describe("starting the run", () => {
  const base = { run_id: "r", blueprint: { id: "b", name: "Branch" }, host: { id: "h", name: "fw-new" }, token: "t".repeat(64), can_start: true, host_skipped: false,
    preconditions: [], blockers: [], hints: [], counters: { create: 1, link: 0, skipped: 0, conflicts: 0, blockers: 0 }, objects: {}, items: [],
    order: { source: null, reference_host_id: null, reference_host_name: null, differs: [] },
    management: { risk: "none", status: "ok", findings: [], opnexus_address_known: true, carrying: [], effects: [] } } as unknown as BlueprintPreview;

  it("the name has to be typed exactly (spaces around are ignored, case and letters are not)", () => {
    expect(nameMatches("fw-new", "fw-new")).toBe(true);
    expect(nameMatches("  fw-new ", "fw-new")).toBe(true);
    expect(nameMatches("FW-NEW", "fw-new")).toBe(false);
    expect(nameMatches("fw-ne", "fw-new")).toBe(false);
    expect(nameMatches("", "")).toBe(false);
    expect(nameMatches("anything", "")).toBe(false);
  });

  it("without a sure finding the run may start from a preview that can start", () => {
    expect(canStartRun(base, { required: false, acknowledged: false }, "", "fw-new")).toBe(true);
  });

  it("a preview that cannot start, or none at all, never starts", () => {
    expect(canStartRun({ ...base, can_start: false }, { required: false, acknowledged: false }, "", "fw-new")).toBe(false);
    expect(canStartRun(null, { required: false, acknowledged: false }, "", "fw-new")).toBe(false);
    expect(canStartRun({ ...base, token: "" }, { required: false, acknowledged: false }, "", "fw-new")).toBe(false);
  });

  it("a sure finding needs the tick AND the right name: either alone is not enough", () => {
    expect(canStartRun(base, { required: true, acknowledged: false }, "fw-new", "fw-new")).toBe(false);
    expect(canStartRun(base, { required: true, acknowledged: true }, "", "fw-new")).toBe(false);
    expect(canStartRun(base, { required: true, acknowledged: true }, "fw-other", "fw-new")).toBe(false);
    expect(canStartRun(base, { required: true, acknowledged: true }, "fw-new", "fw-new")).toBe(true);
    expect(canStartRun({ ...base, can_start: false }, { required: true, acknowledged: true }, "fw-new", "fw-new")).toBe(false);
  });

  it("the request carries the token, the tick and the name only when the finding asked for them", () => {
    expect(startBody(base, { required: false, acknowledged: true }, "typed", " why ")).toEqual({ preview_token: base.token, acknowledge_management_risk: false, confirm_name: "", comment: "why" });
    expect(startBody(base, { required: true, acknowledged: true }, " fw-new ", "")).toEqual({ preview_token: base.token, acknowledge_management_risk: true, confirm_name: "fw-new", comment: "" });
    expect(startBody(base, { required: true, acknowledged: false }, "fw-new", "").acknowledge_management_risk).toBe(false);
  });
});

describe("the confirmation window", () => {
  const item = (over: Partial<RunItem>): RunItem => ({ id: "i", stage: 1, position: 1, kind: "alias", object_id: "o", object_label: "A", action: "create", status: "queued", reason: null, chunk: 0, pushed_at: null, finished_at: null, ...over });
  const at = (s: number) => new Date(Date.UTC(2026, 11, 5, 10, 0, s)).toISOString();
  const now = (s: number) => Date.UTC(2026, 11, 5, 10, 0, s);

  it("takes the deadline of the server when there is one", () => {
    expect(secondsLeft({ confirm_deadline: at(100), items: [] }, 180, now(40))).toBe(60);
    expect(secondsLeft({ confirm_deadline: at(100), items: [] }, 180, now(40) + 500)).toBe(60);   // 59.5 s left: shown as 60, never 0 too early
    expect(secondsLeft({ confirm_deadline: at(100), items: [] }, 180, now(100) - 1)).toBe(1);
    expect(secondsLeft({ confirm_deadline: at(100), items: [] }, 180, now(100))).toBe(0);
    expect(secondsLeft({ confirm_deadline: at(100), items: [] }, 180, now(500))).toBe(0);   // never negative
  });

  it("without a deadline: the first push of the section plus the window", () => {
    const items = [item({ status: "pushed", pushed_at: at(10) }), item({ id: "j", status: "pushed", pushed_at: at(30) }), item({ id: "k", status: "confirmed", pushed_at: at(0) })];
    expect(secondsLeft({ items }, 180, now(20))).toBe(170);
    expect(secondsLeft({ items }, undefined, now(20))).toBeNull();
    expect(secondsLeft({ items: [item({ status: "queued" })] }, 180, now(20))).toBeNull();
  });

  it("is announced only when it crosses 60 and 30 seconds, never every second", () => {
    expect(announceMark(100, 99)).toBeNull();
    expect(announceMark(61, 60)).toBe(60);
    expect(announceMark(60, 59)).toBeNull();
    expect(announceMark(31, 30)).toBe(30);
    expect(announceMark(30, 29)).toBeNull();
    expect(announceMark(null, 59)).toBeNull();
    expect(announceMark(70, null)).toBeNull();
    expect(announceMark(11, 10)).toBeNull();   // only 60 and 30, never every few seconds
    expect(announceMark(20, 5)).toBeNull();
    expect(announceMark(70, 20)).toBe(60);   // a jump over both marks is announced once, at the first
  });

  it("shows minutes and seconds", () => {
    expect(formatCountdown(0)).toBe("0:00");
    expect(formatCountdown(65)).toBe("1:05");
    expect(formatCountdown(180)).toBe("3:00");
  });
});

describe("the run", () => {
  const item = (stage: number, position: number, status: RunItem["status"], action: RunItem["action"] = "create"): RunItem =>
    ({ id: `${stage}-${position}`, stage, position, kind: "rule", object_id: "o", object_label: "L", action, status, reason: null, chunk: 0, pushed_at: null, finished_at: null });

  it("groups the objects by stage in the order of their position", () => {
    const map = itemsByStage([item(3, 2, "queued"), item(1, 1, "confirmed"), item(3, 1, "queued")]);
    expect([...map.keys()]).toEqual([1, 3]);
    expect(map.get(3)?.map((i) => i.position)).toEqual([1, 2]);
  });

  it("counts the progress over the objects that are made or linked only", () => {
    expect(progressOf([item(1, 1, "confirmed"), item(1, 2, "pushed"), item(2, 1, "linked", "link"), item(2, 2, "skipped", "not_applicable"), item(3, 1, "queued", "manual")])).toEqual({ done: 2, total: 3 });
    expect(progressOf(undefined)).toEqual({ done: 0, total: 0 });
  });

  it("derives the step from the status and offers one main button per state", () => {
    expect([null, "draft", "ready", "running", "awaiting_confirm", "verifying", "succeeded", "cancelled", "failed"].map((s) => stepOfStatus(s as never))).toEqual([0, 2, 3, 4, 4, 4, 5, 4, 4]);
    expect((["ready", "running", "awaiting_confirm", "verifying", "succeeded", "failed", "draft"] as const).map(mainAction)).toEqual(["start", "advance", "confirm", "verify", "none", "none", "none"]);
  });
});

describe("annotations in the editor", () => {
  it("only notes with content are saved, trimmed; a required role counts as content", () => {
    const empty = { label: "", help: "", kind: null, example: "", required: false };
    expect(annotationsToSave({ A: empty, B: { ...empty, label: "  Lan " }, IF_C: { ...empty, required: true }, D: { ...empty, kind: "network" as const } }))
      .toEqual({ B: { ...empty, label: "Lan" }, IF_C: { ...empty, required: true }, D: { ...empty, kind: "network" } });
  });
});

describe("texts for codes", () => {
  it("every reason the pages know has a text in both languages, and every parameter list is turned into text", () => {
    for (const code of KNOWN_REASONS) {
      expect(reasonKnown(code)).toBe(true);
      expect((en.blueprints.item as Record<string, string>)[code], `en ${code}`).toBeTruthy();
      expect((de.blueprints.item as Record<string, string>)[code], `de ${code}`).toBeTruthy();
    }
    expect(reasonKnown("something_new")).toBe(false);
    expect(reasonParams({ hosts: ["a", "b"], n: 2, nothing: null })).toEqual({ hosts: "a, b", n: "2", nothing: "" });
  });

  it("every dynamic key of the pages exists in both catalogs", () => {
    for (const catalog of [en.blueprints, de.blueprints] as unknown as Record<string, Record<string, unknown>>[]) {
      for (const kind of KIND_ORDER) expect(catalog.kinds[kind], kind).toBeTruthy();
      for (const v of ["create", "link", "conflict", "not_applicable", "missing_variable", "draft_not_deployed", "busy", "alias_missing", "outbound_mode", "interface_differs", "manual"]) expect(catalog.verdict[v], v).toBeTruthy();
      for (const v of ["draft", "ready", "running", "awaiting_confirm", "verifying", "succeeded", "cancelled", "failed"]) expect(catalog.status[v], v).toBeTruthy();
      for (const v of ["queued", "pushed", "confirmed", "linked", "skipped", "failed", "reverted"]) expect(catalog.itemStatus[v], v).toBeTruthy();
      for (const v of ["0", "1", "2", "3", "4", "5"]) expect(catalog.stage[v], v).toBeTruthy();
      for (const v of ["firewall", "blueprint", "values", "preview", "rollout", "done"]) { expect(catalog.steps[v], v).toBeTruthy(); expect(catalog.stepTitle[v], v).toBeTruthy(); }
      for (const v of ["connection", "connectionBlocked", "maintenance", "maintenanceBlocked", "outbound_mode", "outbound_modeBlocked", "host_enabled", "host_enabledBlocked"]) expect((catalog.precond as Record<string, unknown>)[v], v).toBeTruthy();
      for (const v of ["network", "address", "port", "text"]) expect(catalog.kind[v], v).toBeTruthy();
      for (const v of ["placement_top", "hierarchy_pre"]) expect((catalog.preview.suggestion as Record<string, unknown>)[v], v).toBeTruthy();
      for (const v of ["console", "api", "rule", "private", "network"]) expect((catalog.host.checklist as Record<string, unknown>)[v], v).toBeTruthy();
      for (const v of ["keep", "keepHelp", "remove", "removeHelp"]) expect(catalog.abort[v], v).toBeTruthy();
    }
  });
});
