import type { BlueprintPreview, BlueprintRun, BlueprintSchema, PreviewItem, RunItem } from "@/lib/blueprints";

// Shapes as the API sends them (routers/blueprints.py, services/blueprint_preview.py), for the tests of the blueprint pages. The run endpoints
// of the roll-out are assumptions (see lib/blueprints.ts) until the run service exists.
export const schema = (over: Partial<BlueprintSchema> = {}): BlueprintSchema => ({
  blueprint_id: "bp1", objects: { total: 3, rule: 2, alias: 1 }, unused_annotations: [], version: "v1",
  variables: [
    { name: "LAN_NET", role: false, label: "LAN network", help: "The network of the site", kind: "network", example: "10.20.0.0/24", required: false, annotated: true,
      used_by: [{ kind: "rule", id: "r1", label: "Allow LAN" }, { kind: "alias", id: "a1", label: "LAN hosts" }] },
    { name: "IF_LAN", role: true, label: "LAN interface", help: "", kind: "interface", example: "", required: true, annotated: true, used_by: [{ kind: "rule", id: "r1", label: "Allow LAN" }] },
    { name: "IF_GUEST", role: true, label: "Guest", help: "", kind: "interface", example: "", required: false, annotated: false, used_by: [{ kind: "rule", id: "r2", label: "Guest out" }] },
  ],
  ...over,
});

export const run = (over: Partial<BlueprintRun> = {}): BlueprintRun => ({
  id: "run1", blueprint_id: "bp1", blueprint_name: "Branch", host_id: "h1", host_name: "fw-new", status: "draft", stage: 0, chunk: 0, preview_token: null, detail: null,
  created_at: "2026-12-05T08:00:00Z", started_at: null, finished_at: null, started_by: null, items: [], ...over,
});

export const runItem = (over: Partial<RunItem> = {}): RunItem => ({
  id: "i1", stage: 1, position: 1, kind: "alias", object_id: "o1", object_label: "LAN hosts", action: "create", status: "queued", reason: null, chunk: null,
  pushed_at: null, finished_at: null, ...over,
});

export const previewItem = (over: Partial<PreviewItem> = {}): PreviewItem => ({
  kind: "rule", id: "r1", label: "Allow LAN", stage: 3, position: 1, verdict: "create", reason: null, changes: [{ field: "source_net", before: null, after: "10.20.0.0/24" }],
  live_uuid: null, placement: "end", ...over,
});

export const preview = (over: Partial<BlueprintPreview> = {}): BlueprintPreview => ({
  run_id: "run1", blueprint: { id: "bp1", name: "Branch" }, host: { id: "h1", name: "fw-new" }, token: "a".repeat(64), can_start: true, host_skipped: false,
  preconditions: [{ id: "connection", status: "ok", detail: { version: "26.7" } }, { id: "maintenance", status: "ok", detail: {} }],
  blockers: [], hints: [], counters: { create: 2, link: 0, skipped: 0, conflicts: 0, blockers: 0 }, objects: { rule: 1, alias: 1 },
  items: [previewItem(), previewItem({ kind: "alias", id: "a1", label: "LAN hosts", stage: 1, position: 1 })],
  order: { source: "reference", reference_host_id: null, reference_host_name: null, differs: [] },
  management: { risk: "none", status: "ok", findings: [], opnexus_address_known: true, carrying: [], effects: [] },
  ...over,
});

export const lang = {
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en" as const, setLanguage: () => {},
  errorMessage: (e: unknown, fallback?: string) => `err:${(e as { code?: string } | null)?.code ?? fallback ?? "?"}`,
};
