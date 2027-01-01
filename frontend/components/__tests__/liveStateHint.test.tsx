import { configure, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

// The preview shows the stored state; the live hint next to it says what the firewalls hold and what a roll-out and its automatic revert would do there.
let preview: Record<string, unknown>;
let live: unknown;
const lang = vi.hoisted(() => ({ current: "en" as "en" | "de" }));

vi.mock("@/components/LanguageProvider", async () => {
  const { translate, translateCount, translateServerText } = await import("@/lib/i18n");
  return {
    useLanguage: () => ({
      language: lang.current, locale: "en-GB", setLanguage: () => {},
      t: (key: string, params?: Record<string, string | number>) => translate(lang.current, key, params),
      tn: (key: string, n: number, params?: Record<string, string | number>) => translateCount(lang.current, key, n, params),
      ts: (text: string) => translateServerText(lang.current, text),
      errorMessage: (_e: unknown, fallback = "common.requestFailed") => translate(lang.current, fallback),
    }),
  };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const read = () => (live instanceof Error ? Promise.reject(live) : Promise.resolve(live));
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: ["policy.read", "policy.deploy"], read_only: false }),
    previewRule: () => Promise.resolve(preview),
    previewAlias: () => Promise.resolve(preview),
    ruleLiveState: read,
    aliasLiveState: read,
    listCategories: () => Promise.resolve([]),
    aliasTwins: () => Promise.resolve([]),
    getGovernance: () => Promise.resolve({ operators_may_deploy: true, require_deploy_comment: false }),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { resetApprovalStore } from "@/lib/approval";
import { forgetPermissions } from "@/lib/usePermissions";
import { RuleReview } from "@/components/RuleReview";
import { LiveStateHint } from "@/components/LiveStateHint";
import { AliasReview } from "@/components/AliasReview";
import type { PolicyAlias, Rule } from "@/lib/api";

const rule = { id: "r1", description: "Allow SSH", deployments: [] } as unknown as Rule;
const alias = { id: "a1", name: "web", deployments: [] } as unknown as PolicyAlias;
const noop = () => {};
const openRule = () => render(<RuleReview rule={rule} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);
const openAlias = () => render(<AliasReview alias={alias} mode="preview" onClose={noop} onDeployed={noop} onChanged={noop} onRestore={noop} />);

const row = (name: string, action = "unchanged") => ({ host_id: name, host_name: name, action, status: "success", message: null, can_remove: false, can_retry_rollback: false, changes: [] });
const state = (name: string, over: Record<string, unknown>) => ({ host_id: name, host_name: name, state: "changed", writes: false, revert: null,
  changes: [{ field: "destination_port", stored: "22", live: "2222", kept: false }], ...over });
const BASIS = "Zuletzt von OPNexus gespeicherter Rollout-Stand; kein Live-Abgleich.";
const BASIS_EN = "Last roll-out state stored by OPNexus; not a live comparison.";
const stored = (can_deploy: boolean, ...names: string[]) => ({ token: "t".repeat(64), can_deploy, basis: BASIS, warnings: [], hosts: names.map((n) => row(n, can_deploy ? "update" : "unchanged")) });
const ALL_IN_SYNC = "All active targets match the saved draft. No roll-out necessary.";
// The review learns what the hint found in an effect: let it run before judging what the review shows.
const hint = async () => { const box = await screen.findByTestId("live-state"); await new Promise((resolve) => setTimeout(resolve, 100)); return box; };

beforeEach(() => { forgetPermissions(); resetApprovalStore(); document.body.replaceChildren(); lang.current = "en"; });

describe("live comparison next to the deploy preview", () => {
  it("an unchanged definition: says that nothing is written there, and drops the all-in-sync line", async () => {
    preview = stored(false, "fw-a");
    live = [state("fw-a", {})];
    openRule();
    const box = await hint();
    expect(box).toHaveTextContent("fw-a: changed by hand on the firewall");
    expect(box).toHaveTextContent("2222");
    expect(box).toHaveTextContent("Rolling out writes nothing there");
    expect(box).toHaveTextContent("The change made by hand stays.");
    expect(box).not.toHaveTextContent("overwrites");
    expect(screen.queryByText(ALL_IN_SYNC)).not.toBeInTheDocument();
  });

  it("a changed definition: overwrites, and the revert restores the OPNexus state", async () => {
    preview = stored(true, "fw-a");
    live = [state("fw-a", { writes: true, revert: "opnexus" })];
    openRule();
    const box = await hint();
    expect(box).toHaveTextContent("Rolling out overwrites the change made by hand.");
    expect(box).toHaveTextContent("The automatic revert restores the state OPNexus rolled out last, not the change made by hand.");
    expect(screen.getByRole("button", { name: "Roll out now" })).toBeEnabled();        // a hint, never a block
  });

  it("missing, unreadable and the settings OPNexus never sends", async () => {
    preview = stored(true, "fw-a", "fw-b", "fw-c");
    live = [
      state("fw-a", { state: "missing", writes: true, revert: "opnexus", changes: [] }),
      state("fw-b", { state: "unreadable", writes: true, changes: [] }),
      state("fw-c", { writes: true, revert: "opnexus", changes: [{ field: "source_not", stored: false, live: true, kept: true }] }),
    ];
    openRule();
    const box = await hint();
    expect(box).toHaveTextContent("fw-a: no longer on the firewall");
    expect(box).toHaveTextContent("The automatic revert does not delete it again");
    expect(box).toHaveTextContent("Check its position in the rule list afterwards.");
    expect(box).toHaveTextContent("Not readable: fw-b.");
    expect(box).toHaveTextContent("Source inverted: OPNexus does not send this, rolling out leaves it as it is.");
    expect(box).not.toHaveTextContent("overwrites");
  });

  it("no difference: one short line, and the all-in-sync line stays", async () => {
    preview = stored(false, "fw-a");
    live = [state("fw-a", { state: "same", changes: [] })];
    openRule();
    expect(await hint()).toHaveTextContent("Live comparison (fw-a): no difference to the last roll-out.");
    expect(screen.getByText(ALL_IN_SYNC)).toBeInTheDocument();
  });

  it("a description changed by hand is named, and the preview no longer calls itself \"not a live comparison\"", async () => {
    preview = stored(true, "fw-a");
    live = [state("fw-a", { writes: true, revert: "opnexus", changes: [{ field: "description", stored: "Allow SSH", live: "typed by hand", kept: false }] })];
    openRule();
    const box = await hint();
    expect(box).toHaveTextContent("Description");
    expect(box).toHaveTextContent("typed by hand");
    expect(box).toHaveTextContent("Rolling out overwrites the change made by hand.");
    expect(screen.queryByText(BASIS_EN)).not.toBeInTheDocument();
  });

  it("a missing rule next to the guarded button: only the normal roll-out creates it again", async () => {
    const rows = [state("fw-a", { state: "missing", writes: true, revert: "opnexus", changes: [] })];
    render(<LiveStateHint kind="rule" guarded check={() => Promise.resolve(rows as never)} checkKey="1" />);
    const box = await hint();
    expect(box).toHaveTextContent("Only rolling out without Guarded Change creates it there again; a guarded deploy is refused.");
    expect(box).not.toHaveTextContent("Rolling out creates it there again.");
  });

  it("\"not a live comparison\" stays when a firewall was not compared, and that one is named", async () => {
    preview = stored(true, "fw-a", "fw-b");
    live = [state("fw-a", { state: "same", changes: [] }), state("fw-b", { state: "not_compared", writes: null, changes: [] })];
    openRule();
    const box = await hint();
    expect(box).toHaveTextContent("Live comparison (fw-a): no difference");
    expect(box).toHaveTextContent("Not compared: fw-b");
    expect(screen.getByText(BASIS_EN)).toBeInTheDocument();
  });

  it("the HA sync copy and an open Guarded Change are not called changed by hand or missing", async () => {
    preview = stored(true, "fw-a", "fw-b");
    live = [
      state("fw-a", { state: "synced", writes: true, revert: "opnexus", changes: [] }),
      state("fw-b", { state: "guarded", locked: true, writes: true, revert: "opnexus" }),
    ];
    openRule();
    const box = await hint();
    expect(box).toHaveTextContent("fw-a: the HA sync put the partner firewall's copy here");
    expect(box).toHaveTextContent("Rolling out does not write into this copy");
    expect(box).toHaveTextContent("fw-b: a Guarded Change is open or not cleanly finished there");
    expect(box).toHaveTextContent("OPNexus writes nothing else to this firewall");
    expect(box).not.toHaveTextContent("changed by hand on the firewall");
    expect(box).not.toHaveTextContent("no longer on the firewall");
    expect(box).not.toHaveTextContent("overwrites");
  });

  it("\"not a live comparison\" stays where no firewall was read", async () => {
    preview = stored(true, "fw-a");
    live = [state("fw-a", { state: "unreadable", writes: true, changes: [] })];
    openRule();
    expect(await hint()).toHaveTextContent("Not readable: fw-a.");
    expect(screen.getByText(BASIS_EN)).toBeInTheDocument();
  });

  it("a failed comparison says so instead of looking like no difference", async () => {
    preview = stored(false, "fw-a");
    live = new Error("boom");
    openRule();
    expect(await screen.findByText(/No live comparison possible/)).toBeInTheDocument();
    expect(screen.getByText(BASIS_EN)).toBeInTheDocument();
  });

  it("alias in German: the revert to the firewall state, deleting again, a masked difference and a second alias of the name", async () => {
    lang.current = "de";
    preview = stored(true, "fw-a", "fw-b", "fw-c");
    const masked = "https://example.org/list?token=***";
    live = [
      state("fw-a", { writes: true, revert: "firewall", changes: [{ field: "content", stored: masked, live: masked, kept: false }] }),
      state("fw-b", { state: "missing", writes: true, revert: "delete", changes: [] }),
      state("fw-c", { state: "replaced", writes: true, revert: "opnexus", changes: [] }),
    ];
    openAlias();
    const box = await hint();
    expect(box).toHaveTextContent("stellt wieder her, was jetzt auf der Firewall steht");
    expect(box).toHaveTextContent("Unterschied im verdeckten Teil der Adresse");
    expect(box).toHaveTextContent("Die automatische Rücknahme löscht es dort wieder.");
    expect(box).toHaveTextContent("Die Firewall nimmt keinen zweiten Alias mit diesem Namen an");
    expect(box).not.toHaveTextContent("Prüfe danach die Position");
  });
});
