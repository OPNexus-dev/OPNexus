import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Undo from the change history (1.44 Phase 2, P2-21): the button in the steps of an operation, the refusal of the server in words, and the two dialogs it opens.
const mock = vi.hoisted(() => ({
  steps: [] as Record<string, unknown>[],
  plan: null as unknown,
  planError: null as unknown,
  asked: [] as string[][],
  prepare: true,
  read: true,
  changeProps: null as Record<string, unknown> | null,
  batchProps: null as Record<string, unknown> | null,
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    api: {
      audit: () => Promise.resolve({ total: mock.steps.length, offset: 0, limit: 200, items: [...mock.steps].reverse() }),
      getNetworkUndoPlan: (host: string, event: string) => {
        mock.asked.push([host, event]);
        return mock.planError ? Promise.reject(mock.planError) : Promise.resolve(mock.plan);
      },
    },
  };
});
vi.mock("@/lib/usePermissions", () => ({ useHolds: (p: string) => (p === "hosts.prepare" ? mock.prepare : p === "audit.read" ? mock.read : false) }));
vi.mock("@/components/NetworkChangeModal", () => ({
  NetworkChangeModal: (props: Record<string, unknown>) => { mock.changeProps = props; return <div data-testid="change-modal"><button onClick={props.onDone as () => void}>done</button><button onClick={props.onClose as () => void}>close</button></div>; },
}));
vi.mock("@/components/network/NetworkBatchModal", () => ({
  NetworkBatchModal: (props: Record<string, unknown>) => { mock.batchProps = props; return <div data-testid="batch-modal" />; },
}));
vi.mock("@/components/AuditDetail", () => ({ AuditDetail: () => null }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    t: (key: string, params?: Record<string, string>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s, locale: "en-GB",
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));

import { AuditOperationDetail } from "@/components/AuditOperationDetail";
import type { AuditOperation } from "@/lib/api";

const OPERATION = { correlation_id: "c1" } as AuditOperation;
const step = (id: string, over: Record<string, unknown> = {}) => ({
  id, created_at: "2026-12-01T10:00:00Z", correlation_id: "c1", actor: "admin", kind: "network", action: "dns_host.set", status: "applied",
  entity_id: "u1", entity_name: "host-a", host_id: "h1", host_name: "fw-a", message: null, details: {}, ...over,
});

beforeEach(() => {
  Object.assign(mock, { steps: [], plan: null, planError: null, asked: [], prepare: true, read: true, changeProps: null, batchProps: null });
});

describe("Undo in the history of an operation", () => {
  it("RV33: a change a later entry took back shows a badge with the time and no Undo button", async () => {
    mock.steps = [step("s-back", { undone_at: "2026-12-01T11:00:00Z" }), step("s-open")];
    render(<AuditOperationDetail operation={OPERATION} />);
    await screen.findByTestId("audit-undo-s-open");
    expect(screen.getByTestId("audit-undone-s-back")).toHaveTextContent("network.undo.undoneOn");
    expect(screen.queryByTestId("audit-undo-s-back")).toBeNull();
    expect(screen.queryByTestId("audit-undone-s-open")).toBeNull();
  });

  it("shows the button only on a finished change, and only to an account that may prepare changes", async () => {
    mock.steps = [step("s-start", { status: "started" }), step("s-done"), step("s-vlan", { action: "vlan.set" }), step("s-row", { details: { batch_id: "b", index: 0 } })];
    const { unmount } = render(<AuditOperationDetail operation={OPERATION} />);
    await screen.findByTestId("audit-undo-s-done");
    expect(screen.queryByTestId("audit-undo-s-start")).toBeNull();
    expect(screen.queryByTestId("audit-undo-s-vlan")).toBeNull();
    expect(screen.queryByTestId("audit-undo-s-row")).toBeNull();
    unmount();
    mock.prepare = false;
    render(<AuditOperationDetail operation={OPERATION} />);
    await waitFor(() => expect(screen.getByText("audit.stepsHeading")).toBeInTheDocument());
    expect(screen.queryByTestId("audit-undo-s-done")).toBeNull();
  });

  it("does not show the button to an account that may prepare changes but not read the audit (the route answers with history values)", async () => {
    mock.steps = [step("s-done")];
    mock.read = false;
    render(<AuditOperationDetail operation={OPERATION} />);
    await waitFor(() => expect(screen.getByText("audit.stepsHeading")).toBeInTheDocument());
    expect(screen.queryByTestId("audit-undo-s-done")).toBeNull();
  });

  it("asks the server with the firewall and the entry, and opens the change dialog with the counter-change and the date of the change", async () => {
    mock.steps = [step("s-done")];
    mock.plan = { source: "single", event_id: "s-done", host_id: "h1", host_name: "fw-a", created_at: "2026-12-01T10:00:00Z", label: "", lossy: false,
      items: [{ kind: "dns_host", action: "set", uuid: "u1", fields: { server: "192.0.2.10" } }] };
    render(<AuditOperationDetail operation={OPERATION} />);
    fireEvent.click(await screen.findByTestId("audit-undo-s-done"));
    await screen.findByTestId("change-modal");
    expect(mock.asked).toEqual([["h1", "s-done"]]);
    expect(mock.changeProps).toMatchObject({ hostId: "h1", hostName: "fw-a", kind: "dns_host", action: "set", uuid: "u1" });
    const start = mock.changeProps!.undoStart as { change: unknown; banner: string; eventId: string };
    expect(start.eventId).toBe("s-done");                                  // the dialog sends it as undo_of with the execute
    expect(start.banner).toContain("network.undo.planTime");               // the check was made when the plan was asked for
    expect(start.banner).not.toContain("network.change.undoAliases");      // nothing recorded as lost
    expect(start.change).toEqual({ kind: "dns_host", action: "set", uuid: "u1", fields: { server: "192.0.2.10" } });
    expect(start.banner).toMatch(/^network\.undo\.banner .*2026/);
  });

  it("opens the batch dialog with the rows of the server as a batch of the source undo", async () => {
    mock.steps = [step("s-batch", { kind: "network_batch", action: "batch.execute", entity_id: "b1" })];
    const items = [{ kind: "dns_host", action: "del", uuid: "u-new", fields: {} }];
    mock.plan = { source: "batch", event_id: "s-batch", host_id: "h1", host_name: "fw-a", created_at: "2026-12-01T10:00:00Z", label: "import 1", lossy: false, items };
    render(<AuditOperationDetail operation={OPERATION} />);
    fireEvent.click(await screen.findByTestId("audit-undo-s-batch"));
    await screen.findByTestId("batch-modal");
    expect(mock.batchProps).toMatchObject({ hostId: "h1", hostName: "fw-a", request: { items, source: "undo", undo_of: "s-batch" } });
    expect((mock.batchProps!.request as { label: string }).label).toContain("import 1");
    expect(String(mock.batchProps!.banner)).toContain("network.undo.batchBanner");
    expect(String(mock.batchProps!.banner)).toContain("network.undo.planTime");
  });

  it("tells what the history recorded as lost only when the plan says lossy", async () => {
    mock.steps = [step("s-done", { action: "dns_host.del" })];
    mock.plan = { source: "single", event_id: "s-done", host_id: "h1", host_name: "fw-a", created_at: "2026-12-01T10:00:00Z", label: "", lossy: true,
      items: [{ kind: "dns_host", action: "add", uuid: null, fields: { hostname: "a" } }] };
    render(<AuditOperationDetail operation={OPERATION} />);
    fireEvent.click(await screen.findByTestId("audit-undo-s-done"));
    await screen.findByTestId("change-modal");
    expect((mock.changeProps!.undoStart as { banner: string }).banner).toContain("network.change.undoAliases");
  });

  it("says in words why the server refused, opens no dialog, and keeps the reason of another error out of it", async () => {
    mock.steps = [step("s-done")];
    mock.planError = { code: "NETWORK_UNDO_REFUSED", params: { reason: "changed_since", fields: "server" } };
    render(<AuditOperationDetail operation={OPERATION} />);
    fireEvent.click(await screen.findByTestId("audit-undo-s-done"));
    expect(await screen.findByTestId("audit-undo-error")).toHaveTextContent("network.undo.refused.changed_since server");
    expect(screen.queryByTestId("change-modal")).toBeNull();
    mock.planError = { code: "HOST_REQUEST_FAILED", params: {} };
    fireEvent.click(screen.getByTestId("audit-undo-s-done"));
    await waitFor(() => expect(screen.getByTestId("audit-undo-error")).toHaveTextContent("HOST_REQUEST_FAILED"));
  });

  it("loads the steps again after the counter-change was applied, so its entry shows", async () => {
    mock.steps = [step("s-done")];
    mock.plan = { source: "single", event_id: "s-done", host_id: "h1", host_name: "fw-a", created_at: "2026-12-01T10:00:00Z", label: "", lossy: false,
      items: [{ kind: "dns_host", action: "del", uuid: "u1", fields: {} }] };
    render(<AuditOperationDetail operation={OPERATION} />);
    fireEvent.click(await screen.findByTestId("audit-undo-s-done"));
    await screen.findByTestId("change-modal");
    mock.steps = [step("s-done"), step("s-undo")];
    fireEvent.click(screen.getByText("done"));
    await screen.findByTestId("audit-undo-s-undo");
    fireEvent.click(screen.getByText("close"));
    expect(screen.queryByTestId("change-modal")).toBeNull();
  });

  it("asks the server again for a second Undo of the same entry after the first was applied, and shows that it was already taken back", async () => {
    mock.steps = [step("s-done")];
    mock.plan = { source: "single", event_id: "s-done", host_id: "h1", host_name: "fw-a", created_at: "2026-12-01T10:00:00Z", label: "", lossy: false,
      items: [{ kind: "dns_host", action: "del", uuid: "u1", fields: {} }] };
    render(<AuditOperationDetail operation={OPERATION} />);
    fireEvent.click(await screen.findByTestId("audit-undo-s-done"));
    await screen.findByTestId("change-modal");
    mock.steps = [step("s-done"), step("s-undo")];
    fireEvent.click(screen.getByText("done"));
    await screen.findByTestId("audit-undo-s-undo");
    fireEvent.click(screen.getByText("close"));
    // the plan is never kept: the second click goes to the server, which now refuses
    mock.planError = { code: "NETWORK_UNDO_REFUSED", params: { reason: "already_undone" } };
    fireEvent.click(screen.getByTestId("audit-undo-s-done"));
    expect(await screen.findByTestId("audit-undo-error")).toHaveTextContent("network.undo.refused.already_undone");
    expect(mock.asked).toEqual([["h1", "s-done"], ["h1", "s-done"]]);
    expect(screen.queryByTestId("change-modal")).toBeNull();
  });
});
