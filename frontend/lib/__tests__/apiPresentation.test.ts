import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "@/lib/api";
import { PRESENTATION_MAP_KEY, resetPresentationForTests, setPresentationActive } from "@/lib/presentation";

const fetchMock = vi.fn();
const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));

beforeEach(() => {
  resetPresentationForTests();
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => { vi.unstubAllGlobals(); resetPresentationForTests(); });

describe("the API layer in presentation mode", () => {
  it("passes answers through untouched while the mode is off", async () => {
    fetchMock.mockReturnValue(json([{ id: "1", name: "kunde-fw", base_url: "https://10.1.2.3", status: "online" }]));
    const hosts = await api.listHosts();
    expect(hosts[0]).toMatchObject({ name: "kunde-fw", base_url: "https://10.1.2.3" });
  });

  it("masks the answers before a page sees them, the same way every time", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json([{ id: "1", name: "kunde-fw", base_url: "https://10.1.2.3", status: "online" }]));
    const first = await api.listHosts();
    const second = await api.listHosts();
    expect(first[0]).toMatchObject({ id: "1", name: "fw-01", base_url: "https://192.0.2.3", status: "online" });
    expect(second).toEqual(first);
    fetchMock.mockImplementation(() => json({ recent_activity: [{ id: "a", actor: "julian", host_name: "kunde-fw", message: "kunde-fw at 10.1.2.4", kind: "rule", action: "create", status: "success" }], hosts: [], pending_actions: [] }));
    const dash = await api.dashboard();
    expect(dash.recent_activity[0]).toMatchObject({ actor: "user-01", host_name: "fw-01", message: "fw-01 at 192.0.2.4", kind: "rule" });
  });

  it("refuses every write without sending it, with a clear error, but lets signing out through", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json({ authenticated: false }));
    for (const call of [
      () => api.deleteHost("1", "x"),
      () => api.updateHost("1", { name: "x" }),
      () => api.createHost({ name: "x", base_url: "https://10.0.0.1", api_key: "k", api_secret: "s", verify_tls: false, enabled: true }),
    ]) {
      const error = await call().then(() => null, (e) => e);
      expect(error).toBeInstanceOf(ApiError);
      expect((error as ApiError).code).toBe("PRESENTATION_MODE");
    }
    expect(fetchMock).not.toHaveBeenCalled();
    await api.logout();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("signing out throws away the table of real values and stand-ins (P12 N-3)", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json([{ id: "1", name: "kunde-fw", base_url: "https://10.1.2.3", status: "online" }]));
    await api.listHosts();
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).toContain("10.1.2");               // the table holds the real value: that is what must not stay
    fetchMock.mockImplementation(() => json({ authenticated: false }));
    await api.logout();
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).toBeNull();
  });

  it("first visit of the audit page: the firewall names of the operations and of the sentences are replaced before any other page named them (live test B, F1)", async () => {
    setPresentationActive(true);
    const hosts = [{ id: "11111111-1111-1111-1111-111111111111", name: "kunde-fw-1", base_url: "https://10.1.2.3", cluster_name: "kunde-ha" }];
    const audit = { total: 1, offset: 0, limit: 50, items: [{ correlation_id: "c1", actor: "julian", kind: "network", action: "update", entity_id: null, entity_name: "LAN", entities: 1,
      hosts: [{ id: "11111111-1111-1111-1111-111111111111", name: "kunde-fw-1" }, { id: null, name: "geloescht-fw" }], result: "success", message: "kunde-fw-1 in kunde-ha updated", steps: 2, comment: null }] };
    fetchMock.mockImplementation((url: string) => json(String(url).endsWith("/api/hosts") ? hosts : audit));
    const page = await api.auditOperations();
    expect(String(fetchMock.mock.calls[0][0])).toMatch(/\/api\/hosts$/);
    expect(JSON.stringify(page)).not.toMatch(/kunde|geloescht/);
    expect(page.items[0].hosts.map((h) => h.name)).toEqual(["fw-01", "fw-02"]);
    expect(page.items[0].message).toBe("fw-01 in cluster-01 updated");
    await api.auditOperations();
    expect(fetchMock.mock.calls.filter(([url]) => String(url).endsWith("/api/hosts"))).toHaveLength(1);     // the list is read once per session
  });

  it("refuses downloads, which carry the real names", async () => {
    setPresentationActive(true);
    const error = await api.exportConfig().then(() => null, (e) => e);
    expect((error as ApiError).code).toBe("PRESENTATION_MODE");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("masks what a refusal names", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json({ detail: "Host kunde-fw (10.9.9.9) ist nicht erreichbar" }, 502));
    const error = await api.hostMaintenance("1").then(() => null, (e) => e);
    expect((error as ApiError).message).not.toContain("10.9.9.9");
    expect((error as ApiError).message).toContain("192.0.2.9");
  });

  it("writes work again once the mode is off", async () => {
    setPresentationActive(true);
    setPresentationActive(false);
    fetchMock.mockImplementation(() => Promise.resolve(new Response(null, { status: 204 })));
    await api.deleteHost("1", "x");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
