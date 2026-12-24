import { describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({ getHostInterfaces: vi.fn(), getHostAliases: vi.fn(), getHostProtocols: vi.fn() }));
vi.mock("@/lib/api", () => ({ api }));

import { streamHostLookups, type HostLookups } from "@/lib/hostLookups";

const tick = () => new Promise((r) => setTimeout(r, 0));

// RV27 F-3b: one unreachable firewall must not degrade the choices of the dialogs.
describe("streamHostLookups", () => {
  it("offers the interfaces of the firewall that answered as soon as it answered, while the dead one is still pending", async () => {
    let failDead: (e: Error) => void = () => {};
    api.getHostInterfaces.mockImplementation((id: string) => id === "dead" ? new Promise((_, rej) => { failDead = rej; }) : Promise.resolve([{ name: "wan", label: "WAN" }]));
    const seen: HostLookups[] = [];
    streamHostLookups(["dead", "ok"], {}, (s) => seen.push(s));
    await tick();
    const first = seen[seen.length - 1];
    expect(first.interfaces).toEqual([{ name: "wan", label: "WAN" }]);
    expect(first.pending).toBe(1);
    expect(first.failedHostIds).toEqual([]);
    failDead(new Error("502"));
    await tick();
    const last = seen[seen.length - 1];
    expect(last.interfaces).toEqual([{ name: "wan", label: "WAN" }]);       // still the list of the one that answered
    expect(last.failedHostIds).toEqual(["dead"]);
    expect(last.pending).toBe(0);
  });

  it("has no interfaces only when no firewall answered, and names every failed one", async () => {
    api.getHostInterfaces.mockRejectedValue(new Error("502"));
    const seen: HostLookups[] = [];
    streamHostLookups(["a", "b"], {}, (s) => seen.push(s));
    await tick();
    expect(seen[seen.length - 1]).toMatchObject({ interfaces: [], failedHostIds: ["a", "b"], pending: 0 });
  });

  it("merges aliases and protocols of the firewalls that answered, in host order, and ignores the failing one", async () => {
    api.getHostInterfaces.mockResolvedValue([]);
    api.getHostAliases.mockImplementation((id: string) => id === "dead" ? Promise.reject(new Error("502")) : Promise.resolve([{ name: "web", type: "host", description: "", content: "1" }]));
    api.getHostProtocols.mockImplementation((id: string) => id === "dead" ? Promise.reject(new Error("502")) : Promise.resolve([{ name: "any", label: "any" }, { name: "tcp", label: "TCP" }]));
    const seen: HostLookups[] = [];
    streamHostLookups(["dead", "ok"], { aliases: true, protocols: true }, (s) => seen.push(s));
    await tick();
    const last = seen[seen.length - 1];
    expect(last.aliases.map((a) => a.name)).toEqual(["web"]);
    expect(last.protocols.map((p) => p.name)).toEqual(["any", "tcp"]);
  });

  it("says nothing after it was stopped", async () => {
    api.getHostInterfaces.mockResolvedValue([{ name: "wan", label: "WAN" }]);
    const onChange = vi.fn();
    const stop = streamHostLookups(["a"], {}, onChange);
    stop();
    await tick();
    expect(onChange).not.toHaveBeenCalled();
  });
});
