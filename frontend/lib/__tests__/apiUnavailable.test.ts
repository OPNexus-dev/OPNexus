import { beforeEach, describe, expect, it, vi } from "vitest";

const fetchMock = vi.fn();
vi.stubGlobal("fetch", fetchMock);

import { api, ApiError } from "@/lib/api";

describe("API errors when the server side is down", () => {
  beforeEach(() => { fetchMock.mockReset(); });

  it("a failed connection becomes NETWORK_UNREACHABLE, not a bare TypeError", async () => {
    fetchMock.mockRejectedValue(new TypeError("Failed to fetch"));
    const error = await api.me().catch((e) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error.code).toBe("NETWORK_UNREACHABLE");
    expect(error.status).toBe(0);
    expect(error.message).not.toMatch(/Failed to fetch/);
    expect(error.message.length).toBeGreaterThan(20);
  });

  it.each([502, 503, 504])("a %i with no JSON of ours becomes BACKEND_UNAVAILABLE", async (status) => {
    fetchMock.mockResolvedValue(new Response("<html>Bad Gateway</html>", { status, statusText: "Bad Gateway" }));
    const error = await api.me().catch((e) => e);
    expect(error.code).toBe("BACKEND_UNAVAILABLE");
    expect(error.message).not.toBe("Bad Gateway");
  });

  it("the JSON body the proxy sends is read the same way", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: { code: "BACKEND_UNAVAILABLE", params: { status: "502" } } }), { status: 502 }));
    const error = await api.me().catch((e) => e);
    expect(error.code).toBe("BACKEND_UNAVAILABLE");
  });

  it("an answer of the application itself keeps its own code (NODE_FENCED is a 503 too)", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ detail: { code: "NODE_FENCED" } }), { status: 503 }));
    const error = await api.me().catch((e) => e);
    expect(error.code).toBe("NODE_FENCED");
  });
});
