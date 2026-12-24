import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api";

// RV7 B1: a 422 list of the schema check reaches the page as a sentence that names the field, in the language of the page; never as pydantic's text.
const answer = (detail: unknown) => vi.fn().mockResolvedValue({ ok: false, status: 422, statusText: "Unprocessable", json: () => Promise.resolve({ detail }) });

describe("api: the 422 list of the schema check", () => {
  beforeEach(() => { localStorage.setItem("opnexus-language", "en"); });
  afterEach(() => { vi.unstubAllGlobals(); localStorage.removeItem("opnexus-language"); });

  it("names the field of a missing value (English)", async () => {
    vi.stubGlobal("fetch", answer([{ loc: ["body", "server_private_key"], msg: "Field required", type: "missing" }]));
    await expect(api.createWireguardTunnel({} as never)).rejects.toMatchObject({ status: 422, message: "Server private key is required. Please fill it in." });
  });

  it("is German in the German UI and counts the characters", async () => {
    localStorage.setItem("opnexus-language", "de");
    vi.stubGlobal("fetch", answer([{ loc: ["body", "peer_name"], msg: "String should have at least 3 characters", type: "string_too_short" }]));
    await expect(api.createWireguardTunnel({} as never)).rejects.toMatchObject({ message: "Peer-Name ist zu kurz: Es werden mindestens 3 Zeichen benötigt." });
  });

  it("never lets a raw pydantic text through", async () => {
    vi.stubGlobal("fetch", answer([{ loc: ["body", "x"], msg: "Input should be a valid dictionary or object to extract fields from", type: "model_attributes_type" }]));
    const error = await api.createWireguardTunnel({} as never).catch((e) => e);
    expect(error.message).toBe("X is not valid. Please check it.");
  });
});
