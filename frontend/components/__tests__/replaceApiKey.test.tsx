import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const calls: unknown[] = [];
let fail = false;
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { replaceHostCredentials: (id: string, data: unknown) => {
    calls.push([id, data]);
    return fail ? Promise.reject(new actual.ApiError(422, "refused", "HOST_CONNECTION_FAILED", { reason: "credentials" })) : Promise.resolve({ id, name: "fw" });
  } } };
});

import { ReplaceApiKey } from "@/components/ReplaceApiKey";
import type { Host } from "@/lib/api";

const host = { id: "h1", name: "fw" } as Host;

function fill() {
  fireEvent.click(screen.getByRole("button", { name: "hostDetail.apiKey.button" }));
  fireEvent.change(screen.getByLabelText("API-Key"), { target: { value: "new-key" } });
  fireEvent.change(screen.getByLabelText("API-Secret"), { target: { value: "new-secret" } });
  fireEvent.click(screen.getByRole("button", { name: "hostDetail.apiKey.submit" }));
}

beforeEach(() => { calls.length = 0; fail = false; });

describe("replace the API key of a host", () => {
  it("sends the new pair and closes on success", async () => {
    const replaced = vi.fn();
    render(<ReplaceApiKey host={host} onReplaced={replaced} />);
    fill();
    await waitFor(() => expect(replaced).toHaveBeenCalled());
    expect(calls).toEqual([["h1", { api_key: "new-key", api_secret: "new-secret" }]]);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("stays open with the reason when the firewall refuses", async () => {
    fail = true;
    const replaced = vi.fn();
    render(<ReplaceApiKey host={host} onReplaced={replaced} />);
    fill();
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(replaced).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog")).toBeTruthy();
  });
});
