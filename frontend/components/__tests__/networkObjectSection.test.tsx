import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const listNetworkObjects = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { listNetworkObjects: (...a: unknown[]) => listNetworkObjects(...a) },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string) => key,
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

import { NetworkObjectSection } from "@/components/NetworkObjectSection";

const renderIt = () =>
  render(<NetworkObjectSection hostId="h1" kind="dns_dot" title="DNS over TLS" reloadKey={0} readOnly={false} onChange={() => {}} />);

describe("NetworkObjectSection: a list the firewall does not deliver", () => {
  beforeEach(() => { listNetworkObjects.mockReset(); });

  it("names the missing privilege when the API user may not read the list (live 1.44, restricted user)", async () => {
    listNetworkObjects.mockResolvedValue({ available: false, reason: "forbidden", columns: ["enabled"], rows: [] });
    renderIt();
    expect(await screen.findByText("network.objectsForbidden")).toBeInTheDocument();
    expect(screen.queryByText("network.objectsUnavailable")).not.toBeInTheDocument();
    expect(screen.queryByText("network.loadFailed")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /network.rowAdd/ })).toBeDisabled();
  });

  it("keeps the old text when the version has no API for it", async () => {
    listNetworkObjects.mockResolvedValue({ available: false, columns: ["enabled"], rows: [] });
    renderIt();
    expect(await screen.findByText("network.objectsUnavailable")).toBeInTheDocument();
  });
});
