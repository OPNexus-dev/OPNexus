import { render, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// A link from the global search (1.44, WP-13) opens Network > DNS for the firewall that holds the hit: ?host=<id> wins over the firewall the page remembers.
let query = "";
const getHostNetwork = vi.fn();
const router = { replace: vi.fn(), push: vi.fn() };
vi.mock("next/navigation", () => ({ useParams: () => ({ tab: "dns" }), useSearchParams: () => new URLSearchParams(query), useRouter: () => router }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-a" }, { id: "h2", name: "fw-b" }, { id: "h3", name: "fw-c" }]),
    getHostNetwork: (id: string) => { getHostNetwork(id); return new Promise(() => {}); },
  },
}));

import NetworkLayout from "../[tab]/layout";
import NetworkPage from "../[tab]/page";

// Since 1.47 (A-16) the frame (firewall, inventory, dialog) is the layout and the content is the page below it.
const Page = () => <NetworkLayout><NetworkPage /></NetworkLayout>;

describe("Network page: the firewall named in the link", () => {
  beforeEach(() => { getHostNetwork.mockClear(); sessionStorage.clear(); query = ""; });

  it("opens the firewall of the link, not the remembered one", async () => {
    sessionStorage.setItem("opnexus-network-host", "h3");
    query = "host=h2&q=host-a.example.test";
    render(<Page />);
    await waitFor(() => expect(getHostNetwork).toHaveBeenCalledWith("h2"));
    expect(getHostNetwork).not.toHaveBeenCalledWith("h3");
    expect(sessionStorage.getItem("opnexus-network-host")).toBe("h2");
  });

  it("keeps the remembered firewall without a link, and ignores a firewall that does not exist", async () => {
    sessionStorage.setItem("opnexus-network-host", "h3");
    const first = render(<Page />);
    await waitFor(() => expect(getHostNetwork).toHaveBeenCalledWith("h3"));
    first.unmount();
    getHostNetwork.mockClear();
    query = "host=gone";
    render(<Page />);
    await waitFor(() => expect(getHostNetwork).toHaveBeenCalledWith("h3"));
    expect(getHostNetwork).not.toHaveBeenCalledWith("gone");
  });
});
