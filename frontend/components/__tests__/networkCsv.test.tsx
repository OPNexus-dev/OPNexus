import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CsvParse } from "@/lib/networkCsv";
import { NETWORK_CHANGED_EVENT } from "@/lib/events";

const exportNetworkCsv = vi.fn();
const parseNetworkCsv = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { exportNetworkCsv: (...a: unknown[]) => exportNetworkCsv(...a), parseNetworkCsv: (...a: unknown[]) => parseNetworkCsv(...a) },
}));
const held = { leases: true };
vi.mock("@/lib/usePermissions", () => ({ useHolds: (p: string) => (p === "hosts.leases" ? held.leases : true), useCan: () => true }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (e: unknown, fallback = "common.requestFailed") => (e as { code?: string } | null)?.code ?? fallback,
  }),
}));
// The batch dialog has its own tests: here it only shows what it was given.
const modal = { props: null as null | Record<string, unknown> };
vi.mock("@/components/network/NetworkBatchModal", () => ({
  NetworkBatchModal: (props: Record<string, unknown> & { onClose: () => void; onDone: () => void }) => {
    modal.props = props;
    return <div data-testid="batch-modal"><button onClick={props.onDone}>finish</button><button onClick={props.onClose}>close</button></div>;
  },
}));

import { DhcpCsv } from "@/components/network/DhcpCsv";
import { DnsCsv } from "@/components/network/DnsCsv";
import type { DhcpServices } from "@/lib/dhcp";
import type { HostNetwork } from "@/lib/api";

const network = { host_id: "h1", host_name: "fw-a", interfaces: [], vlans: [], vips: [], gateways: [], routes: [], management_device: null, can_configure_interfaces: true, unavailable: [] } as unknown as HostNetwork;
const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (kea: boolean, dnsmasq: boolean, isc: boolean): DhcpServices => ({ backend: "kea", kea: state(kea), dnsmasq: state(dnsmasq), isc: state(isc), unavailable: [] });
const props = { network, onChange: vi.fn(), readOnly: false };

const parsed = (over: Partial<CsvParse> = {}): CsvParse => ({
  kind: "kea_reservation", encoding: "utf-8", delimiter: ",", columns: [],
  rows: [
    { line: 2, verdict: "new", label: "192.0.2.71", uuid: null, values: {}, changes: [], error: null },
    { line: 3, verdict: "change", label: "192.0.2.51", uuid: "u1", values: {}, changes: [{ field: "description", before: "a", after: "b" }, { field: "hostname", before: "old", after: "" }], error: null },
    { line: 4, verdict: "same", label: "192.0.2.50", uuid: "u2", values: {}, changes: [], error: null },
  ],
  counts: { rows: 3, new: 1, change: 1, same: 1, error: 0 },
  batch: { items: [{ kind: "kea_reservation", action: "add", fields: { ip_address: "192.0.2.71" } }, { kind: "kea_reservation", action: "set", uuid: "u1", fields: { description: "b" } }], source: "csv", label: "CSV kea_reservation" },
  lines: [2, 3], can_preview: true, ...over,
});

function file(text: string, size?: number) {
  const f = new File([text], "x.csv", { type: "text/csv" });
  Object.defineProperty(f, "arrayBuffer", { value: async () => new TextEncoder().encode(text).buffer });
  if (size !== undefined) Object.defineProperty(f, "size", { value: size });
  return f;
}
const choose = async (f: File) => { await act(async () => { fireEvent.change(screen.getByTestId("csv-file"), { target: { files: [f] } }); }); };

beforeEach(() => {
  exportNetworkCsv.mockReset();
  parseNetworkCsv.mockReset();
  held.leases = true;
  modal.props = null;
});

describe("CSV card of the DHCP page", () => {
  it("shows nothing while the services are unknown and nothing when none is installed", () => {
    expect(render(<DhcpCsv {...props} services={null} />).container).toBeEmptyDOMElement();
    expect(render(<DhcpCsv {...props} services={services(false, false, false)} />).container).toBeEmptyDOMElement();
  });

  it("offers a download for each installed service and an import for all but ISC, which OPNexus never writes", () => {
    render(<DhcpCsv {...props} services={services(true, true, true)} />);
    for (const k of ["kea_reservation", "dhcp_host", "isc_staticmap"]) expect(screen.getByTestId(`csv-download-${k}`)).toBeEnabled();
    expect(screen.getByTestId("csv-import-kea_reservation")).toBeEnabled();
    expect(screen.getByTestId("csv-import-dhcp_host")).toBeEnabled();
    expect(screen.queryByTestId("csv-import-isc_staticmap")).toBeNull();
  });

  it("offers no download of device data without hosts.leases and says why; the import stays", () => {
    held.leases = false;
    render(<DhcpCsv {...props} services={services(true, false, false)} />);
    expect(screen.queryByTestId("csv-download-kea_reservation")).toBeNull();
    expect(within(screen.getByTestId("csv-kind-kea_reservation")).getByText("network.csv.needsLeases")).toBeInTheDocument();
    expect(screen.getByTestId("csv-import-kea_reservation")).toBeEnabled();
  });

  it("greys out the import for a read-only account", () => {
    render(<DhcpCsv {...props} readOnly services={services(true, false, false)} />);
    expect(screen.getByTestId("csv-import-kea_reservation")).toBeDisabled();
  });

  it("downloads the file of the kind it was asked for", async () => {
    exportNetworkCsv.mockResolvedValue({ blob: new Blob(["a"]), filename: "fw-a-dhcp_host.csv" });
    const create = vi.fn(() => "blob:x");
    (URL as unknown as { createObjectURL: unknown }).createObjectURL = create;
    (URL as unknown as { revokeObjectURL: unknown }).revokeObjectURL = vi.fn();
    render(<DhcpCsv {...props} services={services(true, true, false)} />);
    await act(async () => { fireEvent.click(screen.getByTestId("csv-download-dhcp_host")); });
    expect(exportNetworkCsv).toHaveBeenCalledWith("h1", "dhcp_host");
    expect(create).toHaveBeenCalledTimes(1);
  });

  it("warns when the file holds only the first lines of a longer list", async () => {
    exportNetworkCsv.mockResolvedValue({ blob: new Blob(["a"]), filename: "fw-a.csv", truncated: true });
    (URL as unknown as { createObjectURL: unknown }).createObjectURL = vi.fn(() => "blob:x");
    (URL as unknown as { revokeObjectURL: unknown }).revokeObjectURL = vi.fn();
    render(<DhcpCsv {...props} services={services(true, false, false)} />);
    await act(async () => { fireEvent.click(screen.getByTestId("csv-download-kea_reservation")); });
    expect(screen.getByTestId("csv-notice")).toHaveTextContent("network.csv.truncated 5000");
    exportNetworkCsv.mockResolvedValue({ blob: new Blob(["a"]), filename: "fw-a.csv", truncated: false });
    await act(async () => { fireEvent.click(screen.getByTestId("csv-download-kea_reservation")); });
    expect(screen.queryByTestId("csv-notice")).toBeNull();
  });

  it("says when a download is refused", async () => {
    exportNetworkCsv.mockRejectedValue({ code: "CSV_THROTTLED" });
    render(<DhcpCsv {...props} services={services(true, false, false)} />);
    await act(async () => { fireEvent.click(screen.getByTestId("csv-download-kea_reservation")); });
    expect(screen.getByTestId("csv-error")).toHaveTextContent("CSV_THROTTLED");
  });
});

describe("importing a file", () => {
  const open = () => render(<DhcpCsv {...props} services={services(true, true, false)} />);

  it("sends the bytes of the file with the kind that was chosen, shows a verdict per line and opens the batch dialog with the rows and their lines", async () => {
    parseNetworkCsv.mockResolvedValue(parsed());
    open();
    fireEvent.click(screen.getByTestId("csv-import-dhcp_host"));
    await choose(file("a,b"));
    expect(parseNetworkCsv).toHaveBeenCalledWith("h1", "dhcp_host", btoa("a,b"));
    expect(screen.getByTestId("csv-summary")).toHaveTextContent("3|1|1|1|0");
    for (const line of [2, 3, 4]) expect(screen.getByTestId(`csv-row-${line}`)).toBeInTheDocument();
    expect(screen.getByTestId("csv-row-3")).toHaveTextContent("network.field.hostname: old → network.csv.cleared");      // a field that is emptied says so (not the dash of "was empty")
    expect(screen.queryByTestId("batch-modal")).toBeNull();
    fireEvent.click(screen.getByTestId("csv-apply"));
    expect(screen.getByTestId("batch-modal")).toBeInTheDocument();
    expect(modal.props).toMatchObject({ hostId: "h1", hostName: "fw-a", lines: [2, 3], request: { source: "csv", items: [{ action: "add" }, { action: "set", uuid: "u1" }] } });
  });

  it("offers no apply while a line has an error and names the lines", async () => {
    parseNetworkCsv.mockResolvedValue(parsed({
      rows: [{ line: 2, verdict: "new", label: "x", uuid: null, values: {}, changes: [], error: null }, { line: 5, verdict: "error", label: "", uuid: null, values: {}, changes: [], error: { code: "formula", params: { column: "description" } } }],
      counts: { rows: 2, new: 1, change: 0, same: 0, error: 1 }, batch: null, lines: [], can_preview: false,
    }));
    open();
    fireEvent.click(screen.getByTestId("csv-import-kea_reservation"));
    await choose(file("x"));
    expect(screen.queryByTestId("csv-apply")).toBeNull();
    expect(screen.getByTestId("csv-fix-first")).toHaveTextContent("5");
    expect(screen.getByTestId("csv-row-5")).toHaveTextContent("network.csv.rowError.formula");
  });

  it("offers no apply for a file that changes nothing", async () => {
    parseNetworkCsv.mockResolvedValue(parsed({ batch: null, lines: [], can_preview: false, counts: { rows: 1, new: 0, change: 0, same: 1, error: 0 } }));
    open();
    fireEvent.click(screen.getByTestId("csv-import-kea_reservation"));
    await choose(file("x"));
    expect(screen.queryByTestId("csv-apply")).toBeNull();
    expect(screen.getByText("network.csv.nothingToDo")).toBeInTheDocument();
  });

  it("warns that a Windows-1252 file was read as such", async () => {
    parseNetworkCsv.mockResolvedValue(parsed({ encoding: "cp1252" }));
    open();
    fireEvent.click(screen.getByTestId("csv-import-kea_reservation"));
    await choose(file("x"));
    expect(screen.getByText("network.csv.encodingNote")).toBeInTheDocument();
  });

  it("does not send a file over 256 KiB or an empty one", async () => {
    open();
    fireEvent.click(screen.getByTestId("csv-import-kea_reservation"));
    await choose(file("x", 256 * 1024 + 1));
    expect(screen.getByTestId("csv-error")).toHaveTextContent("network.csv.invalid.too_large");
    await choose(file("", 0));
    expect(screen.getByTestId("csv-error")).toHaveTextContent("network.csv.invalid.empty");
    expect(parseNetworkCsv).not.toHaveBeenCalled();
  });

  it("shows the refusal of the server and no table", async () => {
    parseNetworkCsv.mockRejectedValue({ code: "CSV_INVALID" });
    open();
    fireEvent.click(screen.getByTestId("csv-import-kea_reservation"));
    await choose(file("x"));
    expect(screen.getByTestId("csv-error")).toHaveTextContent("CSV_INVALID");
    expect(screen.queryByTestId("csv-result")).toBeNull();
  });

  it("after the batch was applied the verdicts are gone and the page is asked to read the firewall again", async () => {
    parseNetworkCsv.mockResolvedValue(parsed());
    const seen = vi.fn();
    window.addEventListener(NETWORK_CHANGED_EVENT, seen);
    open();
    fireEvent.click(screen.getByTestId("csv-import-kea_reservation"));
    await choose(file("x"));
    fireEvent.click(screen.getByTestId("csv-apply"));
    await act(async () => { fireEvent.click(screen.getByText("finish")); });
    window.removeEventListener(NETWORK_CHANGED_EVENT, seen);
    expect(seen).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByTestId("csv-result")).toBeNull());
    expect(screen.getByTestId("csv-done")).toBeInTheDocument();
    expect(screen.getByTestId("batch-modal")).toBeInTheDocument();      // RV15a H2: the parse is gone, the result view of the dialog stays until it is closed
  });

  it("closing the batch dialog keeps the verdicts for another try", async () => {
    parseNetworkCsv.mockResolvedValue(parsed());
    open();
    fireEvent.click(screen.getByTestId("csv-import-kea_reservation"));
    await choose(file("x"));
    fireEvent.click(screen.getByTestId("csv-apply"));
    fireEvent.click(screen.getByText("close"));
    expect(screen.queryByTestId("batch-modal")).toBeNull();
    expect(screen.getByTestId("csv-result")).toBeInTheDocument();
  });
});

describe("CSV card of the DNS page", () => {
  it("offers the Unbound export without hosts.leases (no personal data) and the import", () => {
    held.leases = false;
    render(<DnsCsv {...props} />);
    expect(screen.getByTestId("csv-download-dns_host")).toBeEnabled();
    expect(screen.getByTestId("csv-import-dns_host")).toBeEnabled();
    expect(screen.queryByText("network.csv.needsLeases")).toBeNull();
  });
});
