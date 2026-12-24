import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { translate } from "@/lib/i18n";

const lg = vi.hoisted(() => ({ language: "en" as "en" | "de" }));
vi.mock("@/components/LanguageProvider", () => {
  const useLanguage = () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => translate(lg.language, key, params),
    tn: (key: string) => key, ts: (s: string) => s, errorMessage: () => "err",
  });
  return { useLanguage };
});

import { ApprovalChangeTable } from "@/components/ApprovalChangeTable";
import { ApprovalStatusBadge } from "@/components/ApprovalBits";
import { StatusDot } from "@/components/ui/StatusDot";
import { Tooltip, InfoTip } from "@/components/ui/Tooltip";

describe("RV19: the approver's table", () => {
  it("shows readable field names and words, not the firewall's keys", () => {
    setViewport(1440);
    const changes = [
      { field: "enabled", before: "0", after: "1" }, { field: "ipprotocol", before: "inet", after: "inet6" },
      { field: "source_net", before: "any", after: "198.51.100.7" }, { field: "destination_net", before: "any", after: "203.0.113.7" },
      { field: "placement", before: "end", after: "top" }, { field: "action", before: "pass", after: "block" }, { field: "direction", before: "in", after: "out" },
    ];
    render(<ApprovalChangeTable preview={{ hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", changes }] }} />);
    for (const raw of ["enabled", "ipprotocol", "source_net", "destination_net", "placement"]) expect(screen.queryByText(raw)).toBeNull();
    expect(screen.getByText("IP version")).toBeInTheDocument();
    expect(screen.getByText("Position")).toBeInTheDocument();
    expect(screen.getAllByText("Source").length + screen.getAllByText("Destination").length).toBeGreaterThan(1);
    expect(screen.getByText("Block")).toBeInTheDocument();
    expect(screen.getByText("At the top")).toBeInTheDocument();
    expect(screen.getByText("IPv6")).toBeInTheDocument();
    expect(screen.getByText("Outgoing")).toBeInTheDocument();
  });
});

describe("RV19: the badge of a request whose roll-out was taken back", () => {
  const taken = { summary: { deployments: [{ host_id: "h", host_name: "fw", status: "reverted" }] } };
  it("is amber 'Taken back automatically' instead of the green 'Rolled out'", () => {
    render(<ApprovalStatusBadge status="executed" routeKey="rules.deploy" result={taken} />);
    expect(screen.getByText("Taken back automatically").className).toContain("tone-warning");
    expect(screen.queryByText("Rolled out")).toBeNull();
  });
  it("a confirmed roll-out stays 'Rolled out'", () => {
    render(<ApprovalStatusBadge status="executed" routeKey="rules.deploy" result={{ summary: { deployments: [{ host_id: "h", host_name: "fw", status: "success" }] } }} />);
    expect(screen.getByText("Rolled out").className).toContain("tone-success");
  });
});

describe("RV19: a firewall the list did not wait for", () => {
  it("reads 'Not read yet', not offline", () => {
    render(<StatusDot status="unknown" />);
    expect(screen.getByText("Not read yet")).toBeInTheDocument();
  });
});

describe("RV19: the tooltip of a button does not outlive the click", () => {
  it("closes on a click and stays closed while the focus comes back, opens again for a new visit", () => {
    render(<Tooltip content="Review and roll out"><button>rocket</button></Tooltip>);
    const button = screen.getByRole("button", { name: "rocket" });
    const wrap = button.parentElement as HTMLElement;
    fireEvent.mouseEnter(wrap);
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
    fireEvent.click(button);
    expect(screen.queryByRole("tooltip")).toBeNull();
    fireEvent.focus(button);                               // the dialog closed and gave the focus back
    expect(screen.queryByRole("tooltip")).toBeNull();
    fireEvent.mouseLeave(wrap);
    fireEvent.mouseEnter(wrap);                            // a new visit of the pointer
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
  });
  it("closes on blur and on leaving, as before", () => {
    render(<Tooltip content="Text"><button>b</button></Tooltip>);
    const wrap = screen.getByRole("button").parentElement as HTMLElement;
    fireEvent.focus(wrap);
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
    fireEvent.blur(wrap);
    expect(screen.queryByRole("tooltip")).toBeNull();
    fireEvent.mouseEnter(wrap);
    fireEvent.mouseLeave(wrap);
    expect(screen.queryByRole("tooltip")).toBeNull();
  });
  it("the info icon still opens by a tap (click)", () => {
    render(<InfoTip text="Explanation" label="info" />);
    const button = screen.getByRole("button", { name: "info" });
    fireEvent.mouseEnter(button.parentElement as HTMLElement);
    fireEvent.click(button);
    expect(screen.getByRole("tooltip")).toBeInTheDocument();
  });
});
