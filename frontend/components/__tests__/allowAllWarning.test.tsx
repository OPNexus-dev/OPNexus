import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { AllowAllWarning } from "@/components/AllowAllWarning";

// 1.48 S3: a new rule has no source and destination; "any" to "any" in a pass rule is named as what it is.
const rule = (over: Partial<{ action: string; source_net: string; destination_net: string; destination_port: string | null }> = {}) =>
  ({ action: "pass", source_net: "any", destination_net: "any", destination_port: null, ...over });

describe("AllowAllWarning", () => {
  it("warns for pass any to any", () => {
    render(<AllowAllWarning rule={rule({ source_net: " Any " })} />);
    expect(screen.getByRole("alert")).toBeInTheDocument();
  });

  it.each([
    ["block", rule({ action: "block" })],
    ["a source", rule({ source_net: "10.0.0.0/8" })],
    ["a destination", rule({ destination_net: "LAN_NET" })],
    ["a destination port", rule({ destination_port: "443" })],
    ["nothing chosen yet", rule({ source_net: "", destination_net: "" })],
  ])("stays quiet with %s", (_name, value) => {
    render(<AllowAllWarning rule={value} />);
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
