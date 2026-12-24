import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";

// H1: the list must not show the green "pinned" shield for a connection that is not checked (verify_tls off): the client ignores a pin then.
describe("hosts list: the pinned shield", () => {
  it("is shown only when the pin is stored AND the certificate is checked", () => {
    const source = fs.readFileSync(path.join(__dirname, "..", "page.tsx"), "utf8");
    expect(source).toContain("host.tls_pinned && host.verify_tls ?");
    expect(source).not.toMatch(/\{host\.tls_pinned \? <ShieldCheck/);
  });
});
