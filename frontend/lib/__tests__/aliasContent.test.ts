import { describe, expect, it } from "vitest";

import { aliasContentKey } from "@/lib/aliasContent";

const same = (a: string, b: string) => aliasContentKey(a) === aliasContentKey(b);

describe("aliasContentKey", () => {
  it("ignores the order and blanks, nothing else", () => {
    expect(same("1024:65535\n319:320", " 319:320 \n\n1024:65535\n")).toBe(true);
    expect(same("10.0.0.1\n!10.0.0.2", "10.0.0.1\n10.0.0.2")).toBe(false);
    expect(same("a\na\nb", "a\nb\nb")).toBe(false);
    expect(same("10.0.0.1\n!10.0.0.1", "!10.0.0.1\n10.0.0.1")).toBe(false);      // contradicts itself: the order counts
  });
});
