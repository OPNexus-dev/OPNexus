import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { reviewActionClass } from "@/lib/firewallTwins";

// RV35: the "Blocked" badge of a review dialog was drawn in link blue, like "Create new"; it must carry the red of the refusal below it.
describe("the tone of the badge next to a firewall in a review dialog", () => {
  it("is red for a refusal and the link tone for every other action", () => {
    expect(reviewActionClass("blocked")).toContain("text-red-700");
    for (const key of ["create", "update", "linked", "retained", "disabled"]) expect(reviewActionClass(key)).toBe("text-sky-700");
  });

  it("is used by every review dialog: none draws its action badge in a fixed colour", () => {
    const root = join(__dirname, "..", "..", "components");
    const files = [...readdirSync(root).filter((f) => f.endsWith(".tsx")).map((f) => join(root, f)), ...readdirSync(join(root, "ids")).filter((f) => f.endsWith(".tsx")).map((f) => join(root, "ids", f))];
    const fixed = files.filter((f) => /className="text-sky-700">\{t\(`review\.actions\./.test(readFileSync(f, "utf8")));
    expect(fixed.map((f) => f.replace(root, ""))).toEqual([]);
  });
});
