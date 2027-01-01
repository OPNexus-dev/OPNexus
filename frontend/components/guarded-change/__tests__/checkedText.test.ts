import { describe, expect, it } from "vitest";
import { translate } from "@/lib/i18n";
import { checkedText } from "../OperationDetail";

const GERMAN = "de" as const;
const t = (key: string, params?: Record<string, string>) => translate(GERMAN, key, params);

describe("what the effect proof compared, in the reader's language", () => {
  it("names the plugin's fixed sentences", () => {
    expect(checkedText("active rule representation and position compared (not a full semantic analysis)", t)).toBe(t("guarded_change.checked.rule"));
    expect(checkedText("loaded pf table equals the requested entries", t)).toBe(t("guarded_change.checked.alias"));
    expect(checkedText("ifconfig vlan0.20: the device is gone", t)).toContain("vlan0.20");
  });
  it("shows a sentence it does not know as it came", () => {
    expect(checkedText("something a newer plugin says", t)).toBe("something a newer plugin says");
  });
});
