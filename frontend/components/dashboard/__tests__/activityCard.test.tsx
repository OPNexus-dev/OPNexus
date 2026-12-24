import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { translate, type Language } from "@/lib/i18n";

const language: Language = "en";

vi.mock("@/components/LanguageProvider", async () => {
  const { translateServerText } = await vi.importActual<typeof import("@/lib/i18n")>("@/lib/i18n");
  return {
    useLanguage: () => ({
      language: "en", locale: "en-GB",
      t: (key: string, params?: Record<string, string | number>) => translate(language, key, params),
      ts: (s: string) => translateServerText("en", s),
    }),
  };
});

import { ActivityCard } from "../ActivityCard";

const row = (over: Record<string, unknown> = {}) => ({ id: "a1", kind: "rule", action: "deploy", status: "success", entity_name: "Firewall accounts viewed (settings matrix)", host_name: "test-fw-4",
  actor: "anna", created_at: "2026-12-20T10:00:00Z", message: null, ...over });

describe("R-C C15: the activity card on a phone", () => {
  it("lets a long row wrap to two lines on a narrow screen instead of cutting it with an ellipsis, and keeps one line from the small breakpoint up", () => {
    render(<ActivityCard summary={{ hosts: [], pending_actions: [], recent_activity: [row()] } as never} />);
    const title = screen.getByTestId("activity-title");
    expect(title.className).toContain("line-clamp-2");
    expect(title.className).toContain("sm:truncate");
    expect(title.className).toContain("[overflow-wrap:anywhere]");
    expect(title.className.split(" ")).not.toContain("truncate");               // the bare class would cut it on every width
  });
});
