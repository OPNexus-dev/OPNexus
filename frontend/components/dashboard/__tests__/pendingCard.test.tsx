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

import { PendingCard } from "../PendingCard";

const item = (kind: string, status: string) => ({ kind, status, entity_name: "u2-ids-b", host_name: "test-fw-5", message: null, created_at: "2026-12-20T10:00:00Z", link: "/ids/rollouts" });

describe("PendingCard names the kind of every open action in words (U4 B3)", () => {
  it("shows the IDS profile and the IDS roll-out by name, not as ids_profile / ids_rollout", () => {
    render(<PendingCard summary={{ hosts: [], recent_activity: [], pending_actions: [item("ids_profile", "pending"), item("ids_rollout", "pending")] }} />);
    expect(screen.getByText(/IDS\/IPS profile/)).toBeInTheDocument();
    expect(screen.getByText(/IDS roll-out/)).toBeInTheDocument();
    expect(screen.queryByText(/ids_profile|ids_rollout/)).toBeNull();
  });

  it("reads a kind and a status nobody wrote a text for as words", () => {
    render(<PendingCard summary={{ hosts: [], recent_activity: [], pending_actions: [item("brand_new_kind", "half_done")] }} />);
    expect(screen.getByText(/Brand new kind/)).toBeInTheDocument();
    expect(screen.getByText("Half done")).toBeInTheDocument();
  });
});
