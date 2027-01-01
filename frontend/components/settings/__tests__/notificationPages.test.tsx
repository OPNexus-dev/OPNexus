import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// 1.48: the alarm timing is a threshold and sits on that page; what is rarely needed on the channels page is folded away (and stays mounted).
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));
vi.mock("@/lib/usePermissions", () => ({ usePermissions: () => ({ loaded: true, known: false, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/settings/SettingsLocks", () => ({ SettingsLocks: () => null }));
vi.mock("@/components/settings/NotificationSettingsForm", () => ({ NotificationSettingsForm: ({ part }: { part: string }) => <p>form {part}</p> }));
vi.mock("@/components/NotificationChannelsSection", () => ({ NotificationChannelsSection: () => null }));
vi.mock("@/components/SystemSettingsSection", () => ({ SystemSettingsSection: ({ groups }: { groups: string[] }) => <p>system {groups.join(",")}</p> }));

import { SettingsArea } from "@/components/settings/SettingsArea";

describe("the notification pages", () => {
  it("channels: the external monitoring and mail block is there, closed at first; no alarm timing", () => {
    render(<SettingsArea slug="notifications" />);
    const block = screen.getByText("system integrations");
    expect(block.closest("details")).not.toBeNull();
    expect(block.closest("details")!.open).toBe(false);
    expect(screen.queryByText("system notifications")).toBeNull();
  });

  it("thresholds: the form and the alarm timing", () => {
    render(<SettingsArea slug="notification-limits" />);
    expect(screen.getByText("form limits")).toBeTruthy();
    expect(screen.getByText("system notifications").closest("details")).toBeNull();
  });
});
