import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ notificationChannels: vi.fn(), createNotificationChannel: vi.fn(), updateNotificationChannel: vi.fn(), testNotificationChannel: vi.fn(), deleteNotificationChannel: vi.fn() }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", errorMessage: (_e: unknown, fallback: string) => fallback,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
const toast = vi.hoisted(() => ({ show: () => {} }));      // one object: a new one per render would make the section read its list again and again
vi.mock("@/components/ui/Toast", () => ({ useToast: () => toast }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true }));

import { NotificationChannelsSection } from "@/components/NotificationChannelsSection";

const TOKEN = "azGDORePK8gMaC0QOYAMyEEuzJnyUi";
const USER = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG";

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  m.notificationChannels.mockResolvedValue([]);
  m.createNotificationChannel.mockResolvedValue({});
});

async function openForm(type: string, name: string) {
  render(<NotificationChannelsSection />);
  fireEvent.click(await screen.findByRole("button", { name: "settings.channels.add" }));
  fireEvent.change(await screen.findByLabelText("settings.channels.type"), { target: { value: type } });
  fireEvent.change(screen.getByLabelText("settings.channels.name"), { target: { value: name } });
}

describe("the Slack channel", () => {
  it("is offered, and its only credential is the webhook address", async () => {
    await openForm("slack", "Ops");
    fireEvent.change(screen.getByLabelText(/settings.channels.secret.slack/), { target: { value: "https://hooks.slack.com/services/T/B/x" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.createNotificationChannel).toHaveBeenCalledWith({
      name: "Ops", channel_type: "slack", enabled: true, config: {}, secret: "https://hooks.slack.com/services/T/B/x",
    }));
  });
});

describe("the Pushover channel", () => {
  it("joins the API token and the user key into the one stored credential and sends priority and device", async () => {
    await openForm("pushover", "Julian");
    fireEvent.change(screen.getByLabelText("settings.channels.field.device"), { target: { value: "iphone" } });
    fireEvent.change(screen.getByLabelText(/settings.channels.pushover.token/), { target: { value: ` ${TOKEN} ` } });
    fireEvent.change(screen.getByLabelText("settings.channels.pushover.user"), { target: { value: USER } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.createNotificationChannel).toHaveBeenCalledWith({
      name: "Julian", channel_type: "pushover", enabled: true, config: { priority: 1, device: "iphone" }, secret: `${TOKEN}:${USER}`,
    }));
  });

  it("does not offer the emergency priority", async () => {
    await openForm("pushover", "Julian");
    const priority = screen.getByLabelText("settings.channels.field.priority") as HTMLInputElement;
    expect(priority.min).toBe("-1");
    expect(priority.max).toBe("1");
  });

  const stored = {
    id: "c1", name: "Julian", channel_type: "pushover", enabled: true, config: { priority: 1 }, secret_set: true, created_at: "x", updated_at: "u1",
  };

  it("keeps the stored credentials when editing without new ones", async () => {
    m.notificationChannels.mockResolvedValue([stored]);
    m.updateNotificationChannel.mockResolvedValue({});
    render(<NotificationChannelsSection />);
    fireEvent.click(await screen.findByRole("button", { name: "settings.channels.editAction" }));
    fireEvent.change(await screen.findByLabelText("settings.channels.field.device"), { target: { value: "pixel-7" } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.updateNotificationChannel).toHaveBeenCalledTimes(1));
    expect(m.updateNotificationChannel.mock.calls[0][1]).not.toHaveProperty("secret");
    expect(m.updateNotificationChannel.mock.calls[0][1]).toMatchObject({ config: { priority: 1, device: "pixel-7" } });
  });

  it("refuses half a pair instead of storing a credential that cannot work", async () => {
    m.notificationChannels.mockResolvedValue([stored]);
    render(<NotificationChannelsSection />);
    fireEvent.click(await screen.findByRole("button", { name: "settings.channels.editAction" }));
    fireEvent.change(await screen.findByLabelText(/settings.channels.pushover.token/), { target: { value: TOKEN } });
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("settings.channels.pushover.both");
    expect(m.updateNotificationChannel).not.toHaveBeenCalled();
  });
});

describe("the last failed delivery of a channel (live test B F5)", () => {
  const channel = (over: Record<string, unknown>) => ({ id: "c1", name: "Ops", channel_type: "slack", enabled: true, config: {}, secret_set: true, created_at: "", updated_at: "", ...over });

  it("is written under the channel, without an address or token, and only for a channel that failed", async () => {
    m.notificationChannels.mockResolvedValue([
      channel({ last_error: "Zustellung fehlgeschlagen (HTTP 404)", last_error_at: "2026-12-17T10:00:00Z" }),
      channel({ id: "c2", name: "Fine" }),
    ]);
    render(<NotificationChannelsSection />);
    const line = await screen.findByTestId("channel-last-error");
    expect(line).toHaveTextContent("settings.channels.lastError");
    expect(line).toHaveTextContent("Zustellung fehlgeschlagen (HTTP 404)");
    expect(screen.getAllByTestId("channel-last-error")).toHaveLength(1);
  });

  it("is read again after the test button, so a new failure shows at once", async () => {
    m.notificationChannels.mockResolvedValueOnce([channel({})]).mockResolvedValue([channel({ last_error: "Zustellung fehlgeschlagen (HTTP 502)", last_error_at: "2026-12-17T10:00:00Z" })]);
    m.testNotificationChannel.mockRejectedValue(new Error("502"));
    render(<NotificationChannelsSection />);
    await screen.findByText("Ops");
    expect(screen.queryByTestId("channel-last-error")).toBeNull();
    fireEvent.click(await screen.findByRole("button", { name: "settings.channels.test" }));
    expect(await screen.findByTestId("channel-last-error")).toHaveTextContent("HTTP 502");
  });
});
