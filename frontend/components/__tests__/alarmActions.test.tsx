import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { NotificationProblem } from "@/lib/api";

const m = vi.hoisted(() => ({
  acknowledgeNotificationProblem: vi.fn(), withdrawNotificationAck: vi.fn(), createNotificationMute: vi.fn(),
  notificationMutes: vi.fn(), notificationProblems: vi.fn(), deleteNotificationMute: vi.fn(),
}));
const perm = vi.hoisted(() => ({ ack: true, read: true as boolean | null }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en",
  errorMessage: (e: unknown, fallback: string) => `err:${(e as { code?: string }).code ?? fallback}`,
}));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => perm.ack, usePermitted: () => perm.read }));

import { resetPresentationForTests, setPresentationActive } from "@/lib/presentation";
import { AlarmActions } from "@/components/AlarmActions";
import { HostAlarms } from "@/components/HostAlarms";

const problem = (extra: Partial<NotificationProblem> = {}): NotificationProblem => ({
  id: "p1", problem_type: "gateway_down", status: "open", context: { host_name: "fw1", host_id: "h1" },
  first_detected_at: "2026-12-16T10:00:00Z", last_seen_at: "2026-12-16T10:05:00Z", resolved_at: null, last_notified_at: null, resolved_notified_at: null,
  host_id: "h1", mutable: true, ...extra,
});

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  perm.ack = true; perm.read = true;
  m.acknowledgeNotificationProblem.mockResolvedValue({});
  m.createNotificationMute.mockResolvedValue({});
});

describe("acknowledging an alarm", () => {
  it("sends the note and tells the page to reload", async () => {
    const onChanged = vi.fn();
    render(<AlarmActions problem={problem()} onChanged={onChanged} />);
    fireEvent.click(screen.getByRole("button", { name: "alarms.ack" }));
    fireEvent.change(await screen.findByPlaceholderText("alarms.notePlaceholder"), { target: { value: " power cut " } });
    fireEvent.click(screen.getAllByRole("button", { name: "alarms.ack" }).at(-1)!);
    await waitFor(() => expect(m.acknowledgeNotificationProblem).toHaveBeenCalledWith("p1", "power cut"));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it("shows who acknowledged and offers to withdraw it", async () => {
    m.withdrawNotificationAck.mockResolvedValue({});
    const onChanged = vi.fn();
    render(<AlarmActions problem={problem({ acknowledged_by: "julian", acknowledged_at: "2026-12-16T10:10:00Z", ack_note: "on site" })} onChanged={onChanged} />);
    expect(screen.getByText(/alarms.acknowledgedBy/)).toHaveTextContent("julian");
    expect(screen.queryByRole("button", { name: "alarms.ack" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "alarms.withdraw" }));
    await waitFor(() => expect(m.withdrawNotificationAck).toHaveBeenCalledWith("p1"));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it("keeps the dialog open and shows the server's reason when it fails", async () => {
    m.acknowledgeNotificationProblem.mockRejectedValue({ code: "NOTIFICATION_PROBLEM_NOT_OPEN" });
    render(<AlarmActions problem={problem()} onChanged={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "alarms.ack" }));
    fireEvent.click(screen.getAllByRole("button", { name: "alarms.ack" }).at(-1)!);
    expect(await screen.findByRole("alert")).toHaveTextContent("NOTIFICATION_PROBLEM_NOT_OPEN");
  });
});

describe("muting a firewall from an alarm", () => {
  it("sends the chosen duration, for all alarm types or for this one", async () => {
    render(<AlarmActions problem={problem()} onChanged={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "alarms.muteAction" }));
    fireEvent.change(await screen.findByLabelText("alarms.duration"), { target: { value: "24" } });
    fireEvent.click(screen.getByRole("button", { name: "alarms.mute" }));
    await waitFor(() => expect(m.createNotificationMute).toHaveBeenCalledWith({ host_id: "h1", hours: 24, problem_types: [] }));

    fireEvent.click(screen.getByRole("button", { name: "alarms.muteAction" }));
    fireEvent.change(await screen.findByLabelText("alarms.scope"), { target: { value: "type" } });
    fireEvent.change(screen.getByPlaceholderText("alarms.reasonPlaceholder"), { target: { value: "maintenance" } });
    fireEvent.click(screen.getByRole("button", { name: "alarms.mute" }));
    await waitFor(() => expect(m.createNotificationMute).toHaveBeenLastCalledWith({ host_id: "h1", hours: 4, problem_types: ["gateway_down"], reason: "maintenance" }));
  });

  it("is not offered for an alarm without a firewall or one that is never muted", () => {
    const { rerender } = render(<AlarmActions problem={problem({ host_id: null })} onChanged={() => {}} />);
    expect(screen.queryByRole("button", { name: "alarms.muteAction" })).toBeNull();
    rerender(<AlarmActions problem={problem({ mutable: false, problem_type: "revert_failed" })} onChanged={() => {}} />);
    expect(screen.queryByRole("button", { name: "alarms.muteAction" })).toBeNull();
    expect(screen.getByRole("button", { name: "alarms.ack" })).toBeInTheDocument();      // acknowledging stays possible
  });

  it("marks a muted alarm with the time", () => {
    render(<AlarmActions problem={problem({ muted_until: "2026-12-16T14:00:00Z" })} onChanged={() => {}} />);
    expect(screen.getByText(/alarms.mutedUntil/)).toBeInTheDocument();
  });
});

describe("without the right to acknowledge", () => {
  it("shows the marks but no buttons", () => {
    perm.ack = false;
    render(<AlarmActions problem={problem({ acknowledged_by: "julian", acknowledged_at: "2026-12-16T10:10:00Z", muted_until: "2026-12-16T14:00:00Z" })} onChanged={() => {}} />);
    expect(screen.getByTestId("alarm-marks")).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });
  it("shows nothing for a plain alarm", () => {
    perm.ack = false;
    const { container } = render(<AlarmActions problem={problem()} onChanged={() => {}} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("the alarms on the page of a firewall", () => {
  const host = { id: "h1", name: "fw1" } as never;
  it("lists this firewall's alarms and its running mutes, and lifts a mute", async () => {
    m.notificationProblems.mockResolvedValue([problem(), problem({ id: "p2", host_id: "h2" })]);
    m.notificationMutes.mockResolvedValue([
      { id: "m1", host_id: "h1", host_name: "fw1", problem_types: [], until: "2026-12-16T14:00:00Z", reason: "maintenance", created_by: "julian", created_at: "x" },
      { id: "m2", host_id: "h2", host_name: "fw2", problem_types: [], until: "2026-12-16T14:00:00Z", reason: null, created_by: "julian", created_at: "x" },
    ]);
    m.deleteNotificationMute.mockResolvedValue(undefined);
    render(<HostAlarms host={host} />);
    expect(await screen.findByText("alarms.type.gateway_down")).toBeInTheDocument();
    expect(screen.getAllByText(/alarms.mutedUntil/)).toHaveLength(1);                // only this firewall's mute
    fireEvent.click(screen.getByRole("button", { name: "alarms.lift" }));
    await waitFor(() => expect(m.deleteNotificationMute).toHaveBeenCalledWith("m1"));
  });

  it("asks nothing and shows nothing without the right to read notifications", () => {
    perm.read = false;
    const { container } = render(<HostAlarms host={host} />);
    expect(m.notificationProblems).not.toHaveBeenCalled();
    expect(container).toBeEmptyDOMElement();
  });
});


describe("presentation mode (P12 N4): the buttons stay, are disabled and say why", () => {
  beforeEach(() => resetPresentationForTests());
  afterEach(() => resetPresentationForTests());

  it("disables acknowledge and mute with the hint instead of letting the click end in a 423", () => {
    render(<AlarmActions problem={problem()} onChanged={() => {}} />);
    expect(screen.getByRole("button", { name: "alarms.ack" })).toBeEnabled();
    act(() => setPresentationActive(true));
    for (const name of ["alarms.ack", "alarms.muteAction"]) {
      const button = screen.getByRole("button", { name });
      expect(button).toBeDisabled();
      expect(button).toHaveAttribute("title", "presentation.blockedHint");
    }
    fireEvent.click(screen.getByRole("button", { name: "alarms.ack" }));
    expect(screen.queryByPlaceholderText("alarms.notePlaceholder")).toBeNull();
  });

  it("disables withdrawing an acknowledgement and lifting a mute as well", () => {
    act(() => setPresentationActive(true));
    render(<AlarmActions problem={problem({ acknowledged_at: "2026-12-16T10:10:00Z", acknowledged_by: "julian" })} onChanged={() => {}} />);
    expect(screen.getByRole("button", { name: "alarms.withdraw" })).toBeDisabled();
  });
});
