import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ sampleStorage: vi.fn() }));
const lang = vi.hoisted(() => ({ t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key), locale: "en-GB" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { SampleStorage } from "../SampleStorage";

const GB = 1024 ** 3;
const report = (over: Record<string, unknown> = {}) => ({ used_bytes: GB, samples: 1200, oldest_at: null, expected_bytes: 2 * GB, disk_free_bytes: 10 * GB, disk_total_bytes: 40 * GB, ...over });

describe("what the measurements take", () => {
  beforeEach(() => { m.sampleStorage.mockReset(); });

  it("says what they take now, what the settings lead to and what is free", async () => {
    m.sampleStorage.mockResolvedValue(report());
    render(<SampleStorage />);
    const line = await screen.findByTestId("sample-storage");
    expect(line.textContent).toContain('settings.storage.samples {"used":"1 GB","count":"1,200"}');
    expect(line.textContent).toContain('settings.storage.expected {"expected":"2 GB"}');
    expect(line.textContent).toContain('settings.storage.free {"free":"10 GB"}');
    expect(line.textContent).not.toContain("settings.storage.tight");
  });

  it("warns when the free space does not hold what the settings lead to", async () => {
    m.sampleStorage.mockResolvedValue(report({ expected_bytes: 20 * GB, disk_free_bytes: 3 * GB }));
    render(<SampleStorage />);
    expect((await screen.findByTestId("sample-storage")).textContent).toContain("settings.storage.tight");
  });

  it("shows nothing when it cannot be read", async () => {
    m.sampleStorage.mockRejectedValue(new Error("403"));
    const { container } = render(<SampleStorage />);
    await waitFor(() => expect(m.sampleStorage).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });
});
