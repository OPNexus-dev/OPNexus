import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// A value the server refused keeps its reason: the sentence of the server is shown, translated, next to the code's text.
const m = vi.hoisted(() => ({ planConfig: vi.fn() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string) => key, ts: (text: string) => `translated(${text})`, locale: "en-GB", language: "en", errorMessage: () => "refused file" }),
}));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: vi.fn() }) }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));

import { ApiError } from "@/lib/api";
import Page from "../page";

describe("configuration import errors", () => {
  it("show the sentence of the server with the code", async () => {
    const error = new ApiError(422, "invalid", "CONFIG_INVALID");
    error.params = { errors: [{ code: "refused", path: "rules[0].source_port", line: 7, params: { message: "Quellport: nein" } }] } as unknown as Record<string, string>;
    m.planConfig.mockRejectedValue(error);
    render(<Page />);
    fireEvent.change(screen.getByLabelText("configCode.import.paste"), { target: { value: "opnexus_config: 1" } });
    fireEvent.click(screen.getByRole("button", { name: "configCode.import.plan" }));
    expect(await screen.findByText("configCode.err.refused: translated(Quellport: nein)")).toBeInTheDocument();
  });
});
