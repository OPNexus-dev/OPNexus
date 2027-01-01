import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn() }), useParams: () => ({ host: "h1" }) }));
vi.mock("@/lib/api", () => ({
  api: { listHosts: vi.fn().mockResolvedValue([{ id: "h1", name: "fw-a" }]), guardedChangeProtection: vi.fn().mockResolvedValue({ plugin: "not_installed" }) },
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));

import SetupInstallPage from "@/app/guarded-change/setup/[host]/install/page";
import { PLUGIN_INSTALL_COMMAND, PLUGIN_PACKAGE } from "@/lib/guardedChangePackage";

describe("the install page of the plugin", () => {
  it("builds one line that downloads, checks and only then installs", () => {
    expect(PLUGIN_INSTALL_COMMAND).toBe(
      `fetch -o /tmp/gc.pkg https://github.com/OPNexus-dev/OPNexus/releases/download/${PLUGIN_PACKAGE.release}/os-guarded-change-alpha-${PLUGIN_PACKAGE.version}.pkg`
      + ` && sha256 -c ${PLUGIN_PACKAGE.sha256} /tmp/gc.pkg && pkg add -f /tmp/gc.pkg`);
    expect(PLUGIN_INSTALL_COMMAND).not.toContain("<");
  });

  it("shows that line and copies it", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<SetupInstallPage />);
    expect(screen.getByText(PLUGIN_INSTALL_COMMAND)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "guarded_change.basic.copy" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "guarded_change.basic.copied" })).toBeInTheDocument());
    expect(writeText).toHaveBeenCalledWith(PLUGIN_INSTALL_COMMAND);
  });
});
