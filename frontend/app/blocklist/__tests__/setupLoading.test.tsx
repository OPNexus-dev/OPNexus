import { act, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// While the firewalls are still being read the set-up page must not claim there are none.
const s = vi.hoisted(() => ({ resolve: null as unknown as (hosts: unknown[]) => void }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }) }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/api", () => ({
  api: {
    listHosts: () => new Promise((resolve) => { s.resolve = resolve; }),
    listGroups: () => Promise.resolve([]),
  },
}));

import BlocklistSetupPage from "../setup/page";

describe("block list set-up page", () => {
  it("shows loading first, and 'no hosts' only after an empty answer", async () => {
    render(<BlocklistSetupPage />);
    expect(screen.getByText("common.loading")).toBeInTheDocument();
    expect(screen.queryByText("rules.noHosts")).toBeNull();
    await act(async () => { s.resolve([]); });
    expect(screen.getByText("rules.noHosts")).toBeInTheDocument();
    expect(screen.queryByText("common.loading")).toBeNull();
  });
});
