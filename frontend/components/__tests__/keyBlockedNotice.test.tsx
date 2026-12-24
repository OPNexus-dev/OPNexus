import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => englishLanguage() };
});
import { KeyBlockedNotice } from "@/components/vpn/KeyBlockedNotice";

describe("KeyBlockedNotice (RV7 B2): a roll-out stopped by a missing key says so and how to fix it", () => {
  it("says it is blocked, names the key and tells to edit the entry", () => {
    render(<KeyBlockedNotice missing={["server_private_key"]} />);
    const note = screen.getByTestId("key-blocked");
    expect(note).toHaveTextContent(/Roll-out is blocked: a key is not stored yet \(Server private key\)\./);
    expect(note).toHaveTextContent(/edit the entry, type the key and save it/);
  });
  it("names both keys of a WireGuard tunnel", () => {
    render(<KeyBlockedNotice missing={["server_private_key", "peer_psk_material"]} />);
    expect(screen.getByTestId("key-blocked")).toHaveTextContent("keys are not stored yet (Server private key, Peer PSK)");
  });
  it("shows nothing when no key is missing", () => {
    render(<KeyBlockedNotice missing={[]} />);
    expect(screen.queryByTestId("key-blocked")).toBeNull();
  });
});
