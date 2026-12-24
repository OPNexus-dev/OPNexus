import { fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { FormError } from "@/components/ui/FormError";

function Demo() {
  const [error, setError] = useState<string | null>("Tunnel network: Please enter an IP address");
  return (
    <form onChange={() => setError(null)}>
      <FormError error={error} />
      <input aria-label="address" />
    </form>
  );
}

describe("FormError (RV9 UX-1/UX-2)", () => {
  it("shows the error as an alert and scrolls it into view", () => {
    const scroll = vi.fn();
    Element.prototype.scrollIntoView = scroll;
    render(<Demo />);
    expect(screen.getByRole("alert")).toHaveTextContent("Tunnel network");
    expect(scroll).toHaveBeenCalled();
  });
  it("is gone with the next edit and renders nothing without an error", () => {
    Element.prototype.scrollIntoView = vi.fn();
    render(<Demo />);
    fireEvent.change(screen.getByLabelText("address"), { target: { value: "192.0.2.1/24" } });
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
