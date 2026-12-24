import { render } from "@testing-library/react";
import { useEffect, useState } from "react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));
import { ToastProvider, useToast } from "@/components/ui/Toast";

// U3b B2: the value of the toast context was a new object on every render, so every component that listed `toast` in the dependencies of an effect (to show an error
// once) ran again after each toast and showed it again: a role without a right got nine red toasts.
describe("the toast context", () => {
  it("stays the same object while a toast is shown, so an effect that depends on it runs once", () => {
    const runs = vi.fn();
    function Probe() {
      const toast = useToast();
      const [asked, setAsked] = useState(false);
      useEffect(() => { runs(); toast.show("refused", "danger"); setAsked(true); }, [toast]);
      return <p>{asked ? "asked" : "not yet"}</p>;
    }
    render(<ToastProvider><Probe /></ToastProvider>);
    expect(runs).toHaveBeenCalledTimes(1);
  });
});
