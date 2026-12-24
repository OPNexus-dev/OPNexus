"use client";

import { useEffect, useRef } from "react";

/**
 * The error of a form that failed on the server (RV9 UX-1/UX-2): placed at the TOP of the form and scrolled into view when it appears, so a long dialog that scrolls inside
 * its box does not hide it at the bottom while the person is looking at the save button. The text already names the field (`validationText`). Put `onChange={clear}` on the
 * `<form>` so the line disappears with the next edit instead of staying next to a value that has been corrected.
 */
export function FormError({ error, className }: { error: string | null | undefined; className?: string }) {
  const ref = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (error) ref.current?.scrollIntoView?.({ block: "nearest", behavior: "smooth" });
  }, [error]);
  if (!error) return null;
  return <p ref={ref} role="alert" className={className ?? "rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700"}>{error}</p>;
}
