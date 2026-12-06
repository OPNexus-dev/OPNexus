"use client";

import clsx from "clsx";
import { Check } from "lucide-react";
import { useId } from "react";
import { Select } from "@/components/ui/Field";
import { useBreakpoint } from "@/lib/useBreakpoint";

export interface StepperStep {
  key: string;
  label: string;
  /** Cannot be opened from the bar (a step the person has not reached yet, or one that cannot be left again). */
  disabled?: boolean;
}

export interface StepperPhone {
  /** "Step 3 of 6 · Values": shown instead of the bar on a phone. */
  summary: string;
  /** Accessible name of the menu that lists the steps. */
  menuLabel: string;
}

/**
 * The step bar of an assistant (the setup assistant, the blueprint wizard): a labelled list of buttons, the current step has
 * `aria-current="step"`, finished steps show a check mark. The page moves the focus to the heading of the new step after a change.
 * With `phone` the bar becomes the summary line plus a native menu on a phone (a row of pills does not fit 375 px); without it the
 * bar is the same on every screen.
 */
export function Stepper({ steps, step, onGo, label, phone }: { steps: StepperStep[]; step: number; onGo: (index: number) => void; label: string; phone?: StepperPhone }) {
  const menuId = useId();
  const onPhone = useBreakpoint() === "phone";

  if (phone && onPhone) {
    return (
      <nav aria-label={label} className="space-y-2">
        <p className="text-sm font-medium text-slate-700" aria-live="polite">{phone.summary}</p>
        <Select aria-label={phone.menuLabel} id={menuId} value={String(step)} onChange={(e) => onGo(Number(e.target.value))}>
          {steps.map((s, index) => (
            <option key={s.key} value={index} disabled={s.disabled && index !== step}>{index + 1}. {s.label}</option>
          ))}
        </Select>
      </nav>
    );
  }

  return (
    <nav aria-label={label}>
      <ol className="flex flex-wrap gap-2">
        {steps.map((s, index) => {
          const current = index === step;
          const done = index < step;
          return (
            <li key={s.key}>
              <button
                type="button"
                aria-current={current ? "step" : undefined}
                disabled={s.disabled && !current}
                onClick={() => onGo(index)}
                className={clsx(
                  "inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm font-medium transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand-500 disabled:cursor-not-allowed disabled:opacity-60 [@media(pointer:coarse)]:min-h-11",
                  current ? "border-brand-500 bg-brand-500 text-white" : done ? "border-slate-300 text-slate-700 hover:bg-slate-100" : "border-slate-200 text-slate-500 hover:bg-slate-100"
                )}
              >
                <span
                  aria-hidden="true"
                  className={clsx("flex h-5 w-5 items-center justify-center rounded-full text-xs", current ? "bg-white/25" : done ? "bg-emerald-100 text-emerald-700" : "bg-slate-100")}
                >
                  {done ? <Check size={12} /> : index + 1}
                </span>
                {s.label}
              </button>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
