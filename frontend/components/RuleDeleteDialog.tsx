"use client";

import { useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";

export type RuleDeleteChoice = "keep" | "everywhere";

/**
 * What to do with a central rule that sits on firewalls (U1). Deleting it used to take the rule off every firewall without a choice - also a rule that was only adopted to
 * look at it. Two answers: stop managing it in OPNexus and keep it on the firewalls (nothing is sent to them), or delete it
 * everywhere. Each firewall is named with what happens to the rule there. RV21a U5: neither is pre-selected (a person who rolled the rule out themselves expects it to go,
 * one who adopted it expects it to stay, and a wrong default is either a rule nobody tracks any more or one that cannot be brought back): the person chooses, the button stays
 * grey until then. Only when "keep" is impossible, the one answer left is selected.
 */
export function RuleDeleteDialog({ name, firewalls, keepBlocked = false, onChoose, onCancel }: {
  name: string;
  firewalls: string[];
  /** A change on a firewall is still waiting for its automatic undo: letting go would leave it there untracked, so "keep" cannot be chosen (the server refuses it too). */
  keepBlocked?: boolean;
  onChoose: (choice: RuleDeleteChoice) => void;
  onCancel: () => void;
}) {
  const { t, tn } = useLanguage();
  const [choice, setChoice] = useState<RuleDeleteChoice | null>(keepBlocked ? "everywhere" : null);
  return (
    <Modal title={t("rules.deleteDialog.title", { name })} onClose={onCancel} confirmDiscard={false}>
      <div className="space-y-4">
        <p className="text-sm text-slate-700">{tn("rules.deleteDialog.intro", firewalls.length)} {!choice && t("rules.deleteDialog.choose")}</p>
        <fieldset className="space-y-2">
          <legend className="sr-only">{t("rules.deleteDialog.legend")}</legend>
          {(["keep", "everywhere"] as const).map((value) => {
            const blocked = value === "keep" && keepBlocked;
            return (
            <label key={value} className={`flex items-start gap-2 rounded-lg border p-3 text-sm ${blocked ? "cursor-not-allowed border-slate-200 opacity-70" : "cursor-pointer"} ${choice === value ? "border-brand-500 bg-brand-50/40" : "border-slate-200"}`}>
              <input type="radio" name="rule-delete-choice" className="mt-1" checked={choice === value} disabled={blocked} onChange={() => setChoice(value)} />
              <span>
                <span className="block font-medium text-slate-800">{t(`rules.deleteDialog.${value}`)}</span>
                <span className="mt-0.5 block text-slate-600">{t(blocked ? "rules.deleteDialog.keepBlocked" : `rules.deleteDialog.${value}Hint`)}</span>
              </span>
            </label>
            );
          })}
        </fieldset>
        {choice && <ul className="space-y-1 rounded-lg bg-slate-50 p-3 text-sm" aria-label={t("rules.deleteDialog.perFirewall")}>
          {firewalls.map((host) => (
            <li key={host} className="flex flex-wrap gap-x-2">
              <strong className="break-all">{host}</strong>
              <span className={choice === "keep" ? "text-slate-600" : "text-red-700"}>{t(choice === "keep" ? "rules.deleteDialog.staysOn" : "rules.deleteDialog.removedFrom")}</span>
            </li>
          ))}
        </ul>}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onCancel}>{t("common.cancel")}</Button>
          <Button variant={choice === "everywhere" ? "danger" : "primary"} disabled={!choice} onClick={() => choice && onChoose(choice)}>{t(choice === "everywhere" ? "rules.deleteDialog.goEverywhere" : choice === "keep" ? "rules.deleteDialog.goKeep" : "rules.deleteDialog.goChoose")}</Button>
        </div>
      </div>
    </Modal>
  );
}
