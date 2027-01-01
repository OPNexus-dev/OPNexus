"use client";

import { useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";
import type { Rule } from "@/lib/api";
import type { RuleDeleteChoice } from "@/components/RuleDeleteDialog";

/**
 * Delete several rules at once: the same two answers as for one rule (RuleDeleteDialog), neither pre-selected. "Keep" is impossible
 * as long as one of the rules has a change that still waits for its automatic undo. With only drafts there is nothing to choose.
 */
export function BulkDeleteRulesDialog({ rules, onChoose, onCancel }: { rules: Rule[]; onChoose: (choice: RuleDeleteChoice) => void; onCancel: () => void }) {
  const { t, tn } = useLanguage();
  const firewalls = Array.from(new Set(rules.flatMap((r) => r.deployments.map((d) => d.host_name)))).sort();
  const keepBlocked = rules.some((r) => r.deployments.some((d) => !!d.revert_deadline));
  const [choice, setChoice] = useState<RuleDeleteChoice | null>(firewalls.length === 0 || keepBlocked ? "everywhere" : null);
  return (
    <Modal title={tn("rules.bulkDelete.title", rules.length)} onClose={onCancel} confirmDiscard={false}>
      <div className="space-y-4">
        <ul className="max-h-40 space-y-1 overflow-y-auto rounded-lg bg-slate-50 p-3 text-sm">
          {rules.map((r) => <li key={r.id} className="break-words">{r.description}</li>)}
        </ul>
        {firewalls.length > 0 && <>
          <p className="text-sm text-slate-700">{tn("rules.bulkDelete.intro", firewalls.length)} <span className="break-all">{firewalls.join(", ")}</span></p>
          <fieldset className="space-y-2">
            <legend className="sr-only">{t("rules.deleteDialog.legend")}</legend>
            {(["keep", "everywhere"] as const).map((value) => {
              const blocked = value === "keep" && keepBlocked;
              return (
                <label key={value} className={`flex items-start gap-2 rounded-lg border p-3 text-sm ${blocked ? "cursor-not-allowed border-slate-200 opacity-70" : "cursor-pointer"} ${choice === value ? "border-brand-500 bg-brand-50/40" : "border-slate-200"}`}>
                  <input type="radio" name="bulk-delete-choice" className="mt-1" checked={choice === value} disabled={blocked} onChange={() => setChoice(value)} />
                  <span>
                    <span className="block font-medium text-slate-800">{t(`rules.deleteDialog.${value}`)}</span>
                    <span className="mt-0.5 block text-slate-600">{t(blocked ? "rules.deleteDialog.keepBlocked" : `rules.bulkDelete.${value}Hint`)}</span>
                  </span>
                </label>
              );
            })}
          </fieldset>
        </>}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onCancel}>{t("common.cancel")}</Button>
          <Button variant={choice === "everywhere" ? "danger" : "primary"} disabled={!choice} onClick={() => choice && onChoose(choice)}>
            {choice === "keep" ? t("rules.deleteDialog.goKeep") : tn("rules.bulkDelete.go", rules.length)}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
