"use client";

import { Button } from "@/components/ui/Button";
import { useLanguage } from "@/components/LanguageProvider";
import type { EditConflict } from "@/lib/editConflict";
import clsx from "clsx";
import { useState } from "react";

/**
 * "Changed in the meantime" (R23): shown instead of the generic save error when somebody else saved the same object first. What the
 * user typed stays in the form until "Reload" fetches the current values (which then replace the input). Put it next to the save button.
 * `onReload` fetches the object again and fills the form from it (that also clears the conflict); if it throws, the notice says so.
 */
export function ConflictNotice({ conflict, onReload, className }: { conflict: EditConflict; onReload: () => void | Promise<void>; className?: string }) {
  const { t, locale, errorMessage } = useLanguage();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const parsed = conflict.at ? new Date(conflict.at) : null;
  const when = conflict.at ? (parsed && !Number.isNaN(parsed.getTime()) ? parsed.toLocaleString(locale) : conflict.at) : null;

  async function reload() {
    setBusy(true);
    setFailed("");
    try {
      await onReload();
    } catch (e) {
      setFailed(errorMessage(e, "common.requestFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      role="alert"
      data-testid="edit-conflict"
      className={clsx("space-y-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]", className)}
    >
      <p className="font-medium">{t("editConflict.title")}</p>
      <p>{conflict.by ? (when ? t("editConflict.by", { by: conflict.by, at: when }) : t("editConflict.byOnly", { by: conflict.by })) : t("editConflict.unknown")}</p>
      <p>{t("editConflict.keep")}</p>
      {failed && <p className="font-medium">{failed}</p>}
      <Button type="button" variant="outline" onClick={reload} loading={busy}>{t("editConflict.reload")}</Button>
    </div>
  );
}
