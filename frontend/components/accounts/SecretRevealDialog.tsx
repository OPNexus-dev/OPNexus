"use client";

import { Copy, Download, Eye, EyeOff, TriangleAlert } from "lucide-react";
import { ReactNode, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { downloadText } from "@/lib/fwSecrets";

export interface RevealItem { label: string; value: string; /** Shown instead of `value` (grouped), the copy button still copies `value`. */ shown?: string }

/**
 * The ONE moment a new secret (an API key and its secret, a second-factor seed) is on screen. OPNexus keeps no copy: when this closes, the value is gone from the page
 * (the parent drops it) and cannot be fetched again. So the dialog does not close by accident: it needs the tick "I have saved it", and Esc, the cross or the button
 * without the tick ask first. Nothing here is written to storage, the address or the log.
 */
export function SecretRevealDialog({ title, warning, items, extra, download, onClose }: {
  title: string; warning: string; items: RevealItem[]; extra?: ReactNode;
  /** A file the person may save (key and secret in one text); the text is only in memory. */
  download?: { filename: string; text: string };
  onClose: () => void;
}) {
  const { t } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const [saved, setSaved] = useState(false);
  const [hidden, setHidden] = useState(false);

  async function copy(item: RevealItem) {
    try { await navigator.clipboard.writeText(item.value); toast.show(t("accounts.secrets.copied", { label: item.label }), "success", 2000); }
    catch { toast.show(t("accounts.secrets.copyFailed"), "danger"); }
  }

  async function leave() {
    if (saved || (await confirmAction(t("accounts.secrets.closeUnsaved"), { danger: true }))) onClose();
  }

  return (
    <Modal title={title} onClose={() => { void leave(); }} wide confirmDiscard={false}>
      <div role="alert" className="mb-4 flex gap-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
        <TriangleAlert size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
        <p>{warning}</p>
      </div>
      {extra}
      <div className="mb-2 flex justify-end">
        <Button variant="ghost" onClick={() => setHidden((h) => !h)} aria-pressed={hidden}>{hidden ? <Eye size={14} /> : <EyeOff size={14} />}{hidden ? t("accounts.secrets.showValues") : t("accounts.secrets.hideValues")}</Button>
      </div>
      <dl className="space-y-3">
        {items.map((item) => (
          <div key={item.label}>
            <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">{item.label}</dt>
            <dd className="mt-1 flex items-start gap-2">
              <code className="min-w-0 flex-1 break-all rounded-lg bg-slate-100 px-3 py-2 font-mono text-xs text-slate-900" data-testid="secret-value">{hidden ? "\u2022".repeat(Math.min(item.value.length, 32)) : (item.shown ?? item.value)}</code>
              <Button variant="outline" onClick={() => copy(item)} aria-label={t("accounts.secrets.copyOne", { label: item.label })}><Copy size={14} />{t("accounts.secrets.copy")}</Button>
            </dd>
          </div>
        ))}
      </dl>
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
        {download ? <Button variant="outline" onClick={() => downloadText(download.filename, download.text)}><Download size={14} />{t("accounts.secrets.download")}</Button> : <span />}
        <label className="flex items-center gap-2 text-sm text-slate-700">
          <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
          {t("accounts.secrets.saved")}
        </label>
      </div>
      <div className="mt-4 flex justify-end">
        <Button variant={saved ? "primary" : "ghost"} onClick={() => { void leave(); }}>{t("accounts.secrets.done")}</Button>
      </div>
    </Modal>
  );
}
