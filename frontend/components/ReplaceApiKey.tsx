"use client";

import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { api, Host } from "@/lib/api";
import { KeyRound } from "lucide-react";
import { useState } from "react";

/** New API key and secret for an existing firewall (it was reset, the key was renewed). The server tries them before it stores them. */
export function ReplaceApiKey({ host, onReplaced }: { host: Host; onReplaced: (host: Host) => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [key, setKey] = useState("");
  const [secret, setSecret] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function close() {
    setOpen(false);
    setKey("");
    setSecret("");
    setError(null);
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const updated = await api.replaceHostCredentials(host.id, { api_key: key, api_secret: secret });
      close();
      toast.show(t("hostDetail.apiKey.done", { name: host.name }), "success");
      onReplaced(updated);
    } catch (err) {
      setError(errorMessage(err, "hostDetail.apiKey.failed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <>
      <Button variant="ghost" onClick={() => setOpen(true)}>
        <KeyRound size={14} />
        {t("hostDetail.apiKey.button")}
      </Button>
      {open && (
        <Modal title={t("hostDetail.apiKey.title", { name: host.name })} onClose={close}>
          <form onSubmit={submit} className="space-y-4">
            <p className="text-sm text-slate-600">{t("hostDetail.apiKey.intro")}</p>
            <FieldGroup label="API-Key">
              <Input required autoComplete="off" spellCheck={false} value={key} onChange={(e) => setKey(e.target.value)} />
            </FieldGroup>
            <FieldGroup label="API-Secret">
              <Input required type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} />
            </FieldGroup>
            {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <Button type="button" variant="ghost" onClick={close}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={saving} loading={saving}>{t("hostDetail.apiKey.submit")}</Button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}
