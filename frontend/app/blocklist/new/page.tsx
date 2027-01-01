"use client";

import { Suspense, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { api, BlocklistWarning } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { FormError } from "@/components/ui/FormError";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";

const HOURS = [1, 24, 24 * 7, 24 * 30];

export default function BlockAddressPage() {
  const { t } = useLanguage();
  return <Suspense fallback={<Loading>{t("common.loading")}</Loading>}><BlockAddressForm /></Suspense>;
}

function BlockAddressForm() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const params = useSearchParams();
  const readOnly = useReadOnlyFor("policy.write");
  const [address, setAddress] = useState(params.get("address") ?? "");
  const [reason, setReason] = useState("");
  const [hours, setHours] = useState("24");
  const [warnings, setWarnings] = useState<BlocklistWarning[] | null>(null);
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (warnings === null) {
        // First the check: a refusal is an error, a note is shown and has to be ticked before the second press.
        const checked = await api.checkBlockAddress(address.trim());
        if (checked.warnings.length > 0) {
          setWarnings(checked.warnings);
          return;
        }
      }
      await api.addBlock({ address: address.trim(), reason: reason.trim(), hours: hours ? Number(hours) : null, acknowledge: accepted });
      router.push("/blocklist");
    } catch (err) {
      setError(errorMessage(err, "blocklist.addFailed"));
    } finally {
      setBusy(false);
    }
  }

  const blocked = !!warnings && !accepted;
  return (
    <div className="max-w-xl">
      <PageHeader title={t("blocklist.add")} back={{ href: "/blocklist", label: t("blocklist.title") }} />
      <Card className="p-5">
        <form onSubmit={submit} className="space-y-4">
          <FormError error={error} />
          <FieldGroup label={t("blocklist.address")}>
            <Input required value={address} maxLength={64} placeholder="203.0.113.7" onChange={(e) => { setAddress(e.target.value); setWarnings(null); setAccepted(false); setError(null); }} />
          </FieldGroup>
          <FieldGroup label={t("blocklist.reason")}>
            <Input required value={reason} maxLength={255} onChange={(e) => setReason(e.target.value)} />
          </FieldGroup>
          <FieldGroup label={t("blocklist.duration")}>
            <Select value={hours} onChange={(e) => setHours(e.target.value)}>
              {HOURS.map((h) => <option key={h} value={String(h)}>{h < 24 ? t("blocklist.hours", { count: h }) : t("blocklist.days", { count: h / 24 })}</option>)}
              <option value="">{t("blocklist.permanent")}</option>
            </Select>
          </FieldGroup>
          {warnings && (
            <div className="space-y-2 rounded-lg bg-flame-50 p-3 text-sm text-flame-800" role="alert">
              {warnings.map((w) => <p key={`${w.code}-${w.host ?? ""}`}>{t(`blocklist.warning.${w.code}`, { host: w.host ?? "" })}</p>)}
              <label className="flex items-center gap-2 font-medium">
                <input type="checkbox" checked={accepted} onChange={(e) => setAccepted(e.target.checked)} />
                {t("blocklist.accept")}
              </label>
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => router.push("/blocklist")}>{t("common.cancel")}</Button>
            <Button type="submit" loading={busy} disabled={readOnly || blocked || !address.trim() || !reason.trim()}>{t("blocklist.addSubmit")}</Button>
          </div>
        </form>
      </Card>
    </div>
  );
}
