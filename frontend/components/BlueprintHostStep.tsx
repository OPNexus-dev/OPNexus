"use client";

import { Check } from "lucide-react";
import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { TlsPinControl, TlsPinValue } from "@/components/TlsPinControl";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { useToast } from "@/components/ui/Toast";
import { api, Host } from "@/lib/api";
import { useCan } from "@/lib/usePermissions";

const emptyForm = { name: "", base_url: "", api_key: "", api_secret: "" };
const noPin: TlsPinValue = { pem: null, insecure: false, clear: false };

/**
 * Step 1 of the wizard: which firewall. Either an existing host (one that has nothing deployed yet: the preview refuses any other) or a new
 * one, connected the way the setup assistant does it (certificate fingerprint confirmed, connection checked). Nothing is written to the
 * firewall; a host without groups is harmless.
 */
export function BlueprintHostStep({ host, onHost }: { host: Pick<Host, "id" | "name"> | null; onHost: (host: Host) => void }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const mayCreate = useCan("hosts.manage");
  const [mode, setMode] = useState<"existing" | "new">("new");
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [chosen, setChosen] = useState(host?.id ?? "");
  const [form, setForm] = useState(emptyForm);
  const [pin, setPin] = useState<TlsPinValue>(noPin);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api.listHosts().then(setHosts).catch(() => setHosts([]));
  }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError("");
    try {
      const created = await api.createHost({
        name: form.name.trim(), base_url: form.base_url.trim(), api_key: form.api_key.trim(), api_secret: form.api_secret.trim(),
        verify_tls: !pin.insecure, tls_ca_pem: pin.pem, enabled: true, cluster_name: null, policy_hierarchy_group_id: null,
        verify_connection: true,   // a set-up on a firewall that cannot be reached would only fail later: say so right away
      });
      toast.show(t("hosts.created", { name: created.name }), "success");
      setForm(emptyForm);
      setPin(noPin);
      onHost(created);
    } catch (err) {
      setError(errorMessage(err, "hosts.createFailed"));
    } finally {
      setSaving(false);
    }
  }

  const pick = hosts?.find((h) => h.id === chosen) ?? null;

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-600">{t("blueprints.host.intro")}</p>

      <section aria-labelledby="bp-bootstrap" className="space-y-2 rounded-xl border border-slate-200 p-4">
        <h3 id="bp-bootstrap" className="text-base font-semibold text-slate-900">{t("blueprints.host.checklistTitle")}</h3>
        <p className="text-xs text-slate-500">{t("blueprints.host.checklistNote")}</p>
        <ol className="list-decimal space-y-1.5 pl-5 text-sm text-slate-700">
          {(["console", "api", "rule", "private", "network"] as const).map((key) => <li key={key}>{t(`blueprints.host.checklist.${key}`)}</li>)}
        </ol>
      </section>

      <SegmentedControl
        label={t("blueprints.host.modeLabel")}
        value={mode}
        onChange={setMode}
        options={[{ value: "new", label: t("blueprints.host.modeNew") }, { value: "existing", label: t("blueprints.host.modeExisting") }]}
      />

      {mode === "existing" ? (
        <div className="max-w-md space-y-3">
          <FieldGroup label={t("blueprints.host.pick")} hint={t("blueprints.host.pickHint")}>
            <Select value={chosen} onChange={(e) => setChosen(e.target.value)} disabled={hosts === null}>
              <option value="">{t("blueprints.host.pickPlaceholder")}</option>
              {(hosts ?? []).map((h) => <option key={h.id} value={h.id}>{h.name} ({h.base_url})</option>)}
            </Select>
          </FieldGroup>
          <Button type="button" disabled={!pick} onClick={() => pick && onHost(pick)}>{t("blueprints.host.use")}</Button>
        </div>
      ) : (
        <form onSubmit={create} className="space-y-4" aria-label={t("blueprints.host.addTitle")}>
          <fieldset disabled={!mayCreate} className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <FieldGroup label="Name" hint={t("setup.firewall.nameHint")}>
                <Input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="fw-branch-01" />
              </FieldGroup>
              <FieldGroup label={t("hosts.baseUrl")} hint={t("setup.firewall.urlHint")}>
                <Input required value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} placeholder="https://192.168.1.1" />
              </FieldGroup>
              <FieldGroup label="API-Key">
                <Input required autoComplete="off" value={form.api_key} onChange={(e) => setForm({ ...form, api_key: e.target.value })} />
              </FieldGroup>
              <FieldGroup label="API-Secret">
                <Input required type="password" autoComplete="off" value={form.api_secret} onChange={(e) => setForm({ ...form, api_secret: e.target.value })} />
              </FieldGroup>
            </div>
            <TlsPinControl baseUrl={form.base_url} value={pin} onChange={setPin} />
          </fieldset>
          {!mayCreate && <p className="text-sm text-slate-500">{t("blueprints.noRight")}</p>}
          {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" loading={saving} disabled={!mayCreate}>{saving ? t("hosts.saving") : t("setup.firewall.connect")}</Button>
            <span className="text-xs text-slate-500">{t("setup.firewall.connectNote")}</span>
          </div>
        </form>
      )}

      {host && (
        <p className="flex items-center gap-2 text-sm text-emerald-700" role="status">
          <Check size={16} aria-hidden="true" />{t("blueprints.host.chosen", { name: host.name })}
        </p>
      )}
    </div>
  );
}
