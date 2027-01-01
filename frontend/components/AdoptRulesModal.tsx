"use client";

import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { wordText } from "@/lib/reviewValue";
import { AdoptLinkChoice } from "@/components/AdoptLinkChoice";
import { api, CategoriesSource, Host, UnmanagedRule } from "@/lib/api";
import { useEffect, useRef, useState } from "react";
import { Select } from "@/components/ui/Field";
import { useRequestSeq } from "@/lib/useRequestSeq";

interface Props {
  hosts: Host[];
  onClose: () => void;
  onAdopted: () => void;
  /** Firewall shown first (e.g. when opened from the host-local overview). */
  initialHostId?: string;
}

function summary(rule: UnmanagedRule): string {
  const port = (value: string) => (value ? `:${value}` : "");
  return `${rule.protocol} ${rule.source_net}${port(rule.source_port)} → ${rule.destination_net}${port(rule.destination_port)}`;
}

/**
 * Lists the rules that exist on a firewall but are not managed by OPNexus yet and
 * lets the operator take them over. Taking over only records the rule — nothing is
 * written to the firewall until the rule is changed and pushed the normal way.
 */
export function AdoptRulesModal({ hosts, onClose, onAdopted, initialHostId }: Props) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const enabledHosts = hosts.filter((h) => h.enabled);
  // Derived rather than initialised once: the host list may still be loading when the dialog opens.
  const [chosenHostId, setHostId] = useState(initialHostId ?? "");
  const hostId = chosenHostId || enabledHosts[0]?.id || "";
  const [rules, setRules] = useState<UnmanagedRule[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const begin = useRequestSeq();      // the list of the firewall that was chosen before must not land under the one chosen now: "Adopt" would send its rule to the wrong firewall (RV15a M12)
  const shownHost = useRef(hostId);
  shownHost.current = hostId;
  // `keep`: the list stays while it is read again after a take-over, so the dialog does not jump back to the top (GitHub issue #9).
  // It stays when that read fails too, without the entries just taken over (`taken`).
  // The row stays `busy` until then, which locks every action of the old list.
  function load(id: string, keep = false, taken: string[] = []) {
    const current = begin();
    if (!keep) setRules(null);
    setError(null);
    return api
      .listUnmanagedRules(id)
      .then((list) => { if (current()) setRules(list); })
      .catch((e) => {
        if (!current()) return;
        if (keep) {
          setRules((old) => (old ?? []).filter((x) => !taken.includes(x.uuid)));
          setError(`${t("adopt.reloadFailed")} ${errorMessage(e, "rules.adopt.loadFailed")}`);
        } else {
          setRules([]);
          setError(errorMessage(e, "rules.adopt.loadFailed"));
        }
      });
  }

  useEffect(() => {
    if (hostId) load(hostId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId]);

  async function adopt(rule: UnmanagedRule, linkTo?: string, role?: string, categoriesFrom?: CategoriesSource) {
    setBusy(rule.uuid);
    try {
      const done = await api.adoptRule(hostId, rule.uuid, linkTo, role, categoriesFrom);
      // The answer says what stays as it is on the firewall (the categories); a link keeps the central object and says nothing of the kind.
      const kept = linkTo ? [] : done.kept ?? [];
      toast.show(kept.length ? t("adopt.adoptedKept", { name: rule.description, fields: kept.map((field) => t(`adopt.keptFields.${field}`)).join(", ") })
        : t(linkTo ? "adopt.linked" : "rules.adopt.adopted", { name: rule.description }), "success");
      onAdopted();
      if (shownHost.current === hostId) await load(hostId, true, [rule.uuid]);      // another firewall chosen meanwhile: its own read is running
    } catch (e) {
      toast.show(errorMessage(e, "rules.adopt.failed"), "danger");
    } finally {
      setBusy(null);
    }
  }

  return (
    <Modal title={t("rules.adopt.title")} onClose={onClose} confirmDiscard={false}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
        <p className="text-sm text-slate-600">{t("rules.adopt.intro")}</p>
        <label className="flex items-center gap-2 text-sm text-slate-600">
          {t("rules.adopt.host")}
          <Select
            value={hostId}
            onChange={(e) => setHostId(e.target.value)}
            className="!min-h-0 !w-auto !py-1.5"
          >
            {enabledHosts.map((h) => (
              <option key={h.id} value={h.id}>
                {h.name}
              </option>
            ))}
          </Select>
        </label>
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {enabledHosts.length === 0 && <EmptyState title={t("adopt.noHosts.title")} description={t("adopt.noHosts.description")} />}
        {enabledHosts.length > 0 && rules === null && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
        {rules !== null && rules.length === 0 && !error && (
          <p className="text-sm text-slate-500">{t("rules.adopt.none")}</p>
        )}
        <ul className="space-y-2">
          {(rules ?? []).map((rule) => (
            <li key={rule.uuid} className="rounded-lg border border-slate-200 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="truncate font-medium text-slate-900">{rule.description}</p>
                  <p className="text-xs text-slate-500">
                    {rule.interface_label} · {wordText(t, "direction", rule.direction) ?? rule.direction} · {wordText(t, "action", rule.action) ?? rule.action} · {wordText(t, "ipprotocol", rule.ipprotocol) ?? rule.ipprotocol} · {summary(rule)}
                    {!rule.enabled ? ` · ${t("common.statusDisabled")}` : ""}
                    {rule.log ? ` · ${t("rules.logPackets")}` : ""}
                  </p>
                  {(rule.categories ?? []).length > 0 && <p className="text-xs text-slate-500">{t("categoryAssign.adopted", { names: (rule.categories ?? []).join(", ") })}</p>}
                  {(rule.kept ?? []).includes("categories") && <p className="text-xs text-slate-500">{t("categoryAssign.keptHint")}</p>}
                </div>
                {rule.linkable ? (
                  <Badge tone="info">{t("adopt.link.badge")}</Badge>
                ) : rule.adoptable ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <Button variant="outline" onClick={() => adopt(rule)} disabled={busy !== null} loading={busy === rule.uuid}>
                      {t("rules.adopt.action")}
                    </Button>
                    {rule.interface_roles.map((role) => (
                      <Button key={role} variant="outline" onClick={() => adopt(rule, undefined, role)} disabled={busy !== null}>
                        {t("roles.adoptAs", { name: role.replace(/^IF_/, "") })}
                      </Button>
                    ))}
                  </div>
                ) : (
                  <Badge tone="neutral">{t("rules.adopt.notPossible")}</Badge>
                )}
              </div>
              <AdoptLinkChoice
                linkable={rule.linkable}
                matches={rule.matches}
                similar={rule.similar}
                canAdoptNew={rule.adoptable}
                busy={busy === rule.uuid}
                anyBusy={busy !== null}
                onLink={(objectId, _description, categoriesFrom) => adopt(rule, objectId, undefined, categoriesFrom)}
                onAdoptNew={() => adopt(rule)}
              />
              {!rule.adoptable && !rule.linkable && (
                <p className="mt-2 text-xs text-slate-500">
                  {rule.reasons.map((code) => t(`rules.adopt.reasons.${code}`)).join(" · ")}
                </p>
              )}
              {(rule.kept ?? []).filter((field) => field !== "categories").length > 0 && (       // the categories have their own hint above (B-1b)
                <p className="mt-2 text-xs text-slate-500">
                  {t("adopt.kept", { fields: (rule.kept ?? []).filter((field) => field !== "categories").map((field) => t(`adopt.keptFields.${field}`)).join(", ") })}
                </p>
              )}
            </li>
          ))}
        </ul>
        <div className="flex justify-end">
          <Button type="button" variant="ghost" onClick={onClose}>
            {t("common.close")}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
