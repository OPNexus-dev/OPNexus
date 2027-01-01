"use client";

import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { EmptyState } from "@/components/ui/EmptyState";
import { Modal } from "@/components/ui/Modal";
import { Select } from "@/components/ui/Field";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { AdoptLinkChoice } from "@/components/AdoptLinkChoice";
import { describeAdoptItem } from "@/lib/adoptDescribe";
import { AdoptAllResult, AdoptKind, api, CategoriesSource, DescriptionSource, Host, UnmanagedObject } from "@/lib/api";
import { useEffect, useMemo, useRef, useState } from "react";
import { useRequestSeq } from "@/lib/useRequestSeq";

interface Props {
  kind: AdoptKind;
  hosts: Host[];
  onClose: () => void;
  onAdopted: () => void;
}

const TITLE_KEY: Record<AdoptKind, string> = {
  aliases: "adopt.title.aliases",
  "port-forward": "adopt.title.portForward",
  "one-to-one": "adopt.title.oneToOne",
  "outbound-nat": "adopt.title.outboundNat",
  npt: "adopt.title.npt",
  categories: "adopt.title.categories",
};

function isSystem(item: UnmanagedObject): boolean {
  return item.reasons.length === 1 && item.reasons[0] === "system";
}

/**
 * Lists the aliases / NAT rules that exist on a firewall but are not managed by OPNexus yet and lets the
 * operator take them over, one by one or all adoptable ones at once. Taking over only records the object —
 * nothing is written to the firewall until it is changed and rolled out the normal way (same idea as
 * AdoptRulesModal for filter rules).
 */
export function AdoptObjectsModal({ kind, hosts, onClose, onAdopted }: Props) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const enabledHosts = hosts.filter((h) => h.enabled);
  // Derived rather than initialised once: the host list may still be loading when the dialog opens.
  const [chosenHostId, setHostId] = useState("");
  const hostId = chosenHostId || enabledHosts[0]?.id || "";
  const [items, setItems] = useState<UnmanagedObject[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [result, setResult] = useState<AdoptAllResult | null>(null);
  const [confirming, setConfirming] = useState(false);

  const begin = useRequestSeq();      // an old answer must not land under the firewall chosen now (RV15a M12)
  const shownHost = useRef(hostId);
  shownHost.current = hostId;
  // `keep`: the list stays while it is read again after a take-over, so the dialog does not jump back to the top (GitHub issue #9).
  // It stays when that read fails too, without the entries just taken over (`taken`).
  // The caller stays `busy` until then, which locks every action of the old list.
  function load(id: string, keep = false, taken: string[] = []) {
    const current = begin();
    if (!keep) setItems(null);
    setError(null);
    return api
      .listUnmanagedObjects(kind, id)
      .then((list) => { if (current()) setItems(list); })
      .catch((e) => {
        if (!current()) return;
        if (keep) {
          setItems((old) => (old ?? []).filter((x) => !taken.includes(x.uuid)));
          setError(`${t("adopt.reloadFailed")} ${errorMessage(e, "adopt.loadFailed")}`);
        } else {
          setItems([]);
          setError(errorMessage(e, "adopt.loadFailed"));
        }
      });
  }

  useEffect(() => {
    if (hostId) {
      setResult(null);
      setConfirming(false);
      load(hostId);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId]);

  const shown = useMemo(
    () => (items ?? []).filter((i) => !isSystem(i)).sort((a, b) => Number(b.adoptable) - Number(a.adoptable) || Number(b.bulk_adoptable) - Number(a.bulk_adoptable)),
    [items]
  );
  const systemCount = (items ?? []).filter(isSystem).length;
  const linkCount = shown.filter((i) => i.bulk_action === "link").length;
  const newCount = shown.filter((i) => i.bulk_action === "new").length;
  const skippedCount = shown.filter((i) => i.adoptable && i.bulk_action !== "link" && i.bulk_action !== "new").length;      // to be decided one by one
  const leftCount = shown.length - linkCount - newCount - skippedCount;
  const bulkCount = linkCount + newCount;

  function reasonText(code: string, details: Record<string, string>): string {
    return t(`adopt.reasons.${code}`, { detail: details[code] ?? "" });
  }

  /** After a take-over on `id`: nothing to do when another firewall has been chosen meanwhile (its own read is running and must not be replaced). */
  async function refresh(id: string, taken: string[]) {
    if (shownHost.current === id) await load(id, true, taken);
  }

  async function adopt(item: UnmanagedObject, linkTo?: string, role?: string, descriptionFrom?: DescriptionSource, categoriesFrom?: CategoriesSource) {
    setBusy(item.uuid);
    try {
      const done = await api.adoptObject(kind, hostId, item.uuid, linkTo, role, descriptionFrom, categoriesFrom);
      const kept = linkTo ? [] : done.kept ?? [];
      toast.show(kept.length ? t("adopt.adoptedKept", { name: item.title, fields: kept.map((field) => t(`adopt.keptFields.${field}`)).join(", ") })
        : t(linkTo ? "adopt.linked" : "adopt.adopted", { name: item.title }), "success");
      onAdopted();
      await refresh(hostId, [item.uuid]);
    } catch (e) {
      toast.show(errorMessage(e, "adopt.failed"), "danger");
    } finally {
      setBusy(null);
    }
  }

  async function adoptAll() {
    setBusy("all");
    setConfirming(false);
    try {
      const done = await api.adoptAllObjects(kind, hostId, true);
      if (shownHost.current === hostId) setResult(done);
      toast.show(allDoneText(done), done.adopted.length ? "success" : "info");
      onAdopted();
      await refresh(hostId, done.adopted.map((a) => a.uuid));
    } catch (e) {
      toast.show(errorMessage(e, "adopt.failed"), "danger");
    } finally {
      setBusy(null);
    }
  }

  function allDoneText(done: AdoptAllResult): string {
    return t("adopt.allDoneLinked", {
      count: done.adopted.length,
      linked: done.adopted.filter((a) => a.linked).length,
      skipped: done.skipped.length,
    });
  }

  return (
    <Modal title={t(TITLE_KEY[kind])} onClose={onClose} confirmDiscard={false}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
        <p className="text-sm text-slate-600">{t("adopt.intro")}</p>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex items-center gap-2 text-sm text-slate-600">
            {t("adopt.host")}
            <Select className="w-auto" value={hostId} onChange={(e) => setHostId(e.target.value)}>
              {enabledHosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name}
                </option>
              ))}
            </Select>
          </label>
          {bulkCount > 0 && (
            <Button onClick={() => setConfirming(true)} disabled={busy !== null || confirming} loading={busy === "all"}>
              {t("adopt.all", { count: bulkCount })}
            </Button>
          )}
        </div>
        {confirming && (
          <div role="alertdialog" aria-label={t("adopt.confirm.title")} className="space-y-2 rounded-lg border border-slate-300 bg-slate-50 p-3 text-sm text-slate-700">
            <p className="font-medium">{t("adopt.confirm.summary", { link: linkCount, created: newCount, skipped: skippedCount, left: leftCount })}</p>
            <p className="text-xs text-slate-500">{t("adopt.confirm.note")}</p>
            <div className="flex flex-wrap gap-2">
              <Button onClick={adoptAll} disabled={busy !== null} loading={busy === "all"}>
                {t("adopt.confirm.go")}
              </Button>
              <Button variant="ghost" onClick={() => setConfirming(false)}>
                {t("common.cancel")}
              </Button>
            </div>
          </div>
        )}
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {enabledHosts.length === 0 && <EmptyState title={t("adopt.noHosts.title")} description={t("adopt.noHosts.description")} />}
        {enabledHosts.length > 0 && items === null && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
        {items !== null && shown.length === 0 && !error && <p className="text-sm text-slate-500">{t("adopt.none")}</p>}
        {result && (
          <div role="status" className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700">
            <p className="font-medium">{allDoneText(result)}</p>
            {result.skipped.length > 0 && (
              <ul className="mt-2 space-y-1 text-xs text-slate-500">
                {result.skipped.map((s) => (
                  <li key={s.uuid}>
                    <span className="font-medium text-slate-700">{s.title}</span>: {s.reasons.map((code) => reasonText(code, s.reason_details)).join(" · ")}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
        <ul className="space-y-2">
          {shown.map((item) => (
            <li key={item.uuid} className="rounded-lg border border-slate-200 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <p className="truncate font-medium text-slate-900">
                    {item.title}
                    {!item.enabled && <span className="ml-2 text-xs font-normal text-slate-500">{t("common.statusDisabled")}</span>}
                  </p>
                  <p className="break-words text-xs text-slate-500">{describeAdoptItem(kind, item.info, t)}</p>
                  {kind === "aliases" && item.info.content && (
                    <p className="mt-1 whitespace-pre-line break-all font-mono text-xs text-slate-500">{item.info.content}</p>
                  )}
                  {kind === "aliases" && item.info.description && <p className="mt-1 text-xs text-slate-500">{item.info.description}</p>}
                  {kind === "aliases" && item.info.categories && <p className="mt-1 text-xs text-slate-500">{t("categoryAssign.adopted", { names: item.info.categories })}</p>}
                </div>
                {item.linkable || item.similar.some((s) => s.choose?.length) ? (
                  <Badge tone="info">{t("adopt.link.badge")}</Badge>
                ) : item.adoptable ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <Button variant="outline" onClick={() => adopt(item)} disabled={busy !== null} loading={busy === item.uuid}>
                      {t("adopt.action")}
                    </Button>
                    {item.interface_roles.map((role) => (
                      <Button key={role} variant="outline" onClick={() => adopt(item, undefined, role)} disabled={busy !== null}>
                        {t("roles.adoptAs", { name: role.replace(/^IF_/, "") })}
                      </Button>
                    ))}
                  </div>
                ) : (
                  <Badge tone={item.bulk_adoptable ? "info" : "neutral"}>
                    {item.bulk_adoptable ? t("adopt.bulkOnly") : t("adopt.notPossible")}
                  </Badge>
                )}
              </div>
              <AdoptLinkChoice
                linkable={item.linkable}
                matches={item.matches}
                similar={item.similar}
                canAdoptNew={item.adoptable}
                busy={busy === item.uuid}
                anyBusy={busy !== null}
                onLink={(objectId, descriptionFrom, categoriesFrom) => adopt(item, objectId, undefined, descriptionFrom, categoriesFrom)}
                onAdoptNew={() => adopt(item)}
              />
              {!item.adoptable && !item.linkable && !item.similar.some((s) => s.choose?.length || s.categories_blocked?.length) && (
                <p className="mt-2 text-xs text-slate-500">{item.reasons.map((code) => reasonText(code, item.reason_details)).join(" · ")}</p>
              )}
              {item.kept.length > 0 && (
                <p className="mt-2 text-xs text-slate-500">
                  {t("adopt.kept", { fields: item.kept.map((field) => t(`adopt.keptFields.${field}`)).join(", ") })}
                </p>
              )}
            </li>
          ))}
        </ul>
        {systemCount > 0 && <p className="text-xs text-slate-500">{t("adopt.systemNote", { count: systemCount })}</p>}
        <div className="flex justify-end">
          <Button type="button" variant="ghost" onClick={onClose}>
            {t("common.close")}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
