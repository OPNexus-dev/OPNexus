"use client";

import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";
import { Select } from "@/components/ui/Field";
import { useLanguage } from "@/components/LanguageProvider";
import { CategoriesBlocked, LinkDiffList } from "@/components/AdoptLinkChoice";
import { describeAdoptItem } from "@/lib/adoptDescribe";
import { api, AdoptKind, AssistantChoice, AssistantItem, AssistantKind, AssistantOverview, AssistantResult, CategoriesSource, DescriptionSource, Host, LinkChoiceField, LinkTarget } from "@/lib/api";
import { useEffect, useState } from "react";
import { useRequestSeq } from "@/lib/useRequestSeq";

interface Props {
  host: Pick<Host, "id" | "name">;
  onClose: () => void;
  onAdopted: () => void;
}

const DESCRIBE_AS: Record<AssistantKind, AdoptKind | "rule"> = {
  category: "categories", alias: "aliases", port_forward: "port-forward", one_to_one: "one-to-one", outbound_nat: "outbound-nat", npt: "npt", rule: "rule",
};

const keyOf = (kind: AssistantKind, uuid: string) => `${kind}:${uuid}`;

// The value of a row's select: "skip", "new", "role:IF_X", "link:<central id>" or, when something differs,
// "link:<central id>:<which description counts>:<which categories count>" (empty for what does not differ).
function suggested(item: AssistantItem): string {
  if (item.choice === "link" && item.link_to) return `link:${item.link_to}`;
  return item.choice === "new" ? "new" : "skip";
}

const linkValue = (id: string, description = "", categories = "") => `link:${id}:${description}:${categories}`;

const SIDES = ["firewall", "central"] as const;

/** One option per combination of sides for the fields that differ. */
function sideOptions(match: LinkTarget) {
  const fields: LinkChoiceField[] = match.choose ?? [];
  const of = (field: LinkChoiceField) => (fields.includes(field) ? SIDES : [undefined]);
  return fields.length === 0 ? [] : of("description").flatMap((description) => of("categories").map((categories) => ({ description, categories })));
}

function toChoice(kind: AssistantKind, uuid: string, value: string): AssistantChoice | null {
  const [action, argument, description, categories] = value.split(":");
  if (action === "new") return { kind, uuid, action: "new" };
  if (action === "role") return { kind, uuid, action: "new", interface_role: argument };
  if (action === "link") {
    return { kind, uuid, action: "link", link_to: argument, description_from: (description || undefined) as DescriptionSource | undefined,
      categories_from: (categories || undefined) as CategoriesSource | undefined };
  }
  return null;
}

function canDo(item: AssistantItem): boolean {
  return item.adoptable || item.bulk_adoptable || item.linkable || item.similar.some((s) => s.choose?.length);
}

/**
 * The take-over assistant: everything on one firewall that OPNexus does not manage yet, in the order it has to be taken over, with a suggestion per object.
 * It only records objects in OPNexus; nothing is written to the firewall.
 */
export function AdoptAssistantModal({ host, onClose, onAdopted }: Props) {
  const { t, errorMessage } = useLanguage();
  const [overview, setOverview] = useState<AssistantOverview | null>(null);
  const [selection, setSelection] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState<AssistantResult[] | null>(null);
  const [skipped, setSkipped] = useState<string[]>([]);

  const begin = useRequestSeq();
  function load() {
    const current = begin();
    setOverview(null);
    setError(null);
    setResults(null);
    setConfirming(false);
    api
      .adoptOverview(host.id)
      .then((data) => {
        if (!current()) return;
        setSelection(Object.fromEntries(data.sections.flatMap((s) => s.items.map((i) => [keyOf(s.kind, i.uuid), suggested(i)]))));
        setOverview(data);
      })
      .catch((e) => { if (current()) setError(errorMessage(e, "adopt.loadFailed")); });
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [host.id]);

  const rows = (overview?.sections ?? []).flatMap((s) => s.items.map((item) => ({ kind: s.kind, item, value: selection[keyOf(s.kind, item.uuid)] ?? "skip" })));
  const choices = rows.map((r) => toChoice(r.kind, r.item.uuid, r.value)).filter((c): c is AssistantChoice => c !== null);
  const linkCount = choices.filter((c) => c.action === "link").length;
  const newCount = choices.length - linkCount;
  const chosenAliases = new Set(rows.filter((r) => r.kind === "alias" && r.value !== "skip").map((r) => r.item.title));
  const openAliases = new Set(rows.filter((r) => r.kind === "alias").map((r) => r.item.title));

  // Aliases that differ in nothing but the description and/or the categories, each with exactly one central twin: one choice for all of them.
  const choosable = rows.flatMap(({ kind, item }) => {
    const twins = kind === "alias" && !item.linkable ? item.similar.filter((s) => s.choose?.length) : [];
    return twins.length === 1 ? [{ uuid: item.uuid, twin: twins[0] }] : [];
  });

  function chooseForAll(from: DescriptionSource | null) {
    setConfirming(false);
    const value = (twin: LinkTarget) => (from ? linkValue(twin.id, twin.choose?.includes("description") ? from : "", twin.choose?.includes("categories") ? from : "") : "skip");
    setSelection((old) => ({ ...old, ...Object.fromEntries(choosable.map((c) => [keyOf("alias", c.uuid), value(c.twin)])) }));
  }

  function forAll() {
    return (
      <div role="group" aria-label={t("adopt.assistant.forAll.label")} className="mb-2 space-y-2 rounded-lg border border-slate-300 bg-slate-50 p-3 text-sm text-slate-700">
        <p>{t("adopt.assistant.forAll.intro", { count: choosable.length })}</p>
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" onClick={() => chooseForAll("central")} disabled={busy}>{t("adopt.assistant.forAll.central")}</Button>
          <Button type="button" variant="outline" onClick={() => chooseForAll("firewall")} disabled={busy}>{t("adopt.assistant.forAll.firewall")}</Button>
          <Button type="button" variant="ghost" onClick={() => chooseForAll(null)} disabled={busy}>{t("adopt.assistant.forAll.skip")}</Button>
        </div>
        <p className="text-xs text-slate-500">{t("adopt.assistant.forAll.hint")}</p>
      </div>
    );
  }

  function reasonText(kind: AssistantKind, code: string, details: Record<string, string>): string {
    if (code === "internal") return t("adopt.assistant.internal");
    return t(`${kind === "rule" ? "rules.adopt" : "adopt"}.reasons.${code}`, { detail: details[code] ?? "" });
  }

  function failureText(result: AssistantResult): string {
    if (result.error_code) return errorMessage({ code: result.error_code, params: result.error_params }, "adopt.failed");
    return result.reasons.map((code) => reasonText(result.kind, code, result.reason_details)).join(" · ");
  }

  async function apply() {
    setBusy(true);
    setConfirming(false);
    setError(null);
    try {
      const done = await api.adoptApply(host.id, choices);
      setSkipped(rows.filter((r) => r.value === "skip" && canDo(r.item)).map((r) => r.item.title));
      setResults(done.results);
      onAdopted();
    } catch (e) {
      setError(errorMessage(e, "adopt.failed"));
    } finally {
      setBusy(false);
    }
  }

  function select(kind: AssistantKind, item: AssistantItem, value: string) {
    const links = item.linkable ? item.matches.filter((m) => !m.busy) : [];
    return (
      <Select className="w-auto max-w-full" aria-label={t("adopt.assistant.choiceFor", { name: item.title })} value={value} disabled={busy}
        onChange={(e) => setSelection((old) => ({ ...old, [keyOf(kind, item.uuid)]: e.target.value }))}>
        <option value="skip">{t("adopt.assistant.option.skip")}</option>
        {links.map((m) => (
          <option key={m.id} value={`link:${m.id}`}>{t("adopt.assistant.option.link", { name: m.name, hosts: m.targets.join(", ") || "–" })}</option>
        ))}
        {item.similar.flatMap((m) => sideOptions(m).map(({ description, categories }) => (
          <option key={linkValue(m.id, description, categories)} value={linkValue(m.id, description, categories)}>
            {description && categories
              ? t("adopt.assistant.option.link_both", { name: m.name, description: t(`adopt.link.side.${description}`), categories: t(`adopt.link.side.${categories}`) })
              : t(`adopt.assistant.option.${description ? `link_${description}` : `link_categories_${categories}`}`, { name: m.name })}
          </option>
        )))}
        {(item.adoptable || item.bulk_adoptable) && <option value="new">{t("adopt.assistant.option.new")}</option>}
        {item.adoptable && item.interface_roles.map((role) => (
          <option key={role} value={`role:${role}`}>{t("roles.adoptAs", { name: role.replace(/^IF_/, "") })}</option>
        ))}
      </Select>
    );
  }

  function row(kind: AssistantKind, item: AssistantItem) {
    const value = selection[keyOf(kind, item.uuid)] ?? "skip";
    const missing = kind === "alias" && (value === "new")
      ? (item.reason_details.references_unmanaged_alias ?? "").split(", ").filter((n) => n && openAliases.has(n) && !chosenAliases.has(n))
      : [];
    return (
      <li key={item.uuid} className="rounded-lg border border-slate-200 p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
            <p className="truncate font-medium text-slate-900">
              {item.title || item.uuid}
              {!item.enabled && <span className="ml-2 text-xs font-normal text-slate-500">{t("common.statusDisabled")}</span>}
            </p>
            <p className="break-words text-xs text-slate-500">{describeAdoptItem(DESCRIBE_AS[kind], item.info, t)}</p>
          </div>
          {canDo(item) ? select(kind, item, value) : <Badge tone="neutral">{t("adopt.notPossible")}</Badge>}
        </div>
        {!canDo(item) && item.similar.length === 0 && <p className="mt-2 text-xs text-slate-500">{item.reasons.map((code) => reasonText(kind, code, item.reason_details)).join(" · ")}</p>}
        {item.why && <p className="mt-2 text-xs text-slate-500">{t(`adopt.assistant.why.${item.why}`)}</p>}
        {!item.linkable && item.similar.map((s) => (
          <div key={s.id} className="mt-2 text-xs text-slate-500">
            <p>{t("adopt.assistant.differs", { name: s.name, hosts: s.targets.join(", ") || "–" })}</p>
            <LinkDiffList diff={s.diff} />
            <CategoriesBlocked names={s.categories_blocked} />
          </div>
        ))}
        {missing.length > 0 && <p role="alert" className="mt-2 text-xs text-red-600">{t("adopt.assistant.needs", { names: missing.join(", ") })}</p>}
        {item.kept.length > 0 && value !== "skip" && !value.startsWith("link") && (
          <p className="mt-2 text-xs text-slate-500">{t("adopt.kept", { fields: item.kept.map((field) => t(`adopt.keptFields.${field}`)).join(", ") })}</p>
        )}
      </li>
    );
  }

  function summary(done: AssistantResult[]) {
    const failed = done.filter((r) => r.outcome === "failed");
    const impossible = rows.filter((r) => !canDo(r.item));
    return (
      <div className="space-y-4">
        <p role="status" className="font-medium text-slate-900">
          {t("adopt.assistant.done", {
            created: done.filter((r) => r.outcome === "adopted").length, linked: done.filter((r) => r.outcome === "linked").length, failed: failed.length,
          })}
        </p>
        {failed.length > 0 && (
          <section>
            <h3 className="text-sm font-semibold text-slate-900">{t("adopt.assistant.failedTitle")}</h3>
            <ul className="mt-1 space-y-1 text-xs text-slate-600">
              {failed.map((r) => <li key={keyOf(r.kind, r.uuid)}><span className="font-medium">{t(`adopt.assistant.kind.${r.kind}`)} · {r.title}</span>: {failureText(r)}</li>)}
            </ul>
          </section>
        )}
        {impossible.length > 0 && (
          <section>
            <h3 className="text-sm font-semibold text-slate-900">{t("adopt.assistant.impossibleTitle")}</h3>
            <ul className="mt-1 space-y-1 text-xs text-slate-600">
              {impossible.map((r) => (
                <li key={keyOf(r.kind, r.item.uuid)}>
                  <span className="font-medium">{t(`adopt.assistant.kind.${r.kind}`)} · {r.item.title || r.item.uuid}</span>:{" "}
                  {r.item.reasons.map((code) => reasonText(r.kind, code, r.item.reason_details)).join(" · ")}
                </li>
              ))}
            </ul>
          </section>
        )}
        {skipped.length > 0 && <p className="text-xs text-slate-500">{t("adopt.assistant.leftOut", { count: skipped.length, names: skipped.join(", ") })}</p>}
        <p className="text-xs text-slate-500">{t("adopt.confirm.note")}</p>
      </div>
    );
  }

  const unreadable = overview?.sections.filter((s) => s.error_code) ?? [];
  const problems = unreadable.map((s) => (
    <p key={s.kind} role="alert" className="text-sm text-red-600">
      {t(`adopt.assistant.kind.${s.kind}`)}: {errorMessage({ code: s.error_code, params: s.error_params }, "adopt.loadFailed")}
    </p>
  ));

  return (
    <Modal title={t("adopt.assistant.title", { name: host.name })} onClose={onClose} confirmDiscard={false}>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1">
        {!results && <p className="text-sm text-slate-600">{t("adopt.intro")}</p>}
        {!results && overview && overview.peers.length > 0 && <p className="text-sm text-slate-600">{t("adopt.assistant.cluster", { peers: overview.peers.join(", ") })}</p>}
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {!overview && !error && <p className="text-sm text-slate-500">{t("common.loading")}</p>}
        {problems}
        {results ? summary(results) : (
          <>
            {overview && rows.length === 0 && unreadable.length === 0 && <p className="text-sm text-slate-500">{t("adopt.none")}</p>}
            {overview?.sections.filter((s) => s.items.length > 0).map((s) => (
              <section key={s.kind} aria-label={t(`adopt.assistant.kind.${s.kind}`)}>
                <h3 className="mb-2 text-sm font-semibold text-slate-900">{t(`adopt.assistant.kind.${s.kind}`)} ({s.items.length})</h3>
                {s.kind === "alias" && choosable.length > 1 && forAll()}
                <ul className="space-y-2">{s.items.map((item) => row(s.kind, item))}</ul>
              </section>
            ))}
          </>
        )}
        {confirming && (
          <div role="alertdialog" aria-label={t("adopt.confirm.go")} className="space-y-2 rounded-lg border border-slate-300 bg-slate-50 p-3 text-sm text-slate-700">
            <p className="font-medium">{t("adopt.confirm.summary", { link: linkCount, created: newCount, skipped: rows.filter((r) => r.value === "skip" && canDo(r.item)).length,
              left: rows.filter((r) => !canDo(r.item)).length })}</p>
            <p className="text-xs text-slate-500">{t("adopt.confirm.note")}</p>
            <div className="flex flex-wrap gap-2">
              <Button onClick={apply} disabled={busy}>{t("adopt.confirm.go")}</Button>
              <Button variant="ghost" onClick={() => setConfirming(false)}>{t("common.cancel")}</Button>
            </div>
          </div>
        )}
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="ghost" onClick={onClose}>{t("common.close")}</Button>
          {(results || error) && <Button type="button" variant="outline" onClick={load}>{t("adopt.assistant.again")}</Button>}
          {!results && rows.length > 0 && (
            <Button type="button" onClick={() => setConfirming(true)} disabled={busy || confirming || choices.length === 0} loading={busy}>
              {t("adopt.assistant.go", { count: choices.length })}
            </Button>
          )}
        </div>
      </div>
    </Modal>
  );
}
