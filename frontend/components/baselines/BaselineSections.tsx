"use client";

import { ChevronDown, ChevronRight } from "lucide-react";
import { useId, useState } from "react";
import { LevelBadge, useWhen } from "@/components/baselines/BaselineBits";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { PermissionLockNotice } from "@/components/ui/PermissionLockNotice";
import { flagText } from "@/lib/reviewValue";
import { Table, TBody, TD, TH, THead, TRow } from "@/components/ui/Table";
import { InfoTip } from "@/components/ui/Tooltip";
import { BaselineDiff, DIFF_KINDS, DiffEntry, DiffKind, DiffSection, DiffValue, FixPlan, fixEntryOf, isSecret, pathDisplay, pathField, PathWords, ruleSummary, sortSections, StoredSection, valueLines } from "@/lib/baselines";

/** The marker the server puts at the end of a subtree that was cut at its leaf limit (`"…": "+14 more"`); the number of leaves that are not shown, or null. */
function cutCount(value: DiffValue | undefined): number | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const m = /^\+(\d+) more$/.exec(String((value as Record<string, DiffValue>)["…"] ?? ""));
  return m ? Number(m[1]) : null;
}

/** A value in a cell: a secret only as the words "secret changed" (the server and `valueLines` both keep the mark out), a subtree as indented lines. `named`: the row
 *  already names the object (its SETTING cell), so the one-liner does not repeat the name (RV6). */
function Value({ value, named = false, field = "" }: { value: DiffValue | undefined; named?: boolean; field?: string }) {
  const { t } = useLanguage();
  if (value === undefined || value === null) return <span className="text-slate-400">—</span>;
  if (isSecret(value)) return <Badge tone="warning">{t("baselines.sections.secretChanged")}</Badge>;
  // A switch (disabled, log, ...) reads Yes/No like in every review table, not the firewall's 0/1 (RV18a, B3); a number or text never changes.
  const flag = field ? flagText(t, field, value) : null;
  if (flag !== null) return <span className="text-sm text-slate-800">{flag}</span>;
  const cut = cutCount(value);
  const shown = cut === null ? value : Object.fromEntries(Object.entries(value as Record<string, DiffValue>).filter(([k]) => k !== "…")) as DiffValue;
  const lines = valueLines(shown, 0, (key, v) => flagText(t, key, v));
  if (lines.length === 0) return <span className="text-slate-400">—</span>;
  const rest = cut === null ? null : <span className="mt-1 block text-slate-500">{t("baselines.sections.moreFields", { count: cut })}</span>;
  const raw = <span className="whitespace-pre-wrap break-words font-mono text-xs text-slate-800">{lines.join("\n")}</span>;
  // A whole rule / port forward: one readable line, the complete field list behind a fold (RV4-V1/V2).
  const summary = ruleSummary(shown, { omitName: named, externalLabel: t("baselines.sections.summaryExternal"), redirectLabel: t("baselines.sections.summaryRedirect") });
  if (!summary) return <span className="block">{raw}{rest}</span>;
  return (
    <span className="block">
      <span className="break-words text-sm text-slate-800">{summary.text}{summary.disabled ? ` (${t("baselines.sections.summaryDisabled")})` : ""}</span>
      <details className="mt-1 text-xs text-slate-500"><summary className="cursor-pointer">{t("baselines.sections.allFields")}</summary><span className="mt-1 block">{raw}{rest}</span></details>
    </span>
  );
}

function beforeOf(kind: DiffKind, e: DiffEntry): DiffValue | undefined {
  return kind === "changed" ? e.before : kind === "removed" ? e.value : kind === "rekeyed" ? e.was : undefined;
}
function afterOf(kind: DiffKind, e: DiffEntry): DiffValue | undefined {
  return kind === "changed" ? e.after : kind === "added" ? e.value : undefined;
}

/** What the page needs to offer the fix (A-12): the plan, which actions are chosen, and why choosing is locked (the missing right, in words), if it is. */
export interface FixSelection {
  plan: FixPlan | null;
  selected: ReadonlySet<string>;
  onToggle: (actionId: string) => void;
  lockText: string | null;
}

/** The words of a path in the language of the page (the catalog `baselines.sections.pathWord`; a name it does not know stays as it is) and its quotation marks. */
export function usePathWords(): PathWords {
  const { t, language } = useLanguage();
  return {
    word: (name) => { const key = `baselines.sections.pathWord.${name}`; const text = t(key); return text === key ? null : text; },
    quotes: language === "de" ? ["\u201e", "\u201c"] : undefined,
  };
}

/** The cell of the fix column: a box for an entry that can be fixed (choosing it chooses the whole object), the reason for one that cannot, nothing for the rest. */
function FixCell({ entry, fix }: { entry: DiffEntry; fix: FixSelection }) {
  const { t } = useLanguage();
  const words = usePathWords();
  const row = fixEntryOf(fix.plan, entry.id);
  if (!row) return <span className="text-slate-400">—</span>;
  if (row.way === "none" || !row.action_id) return <span className="inline-flex items-center gap-1 text-xs text-slate-600">{t("baselines.fix.notFixable")}<InfoTip text={t(`baselines.fix.reason.${row.reason ?? "not_resolvable"}`)} size={13} /></span>;
  const id = row.action_id;
  const way = row.way === "network_batch" ? t("baselines.fix.wayDns") : t("baselines.fix.wayWrite");
  return (
    <label className="inline-flex items-center gap-2 text-xs text-slate-700">
      <input
        type="checkbox"
        checked={fix.selected.has(id)}
        disabled={!!fix.lockText}
        title={fix.lockText ?? undefined}
        onChange={() => fix.onToggle(id)}
        aria-label={`${way}: ${t("baselines.fix.select", { path: pathDisplay(entry.path, entry.label, words, entry.label_at).text })}`}      // starts with the visible words (RV3, R11)
      />
      {way}
    </label>
  );
}

function Entries({ kind, entries, hidden, fix }: { kind: DiffKind; entries: DiffEntry[]; hidden: boolean; fix?: FixSelection }) {
  const { t } = useLanguage();
  const when = useWhen();
  const words = usePathWords();
  if (entries.length === 0) return null;
  const withFix = !!fix?.plan && entries.some((e) => fixEntryOf(fix.plan, e.id));
  return (
    <div className="mb-3">
      <h4 className="mb-1 flex items-center gap-1 text-sm font-medium text-slate-700">{t(`baselines.kind.${kind}`)}{kind === "rekeyed" && <InfoTip text={t("baselines.sections.rekeyedHint")} size={13} />}</h4>
      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <Table>
          <THead>
            <tr>
              <TH className="!py-2">{t("baselines.sections.path")}</TH>
              {!hidden && kind !== "reordered" && <TH className="!py-2">{kind === "added" ? t("baselines.sections.value") : t("baselines.sections.before")}</TH>}
              {!hidden && (kind === "changed") && <TH className="!py-2">{t("baselines.sections.after")}</TH>}
              <TH className="!py-2">{t("baselines.sections.reason")}</TH>
              {withFix && <TH className="!py-2">{t("baselines.fix.column")}</TH>}
            </tr>
          </THead>
          <TBody>
            {entries.map((e) => {
              const shown = pathDisplay(e.path, e.label, words, e.label_at);
              return (
              <TRow key={e.id}>
                <TD className="!py-2 align-top break-words font-mono text-xs" title={shown.detail ? t("baselines.sections.idDetail", { id: shown.detail }) : undefined}>{shown.text}</TD>
                {!hidden && kind !== "reordered" && <TD className="!py-2 align-top"><Value value={kind === "added" ? afterOf("added", e) : beforeOf(kind, e)} named={!!e.label} field={pathField(e.path)} /></TD>}
                {!hidden && kind === "changed" && <TD className="!py-2 align-top"><Value value={afterOf(kind, e)} named={!!e.label} field={pathField(e.path)} /></TD>}
                <TD className="!py-2 align-top text-xs text-slate-600">{e.severity === "expected" ? (e.rolled_out_at ? t("baselines.sections.expectedAt", { time: when(e.rolled_out_at) }) : t("baselines.sections.expected", { count: 1 })) : <LevelBadge level={e.severity} />}</TD>
                {withFix && fix && <TD className="!py-2 align-top">{e.expected ? <span className="text-slate-400">—</span> : <FixCell entry={e} fix={fix} />}</TD>}
              </TRow>
              );
            })}
          </TBody>
        </Table>
      </div>
    </div>
  );
}

function Section({ area, section, stored, noiseFields, partnerName, fix }: { area: string; section: DiffSection; stored: StoredSection | undefined; noiseFields: string[]; partnerName: string | null; fix?: FixSelection }) {
  const { t } = useLanguage();
  const [open, setOpen] = useState(false);
  const panel = useId();
  const counts = DIFF_KINDS.filter((k) => (section.counts[k] ?? 0) > 0);
  const expected = section.counts.expected ?? 0;
  const partner = stored?.via_sync && partnerName ? partnerName : null;
  return (
    <li className="rounded-lg border border-slate-200 p-3">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panel}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full flex-wrap items-center gap-x-3 gap-y-1 text-left focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand-500"
      >
        {open ? <ChevronDown size={16} aria-hidden="true" /> : <ChevronRight size={16} aria-hidden="true" />}
        <span className="font-medium text-slate-900">{t(`baselines.area.${area}`)}</span>
        <LevelBadge level={section.severity} />
        <span className="text-sm text-slate-600">{counts.map((k) => t(`baselines.count.${k}`, { count: section.counts[k] })).join(" · ")}</span>
      </button>
      <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 pl-7 text-xs text-slate-500">
        {section.suppressed > 0 && (
          <span className="inline-flex items-center gap-1">
            {t("baselines.sections.noise", { count: section.suppressed })}
            <InfoTip text={t("baselines.sections.noiseHint", { fields: noiseFields.join(", ") })} size={13} />
          </span>
        )}
        {expected > 0 && <span>{t("baselines.sections.expected", { count: expected })}</span>}
        {partner && <span>{t("baselines.sections.viaSync", { name: partner })}</span>}
        {section.truncated && <Badge tone="warning">{t("baselines.sections.truncated")}</Badge>}
      </div>
      {open && (
        <div id={panel} className="mt-3 pl-7">
          {section.values_hidden && <PermissionLockNotice className="mb-3" permission="hosts.accounts" permissionName={t("baselines.usersLocked.permissionName")} what={t("baselines.usersLocked.what")} />}
          {DIFF_KINDS.map((k) => <Entries key={k} kind={k} entries={section[k]} hidden={section.values_hidden} fix={fix} />)}
        </div>
      )}
    </li>
  );
}

/** The areas that differ from the baseline, worst first, each folded: counts, levels, noise counter and shortened list on the line, the entries below it. */
export function BaselineSections({ diff, stored, partnerName, fix }: { diff: BaselineDiff; stored: readonly StoredSection[]; partnerName: string | null; fix?: FixSelection }) {
  const { t } = useLanguage();
  const shown = sortSections(Object.entries(diff.sections)
    .map(([area, section]) => ({ area, severity: section.severity, section }))
    .filter(({ section }) => DIFF_KINDS.some((k) => (section.counts[k] ?? 0) > 0) || section.truncated || (section.counts.expected ?? 0) > 0));
  if (shown.length === 0) return <p className="text-sm text-slate-600">{t("baselines.sections.clean")}</p>;
  return (
    <ul className="space-y-2">
      {shown.map(({ area, section }) => <Section key={area} area={area} section={section} stored={stored.find((s) => s.area === area)} noiseFields={diff.noise_fields} partnerName={partnerName} fix={fix} />)}
    </ul>
  );
}
