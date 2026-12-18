"use client";

import { useRef, type ReactNode } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { FieldDef, FieldGroupName, FOLDED_GROUPS } from "@/lib/networkKinds";

const ORDER: FieldGroupName[] = ["general", "advanced", "dhcp", "ipv6", "ra"];

/**
 * The fields of a change form, under a heading per group (1.46 S1/S2: the settings of Unbound and dnsmasq have 30 to 56 fields). A form whose fields name no group
 * stays one flat list. A folded group ("Advanced") starts closed unless `open` names it (a preset or an edit lies inside), and once open because of that it stays open; a closed `<details>` keeps its fields in
 * the page, so what the person typed is still sent.
 */
export function FieldSections({ fields, render, open }: { fields: FieldDef[]; render: (f: FieldDef) => ReactNode; open: ReadonlySet<string> }) {
  const { t } = useLanguage();
  // A group that was told to open stays open (P12 N2): `open` is "a value differs from its start value", which flips back to false when the person types the
  // old value again, and a controlled <details open> would fold the group under the cursor. Only opening is forced, never closing.
  const forced = useRef(new Set<string>());
  open.forEach((g) => forced.current.add(g));
  if (!fields.some((f) => f.group)) return <>{fields.map((f) => render(f))}</>;
  const plain = fields.filter((f) => !f.group);
  return (
    <>
      {plain.map((f) => render(f))}
      {ORDER.filter((g) => fields.some((f) => f.group === g)).map((g) => {
        const inGroup = fields.filter((f) => f.group === g);
        const body = <div className="space-y-4">{inGroup.map((f) => render(f))}</div>;
        return FOLDED_GROUPS.has(g) ? (
          <details key={g} open={forced.current.has(g)} data-testid={`field-group-${g}`} className="rounded-md border border-slate-200 p-3">
            <summary className="cursor-pointer text-sm font-semibold text-slate-700">
              {t(`network.group.${g}`)} <span className="font-normal text-slate-500">({inGroup.length})</span>
            </summary>
            <div className="mt-3">{body}</div>
          </details>
        ) : (
          <section key={g} data-testid={`field-group-${g}`} className="space-y-4">
            <h3 className="text-sm font-semibold text-slate-700">{t(`network.group.${g}`)}</h3>
            {body}
          </section>
        );
      })}
    </>
  );
}
