"use client";

import { useEffect, useState } from "react";
import { X } from "lucide-react";
import { api, GeoIpStatus, IpVersion } from "@/lib/api";
import { COUNTRY_CODES, COUNTRY_REGIONS, CountryRegion, countryName } from "@/lib/countries";
import { useLanguage } from "@/components/LanguageProvider";
import { FieldGroup, Input, Select } from "@/components/ui/Field";

const VERSIONS: IpVersion[] = ["IPv4", "IPv6"];
const MAX_MATCHES = 8;

/** The fields of a GeoIP alias: the chosen countries as chips, found by name or code (the long list only shows while
 *  searching), whole regions in one step, the IP versions, and whether the target firewalls have a GeoIP database. */
export function GeoIpFields({ content, onContent, proto, onProto, hostIds }: {
  content: string; onContent: (content: string) => void; proto: IpVersion[]; onProto: (proto: IpVersion[]) => void; hostIds: string[];
}) {
  const { t, locale } = useLanguage();
  const [query, setQuery] = useState("");
  const chosen = content.split("\n").map((line) => line.trim().toUpperCase()).filter(Boolean);
  const set = (codes: string[]) => onContent(Array.from(new Set(codes)).join("\n"));
  const needle = query.trim().toLowerCase();
  const matches = needle
    ? COUNTRY_CODES.filter((code) => !chosen.includes(code) && (code.toLowerCase() === needle || countryName(code, locale).toLowerCase().includes(needle))).slice(0, MAX_MATCHES)
    : [];

  return (
    <div className="space-y-3">
      <FieldGroup label={t("aliases.geoip.countries")}>
        {chosen.length > 0 ? (
          <ul className="mb-2 flex max-h-32 flex-wrap gap-1.5 overflow-y-auto">
            {chosen.map((code) => (
              <li key={code}>
                <button type="button" onClick={() => set(chosen.filter((c) => c !== code))} aria-label={t("aliases.geoip.remove", { name: countryName(code, locale) })}
                  className="flex items-center gap-1 rounded-full bg-slate-100 py-0.5 pl-2.5 pr-1.5 text-xs text-slate-700 hover:bg-slate-200">
                  {countryName(code, locale)} <span className="text-slate-400">{code}</span><X size={12} />
                </button>
              </li>
            ))}
          </ul>
        ) : <p className="mb-2 text-sm text-slate-500">{t("aliases.geoip.none")}</p>}
        <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t("aliases.geoip.search")} aria-label={t("aliases.geoip.search")}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); if (matches[0]) { set([...chosen, matches[0]]); setQuery(""); } } }} />
        {needle && (
          <ul className="mt-1 rounded-lg border border-slate-200">
            {matches.length === 0 && <li className="px-3 py-2 text-sm text-slate-500">{t("aliases.geoip.noMatch")}</li>}
            {matches.map((code) => (
              <li key={code}>
                <button type="button" className="w-full px-3 py-1.5 text-left text-sm text-slate-700 hover:bg-slate-50" onClick={() => { set([...chosen, code]); setQuery(""); }}>
                  {countryName(code, locale)} <span className="text-xs text-slate-400">{code}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </FieldGroup>
      <Select value="" aria-label={t("aliases.geoip.addRegion")} onChange={(e) => { if (e.target.value) set([...chosen, ...COUNTRY_REGIONS[e.target.value as CountryRegion]]); }}>
        <option value="">{t("aliases.geoip.addRegion")}</option>
        {(Object.keys(COUNTRY_REGIONS) as CountryRegion[]).map((region) => <option key={region} value={region}>{t(`aliases.geoip.region.${region}`)}</option>)}
      </Select>
      <fieldset className="flex flex-wrap gap-4 text-sm">
        <legend className="sr-only">{t("aliases.geoip.versions")}</legend>
        {VERSIONS.map((version) => (
          <label key={version} className="flex items-center gap-2">
            <input type="checkbox" checked={proto.includes(version)} disabled={proto.length === 1 && proto[0] === version}
              onChange={() => onProto(VERSIONS.filter((v) => (v === version ? !proto.includes(v) : proto.includes(v))))} />
            {version}
          </label>
        ))}
      </fieldset>
      <GeoIpDatabaseNote hostIds={hostIds} />
    </div>
  );
}

function GeoIpDatabaseNote({ hostIds }: { hostIds: string[] }) {
  const { t } = useLanguage();
  const [rows, setRows] = useState<GeoIpStatus[] | null>(null);
  const key = [...hostIds].sort().join(",");
  useEffect(() => {
    let active = true;
    setRows(null);
    if (!key) return;
    api.aliasGeoipStatus(key.split(",")).then((data) => { if (active) setRows(data.hosts); }).catch(() => { if (active) setRows([]); });
    return () => { active = false; };
  }, [key]);
  if (!key) return null;
  if (rows === null) return <p className="text-xs text-slate-500">{t("aliases.geoip.checking")}</p>;
  return <GeoIpStatusNote rows={rows} />;
}

/** One line per finding: firewalls without a database (the alias would be empty there), firewalls that could not say. */
export function GeoIpStatusNote({ rows }: { rows: GeoIpStatus[] }) {
  const { t } = useLanguage();
  const names = (states: GeoIpStatus["state"][]) => rows.filter((r) => states.includes(r.state)).map((r) => r.host_name).join(", ");
  const missing = names(["missing", "not_downloaded"]);
  const unknown = names(["unknown"]);
  return (
    <>
      {missing && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-800">{t("aliases.geoip.missing", { hosts: missing })}</p>}
      {unknown && <p className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t("aliases.geoip.unknown", { hosts: unknown })}</p>}
      {!missing && !unknown && rows.length > 0 && <p className="text-xs text-slate-500">{t("aliases.geoip.ready")}</p>}
    </>
  );
}
