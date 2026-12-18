"use client";

// WP-16 (1.44): the card "Checks" at the top of Netzwerk › DHCP. One line per check of the catalogue (what OPNsense does not check itself):
// what was found, what could not be decided, what passed. An item names the object (address, range, interface) and offers "Show", which
// scrolls to its row in the tables below. The findings carry no MAC address, name or lease; this file shows nothing of the kind either.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { CheckItem, CheckRef, DhcpChecks, DhcpFinding, checkKey, groupFindings, itemRefs } from "@/lib/dhcp";
import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Empty } from "./shared";

const TONE: Record<DhcpFinding["severity"], BadgeTone> = { error: "danger", warning: "warning", info: "info" };

/** The text of one object: its address or range, else the interface, with the kind in front. */
function refText(ref: CheckRef, t: (key: string, params?: Record<string, string | number>) => string): string {
  const where = ref.text ?? ref.address ?? "";
  const iface = ref.interface ? (where ? ` (${ref.interface})` : ` ${ref.interface}`) : "";
  return `${t(`network.dhcp.checks.kind.${ref.kind}`)} ${where}${iface}`.trim();
}

function ItemLine({ item, onJump }: { item: CheckItem; onJump: (ref: CheckRef) => void }) {
  const { t } = useLanguage();
  const refs = itemRefs(item);
  let text: string;
  if (item.service && item.kind === undefined && item.ranges !== undefined) {
    // orphan_config: counts per service, no object
    text = t(item.interfaces ? "network.dhcp.checks.orphanGoneItem" : "network.dhcp.checks.orphanItem",
      { service: t(`network.dhcp.service.${item.service}Short`), ranges: item.ranges, reservations: item.reservations ?? 0, interfaces: item.interfaces ?? "" });
  } else if (item.service && item.with) {
    // kea_and_dnsmasq, isc_and_other: two services, no object
    text = t("network.dhcp.checks.bothItem", { a: t(`network.dhcp.service.${item.service}Short`), b: t(`network.dhcp.service.${item.with}Short`) });
  } else if (item.a && item.b) {
    text = `${refText(item.a, t)} ↔ ${refText(item.b, t)}${item.n && item.n > 2 ? ` (+${item.n - 2})` : ""}`;
  } else if (item.service && item.kind) {
    text = refText(item as CheckRef, t);
    if (item.pool) text += `: ${item.pool}`;
    // a range or pool that contains an address of the firewall names that address
    if (item.own) text += `${item.text && item.address ? ` ${item.address}` : ""} – ${t(`network.dhcp.checks.own.${item.own}`)}`;
    if (item.reason) text += ` – ${t(`network.dhcp.checks.itemReason.${item.reason}`)}`;
    if (item.lease_service) text += ` – ${t("network.dhcp.checks.leaseHeldBy", { service: t(`network.dhcp.service.${item.lease_service}Short`) })}`;
  } else {
    text = "";
  }
  return (
    <li className="flex flex-wrap items-center gap-2 px-5 py-1 text-sm text-slate-700">
      <span className="font-mono text-xs">{text}</span>
      {refs.map((ref, i) => (
        <Button key={i} variant="outline" onClick={() => onJump(ref)} aria-label={`${t("network.dhcp.checks.show")}: ${refText(ref, t)}`}>
          {t("network.dhcp.checks.show")}
        </Button>
      ))}
    </li>
  );
}

function FindingRow({ finding, onJump }: { finding: DhcpFinding; onJump: (ref: CheckRef) => void }) {
  const { t } = useLanguage();
  const key = checkKey(finding.id);
  const p = finding.params;
  return (
    <li className="border-b border-slate-100 py-2 last:border-0" data-testid={`dhcp-check-${key}`}>
      <div className="flex flex-wrap items-center gap-2 px-5">
        {finding.passed === false && <Badge tone={TONE[finding.severity]}>{t(`network.dhcp.checks.severity.${finding.severity}`)}</Badge>}
        {finding.passed === null && <Badge tone="neutral">{t("network.dhcp.checks.undecided")}</Badge>}
        {finding.passed === true && <Badge tone="success">{t("network.dhcp.checks.ok")}</Badge>}
        <span className="text-sm font-medium text-slate-800">{t(`network.dhcp.checks.${key}.title`)}</span>
        {finding.passed === false && (
          <span className="text-xs text-slate-500">{p.of !== undefined ? t("network.dhcp.checks.countOf", { count: p.count ?? 0, of: p.of }) : t("network.dhcp.checks.count", { count: p.count ?? 0 })}</span>
        )}
      </div>
      <p className="px-5 pt-1 text-xs text-slate-500">{t(`network.dhcp.checks.${key}.text`)}</p>
      {finding.passed === null && (
        <p className="px-5 pt-1 text-xs text-slate-600" data-testid={`dhcp-check-${key}-reason`}>
          {t(`network.dhcp.checks.reason.${p.reason ?? "unknown"}`, { sections: (p.sections ?? []).join(", ") })}
        </p>
      )}
      {finding.passed === false && (
        <ul className="pt-1">
          {(p.items ?? []).map((item, i) => (
            <ItemLine key={i} item={item} onJump={onJump} />
          ))}
          {(p.more ?? 0) > 0 && <li className="px-5 py-1 text-xs text-slate-500">{t("network.dhcp.checks.more", { n: p.more ?? 0 })}</li>}
        </ul>
      )}
    </li>
  );
}

/** The card. `reloadToken` changes when the page read the firewall again (after a change), then the checks are read again too. */
export function DhcpChecksCard({ hostId, reloadToken, onJump }: { hostId: string; reloadToken?: unknown; onJump: (ref: CheckRef) => void }) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<DhcpChecks | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(() => {
    setLoading(true);
    setError(null);
    return api
      .getDhcpChecks(hostId)
      .then((d) => setData(d))
      .catch((e) => setError(errorMessage(e, "network.dhcp.checks.loadFailed")))
      .finally(() => setLoading(false));
  }, [hostId, errorMessage]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    api
      .getDhcpChecks(hostId)
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dhcp.checks.loadFailed")))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId, reloadToken]);

  const groups = data ? groupFindings(data.findings) : null;
  const count = (sev: DhcpFinding["severity"]) => groups?.found.filter((f) => f.severity === sev).length ?? 0;
  return (
    <section data-testid="dhcp-checks">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-700">
          {t("network.dhcp.checks.title")}
          {groups && groups.found.length === 0 && groups.undecided.length === 0 && <Badge tone="success">{t("network.dhcp.checks.allOk")}</Badge>}
          {count("error") > 0 && <Badge tone="danger">{t("network.dhcp.checks.nError", { n: count("error") })}</Badge>}
          {count("warning") > 0 && <Badge tone="warning">{t("network.dhcp.checks.nWarning", { n: count("warning") })}</Badge>}
          {count("info") > 0 && <Badge tone="info">{t("network.dhcp.checks.nInfo", { n: count("info") })}</Badge>}
        </h2>
        <Button variant="outline" onClick={() => void load()} disabled={loading}>
          <RefreshCw size={16} className={loading ? "animate-spin" : undefined} />
          {t("common.refresh")}
        </Button>
      </div>
      {error && <p role="alert" className="border-b border-slate-200 px-5 py-2 text-sm text-slate-700" data-testid="dhcp-checks-error">{error}</p>}
      {!data && !error && <Empty text={t("common.loading")} />}
      {groups && (
        <>
          {groups.found.length > 0 && (
            <ul data-testid="dhcp-checks-found">
              {groups.found.map((f) => (
                <FindingRow key={f.id} finding={f} onJump={onJump} />
              ))}
            </ul>
          )}
          {groups.undecided.length > 0 && (
            <ul data-testid="dhcp-checks-undecided">
              {groups.undecided.map((f) => (
                <FindingRow key={f.id} finding={f} onJump={onJump} />
              ))}
            </ul>
          )}
          {groups.passed.length > 0 && (
            <details className="border-t border-slate-100 px-5 py-2" data-testid="dhcp-checks-passed">
              <summary className="cursor-pointer text-sm text-slate-600">{t("network.dhcp.checks.passedSummary", { n: groups.passed.length })}</summary>
              <ul className="pt-1">
                {groups.passed.map((f) => (
                  <li key={f.id} className="py-0.5 text-sm text-slate-600">
                    <Badge tone="success">{t("network.dhcp.checks.ok")}</Badge> {t(`network.dhcp.checks.${checkKey(f.id)}.title`)}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}
    </section>
  );
}
