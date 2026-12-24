"use client";

// P2-10 (1.44 Phase 2): the card "More services" on Netzwerk › DHCP: router advertisements, DHCP relay, Kea DHCPv6 and Kea DDNS, plus the IPv6/RA
// view of the dnsmasq ranges. Read only on purpose (OPNexus does not manage these; the card says where to). A section the firewall does not
// deliver says so, it is never shown as empty. No key of the DDNS is part of the answer, and this file shows none.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { DhcpServices } from "@/lib/dhcp";
import { DhcpMore, MORE_SECTIONS, MoreSection, MoreStatus, zoneText } from "@/lib/dhcpMore";
import { useEffect, useRef, useState } from "react";
import { Empty, TableProps, dash } from "./shared";

export type DhcpMoreServicesProps = TableProps & { /** What the page knows about the DHCP services of this firewall (null while it loads). */ services: DhcpServices | null; /** Counts up after every change on the page: what was read is then read again. */ reloadKey?: number };

function Line({ children, testId }: { children: React.ReactNode; testId?: string }) {
  return (
    <li className="px-5 py-1 font-mono text-xs text-slate-700" data-testid={testId}>
      {children}
    </li>
  );
}

function Section({ name, status, children }: { name: MoreSection; status: MoreStatus; children: React.ReactNode }) {
  const { t } = useLanguage();
  return (
    <div className="border-b border-slate-100 py-2 last:border-0" data-testid={`dhcp-more-${name}`}>
      <div className="flex flex-wrap items-center gap-2 px-5">
        <h3 className="text-sm font-medium text-slate-800">{t(`network.dhcp.more.${name}.title`)}</h3>
        {status === "unavailable" && <Badge tone="neutral">{t("network.dhcp.more.unavailable")}</Badge>}
      </div>
      {status === "ok" && <ul className="pt-1">{children}</ul>}
    </div>
  );
}

export function DhcpMoreServices({ network, reloadKey = 0 }: DhcpMoreServicesProps) {
  const { t, errorMessage } = useLanguage();
  // The answer and the error carry the firewall they belong to: after a switch to another firewall the old one is never shown.
  const [answer, setAnswer] = useState<{ host: string; data: DhcpMore } | null>(null);
  const [failure, setFailure] = useState<{ host: string; message: string } | null>(null);
  const data = answer && answer.host === network.host_id ? answer.data : null;
  const error = failure && failure.host === network.host_id ? failure.message : null;
  // Closed until asked for: the card reads eight lists of the firewall, and most firewalls have none of these services.
  const [shown, setShown] = useState(false);
  const readAt = useRef(reloadKey);
  useEffect(() => {
    // Reopening a card that holds an answer does not ask again (unless the page changed since: `readAt`); a failed read (no data) is tried again.
    if (!shown || (data && readAt.current === reloadKey)) return;
    readAt.current = reloadKey;
    let cancelled = false;
    const host = network.host_id;
    setFailure(null);
    Promise.resolve()
      .then(() => api.getDhcpMore(host))
      .then((d) => !cancelled && setAnswer({ host, data: d }))
      .catch((e) => !cancelled && setFailure({ host, message: errorMessage(e, "network.dhcp.more.loadFailed") }));
    return () => {
      cancelled = true;
    };
    // errorMessage changes with the language only; a language switch must not read the firewall again; `data` is what this sets, so it is left out on purpose
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [network.host_id, shown, reloadKey]);
  const on = (v: boolean | null) => (v === null ? dash : t(v ? "network.dhcp.more.on" : "network.dhcp.more.off"));
  return (
    <section data-testid="dhcp-more">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">{t("network.dhcp.more.title")}</h2>
        <Button variant="outline" aria-expanded={shown} onClick={() => setShown((v) => !v)}>
          {t(shown ? "network.dhcp.more.hide" : "network.dhcp.more.show")}
        </Button>
      </div>
      {shown && <p className="px-5 pt-2 text-xs text-slate-500">{t("network.dhcp.more.hint")}</p>}
      {shown && error && (
        <p role="alert" className="px-5 py-2 text-sm text-slate-700" data-testid="dhcp-more-error">
          {error}
        </p>
      )}
      {shown && !data && !error && <Empty text={t("common.loading")} />}
      {shown && data &&
        MORE_SECTIONS.map((name) => {
          switch (name) {
            case "ra":
              return (
                <Section key={name} name={name} status={data.ra.status}>
                  {data.ra.rows.length === 0 && <Line>{t("network.dhcp.more.none")}</Line>}
                  {data.ra.rows.map((r, i) => (
                    <Line key={i} testId="dhcp-more-ra-row">
                      {r.interface || dash} · {r.mode || dash} · {r.enabled ? t("network.dhcp.more.on") : t("network.dhcp.more.off")}
                      {r.rdnss ? ` · RDNSS ${r.rdnss}` : ""}
                      {r.dnssl ? ` · DNSSL ${r.dnssl}` : ""}
                    </Line>
                  ))}
                </Section>
              );
            case "relay":
              return (
                <Section key={name} name={name} status={data.relay.status}>
                  {data.relay.rows.length === 0 && <Line>{t("network.dhcp.more.none")}</Line>}
                  {data.relay.rows.map((r, i) => (
                    <Line key={i} testId="dhcp-more-relay-row">
                      {r.interface || dash} → {r.destination || dash} · {r.enabled ? t("network.dhcp.more.on") : t("network.dhcp.more.off")}
                    </Line>
                  ))}
                  {data.relay.destinations.map((d, i) => (
                    <Line key={`d${i}`}>
                      {d.name}: {d.servers.join(", ") || dash}
                    </Line>
                  ))}
                </Section>
              );
            case "kea_v6":
              return (
                <Section key={name} name={name} status={data.kea_v6.status}>
                  <Line testId="dhcp-more-v6-state">
                    {on(data.kea_v6.enabled)}
                    {data.kea_v6.interfaces.length > 0 ? ` · ${data.kea_v6.interfaces.join(", ")}` : ""}
                  </Line>
                  {data.kea_v6.subnets.map((s, i) => (
                    <Line key={i} testId="dhcp-more-v6-subnet">
                      {s.subnet} {s.pools ? `· ${s.pools}` : ""} {s.interface ? `· ${s.interface}` : ""}
                      {s.ddns ? ` · DDNS ${zoneText(s.ddns)}` : ""}
                    </Line>
                  ))}
                </Section>
              );
            case "kea_ddns":
              return (
                <Section key={name} name={name} status={data.kea_ddns.status}>
                  <Line testId="dhcp-more-ddns-state">
                    {on(data.kea_ddns.enabled)} · {data.kea_ddns.server_ip || dash}
                    {data.kea_ddns.server_port ? `:${data.kea_ddns.server_port}` : ""}
                  </Line>
                  {data.kea_v4_ddns.status === "unavailable" && <Line>{t("network.dhcp.more.v4Unavailable")}</Line>}
                  {data.kea_v4_ddns.rows.map((z, i) => (
                    <Line key={i} testId="dhcp-more-v4-ddns">
                      {z.subnet} · {zoneText(z.ddns)}
                    </Line>
                  ))}
                </Section>
              );
            default:
              return (
                <Section key={name} name={name} status={data.dnsmasq_ra.status}>
                  {data.dnsmasq_ra.rows.length === 0 && <Line>{t("network.dhcp.more.none")}</Line>}
                  {data.dnsmasq_ra.rows.map((r, i) => (
                    <Line key={i} testId="dhcp-more-dnsmasq-row">
                      {r.start_addr} – {r.end_addr} · {r.interface || dash}
                      {r.constructor ? ` · ${t("network.dhcp.more.constructor", { name: r.constructor })}` : ""}
                      {r.ra_mode ? ` · RA ${r.ra_mode}` : ""}
                    </Line>
                  ))}
                </Section>
              );
          }
        })}
    </section>
  );
}
