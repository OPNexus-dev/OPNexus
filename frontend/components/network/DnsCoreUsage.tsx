"use client";

// 1.46 S3-1 / S3-2: the card "Who uses this firewall as DNS?" on Netzwerk › DNS. It answers, before anybody switches Unbound or dnsmasq off, moves one of them
// to another port or limits it to some interfaces: who would notice? Everything comes from the configuration OPNexus can read (what the DHCP and router
// advertisement services tell their clients, which service answers on port 53 of which interface, forwards that point at the firewall itself, other managed
// firewalls, the firewall's own resolver list, the way OPNexus reaches it). It is NOT a guarantee: the card says what it does not see, at the top and not
// as fine print. The calculation is read when the button is pressed (it reads about thirty things from the firewall), not when the page opens.
// The second button makes the firewall ask its own DNS about one of its own names (never a public name) and shows who answered. Nothing here changes a firewall.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Column, DataTable } from "@/components/ui/DataTable";
import { InfoTip } from "@/components/ui/Tooltip";
import { api } from "@/lib/api";
import { CoreGives, CoreInterface, CoreOpnexus, CoreProbe, CoreProbeResult, CoreTarget, DnsCoreUsage as Usage, probeMessageCode } from "@/lib/dnsCore";
import { useHolds } from "@/lib/usePermissions";
import { Calculator, Stethoscope } from "lucide-react";
import { ReactNode, useEffect, useRef, useState } from "react";
import { Note, OnOff, SectionCard, ageText, useNow } from "./DnsBits";
import { dash } from "./shared";

const TARGET_TONE: Record<CoreTarget, BadgeTone> = { firewall: "info", other: "neutral", system: "neutral", none: "warning", unknown: "warning" };
const PROBE_TONE: Record<CoreProbeResult, BadgeTone> = { answered: "success", no_answer: "danger", not_checked: "warning" };
const PREFIX = "network.dnsCore";

function Heading({ children }: { children: ReactNode }) {
  return <h3 className="px-5 pt-4 text-xs font-semibold uppercase tracking-wide text-slate-500">{children}</h3>;
}

function Line({ children, testId }: { children: ReactNode; testId?: string }) {
  return <p className="px-5 py-1 text-sm text-slate-700 [overflow-wrap:anywhere]" data-testid={testId}>{children}</p>;
}

function Gives({ g }: { g: CoreGives }) {
  const { t } = useLanguage();
  return (
    <li className="flex flex-wrap items-center gap-x-2 gap-y-1" data-testid="dnscore-gives">
      <span className="text-sm text-slate-700">{t(`${PREFIX}.source.${g.source}`)}</span>
      <Badge tone={TARGET_TONE[g.target]}>{t(`${PREFIX}.target.${g.target}`)}</Badge>
      {g.automatic && <span className="text-xs text-slate-500">{t(`${PREFIX}.automatic`)}</span>}
      {g.servers.length > 0 && <span className="font-mono text-xs text-slate-600 [overflow-wrap:anywhere]">{g.servers.join(", ")}</span>}
      {g.active === null && <span className="text-xs text-slate-500">{t(`${PREFIX}.stateUnknown`)}</span>}
    </li>
  );
}

function InterfaceTable({ rows }: { rows: CoreInterface[] }) {
  const { t } = useLanguage();
  const columns: Column<CoreInterface>[] = [
    {
      key: "network", header: t(`${PREFIX}.col.network`), priority: "primary", isTitle: true,
      cell: (r) => (
        <>
          {r.label || r.identifier}
          <div className="mt-0.5 font-mono text-xs font-normal text-slate-500 [overflow-wrap:anywhere]">
            {r.addresses.length ? r.addresses.map((a) => a.address + (a.kind === "vip" ? ` (${t(`${PREFIX}.vip`)})` : a.kind === "dynamic" ? ` (${t(`${PREFIX}.dynamic`)})` : "")).join(", ") : dash}
          </div>
        </>
      ),
    },
    {
      key: "answers", header: t(`${PREFIX}.col.answers`), priority: "primary",
      cell: (r) => (
        <div className="flex flex-col items-start gap-1">
          {r.answers.length === 0 ? <Badge tone={r.told_but_unserved ? "danger" : "neutral"}>{t(`${PREFIX}.answers.none`)}</Badge>
            : r.answers.map((a) => <Badge key={a.service} tone="success">{t(`${PREFIX}.service.${a.service}`)}</Badge>)}
          {r.other_ports.map((a) => (
            <span key={a.service} className="text-xs text-slate-500">{t(`${PREFIX}.otherPort`, { service: t(`${PREFIX}.service.${a.service}`), port: a.port })}</span>
          ))}
        </div>
      ),
    },
    {
      key: "told", header: t(`${PREFIX}.col.told`), priority: "primary",
      cell: (r) => (
        <div className="flex flex-col items-start gap-1">
          {r.gives.length === 0 ? <span className="text-sm text-slate-500">{r.dhcp_excluded ? t(`${PREFIX}.dhcpExcluded`) : t(`${PREFIX}.noDhcp`)}</span>
            : <ul className="flex flex-col gap-1">{r.gives.map((g, i) => <Gives key={`${g.source}-${g.family}-${i}`} g={g} />)}</ul>}
          {r.told_but_unserved && <Badge tone="danger" data-testid="dnscore-unserved">{t(`${PREFIX}.unserved`)}</Badge>}
        </div>
      ),
    },
  ];
  return <DataTable bare label={t(`${PREFIX}.col.network`)} rows={rows} rowKey={(r) => r.identifier} columns={columns} rowClassName={(r) => (r.told_but_unserved ? "bg-[rgb(var(--tone-danger-bg))]" : undefined)} />;
}

function Services({ usage }: { usage: Usage }) {
  const { t } = useLanguage();
  const { unbound: u, dnsmasq: d } = usage;
  const list = (items: string[] | null) => (items === null ? t(`${PREFIX}.notReadYet`) : items.length ? items.join(", ") : t("network.dns.allInterfaces"));
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-3 px-5 py-3 sm:grid-cols-2" data-testid="dnscore-services">
      <div className="min-w-0">
        <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">{t(`${PREFIX}.service.unbound`)}</dt>
        {u ? (
          <dd className="mt-1 flex flex-col gap-1 text-sm text-slate-700">
            <span><OnOff value={u.enabled} /> <span className="ml-1">{t(`${PREFIX}.port`, { port: u.port })}</span></span>
            <span className="[overflow-wrap:anywhere]">{t(`${PREFIX}.listensOn`, { list: list(u.interfaces) })}</span>
            <span className="[overflow-wrap:anywhere]">{t(`${PREFIX}.outgoingFrom`, { list: u.outgoing_interfaces === null ? t(`${PREFIX}.notReadYet`) : u.outgoing_interfaces.length ? u.outgoing_interfaces.join(", ") : t(`${PREFIX}.outgoingAny`) })}</span>
          </dd>
        ) : <dd className="mt-1 text-sm text-slate-500">{t(`${PREFIX}.notRead`)}</dd>}
      </div>
      <div className="min-w-0">
        <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500">{t(`${PREFIX}.service.dnsmasq`)}</dt>
        {d ? (
          <dd className="mt-1 flex flex-col gap-1 text-sm text-slate-700">
            <span>
              <OnOff value={d.enabled} />{" "}
              <span className="ml-1">{d.dns_port === 0 ? t(`${PREFIX}.dnsOff`) : t(`${PREFIX}.dnsPort`, { port: d.dns_port })}</span>
              <InfoTip text={t(`${PREFIX}.dnsPortInfo`)} label={t(`${PREFIX}.dnsPortLabel`)} />
            </span>
            <span className="[overflow-wrap:anywhere]">{t(`${PREFIX}.listensOn`, { list: list(d.interfaces) })}</span>
            <span className="[overflow-wrap:anywhere]">{t(`${PREFIX}.noDhcpOn`, { list: d.no_dhcp_interfaces === null ? t(`${PREFIX}.notReadYet`) : d.no_dhcp_interfaces.length ? d.no_dhcp_interfaces.join(", ") : t(`${PREFIX}.noneExcluded`) })}</span>
          </dd>
        ) : <dd className="mt-1 text-sm text-slate-500">{t(`${PREFIX}.notRead`)}</dd>}
      </div>
    </dl>
  );
}

function Opnexus({ o, usage }: { o: CoreOpnexus; usage: Usage }) {
  const { t } = useLanguage();
  return (
    <div data-testid="dnscore-opnexus">
      {o.by_name ? (
        <Line>
          {t(`${PREFIX}.opnexus.byName`, { name: o.name })}{" "}
          {o.name_is_local === true && <strong className="font-medium text-[rgb(var(--tone-warning-text))]">{t(`${PREFIX}.opnexus.nameLocal`)}</strong>}
          {o.name_is_local === false && t(`${PREFIX}.opnexus.nameNotLocal`)}
          {o.name_is_local === null && t(`${PREFIX}.opnexus.nameUnknown`)}
        </Line>
      ) : <Line>{t(`${PREFIX}.opnexus.byAddress`)}</Line>}
      {o.source_address ? (
        <Line>
          {t(`${PREFIX}.opnexus.source`, { address: o.source_address })}{" "}
          {o.source_network_interface
            ? o.source_network_told_firewall ? t(`${PREFIX}.opnexus.sourceTold`, { network: usage.interfaces.find((r) => r.identifier === o.source_network_interface)?.label || o.source_network_interface })
              : t(`${PREFIX}.opnexus.sourceNotTold`, { network: usage.interfaces.find((r) => r.identifier === o.source_network_interface)?.label || o.source_network_interface })
            : t(`${PREFIX}.opnexus.sourceNoNetwork`)}
        </Line>
      ) : <Line>{t(`${PREFIX}.opnexus.sourceUnknown`)}</Line>}
    </div>
  );
}

function Others({ usage }: { usage: Usage }) {
  const { t, tn } = useLanguage();
  return (
    <div data-testid="dnscore-others">
      {usage.others.length === 0 ? <Line>{t(`${PREFIX}.others.none`)}</Line> : (
        <ul className="px-5 py-1">
          {usage.others.map((o, i) => (
            <li key={`${o.host_id}-${o.via}-${i}`} className="flex flex-wrap items-center gap-x-2 gap-y-1 py-1 text-sm text-slate-700" data-testid="dnscore-other">
              <strong className="font-medium">{o.host_name}</strong>
              {o.partner && <Badge tone="accent">{t(`${PREFIX}.others.partner`)}</Badge>}
              <span className="[overflow-wrap:anywhere]">{t(`${PREFIX}.others.via.${o.via}`, { domain: o.domain || t(`${PREFIX}.others.allNames`), address: o.address, port: o.port ?? 53 })}</span>
              <Badge tone={o.answered === null ? "neutral" : o.answered ? "success" : "danger"}>
                {t(`${PREFIX}.others.${o.answered === null ? "answeredUnknown" : o.answered ? "answered" : "unanswered"}`)}
              </Badge>
            </li>
          ))}
        </ul>
      )}
      {usage.others_unread > 0 && <Line testId="dnscore-others-unread">{tn(`${PREFIX}.others.unread`, usage.others_unread)}</Line>}
    </div>
  );
}

function ProbeResult({ probe }: { probe: CoreProbe }) {
  const { t, tn } = useLanguage();
  const answered = probe.targets.filter((r) => r.result === "answered").length;
  return (
    <div data-testid="dnscore-probe-result">
      {probe.reason === "no_name" && <Note tone="warning" testId="dnscore-probe-noname">{t(`${PREFIX}.probe.reason.no_name`)}</Note>}
      {probe.reason === "forbidden" && <Note tone="warning" testId="dnscore-probe-forbidden">{t(`${PREFIX}.probe.reason.forbidden`)}</Note>}
      {probe.reason === "unreadable" && <Note tone="warning">{t(`${PREFIX}.probe.reason.unreadable`)}</Note>}
      {probe.name && <Line testId="dnscore-probe-name">{t(`${PREFIX}.probe.name`, { name: probe.name, source: t(`${PREFIX}.probe.source.${probe.name_source}`) })}</Line>}
      {probe.targets.length > 0 && (
        <>
          <Line testId="dnscore-probe-summary">{tn(`${PREFIX}.probe.summary`, probe.targets.length, { answered })}</Line>
          <ul className="px-5 py-1">
            {probe.targets.map((r) => (
              <li key={r.address} className="flex flex-wrap items-center gap-x-2 gap-y-1 py-1 text-sm text-slate-700" data-testid="dnscore-probe-target">
                <span className="font-mono [overflow-wrap:anywhere]">{r.address}</span>
                {r.label && <span className="text-slate-500">{r.label}</span>}
                <Badge tone={PROBE_TONE[r.result]}>{t(`${PREFIX}.probe.result.${r.result}`)}</Badge>
                {r.result === "answered" && <span className="text-xs text-slate-500">{t(`${PREFIX}.probe.${r.has_record ? "withRecord" : "withoutRecord"}`)}</span>}
                {r.milliseconds !== null && <span className="text-xs text-slate-500 tabular-nums">{t(`${PREFIX}.probe.ms`, { n: r.milliseconds })}</span>}
                {r.result !== "answered" && r.message && (
                  <span className="text-xs text-slate-500 [overflow-wrap:anywhere]">{probeMessageCode(r.message) ? t(`${PREFIX}.probe.message.${probeMessageCode(r.message)}`) : r.message}</span>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      <Line>{t(`${PREFIX}.probe.note`)}</Line>
    </div>
  );
}

export function DnsCoreUsage({ hostId, reloadKey = 0 }: { hostId: string; reloadKey?: number }) {
  const { t, tn, errorMessage } = useLanguage();
  const mayProbe = useHolds("hosts.prepare");
  const now = useNow();
  const [usage, setUsage] = useState<Usage | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [probe, setProbe] = useState<CoreProbe | null>(null);
  const [probing, setProbing] = useState(false);
  const [probeError, setProbeError] = useState<string | null>(null);
  const host = useRef(hostId);

  // another firewall (or a change of the page): what was calculated belongs to the old one
  useEffect(() => {
    host.current = hostId;
    setUsage(null);
    setProbe(null);
    setError(null);
    setProbeError(null);
  }, [hostId, reloadKey]);

  // After a change on the page the server must not answer from its short cache (it would still describe the state before the change).
  const seenKey = useRef(reloadKey);
  const changed = useRef(false);
  useEffect(() => {
    if (seenKey.current !== reloadKey) { seenKey.current = reloadKey; changed.current = true; }
  }, [reloadKey]);

  async function calculate(fresh: boolean) {
    const id = hostId;
    if (changed.current) fresh = true;
    setLoading(true);
    setError(null);
    try {
      const next = await api.getDnsCoreUsage(id, fresh);
      if (host.current === id) { setUsage(next); changed.current = false; }
    } catch (e) {
      if (host.current === id) setError(errorMessage(e, `${PREFIX}.loadFailed`));
    } finally {
      setLoading(false);
    }
  }

  async function runProbe() {
    const id = hostId;
    setProbing(true);
    setProbeError(null);
    try {
      const next = await api.probeDnsCore(id);
      if (host.current === id) setProbe(next);
    } catch (e) {
      if (host.current === id) setProbeError(errorMessage(e, `${PREFIX}.probe.failed`));
    } finally {
      setProbing(false);
    }
  }

  const unserved = usage?.counts.told_but_unserved ?? 0;
  return (
    <SectionCard
      id="dns-core"
      title={t(`${PREFIX}.title`)}
      info={t(`${PREFIX}.info`)}
      action={
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" onClick={() => calculate(!!usage)} loading={loading} data-testid="dnscore-calc">
            {!loading && <Calculator size={14} aria-hidden="true" />}
            {usage ? t(`${PREFIX}.recalc`) : t(`${PREFIX}.calc`)}
          </Button>
          {mayProbe && (
            <Button variant="outline" onClick={runProbe} loading={probing} data-testid="dnscore-probe">
              {!probing && <Stethoscope size={14} aria-hidden="true" />}
              {t(`${PREFIX}.probe.button`)}
            </Button>
          )}
        </div>
      }
    >
      <details className="border-b border-slate-200 bg-slate-50 px-5 py-3 text-sm text-slate-700" data-testid="dnscore-limits">
        <summary className="cursor-pointer text-sm font-medium">{t(`${PREFIX}.limits.lead`)}</summary>
        <ul className="mt-1 list-disc space-y-0.5 pl-5">
          {(usage?.not_seen ?? ["clients_routed", "clients_fixed", "vpn_push", "firewalls_unmanaged", "isc6_kea6", "vip_nobind", "opnexus_resolver", "service_state"]).map((code) => (
            <li key={code}>{t(`${PREFIX}.notSeen.${code}`)}</li>
          ))}
        </ul>
      </details>
      {error && <Note tone="warning" testId="dnscore-error">{error}</Note>}
      {!usage && !error && !loading && <Note testId="dnscore-hint">{t(`${PREFIX}.hint`)}</Note>}
      {usage && (
        <div data-testid="dnscore-result">
          <Line testId="dnscore-summary">
            {tn(`${PREFIX}.summary`, usage.counts.interfaces, { told: usage.counts.told_firewall })}{" "}
            <span className="text-slate-500">{t(`${PREFIX}.asOf`, { age: ageText(t, usage.generated_at, now) })}</span>
          </Line>
          {unserved > 0 && (
            <p className="mx-5 my-2 rounded-lg border border-[rgb(var(--tone-danger-border))] bg-[rgb(var(--tone-danger-bg))] px-3 py-2 text-sm text-[rgb(var(--tone-danger-text))]" role="status" data-testid="dnscore-unserved-summary">
              {tn(`${PREFIX}.unservedSummary`, unserved)}
            </p>
          )}
          <Services usage={usage} />
          <div className="border-t border-slate-200">
            {usage.interfaces.length === 0 ? <Note>{t(`${PREFIX}.noInterfaces`)}</Note> : <InterfaceTable rows={usage.interfaces} />}
          </div>
          {usage.loopback_forwards.length > 0 && (
            <>
              <Heading>{t(`${PREFIX}.forwards.title`)}</Heading>
              <ul className="px-5 py-1" data-testid="dnscore-forwards">
                {usage.loopback_forwards.map((f, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-x-2 gap-y-1 py-1 text-sm text-slate-700">
                    <span>{t(`${PREFIX}.forwards.origin.${f.origin}`)}</span>
                    <span className="[overflow-wrap:anywhere]">{t(`${PREFIX}.forwards.line`, { domain: f.domain || t(`${PREFIX}.others.allNames`), server: f.server, port: f.port })}</span>
                    <Badge tone={f.served_by === "nobody" ? "danger" : "success"}>{t(`${PREFIX}.forwards.servedBy.${f.served_by}`)}</Badge>
                  </li>
                ))}
              </ul>
            </>
          )}
          <Heading>{t(`${PREFIX}.others.title`)}</Heading>
          <Others usage={usage} />
          <Heading>{t(`${PREFIX}.self.title`)}</Heading>
          <div data-testid="dnscore-self">
            {usage.firewall_self.source === "backup" ? (
              <>
                <Line>{usage.firewall_self.system_servers.length ? t(`${PREFIX}.self.servers`, { servers: usage.firewall_self.system_servers.join(", ") }) : t(`${PREFIX}.self.noServers`)}</Line>
                {usage.firewall_self.local_resolver_first !== null && (
                  <Line>{t(`${PREFIX}.self.${usage.firewall_self.local_resolver_first ? "localFirst" : "localNotFirst"}`)}</Line>
                )}
                <Line><span className="text-slate-500">{t(`${PREFIX}.self.fromBackup`, { age: ageText(t, usage.firewall_self.backup_at, now) })}</span></Line>
              </>
            ) : <Line>{t(`${PREFIX}.self.${usage.firewall_self.source === "none" ? "noBackup" : "unreadable"}`)}</Line>}
          </div>
          <Opnexus o={usage.opnexus} usage={usage} />
          {usage.unread.length > 0 && (
            <div data-testid="dnscore-unread">
              <Heading>{t(`${PREFIX}.unread.title`)}</Heading>
              <ul className="list-disc space-y-0.5 px-5 py-1 pl-10 text-sm text-slate-700">
                {usage.unread.map((code) => <li key={code}>{t(`${PREFIX}.unread.${code}`)}</li>)}
              </ul>
            </div>
          )}
          {usage.inventory_at && <p className="px-5 pb-3 pt-2 text-xs text-slate-500">{t(`${PREFIX}.inventoryAge`, { age: ageText(t, usage.inventory_at, now) })}</p>}
        </div>
      )}
      {(probe || probeError) && (
        <div className="border-t border-slate-200" data-testid="dnscore-probe">
          <Heading>{t(`${PREFIX}.probe.title`)}</Heading>
          {probeError && <Note tone="warning" testId="dnscore-probe-error">{probeError}</Note>}
          {probe && <ProbeResult probe={probe} />}
        </div>
      )}
    </SectionCard>
  );
}

