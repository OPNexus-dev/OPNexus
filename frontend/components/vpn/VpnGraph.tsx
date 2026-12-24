"use client";

import Link from "next/link";
import { useId } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { NO_GROUP, VPN_KINDS, type Layout, type LBar, type LNode, type VpnGraph, type VpnKind } from "@/lib/vpnOverview";

// Colour AND line pattern per kind: the picture must not depend on colour alone. The tones are the theme variables of the badges (light and dark).
export const KIND_STYLE: Record<VpnKind, { stroke: string; dash?: string }> = {
  ipsec: { stroke: "rgb(var(--tone-info-text))" },
  openvpn: { stroke: "rgb(var(--tone-warning-text))", dash: "7 4" },
  wireguard: { stroke: "rgb(var(--tone-success-text))", dash: "2 4" },
  overlay: { stroke: "rgb(var(--tone-accent-text))", dash: "10 3 2 3" },
};
const MIXED = "rgb(var(--slate-500))";
const TEXT = "rgb(var(--slate-900))";
const MUTED = "rgb(var(--slate-500))";
const BORDER = "rgb(var(--slate-400))";
const SURFACE = "rgb(var(--surface))";
const HALO: React.CSSProperties = { stroke: SURFACE, strokeWidth: 4, paintOrder: "stroke", strokeLinejoin: "round" };

export function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** One sample of a line kind (colour and pattern), for the legend. */
export function KindSample({ kind }: { kind: VpnKind }) {
  const s = KIND_STYLE[kind];
  return (
    <svg width="34" height="8" aria-hidden="true" className="shrink-0">
      <line x1="1" y1="4" x2="33" y2="4" stroke={s.stroke} strokeWidth="2.5" strokeDasharray={s.dash} />
    </svg>
  );
}

export function VpnGraphView({ graph, layout, onToggle }: { graph: VpnGraph; layout: Layout; onToggle: (id: string) => void }) {
  const { t } = useLanguage();
  const titleId = useId();
  const descId = useId();
  const firewalls = layout.nodes.filter((n) => n.node.role === "firewall" || n.node.role === "device").length + layout.bars.filter((b) => b.col === 1).reduce((s, b) => s + (b.collapsed ? b.count : 0), 0);
  const counterparts = layout.nodes.filter((n) => n.node.role === "remote").length + layout.bars.filter((b) => b.col === 2).reduce((s, b) => s + (b.collapsed ? b.count : 0), 0);
  const tunnels = graph.edges.filter((e) => e.from && e.to).length;
  const kindName = (k: VpnKind) => t(`vpnOverview.kind.${k}`);

  function barName(bar: LBar): string {
    if (bar.col === 1) return bar.key === NO_GROUP ? t(graph.groups.length > 0 ? "vpnOverview.noGroup" : "vpnOverview.allFirewalls") : graph.groups.find((g) => g.key === bar.key)?.label ?? bar.key;
    const kind = bar.key.replace("kind:", "") as VpnKind;
    return VPN_KINDS.includes(kind) && layout.bars.filter((b) => b.col === 2).length > 1 ? t("vpnOverview.counterpartsOf", { kind: kindName(kind) }) : t("vpnOverview.allCounterparts");
  }
  const caption = (col: 0 | 1 | 2) => t(col === 0 ? "vpnOverview.colHub" : col === 1 ? "vpnOverview.colFirewalls" : "vpnOverview.colCounterparts");

  return (
    <svg
      role="group"
      aria-labelledby={titleId}
      aria-describedby={descId}
      width={layout.width}
      height={layout.height}
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      className="block max-w-none"
      fontFamily="inherit"
      data-testid="vpn-graph"
    >
      <title id={titleId}>{t("vpnOverview.diagramTitle")}</title>
      <desc id={descId}>{t("vpnOverview.diagramDesc", { firewalls, counterparts, tunnels })}</desc>

      {layout.captions.map((c) => (
        <text key={c.col} x={c.x} y={c.y} fontSize="11" fontWeight="600" fill={MUTED} style={{ textTransform: "uppercase", letterSpacing: "0.05em" }}>{caption(c.col)}</text>
      ))}

      {/* Lines first, so boxes sit on top of their ends. */}
      {layout.edges.map((e) => {
        if (e.aggregated) {
          const color = e.kinds.length === 1 ? KIND_STYLE[e.kinds[0]].stroke : MIXED;
          return (
            <g key={e.id} aria-hidden="true">
              <title>{t("vpnOverview.sumTitle", { count: e.count })}</title>
              <path d={e.d} fill="none" stroke={color} strokeWidth={Math.min(1.5 + e.count * 0.4, 6)} strokeDasharray={e.kinds.length === 1 ? KIND_STYLE[e.kinds[0]].dash : undefined} strokeOpacity={0.85} />
              <text x={e.label.x} y={e.label.y + 4} textAnchor="middle" fontSize="11" fontWeight="600" fill={TEXT} style={HALO}>{e.count}</text>
            </g>
          );
        }
        const edge = e.edge!;
        const style = KIND_STYLE[edge.kind];
        const text = `${kindName(edge.kind)}: ${edge.name}`;
        const label = t(edge.enabled ? "vpnOverview.openTunnel" : "vpnOverview.openTunnelOff", { kind: kindName(edge.kind), name: edge.name });
        const shown = layout.labelsAlways ? "" : "opacity-0 group-hover:opacity-100 group-focus-visible:opacity-100";
        return (
          <Link key={e.id} href={edge.href} aria-label={label} className="group" data-testid="vpn-edge">
            <title>{edge.detail ? `${text} (${edge.detail})` : text}</title>
            <path d={e.d} fill="none" stroke="transparent" strokeWidth={14} />
            <path d={e.d} fill="none" stroke={style.stroke} strokeWidth={edge.enabled ? 2 : 1.25} strokeDasharray={style.dash} strokeOpacity={edge.enabled ? 1 : 0.7} className="group-hover:[stroke-width:4px] group-focus-visible:[stroke-width:4px]" />
            <g className={shown} aria-hidden="true">
              <text x={e.label.x} y={e.label.y + 4} textAnchor="middle" fontSize="11" fill={TEXT} style={HALO}>{clip(edge.enabled ? text : `${text} (${t("vpnOverview.off")})`, 34)}</text>
            </g>
          </Link>
        );
      })}

      {layout.nodes.map((n) => <NodeBox key={n.id} n={n} />)}

      {layout.bars.map((b) => {
        const name = barName(b);
        const toggle = () => onToggle(b.id);
        return (
          <g
            key={b.id}
            role="button"
            tabIndex={0}
            aria-expanded={!b.collapsed}
            aria-label={t("vpnOverview.barLabel", { name, nodes: b.count, tunnels: b.lines })}
            onClick={toggle}
            onKeyDown={(ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); } }}
            className="cursor-pointer"
            data-testid="vpn-bar"
          >
            <rect x={b.x} y={b.y} width={b.w} height={b.h} rx={4} fill="rgb(var(--slate-100))" stroke={BORDER} strokeWidth={1.5} />
            <path d={b.collapsed ? `M${b.x + 10} ${b.y + 8} l6 5 l-6 5 z` : `M${b.x + 8} ${b.y + 9} l10 0 l-5 6 z`} fill={TEXT} />
            <text x={b.x + 26} y={b.y + 17} fontSize="12" fontWeight="600" fill={TEXT}>{clip(name, 22)}</text>
            <text x={b.x + b.w - 8} y={b.y + 17} fontSize="11" textAnchor="end" fill={MUTED}>{t("vpnOverview.barCount", { nodes: b.count, tunnels: b.lines })}</text>
          </g>
        );
      })}
    </svg>
  );
}

function NodeBox({ n }: { n: LNode }) {
  const { t } = useLanguage();
  const node = n.node;
  const role = t(`vpnOverview.role.${node.role}`);
  const label = node.clients ? `${t("vpnOverview.clients")} ${node.label}` : node.label;
  const detail = node.role === "hub" ? undefined : node.detail;
  const linked = node.role === "firewall" || node.role === "hub" || node.role === "device";
  const shape = node.role === "hub"
    ? <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={n.h / 2} fill="rgb(var(--tone-accent-bg))" stroke="rgb(var(--tone-accent-text))" strokeWidth={2.5} />
    : node.role === "remote"
      ? <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={4} fill={SURFACE} stroke={BORDER} strokeWidth={1.5} strokeDasharray="5 3" />
      : <rect x={n.x} y={n.y} width={n.w} height={n.h} rx={4} fill={SURFACE} stroke={BORDER} strokeWidth={node.role === "device" ? 1.5 : 2.5} strokeDasharray={node.role === "device" ? "1 3" : undefined} />;
  const labelMax = detail ? 17 : 30;
  const content = (
    <>
      <title>{`${role}: ${node.label}${node.detail ? ` (${node.detail})` : ""}`}</title>
      {shape}
      <text x={n.x + 8} y={n.y + n.h / 2 + 4} fontSize="12" fontWeight={node.role === "firewall" || node.role === "hub" ? 600 : 400} fill={TEXT}>{clip(label, labelMax)}</text>
      {detail && <text x={n.x + n.w - 8} y={n.y + n.h / 2 + 4} fontSize="10.5" textAnchor="end" fill={MUTED}>{clip(detail, 20)}</text>}
    </>
  );
  if (!linked || !node.href) return <g data-testid="vpn-node" data-role={node.role}>{content}</g>;
  return (
    <Link href={node.href} aria-label={node.role === "hub" ? t("vpnOverview.openOverlay") : t("vpnOverview.openFirewall", { name: node.label })} data-testid="vpn-node" data-role={node.role} className="group">
      {content}
    </Link>
  );
}
