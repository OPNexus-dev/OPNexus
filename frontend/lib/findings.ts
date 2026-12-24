// Blocks, risks and warnings of a preview that cover several firewalls: the same sentence for every firewall is shown once, with the firewalls it applies to.

export interface FindingLike { code: string; host?: string | null; params?: Record<string, unknown> | null }

export interface FindingGroup<F extends FindingLike> { text: string; hosts: string[]; items: F[] }

/** The firewall a finding is about: its own `host` or the `host` parameter. */
export function findingHost(item: FindingLike): string | null {
  const host = item.host ?? (typeof item.params?.host === "string" ? item.params.host : null);
  return host ? String(host) : null;
}

/** One entry per distinct text, in the order of first appearance. `hosts` are the firewalls whose finding has this text and that the text does not name already. */
export function groupFindings<F extends FindingLike>(items: F[], text: (item: F) => string): FindingGroup<F>[] {
  const groups = new Map<string, FindingGroup<F>>();
  for (const item of items) {
    const rendered = text(item);
    const group = groups.get(rendered) ?? { text: rendered, hosts: [], items: [] };
    group.items.push(item);
    const host = findingHost(item);
    if (host && !rendered.includes(host) && !group.hosts.includes(host)) group.hosts.push(host);
    groups.set(rendered, group);
  }
  return [...groups.values()];
}

/** The sentence with the firewalls it is about in brackets when it does not name them itself ("... (fw-a, fw-b)"). */
export function groupLabel<F extends FindingLike>(group: FindingGroup<F>): string {
  return group.hosts.length > 0 ? `${group.text} (${group.hosts.join(", ")})` : group.text;
}
