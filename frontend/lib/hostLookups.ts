import { api, type AliasOption, type InterfaceOption } from "@/lib/api";

/**
 * RV27 F-3b: the interface, alias and protocol choices of the dialogs (rules, NAT, outbound NAT, 1:1, NPTv6) are read from EVERY enabled firewall. One that does not
 * answer (a dead address answers after its timeout with a 502) must neither hold the choices of the others back nor turn the dialog into a plain text field: the
 * choices are rebuilt from the firewalls that have answered each time one more answer (or failure) arrives, in the order of the host list (so the result does not
 * depend on who was faster). `onChange` gets the state after every single answer; the returned function stops it (effect cleanup).
 */
export interface HostLookups {
  interfaces: InterfaceOption[];
  aliases: AliasOption[];
  protocols: InterfaceOption[];
  /** The firewalls whose interface list could not be read (unreachable). */
  failedHostIds: string[];
  /** Answers still outstanding (any of the lists). */
  pending: number;
}

type Wanted = { aliases?: boolean; protocols?: boolean };

export function mergeInterfaces(lists: (InterfaceOption[] | null)[]): InterfaceOption[] {
  const merged = new Map<string, string>();
  for (const list of lists) {
    for (const opt of list ?? []) {
      const existing = merged.get(opt.name);
      if (!existing) merged.set(opt.name, opt.label);
      else if (!existing.split(" / ").includes(opt.label)) merged.set(opt.name, `${existing} / ${opt.label}`);
    }
  }
  return Array.from(merged, ([name, label]) => ({ name, label })).sort((a, b) => a.label.localeCompare(b.label));
}

export function streamHostLookups(ids: string[], wanted: Wanted, onChange: (state: HostLookups) => void): () => void {
  let stopped = false;
  const interfaces: (InterfaceOption[] | null)[] = ids.map(() => null);
  const failed: boolean[] = ids.map(() => false);
  const aliases: (AliasOption[] | null)[] = ids.map(() => null);
  const protocols: (InterfaceOption[] | null)[] = ids.map(() => null);
  let pending = ids.length * (1 + (wanted.aliases ? 1 : 0) + (wanted.protocols ? 1 : 0));

  const emit = () => {
    if (stopped) return;
    // Aliases are config-synced across the fleet in practice, so no conflict detection: every distinct name once, the first host (in list order) wins.
    const aliasMerged = new Map<string, AliasOption>();
    for (const list of aliases) for (const a of list ?? []) if (!aliasMerged.has(a.name)) aliasMerged.set(a.name, a);
    // Protocol names are IANA constants of OPNsense itself, so no conflict is possible.
    const protocolMerged = new Map<string, string>();
    for (const list of protocols) for (const p of list ?? []) if (!protocolMerged.has(p.name)) protocolMerged.set(p.name, p.label);
    onChange({
      interfaces: mergeInterfaces(interfaces),
      aliases: Array.from(aliasMerged.values()).sort((a, b) => a.name.localeCompare(b.name)),
      protocols: Array.from(protocolMerged, ([name, label]) => ({ name, label })).sort((a, b) =>
        a.name === "any" ? -1 : b.name === "any" ? 1 : a.label.localeCompare(b.label)),
      failedHostIds: ids.filter((_, i) => failed[i]),
      pending,
    });
  };

  const run = <T,>(call: () => Promise<T>, store: (value: T) => void, fail: () => void) => {
    call().then(store, fail).finally(() => { pending -= 1; emit(); });
  };
  ids.forEach((id, i) => {
    run(() => api.getHostInterfaces(id), (v) => { interfaces[i] = v; }, () => { failed[i] = true; });
    if (wanted.aliases) run(() => api.getHostAliases(id), (v) => { aliases[i] = v; }, () => {});
    if (wanted.protocols) run(() => api.getHostProtocols(id), (v) => { protocols[i] = v; }, () => {});
  });
  if (ids.length === 0) emit();
  return () => { stopped = true; };
}
