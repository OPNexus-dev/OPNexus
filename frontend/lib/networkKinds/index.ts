// The merged table the change dialog reads: one list of fields per kind (core.ts, dns.ts, dhcp.ts). A later package adds its kinds to the file of
// its family, never here.
import type { NetworkKind } from "@/lib/api";
import { CORE_KIND_FIELDS, FieldDef } from "./core";
import { DHCP_KIND_FIELDS } from "./dhcp";
import { DNS_KIND_FIELDS } from "./dns";

export type { DhcpKind, DnsKind, FieldDef, FieldGroupName, FieldType } from "./core";
export { FOLDED_GROUPS, SETTINGS_KINDS } from "./core";
export { DNS_KINDS } from "./dns";

export const KIND_FIELDS: Record<NetworkKind, FieldDef[]> = { ...CORE_KIND_FIELDS, ...DNS_KIND_FIELDS, ...DHCP_KIND_FIELDS };

/** The i18n key of the label of a field: its own `label` when the name alone is ambiguous (`tag`), else `network.field.<name>` (the review table asks by field name only). */
export function fieldLabelKey(kind: NetworkKind, name: string): string {
  return KIND_FIELDS[kind]?.find((f) => f.name === name)?.label ?? `network.field.${name}`;
}
