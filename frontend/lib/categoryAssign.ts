// Categories on central rules and aliases (1.47, B-1b). `null` means "OPNexus does not manage the categories of this object": the form then sends nothing and
// the firewall keeps whatever it has. A list (also an empty one) means "OPNexus manages them": exactly these, nothing else.
import type { FirewallCategory } from "@/lib/api";

export interface CategoryAssigned { categories_managed?: boolean; category_ids?: string[] }

/** What the editor starts with: the assigned ids when the object manages its categories, otherwise `null`. */
export function categoryIdsOf(item: CategoryAssigned | null | undefined): string[] | null {
  return item?.categories_managed ? [...(item.category_ids ?? [])] : null;
}

/** The same for a stored revision: its snapshot has `category_ids` only when the object managed its categories. */
export function categoryIdsOfSnapshot(snapshot: { category_ids?: string[] | null } | null | undefined): string[] | null {
  return Array.isArray(snapshot?.category_ids) ? [...snapshot.category_ids] : null;
}

export function toggleCategory(ids: string[], id: string): string[] {
  return ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id];
}

/** "#rrggbb" for a stored colour ("" = none), otherwise null. */
export function cssColor(color: string | null | undefined): string | null {
  return color && /^[0-9a-fA-F]{6}$/.test(color) ? `#${color.toLowerCase()}` : null;
}

export function categoryMap(list: FirewallCategory[] | null | undefined): Map<string, FirewallCategory> {
  return new Map((list ?? []).map((c) => [c.id, c]));
}

/** Names of the assigned categories (an id that is no longer known is left out), sorted for display. */
export function categoryNames(ids: string[] | null | undefined, byId: Map<string, FirewallCategory>): string[] {
  return (ids ?? []).map((id) => byId.get(id)?.name).filter((n): n is string => !!n).sort((a, b) => a.localeCompare(b));
}

const UUID_LIKE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The cell of a deploy preview: the field "categories" holds the CENTRAL ids (comma-joined) as the payload has them, or - from the server's preview, which names them -
 *  the names, joined with ", ". Either way the table shows names: an id of a category is looked up, a name stays as it is (it was cut to its first 8 letters once), an id
 *  nobody knows any more is shortened. */
export function categoryCell(value: string | null | undefined, byId: Map<string, FirewallCategory>): string | null {
  if (value === null || value === undefined || value === "") return value ?? null;
  return value.split(",").map((part) => part.trim()).filter(Boolean)
    .map((part) => byId.get(part)?.name ?? (UUID_LIKE.test(part) ? part.slice(0, 8) : part)).sort((a, b) => a.localeCompare(b)).join(", ");
}
