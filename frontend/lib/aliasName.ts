import { isNetwork } from "@/lib/ids";

// The name rule of an alias on the firewall: a letter or underscore first, then letters, digits and underscores, at most 32 characters. One place for the dialog of the alias
// and for the review of a rule (RV21b U2-U4).

export const ALIAS_NAME_MAX = 32;
const ALIAS_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Why a typed alias name is not allowed: `empty` is no problem yet (nothing typed), `tooLong` has its own sentence with the count, `invalid` is the rule text. */
export function aliasNameProblem(name: string): "tooLong" | "invalid" | null {
  if (name === "") return null;
  if (name.length > ALIAS_NAME_MAX) return "tooLong";
  return ALIAS_NAME.test(name) ? null : "invalid";
}

const PORT = /^\d{1,5}([-:]\d{1,5})?$/;

/**
 * The entries of a source, destination or port field of a rule that look like an alias name but cannot be one: they start with a digit (so they are not a name) and are no address,
 * no network and, for a port field, no port or range ("1web", "9x"). The firewall refuses these at roll-out, so the review warns before. Empty and "any" give nothing.
 */
export function badAliasNames(value: string | null | undefined, kind: "address" | "port"): string[] {
  const items = (value ?? "").split(/[\s,]+/).filter(Boolean);
  return items.filter((item) => /^\d/.test(item) && !(kind === "port" ? PORT.test(item) : isNetwork(item)));
}
