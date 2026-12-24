import { labelFor } from "@/lib/i18n";

/**
 * A permission in plain words, for a person who has to ask for it: the catalog text (`accessRoles.perm.<name>`), the bare key where the
 * catalog has none (a permission of a newer server). One place for the locked card, the locked page, `PermissionLock` and the approval page.
 */
export function permissionLabel(t: (key: string) => string, permission: string): string {
  return labelFor(t, "accessRoles.perm", permission);
}

/** The labels of several permissions as one list (`a`, `b`), for "one of these rights". */
export function permissionList(t: (key: string) => string, permissions: readonly string[]): string {
  return permissions.map((p) => `“${permissionLabel(t, p)}”`).join(", ");
}
