import type { RoleInfo } from "@/lib/api";

const BUILTIN: Record<string, string> = { admin: "users.roleAdmin", operator: "users.roleOperator", read_only: "users.roleReadOnly" };

/** The name of a role for a person: the built-in roles are translated, a custom role has the name it was given. */
export function roleLabel(role: Pick<RoleInfo, "key" | "name">, t: (key: string) => string): string {
  return BUILTIN[role.key] ? t(BUILTIN[role.key]) : role.name || role.key;
}
