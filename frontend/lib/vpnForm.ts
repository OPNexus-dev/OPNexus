// A VPN form box for a secret (WireGuard private key / pre-shared key, ...) that was left empty means
// "nothing given" (when editing: keep the stored one). It is left out of the request, never sent as "";
// the server answers a missing required secret with SECRET_FIELD_REQUIRED, which names the field (RV7 B1).
// A box that holds only blanks counts as empty everywhere (RV7 B2): only the emptiness check trims, a real key is sent untouched.
export function isBlankSecret(value: unknown): boolean {
  return value === null || value === undefined || (typeof value === "string" && value.trim() === "");
}

export function withoutEmptySecrets<T extends object>(form: T, keys: readonly string[] = ["server_private_key", "peer_psk_material"]): T {
  const copy = { ...form } as Record<string, unknown>;
  for (const key of keys) {
    if (isBlankSecret(copy[key])) delete copy[key];
  }
  return copy as T;
}

// What stops a roll-out because a key is missing: the field names the page shows in "Roll-out is blocked" (RV7 B2). The server always sends the flags; an answer without one is not "missing".
export type MissingKey = "server_private_key" | "peer_psk_material" | "pre_shared_key" | "tls_key_material";

export function missingKeysWireguard(tunnel: { server_private_key_set: boolean; peer_psk_enabled: boolean; peer_psk_set: boolean }): MissingKey[] {
  const out: MissingKey[] = [];
  if (tunnel.server_private_key_set === false) out.push("server_private_key");
  if (tunnel.peer_psk_enabled === true && tunnel.peer_psk_set === false) out.push("peer_psk_material");
  return out;
}

export function missingKeysIpsec(tunnel: { pre_shared_key_set: boolean }): MissingKey[] {
  return tunnel.pre_shared_key_set === false ? ["pre_shared_key"] : [];
}

export function missingKeysOpenvpn(instance: { tls_key_enabled: boolean; tls_key_material_set: boolean }): MissingKey[] {
  return instance.tls_key_enabled === true && instance.tls_key_material_set === false ? ["tls_key_material"] : [];
}
