// Firewall accounts (1.47, B-2b/B-2c): the secret actions. A password, a new second-factor seed and a new API key (key + secret) exist only in the memory of the
// page for the one moment they are typed or shown: nothing here writes to localStorage, sessionStorage, a cookie or the URL, and the answers of these calls are never cached.

export type FwSecretAction = "password" | "otp" | "api_key";

export interface FwHostResult { host_id: string; host_name: string; /** `uncertain` (second factor only): no answer, so the seed may be set there. */ status: "ok" | "failed" | "uncertain"; reason?: "refused" | "ambiguous" }
export interface FwPasswordResult { hosts: FwHostResult[] }
/** Shown ONCE: the seed and the `otpauth://` URI the QR code is made of. */
export interface FwOtpResult { hosts: FwHostResult[]; seed: string; uri: string }
/** Shown ONCE: nobody can read the secret again. */
export interface FwApiKeyResult { host_id: string; host_name: string; key: string; secret: string; key_hint: string }
export interface FwSecretTicket { id: string; action: FwSecretAction; host_ids: string[]; created_at: string; expires_at: string }

export const NEEDS_TICKET = "ACCOUNTS_SECRET_NEEDS_TICKET";

/** Did the server refuse the secret action for want of a ticket (four-eyes duty)? */
export function needsTicket(error: unknown): FwSecretAction | null {
  const e = error as { code?: unknown; params?: { action?: unknown } } | null;
  if (!e || e.code !== NEEDS_TICKET) return null;
  const action = e.params?.action;
  return action === "password" || action === "otp" || action === "api_key" ? action : null;
}

const PASSWORD_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.,:+=!?%";

/** A random password of the browser's own generator (no look-alike characters). `crypto.getRandomValues`, with rejection sampling so no character is likelier than another. */
export function generatePassword(length = 24): string {
  const n = PASSWORD_ALPHABET.length;
  const limit = 256 - (256 % n);
  let out = "";
  while (out.length < length) {
    const bytes = new Uint8Array(length * 2);
    crypto.getRandomValues(bytes);
    for (const b of bytes) {
      if (b >= limit) continue;
      out += PASSWORD_ALPHABET[b % n];
      if (out.length === length) break;
    }
  }
  return out;
}

/** The seed in groups of four to read it off a screen: `ABCD EFGH …`. */
export function groupSeed(seed: string): string {
  return seed.replace(/\s+/g, "").replace(/(.{4})/g, "$1 ").trim();
}

/** The file the person may keep: the format OPNsense's own download uses (key=…, secret=…). */
export function apiKeyFileText(key: string, secret: string): string {
  return `key=${key}\nsecret=${secret}\n`;
}

/** The file name offered for the key of one account on one firewall. */
export function apiKeyFileName(host: string, account: string): string {
  const clean = (s: string) => s.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 60) || "x";
  return `${clean(host)}_${clean(account)}_apikey.txt`;
}

/** Hands a text to the browser as a download. The text is in a Blob for the moment of the click only. */
export function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const link = document.createElement("a");
  link.href = url; link.download = filename; link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
