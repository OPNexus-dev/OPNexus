import de from "./de.json";
import en from "./en.json";

export type Language = "de" | "en";
export type TranslationParams = Record<string, string | number | boolean>;

export function isLanguage(value: unknown): value is Language {
  return value === "de" || value === "en";
}

/** Language when nobody chose one: German only for a German browser, English for everyone else.
 *  A language saved in this browser (or on the account) always wins over this. */
export function detectLanguage(): Language {
  if (typeof window === "undefined") return "en";
  try {
    const stored = localStorage.getItem("opnexus-language");
    if (isLanguage(stored)) return stored;
  } catch {}
  const preferred = (navigator.languages && navigator.languages[0]) || navigator.language || "";
  return preferred.toLowerCase().startsWith("de") ? "de" : "en";
}

import { serverMessagesEn, serverWordsEn } from "./serverMessages";

const dictionaries: Record<Language, unknown> = { de, en };

// Long literal sentences may also occur joined into a larger string (e.g. several
// maintenance blockers concatenated into one API error), so they double as
// substring replacements when no whole-string entry matches.
const sentenceEntries = serverMessagesEn
  .filter((entry): entry is [string, string] => typeof entry[0] === "string" && entry[0].length >= 20)
  .sort((a, b) => b[0].length - a[0].length);

function lookupServerText(text: string, depth: number): string | null {
  if (!text) return null;
  for (const [pattern, template] of serverMessagesEn) {
    if (typeof pattern === "string") {
      if (pattern === text) return template;
      continue;
    }
    const match = pattern.exec(text);
    if (!match) continue;
    return template.replace(/\{(\w+)\}/g, (whole, name: string, offset: number) => {
      const raw = match.groups?.[name];
      if (raw === undefined) return whole;
      const value = depth < 3 ? translatePart(raw, depth + 1) : raw;
      // Only a translated noun (e.g. "rule") needs a capital at sentence start; captured host names keep their case.
      return offset === 0 && value !== raw ? value.charAt(0).toUpperCase() + value.slice(1) : value;
    });
  }
  return null;
}

function translatePart(text: string, depth: number): string {
  // Several reasons joined into one value, every one known on its own: take them one by one - a pattern with a "{}" at its
  // ends would otherwise read them as one and leave all but the first and last in German.
  if (text.includes("; ")) {
    const each = text.split("; ").map((part) => lookupServerText(part, depth) ?? serverWordsEn[part]);
    if (each.every((part) => part !== undefined)) return each.join("; ");
  }
  const whole = lookupServerText(text, depth) ?? serverWordsEn[text];
  if (whole !== undefined) return whole;
  // Several reasons joined into one value ("a; b", e.g. every problem of a firewall check): each on its own.
  if (text.includes("; ")) return text.split("; ").map((part) => lookupServerText(part, depth) ?? serverWordsEn[part] ?? part).join("; ");
  return text;
}

// The backend still emits some German prose inside successful responses (deploy
// previews, host messages, revision notes) and validation errors. German is the
// source text, so only English needs a lookup; unknown text passes through.
export function translateServerText(language: Language, text: string): string {
  if (language === "de" || !text) return text;
  const whole = lookupServerText(text, 0);
  if (whole !== null) return whole;
  let result = text;
  // Several blockers joined into one text ("<sentence>. <sentence>."): a sentence that has a name in it (a pattern entry) is translated on its own.
  const parts = text.split(/(?<=\.)\s+/);
  if (parts.length > 1) {
    const translated = parts.map((part) => lookupServerText(part, 0) ?? part);
    if (translated.some((part, index) => part !== parts[index])) result = translated.join(" ");
  }
  for (const [german, english] of sentenceEntries) {
    if (result.includes(german)) result = result.split(german).join(english);
  }
  return result;
}

export function translateServerParams(language: Language, params?: Record<string, string>): Record<string, string> | undefined {
  if (!params) return params;
  return Object.fromEntries(Object.entries(params).map(([key, value]) => [key, typeof value === "string" ? translateServerText(language, value) : value]));
}

// Errors whose parameter is a comma-separated list of machine codes (the server sends codes, never prose):
// the parameter and the catalog prefix that holds their texts.
const CODE_LIST_PARAMS: Record<string, { param: string; prefix: string }> = {
  OBJECT_NOT_ADOPTABLE: { param: "reasons", prefix: "adopt.reasons" },
  RULE_NOT_ADOPTABLE: { param: "reasons", prefix: "rules.adopt.reasons" },
  ADOPT_LINK_TARGET_CHANGED: { param: "fields", prefix: "adopt.link.fields" },
  GUI_GATEWAY_NOT_CONFIGURED: { param: "reasons", prefix: "guiAccess.reason" },
  NETWORK_CHANGE_BLOCKED: { param: "reasons", prefix: "network.blocks" },
  PLUGIN_JOB_BLOCKED: { param: "reasons", prefix: "network.blocks" },
  BASELINE_FIX_BLOCKED: { param: "reasons", prefix: "errors" },
  NETWORK_ACK_REQUIRED: { param: "reasons", prefix: "network.risks" },
  NETWORK_ACK_STALE: { param: "now", prefix: "network.risks" },
  NETWORK_BATCH_INVALID: { param: "reason", prefix: "network.batch.invalid" },
  NETWORK_BATCH_ROLLED_BACK: { param: "reason", prefix: "network.batch.failure" },
  CSV_INVALID: { param: "reason", prefix: "network.csv.invalid" },
  PERMISSION_MISSING: { param: "permission", prefix: "accessRoles.perm" },
  APPROVAL_PERMISSION_MISSING: { param: "permission", prefix: "accessRoles.perm" },     // RV21a A3: the right of the stored call of a request, in words
  REPORT_KIND_NOT_READABLE: { param: "permission", prefix: "accessRoles.perm" },
  READ_ONLY_ACCESS: { param: "permission", prefix: "accessRoles.perm" },     // RV7 B4: the right by the name the lock line and the roles page use
  ROLE_PERMISSION_NOT_YOURS: { param: "permissions", prefix: "accessRoles.perm" },
  HOST_CONNECTION_FAILED: { param: "reason", prefix: "hosts.connection" },
  NOTIFICATION_TEST_FAILED: { param: "reason", prefix: "settings.notify.testReason" },
  NOTIFICATION_CHANNEL_TEST_FAILED: { param: "reason", prefix: "settings.notify.testReason" },
  ACCOUNTS_PASSWORD_INVALID: { param: "reason", prefix: "accounts.secrets.passwordReason" },
  BEREINIGUNG_REGEL_NICHT_AENDERBAR: { param: "reason", prefix: "cleanup.refuse" },
  BEREINIGUNG_OFFENE_OPERATION: { param: "reason", prefix: "cleanup.openReason" },
  BEREINIGUNG_CLUSTER_UNVOLLSTAENDIG: { param: "reason", prefix: "cleanup.clusterReason" },
  BEREINIGUNG_EINSTELLUNG_UNGUELTIG: { param: "reason", prefix: "cleanup.settingsReason" },
};

/** The row numbers a batch refusal names (counted from 0 by the server) as the reader counts them (from 1). */
function batchRowParams(params: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = { ...params };
  for (const key of ["index", "other", "target"]) {
    const n = Number(params[key]);
    if (params[key] !== undefined && Number.isInteger(n)) out[key] = String(n + 1);
  }
  return out;
}

/** `reasons: "name_exists, proto_set"` -> readable sentences joined by " · "; an unknown code stays as it is.
 *  `reason_details` (JSON, code -> text) fills {detail}; placeholders nobody can fill are dropped. */
export function translateReasonParams(language: Language, code: string, params?: Record<string, string>): Record<string, string> | undefined {
  // An invalid IDS/IPS profile names the field (`user_rules[0].source`) and a reason word: both in words, with the range of a number (never "observe_seconds: out_of_range").
  if (code === "IDS_PROFILE_INVALID" && params && typeof params.field === "string") {
    const text = profileInvalidText((key, p) => translate(language, key, p), params.field, String(params.reason ?? ""));
    return { ...params, field: text.field, reason: text.reason };
  }
  // Which field of the object names the alias: the server sends its own word ("Source", "Externes Netz").
  if (code.startsWith("ALIAS_") && params && typeof params.field_label === "string") {
    const key = `aliasField.${params.field_label}`;
    const label = translate(language, key);
    return label === key ? params : { ...params, field_label: label };
  }
  const spec = CODE_LIST_PARAMS[code];
  if (!spec || !params || typeof params[spec.param] !== "string") return params;
  let details: Record<string, string> = {};
  try { details = JSON.parse(params.reason_details || "{}") as Record<string, string>; } catch { /* plain codes only */ }
  // The reason of an invalid batch names a row: the texts carry the row, the objects it points to and so on, and count rows from 1 like a spreadsheet.
  const own = code === "NETWORK_BATCH_INVALID" ? batchRowParams(params) : code === "CSV_INVALID" ? params : {};
  const items = params[spec.param].split(",").map((r) => r.trim()).filter(Boolean).map((item) => {
    const key = `${spec.prefix}.${item}`;
    const text = translate(language, key, details[item] !== undefined ? { ...own, detail: details[item] } : own);
    if (text === key) return item;
    // The header text names what is missing, unknown and twice; a part nobody filled is dropped WITH its label (the server leaves it out the same way)
    if (code === "CSV_INVALID") return text.replace(/\s*[^.]*\{\w+\}[^.]*\./g, "").replace(/ {2,}/g, " ").trim();
    // A placeholder without a value goes away together with the quotes/colon around it.
    return text.replace(/\s*[„“"'(]?\{\w+\}[“”"')]?/g, "").replace(/[:\s]+$/, "").replace(/ {2,}/g, " ").trim();
  });
  return { ...params, [spec.param]: items.join(" · ") };
}

// Looks up `${prefix}.${key}`, falling back to the raw key for values the catalog does not know.
export function labelFor(t: (key: string) => string, prefix: string, key: string): string {
  const full = `${prefix}.${key}`;
  const value = t(full);
  return value === full ? key : value;
}

export function translate(language: Language, key: string, params: TranslationParams = {}): string {
  let value: unknown = dictionaries[language];
  for (const part of key.split(".")) {
    if (!value || typeof value !== "object" || !(part in value)) return key;
    value = (value as Record<string, unknown>)[part];
  }
  if (typeof value !== "string") return key;
  // A count in the text: `{n, plural, one {# row} other {# rows}}` (a light form of ICU; `#` is the number). The form is chosen by Intl.PluralRules of the language
  // (German and English have "one" and "other"; 0 and 2 and 1.5 are "other"). The catalog texts that use it are the ones that show a number a person reads
  // ("1 row", not "1 rows"); the words of each form carry their own verb ("1 rule drifts" / "2 rules drift").
  // An optional `=0 {...}` form in front (a sentence that has nothing to say about none, e.g. "{keys, plural, =0 {} one {...} other {...}}") is used for the number 0 only.
  // A choice by a word: `{object, select, password {set the password} otp {...} other {...}}` (also `true`/`false` of a flag the server sends). The branch of the value
  // is taken, `other` when the value is none of them or nobody gave one (a request filed before a parameter existed). Done first, then the plurals.
  // A branch is plain text with at most one level of `{word}` placeholders of its own (`true {Stop managing “{name}”}`); it holds no plural and no nested select.
  const chosen = value.replace(/\{(\w+), select,((?: \w+ \{(?:[^{}]|\{\w+\})*\})+)\}/g, (match, name: string, forms: string) => {
    const branches = new Map<string, string>();
    for (const m of forms.matchAll(/ (\w+) \{((?:[^{}]|\{\w+\})*)\}/g)) branches.set(m[1], m[2]);
    return (Object.prototype.hasOwnProperty.call(params, name) ? branches.get(String(params[name])) : undefined) ?? branches.get("other") ?? "";
  });
  const text = chosen.replace(/\{(\w+), plural,(?: =0 \{([^{}]*)\})? one \{([^{}]*)\} other \{([^{}]*)\}\}/g, (match, name: string, zero: string | undefined, one: string, other: string) => {
    if (!Object.prototype.hasOwnProperty.call(params, name)) return match;
    const n = Number(params[name]);
    if (zero !== undefined && n === 0) return zero;
    return (pluralForm(language, n) === "one" ? one : other).replace(/#/g, String(params[name]));
  });
  return text.replace(/\{([^}]+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match
  );
}

const pluralRules: Partial<Record<Language, Intl.PluralRules>> = {};

/** The plural category of a count in a language ("one" or "other": the only two forms German and English have). */
export function pluralForm(language: Language, n: number): "one" | "other" {
  if (!Number.isFinite(n)) return "other";
  const rules = (pluralRules[language] ??= new Intl.PluralRules(language === "de" ? "de" : "en"));
  return rules.select(n) === "one" ? "one" : "other";
}

/** A text with a count: `tn("rules.countDraft", 3)`. The catalog text holds the forms, `{count, plural, one {# rule} other {# rules}}`; the count is given once and
 *  fills `{n}` and `{count}` (and the `#` of the forms), further placeholders come from `params`. */
export function translateCount(language: Language, key: string, n: number, params: TranslationParams = {}): string {
  return translate(language, key, { n, count: n, ...params });
}

/** The answer IDS_PROFILE_INVALID names a field (`user_rules[0].source`) and a reason word: both as text in the language (`ids.invalid.*`), the range of the number included. */
export function profileInvalidText(t: (key: string, params?: Record<string, string | number>) => string, field: string, reason: string): { field: string; reason: string } {
  const match = /^(\w+)(?:\[(\d+)\])?(?:\.(\w+))?$/.exec(field);
  const base = match?.[1] ?? field;
  const row = match?.[2] !== undefined ? Number(match[2]) + 1 : null;
  const sub = match?.[3] ?? "";
  const known = (key: string) => { const text = t(key); return text === key ? null : text; };
  const baseLabel = known(`ids.invalid.field.${base}`) ?? base;
  const subLabel = sub ? known(`ids.invalid.sub.${sub}`) ?? sub : "";
  const label = `${baseLabel}${row !== null ? ` ${row}` : ""}${subLabel ? ` (${subLabel})` : ""}`;
  const path = sub ? `${base}.${sub}` : base;
  const text = known(`ids.invalid.special.${path}.${reason}`) ?? known(`ids.invalid.reason.${reason}`) ?? reason;
  return { field: label, reason: text };
}
