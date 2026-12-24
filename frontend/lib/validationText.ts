import { translate, translateServerText, type Language } from "@/lib/i18n";

// The server's 422 answer for a request that failed the schema check: a list of { loc, msg, type } (pydantic, English text).
// Raw pydantic texts never reach the reader (RV7 B1): the field is named in words (catalog `validation.fields`, else its
// snake_case name spelled out) and the kind of problem is a catalog text in the language of the page.
export interface ValidationItem { loc?: unknown[]; msg?: string; type?: string }

/** The field a validation item points at: the last name in its path (`["body", "peers", 0, "port"]` -> `port`). */
export function validationField(loc: unknown[] | undefined): string {
  const names = (loc ?? []).filter((part): part is string => typeof part === "string" && part !== "body" && part !== "query" && part !== "path");
  return names[names.length - 1] ?? "";
}

function fieldLabel(language: Language, field: string): string {
  if (!field) return translate(language, "validation.unknownField");
  const key = `validation.fields.${field}`;
  const known = translate(language, key);
  if (known !== key) return known;
  const spelled = field.replace(/_/g, " ").trim();
  return spelled.charAt(0).toUpperCase() + spelled.slice(1);
}

const COUNT = /(?:at least|at most|more than|less than)\s+(\d+)/i;

export function validationItemText(language: Language, item: ValidationItem): string {
  const field = fieldLabel(language, validationField(item.loc));
  const type = item.type ?? "";
  const count = COUNT.exec(item.msg ?? "")?.[1];
  if (type === "missing") return translate(language, "validation.missing", { field });
  if (type === "string_too_short" && count) return translate(language, "validation.tooShort", { field, min: Number(count) });
  if (type === "string_too_long" && count) return translate(language, "validation.tooLong", { field, max: Number(count) });
  if (type === "int_parsing" || type === "int_type" || type === "float_parsing" || type === "float_type" || type === "int_from_float") return translate(language, "validation.notNumber", { field });
  if (type === "value_error" || type === "assertion_error") {
    // A check of ours: its text is the server's own sentence (German source text), without pydantic's "Value error, " prefix.
    const own = (item.msg ?? "").replace(/^(Value error|Assertion failed),\s*/i, "");
    if (own) return translateServerText(language, own);
  }
  return translate(language, "validation.invalid", { field });
}

/** The readable text of a whole 422 list: one sentence per problem, joined by " · ". */
export function validationText(language: Language, items: ValidationItem[]): string {
  const seen = new Set<string>();
  const parts: string[] = [];
  for (const item of items) {
    const text = validationItemText(language, item ?? {});
    if (!seen.has(text)) { seen.add(text); parts.push(text); }
  }
  return parts.join(" · ");
}
