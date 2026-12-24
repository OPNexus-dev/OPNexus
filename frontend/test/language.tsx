import { translate, translateCount, translateServerText } from "@/lib/i18n";

/** The value of `useLanguage()` with the real English catalog (for tests that read the sentences a person reads). */
export function englishLanguage() {
  return {
    language: "en" as const,
    locale: "en-GB",
    setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => translate("en", key, params),
    tn: (key: string, n: number, params?: Record<string, string | number>) => translateCount("en", key, n, params),
    ts: (text: string) => translateServerText("en", text),
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => translate("en", fallback),
  };
}
