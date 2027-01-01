"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";

/** Something could not be read: what happened and one way on (1.48 A2). A page shows this instead of its loading bars. */
export function LoadError({ message, onRetry }: { message: string; onRetry: () => void }) {
  const { t } = useLanguage();
  return (
    <div role="alert" className="mb-4 flex flex-wrap items-center gap-3 rounded-xl bg-red-50 px-4 py-3 text-sm text-red-700">
      <span className="min-w-0 break-words">{message}</span>
      <Button variant="outline" onClick={onRetry}>{t("common.authRetry")}</Button>
    </div>
  );
}
