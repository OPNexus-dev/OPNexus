"use client";

import { ErrorScreen } from "@/components/ErrorScreen";
import { useLanguage } from "@/components/LanguageProvider";

/** A page that threw: the menu around it stays (this sits inside the layout). */
export default function PageError({ error }: { error: Error & { digest?: string } }) {
  const { t } = useLanguage();
  return <ErrorScreen error={error} t={t} />;
}
