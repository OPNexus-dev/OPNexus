"use client";

import Link from "next/link";

import { useLanguage } from "@/components/LanguageProvider";

export default function NotFound() {
  const { t } = useLanguage();
  return (
    <div className="mx-auto flex max-w-md flex-col items-center gap-4 px-4 py-20 text-center">
      <h1 className="text-lg font-semibold text-slate-900">{t("errorPage.notFoundTitle")}</h1>
      <p className="text-sm text-slate-600">{t("errorPage.notFoundText")}</p>
      <Link href="/dashboard" className="touch-link text-sm text-sky-700 hover:underline">{t("errorPage.home")}</Link>
    </div>
  );
}
