"use client";

import { useEffect, useState } from "react";

import { ErrorScreen } from "@/components/ErrorScreen";
import { detectLanguage, Language, translate } from "@/lib/i18n";
import "./globals.css";

/** The layout itself threw (menu, sign-in check, providers): this replaces the whole document. */
export default function GlobalError({ error }: { error: Error & { digest?: string } }) {
  const [language, setLanguage] = useState<Language>("en");
  useEffect(() => { setLanguage(detectLanguage()); }, []);
  return (
    <html lang={language}>
      <body className="min-h-screen bg-slate-50 font-sans text-slate-900 antialiased">
        <title>OPNexus</title>
        <main><ErrorScreen error={error} t={(key) => translate(language, key)} /></main>
      </body>
    </html>
  );
}
