"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Logo } from "@/components/Logo";
import { PasswordSettings } from "@/components/settings/AccountSettings";
import { TwoFactorSection } from "@/components/TwoFactorSection";
import { Button } from "@/components/ui/Button";
import { SESSION_ENDED_EVENT } from "@/lib/activity";
import { api } from "@/lib/api";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

/** Where an account without a second factor lands while one is mandatory: set it up, change the password, or sign out.
 *  Standalone like /login (no menu): the server refuses everything else for this account. */
export default function TwoFactorSetupPage() {
  const router = useRouter();
  const { t } = useLanguage();
  const [username, setUsername] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api.me().then((state) => {
      if (!active) return;
      if (!state.authenticated) router.replace("/login");
      else if (!state.second_factor_setup_required) router.replace("/dashboard");
      else setUsername(state.username ?? "");
    }).catch(() => { if (active) router.replace("/login"); });
    return () => { active = false; };
  }, [router]);

  // The idle timeout applies here too.
  useEffect(() => {
    const ended = () => router.replace("/login");
    window.addEventListener(SESSION_ENDED_EVENT, ended);
    return () => window.removeEventListener(SESSION_ENDED_EVENT, ended);
  }, [router]);

  async function signOut() {
    try { await api.logout(); } finally { router.replace("/login"); }
  }

  if (username === null) return null;
  return (
    <main id="main-content" tabIndex={-1} className="mx-auto max-w-xl space-y-4 px-4 py-10 outline-none">
      <Logo className="h-8 w-auto" />
      <h1 className="text-xl font-semibold text-slate-900">{t("accountSecurity.setupTitle")}</h1>
      <p className="text-sm text-slate-600">{t("accountSecurity.setupText", { username })}</p>
      {/* A full load afterwards: theme, language and permissions are read again, now that the account may read them. */}
      <TwoFactorSection onDone={() => window.location.assign("/dashboard")} />
      <details>
        <summary className="cursor-pointer rounded-lg py-2 text-sm font-medium text-slate-700 hover:text-brand-600">{t("settings.changePassword")}</summary>
        <div className="mt-3 space-y-3"><PasswordSettings withName={false} /></div>
      </details>
      <Button type="button" variant="ghost" onClick={() => void signOut()}>{t("accountSecurity.signOut")}</Button>
    </main>
  );
}
