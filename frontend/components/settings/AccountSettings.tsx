"use client";

import { TwoFactorSection } from "@/components/TwoFactorSection";
import { useTheme } from "@/components/ThemeProvider";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Input } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, AppSettings, Theme } from "@/lib/api";
import { translate } from "@/lib/i18n";
import { useEffect, useState } from "react";

/** `load` false: the set-up page of a mandatory second factor, where the account may not read its display settings. */
function useAppSettings(load = true) {
  const { errorMessage } = useLanguage();
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (load) api.settings().then(setSettings).catch((e) => setError(errorMessage(e))); }, [errorMessage, load]);
  return { settings, setSettings, error, setError, notice, setNotice, saving, setSaving };
}

function Result({ error, notice }: { error: string; notice: string }) {
  return <>
    {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
  </>;
}

/** Settings › Appearance: colour scheme and language of the own account. */
export function AppearanceSettings() {
  const { theme, setTheme } = useTheme();
  const { language, setLanguage, t, errorMessage } = useLanguage();
  const { settings, setSettings, error, setError, notice, setNotice, saving, setSaving } = useAppSettings();

  async function saveTheme(value:Theme){setSaving(true);setError('');setNotice('');const old=theme;setTheme(value);try{setSettings(await api.saveSettings({theme:value}));setNotice(t('settings.appearanceSaved'));}catch(e){setTheme(old);setError(errorMessage(e));}finally{setSaving(false);}}
  async function saveLanguage(value:"de"|"en"){setSaving(true);setError('');setNotice('');const old=language;setLanguage(value);try{setSettings(await api.saveSettings({theme,language:value}));setNotice(translate(value,'settings.language.saved'));}catch(e){setLanguage(old);setError(errorMessage(e));}finally{setSaving(false);}}

  return (
    <>
      <Result error={error} notice={notice} />
      <section id="appearance" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="flex items-center gap-2 text-lg font-medium">{t('settings.appearance')}<InfoTip text={t('settings.appearanceHint')} /></h2>
        <div role="radiogroup" aria-label={t('settings.colorScheme')} className="flex flex-wrap gap-3">
          {(['light','dark','system'] as const).map((v)=>(
            <label key={v} className={`flex cursor-pointer items-center gap-2 rounded-lg border px-4 py-3 text-sm ${theme===v?'border-sky-500 bg-sky-50 text-sky-700':'border-slate-200'}`}>
              <input type="radio" name="theme" checked={theme===v} disabled={saving || !settings} onChange={()=>saveTheme(v)}/>{t(`settings.theme.${v}`)}
            </label>
          ))}
        </div>
      </section>
      <section id="language" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="text-lg font-medium">{t('settings.language.label')}</h2>
        <div role="radiogroup" aria-label={t('settings.language.label')} className="flex flex-wrap gap-3">
          {(['de','en'] as const).map(value=>(
            <label key={value} className={`flex cursor-pointer items-center gap-2 rounded-lg border px-4 py-3 text-sm ${language===value?'border-sky-500 bg-sky-50 text-sky-700':'border-slate-200'}`}>
              <input type="radio" name="language" checked={language===value} disabled={saving || !settings} onChange={()=>saveLanguage(value)}/>{t(`settings.language.${value}`)}
            </label>
          ))}
        </div>
      </section>
    </>
  );
}

/** Settings › My account: password and second factor of the own account. */
export function AccountSettings() {
  return (
    <>
      <PasswordSettings />
      <TwoFactorSection />
    </>
  );
}

/** The password of the own account (also on the set-up page of a mandatory second factor). */
export function PasswordSettings({ withName = true }: { withName?: boolean } = {}) {
  const { t, errorMessage } = useLanguage();
  const { settings, error, setError, notice, setNotice, saving, setSaving } = useAppSettings(withName);
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");

  async function changePassword(e:React.FormEvent){e.preventDefault();setError('');setNotice('');if(password!==repeat){setError(t('settings.passwordMismatch'));return;}setSaving(true);try{await api.changePassword(current,password);setCurrent('');setPassword('');setRepeat('');setNotice(t('settings.passwordChanged'));}catch(e){setError(errorMessage(e,'settings.passwordFailed'));}finally{setSaving(false);}}

  return (
    <>
      <Result error={error} notice={notice} />
      <section id="password" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="text-lg font-medium">{t('settings.account')} {settings?.username ? `· ${settings.username}`:''}</h2>
        <form onSubmit={changePassword} className="space-y-4">
          <label className="block text-sm"><span className="mb-1 block font-medium text-slate-700">{t('settings.currentPassword')}</span><Input aria-label={t('settings.currentPassword')} type="password" autoComplete="current-password" required value={current} onChange={e=>setCurrent(e.target.value)}/></label>
          <label className="block text-sm"><span className="mb-1 block font-medium text-slate-700">{t('settings.newPassword')}</span><Input aria-label={t('settings.newPassword')} type="password" autoComplete="new-password" minLength={10} maxLength={1024} required value={password} onChange={e=>setPassword(e.target.value)}/></label>
          <label className="block text-sm"><span className="mb-1 block font-medium text-slate-700">{t('settings.repeatPassword')}</span><Input aria-label={t('settings.repeatPassword')} type="password" autoComplete="new-password" minLength={10} required value={repeat} onChange={e=>setRepeat(e.target.value)}/></label>
          <Button type="submit" disabled={saving || !current || !password || !repeat}>{t('settings.changePassword')}</Button>
        </form>
      </section>
    </>
  );
}
