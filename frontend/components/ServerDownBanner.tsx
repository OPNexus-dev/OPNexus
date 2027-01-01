"use client";

import { WifiOff } from "lucide-react";
import { useEffect, useState, useSyncExternalStore } from "react";

import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { serverAnswered, serverState, subscribeServerState } from "@/lib/serverState";

export const SERVER_PING_MS = 10_000;

async function serverIsBack(): Promise<boolean> {
  try {
    const health = await api.health() as { status: string; db?: string };
    return health.status === "ok" && health.db !== "down";
  } catch {
    return false;
  }
}

/**
 * "OPNexus is not answering" on every page, with the time of what is still shown (1.48 A2). Nothing is reloaded by itself:
 * whoever has typed something keeps it until they press the button.
 */
export function ServerDownBanner({ onReload }: { onReload: () => void }) {
  const { t, locale } = useLanguage();
  const state = useSyncExternalStore(subscribeServerState, serverState, serverState);
  const [lost, setLost] = useState<{ since: number | null; back: boolean } | null>(null);
  const [checking, setChecking] = useState(false);

  // Kept until the button is pressed: a later successful poll must not make the banner vanish over data that is still old.
  useEffect(() => {
    if (state.down) setLost((current) => ({ since: current?.since ?? state.lastAnswer, back: false }));
    else setLost((current) => (current ? { ...current, back: true } : null));
  }, [state]);

  const away = !!lost && !lost.back;
  useEffect(() => {
    if (!away) return;
    const timer = setInterval(() => { void serverIsBack().then((ok) => { if (ok) serverAnswered(); }); }, SERVER_PING_MS);
    return () => clearInterval(timer);
  }, [away]);

  if (!lost) return null;

  async function retry() {
    setChecking(true);
    const ok = lost?.back || (await serverIsBack());
    setChecking(false);
    if (!ok) return;
    serverAnswered();
    setLost(null);
    onReload();
  }

  const time = lost.since ? new Date(lost.since).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" }) : null;
  return (
    <div role="status" className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
      <WifiOff size={16} className="shrink-0" aria-hidden="true" />
      <p className="min-w-0 flex-1">
        {lost.back ? t("serverDown.back") : t("serverDown.down")}
        {time && ` ${t("serverDown.asOf", { time })}`}
      </p>
      <Button variant="outline" loading={checking} onClick={() => void retry()}>{t(lost.back ? "serverDown.reload" : "common.authRetry")}</Button>
    </div>
  );
}
