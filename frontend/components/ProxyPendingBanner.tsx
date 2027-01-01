"use client";

import { Button } from "@/components/ui/Button";
import { useLanguage } from "@/components/LanguageProvider";
import { api } from "@/lib/api";
import { clock, onTargetAddress, ProxyPending } from "@/lib/proxy";
import { useCan, usePermitted } from "@/lib/usePermissions";
import { AlertTriangle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

const IDLE_MS = 30_000;
const OPEN_MS = 3000;

/** "A change of addresses or ports is waiting for your confirmation": on every page, for those who may change the system. Keeping it works only
 *  on one of the NEW addresses; the server checks that again. */
export function ProxyPendingBanner() {
  const { t, errorMessage } = useLanguage();
  const mayUpdate = usePermitted("system.update");
  const readOnly = !useCan("system.update");
  const [pending, setPending] = useState<ProxyPending | null>(null);
  const [left, setLeft] = useState(0);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [host, setHost] = useState<{ hostname: string; port: string } | null>(null);

  const load = useCallback(async () => {
    const view = await api.proxyPending();
    setPending(view.pending);
    if (view.pending?.deadline && view.now) setLeft(view.pending.deadline - view.now);
  }, []);

  useEffect(() => { setHost({ hostname: window.location.hostname, port: window.location.port }); }, []);

  useEffect(() => {
    if (mayUpdate !== true) return;
    const ask = () => load().catch(() => undefined);   // the proxy may be restarting: keep what is shown
    void ask();
    const timer = setInterval(ask, pending ? OPEN_MS : IDLE_MS);
    return () => clearInterval(timer);
  }, [mayUpdate, load, pending !== null]);   // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!pending) return;
    const tick = setInterval(() => setLeft((n) => Math.max(0, n - 1)), 1000);
    return () => clearInterval(tick);
  }, [pending !== null]);   // eslint-disable-line react-hooks/exhaustive-deps

  if (!pending || readOnly || !host) return null;
  const waiting = pending.phase === "pending_confirm";
  const here = onTargetAddress(pending, host);

  async function act(call: () => Promise<unknown>) {
    setBusy(true); setError("");
    try {
      await call();
      setTimeout(() => void load().catch(() => undefined), OPEN_MS);
    } catch (e) {
      setError(errorMessage(e, "common.requestFailed"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mb-4">
      <div role="status" className="flex flex-wrap items-start gap-3 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
        <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden />
        <div className="flex-1">
          <p className="font-medium">{waiting ? t("proxy.banner.waiting", { time: clock(left) }) : t("proxy.banner.working")}</p>
          {waiting && !here && <p className="text-xs">{t("proxy.banner.wrongAddress", { hosts: pending.hosts.join(", ") })}</p>}
          {error && <p role="alert" className="text-xs text-red-600">{error}</p>}
        </div>
        {waiting && (
          <div className="flex gap-2">
            <Button onClick={() => void act(api.proxyConfirm)} disabled={busy || !here || left <= 0}>{t("proxy.banner.keep")}</Button>
            <Button variant="outline" onClick={() => void act(api.proxyRevert)} disabled={busy}>{t("proxy.banner.revert")}</Button>
          </div>
        )}
      </div>
    </div>
  );
}
