"use client";

import { AlarmActions, MuteDialog } from "@/components/AlarmActions";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { useToast } from "@/components/ui/Toast";
import { useLanguage } from "@/components/LanguageProvider";
import { api, Host, NotificationMute, NotificationProblem } from "@/lib/api";
import { whenText } from "@/lib/alarms";
import { useCan, usePermitted } from "@/lib/usePermissions";
import { usePresentation } from "@/lib/usePresentation";
import { BellOff } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

/** The open alarms of one firewall (acknowledge them there), the mutes running for it, and the button to mute it for a while. */
export function HostAlarms({ host }: { host: Host }) {
  const { t, locale, errorMessage } = useLanguage();
  const toast = useToast();
  const mayRead = usePermitted("notifications.read");
  const mayAck = useCan("notifications.ack", true);
  const presenting = usePresentation();
  const blocked = presenting ? t("presentation.blockedHint") : undefined;
  const [problems, setProblems] = useState<NotificationProblem[] | null>(null);
  const [mutes, setMutes] = useState<NotificationMute[]>([]);
  const [dialog, setDialog] = useState(false);
  const [failed, setFailed] = useState(false);

  const load = useCallback(() => {
    Promise.all([api.notificationProblems(false), api.notificationMutes()])
      .then(([all, running]) => {
        setProblems(all.filter((p) => p.host_id === host.id));
        setMutes(running.filter((m) => m.host_id === host.id));
        setFailed(false);
      })
      .catch(() => { setProblems([]); setFailed(true); });
  }, [host.id]);

  useEffect(() => {
    if (mayRead === null) return;
    if (!mayRead) { setProblems([]); return; }
    load();
  }, [mayRead, load]);

  // One lift per mute at a time (RV15a N4): a second click answered with an error toast right after the success toast.
  const [lifting, setLifting] = useState<string | null>(null);
  async function lift(mute: NotificationMute) {
    if (lifting) return;
    setLifting(mute.id);
    try {
      await api.deleteNotificationMute(mute.id);
      toast.show(t("alarms.lifted"), "success");
      load();
    } catch (e) {
      toast.show(errorMessage(e, "alarms.muteFailed"), "danger");
    } finally {
      setLifting(null);
    }
  }

  if (mayRead === false) return null;
  return (
    <>
      <div className="mb-3 mt-8 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-lg font-semibold text-slate-900">{t("alarms.hostTitle")}</h2>
        {mayAck && <Button type="button" variant="outline" disabled={presenting} title={blocked} onClick={() => setDialog(true)}><BellOff size={14} aria-hidden /> {t("alarms.muteAction")}</Button>}
      </div>
      <Card className="space-y-3 p-4" data-testid="host-alarms">
        {problems === null ? (
          <Skeleton className="h-10" />
        ) : failed ? (
          <p role="alert" className="text-sm text-red-700">{t("alarms.loadFailed")}</p>
        ) : (
          <>
            {mutes.length > 0 && (
              <ul className="divide-y divide-slate-100" aria-label={t("alarms.hostMutes")}>
                {mutes.map((m) => (
                  <li key={m.id} className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
                    <span className="flex min-w-0 flex-wrap items-center gap-2">
                      <Badge tone="neutral"><BellOff size={12} aria-hidden /> {t("alarms.mutedUntil", { time: whenText(m.until, locale) })}</Badge>
                      <span className="text-slate-600">
                        {m.problem_types.length === 0 ? t("alarms.allTypes") : m.problem_types.map((type) => t(`alarms.type.${type}`)).join(", ")}
                        {" · "}{t("alarms.mutedBy", { name: m.created_by })}{m.reason ? ` · ${m.reason}` : ""}
                      </span>
                    </span>
                    {mayAck && <Button type="button" variant="ghost" disabled={presenting || lifting !== null} loading={lifting === m.id} title={blocked} onClick={() => lift(m)}>{t("alarms.lift")}</Button>}
                  </li>
                ))}
              </ul>
            )}
            {problems.length === 0 ? (
              <p className="text-sm text-slate-500">{t("alarms.hostNoAlarms")}</p>
            ) : (
              <ul className="divide-y divide-slate-100">
                {problems.map((p) => (
                  <li key={p.id} className="py-2 text-sm">
                    <span className="font-medium text-slate-900">{t(`alarms.type.${p.problem_type}`)}</span>
                    <AlarmActions problem={p} onChanged={load} />
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </Card>
      {dialog && <MuteDialog hostId={host.id} hostName={host.name} onClose={() => setDialog(false)} onDone={load} />}
    </>
  );
}
