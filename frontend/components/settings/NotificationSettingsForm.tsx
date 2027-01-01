"use client";

import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { api, NotificationSettings, NotificationTestDraft, SmtpSecurity } from "@/lib/api";
import { useApprovalSummary } from "@/lib/approval";
import { useEditConflict } from "@/lib/editConflict";
import { useRuleLifecycle } from "@/lib/ruleLifecycle";
import { useDirty } from "@/lib/useDirty";
import { useCan } from "@/lib/usePermissions";
import { useUnsavedGuard } from "@/lib/unsavedGuard";
import { useEffect, useState } from "react";

const PART_TITLE = { channels: "settings.page.notifications", events: "settings.page.notification-events", limits: "settings.page.notification-limits" } as const;

function TestResultLine({ result }: { result: { ok: boolean; text: string } }) {
  return <p role={result.ok ? "status" : "alert"} className={`text-sm ${result.ok ? "text-emerald-700" : "text-red-700"}`}>{result.text}</p>;
}

export type NotificationPart = "channels" | "events" | "limits";

/** One part of the notification settings, one form per page: it sends only its own fields (the server takes partial updates and keeps the rest). */
export function NotificationSettingsForm({ part }: { part: NotificationPart }) {
  const { t, errorMessage } = useLanguage();
  const readOnly = !useCan("settings.write");
  const [ns, setNs] = useState<NotificationSettings | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<"webhook" | "email" | null>(null);
  // The result of "Test ..." sits under the button that was pressed (RV3: it used to appear at the bottom of the card, far below the button).
  const [testResult, setTestResult] = useState<{ channel: "webhook" | "email"; ok: boolean; text: string } | null>(null);
  const { conflict, capture, clear } = useEditConflict();   // R23: somebody saved these settings first

  const [webhookEnabled, setWebhookEnabled] = useState(false);
  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookSecret, setWebhookSecret] = useState("");
  const [clearWebhookSecret, setClearWebhookSecret] = useState(false);

  const [emailEnabled, setEmailEnabled] = useState(false);
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpPort, setSmtpPort] = useState(587);
  const [smtpSecurity, setSmtpSecurity] = useState<SmtpSecurity>("starttls");
  const [smtpUsername, setSmtpUsername] = useState("");
  const [smtpPassword, setSmtpPassword] = useState("");
  const [clearSmtpPassword, setClearSmtpPassword] = useState(false);
  const [smtpFrom, setSmtpFrom] = useState("");
  const [smtpTo, setSmtpTo] = useState("");

  const [hostOffline, setHostOffline] = useState(true);
  const [certExpiring, setCertExpiring] = useState(true);
  const [ruleDrift, setRuleDrift] = useState(true);
  const [revertFailed, setRevertFailed] = useState(true);
  const [maintenanceUnknown, setMaintenanceUnknown] = useState(true);
  const [carpHealth, setCarpHealth] = useState(true);
  const [natDrift, setNatDrift] = useState(true);
  const [networkDrift, setNetworkDrift] = useState(true);
  const [carpAutoRevertFailed, setCarpAutoRevertFailed] = useState(true);
  const [scheduledFailed, setScheduledFailed] = useState(true);
  const [backupFailed, setBackupFailed] = useState(true);
  const [complianceAlerts, setComplianceAlerts] = useState(false);
  const [gatewayDown, setGatewayDown] = useState(true);
  const [resourceThreshold, setResourceThreshold] = useState(false);
  const [serviceDown, setServiceDown] = useState(false);
  const [rolloutProblems, setRolloutProblems] = useState(true);
  const [apiRights, setApiRights] = useState(true);
  const [haAlerts, setHaAlerts] = useState(true);
  // R18: only a server that knows approvals sends this switch, and it is only shown while the approval duty is on.
  const [approvalRequests, setApprovalRequests] = useState<boolean | null>(null);
  const approvals = useApprovalSummary();
  // R22: the switch for the lifecycle alerts; only a server that knows the lifecycle sends it, and it is only shown while the lifecycle is on.
  const [lifecycleAlerts, setLifecycleAlerts] = useState<boolean | null>(null);
  const lifecycleOn = useRuleLifecycle() !== null;
  const [serverDisk, setServerDisk] = useState(true);
  const [baselineDrift, setBaselineDrift] = useState(true);
  const [reportNotSent, setReportNotSent] = useState(true);
  const [serverDiskLimit, setServerDiskLimit] = useState(90);
  const [gatewayLoss, setGatewayLoss] = useState(20);
  const [gatewayDelay, setGatewayDelay] = useState(500);
  const [diskLimit, setDiskLimit] = useState(90);
  const [memoryLimit, setMemoryLimit] = useState(95);
  const [swapLimit, setSwapLimit] = useState(50);
  const [loadLimit, setLoadLimit] = useState(2);
  const [confirmSamples, setConfirmSamples] = useState(3);
  const [resourceSamples, setResourceSamples] = useState(5);
  const [watchlist, setWatchlist] = useState("");
  const [pollInterval, setPollInterval] = useState(300);
  const [textLanguage, setTextLanguage] = useState<"auto" | "de" | "en">("auto");

  function applyFromServer(data: NotificationSettings) {
    clear();
    setNs(data);
    setWebhookEnabled(data.webhook_enabled);
    setWebhookUrl(data.webhook_url ?? "");
    setEmailEnabled(data.email_enabled);
    setSmtpHost(data.smtp_host ?? "");
    setSmtpPort(data.smtp_port);
    setSmtpSecurity(data.smtp_security);
    setSmtpUsername(data.smtp_username ?? "");
    setSmtpFrom(data.smtp_from_address ?? "");
    setSmtpTo(data.smtp_to_addresses.join(", "));
    setHostOffline(data.host_offline_enabled);
    setCertExpiring(data.cert_expiring_enabled);
    setRuleDrift(data.rule_drift_enabled);
    setRevertFailed(data.revert_failed_enabled);
    setMaintenanceUnknown(data.maintenance_unknown_enabled);
    setCarpHealth(data.carp_health_enabled);
    setNatDrift(data.nat_drift_enabled);
    setNetworkDrift(data.network_drift_enabled);
    setCarpAutoRevertFailed(data.carp_auto_revert_failed_enabled);
    setScheduledFailed(data.scheduled_maintenance_failed_enabled);
    setBackupFailed(data.backup_failed_enabled);
    setComplianceAlerts(data.compliance_alerts_enabled);
    setGatewayDown(data.gateway_down_enabled);
    setResourceThreshold(data.resource_threshold_enabled);
    setServiceDown(data.service_down_enabled);
    setRolloutProblems(data.rollout_problems_enabled ?? true);
    setApiRights(data.api_rights_enabled ?? true);
    setHaAlerts(data.ha_alerts_enabled ?? true);
    setApprovalRequests(data.approval_requests_enabled ?? null);
    setLifecycleAlerts(data.rule_lifecycle_enabled ?? null);
    setServerDisk(data.server_disk_enabled ?? true);
    setBaselineDrift(data.baseline_drift_enabled ?? true);
    setReportNotSent(data.report_problems_enabled ?? true);
    setServerDiskLimit(data.server_disk_threshold_pct ?? 90);
    setGatewayLoss(data.gateway_loss_threshold_pct);
    setGatewayDelay(data.gateway_delay_threshold_ms);
    setDiskLimit(data.disk_threshold_pct);
    setMemoryLimit(data.memory_threshold_pct);
    setSwapLimit(data.swap_threshold_pct);
    setLoadLimit(data.load_per_cpu_threshold);
    setConfirmSamples(data.alert_confirm_samples);
    setResourceSamples(data.resource_confirm_samples);
    setWatchlist(data.service_watchlist.join(", "));
    setPollInterval(data.poll_interval_seconds);
    setTextLanguage(data.language ?? "auto");
    setWebhookSecret("");
    setClearWebhookSecret(false);
    setSmtpPassword("");
    setClearSmtpPassword(false);
  }

  useEffect(() => {
    api.notificationSettings().then(applyFromServer).catch((e) => setError(errorMessage(e)));
  }, [errorMessage]);

  // What a save would send: the form is "dirty" while this differs from what was loaded or saved last (the Save button stays grey otherwise).
  const channelFields = {
    webhook_enabled: webhookEnabled,
    webhook_url: webhookUrl,
    ...(webhookSecret ? { webhook_signing_secret: webhookSecret } : {}),
    clear_webhook_signing_secret: clearWebhookSecret,
    email_enabled: emailEnabled,
    smtp_host: smtpHost,
    smtp_port: smtpPort,
    smtp_security: smtpSecurity,
    smtp_username: smtpUsername,
    ...(smtpPassword ? { smtp_password: smtpPassword } : {}),
    clear_smtp_password: clearSmtpPassword,
    smtp_from_address: smtpFrom,
    smtp_to_addresses: smtpTo.split(",").map((s) => s.trim()).filter(Boolean),
  };
  const eventFields = {
    host_offline_enabled: hostOffline,
    cert_expiring_enabled: certExpiring,
    rule_drift_enabled: ruleDrift,
    revert_failed_enabled: revertFailed,
    maintenance_unknown_enabled: maintenanceUnknown,
    carp_health_enabled: carpHealth,
    nat_drift_enabled: natDrift,
    network_drift_enabled: networkDrift,
    carp_auto_revert_failed_enabled: carpAutoRevertFailed,
    scheduled_maintenance_failed_enabled: scheduledFailed,
    backup_failed_enabled: backupFailed,
    compliance_alerts_enabled: complianceAlerts,
    gateway_down_enabled: gatewayDown,
    resource_threshold_enabled: resourceThreshold,
    service_down_enabled: serviceDown,
    rollout_problems_enabled: rolloutProblems,
    api_rights_enabled: apiRights,
    ha_alerts_enabled: haAlerts,
    ...(approvalRequests !== null ? { approval_requests_enabled: approvalRequests } : {}),
    ...(lifecycleAlerts !== null ? { rule_lifecycle_enabled: lifecycleAlerts } : {}),
    server_disk_enabled: serverDisk,
    baseline_drift_enabled: baselineDrift,
    report_problems_enabled: reportNotSent,
    poll_interval_seconds: pollInterval,
    language: textLanguage,
  };
  const limitFields = {
    server_disk_threshold_pct: serverDiskLimit,
    gateway_loss_threshold_pct: gatewayLoss,
    gateway_delay_threshold_ms: gatewayDelay,
    disk_threshold_pct: diskLimit,
    memory_threshold_pct: memoryLimit,
    swap_threshold_pct: swapLimit,
    load_per_cpu_threshold: loadLimit,
    alert_confirm_samples: confirmSamples,
    resource_confirm_samples: resourceSamples,
    service_watchlist: watchlist.split(/[\s,]+/).filter(Boolean),
  };
  const payload = part === "channels" ? channelFields : part === "events" ? eventFields : limitFields;
  const dirty = useDirty(payload, ns);
  useUnsavedGuard(dirty);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    setSaving(true);
    try {
      const data = await api.saveNotificationSettings({ ...payload, ...(ns?.version ? { expected_version: ns.version } : {}) });
      applyFromServer(data);
      setNotice(t("settings.notify.saved"));
    } catch (e) {
      if (!capture(e)) setError(errorMessage(e, "common.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  async function test(channel: "webhook" | "email") {
    setError("");
    setNotice("");
    setTestResult(null);
    setTesting(channel);
    try {
      // The values in the form are tested, saved or not (a person who typed an address and presses "Test" means that address); secrets only when typed.
      const draft: NotificationTestDraft = channel === "webhook"
        ? { webhook_url: webhookUrl, ...(webhookSecret ? { webhook_signing_secret: webhookSecret } : {}) }
        : { smtp_host: smtpHost, smtp_port: smtpPort, smtp_security: smtpSecurity, smtp_username: smtpUsername, ...(smtpPassword ? { smtp_password: smtpPassword } : {}),
            smtp_from_address: smtpFrom, smtp_to_addresses: smtpTo.split(",").map((s) => s.trim()).filter(Boolean) };
      await api.testNotification(channel, draft);
      const name = channel === "webhook" ? t("settings.notify.channelWebhook") : t("settings.notify.channelEmail");
      setTestResult({ channel, ok: true, text: dirty ? t("settings.notify.testSentDraft", { channel: name }) : t("settings.notify.testSent", { channel: name }) });
    } catch (e) {
      setTestResult({ channel, ok: false, text: errorMessage(e, "settings.notify.testFailed") });
    } finally {
      setTesting(null);
    }
  }

  // Nothing is shown that was not read: until the settings arrive (or when they cannot be read) there is no form whose fields would carry made-up defaults.
  if (!ns) {
    return (
      <section className="scroll-mt-4 space-y-5 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="text-lg font-medium">{t(PART_TITLE[part])}</h2>
        {error ? <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p> : <p className="text-sm text-slate-500">{t("common.loading")}</p>}
      </section>
    );
  }

  return (
    <section className="scroll-mt-4 space-y-5 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t(PART_TITLE[part])}<InfoTip text={part === "limits" ? t("settings.notify.monitoringHint") : t("settings.notify.intro", { seconds: pollInterval })} /></h2>

      <form onSubmit={save} className="space-y-5">
        <fieldset disabled={readOnly} className="min-w-0 space-y-4">
        {part === "channels" && <>
        <div className="space-y-3 rounded-lg border border-slate-100 p-4">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input type="checkbox" checked={webhookEnabled} onChange={(e) => setWebhookEnabled(e.target.checked)} />
            {t("settings.notify.webhook")}
          </label>
          <fieldset disabled={!webhookEnabled} className="space-y-3 disabled:opacity-50">
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.webhookUrl")}</span>
              <Input value={webhookUrl} onChange={(e) => setWebhookUrl(e.target.value)} placeholder="https://…" />
            </label>
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.signingSecret", { state: ns?.webhook_signing_secret_set && !clearWebhookSecret ? t("settings.notify.isSet") : t("settings.notify.notSet") })}</span>
              <Input
                type="password"
                value={webhookSecret}
                onChange={(e) => { setWebhookSecret(e.target.value); setClearWebhookSecret(false); }}
                placeholder={ns?.webhook_signing_secret_set ? t("settings.notify.keepUnchanged") : t("settings.notify.optional")}
              />
            </label>
            {ns?.webhook_signing_secret_set && (
              <label className="flex items-center gap-2 text-sm text-slate-500">
                <input type="checkbox" checked={clearWebhookSecret} onChange={(e) => { setClearWebhookSecret(e.target.checked); if (e.target.checked) setWebhookSecret(""); }} />
                {t("settings.notify.removeSecret")}
              </label>
            )}
            <Button type="button" variant="ghost" disabled={testing !== null || !ns} onClick={() => test("webhook")}>
              {testing === "webhook" ? t("settings.notify.sending") : t("settings.notify.testWebhook")}
            </Button>
            {testResult?.channel === "webhook" && <TestResultLine result={testResult} />}
          </fieldset>
        </div>

        <div className="space-y-3 rounded-lg border border-slate-100 p-4">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input type="checkbox" checked={emailEnabled} onChange={(e) => setEmailEnabled(e.target.checked)} />
            {t("settings.notify.email")}
          </label>
          <fieldset disabled={!emailEnabled} className="space-y-3 disabled:opacity-50">
            <div className="grid grid-cols-2 gap-3">
              <label className="block text-sm">
                <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.smtpHost")}</span>
                <Input value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} />
              </label>
              <label className="block text-sm">
                <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.port")}</span>
                <Input type="number" aria-label={t("settings.notify.port")} value={smtpPort} onChange={(e) => setSmtpPort(Number(e.target.value))} />
              </label>
            </div>
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.security")}</span>
              <Select value={smtpSecurity} onChange={(e) => setSmtpSecurity(e.target.value as SmtpSecurity)}>
                <option value="none">{t("settings.notify.securityNone")}</option>
                <option value="starttls">STARTTLS</option>
                <option value="ssl">SSL/TLS</option>
              </Select>
            </label>
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.username")}</span>
              <Input value={smtpUsername} onChange={(e) => setSmtpUsername(e.target.value)} />
            </label>
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.password", { state: ns?.smtp_password_set && !clearSmtpPassword ? t("settings.notify.isSet") : t("settings.notify.notSet") })}</span>
              <Input
                type="password"
                value={smtpPassword}
                onChange={(e) => { setSmtpPassword(e.target.value); setClearSmtpPassword(false); }}
                placeholder={ns?.smtp_password_set ? t("settings.notify.keepUnchanged") : t("settings.notify.optional")}
              />
            </label>
            {ns?.smtp_password_set && (
              <label className="flex items-center gap-2 text-sm text-slate-500">
                <input type="checkbox" checked={clearSmtpPassword} onChange={(e) => { setClearSmtpPassword(e.target.checked); if (e.target.checked) setSmtpPassword(""); }} />
                {t("settings.notify.removePassword")}
              </label>
            )}
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.from")}</span>
              <Input value={smtpFrom} onChange={(e) => setSmtpFrom(e.target.value)} />
            </label>
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.to")}</span>
              <Input value={smtpTo} onChange={(e) => setSmtpTo(e.target.value)} />
            </label>
            <Button type="button" variant="ghost" disabled={testing !== null || !ns} onClick={() => test("email")}>
              {testing === "email" ? t("settings.notify.sending") : t("settings.notify.testEmail")}
            </Button>
            {testResult?.channel === "email" && <TestResultLine result={testResult} />}
          </fieldset>
        </div>
        </>}
        {part === "events" && <>
        <div className="space-y-2 rounded-lg border border-slate-100 p-4">
          {[
            [t("settings.notify.event.hostOffline"), hostOffline, setHostOffline],
            [t("settings.notify.event.certExpiring"), certExpiring, setCertExpiring],
            [t("settings.notify.event.ruleDrift"), ruleDrift, setRuleDrift],
            [t("settings.notify.event.revertFailed"), revertFailed, setRevertFailed],
            [t("settings.notify.event.maintenanceUnknown"), maintenanceUnknown, setMaintenanceUnknown],
            [t("settings.notify.event.carpHealth"), carpHealth, setCarpHealth],
            [t("settings.notify.event.natDrift"), natDrift, setNatDrift],
            [t("settings.notify.event.networkDrift"), networkDrift, setNetworkDrift],
            [t("settings.notify.event.carpAutoRevertFailed"), carpAutoRevertFailed, setCarpAutoRevertFailed],
            [t("settings.notify.event.scheduledFailed"), scheduledFailed, setScheduledFailed],
            [t("settings.notify.event.backupFailed"), backupFailed, setBackupFailed],
            [t("settings.notify.event.complianceAlerts"), complianceAlerts, setComplianceAlerts],
            [t("settings.notify.event.gatewayDown"), gatewayDown, setGatewayDown],
            [t("settings.notify.event.resourceThreshold"), resourceThreshold, setResourceThreshold],
            [t("settings.notify.event.serviceDown"), serviceDown, setServiceDown],
            [t("settings.notify.event.rolloutProblems"), rolloutProblems, setRolloutProblems],
            [t("settings.notify.event.apiRights"), apiRights, setApiRights],
            [t("settings.notify.event.serverDisk"), serverDisk, setServerDisk],
            [t("settings.notify.event.haAlerts"), haAlerts, setHaAlerts],
            [t("settings.notify.event.baselineDrift"), baselineDrift, setBaselineDrift],
            [t("settings.notify.event.reportNotSent"), reportNotSent, setReportNotSent],
            ...(approvals.enabled && approvalRequests !== null ? [[t("approvals.settings.notifyEvent"), approvalRequests, setApprovalRequests]] : []),
            ...(lifecycleOn && lifecycleAlerts !== null ? [[t("ruleLifecycle.settings.notifyEvent"), lifecycleAlerts, setLifecycleAlerts]] : []),
          ].map(([label, value, setter]) => (
            <label key={label as string} className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={value as boolean} onChange={(e) => (setter as (v: boolean) => void)(e.target.checked)} />
              {label as string}
            </label>
          ))}
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.pollInterval")}</span>
            <Input type="number" aria-label={t("settings.notify.pollInterval")} min={60} value={pollInterval} onChange={(e) => setPollInterval(Number(e.target.value))} />
            <span className="mt-1 block text-xs text-slate-500">{t("settings.notify.pollHint")}</span>
          </label>
          <label className="block text-sm">
            <span className="mb-1 block font-medium text-slate-700">{t("settings.notify.textLanguage")}</span>
            <Select value={textLanguage} onChange={(e) => setTextLanguage(e.target.value as "auto" | "de" | "en")}>
              <option value="auto">{t("settings.notify.textLanguageAuto")}</option>
              <option value="de">{t("settings.language.de")}</option>
              <option value="en">{t("settings.language.en")}</option>
            </Select>
            <span className="mt-1 block text-xs text-slate-500">{t("settings.notify.textLanguageHint")}</span>
          </label>
        </div>
        </>}
        {part === "limits" && <>
        <div className="space-y-3 rounded-lg border border-slate-100 p-4">
          <div className="grid gap-3 sm:grid-cols-2">
            {([
              ["gatewayLoss", gatewayLoss, setGatewayLoss, 0, 100],
              ["gatewayDelay", gatewayDelay, setGatewayDelay, 0, 60000],
              ["diskLimit", diskLimit, setDiskLimit, 0, 100],
              ["memoryLimit", memoryLimit, setMemoryLimit, 0, 100],
              ["swapLimit", swapLimit, setSwapLimit, 0, 100],
              ["loadLimit", loadLimit, setLoadLimit, 0, 1000],
              ["confirmSamples", confirmSamples, setConfirmSamples, 1, 60],
              ["resourceSamples", resourceSamples, setResourceSamples, 1, 60],
              ["serverDiskLimit", serverDiskLimit, setServerDiskLimit, 50, 99],
            ] as [string, number, (v: number) => void, number, number][]).map(([key, value, setter, min, max]) => (
              <label key={key} className="block text-sm">
                <span className="mb-1 block font-medium text-slate-700">{t(`settings.notify.limit.${key}`)}</span>
                <Input type="number" aria-label={t(`settings.notify.limit.${key}`)} min={min} max={max} step={key === "loadLimit" ? 0.5 : 1} value={value} onChange={(e) => setter(Number(e.target.value))} />
              </label>
            ))}
          </div>
          <FieldGroup label={t("settings.notify.limit.watchlist")} hint={t("settings.notify.limit.watchlistHint")}>
            <Input value={watchlist} onChange={(e) => setWatchlist(e.target.value)} placeholder="unbound, dnsmasq, ntpd" />
          </FieldGroup>
        </div>
        </>}

        {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); applyFromServer(await api.notificationSettings()); }} />}
        <div className="flex justify-end border-t border-slate-100 pt-4"><Button type="submit" disabled={saving || !ns || !dirty}>{t("common.save")}</Button></div>
        </fieldset>
      </form>
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
    </section>
  );
}
