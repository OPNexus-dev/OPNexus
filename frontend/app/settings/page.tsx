"use client";
import { useDirty } from "@/lib/useDirty";
import { discardUnsaved, hasUnsaved, useUnsavedGuard } from "@/lib/unsavedGuard";
import { useDiscardConfirm } from "@/components/UnsavedGuard";
import { useEditConflict } from "@/lib/editConflict";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { ScrollRow } from "@/components/ui/ScrollRow";
import { PageHeader } from "@/components/ui/PageHeader";
import { TwoFactorSection } from "@/components/TwoFactorSection";
import { NotificationChannelsSection } from "@/components/NotificationChannelsSection";
import { OpnexusUpdateSection } from "@/components/OpnexusUpdateSection";
import { HaSection } from "@/components/HaSection";
import { InfoTip, Tooltip } from "@/components/ui/Tooltip";
import { useEffect, useState } from "react";
import { api, AppSettings, LogSettings, NotificationSettings, NotificationTestDraft, SmtpSecurity, Theme } from "@/lib/api";
import { useTheme } from "@/components/ThemeProvider";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { useReadOnly } from "@/lib/useReadOnly";
import { useCan, usePermissions } from "@/lib/usePermissions";
import { RolesSection } from "@/components/RolesSection";
import { OidcSection } from "@/components/OidcSection";
import { ApprovalSettingsSection } from "@/components/ApprovalSettingsSection";
import { RuleLifecycleSettingsSection } from "@/components/RuleLifecycleSettingsSection";
import { useRuleLifecycle } from "@/lib/ruleLifecycle";
import { useApprovalSummary } from "@/lib/approval";
import { CleanupSettings } from "@/components/CleanupSettings";
import { BackupSettingsSection } from "@/components/BackupSettingsSection";
import { GitExportSection } from "@/components/GitExportSection";
import { GuiAccessSection } from "@/components/GuiAccessSection";
import { WebCertificateSection } from "@/components/WebCertificateSection";
import { SystemSettingsSection } from "@/components/SystemSettingsSection";
import { SettingsLocks, SettingsNeed } from "@/components/settings/SettingsLocks";
import { AuditExportSection } from "@/components/AuditExportSection";
import { APP_CODENAME, APP_MAINTAINER, APP_VERSION } from "@/lib/version";
import { translate } from "@/lib/i18n";
import { Bell, BookOpen, HardDrive, Info, KeyRound, SlidersHorizontal, User, UserCheck } from "lucide-react";
import { DOCS_PAGES, docsUrl } from "@/lib/docs";

function SetupAssistantSection() {
  const { t } = useLanguage();
  const readOnly = useReadOnly();
  if (readOnly) return null;
  return (
    <section className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-5">
      <div>
        <h2 className="text-lg font-medium">{t("settings.setup.title")}</h2>
        <p className="mt-1 text-sm text-slate-600">{t("settings.setup.intro")}</p>
      </div>
      <Button href="/setup" variant="outline">{t("settings.setup.open")}</Button>
    </section>
  );
}

function TestResultLine({ result }: { result: { ok: boolean; text: string } }) {
  return <p role={result.ok ? "status" : "alert"} className={`text-sm ${result.ok ? "text-emerald-700" : "text-red-700"}`}>{result.text}</p>;
}

function NotificationsSection() {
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
  const payload = {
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
    poll_interval_seconds: pollInterval,
    language: textLanguage,
  };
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
      <section id="notifications" className="scroll-mt-4 space-y-5 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="text-lg font-medium">{t("settings.notify.title")}</h2>
        {error ? <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p> : <p className="text-sm text-slate-500">{t("common.loading")}</p>}
      </section>
    );
  }

  return (
    <section id="notifications" className="scroll-mt-4 space-y-5 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t("settings.notify.title")}<InfoTip text={t("settings.notify.intro", { seconds: pollInterval })} /></h2>

      <form onSubmit={save} className="space-y-5">
        <fieldset disabled={readOnly} className="min-w-0 space-y-4">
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

        <div className="space-y-2 rounded-lg border border-slate-100 p-4">
          <p className="text-sm font-medium">{t("settings.notify.events")}</p>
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

        <div className="space-y-3 rounded-lg border border-slate-100 p-4">
          <p className="flex items-center gap-2 text-sm font-medium">{t("settings.notify.monitoring")}<InfoTip text={t("settings.notify.monitoringHint")} /></p>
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

        {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); applyFromServer(await api.notificationSettings()); }} />}
        <div className="flex justify-end border-t border-slate-100 pt-4"><Button type="submit" disabled={saving || !ns || !dirty}>{t("common.save")}</Button></div>
        </fieldset>
      </form>
      <NotificationChannelsSection />
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
    </section>
  );
}

function formatBytes(bytes: number, locale: string) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return `${value.toLocaleString(locale, { maximumFractionDigits: unit >= 3 ? 1 : 0 })} ${units[unit]}`;
}

function LogUsage({ used, entries, limitGb, oldest }: { used: number; entries: number; limitGb: number; oldest: string | null }) {
  const { t, locale } = useLanguage();
  const limit = limitGb * 1024 ** 3;
  const share = limit > 0 ? Math.min(1, used / limit) : 0;
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <span className="text-slate-700">
          {t("settings.logs.usage", { used: formatBytes(used, locale), limit: limitGb > 0 ? formatBytes(limit, locale) : t("settings.logs.unlimited") })}
        </span>
        <span className="text-xs text-slate-500">{oldest ? t("settings.logs.storedSince", { count: entries.toLocaleString(locale), date: new Date(oldest).toLocaleDateString(locale) }) : t("settings.logs.stored", { count: entries.toLocaleString(locale) })}</span>
      </div>
      {limitGb > 0 && (
        <div role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(share * 100)} aria-label={t("settings.logs.usageAria")} className="h-2 overflow-hidden rounded-full bg-slate-200">
          <div className={`h-full rounded-full ${share > 0.8 ? "bg-flame-500" : "bg-brand-500"}`} style={{ width: `${Math.max(2, share * 100)}%` }} />
        </div>
      )}
    </div>
  );
}

function LogIngestSection() {
  const { t, errorMessage } = useLanguage();
  const readOnly = !useCan("logs.settings");
  const [ls, setLs] = useState<LogSettings | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const { conflict, capture, clear } = useEditConflict();   // R23: somebody saved these settings first

  const [enabled, setEnabled] = useState(true);
  const [pollInterval, setPollInterval] = useState(30);
  const [retentionDays, setRetentionDays] = useState(7);
  const [maxSizeGb, setMaxSizeGb] = useState(10);

  function applyFromServer(data: LogSettings) {
    clear();
    setLs(data);
    setEnabled(data.enabled);
    setPollInterval(data.poll_interval_seconds);
    setRetentionDays(data.retention_days);
    setMaxSizeGb(data.max_size_gb);
  }

  useEffect(() => {
    api.logSettings().then(applyFromServer).catch((e) => setError(errorMessage(e)));
  }, [errorMessage]);

  const payload = { enabled, poll_interval_seconds: pollInterval, retention_days: retentionDays, max_size_gb: maxSizeGb };
  const dirty = useDirty(payload, ls);
  useUnsavedGuard(dirty);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setNotice("");
    setSaving(true);
    try {
      const data = await api.saveLogSettings({ ...payload, ...(ls?.version ? { expected_version: ls.version } : {}) });
      applyFromServer(data);
      setNotice(t("settings.logs.saved"));
    } catch (e) {
      if (!capture(e)) setError(errorMessage(e, "common.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t("settings.logs.title")}<InfoTip text={t("settings.logs.intro")} /></h2>
      <form onSubmit={save} className="space-y-4">
        <fieldset disabled={readOnly} className="min-w-0 space-y-4">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            {t("settings.logs.enabled")}
          </label>
          <div className="grid gap-3 sm:grid-cols-3">
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.logs.pollInterval")}</span>
              <Input type="number" aria-label={t("settings.logs.pollInterval")} min={10} value={pollInterval} onChange={(e) => setPollInterval(Number(e.target.value))} />
            </label>
            <label className="block text-sm">
              <span className="mb-1 block font-medium text-slate-700">{t("settings.logs.retention")}</span>
              <Input type="number" aria-label={t("settings.logs.retention")} min={1} value={retentionDays} onChange={(e) => setRetentionDays(Number(e.target.value))} />
            </label>
            <label className="block text-sm">
              <span className="mb-1 flex items-center gap-1 font-medium text-slate-700">{t("settings.logs.maxSize")}<InfoTip text={t("settings.logs.maxSizeHint")} size={13} /></span>
              <Input type="number" aria-label={t("settings.logs.maxSize")} min={0} step={0.5} value={maxSizeGb} onChange={(e) => setMaxSizeGb(Number(e.target.value))} />
            </label>
          </div>
          {ls && <LogUsage used={ls.used_bytes} entries={ls.entries} limitGb={ls.max_size_gb} oldest={ls.oldest_at} />}
          {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); applyFromServer(await api.logSettings()); }} />}
          <div className="flex justify-end border-t border-slate-100 pt-4"><Button type="submit" disabled={saving || !ls || !dirty}>{t("common.save")}</Button></div>
        </fieldset>
      </form>
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
    </section>
  );
}

// The data area (backups, audit export) is shown to whoever holds one of these.
const DATA_PERMISSIONS = ["settings.view", "backups.settings", "audit.export"];

type CategoryKey = "account" | "notifications" | "access" | "approvals" | "operation" | "data" | "system";

/** Areas of the settings page. `anchors`: section ids (and the area key itself) that open this area, so old deep links
 *  like /settings#opnexus-update or #cleanup keep working. */
const CATEGORIES: { key: CategoryKey; icon: typeof User; anchors: string[]; adminOnly?: boolean; permission?: string }[] = [
  { key: "account", icon: User, anchors: ["account", "appearance", "language", "password", "two-factor"] },
  { key: "notifications", icon: Bell, anchors: ["notifications", "channels", "system-notifications", "system-integrations"] },
  { key: "access", icon: KeyRound, anchors: ["access", "system-security", "sso", "duties", "roles", "rule-lifecycle", "web-certificate", "gui-access"] },
  { key: "approvals", icon: UserCheck, anchors: ["approvals", "approval-areas"], permission: "approvals.read" },
  { key: "operation", icon: SlidersHorizontal, anchors: ["operation", "system-operation", "system-monitoring", "logs", "cleanup"] },
  { key: "data", icon: HardDrive, anchors: ["data", "backups", "git-export", "audit-export"], adminOnly: true },
  { key: "system", icon: Info, anchors: ["system", "opnexus-update", "ha", "setup", "about"] },
];

function categoryFromHash(hash: string): { category: CategoryKey; anchor: string | null } | null {
  const id = hash.replace(/^#/, "");
  if (!id) return null;
  const found = CATEGORIES.find((c) => c.anchors.includes(id));
  return found ? { category: found.key, anchor: id === found.key ? null : id } : null;
}

export default function SettingsPage(){
  const {theme,setTheme}=useTheme();const [settings,setSettings]=useState<AppSettings|null>(null);
  const {language,setLanguage,t,errorMessage}=useLanguage();
  const held=usePermissions();
  const askDiscard=useDiscardConfirm();
  const [error,setError]=useState('');const [notice,setNotice]=useState('');const [saving,setSaving]=useState(false);
  const [current,setCurrent]=useState('');const [password,setPassword]=useState('');const [repeat,setRepeat]=useState('');
  const [active,setActive]=useState<CategoryKey>("account");
  // A section whose data the account may not read is not mounted at all: it would only ask the server and get a 403 (live test E, finding 7). Not shown until the rights are known.
  const may=(name:string)=>held.loaded && (!held.known || held.permissions.has(name));
  const categories=CATEGORIES.filter((c)=>!(c.adminOnly && held.loaded && !DATA_PERMISSIONS.some((name)=>held.permissions.has(name))) && !(c.permission && held.loaded && held.known && !held.permissions.has(c.permission)));
  useEffect(()=>{api.settings().then(setSettings).catch(e=>setError(errorMessage(e)));},[errorMessage]);

  // Follow the URL hash: an area key or the id of a section inside one (deep links from banner, wizard, cleanup tab).
  useEffect(()=>{
    let tries=0; let timer: ReturnType<typeof setTimeout>|undefined;
    function apply(){
      const target=categoryFromHash(window.location.hash);
      if(!target) return;
      setActive(target.category);
      if(!target.anchor) return;
      tries=0;
      const scroll=()=>{ // sections load their data first and appear only then
        const el=document.getElementById(target.anchor as string);
        if(el){el.scrollIntoView({block:"start"});return;}
        if(++tries<25) timer=setTimeout(scroll,200);
      };
      timer=setTimeout(scroll,0);
    }
    apply();
    window.addEventListener("hashchange",apply);
    return ()=>{window.removeEventListener("hashchange",apply); if(timer) clearTimeout(timer);};
  },[]);

  async function select(key: CategoryKey){
    // Typed-in input of the area being left would be thrown away without a word (U3b B5): ask first.
    if(key!==active && hasUnsaved()){ if(!(await askDiscard())) return; discardUnsaved(); }
    setActive(key); setError(''); setNotice('');
    window.history.replaceState(null,"",`#${key}`);
    window.scrollTo({top:0});
  }

  async function saveTheme(value:Theme){setSaving(true);setError('');setNotice('');const old=theme;setTheme(value);try{setSettings(await api.saveSettings({theme:value}));setNotice(t('settings.appearanceSaved'));}catch(e){setTheme(old);setError(errorMessage(e));}finally{setSaving(false);}}
  async function saveLanguage(value:"de"|"en"){setSaving(true);setError('');setNotice('');const old=language;setLanguage(value);try{setSettings(await api.saveSettings({theme,language:value}));setNotice(translate(value,'settings.language.saved'));}catch(e){setLanguage(old);setError(errorMessage(e));}finally{setSaving(false);}}
  async function changePassword(e:React.FormEvent){e.preventDefault();setError('');setNotice('');if(password!==repeat){setError(t('settings.passwordMismatch'));return;}setSaving(true);try{await api.changePassword(current,password);setCurrent('');setPassword('');setRepeat('');setNotice(t('settings.passwordChanged'));}catch(e){setError(errorMessage(e,'settings.passwordFailed'));}finally{setSaving(false);}}

  const account = (
    <>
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
      <section id="password" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
        <h2 className="text-lg font-medium">{t('settings.account')} {settings?.username ? `· ${settings.username}`:''}</h2>
        <form onSubmit={changePassword} className="space-y-4">
          <label className="block text-sm"><span className="mb-1 block font-medium text-slate-700">{t('settings.currentPassword')}</span><Input aria-label={t('settings.currentPassword')} type="password" autoComplete="current-password" required value={current} onChange={e=>setCurrent(e.target.value)}/></label>
          <label className="block text-sm"><span className="mb-1 block font-medium text-slate-700">{t('settings.newPassword')}</span><Input aria-label={t('settings.newPassword')} type="password" autoComplete="new-password" minLength={10} maxLength={1024} required value={password} onChange={e=>setPassword(e.target.value)}/></label>
          <label className="block text-sm"><span className="mb-1 block font-medium text-slate-700">{t('settings.repeatPassword')}</span><Input aria-label={t('settings.repeatPassword')} type="password" autoComplete="new-password" minLength={10} required value={repeat} onChange={e=>setRepeat(e.target.value)}/></label>
          <Button type="submit" disabled={saving || !current || !password || !repeat}>{t('settings.changePassword')}</Button>
        </form>
      </section>
      <div id="two-factor" className="scroll-mt-4"><TwoFactorSection/></div>
    </>
  );

  const about = (
    <section id="about" className="scroll-mt-4 space-y-2 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t('settings.about')}<InfoTip text={t('settings.changelogNote',{file:'CHANGELOG.md'})} /></h2>
      <dl className="grid grid-cols-2 gap-3 text-sm"><dt>{t('settings.version')}</dt><dd>{APP_VERSION} {language==='en'?'“':'„'}{APP_CODENAME}{language==='en'?'”':'“'}</dd><dt>{t('settings.development')}</dt><dd>{APP_MAINTAINER}</dd></dl>
    </section>
  );

  // A section whose data the account may not read is not mounted; ONE note per area says what is locked and which rights are missing
  // (before: every section asked, got a 403 and answered with a red message or a toast, and showed a form of invented defaults).
  const NOTIFY_NEEDS: SettingsNeed[] = [{ permission: "notifications.read", what: "settings.lock.notifications" }, { permission: "system_settings.read", what: "settings.lock.systemSettings" }];
  const ACCESS_NEEDS: SettingsNeed[] = [{ permission: "system_settings.read", what: "settings.lock.systemSettings" }, { permission: "settings.view", what: "settings.lock.signIn" }, { permission: "system.status", what: "settings.lock.webCertificate" }];
  const OPERATION_NEEDS: SettingsNeed[] = [{ permission: "system_settings.read", what: "settings.lock.systemSettings" }, { permission: "logs.read", what: "settings.lock.logs" }, { permission: "governance.read", what: "settings.lock.cleanup" }];
  const DATA_NEEDS: SettingsNeed[] = [{ permission: "settings.view", what: "settings.lock.data" }];
  const SYSTEM_NEEDS: SettingsNeed[] = [{ permission: "system.status", what: "settings.lock.update" }, { permission: "ha.status", what: "settings.lock.ha" }];
  const content: Record<CategoryKey, React.ReactNode> = {
    account,
    notifications: <><SettingsLocks needs={NOTIFY_NEEDS}/>{may("notifications.read") && <NotificationsSection/>}{may("system_settings.read") && <SystemSettingsSection groups={["notifications","integrations"]}/>}</>,
    access: <><SettingsLocks needs={ACCESS_NEEDS}/>{may("system_settings.read") && <SystemSettingsSection groups={["security"]}/>}{may("settings.view") && <OidcSection/>}<RolesSection/><RuleLifecycleSettingsSection/>{may("system.status") && <WebCertificateSection/>}{may("settings.view") && <GuiAccessSection/>}</>,
    approvals: <ApprovalSettingsSection/>,
    operation: <><SettingsLocks needs={OPERATION_NEEDS}/>{may("system_settings.read") && <SystemSettingsSection groups={["operation","monitoring"]}/>}{may("logs.read") && <div id="logs" className="scroll-mt-4"><LogIngestSection/></div>}{may("governance.read") && <CleanupSettings/>}</>,
    data: <><SettingsLocks needs={DATA_NEEDS}/>{may("settings.view") && <><BackupSettingsSection/><GitExportSection/><AuditExportSection/></>}</>,
    system: <><SettingsLocks needs={SYSTEM_NEEDS}/>{may("system.status") && <OpnexusUpdateSection/>}{may("ha.status") && <HaSection/>}<div id="setup" className="scroll-mt-4"><SetupAssistantSection/></div>{about}</>,
  };
  const shown = categories.some((c)=>c.key===active) ? active : "account";

  return (
    <div className="max-w-5xl">
      <PageHeader
        title={t("settings.title")}
        actions={<a href={docsUrl(language, DOCS_PAGES.settings)} target="_blank" rel="noopener noreferrer" className="touch-link inline-flex items-center gap-1.5 text-sm text-sky-700 hover:underline"><BookOpen size={14} aria-hidden="true" />{t("nav.docsSettings")}</a>}
      />
      <div className="lg:grid lg:grid-cols-[13rem_minmax(0,1fr)] lg:gap-6">
        <nav aria-label={t("settings.nav.label")} className="mb-4 lg:mb-0">
          <ScrollRow activeKey={shown} className="lg:overflow-visible">
          <ul className="flex gap-2 lg:sticky lg:top-4 lg:flex-col lg:gap-1">
            {categories.map(({key,icon:Icon})=>(
              <li key={key} className="shrink-0">
                <button
                  type="button"
                  onClick={()=>select(key)}
                  aria-current={shown===key ? "page" : undefined}
                  className={`flex w-full items-center gap-2 whitespace-nowrap rounded-lg px-3 py-2 text-left text-sm font-medium transition-colors ${shown===key ? "bg-brand-50 text-brand-600" : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"}`}
                >
                  <Icon size={16} aria-hidden="true" className="shrink-0" />
                  <span>{t(`settings.nav.${key}`)}</span>
                </button>
              </li>
            ))}
          </ul>
          </ScrollRow>
        </nav>
        <div className="min-w-0 space-y-6">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">{t(`settings.nav.${shown}`)}</h2>
            <p className="text-sm text-slate-500">{t(`settings.nav.${shown}Hint`)}</p>
          </div>
          {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
          {notice && <p role="status" className="text-sm text-emerald-700">{notice}</p>}
          {content[shown]}
        </div>
      </div>
    </div>
  );
}
