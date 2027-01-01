"use client";

import { ApprovalSettingsSection } from "@/components/ApprovalSettingsSection";
import { AuditExportSection } from "@/components/AuditExportSection";
import { BackupSettingsSection } from "@/components/BackupSettingsSection";
import { CleanupSettings } from "@/components/CleanupSettings";
import { GitExportSection } from "@/components/GitExportSection";
import { GovernanceSwitches } from "@/components/GovernanceSwitches";
import { GuiAccessSection } from "@/components/GuiAccessSection";
import { HaSection } from "@/components/HaSection";
import { NotificationChannelsSection } from "@/components/NotificationChannelsSection";
import { OidcSection } from "@/components/OidcSection";
import { OpnexusUpdateSection } from "@/components/OpnexusUpdateSection";
import { ProxySettingsSection } from "@/components/ProxySettingsSection";
import { RuleLifecycleSettingsSection } from "@/components/RuleLifecycleSettingsSection";
import { SystemSettingsSection } from "@/components/SystemSettingsSection";
import { WebCertificateSection } from "@/components/WebCertificateSection";
import { AccountSettings, AppearanceSettings } from "@/components/settings/AccountSettings";
import { LogIngestSection } from "@/components/settings/LogIngestSection";
import { NotificationSettingsForm } from "@/components/settings/NotificationSettingsForm";
import { SettingsLocks, SettingsNeed } from "@/components/settings/SettingsLocks";
import { useLanguage } from "@/components/LanguageProvider";
import { usePermissions } from "@/lib/usePermissions";
import { ReactNode } from "react";

const need = (permission: string, what: string): SettingsNeed => ({ permission, what: `settings.lock.${what}` });

/** What each page needs to read; the lock note names what is missing. */
const NEEDS: Readonly<Record<string, SettingsNeed[]>> = {
  notifications: [need("notifications.read", "notifications"), need("system_settings.read", "systemSettings")],
  "notification-events": [need("notifications.read", "notifications")],
  "notification-limits": [need("notifications.read", "notifications"), need("system_settings.read", "systemSettings")],
  duties: [need("settings.view", "duties")],
  features: [need("settings.view", "features")],
  "guarded-change": [need("settings.view", "guardedChange")],
  "rule-lifecycle": [need("governance.read", "cleanup"), need("settings.write", "ruleLifecycle")],
  "sign-in": [need("system_settings.read", "systemSettings")],
  sso: [need("settings.view", "signIn")],
  address: [need("system.status", "address")],
  "web-certificate": [need("system.status", "webCertificate")],
  "gui-access": [need("settings.view", "guiAccess")],
  operation: [need("system_settings.read", "systemSettings")],
  logs: [need("logs.read", "logs")],
  backups: [need("settings.view", "data")],
  "git-export": [need("settings.view", "data")],
  "audit-export": [need("settings.view", "data")],
  updates: [need("system.status", "update")],
  ha: [need("ha.status", "ha")],
};

/** Rarely needed settings of a page, closed at first. A <details> keeps them mounted, so closing it never throws away what was typed. */
function MoreSettings({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details>
      <summary className="cursor-pointer rounded-lg py-2 text-sm font-medium text-slate-700 hover:text-brand-600">{title}</summary>
      <div className="mt-3 space-y-6">{children}</div>
    </details>
  );
}

/** The content of one settings page. A section whose data the account may not read is not mounted at all: it would only ask the server and get a 403. */
export function SettingsArea({ slug }: { slug: string }) {
  const { t } = useLanguage();
  const held = usePermissions();
  const may = (name: string) => held.loaded && (!held.known || held.permissions.has(name));       // not shown until the rights are known

  const content: Record<string, () => ReactNode> = {
    account: () => <AccountSettings />,
    appearance: () => <AppearanceSettings />,
    notifications: () => <>
      {may("notifications.read") && <><NotificationSettingsForm part="channels" /><NotificationChannelsSection /></>}
      {may("system_settings.read") && <MoreSettings title={t("settings.notify.moreTitle")}><SystemSettingsSection groups={["integrations"]} /></MoreSettings>}
    </>,
    "notification-events": () => may("notifications.read") && <NotificationSettingsForm part="events" />,
    "notification-limits": () => <>
      {may("notifications.read") && <NotificationSettingsForm part="limits" />}
      {may("system_settings.read") && <SystemSettingsSection groups={["notifications"]} />}
    </>,
    duties: () => may("settings.view") && <GovernanceSwitches part="duties" />,
    features: () => may("settings.view") && <GovernanceSwitches part="features" />,
    "guarded-change": () => may("settings.view") && <GovernanceSwitches part="guarded-change" />,
    approvals: () => <ApprovalSettingsSection />,
    "rule-lifecycle": () => <><RuleLifecycleSettingsSection />{may("governance.read") && <CleanupSettings />}</>,
    "sign-in": () => may("system_settings.read") && <SystemSettingsSection groups={["security"]} />,
    sso: () => may("settings.view") && <OidcSection />,
    address: () => may("system.status") && <ProxySettingsSection />,
    "web-certificate": () => may("system.status") && <WebCertificateSection />,
    "gui-access": () => may("settings.view") && <GuiAccessSection />,
    operation: () => may("system_settings.read") && <SystemSettingsSection groups={["operation", "monitoring"]} />,
    logs: () => may("logs.read") && <LogIngestSection />,
    backups: () => may("settings.view") && <BackupSettingsSection />,
    "git-export": () => may("settings.view") && <GitExportSection />,
    "audit-export": () => may("settings.view") && <AuditExportSection />,
    updates: () => may("system.status") && <OpnexusUpdateSection />,
    ha: () => may("ha.status") && <HaSection />,
  };

  return (
    <>
      {NEEDS[slug] && <SettingsLocks needs={NEEDS[slug]} />}
      {content[slug]?.()}
    </>
  );
}
