"use client";

import { ReactNode } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { PageHeader } from "@/components/ui/PageHeader";
import { SubPageNav } from "@/components/ui/SubPageNav";

export type AccountsSubPage = "accounts" | "groups" | "fleet" | "adopt";

export const ACCOUNTS_SUBPAGES: readonly { key: AccountsSubPage; href: string }[] = [
  { key: "accounts", href: "/accounts" },
  { key: "groups", href: "/accounts/groups" },
  { key: "fleet", href: "/accounts/fleet" },
  { key: "adopt", href: "/accounts/adopt" },
];

/** The head of every page of the firewall accounts (1.47, B-2a): title, one row of links to the sub-pages (a navigation, one address per page), the page's actions. */
export function AccountsHeader({ current, title, info, actions }: { current: AccountsSubPage; title: string; info?: string; actions?: ReactNode }) {
  const { t } = useLanguage();
  return (
    <PageHeader
      title={title}
      info={info}
      actions={actions}
      tabs={<SubPageNav label={t("accounts.subpages.navLabel")} active={current} items={ACCOUNTS_SUBPAGES.map((p) => ({ key: p.key, href: p.href, label: t(`accounts.subpages.${p.key}`) }))} />}
    />
  );
}
