"use client";

import { useEffect, useRef, useState } from "react";
import { SlidersHorizontal, Tv } from "lucide-react";
import Link from "next/link";
import { PageHeader } from "@/components/ui/PageHeader";
import { Card } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { CARD_CATALOG, CatalogEntry, DashboardLayout, entryState, TILE_CATALOG } from "@/lib/dashboardCards";
import { usePermissions } from "@/lib/usePermissions";
import { CustomizePanel, SaveTarget } from "@/components/dashboard/CustomizePanel";
import { CARD_ICONS, CARD_VIEWS, TILE_VIEWS } from "@/components/dashboard/cardViews";
import { LockedCard, LockedTile } from "@/components/dashboard/LockedCard";
import { useDashboardLayout } from "@/components/dashboard/useDashboardLayout";
import { useDashboardSummary } from "@/components/dashboard/useDashboardSummary";
import { useWarnings } from "@/components/dashboard/useWarnings";

const entryOf = (catalog: readonly CatalogEntry[], key: string) => catalog.find((c) => c.key === key);

export default function DashboardPage() {
  const { t } = useLanguage();
  const held = usePermissions();
  const { summary, reachable, error, retry } = useDashboardSummary();
  const { state, reload, save } = useDashboardLayout();
  const [editing, setEditing] = useState(false);
  const [message, setMessage] = useState("");
  const customizeButton = useRef<HTMLButtonElement>(null);
  const refocus = useRef(false);

  const layout = state?.layout ?? null;
  const shown = (catalog: readonly CatalogEntry[], list: readonly string[], key: string) => {
    const entry = entryOf(catalog, key);
    return !!entry && list.includes(key) && entryState(entry, held) !== "locked";
  };
  // The warnings data is asked only while the tile or the card that shows it is on the page, the right is held and the customize mode is closed.
  const warningsOn = layout !== null && !editing && (shown(TILE_CATALOG, layout.tiles, "warnings") || shown(CARD_CATALOG, layout.cards, "warnings"));
  const warnings = useWarnings(warningsOn, reachable);

  useEffect(() => {
    if (!editing && refocus.current) { refocus.current = false; customizeButton.current?.focus(); }
  }, [editing]);

  const close = (said: string) => { refocus.current = true; setEditing(false); setMessage(said); };

  const saveLayout = async (next: DashboardLayout, target: SaveTarget, expectedVersion?: string) => {
    if (target === "me") await save(next);
    else {
      await api.saveDashboardDefault(target, next, expectedVersion);
      await reload();
    }
    close(t("dashboard.customize.saved"));
  };
  const restore = async () => {
    await save(null);
    close(t("dashboard.customize.restored"));
  };

  const cardShown = (key: string) => !!layout && shown(CARD_CATALOG, layout.cards, key);
  const view = { summary, warnings, cardShown };

  const tileSlot = (key: string) => {
    const entry = entryOf(TILE_CATALOG, key);
    const View = TILE_VIEWS[key];
    if (!entry || !View) return null;
    const state = entryState(entry, held);
    return (
      <div key={key} className="min-w-0">
        {state === "unknown" ? <Skeleton className="h-[68px]" /> : state === "locked" ? <LockedTile title={t(entry.titleKey)} permissions={entry.permissions ?? []} /> : <View {...view} />}
      </div>
    );
  };

  const cardSlot = (key: string) => {
    const entry = entryOf(CARD_CATALOG, key);
    const View = CARD_VIEWS[key];
    if (!entry || !View) return null;
    const state = entryState(entry, held);
    if (state === "unknown") return <Card key={key} className="min-w-0 p-5"><Skeleton className="h-16" /></Card>;
    if (state === "locked") return <LockedCard key={key} title={t(entry.titleKey)} icon={CARD_ICONS[key]} permissions={entry.permissions ?? []} />;
    return <View key={key} {...view} />;
  };

  const nothingShown = layout !== null && layout.tiles.length === 0 && layout.cards.length === 0;

  return (
    <div>
      <PageHeader
        title="Dashboard"
        info={t("dashboard.subtitle")}
        actions={
          <>
            {!editing && layout !== null && (
              <button ref={customizeButton} type="button" onClick={() => setEditing(true)} className="touch-link inline-flex items-center gap-2 rounded-lg border border-slate-200 px-3 text-sm font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500">
                <SlidersHorizontal size={16} aria-hidden="true" />{t("dashboard.customize.open")}
              </button>
            )}
            <Link href="/wallboard" className="touch-link inline-flex items-center gap-2 rounded-lg border border-slate-200 px-3 text-sm font-medium text-slate-700 hover:bg-slate-100"><Tv size={16} aria-hidden="true" />{t("wallboard.open")}</Link>
          </>
        }
      />

      <div role="status" aria-live="polite" className="sr-only" data-dashboard-live>{message}</div>

      {error && <p role="alert" className="mb-4 flex flex-wrap items-center gap-3 rounded-xl bg-red-50 px-4 py-3 text-sm text-red-700">{error}<Button variant="secondary" onClick={retry}>{t("rules.retry")}</Button></p>}

      {editing && layout && state ? (
        <CustomizePanel
          start={layout} source={state.source} sourceRole={held.role} held={held}
          onDone={saveLayout} onCancel={() => close(t("dashboard.customize.cancelled"))} onRestore={restore} announce={setMessage}
        />
      ) : (
        <>
          {(layout === null || summary === null) ? !error && (
            <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
              {[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-[68px]" />)}
            </div>
          ) : layout.tiles.length > 0 && (
            <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4" data-dashboard-tiles>
              {layout.tiles.map(tileSlot)}
            </div>
          )}

          {nothingShown && (
            <p className="rounded-xl border border-dashed border-slate-300 px-4 py-6 text-center text-sm text-slate-600">
              {t("dashboard.customize.allHidden")}
            </p>
          )}

          {/* A first load that failed: the message and "try again" above say it, no loading bars below it. */}
          {error && summary === null ? null : layout === null ? (
            <div className="grid items-start gap-4 lg:grid-cols-2">
              {[0, 1].map((i) => <Card key={i} className="min-w-0 p-5"><Skeleton className="h-16" /></Card>)}
            </div>
          ) : layout.cards.length > 0 && (
            <div className="grid items-start gap-4 lg:grid-cols-2" data-dashboard-cards>
              {layout.cards.map(cardSlot)}
            </div>
          )}
        </>
      )}
    </div>
  );
}
