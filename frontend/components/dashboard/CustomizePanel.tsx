"use client";

import { ArrowDown, ArrowUp, Eye, EyeOff, GripVertical, Lock, RotateCcw } from "lucide-react";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Select } from "@/components/ui/Field";
import { IconButton } from "@/components/ui/IconButton";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, DashboardDefaults, RoleInfo } from "@/lib/api";
import {
  CARD_CATALOG, CatalogEntry, DashboardLayout, entryState, hiddenEntries, hideEntry, LayoutSource, moveTo, showEntry, TILE_CATALOG,
} from "@/lib/dashboardCards";
import { roleLabel } from "@/lib/roles";
import { useUnsavedGuard } from "@/lib/unsavedGuard";
import { useDiscardConfirm } from "@/components/UnsavedGuard";
import { Held } from "@/lib/usePermissions";
import { CARD_ICONS } from "./cardViews";
import { startDrag } from "./dragRows";

type Group = "tiles" | "cards";
const CATALOG: Record<Group, readonly CatalogEntry[]> = { tiles: TILE_CATALOG, cards: CARD_CATALOG };
const BUILTIN_ROLES = ["admin", "operator", "read_only"];

export type SaveTarget = "me" | "global" | `role:${string}`;

export interface CustomizeProps {
  start: DashboardLayout;
  source: LayoutSource;
  /** The role the layout was taken from (the default of a role) or "". */
  sourceRole: string;
  held: Held;
  /** Saves the arrangement for the target (the own layout, or the default of a role or of everybody). */
  onDone: (layout: DashboardLayout, target: SaveTarget, expectedVersion?: string) => Promise<void>;
  onCancel: () => void;
  /** Removes the own layout again. */
  onRestore: () => Promise<void>;
  /** Says something to the live region of the page. */
  announce: (message: string) => void;
}

/**
 * The customize mode of the dashboard (1.47, A-15): tiles and cards as compact rows, each with a handle (arrow keys), the buttons "Move up",
 * "Move down" and "Hide" (also for mouse, touch and switch control, so dragging is never the only way) and an "Add" list for what is off.
 * Contents and data requests rest while this is open (the cards are not mounted). Focus stays on the handle of the card that moved; after "Hide" it goes to the
 * next row; every change is announced in the live region of the page.
 */
export function CustomizePanel({ start, source, sourceRole, held, onDone, onCancel, onRestore, announce }: CustomizeProps) {
  const { t, errorMessage } = useLanguage();
  const hintId = useId();
  const [draft, setDraft] = useState<DashboardLayout>(start);
  const draftRef = useRef(draft);          // the newest arrangement, also for a drag that started before the last move
  draftRef.current = draft;
  const [target, setTarget] = useState<SaveTarget>("me");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [roles, setRoles] = useState<RoleInfo[] | null>(null);
  const [defaults, setDefaults] = useState<DashboardDefaults | null>(null);
  const focusAfter = useRef<string | null>(null);
  const root = useRef<HTMLElement>(null);
  // Unsaved arrangement: leaving the page (a menu link, a reload) or pressing Escape asks "Discard your changes?" first (U3b B5).
  const changed = JSON.stringify(draft) !== JSON.stringify(start);
  useUnsavedGuard(changed);
  const askDiscard = useDiscardConfirm();
  const escape = async (event: React.KeyboardEvent) => {
    if (event.key !== "Escape" || event.defaultPrevented || busy) return;
    event.stopPropagation();
    if (!changed || (await askDiscard())) onCancel();
  };

  const mayWriteDefaults = held.permissions.has("settings.write");
  const mayReadDefaults = held.permissions.has("settings.view");
  const mayReadRoles = held.permissions.has("users.read");

  useEffect(() => {
    if (!mayWriteDefaults) return;
    let active = true;
    if (mayReadRoles) api.listRoles().then((r) => { if (active) setRoles(Array.isArray(r) ? r : []); }).catch(() => {});
    if (mayReadDefaults) api.dashboardDefaults().then((d) => { if (active) setDefaults(d); }).catch(() => {});
    return () => { active = false; };
  }, [mayWriteDefaults, mayReadRoles, mayReadDefaults]);

  // Focus after a change (the node of a moved row is re-inserted by the browser, which drops the focus). In the layout phase: right after the
  // DOM changed and before the browser paints, so the focus is never seen on the page body in between.
  useLayoutEffect(() => {
    const wanted = focusAfter.current;
    if (!wanted) return;
    focusAfter.current = null;
    root.current?.querySelector<HTMLElement>(`[data-focus="${wanted}"]`)?.focus();
  });

  const title = (group: Group, key: string) => {
    const entry = CATALOG[group].find((c) => c.key === key);
    return entry ? t(entry.titleKey) : key;
  };

  const update = (group: Group, list: string[]) => setDraft((d) => ({ ...d, [group]: list }));

  const move = (group: Group, key: string, position: number, focus = `handle:${group}:${key}`) => {
    const list = moveTo(draftRef.current[group], key, position);
    draftRef.current = { ...draftRef.current, [group]: list };
    focusAfter.current = focus;
    update(group, list);
    announce(t("dashboard.customize.moved", { card: title(group, key), position: list.indexOf(key) + 1, count: list.length }));
  };

  const hide = (group: Group, key: string) => {
    const list = draft[group];
    const at = list.indexOf(key);
    const next = list[at + 1] ?? list[at - 1];
    focusAfter.current = next ? `handle:${group}:${next}` : `add:${group}`;
    update(group, hideEntry(list, key));
    announce(t("dashboard.customize.hidden", { card: title(group, key) }));
  };

  const show = (group: Group, key: string) => {
    const list = showEntry(draft[group], key);
    focusAfter.current = `handle:${group}:${key}`;
    update(group, list);
    announce(t("dashboard.customize.shown", { card: title(group, key), position: list.indexOf(key) + 1 }));
  };

  const onKey = (group: Group, key: string, event: React.KeyboardEvent) => {
    const at = draft[group].indexOf(key);
    const last = draft[group].length - 1;
    const to = event.key === "ArrowUp" ? at - 1 : event.key === "ArrowDown" ? at + 1 : event.key === "Home" ? 0 : event.key === "End" ? last : null;
    if (to === null) return;
    event.preventDefault();
    if (to < 0 || to > last || to === at) return;
    move(group, key, to);
  };

  const roleItems: Pick<RoleInfo, "key" | "name">[] = roles ?? BUILTIN_ROLES.map((key) => ({ key, name: key }));
  const roleName = (key: string) => { const r = roleItems.find((i) => i.key === key); return r ? roleLabel(r, t) : key; };
  const targetRole = target.startsWith("role:") ? target.slice(5) : null;
  const scopeDefault = target === "me" ? null : defaults?.defaults.find((d) => d.scope === target) ?? null;
  const roleRights = targetRole && roles ? new Set(roles.find((r) => r.key === targetRole)?.permissions ?? []) : null;
  // What this role would see locked: the cards of the arrangement whose rights it does not hold at all.
  const lockedForRole = roleRights
    ? ([...draft.tiles.map((k) => ["tiles", k] as const), ...draft.cards.map((k) => ["cards", k] as const)])
      .filter(([g, k]) => { const e = CATALOG[g].find((c) => c.key === k); return e?.permissions && !e.permissions.some((p) => roleRights.has(p)); })
      .map(([g, k]) => title(g, k))
    : [];

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try { await action(); } catch (e) { setError(errorText(e)); } finally { setBusy(false); }
  };
  const errorText = (e: unknown) => errorMessage(e, "dashboard.customize.saveFailed");

  const done = () => run(() => onDone(draft, target, target === "me" ? undefined : defaults?.version));
  const removeDefault = () => run(async () => {
    if (target === "me") return;
    setDefaults(await api.deleteDashboardDefault(target));
    announce(t("dashboard.customize.defaultRemoved"));
  });

  const sourceLabel = source === "role" ? t("dashboard.customize.fromRole", { role: roleName(sourceRole) }) : source === "global" ? t("dashboard.customize.fromGlobal") : t("dashboard.customize.fromFactory");

  const renderGroup = (group: Group) => {
    const list = draft[group];
    const hidden = hiddenEntries(CATALOG[group], list);
    return (
      <section aria-labelledby={`${hintId}-${group}`} className="space-y-2">
        <h3 id={`${hintId}-${group}`} className="text-sm font-semibold text-slate-700">{t(group === "tiles" ? "dashboard.customize.tiles" : "dashboard.customize.cards")}</h3>
        {list.length === 0 && <p className="text-sm text-slate-600">{t(group === "tiles" ? "dashboard.customize.noTiles" : "dashboard.customize.noCards")}</p>}
        <ul className="space-y-2" data-group={group}>
          {list.map((key, index) => {
            const entry = CATALOG[group].find((c) => c.key === key)!;
            const Icon = CARD_ICONS[key];
            const locked = entryState(entry, held) === "locked";
            const name = t(entry.titleKey);
            return (
              <li key={key} data-row={`${group}:${key}`} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-white px-2 py-1.5">
                <button
                  type="button" data-focus={`handle:${group}:${key}`}
                  aria-label={t("dashboard.customize.handle", { card: name, position: index + 1, count: list.length })}
                  aria-describedby={hintId}
                  onKeyDown={(e) => onKey(group, key, e)}
                  onPointerDown={(e) => startDrag(e, { index, count: list.length, onMove: (to) => move(group, key, to), rowOf: (i) => root.current?.querySelector<HTMLElement>(`[data-group="${group}"] > li:nth-child(${i + 1})`) ?? null })}
                  className="inline-flex h-8 w-8 shrink-0 cursor-grab touch-none items-center justify-center rounded-lg text-slate-500 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 [@media(pointer:coarse)]:h-11 [@media(pointer:coarse)]:w-11"
                >
                  <GripVertical size={16} aria-hidden="true" />
                </button>
                {Icon && <Icon size={16} aria-hidden="true" className="shrink-0 text-slate-500" />}
                <span className="min-w-[7rem] flex-1 break-words text-sm font-medium text-slate-800 [overflow-wrap:anywhere]">{name}</span>
                {locked && <span className="inline-flex items-center gap-1 text-xs text-slate-600"><Lock size={12} aria-hidden="true" />{t("dashboard.customize.locked")}</span>}
                <span className="ml-auto flex shrink-0 items-center gap-1">
                  <IconButton icon={ArrowUp} label={t("dashboard.customize.moveUp", { card: name })} disabled={index === 0} onClick={() => move(group, key, index - 1)} />
                  <IconButton icon={ArrowDown} label={t("dashboard.customize.moveDown", { card: name })} disabled={index === list.length - 1} onClick={() => move(group, key, index + 1)} />
                  <IconButton icon={EyeOff} label={t("dashboard.customize.hide", { card: name })} onClick={() => hide(group, key)} />
                </span>
              </li>
            );
          })}
        </ul>
        <h4 id={`${hintId}-add-${group}`} data-focus={`add:${group}`} tabIndex={-1} className="pt-1 text-xs font-semibold uppercase tracking-wide text-slate-600 outline-none focus-visible:ring-2 focus-visible:ring-brand-500">
          {t(group === "tiles" ? "dashboard.customize.addTiles" : "dashboard.customize.addCards")}
        </h4>
        {hidden.length === 0 ? <p className="text-sm text-slate-600">{t("dashboard.customize.nothingToAdd")}</p> : (
          <ul aria-labelledby={`${hintId}-add-${group}`} className="space-y-2">
            {hidden.map((entry) => {
              const locked = entryState(entry, held) === "locked";
              const name = t(entry.titleKey);
              return (
                <li key={entry.key} className="flex flex-wrap items-center gap-2 rounded-lg border border-dashed border-slate-300 px-3 py-1.5">
                  <span className="min-w-[7rem] flex-1 break-words text-sm text-slate-700 [overflow-wrap:anywhere]">{name}</span>
                  {locked && <span className="inline-flex items-center gap-1 text-xs text-slate-600"><Lock size={12} aria-hidden="true" />{t("dashboard.customize.locked")}</span>}
                  <Button type="button" variant="outline" onClick={() => show(group, entry.key)} aria-label={t("dashboard.customize.show", { card: name })}><Eye size={14} aria-hidden="true" />{t("dashboard.customize.showShort")}</Button>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    );
  };

  return (
    <section ref={root} role="region" aria-label={t("dashboard.customize.title")} data-customize onKeyDown={escape} className="mb-6 space-y-4 rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
          {t("dashboard.customize.title")}
          <InfoTip text={t("dashboard.customize.hint")} />
        </h2>
        <div className="flex flex-wrap items-center gap-2">
          {source === "user" && <Button type="button" variant="ghost" disabled={busy} onClick={() => run(onRestore)}><RotateCcw size={14} aria-hidden="true" />{t("dashboard.customize.restore")}</Button>}
          <Button type="button" variant="outline" disabled={busy} onClick={onCancel}>{t("dashboard.customize.cancel")}</Button>
          <Button type="button" loading={busy} onClick={done}>{t("dashboard.customize.done")}</Button>
        </div>
      </div>
      <p id={hintId} className="sr-only">{t("dashboard.customize.handleHint")}</p>
      {source !== "user" && <p className="text-xs text-slate-600">{t("dashboard.customize.startsFrom", { source: sourceLabel })}</p>}
      {mayWriteDefaults && (
        <div className="max-w-md space-y-1">
          <label htmlFor={`${hintId}-target`} className="block text-sm font-medium text-slate-700">{t("dashboard.customize.saveFor")}</label>
          <Select id={`${hintId}-target`} value={target} onChange={(e) => setTarget(e.target.value as SaveTarget)}>
            <option value="me">{t("dashboard.customize.targetMe")}</option>
            {roleItems.map((r) => <option key={r.key} value={`role:${r.key}`}>{t("dashboard.customize.targetRole", { role: roleLabel(r, t) })}</option>)}
            <option value="global">{t("dashboard.customize.targetGlobal")}</option>
          </Select>
          {target !== "me" && <p className="text-xs text-slate-600">{t("dashboard.customize.targetHint")}</p>}
          {lockedForRole.length > 0 && <p className="text-xs text-amber-800" role="status">{t("dashboard.customize.lockedForRole", { count: lockedForRole.length, cards: lockedForRole.join(", ") })}</p>}
          {scopeDefault && <Button type="button" variant="ghost" disabled={busy} onClick={removeDefault}>{t("dashboard.customize.removeDefault")}</Button>}
        </div>
      )}
      {error && <p role="alert" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{error}</p>}
      <div className="grid gap-6 lg:grid-cols-2">
        {renderGroup("tiles")}
        {renderGroup("cards")}
      </div>
    </section>
  );
}
