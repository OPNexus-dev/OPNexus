"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { InfoTip } from "@/components/ui/Tooltip";
import type { DeviceGroup, Host, IdsProfileCreate, IdsWave } from "@/lib/api";
import { MAX_WAVES, canaryProblem, dropsTraffic, emptyWave, moveWave, waveHostIds, waveOverlaps } from "@/lib/ids";
import { ArrowDown, ArrowUp, Trash2 } from "lucide-react";

/** The waves of a roll-out over several firewalls: the first one is the canary. Empty list = OPNexus plans them (one firewall first, then the rest). */
export function WavesEditor({ value, onChange, disabled, hosts, groups }: {
  value: IdsProfileCreate; onChange: (waves: IdsWave[]) => void; disabled: boolean; hosts: Host[]; groups: DeviceGroup[];
}) {
  const { t } = useLanguage();
  const targetGroups = groups.filter((g) => value.target_group_ids.includes(g.id));
  const targetIds = new Set([...value.target_host_ids, ...targetGroups.flatMap((g) => g.host_ids)]);
  const candidates = hosts.filter((h) => targetIds.has(h.id));
  const waves = value.waves;
  const twice = waveOverlaps(waves, groups).map((id) => hosts.find((h) => h.id === id)?.name ?? id);
  const dropping = dropsTraffic(value);
  const set = (index: number, patch: Partial<IdsWave>) => onChange(waves.map((w, i) => (i === index ? { ...w, ...patch } : w)));
  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);

  return (
    <div className="space-y-3" data-testid="ids-waves">
      <div className="flex items-center gap-1.5 text-sm font-medium text-slate-700">{t("ids.waves.title")}<InfoTip text={t("ids.waves.info")} size={13} /></div>
      {waves.length === 0 && <p className="text-xs text-slate-500">{t("ids.waves.automatic")}</p>}
      {waves.map((wave, index) => (
        <div key={index} className="space-y-2 rounded-lg border border-slate-200 p-3" data-testid={`ids-wave-${index}`}>
          <div className="flex flex-wrap items-end gap-2">
            <FieldGroup label={t("ids.waves.label", { n: index + 1 })}>
              <Input value={wave.label} maxLength={60} disabled={disabled} placeholder={index === 0 ? t("ids.waves.canaryName") : t("ids.waves.defaultName", { n: index + 1 })} onChange={(e) => set(index, { label: e.target.value })} />
            </FieldGroup>
            <FieldGroup label={t("ids.waves.soak")} hint={t("ids.waves.soakInfo")}>
              <Input type="number" min={0} max={1440} value={wave.soak_minutes} disabled={disabled} onChange={(e) => set(index, { soak_minutes: Math.max(0, Math.min(1440, Number(e.target.value) || 0)) })} />
            </FieldGroup>
            <div className="flex gap-1">
              <Button variant="ghost" aria-label={t("ids.waves.up", { n: index + 1 })} disabled={disabled || index === 0} onClick={() => onChange(moveWave(waves, index, -1))}><ArrowUp size={15} aria-hidden="true" /></Button>
              <Button variant="ghost" aria-label={t("ids.waves.down", { n: index + 1 })} disabled={disabled || index === waves.length - 1} onClick={() => onChange(moveWave(waves, index, 1))}><ArrowDown size={15} aria-hidden="true" /></Button>
              <Button variant="dangerSubtle" aria-label={t("ids.waves.remove", { n: index + 1 })} disabled={disabled} onClick={() => onChange(waves.filter((_, i) => i !== index))}><Trash2 size={15} aria-hidden="true" /></Button>
            </div>
          </div>
          <fieldset className="flex flex-wrap gap-x-4 gap-y-1">
            <legend className="mb-1 text-xs font-medium text-slate-500">{t("ids.waves.members", { n: index + 1 })}</legend>
            {candidates.map((h) => (
              <label key={h.id} className="flex items-center gap-2 text-sm text-slate-700">
                <input type="checkbox" checked={wave.host_ids.includes(h.id)} disabled={disabled} onChange={() => set(index, { host_ids: toggle(wave.host_ids, h.id) })} />{h.name}
              </label>
            ))}
            {targetGroups.map((g) => (
              <label key={g.id} className="flex items-center gap-2 text-sm text-slate-700">
                <input type="checkbox" checked={wave.group_ids.includes(g.id)} disabled={disabled} onChange={() => set(index, { group_ids: toggle(wave.group_ids, g.id) })} />
                <span>{g.name}</span><span className="text-xs text-slate-500">{t("ids.waves.group")}</span>
              </label>
            ))}
            {candidates.length === 0 && targetGroups.length === 0 && <span className="text-xs text-slate-500">{t("ids.waves.noTargets")}</span>}
          </fieldset>
          {waveHostIds(wave, groups).length === 0 && <p className="text-xs text-red-700">{t("ids.waves.empty")}</p>}
        </div>
      ))}
      {twice.length > 0 && <p role="alert" className="rounded-lg bg-red-50 p-2 text-sm text-red-700">{t("ids.waves.overlap", { hosts: twice.join(", "), count: twice.length })}</p>}
      {canaryProblem(waves, dropping, groups) && <p role="status" className="rounded-lg bg-flame-50 p-2 text-sm text-flame-800">{t("ids.waves.canaryRequired")}</p>}
      <Button variant="outline" disabled={disabled || waves.length >= MAX_WAVES} onClick={() => onChange([...waves, emptyWave(waves, dropping ? 30 : 0)])}>{t("ids.waves.add")}</Button>
      {waves.length >= MAX_WAVES && <p className="text-xs text-slate-500">{t("ids.waves.max", { count: MAX_WAVES })}</p>}
    </div>
  );
}
