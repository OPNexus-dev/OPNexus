"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { FieldGroup } from "@/components/ui/Field";
import type { DeviceGroup, Host } from "@/lib/api";

/** Where an account or a group is rolled out: device groups and single firewalls (the same picker as the categories). */
export function TargetPicker({ hosts, groups, hostIds, groupIds, onChange }: {
  hosts: Host[]; groups: DeviceGroup[]; hostIds: string[]; groupIds: string[]; onChange: (next: { target_host_ids: string[]; target_group_ids: string[] }) => void;
}) {
  const { t } = useLanguage();
  const toggle = (list: string[], id: string) => (list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  return (
    <>
      <FieldGroup label={t("rules.deviceGroups")}>
        <div className="space-y-2 rounded-lg border border-slate-200 p-3">
          {groups.length === 0 && <p className="text-sm text-slate-500">{t("rules.createGroupsHint")}</p>}
          {groups.map((group) => (
            <label key={group.id} className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={groupIds.includes(group.id)} onChange={() => onChange({ target_host_ids: hostIds, target_group_ids: toggle(groupIds, group.id) })} />
              {t("rules.groupHosts", { name: group.name, count: group.host_ids.length })}
            </label>
          ))}
        </div>
      </FieldGroup>
      <FieldGroup label={t("rules.additionalTargets")}>
        <div className="space-y-1.5 rounded-lg border border-slate-200 p-3">
          {hosts.length === 0 && <p className="text-sm text-slate-400">{t("rules.noHosts")}</p>}
          {hosts.map((host) => (
            <label key={host.id} className="flex items-center gap-2 text-sm text-slate-700">
              <input type="checkbox" checked={hostIds.includes(host.id)} onChange={() => onChange({ target_host_ids: toggle(hostIds, host.id), target_group_ids: groupIds })} />
              {host.name}
            </label>
          ))}
        </div>
      </FieldGroup>
    </>
  );
}
