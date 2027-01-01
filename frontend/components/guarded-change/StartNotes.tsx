"use client";

// What to know before pressing start (review M13): notes about exactly this change (asked from the server), and one line
// about the limits that hold for every change.
import { useEffect, useState } from "react";
import { InfoTip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { api, GuardedChangeChange, GuardedChangeStartNote } from "@/lib/api";

/** `basic`: the change starts with basic protection, so there is no test profile to ask about. */
export function StartNotes({ hostId, profileId, change, basic }: { hostId: string; profileId: string; change: GuardedChangeChange | null; basic?: boolean }) {
  const [notes, setNotes] = useState<GuardedChangeStartNote[]>([]);
  // the question needs no CARP password: it is not sent
  const wanted = change && (profileId || basic) ? JSON.stringify(change, (k, v) => k === "password" ? undefined : v) : "";
  useEffect(() => {
    setNotes([]);
    if (!wanted) return;
    let live = true;
    const timer = setTimeout(() => {   // the form is being typed in: ask when it rests
      api.guardedChangeStartNotes(hostId, { ...(basic ? {} : { profile_id: profileId }), change: JSON.parse(wanted) })
        .then(r => { if (live) setNotes(r.notes); }).catch(() => { /* not a complete change yet */ });
    }, 400);
    return () => { live = false; clearTimeout(timer); };
  }, [hostId, profileId, basic, wanted]);
  return <NotesView notes={notes} />;
}

function NotesView({ notes }: { notes: GuardedChangeStartNote[] }) {
  const { t } = useLanguage();
  return <div className="space-y-1" data-testid="gc-start-notes">
    {notes.map(n => <p key={`${n.code}:${n.port ?? ""}`} role="note" className="text-sm text-amber-800">{t(`guarded_change.notes.${n.code}`, { port: String(n.port ?? "") })}</p>)}
    <p className="text-xs text-slate-500">{t("guarded_change.notes.limits")} <InfoTip text={t("guarded_change.notes.limitsDetail")} size={13} className="align-middle" /></p>
  </div>;
}

export interface StartNoteTarget { hostId: string; profileId: string; change: GuardedChangeChange }

/** The notes of one rollout to several firewalls, each said once. `managementPort`: true when one of them reports it,
 *  false when every firewall was asked and none did, null while that is not known (asking, or one could not be asked). */
export function StartNotesAll({ targets, onManagementPort }: { targets: StartNoteTarget[]; onManagementPort: (value: boolean | null) => void }) {
  const [notes, setNotes] = useState<GuardedChangeStartNote[]>([]);
  const wanted = JSON.stringify(targets);
  useEffect(() => {
    let live = true;
    setNotes([]);
    onManagementPort(null);
    const asked = JSON.parse(wanted) as StartNoteTarget[];
    if (!asked.length) return;
    Promise.all(asked.map(x => api.guardedChangeStartNotes(x.hostId, { ...(x.profileId ? { profile_id: x.profileId } : {}), change: x.change })))
      .then(answers => {
        if (!live) return;
        const all = new Map(answers.flatMap(r => r.notes).map(n => [`${n.code}:${n.port ?? ""}`, n]));
        setNotes([...all.values()]);
        onManagementPort([...all.values()].some(n => n.code === "management_port"));
      }).catch(() => { /* not known: stays null */ });
    return () => { live = false; };
  }, [wanted, onManagementPort]);
  return <NotesView notes={notes} />;
}
