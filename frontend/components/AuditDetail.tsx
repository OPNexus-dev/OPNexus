"use client";

import { useEffect, useState } from "react";
import { api, AuditEvent } from "@/lib/api";
import { useLanguage } from "@/components/LanguageProvider";
import { reviewValue } from "@/lib/reviewValue";
import { natFieldLabel, natValue } from "@/lib/natReview";
import { fwFieldLabel, rightsText } from "@/lib/fwAccounts";

type Payload = Record<string, unknown>;
const ADMIN_ONLY = "admin_only";
const asPayload = (value: unknown): Payload | null => (value && typeof value === "object" && !Array.isArray(value) ? (value as Payload) : null);
const show = (value: unknown, empty: string) => {
  if (value === null || value === undefined || value === "") return empty;
  return typeof value === "object" ? JSON.stringify(value) : String(value);
};

/** RV18b O1: the fields that say most about what an object is come first in the "created" list; the rest follows in the order of the payload. */
const MAIN_FIELDS = ["name", "description", "descr", "username", "interface", "action", "direction", "protocol", "type", "source", "destination", "source_net", "destination_net", "target", "content", "enabled"];
const CREATED_LIMIT = 12;
/** Names that can hold a secret: never listed, whatever the payload says (a password, a key, a token). The payloads of accounts are kept out of the audit view anyway. */
const SECRET_NAME = /pass(word|wd)?|secret|psk|token|private|otp|api_?key|credential/i;
/** The payloads of firewall accounts and groups sit under `admin_only` (RV21b F-12). Of them the list shows what the account IS: not the person's mail address or note, no key, no numeric group ids. */
const ACCOUNT_HIDDEN = new Set(["email", "comment", "authorizedkeys", "group_memberships"]);

/** What an audit entry changed, field by field (deploy entries carry the payload before and after), plus the raw record. */
export function AuditDetail({ event }: { event: AuditEvent }) {
  const { t } = useLanguage();
  const details = event.details as Payload;
  const inner = asPayload(details[ADMIN_ONLY]);       // an account or a group keeps its payloads here ("redacted" for a reader who may not see them: then there is none)
  const source = inner ?? details;
  const before = asPayload(source.before_payload);
  const after = asPayload(source.after_payload) ?? asPayload(source.requested_payload);
  // A NAT payload has the firewall's own names ("descr", "local-port", "disabled") and nested address objects ({network, port, not}): the names and values of the NAT review dialogs (RV21b N1).
  const fieldLabel = (field: string) => (inner && fwFieldLabel(t, field) !== field ? fwFieldLabel(t, field) : natFieldLabel(t, field));
  // RV23: the rights of an account are listed by the names of the firewall's own catalogue (read once, only when the entry shows rights); without it (no right to read it, firewall not
  // reachable) the ids stay as they are.
  const showsRights = !!inner && !!event.host_id && ["before_payload", "after_payload", "requested_payload"].some((k) => !!asPayload(source[k]) && "priv" in (asPayload(source[k]) as Payload));
  const [rightNames, setRightNames] = useState<Record<string, string>>({});
  useEffect(() => {
    if (!showsRights || !event.host_id) return;
    let cancelled = false;
    Promise.resolve().then(() => api.fwPrivileges(event.host_id as string)).then((r) => {
      if (!cancelled) setRightNames(Object.fromEntries((r?.privileges ?? []).filter((p) => p?.id && p?.name).map((p) => [p.id, p.name])));
    }).catch(() => {});
    return () => { cancelled = true; };
  }, [showsRights, event.host_id]);
  const valueText = (field: string, value: unknown) => (inner && field === "priv" && (Array.isArray(value) || typeof value === "string") ? (rightsText(value, rightNames) || empty) : value && typeof value === "object" ? natValue(t, field, value) : reviewValue(t, field, value, show(value, empty)));
  const empty = t("audit.detail.empty");
  const keys = Array.from(new Set([...Object.keys(before ?? {}), ...Object.keys(after ?? {})]));
  const created = details.created === true && !!after;
  const createdKeys = !created || !after ? [] : (() => {
    const filled = Object.keys(after).filter((k) => !SECRET_NAME.test(k) && !(inner && ACCOUNT_HIDDEN.has(k)) && after[k] !== null && after[k] !== undefined && after[k] !== "");
    const main = MAIN_FIELDS.filter((k) => filled.includes(k));
    return [...main, ...filled.filter((k) => !main.includes(k))];
  })();
  const changed = after && !created ? keys.filter((k) => !(inner && ACCOUNT_HIDDEN.has(k))).filter((k) => JSON.stringify(before?.[k] ?? null) !== JSON.stringify(after[k] ?? null)) : [];
  // Stop clicks inside the detail from folding the entry (the whole card is the toggle).
  const comment = typeof details.comment === "string" ? details.comment : null;
  return (
    <div className="mt-3 space-y-3" onClick={(e) => e.stopPropagation()}>
      {comment && <p className="text-sm text-slate-700"><span className="font-medium">{t("audit.detail.comment")}:</span> {comment}</p>}
      {after && created && (
        <div data-testid="audit-created">
          <p className="mb-1 text-xs font-medium text-slate-600">{t("audit.detail.created")}</p>
          <table className="w-full table-fixed text-left text-xs">
            <thead><tr className="text-slate-400"><th className="w-1/4">{t("audit.detail.field")}</th><th>{t("audit.detail.value")}</th></tr></thead>
            <tbody>
              {createdKeys.slice(0, CREATED_LIMIT).map((k) => (
                <tr key={k} className="border-t border-slate-100">
                  <td className="break-words py-1.5 pr-2">{fieldLabel(k)}</td>
                  <td className="break-words">{valueText(k, after[k])}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {createdKeys.length > CREATED_LIMIT && <p className="mt-1 text-xs text-slate-500">{t("audit.detail.createdMore", { count: createdKeys.length - CREATED_LIMIT })}</p>}
        </div>
      )}
      {after && !created && (
        <div>
          <p className="mb-1 text-xs font-medium text-slate-600">{t("audit.detail.changes")}</p>
          {changed.length === 0 ? <p className="text-xs text-slate-500">{t("audit.detail.noChange")}</p> : (
            <table className="w-full table-fixed text-left text-xs">
              <thead><tr className="text-slate-400"><th className="w-1/4">{t("audit.detail.field")}</th><th>{t("audit.detail.before")}</th><th>{t("audit.detail.after")}</th></tr></thead>
              <tbody>
                {changed.map((k) => (
                  <tr key={k} className="border-t border-slate-100">
                    <td className="break-words py-1.5 pr-2">{fieldLabel(k)}</td>
                    <td className="break-words pr-2 text-slate-500">{valueText(k, before?.[k])}</td>
                    <td className="break-words">{valueText(k, after[k])}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
      <details>
        <summary className="cursor-pointer text-xs text-slate-500">{t("audit.detail.technical")}</summary>
        <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-slate-50 p-3 text-xs">{JSON.stringify({ id: event.id, correlation_id: event.correlation_id, entity_id: event.entity_id, host_id: event.host_id, ...event.details }, null, 2)}</pre>
      </details>
    </div>
  );
}
