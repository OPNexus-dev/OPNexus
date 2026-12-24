"use client";

import { ReactNode, useCallback, useRef, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";
import { isRisksNotAcknowledged, risksOf } from "@/lib/fwAccounts";

export type RiskRun<T> = { ok: true; value: T } | { ok: false };

interface Asking { codes: string[]; host: string; name: string }

// What a risk text may name. A call that has no preview of its own (taking an account off a firewall, a random password) learns the risk codes only from the server's
// refusal, which carries no parameters: the host and the name are known here, the rest is left out of the sentence rather than shown as a bare placeholder.
const BLANK = { count: 0, keys: 0, privs: "", priv: "", lost: "", group: "", networks: "", receivers: "", receiver: "", source: "", limit: 0, unreadable: 0 };

/**
 * For a call that must have its risks confirmed one by one but has no preview that lists them (taking an account off a firewall, giving it a random password):
 * run it with no risks confirmed; when the server refuses and names the risks, show them with one checkbox each and run it again with the codes the person ticked.
 * Returns `run(call, ctx)` (resolves to `{ ok: true, value }`, or `{ ok: false }` when the person backed out) and the `dialog` to render.
 */
export function useRiskAck() {
  const { t } = useLanguage();
  const [asking, setAsking] = useState<Asking | null>(null);
  const [ticked, setTicked] = useState<string[]>([]);
  const resolver = useRef<((codes: string[] | null) => void) | null>(null);

  const ask = useCallback((a: Asking) => new Promise<string[] | null>((resolve) => { resolver.current = resolve; setTicked([]); setAsking(a); }), []);
  const close = (codes: string[] | null) => { resolver.current?.(codes); resolver.current = null; setAsking(null); };

  const run = useCallback(async <T,>(call: (acknowledged: string[]) => Promise<T>, ctx: { host: string; name: string }): Promise<RiskRun<T>> => {
    try {
      return { ok: true, value: await call([]) };
    } catch (e) {
      if (!isRisksNotAcknowledged(e)) throw e;
      const codes = risksOf(e);
      if (codes.length === 0) throw e;
      const answer = await ask({ codes, ...ctx });
      if (!answer) return { ok: false };
      return { ok: true, value: await call(answer) };
    }
  }, [ask]);

  const dialog: ReactNode = asking && (
    <Modal title={t("accounts.risks.title")} onClose={() => close(null)} confirmDiscard={false}>
      <p className="mb-3 text-sm text-slate-600">{t("accounts.risks.intro")}</p>
      <ul className="space-y-2">
        {asking.codes.map((code) => {
          const key = `network.risks.${code}`;
          const text = t(key, { ...BLANK, host: asking.host, name: asking.name });
          return (
            <li key={code}>
              <label className="flex items-start gap-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
                <input type="checkbox" className="mt-1" checked={ticked.includes(code)} onChange={() => setTicked((c) => (c.includes(code) ? c.filter((x) => x !== code) : [...c, code]))} />
                <span>{text === key ? code : text}</span>
              </label>
            </li>
          );
        })}
      </ul>
      <div className="mt-4 flex justify-end gap-2">
        <Button variant="ghost" onClick={() => close(null)}>{t("common.cancel")}</Button>
        <Button variant="danger" disabled={ticked.length !== asking.codes.length} onClick={() => close(ticked)}>{t("accounts.risks.go")}</Button>
      </div>
    </Modal>
  );

  return { run, dialog };
}
