"use client";

// The step "ISC is off, go on" of the move assistant (1.45 H5 e). The button asks the server for the state of ISC right now (a fresh read, not the cache of five
// minutes) and says what still runs; it reads only, writes nothing and keeps nothing: every click asks again, and there is no stored "step done".
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { api } from "@/lib/api";
import type { MigrationIscState, MigrationTargetService } from "@/lib/dhcpMigration";
import { PowerOff } from "lucide-react";
import { useState } from "react";

export function MigrationIscStep({ hostId, target }: { hostId: string; target: MigrationTargetService }) {
  const { t, errorMessage } = useLanguage();
  const [busy, setBusy] = useState(false);
  const [state, setState] = useState<MigrationIscState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const service = t(`dhcp.migration.target.${target}`);

  async function check() {
    setBusy(true);
    setError(null);
    try {
      setState(await api.getMigrationIscState(hostId));
    } catch (e) {
      setState(null);
      setError(errorMessage(e, "dhcp.migration.iscState.failed"));
    } finally {
      setBusy(false);
    }
  }

  const where = state && state.interfaces.length > 0 ? state.interfaces.join(", ") : "";
  const key = state ? (state.state === "running" && !where ? "running_where_unknown" : state.state) : "";
  return (
    <Card className="mb-4 print:hidden" data-testid="migration-isc-step">
      <h2 className="border-b border-slate-200 px-5 py-3 text-sm font-semibold text-slate-700">{t("dhcp.migration.iscState.title")}</h2>
      <div className="space-y-2 px-5 py-3 text-sm text-slate-700">
        <p className="text-xs text-slate-500">{t("dhcp.migration.iscState.info", { service })}</p>
        <Button onClick={() => void check()} disabled={busy} data-testid="migration-isc-check"><PowerOff size={16} />{busy ? t("dhcp.migration.iscState.checking") : t("dhcp.migration.iscState.button")}</Button>
        {error && <p role="alert" className="text-red-600" data-testid="migration-isc-error">{error}</p>}
        {state && (
          <p role="status" className={state.state === "clear" ? "text-green-700" : state.state === "configured" ? "text-amber-700" : "text-red-700"} data-testid={`migration-isc-${state.state}`}>
            {t(`dhcp.migration.iscState.${key}`, { service, interfaces: where })}
          </p>
        )}
      </div>
    </Card>
  );
}
