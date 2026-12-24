"use client";

// 1.45 K2: the assistant "Set up HA" on the Kea HA card. It does what LIVE-K0 found to be the safe order, in steps the person confirms one by one:
//   1. check both nodes (read only) and propose the two peers from the real host names of the firewalls (not the names OPNexus knows them by),
//   2. SAVE the peers and the switch "HA on" as ONE batch with `defer_apply` (preview, acknowledgement and approval like every batch; Kea is not touched),
//   3. copy the configuration to the partner (the K3 sync dialog: it restarts Kea on the partner),
//   4. APPLY on this node (`POST .../batches/<id>/apply`): this is the only moment DHCP of this node stops, about 25 s instead of about a minute,
//   5. show the HA checks (H6) and the state of the pair (K4).
// The assistant writes nothing itself: every write is the batch dialog, the sync dialog or the apply call of the server, which judges everything again.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import type { KeaHaNode } from "@/lib/dhcp";
import { blockText, type HaSyncPreview } from "@/lib/haSync";
import { DEFAULT_PEER_PORT, SetupCheck, SetupNode, SetupPeer, heldPeers, peerUrlValid, proposePeers, resolveAddresses, setupBlocked, setupChecks, setupItems } from "@/lib/keaHaSetup";
import type { BatchRequest } from "@/lib/networkBatch";
import { AlertTriangle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { DhcpKeaHaState } from "./DhcpKeaHaState";
import { SyncDialog } from "./HaSyncNow";
import { KeaHaFindingList } from "./KeaHaFindingList";
import { NetworkBatchModal } from "./NetworkBatchModal";

type Step = "check" | "save" | "copy" | "apply" | "done";

interface Loaded {
  nodes: [SetupNode, SetupNode];
  sync: HaSyncPreview | null;
  syncBlocks: HaSyncPreview["blocks"];
}

/** Reads one node: firmware, interfaces and the DHCP overview. A call that fails leaves its part `null` ("unknown"), it never counts as fine. */
async function readNode(host: { id: string; name: string; base_url: string }): Promise<SetupNode> {
  const [fw, net, dhcp, haNode] = await Promise.allSettled([api.getFirmwareInfo(host.id), api.getHostNetwork(host.id), api.getDhcpOverview(host.id, true), api.getKeaHa(host.id)]);
  const overview = dhcp.status === "fulfilled" ? dhcp.value : null;
  // the peers stored while HA is off (F-1) come with the HA card's own read; a read that failed leaves them unknown (null), never "none"
  const stored = haNode.status === "fulfilled" ? haNode.value?.kea_ha?.stored_peers : null;
  const network = net.status === "fulfilled" ? net.value : null;
  // The real host name: with an empty server name Kea uses it and the server's guard judges it (not the name OPNexus knows the firewall by). It is the "effective name"
  // while the field is empty; an own server name hides it, and a read that failed or came back empty leaves it unknown (null), never a guess.
  const haRead = overview?.kea_ha ?? (haNode.status === "fulfilled" && haNode.value?.status === "ok" ? haNode.value.kea_ha : null);
  const keaName = haRead && !haRead.explicit_name && haRead.this_server_name_effective ? haRead.this_server_name_effective : null;
  // The interfaces Kea serves and the own (non-CARP) address of each interface: the address of the peer is picked from them once both nodes are read (`resolveAddresses`;
  // a node on which Kea is not configured yet takes the interfaces of its partner). The address OPNexus talks to is NOT a fallback: on a firewall with a VLAN or CARP
  // network that is the management address (1.45 rc2, F-C).
  const served = overview ? overview.services.kea.interfaces ?? [] : null;
  const addrs: Record<string, string> = {};
  for (const i of network?.interfaces ?? []) {
    const own = i.addresses.find((a) => !a.vhid)?.address;
    if (own) addrs[i.identifier ?? i.device] = own.split("/")[0];
  }
  // The runtime part (Control Agent port) is read with the HA card's own call, also while HA is off (the overview leaves it out)
  const card = haNode.status === "fulfilled" && haNode.value?.status === "ok" ? haNode.value.kea_ha : null;
  const runtime = card ? Object.fromEntries(Object.entries({ ctrl_host: card.ctrl_host, ctrl_port: card.ctrl_port, ctrl_enabled: card.ctrl_enabled, kea_state: card.kea_state }).filter(([, v]) => v !== undefined)) : {};
  return {
    hostId: host.id,
    hostName: host.name,
    keaName,
    version: fw.status === "fulfilled" ? fw.value.product_version : null,
    interfaces: network ? network.interfaces.map((i) => i.identifier ?? i.device) : null,
    address: "",
    served,
    addrs,
    keaInstalled: overview?.services.kea.installed ?? null,
    dnsmasqDhcp: overview ? overview.services.dnsmasq.enabled : null,
    ha: overview?.kea_ha ? { ...overview.kea_ha, ...(stored === undefined ? {} : { stored_peers: stored }), ...runtime } : null,
  };
}

function Checklist({ checks, sync }: { checks: SetupCheck[]; sync: Loaded["syncBlocks"] }) {
  const { t } = useLanguage();
  return (
    <>
      <ul className="space-y-1 text-sm" data-testid="kea-setup-checks">
        {checks.map((c) => (
          <li key={c.id} data-testid={`kea-setup-check-${c.id}`}>
            <Badge tone={c.state === "ok" ? "success" : c.state === "fail" ? "danger" : c.id === "addresses" ? "warning" : "neutral"}>{t(`dhcp.kea.setup.state.${c.state}`)}</Badge>{" "}
            <span className="font-medium text-slate-800">{t(`dhcp.kea.setup.check.${c.id}.title`)}</span>
            {c.state === "fail" && <p className="pl-1 text-xs text-red-700">{t(`dhcp.kea.setup.check.${c.id}.fail${c.params.reason ? `.${c.params.reason}` : ""}`, c.params)}</p>}
            {c.state === "ok" && c.id === "existing" && c.params.reuse && <p className="pl-1 text-xs text-slate-600" data-testid="kea-setup-existing-reuse">{t("dhcp.kea.setup.check.existing.reuse", c.params)}</p>}
            {c.state === "ok" && c.id === "existing" && c.params.kept && <p className="pl-1 text-xs text-slate-600" data-testid="kea-setup-existing-kept">{t("dhcp.kea.setup.check.existing.kept", c.params)}</p>}
            {c.state === "ok" && c.id === "names" && c.params.differs && <p className="pl-1 text-xs text-slate-600" data-testid="kea-setup-names-differs">{t("dhcp.kea.setup.check.names.differs", c.params)}</p>}
            {c.state === "unknown" && c.params.reason && <p className="pl-1 text-xs text-slate-500">{t(`dhcp.kea.setup.check.${c.id}.unknown`, c.params)}</p>}
            {c.id === "sync" && c.state === "fail" && sync.map((b) => <p key={b.code} className="pl-1 text-xs text-red-700">{blockText(t, b)}</p>)}
          </li>
        ))}
      </ul>
      {checks.some((c) => c.state === "unknown" && !c.params.reason) && (
        <p className="pt-1 text-xs text-slate-500" data-testid="kea-setup-unknown-note">{t("dhcp.kea.setup.unknownText")}</p>
      )}
    </>
  );
}

/**
 * `resume`: the id of a batch of this firewall that was saved and not applied (the assistant was closed between "save" and "apply", or the card says "saved, not
 * applied"): the assistant opens at "copy to partner" with that batch instead of starting again.
 */
export function DhcpKeaHaSetup({ hostId, hostName, onClose, onDone, resume }: { hostId: string; hostName: string; onClose: () => void; onDone?: () => void; resume?: string | null }) {
  const { t, errorMessage } = useLanguage();
  const toast = useToast();
  const [step, setStep] = useState<Step>(resume ? "copy" : "check");
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [urls, setUrls] = useState<[string, string]>(["", ""]);
  const [batchId, setBatchId] = useState<string | null>(resume ?? null);
  const [saved, setSaved] = useState(!!resume);
  // The sync dialog also reports a copy that is NOT confirmed (Kea does not run on the partner, the rows did not arrive): that must not read as "copied" nor free the next step.
  const [copied, setCopied] = useState<"ok" | "unverified" | null>(null);
  const [ackUnverified, setAckUnverified] = useState(false);
  const [syncOpen, setSyncOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [applied, setApplied] = useState<"applied" | "unverified" | null>(null);
  const [after, setAfter] = useState<KeaHaNode | null>(null);

  // Read both nodes once when the assistant opens; a closed dialog drops the answer
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const hosts = await api.listHosts();
        const me = hosts.find((h) => h.id === hostId);
        const partners = me?.cluster_name ? hosts.filter((h) => h.cluster_name === me.cluster_name && h.id !== hostId && h.enabled) : [];
        if (!me || partners.length !== 1) {
          if (!cancelled) setError(t(me?.cluster_name ? "dhcp.kea.setup.partnerCount" : "dhcp.kea.setup.noCluster"));
          return;
        }
        const [a0, b0, sync] = await Promise.all([readNode(me), readNode(partners[0]), api.previewHaSync(hostId, "kea").catch(() => null)]);
        if (cancelled) return;
        const [a, b] = resolveAddresses([a0, b0]);
        const peers = proposePeers([a, b]);
        setUrls([peers[0].url, peers[1].url]);
        setLoaded({ nodes: [a, b], sync, syncBlocks: sync?.blocks ?? [] });
      } catch (e) {
        if (!cancelled) setError(errorMessage(e, "dhcp.kea.setup.loadFailed"));
      }
    })();
    return () => {
      cancelled = true;
    };
    // the language switch must not read the firewalls again
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hostId]);

  const peers: SetupPeer[] | null = useMemo(() => {
    if (!loaded) return null;
    const base = proposePeers(loaded.nodes);
    return [{ ...base[0], url: urls[0].trim() }, { ...base[1], url: urls[1].trim() }];
  }, [loaded, urls]);
  const checks = useMemo(() => (loaded && peers ? setupChecks(loaded.nodes, peers, loaded.sync) : []), [loaded, peers]);
  const urlsOk = !!peers && peers.every((p) => peerUrlValid(p.url)) && peers[0].url !== peers[1].url;
  const blocked = setupBlocked(checks);

  const request: BatchRequest | null = useMemo(
    () => (peers ? { items: setupItems(peers, false, loaded ? heldPeers(loaded.nodes[0].ha) ?? [] : []), label: t("dhcp.kea.setup.batchLabel"), defer_apply: true } : null),
    // the label follows the language only when the batch dialog opens
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [peers, loaded],
  );

  async function apply() {
    if (!batchId) return;
    setBusy(true);
    setError(null);
    try {
      const out = await api.applyNetworkBatch(hostId, batchId);
      setApplied(out.status);
      toast.show(t("dhcp.kea.setup.applied"), out.status === "applied" ? "success" : "info");
      onDone?.();
      setAfter(await api.getKeaHa(hostId).catch(() => null));
      setStep("done");
    } catch (e) {
      setError(errorMessage(e, "dhcp.kea.setup.applyFailed"));
    } finally {
      setBusy(false);
    }
  }

  // The batch dialog and the sync dialog replace the assistant while they are open
  if (step === "save" && request && loaded) {
    return (
      <NetworkBatchModal
        hostId={hostId}
        hostName={hostName}
        request={request}
        onDone={() => onDone?.()}
        onSaved={(r) => {
          setBatchId(r.batch_id);
          setSaved(true);
        }}
        onClose={() => setStep(saved ? "copy" : "check")}
      />
    );
  }
  if (step === "copy" && syncOpen) {
    return <SyncDialog hostId={hostId} hostName={hostName} onClose={() => setSyncOpen(false)} onDone={(r) => { setCopied(r?.verified ? "ok" : "unverified"); setAckUnverified(false); }} />;
  }

  const partner = loaded?.nodes[1];
  return (
    <Modal wide title={t("dhcp.kea.setup.title")} onClose={() => { if (!busy) onClose(); }}>
      <div className="max-h-[75vh] space-y-4 overflow-y-auto pr-1" data-testid="kea-setup">
        {error && <p role="alert" className="text-sm text-red-600" data-testid="kea-setup-error">{error}</p>}
        <ol className="flex flex-wrap gap-2 text-xs text-slate-500" data-testid="kea-setup-steps">
          {(["check", "save", "copy", "apply", "done"] as const).map((s, i) => (
            <li key={s} className={step === s ? "font-semibold text-slate-900" : ""}>{i + 1}. {t(`dhcp.kea.setup.step.${s}`)}</li>
          ))}
        </ol>

        {step === "check" && !loaded && !error && <p className="text-sm text-slate-500">{t("dhcp.kea.setup.loading")}</p>}
        {step === "check" && loaded && peers && (
          <div className="space-y-4">
            <p className="text-sm text-slate-700">{t("dhcp.kea.setup.intro", { host: hostName, partner: partner?.hostName ?? "" })}</p>
            <p className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="kea-setup-gap">
              <AlertTriangle size={16} aria-hidden className="mt-0.5 shrink-0" /> {t("dhcp.kea.setup.gapHint")}
            </p>
            <Checklist checks={checks} sync={loaded.syncBlocks} />
            <div className="space-y-2 rounded-lg border border-slate-200 p-3" data-testid="kea-setup-peers">
              <p className="text-sm font-medium text-slate-800">{t("dhcp.kea.setup.peers.title")}</p>
              <p className="text-xs text-slate-500">{t("dhcp.kea.setup.peers.hint", { port: String(DEFAULT_PEER_PORT) })}</p>
              {peers.map((p, i) => (
                <FieldGroup key={i} label={`${p.name} (${t(`network.dhcp.keaHa.role.${p.role}`)})`}>
                  <Input value={urls[i]} onChange={(e) => setUrls(i === 0 ? [e.target.value, urls[1]] : [urls[0], e.target.value])} autoComplete="off" data-testid={`kea-setup-url-${i}`} />
                </FieldGroup>
              ))}
              {!urlsOk && <p className="text-xs text-red-700" data-testid="kea-setup-url-invalid">{t("dhcp.kea.setup.peers.urlInvalid")}</p>}
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="button" onClick={() => setStep("save")} disabled={blocked || !urlsOk} data-testid="kea-setup-save">{t("dhcp.kea.setup.toSave")}</Button>
            </div>
          </div>
        )}

        {step === "copy" && (
          <div className="space-y-3" data-testid="kea-setup-copy">
            <p className="text-sm text-slate-700">{t("dhcp.kea.setup.saved")}</p>
            <p className="text-sm text-slate-700">{t("dhcp.kea.setup.copyText", { partner: partner?.hostName ?? "" })}</p>
            {copied === "ok" && <Badge tone="success">{t("dhcp.kea.setup.copied")}</Badge>}
            {copied === "unverified" && (
              <div className="space-y-2" data-testid="kea-setup-copy-unverified">
                <Badge tone="warning">{t("dhcp.kea.setup.copiedUnverified")}</Badge>
                <label className="flex items-start gap-2 text-sm text-amber-900">
                  <input type="checkbox" className="mt-1" checked={ackUnverified} onChange={(e) => setAckUnverified(e.target.checked)} data-testid="kea-setup-ack-unverified" />
                  <span>{t("dhcp.kea.setup.copiedUnverifiedAck", { host: hostName })}</span>
                </label>
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose}>{t("dhcp.kea.setup.later")}</Button>
              <Button type="button" variant={copied === "ok" ? "outline" : "primary"} onClick={() => setSyncOpen(true)} data-testid="kea-setup-copy-button">{t("hasync.button")}</Button>
              <Button type="button" onClick={() => setStep("apply")} disabled={copied === null || (copied === "unverified" && !ackUnverified)} data-testid="kea-setup-to-apply">{t("dhcp.kea.setup.toApply")}</Button>
            </div>
          </div>
        )}

        {step === "apply" && (
          <div className="space-y-3" data-testid="kea-setup-apply">
            <p className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
              <AlertTriangle size={16} aria-hidden className="mt-0.5 shrink-0" /> {t("dhcp.kea.setup.gapHint")}
            </p>
            <p className="text-sm text-slate-700">{t("dhcp.kea.setup.applyText", { host: hostName })}</p>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose} disabled={busy}>{t("dhcp.kea.setup.later")}</Button>
              <Button type="button" onClick={() => void apply()} loading={busy} data-testid="kea-setup-apply-button">{t("dhcp.kea.setup.applyButton")}</Button>
            </div>
          </div>
        )}

        {step === "done" && (
          <div className="space-y-3" data-testid="kea-setup-done">
            <Badge tone={applied === "applied" ? "success" : "warning"}>{t(applied === "applied" ? "dhcp.kea.setup.doneOk" : "dhcp.kea.setup.doneUnverified")}</Badge>
            <p className="text-sm font-medium text-slate-800">{t("dhcp.kea.setup.checksTitle")}</p>
            {after?.status === "ok" ? <KeaHaFindingList findings={after.findings} testId="kea-setup-ha-checks" /> : <p className="text-sm text-slate-600">{t("dhcp.kea.setup.checksUnavailable")}</p>}
            <DhcpKeaHaState hostId={hostId} />
            <div className="flex justify-end"><Button type="button" onClick={onClose}>{t("common.close")}</Button></div>
          </div>
        )}
      </div>
    </Modal>
  );
}

/**
 * The entry on the card. Three cases: HA is off and nothing is saved (the button "Set up HA"), a setup was saved and not applied (the button "Continue"), or
 * neither (nothing is shown here; `onOpenChange` still reports an assistant that is open). The assistant belongs to THIS component and not to the state of the
 * card: saving switches "HA on" in the configuration and the card reads it again, which must not close the assistant between "save" and "apply" (1.45 rc2, F-A).
 * The card therefore keeps this component mounted while the assistant is open (`onOpenChange`).
 */
export function DhcpKeaHaSetupButton({ hostId, hostName, onDone, haOn = false, savedBatch = null, onOpenChange }: {
  hostId: string; hostName: string; onDone?: () => void; haOn?: boolean; savedBatch?: string | null; onOpenChange?: (open: boolean) => void;
}) {
  const { t } = useLanguage();
  const [open, setOpen] = useState<"new" | "resume" | null>(null);
  // the batch the assistant works on is fixed while it is open: a reload of the card must not hand it another
  const [resume, setResume] = useState<string | null>(null);
  const show = (how: "new" | "resume") => {
    setResume(how === "resume" ? savedBatch : null);
    setOpen(how);
    onOpenChange?.(true);
  };
  const close = () => {
    setOpen(null);
    onOpenChange?.(false);
    onDone?.();
  };
  return (
    <>
      {open === null && savedBatch && (
        <div className="px-5 py-3" data-testid="kea-setup-entry">
          <Button type="button" variant="outline" onClick={() => show("resume")} data-testid="kea-setup-resume">{t("dhcp.kea.setup.resume")}</Button>
          <p className="pt-1 text-xs text-slate-500">{t("dhcp.kea.setup.resumeHint")}</p>
        </div>
      )}
      {open === null && !savedBatch && !haOn && (
        <div className="px-5 py-3" data-testid="kea-setup-entry">
          <Button type="button" variant="outline" onClick={() => show("new")}>{t("dhcp.kea.setup.button")}</Button>
        </div>
      )}
      {open && <DhcpKeaHaSetup hostId={hostId} hostName={hostName} resume={resume} onClose={close} onDone={onDone} />}
    </>
  );
}
