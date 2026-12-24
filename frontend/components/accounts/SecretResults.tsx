"use client";

import QRCode from "qrcode";
import { useEffect, useState } from "react";
import { useLanguage } from "@/components/LanguageProvider";
import { SecretRevealDialog } from "@/components/accounts/SecretRevealDialog";
import { FwApiKeyResult, FwOtpResult, apiKeyFileName, apiKeyFileText, groupSeed } from "@/lib/fwSecrets";

/** The new second-factor seed, once: a QR code for the authenticator app and the seed as text. The QR code is made in the browser from the `otpauth://` URI; nothing is sent anywhere. */
export function OtpReveal({ account, result, onClose }: { account: string; result: FwOtpResult; onClose: () => void }) {
  const { t } = useLanguage();
  const [qr, setQr] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    QRCode.toDataURL(result.uri, { margin: 1, width: 200 }).then((url) => { if (live) setQr(url); }).catch(() => { if (live) setQr(null); });
    return () => { live = false; };
  }, [result.uri]);
  const failed = result.hosts.filter((h) => h.status === "failed");
  const uncertain = result.hosts.filter((h) => h.status === "uncertain");
  const extra = (
    <div className="mb-4 space-y-3">
      {qr && (
        // eslint-disable-next-line @next/next/no-img-element -- a data: URL made in this browser; there is nothing to optimise or to cache
        <img src={qr} alt={t("accounts.secrets.otp.qrAlt", { name: account })} width={200} height={200} className="mx-auto rounded-lg border border-slate-200" />
      )}
      <p className="text-sm text-slate-700">{t("accounts.secrets.otp.scan")}</p>
      <ul className="space-y-1 text-sm">
        {result.hosts.map((h) => <li key={h.host_id}>{h.host_name}: {h.status === "ok" ? t("accounts.secrets.hostOk") : h.status === "uncertain" ? t("accounts.secrets.hostUncertain") : t(`accounts.secrets.hostFailed.${h.reason ?? "refused"}`)}</li>)}
      </ul>
      {uncertain.length > 0 && <p role="alert" className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t("accounts.secrets.otp.someUncertain", { count: uncertain.length })}</p>}
      {failed.length > 0 && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{t("accounts.secrets.otp.someFailed", { count: failed.length })}</p>}
    </div>
  );
  return (
    <SecretRevealDialog
      title={t("accounts.secrets.otp.revealTitle", { name: account })}
      warning={t("accounts.secrets.otp.revealWarning")}
      extra={extra}
      items={[{ label: t("accounts.secrets.otp.seed"), value: result.seed, shown: groupSeed(result.seed) }, { label: t("accounts.secrets.otp.uri"), value: result.uri }]}
      onClose={onClose}
    />
  );
}

/** The new API key and its secret, once. The secret cannot be read again from the firewall or from OPNexus. */
export function ApiKeyReveal({ account, result, onClose }: { account: string; result: FwApiKeyResult; onClose: () => void }) {
  const { t } = useLanguage();
  return (
    <SecretRevealDialog
      title={t("accounts.secrets.api_key.revealTitle", { name: account, host: result.host_name })}
      warning={t("accounts.secrets.api_key.revealWarning")}
      items={[{ label: t("accounts.secrets.api_key.key"), value: result.key }, { label: t("accounts.secrets.api_key.secret"), value: result.secret }]}
      download={{ filename: apiKeyFileName(result.host_name, account), text: apiKeyFileText(result.key, result.secret) }}
      onClose={onClose}
    />
  );
}
