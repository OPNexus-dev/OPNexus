import { describe, expect, it } from "vitest";
import { natFieldLabel } from "@/lib/natReview";
import { VPN_REVIEW_FIELDS, vpnFieldKey, vpnFieldLabel, type VpnKind } from "@/lib/vpnReviewLabels";
import { fixFieldLabel, pathDisplay, pathField, valueLines } from "@/lib/baselines";
import { flagText, reviewValue } from "@/lib/reviewValue";
import { optionText } from "@/lib/networkPreview";
import { translate, type TranslationParams } from "@/lib/i18n";
import en from "../i18n/en.json";
import de from "../i18n/de.json";

const EN = "en" as const;
const DE = "de" as const;
const tEn = (key: string, params?: TranslationParams) => translate(EN, key, params);
const tDe = (key: string, params?: TranslationParams) => translate(DE, key, params);
const wordsOf = (t: (key: string) => string) => ({ word: (name: string) => { const key = `baselines.sections.pathWord.${name}`; const text = t(key); return text === key ? null : text; } });

describe("RV17c B1: the review of an outbound NAT names its fields in words", () => {
  it("the translation target and port read like the form, not like the draft's keys", () => {
    expect(natFieldLabel(tEn, "target", true)).toBe("Translation target");
    expect(natFieldLabel(tEn, "target_port", true)).toBe("Translated port");
    expect(natFieldLabel(tEn, "source_not", true)).toBe("Source inverted");
    expect(natFieldLabel(tEn, "destination_not", true)).toBe("Destination inverted");
    expect(natFieldLabel(tDe, "target", true)).toBe("Übersetzungsziel");
    expect(natFieldLabel(tDe, "target_port", true)).toBe("Übersetzter Port");
    expect(natFieldLabel(tDe, "source_not", true)).toBe("Quelle invertiert");
  });
  it("a port forward keeps its own words for the same field (the traffic is redirected there, not translated)", () => {
    expect(natFieldLabel(tEn, "target")).toBe("Redirect to address");
  });
});

describe("RV17c B2: one label catalog per VPN kind", () => {
  const kinds = Object.keys(VPN_REVIEW_FIELDS) as VpnKind[];
  it("every field of every kind has a text in both languages that is not the raw key", () => {
    for (const kind of kinds) {
      for (const field of VPN_REVIEW_FIELDS[kind]) {
        const key = vpnFieldKey(kind, field)!;
        expect(key, `${kind} ${field}`).toBeTruthy();
        for (const t of [tEn, tDe]) {
          const text = vpnFieldLabel(t, kind, field);
          expect(text, `${kind} ${field}`).not.toBe(field);
          expect(text).not.toMatch(/^[a-z]+\.[A-Za-z_]+$/);          // no "section.key" left
        }
      }
    }
  });
  it("names the fields the way the forms do", () => {
    expect(vpnFieldLabel(tEn, "wireguard", "server.tunneladdress")).toBe("Tunnel network (CIDR)");
    expect(vpnFieldLabel(tEn, "wireguard", "peer.keepalive")).toBe("Keepalive in seconds");
    expect(vpnFieldLabel(tDe, "wireguard", "peer.keepalive")).toBe("Keepalive in Sekunden");
    expect(vpnFieldLabel(tEn, "ipsec", "connection.enabled")).toBe("Tunnel active");
    expect(vpnFieldLabel(tEn, "ipsec", "child.local_ts")).toBe("Local network (CIDR)");
    expect(vpnFieldLabel(tDe, "ipsec", "child.remote_ts")).toBe("Remote-Netz (CIDR)");
    expect(vpnFieldLabel(tEn, "ipsec", "psk.keyType")).toBe("Pre-shared key: type");
    expect(vpnFieldLabel(tEn, "openvpn", "instance.server")).toBe("Tunnel network (CIDR)");
    expect(vpnFieldLabel(tDe, "openvpn", "instance.cert")).toBe("Zertifikat");
  });
  it("the backend's labels of the secrets map to their field (the value is masked on the server and never reaches the label)", () => {
    expect(vpnFieldLabel(tEn, "wireguard", "Server-Privatschlüssel")).toBe("Server private key");
    expect(vpnFieldLabel(tEn, "wireguard", "Peer-PSK")).toBe("Peer PSK");
    expect(vpnFieldLabel(tEn, "ipsec", "Pre-Shared-Key")).toBe("Pre-shared key");
    expect(vpnFieldLabel(tEn, "openvpn", "Static-Key")).toBe("Static key");
  });
  it("an unknown field falls back to what the caller makes of it, by default the raw key", () => {
    expect(vpnFieldLabel(tEn, "wireguard", "server.somethingnew")).toBe("server.somethingnew");
    expect(vpnFieldLabel(tEn, "wireguard", "server.somethingnew", (f) => `<${f}>`)).toBe("<server.somethingnew>");
    expect(vpnFieldLabel(tEn, "ipsec", "server.tunneladdress")).toBe("server.tunneladdress");          // a field of another kind is not guessed
  });
  it("the switches in those tables still read Yes/No", () => {
    expect(reviewValue(tEn, "server.disableroutes", "0")).toBe("No");
    expect(reviewValue(tEn, "connection.enabled", "1")).toBe("Yes");
    expect(reviewValue(tEn, "psk.keyType", "PSK")).toBe("PSK");
  });
});

describe("RV17c B3: the baseline deviation table and the fix dialog", () => {
  it("a switch in a value reads Yes/No, a number or a text never changes", () => {
    expect(flagText(tEn, "disabled", "1")).toBe("Yes");
    expect(flagText(tDe, "disabled", "0")).toBe("Nein");
    expect(flagText(tEn, "destination_port", "1")).toBeNull();
    expect(flagText(tEn, "descr", "0")).toBeNull();
    expect(valueLines({ disabled: "1", descr: "web", log: 0, destination_port: "443" }, 0, (k, v) => flagText(tEn, k, v))).toEqual(["disabled: Yes", "descr: web", "log: No", "destination_port: 443"]);
    expect(valueLines({ disabled: "1" })).toEqual(["disabled: 1"]);          // without the helper the lines are as before
  });
  it("the field a path ends in", () => {
    expect(pathField("nat/rule[abc]/disabled")).toBe("disabled");
    expect(pathField("filter/rule[abc]")).toBe("");
    expect(pathField("system/hostname")).toBe("hostname");
  });
  it("the names of the fields of the fix preview come in the words of the page", () => {
    expect(fixFieldLabel("destination_port", wordsOf(tDe))).toBe("Zielport");
    expect(fixFieldLabel("destination_port", wordsOf(tEn))).toBe("destination port");
    expect(fixFieldLabel("disabled", wordsOf(tDe))).toBe("Deaktiviert");
    expect(fixFieldLabel("source.network", wordsOf(tDe))).toBe("Quelle \u203a Netz");
    expect(fixFieldLabel("something_new", wordsOf(tDe))).toBe("something_new");
  });
  it("the path of a deviation names the field in German too", () => {
    expect(pathDisplay("filter/rule[abc]/destination_port", "web", wordsOf(tDe)).text).toBe("Filter \u203a Regel \u201cweb\u201d \u203a Zielport");
  });
});

describe("RV17a F-5: texts that were English in the German interface", () => {
  it("the record types of a DNS entry and the roles of a Kea HA peer", () => {
    expect(optionText(tDe, "rr", { value: "A", label: "A (IPv4 address)" })).toBe("A (IPv4-Adresse)");
    expect(optionText(tDe, "rr", { value: "AAAA", label: "AAAA (IPv6 address)" })).toBe("AAAA (IPv6-Adresse)");
    expect(optionText(tDe, "rr", { value: "MX", label: "MX (mail server)" })).toBe("MX (Mailserver)");
    expect(optionText(tDe, "rr", { value: "TXT", label: "TXT (text)" })).toBe("TXT (Text)");
    expect(optionText(tEn, "rr", { value: "MX", label: "x" })).toBe("MX (mail server)");
    expect(optionText(tDe, "rr", { value: "SRV", label: "SRV (service)" })).toBe("SRV (service)");
    expect(optionText(tDe, "zone", { value: "", label: "" })).toBe("");
    expect(tDe("network.dhcp.keaHa.role.primary")).toBe("primär");
    expect(tDe("network.dhcp.keaHa.role.standby")).toBe("Standby");
  });
});

describe("RV17c B6/U2/O2 and RV17a F-7: the new texts exist and are true", () => {
  it("a removal that waits for confirmation says nothing about a password", () => {
    for (const t of [tEn, tDe]) {
      expect(t("accounts.rollout.pendingHintAccountRemoval")).not.toMatch(/password|Passwort|sign in|anmelden/i);
    }
  });
  it("the delete question for a draft does not talk about target hosts, for rules, NAT and aliases", () => {
    for (const cat of [en, de]) {
      for (const text of [cat.rules.deleteConfirmDraft, cat.aliases.deleteConfirmDraft]) expect(text).not.toMatch(/target hosts|Ziel-Hosts/);
    }
    expect(en.rules.deleteConfirmDraft).toBe(en.wg.deleteConfirmDraft);
  });
  it("a rule that is already in sync gets a calm badge", () => {
    expect(tEn("rules.bulk.inSync")).toBe("Up to date");
    expect(tDe("rules.bulk.inSync")).toBe("Aktuell");
  });
  it("a deleted entry in the sync dialog is 'to be removed', not 'waiting'", () => {
    expect(tEn("hasync.pending.toRemove")).toBe("to be removed");
    expect(tDe("hasync.pending.toRemove")).toBe("wird entfernt");
  });
});
