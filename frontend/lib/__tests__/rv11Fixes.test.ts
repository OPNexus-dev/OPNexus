import { describe, expect, it } from "vitest";
import { translateServerText } from "../i18n";
import { validationText } from "../validationText";
import en from "../i18n/en.json";
import de from "../i18n/de.json";

const value = (msg: string) => [{ loc: ["body", "x"], msg: `Value error, ${msg}`, type: "value_error" }];

// RV11 (RV10-B1/B2/U1): the WireGuard sentences for keepalive, DNS, ports and names start with the visible label of their field.
describe("RV11: WireGuard sentences name their field, in English and in German", () => {
  const strip = (label: string) => label.replace(/\s*\((?:optional|nötig[^)]*|required[^)]*)\)\s*$/, "");
  const sentences: Array<[string, string, (c: typeof en) => string]> = [
    ["Keepalive in Sekunden: Bitte eine ganze Zahl zwischen 0 und 65535 eintragen oder das Feld leer lassen", "Keepalive in seconds: Please enter a whole number between 0 and 65535, or leave the field empty", (c) => c.wg.keepalive],
    ["DNS: Bitte eine oder mehrere IP-Adressen eintragen, z. B. 192.0.2.53 (mehrere mit Komma oder Leerzeichen getrennt)", "DNS: Please enter one or more IP addresses, e.g. 192.0.2.53 (several separated by commas or spaces)", (c) => c.wg.dns],
    ["Listen-Port: Bitte eine Portnummer zwischen 1 und 65535 eintragen", "Listen port: Please enter a port number between 1 and 65535", (c) => c.wg.listenPort],
    ["Endpoint-Port: Bitte eine Portnummer zwischen 1 und 65535 eintragen oder das Feld leer lassen", "Endpoint port: Please enter a port number between 1 and 65535, or leave the field empty", (c) => c.wg.endpointPort],
    ["Interface-Name: Nur alphanumerische Zeichen, Punkt, Bindestrich und Unterstrich, 1-64 Zeichen", "Interface name: Only alphanumeric characters, dot, hyphen and underscore, 1–64 characters", (c) => c.wg.interfaceName],
    ["Peer-Name: Nur alphanumerische Zeichen, Punkt, Bindestrich und Unterstrich, 1-64 Zeichen", "Peer name: Only alphanumeric characters, dot, hyphen and underscore, 1–64 characters", (c) => c.wg.peerName],
  ];
  for (const [german, english, label] of sentences) {
    it(german.slice(0, 24), () => {
      expect(translateServerText("en", german)).toBe(english);
      expect(validationText("en", value(german))).toBe(english);
      expect(validationText("de", value(german))).toBe(german);
      expect(english.startsWith(`${strip(label(en))}:`)).toBe(true);
      expect(german.startsWith(`${strip(label(de as typeof en))}:`)).toBe(true);
    });
  }
  it("no two of the sentences are alike", () => {
    expect(new Set(sentences.map(([g]) => g)).size).toBe(sentences.length);
    expect(new Set(sentences.map(([, e]) => e)).size).toBe(sentences.length);
  });
});

describe("RV11: German wording", () => {
  it("the IPsec remote network reads Remote-Netz in the label and in the sentence, like Remote-Adresse", () => {
    expect(de.ipsec.remoteNetwork).toBe("Remote-Netz (CIDR)");
    expect(de.validation.fields.remote_networks).toBe("Remote-Netz");
    const sentence = "Remote-Netz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.0/24 (mehrere mit Komma getrennt)";
    expect(sentence.startsWith(`${de.validation.fields.remote_networks}:`)).toBe(true);
    expect(translateServerText("en", sentence)).toMatch(/^Remote network: /);
  });
  it("the backups right says Wiederherstellen, as the rest of the backups and baselines pages", () => {
    expect(de.accessRoles.perm.backups.run).toBe("Sicherungen erstellen, vergleichen und wiederherstellen");
    expect(en.accessRoles.perm.backups.run).toBe("Create, compare and restore backups");
  });
  it("a VPN draft that was never rolled out has its own delete text that does not talk about target hosts", () => {
    for (const area of ["ipsec", "ovpn", "wg"] as const) {
      for (const cat of [en, de]) {
        const text = cat[area].deleteConfirmDraft;
        expect(text).toBeTruthy();
        expect(text).not.toMatch(/Ziel-Hosts|target hosts/);
        expect(text).not.toMatch(/reloaded|neu geladen/);
        expect(text).not.toBe(cat[area].deleteConfirm);
      }
    }
  });
});
