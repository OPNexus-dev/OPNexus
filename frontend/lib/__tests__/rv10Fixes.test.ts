import { describe, expect, it } from "vitest";
import { translateServerText } from "../i18n";
import { validationText } from "../validationText";
import en from "../i18n/en.json";
import de from "../i18n/de.json";

const value = (msg: string) => [{ loc: ["body", "x"], msg: `Value error, ${msg}`, type: "value_error" }];

describe("RV10 B1: the IPsec network sentences read in English and in German", () => {
  const cases: Array<[string, string]> = [
    ["Lokales Netz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.0/24 (mehrere mit Komma getrennt)", "Local network: Please enter an IP address or a network, e.g. 192.0.2.0/24 (several separated by commas)"],
    ["Remote-Netz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.0/24 (mehrere mit Komma getrennt)", "Remote network: Please enter an IP address or a network, e.g. 192.0.2.0/24 (several separated by commas)"],
  ];
  for (const [german, english] of cases) {
    it(german.slice(0, 30), () => {
      expect(translateServerText("en", german)).toBe(english);
      expect(validationText("en", value(german))).toBe(english);
      expect(validationText("de", value(german))).toBe(german);
    });
  }
});

// RV10 UX-1: a validation sentence starts with the words of the field's visible label (the label without a hint such as "(CIDR)" or "(optional)").
describe("RV10 UX-1: the sentences use the visible labels of the fields", () => {
  const strip = (label: string) => label.replace(/\s*\((?:CIDR|optional|\{state\})\)\s*$/, "").replace(/\s*\(optional\)\s*$/, "");
  const labels: Array<[string, (cat: typeof en) => string]> = [
    ["Tunnel network", (c) => c.ovpn.tunnelNetwork], ["Allowed IPs", (c) => c.wg.allowedIps], ["Server public key", (c) => c.wg.serverPublicKey],
    ["Peer public key", (c) => c.wg.peerPublicKey], ["Server private key", (c) => c.wg.serverPrivateKey], ["Peer PSK", (c) => c.wg.peerPsk],
    ["Endpoint address", (c) => c.wg.endpointAddress], ["MTU", (c) => c.wg.mtu], ["Local address", (c) => c.ipsec.localAddress],
    ["Remote address", (c) => c.ipsec.remoteAddress], ["Local network", (c) => c.ipsec.localNetwork], ["Remote network", (c) => c.ipsec.remoteNetwork],
    ["Source port", (c) => c.nat.sourcePortOptional], ["Destination port", (c) => c.nat.destinationPortOptional],
  ];
  const sentences: Array<[string, string]> = [
    ["Tunnelnetz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.1/24 (mehrere mit Komma getrennt)", "Tunnel network"],
    ["Allowed-IPs: Bitte IP-Adressen oder Netze eintragen, z. B. 192.0.2.2/32 (mehrere mit Komma getrennt)", "Allowed IPs"],
    ["Server-Public-Key: Das ist kein gültiger WireGuard-Schlüssel (Base64, 44 Zeichen)", "Server public key"],
    ["Peer-Public-Key: Das ist kein gültiger WireGuard-Schlüssel (Base64, 44 Zeichen)", "Peer public key"],
    ["Server-Privatschlüssel: Das ist kein gültiger WireGuard-Schlüssel (Base64, 44 Zeichen)", "Server private key"],
    ["Peer-PSK: Das ist kein gültiger WireGuard-Schlüssel (Base64, 44 Zeichen)", "Peer PSK"],
    ["Endpoint-Adresse: Bitte eine IP-Adresse oder einen Hostnamen eintragen", "Endpoint address"],
    ["MTU: Bitte eine ganze Zahl zwischen 68 und 65535 eintragen oder das Feld leer lassen", "MTU"],
    ["Lokale Adresse: Bitte eine IP-Adresse oder einen Hostnamen eintragen", "Local address"],
    ["Remote-Adresse: Bitte eine IP-Adresse oder einen Hostnamen eintragen", "Remote address"],
    ["Lokales Netz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.0/24 (mehrere mit Komma getrennt)", "Local network"],
    ["Remote-Netz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.0/24 (mehrere mit Komma getrennt)", "Remote network"],
    ["Quellport: Bitte eine Portnummer (1-65535), einen Bereich wie 8000-8100 oder einen Alias-Namen eintragen", "Source port"],
    ["Zielport: Bitte eine Portnummer (1-65535), einen Bereich wie 8000-8100 oder einen Alias-Namen eintragen", "Destination port"],
  ];
  for (const [german, key] of sentences) {
    it(`${key}: DE and EN sentence start with the label of the dialog`, () => {
      const getLabel = labels.find(([k]) => k === key)![1];
      const english = translateServerText("en", german);
      expect(english.startsWith(`${strip(getLabel(en))}:`)).toBe(true);
      expect(german.startsWith(`${strip(getLabel(de as typeof en))}:`)).toBe(true);
    });
  }
  it("the field names of the 'required' texts use the same words (WireGuard tunnel network)", () => {
    expect(en.validation.fields.server_tunnel_address).toBe("Tunnel network");
    expect(de.validation.fields.server_tunnel_address).toBe("Tunnelnetz");
    expect(strip(en.ovpn.tunnelNetwork)).toBe(en.validation.fields.server_tunnel_address);
    expect(strip(de.ovpn.tunnelNetwork)).toBe(de.validation.fields.server_tunnel_address);
  });
});

// RV10 UX-2: the lock text of Back up now names a right that reads like the action.
describe("RV10 UX-2: the right behind Back up now is called by what it allows", () => {
  it("says backing up and preparing restores in EN and DE", () => {
    expect(en.accessRoles.perm.hosts.prepare).toMatch(/back up/i);
    expect(en.accessRoles.perm.hosts.prepare).toMatch(/restore/i);
    expect(de.accessRoles.perm.hosts.prepare).toMatch(/sichern/);
    expect(de.accessRoles.perm.hosts.prepare).toMatch(/Wiederherstellung/);
  });
});
