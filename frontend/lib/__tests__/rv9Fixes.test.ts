import { describe, expect, it } from "vitest";
import { validationText } from "../validationText";
import { translate as say, translateServerText } from "../i18n";
import { pathDisplay } from "../baselines";
import en from "../i18n/en.json";
import de from "../i18n/de.json";

const value = (msg: string) => [{ loc: ["body", "x"], msg: `Value error, ${msg}`, type: "value_error" }];

describe("RV9 B1: the server's own format sentences read in English and in German", () => {
  const cases: Array<[string, string]> = [
    ["Tunnelnetz: Bitte eine IP-Adresse oder ein Netz eintragen, z. B. 192.0.2.1/24 (mehrere mit Komma getrennt)", "Tunnel network: Please enter an IP address or a network, e.g. 192.0.2.1/24 (several separated by commas)"],
    ["MTU: Bitte eine ganze Zahl zwischen 68 und 65535 eintragen oder das Feld leer lassen", "MTU: Please enter a whole number between 68 and 65535, or leave the field empty"],
    ["Server-Public-Key: Das ist kein gültiger WireGuard-Schlüssel (Base64, 44 Zeichen)", "Server public key: This is not a valid WireGuard key (Base64, 44 characters)"],
    ["Lokale Adresse: Bitte eine IP-Adresse oder einen Hostnamen eintragen", "Local address: Please enter an IP address or a host name"],
    ["Quelle: Erlaubt sind any, ein Alias- oder Schnittstellenname, eine IP-Adresse oder ein Netz wie 192.0.2.0/24", "Source: Allowed are any, an alias or interface name, an IP address or a network like 192.0.2.0/24"],
    ["Zielport: Bitte eine Portnummer (1-65535), einen Bereich wie 8000-8100 oder einen Alias-Namen eintragen", "Destination port: Please enter a port number (1-65535), a range like 8000-8100 or an alias name"],
    ["Inhalt, Zeile 2 (999.999.1.1): Kein gültiger Eintrag (IP-Adresse, Netz wie 192.0.2.0/24 oder Hostname)", "Content, line 2 (999.999.1.1): Not a valid entry (IP address, network like 192.0.2.0/24 or host name)"],
    ["Inhalt, Zeile 1 (80x): Kein gültiger Port-Eintrag (Portnummer 1-65535, Bereich wie 8000-8100 oder Alias-Name)", "Content, line 1 (80x): Not a valid port entry (port number 1-65535, range like 8000-8100 or alias name)"],
    ["Benutzername: Erlaubt sind Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich (1 bis 32 Zeichen)", "Username: Letters, digits, dot, hyphen and underscore are allowed (1 to 32 characters)"],
  ];
  for (const [german, english] of cases) {
    it(german.slice(0, 40), () => {
      expect(translateServerText("en", german)).toBe(english);
      expect(validationText("en", value(german))).toBe(english);
      expect(validationText("de", value(german))).toBe(german);
    });
  }
});

describe("RV9 B4: a lock text names the right", () => {
  const texts = (cat: typeof en) => [
    cat.hostDetail.lockBackup, cat.hostDetail.lockRestore,
    cat.baselines.lock.baseline, cat.baselines.lock.compare, cat.baselines.lock.restore, cat.baselines.lock.dns,
  ];
  it("every one carries the {name} of the right and none says 'this right'", () => {
    for (const cat of [en, de] as Array<typeof en>) {
      for (const text of texts(cat)) {
        expect(text).toContain("{name}");
        expect(text).not.toMatch(/this right|dieses Recht/);
      }
    }
  });
  it("renders with the label of the roles page", () => {
    expect(say("en", "baselines.lock.compare", { name: "Set and end baselines" })).toBe("Comparing now needs the right “Set and end baselines”. Ask a person with administrator rights.");
    expect(say("de", "hostDetail.lockBackup", { name: "X" })).toContain("„X“");
  });
});

describe("RV9 UX-5: one word for restoring in the touched German texts", () => {
  it("the baseline page says Wiederherstellen, not Zurückspielen", () => {
    expect(de.baselines.action.restore).toBe("Wiederherstellen");
    expect(JSON.stringify(de.baselines)).not.toMatch(/[Zz]urückspiel/);
  });
});

describe("RV9 B3: a changed item with a name keeps its label in the path", () => {
  it("shows the rule name of a port forward", () => {
    expect(pathDisplay("nat/rule/target", "RV9 port forward", {}, 1).text).toBe("nat › rule “RV9 port forward” › target");
    expect(pathDisplay("nat/rule/target", "RV9 port forward", { quotes: ["„", "“"], word: (n) => ({ nat: "NAT", rule: "Regel", target: "Ziel" } as Record<string, string>)[n] ?? null }, 1).text).toBe("NAT › Regel „RV9 port forward“ › Ziel");
    expect(pathDisplay("nat/rule/target", "RV9 port forward").text).toBe("nat › rule › target");      // an answer of an older server (no label_at)
  });
});
