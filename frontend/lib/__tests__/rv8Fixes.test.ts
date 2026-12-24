import { describe, expect, it } from "vitest";
import { isBlankSecret, missingKeysIpsec, missingKeysOpenvpn, missingKeysWireguard, withoutEmptySecrets } from "../vpnForm";
import { validationText, validationItemText } from "../validationText";
import en from "../i18n/en.json";
import de from "../i18n/de.json";

describe("RV7 B2: a secret of only blanks is no secret", () => {
  it("isBlankSecret: empty, blanks, missing", () => {
    for (const v of ["", " ", "   ", "\t\n ", null, undefined]) expect(isBlankSecret(v)).toBe(true);
    for (const v of ["k", " k ", "a b"]) expect(isBlankSecret(v)).toBe(false);
  });
  it("withoutEmptySecrets leaves a blank key out and sends a real key untouched (not trimmed)", () => {
    expect(withoutEmptySecrets({ n: 1, server_private_key: "   ", peer_psk_material: "\n" })).toEqual({ n: 1 });
    expect(withoutEmptySecrets({ server_private_key: " key= " })).toEqual({ server_private_key: " key= " });
    expect(withoutEmptySecrets({ pre_shared_key: "  " }, ["pre_shared_key"])).toEqual({});
  });
  it("names what blocks a roll-out", () => {
    expect(missingKeysWireguard({ server_private_key_set: false, peer_psk_enabled: true, peer_psk_set: false })).toEqual(["server_private_key", "peer_psk_material"]);
    expect(missingKeysWireguard({ server_private_key_set: true, peer_psk_enabled: false, peer_psk_set: false })).toEqual([]);
    expect(missingKeysIpsec({ pre_shared_key_set: false })).toEqual(["pre_shared_key"]);
    expect(missingKeysIpsec({ pre_shared_key_set: true })).toEqual([]);
    expect(missingKeysOpenvpn({ tls_key_enabled: true, tls_key_material_set: false })).toEqual(["tls_key_material"]);
    expect(missingKeysOpenvpn({ tls_key_enabled: false, tls_key_material_set: false })).toEqual([]);
  });
});

describe("RV7 B1: a 422 list never reaches the reader as raw pydantic text", () => {
  const missing = [{ loc: ["body", "server_private_key"], msg: "Field required", type: "missing" }];
  const tooShort = [{ loc: ["body", "peer_name"], msg: "String should have at least 1 character", type: "string_too_short" }];
  it("names the field in English", () => {
    expect(validationText("en", missing)).toBe("Server private key is required. Please fill it in.");
    expect(validationText("en", tooShort)).toBe("Peer name is too short. It needs at least 1 character.");
  });
  it("names the field in German", () => {
    expect(validationText("de", missing)).toBe("Server-Privatschlüssel ist erforderlich. Bitte fülle das Feld aus.");
    expect(validationText("de", tooShort)).toBe("Peer-Name ist zu kurz: Es wird mindestens 1 Zeichen benötigt.");
    expect(validationText("de", [{ loc: ["body", "peer_name"], msg: "String should have at least 4 characters", type: "string_too_short" }])).toContain("werden mindestens 4 Zeichen");
  });
  it("spells out an unknown field name instead of showing the raw message", () => {
    expect(validationText("en", [{ loc: ["body", "some_new_field"], msg: "Field required", type: "missing" }])).toBe("Some new field is required. Please fill it in.");
    expect(validationText("en", [{ loc: ["body", "x"], msg: "Input should be a valid dictionary", type: "dict_type" }])).toBe("X is not valid. Please check it.");
    expect(validationText("en", [{ loc: ["query", "limit"], msg: "Input should be a valid integer", type: "int_parsing" }])).toBe("Limit must be a number.");
  });
  it("keeps the server's own sentence of a custom check, without the 'Value error, ' prefix", () => {
    expect(validationItemText("de", { loc: ["body"], msg: "Value error, Port muss leer sein oder eine Zahl zwischen 1 und 65535", type: "value_error" })).toBe("Port muss leer sein oder eine Zahl zwischen 1 und 65535");
  });
  it("joins several problems and drops a repeated one", () => {
    expect(validationText("en", [...missing, ...missing, { loc: ["body", "peer_public_key"], msg: "Field required", type: "missing" }])).toBe(
      "Server private key is required. Please fill it in. · Peer public key is required. Please fill it in.");
  });
  it("never shows pydantic's wording", () => {
    for (const language of ["en", "de"] as const) {
      const text = validationText(language, [...missing, ...tooShort, { loc: ["body", "z"], msg: "Input should be a valid string", type: "string_type" }]);
      expect(text).not.toMatch(/Field required|String should|Input should/);
    }
  });
  it("both catalogs have the same field names", () => {
    expect(Object.keys(de.validation.fields).sort()).toEqual(Object.keys(en.validation.fields).sort());
    for (const key of ["server_private_key", "peer_psk_material", "pre_shared_key", "tls_key_material"]) expect(en.validation.fields).toHaveProperty(key);
  });
});
