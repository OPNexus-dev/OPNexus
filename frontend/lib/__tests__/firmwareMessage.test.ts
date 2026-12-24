import { describe, expect, it } from "vitest";
import { firmwareMessage, spacedSize } from "@/lib/firmwareMessage";
import { translate, type Language } from "@/lib/i18n";

const tIn = (language: Language) => (key: string, params?: Record<string, string | number>) => translate(language, key, params);

describe("firmwareMessage (U4 B5)", () => {
  const real = "There are 117 updates available, total download size is 365.7MiB. This update requires a reboot.";
  it("keeps the English sentence in the English interface (the size gets a space before its unit, R-C C4)", () => {
    expect(firmwareMessage(tIn("en"), real)).toBe(real.replace("365.7MiB", "365.7 MiB"));
  });
  it("reads the same sentence in German in the German interface, with the size untouched", () => {
    expect(firmwareMessage(tIn("de"), real)).toBe("Es sind 117 Updates verfügbar, Download-Größe insgesamt: 365.7 MiB. Dieses Update erfordert einen Neustart.");
  });
  it("uses the singular for one update, without a reboot sentence when there is none", () => {
    expect(firmwareMessage(tIn("en"), "There is 1 update available, total download size is 2.1KiB.")).toBe("There is 1 update available, total download size is 2.1 KiB.");
    expect(firmwareMessage(tIn("de"), "There are 1 updates available, total download size is 2.1KiB.")).toBe("Es ist 1 Update verfügbar, Download-Größe insgesamt: 2.1 KiB.");
  });
  it("translates the other known sentences and passes an unknown one through as the firewall wrote it", () => {
    expect(firmwareMessage(tIn("de"), "There are no updates available on the selected mirror.")).toBe("Auf dem gewählten Spiegelserver sind keine Updates verfügbar.");
    expect(firmwareMessage(tIn("de"), "Something new. This update requires a reboot.")).toBe("Something new. Dieses Update erfordert einen Neustart.");
    // R-C C4: the sentence of a firewall that was not checked yet is German in the German interface
    const first = "Firmware status requires to check for update first to provide more information.";
    expect(firmwareMessage(tIn("de"), first)).toBe("Für weitere Angaben zum Firmware-Status muss zuerst nach Updates gesucht werden.");
    expect(firmwareMessage(tIn("en"), first)).toBe(first);
    expect(firmwareMessage(tIn("de"), "")).toBe("");
    expect(firmwareMessage(tIn("de"), null)).toBe("");
  });
  it("writes a size with a space before the unit and leaves anything else alone", () => {
    expect(spacedSize("280.7MiB")).toBe("280.7 MiB");
    expect(spacedSize("2GiB")).toBe("2 GiB");
    expect(spacedSize("12 B")).toBe("12 B");
    expect(spacedSize("about a lot")).toBe("about a lot");
  });
});
