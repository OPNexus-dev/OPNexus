type Translate = (key: string, params?: Record<string, string | number>) => string;

// The sentences OPNsense puts into `status_msg` of its firmware status (always English, whatever language OPNexus is in). Each one is shown from the catalog
// (`updates.fw.*`) in the language of the reader; a sentence that is not known here (a rare error text of the firewall) is shown as the firewall wrote it.
const SENTENCES: Array<[RegExp, string, (m: RegExpExecArray) => Record<string, string | number>]> = [
  [/^There (?:is|are) (\d+) updates? available, total download size is (.+?)\.?$/, "updates.fw.available", (m) => ({ n: Number(m[1]), size: spacedSize(m[2]) })],
  [/^Firmware status requires to check for update first to provide more information\.?$/, "updates.fw.checkFirst", () => ({})],
  [/^This update requires a reboot\.?$/, "updates.fw.reboot", () => ({})],
  [/^There are no updates available on the selected mirror\.?$/, "updates.fw.none", () => ({})],
  [/^Firmware status check was aborted internally\. Please try again\.?$/, "updates.fw.aborted", () => ({})],
  [/^Could not connect to the selected mirror\.?$/, "updates.fw.mirror", () => ({})],
];

/** "280.7MiB" as people write it: a space before the unit ("280.7 MiB"). Anything that does not look like a size stays as the firewall wrote it. */
export function spacedSize(size: string): string {
  return size.replace(/^(\d+(?:[.,]\d+)?)\s*([KMGT]?i?B)$/, "$1 $2");
}

/** The status sentence of the firewall's firmware check ("There are 117 updates available, total download size is 365.7MiB. This update requires a reboot.") in the language of the reader. */
export function firmwareMessage(t: Translate, message: string | null | undefined): string {
  if (!message) return "";
  // sentences end in a full stop followed by a capital: "365.7MiB." has a dot before a digit and is not split
  return message
    .trim()
    .split(/(?<=\.)\s+(?=[A-Z])/)
    .map((sentence) => {
      for (const [pattern, key, params] of SENTENCES) {
        const match = pattern.exec(sentence);
        if (match) return t(key, params(match));
      }
      return sentence;
    })
    .join(" ");
}
