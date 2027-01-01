/** The file OPNsense hands out for a new API key (apikey.txt): one line `key=...`, one line `secret=...`. */
export function parseApiKeyFile(text: string): { key: string; secret: string } | null {
  const values: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const at = line.indexOf("=");
    // Only the first "=" separates: the values are base64 and may end in "=" themselves.
    if (at > 0) values[line.slice(0, at).trim()] = line.slice(at + 1).trim();
  }
  return values.key && values.secret ? { key: values.key, secret: values.secret } : null;
}
