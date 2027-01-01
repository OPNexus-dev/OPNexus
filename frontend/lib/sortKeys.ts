// Sort keys for table columns that hold IP addresses or networks. DataTable compares strings with the locale and `numeric: true`, which is right for
// names (igc2 before igc10) but not for IPv6 (hex digits) or a mix of the two families. The key therefore holds no digits at all: every nibble is one of
// the letters a-p, so a plain alphabetical comparison is the numeric one. "#" puts addresses before names in a column that holds both.

const letters = (hex: string) => hex.replace(/./g, (c) => String.fromCharCode(97 + parseInt(c, 16)));
const hex = (n: number, width: number) => n.toString(16).padStart(width, "0");

function ipv4Hex(text: string): string | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!match) return null;
  const parts = match.slice(1).map(Number);
  return parts.every((p) => p <= 255) ? parts.map((p) => hex(p, 2)).join("") : null;
}

function ipv6Hex(text: string): string | null {
  if (!text.includes(":")) return null;
  // An embedded IPv4 tail (::ffff:192.0.2.1) counts as two groups.
  const tail = /^(.*:)((?:\d{1,3}\.){3}\d{1,3})$/.exec(text);
  if (tail) {
    const v4 = ipv4Hex(tail[2]);
    if (!v4) return null;
    text = `${tail[1]}${v4.slice(0, 4)}:${v4.slice(4)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const groups = (half: string) => (half ? half.split(":") : []);
  const head = groups(halves[0]);
  const rest = halves.length === 2 ? groups(halves[1]) : [];
  const gap = 8 - head.length - rest.length;
  if (halves.length === 2 ? gap < 1 : gap !== 0) return null;
  const all = [...head, ...Array<string>(halves.length === 2 ? gap : 0).fill("0"), ...rest];
  return all.every((g) => /^[0-9a-f]{1,4}$/i.test(g)) ? all.map((g) => g.toLowerCase().padStart(4, "0")).join("") : null;
}

/** The sort key of an IP address or network ("10.0.0.1", "10.0.0.0/8", "fe80::1%igc0/64"); null when the text is not one. IPv4 sorts before IPv6. */
export function ipSortKey(text: string): string | null {
  const match = /^([^/%]+)(?:%[^/]*)?(?:\/(\d{1,3}))?$/.exec(text.trim());
  if (!match) return null;
  const v4 = ipv4Hex(match[1]);
  const address = v4 ?? ipv6Hex(match[1]);
  if (address === null) return null;
  // Same address: the smaller prefix (the wider network) first; a missing prefix counts as 0.
  return `#${v4 ? "a" : "b"}${letters(address + (match[2] === undefined ? "00" : hex(Number(match[2]), 2)))}`;
}

/** For a column whose cells may hold an address or a name: addresses by value, everything else as text, nothing for an empty cell. */
export function addressSortValue(text: string | null | undefined): string | null {
  if (!text) return null;
  return ipSortKey(text) ?? text;
}

/** MAC addresses: by value, whatever the separators and the case. Compared as text with `numeric: true`, "00:00:5e:00:53:1a" would sort before ":09". */
export function macSortValue(text: string | null | undefined): string | null {
  if (!text) return null;
  const digits = text.toLowerCase().replace(/[^0-9a-f]/g, "");
  return digits ? letters(digits) : text;
}
