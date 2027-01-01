/** Do two firewall addresses lead to the same place? The spelling does not count (capital letters in the host name, the default port, a
 *  trailing slash); scheme, host, port and path do. The server decides for itself: this only says whether the form asks for the API key. */
export function sameTarget(a: string, b: string): boolean {
  const read = (value: string) => {
    const url = new URL(value.trim());
    return `${url.protocol}//${url.host}${url.pathname.replace(/\/+$/, "")}`;
  };
  try {
    return read(a) === read(b);
  } catch {
    return a.trim() === b.trim();
  }
}
