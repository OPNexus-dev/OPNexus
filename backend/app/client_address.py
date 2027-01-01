"""The address of the person behind a reverse proxy, taken from ``X-Forwarded-For``.

A proxy APPENDS the address it saw to the header; whatever stands further left was sent by the client and proves nothing. So only the
last entry counts (the one written by the proxy next to OPNexus). With several proxies in a row, the last one has to pass on the address
of the client (nginx: ``real_ip``). Used only where the proxy in front is trusted. No dependencies: the GUI gateway imports it too.
"""
import ipaddress


def forwarded_client(header_values: list[str]) -> str | None:
    """The last entry of the last ``X-Forwarded-For`` line as an address (a port some proxies append is cut off), or None."""
    if not header_values:
        return None
    entry = header_values[-1].rsplit(",", 1)[-1].strip()
    if entry.startswith("["):
        entry = entry[1:].partition("]")[0]
    elif entry.count(":") == 1:
        entry = entry.partition(":")[0]
    try:
        return str(ipaddress.ip_address(entry))
    except ValueError:
        return None
