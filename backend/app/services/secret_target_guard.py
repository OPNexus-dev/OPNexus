"""A stored secret is never sent to a target it was not saved for (1.47 late review M1).

The settings pages keep a password, a signing key or a client secret write-only: saving the page without typing it again means "keep it". That
must not hold when the same save moves the target (another mail server, another webhook address, another identity provider, another S3
endpoint): the kept secret would be handed to whoever the new target is. In that case the save is refused with a named sentence and nothing is
changed; the person types the secret again (or clears it) and saves once more. Nothing is cleared silently. The same holds for the API secret
of a firewall and its address (routers/hosts.py).
"""
from urllib.parse import urlsplit

from app.errors import ErrorCode, api_error


def same_url(a: str | None, b: str | None) -> bool:
    """Scheme and host are compared without regard to case, everything after them (user info, port, path, query) exactly:
    ``https://Hook.example.org/ABC`` is the server of ``https://hook.example.org/ABC`` but not the address of ``/abc``."""
    a, b = (a or "").strip(), (b or "").strip()
    if a == b:
        return True
    try:
        pa, pb = urlsplit(a), urlsplit(b)
        return ((pa.scheme.casefold(), pa.username, pa.password, (pa.hostname or "").casefold(), pa.port, pa.path, pa.query, pa.fragment)
                == (pb.scheme.casefold(), pb.username, pb.password, (pb.hostname or "").casefold(), pb.port, pb.path, pb.query, pb.fragment))
    except ValueError:
        return False


def same_text(a: str | None, b: str | None) -> bool:
    return (a or "").strip().casefold() == (b or "").strip().casefold()


def refuse_kept_secret(kind: str, *, target_changed: bool, secret_stored: bool, typed: bool, cleared: bool) -> None:
    """Raises the 422 when a stored secret would be kept for a changed target. ``kind``: smtp, webhook, oidc, s3, channel or host."""
    if target_changed and secret_stored and not typed and not cleared:
        raise api_error(422, ErrorCode.SECRET_NEEDED_FOR_NEW_TARGET, kind=kind)
