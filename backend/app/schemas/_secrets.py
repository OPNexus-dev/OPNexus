"""Shared by the VPN schemas (WireGuard, IPsec, OpenVPN)."""

# Secret fields a person types into a form: the key stays out of every response and log, so what the form sends is only ever "" or the key.
SECRET_FIELDS = frozenset({"server_private_key", "peer_psk_material", "pre_shared_key", "tls_key_material"})


def blank_secret_is_none(value):
    """A box that was left empty (or holds only blanks, RV7 B2) arrives as "" / "   " and means "nothing given" (the same as leaving the field out), not a validation error.
    A real key is passed on untouched: only the emptiness check strips."""
    return None if isinstance(value, str) and not value.strip() else value


def blank_secret_is_empty(value):
    """For a REQUIRED secret: a key of only blanks is no key. It becomes "" so the length check refuses it like an empty box (RV7 B2)."""
    return "" if isinstance(value, str) and not value.strip() else value
