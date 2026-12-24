"""RV23 (RV22 B-5): the approver table hides what is secret BY NAME, not every row whose name contains "auth", "key" or "psk"."""
import pytest

from app.services import redaction


def row(field, before="x", after="y"):
    return {"field": field, "before": before, "after": after}


@pytest.mark.parametrize("field", ["local.auth", "remote.auth", "psk.keyType", "psk.ident", "psk.remote_ident", "psk.description", "child.description", "authentication"])
def test_rows_that_only_name_a_setting_are_shown(field):
    assert redaction.scrub(row(field, "pubkey", "psk")) == row(field, "pubkey", "psk")


@pytest.mark.parametrize("field", ["psk.Key", "Pre-Shared-Key", "password", "psk", "secret", "tls_key", "api_key", "user.password", "authpass", "authorizedkeys"])
def test_secret_rows_stay_hidden(field):
    out = redaction.scrub(row(field, "old-value", "new-value"))
    assert out["before"] == "[redacted]" and out["after"] == "[redacted]"
