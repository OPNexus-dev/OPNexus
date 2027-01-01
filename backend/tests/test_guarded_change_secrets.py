"""Review B6R-09: the CARP password of a Guarded Change VIP change is never stored in an approval request."""
from app.services import approval_executor as ex


def test_vip_passwords_are_split_off_and_put_back():
    body = {"profile_id": "p", "change": {"type": "vip", "op": "add", "vip": {"subnet": "198.18.30.56", "password": "s3cret"}}}
    stored, secret = ex.split_guarded_change_secrets(body)
    assert "password" not in stored["change"]["vip"] and secret == {"vip_passwords": {"": "s3cret"}}
    assert body["change"]["vip"]["password"] == "s3cret"                     # the caller's body is not changed
    ex.merge_secrets(stored, secret)
    assert stored == body


def test_every_vip_part_of_a_change_set_keeps_its_own_password():
    body = {"change": {"type": "changeset", "parts": [{"type": "vip", "op": "add", "vip": {"password": "a"}},
                                                      {"type": "route", "op": "delete", "uuid": "u"},
                                                      {"type": "vip", "op": "add", "vip": {"password": "b"}}]}}
    stored, secret = ex.split_guarded_change_secrets(body)
    assert secret == {"vip_passwords": {"0": "a", "2": "b"}}
    assert all("password" not in (p.get("vip") or {}) for p in stored["change"]["parts"])
    ex.merge_secrets(stored, secret)
    assert stored == body


def test_a_change_without_password_has_no_secret():
    assert ex.split_guarded_change_secrets({"change": {"op": "add", "rule": {"action": "block"}}})[1] == {}
