"""The guard of firewall accounts (1.47, B-2a, S3): exhaustive, pure (no database, no network).

The picture used: OPNexus is the account ``svc-opnexus`` (full access through the group ``admins``, API key ``K1``), there is a human administrator
``alice`` (``admins``), the system account ``root`` (``admins``), an operator group ``ops`` with ``bob`` and a plain account ``carol``."""
from datetime import date

import pytest

from app.services import fw_account_guard as g

TODAY = date(2026, 12, 19)
AUTH = {"page-all": "unrestricted", "page-system-usermanager": "unrestricted", "page-firmware": "unrestricted", "page-dashboard-all": "limited",
        "page-firewall-rules": "administrative", "page-firewall-aliases": "administrative", "page-status": "limited"}


def world(**over) -> g.State:
    accounts = {
        "root": g.Acct("root", system=True, shell="/bin/sh"),
        "svc-opnexus": g.Acct("svc-opnexus", api_keys=1),
        "alice": g.Acct("alice", shell="/bin/sh", keys=frozenset({"SHA256:alice"})),
        "bob": g.Acct("bob"),
        "carol": g.Acct("carol", priv=frozenset({"page-status"})),
    }
    groups = {
        "admins": g.Grp("admins", priv=frozenset({"page-all"}), members=frozenset({"root", "svc-opnexus", "alice"}), system=True),
        "ops": g.Grp("ops", priv=frozenset({"page-firewall-rules", "page-firewall-aliases"}), members=frozenset({"bob"})),
    }
    accounts.update(over.pop("accounts", {}))
    groups.update(over.pop("groups", {}))
    return g.State(accounts, groups, over.pop("authority", AUTH))


MGMT = g.MgmtIdentity("svc-opnexus", frozenset({"K1"}), frozenset())
OWN = ["192.0.2.10"]


def codes(findings, level=None):
    return sorted(f["code"] for f in findings if level in (None, f["level"]))


def ev(ops, state=None, mgmt=MGMT, own=OWN):
    return g.evaluate(state or world(), ops, mgmt, host="fw1", own_sources=own, today=TODAY)


# ── nothing to say ────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_no_operation_no_finding():
    assert ev([]) == []


def test_a_harmless_change_of_another_account_has_no_finding():
    assert ev([g.AccountUpsert("bob", priv=frozenset({"page-status"}), memberships=frozenset({"ops"}))]) == []


def test_every_finding_names_the_firewall_and_a_level():
    out = ev([g.AccountDelete("svc-opnexus")])
    assert out and all(f["params"]["host"] == "fw1" and f["level"] in ("block", "risk", "warning") for f in out)


def test_blocks_are_listed_before_risks():
    out = ev([g.AccountDelete("svc-opnexus"), g.AccountDelete("bob")])
    levels = [f["level"] for f in out]
    assert levels == sorted(levels, key={"block": 0, "risk": 1, "warning": 2}.get)


# ── the management account is not identified ───────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("op", [g.AccountUpsert("bob"), g.AccountDelete("bob"), g.GroupUpsert("ops"), g.GroupDelete("ops"), g.SecretAction("bob", "scramble"), g.KeyRevoke("bob", "X")])
def test_when_opnexus_cannot_tell_who_it_is_every_write_is_blocked(op):
    assert "accounts_mgmt_unidentified" in codes(ev([op], mgmt=g.MgmtIdentity(None, frozenset(), frozenset())), "block")


def test_identify_takes_the_account_of_the_key_opnexus_uses_and_nothing_else():
    rows = [{"username": "svc-opnexus", "id": "K1", "is_management": True}, {"username": "other", "id": "K2", "is_management": False}]
    ident = g.identify(rows, ["monitoring"])
    assert ident.name == "svc-opnexus" and ident.key_ids == {"K1"} and ident.names == {"svc-opnexus", "monitoring"}


def test_identify_with_two_accounts_behind_opnexus_keys_or_none_or_unreadable_finds_nobody():
    two = [{"username": "a", "id": "1", "is_management": True}, {"username": "b", "id": "2", "is_management": True}]
    assert g.identify(two).name is None
    assert g.identify([{"username": "a", "id": "1", "is_management": False}]).name is None
    assert g.identify(None).name is None and g.identify(None, ["x"]).protected == {"x"}
    one_twice = [{"username": "a", "id": "1", "is_management": True}, {"username": "a", "id": "2", "is_management": True}]
    assert g.identify(one_twice).name == "a" and g.identify(one_twice).key_ids == {"1", "2"}


# ── the management account ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_deleting_the_management_account_is_blocked():
    assert "accounts_mgmt_delete" in codes(ev([g.AccountDelete("svc-opnexus")]), "block")


def test_disabling_the_management_account_is_blocked():
    assert "accounts_mgmt_disable" in codes(ev([g.AccountUpsert("svc-opnexus", disabled=True, memberships=frozenset({"admins"}))]), "block")


def test_an_expiry_date_on_the_management_account_is_blocked_even_when_far_away():
    assert "accounts_mgmt_disable" in codes(ev([g.AccountUpsert("svc-opnexus", expires="01/01/2099", memberships=frozenset({"admins"}))]), "block")


def test_an_expiry_that_was_already_there_is_not_new():
    state = world(accounts={"svc-opnexus": g.Acct("svc-opnexus", expires="01/01/2099")})
    assert "accounts_mgmt_disable" not in codes(ev([g.AccountUpsert("svc-opnexus", expires="01/01/2099", memberships=frozenset({"admins"}))], state))


def test_a_disabled_management_account_that_stays_disabled_is_not_a_new_block():
    state = world(accounts={"svc-opnexus": g.Acct("svc-opnexus", disabled=True)})
    assert "accounts_mgmt_disable" not in codes(ev([g.AccountUpsert("svc-opnexus", disabled=True, memberships=frozenset({"admins"}))], state))


def test_leaving_the_admins_group_is_blocked_as_lost_rights():
    out = ev([g.AccountUpsert("svc-opnexus", memberships=frozenset())])
    assert "accounts_mgmt_privileges_reduced" in codes(out, "block")
    assert next(f for f in out if f["code"] == "accounts_mgmt_privileges_reduced")["params"]["lost"] == ["page-all"]


def test_the_rights_of_the_group_shrinking_are_blocked():
    state = world(groups={"mgmt": g.Grp("mgmt", priv=frozenset({"page-firewall-rules", "page-firmware"}), members=frozenset({"carol", "svc-opnexus"}))},
                  accounts={"svc-opnexus": g.Acct("svc-opnexus")})
    state = g.State(state.accounts, {**state.groups, "admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"root", "alice"}), system=True)}, AUTH)
    out = ev([g.GroupUpsert("mgmt", priv=frozenset({"page-firewall-rules"}))], state)
    assert any(f["code"] == "accounts_mgmt_privileges_reduced" and f["params"]["lost"] == ["page-firmware"] for f in out)


def test_deleting_the_group_that_gives_the_management_account_its_rights_is_blocked():
    state = world(groups={"mgmt": g.Grp("mgmt", priv=frozenset({"page-firewall-rules"}), members=frozenset({"svc-opnexus"}))})
    state = g.State({**state.accounts, "svc-opnexus": g.Acct("svc-opnexus")}, {**state.groups, "admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"root", "alice"}), system=True)}, AUTH)
    assert "accounts_mgmt_privileges_reduced" in codes(ev([g.GroupDelete("mgmt")], state), "block")


def test_removing_the_management_account_from_a_group_is_blocked():
    state = world(groups={"mgmt": g.Grp("mgmt", priv=frozenset({"page-firewall-rules"}), members=frozenset({"svc-opnexus"}))})
    state = g.State({**state.accounts, "svc-opnexus": g.Acct("svc-opnexus")}, {**state.groups, "admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"root", "alice"}), system=True)}, AUTH)
    assert "accounts_mgmt_privileges_reduced" in codes(ev([g.AccountUpsert("svc-opnexus", memberships=frozenset())], state), "block")


def test_the_rights_of_the_account_itself_shrinking_is_blocked():
    state = world(accounts={"svc-opnexus": g.Acct("svc-opnexus", priv=frozenset({"page-firewall-rules", "page-firmware"}))},
                  groups={"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"root", "alice"}), system=True)})
    assert "accounts_mgmt_privileges_reduced" in codes(ev([g.AccountUpsert("svc-opnexus", priv=frozenset({"page-firewall-rules"}), memberships=None)], state), "block")


def test_page_all_covers_the_single_rights_so_dropping_a_single_one_loses_nothing():
    out = ev([g.AccountUpsert("svc-opnexus", priv=frozenset(), memberships=frozenset({"admins"}))])
    assert "accounts_mgmt_privileges_reduced" not in codes(out)


def test_giving_the_management_account_more_rights_is_allowed():
    assert "accounts_mgmt_privileges_reduced" not in codes(ev([g.AccountUpsert("svc-opnexus", priv=frozenset({"page-firmware"}), memberships=frozenset({"admins"}))]))
    assert not codes(ev([g.GroupUpsert("ops", priv=frozenset({"page-firewall-rules", "page-firewall-aliases", "page-status"}))]), "block")


def test_revoking_the_key_opnexus_uses_is_blocked_and_another_key_is_not():
    assert "accounts_mgmt_key_revoke" in codes(ev([g.KeyRevoke("svc-opnexus", "K1")]), "block")
    assert "accounts_mgmt_key_revoke" not in codes(ev([g.KeyRevoke("svc-opnexus", "K9")]))
    assert "accounts_mgmt_key_revoke" not in codes(ev([g.KeyRevoke("alice", "K9")]))


def test_a_protected_account_is_treated_like_the_management_account():
    mgmt = g.MgmtIdentity("svc-opnexus", frozenset({"K1"}), frozenset({"monitoring"}))
    state = world(accounts={"monitoring": g.Acct("monitoring", priv=frozenset({"page-status"}))})
    assert "accounts_mgmt_delete" in codes(ev([g.AccountDelete("monitoring")], state, mgmt), "block")
    assert "accounts_mgmt_disable" in codes(ev([g.AccountUpsert("monitoring", disabled=True, priv=frozenset({"page-status"}), memberships=None)], state, mgmt), "block")
    assert "accounts_mgmt_privileges_reduced" in codes(ev([g.AccountUpsert("monitoring", priv=frozenset(), memberships=None)], state, mgmt), "block")


def test_a_protected_account_that_is_not_on_this_firewall_is_ignored():
    mgmt = g.MgmtIdentity("svc-opnexus", frozenset({"K1"}), frozenset({"not-here"}))
    assert not codes(ev([g.AccountUpsert("bob")], mgmt=mgmt), "block")


# ── source networks of a group ────────────────────────────────────────────────────────────────────────────────────────────────

def _networked(nets=()):
    groups = {"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"root", "alice"}), system=True),
              "mgmt": g.Grp("mgmt", frozenset({"page-firewall-rules", "page-firmware"}), frozenset({"svc-opnexus"}), tuple(nets))}
    return g.State({**world().accounts, "svc-opnexus": g.Acct("svc-opnexus")}, groups, AUTH)


def test_a_source_network_that_excludes_opnexus_is_blocked():
    out = ev([g.GroupUpsert("mgmt", priv=frozenset({"page-firewall-rules", "page-firmware"}), source_networks=("198.51.100.0/24",))], _networked())
    assert "accounts_mgmt_source_network" in codes(out, "block")


def test_a_source_network_that_includes_opnexus_is_only_a_risk():
    out = ev([g.GroupUpsert("mgmt", priv=frozenset({"page-firewall-rules", "page-firmware"}), source_networks=("192.0.2.0/24",))], _networked())
    assert "accounts_mgmt_source_network" not in codes(out) and "accounts_source_networks" in codes(out, "risk")


def test_an_ipv6_source_network_is_understood():
    out = ev([g.GroupUpsert("mgmt", priv=frozenset({"page-firewall-rules", "page-firmware"}), source_networks=("2001:db8::/32",))], _networked(), own=["2001:db8::5"])
    assert "accounts_mgmt_source_network" not in codes(out)


def test_when_the_own_address_is_unknown_a_new_source_network_is_blocked():
    for own in (None, [], [""]):
        out = ev([g.GroupUpsert("mgmt", priv=frozenset({"page-firewall-rules", "page-firmware"}), source_networks=("192.0.2.0/24",))], _networked(), own=own)
        assert "accounts_mgmt_source_network" in codes(out, "block"), own


def test_an_old_restriction_that_already_excluded_opnexus_is_not_blocked_again():
    out = ev([g.GroupUpsert("mgmt", priv=frozenset({"page-firewall-rules", "page-firmware"}), source_networks=("198.51.100.0/24",))], _networked(("198.51.100.0/24",)))
    assert "accounts_mgmt_source_network" not in codes(out)


def test_removing_a_source_network_never_blocks():
    out = ev([g.GroupUpsert("mgmt", priv=frozenset({"page-firewall-rules", "page-firmware"}), source_networks=())], _networked(("198.51.100.0/24",)))
    assert not codes(out, "block")


# ── the last administrator ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_removing_the_last_human_administrator_is_blocked():
    state = world(groups={"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"svc-opnexus", "alice"}), system=True)}, accounts={"root": g.Acct("root", system=True, disabled=True)})
    assert "accounts_last_admin" in codes(ev([g.AccountDelete("alice")], state), "block")


def test_disabling_the_last_human_administrator_is_blocked_and_so_is_an_expiry_in_the_past():
    state = world(groups={"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"svc-opnexus", "alice"}), system=True)}, accounts={"root": g.Acct("root", system=True, disabled=True)})
    assert "accounts_last_admin" in codes(ev([g.AccountUpsert("alice", disabled=True, memberships=None)], state), "block")
    assert "accounts_last_admin" in codes(ev([g.AccountUpsert("alice", expires="01/01/2020", memberships=None)], state), "block")
    assert "accounts_last_admin" not in codes(ev([g.AccountUpsert("alice", expires="01/01/2030", memberships=None)], state))


def test_taking_the_admin_rights_from_the_last_human_administrator_is_blocked():
    state = world(groups={"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"svc-opnexus", "alice"}), system=True)}, accounts={"root": g.Acct("root", system=True, disabled=True)})
    assert "accounts_last_admin" in codes(ev([g.AccountUpsert("alice", memberships=frozenset())], state), "block")


def test_with_another_human_administrator_one_may_go():
    state = world(accounts={"dave": g.Acct("dave", priv=frozenset({"page-all"}))})
    assert "accounts_last_admin" not in codes(ev([g.AccountDelete("alice")], state))


def test_the_management_account_and_protected_accounts_are_not_the_human_administrator():
    mgmt = g.MgmtIdentity("svc-opnexus", frozenset({"K1"}), frozenset({"alice"}))
    state = world(groups={"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"svc-opnexus", "alice", "root"}), system=True)})
    assert "accounts_last_admin" in codes(ev([g.AccountUpsert("root", disabled=True, memberships=None)], state, mgmt), "block")


def test_a_firewall_that_never_had_a_human_administrator_is_not_blocked_for_an_unrelated_change():
    state = g.State({"svc-opnexus": g.Acct("svc-opnexus"), "bob": g.Acct("bob")}, {"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"svc-opnexus"}), system=True)}, AUTH)
    assert "accounts_last_admin" not in codes(ev([g.AccountUpsert("bob", priv=frozenset({"page-status"}))], state))


def test_an_unrestricted_right_of_the_catalogue_makes_an_administrator_too():
    state = world(accounts={"erin": g.Acct("erin", priv=frozenset({"page-firmware"}))},
                  groups={"admins": g.Grp("admins", frozenset({"page-all"}), frozenset({"svc-opnexus", "alice"}), system=True)})
    assert "accounts_last_admin" not in codes(ev([g.AccountDelete("alice")], g.State({**state.accounts, "root": g.Acct("root", system=True, disabled=True)}, state.groups, AUTH)))


# ── the admins group and root ─────────────────────────────────────────────────────────────────────────────────────────────────

def test_reducing_the_rights_of_admins_is_blocked_and_adding_is_not():
    assert "accounts_admins_group_reduced" in codes(ev([g.GroupUpsert("admins", priv=frozenset({"page-firewall-rules"}))]), "block")
    assert "accounts_admins_group_reduced" in codes(ev([g.GroupDelete("admins")]), "block")
    assert "accounts_admins_group_reduced" not in codes(ev([g.GroupUpsert("admins", priv=frozenset({"page-all", "page-status"}))]))


@pytest.mark.parametrize("op", [g.AccountDelete("root"), g.AccountUpsert("root", disabled=True, memberships=None), g.AccountUpsert("root", expires="01/01/2099", memberships=None),
                                g.AccountUpsert("root", memberships=frozenset())])
def test_root_cannot_be_removed_disabled_expired_or_taken_out_of_admins(op):
    assert "accounts_root_protected" in codes(ev([op]), "block")


def test_a_change_of_the_shell_or_rights_of_root_is_a_risk_not_a_block():
    out = ev([g.AccountUpsert("root", shell="/bin/csh", memberships=None)])
    assert "accounts_root_change" in codes(out, "risk") and "accounts_root_protected" not in codes(out)
    assert "accounts_root_change" not in codes(ev([g.AccountUpsert("root", shell="/bin/sh", memberships=None)]))


def test_a_system_account_other_than_root_cannot_be_touched():
    state = world(accounts={"www": g.Acct("www", system=True)})
    assert "accounts_system_account" in codes(ev([g.AccountUpsert("www")], state), "block")
    assert "accounts_system_account" in codes(ev([g.AccountDelete("www")], state), "block")
    assert "accounts_system_account" not in codes(ev([g.AccountUpsert("root", memberships=None)]))


def test_a_system_group_other_than_admins_cannot_be_touched():
    state = world(groups={"sysgrp": g.Grp("sysgrp", system=True)})
    assert "accounts_system_account" in codes(ev([g.GroupDelete("sysgrp")], state), "block")


# ── risks ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_full_access_for_a_new_account_is_a_risk():
    out = ev([g.AccountUpsert("dave", priv=frozenset({"page-all"}), memberships=frozenset())])
    assert any(f["code"] == "accounts_grants_unrestricted" and f["params"]["name"] == "dave" for f in out)


def test_full_access_through_a_group_is_a_risk_for_every_member():
    out = ev([g.GroupUpsert("ops", priv=frozenset({"page-firmware"}))])
    assert [f["params"]["name"] for f in out if f["code"] == "accounts_grants_unrestricted"] == ["bob"]


def test_full_access_through_the_administrator_switch_is_a_risk():
    out = ev([g.AccountUpsert("bob", memberships=frozenset({"ops", "admins"}))])
    assert any(f["code"] == "accounts_grants_unrestricted" and f["params"]["name"] == "bob" for f in out)


def test_nothing_new_nothing_to_confirm():
    assert "accounts_grants_unrestricted" not in codes(ev([g.AccountUpsert("alice", memberships=frozenset({"admins"}), shell="/bin/sh", keys=None)]))


def test_new_ssh_keys_with_a_shell_are_a_risk_and_without_a_shell_not():
    out = ev([g.AccountUpsert("bob", shell="/bin/sh", keys=frozenset({"SHA256:new"}), memberships=None)])
    assert any(f["code"] == "accounts_adds_ssh_access" and f["params"]["fingerprints"] == ["SHA256:new"] for f in out)
    assert "accounts_adds_ssh_access" not in codes(ev([g.AccountUpsert("bob", shell="", keys=frozenset({"SHA256:new"}), memberships=None)]))
    assert "accounts_adds_ssh_access" not in codes(ev([g.AccountUpsert("bob", shell="/usr/sbin/nologin", keys=frozenset({"SHA256:new"}), memberships=None)]))
    assert "accounts_adds_ssh_access" not in codes(ev([g.AccountUpsert("alice", shell="/bin/sh", keys=frozenset({"SHA256:alice"}), memberships=None)]))


def test_keys_that_are_not_managed_stay_and_add_nothing():
    assert "accounts_adds_ssh_access" not in codes(ev([g.AccountUpsert("alice", shell="/bin/sh", keys=None, memberships=None)]))


def test_disabling_an_account_that_could_log_in_is_a_risk_with_the_number_of_keys_that_stop():
    state = world(accounts={"bob": g.Acct("bob", api_keys=2)})
    out = ev([g.AccountUpsert("bob", disabled=True, memberships=None)], state)
    assert any(f["code"] == "accounts_disables" and f["params"]["keys"] == 2 for f in out)
    assert "accounts_disables" not in codes(ev([g.AccountUpsert("bob", disabled=True, memberships=None)], world(accounts={"bob": g.Acct("bob", disabled=True)})))


def test_deleting_is_a_lossy_risk_for_accounts_and_for_groups_with_members():
    out = ev([g.AccountDelete("bob"), g.GroupDelete("ops")])
    assert [f["params"]["kind"] for f in out if f["code"] == "accounts_deletes_lossy"] == ["account", "group"]
    assert "accounts_deletes_lossy" not in codes(ev([g.GroupDelete("empty")], world(groups={"empty": g.Grp("empty")})))


def test_a_group_without_members_deleted_is_no_risk_and_a_missing_one_neither():
    assert not codes(ev([g.GroupDelete("nothing-here")]))


def test_a_secret_action_on_the_management_account_is_a_note_only():
    out = ev([g.SecretAction("svc-opnexus", "scramble")])
    assert codes(out) == ["accounts_mgmt_password_note"] and out[0]["level"] == "warning"
    assert not codes(ev([g.SecretAction("bob", "scramble")]))
    assert not codes(ev([g.SecretAction("svc-opnexus", "otp_remove")]))


# ── the picture ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_state_from_live_translates_member_ids_to_names_and_drops_malformed_rows():
    users = [{"uid": "0", "name": "root", "scope": "system", "priv": [], "authorizedkeys": [], "api_key_count": 0},
             {"uid": "2001", "name": "alice", "priv": ["page-status"], "disabled": True, "expires": "01/01/2030", "shell": "/bin/sh", "authorizedkeys": [], "api_key_count": 2},
             {"uuid": "", "name": "", "malformed": True}]
    groups = [{"name": "admins", "gid": "1999", "scope": "system", "priv": ["page-all"], "member": ["0", "2001", "9999"], "source_networks": ["192.0.2.0/24"]}, {"malformed": True, "name": "", "uuid": ""}]
    state = g.state_from_live(users, groups, [{"id": "page-all", "name": "All", "authority": "unrestricted"}])
    assert set(state.accounts) == {"root", "alice"} and state.accounts["root"].system and state.accounts["alice"].disabled and state.accounts["alice"].api_keys == 2
    assert state.groups["admins"].members == {"root", "alice"} and state.groups["admins"].source_networks == ("192.0.2.0/24",) and state.groups["admins"].system
    assert state.authority == {"page-all": "unrestricted"}


def test_apply_changes_the_membership_of_the_account_and_leaves_the_other_members_alone():
    after = g.apply(world(), [g.AccountUpsert("bob", memberships=frozenset({"admins"}))])
    assert after.groups["admins"].members == {"root", "svc-opnexus", "alice", "bob"} and after.groups["ops"].members == frozenset()


def test_apply_does_not_change_the_state_it_was_given():
    before = world()
    g.apply(before, [g.AccountDelete("alice"), g.GroupDelete("ops")])
    assert "alice" in before.accounts and "ops" in before.groups


def test_a_group_made_in_the_same_run_can_be_a_membership():
    after = g.apply(world(), [g.GroupUpsert("new", priv=frozenset({"page-status"})), g.AccountUpsert("bob", memberships=frozenset({"new"}))])
    assert after.groups["new"].members == {"bob"} and g.effective(after, "bob") == {"page-status"}


def test_the_effective_rights_without_the_catalogue_still_know_page_all_and_the_user_manager():
    state = g.State({"x": g.Acct("x", priv=frozenset({"page-system-usermanager"}))}, {}, {})
    assert g.full_access(state, "x")
