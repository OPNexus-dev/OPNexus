"""IDS/IPS waves (1.47 B-3b): the plan is pure. A canary of ONE firewall first, a pair BACKUP before MASTER, the canary rule, the profile's own waves."""
import uuid
from types import SimpleNamespace

from app.services import ids_waves as w


def host(name, cluster=None):
    return SimpleNamespace(id=uuid.uuid4(), name=name, cluster_name=cluster)


def names(waves, hosts):
    by = {str(h.id): h.name for h in hosts}
    return [[by[i] for i in wave["host_ids"]] for wave in waves]


def test_one_firewall_is_one_wave():
    a = host("fw-a")
    assert names(w.default_waves([a], {}, soak=0), [a]) == [["fw-a"]]


def test_a_standalone_firewall_is_the_canary_before_the_nodes_of_a_pair():
    a, b, c = host("aa", "pair"), host("bb", "pair"), host("zz")
    waves = w.default_waves([a, b, c], {a.id: "MASTER", b.id: "BACKUP"}, soak=30)
    assert names(waves, [a, b, c]) == [["zz"], ["bb", "aa"]]                 # the canary alone, then the pair: BACKUP before MASTER
    assert waves[0]["soak_minutes"] == 30 and waves[1]["soak_minutes"] == 0


def test_of_a_pair_alone_the_backup_node_is_the_canary_and_the_partner_follows():
    a, b = host("aa", "pair"), host("bb", "pair")
    waves = w.default_waves([a, b], {a.id: "MASTER", b.id: "BACKUP"}, soak=0)
    assert names(waves, [a, b]) == [["bb"], ["aa"]]


def test_unknown_roles_fall_back_to_the_name():
    a, b = host("aa", "pair"), host("bb", "pair")
    assert names(w.default_waves([a, b], {}, soak=0), [a, b]) == [["aa"], ["bb"]]


def test_the_profiles_own_waves_keep_their_order_and_a_target_not_named_follows_last():
    a, b, c, d = host("a1"), host("b2"), host("c3"), host("d4")
    specs = [{"label": "first", "host_ids": [str(b.id)], "soak_minutes": 5}, {"label": "second", "host_ids": [str(a.id), str(uuid.uuid4())], "soak_minutes": 0}]
    waves = w.from_specs(specs, [a, b, c, d], {}, {}, soak=30)
    assert names(waves, [a, b, c, d]) == [["b2"], ["a1"], ["c3", "d4"]] and [x["soak_minutes"] for x in waves] == [5, 0, 0]
    assert waves[2]["label"] == "rest"


def test_a_group_in_a_wave_brings_its_hosts_and_a_firewall_is_in_one_wave_only():
    a, b, c = host("a1"), host("b2"), host("c3")
    group = uuid.uuid4()
    specs = [{"host_ids": [str(a.id)]}, {"group_ids": [str(group)], "host_ids": []}]
    waves = w.from_specs(specs, [a, b, c], {}, {str(group): {str(a.id), str(b.id)}}, soak=0)
    assert names(waves, [a, b, c]) == [["a1"], ["b2"], ["c3"]]


def test_the_canary_rule():
    a, b = host("a"), host("b")
    two = [{"host_ids": [str(a.id), str(b.id)]}]
    one_first = [{"host_ids": [str(a.id)]}, {"host_ids": [str(b.id)]}]
    assert w.canary_problem(two, risky=True) is True
    assert w.canary_problem(one_first, risky=True) is False
    assert w.canary_problem(two, risky=False) is False
    assert w.canary_problem([{"host_ids": [str(a.id)]}], risky=True) is False        # one firewall: nothing to protect it from


def test_risky_is_ips_or_a_drop_anywhere():
    plain = SimpleNamespace(mode="ids", enabled=True, policies=[], user_rules=[], overrides=[])
    assert w.risky(plain) is False
    assert w.risky(SimpleNamespace(**{**plain.__dict__, "mode": "ips"})) is True
    assert w.risky(SimpleNamespace(**{**plain.__dict__, "overrides": [{"sid": 1, "action": "drop"}]})) is True
    assert w.risky(SimpleNamespace(**{**plain.__dict__, "mode": "ips", "enabled": False})) is False


def test_flat_numbers_the_firewalls_in_the_order_of_writing():
    waves = [{"host_ids": ["x"]}, {"host_ids": ["y", "z"]}]
    assert w.flat(waves) == [("x", 0, 0), ("y", 1, 1), ("z", 1, 2)]
