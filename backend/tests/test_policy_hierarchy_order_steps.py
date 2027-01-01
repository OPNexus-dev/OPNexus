"""Every state a re-ordering passes through is safe (1.48 S1). Moves are made one call at a time and any of them can
fail; the configuration then stays half-ordered and the next apply (the automatic rollback's, too) loads it. The old
backward chaining could leave a block rule above the pass rule that belongs before it, which cut off the way to the
firewall for good."""
import itertools

import pytest

from app.services import opnsense_client, policy_hierarchy_deploy_service as service
from app.services.opnsense_client import OpnsenseAmbiguousError


class RuleList:
    """search_rules and moveRuleBefore on one priority group; ``fail_at``: the number of the move that fails (1 = first)."""

    def __init__(self, monkeypatch, order, *, fail_at=None, prio_group=True):
        self.order, self.fail_at, self.moves = list(order), fail_at, 0
        self.states = [list(order)]
        self.prio_group = prio_group
        monkeypatch.setattr(opnsense_client, "search_rules", self.search)
        monkeypatch.setattr(opnsense_client, "move_rule_before", self.move)

    async def search(self, host, **kwargs):
        extra = {"prio_group": "400000"} if self.prio_group else {}
        return {"rows": [{"uuid": uuid_, "interface": "lan", **extra} for uuid_ in self.order]}

    async def move(self, host, selected, anchor):
        self.moves += 1
        if self.moves == self.fail_at:
            raise OpnsenseAmbiguousError("move refused")
        self.order.remove(selected)
        self.order.insert(self.order.index(anchor), selected)
        self.states.append(list(self.order))


def _pairs(order):
    return set(itertools.combinations(order, 2))


@pytest.mark.asyncio
async def test_failed_second_move_leaves_the_pass_rule_above_the_block_rule(monkeypatch):
    """The reported case: a local rule in front of both inherited rules."""
    rules = RuleList(monkeypatch, ["local", "pass", "block"], fail_at=2)
    with pytest.raises(OpnsenseAmbiguousError):
        await service._reorder(None, "lan", {"pre": ["pass", "block"], "post": []})
    assert rules.moves == 2
    assert rules.order.index("pass") < rules.order.index("block"), rules.order


@pytest.mark.asyncio
async def test_every_intermediate_state_is_a_start_of_the_target_followed_by_the_rest(monkeypatch):
    """With first-match rules such a state gives every packet the answer of either the old or the wanted list: nothing is
    blocked that both of them let through. Checked for every starting order, pre and post rules and two local ones."""
    wanted = {"pre": ["pre1", "pre2"], "post": ["post1", "post2"]}
    local = ["local1", "local2"]
    for start in itertools.permutations(wanted["pre"] + local + wanted["post"]):
        rules = RuleList(monkeypatch, start)
        await service._reorder(None, "lan", wanted)
        # Local rules keep the order they have among themselves; the inherited rules go around them.
        kept = [uuid_ for uuid_ in start if uuid_ in local]
        target = wanted["pre"] + kept + wanted["post"]
        assert rules.order == target, start
        for state in rules.states:
            placed = next(n for n in range(len(target), -1, -1) if state[:n] == target[:n])
            assert state[placed:] == [u for u in start if u not in target[:placed]], (start, state)
            assert _pairs(state) <= _pairs(start) | _pairs(target), (start, state)


@pytest.mark.asyncio
async def test_a_right_order_and_a_single_misplaced_rule_need_no_extra_moves(monkeypatch):
    wanted = {"pre": ["pre1", "pre2"], "post": ["post1"]}
    rules = RuleList(monkeypatch, ["pre1", "pre2", "local1", "post1"])
    assert await service._reorder(None, "lan", wanted) is False and rules.moves == 0
    rules = RuleList(monkeypatch, ["pre1", "local1", "post1", "pre2"])      # a new pre rule, appended at the end
    assert await service._reorder(None, "lan", wanted) is True and rules.moves == 1
    rules = RuleList(monkeypatch, ["pre1", "pre2", "local1", "post1", "local2"])      # a new local rule behind "post"
    assert await service._reorder(None, "lan", wanted) is True and rules.moves == 1


@pytest.mark.asyncio
async def test_without_positions_the_chain_is_built_from_the_back(monkeypatch):
    """An answer without prio_group: the pairwise order is still established, among the inherited rules only."""
    for start in itertools.permutations(["a", "b", "c"]):
        rules = RuleList(monkeypatch, start, prio_group=False)
        await service._reorder(None, "lan", {"pre": ["a", "b", "c"], "post": []})
        assert rules.order == ["a", "b", "c"], start
