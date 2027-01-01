"""Every write route is either a rollout (blocked for operators when deploying is admin-only), admin-only, or
EXPLICITLY listed here as something an operator may do. A new write route that is in none of them fails this test,
so it cannot slip through the regex-based rights (audit 2026-10-23, AUD-05)."""
import re

from app.main import app
from tests.access import is_rollout, operator_denies

OPERATOR_ALLOWED_WRITES = {
    # 1.46: acknowledging an alarm and muting one firewall (right notifications.ack, prepare tier) writes nothing to a firewall
    ("POST", "/api/notifications/problems/x/ack"),
    ("DELETE", "/api/notifications/problems/x/ack"),
    ("POST", "/api/notifications/mutes"),
    ("DELETE", "/api/notifications/mutes/x"),
    # Asking for an approval and withdrawing the own request changes nothing on a firewall (approving does: approvals.decide)
    ("POST", "/api/approvals"),
    ("POST", "/api/approvals/x/withdraw"),
    # 1.47 B-4: plugin jobs. A draft, its preview, the cancel of a job and the undo draft change nothing on a firewall; the start and the resume do (maintenance.execute)
    ("POST", "/api/plugin-jobs"),
    ("POST", "/api/plugin-jobs/preview"),
    ("DELETE", "/api/plugin-jobs/x"),
    ("POST", "/api/plugin-jobs/x/cancel"),
    ("POST", "/api/plugin-jobs/x/undo"),
    # 1.47 A-13: settings roll-outs. A draft, its preview, delete, cancel and undo draft change nothing on a firewall; confirm keeps what an approved start wrote and revert is the
    # counter-change of it through the single path (every protection rule holds) - the ways back, hosts.prepare; the start and the resume write (hosts.operate)
    ("POST", "/api/setting-rollouts"),
    ("POST", "/api/setting-rollouts/preview"),
    ("DELETE", "/api/setting-rollouts/x"),
    ("POST", "/api/setting-rollouts/x/cancel"),
    ("POST", "/api/setting-rollouts/x/undo"),
    ("POST", "/api/setting-rollouts/x/confirm"),
    ("POST", "/api/setting-rollouts/x/revert"),
    # 1.48 A1: "take back now" only brings the automatic revert of an unconfirmed change forward - a way back, with the right of the confirmation
    ("POST", "/api/pending-confirmations/policy/x/x/revert"),
    # Drafts: creating and editing objects, which only becomes a change on a firewall by /deploy or /push
    ("POST", "/api/acme/accounts"),
    ("PUT", "/api/acme/accounts/x"),
    ("POST", "/api/acme/certificates"),
    ("PUT", "/api/acme/certificates/x"),
    ("POST", "/api/aliases"),
    ("PUT", "/api/aliases/x"),
    ("POST", "/api/blueprints"),
    ("PUT", "/api/blueprints/x"),
    ("POST", "/api/blueprint-runs"),  # opens a run of a new firewall's set-up: a draft until start (policy.deploy)
    ("POST", "/api/categories"),
    ("PUT", "/api/categories/x"),
    ("POST", "/api/certificates/managed"),
    ("PUT", "/api/certificates/managed/x"),
    ("POST", "/api/groups"),
    ("PUT", "/api/groups/x"),
    ("PUT", "/api/hosts/x/variables"),
    ("POST", "/api/ipsec/tunnels"),
    ("PUT", "/api/ipsec/tunnels/x"),
    ("POST", "/api/one-to-one"),
    ("PUT", "/api/one-to-one/x"),
    ("POST", "/api/npt"),
    ("PUT", "/api/npt/x"),
    # 1.47 B-3: IDS/IPS profiles. Drafts, adopting, linking, confirming and taking a rollout back (right ids.write, prepare tier) change no other firewall; roll-out, undo,
    # retry and removal need ids.deploy (deploy tier) and are rollouts by that tier.
    ("POST", "/api/ids/profiles"),
    ("PUT", "/api/ids/profiles/x"),
    ("DELETE", "/api/ids/profiles/x"),
    ("POST", "/api/ids/profiles/adopt"),
    ("POST", "/api/ids/profiles/x/link"),
    ("POST", "/api/ids/profiles/x/confirm"),
    ("POST", "/api/ids/profiles/x/deployments/x/revert-now"),
    # 1.47 B-3b: the token of the rule-set sources and the draft of a wave roll-out (ids.write); start, advance, resume, abort and load-rules-now need ids.deploy
    ("PUT", "/api/ids/profiles/x/token"),
    ("DELETE", "/api/ids/profiles/x/token"),
    ("POST", "/api/ids/rollouts"),
    ("DELETE", "/api/ids/rollouts/x"),
    ("POST", "/api/ids/rollouts/x/confirm"),
    ("POST", "/api/openvpn/instances"),
    ("PUT", "/api/openvpn/instances/x"),
    ("POST", "/api/outbound-nat"),
    ("PUT", "/api/outbound-nat/x"),
    ("POST", "/api/policy-hierarchy/groups"),
    ("PUT", "/api/policy-hierarchy/groups/x"),
    ("POST", "/api/policy-hierarchy/rules"),
    ("PUT", "/api/policy-hierarchy/rules/x"),
    ("POST", "/api/port-forward"),
    ("PUT", "/api/port-forward/x"),
    ("POST", "/api/rollouts/plans"),
    ("PUT", "/api/rollouts/plans/x"),
    ("POST", "/api/rules"),
    ("PUT", "/api/rules/x"),
    # Guarded Change alpha: test profiles are drafts in OPNexus; the live preflight starts a read-only check job on the
    # firewall (no configuration change). Operations, aborts and acknowledgements are rollouts (policy.deploy).
    ("POST", "/api/guarded-change/profiles"),
    ("PUT", "/api/guarded-change/profiles/x"),
    ("DELETE", "/api/guarded-change/profiles/x"),
    ("POST", "/api/guarded-change/hosts/x/preflight"),
    ("POST", "/api/guarded-change/hosts/x/testip-suggest"),
    ("POST", "/api/guarded-change/hosts/x/preview"),
    ("POST", "/api/guarded-change/hosts/x/start-notes"),           # reads the database only (asked while the form is filled in)
    # Rule lifecycle (R22): owner, ticket, review date and "reviewed" are OPNexus's own data; only the expiry (policy.deploy) is a rollout
    ("PUT", "/api/rules/x/lifecycle"),
    ("POST", "/api/rules/x/lifecycle/clear"),
    ("POST", "/api/rules/x/lifecycle/recertify"),
    ("POST", "/api/report-schedules"), ("PUT", "/api/report-schedules/x"), ("DELETE", "/api/report-schedules/x"), ("POST", "/api/report-schedules/x/send"),     # 1.47 A-8: OPNexus's own record and a mail, prepare tier
    ("POST", "/api/hosts/x/baseline"), ("DELETE", "/api/hosts/x/baseline"), ("POST", "/api/hosts/x/baseline/compare"),     # 1.47 A-5: OPNexus's own record only, prepare tier
    ("POST", "/api/hosts/x/baseline/fix/preview"), ("POST", "/api/hosts/x/baseline/fix/network-batch"),   # 1.47 A-12: read the firewall, change nothing (prepare tier)
    ("POST", "/api/hosts/x/baseline/fix/x/confirm"),   # 1.47 A-12: "I still have access" for a fix already written (policy.write, like the other confirms)
    ("POST", "/api/wireguard/tunnels"),
    ("PUT", "/api/wireguard/tunnels/x"),
    # Adopting hand-made firewall objects: database only, nothing is written to a firewall
    ("POST", "/api/aliases/adopt"),
    ("POST", "/api/aliases/adopt-all"),
    ("POST", "/api/categories/adopt"),
    ("POST", "/api/categories/adopt-all"),
    ("POST", "/api/one-to-one/adopt"),
    ("POST", "/api/one-to-one/adopt-all"),
    ("POST", "/api/npt/adopt"),
    ("POST", "/api/npt/adopt-all"),
    ("POST", "/api/outbound-nat/adopt"),
    ("POST", "/api/outbound-nat/adopt-all"),
    ("POST", "/api/port-forward/adopt"),
    ("POST", "/api/port-forward/adopt-all"),
    ("POST", "/api/rules/adopt"),
    ("POST", "/api/adopt/apply"),       # 1.48: the take-over assistant, database only
    # 1.48 N2, block list: entries and its alias and rules are drafts in the database, rolled out over the alias and rule routes
    # (deploy right, approval); "check" only reads the firewalls. Writing route: /api/blocklist/end-connections (a rollout).
    ("POST", "/api/blocklist/check"),
    ("POST", "/api/blocklist/entries"),
    ("DELETE", "/api/blocklist/entries/x"),
    ("POST", "/api/blocklist/release"),
    ("POST", "/api/blocklist/setup"),
    # 1.47 B-2a: the drafts of the firewall accounts and groups (accounts.write, prepare tier): nothing is written to a firewall; a delete is refused while a firewall has the
    # object, "release" lets go of a firewall without touching it, the take-over only creates records. Rolling out is accounts.deploy (a rollout, administrators only).
    ("POST", "/api/fw-accounts"),
    ("PUT", "/api/fw-accounts/x"),
    ("DELETE", "/api/fw-accounts/x"),
    ("POST", "/api/fw-accounts/adopt"),
    ("POST", "/api/fw-accounts/adopt-all"),
    ("POST", "/api/fw-accounts/x/deployments/x/release"),
    ("POST", "/api/fw-groups"),
    ("PUT", "/api/fw-groups/x"),
    ("DELETE", "/api/fw-groups/x"),
    ("POST", "/api/fw-groups/x/ensure"),
    ("POST", "/api/fw-groups/x/deployments/x/release"),
    # Confirming or cancelling an open operation ("I still have access", cancel a preview, acknowledge)
    ("POST", "/api/aliases/x/confirm"),
    ("POST", "/api/categories/x/confirm"),
    ("POST", "/api/blueprint-runs/x/confirm"),
    ("POST", "/api/hosts/x/maintenance/x/acknowledge"),
    ("POST", "/api/hosts/x/maintenance/x/cancel"),
    ("POST", "/api/hosts/x/restore/x/cancel"),
    ("POST", "/api/hosts/x/restore/x/confirm"),
    ("POST", "/api/hosts/x/restore/x/handoff"),
    ("POST", "/api/hosts/x/rule-cleanup/x/cancel"),
    ("POST", "/api/hosts/x/rule-cleanup/x/confirm"),
    ("POST", "/api/rule-order/hosts/x/confirm"),  # "I still have access": session only, never a token (session-only flag in the route table)
    ("POST", "/api/one-to-one/x/confirm"),
    ("POST", "/api/npt/x/confirm"),
    ("POST", "/api/outbound-nat/x/confirm"),
    ("POST", "/api/policy-hierarchy/rules/x/confirm"),
    ("POST", "/api/port-forward/x/confirm"),
    ("POST", "/api/rules/x/confirm"),
    ("POST", "/api/rules/bulk/confirm"),
    ("POST", "/api/rule-order/hosts/x/links/repair"),  # only OPNexus's own records of which live rule belongs to a central rule  # the same decision as the single confirm, for several rules
    # Own account, session and theme (self-service for every role)
    ("POST", "/api/auth/2fa/disable"),
    ("POST", "/api/auth/2fa/enable"),
    ("POST", "/api/auth/2fa/setup"),
    ("POST", "/api/auth/change-password"),
    ("POST", "/api/auth/login"),
    ("POST", "/api/auth/logout"),
    # The standby's own door (HA): it has a sign-in of its own that admits local administrator accounts only (a signed cookie, no
    # session), so the session roles do not apply; on a node that is no standby every one of these answers NOT_STANDBY.
    ("POST", "/api/ha/standby/login"),
    ("POST", "/api/ha/standby/logout"),
    ("POST", "/api/ha/standby/promote"),
    # (the pair management under /api/system/ha/* is administration: /api/system is admin-only for operators and tokens below admin)
    ("PUT", "/api/settings"),
    ("PUT", "/api/settings/dashboard"),   # the own dashboard layout, like the theme (A-15)
    ("POST", "/api/tokens"),
    ("DELETE", "/api/tokens/x"),
    # Backups: reading a configuration into OPNexus' own storage
    ("POST", "/api/backups/run"),
    ("POST", "/api/hosts/x/backups"),
    # Read-only POSTs: previews, checks and diagnostics that change nothing on a firewall
    ("POST", "/api/compliance/check"),
    ("POST", "/api/config/import/plan"),
    ("POST", "/api/blueprint-runs/x/preview"),
    ("POST", "/api/groups/x/preview"),
    ("POST", "/api/hosts/x/compliance/check"),
    ("POST", "/api/hosts/x/diagnostics/dns"),
    ("POST", "/api/hosts/x/diagnostics/ping"),
    ("POST", "/api/hosts/x/diagnostics/portprobe"),
    ("POST", "/api/hosts/x/diagnostics/traceroute"),
    ("POST", "/api/hosts/x/dns/refresh"),
    ("POST", "/api/hosts/x/dns/core-probe"),  # makes the firewall ask its own DNS about one of its own names; audited once per press, rate limited (1.46 S3-2)
    ("POST", "/api/hosts/x/dns/blocklist-test"),  # makes the firewall match a name against its blocklist file; nothing is written (R30, WP-17)
    ("POST", "/api/dns/resolve"),                  # makes up to 20 firewalls look a name up; audited per firewall, rate limited (R30, WP-17)
    ("POST", "/api/hosts/x/maintenance/carp-preview"),
    ("POST", "/api/hosts/x/maintenance/check-updates"),
    ("POST", "/api/hosts/x/maintenance/preview"),
    ("POST", "/api/hosts/x/network/changes/preview"),
    ("POST", "/api/hosts/x/network/exists"),   # RV29: one live search of the partner, only the verdict leaves
    ("POST", "/api/hosts/x/csv/x/parse"),   # reads a CSV file and the firewall, writes nothing (P2-19)
    ("POST", "/api/hosts/x/dhcp/migration/batch"),   # reads the ISC configuration and the Kea objects, writes nothing; the rows go to the batch routes (P2-20)
    ("POST", "/api/hosts/x/network/batches/preview"),   # plans up to 100 DNS/DHCP changes against the firewall; reads only (P2-06)
    ("POST", "/api/hosts/x/ha-sync/restart/preview"),   # reads the HA settings and the partner list, writes nothing (1.45 K3)
    ("POST", "/api/hosts/x/dhcp/leases/delete/preview"),   # reads the lease table and the Kea subnets, writes nothing (1.46 K6; needs hosts.leases)
    ("POST", "/api/hosts/x/restore/preview"),
    ("POST", "/api/hosts/x/rule-cleanup/preview"),
    ("POST", "/api/mcp"),
    ("POST", "/api/rollouts/plans/x/preview"),
    # Deleting a draft-only object that is never deployed itself (groups, hierarchy groups, rollout plans)
    ("DELETE", "/api/blueprints/x"),
    ("DELETE", "/api/groups/x"),
    ("DELETE", "/api/policy-hierarchy/groups/x"),
    ("DELETE", "/api/rollouts/plans/x"),
    # Reordering inside the policy hierarchy: a draft until deployed
    ("PUT", "/api/policy-hierarchy/groups/x/rules/x/order"),
    ("POST", "/api/policy-hierarchy/rules/x/move"),
    # Pausing a firmware run and switching a plan off: the safe direction, deliberately not a rollout
    ("POST", "/api/rollouts/plans/x/deactivate"),
    ("POST", "/api/rollouts/runs/x/pause")
}


def _write_routes():
    for path, operations in app.openapi()["paths"].items():
        for method in operations:
            method = method.upper()
            if method not in ("GET", "HEAD", "OPTIONS"):
                yield method, re.sub(r"\{[^}]+\}", "x", path)


def test_every_write_route_has_an_explicit_operator_decision():
    unclassified = sorted(
        (m, p) for m, p in _write_routes()
        if not is_rollout(m, p) and not operator_denies(m, p) and (m, p) not in OPERATOR_ALLOWED_WRITES
    )
    assert not unclassified, (
        "New write routes without a rights decision. Add them to _ROLLOUT_POST/_ROLLOUT_DELETE (changes the fleet), "
        "_ADMIN_ONLY_WRITES (changes access/destinations) or, if an operator may do it, to OPERATOR_ALLOWED_WRITES: "
        + str(unclassified)
    )


def test_the_allow_list_stays_honest():
    existing = set(_write_routes())
    stale = sorted(OPERATOR_ALLOWED_WRITES - existing)
    assert not stale, f"routes that no longer exist: {stale}"
    now_covered = sorted((m, p) for m, p in OPERATOR_ALLOWED_WRITES if is_rollout(m, p) or operator_denies(m, p))
    assert not now_covered, f"already covered by the rights rules, remove from the allow-list: {now_covered}"
