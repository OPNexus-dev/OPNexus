"""The route table (R29): which permission each route needs. Deny by default: a route that is not listed here is refused.

One row per method and path template as FastAPI registers it. test_every_route_has_a_row fails when a route has none and
test_no_row_without_a_route when a row points at nothing, so this file is always the complete, reviewable list.

permission  a name from permissions.CATALOGUE, or PUBLIC / SELF / INTERNAL (see there)
flags       s  session only: no API token may call it (account, tokens, things that need a person at a browser)
            r  a POST that only reads: a read token may call it (MCP, import plan)
            a  SELF only: a token needs scope admin for it (the own display settings)

Generated once from the routes and the rules that used to decide this (docs/DESIGN-RBAC.md section 11); edit it by hand from here on.
"""
from app.permissions import INTERNAL, PUBLIC, SELF

ROUTES: tuple[tuple[str, str, str, str], ...] = (
    # ── fleet settings matrix (1.47 A-7): read from the stored configurations, nothing is asked of a firewall
    ('GET', '/api/fleet-settings', 'hosts.read', ''),   # every row but the user and group rows
    ('GET', '/api/fleet-settings/accounts', 'hosts.accounts', ''),   # personal data (user and group names): audited without content, no token below admin, not for MCP
    # ── addresses
    ('GET', '/api/addresses', 'hosts.read', ''),   # search over the caches; MAC addresses and ISC assignments only for a caller with hosts.leases (audited) (P2-11)
    ('GET', '/api/addresses/conflicts', 'hosts.read', ''),   # hints from the caches, no firewall call (P2-11)
    ('GET', '/api/addresses/leases', 'hosts.leases', ''),   # personal data: live lease search over at most 10 firewalls, audited, never stored (P2-11)
    ('GET', '/api/addresses/networks', 'hosts.read', ''),   # the IPv4 networks the firewalls have interfaces in, for the free-address search (no firewall call)
    ('GET', '/api/addresses/free', 'hosts.read', ''),   # network-wide free addresses over every firewall's configuration; with hosts.leases also the live leases (audited)
    ('GET', '/api/hosts/{host_id}/dhcp/free', 'hosts.read', ''),   # free addresses outside the pools; with hosts.leases also the live leases (audited) (P2-11)
    # ── take-over assistant (1.48): database records only, nothing is written to a firewall
    ('GET', '/api/adopt/overview', 'policy.read', ''),
    ('POST', '/api/adopt/apply', 'policy.write', ''),
    # ── adopt_routes
    ('POST', '/api/aliases/adopt', 'policy.write', ''),
    ('POST', '/api/aliases/adopt-all', 'policy.write', ''),
    ('GET', '/api/aliases/unmanaged', 'policy.read', ''),
    ('POST', '/api/categories/adopt', 'policy.write', ''),
    ('POST', '/api/categories/adopt-all', 'policy.write', ''),
    ('GET', '/api/categories/unmanaged', 'policy.read', ''),
    ('POST', '/api/npt/adopt', 'policy.write', ''),
    ('POST', '/api/npt/adopt-all', 'policy.write', ''),
    ('GET', '/api/npt/unmanaged', 'policy.read', ''),
    ('POST', '/api/one-to-one/adopt', 'policy.write', ''),
    ('POST', '/api/one-to-one/adopt-all', 'policy.write', ''),
    ('GET', '/api/one-to-one/unmanaged', 'policy.read', ''),
    ('POST', '/api/outbound-nat/adopt', 'policy.write', ''),
    ('POST', '/api/outbound-nat/adopt-all', 'policy.write', ''),
    ('GET', '/api/outbound-nat/unmanaged', 'policy.read', ''),
    ('POST', '/api/port-forward/adopt', 'policy.write', ''),
    ('POST', '/api/port-forward/adopt-all', 'policy.write', ''),
    ('GET', '/api/port-forward/unmanaged', 'policy.read', ''),
    # ── aliases
    ('GET', '/api/aliases', 'policy.read', ''),
    ('GET', '/api/aliases/geoip-status', 'policy.read', ''),
    ('GET', '/api/aliases/on-firewalls', 'policy.read', ''),
    ('POST', '/api/aliases', 'policy.write', ''),
    ('DELETE', '/api/aliases/{alias_id}', 'policy.deploy', ''),
    ('PUT', '/api/aliases/{alias_id}', 'policy.write', ''),
    ('GET', '/api/aliases/{alias_id}/capacity-check', 'policy.read', ''),
    ('POST', '/api/aliases/{alias_id}/confirm', 'policy.write', ''),
    ('POST', '/api/aliases/{alias_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/aliases/{alias_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/aliases/{alias_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    ('GET', '/api/aliases/{alias_id}/firewall-twins', 'policy.read', ''),
    ('GET', '/api/aliases/{alias_id}/live-state', 'policy.read', ''),
    ('GET', '/api/aliases/{alias_id}/loaded-check', 'policy.read', ''),
    ('GET', '/api/aliases/{alias_id}/management-check', 'policy.read', ''),
    ('GET', '/api/aliases/{alias_id}/preview', 'policy.read', ''),
    ('GET', '/api/aliases/{alias_id}/revisions', 'policy.read', ''),
    ('GET', '/api/aliases/{alias_id}/usage', 'policy.read', ''),
    # ── approval_settings
    ('GET', '/api/settings/approvals', 'approvals.read', ''),
    ('PUT', '/api/settings/approvals', 'settings.write', 's'),   # the duty's own switch: a person at a browser, never a token (F1, 1.43)
    # ── approvals (R18): asking may be done with a token; deciding never (a script is not a second pair of eyes)
    ('GET', '/api/approvals', 'approvals.read', ''),
    ('POST', '/api/approvals', 'approvals.request', ''),
    ('GET', '/api/approvals/summary', 'approvals.read', ''),
    ('GET', '/api/approvals/{approval_id}', 'approvals.read', ''),
    ('POST', '/api/approvals/{approval_id}/approve', 'approvals.decide', 's'),
    ('POST', '/api/approvals/{approval_id}/reject', 'approvals.decide', 's'),
    ('POST', '/api/approvals/{approval_id}/withdraw', 'approvals.request', ''),
    # ── audit
    ('GET', '/api/audit', 'audit.read', ''),
    ('GET', '/api/audit/changes', 'audit.read', ''),
    # ── audit_export
    ('GET', '/api/settings/audit-export', 'settings.view', ''),
    ('PUT', '/api/settings/audit-export', 'audit.export', ''),
    ('POST', '/api/settings/audit-export/test', 'audit.export', ''),
    # ── block list (1.48, N2): entries and the set-up change drafts only; ending open connections writes to firewalls
    ('GET', '/api/blocklist', 'policy.read', ''),
    ('POST', '/api/blocklist/check', 'policy.write', ''),   # reads every firewall and names protected addresses: only for who may add an entry
    ('POST', '/api/blocklist/end-connections', 'policy.deploy', ''),
    ('POST', '/api/blocklist/entries', 'policy.write', ''),
    ('DELETE', '/api/blocklist/entries/{entry_id}', 'policy.write', ''),
    ('POST', '/api/blocklist/release', 'policy.write', ''),
    ('POST', '/api/blocklist/setup', 'policy.write', ''),
    ('GET', '/api/blocklist/shadowing', 'policy.read', ''),
    # ── auth
    ('GET', '/api/auth/2fa', SELF, 's'),
    ('POST', '/api/auth/2fa/disable', SELF, 's'),
    ('POST', '/api/auth/2fa/enable', SELF, 's'),
    ('POST', '/api/auth/2fa/setup', SELF, 's'),
    ('POST', '/api/auth/change-password', SELF, 's'),
    ('POST', '/api/auth/login', PUBLIC, ''),
    ('POST', '/api/auth/logout', PUBLIC, ''),
    ('GET', '/api/auth/me', PUBLIC, ''),
    # ── configuration baselines (1.47 A-5): reading comes from the stored state / the stored backups; setting, ending and comparing change OPNexus's own record only
    # ── scheduled reports by e-mail (1.47 A-8): reading shows recipient addresses (reports.read is "secret"); planning changes OPNexus's own record only. The rights of the
    #    planning account are checked again at every send; recipients outside the notification recipients and the device-group filter need settings.write (checked in the router).
    ('GET', '/api/report-schedules', 'reports.read', ''),
    ('POST', '/api/report-schedules', 'reports.plan', ''),
    ('GET', '/api/report-schedules/summary', 'reports.read', ''),
    ('PUT', '/api/report-schedules/{schedule_id}', 'reports.plan', ''),
    ('DELETE', '/api/report-schedules/{schedule_id}', 'reports.plan', ''),
    ('POST', '/api/report-schedules/{schedule_id}/send', 'reports.plan', ''),
    ('GET', '/api/baselines', 'backups.read', ''),
    ('GET', '/api/baselines/history', 'backups.read', ''),
    ('GET', '/api/hosts/{host_id}/baseline', 'backups.read', ''),
    ('GET', '/api/hosts/{host_id}/baseline/diff', 'backups.read', ''),   # the user and group values only with hosts.accounts (checked in the router, audited without content)
    ('POST', '/api/hosts/{host_id}/baseline', 'backups.baseline', ''),
    ('DELETE', '/api/hosts/{host_id}/baseline', 'backups.baseline', ''),
    ('POST', '/api/hosts/{host_id}/baseline/compare', 'backups.baseline', ''),
    # 1.47 A-12: fix a deviation (write the object back that OPNexus rolled out). The plan reads no firewall and no value; the preview reads the firewall once per object;
    # the fix needs backups.baseline as well (checked in the router) and is register entry baseline.fix; the confirmation is a way back (never blocked).
    ('GET', '/api/hosts/{host_id}/baseline/fix-plan', 'backups.read', ''),
    ('POST', '/api/hosts/{host_id}/baseline/fix/preview', 'hosts.prepare', ''),
    ('POST', '/api/hosts/{host_id}/baseline/fix/network-batch', 'hosts.prepare', ''),   # S15: the DNS rows as the body of a batch change; reads no firewall, writes nothing
    ('POST', '/api/hosts/{host_id}/baseline/fix', 'policy.deploy', ''),
    ('POST', '/api/hosts/{host_id}/baseline/fix/{fix_id}/confirm', 'policy.write', ''),
    # ── backups
    ('POST', '/api/backups/run', 'backups.run', ''),
    ('GET', '/api/backups/status', 'backups.read', ''),
    ('GET', '/api/hosts/{host_id}/backup-diff', 'backups.read', ''),
    ('GET', '/api/settings/backups', 'settings.view', ''),
    ('PUT', '/api/settings/backups', 'backups.settings', ''),
    ('POST', '/api/settings/backups/test-offsite', 'backups.settings', ''),
    # ── git export of the backups (1.47 A-11): the settings show the remote address, so they need settings.view (admin); changing and running need backups.settings (admin, like the offsite copy)
    ('GET', '/api/settings/git-export', 'settings.view', ''),
    ('PUT', '/api/settings/git-export', 'backups.settings', ''),
    ('POST', '/api/settings/git-export/run', 'backups.settings', ''),
    # ── blueprints
    ('GET', '/api/blueprints', 'policy.read', ''),
    ('POST', '/api/blueprints', 'policy.write', ''),
    ('DELETE', '/api/blueprints/{blueprint_id}', 'policy.write', ''),
    ('GET', '/api/blueprints/{blueprint_id}', 'policy.read', ''),
    ('PUT', '/api/blueprints/{blueprint_id}', 'policy.write', ''),
    ('GET', '/api/blueprints/{blueprint_id}/schema', 'policy.read', ''),
    # ── blueprint_runs
    ('GET', '/api/blueprint-runs', 'policy.read', ''),
    ('POST', '/api/blueprint-runs', 'policy.write', ''),
    ('GET', '/api/blueprint-runs/{run_id}', 'policy.read', ''),
    ('POST', '/api/blueprint-runs/{run_id}/abort', 'policy.deploy', 's'),
    ('POST', '/api/blueprint-runs/{run_id}/advance', 'policy.deploy', 's'),
    ('POST', '/api/blueprint-runs/{run_id}/confirm', 'policy.write', 's'),
    ('POST', '/api/blueprint-runs/{run_id}/preview', 'policy.read', 'r'),
    ('POST', '/api/blueprint-runs/{run_id}/start', 'policy.deploy', 's'),
    ('POST', '/api/blueprint-runs/{run_id}/verify', 'policy.deploy', 's'),
    # ── certificates
    ('GET', '/api/acme/accounts', 'certificates.read', ''),
    ('POST', '/api/acme/accounts', 'certificates.write', ''),
    ('DELETE', '/api/acme/accounts/{account_id}', 'certificates.deploy', ''),
    ('PUT', '/api/acme/accounts/{account_id}', 'certificates.write', ''),
    ('POST', '/api/acme/accounts/{account_id}/push', 'certificates.deploy', ''),
    ('POST', '/api/acme/accounts/{account_id}/register', 'certificates.deploy', ''),
    ('GET', '/api/acme/certificates', 'certificates.read', ''),
    ('POST', '/api/acme/certificates', 'certificates.write', ''),
    ('DELETE', '/api/acme/certificates/{request_id}', 'certificates.deploy', ''),
    ('PUT', '/api/acme/certificates/{request_id}', 'certificates.write', ''),
    ('POST', '/api/acme/certificates/{request_id}/poll', 'certificates.deploy', ''),
    ('POST', '/api/acme/certificates/{request_id}/push', 'certificates.deploy', ''),
    ('POST', '/api/acme/certificates/{request_id}/sign', 'certificates.deploy', ''),
    ('GET', '/api/certificates/managed', 'certificates.read', ''),
    ('POST', '/api/certificates/managed', 'certificates.write', ''),
    ('DELETE', '/api/certificates/managed/{cert_id}', 'certificates.deploy', ''),
    ('PUT', '/api/certificates/managed/{cert_id}', 'certificates.write', ''),
    ('POST', '/api/certificates/managed/{cert_id}/push', 'certificates.deploy', ''),
    # ── cluster
    ('GET', '/api/cluster/carp-events', 'hosts.read', ''),
    ('GET', '/api/cluster/ha', 'hosts.read', ''),
    # ── compliance
    ('GET', '/api/compliance', 'security.read', ''),
    ('POST', '/api/compliance/check', 'security.check', ''),
    ('GET', '/api/hosts/{host_id}/compliance', 'security.read', ''),
    ('POST', '/api/hosts/{host_id}/compliance/check', 'security.check', ''),
    ('GET', '/api/hosts/{host_id}/rule-hits', 'security.read', ''),
    # ── config_code
    ('GET', '/api/config/export', 'config.export', ''),
    ('POST', '/api/config/import/apply', 'config.apply', ''),
    ('POST', '/api/config/import/plan', 'config.export', 'r'),
    # ── dashboard
    ('GET', '/api/dashboard', 'hosts.read', ''),
    # ── dhcp
    ('GET', '/api/hosts/{host_id}/dhcp', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/dhcp/checks', 'hosts.read', ''),   # configuration only; leases are read only for a caller with hosts.leases
    ('GET', '/api/hosts/{host_id}/dhcp/leases', 'hosts.leases', ''),   # personal data (MAC addresses, device names): live only, never stored; no token below scope admin
    # 1.46 K6: forget ONE Kea lease. preview: reads the lease table (personal data), nothing is written; execute: register entry dhcp_lease.delete, needs hosts.leases as well (checked in the router)
    ('POST', '/api/hosts/{host_id}/dhcp/leases/delete', 'hosts.operate', ''),
    ('POST', '/api/hosts/{host_id}/dhcp/leases/delete/preview', 'hosts.leases', ''),
    # P2-01
    # P2-04
    # P2-07
    # P2-08
    ('GET', '/api/hosts/{host_id}/dhcp/usage', 'hosts.read', ''),   # pool use as numbers from the sampler, read from the database; no lease, no firewall call
    ('GET', '/api/hosts/{host_id}/dns/usage', 'hosts.read', ''),   # Unbound sums per 15 minutes from the sampler; numbers only (same package, listed here)
    # P2-09
    ('GET', '/api/hosts/{host_id}/dhcp/ha', 'hosts.read', ''),   # Kea HA settings of one node, configuration only, no secret
    ('GET', '/api/clusters/{cluster_name}/dhcp/ha', 'hosts.read', ''),   # reads every node of the cluster, writes nothing
    ('GET', '/api/hosts/{host_id}/dhcp/ha/state', 'hosts.read', ''),   # 1.45 K4: normalised Kea HA state from one read of the Kea log; no log line, MAC address or client id leaves
    # P2-10
    ('GET', '/api/hosts/{host_id}/dhcp/more', 'hosts.read', ''),   # radvd, relay, Kea v6, Kea DDNS: configuration only, no key
    # P2-13
    # ── dhcp-migration
    # (1.44 phase 2: P2-13 and P2-20 add their routes here)
    ('GET', '/api/hosts/{host_id}/dhcp/migration', 'hosts.read', ''),   # P2-13: the report; items with MAC addresses and names only for hosts.leases (audited), reads only
    # P2-20: the rows of the batch change of ONE interface (option values: hosts.prepare; hosts.read in the handler; assignments only with hosts.leases). READS ONLY: the batch routes write.
    ('POST', '/api/hosts/{host_id}/dhcp/migration/batch', 'hosts.prepare', ''),
    # H5 (e): "ISC is off, go on": reads the services fresh and the ISC configuration (interface names only), writes nothing, no approval entry
    ('GET', '/api/hosts/{host_id}/dhcp/migration/isc-state', 'hosts.read', ''),
    # ── diagnostics
    ('POST', '/api/hosts/{host_id}/diagnostics/dns', 'hosts.prepare', ''),
    ('POST', '/api/hosts/{host_id}/diagnostics/ping', 'hosts.prepare', ''),
    ('POST', '/api/hosts/{host_id}/diagnostics/portprobe', 'hosts.prepare', ''),
    ('POST', '/api/hosts/{host_id}/diagnostics/traceroute', 'hosts.prepare', ''),
    # ── dns
    ('GET', '/api/dns/blocklist-catalog', 'hosts.read', ''),   # 1.47 B-7: fixed list of known blocklist addresses with their licenses, from the code, no firewall call
    ('GET', '/api/dns/consistency', 'hosts.read', ''),   # hints over the cached inventories, no firewall call, writes nothing (WP-19)
    ('GET', '/api/dns/fleet', 'hosts.read', ''),
    ('GET', '/api/dns/records', 'hosts.read', ''),
    ('POST', '/api/dns/resolve', 'hosts.prepare', ''),   # makes up to 20 firewalls look one name up: audited per firewall, rate limited, writes nothing (WP-17)
    ('GET', '/api/hosts/{host_id}/dns', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/dns/blocklist-test', 'hosts.prepare', ''),   # makes the firewall match a name against its blocklist: reads, writes nothing (WP-17)
    ('POST', '/api/hosts/{host_id}/dns/refresh', 'hosts.read', 'r'),   # a POST that only reads: OPNexus reads the firewall again (R30, B4)
    ('GET', '/api/hosts/{host_id}/dns/stats', 'hosts.read', ''),   # sums of the Unbound counters, resets nothing (WP-17)
    # P2-01
    # P2-12
    ('GET', '/api/hosts/{host_id}/dns/upstreams', 'hosts.read', ''),   # configured upstreams + the infra cache of Unbound, read only
    ('GET', '/api/hosts/{host_id}/dns/core-usage', 'hosts.read', ''),   # who uses this firewall as DNS, by the configuration: networks and names only, no firewall write (1.46 S3-1)
    ('POST', '/api/hosts/{host_id}/dns/core-probe', 'hosts.prepare', ''),   # makes the firewall ask its own DNS about one of its own names: audited once per press, rate limited, writes nothing (1.46 S3-2)
    ('GET', '/api/hosts/{host_id}/dns/localdata', 'hosts.leases', ''),   # effective local data can hold DHCP client names: audited, throttled, never stored, not for MCP
    # ── gateways
    ('GET', '/api/hosts/{host_id}/gateways', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/gateways/api-rights', 'hosts.read', ''),
    ('PUT', '/api/hosts/{host_id}/gateways/{name}/alert', 'hosts.manage', ''),
    # ── governance
    ('GET', '/api/settings/governance', 'governance.read', ''),
    ('PUT', '/api/settings/governance', 'settings.write', ''),
    # ── groups
    ('GET', '/api/groups', 'policy.read', ''),
    ('POST', '/api/groups', 'policy.write', ''),
    ('DELETE', '/api/groups/{group_id}', 'policy.write', ''),
    ('PUT', '/api/groups/{group_id}', 'policy.write', ''),
    ('POST', '/api/groups/{group_id}/preview', 'policy.write', ''),
    # ── gui_access
    ('POST', '/api/hosts/{host_id}/gui-ticket', 'hosts.gui', 's'),
    ('GET', '/api/settings/gui-access', 'settings.view', 's'),
    ('PUT', '/api/settings/gui-access', 'settings.write', 's'),
    ('POST', '/internal/gui/end', INTERNAL, ''),
    ('POST', '/internal/gui/redeem', INTERNAL, ''),
    ('POST', '/internal/gui/revalidate', INTERNAL, ''),
    ('POST', '/internal/gui/write-check', INTERNAL, ''),
    ('POST', '/internal/gui/write-done', INTERNAL, ''),
    # ── ha_manage
    ('POST', '/api/system/ha/action', 'ha.manage', ''),
    ('POST', '/api/system/ha/init', 'ha.manage', ''),
    ('GET', '/api/system/ha/job', 'ha.status', ''),
    ('POST', '/api/system/ha/prepare', 'ha.manage', ''),
    ('POST', '/api/system/ha/suggest', 'ha.manage', ''),
    # ── ha_standby
    ('POST', '/api/ha/standby/login', PUBLIC, ''),
    ('POST', '/api/ha/standby/logout', PUBLIC, ''),
    ('POST', '/api/ha/standby/promote', PUBLIC, ''),
    ('GET', '/api/ha/standby/promote/job', PUBLIC, ''),
    ('GET', '/api/ha/standby/session', PUBLIC, ''),
    ('GET', '/api/ha/standby/status', PUBLIC, ''),
    # ── health
    ('GET', '/api/health', PUBLIC, ''),
    # ── hosts
    ('GET', '/api/hosts', 'hosts.read', ''),
    ('POST', '/api/hosts', 'hosts.manage', ''),
    ('POST', '/api/hosts/connection-test', 'hosts.manage', ''),
    ('POST', '/api/hosts/tls-probe', 'hosts.manage', ''),
    ('DELETE', '/api/hosts/{host_id}', 'hosts.manage', ''),
    ('GET', '/api/hosts/{host_id}', 'hosts.read', ''),
    ('PATCH', '/api/hosts/{host_id}', 'hosts.manage', ''),
    ('GET', '/api/hosts/{host_id}/aliases', 'hosts.read', ''),
    ('PUT', '/api/hosts/{host_id}/api-credentials', 'hosts.manage', ''),   # 1.48: new API key and secret, tried on the firewall before they are stored
    ('GET', '/api/hosts/{host_id}/backups', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/backups', 'hosts.prepare', ''),
    ('GET', '/api/hosts/{host_id}/backups/{backup_id}', 'backups.download', ''),
    ('GET', '/api/hosts/{host_id}/capacity', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/cas', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/certificates', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/firmware-info', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/interfaces', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/live-rules', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/protocols', 'hosts.read', ''),
    # ── ipsec
    ('GET', '/api/ipsec/tunnels', 'vpn.read', ''),
    ('POST', '/api/ipsec/tunnels', 'vpn.write', ''),
    ('DELETE', '/api/ipsec/tunnels/{tunnel_id}', 'vpn.deploy', ''),
    ('PUT', '/api/ipsec/tunnels/{tunnel_id}', 'vpn.write', ''),
    ('POST', '/api/ipsec/tunnels/{tunnel_id}/deploy', 'vpn.deploy', ''),
    ('POST', '/api/ipsec/tunnels/{tunnel_id}/deployments/{host_id}/remove', 'vpn.deploy', ''),
    ('GET', '/api/ipsec/tunnels/{tunnel_id}/management-check', 'vpn.read', ''),
    ('GET', '/api/ipsec/tunnels/{tunnel_id}/preview', 'vpn.read', ''),
    ('GET', '/api/ipsec/tunnels/{tunnel_id}/revisions', 'vpn.read', ''),
    # ── logs
    ('GET', '/api/logs', 'logs.read', ''),
    ('GET', '/api/logs/filter-options', 'logs.read', ''),
    ('GET', '/api/logs/settings', 'logs.read', ''),
    ('PUT', '/api/logs/settings', 'logs.settings', ''),
    ('GET', '/api/logs/stats', 'logs.read', ''),
    # ── maintenance
    ('GET', '/api/hosts/{host_id}/maintenance', 'maintenance.read', ''),
    ('GET', '/api/hosts/{host_id}/maintenance/checklist', 'maintenance.read', ''),
    ('GET', '/api/hosts/{host_id}/maintenance/firmware-runs', 'maintenance.read', ''),
    ('GET', '/api/hosts/{host_id}/maintenance/firmware-runs/{run_id}', 'maintenance.read', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/carp-execute', 'maintenance.execute', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/carp-preview', 'maintenance.plan', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/check-updates', 'maintenance.plan', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/execute', 'maintenance.execute', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/preview', 'maintenance.plan', ''),
    ('GET', '/api/hosts/{host_id}/maintenance/progress', 'maintenance.read', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/{operation_id}/acknowledge', 'maintenance.plan', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/{operation_id}/cancel', 'maintenance.plan', ''),
    ('GET', '/api/firmware-audit/latest', 'maintenance.read', ''),
    # ── maintenance_windows
    ('GET', '/api/maintenance-windows', 'maintenance.read', ''),
    ('POST', '/api/maintenance-windows', 'maintenance.execute', ''),
    ('DELETE', '/api/maintenance-windows/{window_id}', 'maintenance.execute', ''),
    ('GET', '/api/maintenance-windows/{window_id}', 'maintenance.read', ''),
    ('PUT', '/api/maintenance-windows/{window_id}', 'maintenance.execute', ''),
    ('POST', '/api/maintenance-windows/{window_id}/exceptions', 'maintenance.execute', ''),
    ('DELETE', '/api/maintenance-windows/{window_id}/exceptions/{exception_id}', 'maintenance.execute', ''),
    ('GET', '/api/maintenance-windows/{window_id}/occurrences', 'maintenance.read', ''),
    # ── mcp
    ('GET', '/api/mcp', 'mcp.use', ''),
    ('POST', '/api/mcp', 'mcp.use', 'r'),
    # ── metrics
    ('GET', '/api/metrics', 'metrics.read', ''),
    # ── network
    ('GET', '/api/hosts/{host_id}/network', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/network/changes', 'hosts.operate', ''),
    ('POST', '/api/hosts/{host_id}/network/changes/preview', 'hosts.prepare', ''),
    ('POST', '/api/hosts/{host_id}/network/exists', 'hosts.read', 'r'),   # RV29: does this object exist on the firewall (one live search; only the verdict and the names of differing fields leave)
    ('GET', '/api/hosts/{host_id}/network/item/{kind}/{item_uuid}', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/network/objects/{kind}', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/network/template/{kind}', 'hosts.read', ''),
    # ── network-undo (P2-21): reads one history entry and the live object, writes nothing; the counter-change runs through the normal routes.
    # The history entry is audit data (`audit.read` here); the handler asks for `hosts.read` as well (the live object is compared with it).
    ('GET', '/api/hosts/{host_id}/network/undo/{event_id}', 'audit.read', ''),
    # ── network-batch
    # preview: `hosts.prepare` AND, in the handler, `hosts.read` (the rows carry current values); execute: deploy tier, register entry network.batch_execute
    ('POST', '/api/hosts/{host_id}/network/batches', 'hosts.operate', ''),
    ('POST', '/api/hosts/{host_id}/network/batches/preview', 'hosts.prepare', ''),
    # 1.45 K2: puts a batch live that was saved with `defer_apply` (no content of its own: the rows were approved at the save; listed as an operation, not a register route)
    ('POST', '/api/hosts/{host_id}/network/batches/{batch_id}/apply', 'hosts.operate', ''),
    # ── ha-sync (1.45 K3): trigger OPNsense's own config sync (`core/hasync_status/restart/...` on the source). preview: reads only; execute: register entry ha_sync.restart
    ('POST', '/api/hosts/{host_id}/ha-sync/restart', 'hosts.operate', ''),
    ('POST', '/api/hosts/{host_id}/ha-sync/restart/preview', 'hosts.prepare', ''),
    ('GET', '/api/hosts/{host_id}/ha-sync/role', 'hosts.read', ''),   # RV30: is this firewall the sync source? reads this firewall's HA settings, writes nothing
    # ── network-csv
    # P2-19: the Unbound export holds no personal data; the others hold MAC addresses and device names (hosts.leases: no token below admin; audited, not for MCP).
    # The parse READS (the file and the firewall) and answers the rows of a batch change: it writes nothing, so it is no register route; the handler also needs hosts.read.
    ('GET', '/api/hosts/{host_id}/csv/dns_host', 'hosts.read', ''),
    ('GET', '/api/hosts/{host_id}/csv/kea_reservation', 'hosts.leases', ''),
    ('GET', '/api/hosts/{host_id}/csv/dhcp_host', 'hosts.leases', ''),
    ('GET', '/api/hosts/{host_id}/csv/isc_staticmap', 'hosts.leases', ''),
    ('POST', '/api/hosts/{host_id}/csv/{kind}/parse', 'hosts.prepare', ''),
    # ── network_drift
    ('GET', '/api/network/drift', 'hosts.read', ''),
    # ── notifications
    ('GET', '/api/notifications/channels', 'notifications.read', ''),
    ('POST', '/api/notifications/channels', 'settings.write', ''),
    ('DELETE', '/api/notifications/channels/{channel_id}', 'settings.write', ''),
    ('PUT', '/api/notifications/channels/{channel_id}', 'settings.write', ''),
    ('POST', '/api/notifications/channels/{channel_id}/test', 'settings.write', ''),
    ('GET', '/api/notifications/mutes', 'notifications.read', ''),
    ('POST', '/api/notifications/mutes', 'notifications.ack', ''),
    ('DELETE', '/api/notifications/mutes/{mute_id}', 'notifications.ack', ''),
    ('GET', '/api/notifications/problems', 'notifications.read', ''),
    ('DELETE', '/api/notifications/problems/{problem_id}/ack', 'notifications.ack', ''),
    ('POST', '/api/notifications/problems/{problem_id}/ack', 'notifications.ack', ''),
    ('GET', '/api/notifications/settings', 'notifications.read', ''),
    ('PUT', '/api/notifications/settings', 'settings.write', ''),
    ('POST', '/api/notifications/test', 'settings.write', ''),
    # ── oidc
    ('GET', '/api/auth/oidc/callback', PUBLIC, ''),
    ('GET', '/api/auth/oidc/config', PUBLIC, ''),
    ('GET', '/api/auth/oidc/start', PUBLIC, ''),
    ('GET', '/api/settings/oidc', 'settings.view', ''),
    ('PUT', '/api/settings/oidc', 'settings.write', ''),
    ('POST', '/api/settings/oidc/test', 'settings.write', ''),
    # ── firewall accounts and groups (1.47 B-2a): reading is personal data (hosts.accounts, no token below admin); changing a draft accounts.write; whatever changes a firewall
    #    (rollout, confirm, remove, retry, scramble the password, remove the OTP, revoke a key) accounts.deploy: administrators only
    ('GET', '/api/fw-accounts', 'hosts.accounts', ''),
    ('POST', '/api/fw-accounts', 'accounts.write', ''),
    ('GET', '/api/fw-accounts/fleet', 'hosts.accounts', ''),   # reads every firewall's accounts (no secret), audited without content
    ('GET', '/api/fw-accounts/unmanaged', 'hosts.accounts', ''),
    ('POST', '/api/fw-accounts/adopt', 'accounts.write', ''),   # only creates records; nothing is written to the firewall
    ('POST', '/api/fw-accounts/adopt-all', 'accounts.write', ''),
    ('GET', '/api/fw-accounts/{account_id}', 'hosts.accounts', ''),
    ('PUT', '/api/fw-accounts/{account_id}', 'accounts.write', ''),
    ('DELETE', '/api/fw-accounts/{account_id}', 'accounts.write', ''),   # the draft only: refused while a firewall still has the account
    ('GET', '/api/fw-accounts/{account_id}/preview', 'hosts.accounts', ''),
    ('GET', '/api/fw-accounts/{account_id}/revisions', 'hosts.accounts', ''),
    ('GET', '/api/fw-accounts/{account_id}/target-check', 'hosts.accounts', ''),
    ('POST', '/api/fw-accounts/{account_id}/deploy', 'accounts.deploy', ''),
    ('POST', '/api/fw-accounts/{account_id}/confirm', 'accounts.deploy', ''),
    ('POST', '/api/fw-accounts/{account_id}/deployments/{host_id}/remove', 'accounts.deploy', ''),
    ('POST', '/api/fw-accounts/{account_id}/deployments/{host_id}/retry-rollback', 'accounts.deploy', ''),
    ('POST', '/api/fw-accounts/{account_id}/deployments/{host_id}/release', 'accounts.write', ''),   # lets go of a firewall; nothing is written to it
    ('POST', '/api/fw-accounts/{account_id}/scramble-password', 'accounts.deploy', ''),
    ('POST', '/api/fw-accounts/{account_id}/otp/remove', 'accounts.deploy', ''),
    ('GET', '/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys', 'hosts.accounts', ''),
    # 1.47 B-2b: the actions that carry a SECRET: a person at a browser (flag s: no token), the person's own password asked again, nothing stored or logged; under the four-eyes duty they need a ticket (B-2c)
    ('POST', '/api/fw-accounts/{account_id}/password', 'accounts.deploy', 's'),   # a new firewall password for the account: in this call only
    ('POST', '/api/fw-accounts/{account_id}/otp/new', 'accounts.deploy', 's'),   # a new OTP seed, answered once
    ('POST', '/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys', 'accounts.deploy', 's'),   # a new API key and its secret, answered once
    ('POST', '/api/fw-accounts/{account_id}/secret-tickets', 'accounts.deploy', ''),   # B-2c: asks for (an approver grants) the ticket of one secret action; holds no secret
    ('GET', '/api/fw-accounts/{account_id}/secret-tickets', 'hosts.accounts', ''),   # the caller's own open tickets
    ('POST', '/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys/revoke', 'accounts.deploy', ''),
    ('GET', '/api/fw-groups', 'hosts.accounts', ''),
    ('POST', '/api/fw-groups', 'accounts.write', ''),
    ('PUT', '/api/fw-groups/{group_id}', 'accounts.write', ''),
    ('DELETE', '/api/fw-groups/{group_id}', 'accounts.write', ''),
    ('POST', '/api/fw-groups/{group_id}/ensure', 'accounts.write', ''),
    ('GET', '/api/fw-groups/{group_id}/preview', 'hosts.accounts', ''),
    ('GET', '/api/fw-groups/{group_id}/revisions', 'hosts.accounts', ''),
    ('GET', '/api/fw-groups/{group_id}/target-check', 'hosts.accounts', ''),
    ('POST', '/api/fw-groups/{group_id}/deploy', 'accounts.deploy', ''),
    ('POST', '/api/fw-groups/{group_id}/confirm', 'accounts.deploy', ''),
    ('POST', '/api/fw-groups/{group_id}/deployments/{host_id}/remove', 'accounts.deploy', ''),
    ('POST', '/api/fw-groups/{group_id}/deployments/{host_id}/retry-rollback', 'accounts.deploy', ''),
    ('POST', '/api/fw-groups/{group_id}/deployments/{host_id}/release', 'accounts.write', ''),
    ('GET', '/api/hosts/{host_id}/accounts/live', 'hosts.accounts', ''),   # the firewall's users and groups, reduced; audited without content
    ('GET', '/api/hosts/{host_id}/accounts/privileges', 'hosts.accounts', ''),
    # ── categories (1.47 B-1a)
    ('GET', '/api/categories', 'policy.read', ''),
    ('POST', '/api/categories', 'policy.write', ''),
    ('GET', '/api/categories/hosts/{host_id}/live', 'policy.read', ''),
    ('DELETE', '/api/categories/{category_id}', 'policy.deploy', ''),
    ('PUT', '/api/categories/{category_id}', 'policy.write', ''),
    ('POST', '/api/categories/{category_id}/confirm', 'policy.write', ''),
    ('POST', '/api/categories/{category_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/categories/{category_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/categories/{category_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    ('GET', '/api/categories/{category_id}/preview', 'policy.read', ''),
    ('GET', '/api/categories/{category_id}/revisions', 'policy.read', ''),
    ('GET', '/api/categories/{category_id}/target-check', 'policy.read', ''),
    ('GET', '/api/categories/{category_id}/usage', 'policy.read', ''),
    # ── npt (1.47 B-6)
    ('GET', '/api/npt', 'policy.read', ''),
    ('POST', '/api/npt', 'policy.write', ''),
    ('GET', '/api/npt/hosts/{host_id}/live', 'policy.read', ''),
    ('DELETE', '/api/npt/{rule_id}', 'policy.deploy', ''),
    ('PUT', '/api/npt/{rule_id}', 'policy.write', ''),
    ('POST', '/api/npt/{rule_id}/confirm', 'policy.write', ''),
    ('POST', '/api/npt/{rule_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/npt/{rule_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/npt/{rule_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    # ── ids profiles (1.47 B-3)
    ('GET', '/api/ids/profiles', 'hosts.read', ''),
    ('POST', '/api/ids/profiles', 'ids.write', ''),
    ('PUT', '/api/ids/profiles/{profile_id}', 'ids.write', ''),
    ('DELETE', '/api/ids/profiles/{profile_id}', 'ids.write', ''),
    ('GET', '/api/ids/profiles/{profile_id}/preview', 'hosts.read', ''),
    ('GET', '/api/ids/profiles/{profile_id}/revisions', 'hosts.read', ''),
    ('GET', '/api/ids/profiles/{profile_id}/target-check', 'hosts.read', ''),
    ('POST', '/api/ids/profiles/adopt', 'ids.write', ''),
    ('POST', '/api/ids/profiles/{profile_id}/link', 'ids.write', ''),
    ('GET', '/api/ids/hosts/{host_id}/live', 'hosts.read', ''),
    ('POST', '/api/ids/profiles/{profile_id}/deploy', 'ids.deploy', ''),
    ('POST', '/api/ids/profiles/{profile_id}/confirm', 'ids.write', ''),
    ('POST', '/api/ids/profiles/{profile_id}/deployments/{host_id}/revert-now', 'ids.write', ''),
    ('POST', '/api/ids/profiles/{profile_id}/deployments/{host_id}/undo', 'ids.deploy', ''),
    ('POST', '/api/ids/profiles/{profile_id}/deployments/{host_id}/retry-rollback', 'ids.deploy', ''),
    ('POST', '/api/ids/profiles/{profile_id}/deployments/{host_id}/remove', 'ids.deploy', ''),
    # ── ids download plan, token, rules now (1.47 B-3b)
    ('GET', '/api/ids/profiles/{profile_id}/download-plan', 'hosts.read', ''),
    ('PUT', '/api/ids/profiles/{profile_id}/token', 'ids.write', ''),
    ('DELETE', '/api/ids/profiles/{profile_id}/token', 'ids.write', ''),
    ('GET', '/api/ids/hosts/{host_id}/properties', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/ids/rules-update', 'ids.deploy', ''),
    # ── ids roll-outs (1.47 B-3b): a profile to several firewalls, in waves; the start is gated (register entry ids_rollouts.start, area ids)
    ('GET', '/api/ids/rollouts', 'hosts.read', ''),
    ('POST', '/api/ids/rollouts', 'ids.write', ''),
    ('GET', '/api/ids/rollouts/{job_id}', 'hosts.read', ''),
    ('GET', '/api/ids/rollouts/{job_id}/preview', 'hosts.read', ''),
    ('DELETE', '/api/ids/rollouts/{job_id}', 'ids.write', ''),
    ('POST', '/api/ids/rollouts/{job_id}/start', 'ids.deploy', ''),
    ('POST', '/api/ids/rollouts/{job_id}/confirm', 'ids.write', ''),
    ('POST', '/api/ids/rollouts/{job_id}/advance', 'ids.deploy', ''),
    ('POST', '/api/ids/rollouts/{job_id}/resume', 'ids.deploy', ''),
    ('POST', '/api/ids/rollouts/{job_id}/abort', 'ids.deploy', ''),
    ('GET', '/api/npt/{rule_id}/events', 'policy.read', ''),
    ('GET', '/api/npt/{rule_id}/management-check', 'policy.read', ''),
    ('GET', '/api/npt/{rule_id}/preview', 'policy.read', ''),
    ('GET', '/api/npt/{rule_id}/revisions', 'policy.read', ''),
    ('GET', '/api/npt/{rule_id}/target-check', 'policy.read', ''),
    # ── one_to_one
    ('GET', '/api/one-to-one', 'policy.read', ''),
    ('POST', '/api/one-to-one', 'policy.write', ''),
    ('GET', '/api/one-to-one/hosts/{host_id}/live', 'policy.read', ''),
    ('DELETE', '/api/one-to-one/{rule_id}', 'policy.deploy', ''),
    ('PUT', '/api/one-to-one/{rule_id}', 'policy.write', ''),
    ('POST', '/api/one-to-one/{rule_id}/confirm', 'policy.write', ''),
    ('POST', '/api/one-to-one/{rule_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/one-to-one/{rule_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/one-to-one/{rule_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    ('GET', '/api/one-to-one/{rule_id}/firewall-twins', 'policy.read', ''),
    ('GET', '/api/one-to-one/{rule_id}/management-check', 'policy.read', ''),
    ('GET', '/api/one-to-one/{rule_id}/preview', 'policy.read', ''),
    ('GET', '/api/one-to-one/{rule_id}/revisions', 'policy.read', ''),
    # ── openvpn
    ('GET', '/api/openvpn/instances', 'vpn.read', ''),
    ('POST', '/api/openvpn/instances', 'vpn.write', ''),
    ('DELETE', '/api/openvpn/instances/{instance_id}', 'vpn.deploy', ''),
    ('PUT', '/api/openvpn/instances/{instance_id}', 'vpn.write', ''),
    ('POST', '/api/openvpn/instances/{instance_id}/deploy', 'vpn.deploy', ''),
    ('POST', '/api/openvpn/instances/{instance_id}/deployments/{host_id}/remove', 'vpn.deploy', ''),
    ('GET', '/api/openvpn/instances/{instance_id}/management-check', 'vpn.read', ''),
    ('GET', '/api/openvpn/instances/{instance_id}/preview', 'vpn.read', ''),
    ('GET', '/api/openvpn/instances/{instance_id}/revisions', 'vpn.read', ''),
    # ── outbound_nat
    ('GET', '/api/outbound-nat', 'policy.read', ''),
    ('POST', '/api/outbound-nat', 'policy.write', ''),
    ('GET', '/api/outbound-nat/hosts/{host_id}/live', 'policy.read', ''),
    ('GET', '/api/outbound-nat/hosts/{host_id}/mode', 'policy.read', ''),
    ('DELETE', '/api/outbound-nat/{rule_id}', 'policy.deploy', ''),
    ('PUT', '/api/outbound-nat/{rule_id}', 'policy.write', ''),
    ('POST', '/api/outbound-nat/{rule_id}/confirm', 'policy.write', ''),
    ('POST', '/api/outbound-nat/{rule_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/outbound-nat/{rule_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/outbound-nat/{rule_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    ('GET', '/api/outbound-nat/{rule_id}/firewall-twins', 'policy.read', ''),
    ('GET', '/api/outbound-nat/{rule_id}/preview', 'policy.read', ''),
    ('GET', '/api/outbound-nat/{rule_id}/revisions', 'policy.read', ''),
    # ── overlay
    ('GET', '/api/overlay', 'settings.read', ''),
    ('POST', '/api/overlay/peers', 'settings.write', ''),
    ('DELETE', '/api/overlay/peers/{peer_id}', 'settings.write', ''),
    ('PATCH', '/api/overlay/peers/{peer_id}', 'settings.write', ''),
    ('GET', '/api/overlay/peers/{peer_id}/instructions', 'settings.view', ''),
    ('PUT', '/api/overlay/settings', 'settings.write', ''),
    # ── plugin jobs (1.47 B-4 / A-14): install, remove, lock, unlock plugins as a fleet job. Nothing is written to a firewall before `start` (register entry plugin_jobs.start)
    ('POST', '/api/plugin-jobs', 'maintenance.plan', ''),   # a DRAFT (OPNexus' own record)
    ('GET', '/api/plugin-jobs', 'maintenance.read', ''),
    ('POST', '/api/plugin-jobs/preview', 'maintenance.plan', ''),   # reads the plugin cache and two cheap firmware GETs per firewall, writes nothing
    ('GET', '/api/plugin-jobs/{job_id}', 'maintenance.read', ''),
    ('DELETE', '/api/plugin-jobs/{job_id}', 'maintenance.plan', ''),   # only a draft
    ('GET', '/api/plugin-jobs/{job_id}/preview', 'maintenance.read', ''),   # the stored preview, reads the cache and cheap GETs, writes nothing
    ('POST', '/api/plugin-jobs/{job_id}/start', 'maintenance.execute', ''),   # the approval duty (area plugins) sits here
    ('POST', '/api/plugin-jobs/{job_id}/resume', 'maintenance.execute', ''),
    ('POST', '/api/plugin-jobs/{job_id}/cancel', 'maintenance.plan', ''),   # stops; never writes
    ('POST', '/api/plugin-jobs/{job_id}/undo', 'maintenance.plan', ''),   # a NEW draft with the opposite action
    # ── setting roll-outs (1.47 A-13): put a tunable or a log target from the fleet matrix on many firewalls, in waves. Nothing is written to a firewall before `start`
    # (register entry setting_rollouts.start, area system); every write is the single network change path
    ('GET', '/api/setting-rollouts/rows', 'hosts.read', ''),   # the live cells of one matrix row: reads the firewalls, writes nothing
    ('POST', '/api/setting-rollouts/preview', 'hosts.prepare', ''),   # reads the firewalls (the preview of the single path per firewall), writes nothing
    ('POST', '/api/setting-rollouts', 'hosts.prepare', ''),   # a DRAFT (OPNexus' own record)
    ('GET', '/api/setting-rollouts', 'hosts.read', ''),
    ('GET', '/api/setting-rollouts/{job_id}', 'hosts.read', ''),
    ('DELETE', '/api/setting-rollouts/{job_id}', 'hosts.prepare', ''),   # only a draft
    ('GET', '/api/setting-rollouts/{job_id}/preview', 'hosts.read', ''),   # the stored roll-out against the firewalls now, writes nothing
    ('POST', '/api/setting-rollouts/{job_id}/start', 'hosts.operate', ''),   # the approval duty (area system) sits here
    ('POST', '/api/setting-rollouts/{job_id}/resume', 'hosts.operate', ''),
    ('POST', '/api/setting-rollouts/{job_id}/confirm', 'hosts.prepare', ''),   # keeps what a wave wrote
    ('POST', '/api/setting-rollouts/{job_id}/revert', 'hosts.prepare', ''),   # the counter-changes of the wave, through the single path
    ('POST', '/api/setting-rollouts/{job_id}/cancel', 'hosts.prepare', ''),   # stops; never writes
    ('POST', '/api/setting-rollouts/{job_id}/undo', 'hosts.prepare', ''),   # a NEW draft that puts the firewalls back
    ('GET', '/api/plugins/catalogue', 'hosts.read', ''),   # the plugins the chosen firewalls offer, from the cache of the inventory
    # ── plugin_inventory (1.46 P2): reads the firewalls (GET and one search), writes nothing, stores nothing
    ('GET', '/api/ids/fleet', 'hosts.read', ''),   # IDS/IPS (Suricata) state per firewall + pair findings; counts and dates only, no alert content
    ('GET', '/api/plugins/fleet', 'hosts.read', ''),   # installed plugins per firewall, matrix and pair/fleet differences
    # ── policy_hierarchy
    ('GET', '/api/policy-hierarchy/groups/{group_id}/reassert-check', 'policy.read', ''),
    ('POST', '/api/policy-hierarchy/groups/{group_id}/reassert-ordering', 'policy.deploy', ''),
    ('PUT', '/api/policy-hierarchy/groups/{group_id}/rules/{rulebase}/order', 'policy.write', ''),
    ('GET', '/api/policy-hierarchy/rules', 'policy.read', ''),
    ('POST', '/api/policy-hierarchy/rules', 'policy.write', ''),
    ('DELETE', '/api/policy-hierarchy/rules/{rule_id}', 'policy.deploy', ''),
    ('PUT', '/api/policy-hierarchy/rules/{rule_id}', 'policy.write', ''),
    ('POST', '/api/policy-hierarchy/rules/{rule_id}/confirm', 'policy.write', ''),
    ('POST', '/api/policy-hierarchy/rules/{rule_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/policy-hierarchy/rules/{rule_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/policy-hierarchy/rules/{rule_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    ('GET', '/api/policy-hierarchy/rules/{rule_id}/firewall-twins', 'policy.read', ''),
    ('GET', '/api/policy-hierarchy/rules/{rule_id}/live-state', 'policy.read', ''),
    ('GET', '/api/policy-hierarchy/rules/{rule_id}/management-check', 'policy.read', ''),
    ('POST', '/api/policy-hierarchy/rules/{rule_id}/move', 'policy.write', ''),
    ('GET', '/api/policy-hierarchy/rules/{rule_id}/preview', 'policy.read', ''),
    ('GET', '/api/policy-hierarchy/rules/{rule_id}/revisions', 'policy.read', ''),
    # ── policy_hierarchy_groups
    ('GET', '/api/policy-hierarchy/groups', 'policy.read', ''),
    ('POST', '/api/policy-hierarchy/groups', 'policy.write', ''),
    ('DELETE', '/api/policy-hierarchy/groups/{group_id}', 'policy.write', ''),
    ('PUT', '/api/policy-hierarchy/groups/{group_id}', 'policy.write', ''),
    # ── port_forward
    ('GET', '/api/port-forward', 'policy.read', ''),
    ('POST', '/api/port-forward', 'policy.write', ''),
    ('GET', '/api/port-forward/hosts/{host_id}/live', 'policy.read', ''),
    ('DELETE', '/api/port-forward/{rule_id}', 'policy.deploy', ''),
    ('PUT', '/api/port-forward/{rule_id}', 'policy.write', ''),
    ('POST', '/api/port-forward/{rule_id}/confirm', 'policy.write', ''),
    ('POST', '/api/port-forward/{rule_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/port-forward/{rule_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/port-forward/{rule_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    ('GET', '/api/port-forward/{rule_id}/firewall-twins', 'policy.read', ''),
    ('GET', '/api/port-forward/{rule_id}/management-check', 'policy.read', ''),
    ('GET', '/api/port-forward/{rule_id}/preview', 'policy.read', ''),
    ('GET', '/api/port-forward/{rule_id}/revisions', 'policy.read', ''),
    # ── resource_samples
    ('GET', '/api/hosts/{host_id}/resource-samples', 'hosts.read', ''),
    # ── restore
    ('GET', '/api/hosts/{host_id}/restore', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/restore/preview', 'hosts.prepare', ''),
    ('GET', '/api/hosts/{host_id}/restore/{operation_id}', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/restore/{operation_id}/cancel', 'hosts.prepare', ''),
    ('POST', '/api/hosts/{host_id}/restore/{operation_id}/confirm', 'hosts.prepare', ''),
    ('POST', '/api/hosts/{host_id}/restore/{operation_id}/handoff', 'hosts.prepare', ''),
    # ── rollouts
    ('GET', '/api/rollouts/plans', 'maintenance.read', ''),
    ('POST', '/api/rollouts/plans', 'maintenance.plan', ''),
    ('DELETE', '/api/rollouts/plans/{plan_id}', 'maintenance.plan', ''),
    ('GET', '/api/rollouts/plans/{plan_id}', 'maintenance.read', ''),
    ('PUT', '/api/rollouts/plans/{plan_id}', 'maintenance.plan', ''),
    ('POST', '/api/rollouts/plans/{plan_id}/activate', 'maintenance.execute', ''),
    ('POST', '/api/rollouts/plans/{plan_id}/deactivate', 'maintenance.plan', ''),
    ('POST', '/api/rollouts/plans/{plan_id}/preview', 'maintenance.plan', ''),
    ('POST', '/api/rollouts/plans/{plan_id}/start', 'maintenance.execute', ''),
    ('GET', '/api/rollouts/runs', 'maintenance.read', ''),
    ('GET', '/api/rollouts/runs/{run_id}', 'maintenance.read', ''),
    ('POST', '/api/rollouts/runs/{run_id}/abort', 'maintenance.execute', ''),
    ('POST', '/api/rollouts/runs/{run_id}/approve', 'maintenance.execute', ''),
    ('POST', '/api/rollouts/runs/{run_id}/pause', 'maintenance.plan', ''),
    ('POST', '/api/rollouts/runs/{run_id}/resume', 'maintenance.execute', ''),
    ('POST', '/api/rollouts/runs/{run_id}/skip-host', 'maintenance.execute', ''),
    ('GET', '/api/rollouts/status', 'maintenance.read', ''),
    # ── rule_analysis
    ('GET', '/api/hosts/{host_id}/live-rules/{rule_uuid}/history', 'policy.read', ''),
    ('GET', '/api/hosts/{host_id}/rule-analysis/cleanup', 'policy.read', ''),
    ('GET', '/api/hosts/{host_id}/rule-analysis/match', 'policy.read', ''),
    ('GET', '/api/rule-analysis/match', 'policy.read', ''),
    # ── rule_cleanup
    ('GET', '/api/hosts/{host_id}/rule-cleanup', 'policy.read', ''),
    ('POST', '/api/hosts/{host_id}/rule-cleanup/items/{item_id}/restore', 'policy.cleanup', ''),
    ('POST', '/api/hosts/{host_id}/rule-cleanup/preview', 'policy.write', ''),
    ('GET', '/api/hosts/{host_id}/rule-cleanup/{op_id}', 'policy.read', ''),
    ('POST', '/api/hosts/{host_id}/rule-cleanup/{op_id}/cancel', 'policy.write', ''),
    ('POST', '/api/hosts/{host_id}/rule-cleanup/{op_id}/confirm', 'policy.write', 's'),
    ('POST', '/api/hosts/{host_id}/rule-cleanup/{op_id}/deploy', 'policy.cleanup', ''),
    ('POST', '/api/hosts/{host_id}/rule-cleanup/{op_id}/retry', 'policy.cleanup', ''),
    ('POST', '/api/hosts/{host_id}/rule-cleanup/{op_id}/revert', 'policy.deploy', ''),
    # ── guarded_change (beta): its own rights since the release (guarded_change.read / .write / .operate)
    ('GET', '/api/guarded-change/hosts/{host_id}/capability', 'guarded_change.read', ''),
    ('GET', '/api/guarded-change/hosts/{host_id}/protection', 'guarded_change.read', ''),   # info + preflight: writes nothing
    ('POST', '/api/guarded-change/hosts/{host_id}/preflight', 'guarded_change.write', ''),
    ('POST', '/api/guarded-change/hosts/{host_id}/testip-suggest', 'guarded_change.write', ''),   # probes by ARP, writes nothing
    ('POST', '/api/guarded-change/hosts/{host_id}/preview', 'guarded_change.write', ''),   # B5.6: reads ruleset/states, writes nothing
    ('POST', '/api/guarded-change/hosts/{host_id}/start-notes', 'guarded_change.write', ''),   # review M13: reads the database only
    ('POST', '/api/guarded-change/hosts/{host_id}/selftest', 'hosts.manage', 's'),   # Beta 1.6: changes the firewall briefly
    ('GET', '/api/guarded-change/hosts/{host_id}/rules', 'guarded_change.read', ''),
    ('GET', '/api/guarded-change/hosts/{host_id}/wireguard', 'guarded_change.read', ''),   # Beta 2.2: read-only
    ('GET', '/api/guarded-change/hosts/{host_id}/interfaces', 'guarded_change.read', ''),  # plugin 0.1.39: source-interface choice
    ('GET', '/api/guarded-change/hosts/{host_id}/rules/{rule_id}/change', 'guarded_change.read', ''),  # deploy guarded: the change a rule makes
    ('GET', '/api/guarded-change/hosts/{host_id}/rules/{rule_id}/removal-change', 'guarded_change.read', ''),  # remove guarded: the delete of a deployed rule
    ('GET', '/api/guarded-change/locks', 'guarded_change.read', ''),
    ('GET', '/api/guarded-change/alerts', 'guarded_change.read', ''),
    ('POST', '/api/guarded-change/alerts/{alert_id}/acknowledge', 'guarded_change.operate', 's'),
    ('POST', '/api/guarded-change/alerts/{alert_id}/verify', 'guarded_change.operate', 's'),
    ('GET', '/api/guarded-change/operations', 'guarded_change.read', ''),
    ('POST', '/api/guarded-change/hosts/{host_id}/operations', 'guarded_change.operate', ''),   # B5.2: host-scoped, approval register
    ('GET', '/api/guarded-change/operations/{op_id}', 'guarded_change.read', ''),
    ('POST', '/api/guarded-change/operations/{op_id}/abort', 'guarded_change.operate', ''),
    ('POST', '/api/guarded-change/operations/{op_id}/keep', 'guarded_change.operate', 's'),   # basic protection: a person says "keep"
    ('POST', '/api/guarded-change/operations/{op_id}/acknowledge', 'guarded_change.operate', 's'),
    ('POST', '/api/guarded-change/operations/{op_id}/release-unverified', 'hosts.manage', 's'),   # admin only (r5, F15)
    ('POST', '/api/guarded-change/operations/{op_id}/resolve', 'guarded_change.operate', 's'),
    ('GET', '/api/guarded-change/profiles', 'guarded_change.read', ''),
    ('POST', '/api/guarded-change/profiles', 'guarded_change.write', ''),
    ('DELETE', '/api/guarded-change/profiles/{profile_id}', 'guarded_change.write', ''),
    ('PUT', '/api/guarded-change/profiles/{profile_id}', 'guarded_change.write', ''),
    ('GET', '/api/guarded-change/rollouts', 'guarded_change.read', ''),
    ('POST', '/api/guarded-change/rollouts', 'guarded_change.operate', ''),
    # ── rule_order
    ('GET', '/api/rule-order/hosts/{host_id}', 'policy.read', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/confirm', 'policy.write', 's'),
    ('GET', '/api/rule-order/hosts/{host_id}/links', 'policy.read', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/links/repair', 'policy.write', ''),
    ('GET', '/api/rule-order/hosts/{host_id}/management-check', 'policy.read', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/move', 'policy.deploy', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/revert', 'policy.deploy', ''),
    ('GET', '/api/rule-order/open', 'policy.read', ''),
    # ── pending confirmations (1.48 A1): the bar on every page. The list is filtered per kind by what the account may read; "take back now" only brings the
    #    automatic revert forward, with the right the confirmation of that kind needs.
    ('GET', '/api/pending-confirmations', 'hosts.read', ''),
    ('POST', '/api/pending-confirmations/accounts/{kind}/{entity_id}/revert', 'accounts.deploy', ''),
    ('POST', '/api/pending-confirmations/policy/{kind}/{entity_id}/revert', 'policy.write', ''),
    # ── rules
    ('GET', '/api/rules', 'policy.read', ''),
    ('POST', '/api/rules', 'policy.write', ''),
    ('POST', '/api/rules/adopt', 'policy.write', ''),
    ('POST', '/api/rules/bulk/confirm', 'policy.write', ''),
    ('POST', '/api/rules/bulk/delete', 'policy.deploy', ''),
    ('POST', '/api/rules/bulk/deploy', 'policy.deploy', ''),
    ('GET', '/api/rules/bulk/management-check', 'policy.read', ''),
    ('GET', '/api/rules/lifecycle', 'policy.read', ''),
    ('GET', '/api/rules/unmanaged', 'policy.read', ''),
    ('GET', '/api/rules/usage', 'policy.read', ''),
    ('DELETE', '/api/rules/{rule_id}', 'policy.deploy', ''),
    ('PUT', '/api/rules/{rule_id}', 'policy.write', ''),
    ('POST', '/api/rules/{rule_id}/confirm', 'policy.write', ''),
    ('POST', '/api/rules/{rule_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/rules/{rule_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/rules/{rule_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
    ('GET', '/api/rules/{rule_id}/lifecycle', 'policy.read', ''),
    ('GET', '/api/rules/{rule_id}/live-state', 'policy.read', ''),
    ('PUT', '/api/rules/{rule_id}/lifecycle', 'policy.write', ''),
    ('POST', '/api/rules/{rule_id}/lifecycle/clear', 'policy.write', ''),
    ('PUT', '/api/rules/{rule_id}/lifecycle/expiry', 'policy.deploy', ''),
    ('POST', '/api/rules/{rule_id}/lifecycle/recertify', 'policy.recertify', ''),
    ('POST', '/api/rules/{rule_id}/lifecycle/retry-expiry', 'policy.deploy', ''),
    ('GET', '/api/rules/{rule_id}/management-check', 'policy.read', ''),
    ('GET', '/api/rules/{rule_id}/overlap', 'policy.read', ''),
    ('GET', '/api/rules/{rule_id}/preview', 'policy.read', ''),
    ('GET', '/api/rules/{rule_id}/revisions', 'policy.read', ''),
    # ── scheduled_maintenance
    ('GET', '/api/hosts/{host_id}/maintenance/schedule', 'maintenance.read', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/schedule', 'maintenance.execute', ''),
    ('DELETE', '/api/hosts/{host_id}/maintenance/schedule/{schedule_id}', 'maintenance.execute', ''),
    # ── search
    ('GET', '/api/search', 'hosts.read', ''),
    # ── services
    ('GET', '/api/hosts/{host_id}/services', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/services/{name}/restart', 'hosts.operate', ''),
    ('POST', '/api/hosts/{host_id}/services/{name}/start', 'hosts.operate', ''),
    ('POST', '/api/hosts/{host_id}/services/{name}/stop', 'hosts.operate', ''),
    # ── settings
    ('GET', '/api/settings', SELF, ''),
    ('PUT', '/api/settings', SELF, 'a'),
    ('GET', '/api/settings/dashboard', SELF, ''),   # 1.47 A-15: the layout of the own dashboard
    ('PUT', '/api/settings/dashboard', SELF, 'a'),   # the own display setting, like the theme: a token needs scope admin
    ('GET', '/api/settings/dashboard-defaults', 'settings.view', ''),
    ('PUT', '/api/settings/dashboard-defaults/{scope}', 'settings.write', ''),
    ('DELETE', '/api/settings/dashboard-defaults/{scope}', 'settings.write', ''),
    ('GET', '/api/settings/system', 'system_settings.read', ''),
    ('GET', '/api/settings/system/storage', 'system_settings.read', ''),
    ('PUT', '/api/settings/system', 'settings.write', ''),
    # ── snapshots
    ('GET', '/api/hosts/{host_id}/snapshots', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/snapshots', 'hosts.operate', ''),
    ('DELETE', '/api/hosts/{host_id}/snapshots/{snapshot_uuid}', 'hosts.operate', ''),
    # ── system
    ('GET', '/api/system/ha', 'ha.status', ''),
    ('GET', '/api/system/proxy', 'system.status', ''),
    ('GET', '/api/system/proxy/pending', 'system.status', ''),
    ('POST', '/api/system/proxy/apply', 'system.update', 's'),   # addresses and ports: only a person in a browser (the confirmation needs one)
    ('POST', '/api/system/proxy/confirm', 'system.update', 's'),
    ('POST', '/api/system/proxy/plan', 'system.update', 's'),
    ('POST', '/api/system/proxy/revert', 'system.update', 's'),
    ('GET', '/api/system/update-check', 'system.status', ''),
    ('PUT', '/api/system/update-check', 'system.update', ''),
    ('GET', '/api/system/updater', 'system.status', ''),
    ('POST', '/api/system/updater/rollback', 'system.update', ''),
    ('POST', '/api/system/updater/update', 'system.update', ''),
    ('GET', '/api/system/version-check', 'system.read', ''),
    ('DELETE', '/api/system/web-certificate', 'system.update', ''),
    ('GET', '/api/system/web-certificate', 'system.status', ''),
    ('POST', '/api/system/web-certificate', 'system.update', ''),
    ('POST', '/api/system/web-certificate/check', 'system.update', ''),
    # ── tokens
    ('GET', '/api/tokens', SELF, 's'),
    ('POST', '/api/tokens', SELF, 's'),
    ('DELETE', '/api/tokens/{token_id}', SELF, 's'),
    # ── roles
    ('GET', '/api/permissions', 'users.read', ''),
    ('GET', '/api/roles', 'users.read', ''),
    ('POST', '/api/roles', 'roles.manage', ''),
    ('PUT', '/api/roles/{role_key}', 'roles.manage', ''),
    ('DELETE', '/api/roles/{role_key}', 'roles.manage', ''),
    # ── users
    ('GET', '/api/users', 'users.read', ''),
    ('POST', '/api/users', 'users.manage', ''),
    ('DELETE', '/api/users/{user_id}', 'users.manage', ''),
    ('POST', '/api/users/{user_id}/reset-2fa', 'users.manage', ''),
    ('POST', '/api/users/{user_id}/reset-password', 'users.manage', ''),
    ('PATCH', '/api/users/{user_id}/role', 'users.manage', ''),
    # ── variables
    ('GET', '/api/hosts/{host_id}/variables', 'hosts.read', ''),
    ('PUT', '/api/hosts/{host_id}/variables', 'hosts.prepare', ''),
    ('GET', '/api/interface-roles', 'hosts.read', ''),
    # ── wireguard
    ('GET', '/api/wireguard/tunnels', 'vpn.read', ''),
    ('POST', '/api/wireguard/tunnels', 'vpn.write', ''),
    ('DELETE', '/api/wireguard/tunnels/{tunnel_id}', 'vpn.deploy', ''),
    ('PUT', '/api/wireguard/tunnels/{tunnel_id}', 'vpn.write', ''),
    ('POST', '/api/wireguard/tunnels/{tunnel_id}/deploy', 'vpn.deploy', ''),
    ('POST', '/api/wireguard/tunnels/{tunnel_id}/deployments/{host_id}/remove', 'vpn.deploy', ''),
    ('GET', '/api/wireguard/tunnels/{tunnel_id}/management-check', 'vpn.read', ''),
    ('GET', '/api/wireguard/tunnels/{tunnel_id}/preview', 'vpn.read', ''),
    ('GET', '/api/wireguard/tunnels/{tunnel_id}/revisions', 'vpn.read', ''),
)
