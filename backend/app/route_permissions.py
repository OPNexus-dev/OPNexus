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
    # ── addresses
    ('GET', '/api/addresses', 'hosts.read', ''),   # search over the caches; MAC addresses and ISC assignments only for a caller with hosts.leases (audited) (P2-11)
    ('GET', '/api/addresses/conflicts', 'hosts.read', ''),   # hints from the caches, no firewall call (P2-11)
    ('GET', '/api/addresses/leases', 'hosts.leases', ''),   # personal data: live lease search over at most 10 firewalls, audited, never stored (P2-11)
    ('GET', '/api/addresses/networks', 'hosts.read', ''),   # the IPv4 networks the firewalls have interfaces in, for the free-address search (no firewall call)
    ('GET', '/api/addresses/free', 'hosts.read', ''),   # network-wide free addresses over every firewall's configuration; with hosts.leases also the live leases (audited)
    ('GET', '/api/hosts/{host_id}/dhcp/free', 'hosts.read', ''),   # free addresses outside the pools; with hosts.leases also the live leases (audited) (P2-11)
    # ── adopt_routes
    ('POST', '/api/aliases/adopt', 'policy.write', ''),
    ('POST', '/api/aliases/adopt-all', 'policy.write', ''),
    ('GET', '/api/aliases/unmanaged', 'policy.read', ''),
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
    ('POST', '/api/aliases', 'policy.write', ''),
    ('DELETE', '/api/aliases/{alias_id}', 'policy.deploy', ''),
    ('PUT', '/api/aliases/{alias_id}', 'policy.write', ''),
    ('GET', '/api/aliases/{alias_id}/capacity-check', 'policy.read', ''),
    ('POST', '/api/aliases/{alias_id}/confirm', 'policy.write', ''),
    ('POST', '/api/aliases/{alias_id}/deploy', 'policy.deploy', ''),
    ('POST', '/api/aliases/{alias_id}/deployments/{host_id}/remove', 'policy.deploy', ''),
    ('POST', '/api/aliases/{alias_id}/deployments/{host_id}/retry-rollback', 'policy.deploy', ''),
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
    # ── auth
    ('GET', '/api/auth/2fa', SELF, 's'),
    ('POST', '/api/auth/2fa/disable', SELF, 's'),
    ('POST', '/api/auth/2fa/enable', SELF, 's'),
    ('POST', '/api/auth/2fa/setup', SELF, 's'),
    ('POST', '/api/auth/change-password', SELF, 's'),
    ('POST', '/api/auth/login', PUBLIC, ''),
    ('POST', '/api/auth/logout', PUBLIC, ''),
    ('GET', '/api/auth/me', PUBLIC, ''),
    # ── backups
    ('POST', '/api/backups/run', 'backups.run', ''),
    ('GET', '/api/backups/status', 'backups.read', ''),
    ('GET', '/api/hosts/{host_id}/backup-diff', 'backups.read', ''),
    ('GET', '/api/settings/backups', 'settings.view', ''),
    ('PUT', '/api/settings/backups', 'backups.settings', ''),
    ('POST', '/api/settings/backups/test-offsite', 'backups.settings', ''),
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
    ('POST', '/api/hosts/tls-probe', 'hosts.manage', ''),
    ('DELETE', '/api/hosts/{host_id}', 'hosts.manage', ''),
    ('GET', '/api/hosts/{host_id}', 'hosts.read', ''),
    ('PATCH', '/api/hosts/{host_id}', 'hosts.manage', ''),
    ('GET', '/api/hosts/{host_id}/aliases', 'hosts.read', ''),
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
    ('POST', '/api/hosts/{host_id}/maintenance/carp-execute', 'maintenance.execute', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/carp-preview', 'maintenance.plan', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/check-updates', 'maintenance.plan', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/execute', 'maintenance.execute', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/preview', 'maintenance.plan', ''),
    ('GET', '/api/hosts/{host_id}/maintenance/progress', 'maintenance.read', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/{operation_id}/acknowledge', 'maintenance.plan', ''),
    ('POST', '/api/hosts/{host_id}/maintenance/{operation_id}/cancel', 'maintenance.plan', ''),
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
    ('GET', '/api/outbound-nat/{rule_id}/preview', 'policy.read', ''),
    ('GET', '/api/outbound-nat/{rule_id}/revisions', 'policy.read', ''),
    # ── overlay
    ('GET', '/api/overlay', 'settings.read', ''),
    ('POST', '/api/overlay/peers', 'settings.write', ''),
    ('DELETE', '/api/overlay/peers/{peer_id}', 'settings.write', ''),
    ('PATCH', '/api/overlay/peers/{peer_id}', 'settings.write', ''),
    ('GET', '/api/overlay/peers/{peer_id}/instructions', 'settings.view', ''),
    ('PUT', '/api/overlay/settings', 'settings.write', ''),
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
    # ── rule_order
    ('GET', '/api/rule-order/hosts/{host_id}', 'policy.read', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/confirm', 'policy.write', 's'),
    ('GET', '/api/rule-order/hosts/{host_id}/links', 'policy.read', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/links/repair', 'policy.write', ''),
    ('GET', '/api/rule-order/hosts/{host_id}/management-check', 'policy.read', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/move', 'policy.deploy', ''),
    ('POST', '/api/rule-order/hosts/{host_id}/revert', 'policy.deploy', ''),
    ('GET', '/api/rule-order/open', 'policy.read', ''),
    # ── rules
    ('GET', '/api/rules', 'policy.read', ''),
    ('POST', '/api/rules', 'policy.write', ''),
    ('POST', '/api/rules/adopt', 'policy.write', ''),
    ('POST', '/api/rules/bulk/confirm', 'policy.write', ''),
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
    ('GET', '/api/settings/system', 'system_settings.read', ''),
    ('PUT', '/api/settings/system', 'settings.write', ''),
    # ── snapshots
    ('GET', '/api/hosts/{host_id}/snapshots', 'hosts.read', ''),
    ('POST', '/api/hosts/{host_id}/snapshots', 'hosts.operate', ''),
    ('DELETE', '/api/hosts/{host_id}/snapshots/{snapshot_uuid}', 'hosts.operate', ''),
    # ── system
    ('GET', '/api/system/ha', 'ha.status', ''),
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
