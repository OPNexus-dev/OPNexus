<?php
/*
 * Guarded Change 0.1.24 (Beta 2.3): local access to the IPv4 address of ONE assigned interface (legacy config section
 * <interfaces>, what Interfaces > [name] edits), no API key. Only ipaddr and subnet are ever written.
 *   php gc_interfaces.php list                               0.1.39: every assigned interface {name, device, descr,
 *                                                            enable, ipaddr, subnet} - for the source interface choice
 *   php gc_interfaces.php get <ifname>                       {if, ipaddr, subnet, enable, descr} or null
 *   php gc_interfaces.php dhcp <ifname>                      0.1.25: DHCP ranges and fixed addresses that concern the
 *                                                            interface's network (dnsmasq, Kea, ISC dhcpd) - for the test IP
 *                                                            suggestion (never inside a pool, never a reservation)
 *   php gc_interfaces.php context <ifname>                   what depends on the interface: VIPs, DHCP (dnsmasq ranges,
 *                                                            Kea interfaces, legacy dhcpd), gateways, other networks
 *   php gc_interfaces.php set <ifname> '<json {ipaddr, subnet}>' '<json expected current>'
 *   php gc_interfaces.php restore <ifname> '<json {"pre": {...}, "post": {...}}>'   back to pre only if it still is post
 *   php gc_interfaces.php pending                            0.1.44: saved but unapplied changes (pending interface
 *                                                            list, dirty filter/interfaces) - refused at arm
 *   php gc_interfaces.php apply                              apply the pending interface changes like OPNsense's own
 *                                                            apply (interface_reset with the OLD configuration,
 *                                                            interface_configure, filter reload) - without the web GUI
 *                                                            restart (it would cut the API answer of this very request)
 * A write records the interface's previous configuration in OPNsense's pending-apply list
 * (/var/lib/php/tmp/.interfaces.apply), exactly as interfaces.php does, so the apply removes the old address.
 * Output: one JSON line.
 */
require_once('config.inc');
require_once('interfaces.inc');
require_once('filter.inc');
require_once('system.inc');
require_once('util.inc');
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;

const APPLY_LIST = '/var/lib/php/tmp/.interfaces.apply';

function done($arr, $code = 0)
{
    echo json_encode($arr) . PHP_EOL;
    exit($code);
}

function record($ifname)
{
    global $config;
    $i = $config['interfaces'][$ifname] ?? null;
    if (!is_array($i)) {
        return null;
    }
    return ['if' => (string)($i['if'] ?? ''), 'ipaddr' => (string)($i['ipaddr'] ?? ''),
            'subnet' => (string)($i['subnet'] ?? ''), 'enable' => isset($i['enable']) ? '1' : '0',
            'descr' => (string)($i['descr'] ?? ''), 'virtual' => isset($i['virtual']) ? '1' : '0',
            'type' => (string)($i['type'] ?? '')];
}

function same($a, $b)
{
    return ($a['ipaddr'] ?? null) === ($b['ipaddr'] ?? null) && ($a['subnet'] ?? null) === ($b['subnet'] ?? null);
}

function remember_old($ifname)
{
    /* what interfaces.php does on save: the configuration BEFORE the change, once per pending apply */
    global $config;
    $list = file_exists(APPLY_LIST) ? unserialize(file_get_contents(APPLY_LIST), ['allowed_classes' => false]) : [];
    if (!is_array($list)) {
        $list = [];
    }
    if (empty($list[$ifname])) {
        /* OPNsense 26.7 format (interfaces.php): the running devices, the old interface section, the PPPs */
        $list[$ifname] = ['devices' => get_real_interface($ifname, 'both'), 'ifcfg' => $config['interfaces'][$ifname],
                          'ppps' => config_read_array('ppps', 'ppp', false)];
    }
    file_safe(APPLY_LIST, serialize($list));
}

function write_addr($ifname, $ipaddr, $subnet, $why)
{
    global $config;
    remember_old($ifname);
    if ($ipaddr === '') {
        unset($config['interfaces'][$ifname]['ipaddr'], $config['interfaces'][$ifname]['subnet']);
    } else {
        $config['interfaces'][$ifname]['ipaddr'] = $ipaddr;
        $config['interfaces'][$ifname]['subnet'] = $subnet;
    }
    /* 0.1.46 (review L2): written under the lock the caller compared under - no other writer in between */
    Config::getInstance()->fromArray($config);
    Config::getInstance()->save(make_config_revision_entry($why));
    Config::getInstance()->unlock();
    mark_subsystem_dirty('interfaces');
}

$cmd = $argv[1] ?? '';
if ($cmd === 'pending') {
    /* 0.1.44 (review B6R-07): changes somebody SAVED but did not apply yet - Guarded Change's apply (interface apply, filter
       reload) would activate them too, and its rollback would not undo them */
    $list = file_exists(APPLY_LIST) ? unserialize(file_get_contents(APPLY_LIST), ['allowed_classes' => false]) : [];
    done(['status' => 'ok', 'interfaces_apply' => is_array($list) ? array_keys($list) : ['(unreadable)'],
          'dirty' => array_values(array_filter(['filter', 'interfaces'], 'is_subsystem_dirty'))]);
}
$ifname = $argv[2] ?? '';
if ($cmd === 'list') {
    global $config;
    $out = [];
    foreach ($config['interfaces'] ?? [] as $k => $i) {
        if (is_array($i) && preg_match('/^(wan|lan|opt[0-9]{1,3})$/', $k)) {
            $r = record($k);
            $out[] = ['name' => $k, 'device' => $r['if'], 'descr' => $r['descr'], 'enable' => $r['enable'],
                      'ipaddr' => $r['ipaddr'], 'subnet' => $r['subnet']];
        }
    }
    done(['status' => 'ok', 'interfaces' => $out]);
}
if ($cmd !== 'apply' && !preg_match('/^(wan|lan|opt[0-9]{1,3})$/', $ifname)) {
    done(['status' => 'bad_interface'], 1);
}
switch ($cmd) {
    case 'get':
        done(['status' => 'ok', 'interface' => $ifname, 'record' => record($ifname)]);
    case 'dhcp':
        global $config;
        $ranges = []; $fixed = []; $errors = [];
        $rec = record($ifname);
        $net = ($rec && $rec['ipaddr'] && is_ipaddrv4($rec['ipaddr'])) ? gen_subnet($rec['ipaddr'], $rec['subnet']) . '/' . $rec['subnet'] : '';
        $in = function ($ip) use ($net) { return $net !== '' && is_ipaddrv4($ip) && ip_in_subnet($ip, $net); };
        try {
            $d = new OPNsense\Dnsmasq\Dnsmasq();
            foreach ($d->dhcp_ranges->iterateItems() as $u => $r) {
                if ((string)$r->interface === $ifname || ($in((string)$r->start_addr) && $in((string)$r->end_addr))) {
                    $ranges[] = ['dnsmasq', (string)$r->start_addr, (string)$r->end_addr];
                }
            }
            foreach ($d->hosts->iterateItems() as $u => $h) {
                foreach (array_filter(explode(',', (string)$h->ip)) as $ip) {
                    if ($in(trim($ip))) { $fixed[] = trim($ip); }
                }
            }
        } catch (\Throwable $e) {
            $errors[] = 'Dnsmasq: ' . $e->getMessage();
        }
        try {
            $k = new OPNsense\Kea\KeaDhcpv4();
            foreach ($k->subnets->subnet4->iterateItems() as $u => $sn) {
                /* two networks overlap when one of them holds the other's address */
                $cidr = (string)$sn->subnet;
                if ($net === '' || strpos($cidr, '/') === false ||
                    !(ip_in_subnet(explode('/', $cidr)[0], $net) || ip_in_subnet(explode('/', $net)[0], $cidr))) {
                    continue;
                }
                foreach (preg_split('/[\s,]+\s*/', str_replace(' - ', '-', (string)$sn->pools)) as $pool) {
                    if (strpos($pool, '-') !== false) { [$a, $b] = explode('-', $pool, 2); $ranges[] = ['kea', trim($a), trim($b)]; }
                    elseif (strpos($pool, '/') !== false) { $ranges[] = ['kea', gen_subnet(explode('/', $pool)[0], explode('/', $pool)[1]), gen_subnet_max(explode('/', $pool)[0], explode('/', $pool)[1])]; }
                }
            }
            foreach ($k->reservations->reservation->iterateItems() as $u => $r) {
                if ($in((string)$r->ip_address)) { $fixed[] = (string)$r->ip_address; }
            }
        } catch (\Throwable $e) {
            $errors[] = 'Kea: ' . $e->getMessage();
        }
        $dh = $config['dhcpd'][$ifname] ?? null;
        if (is_array($dh)) {
            if (!empty($dh['range']['from']) && !empty($dh['range']['to'])) { $ranges[] = ['dhcpd', $dh['range']['from'], $dh['range']['to']]; }
            foreach ($dh['staticmap'] ?? [] as $m) { if (!empty($m['ipaddr']) && $in($m['ipaddr'])) { $fixed[] = $m['ipaddr']; } }
        }
        done(['status' => 'ok', 'interface' => $ifname, 'network' => $net, 'ranges' => $ranges, 'fixed' => array_values(array_unique($fixed)),
              'errors' => $errors]);
    case 'context':
        global $config;
        $vips = [];
        foreach ((new OPNsense\Interfaces\Vip())->vip->iterateItems() as $u => $v) {
            if ((string)$v->interface === $ifname) {
                $vips[] = (string)$v->subnet . ' (' . (string)$v->mode . ')';
            }
        }
        $dhcp = [];
        foreach ((new OPNsense\Dnsmasq\Dnsmasq())->dhcp_ranges->iterateItems() as $u => $r) {
            if ((string)$r->interface === $ifname) {
                $dhcp[] = 'dnsmasq range ' . (string)$r->start_addr . '-' . (string)$r->end_addr;
            }
        }
        try {
            $kea = new OPNsense\Kea\KeaDhcpv4();
            if ((string)$kea->general->enabled === '1' &&
                in_array($ifname, array_filter(explode(',', (string)$kea->general->interfaces)))) {
                $dhcp[] = 'Kea DHCPv4 serves this interface';
            }
        } catch (\Throwable $e) {
        }
        if (!empty($config['dhcpd'][$ifname]['enable'])) {
            $dhcp[] = 'ISC DHCPv4 (legacy) serves this interface';
        }
        $gws = [];
        foreach ((new OPNsense\Routing\Gateways())->gateway_item->iterateItems() as $u => $g) {
            if ((string)$g->interface === $ifname) {
                $gws[(string)$g->name] = ['gateway' => (string)$g->gateway, 'ipprotocol' => (string)$g->ipprotocol,
                                          'disabled' => (string)$g->disabled];
            }
        }
        $others = [];
        foreach ($config['interfaces'] as $k => $i) {
            if ($k !== $ifname && is_array($i) && !empty($i['ipaddr']) && is_ipaddrv4($i['ipaddr']) && !empty($i['subnet'])) {
                $others[$k] = ['if' => (string)$i['if'], 'net' => gen_subnet($i['ipaddr'], $i['subnet']) . '/' . $i['subnet']];
            }
        }
        done(['status' => 'ok', 'interface' => $ifname, 'vips' => $vips, 'dhcp' => $dhcp, 'gateways' => $gws,
              'other_networks' => $others]);
    case 'set':
        Config::getInstance()->lock();
        $config = parse_config();                 /* 0.1.44 (review B6R-11): the locked, current configuration */
        $now = record($ifname);
        $expected = json_decode($argv[4] ?? 'null', true);
        if ($now === null) {
            Config::getInstance()->unlock();
            done(['status' => 'not_found'], 3);
        }
        if (!is_array($expected) || $now != $expected) {
            Config::getInstance()->unlock();
            done(['status' => 'changed_since_arm', 'fields' => array_keys(array_diff_assoc($now, (array)$expected) + array_diff_assoc((array)$expected, $now))]);
        }
        $new = json_decode($argv[3], true);
        write_addr($ifname, (string)$new['ipaddr'], (string)$new['subnet'], "Guarded Change: IPv4 address of {$ifname}");
        done(['status' => 'ok', 'interface' => $ifname, 'record' => record($ifname)]);
    case 'restore':
        $in = json_decode($argv[3], true);
        Config::getInstance()->lock();            /* 0.1.44 (review B6R-11): compare under the lock, on the current file */
        $config = parse_config();
        $now = record($ifname);
        if ($now === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        if (same($now, $in['pre'])) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'already']);
        }
        if (!same($now, $in['post'])) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'conflict', 'current' => $now]);
        }
        write_addr($ifname, (string)$in['pre']['ipaddr'], (string)$in['pre']['subnet'],
                   "Guarded Change rollback: IPv4 address of {$ifname}");
        done(['status' => 'ok', 'outcome' => 'restored']);
    case 'apply':
        $list = file_exists(APPLY_LIST) ? unserialize(file_get_contents(APPLY_LIST), ['allowed_classes' => false]) : [];
        $list = is_array($list) ? $list : [];
        /* 0.1.46 (review L2): the operation's interface is applied even when the pending list is gone */
        if (preg_match('/^(wan|lan|opt[0-9]{1,3})$/', $ifname) && !isset($list[$ifname])) {
            $list[$ifname] = false;
        }
        if (!$list) {
            done(['status' => 'ok', 'applied' => []]);
        }
        $done = [];
        foreach ($list as $ifapply => $ifcfgo) {
            if (!is_array($ifcfgo) || !isset($ifcfgo['devices'], $ifcfgo['ifcfg'])) {
                $ifcfgo = false;                      /* unknown entry: reset from the running configuration */
            }
            interface_reset($ifapply, $ifcfgo, is_array($ifcfgo) && isset($ifcfgo['enable']));   /* as OPNsense */
            interface_configure(true, $ifapply, true);
            $done[] = $ifapply;
        }
        configd_run('filter reload');
        clear_subsystem_dirty('interfaces');
        @unlink(APPLY_LIST);
        done(['status' => 'ok', 'applied' => $done]);
    default:
        done(['status' => 'usage'], 1);
}
