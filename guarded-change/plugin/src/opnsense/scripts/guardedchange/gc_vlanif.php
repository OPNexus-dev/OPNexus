<?php
/*
 * Guarded Change 0.1.34 (night of 2026-12-08): a NEW VLAN network - one VLAN device (Interfaces > Devices > VLAN) assigned as
 * a new optN interface with a static IPv4 address. No API key. Output: one JSON line.
 *   php gc_vlanif.php context                             parents, VLANs, assigned interfaces with networks, next free optN
 *   php gc_vlanif.php find <marker>                       VLAN uuids and interface names whose description holds <marker>
 *   php gc_vlanif.php get <vlan uuid> <ifname>            the VLAN and the assignment as they are now (null if absent)
 *   php gc_vlanif.php add '<json {parent, tag, descr, ipaddr, subnet}>'    VLAN + assignment written, NOT applied
 *   php gc_vlanif.php apply <ifname>                      bring the VLAN device and the interface up (as OPNsense does:
 *                                                         vlan configure, interface_configure, registration, filter)
 *   php gc_vlanif.php remove '<json {vlan_uuid, ifname, vlanif, post}>'    only if both are still Guarded Change's (else
 *                                                         "conflict"); interface down, assignment and VLAN removed, the
 *                                                         device destroyed, filter reloaded
 * 0.1.43 - deleting an EXISTING VLAN network:
 *   php gc_vlanif.php snapshot <ifname>                   the assignment (complete config subtree), its VLAN (all fields),
 *                                                         every other place of the configuration that names the interface
 *   php gc_vlanif.php delete '<json {ifname, vlan_uuid, expected_interface, expected_vlan}>'   refused (changed_since_arm)
 *                                                         if either changed since arm; interface reset, assignment and VLAN
 *                                                         removed (device destroyed by the apply), NOT applied
 *   php gc_vlanif.php apply_delete                        vlan configure, registration, filter reload
 *   php gc_vlanif.php restore_deleted '<json {ifname, interface_cfg, vlan_uuid, vlan}>'   both re-created exactly (the
 *                                                         VLAN with its uuid) unless something else took their place
 *                                                         ("present_different"); applied like an add
 */
require_once('config.inc');
require_once('interfaces.inc');
require_once('filter.inc');
require_once('system.inc');
require_once('util.inc');
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;
use OPNsense\Interfaces\Vlan;

function done($arr, $code = 0)
{
    echo json_encode($arr) . PHP_EOL;
    exit($code);
}

function assigned()
{
    $out = [];
    foreach (Config::getInstance()->object()->interfaces->children() as $ifc) {
        $out[$ifc->getName()] = ['if' => (string)$ifc->if, 'ipaddr' => (string)$ifc->ipaddr, 'subnet' => (string)$ifc->subnet,
                                 'descr' => (string)$ifc->descr, 'enable' => isset($ifc->enable) ? '1' : '0'];
    }
    return $out;
}

function vlans()
{
    $out = [];
    foreach ((new Vlan())->vlan->iterateItems() as $u => $v) {
        $out[$u] = ['if' => (string)$v->if, 'tag' => (string)$v->tag, 'vlanif' => (string)$v->vlanif, 'descr' => (string)$v->descr];
    }
    return $out;
}

function vlan_flat($uuid)
{
    $node = (new Vlan())->getNodeByReference('vlan.' . $uuid);
    if ($node === null) {
        return null;
    }
    $out = [];
    foreach ($node->iterateItems() as $k => $v) {
        $out[$k] = (string)$v;
    }
    return $out;
}

/* every place of the configuration (outside <interfaces>) whose value names the interface: "optN", "optNip" or a comma
   list holding one of them - rules, NAT, gateways, virtual IPs, DHCP, groups, services. Conservative: any hit refuses. */
function references($ifname)
{
    global $config;
    $hits = [];
    $names = [$ifname, $ifname . 'ip'];
    $walk = function ($node, $path) use (&$walk, &$hits, $names) {
        if (is_array($node)) {
            foreach ($node as $k => $v) {
                $walk($v, $path . '/' . $k);
                if (count($hits) >= 20) {
                    return;
                }
            }
            return;
        }
        if (array_intersect(array_map('trim', explode(',', (string)$node)), $names)) {
            $hits[] = $path;
        }
    };
    foreach ($config as $sect => $node) {
        if (in_array($sect, ['interfaces', 'revision', 'version', 'theme'])) {
            continue;
        }
        if (is_array($node) && isset($node['interfaces']) && $sect === 'dhcpd') {
            continue;
        }
        if ($sect === 'dhcpd' || $sect === 'dhcpdv6') {           /* keyed by interface name: a DHCP server on it */
            if (isset($node[$ifname]) && is_array($node[$ifname])) {
                $hits[] = "/$sect/$ifname";
            }
        }
        $walk($node, '/' . $sect);
    }
    return array_values(array_unique($hits));
}

function rules_on($ifname)
{
    $hits = 0;
    foreach ((new OPNsense\Firewall\Filter())->rules->rule->iterateItems() as $u => $r) {
        if (in_array($ifname, explode(',', (string)$r->interface))) {
            $hits++;
        }
    }
    $c = Config::getInstance()->object();
    if (isset($c->filter)) {
        foreach ($c->filter->children() as $r) {
            if ($r->getName() === 'rule' && in_array($ifname, explode(',', (string)$r->interface))) {
                $hits++;
            }
        }
    }
    return $hits;
}

$cmd = $argv[1] ?? '';
switch ($cmd) {
    case 'context':
        $as = assigned();
        $n = 1;
        while (isset($as["opt{$n}"])) {
            $n++;
        }
        $parents = [];
        foreach (legacy_interfaces_details() as $dev => $d) {
            if (empty($d['vlan']) && preg_match('/^(vtnet|em|igb|ix|ixl|igc|re|bge|vmx|mlxen|cxl|ice)\d+$/', $dev)) {
                $parents[] = $dev;
            }
        }
        done(['status' => 'ok', 'assigned' => $as, 'vlans' => vlans(), 'parents' => $parents, 'next_ifname' => "opt{$n}"]);
    case 'find':
        $v = [];
        foreach (vlans() as $u => $x) {
            if (strpos($x['descr'], $argv[2]) !== false) {
                $v[] = $u;
            }
        }
        $i = [];
        foreach (assigned() as $k => $x) {
            if (strpos($x['descr'], $argv[2]) !== false) {
                $i[] = $k;
            }
        }
        done(['status' => 'ok', 'vlans' => $v, 'interfaces' => $i]);
    case 'get':
        $vl = vlans();
        $as = assigned();
        done(['status' => 'ok', 'vlan' => $vl[$argv[2]] ?? null, 'interface' => $as[$argv[3] ?? ''] ?? null]);
    case 'add':
        $in = json_decode($argv[2], true);
        $cfg = Config::getInstance();
        $cfg->lock();
        $as = assigned();
        $n = 1;
        while (isset($as["opt{$n}"])) {
            $n++;
        }
        $ifname = "opt{$n}";
        $vlanif = $in['parent'] . '_vlan' . $in['tag'];
        $mdl = new Vlan();
        $node = $mdl->vlan->Add();
        $node->setNodes(['if' => $in['parent'], 'tag' => $in['tag'], 'descr' => $in['descr'], 'vlanif' => $vlanif]);
        $uuid = $node->getAttributes()['uuid'];
        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            if (strpos($msg->getField(), $uuid) !== false) {
                $errors[] = $msg->getField() . ': ' . $msg->getMessage();
            }
        }
        if ($errors) {
            $cfg->unlock();
            done(['status' => 'failed', 'errors' => $errors], 2);
        }
        $mdl->serializeToConfig(false, true);
        $c = $cfg->object();
        $new = $c->interfaces->addChild($ifname);
        $new->addChild('if', $vlanif);
        $new->addChild('descr', htmlspecialchars($in['descr'], ENT_XML1));   /* 0.1.44 (B6R-17): addChild does not escape & */
        $new->addChild('enable', '1');
        $new->addChild('ipaddr', $in['ipaddr']);
        $new->addChild('subnet', $in['subnet']);
        $cfg->save();
        $as = assigned();
        done(['status' => 'ok', 'vlan_uuid' => $uuid, 'ifname' => $ifname, 'vlanif' => $vlanif, 'interface' => $as[$ifname] ?? null]);
    case 'apply':
        $ifname = $argv[2] ?? '';
        configd_run('interface vlan configure');
        interface_configure(true, $ifname, true);
        configd_run('interface invoke registration');
        configd_run('filter reload');
        done(['status' => 'ok']);
    case 'remove':
        $in = json_decode($argv[2], true);
        $cfg = Config::getInstance();
        $cfg->lock();
        $vl = vlans();
        $as = assigned();
        $cur_v = $vl[$in['vlan_uuid']] ?? null;
        $cur_i = $as[$in['ifname']] ?? null;
        if ($cur_v === null && $cur_i === null) {
            $cfg->unlock();
            @mwexecf('/sbin/ifconfig %s destroy', [$in['vlanif']]);
            configd_run('interface invoke registration');          /* 0.1.46: a repeated rollback finishes the job */
            configd_run('filter reload');
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        $post = $in['post'] ?? [];
        $foreign = [];
        if ($cur_i !== null) {
            foreach (['if', 'ipaddr', 'subnet', 'enable'] as $k) {
                if (($cur_i[$k] ?? '') !== ($post[$k] ?? '')) {
                    $foreign[] = "interface.$k";
                }
            }
        }
        if ($cur_v !== null && ($cur_v['vlanif'] !== $in['vlanif'])) {
            $foreign[] = 'vlan.vlanif';
        }
        $rules = rules_on($in['ifname']);
        if ($foreign || $rules > 0) {
            $cfg->unlock();
            done(['status' => 'ok', 'outcome' => 'conflict', 'foreign' => $foreign, 'rules_on_interface' => $rules]);
        }
        if ($cur_i !== null) {
            interface_reset($in["ifname"]);                    /* as OPNsense 26.7 (interface_bring_down is gone) */
            unset($cfg->object()->interfaces->{$in['ifname']});
        }
        if ($cur_v !== null) {
            $mdl = new Vlan();
            $mdl->vlan->del($in['vlan_uuid']);
            $mdl->serializeToConfig(false, true);
            file_put_contents('/tmp/.vlans.removed', "{$in['vlanif']}\n", FILE_APPEND | LOCK_EX);
        }
        $cfg->save();
        configd_run('interface vlan configure');
        configd_run('interface invoke registration');
        configd_run('filter reload');
        done(['status' => 'ok', 'outcome' => 'removed']);
    case 'snapshot':
        global $config;
        $ifname = $argv[2] ?? '';
        $cfgi = $config['interfaces'][$ifname] ?? null;
        $vu = null;
        foreach (vlans() as $u => $x) {
            if (is_array($cfgi) && $x['vlanif'] === ($cfgi['if'] ?? '')) {
                $vu = $u;
            }
        }
        $stacked = [];
        foreach (vlans() as $u => $x) {
            if (is_array($cfgi) && $x['if'] === ($cfgi['if'] ?? '')) {
                $stacked[] = $x['vlanif'];
            }
        }
        done(['status' => 'ok', 'ifname' => $ifname, 'interface' => assigned()[$ifname] ?? null, 'interface_cfg' => $cfgi,
              'vlan_uuid' => $vu, 'vlan' => $vu ? vlan_flat($vu) : null, 'references' => is_array($cfgi) ? references($ifname) : [],
              'stacked_on_it' => $stacked]);
    case 'delete':
        global $config;
        $in = json_decode($argv[2], true);
        $cfg = Config::getInstance();
        $cfg->lock();
        $config = parse_config();                                 /* the locked, current configuration */
        $now_i = $config['interfaces'][$in['ifname']] ?? null;
        $now_v = vlan_flat($in['vlan_uuid']);
        $referenced = references($in['ifname']);
        if ($now_i != $in['expected_interface'] || $now_v != $in['expected_vlan'] || $referenced) {
            $cfg->unlock();
            done(['status' => 'changed_since_arm', 'fields' => array_merge($now_i != $in['expected_interface'] ? ['interface'] : [],
                                                                            $now_v != $in['expected_vlan'] ? ['vlan'] : [],
                                                                            $referenced ? ['references'] : [])]);
        }
        /* 0.1.46 (review H6): one locked write FIRST, the running interface is taken down only afterwards. A process
           that dies or is stopped on the way leaves a CHANGED configuration - the guard sees it and restores - and never
           an interface that is down while the configuration says nothing happened. */
        $mdl = new Vlan();
        $mdl->vlan->del($in['vlan_uuid']);
        $mdl->serializeToConfig(false, true);
        unset($cfg->object()->interfaces->{$in['ifname']});
        file_put_contents('/tmp/.vlans.removed', "{$now_v['vlanif']}\n", FILE_APPEND | LOCK_EX);
        $cfg->save();
        $cfg->unlock();
        $config = parse_config();
        $config['interfaces'][$in['ifname']] = $in['expected_interface'];    /* in memory only: interface_reset reads it */
        interface_reset($in['ifname']);                           /* as OPNsense's assignment page */
        unset($config['interfaces'][$in['ifname']]);
        done(['status' => 'ok', 'outcome' => 'deleted']);
    case 'apply_delete':
        configd_run('interface vlan configure');
        configd_run('interface invoke registration');
        configd_run('filter reload');
        done(['status' => 'ok']);
    case 'restore_deleted':
        global $config;
        $in = json_decode($argv[2], true);
        $cfg = Config::getInstance();
        $cfg->lock();
        $config = parse_config();
        $now_i = $config['interfaces'][$in['ifname']] ?? null;
        $now_v = vlan_flat($in['vlan_uuid']);
        $tag_taken = null;
        foreach (vlans() as $u => $x) {
            if ($u !== $in['vlan_uuid'] && ($x['if'] === ($in['vlan']['if'] ?? '') && $x['tag'] === ($in['vlan']['tag'] ?? '') ||
                                             $x['vlanif'] === ($in['vlan']['vlanif'] ?? ''))) {
                $tag_taken = $u;
            }
        }
        /* 0.1.46 (review H6): each half is judged on its own, so a restore that was interrupted can be repeated.
           Fields an OPNsense update added meanwhile do not make the VLAN "different". */
        $vlan_same = true;
        if ($now_v !== null) {
            foreach ((array)$in['vlan'] as $k => $v) {
                if (($now_v[$k] ?? null) !== $v) {
                    $vlan_same = false;
                }
            }
        }
        if ($tag_taken !== null || ($now_i !== null && $now_i != $in['interface_cfg']) || !$vlan_same) {
            $cfg->unlock();
            done(['status' => 'ok', 'outcome' => 'present_different', 'interface_now' => $now_i !== null,
                  'vlan_now' => $now_v !== null, 'tag_taken_by' => $tag_taken]);
        }
        if ($now_v === null) {
            $mdl = new Vlan();
            $node = $mdl->vlan->add($in['vlan_uuid']);
            $node->setNodes($in['vlan']);
            $mdl->serializeToConfig(false, true);
        }
        if ($now_i === null) {                                    /* VLAN and assignment in ONE write */
            $config = parse_config();                             /* from memory: already holds the VLAN */
            $config['interfaces'][$in['ifname']] = $in['interface_cfg'];
            $cfg->fromArray($config);
            $cfg->save(make_config_revision_entry("Guarded Change: restore the deleted VLAN network {$in['ifname']}"));
        } elseif ($now_v === null) {
            $cfg->save();
        }
        $cfg->unlock();
        $config = parse_config();
        /* always: an earlier attempt may have died between the write and the reconfiguration */
        configd_run('interface vlan configure');
        interface_configure(true, $in['ifname'], true);
        configd_run('interface invoke registration');
        configd_run('filter reload');
        done(['status' => 'ok', 'outcome' => $now_i !== null && $now_v !== null ? 'already_restored' : 'restored']);
    default:
        done(['status' => 'usage'], 1);
}
