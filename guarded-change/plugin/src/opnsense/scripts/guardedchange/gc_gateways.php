<?php
/*
 * Guarded Change 0.1.27 (B5.4): local access to ONE gateway (OPNsense 26.7 "System > Gateways" model), no API key.
 *   php gc_gateways.php get <uuid>
 *   php gc_gateways.php find <marker>                      uuids whose description contains <marker>
 *   php gc_gateways.php context                            gateways, default gateway, routes/groups/rules using each one,
 *                                                          interface addresses
 *   php gc_gateways.php predict <uuid|-> '<json fields>'   default gateway and gateway addresses as they WOULD be after the
 *                                                          change (in memory, nothing saved; "-" = a new gateway)
 *   php gc_gateways.php add '<json fields>'
 *   php gc_gateways.php set <uuid> '<json fields>' '<json expected current>'     refused (changed_since_arm) otherwise
 *   php gc_gateways.php delete <uuid> '<json expected current>'                  refused (changed_since_arm) otherwise
 *   php gc_gateways.php restore <uuid> '<json {"pre": {...}, "post": {...}}>'   back to pre only if it still is post
 *   php gc_gateways.php undo_add <uuid> '<json post>'                            delete if unchanged, else disable
 *   php gc_gateways.php restore_deleted <uuid> '<json gateway>'                  same uuid and fields again
 * Writes take OPNsense's own config lock and validate the model. Output: one JSON line.
 */
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;
use OPNsense\Routing\Gateways;

const FIELDS = ['name', 'descr', 'interface', 'ipprotocol', 'gateway', 'defaultgw', 'disabled', 'fargw', 'monitor_disable',
                'monitor', 'priority', 'weight', 'force_down'];
const SEM = ['interface', 'gateway', 'defaultgw', 'disabled', 'fargw', 'monitor_disable', 'monitor', 'priority', 'force_down'];

function flat($node)
{
    if ($node === null) {
        return null;
    }
    $out = [];
    foreach (FIELDS as $k) {
        $out[$k] = (string)$node->$k;
    }
    ksort($out);
    return $out;
}

function done($arr, $code = 0)
{
    echo json_encode($arr) . PHP_EOL;
    exit($code);
}

function same($a, $b)
{
    foreach (SEM as $k) {
        if (($a[$k] ?? null) !== ($b[$k] ?? null)) {
            return false;
        }
    }
    return true;
}

function save_or_fail($mdl, $uuid)
{
    $errors = [];
    foreach ($mdl->performValidation() as $msg) {
        if ($uuid === null || strpos($msg->getField(), $uuid) !== false) {
            $errors[] = $msg->getField() . ': ' . $msg->getMessage();
        }
    }
    if ($errors) {
        Config::getInstance()->unlock();
        done(['status' => 'failed', 'errors' => $errors], 2);
    }
    $mdl->serializeToConfig(false, true);
    Config::getInstance()->save();
}

/* what the model says routing will look like: the default gateway and every gateway's address of one address family
   (0.1.42: inet or inet6) */
function picture($mdl, $family = 'inet')
{
    $def = $mdl->getDefaultGW([], $family);
    $gws = [];
    foreach ($mdl->gatewaysIndexedByName(true, false, true) as $name => $g) {
        if (($g['ipprotocol'] ?? '') !== $family) {
            continue;
        }
        $gws[$name] = ['uuid' => $g['uuid'] ?? null, 'gateway' => (string)($g['gateway'] ?? ''), 'interface' => $g['interface'] ?? '',
                       'if' => $g['if'] ?? '', 'disabled' => !empty($g['disabled']) ? '1' : '0',
                       'defaultgw' => !empty($g['defaultgw']) ? '1' : '0', 'dynamic' => !empty($g['dynamic']),
                       'virtual' => !empty($g['virtual']), 'force_down' => !empty($g['force_down']) ? '1' : '0'];
    }
    return ['default' => $def ? ['name' => $def['name'], 'gateway' => (string)$def['gateway']] : null, 'gateways' => $gws];
}

/* 0.1.46 (review M10): putting back what WAS configured must not be refused by today's model (a removed category or
   alias): the previous values are written, what the model says about them is reported */
function save_restore($mdl, $uuid)
{
    $errors = [];
    foreach ($mdl->performValidation() as $msg) {
        if (strpos($msg->getField(), $uuid) !== false) {
            $errors[] = $msg->getField() . ': ' . $msg->getMessage();
        }
    }
    $mdl->serializeToConfig(false, true);
    Config::getInstance()->save();
    return $errors ? ['validation_warnings' => $errors] : [];
}

$cmd = $argv[1] ?? '';
$uuid_cmds = ['get', 'set', 'delete', 'restore', 'undo_add', 'restore_deleted'];
if (in_array($cmd, $uuid_cmds) &&
    !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $argv[2] ?? '')) {
    done(['status' => 'bad_uuid'], 1);
}
if (in_array($cmd, ['add', 'set', 'delete', 'restore', 'undo_add', 'restore_deleted'])) {
    Config::getInstance()->lock();
}
$mdl = new Gateways();
switch ($cmd) {
    case 'get':
        done(['status' => 'ok', 'uuid' => $argv[2], 'gateway' => flat($mdl->getNodeByReference('gateway_item.' . $argv[2]))]);
    case 'find':
        $hits = [];
        foreach ($mdl->gateway_item->iterateItems() as $uuid => $g) {
            if (strpos((string)$g->descr, $argv[2]) !== false) {
                $hits[] = $uuid;
            }
        }
        done(['status' => 'ok', 'uuids' => $hits]);
    case 'context':
        $family = in_array($argv[2] ?? 'inet', ['inet', 'inet6']) ? ($argv[2] ?? 'inet') : 'inet';
        $cfg = Config::getInstance()->object();
        $routes = [];
        foreach ((new OPNsense\Routes\Route())->route->iterateItems() as $uuid => $r) {
            $routes[(string)$r->gateway][] = ['uuid' => $uuid, 'network' => (string)$r->network,
                                              'enabled' => (string)$r->enabled];
        }
        $groups = [];
        foreach ((new OPNsense\Routing\GatewayGroups())->gateway_group->iterateItems() as $u => $grp) {
            foreach (explode(',', (string)$grp->item) as $item) {
                $groups[explode('|', $item)[0]][] = (string)$grp->name;
            }
        }
        $rules = [];
        foreach ((new OPNsense\Firewall\Filter())->rules->rule->iterateItems() as $uuid => $rule) {
            if ((string)$rule->gateway !== '') {
                $rules[(string)$rule->gateway][] = $uuid;
            }
        }
        if (isset($cfg->filter)) {
            foreach ($cfg->filter->children() as $rule) {
                if ($rule->getName() === 'rule' && (string)$rule->gateway !== '') {
                    $rules[(string)$rule->gateway][] = 'legacy:' . (string)$rule->descr;
                }
            }
        }
        $ifs = [];
        foreach (isset($cfg->interfaces) ? $cfg->interfaces->children() : [] as $ifc) {
            $ifs[$ifc->getName()] = ['ipaddr' => (string)$ifc->ipaddr, 'subnet' => (string)$ifc->subnet, 'if' => (string)$ifc->if,
                                     'ipaddrv6' => (string)$ifc->ipaddrv6, 'subnetv6' => (string)$ifc->subnetv6];
        }
        done(['status' => 'ok', 'picture' => picture($mdl, $family), 'family' => $family, 'routes' => $routes, 'groups' => $groups, 'rules' => $rules,
              'interfaces' => $ifs, 'gw_switch_default' => isset($cfg->system->gw_switch_default)]);
    case 'predict':
        $fields = json_decode($argv[3] ?? '{}', true) ?: [];
        $family = in_array($argv[4] ?? 'inet', ['inet', 'inet6']) ? ($argv[4] ?? 'inet') : 'inet';
        if (($argv[2] ?? '-') === '-') {
            $node = $mdl->gateway_item->Add();
            $node->setNodes($fields);
        } elseif (($fields['__delete'] ?? false) === true) {
            $mdl->gateway_item->del($argv[2]);
        } else {
            $node = $mdl->getNodeByReference('gateway_item.' . $argv[2]);
            if ($node === null) {
                done(['status' => 'not_found'], 3);
            }
            $node->setNodes($fields);
        }
        done(['status' => 'ok', 'picture' => picture($mdl, $family)]);
    case 'add':
        $node = $mdl->gateway_item->Add();
        $node->setNodes(json_decode($argv[2], true));
        $uuid = $node->getAttributes()['uuid'];
        save_or_fail($mdl, $uuid);
        done(['status' => 'ok', 'uuid' => $uuid, 'gateway' => flat((new Gateways())->getNodeByReference('gateway_item.' . $uuid))]);
    case 'set':
    case 'delete':
        $node = $mdl->getNodeByReference('gateway_item.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'not_found'], 3);
        }
        $expected = json_decode($argv[$cmd === 'set' ? 4 : 3] ?? 'null', true);
        $now = flat($node);
        if (!is_array($expected) || $now != $expected) {
            Config::getInstance()->unlock();
            done(['status' => 'changed_since_arm', 'fields' => array_keys(array_diff_assoc($now, (array)$expected) + array_diff_assoc((array)$expected, $now))]);
        }
        if ($cmd === 'set') {
            $node->setNodes(json_decode($argv[3], true));
            save_or_fail($mdl, $argv[2]);
            done(['status' => 'ok', 'uuid' => $argv[2], 'gateway' => flat((new Gateways())->getNodeByReference('gateway_item.' . $argv[2]))]);
        }
        $mdl->gateway_item->del($argv[2]);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        done(['status' => 'ok', 'uuid' => $argv[2], 'deleted' => true]);
    case 'restore':
        $in = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('gateway_item.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        $now = flat($node);
        if (same($now, $in['pre'])) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'already']);
        }
        if (!same($now, $in['post'])) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'conflict', 'current' => $now]);
        }
        $back = [];
        foreach (FIELDS as $k) {
            if ($k !== 'name' && array_key_exists($k, $in['pre'])) {
                $back[$k] = $in['pre'][$k];
            }
        }
        $node->setNodes($back);
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored'] + $warnings);
    case 'undo_add':
        $post = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('gateway_item.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        if (same(flat($node), $post)) {
            $mdl->gateway_item->del($argv[2]);
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            done(['status' => 'ok', 'outcome' => 'deleted']);
        }
        if ((string)$node->disabled !== '1') {             /* somebody edited OUR new gateway: keep their edit, disable it */
            $node->disabled = '1';
            $warnings = save_restore($mdl, $argv[2]);
            done(['status' => 'ok', 'outcome' => 'neutralized'] + $warnings);
        }
        Config::getInstance()->unlock();
        done(['status' => 'ok', 'outcome' => 'already_disabled']);
    case 'restore_deleted':
        $want = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('gateway_item.' . $argv[2]);
        if ($node !== null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => same(flat($node), $want) ? 'already_restored' : 'present_different']);
        }
        $new = $mdl->gateway_item->add($argv[2]);
        $new->setNodes(array_intersect_key($want, array_flip(FIELDS)));
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored'] + $warnings);
    default:
        done(['status' => 'usage'], 1);
}
