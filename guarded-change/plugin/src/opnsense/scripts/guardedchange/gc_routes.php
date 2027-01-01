<?php
/*
 * Guarded Change 0.1.19 (Beta 2.1): local access to ONE static route (OPNsense 26.7 "System > Routes" model) and the
 * gateways it may use, no API key.
 *   php gc_routes.php get <uuid>
 *   php gc_routes.php find <marker>                       uuids whose description contains <marker>
 *   php gc_routes.php gateways                            name => {gateway, interface, ipprotocol, disabled}
 *   php gc_routes.php list                                0.1.27: uuid => {network, gateway, enabled} of every route
 *   php gc_routes.php add '<json fields>'
 *   php gc_routes.php set <uuid> '<json fields>' '<json expected current>'     refused (changed_since_arm) otherwise
 *   php gc_routes.php delete <uuid> '<json expected current>'                  refused (changed_since_arm) otherwise
 *   php gc_routes.php restore <uuid> '<json {"pre": {...}, "post": {...}}>'   back to pre only if it still is post
 *   php gc_routes.php undo_add <uuid> '<json post>'                            delete if unchanged, else disable
 *   php gc_routes.php restore_deleted <uuid> '<json route>'                    same uuid and fields again
 * Writes take OPNsense's own config lock and validate the model. Output: one JSON line.
 */
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;
use OPNsense\Routes\Route;

function flat($node)
{
    if ($node === null) {
        return null;
    }
    $out = [];
    foreach ($node->iterateItems() as $key => $value) {
        $out[$key] = (string)$value;
    }
    ksort($out);
    return $out;
}

function done($arr, $code = 0)
{
    echo json_encode($arr) . PHP_EOL;
    exit($code);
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

/* what OPNsense's own Routes controller does (delrouteAction / setrouteAction): rc.routing_configure removes the
   network of a deleted route - or the old network of a changed one - from the kernel only through this file */
function todo_delete($uuid, $network)
{
    if ($network !== '') {
        file_put_contents("/tmp/delete_route_{$uuid}.todo", $network);
    }
}

function same($a, $b)
{
    foreach (['network', 'gateway', 'enabled'] as $k) {
        if (($a[$k] ?? null) !== ($b[$k] ?? null)) {
            return false;
        }
    }
    return true;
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
$mdl = new Route();
switch ($cmd) {
    case 'get':
        done(['status' => 'ok', 'uuid' => $argv[2], 'route' => flat($mdl->getNodeByReference('route.' . $argv[2]))]);
    case 'find':
        $hits = [];
        foreach ($mdl->route->iterateItems() as $uuid => $r) {
            if (strpos((string)$r->descr, $argv[2]) !== false) {
                $hits[] = $uuid;
            }
        }
        done(['status' => 'ok', 'uuids' => $hits]);
    case 'list':
        $out = [];
        foreach ($mdl->route->iterateItems() as $uuid => $r) {
            $out[$uuid] = ['network' => (string)$r->network, 'gateway' => (string)$r->gateway, 'enabled' => (string)$r->enabled];
        }
        done(['status' => 'ok', 'routes' => $out]);
    case 'gateways':
        $out = [];
        $gw = new OPNsense\Routing\Gateways();
        foreach ($gw->gateway_item->iterateItems() as $uuid => $g) {
            $out[(string)$g->name] = ['gateway' => (string)$g->gateway, 'interface' => (string)$g->interface,
                                      'ipprotocol' => (string)$g->ipprotocol, 'disabled' => (string)$g->disabled];
        }
        done(['status' => 'ok', 'gateways' => $out]);
    case 'add':
        $node = $mdl->route->Add();
        $node->setNodes(json_decode($argv[2], true));
        $uuid = $node->getAttributes()['uuid'];
        save_or_fail($mdl, $uuid);
        done(['status' => 'ok', 'uuid' => $uuid, 'route' => flat((new Route())->getNodeByReference('route.' . $uuid))]);
    case 'set':
    case 'delete':
        $node = $mdl->getNodeByReference('route.' . $argv[2]);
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
            $new = json_decode($argv[3], true);
            if (isset($new['network']) && $new['network'] !== (string)$node->network) {
                todo_delete($argv[2], (string)$node->network);
            }
            $node->setNodes($new);
            save_or_fail($mdl, $argv[2]);
            done(['status' => 'ok', 'uuid' => $argv[2], 'route' => flat((new Route())->getNodeByReference('route.' . $argv[2]))]);
        }
        todo_delete($argv[2], (string)$node->network);
        $mdl->route->del($argv[2]);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        done(['status' => 'ok', 'uuid' => $argv[2], 'deleted' => true]);
    case 'restore':
        $in = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('route.' . $argv[2]);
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
        if ((string)$node->network !== $in['pre']['network']) {
            todo_delete($argv[2], (string)$node->network);
        }
        $node->setNodes(['network' => $in['pre']['network'], 'gateway' => $in['pre']['gateway'], 'enabled' => $in['pre']['enabled']]);
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored'] + $warnings);
    case 'undo_add':
        $post = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('route.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        if (same(flat($node), $post)) {
            todo_delete($argv[2], (string)$node->network);
            $mdl->route->del($argv[2]);
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            done(['status' => 'ok', 'outcome' => 'deleted']);
        }
        if ((string)$node->enabled !== '0') {             /* somebody edited OUR new route: keep their edit, disable it */
            $node->enabled = '0';
            $warnings = save_restore($mdl, $argv[2]);
            done(['status' => 'ok', 'outcome' => 'neutralized'] + $warnings);
        }
        Config::getInstance()->unlock();
        done(['status' => 'ok', 'outcome' => 'already_disabled']);
    case 'restore_deleted':
        $want = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('route.' . $argv[2]);
        if ($node !== null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => same(flat($node), $want) ? 'already_restored' : 'present_different']);
        }
        $new = $mdl->route->add($argv[2]);
        $new->setNodes(['network' => $want['network'], 'gateway' => $want['gateway'], 'descr' => $want['descr'] ?? '',
                        'enabled' => $want['enabled']]);
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored'] + $warnings);
    default:
        done(['status' => 'usage'], 1);
}
