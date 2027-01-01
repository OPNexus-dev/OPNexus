<?php
/*
 * Guarded Change 0.1.21 (Beta 2.2): local access to ONE WireGuard peer (VPN > WireGuard > Peers, model
 * OPNsense\Wireguard\Client) and its membership in ONE instance (Server.peers), no API key.
 * A peer record is the client's stored fields plus "instance" (uuid of the one instance that lists it, "" if none,
 * "*multiple*" if more than one). The pre-shared key never leaves this script: records carry "psk_set" ("1"/"0").
 *   php gc_wireguard.php get <uuid>
 *   php gc_wireguard.php find <instance-uuid> <pubkey>          peer uuids on that instance with this public key
 *   php gc_wireguard.php instances                              uuid => {name, enabled, device, port, tunneladdress,
 *                                                                        disableroutes, carp_depend_on, peers, pubkey}
 *   php gc_wireguard.php general                                {"enabled": "0"|"1"}
 *   php gc_wireguard.php add '<json fields incl. instance>'
 *   php gc_wireguard.php set <uuid> '<json fields>' '<json expected current>'   refused (changed_since_arm) otherwise
 *   php gc_wireguard.php delete <uuid> '<json expected current>'                refused (changed_since_arm) otherwise
 *   php gc_wireguard.php restore <uuid> '<json {"pre": {...}, "post": {...}}>'  back to pre only if it still is post
 *   php gc_wireguard.php undo_add <uuid> '<json post>'                          delete if unchanged, else disable
 *   php gc_wireguard.php restore_deleted <uuid> '<json record>'                 same uuid, fields and membership
 * Writes take OPNsense's own config lock and validate the model. Output: one JSON line.
 */
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\General;
use OPNsense\Wireguard\Server;

const STORED = ['enabled', 'name', 'pubkey', 'tunneladdress', 'serveraddress', 'serverport', 'keepalive'];

function done($arr, $code = 0)
{
    echo json_encode($arr) . PHP_EOL;
    exit($code);
}

function membership($srv, $uuid)
{
    $hits = [];
    foreach ($srv->servers->server->iterateItems() as $su => $s) {
        if (in_array($uuid, array_filter(explode(',', (string)$s->peers)))) {
            $hits[] = $su;
        }
    }
    return count($hits) > 1 ? '*multiple*' : ($hits[0] ?? '');
}

function record($cli, $srv, $uuid)
{
    $node = $cli->getNodeByReference('clients.client.' . $uuid);
    if ($node === null) {
        return null;
    }
    $out = [];
    foreach (STORED as $k) {
        $out[$k] = (string)$node->$k;
    }
    $out['psk_set'] = (string)$node->psk === '' ? '0' : '1';
    $out['instance'] = membership($srv, $uuid);
    ksort($out);
    return $out;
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
}

function set_membership($srv, $uuid, $instance)
{
    foreach ($srv->servers->server->iterateItems() as $su => $s) {
        $peers = array_values(array_filter(explode(',', (string)$s->peers), fn($x) => $x !== '' && $x !== $uuid));
        if ($su === $instance) {
            $peers[] = $uuid;
        }
        $s->peers = implode(',', $peers);
    }
}

function write_fields($node, $fields)
{
    $vals = [];
    foreach (STORED as $k) {
        if (array_key_exists($k, $fields)) {
            $vals[$k] = (string)$fields[$k];
        }
    }
    $node->setNodes($vals);
}

/* the fields that decide the tunnel's behaviour; "name" is a label */
function same($a, $b)
{
    foreach (['enabled', 'pubkey', 'tunneladdress', 'serveraddress', 'serverport', 'keepalive', 'instance', 'psk_set'] as $k) {
        if (($a[$k] ?? null) !== ($b[$k] ?? null)) {
            return false;
        }
    }
    return true;
}

/* like OPNsense's own ClientController (setClientAction/delClientAction): the instance's peer list is written
   without validating the instance model (its relation field caches the peer list of the request start), only the
   peer itself is validated */
function commit($cli, $srv, $uuid)
{
    save_or_fail($cli, $uuid);
    $srv->serializeToConfig(false, true);
    Config::getInstance()->save();
}

function commit_new($cli, $srv, $uuid, $instance)
{
    set_membership($srv, $uuid, $instance);
    commit($cli, $srv, $uuid);
}

$cmd = $argv[1] ?? '';
$uuid_re = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/';
if (in_array($cmd, ['get', 'set', 'delete', 'restore', 'undo_add', 'restore_deleted', 'find']) &&
    !preg_match($uuid_re, $argv[2] ?? '')) {
    done(['status' => 'bad_uuid'], 1);
}
if (in_array($cmd, ['add', 'set', 'delete', 'restore', 'undo_add', 'restore_deleted'])) {
    Config::getInstance()->lock();
}
$cli = new Client();
$srv = new Server();
switch ($cmd) {
    case 'get':
        done(['status' => 'ok', 'uuid' => $argv[2], 'peer' => record($cli, $srv, $argv[2])]);
    case 'find':
        $hits = [];
        $s = $srv->getNodeByReference('servers.server.' . $argv[2]);
        foreach ($s === null ? [] : array_filter(explode(',', (string)$s->peers)) as $pu) {
            $p = $cli->getNodeByReference('clients.client.' . $pu);
            if ($p !== null && (string)$p->pubkey === ($argv[3] ?? '')) {
                $hits[] = $pu;
            }
        }
        foreach ($cli->clients->client->iterateItems() as $pu => $p) {   /* written, membership not (yet) saved */
            if ((string)$p->pubkey === ($argv[3] ?? '') && membership($srv, $pu) === '' && !in_array($pu, $hits)) {
                $hits[] = $pu;
            }
        }
        done(['status' => 'ok', 'uuids' => $hits]);
    case 'instances':
        $out = [];
        foreach ($srv->servers->server->iterateItems() as $su => $s) {
            $out[$su] = ['name' => (string)$s->name, 'enabled' => (string)$s->enabled,
                         'device' => 'wg' . (string)$s->instance, 'port' => (string)$s->port,
                         'tunneladdress' => (string)$s->tunneladdress, 'disableroutes' => (string)$s->disableroutes,
                         'carp_depend_on' => (string)$s->carp_depend_on, 'pubkey' => (string)$s->pubkey,
                         'peers' => array_values(array_filter(explode(',', (string)$s->peers)))];
        }
        done(['status' => 'ok', 'instances' => $out]);
    case 'general':
        done(['status' => 'ok', 'enabled' => (string)(new General())->enabled]);
    case 'add':
        $in = json_decode($argv[2], true);
        if ($srv->getNodeByReference('servers.server.' . ($in['instance'] ?? '')) === null) {
            Config::getInstance()->unlock();
            done(['status' => 'failed', 'errors' => ['instance: not found']], 2);
        }
        $node = $cli->clients->client->Add();
        write_fields($node, $in);
        $uuid = $node->getAttributes()['uuid'];
        commit_new($cli, $srv, $uuid, $in['instance']);
        done(['status' => 'ok', 'uuid' => $uuid, 'peer' => record(new Client(), new Server(), $uuid)]);
    case 'set':
    case 'delete':
        $now = record($cli, $srv, $argv[2]);
        if ($now === null) {
            Config::getInstance()->unlock();
            done(['status' => 'not_found'], 3);
        }
        $expected = json_decode($argv[$cmd === 'set' ? 4 : 3] ?? 'null', true);
        if (!is_array($expected) || $now != $expected) {
            Config::getInstance()->unlock();
            done(['status' => 'changed_since_arm', 'fields' => array_keys(array_diff_assoc($now, (array)$expected) + array_diff_assoc((array)$expected, $now))]);
        }
        if ($cmd === 'set') {
            write_fields($cli->getNodeByReference('clients.client.' . $argv[2]), json_decode($argv[3], true));
            commit($cli, $srv, $argv[2]);
            done(['status' => 'ok', 'uuid' => $argv[2], 'peer' => record(new Client(), new Server(), $argv[2])]);
        }
        set_membership($srv, $argv[2], '');
        $cli->clients->client->del($argv[2]);
        $cli->serializeToConfig(false, true);
        $srv->serializeToConfig(false, true);
        Config::getInstance()->save();
        done(['status' => 'ok', 'uuid' => $argv[2], 'deleted' => true]);
    case 'restore':
        $in = json_decode($argv[3], true);
        $now = record($cli, $srv, $argv[2]);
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
        write_fields($cli->getNodeByReference('clients.client.' . $argv[2]), $in['pre']);
        commit($cli, $srv, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored']);
    case 'undo_add':
        $post = json_decode($argv[3], true);
        $now = record($cli, $srv, $argv[2]);
        if ($now === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        if (same($now, $post)) {
            set_membership($srv, $argv[2], '');
            $cli->clients->client->del($argv[2]);
            $cli->serializeToConfig(false, true);
            $srv->serializeToConfig(false, true);
            Config::getInstance()->save();
            done(['status' => 'ok', 'outcome' => 'deleted']);
        }
        if ($now['enabled'] !== '0') {                     /* somebody edited OUR new peer: keep their edit, disable it */
            $cli->getNodeByReference('clients.client.' . $argv[2])->enabled = '0';
            commit($cli, $srv, $argv[2]);
            done(['status' => 'ok', 'outcome' => 'neutralized']);
        }
        Config::getInstance()->unlock();
        done(['status' => 'ok', 'outcome' => 'already_disabled']);
    case 'restore_deleted':
        $want = json_decode($argv[3], true);
        $now = record($cli, $srv, $argv[2]);
        if ($now !== null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => same($now, $want) ? 'already_restored' : 'present_different']);
        }
        if (($want['psk_set'] ?? '0') !== '0') {
            Config::getInstance()->unlock();
            done(['status' => 'failed', 'errors' => ['peer had a pre-shared key: not restorable (refused at arm)']], 2);
        }
        $node = $cli->clients->client->add($argv[2]);
        write_fields($node, $want);
        $inst = ($want['instance'] ?? '') !== '' && $srv->getNodeByReference('servers.server.' . $want['instance']) !== null
            ? $want['instance'] : '';
        commit_new($cli, $srv, $argv[2], $inst);
        done(['status' => 'ok', 'outcome' => 'restored']);
    default:
        done(['status' => 'usage'], 1);
}
