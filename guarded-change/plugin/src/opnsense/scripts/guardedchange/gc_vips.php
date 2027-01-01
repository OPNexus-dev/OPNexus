<?php
/*
 * Guarded Change 0.1.29 (B5.5): local access to ONE virtual IP (OPNsense 26.7 "Interfaces > Virtual IPs" model), modes
 * "ipalias" and "carp" only, no API key. The CARP password never appears in an answer: "password_set" instead; it is
 * passed in and out only through files the type keeps on the firewall (mode 0600).
 *   php gc_vips.php get <uuid>
 *   php gc_vips.php find <marker>                       uuids whose description contains <marker>
 *   php gc_vips.php list                                every VIP (mode, interface, subnet/bits, vhid, uuid)
 *   php gc_vips.php add '<json fields>' [<password file>]
 *   php gc_vips.php set <uuid> '<json fields>' '<json expected current>'     refused (changed_since_arm) otherwise
 *   php gc_vips.php delete <uuid> '<json expected current>' <password file>  the password is saved there for the restore
 *   php gc_vips.php restore <uuid> '<json {"pre": {...}, "post": {...}}>'   back to pre only if it still is post
 *   php gc_vips.php undo_add <uuid> '<json post>'                            delete if unchanged (no disabled state: conflict)
 *   php gc_vips.php restore_deleted <uuid> '<json vip>' <password file>       same uuid and fields again
 * Writes take OPNsense's own config lock and validate the model. Output: one JSON line.
 */
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;
use OPNsense\Interfaces\Vip;

const FIELDS = ['mode', 'interface', 'subnet', 'subnet_bits', 'vhid', 'advbase', 'advskew', 'descr', 'noexpand', 'nosync', 'peer'];
const SEM = ['mode', 'interface', 'subnet', 'subnet_bits', 'vhid', 'advbase', 'advskew', 'noexpand', 'nosync', 'peer'];

function flat($node)
{
    if ($node === null) {
        return null;
    }
    $out = [];
    foreach (FIELDS as $k) {
        $out[$k] = (string)$node->$k;
    }
    $out['password_set'] = (string)$node->password !== '' ? '1' : '0';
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

function secret_in($file)
{
    if ($file === null || $file === '' || !is_file($file)) {
        return null;
    }
    return rtrim(file_get_contents($file), "\n");
}

/* 0.1.46 (review M6): the password must be on the disk and readable before the VIP is deleted */
function secret_out($file, $value)
{
    $fh = @fopen($file, 'c');
    if ($fh === false) {
        return false;
    }
    chmod($file, 0600);
    $ok = ftruncate($fh, 0) && fwrite($fh, $value) === strlen($value) && fflush($fh) && fsync($fh);
    $ok = fclose($fh) && $ok;
    clearstatcache(true, $file);
    return $ok && file_get_contents($file) === $value;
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

/* what OPNsense's own VipSettingsController does on delete/address change: reconfigure_vips.php removes the address
   from the device only through this file */
function todo_delete($uuid, $node)
{
    $addr = (string)$node->subnet;
    if ($addr !== '') {
        file_put_contents("/tmp/delete_vip_{$uuid}.todo", $addr . "\n", FILE_APPEND);
    }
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
$mdl = new Vip();
switch ($cmd) {
    case 'get':
        done(['status' => 'ok', 'uuid' => $argv[2], 'vip' => flat($mdl->getNodeByReference('vip.' . $argv[2]))]);
    case 'find':
        $hits = [];
        foreach ($mdl->vip->iterateItems() as $uuid => $v) {
            if (strpos((string)$v->descr, $argv[2]) !== false) {
                $hits[] = $uuid;
            }
        }
        done(['status' => 'ok', 'uuids' => $hits]);
    case 'list':
        $out = [];
        foreach ($mdl->vip->iterateItems() as $uuid => $v) {
            $out[$uuid] = flat($v);
        }
        done(['status' => 'ok', 'vips' => $out]);
    case 'add':
        $fields = json_decode($argv[2], true);
        $node = $mdl->vip->Add();
        $node->setNodes($fields);
        $pw = secret_in($argv[3] ?? null);
        if ($pw !== null) {
            $node->password = $pw;
        }
        $uuid = $node->getAttributes()['uuid'];
        save_or_fail($mdl, $uuid);
        done(['status' => 'ok', 'uuid' => $uuid, 'vip' => flat((new Vip())->getNodeByReference('vip.' . $uuid))]);
    case 'set':
    case 'delete':
        $node = $mdl->getNodeByReference('vip.' . $argv[2]);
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
            if (isset($new['subnet']) && $new['subnet'] !== (string)$node->subnet) {
                todo_delete($argv[2], $node);
            }
            $node->setNodes($new);
            save_or_fail($mdl, $argv[2]);
            done(['status' => 'ok', 'uuid' => $argv[2], 'vip' => flat((new Vip())->getNodeByReference('vip.' . $argv[2]))]);
        }
        /* only a CARP VIP has a password, and the caller passes a file only for one: fopen('') would stop the delete */
        if ((string)$node->mode === 'carp' && (($argv[4] ?? '') === '' || !secret_out($argv[4], (string)$node->password))) {
            Config::getInstance()->unlock();
            done(['status' => 'failed', 'errors' => ['the CARP password could not be saved on the firewall; nothing deleted']], 2);
        }
        todo_delete($argv[2], $node);
        $mdl->vip->del($argv[2]);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        done(['status' => 'ok', 'uuid' => $argv[2], 'deleted' => true]);
    case 'restore':
        $in = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('vip.' . $argv[2]);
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
        if ((string)$node->subnet !== $in['pre']['subnet']) {
            todo_delete($argv[2], $node);
        }
        $back = [];
        foreach (FIELDS as $k) {
            if (array_key_exists($k, $in['pre'])) {
                $back[$k] = $in['pre'][$k];
            }
        }
        $node->setNodes($back);
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored'] + $warnings);
    case 'undo_add':
        $post = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('vip.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        if (same(flat($node), $post)) {
            todo_delete($argv[2], $node);
            $mdl->vip->del($argv[2]);
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            done(['status' => 'ok', 'outcome' => 'deleted']);
        }
        Config::getInstance()->unlock();                 /* a VIP has no "disabled": a foreign edit is a conflict */
        done(['status' => 'ok', 'outcome' => 'conflict', 'current' => flat($node)]);
    case 'restore_deleted':
        $want = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('vip.' . $argv[2]);
        if ($node !== null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => same(flat($node), $want) ? 'already_restored' : 'present_different']);
        }
        $new = $mdl->vip->add($argv[2]);
        $new->setNodes(array_intersect_key($want, array_flip(FIELDS)));
        $pw = secret_in($argv[4] ?? null);
        if ($pw !== null && $pw !== '') {
            $new->password = $pw;
        }
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored'] + $warnings);
    default:
        done(['status' => 'usage'], 1);
}
