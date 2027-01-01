<?php
/*
 * Guarded Change 0.1.16 (Beta 1.4): local access to ONE firewall alias (OPNsense 26.7 "Firewall > Aliases" model), no API key.
 *   php gc_aliases.php get <name>                    uuid + flat fields of the alias with this name (null if absent)
 *   php gc_aliases.php set <uuid> '<json fields>' '<json expected current alias>'
 *                                                    refused (changed_since_arm, nothing written) unless the alias still
 *                                                    equals the arm-time state
 *   php gc_aliases.php restore_content <uuid> '<json {"pre": "...", "post": "..."}>'
 *                                                    atomic: content back to `pre` only if it still is `post` (Guarded Change's
 *                                                    value); already `pre` -> nothing to do; anything else -> conflict
 * Writes take OPNsense's own config lock (Config::lock -> flock on config.xml) and validate the model.
 * Output: one JSON line. "alias" is a flat map field => string value.
 */
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;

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

function lines($content)
{
    $out = [];
    foreach (preg_split('/[\r\n,]+/', (string)$content) as $l) {
        $l = trim($l);
        if ($l !== '') {
            $out[] = $l;
        }
    }
    sort($out);
    return $out;
}

function save_or_fail($mdl, $uuid)
{
    $errors = [];
    foreach ($mdl->performValidation() as $msg) {
        if (strpos($msg->getField(), $uuid) !== false) {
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
if (in_array($cmd, ['set', 'restore_content']) &&
    !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $argv[2] ?? '')) {
    done(['status' => 'bad_uuid'], 1);
}
if (in_array($cmd, ['set', 'restore_content'])) {
    Config::getInstance()->lock();
}
$mdl = new Alias();
switch ($cmd) {
    case 'get':
        foreach ($mdl->aliases->alias->iterateItems() as $uuid => $a) {
            if ((string)$a->name === ($argv[2] ?? '')) {
                done(['status' => 'ok', 'uuid' => $uuid, 'alias' => flat($a)]);
            }
        }
        done(['status' => 'ok', 'uuid' => null, 'alias' => null]);
    case 'set':
        $node = $mdl->getNodeByReference('aliases.alias.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'not_found'], 3);
        }
        $expected = json_decode($argv[4] ?? 'null', true);
        $now = flat($node);
        if (!is_array($expected) || lines($now['content'] ?? '') != lines($expected['content'] ?? '') ||
            ($now['type'] ?? '') !== ($expected['type'] ?? '') || ($now['enabled'] ?? '') !== ($expected['enabled'] ?? '')) {
            Config::getInstance()->unlock();
            done(['status' => 'changed_since_arm', 'fields' => ['content']]);
        }
        $node->setNodes(json_decode($argv[3], true));
        save_or_fail($mdl, $argv[2]);
        done(['status' => 'ok', 'uuid' => $argv[2], 'alias' => flat((new Alias())->getNodeByReference('aliases.alias.' . $argv[2]))]);
    case 'restore_content':
        $in = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('aliases.alias.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        $now = lines((string)$node->content);
        if ($now == lines($in['pre'])) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'already']);
        }
        if ($now != lines($in['post'])) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'conflict', 'current' => implode("\n", $now)]);
        }
        $node->setNodes(['content' => $in['pre']]);
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored'] + $warnings);
    default:
        done(['status' => 'usage'], 1);
}
