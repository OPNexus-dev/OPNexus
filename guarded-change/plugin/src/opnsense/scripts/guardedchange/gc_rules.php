<?php
/*
 * Guarded Change alpha: local access to ONE MVC filter rule (OPNsense 26.7 "Firewall > Rules" model), no API key.
 *   php gc_rules.php get <uuid>
 *   php gc_rules.php find <marker>                 uuids whose description contains <marker>
 *   php gc_rules.php dump                          every MVC rule with all fields (uuid => fields)
 *   php gc_rules.php list                          every MVC rule: uuid, sort_order, interface, enabled, floating,
 *                                                  direction (read-only; order proof of the active ruleset, 0.1.7)
 *   php gc_rules.php add '<json fields>'
 *   php gc_rules.php set <uuid> '<json fields>' ['<json expected current rule>']
 *                                                  with the 3rd argument: refused (status changed_since_arm, nothing
 *                                                  written) unless the rule still equals the arm-time state (0.1.6, F7)
 *   php gc_rules.php undo_add <uuid> '<json post|{"spec":..}>'   atomic: delete if unchanged, else disable;
 *                                                  {"spec"}: post unknown (crash before the journal) -> compare the
 *                                                  fields Guarded Change wrote, never delete a foreign edit (0.1.6, F12)
 *   php gc_rules.php restore3 <uuid> '<json {pre,post,delta}>'    atomic field-level three-way restore
 *   php gc_rules.php delete <uuid> '<json expected current rule>'  0.1.15 (Beta 1.3): refused (changed_since_arm,
 *                                                  nothing written) unless the rule still equals the arm-time state
 *   php gc_rules.php restore_deleted <uuid> '<json rule>'           0.1.15: re-create a deleted rule with the SAME
 *                                                  uuid and fields (pf label, order and references stay the same)
 * Writes take OPNsense's own config lock (Config::lock -> flock on config.xml) and validate the model, so no other
 * writer (GUI, API, OPNexus) can interleave between the read and the write of one command.
 * Output: one JSON line. "rule" is a flat map field => string value (option fields: selected keys).
 *
 * Field classes used by restore3 (documented in docs/KONFLIKTSTRATEGIE.md):
 *   cosmetic  description, categories           foreign change kept, merged, reported
 *   audit     log                               foreign change kept, merged, ALERTED as audit-relevant;
 *                                               if WE changed log, it is a delta field like any other
 *   policy    every other field                 any foreign change -> whole object is a conflict, nothing reverted
 */
require_once('legacy_bindings.inc');

use OPNsense\Core\Config;
use OPNsense\Firewall\Filter;

const COSMETIC = ['description', 'categories'];
const AUDIT = ['log'];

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

function semantic($rule)
{
    if ($rule === null) {
        return null;
    }
    unset($rule['audit']);              /* write metadata (who/when), not policy */
    return $rule;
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

/* 0.1.46: a field an OPNsense update added to the rule model is in none of our snapshots - while it has its default it is
   nobody's edit (it used to turn every rollback into a "conflict" and leave the unconfirmed change active) */
function without_new_defaults($now, ...$known)
{
    $blank = null;
    foreach (array_keys($now) as $k) {
        foreach ($known as $snapshot) {
            if (is_array($snapshot) && array_key_exists($k, $snapshot)) {
                continue 2;
            }
        }
        if ($blank === null) {
            $blank = flat((new Filter())->rules->rule->Add());           /* in memory only, never saved */
        }
        if (($blank[$k] ?? null) === $now[$k]) {
            unset($now[$k]);
        }
    }
    return $now;
}

$cmd = $argv[1] ?? '';
foreach (array_slice($argv, 2) as $i => $a) {
    if ($i === 0 && in_array($cmd, ['get', 'set', 'undo_add', 'restore3', 'delete', 'restore_deleted']) &&
        !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $a)) {
        done(['status' => 'bad_uuid'], 1);
    }
}
if (in_array($cmd, ['add', 'set', 'undo_add', 'restore3', 'delete', 'restore_deleted'])) {
    Config::getInstance()->lock();
}
$mdl = new Filter();
switch ($cmd) {
    case 'get':
        done(['status' => 'ok', 'uuid' => $argv[2], 'rule' => flat($mdl->getNodeByReference('rules.rule.' . $argv[2]))]);
    case 'list':
        $rows = [];
        // 0.1.9 (R6-03): exactly the iteration pf.inc uses to register MVC rules (sortedBy sequence, ties broken by
        // uuid in PHP natural order), then grouped by getPriority() - so pf_pos/priority give the real ruleset order
        $pos = 0;
        foreach ($mdl->rules->rule->sortedBy(['sequence']) as $rule) {
            $uuid = (string)$rule->getAttributes()['uuid'];   // sortedBy returns a list, not uuid keys (as pf.inc)
            $f = flat($rule);
            $rows[] = ['uuid' => $uuid, 'pf_pos' => $pos++, 'priority' => (int)$rule->getPriority(),
                       'sort_order' => $f['sort_order'] ?? '', 'sequence' => $f['sequence'] ?? '',
                       'interface' => $f['interface'] ?? '', 'enabled' => $f['enabled'] ?? '', 'floating' => $f['floating'] ?? '',
                       'direction' => $f['direction'] ?? '', 'interfacenot' => $f['interfacenot'] ?? ''];
        }
        done(['status' => 'ok', 'rules' => $rows]);
    case 'dump':
        // 0.1.10 (review R6R-05/R6R-12): every MVC rule with all fields in ONE model load (the firewall-wide verify
        // used to start one PHP process per Guarded Change rule)
        $rows = [];
        foreach ($mdl->rules->rule->iterateItems() as $uuid => $rule) {
            $rows[$uuid] = flat($rule);
        }
        done(['status' => 'ok', 'rules' => $rows]);
    case 'find':
        $hits = [];
        foreach ($mdl->rules->rule->iterateItems() as $uuid => $rule) {
            if (strpos((string)$rule->description, $argv[2]) !== false) {
                $hits[] = $uuid;
            }
        }
        done(['status' => 'ok', 'uuids' => $hits]);
    case 'add':
        $node = $mdl->rules->rule->Add();
        $node->setNodes(json_decode($argv[2], true));
        $uuid = $node->getAttributes()['uuid'];
        save_or_fail($mdl, $uuid);
        done(['status' => 'ok', 'uuid' => $uuid, 'rule' => flat((new Filter())->getNodeByReference('rules.rule.' . $uuid))]);
    case 'set':
        $node = $mdl->getNodeByReference('rules.rule.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'not_found'], 3);
        }
        if (isset($argv[4])) {
            /* under the config lock: a foreign edit made between arm and apply is never overwritten silently */
            $expected = semantic(json_decode($argv[4], true));
            $now = semantic(flat($node));
            if ($expected === null || $now != $expected) {
                $diff = array_keys(array_diff_assoc($now, (array)$expected) + array_diff_assoc((array)$expected, $now));
                Config::getInstance()->unlock();
                done(['status' => 'changed_since_arm', 'fields' => $diff]);
            }
        }
        $node->setNodes(json_decode($argv[3], true));
        save_or_fail($mdl, $argv[2]);
        done(['status' => 'ok', 'uuid' => $argv[2], 'rule' => flat((new Filter())->getNodeByReference('rules.rule.' . $argv[2]))]);
    case 'undo_add':
        /* everything below runs under OPNsense's exclusive config lock: no foreign write can interleave */
        $node = $mdl->getNodeByReference('rules.rule.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        $now = semantic(flat($node));
        $in = json_decode($argv[3], true);
        if (is_array($in) && isset($in['spec']) && is_array($in['spec'])) {
            /* post unknown: unchanged means every field Guarded Change wrote still has Guarded Change's value */
            $post = $now;
            foreach ($in['spec'] as $k => $v) {
                if ($k !== 'audit' && ($now[$k] ?? null) !== (string)$v) {
                    $post = null;
                    break;
                }
            }
            if ($post === null) {
                $post = array_merge($now, array_diff_key($in['spec'], ['audit' => 1]));
            }
        } else {
            $post = semantic($in);
            if (is_array($post)) {
                $now = without_new_defaults($now, $post);
            }
        }
        if ($post === null) {
            /* neither post nor spec: never delete blindly */
            $post = [];
        }
        if ($now == $post) {
            $mdl->rules->rule->del($argv[2]);
            $mdl->serializeToConfig(false, true);
            Config::getInstance()->save();
            done(['status' => 'ok', 'outcome' => 'deleted']);
        }
        /* somebody edited OUR new rule: never delete their edit, never keep it active unconfirmed -> disable */
        $changed = array_keys(array_diff_assoc($now, $post) + array_diff_assoc($post, $now));
        if ((string)$node->enabled !== '0') {
            $node->enabled = '0';
            $warnings = save_restore($mdl, $argv[2]);
            done(['status' => 'ok', 'outcome' => 'neutralized', 'foreign_fields' => $changed] + $warnings);
        }
        Config::getInstance()->unlock();
        done(['status' => 'ok', 'outcome' => 'already_disabled', 'foreign_fields' => $changed]);
    case 'restore3':
        $in = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('rules.rule.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'ok', 'outcome' => 'absent']);
        }
        $now = without_new_defaults(semantic(flat($node)), $in['pre'], $in['post']);
        $revert = [];
        $already = [];
        $conflicts = [];
        foreach ($in['delta'] as $k) {
            if (($now[$k] ?? null) === ($in['post'][$k] ?? null)) {
                $revert[$k] = $in['pre'][$k];
            } elseif (($now[$k] ?? null) === ($in['pre'][$k] ?? null)) {
                $already[] = $k;
            } else {
                $conflicts[$k] = ['pre' => $in['pre'][$k] ?? null, 'ours' => $in['post'][$k] ?? null, 'now' => $now[$k] ?? null,
                                  'reason' => 'field changed by somebody else after our change'];
            }
        }
        $foreign = [];
        foreach ($now as $k => $v) {
            if (!in_array($k, $in['delta']) && ($in['post'][$k] ?? null) !== $v) {
                $foreign[] = $k;
            }
        }
        /*
         * Fields are coupled: reverting OUR field next to a foreign change of another POLICY field would produce
         * a rule nobody intended. Cosmetic and audit foreign changes are merged (kept); any foreign policy change
         * turns the whole object into a conflict (nothing reverted, alert, manual decision).
         */
        $foreign_policy = array_values(array_diff($foreign, COSMETIC, AUDIT));
        $foreign_audit = array_values(array_intersect($foreign, AUDIT));
        if ($foreign_policy) {
            foreach ($revert as $k => $v) {
                $conflicts[$k] = ['pre' => $in['pre'][$k], 'ours' => $in['post'][$k], 'now' => $now[$k],
                                  'reason' => 'foreign policy change on fields ' . implode(',', $foreign_policy)];
            }
            $revert = [];
        }
        $warnings = [];
        if ($revert && !$conflicts) {
            $node->setNodes($revert);
            $warnings = save_restore($mdl, $argv[2]);
        } else {
            /* a partial revert of a coupled change is never done: all-or-nothing */
            foreach ($revert as $k => $v) {
                if (!isset($conflicts[$k])) {
                    $conflicts[$k] = ['pre' => $in['pre'][$k], 'ours' => $in['post'][$k], 'now' => $now[$k],
                                      'reason' => 'not reverted: another field of this change is in conflict'];
                }
            }
            $revert = [];
            Config::getInstance()->unlock();
        }
        $foreign_values = [];
        foreach ($foreign as $k) {
            $foreign_values[$k] = ['ours' => $in['post'][$k] ?? null, 'now' => $now[$k] ?? null];
        }
        done(['status' => 'ok', 'outcome' => 'restore3', 'reverted' => array_keys($revert), 'already' => $already,
              'conflicts' => $conflicts, 'foreign_kept' => $foreign, 'foreign_values' => $foreign_values,
              'foreign_policy_fields' => $foreign_policy, 'foreign_audit_fields' => $foreign_audit] + $warnings);
    case 'delete':
        /* under the config lock: a foreign edit made between arm and apply is never deleted silently */
        $node = $mdl->getNodeByReference('rules.rule.' . $argv[2]);
        if ($node === null) {
            Config::getInstance()->unlock();
            done(['status' => 'not_found'], 3);
        }
        $expected = semantic(json_decode($argv[3] ?? 'null', true));
        $now = semantic(flat($node));
        if ($expected === null || $now != $expected) {
            $diff = array_keys(array_diff_assoc($now, (array)$expected) + array_diff_assoc((array)$expected, $now));
            Config::getInstance()->unlock();
            done(['status' => 'changed_since_arm', 'fields' => $diff]);
        }
        $mdl->rules->rule->del($argv[2]);
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save();
        done(['status' => 'ok', 'uuid' => $argv[2], 'deleted' => true]);
    case 'restore_deleted':
        $want = json_decode($argv[3], true);
        $node = $mdl->getNodeByReference('rules.rule.' . $argv[2]);
        if ($node !== null) {
            /* the uuid exists again (an earlier attempt restored it, or somebody re-created it): compare, never overwrite */
            $now = semantic(flat($node));
            Config::getInstance()->unlock();
            $same = true;
            foreach ((array)semantic($want) as $k => $v) {
                if (!in_array($k, ['sort_order', 'prio_group']) && ($now[$k] ?? null) !== $v) {
                    $same = false;
                }
            }
            done(['status' => 'ok', 'outcome' => $same ? 'already_restored' : 'present_different', 'rule' => $now]);
        }
        $fields = (array)semantic($want);
        unset($fields['sort_order'], $fields['prio_group']);          /* computed by the model, not stored */
        $new = $mdl->rules->rule->add($argv[2]);
        $new->setNodes($fields);
        $warnings = save_restore($mdl, $argv[2]);
        done(['status' => 'ok', 'outcome' => 'restored', 'rule' => flat((new Filter())->getNodeByReference('rules.rule.' . $argv[2]))]
             + $warnings);
    default:
        done(['status' => 'usage'], 1);
}
