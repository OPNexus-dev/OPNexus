<?php
/*
 * Guarded Change 0.1.30 (B5.5): the HA configuration sync target (System > High Availability > "Synchronize Config to IP").
 * While an operation is unconfirmed the guard empties it, so nothing unconfirmed can be copied to the peer (manual sync,
 * the "HA update and reconfigure backup" cron job), and puts it back at the confirmation or after the rollback.
 *   php gc_hasync.php status                         {"synchronizetoip", "cron"}
 *   php gc_hasync.php set <expected> <new>           only if the current value is <expected> (else "changed")
 * Takes OPNsense's own config lock. Output: one JSON line.
 */
require_once('config.inc');

use OPNsense\Core\Config;

function done($arr, $code = 0)
{
    echo json_encode($arr) . PHP_EOL;
    exit($code);
}

$cmd = $argv[1] ?? '';
if ($cmd === 'status') {
    $c = Config::getInstance()->object();
    $cron = false;
    if (isset($c->OPNsense->cron->jobs)) {
        foreach ($c->OPNsense->cron->jobs->children() as $job) {
            if ((string)$job->command === 'system ha_reconfigure_backup' && (string)$job->enabled !== '0') {
                $cron = true;
            }
        }
    }
    done(['status' => 'ok', 'synchronizetoip' => isset($c->hasync) ? (string)$c->hasync->synchronizetoip : '', 'cron' => $cron]);
}
if ($cmd === 'set') {
    $cfg = Config::getInstance();
    $cfg->lock();
    $c = $cfg->object();
    $now = isset($c->hasync) ? (string)$c->hasync->synchronizetoip : '';
    if ($now !== ($argv[2] ?? '')) {
        $cfg->unlock();
        done(['status' => 'changed', 'synchronizetoip' => $now]);
    }
    if ($now !== ($argv[3] ?? '')) {
        if (!isset($c->hasync)) {
            $c->addChild('hasync');
        }
        $c->hasync->synchronizetoip = $argv[3] ?? '';
        $cfg->save();
    } else {
        $cfg->unlock();
    }
    done(['status' => 'ok', 'synchronizetoip' => $argv[3] ?? '']);
}
done(['status' => 'usage'], 1);
