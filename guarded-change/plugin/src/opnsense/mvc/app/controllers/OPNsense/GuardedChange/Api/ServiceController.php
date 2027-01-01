<?php

/*
 * Guarded Change alpha - authenticated API for OPNexus (OPNsense 26.7.10).
 *
 * Every action relays to configd "guardedchange <action>" with the request body as ONE base64url JSON parameter.
 * Read actions (GET):  info, status?op_id=, list, alerts?since=, proberesult?job_id=      ACL page-guardedchange-status
 * Write actions (POST): preflight, probestart, arm, apply, confirm, abort, ack, resolve           ACL page-guardedchange-operate
 * The OPNsense API key decides who may call; nothing here changes OPNsense core files.
 */

namespace OPNsense\GuardedChange\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    private function relay($action, $payload, $timeout = 180)
    {
        $json = json_encode($payload === null ? new \stdClass() : $payload);
        $b64 = rtrim(strtr(base64_encode($json), '+/', '-_'), '=');
        $out = (new Backend())->configdpRun('guardedchange ' . $action, [$b64], false, $timeout);
        $res = json_decode(trim((string)$out), true);
        if (!is_array($res)) {
            return ['status' => 'failed', 'code' => 'configd_no_answer',
                    'detail' => 'configd returned no JSON (timeout or script error)'];
        }
        return $res;
    }

    private function body()
    {
        $data = $this->request->getJsonRawBody(true);
        return is_array($data) ? $data : [];
    }

    private function postOnly($action, $timeout = 180)
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'code' => 'method_not_allowed', 'detail' => 'use POST'];
        }
        return $this->relay($action, $this->body(), $timeout);
    }

    public function infoAction()
    {
        return $this->relay('info', null, 60);
    }

    public function statusAction()
    {
        return $this->relay('status', ['op_id' => (string)$this->request->get('op_id')], 60);
    }

    public function listAction()
    {
        return $this->relay('list', null, 60);
    }

    public function alertsAction()
    {
        return $this->relay('alerts', ['since' => (string)$this->request->get('since'),
                                       'after_seq' => (string)$this->request->get('after_seq'),
                                       'stream' => (string)$this->request->get('stream')], 60);
    }

    /* 0.1.7: read-only verification of the protection state (one operation or the whole firewall); changes nothing */
    /* 0.1.18 (Beta 1.6): self-test of an untested OPNsense version (adds and removes TEST-NET rules) */
    public function selftestAction()
    {
        return $this->postOnly('selftest', 300);
    }

    /* 0.1.23 (Beta 2.4): management probe - the peer address and port are the web server's view of THIS request
       (never from the body): the firewall finds the pf state of exactly this connection and its age */
    public function mgmtprobeAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'code' => 'method_not_allowed', 'detail' => 'use POST'];
        }
        $body = $this->body();
        return $this->relay('mgmtprobe', ['op_id' => (string)($body['op_id'] ?? ''),
            'peer_addr' => (string)($_SERVER['REMOTE_ADDR'] ?? ''), 'peer_port' => (int)($_SERVER['REMOTE_PORT'] ?? 0),
            'server_port' => (int)($_SERVER['SERVER_PORT'] ?? 0)], 60);
    }

    /* 0.1.25: free addresses of the source network for the test client (one ARP/ping per probed candidate) */
    public function testipAction()
    {
        return $this->postOnly('testip', 90);
    }

    /* 0.1.30 (B5.6): impact preview of a change (read-only: ruleset, rule model, state table) */
    public function previewAction()
    {
        return $this->postOnly('preview', 60);
    }

    /* 0.1.21 (Beta 2.2): read-only list of the objects the newer change types work on (WireGuard instances/peers) */
    public function objectsAction()
    {
        return $this->relay('objects', null, 60);
    }

    public function verifyAction()
    {
        return $this->relay('verify', ['op_id' => (string)$this->request->get('op_id')], 120);
    }

    public function proberesultAction()
    {
        /* wait (0.1.46): the script holds the answer until the run is done, at most 8 s */
        return $this->relay('probe_result', ['job_id' => (string)$this->request->get('job_id'),
                                             'wait' => min(8, max(0, (int)$this->request->get('wait')))], 60);
    }

    public function preflightAction()
    {
        return $this->postOnly('preflight', 90);
    }

    public function probestartAction()
    {
        return $this->postOnly('probe_start', 60);
    }

    /* 0.1.49: the guard needs to see the connection of this request for level "basic" - the web server's view, a
       value sent by the caller is overwritten */
    public function armAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed', 'code' => 'method_not_allowed', 'detail' => 'use POST'];
        }
        $body = $this->body();
        $body['request_peer'] = ['addr' => (string)($_SERVER['REMOTE_ADDR'] ?? ''),
            'port' => (int)($_SERVER['REMOTE_PORT'] ?? 0), 'server_port' => (int)($_SERVER['SERVER_PORT'] ?? 0)];
        return $this->relay('arm', $body, 120);
    }

    public function applyAction()
    {
        return $this->postOnly('apply', 180);
    }

    public function confirmAction()
    {
        return $this->postOnly('confirm', 120);
    }

    public function abortAction()
    {
        return $this->postOnly('abort', 400);
    }

    public function resolveAction()
    {
        return $this->postOnly('resolve', 180);
    }

    public function ackAction()
    {
        return $this->postOnly('ack', 60);
    }
}
