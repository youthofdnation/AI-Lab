/**
 * Comprehensive tests for RIAN Commander V2 Remote Exec, File Write, App Launch,
 * Scoped Execution Grants, V2 Permission Center Passkey Approval, and Business Website Control
 * (synthetic as.mpole.co.kr mirror with zero production side effects).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {createServer} from 'node:http';
import {mkdtempSync, rmSync} from 'node:fs';
import {once} from 'node:events';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingSqlite} from './staging-sqlite.mjs';
import {createStagingService} from './staging-server.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {syntheticPasskey} from './test-passkey.mjs';
import {executeBizSiteAction} from './biz-web-extension/site-adapters.js';

const token = () => randomBytes(40).toString('base64url');
const sha = x => createHash('sha256').update(x).digest('hex');

async function startV2Fixture(t, {allowRemoteExec = true, allowLoopbackOrigins = true} = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'rian-v2-bizweb-'));
  const origin = 'https://v2-perm.example.test';
  const own = token(), other = token(), agentTok = token(), collabTok = token();
  const config = {
    jobsEnabled: true,
    agentRoomsEnabled: true,
    artifactsEnabled: false,
    allowRemoteExec,
    allowLoopbackOrigins,
    allowStorageInventory: true,
    publicOrigin: origin,
    formSecret: token() + token(),
    principals: [
      {id: 'owner1', tenantId: 't1', kind: 'owner', tokenSha256: sha(own)},
      {id: 'owner2', tenantId: 't2', kind: 'owner', tokenSha256: sha(other)},
      {id: 'agent-eem', tenantId: 't1', kind: 'agent', deviceId: 'DESKTOP-EEMFO3L', tokenSha256: sha(agentTok)},
    ],
    approvers: [
      {tenantId: 't1', ownerId: 'owner1', ...hashApprovalPassword('StrongRecoveryPassword2026!')},
    ],
    devices: [
      {id: 'DESKTOP-EEMFO3L', tenantId: 't1'},
      {id: 'DESKTOP-OTHER', tenantId: 't2'},
    ],
    collaboration: [{
      tenantId: 't1', ownerId: 'owner1', projectId: 'as-inspection', projectName: 'LG이노텍 12월 정기점검',
      clients: [
        {clientId: 'chatgpt-session-2', provider: 'chatgpt', tokenSha256: sha(collabTok), permissions: ['read', 'append'], minutes: 60},
      ],
    }],
  };
  let now = Date.now();
  const store = new StagingSqlite({filename: join(dir, 'stage.db'), encryptionKeyHex: randomBytes(32).toString('hex')});
  const svc = createStagingService({config, store, clock: () => now});
  svc.server.listen(0, '127.0.0.1');
  await once(svc.server, 'listening');
  const base = 'http://127.0.0.1:' + svc.server.address().port;

  // Activate collaboration grant for chatgpt-session-2
  const ownerActor = svc.directory.authenticate('Bearer ' + own);
  const {id: memClientRowId} = svc.memory.summary(ownerActor)[0].clients[0];
  svc.memory.setGrant(ownerActor, memClientRowId, svc.memory.approvalHash(ownerActor, memClientRowId));

  // Create owner browser session + synthetic WebAuthn passkey
  const authStore = new OwnerCenterStore({store, rpID: new URL(origin).hostname, clock: () => now});
  const sess = authStore.createSession({tenant: 't1', owner: 'owner1', method: 'password'});
  const cookie = '__Host-rian_owner=' + sess.token;
  const key = syntheticPasskey(origin);
  const regOpt = await fetch(base + '/v2/permissions/api/register/options', {
    method: 'POST', headers: {cookie, origin, 'content-type': 'application/json'}, body: '{}',
  }).then(r => r.json());
  const regVer = await fetch(base + '/v2/permissions/api/register/verify', {
    method: 'POST', headers: {cookie, origin, 'content-type': 'application/json'},
    body: JSON.stringify({challenge_id: regOpt.challenge_id, response: key.registration(regOpt.optionsJSON.challenge)}),
  }).then(r => r.json());
  assert.equal(regVer.registered, true);
  let signCount = 0;

  t.after(async () => {
    await new Promise(resolve => svc.server.close(resolve));
    store.close();
    rmSync(dir, {recursive: true, force: true});
  });

  const mcp = async (endpoint, authTok, method, params = {}, extraHeaders = {}) => {
    const res = await fetch(base + endpoint, {
      method: 'POST',
      headers: {authorization: 'Bearer ' + authTok, 'content-type': 'application/json', ...extraHeaders},
      body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}),
    });
    const j = await res.json();
    if (j.error) return {rpcError: j.error, status: res.status};
    if (j.result?.isError) return {isError: true, error: j.result.content[0].text};
    if (method === 'tools/list') return j.result.tools;
    return j.result.structuredContent ?? JSON.parse(j.result.content[0].text);
  };

  const passkeyApprove = async (payload) => {
    const optRes = await fetch(base + '/v2/permissions/api/approve/options', {
      method: 'POST', headers: {cookie, origin, 'content-type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const opt = await optRes.json();
    if (!optRes.ok) return {status: optRes.status, ...opt};
    const verRes = await fetch(base + '/v2/permissions/api/approve/verify', {
      method: 'POST', headers: {cookie, origin, 'content-type': 'application/json'},
      body: JSON.stringify({
        challenge_id: opt.challenge_id,
        kind: opt.kind,
        response: key.assertion(opt.optionsJSON.challenge, ++signCount),
      }),
    });
    return {status: verRes.status, ...(await verRes.json())};
  };

  const agentCall = async (path, body) => {
    const res = await fetch(base + '/v2/agent/' + path, {
      method: 'POST',
      headers: {authorization: 'Bearer ' + agentTok, 'content-type': 'application/json'},
      body: JSON.stringify(body),
    });
    return {status: res.status, ...(await res.json())};
  };

  return {
    base, origin, own, other, agentTok, collabTok, cookie, svc, mcp, passkeyApprove, agentCall,
    advance: seconds => { now += seconds * 1000; },
  };
}

test('1. Other ChatGPT sessions discover all new V2 execution & business-web tools on /v2/mcp and /v2/collaboration/mcp', async t => {
  const f = await startV2Fixture(t);
  const v2Tools = await f.mcp('/v2/mcp', f.own, 'tools/list');
  const collabTools = await f.mcp('/v2/collaboration/mcp', f.collabTok, 'tools/list');
  const required = [
    'rian_v2_request_command',
    'rian_v2_request_file_write',
    'rian_v2_request_app_launch',
    'rian_v2_request_web_site',
    'rian_v2_request_scoped_grant',
    'rian_v2_scoped_grant_status',
    'rian_v2_job_status',
    'rian_v2_cancel_job',
    'rian_v2_list_jobs',
    'rian_v2_list_grants',
    'rian_v2_revoke_grant',
    'rian_v2_devices',
  ];
  for (const name of required) {
    assert.match(name, /^rian_v2_[a-z_]+$/, 'Must match OAuth gateway v2ToolAllowed regex');
    assert.ok(v2Tools.some(x => x.name === name), `/v2/mcp missing ${name}`);
    assert.ok(collabTools.some(x => x.name === name), `/v2/collaboration/mcp missing ${name}`);
  }
});

test('2. V2 Permission Center passkey approval flow, EEM agent claim/complete, idempotency, and cancellation', async t => {
  const f = await startV2Fixture(t);
  const clientRef = sha('chatgpt-session-a').slice(0, 32);

  // Request remote command & file write -> both start AWAITING_APPROVAL (nothing runs before approval)
  const cmd1 = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_command',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      argv: ['python', '--version'],
      cwd: 'C:\\DEV\\AI\\synthetic-work',
      purpose: 'Python 버전 확인',
      request_key: 'cmd_req_key_0000000001',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(cmd1.state, 'AWAITING_APPROVAL');
  assert.equal(cmd1.approval_url, f.origin + '/v2/permissions');

  // Idempotent retry returns exact same job_id
  const cmdDup = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_command',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      argv: ['python', '--version'],
      cwd: 'C:\\DEV\\AI\\synthetic-work',
      purpose: 'Python 버전 확인',
      request_key: 'cmd_req_key_0000000001',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(cmdDup.job_id, cmd1.job_id);
  assert.equal(cmdDup.deduplicated, true);

  // Before approval, EEM agent claim gets null
  assert.equal((await f.agentCall('claim', {deviceId: 'DESKTOP-EEMFO3L'})).job, null);

  // Approve in V2 Permission Center with passkey -> QUEUED -> EEM agent claims & completes
  const approved = await f.passkeyApprove({job_id: cmd1.job_id});
  assert.equal(approved.status, 200);
  assert.equal(approved.state, 'QUEUED');

  const claimed = await f.agentCall('claim', {deviceId: 'DESKTOP-EEMFO3L'});
  assert.equal(claimed.job.jobId, cmd1.job_id);
  assert.equal(claimed.job.kind, 'exec.command');
  assert.deepEqual(claimed.job.params.argv, ['python', '--version']);

  const done = await f.agentCall(`jobs/${cmd1.job_id}/complete`, {
    leaseToken: claimed.job.leaseToken,
    outcome: 'SUCCEEDED',
    exitCode: 0,
    output: JSON.stringify({ok: true, stdout: 'Python 3.11.9'}),
  });
  assert.equal(done.state, 'SUCCEEDED');

  // ChatGPT checks job status and reads result
  const status = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_job_status',
    arguments: {job_id: cmd1.job_id},
  });
  assert.equal(status.state, 'SUCCEEDED');
  assert.equal(status.result.stdout, 'Python 3.11.9');

  // File write request + owner cancel from V2 Permission Center
  const fw = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_file_write',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      path: 'C:\\DEV\\AI\\synthetic-work\\draft.json',
      content: '{"ok":true}',
      overwrite: true,
      purpose: '합성 초안 저장',
    },
  });
  assert.equal(fw.state, 'AWAITING_APPROVAL');
  const cancelRes = await fetch(f.base + '/v2/permissions/api/job/cancel', {
    method: 'POST',
    headers: {cookie: f.cookie, origin: f.origin, 'content-type': 'application/json'},
    body: JSON.stringify({job_id: fw.job_id}),
  }).then(r => r.json());
  assert.equal(cancelRes.state, 'APPROVAL_CANCELLED');
});

test('3. Scoped Execution Grant supports repetitive work, enforces path/origin/submit/TTL/runs/revocation, and blocks out-of-scope', async t => {
  const f = await startV2Fixture(t);
  const clientRef = sha('chatgpt-as-session').slice(0, 32);

  // Request scoped grant for 9 LG이노텍 sites (read/preview/fill_draft + file.write in synthetic folder, submit OFF)
  const req = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_scoped_grant',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      allowed_kinds: ['file.write', 'web.site'],
      allowed_paths: ['C:\\DEV\\AI\\synthetic-as-reports'],
      allowed_origins: ['https://as.mpole.co.kr'],
      allow_submit: false,
      ttl_minutes: 60,
      max_runs: 3,
      label: 'LG이노텍 12월 정기점검 조회·초안',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(req.state, 'PENDING');
  assert.equal(req.approval_url, f.origin + '/v2/permissions');

  // Attempting to widen scope at approval time MUST fail
  const widened = await f.passkeyApprove({
    scoped_grant_request_id: req.request_id,
    scope: {
      allowedKinds: ['file.write', 'web.site'],
      allowedPaths: ['C:\\DEV\\AI\\synthetic-as-reports'],
      allowedOrigins: ['https://as.mpole.co.kr'],
      allowSubmit: true, // widened!
      ttlMinutes: 60,
      maxRuns: 3,
      label: 'widened',
    },
  });
  assert.equal(widened.status, 400);
  assert.equal(widened.error, 'SCOPED_GRANT_WIDENED');

  // Owner approves valid narrowed scope (maxRuns: 2)
  const grant = await f.passkeyApprove({
    scoped_grant_request_id: req.request_id,
    scope: {
      allowedKinds: ['file.write', 'web.site'],
      allowedPaths: ['C:\\DEV\\AI\\synthetic-as-reports'],
      allowedOrigins: ['https://as.mpole.co.kr'],
      allowSubmit: false,
      ttlMinutes: 30,
      maxRuns: 2,
      label: 'LG이노텍 조회·미리보기 한정',
    },
  });
  assert.equal(grant.status, 200);
  assert.equal(grant.state, 'ACTIVE');
  assert.equal(grant.runs_left, 2);

  // In-scope web.site list -> auto-QUEUED using scoped grant (runs_left: 2 -> 1)
  const j1 = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      origin: 'https://as.mpole.co.kr',
      action: 'list',
      path: '/api/failures',
      purpose: '기존 정기점검 보고서 조회',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(j1.state, 'QUEUED');
  assert.equal(j1.via_scoped_exec_grant, true);

  // Concurrent second web.site job on the same PC is prevented by lockGroup='web-site'
  const jConflict = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      origin: 'https://as.mpole.co.kr',
      action: 'read',
      path: '/api/failures/1',
      purpose: '동시 웹 작업 충돌 방지 확인',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(jConflict.isError, true);
  assert.match(jConflict.error, /^ACTIVE_JOB_CONFLICT:/);

  // Complete j1 on EEM agent so lockGroup='web-site' is free
  const c1 = await f.agentCall('claim', {deviceId: 'DESKTOP-EEMFO3L'});
  assert.equal(c1.job.jobId, j1.job_id);
  await f.agentCall(`jobs/${j1.job_id}/complete`, {
    leaseToken: c1.job.leaseToken, outcome: 'SUCCEEDED', exitCode: 0, output: JSON.stringify({ok: true}),
  });

  // Out-of-scope: submit when allowSubmit=false -> MUST NOT auto-queue (stays AWAITING_APPROVAL)
  const jSubmit = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      origin: 'https://as.mpole.co.kr',
      action: 'submit',
      path: '/api/report-import/apply',
      preview_plan_hash: 'plan_hash_12345678',
      payload: {document: {reports: []}},
      purpose: '실제 등록은 별도 승인 필요',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(jSubmit.state, 'AWAITING_APPROVAL');
  assert.equal(jSubmit.via_scoped_exec_grant, false);
  await f.mcp('/v2/mcp', f.own, 'tools/call', {name: 'rian_v2_cancel_job', arguments: {job_id: jSubmit.job_id}});

  // Second in-scope job (runs_left: 1 -> 0) auto-queues under scoped grant
  const j2 = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_file_write',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      path: 'C:\\DEV\\AI\\synthetic-as-reports\\gumi1a.json',
      content: '{"ok":true}',
      overwrite: true,
      purpose: '허용 경로 내 파일 쓰기',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(j2.state, 'QUEUED');
  assert.equal(j2.via_scoped_exec_grant, true);

  // Out-of-scope: path outside allowed_paths -> stays AWAITING_APPROVAL
  const jOutsidePath = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_file_write',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      path: 'C:\\DEV\\AI\\other-project\\note.txt',
      content: 'hello',
      purpose: '범위 외 경로 테스트',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(jOutsidePath.state, 'AWAITING_APPROVAL');

  // Hard-blocked security violations -> rejected immediately before even creating a job
  const badShell = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_command',
    arguments: {device: 'DESKTOP-EEMFO3L', argv: ['powershell.exe', '-c', 'whoami'], cwd: 'C:\\DEV\\AI\\synthetic-as-reports', purpose: 'blocked shell'},
  });
  assert.equal(badShell.isError, true);
  assert.equal(badShell.error, 'SHELL_INTERPRETER_BLOCKED');

  const badSensitive = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_file_write',
    arguments: {device: 'DESKTOP-EEMFO3L', path: 'C:\\Users\\okyoo\\.ssh\\authorized_keys', content: 'x', purpose: 'blocked ssh'},
  });
  assert.equal(badSensitive.isError, true);
  assert.equal(badSensitive.error, 'SENSITIVE_PATH_DENIED');

  const badMail = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {device: 'DESKTOP-EEMFO3L', origin: 'https://as.mpole.co.kr', action: 'submit', path: '/api/mail/send', payload: {to: 'a@b.c'}, purpose: 'blocked mail'},
  });
  assert.equal(badMail.isError, true);
  assert.equal(badMail.error, 'WEB_FORBIDDEN_PATH');

  const badSign = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {device: 'DESKTOP-EEMFO3L', origin: 'https://as.mpole.co.kr', action: 'submit', path: '/api/failures/123/inspection/sign', payload: {name: 'x'}, purpose: 'blocked sign'},
  });
  assert.equal(badSign.isError, true);
  assert.equal(badSign.error, 'WEB_FORBIDDEN_PATH');

  const badClose = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {device: 'DESKTOP-EEMFO3L', origin: 'https://as.mpole.co.kr', action: 'submit', path: '/api/failures/123', payload: {status: 'closed'}, purpose: 'blocked close'},
  });
  assert.equal(badClose.isError, true);
  assert.equal(badClose.error, 'WEB_FORBIDDEN_STATUS_TRANSITION');

  // Revoke grant immediately -> queued job j2 is automatically cancelled!
  const revoked = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_revoke_grant',
    arguments: {grant_id: grant.grant_id},
  });
  assert.equal(revoked.state, 'REVOKED');
  const j2After = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_job_status',
    arguments: {job_id: j2.job_id},
  });
  assert.equal(j2After.state, 'CANCELLED');
});

test('4. Synthetic as.mpole.co.kr end-to-end site-adapter workflow (read, template, preview, attach, submit, re-read verify, zero token leak)', async t => {
  // Spin up synthetic mock AS server mirroring as.mpole.co.kr's exact REST/JSON report-import endpoints
  const SECRET_BROWSER_TOKEN = 'synthetic-browser-only-jwt-token-never-export';
  const db = {
    sites: [
      {id: 'site-gumi-1a', name: 'LG이노텍 구미 1A공장'},
      {id: 'site-gumi-1', name: 'LG이노텍 구미 1공장'},
      {id: 'site-gumi-2', name: 'LG이노텍 구미 2공장'},
      {id: 'site-gumi-3', name: 'LG이노텍 구미 3공장'},
      {id: 'site-gumi-4', name: 'LG이노텍 구미 4공장'},
      {id: 'site-gwangju', name: 'LG이노텍 광주사업장'},
      {id: 'site-ansan', name: 'LG이노텍 안산사업장'},
      {id: 'site-paju-c6', name: 'LG이노텍 파주사업장(C6)'},
      {id: 'site-magok', name: 'LG이노텍 마곡사업장'},
    ],
    failures: [
      {id: 'INS-2026-11-GUMI1A', siteId: 'site-gumi-1a', category: 'regular_inspection', title: '구미 1A공장 2026년 11월 정기점검', status: 'in_progress', summary: 'RFID/VMS/IMP 정상'},
    ],
    files: [],
    lastPlanHash: null,
  };

  const mockAs = createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const auth = req.headers.authorization || '';
    const authed = auth === 'Bearer ' + SECRET_BROWSER_TOKEN;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyBuf = Buffer.concat(chunks);
    const send = (obj, status = 200) => {
      res.writeHead(status, {'content-type': 'application/json; charset=utf-8'});
      res.end(JSON.stringify(obj));
    };
    if (u.pathname === '/') {
      res.writeHead(200, {'content-type': 'text/html; charset=utf-8'});
      res.end('<!doctype html><title>엠폴 유지보수 관리 시스템 (합성 테스트)</title><form><label for="f-title">제목</label><input id="f-title" name="title"><input type="checkbox" name="vms_ok"><input type="file" name="att"><button type="submit">임시 저장</button></form>');
      return;
    }
    if (!authed) return send({error: 'UNAUTHORIZED'}, 401);
    if (u.pathname === '/api/auth/me') return send({user: {id: 'u1', name: '테스트담당자', role: 'engineer', session_token: SECRET_BROWSER_TOKEN}});
    if (u.pathname === '/api/sites') return send({sites: db.sites});
    if (u.pathname === '/api/failures' && req.method === 'GET') return send({failures: db.failures});
    if (u.pathname.startsWith('/api/failures/') && req.method === 'GET') {
      const id = decodeURIComponent(u.pathname.slice('/api/failures/'.length));
      const found = db.failures.find(x => x.id === id);
      return found ? send(found) : send({error: 'NOT_FOUND'}, 404);
    }
    if (u.pathname === '/api/report-import/candidates') return send({candidates: db.failures, sites: db.sites});
    if (u.pathname === '/api/report-import/template' && req.method === 'POST') {
      const input = JSON.parse(bodyBuf.toString('utf8'));
      return send({mode: 'create', reports: [{ref: 'r1', siteId: input.create?.siteId, title: '2026년 12월 정기점검', checklist: [{item: 'VMS', ok: true}]}]});
    }
    if (u.pathname === '/api/report-import/preview' && req.method === 'POST') {
      const {document} = JSON.parse(bodyBuf.toString('utf8'));
      const planHash = 'plan_' + sha(JSON.stringify(document)).slice(0, 16);
      db.lastPlanHash = planHash;
      return send({valid: true, planHash, count: (document.reports || []).length});
    }
    if (u.pathname === '/api/report-import/apply' && req.method === 'POST') {
      const {document, planHash} = JSON.parse(bodyBuf.toString('utf8'));
      if (planHash !== db.lastPlanHash) return send({error: 'PLAN_HASH_MISMATCH'}, 409);
      const results = [];
      for (const r of (document.reports || [])) {
        const id = 'INS-2026-12-' + r.siteId.toUpperCase();
        const rec = {
          id,
          siteId: r.siteId,
          unit: r.unit || '구미 1A공장',
          yearMonth: r.yearMonth || '2026-12',
          category: 'regular_inspection',
          title: r.title,
          status: 'draft',
          summary: r.summary || '',
          checklist: r.checklist || [],
          attachments: r.attachments || [],
        };
        db.failures.push(rec);
        results.push({ref: r.ref, id, status: 'created'});
      }
      return send({results});
    }
    if (u.pathname === '/api/files' && req.method === 'POST') {
      const id = 'file-' + (db.files.length + 1);
      db.files.push({id, size: bodyBuf.length});
      return send({id});
    }
    return send({error: 'NOT_FOUND'}, 404);
  });
  mockAs.listen(0, '127.0.0.1');
  await once(mockAs, 'listening');
  const mockOrigin = 'http://127.0.0.1:' + mockAs.address().port;
  t.after(() => new Promise(resolve => mockAs.close(resolve)));

  // Execute executeBizSiteAction in a realistic in-tab environment (mocking window/location/document/localStorage/fetch)
  const origGlobal = {location: globalThis.location, window: globalThis.window, document: globalThis.document};
  globalThis.location = new URL(mockOrigin + '/');
  globalThis.document = {title: '엠폴 유지보수 관리 시스템 (합성 테스트)'};
  globalThis.window = {
    localStorage: {getItem: k => (k === 'sms_token' ? SECRET_BROWSER_TOKEN : null)},
  };
  const origFetch = globalThis.fetch;
  globalThis.fetch = (input, init) => origFetch(typeof input === 'string' && input.startsWith('/') ? mockOrigin + input : input, init);
  t.after(() => {
    globalThis.location = origGlobal.location;
    globalThis.window = origGlobal.window;
    globalThis.document = origGlobal.document;
    globalThis.fetch = origFetch;
  });

  // 1) Open & verify login without leaking SECRET_BROWSER_TOKEN
  const openRes = await executeBizSiteAction({origin: mockOrigin, action: 'open', path: '/'});
  assert.equal(openRes.ok, true);
  assert.equal(openRes.result.auth.logged_in, true);
  assert.ok(!JSON.stringify(openRes).includes(SECRET_BROWSER_TOKEN), 'Token must NEVER leak out of browser');

  // 2) List & read existing 11월 정기점검 보고서
  const listRes = await executeBizSiteAction({origin: mockOrigin, action: 'list', path: '/api/failures'});
  assert.equal(listRes.ok, true);
  assert.equal(listRes.result.count, 1);
  const readRes = await executeBizSiteAction({origin: mockOrigin, action: 'read', path: '/api/failures/INS-2026-11-GUMI1A'});
  assert.equal(readRes.ok, true);
  assert.equal(readRes.result.title, '구미 1A공장 2026년 11월 정기점검');

  // 3) Template & Preview (verify 0 writes yet!)
  const tplRes = await executeBizSiteAction({
    origin: mockOrigin, action: 'read', path: '/api/report-import/template',
    payload: {create: {siteId: 'site-gumi-1a', unit: '구미 1A공장', systems: ['rfid', 'vms', 'imp']}},
  });
  assert.equal(tplRes.ok, true);
  const doc = {
    mode: 'create',
    reports: [{ref: 'r1', siteId: 'site-gumi-1a', title: '구미 1A공장 2026년 12월 정기점검 (합성)', summary: '합성 점검 정상'}],
  };
  const prevRes = await executeBizSiteAction({
    origin: mockOrigin, action: 'preview', path: '/api/report-import/preview', payload: {document: doc},
  });
  assert.equal(prevRes.ok, true);
  assert.ok(prevRes.result.planHash);
  assert.equal(db.failures.length, 1, 'Preview must NOT persist data');

  // 4) Submit with planHash + explicitly approved attachment -> saves AND auto re-reads to verify!
  const subRes = await executeBizSiteAction({
    origin: mockOrigin,
    action: 'submit',
    path: '/api/report-import/apply',
    preview_plan_hash: prevRes.result.planHash,
    payload: {document: doc},
    allow_upload: true,
    attachments: [{filename: 'gumi1a-check.txt', size: 12, sha256: sha('synthetic123'), base64: Buffer.from('synthetic123').toString('base64')}],
  });
  assert.equal(subRes.ok, true);
  assert.equal(subRes.verification_status, 'VERIFIED');
  assert.equal(subRes.browser_verified, true);
  assert.equal(subRes.result.attachments.length, 1);
  assert.equal(subRes.result.verified_records[0].verified, true);
  assert.equal(subRes.result.verified_records[0].record.title, '구미 1A공장 2026년 12월 정기점검 (합성)');
  assert.equal(db.failures.length, 2);

  // 4b) Duplicate registration attempt with same planHash or same (siteId, yearMonth, title) MUST be blocked!
  const dupRes = await executeBizSiteAction({
    origin: mockOrigin,
    action: 'submit',
    path: '/api/report-import/apply',
    preview_plan_hash: prevRes.result.planHash,
    payload: {document: doc},
  });
  assert.equal(dupRes.ok, false);
  assert.equal(dupRes.verification_status, 'FAILED');
  assert.equal(dupRes.error, 'DUPLICATE_SUBMISSION_BLOCKED');

  // 5) Hard-block forbidden actions even inside browser adapter
  const blockedMail = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/api/mail/send', payload: {}});
  assert.equal(blockedMail.ok, false);
  assert.equal(blockedMail.error, 'WEB_FORBIDDEN_PATH');

  const blockedClose = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/api/failures/1', payload: {status: 'closed'}});
  assert.equal(blockedClose.ok, false);
  assert.equal(blockedClose.error, 'WEB_FORBIDDEN_STATUS_TRANSITION');
});

test('5. Save verification rejects zero saved, year-month/site/checklist/attachment mismatch, partial save, and unverified DOM submit', async t => {
  const SECRET = 'synthetic-mismatch-token-12345';
  let scenario = 'zero';
  let serverMutationCount = 0;

  const mock = createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = chunks.length ? Buffer.concat(chunks).toString('utf8') : '';
    const send = (obj, status = 200) => { res.writeHead(status, {'content-type': 'application/json'}); res.end(JSON.stringify(obj)); };
    if (req.method !== 'GET' && !u.pathname.endsWith('/preview')) serverMutationCount++;
    if (u.pathname === '/api/failures' && req.method === 'GET') return send({failures: []});
    if (u.pathname === '/api/files' && req.method === 'POST') return send({id: 'f-999'});
    if (u.pathname === '/api/report-import/apply' && req.method === 'POST') {
      if (scenario === 'zero') return send({results: []});
      if (scenario === 'partial') return send({results: [{ref: 'r1', id: 'ID-1'}]});
      if (scenario === 'wrong_month') return send({results: [{ref: 'r1', id: 'ID-MONTH'}]});
      if (scenario === 'wrong_site') return send({results: [{ref: 'r1', id: 'ID-SITE'}]});
      if (scenario === 'wrong_checklist') return send({results: [{ref: 'r1', id: 'ID-CL'}]});
      if (scenario === 'unlinked_attach') return send({results: [{ref: 'r1', id: 'ID-NOATT'}]});
    }
    if (u.pathname === '/api/failures/ID-1') {
      return send({id: 'ID-1', siteId: 'site-gumi-1', yearMonth: '2026-12', title: '구미 1공장 2026년 12월 정기점검'});
    }
    if (u.pathname === '/api/failures/ID-MONTH') {
      return send({id: 'ID-MONTH', siteId: 'site-gumi-1', yearMonth: '2026-11', title: '구미 1공장 2026년 11월 정기점검'});
    }
    if (u.pathname === '/api/failures/ID-SITE') {
      return send({id: 'ID-SITE', siteId: 'site-other', yearMonth: '2026-12', title: '구미 1공장 2026년 12월 정기점검'});
    }
    if (u.pathname === '/api/failures/ID-CL') {
      return send({id: 'ID-CL', siteId: 'site-gumi-1', yearMonth: '2026-12', title: '구미 1공장 2026년 12월 정기점검', checklist: [{item: 'VMS', ok: false}]});
    }
    if (u.pathname === '/api/failures/ID-NOATT') {
      return send({id: 'ID-NOATT', siteId: 'site-gumi-1', yearMonth: '2026-12', title: '구미 1공장 2026년 12월 정기점검', attachments: []});
    }
    return send({error: 'NOT_FOUND'}, 404);
  });
  mock.listen(0, '127.0.0.1');
  await once(mock, 'listening');
  const mockOrigin = 'http://127.0.0.1:' + mock.address().port;
  t.after(() => new Promise(r => mock.close(r)));

  const storeMap = new Map();
  const orig = {location: globalThis.location, window: globalThis.window, document: globalThis.document, fetch: globalThis.fetch};
  globalThis.location = new URL(mockOrigin + '/');
  globalThis.document = {
    title: 'Mock AS',
    querySelector: sel => (sel === 'button[type="submit"]' ? {textContent: '저장', click() {}} : null),
    querySelectorAll: () => [],
  };
  globalThis.window = {
    localStorage: {getItem: k => (k === 'sms_token' ? SECRET : null)},
    sessionStorage: {getItem: k => storeMap.get(k) || null, setItem: (k, v) => storeMap.set(k, v)},
  };
  globalThis.fetch = (input, init) => orig.fetch(typeof input === 'string' && input.startsWith('/') ? mockOrigin + input : input, init);
  t.after(() => Object.assign(globalThis, orig));

  const baseDoc = {mode: 'create', reports: [{ref: 'r1', siteId: 'site-gumi-1', yearMonth: '2026-12', title: '구미 1공장 2026년 12월 정기점검', checklist: [{item: 'VMS', ok: true}]}]};

  // A. Read-only & fill_draft MUST cause ZERO server mutations / uploads
  serverMutationCount = 0;
  const roAttach = await executeBizSiteAction({
    origin: mockOrigin, action: 'list', path: '/api/failures',
    attachments: [{filename: 'a.txt', size: 1, sha256: sha('a'), base64: 'YQ=='}],
  });
  assert.equal(roAttach.ok, false);
  assert.equal(roAttach.error, 'WEB_READONLY_ATTACHMENTS_FORBIDDEN');

  const draftUpload = await executeBizSiteAction({
    origin: mockOrigin, action: 'fill_draft', path: '/',
    payload: {uploadViaApi: true, fields: {}},
  });
  assert.equal(draftUpload.ok, false);
  assert.equal(draftUpload.error, 'WEB_UPLOAD_NOT_ALLOWED_IN_ACTION');

  const draftUnapprovedAttach = await executeBizSiteAction({
    origin: mockOrigin, action: 'fill_draft', path: '/',
    payload: {fields: {}},
    allow_upload: false,
    attachments: [{filename: 'a.txt', size: 1, sha256: sha('a'), base64: 'YQ=='}],
  });
  assert.equal(draftUnapprovedAttach.ok, false);
  assert.equal(draftUnapprovedAttach.error, 'ATTACHMENT_UPLOAD_NOT_APPROVED');
  assert.equal(serverMutationCount, 0, 'Read-only and draft rejection must make ZERO server mutations');

  // B. 0 saved reports -> FAILED
  scenario = 'zero';
  const rZero = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/api/report-import/apply', preview_plan_hash: 'plan_zero_1', payload: {document: baseDoc}});
  assert.equal(rZero.ok, false);
  assert.equal(rZero.browser_verified, false);
  assert.equal(rZero.verification_status, 'FAILED');
  assert.equal(rZero.error, 'ZERO_REPORTS_SAVED');

  // C. Partial registration (2 requested, 1 saved) -> PARTIAL (ok=false)
  scenario = 'partial';
  const twoDoc = {mode: 'create', reports: [
    {ref: 'r1', siteId: 'site-gumi-1', yearMonth: '2026-12', title: '구미 1공장 2026년 12월 정기점검'},
    {ref: 'r2', siteId: 'site-gumi-2', yearMonth: '2026-12', title: '구미 2공장 2026년 12월 정기점검'},
  ]};
  const rPartial = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/api/report-import/apply', preview_plan_hash: 'plan_partial_1', payload: {document: twoDoc}});
  assert.equal(rPartial.ok, false);
  assert.equal(rPartial.browser_verified, false);
  assert.equal(rPartial.verification_status, 'PARTIAL');

  // D. Target year-month mismatch -> FAILED
  scenario = 'wrong_month';
  const rMonth = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/api/report-import/apply', preview_plan_hash: 'plan_month_1', payload: {document: baseDoc}});
  assert.equal(rMonth.ok, false);
  assert.equal(rMonth.verification_status, 'FAILED');
  assert.ok(rMonth.result.verified_records[0].mismatches.some(m => m.startsWith('YEAR_MONTH_MISMATCH')));

  // E. Site mismatch -> FAILED
  scenario = 'wrong_site';
  const rSite = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/api/report-import/apply', preview_plan_hash: 'plan_site_1', payload: {document: baseDoc}});
  assert.equal(rSite.ok, false);
  assert.ok(rSite.result.verified_records[0].mismatches.some(m => m.startsWith('SITE_ID_MISMATCH')));

  // F. Checklist item value mismatch -> FAILED
  scenario = 'wrong_checklist';
  const rCl = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/api/report-import/apply', preview_plan_hash: 'plan_cl_1', payload: {document: baseDoc}});
  assert.equal(rCl.ok, false);
  assert.ok(rCl.result.verified_records[0].mismatches.some(m => m.startsWith('CHECKLIST_VALUE_MISMATCH')));

  // G. Uploaded attachment not linked in saved record -> FAILED
  scenario = 'unlinked_attach';
  const rAtt = await executeBizSiteAction({
    origin: mockOrigin, action: 'submit', path: '/api/report-import/apply', preview_plan_hash: 'plan_att_1',
    payload: {document: {mode: 'create', reports: [{ref: 'r1', siteId: 'site-gumi-1', yearMonth: '2026-12', title: '구미 1공장 2026년 12월 정기점검'}]}},
    allow_upload: true,
    attachments: [{filename: 'proof.pdf', size: 3, sha256: sha('pdf'), base64: Buffer.from('pdf').toString('base64')}],
  });
  assert.equal(rAtt.ok, false);
  assert.ok(rAtt.result.verified_records[0].mismatches.some(m => m.startsWith('ATTACHMENT_NOT_LINKED')));

  // H. Generic DOM submit button without re-read verification -> UNVERIFIABLE (ok=false)
  const rDom = await executeBizSiteAction({origin: mockOrigin, action: 'submit', path: '/', payload: {submitSelector: 'button[type="submit"]'}});
  assert.equal(rDom.ok, false);
  assert.equal(rDom.browser_verified, false);
  assert.equal(rDom.verification_status, 'UNVERIFIABLE');
  assert.equal(rDom.error, 'DOM_SUBMIT_RESULT_UNVERIFIED');
});

test('6. Read-only scoped grant blocks attachment upload and prevents server mutation paths', async t => {
  const f = await startV2Fixture(t);
  const clientRef = sha('chatgpt-ro-upload-test').slice(0, 32);

  // Scoped grant with allow_submit=false, allow_upload=false
  const req = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_scoped_grant',
    arguments: {
      device: 'DESKTOP-EEMFO3L',
      allowed_kinds: ['web.site'],
      allowed_paths: ['C:\\DEV\\AI\\synthetic-as-reports'],
      allowed_origins: ['https://as.mpole.co.kr'],
      allow_submit: false,
      allow_upload: false,
      ttl_minutes: 30,
      max_runs: 5,
      label: '읽기 전용 AS 조회 승인',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(req.state, 'PENDING');
  assert.equal(req.allow_upload, false);

  // Widening allowUpload to true at approval time MUST fail
  const widenedUpload = await f.passkeyApprove({
    scoped_grant_request_id: req.request_id,
    scope: {
      allowedKinds: ['web.site'],
      allowedPaths: ['C:\\DEV\\AI\\synthetic-as-reports'],
      allowedOrigins: ['https://as.mpole.co.kr'],
      allowSubmit: false,
      allowUpload: true,
      ttlMinutes: 30,
      maxRuns: 5,
      label: 'widened-upload',
    },
  });
  assert.equal(widenedUpload.status, 400);
  assert.equal(widenedUpload.error, 'SCOPED_GRANT_WIDENED');

  // Approve valid read-only grant
  const grant = await f.passkeyApprove({scoped_grant_request_id: req.request_id});
  assert.equal(grant.status, 200);
  assert.equal(grant.allow_upload, false);

  // Read-only action with attachment_paths -> immediately rejected!
  const roWithAtt = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {
      device: 'DESKTOP-EEMFO3L', origin: 'https://as.mpole.co.kr', action: 'list', path: '/api/failures',
      attachment_paths: ['C:\\DEV\\AI\\synthetic-as-reports\\doc.txt'], purpose: 'blocked ro attach',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(roWithAtt.isError, true);
  assert.equal(roWithAtt.error, 'WEB_READONLY_ATTACHMENTS_FORBIDDEN');

  // fill_draft with uploadViaApi: true -> immediately rejected!
  const draftWithApiUpload = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {
      device: 'DESKTOP-EEMFO3L', origin: 'https://as.mpole.co.kr', action: 'fill_draft', path: '/',
      payload: {uploadViaApi: true, fields: {}}, purpose: 'blocked draft server upload',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(draftWithApiUpload.isError, true);
  assert.equal(draftWithApiUpload.error, 'WEB_UPLOAD_NOT_ALLOWED_IN_ACTION');

  // fill_draft with attachment_paths under allow_upload=false grant -> MUST stay AWAITING_APPROVAL (NOT auto-queued!)
  const draftAttNeedsApproval = await f.mcp('/v2/mcp', f.own, 'tools/call', {
    name: 'rian_v2_request_web_site',
    arguments: {
      device: 'DESKTOP-EEMFO3L', origin: 'https://as.mpole.co.kr', action: 'fill_draft', path: '/',
      payload: {fields: {title: 'draft'}},
      attachment_paths: ['C:\\DEV\\AI\\synthetic-as-reports\\doc.txt'], purpose: '첨부 별도 승인 확인',
    },
  }, {'x-rian-client-ref': clientRef});
  assert.equal(draftAttNeedsApproval.state, 'AWAITING_APPROVAL');
  assert.equal(draftAttNeedsApproval.via_scoped_exec_grant, false);
});
