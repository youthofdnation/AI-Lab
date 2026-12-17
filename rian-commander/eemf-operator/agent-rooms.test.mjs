/**
 * Unit & HTTP/SSE integration tests for RIAN Commander Agent Rooms.
 * Note: Unit tests here verify the orchestration, SQLite store, ProjectMemory
 * reuse, unified Owner Center auth, SSE streaming, quota/auth classification,
 * handoff, intervention/abort, and aggregation logic deterministically.
 * Real 3-AI live CLI verification (Claude Code + Codex + Antigravity) is run
 * separately via agent-rooms-live-e2e.mjs with ZERO mock responses.
 */
import test from 'node:test';
import './agent-room-sessions.test.mjs';
import './agent-rooms-view.test.mjs';
import './web-chat-links.test.mjs';
import './web-live.test.mjs';
import './mobile-commands.test.mjs';
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {mkdtempSync, mkdirSync, rmSync, symlinkSync, realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingSqlite} from './staging-sqlite.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {createStagingService} from './staging-server.mjs';
import {classifyProviderError} from './agent-rooms.mjs';
import {callRoomTool} from './agent-rooms-mcp.mjs';
import {resolveWorkspace} from './agent-room-bridge.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

function startTestStaging(roomAdapters = null) {
  const dir = mkdtempSync(join(tmpdir(), 'rian-agent-rooms-test-'));
  const store = new StagingSqlite({filename: join(dir, 'stage.sqlite'), encryptionKeyHex: randomBytes(32).toString('hex')});
  const ownerAToken = 'owner-token-A-' + randomBytes(24).toString('hex');
  const ownerBToken = 'owner-token-B-' + randomBytes(24).toString('hex');
  const devToken = 'device-token-A-' + randomBytes(24).toString('hex');
  const mcpToken = 'mcp-token-' + randomBytes(24).toString('hex');
  const ownerPassword = 'Synthetic-Owner-Password-2026-12-13!';
  const approverA = hashApprovalPassword(ownerPassword);
  const approverB = hashApprovalPassword('Other-Owner-Password-2026-12-13!');

  const config = {
    artifactsEnabled: false,
    jobsEnabled: true,
    transferEnabled: false,
    directEnabled: false,
    agentRoomsEnabled: true,
    allowDiagnostics: true,
    allowStorageInventory: false,
    allowMailReviewTools: false,
    principals: [
      {id: 'owner-a', tenantId: 'tenant-a', kind: 'owner', tokenSha256: sha(ownerAToken)},
      {id: 'owner-b', tenantId: 'tenant-b', kind: 'owner', tokenSha256: sha(ownerBToken)},
      {id: 'agent-a', tenantId: 'tenant-a', kind: 'agent', deviceId: 'DEV-A', tokenSha256: sha(devToken)},
    ],
    devices: [{id: 'DEV-A', tenantId: 'tenant-a'}],
    approvers: [
      {tenantId: 'tenant-a', ownerId: 'owner-a', ...approverA},
      {tenantId: 'tenant-b', ownerId: 'owner-b', ...approverB},
    ],
    publicOrigin: 'http://127.0.0.1',
    formSecret: randomBytes(48).toString('hex'),
    collaboration: [
      {
        tenantId: 'tenant-a',
        ownerId: 'owner-a',
        projectId: 'synth-alpha',
        projectName: 'Synthetic Alpha',
        clients: [
          {clientId: 'claude-mcp', provider: 'claude', tokenSha256: sha(mcpToken), permissions: ['read', 'append', 'review'], minutes: 30},
        ],
      },
    ],
  };

  let svc;
  return new Promise(resolve => {
    // Bind ephemeral loopback port first, then set publicOrigin to match exact port
    const temp = createStagingService({store, config: {...config, publicOrigin: 'http://127.0.0.1:1'}, roomAdapters});
    temp.server.listen(0, '127.0.0.1', () => {
      const {port} = temp.server.address();
      temp.server.close(() => {
        const origin = `http://127.0.0.1:${port}`;
        svc = createStagingService({store, config: {...config, publicOrigin: origin}, roomAdapters});
        svc.server.listen(port, '127.0.0.1', () => {
          resolve({
            dir,
            store,
            svc,
            origin,
            ownerAToken,
            ownerBToken,
            mcpToken,
            ownerPassword,
            close: () => new Promise(r => svc.server.close(() => { store.close(); rmSync(dir, {recursive: true, force: true}); r(); })),
          });
        });
      });
    });
  });
}

test('Agent Rooms browser entry canonicalizes navigation links without widening authorization', async t => {
  const env = await startTestStaging();
  t.after(() => env.close());
  const entries = [
    ['/', '/v2/rooms'],
    ['/v2/rooms/', '/v2/rooms'],
    ['/v2/rooms?utm_source=chatgpt.com', '/v2/rooms'],
    ['/v2/permissions/', '/v2/permissions'],
    ['/v2/permissions?utm_source=chatgpt.com', '/v2/permissions'],
    ['/v2/permissions?next=https%3A%2F%2Fexample.test', '/v2/permissions'],
  ];
  for (const [entry, canonical] of entries) {
    const response = await fetch(env.origin + entry, {redirect: 'manual'});
    assert.equal(response.status, 303, entry);
    assert.equal(response.headers.get('location'), canonical, entry);
    assert.equal(response.headers.get('cache-control'), 'no-store', entry);
  }
  const loginPage = await fetch(env.origin + '/v2/permissions?utm_source=chatgpt.com');
  assert.equal(loginPage.status, 200);
  assert.match(await loginPage.text(), /공동 기억 로그인/);
  const unauthRoom = await fetch(env.origin + '/v2/rooms', {redirect: 'manual'});
  assert.equal(unauthRoom.status, 303);
  assert.equal(unauthRoom.headers.get('location'), '/v2/permissions');
  assert.equal((await fetch(env.origin + '/v2/rooms/api/rooms')).status, 401);
  assert.equal((await fetch(env.origin + '/v2/permissions/api/state?utm_source=chatgpt.com')).status, 404);
  assert.equal((await fetch(env.origin + '/v2/permissions?utm_source=chatgpt.com', {method:'POST', redirect:'manual'})).status, 404);
  assert.equal((await fetch(env.origin + '/v2/permissions/unknown')).status, 404);
});

test('Agent Rooms readable workspace exposes a real composer and preserves auth boundary', async t => {
  const env=await startTestStaging();
  t.after(()=>env.close());
  const login=await fetch(env.origin+'/v2/permissions/login',{method:'POST',headers:{origin:env.origin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({password:env.ownerPassword}),redirect:'manual'});
  assert.equal(login.status,303);
  const cookie=login.headers.get('set-cookie').split(';')[0];
  const page=await fetch(env.origin+'/v2/rooms',{headers:{cookie}});
  const html=await page.text();
  assert.equal(page.status,200);
  assert.match(html,/RIAN AI 협업/);
  assert.match(html,/작업방 목록/);
  assert.match(html,/연결 및 권한 설정/);
  const js=await (await fetch(env.origin+'/v2/rooms/app.js')).text();
  assert.doesNotThrow(()=>new Function(js));
  assert.match(js,/실제 웹 인증 별도/);
  assert.match(js,/id="ask-form"/);
  assert.match(js,/room-timeline/);
  assert.match(js,/data-web-open=/);
  assert.match(js,/createWebChatPanel/);
  assert.match(js,/웹 대화 이어가기/);
  const r=await fetch(env.origin+'/v2/rooms/api/rooms',{method:'POST',headers:{cookie,origin:env.origin,'content-type':'application/json'},body:JSON.stringify({project_id:'synth-alpha',name:'UI fixture',goal:'Synthetic read-only UI test'})});
  assert.equal(r.status,201);
  const {room}=await r.json();
  const path=env.origin+'/v2/rooms/api/rooms/'+room.room_id+'/ask';
  const bad=await fetch(path,{method:'POST',headers:{cookie,origin:env.origin,'content-type':'application/json'},body:JSON.stringify({participant_id:'unknown',body:'hello'})});
  assert.equal(bad.status,409);
  assert.equal((await fetch(path,{method:'POST',headers:{'content-type':'application/json'},body:'{}'})).status,401);
  assert.equal((await fetch(path,{method:'POST',headers:{cookie,origin:'https://other.example.test','content-type':'application/json'},body:'{}'})).status,403);
  const detail=await (await fetch(env.origin+'/v2/rooms/api/rooms/'+room.room_id,{headers:{cookie}})).json();
  assert.equal(detail.room.tasks.length,0);
  const headers={authorization:'Bearer '+env.ownerAToken,'content-type':'application/json'};
  const base=env.origin+'/v2/rooms/api';
  const invited=await (await fetch(base+'/rooms/'+room.room_id+'/participants',{method:'POST',headers,body:JSON.stringify({provider:'codex',display_name:'Synthetic Codex',role:'researcher',sandbox:'read-only'})})).json();
  const participant=invited.participant;
  const offline=await fetch(path,{method:'POST',headers,body:JSON.stringify({participant_id:participant.participant_id,body:'Synthetic question'})});
  assert.equal(offline.status,409);
  await fetch(base+'/bridge/heartbeat',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',hostname:'SYNTHETIC',providers:{codex:{authOk:true,installed:true}}})});
  const sent=await fetch(path,{method:'POST',headers,body:JSON.stringify({participant_id:participant.participant_id,body:'Synthetic question'})});
  assert.equal(sent.status,201);
  const queued=await sent.json();
  assert.equal(queued.task.state,'PENDING');
  assert.equal(queued.message.kind,'question');
  const claim=await (await fetch(base+'/bridge/claim',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',providers:['codex']})})).json();
  assert.equal(claim.claimed.task.task_id,queued.task.task_id);
  assert.equal(claim.claimed.participant.sandbox,'read-only');
  const done=await fetch(base+'/bridge/complete',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',room_id:room.room_id,task_id:queued.task.task_id,ok:true,text:'Synthetic answer'})});
  assert.equal(done.status,200);
  const after=await (await fetch(base+'/rooms/'+room.room_id,{headers})).json();
  assert.equal(after.room.tasks[0].state,'COMPLETED');
  assert.ok(after.room.messages.some(m=>m.kind==='answer'&&m.body.includes('Synthetic answer')));
  const second=await (await fetch(base+'/rooms/'+room.room_id+'/participants',{method:'POST',headers,body:JSON.stringify({provider:'claude-code',display_name:'Synthetic Claude',role:'researcher',sandbox:'read-only'})})).json();
  await fetch(base+'/bridge/heartbeat',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',hostname:'SYNTHETIC',providers:{codex:{authOk:true},'claude-code':{authOk:true}}})});
  const sentAll=await fetch(path,{method:'POST',headers,body:JSON.stringify({participant_id:'all',body:'Synthetic group question'})});
  assert.equal(sentAll.status,201);assert.equal((await sentAll.json()).queued.length,2);
  const claim2=(await (await fetch(base+'/bridge/claim',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',providers:['claude-code']})})).json()).claimed;
  assert.equal(claim2.participant.participant_id,second.participant.participant_id);
  const wrong=await fetch(base+'/bridge/progress',{method:'POST',headers,body:JSON.stringify({worker_id:'wrong-worker',room_id:room.room_id,task_id:claim2.task.task_id,progress_pct:99})});
  assert.notEqual(wrong.status,200);
  const progress=await fetch(base+'/bridge/progress',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',room_id:room.room_id,task_id:claim2.task.task_id,progress_pct:40})});
  assert.equal(progress.status,200);
  const fail=await fetch(base+'/bridge/complete',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',room_id:room.room_id,task_id:claim2.task.task_id,ok:false,error_code:'TIMEOUT'})});
  assert.equal(fail.status,200);
  const claim3=(await (await fetch(base+'/bridge/claim',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',providers:['codex']})})).json()).claimed;
  await fetch(base+'/bridge/complete',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',room_id:room.room_id,task_id:claim3.task.task_id,ok:true,text:'Group answer'})});
  const final=(await (await fetch(base+'/rooms/'+room.room_id,{headers})).json()).room;
  assert.equal(final.state,'FAILED');
  assert.equal(final.tasks.find(t=>t.task_id===claim2.task.task_id).progress_pct,40);
  const dup=await fetch(base+'/bridge/complete',{method:'POST',headers,body:JSON.stringify({worker_id:'synthetic-bridge',room_id:room.room_id,task_id:claim3.task.task_id,ok:true,text:'Duplicate answer'})});
  assert.equal((await dup.json()).duplicate_terminal,true);
  env.store.db.prepare("UPDATE agent_rooms SET state='COMPLETED' WHERE id=?").run(room.room_id);
  const historical=(await (await fetch(base+'/rooms/'+room.room_id,{headers})).json()).room;
  assert.equal(historical.state,'FAILED');
});

test('classifyProviderError distinguishes quota, rate_limit, auth, timeout, cancel and Claude StopFailure', () => {
  assert.equal(classifyProviderError({hookEvent: {hook_event_name: 'StopFailure', error: 'rate_limit'}}).code, 'RATE_LIMITED');
  assert.equal(classifyProviderError({hookEvent: {hook_event_name: 'StopFailure', error: 'authentication_failed'}}).code, 'AUTH_ERROR');
  assert.equal(classifyProviderError({exitCode: 1, stderr: 'HTTP 429 Too Many Requests: usage limit reached'}).code, 'QUOTA_EXCEEDED');
  assert.equal(classifyProviderError({exitCode: 1, stderr: 'Error: not logged in. Please log in to continue'}).code, 'AUTH_ERROR');
  assert.equal(classifyProviderError({exitCode: 127, stderr: 'spawn claude ENOENT'}).code, 'CLI_UNAVAILABLE');
  assert.equal(classifyProviderError({timedOut: true}).code, 'TIMEOUT');
  assert.equal(classifyProviderError({aborted: true}).code, 'CANCELLED');
});

test('Agent Rooms reuses existing unified Owner Center auth, ProjectMemory, versioning, parallel waves, SSE, and tenant isolation', async () => {
  let wave1Active = 0;
  let maxConcurrent = 0;
  const makeTestAdapter = provider => ({
    provider,
    probe: () => ({provider, installed: true, authOk: true, healthCode: 'OK', version: 'test-1.0', message: 'ready'}),
    execute: async ({prompt, model, onProgress}) => {
      if (onProgress) onProgress({pct: 35, stage: `${provider.toUpperCase()}_WORKING`});
      if (prompt.includes('Wave 1')) {
        wave1Active++;
        maxConcurrent = Math.max(maxConcurrent, wave1Active);
        await new Promise(r => setTimeout(r, 80));
        wave1Active--;
      } else {
        await new Promise(r => setTimeout(r, 20));
      }
      return {
        ok: true,
        provider,
        model: model || `${provider}-default`,
        text: `[${provider}] completed output for prompt len=${prompt.length}`,
        durationMs: 42,
        error: null,
      };
    },
  });

  const adapters = new Map([
    ['claude-code', makeTestAdapter('claude-code')],
    ['codex', makeTestAdapter('codex')],
    ['antigravity', makeTestAdapter('antigravity')],
    ['chatgpt-web', makeTestAdapter('chatgpt-web')],
  ]);

  const env = await startTestStaging(adapters);
  try {
    // 1. Unauthenticated browser redirects to existing /v2/permissions (no separate auth!)
    const unauthUi = await fetch(`${env.origin}/v2/rooms`, {redirect: 'manual'});
    assert.equal(unauthUi.status, 303);
    assert.equal(unauthUi.headers.get('location'), '/v2/permissions');

    const unauthApi = await fetch(`${env.origin}/v2/rooms/api/rooms`);
    assert.equal(unauthApi.status, 401);

    // 2. Sign in through EXISTING Owner Center (/v2/permissions/login) and reuse its session cookie on /v2/rooms!
    const loginRes = await fetch(`${env.origin}/v2/permissions/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: {'content-type': 'application/x-www-form-urlencoded', origin: env.origin},
      body: new URLSearchParams({password: env.ownerPassword}),
    });
    assert.equal(loginRes.status, 303);
    const cookieHeader = (loginRes.headers.getSetCookie?.() || [loginRes.headers.get('set-cookie')])
      .map(c => c.split(';')[0]).join('; ');
    assert.match(cookieHeader, /__Host-rian_owner=/);

    const authedUi = await fetch(`${env.origin}/v2/rooms`, {headers: {cookie: cookieHeader}});
    assert.equal(authedUi.status, 200);
    assert.match(await authedUi.text(), /RIAN Commander — Agent Rooms/);

    // Helper for Owner A bearer requests
    const reqA = async (path, method = 'GET', body = null) => {
      const r = await fetch(`${env.origin}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${env.ownerAToken}`,
          ...(body ? {'content-type': 'application/json'} : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
      return {status: r.status, data: await r.json()};
    };

    // 3. Create room bound to EXISTING ProjectMemory project 'synth-alpha'
    const created = await reqA('/v2/rooms/api/rooms', 'POST', {
      project_id: 'synth-alpha',
      name: 'Alpha 병렬 작업방',
      goal: '조사·구현·검수를 3개 AI로 병렬 수행하고 총괄 AI가 최종 취합한다.',
    });
    assert.equal(created.status, 201);
    const roomId = created.data.room.room_id;
    assert.ok(created.data.room.memory_head_revision >= 1);

    // Tenant B must NEVER see Tenant A's room
    const crossTenant = await fetch(`${env.origin}/v2/rooms/api/rooms/${roomId}`, {
      headers: {authorization: `Bearer ${env.ownerBToken}`},
    });
    assert.equal(crossTenant.status, 404);

    // 4. Invite 3 AIs with distinct roles & models + designate Coordinator AI
    const pAgy = (await reqA(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'antigravity', display_name: 'Antigravity 총괄·조사', role: 'researcher', model: 'gemini-4-neon-high', sandbox: 'read-only',
    })).data.participant;
    const pCodex = (await reqA(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'codex', display_name: 'Codex 구현', role: 'implementer', model: 'gpt-5-codex', sandbox: 'workspace-write',
    })).data.participant;
    const pClaude = (await reqA(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'claude-code', display_name: 'Claude Code 검수', role: 'reviewer', model: 'sonnet', sandbox: 'read-only',
    })).data.participant;

    // Update role & designate coordinator
    const patchRes = await reqA(`/v2/rooms/api/rooms/${roomId}/participants/${pAgy.participant_id}`, 'PATCH', {effort: 'high'});
    assert.equal(patchRes.status, 200);
    assert.equal(patchRes.data.participant.effort, 'high');
    const coordRes = await reqA(`/v2/rooms/api/rooms/${roomId}/coordinator`, 'POST', {participant_id: pAgy.participant_id});
    assert.equal(coordRes.data.room.coordinator_id, pAgy.participant_id);

    // 5. Auto-distribute Wave 1 (research + implement in parallel) & Wave 2 (review)
    const dist = await reqA(`/v2/rooms/api/rooms/${roomId}/tasks`, 'POST', {auto_distribute: true});
    assert.equal(dist.status, 201);
    assert.equal(dist.data.tasks.length, 3);

    // 6. Execute all waves in parallel + auto final aggregation
    const runRes = await reqA(`/v2/rooms/api/rooms/${roomId}/run`, 'POST', {auto_aggregate: true, await_completion: true});
    assert.equal(runRes.status, 200);
    assert.equal(maxConcurrent, 2, 'Wave 1 tasks must execute concurrently in parallel');
    assert.equal(runRes.data.room.state, 'COMPLETED');
    assert.ok(runRes.data.aggregation?.artifact?.artifact_key === 'final-synthesis');
    assert.equal(runRes.data.aggregation.artifact.version, 1);

    // 7. Artifact versioning: publish v2 of final-synthesis and verify both v1 and v2 are retrievable
    const v2 = await reqA(`/v2/rooms/api/rooms/${roomId}/artifacts`, 'POST', {
      artifact_key: 'final-synthesis',
      title: '최종 통합 결과 v2',
      content: '개선된 최종 통합 요약 v2',
      author_id: pAgy.participant_id,
    });
    assert.equal(v2.status, 201);
    assert.equal(v2.data.artifact.version, 2);
    assert.equal(v2.data.artifact.parent_version, 1);
    const getV1 = await reqA(`/v2/rooms/api/rooms/${roomId}/artifacts/final-synthesis?version=1`);
    assert.equal(getV1.data.artifact.version, 1);

    // 8. Verify shared ProjectMemory automatically recorded room overview, tasks, artifacts, messages, and aggregation
    const detail = (await reqA(`/v2/rooms/api/rooms/${roomId}`)).data.room;
    assert.ok(detail.memory.head >= 6, `Expected ProjectMemory head >= 6, got ${detail.memory.head}`);
    assert.ok(detail.messages.some(m => m.kind === 'assignment'));
    assert.ok(detail.messages.some(m => m.kind === 'share_result'));
    assert.ok(detail.messages.some(m => m.kind === 'aggregation'));

    // 9. Verify real-time events endpoint (polling + SSE stream)
    const evPoll = await reqA(`/v2/rooms/api/rooms/${roomId}/events?after=0`);
    assert.ok(evPoll.data.events.some(e => e.type === 'task.progress'));
    assert.ok(evPoll.data.events.some(e => e.type === 'artifact.published'));

    const ac = new AbortController();
    const sseRes = await fetch(`${env.origin}/v2/rooms/api/rooms/${roomId}/events?stream=1`, {
      headers: {authorization: `Bearer ${env.ownerAToken}`, accept: 'text/event-stream'},
      signal: ac.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get('content-type') || '', /text\/event-stream/);
    const reader = sseRes.body.getReader();
    const {value} = await reader.read();
    const chunkText = new TextDecoder().decode(value);
    assert.match(chunkText, /event: room\.created/);
    ac.abort();
  } finally {
    await env.close();
  }
});

test('Quota/auth errors surface clearly and automatically hand off task to another AI; user mid-flight stop aborts active child', async () => {
  let abortedObserved = false;
  const adapters = new Map([
    ['claude-code', {
      provider: 'claude-code',
      probe: () => ({provider: 'claude-code', installed: true, authOk: true, healthCode: 'OK'}),
      execute: async () => ({
        ok: false,
        provider: 'claude-code',
        model: 'sonnet',
        text: '',
        durationMs: 12,
        error: classifyProviderError({exitCode: 1, stderr: 'HTTP 429: You hit your usage limit. Resets at 18:00'}),
      }),
    }],
    ['codex', {
      provider: 'codex',
      probe: () => ({provider: 'codex', installed: true, authOk: true, healthCode: 'OK'}),
      execute: async ({prompt}) => ({
        ok: true,
        provider: 'codex',
        model: 'gpt-5-codex',
        text: `Codex picked up handoff cleanly (hasHandoffContext=${prompt.includes('Handoff Context')})`,
        durationMs: 18,
        error: null,
      }),
    }],
    ['antigravity', {
      provider: 'antigravity',
      probe: () => ({provider: 'antigravity', installed: true, authOk: true, healthCode: 'OK'}),
      execute: ({signal}) => new Promise(resolve => {
        const timer = setTimeout(() => resolve({ok: true, provider: 'antigravity', text: 'late', durationMs: 5000, error: null}), 5000);
        signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          abortedObserved = true;
          resolve({ok: false, provider: 'antigravity', text: '', durationMs: 25, error: classifyProviderError({aborted: true})});
        }, {once: true});
      }),
    }],
  ]);

  const env = await startTestStaging(adapters);
  try {
    const reqA = async (path, method = 'GET', body = null) => {
      const r = await fetch(`${env.origin}${path}`, {
        method,
        headers: {authorization: `Bearer ${env.ownerAToken}`, ...(body ? {'content-type': 'application/json'} : {})},
        body: body ? JSON.stringify(body) : undefined,
      });
      return {status: r.status, data: await r.json()};
    };

    const roomId = (await reqA('/v2/rooms/api/rooms', 'POST', {
      project_id: 'synth-handoff',
      name: '인계·개입 검증방',
      goal: '한도 초과 시 자동 인계 및 사용자 중단 검증',
    })).data.room.room_id;

    const pClaude = (await reqA(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'claude-code', display_name: 'Claude', role: 'implementer',
    })).data.participant;
    const pCodex = (await reqA(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'codex', display_name: 'Codex', role: 'implementer',
    })).data.participant;
    const pAgy = (await reqA(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'antigravity', display_name: 'Antigravity', role: 'researcher',
    })).data.participant;

    // 1. Quota-triggered automatic handoff from Claude -> Codex
    const task1 = (await reqA(`/v2/rooms/api/rooms/${roomId}/tasks`, 'POST', {
      title: '구현 작업', kind: 'implement', prompt: 'Implement module', assignee_id: pClaude.participant_id, wave: 1,
    })).data.task;

    const runRes = await reqA(`/v2/rooms/api/rooms/${roomId}/run`, 'POST', {
      auto_aggregate: false,
      await_completion: true,
      fallback_participant_id: pCodex.participant_id,
    });
    assert.equal(runRes.status, 200);
    const roomAfterHandoff = runRes.data.room;
    const claudeState = roomAfterHandoff.participants.find(p => p.participant_id === pClaude.participant_id);
    assert.equal(claudeState.invite_state, 'QUOTA_LIMITED');
    assert.equal(claudeState.health_code, 'QUOTA_EXCEEDED');
    assert.equal(roomAfterHandoff.handoffs.length, 1);
    assert.equal(roomAfterHandoff.handoffs[0].trigger, 'QUOTA_EXCEEDED');
    const doneTask = roomAfterHandoff.tasks.find(t => t.task_id === task1.task_id);
    assert.equal(doneTask.state, 'COMPLETED');
    assert.equal(doneTask.assignee_id, pCodex.participant_id);
    assert.match(doneTask.result.text, /hasHandoffContext=true/);

    // 2. Mid-flight user intervention (steer + stop) must abort active Antigravity task immediately!
    const task2 = (await reqA(`/v2/rooms/api/rooms/${roomId}/tasks`, 'POST', {
      title: '장기 조사 작업', kind: 'research', prompt: 'Slow research', assignee_id: pAgy.participant_id, wave: 2,
    })).data.task;

    const asyncRun = await reqA(`/v2/rooms/api/rooms/${roomId}/run`, 'POST', {auto_aggregate: false, await_completion: false});
    assert.equal(asyncRun.status, 202);
    await new Promise(r => setTimeout(r, 60));

    // Inject steering instruction and then stop room mid-flight
    const steer = await reqA(`/v2/rooms/api/rooms/${roomId}/intervene`, 'POST', {
      action: 'steer', note: '중간 개입: 보안 경계 우선 확인 후 중단',
    });
    assert.equal(steer.status, 200);
    const stop = await reqA(`/v2/rooms/api/rooms/${roomId}/intervene`, 'POST', {
      action: 'stop', note: '소유자 즉시 중단 요청',
    });
    assert.equal(stop.status, 200);
    assert.equal(stop.data.room.state, 'STOPPED');
    await new Promise(r => setTimeout(r, 80));
    assert.equal(abortedObserved, true, 'Active worker AbortSignal must fire immediately on user stop');

    const finalRoom = (await reqA(`/v2/rooms/api/rooms/${roomId}`)).data.room;
    assert.equal(finalRoom.tasks.find(t => t.task_id === task2.task_id).state, 'CANCELLED');
  } finally {
    await env.close();
  }
});

test('Direct AI-to-AI MCP (/v2/collaboration/mcp) dispatches to local bridge and returns result without copy-paste', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rian-rooms-mcp-'));
  const ownerAToken = randomBytes(40).toString('base64url');
  const ownerBToken = randomBytes(40).toString('base64url');
  const chatgptToken = randomBytes(40).toString('base64url');
  const store = new StagingSqlite({filename: join(dir, 'stage.db'), encryptionKeyHex: randomBytes(32).toString('hex')});
  const config = {
    jobsEnabled: true,
    artifactsEnabled: false,
    agentRoomsEnabled: true,
    publicOrigin: 'https://rooms-mcp.example.test',
    formSecret: randomBytes(48).toString('hex'),
    principals: [
      {id: 'oa', tenantId: 'A', kind: 'owner', tokenSha256: sha(ownerAToken)},
      {id: 'ob', tenantId: 'B', kind: 'owner', tokenSha256: sha(ownerBToken)},
    ],
    devices: [{id: 'pcA', tenantId: 'A'}, {id: 'pcB', tenantId: 'B'}],
    approvers: [
      {tenantId: 'A', ownerId: 'oa', ...hashApprovalPassword('owner-A-passphrase-123456')},
      {tenantId: 'B', ownerId: 'ob', ...hashApprovalPassword('owner-B-passphrase-123456')},
    ],
    collaboration: [{
      tenantId: 'A', ownerId: 'oa', projectId: 'proj-direct', projectName: 'Direct AI Comm',
      clients: [{clientId: 'chatgpt-bridge', provider: 'chatgpt', tokenSha256: sha(chatgptToken), permissions: ['read', 'append', 'review'], minutes: 60}],
    }],
  };
  const svc = createStagingService({store, config});
  // Approve collaboration client grant using verified directory actor
  const actorA = svc.directory.authenticate(`Bearer ${ownerAToken}`);
  const clientId = svc.memory.summary(actorA)[0].clients[0].id;
  svc.memory.setGrant(actorA, clientId, svc.memory.approvalHash(actorA, clientId));

  await new Promise(resolve => svc.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${svc.server.address().port}`;
  const mcp = async (method, params = {}) => {
    const r = await fetch(`${base}/v2/collaboration/mcp`, {
      method: 'POST',
      headers: {authorization: `Bearer ${chatgptToken}`, 'content-type': 'application/json'},
      body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}),
    });
    return r.json();
  };
  try {
    const listed = await mcp('tools/list');
    const names = listed.result.tools.map(t => t.name);
    for (const reqTool of ['rian_v2_memory_resume', 'rian_v2_room_status', 'rian_v2_room_dispatch', 'rian_v2_room_message', 'rian_v2_room_handoff', 'rian_v2_room_artifact']) {
      assert.ok(names.includes(reqTool), `missing tool ${reqTool}`);
    }
    // 1. Local bridge registers heartbeat
    const hb = await fetch(`${base}/v2/rooms/api/bridge/heartbeat`, {
      method: 'POST',
      headers: {authorization: `Bearer ${ownerAToken}`, 'content-type': 'application/json'},
      body: JSON.stringify({worker_id: 'pc-eem', hostname: 'DESKTOP-EEMFO3L', providers: {'claude-code': {installed: true, authOk: true, version: '2.1.325'}}}),
    });
    assert.equal(hb.status, 200);

    // 2. ChatGPT directly dispatches task to Claude Code via MCP
    const dispatched = (await mcp('tools/call', {
      name: 'rian_v2_room_dispatch',
      arguments: {target_provider: 'claude-code', title: '직접 통신 테스트', prompt: '모듈 상태를 점검해 보고하세요', kind: 'research'},
    })).result.structuredContent;
    assert.equal(dispatched.target_provider, 'claude-code');
    assert.equal(dispatched.local_bridge_online, true);
    assert.equal(dispatched.state, 'PENDING');

    // 3. Local bridge claims & completes task
    const claimed = (await (await fetch(`${base}/v2/rooms/api/bridge/claim`, {
      method: 'POST',
      headers: {authorization: `Bearer ${ownerAToken}`, 'content-type': 'application/json'},
      body: JSON.stringify({worker_id: 'pc-eem', providers: ['claude-code']}),
    })).json()).claimed;
    assert.equal(claimed.task.task_id, dispatched.task_id);
    const done = await fetch(`${base}/v2/rooms/api/bridge/complete`, {
      method: 'POST',
      headers: {authorization: `Bearer ${ownerAToken}`, 'content-type': 'application/json'},
      body: JSON.stringify({
        worker_id: 'pc-eem', room_id: dispatched.room_id, task_id: dispatched.task_id,
        ok: true, text: 'Claude Code 실제 점검 완료: 모든 경계 정상.', summary: '점검 완료',
      }),
    });
    assert.equal(done.status, 200);

    // 4. ChatGPT reads result + ProjectMemory directly via MCP without any copy-paste!
    const status = (await mcp('tools/call', {
      name: 'rian_v2_room_status',
      arguments: {room_id: dispatched.room_id},
    })).result.structuredContent;
    assert.equal(status.state, 'COMPLETED');
    assert.match(status.tasks[0].result_text, /Claude Code 실제 점검 완료/);
    assert.ok(status.memory_head_revision >= 3, 'ProjectMemory automatically updated');

    const mem = (await mcp('tools/call', {name: 'rian_v2_memory_resume', arguments: {}})).result.structuredContent;
    assert.ok(mem.records.length >= 2, 'Shared ProjectMemory carries room updates');
  } finally {
    await new Promise(resolve => svc.server.close(resolve));
    store.close();
    rmSync(dir, {recursive: true, force: true});
  }
});


test('project scope rejects cross-project joins before mutation, and ambiguous rooms require explicit selection', async t => {
  const env=await startTestStaging();
  t.after(()=>env.close());
  const {agentRooms:rooms,directory}=env.svc;
  const actor=directory.authenticate('Bearer '+env.ownerAToken);
  const a=rooms.createRoom(actor,{projectId:'synth-alpha',name:'Alpha A',goal:'Synthetic isolation'});
  const b=rooms.createRoom(actor,{projectId:'synth-beta',name:'Beta B',goal:'Synthetic isolation'});
  const inv=rooms.createInvite(actor,b.room_id,{provider:'chatgpt-web'});
  const invoke=(name,args,scopedProjectId='synth-alpha')=>callRoomTool({rooms,actor,scopedProjectId,callerProvider:'chatgpt-web',name,args});
  await assert.rejects(invoke('rian_v2_room_join_invite',{room_id:b.room_id,invite_code:inv.invite_code}),/PROJECT_SCOPE_MISMATCH/);
  assert.equal(rooms.listInvites(actor,b.room_id)[0].uses_count,0);
  assert.equal(rooms.getRoom(actor,b.room_id).participants.length,0);
  await assert.rejects(invoke('rian_v2_room_message',{room_id:b.room_id,body:'must not arrive'}),/ROOM_NOT_FOUND/);
  assert.equal(rooms.getRoom(actor,b.room_id).messages.length,0);
  await assert.rejects(invoke('rian_v2_room_message',{room_id:b.room_id,project_id:'synth-alpha',body:'wrong explicit project'},null),/ROOM_NOT_FOUND/);
  const joined=await invoke('rian_v2_room_join_invite',{room_id:b.room_id,invite_code:inv.invite_code},'synth-beta');
  assert.equal(joined.room_id,b.room_id);
  assert.equal(rooms.listInvites(actor,b.room_id)[0].uses_count,1);
  assert.ok(joined.participant.capabilities.includes('room-collab-only'));
  const a2=rooms.createRoom(actor,{projectId:'synth-alpha',name:'Alpha second',goal:'Explicit room'});
  await assert.rejects(invoke('rian_v2_room_dispatch',{target_provider:'codex',title:'ambiguous',prompt:'synthetic'}),/ROOM_SELECTION_REQUIRED/);
  await assert.rejects(invoke('rian_v2_room_message',{body:'ambiguous'}),/ROOM_SELECTION_REQUIRED/);
  const sent=await invoke('rian_v2_room_message',{room_id:a.room_id,body:'alpha only',kind:'chat'});
  assert.equal(sent.room_id,a.room_id);
  assert.equal(rooms.getRoom(actor,a2.room_id).messages.length,0);
  assert.equal(rooms.getRoom(actor,b.room_id).messages.length,0);
  assert.throws(()=>rooms.findOrCreateProjectRoom(actor,{projectId:'synth-beta',workspacePath:'wrong-project'}),/ROOM_WORKSPACE_MISMATCH/);
});

test('project-scoped bridge bearer cannot report progress or completion into another project', async t => {
  const env=await startTestStaging();
  t.after(()=>env.close());
  const {agentRooms:rooms,directory,memory}=env.svc;
  const actor=directory.authenticate('Bearer '+env.ownerAToken);
  const granted=memory.summary(actor).find(p=>p.project_id==='synth-alpha').clients[0];
  memory.setGrant(actor,granted.id,memory.approvalHash(actor,granted.id));
  const a=rooms.createRoom(actor,{projectId:'synth-alpha',name:'Alpha',goal:'Synthetic'});
  const b=rooms.createRoom(actor,{projectId:'synth-beta',name:'Beta',goal:'Synthetic'});
  const p=rooms.inviteParticipant(actor,b.room_id,{provider:'codex',displayName:'Synthetic Codex',autoJoin:true});
  const task=rooms.createTask(actor,b.room_id,{title:'Beta task',prompt:'Synthetic task only',assigneeId:p.participant_id});
  rooms.registerBridgeHeartbeat(actor,{workerId:'test-worker',hostname:'test-worker',providers:{codex:{authOk:true}}});
  const claimed=rooms.claimNextPendingTask(actor,{workerId:'test-worker',providers:['codex'],projectId:'synth-beta'});
  assert.equal(claimed.task.task_id,task.task_id);
  const post=(path,body,token=env.mcpToken)=>fetch(env.origin+'/v2/rooms/api/bridge/'+path,{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},body:JSON.stringify(body)});
  const common={worker_id:'test-worker',room_id:b.room_id,task_id:task.task_id};
  const claim=await post('claim',{worker_id:'test-worker',providers:['codex'],project_id:'synth-beta'});
  assert.equal(claim.status,403);
  assert.equal((await post('progress',{...common,progress_pct:90})).status,404);
  assert.equal((await post('complete',{...common,ok:true,text:'wrong project'})).status,404);
  const current=rooms.getRoom(actor,b.room_id);
  assert.equal(current.tasks[0].state,'RUNNING');
  assert.equal(current.tasks[0].progress_pct,10);
  assert.equal(current.artifacts.length,0);
  assert.equal(rooms.getRoom(actor,a.room_id).tasks.length,0);
  assert.equal((await post('complete',{...common,ok:true,text:'Synthetic authorized completion'},env.ownerAToken)).status,200);
});

test('bridge workspace resolution never silently falls back for explicit missing or out-of-scope paths', t => {
  const root=mkdtempSync(join(tmpdir(),'rian-workspace-scope-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const allowed=join(root,'approved'),nested=join(allowed,'project'),outside=join(root,'outside');
  mkdirSync(allowed);mkdirSync(nested);mkdirSync(outside);
  assert.equal(resolveWorkspace(null,allowed),resolveWorkspace('.',allowed));
  assert.equal(resolveWorkspace('project',allowed),resolveWorkspace(nested,allowed));
  for(const invalid of ['missing','../outside',outside]) assert.throws(()=>resolveWorkspace(invalid,allowed),/WORKSPACE_SCOPE_BLOCKED/);
});

test('Web and execution integration: multiple roots resolve one project and reject ambiguity or escaping links', t => {
  const root=mkdtempSync(join(tmpdir(),'rian-roots-'));
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  const first=join(root,'first'),second=join(root,'second'),outside=join(root,'outside');
  for(const path of [first,second,outside,join(second,'nested')])mkdirSync(path);
  const resolveTarget=ws=>resolveWorkspace(ws,first,[first,second]);
  assert.equal(resolveTarget(null),realpathSync(first));
  assert.equal(resolveTarget('nested'),realpathSync(join(second,'nested')));
  symlinkSync(outside,join(first,'out-link'),process.platform==='win32'?'junction':'dir');
  for(const ws of ['out-link',outside,'missing'])assert.throws(()=>resolveTarget(ws),/WORKSPACE_SCOPE_BLOCKED/);
  mkdirSync(join(first,'nested'));
  assert.throws(()=>resolveTarget('nested'),/WORKSPACE_SCOPE_BLOCKED/);
  assert.equal(resolveTarget(join(first,'nested')),realpathSync(join(first,'nested')));
});

test('A scoped bridge cannot recover another project or move a device-pinned task on failure',async t=>{
  const env=await startTestStaging();
  t.after(()=>env.close());
  const {agentRooms:rooms,directory}=env.svc;
  const actor=directory.authenticate('Bearer '+env.ownerAToken);
  const room=rooms.createRoom(actor,{projectId:'synth-beta',name:'Beta',goal:'Synthetic'});
  const p=rooms.inviteParticipant(actor,room.room_id,{provider:'codex',displayName:'Codex',autoJoin:true});
  const make=(title,device)=>rooms.createTask(actor,room.room_id,{title,prompt:'Synthetic',assigneeId:p.participant_id,fleetDeviceId:device});
  const pulse=(workerId,more={})=>rooms.registerBridgeHeartbeat(actor,{workerId,hostname:workerId,providers:{codex:{authOk:true,...more}}});
  const claim=(workerId,projectId)=>rooms.claimNextPendingTask(actor,{workerId,providers:['codex'],projectId});
  pulse('one');pulse('two');pulse('old',{loginExpiresAt:'2020-01-01T00:00:00Z'});pulse('missing',{executable_verified:false});
  const ready=rooms.listBridgeWorkers(actor).filter(w=>w.providers.codex.authOk).map(w=>w.worker_id).sort();
  assert.deepEqual(ready,['one','two']);
  const fixed=make('Pinned','one');
  assert.equal(claim('one','synth-beta').task.task_id,fixed.task_id);
  const failed=rooms.bridgeComplete(actor,room.room_id,fixed.task_id,{workerId:'one',ok:false,errorCode:'CLI_UNAVAILABLE'});
  assert.equal(failed.task.state,'FAILED');
  assert.equal(claim('two','synth-beta'),null);
  const movable=make('Unpinned',null);
  assert.equal(claim('one','synth-beta').task.task_id,movable.task_id);
  env.store.db.prepare('UPDATE agent_room_bridges SET last_seen=0 WHERE worker_id=?').run('one');
  assert.equal(claim('two','synth-alpha'),null);
  assert.equal(rooms.getRoom(actor,room.room_id).tasks.find(x=>x.task_id===movable.task_id).state,'RUNNING');
  assert.equal(claim('two','synth-beta').task.task_id,movable.task_id);
});
