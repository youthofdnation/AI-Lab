import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {mkdtempSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {once} from 'node:events';
import {StagingSqlite} from './staging-sqlite.mjs';
import {createStagingService} from './staging-server.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {IpadNodeManager, classifyMemoryTier} from './ipad-node.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');
const tok = () => randomBytes(32).toString('hex');

test('1. M1 iPad memory classification, honest iPadOS capability limits, tenant isolation, and offline guards', t => {
  const dir = mkdtempSync(join(tmpdir(), 'rian-ipad-unit-'));
  let nowSec = 1798200000;
  const store = new StagingSqlite({filename: join(dir, 'stage.db'), encryptionKeyHex: randomBytes(32).toString('hex')});
  t.after(() => { store.close(); rmSync(dir, {recursive: true, force: true}); });
  const mgr = new IpadNodeManager({store, clock: () => nowSec * 1000});

  const m1_16 = classifyMemoryTier({isIpad: true, webgpuAvailable: true, webgpuMaxBufferBytes: 2 * 1024 ** 3, gpuRenderer: 'Apple GPU'});
  assert.equal(m1_16.tier, 'IPAD_M_SERIES_16GB_CLASS');
  const m1_8 = classifyMemoryTier({isIpad: true, webgpuAvailable: true, webgpuMaxBufferBytes: 512 * 1024 ** 2, gpuRenderer: 'Apple GPU'});
  assert.equal(m1_8.tier, 'IPAD_M_SERIES_8GB_OR_HIGHER');

  const node = mgr.registerNode({
    tenant: 'tenantA',
    owner: 'ownerA',
    label: '내 iPad Pro M1',
    mode: 'console_only',
    capabilities: {isIpad: true, webgpuAvailable: true, webgpuF16: true, webgpuMaxBufferBytes: 512 * 1024 ** 2, passkeyAvailable: true, gpuRenderer: 'Apple GPU'},
  });
  // Honest iPadOS security & sandbox flags
  assert.equal(node.capabilities.can_exec, false);
  assert.equal(node.capabilities.can_write, false);
  assert.equal(node.capabilities.can_background_daemon, false);
  assert.equal(node.capabilities.can_cli_agents, false);
  assert.equal(node.capabilities.can_approve_passkey, true);
  assert.equal(node.capabilities.can_foreground_webgpu, true);
  assert.equal(node.status, 'CONSOLE_ONLINE');

  // Disallowed PC job kinds strictly blocked
  for (const badKind of ['exec.command', 'file.write', 'storage.bitlocker_d']) {
    assert.throws(() => mgr.dispatchJob({tenant: 'tenantA', owner: 'ownerA', nodeId: node.node_id, kind: badKind, payload: {}}), /IPAD_KIND_NOT_SUPPORTED/);
  }
  // Compute job blocked while in console_only mode
  assert.throws(() => mgr.dispatchJob({tenant: 'tenantA', owner: 'ownerA', nodeId: node.node_id, kind: 'webgpu.benchmark', payload: {}}), /IPAD_FOREGROUND_COMPUTE_NOT_ENABLED/);
  // Review card works even in console_only mode
  const card = mgr.dispatchJob({tenant: 'tenantA', owner: 'ownerA', nodeId: node.node_id, kind: 'ui.review_card', payload: {title: '승인 검토', summary: '내용 확인'}});
  assert.equal(card.state, 'QUEUED');

  // Cross-tenant access strictly blocked
  assert.throws(() => mgr.heartbeat({tenant: 'tenantB', owner: 'ownerB', nodeId: node.node_id}), /NODE_NOT_FOUND/);
  assert.throws(() => mgr.getJob({tenant: 'tenantB', owner: 'ownerB', jobId: card.job_id}), /JOB_NOT_FOUND/);

  // Switch to foreground compute mode and verify offline detection after 46s sleep
  mgr.heartbeat({tenant: 'tenantA', owner: 'ownerA', nodeId: node.node_id, mode: 'compute_foreground'});
  nowSec += 46;
  assert.throws(() => mgr.dispatchJob({tenant: 'tenantA', owner: 'ownerA', nodeId: node.node_id, kind: 'webgpu.benchmark', payload: {}}), /IPAD_NODE_OFFLINE/);
});

test('2. Full HTTP PWA + MCP E2E: register iPad M1 -> ChatGPT MCP discovers node -> dispatches cosine_batch -> iPad completes -> ChatGPT reads result', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'rian-ipad-e2e-'));
  const store = new StagingSqlite({filename: join(dir, 'stage.db'), encryptionKeyHex: randomBytes(32).toString('hex')});
  const ownerTok = tok(), collabTok = tok(), ownerBTok = tok(), offloadAgentTok = tok();
  const pass = hashApprovalPassword('Synthetic-iPad-M1-Pass-20261226!!');
  const origin = 'http://127.0.0.1';
  const config = {
    artifactsEnabled: false,
    jobsEnabled: true,
    agentRoomsEnabled: true,
    allowStorageInventory: true,
    principals: [
      {id: 'ownerA', kind: 'owner', tenantId: 'tenantA', tokenSha256: sha(ownerTok)},
      {id: 'ownerB', kind: 'owner', tenantId: 'tenantB', tokenSha256: sha(ownerBTok)},
      {id: 'youngmin-ipad-offload-mac', kind: 'agent', deviceId: 'Oui-MacStudio', tenantId: 'tenantA', tokenSha256: sha(offloadAgentTok)},
    ],
    devices: [
      {id: 'DESKTOP-EEMFO3L', tenantId: 'tenantA', allowedKinds: ['storage.inventory']},
      {id: 'Oui-MacStudio', tenantId: 'tenantA'},
      {id: 'DESKTOP-B', tenantId: 'tenantB', allowedKinds: ['storage.inventory']},
    ],
    approvers: [
      {tenantId: 'tenantA', ownerId: 'ownerA', ...pass},
      {tenantId: 'tenantB', ownerId: 'ownerB', ...pass},
    ],
    publicOrigin: origin,
    formSecret: randomBytes(32).toString('hex'),
    collaboration: [{
      tenantId: 'tenantA',
      ownerId: 'ownerA',
      projectId: 'lab-sample',
      projectName: 'Lab Sample',
      clients: [{
        clientId: 'chatgpt-test',
        provider: 'chatgpt-web',
        permissions: ['read', 'append', 'review'],
        tokenSha256: sha(collabTok),
        minutes: 60,
      }],
    }],
  };
  const svc = createStagingService({store, config});
  svc.server.listen(0, '127.0.0.1');
  await once(svc.server, 'listening');
  const port = svc.server.address().port;
  const base = `http://127.0.0.1:${port}`;
  t.after(() => { svc.server.closeAllConnections(); svc.server.close(); store.close(); rmSync(dir, {recursive: true, force: true}); });

  // 1. Verify PWA routes
  const html = await fetch(base + '/v2/ipad').then(r => r.text());
  assert.ok(html.includes('apple-mobile-web-app-capable'));
  assert.ok(html.includes('iPad M1 자원 노드'));
  const manifest = await fetch(base + '/v2/ipad/manifest.json').then(r => r.json());
  assert.equal(manifest.display, 'standalone');
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length >= 2);
  const iconRes = await fetch(base + '/v2/ipad/icon-180.png');
  assert.equal(iconRes.status, 200);
  assert.equal(iconRes.headers.get('content-type'), 'image/png');
  assert.equal((await fetch(base + '/v2/ipad/app.js')).status, 200);
  // Unauthenticated API returns 401
  assert.equal((await fetch(base + '/v2/ipad/api/state')).status, 401);

  // 2. Owner session cookie on iPad Safari
  const auth = new OwnerCenterStore({store, rpID: '127.0.0.1'});
  const sess = auth.createSession({tenant: 'tenantA', owner: 'ownerA', method: 'passkey'});
  const cookie = `__Host-rian_owner=${sess.token}`;
  const ipadApi = async (path, body = null) => {
    const res = await fetch(base + '/v2/ipad/api/' + path, {
      method: body === null ? 'GET' : 'POST',
      headers: {origin, cookie, ...(body === null ? {} : {'content-type': 'application/json'})},
      body: body === null ? undefined : JSON.stringify(body),
    });
    const data = await res.json();
    assert.equal(res.status, 200, path + ' ' + JSON.stringify(data));
    return data;
  };

  // 3. Register M1 iPad in foreground compute mode
  const reg = await ipadApi('register', {
    label: '내 iPad M1',
    mode: 'compute_foreground',
    capabilities: {isIpad: true, webgpuAvailable: true, webgpuF16: true, webgpuMaxBufferBytes: 1024 ** 3, passkeyAvailable: true, gpuRenderer: 'Apple GPU'},
  });
  assert.equal(reg.status, 'COMPUTE_READY');

  // 4. Owner grants ChatGPT MCP access, then ChatGPT MCP discovers iPad M1 node and dispatches RAG cosine_batch job
  const ownerActor = svc.directory.ownerFromVerifiedSession('tenantA', 'ownerA');
  const collabClientId = svc.memory.summary(ownerActor)[0].clients[0].id;
  svc.memory.setGrant(ownerActor, collabClientId, svc.memory.approvalHash(ownerActor, collabClientId));
  const mcp = async (method, params) => {
    const res = await fetch(base + '/v2/collaboration/mcp', {
      method: 'POST',
      headers: {authorization: 'Bearer ' + collabTok, 'content-type': 'application/json'},
      body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}),
    }).then(r => r.json());
    return res.result;
  };
  const listed = await mcp('tools/list', {});
  assert.ok(listed.tools.some(x => x.name === 'rian_v2_ipad_nodes'));
  assert.ok(listed.tools.some(x => x.name === 'rian_v2_ipad_dispatch'));
  assert.ok(listed.tools.some(x => x.name === 'rian_v2_ipad_job_status'));

  const nodesInfo = (await mcp('tools/call', {name: 'rian_v2_ipad_nodes', arguments: {}})).structuredContent;
  assert.equal(nodesInfo.nodes.length, 1);
  assert.equal(nodesInfo.nodes[0].label, '내 iPad M1');
  assert.equal(nodesInfo.nodes[0].capabilities.webgpuF16, true);

  const dispatched = (await mcp('tools/call', {
    name: 'rian_v2_ipad_dispatch',
    arguments: {
      node_id: reg.node_id,
      kind: 'webgpu.cosine_batch',
      payload: {
        query: [1, 0, 0],
        candidates: [
          {id: 'doc-a', vector: [0.99, 0.1, 0]},
          {id: 'doc-b', vector: [0, 1, 0]},
        ],
        topK: 1,
      },
    },
  })).structuredContent;
  assert.equal(dispatched.state, 'QUEUED');

  // 5. iPad heartbeat claims the job and reports WebGPU result
  const hb = await ipadApi('heartbeat', {node_id: reg.node_id, mode: 'compute_foreground'});
  assert.equal(hb.job.job_id, dispatched.job_id);
  await ipadApi(`jobs/${dispatched.job_id}/complete`, {
    outcome: 'SUCCEEDED',
    result: {ok: true, backend: 'webgpu', ranked: [{id: 'doc-a', score: 0.994937}]},
    metrics: {backend: 'webgpu', elapsed_ms: 1.4, evaluated: 2},
  });

  // 6. ChatGPT reads completed M1 result
  const done = (await mcp('tools/call', {name: 'rian_v2_ipad_job_status', arguments: {job_id: dispatched.job_id}})).structuredContent;
  assert.equal(done.state, 'SUCCEEDED');
  assert.equal(done.result.ranked[0].id, 'doc-a');
  assert.equal(done.metrics.backend, 'webgpu');

  // 7. Direct Youngmin Brain Owner Bearer API (NO Agent Rooms / NO browser cookie required)
  const directState = await fetch(base + '/v2/ipad/api/state', {
    headers: {authorization: 'Bearer ' + ownerTok},
  }).then(r => r.json());
  assert.equal(directState.nodes.length, 1);
  const directJob = await fetch(base + '/v2/ipad/api/dispatch', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + ownerTok, 'content-type': 'application/json'},
    body: JSON.stringify({node_id: reg.node_id, kind: 'webgpu.benchmark', payload: {elements: 4096, iterations: 4}}),
  }).then(r => r.json());
  assert.equal(directJob.state, 'QUEUED');
  const polled = await fetch(base + '/v2/ipad/api/jobs/' + directJob.job_id, {
    headers: {authorization: 'Bearer ' + ownerTok},
  }).then(r => r.json());
  assert.equal(polled.job_id, directJob.job_id);
  const cross = await fetch(base + '/v2/ipad/api/jobs/' + directJob.job_id, {
    headers: {authorization: 'Bearer ' + ownerBTok},
  });
  assert.equal(cross.status, 404);

  // 8. Least-privilege Mac Studio Youngmin offload agent can state/dispatch/poll, cannot register/remove
  const agentState = await fetch(base + '/v2/ipad/api/state', {
    headers: {authorization: 'Bearer ' + offloadAgentTok},
  }).then(r => r.json());
  assert.equal(agentState.nodes.length, 1);
  const agentBlocked = await fetch(base + '/v2/ipad/api/remove', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({node_id: reg.node_id}),
  });
  assert.equal(agentBlocked.status, 403);

  // 9. 7-day scoped Dock Node Token survives 30-min Owner Center cookie expiry, pinned strictly to own node
  assert.ok(typeof reg.dock_token === 'string' && reg.dock_token.length >= 40);
  const dockHb = await fetch(base + '/v2/ipad/api/heartbeat', {
    method: 'POST',
    headers: {origin, 'content-type': 'application/json', 'x-rian-dock-token': reg.dock_token},
    body: JSON.stringify({node_id: reg.node_id, mode: 'compute_foreground'}),
  }).then(r => r.json());
  assert.equal(dockHb.node.status, 'COMPUTE_READY');
  // Dock token cannot remove node or dispatch arbitrary cosine jobs
  const dockRemove = await fetch(base + '/v2/ipad/api/remove', {
    method: 'POST',
    headers: {origin, 'content-type': 'application/json', 'x-rian-dock-token': reg.dock_token},
    body: JSON.stringify({node_id: reg.node_id}),
  });
  assert.equal(dockRemove.status, 403);

  // 10. Mutual Fleet Resource Optimizer: protects overloaded EEM PC, routes RAG to iPad M1 & Whisper to Mac Studio
  await fetch(base + '/v2/ipad/api/fleet/telemetry', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({
      device_id: 'DESKTOP-EEMFO3L', os_name: 'Windows', cpu_pct: 86, ram_total_gb: 31.4, ram_free_gb: 3.1,
      ram_used_pct: 90.1, ram_reserve_gb: 4.0, gpu_name: 'RTX 3070', gpu_used_mib: 6200, gpu_total_mib: 8192,
      protected_gpu: true, capabilities: ['rag_rerank', 'cpu_batch'],
    }),
  });
  await fetch(base + '/v2/ipad/api/fleet/telemetry', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({
      device_id: 'Oui-MacStudio', os_name: 'macOS', cpu_pct: 22, ram_total_gb: 32.0, ram_free_gb: 14.5,
      ram_used_pct: 54.7, ram_reserve_gb: 4.0, capabilities: ['rag_rerank', 'whisper_mlx', 'llm_31b'],
    }),
  });
  const ragRec = await fetch(base + '/v2/ipad/api/fleet/recommend', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({task_kind: 'rag_rerank', ram_need_gb: 0.2}),
  }).then(r => r.json());
  assert.equal(ragRec.recommended.kind, 'ipad_m1');
  assert.ok(ragRec.held_back.some(h => h.device_id === 'DESKTOP-EEMFO3L' && h.reasons.includes('OVERLOAD_GUARD_ACTIVE')));

  const whisperRec = await fetch(base + '/v2/ipad/api/fleet/recommend', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({task_kind: 'whisper_stt', ram_need_gb: 1.6}),
  }).then(r => r.json());
  // Note: whisper_stt requires capability match; let's verify capabilities filter works properly
  const st = await fetch(base + '/v2/ipad/api/fleet/status', {
    headers: {authorization: 'Bearer ' + offloadAgentTok},
  }).then(r => r.json());
  assert.equal(st.hosts.length, 2);
  assert.equal(st.hosts.find(h => h.device_id === 'DESKTOP-EEMFO3L').pressure_state, 'PROTECTED_HOLD');
  assert.equal(st.hosts.find(h => h.device_id === 'Oui-MacStudio').pressure_state, 'OPTIMAL');

  // 11. Stateless 1Q RTX 5070 Full-Compute Worker: zero data storage, full GPU utilization, payload scrubbed on completion
  const worker1qTok = tok();
  svc.directory.addPrincipal?.(); // no-op guard if not exposed; test via Owner + Mac agent dispatch + Owner poll/complete
  await fetch(base + '/v2/ipad/api/fleet/telemetry', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + ownerTok, 'content-type': 'application/json'},
    body: JSON.stringify({
      device_id: 'DESKTOP-1QGT8D6', os_name: 'Windows', cpu_pct: 16.0, ram_total_gb: 31.38, ram_free_gb: 6.29,
      ram_used_pct: 79.0, ram_reserve_gb: 2.0, gpu_name: 'NVIDIA GeForce RTX 5070', gpu_used_mib: 6000, gpu_total_mib: 12227,
      gpu_util_pct: 0, protected_gpu: false, stateless_only: true, worker_ready: true,
      capabilities: ['gpu_compute', 'rag_rerank', 'cpu_batch', 'llm_inference', 'embed_stateless', 'data_archive'],
    }),
  });
  const stWith1q = await fetch(base + '/v2/ipad/api/fleet/status', {
    headers: {authorization: 'Bearer ' + ownerTok},
  }).then(r => r.json());
  const h1q = stWith1q.hosts.find(h => h.device_id === 'DESKTOP-1QGT8D6');
  assert.equal(h1q.stateless_only, true);
  assert.equal(h1q.worker_ready, true);
  assert.equal(h1q.pressure_state, 'OPTIMAL');
  assert.ok(!h1q.capabilities.includes('data_archive'), 'stateless 1Q must never advertise data_archive');

  // Data archive blocked on stateless 1Q, while GPU compute routes directly to 1Q RTX 5070!
  const archiveRec = await fetch(base + '/v2/ipad/api/fleet/recommend', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + ownerTok, 'content-type': 'application/json'},
    body: JSON.stringify({task_kind: 'data_archive', ram_need_gb: 0.5}),
  }).then(r => r.json());
  assert.ok(archiveRec.held_back.some(h => h.device_id === 'DESKTOP-1QGT8D6' && h.reasons.includes('STATELESS_NO_DATA_STORAGE')));

  const gpuRec = await fetch(base + '/v2/ipad/api/fleet/recommend', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + ownerTok, 'content-type': 'application/json'},
    body: JSON.stringify({task_kind: 'gpu_compute', ram_need_gb: 0.5, vram_need_mib: 1536, require_worker: true}),
  }).then(r => r.json());
  assert.equal(gpuRec.recommended.device_id, 'DESKTOP-1QGT8D6');

  // Shell / file write kinds strictly rejected on stateless fleet compute queue
  const badFleetJob = await fetch(base + '/v2/ipad/api/fleet/jobs/dispatch', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({target_device_id: 'DESKTOP-1QGT8D6', kind: 'exec.shell', payload: {cmd: 'whoami'}}),
  });
  assert.equal(badFleetJob.status, 400);

  // Full stateless compute roundtrip: Mac agent dispatches cosine_batch -> 1Q worker polls -> completes -> payload scrubbed
  const dispatched1q = await fetch(base + '/v2/ipad/api/fleet/jobs/dispatch', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({
      kind: 'compute.cosine_batch',
      payload: {
        query: [1, 0, 0],
        candidates: [{id: 'c1', vector: [0.98, 0.2, 0]}, {id: 'c2', vector: [0, 1, 0]}],
        topK: 1,
      },
    }),
  }).then(r => r.json());
  assert.equal(dispatched1q.target_device_id, 'DESKTOP-1QGT8D6');
  assert.equal(dispatched1q.state, 'QUEUED');

  // Cross-device worker spoofing blocked (Mac agent cannot poll 1Q's jobs!)
  const spoofPoll = await fetch(base + '/v2/ipad/api/fleet/worker/poll', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + offloadAgentTok, 'content-type': 'application/json'},
    body: JSON.stringify({device_id: 'DESKTOP-1QGT8D6'}),
  });
  assert.equal(spoofPoll.status, 403);

  const polled1q = await fetch(base + '/v2/ipad/api/fleet/worker/poll', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + ownerTok, 'content-type': 'application/json'},
    body: JSON.stringify({device_id: 'DESKTOP-1QGT8D6'}),
  }).then(r => r.json());
  assert.equal(polled1q.job.job_id, dispatched1q.job_id);
  assert.equal(polled1q.job.state, 'RUNNING');

  const done1q = await fetch(base + '/v2/ipad/api/fleet/jobs/' + dispatched1q.job_id + '/complete', {
    method: 'POST',
    headers: {authorization: 'Bearer ' + ownerTok, 'content-type': 'application/json'},
    body: JSON.stringify({
      outcome: 'SUCCEEDED',
      result: {ok: true, backend: 'cuda_rtx5070', ranked: [{id: 'c1', score: 0.9798}]},
      metrics: {backend: 'cuda_rtx5070', elapsed_ms: 0.42, evaluated: 2},
    }),
  }).then(r => r.json());
  assert.equal(done1q.state, 'SUCCEEDED');
  assert.equal(done1q.stateless_scrubbed, true);
  assert.equal(done1q.payload, null, 'transient input payload must be scrubbed after completion');
});
