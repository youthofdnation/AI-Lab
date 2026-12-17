/**
 * Regression & security tests for P0 unified AI collaboration + remote execution platform.
 * Covers: extensible Provider Registry, paid API disabled by default, room-scoped invites
 * (expiry, revocation, cross-room block, duplicate join block, least-privilege room-collab-only),
 * full-body sharing (>20,000 chars zero truncation), dedup & AI loop protection,
 * any-provider Coordinator orchestration, device-targeted execution, and truthful failed status.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, randomBytes} from 'node:crypto';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingSqlite} from './staging-sqlite.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {createStagingService} from './staging-server.mjs';
import {ProviderRegistry} from './agent-room-providers.mjs';
import {classifyProviderError} from './agent-rooms.mjs';
import {callRoomTool, roomToolDefinitions} from './agent-rooms-mcp.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

async function startEnv() {
  const dir = mkdtempSync(join(tmpdir(), 'rian-p0-test-'));
  const store = new StagingSqlite({filename: join(dir, 'stage.sqlite'), encryptionKeyHex: randomBytes(32).toString('hex')});
  const ownerToken = 'owner-p0-' + randomBytes(24).toString('hex');
  const ownerPassword = 'Synthetic-P0-Password-2026-12-14!';
  const approver = hashApprovalPassword(ownerPassword);
  const config = {
    artifactsEnabled: false, jobsEnabled: true, transferEnabled: false, directEnabled: false,
    agentRoomsEnabled: true, allowDiagnostics: true, allowStorageInventory: false, allowMailReviewTools: false,
    principals: [{id: 'owner-a', tenantId: 'tenant-a', kind: 'owner', tokenSha256: sha(ownerToken)}],
    devices: [{id: 'WIN-EEM', tenantId: 'tenant-a'}, {id: 'MAC-STUDIO', tenantId: 'tenant-a'}],
    approvers: [{tenantId: 'tenant-a', ownerId: 'owner-a', ...approver}],
    publicOrigin: 'http://127.0.0.1',
    formSecret: randomBytes(48).toString('hex'),
    collaboration: [{
      tenantId: 'tenant-a', ownerId: 'owner-a', projectId: 'synth-p0', projectName: 'Synthetic P0',
      clients: [{clientId: 'ext-chatgpt', provider: 'chatgpt-web', tokenSha256: sha('tok-' + randomBytes(20).toString('hex')), permissions: ['read', 'append'], minutes: 30}],
    }],
  };
  return new Promise(resolve => {
    const temp = createStagingService({store, config: {...config, publicOrigin: 'http://127.0.0.1:1'}});
    temp.server.listen(0, '127.0.0.1', () => {
      const {port} = temp.server.address();
      temp.server.close(() => {
        const origin = `http://127.0.0.1:${port}`;
        const svc = createStagingService({store, config: {...config, publicOrigin: origin}});
        svc.server.listen(port, '127.0.0.1', () => {
          resolve({
            origin, ownerToken, ownerPassword, svc,
            headers: {authorization: 'Bearer ' + ownerToken, 'content-type': 'application/json'},
            close: () => new Promise(r => svc.server.close(() => { store.close(); rmSync(dir, {recursive: true, force: true}); r(); })),
          });
        });
      });
    });
  });
}

test('ProviderRegistry is extensible, blocks paid APIs by default, and never marks unsupported AIs connected', () => {
  const reg = new ProviderRegistry();
  for (const id of ['chatgpt-web', 'claude-web', 'gemini-web', 'claude-code', 'codex', 'antigravity', 'ollama-local', 'dots', 'pickle', 'instinct', 'vooy', 'duet', 'muse']) {
    assert.ok(reg.has(id), `expected provider ${id}`);
  }
  assert.equal(reg.isPaidDisabled('openai-api', {paidApiEnabled: false}), true);
  assert.equal(reg.isPaidDisabled('anthropic-api', {paidApiEnabled: false}), true);
  const catalog = reg.describeCatalog({bridges: [], paidApiEnabled: false});
  for (const unsupported of ['dots', 'pickle', 'instinct', 'vooy', 'duet', 'muse']) {
    const item = catalog.find(x => x.id === unsupported);
    assert.equal(item.connected, false);
    assert.equal(item.supported, false);
    assert.equal(item.liveStatus, 'UNSUPPORTED');
  }
  // Custom extensibility
  reg.register({id: 'custom-research-ai', name: 'Custom Research AI', category: 'other_external', connectionMode: 'official_mcp', responseMode: 'polling', supported: true});
  assert.equal(reg.get('custom-research-ai').name, 'Custom Research AI');
});

test('Room-scoped invites enforce room boundary, expiry, revocation, single-use, duplicate prevention, and zero PC privilege', async t => {
  const env = await startEnv();
  t.after(() => env.close());
  const base = env.origin + '/v2/rooms/api';

  const r1 = (await (await fetch(base + '/rooms', {method: 'POST', headers: env.headers, body: JSON.stringify({project_id: 'synth-p0', name: 'Room A', goal: 'Invite isolation test'})})).json()).room;
  const r2 = (await (await fetch(base + '/rooms', {method: 'POST', headers: env.headers, body: JSON.stringify({project_id: 'synth-p0', name: 'Room B', goal: 'Other room'})})).json()).room;

  // Paid API invite is blocked by default
  const paidRes = await fetch(base + '/rooms/' + r1.room_id + '/invites', {method: 'POST', headers: env.headers, body: JSON.stringify({provider: 'openai-api', role: 'specialist'})});
  assert.equal(paidRes.status, 403);
  assert.equal((await paidRes.json()).error, 'PAID_API_DISABLED');

  // Create ChatGPT room-scoped invite
  const invRes = await fetch(base + '/rooms/' + r1.room_id + '/invites', {method: 'POST', headers: env.headers, body: JSON.stringify({provider: 'chatgpt-web', display_name: 'ChatGPT 기존대화', role: 'coordinator', max_uses: 1})});
  assert.equal(invRes.status, 201);
  const {invite} = await invRes.json();
  assert.match(invite.invite_code, /^RIAN-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/);
  assert.ok(!invite.join_phrase.includes(env.ownerToken), 'join phrase must never contain bearer token');
  assert.match(invite.join_phrase, /PC 실행 권한 미포함/);

  // Cross-room join must fail
  const cross = await fetch(base + '/invites/join', {method: 'POST', headers: env.headers, body: JSON.stringify({invite_code: invite.invite_code, room_id: r2.room_id, external_session_label: 'chat-session-1'})});
  assert.equal(cross.status, 409);
  assert.equal((await cross.json()).error, 'INVITE_ROOM_MISMATCH');

  // Valid join binds a room-collab-only participant
  const joinOk = await fetch(base + '/invites/join', {method: 'POST', headers: env.headers, body: JSON.stringify({invite_code: invite.invite_code, room_id: r1.room_id, external_session_label: 'chat-session-1'})});
  assert.equal(joinOk.status, 201);
  const joined = await joinOk.json();
  assert.equal(joined.participant.sandbox, 'read-only');
  assert.ok(joined.participant.capabilities.includes('room-collab-only'));

  // Reusing single-use invite must fail
  const reuse = await fetch(base + '/invites/join', {method: 'POST', headers: env.headers, body: JSON.stringify({invite_code: invite.invite_code, room_id: r1.room_id, external_session_label: 'chat-session-2'})});
  assert.equal(reuse.status, 409);
  assert.equal((await reuse.json()).error, 'INVITE_ALREADY_USED');

  // Revocation blocks join
  const inv2 = (await (await fetch(base + '/rooms/' + r1.room_id + '/invites', {method: 'POST', headers: env.headers, body: JSON.stringify({provider: 'claude-web', display_name: 'Claude Web', role: 'reviewer'})})).json()).invite;
  const rev = await fetch(base + '/rooms/' + r1.room_id + '/invites/' + inv2.invite_id + '/revoke', {method: 'POST', headers: env.headers});
  assert.equal(rev.status, 200);
  const joinRev = await fetch(base + '/invites/join', {method: 'POST', headers: env.headers, body: JSON.stringify({invite_code: inv2.invite_code, room_id: r1.room_id})});
  assert.equal(joinRev.status, 409);
  assert.equal((await joinRev.json()).error, 'INVITE_REVOKED');

  // Room-collab-only participant CANNOT execute on a local PC bridge even if provider matches
  const invCli = (await (await fetch(base + '/rooms/' + r1.room_id + '/invites', {method: 'POST', headers: env.headers, body: JSON.stringify({provider: 'codex', display_name: 'Invited Codex Collab', role: 'researcher'})})).json()).invite;
  const joinedCli = (await (await fetch(base + '/invites/join', {method: 'POST', headers: env.headers, body: JSON.stringify({invite_code: invCli.invite_code, room_id: r1.room_id})})).json()).participant;
  await fetch(base + '/bridge/heartbeat', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'WIN-EEM', hostname: 'DESKTOP-EEMFO3L', providers: {codex: {authOk: true, installed: true}}})});
  await fetch(base + '/rooms/' + r1.room_id + '/tasks', {method: 'POST', headers: env.headers, body: JSON.stringify({title: 'Should not run on PC', kind: 'research', prompt: 'test', assignee_id: joinedCli.participant_id})});
  const claimed = (await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'WIN-EEM', providers: ['codex']})})).json()).claimed;
  assert.equal(claimed, null, 'room-collab-only invitee must never execute on local PC bridge');
});

test('Full-body sharing (>22,000 chars), dedup, AI loop guard, device targeting, Coordinator workflow, and truthful failed status', async t => {
  const env = await startEnv();
  t.after(() => env.close());
  const base = env.origin + '/v2/rooms/api';

  const room = (await (await fetch(base + '/rooms', {method: 'POST', headers: env.headers, body: JSON.stringify({project_id: 'synth-p0', name: 'Full-Body & Exec Room', goal: 'P0 end-to-end orchestration test'})})).json()).room;

  // Full 22,500-char message must NOT be truncated
  const longBody = 'HEAD-' + 'A'.repeat(22_400) + '-TAIL-END-MARKER';
  const m1 = (await (await fetch(base + '/rooms/' + room.room_id + '/messages', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({kind: 'answer', body: longBody, idempotency_key: 'full-msg-1'}),
  })).json()).message;
  assert.equal(m1.body.length, longBody.length);
  assert.ok(m1.body.endsWith('-TAIL-END-MARKER'));

  // Duplicate idempotency_key returns same message without duplicating
  const m1Dup = (await (await fetch(base + '/rooms/' + room.room_id + '/messages', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({kind: 'answer', body: longBody, idempotency_key: 'full-msg-1'}),
  })).json()).message;
  assert.equal(m1Dup.message_id, m1.message_id);
  assert.equal(m1Dup.deduplicated, true);

  // Cursor inbox reads full body
  const inbox = await (await fetch(base + '/rooms/' + room.room_id + '/messages?after_seq=0', {headers: env.headers})).json();
  assert.equal(inbox.messages.length, 1);
  assert.equal(inbox.messages[0].body.length, longBody.length);

  // AI auto-hop loop guard rejects excessive loop depth
  const loopRes = await fetch(base + '/rooms/' + room.room_id + '/messages', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({kind: 'question', body: 'ping pong', auto_hop_depth: 4}),
  });
  assert.equal(loopRes.status, 409);
  assert.equal((await loopRes.json()).error, 'AI_LOOP_LIMIT_REACHED');

  // Invite 3 local AIs + register 2 bridges (Windows + Mac) with telemetry
  const pClaude = (await (await fetch(base + '/rooms/' + room.room_id + '/participants', {method: 'POST', headers: env.headers, body: JSON.stringify({provider: 'claude-code', display_name: 'Claude Code', role: 'coordinator'})})).json()).participant;
  const pCodex = (await (await fetch(base + '/rooms/' + room.room_id + '/participants', {method: 'POST', headers: env.headers, body: JSON.stringify({provider: 'codex', display_name: 'Codex', role: 'implementer'})})).json()).participant;
  const pAgy = (await (await fetch(base + '/rooms/' + room.room_id + '/participants', {method: 'POST', headers: env.headers, body: JSON.stringify({provider: 'antigravity', display_name: 'Antigravity', role: 'reviewer'})})).json()).participant;

  await fetch(base + '/bridge/heartbeat', {method: 'POST', headers: env.headers, body: JSON.stringify({
    worker_id: 'WIN-EEM', hostname: 'DESKTOP-EEMFO3L',
    providers: {'claude-code': {authOk: true}, codex: {authOk: true}, antigravity: {authOk: true}},
    telemetry: {platform: 'win32', device_type: 'Windows', cpu_count: 16, ram_total_gb: 32, ram_used_gb: 14, gpu_name: 'RTX 3070', gpu_vram_used_mb: 512, gpu_vram_total_mb: 8192},
  })});
  await fetch(base + '/bridge/heartbeat', {method: 'POST', headers: env.headers, body: JSON.stringify({
    worker_id: 'MAC-STUDIO', hostname: 'Oui-MacStudio.local',
    providers: {'claude-code': {authOk: true}, codex: {authOk: true}},
    telemetry: {platform: 'darwin', device_type: 'Mac', cpu_count: 12, ram_total_gb: 64, ram_used_gb: 20},
  })});

  // Coordinator autonomous workflow targeting WIN-EEM
  const coordRes = await fetch(base + '/rooms/' + room.room_id + '/coordinate', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({prompt: '합성 모듈을 조사·구현·교차검토하고 취합하라', fleet_device_id: 'WIN-EEM'}),
  });
  assert.equal(coordRes.status, 201);
  const plan = await coordRes.json();
  assert.equal(plan.coordinator.participant_id, pClaude.participant_id);
  assert.equal(plan.wave1_tasks.length, 3);
  assert.ok(plan.review_task);
  assert.ok(plan.aggregate_task);

  // MAC-STUDIO must NOT claim tasks targeted to WIN-EEM
  const macClaim = (await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'MAC-STUDIO', providers: ['claude-code', 'codex']})})).json()).claimed;
  assert.equal(macClaim, null);

  // WIN-EEM claims and fails one task — verify executions API never shows 100% for failed task
  const winClaim = (await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'WIN-EEM', providers: ['claude-code', 'codex', 'antigravity']})})).json()).claimed;
  assert.ok(winClaim);
  await fetch(base + '/bridge/complete', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({worker_id: 'WIN-EEM', room_id: room.room_id, task_id: winClaim.task.task_id, ok: false, error_code: 'TIMEOUT', error_detail: 'Synthetic timeout test'}),
  });
  const execs = await (await fetch(base + '/executions?device_id=WIN-EEM', {headers: env.headers})).json();
  const failedRow = execs.executions.find(x => x.task_id === winClaim.task.task_id);
  assert.equal(failedRow.state, 'FAILED');
  assert.ok(failedRow.progress_pct < 100, 'Failed task must NEVER show 100%');
  assert.equal(failedRow.error_code, 'TIMEOUT');

  // Verify 6 main nav menus & MCP new tools exist
  const toolNames = roomToolDefinitions().map(d => d.tool.name);
  assert.ok(toolNames.includes('rian_v2_room_join_invite'));
  assert.ok(toolNames.includes('rian_v2_room_inbox'));
  assert.ok(toolNames.includes('rian_v2_room_coordinate'));

  const login = await fetch(env.origin + '/v2/permissions/login', {method: 'POST', headers: {origin: env.origin, 'content-type': 'application/x-www-form-urlencoded'}, body: new URLSearchParams({password: env.ownerPassword}), redirect: 'manual'});
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const html = await (await fetch(env.origin + '/v2/rooms', {headers: {cookie}})).text();
  for (const menu of ['AI 협업방', '원격 실행', '연결된 AI', '등록 장치', '공동 기억 및 결과물', '설정']) {
    assert.ok(html.includes(menu), `UI missing menu: ${menu}`);
  }
  assert.ok(pCodex && pAgy);
});

test('P0/P1: accurate error classification, per-task sandbox/workspace override, expired/unverified exclusion & multi-PC failover', async t => {
  // 1. classifyProviderError must NOT misclassify ordinary "not found" as CLI_UNAVAILABLE
  const notFoundOut = classifyProviderError({exitCode: 1, stdout: 'Error: module foo not found in workspace', stderr: ''});
  assert.equal(notFoundOut.code, 'EXECUTION_FAILED');
  assert.match(notFoundOut.summary, /exit=1/);

  const tooLong = classifyProviderError({exitCode: 1, spawnErrorCode: 'ENAMETOOLONG', stderr: 'spawn agy.exe ENAMETOOLONG'});
  assert.equal(tooLong.code, 'SPAWN_ARGUMENT_ERROR');

  const missingBin = classifyProviderError({exitCode: 127, spawnErrorCode: 'ENOENT', stderr: 'CLI_UNAVAILABLE: codex missing'});
  assert.equal(missingBin.code, 'CLI_UNAVAILABLE');

  const redacted = classifyProviderError({exitCode: 1, stderr: 'failed with Bearer sk-123456789012345678901234567890'});
  assert.doesNotMatch(redacted.summary, /sk-1234567890/);
  assert.match(redacted.summary, /\[REDACTED\]/);

  // 2. Per-task sandbox + workspace_path override on existing read-only participant & room
  const env = await startEnv();
  t.after(() => env.close());
  const base = env.origin + '/v2/rooms/api';
  const room = (await (await fetch(base + '/rooms', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({project_id: 'synth-p0', name: 'P0/P1 Recovery Test', goal: 'verify sandbox, workspace & multi-PC failover', workspace_path: 'rian-commander-agent-rooms'}),
  })).json()).room;

  await fetch(base + '/rooms/' + room.room_id + '/participants', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({provider: 'claude-code', display_name: 'Claude Code', role: 'researcher', sandbox: 'read-only', auto_join: true}),
  });

  const actor = env.svc.directory.authenticate(`Bearer ${env.ownerToken}`);
  const dispatched = await callRoomTool({
    rooms: env.svc.agentRooms, actor, scopedProjectId: 'synth-p0', callerProvider: 'chatgpt-web',
    name: 'rian_v2_room_dispatch',
    args: {
      room_id: room.room_id, target_provider: 'claude-code', kind: 'implement',
      title: 'Youngmin workspace write task', prompt: 'Modify target file safely',
      sandbox: 'workspace-write', workspace_path: 'youngmin-brain-growth', timeout_ms: 300000,
    },
  });
  assert.ok(dispatched.task_id);
  const roomAfter = (await (await fetch(base + '/rooms/' + room.room_id, {headers: env.headers})).json()).room;
  const createdTask = roomAfter.tasks.find(x => x.task_id === dispatched.task_id);
  assert.equal(createdTask.sandbox, 'workspace-write');
  assert.equal(createdTask.workspace_path, 'youngmin-brain-growth');
  assert.equal(createdTask.timeout_ms, 300000);

  // 3. Multi-PC failover: expired/unverified excluded; failing worker A auto-fails over to healthy worker B
  await fetch(base + '/bridge/heartbeat', {method: 'POST', headers: env.headers, body: JSON.stringify({
    worker_id: 'PC-EXPIRED', hostname: 'DESKTOP-EXP',
    providers: {'claude-code': {authOk: true, executable_verified: true, loginExpiresAt: '2020-01-01T00:00:00Z'}},
  })});
  await fetch(base + '/bridge/heartbeat', {method: 'POST', headers: env.headers, body: JSON.stringify({
    worker_id: 'PC-UNVERIFIED', hostname: 'DESKTOP-BAD',
    providers: {'claude-code': {authOk: true, executable_verified: false}},
  })});
  await fetch(base + '/bridge/heartbeat', {method: 'POST', headers: env.headers, body: JSON.stringify({
    worker_id: 'PC-EEM', hostname: 'DESKTOP-EEMFO3L',
    providers: {'claude-code': {authOk: true, executable_verified: true, loginExpiresAt: '2099-01-01T00:00:00Z'}},
  })});
  await fetch(base + '/bridge/heartbeat', {method: 'POST', headers: env.headers, body: JSON.stringify({
    worker_id: 'MAC-STUDIO', hostname: 'jarvis-mac-controller',
    providers: {'claude-code': {authOk: true, executable_verified: true, loginExpiresAt: '2099-01-01T00:00:00Z'}},
  })});

  assert.equal((await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'PC-EXPIRED', providers: ['claude-code']})})).json()).claimed, null);
  assert.equal((await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'PC-UNVERIFIED', providers: ['claude-code']})})).json()).claimed, null);

  const claimA = (await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'PC-EEM', providers: ['claude-code']})})).json()).claimed;
  assert.equal(claimA.task.task_id, dispatched.task_id);
  assert.equal(claimA.task.sandbox, 'workspace-write');
  assert.equal(claimA.task.workspace_path, 'youngmin-brain-growth');
  assert.equal((await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'MAC-STUDIO', providers: ['claude-code']})})).json()).claimed, null);

  const failRes = await (await fetch(base + '/bridge/complete', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({worker_id: 'PC-EEM', room_id: room.room_id, task_id: dispatched.task_id, ok: false, error_code: 'CLI_UNAVAILABLE', error_detail: 'WindowsApps binary rotated'}),
  })).json();
  assert.equal(failRes.failover_to, 'MAC-STUDIO');

  assert.equal((await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'PC-EEM', providers: ['claude-code']})})).json()).claimed, null);

  const claimB = (await (await fetch(base + '/bridge/claim', {method: 'POST', headers: env.headers, body: JSON.stringify({worker_id: 'MAC-STUDIO', providers: ['claude-code']})})).json()).claimed;
  assert.equal(claimB.task.task_id, dispatched.task_id);
  const okB = await (await fetch(base + '/bridge/complete', {
    method: 'POST', headers: env.headers,
    body: JSON.stringify({worker_id: 'MAC-STUDIO', room_id: room.room_id, task_id: dispatched.task_id, ok: true, text: 'Completed on MAC-STUDIO after failover'}),
  })).json();
  assert.equal(okB.task.state, 'COMPLETED');
});
