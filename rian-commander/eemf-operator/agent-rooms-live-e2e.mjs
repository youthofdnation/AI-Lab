/**
 * REAL 3-AI End-to-End verification for RIAN Commander Agent Rooms.
 *
 * Uses REAL official locally installed CLIs with existing subscriptions ONLY:
 *   - Antigravity (agy.exe)     -> Coordinator + Researcher (조사 / 총괄 취합)
 *   - Codex       (codex.exe)   -> Implementer (구현)
 *   - Claude Code (claude.exe)  -> Independent Reviewer (검수)
 *
 * Zero mock AI responses. Operates strictly on a temporary synthetic project.
 * Never accesses customer data, never deploys to production, never uses paid API keys.
 */
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {createHash, randomBytes} from 'node:crypto';
import {mkdtempSync, writeFileSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingSqlite} from './staging-sqlite.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {createStagingService} from './staging-server.mjs';
import {createDefaultAdapterRegistry} from './agent-room-adapters.mjs';

const sha = s => createHash('sha256').update(s).digest('hex');

function createSyntheticRepo(rootDir) {
  const repoDir = join(rootDir, 'synth-invoice-project');
  execFileSync('git', ['init', '-b', 'main', repoDir], {stdio: 'ignore'});
  execFileSync('git', ['-C', repoDir, 'config', 'user.email', 'synthetic@example.test'], {stdio: 'ignore'});
  execFileSync('git', ['-C', repoDir, 'config', 'user.name', 'Synthetic Test'], {stdio: 'ignore'});

  writeFileSync(join(repoDir, 'pricing.mjs'), `/** Synthetic invoice pricing module (no real customer data). */
export function subtotal(items) {
  if (!Array.isArray(items)) throw new Error('INVALID_LINE_ITEM');
  let sum = 0;
  for (const item of items) {
    if (!item || typeof item.unitPrice !== 'number' || typeof item.qty !== 'number' ||
        !Number.isFinite(item.unitPrice) || !Number.isFinite(item.qty) ||
        item.unitPrice < 0 || item.qty < 0 || !Number.isInteger(item.qty)) {
      throw new Error('INVALID_LINE_ITEM');
    }
    sum += item.unitPrice * item.qty;
  }
  return Math.round(sum * 100) / 100;
}

export function applyDiscount(amount, discountPct = 0) {
  if (typeof amount !== 'number' || !Number.isFinite(amount) || amount < 0) throw new Error('INVALID_AMOUNT');
  if (typeof discountPct !== 'number' || !Number.isFinite(discountPct) || discountPct < 0 || discountPct > 100) {
    throw new Error('INVALID_RATE');
  }
  return Math.round(amount * (1 - discountPct / 100) * 100) / 100;
}
`, 'utf8');

  writeFileSync(join(repoDir, 'pricing.test.mjs'), `import test from 'node:test';
import assert from 'node:assert/strict';
import {subtotal, applyDiscount} from './pricing.mjs';

test('subtotal computes rounded sum and rejects negative items', () => {
  assert.equal(subtotal([{unitPrice: 12.5, qty: 2}, {unitPrice: 3.33, qty: 3}]), 34.99);
  assert.throws(() => subtotal([{unitPrice: -1, qty: 1}]), /INVALID_LINE_ITEM/);
});

test('applyDiscount validates rate bounds', () => {
  assert.equal(applyDiscount(100, 15), 85);
  assert.throws(() => applyDiscount(100, 120), /INVALID_RATE/);
});
`, 'utf8');

  writeFileSync(join(repoDir, 'README.md'), `# Synthetic Invoice Calculator
Required feature:
Add \`calculateInvoice(items, {discountPct = 0, taxPct = 0} = {})\` in \`pricing.mjs\` returning:
\`{ subtotal, discountAmount, discountedSubtotal, taxAmount, total }\` (all rounded to 2 decimals).
Validate \`discountPct\` and \`taxPct\` in \`0..100\` (throw \`INVALID_RATE\`), and validate items via \`subtotal\` (throw \`INVALID_LINE_ITEM\`).
Add unit tests in \`pricing.test.mjs\` covering normal calculation, 0% rates, boundary rates, and invalid inputs.
`, 'utf8');

  execFileSync('git', ['-C', repoDir, 'add', '.'], {stdio: 'ignore'});
  execFileSync('git', ['-C', repoDir, 'commit', '-m', 'Initial synthetic pricing fixture'], {stdio: 'ignore'});
  return repoDir;
}

async function main() {
  const workRoot = mkdtempSync(join(tmpdir(), 'rian-rooms-live-e2e-'));
  const repoDir = createSyntheticRepo(workRoot);
  const store = new StagingSqlite({
    filename: join(workRoot, 'staging.sqlite'),
    encryptionKeyHex: randomBytes(32).toString('hex'),
  });

  const ownerToken = 'live-e2e-owner-' + randomBytes(24).toString('hex');
  const otherToken = 'live-e2e-other-' + randomBytes(24).toString('hex');
  const ownerPassword = 'Synthetic-E2E-Owner-Password-2026!';

  const baseConfig = {
    artifactsEnabled: false,
    jobsEnabled: true,
    transferEnabled: false,
    directEnabled: false,
    agentRoomsEnabled: true,
    allowDiagnostics: true,
    principals: [
      {id: 'live-owner', tenantId: 'live-tenant', kind: 'owner', tokenSha256: sha(ownerToken)},
      {id: 'iso-owner', tenantId: 'iso-tenant', kind: 'owner', tokenSha256: sha(otherToken)},
    ],
    devices: [{id: 'SYNTH-LOCAL', tenantId: 'live-tenant'}],
    approvers: [
      {tenantId: 'live-tenant', ownerId: 'live-owner', ...hashApprovalPassword(ownerPassword)},
      {tenantId: 'iso-tenant', ownerId: 'iso-owner', ...hashApprovalPassword('Iso-Password-2026-12-13!')},
    ],
    publicOrigin: 'http://127.0.0.1:1',
    formSecret: randomBytes(48).toString('hex'),
    collaboration: [
      {
        tenantId: 'live-tenant',
        ownerId: 'live-owner',
        projectId: 'synth-invoice-2026',
        projectName: 'Synthetic Invoice 3-AI E2E',
        clients: [
          {clientId: 'antigravity-mcp', provider: 'antigravity', tokenSha256: sha('mcp-' + randomBytes(24).toString('hex')), permissions: ['read', 'append', 'review'], minutes: 60},
        ],
      },
    ],
  };

  // Start real HTTP staging server on loopback
  const adapters = createDefaultAdapterRegistry();
  const port = await new Promise(resolve => {
    const tmp = createStagingService({store, config: baseConfig, roomAdapters: adapters});
    tmp.server.listen(0, '127.0.0.1', () => {
      const p = tmp.server.address().port;
      tmp.server.close(() => resolve(p));
    });
  });
  const origin = `http://127.0.0.1:${port}`;
  const svc = createStagingService({store, config: {...baseConfig, publicOrigin: origin}, roomAdapters: adapters});
  await new Promise(resolve => svc.server.listen(port, '127.0.0.1', resolve));

  const api = async (path, method = 'GET', body = null, headers = {}) => {
    const res = await fetch(`${origin}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${ownerToken}`,
        ...(body ? {'content-type': 'application/json'} : {}),
        ...headers,
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try { data = JSON.parse(text); } catch { data = {raw: text}; }
    return {status: res.status, data, headers: res.headers};
  };

  try {
    console.log('=== 1. VERIFY EXISTING OWNER CENTER UNIFIED AUTH ON /v2/rooms ===');
    const loginRes = await fetch(`${origin}/v2/permissions/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: {'content-type': 'application/x-www-form-urlencoded', origin},
      body: new URLSearchParams({password: ownerPassword}),
    });
    assert.equal(loginRes.status, 303, 'Owner Center login must succeed');
    const cookieHeader = (loginRes.headers.getSetCookie?.() || [loginRes.headers.get('set-cookie')])
      .map(c => c.split(';')[0]).join('; ');
    const uiRes = await fetch(`${origin}/v2/rooms`, {headers: {cookie: cookieHeader}});
    assert.equal(uiRes.status, 200, 'Unified Owner Center cookie must open /v2/rooms');
    console.log('  Unified auth verified: /v2/permissions/login -> /v2/rooms HTTP 200');

    console.log('\n=== 2. PROBE REAL OFFICIAL CLIs (NO MOCKS) ===');
    const provRes = await api('/v2/rooms/api/providers');
    assert.equal(provRes.status, 200);
    for (const key of ['claude-code', 'codex', 'antigravity']) {
      const p = provRes.data.providers[key];
      console.log(`  [${key}] installed=${p.installed} authOk=${p.authOk} version=${p.version} health=${p.healthCode} msg=${p.message}`);
    }

    console.log('\n=== 3. CREATE AGENT ROOM & INVITE ALL 3 REAL AIs ===');
    const room = (await api('/v2/rooms/api/rooms', 'POST', {
      project_id: 'synth-invoice-2026',
      name: '합성 인보이스 3-AI 병렬 협업방',
      goal: 'pricing.mjs에 calculateInvoice(items, {discountPct, taxPct})를 구현하고 테스트와 독립 검수를 거쳐 총괄 AI가 최종 결과를 취합한다.',
      workspace_path: repoDir,
    })).data.room;
    const roomId = room.room_id;
    console.log(`  Room created: id=${roomId} project=${room.project_id} memory_head=${room.memory_head_revision}`);

    const pAgy = (await api(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'antigravity',
      display_name: 'Antigravity (총괄·조사)',
      role: 'researcher',
      model: 'gemini-4-carbon-medium',
      sandbox: 'read-only',
    })).data.participant;

    const pCodex = (await api(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'codex',
      display_name: 'Codex (구현)',
      role: 'implementer',
      sandbox: 'workspace-write',
    })).data.participant;

    const pClaude = (await api(`/v2/rooms/api/rooms/${roomId}/participants`, 'POST', {
      provider: 'claude-code',
      display_name: 'Claude Code (검수)',
      role: 'reviewer',
      sandbox: 'read-only',
    })).data.participant;

    await api(`/v2/rooms/api/rooms/${roomId}/coordinator`, 'POST', {participant_id: pAgy.participant_id});
    await api(`/v2/rooms/api/rooms/${roomId}/probe`, 'POST', {});

    console.log('\n=== 4. DISTRIBUTE REAL TASKS (WAVE 1 PARALLEL: 조사 + 구현, WAVE 2: 독립 검수) ===');
    const tasksRes = await api(`/v2/rooms/api/rooms/${roomId}/tasks`, 'POST', {
      auto_distribute: true,
      tasks: [
        {
          title: '합성 프로젝트 구조·요구사항·경계조건 조사',
          kind: 'research',
          wave: 1,
          assigneeId: pAgy.participant_id,
          prompt: `작업 디렉토리(${repoDir})의 README.md, pricing.mjs, pricing.test.mjs를 읽고 다음 항목을 간결한 마크다운으로 정리하세요:\n1) 기존 함수 시그니처와 반올림 규칙\n2) calculateInvoice(items, {discountPct, taxPct})의 정확한 반환 필드와 검증 규칙\n3) 검수 시 반드시 확인해야 할 경계 조건 4가지.\n파일은 수정하지 마세요.`,
        },
        {
          title: 'calculateInvoice 구현 및 단위 테스트 실행',
          kind: 'implement',
          wave: 1,
          assigneeId: pCodex.participant_id,
          prompt: `작업 디렉토리(${repoDir})의 README.md 명세에 따라 pricing.mjs에 export function calculateInvoice(items, {discountPct = 0, taxPct = 0} = {})를 구현하고, pricing.test.mjs에 정상 계산·0%·100%·잘못된 입력(INVALID_LINE_ITEM, INVALID_RATE) 단위 테스트를 추가하세요. 수정 후 node --test pricing.test.mjs를 실행하고 결과를 간결히 보고하세요.`,
        },
        {
          title: '구현 코드 및 테스트 독립 검수',
          kind: 'review',
          wave: 2,
          assigneeId: pClaude.participant_id,
          prompt: `작업 디렉토리(${repoDir})의 pricing.mjs와 pricing.test.mjs를 직접 읽고, 앞서 공유된 조사·구현 결과와 대조하여 독립 검수하세요.\n다음 항목을 한국어로 간결히 보고하세요:\n1) 명세 준수 여부 (반환 필드 5개, 소수점 2자리 반올림, INVALID_LINE_ITEM / INVALID_RATE 예외)\n2) 발견된 버그 또는 잠재적 엣지 케이스\n3) 최종 검수 판정 (APPROVE 또는 CHANGES_REQUESTED). 파일은 수정하지 마세요.`,
        },
      ],
    });
    assert.equal(tasksRes.status, 201);
    console.log(`  Dispatched ${tasksRes.data.tasks.length} tasks across Wave 1 (parallel) & Wave 2 (review)`);

    console.log('\n=== 5. RUN ALL WAVES LIVE + AUTOMATIC COORDINATOR AGGREGATION ===');
    const t0 = Date.now();
    const runOut = await api(`/v2/rooms/api/rooms/${roomId}/run`, 'POST', {
      cwd: repoDir,
      timeout_ms: 180_000,
      auto_aggregate: true,
      await_completion: true,
    });
    const elapsedMs = Date.now() - t0;
    console.log(`  Run HTTP status=${runOut.status}, elapsed=${elapsedMs}ms`);

    const finalState = (await api(`/v2/rooms/api/rooms/${roomId}?include_content=1`)).data.room;

    // Independently run node --test on Codex's modified synthetic project!
    let synthTestExit = 0;
    let synthTestOutput = '';
    try {
      synthTestOutput = execFileSync('node', ['--test', join(repoDir, 'pricing.test.mjs')], {encoding: 'utf8', timeout: 15_000});
    } catch (e) {
      synthTestExit = e.status || 1;
      synthTestOutput = `${e.stdout || ''}\n${e.stderr || ''}`;
    }

    const gitDiffStat = execFileSync('git', ['-C', repoDir, 'diff', '--stat'], {encoding: 'utf8'}).trim();
    const events = (await api(`/v2/rooms/api/rooms/${roomId}/events?after=0`)).data.events;

    const evidence = {
      executedAt: new Date().toISOString(),
      elapsedMs,
      syntheticRepo: repoDir,
      roomState: finalState.state,
      projectMemoryHead: finalState.memory?.head ?? finalState.memory_head_revision,
      projectMemoryRecordCount: finalState.memory?.records?.length ?? 0,
      eventsCount: events.length,
      participants: finalState.participants.map(p => ({
        display_name: p.display_name,
        provider: p.provider,
        role: p.role,
        model: p.model,
        invite_state: p.invite_state,
        health_code: p.health_code,
        cli_version: p.cli_version,
      })),
      tasks: finalState.tasks.map(t => ({
        title: t.title,
        kind: t.kind,
        wave: t.wave,
        state: t.state,
        error_code: t.error_code,
        error_detail: t.error_detail,
        provider: t.result?.provider || null,
        model: t.result?.model || null,
        durationMs: t.result?.durationMs || null,
        artifact_key: t.result?.artifact_key || null,
        artifact_version: t.result?.artifact_version || null,
        rawMeta: t.result?.rawMeta || null,
        excerpt: (t.result?.text || '').slice(0, 500),
      })),
      artifacts: finalState.artifacts.map(a => ({
        artifact_key: a.artifact_key,
        version: a.version,
        title: a.title,
        sha256: a.sha256,
        byte_size: a.byte_size,
        memory_revision: a.memory_revision,
        excerpt: (a.content || '').slice(0, 600),
      })),
      messagesCount: finalState.messages.length,
      syntheticTestExitCode: synthTestExit,
      syntheticTestOutput: synthTestOutput.slice(0, 1200),
      gitDiffStat,
      pricingMjsPreview: readFileSync(join(repoDir, 'pricing.mjs'), 'utf8'),
    };

    const evidencePath = 'C:\\Users\\okyoo\\.rian\\backups\\agent-rooms-live-e2e-evidence.json';
    writeFileSync(evidencePath, JSON.stringify(evidence, null, 2), 'utf8');
    console.log('\n=== LIVE 3-AI E2E SUMMARY ===');
    console.log('Room state:', evidence.roomState);
    console.log('ProjectMemory head revision:', evidence.projectMemoryHead);
    console.log('Events emitted:', evidence.eventsCount, '| Messages:', evidence.messagesCount, '| Artifacts:', evidence.artifacts.length);
    for (const t of evidence.tasks) {
      console.log(`  TASK [W${t.wave}/${t.kind}] ${t.title}: state=${t.state} provider=${t.provider} model=${t.model} ms=${t.durationMs} err=${t.error_code || 'none'}`);
    }
    const synthArt = evidence.artifacts.find(a => a.artifact_key === 'final-synthesis');
    console.log('Coordinator final-synthesis artifact:', synthArt ? `v${synthArt.version} sha=${synthArt.sha256.slice(0, 12)} bytes=${synthArt.byte_size}` : 'MISSING');
    console.log('Synthetic project node --test exit:', synthTestExit);
    console.log('Git diff stat:\n' + gitDiffStat);
    console.log('Evidence saved:', evidencePath);

    assert.equal(evidence.roomState, 'COMPLETED', 'Room must reach COMPLETED state');
    assert.ok(evidence.tasks.every(t => t.state === 'COMPLETED'), 'All 3 real AI tasks must complete');
    assert.ok(synthArt, 'Coordinator final-synthesis artifact must exist');
    assert.equal(synthTestExit, 0, 'Implemented synthetic pricing.test.mjs must pass');
  } finally {
    await new Promise(r => svc.server.close(r));
    store.close();
    rmSync(workRoot, {recursive: true, force: true});
  }
}

main().catch(err => {
  console.error('LIVE_E2E_FAILED:', err);
  process.exit(1);
});
