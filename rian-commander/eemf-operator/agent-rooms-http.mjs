/**
 * RIAN Commander — Agent Rooms HTTP API, SSE real-time stream, and Web UI.
 *
 * Reuses existing OwnerCenterStore cookie sessions (__Host-rian_owner) and
 * TenantDirectory owner bearer tokens. Never implements a separate auth system.
 */
import {readFileSync} from 'node:fs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {probeAllAdapters} from './agent-room-adapters.mjs';

const CLIENT_JS = readFileSync(new URL('./agent-rooms-client.js', import.meta.url));
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {status, headers: {...JSON_HEADERS, ...headers}});
const fail = (code, status = 400) => json({error: code}, status);

function cookie(request, name) {
  const header = request.headers.get('cookie') || '';
  if (header.length > 4096) return null;
  return header.split(';').map(x => x.trim()).find(x => x.startsWith(name + '='))?.slice(name.length + 1) || null;
}

async function readJson(request) {
  const ct = request.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (ct && ct !== 'application/json') throw Error('INVALID_BODY');
  const raw = await request.text();
  if (!raw.trim()) return {};
  if (raw.length > 300_000) throw Error('BODY_TOO_LARGE');
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw Error('INVALID_BODY');
  return parsed;
}

function uiHtml() {
  return new Response(`<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RIAN Commander — Agent Rooms</title>
<style>
  body{margin:0;background:#0b1423;color:#edf3ff;font:15px/1.5 system-ui,-apple-system,sans-serif}
  header{background:#122036;border-bottom:1px solid #2b4160;padding:16px 24px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
  header h1{margin:0;font-size:19px}
  header a{color:#8cc4ff;text-decoration:none;font-size:14px}
  main{max-width:1240px;margin:20px auto;padding:0 20px 48px}
  .grid{display:grid;grid-template-columns:320px 1fr;gap:18px;align-items:start}
  @media(max-width:900px){.grid{grid-template-columns:1fr}}
  section,article{background:#15253c;border:1px solid #2d4464;border-radius:12px;padding:16px;margin-bottom:16px}
  h2,h3{margin:0 0 10px;font-size:16px}
  input,select,textarea,button{font:inherit;border-radius:8px;padding:8px 10px}
  input,select,textarea{background:#0b1423;color:#edf3ff;border:1px solid #355072;width:100%;box-sizing:border-box;margin:4px 0 10px}
  button{background:#2d6ef6;color:#fff;border:0;cursor:pointer;font-weight:600;margin:3px 4px 3px 0}
  button.secondary{background:#283c58}
  button.danger{background:#c53b4a}
  button.warn{background:#b86b14}
  .badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;background:#243855;color:#cfe0ff;margin-right:4px}
  .badge.ok{background:#154234;color:#8ff2c0}
  .badge.quota{background:#523414;color:#ffd08a}
  .badge.auth{background:#561d29;color:#ff9dad}
  .badge.running{background:#1b3b6f;color:#8cc4ff}
  .list-item{border:1px solid #2a405e;border-radius:8px;padding:10px;margin:8px 0;background:#101d31}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .progress{height:7px;background:#0b1423;border-radius:999px;overflow:hidden;margin:6px 0}
  .progress>div{height:100%;background:#3b82f6;transition:width .25s}
  pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1423;border:1px solid #273c58;border-radius:8px;padding:10px;max-height:280px;overflow:auto;font-size:13px}
  .muted{color:#9ab0cb;font-size:13px}
  #notice{min-height:20px;margin-bottom:10px;color:#8ff2c0}
</style>
</head>
<body>
<header>
  <div><h1>RIAN Commander — Agent Rooms</h1><div class="muted">기존 통합 인증 · ProjectMemory · Agent Handoff 연계 AI 협업 작업방</div></div>
  <nav class="row"><a href="/v2/permissions">권한센터로 이동</a></nav>
</header>
<main>
  <div id="notice" role="status"></div>
  <section id="providers-panel"><h2>연결 가능한 AI 공급자 상태</h2><div id="providers" class="row muted">확인 중...</div></section>
  <div class="grid">
    <div>
      <section>
        <h2>새 AI 협업 작업방</h2>
        <form id="create-room-form">
          <label>프로젝트 ID <input name="project_id" required placeholder="demo-project-01"></label>
          <label>작업방 이름 <input name="name" required placeholder="합성 기능 병렬 개발방"></label>
          <label>협업 목표 <textarea name="goal" rows="3" required placeholder="조사·구현·검수 목표 입력"></textarea></label>
          <button type="submit">작업방 생성</button>
        </form>
      </section>
      <section>
        <h2>작업방 목록</h2>
        <div id="rooms-list" class="muted">로딩 중...</div>
      </section>
    </div>
    <div id="room-detail" class="muted">좌측에서 작업방을 선택하거나 새로 생성하세요.</div>
  </div>
</main>
<script src="/v2/rooms/app.js" defer></script>
</body>
</html>`, {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'same-origin',
      'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  });
}

export function createAgentRoomsHandler({store, directory, rooms, runner, memory = null, approvers = [], publicOrigin, clock = () => Date.now()}) {
  const rpID = new URL(publicOrigin).hostname;
  const authStore = new OwnerCenterStore({store, clock, rpID});
  const sameOrigin = req => req.headers.get('origin') === publicOrigin
    || (req.headers.get('origin') === 'null' && req.headers.get('sec-fetch-site') === 'same-origin');

  function authenticate(request, {allowBridgeAgent = false} = {}) {
    const authHeader = request.headers.get('authorization');
    if (authHeader) {
      try {
        const actor = directory.authenticate(authHeader);
        if (actor.kind === 'owner') return {actor, via: 'bearer', scopedProjectId: null};
        if (allowBridgeAgent && actor.kind === 'agent') {
          const tenantOwners = (approvers || []).filter(a => a.tenantId === actor.tenantId);
          if (tenantOwners.length === 1) {
            const ownerActor = directory.ownerFromVerifiedSession(actor.tenantId, tenantOwners[0].ownerId);
            return {actor: ownerActor, via: 'bridge-agent', deviceId: actor.deviceId, scopedProjectId: null};
          }
        }
      } catch { /* fall through */ }
      if (allowBridgeAgent && memory) {
        try {
          const client = memory.authenticateClient(authHeader);
          if (client.permissions.includes('append')) {
            return {actor: client.actor, via: 'memory-bearer', scopedProjectId: client.target.projectId, client};
          }
        } catch { /* fall through */ }
      }
      return null;
    }
    const s = authStore.session(cookie(request, '__Host-rian_owner'));
    if (!s) return null;
    try {
      return {actor: directory.ownerFromVerifiedSession(s.tenant, s.owner), via: 'cookie', session: s, scopedProjectId: null};
    } catch {
      return null;
    }
  }

  return async function handle(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'GET' && path === '/v2/rooms/app.js') {
      return new Response(CLIENT_JS, {
        status: 200,
        headers: {'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff'},
      });
    }

    const isBridgePath = path.startsWith('/v2/rooms/api/bridge/');
    const auth = authenticate(request, {allowBridgeAgent: isBridgePath});
    if (method === 'GET' && path === '/v2/rooms') {
      if (!auth) {
        return new Response(null, {status: 303, headers: {location: '/v2/permissions', 'cache-control': 'no-store'}});
      }
      return uiHtml();
    }

    if (!auth) return fail('UNAUTHENTICATED', 401);
    if (auth.via === 'cookie' && method !== 'GET' && !sameOrigin(request)) {
      return fail('CROSS_ORIGIN_BLOCKED', 403);
    }

    const {actor} = auth;
    try {
      if (method === 'POST' && path === '/v2/rooms/api/bridge/heartbeat') {
        const body = await readJson(request);
        const hb = rooms.registerBridgeHeartbeat(actor, {
          workerId: body.worker_id,
          hostname: body.hostname,
          providers: body.providers || {},
          workspaceHints: body.workspace_hints || [],
        });
        return json({ok: true, bridge: hb});
      }
      if (method === 'POST' && path === '/v2/rooms/api/bridge/claim') {
        const body = await readJson(request);
        const claimed = rooms.claimNextPendingTask(actor, {
          workerId: body.worker_id,
          providers: body.providers || [],
          projectId: auth.scopedProjectId || body.project_id || null,
        });
        return json({claimed});
      }
      if (method === 'POST' && path === '/v2/rooms/api/bridge/progress') {
        const body = await readJson(request);
        const out = rooms.bridgeProgress(actor, body.room_id, body.task_id, {
          workerId: body.worker_id,
          progressPct: body.progress_pct ?? null,
          progressStage: body.progress_stage ?? null,
        });
        return json(out);
      }
      if (method === 'POST' && path === '/v2/rooms/api/bridge/complete') {
        const body = await readJson(request);
        const out = rooms.bridgeComplete(actor, body.room_id, body.task_id, {
          workerId: body.worker_id,
          ok: body.ok === true,
          text: body.text || '',
          summary: body.summary || '',
          modelUsed: body.model_used || '',
          durationMs: Number(body.duration_ms || 0),
          errorCode: body.error_code || null,
          errorDetail: body.error_detail || null,
          artifactKey: body.artifact_key || null,
          artifactTitle: body.artifact_title || null,
        });
        return json(out);
      }
      if (method === 'GET' && path === '/v2/rooms/api/providers') {
        const providers = probeAllAdapters(runner.adapters);
        const bridges = rooms.listBridgeWorkers(actor);
        for (const b of bridges.filter(x => x.online)) {
          for (const [k, info] of Object.entries(b.providers || {})) {
            if (info && info.authOk) {
              providers[k] = {
                ...(providers[k] || {provider: k}),
                ...info,
                viaBridge: b.hostname,
                healthCode: 'OK',
                message: `${info.message || k} (로컬 브리지: ${b.hostname})`,
              };
            }
          }
        }
        return json({providers, bridges});
      }
      if (method === 'GET' && path === '/v2/rooms/api/rooms') {
        const projectId = url.searchParams.get('project_id') || null;
        return json({rooms: rooms.listRooms(actor, {projectId})});
      }
      if (method === 'POST' && path === '/v2/rooms/api/rooms') {
        const body = await readJson(request);
        const created = rooms.createRoom(actor, {
          projectId: body.project_id,
          name: body.name,
          goal: body.goal,
          workspacePath: body.workspace_path ?? null,
        });
        return json({room: created}, 201);
      }

      const m = /^\/v2\/rooms\/api\/rooms\/([0-9a-f-]{36})(?:\/(.*))?$/.exec(path);
      if (!m) return fail('NOT_FOUND', 404);
      const roomId = m[1];
      const sub = m[2] || '';
      if (!UUID.test(roomId)) return fail('ROOM_NOT_FOUND', 404);

      if (method === 'GET' && sub === '') {
        const includeContent = url.searchParams.get('include_content') === '1';
        return json({room: rooms.getRoom(actor, roomId, {includeArtifactContent: includeContent})});
      }

      if (method === 'POST' && sub === 'participants') {
        const body = await readJson(request);
        const p = rooms.inviteParticipant(actor, roomId, {
          provider: body.provider,
          displayName: body.display_name || body.provider,
          role: body.role || 'specialist',
          model: body.model || '',
          effort: body.effort || '',
          sandbox: body.sandbox || 'read-only',
          capabilities: body.capabilities || [],
          autoJoin: body.auto_join !== false,
        });
        return json({participant: p}, 201);
      }

      const pm = /^participants\/([0-9a-f-]{36})$/.exec(sub);
      if (method === 'PATCH' && pm) {
        const body = await readJson(request);
        const p = rooms.updateParticipant(actor, roomId, pm[1], {
          displayName: body.display_name,
          role: body.role,
          model: body.model,
          effort: body.effort,
          sandbox: body.sandbox,
        });
        return json({participant: p});
      }

      if (method === 'POST' && sub === 'coordinator') {
        const body = await readJson(request);
        const updated = rooms.setCoordinator(actor, roomId, body.participant_id);
        return json({room: updated});
      }

      if (method === 'POST' && sub === 'probe') {
        const probes = runner.probeAndSyncParticipants(actor, roomId);
        return json({probes});
      }

      if (method === 'POST' && sub === 'tasks') {
        const body = await readJson(request);
        if (body.auto_distribute) {
          const tasks = runner.autoDistributeTasks(actor, roomId, {objective: body.objective, tasks: body.tasks || null});
          return json({tasks}, 201);
        }
        const task = rooms.createTask(actor, roomId, {
          title: body.title,
          kind: body.kind || 'custom',
          prompt: body.prompt,
          assigneeId: body.assignee_id || null,
          dependsOn: body.depends_on || [],
          wave: body.wave || 1,
          linkedJobId: body.linked_job_id || null,
          linkedTransferId: body.linked_transfer_id || null,
          fleetDeviceId: body.fleet_device_id || null,
        });
        return json({task}, 201);
      }

      if (method === 'POST' && sub === 'run') {
        const body = await readJson(request);
        const opts = {
          cwd: body.cwd || null,
          timeoutMs: Number.isInteger(body.timeout_ms) ? body.timeout_ms : 180_000,
          autoAggregate: body.auto_aggregate !== false,
          fallbackParticipantId: body.fallback_participant_id || null,
          approvedRoot: body.approved_root || null,
        };
        if (body.await_completion === true) {
          const out = await runner.runAllWaves(actor, roomId, opts);
          return json(out);
        }
        // Start asynchronously and return 202 immediately so live SSE clients observe progress
        runner.runAllWaves(actor, roomId, opts).catch(() => {});
        return json({started: true, room_id: roomId}, 202);
      }

      if (method === 'POST' && sub === 'messages') {
        const body = await readJson(request);
        const msg = rooms.postMessage(actor, roomId, {
          fromId: body.from_id || `owner:${actor.id}`,
          toId: body.to_id || null,
          kind: body.kind || 'chat',
          body: body.body,
          taskId: body.task_id || null,
          recordMemory: body.record_memory === true,
        });
        return json({message: msg}, 201);
      }

      if (method === 'POST' && sub === 'artifacts') {
        const body = await readJson(request);
        const art = rooms.publishArtifact(actor, roomId, {
          artifactKey: body.artifact_key,
          title: body.title,
          content: body.content,
          summary: body.summary || '',
          mimeType: body.mime_type || 'text/markdown',
          authorId: body.author_id || `owner:${actor.id}`,
          taskId: body.task_id || null,
        });
        return json({artifact: art}, 201);
      }

      const am = /^artifacts\/([A-Za-z0-9._-]+)$/.exec(sub);
      if (method === 'GET' && am) {
        const vParam = url.searchParams.get('version');
        const ver = vParam !== null ? Number(vParam) : null;
        const art = rooms.getArtifact(actor, roomId, am[1], ver);
        return json({artifact: art});
      }

      if (method === 'POST' && sub === 'handoff') {
        const body = await readJson(request);
        const handoff = rooms.handoffTask(actor, roomId, {
          taskId: body.task_id,
          toParticipantId: body.to_participant_id,
          trigger: body.trigger || 'MANUAL_REQUEST',
          reason: body.reason || '',
          pendingSteps: body.pending_steps || [],
          testSummary: body.test_summary || [],
          approvedRoot: body.approved_root || null,
        });
        let runResult = null;
        if (body.execute_now === true) {
          runResult = await runner.runTask(actor, roomId, body.task_id, {cwd: body.cwd || null});
        }
        return json({handoff, task: runResult}, 201);
      }

      if (method === 'POST' && sub === 'intervene') {
        const body = await readJson(request);
        const updated = runner.interveneLive(actor, roomId, {
          action: body.action,
          note: body.note || '',
          taskId: body.task_id || null,
        });
        return json({room: updated});
      }

      if (method === 'POST' && sub === 'aggregate') {
        const body = await readJson(request);
        const out = await runner.aggregateFinalResult(actor, roomId, {
          cwd: body.cwd || null,
          timeoutMs: Number.isInteger(body.timeout_ms) ? body.timeout_ms : 180_000,
        });
        return json({aggregation: out});
      }

      if (method === 'GET' && sub === 'events') {
        const afterId = Number(url.searchParams.get('after') || '0');
        const wantStream = url.searchParams.get('stream') === '1'
          || (request.headers.get('accept') || '').includes('text/event-stream');
        if (!wantStream) {
          return json({events: rooms.listEvents(actor, roomId, {afterId})});
        }
        const encoder = new TextEncoder();
        let unsub = null;
        let heartbeat = null;
        const stream = new ReadableStream({
          start(controller) {
            const send = ev => {
              controller.enqueue(encoder.encode(`id: ${ev.id}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`));
            };
            for (const ev of rooms.listEvents(actor, roomId, {afterId, limit: 100})) send(ev);
            unsub = rooms.subscribe(actor, roomId, send);
            heartbeat = setInterval(() => {
              try { controller.enqueue(encoder.encode(': heartbeat\n\n')); } catch {}
            }, 15_000);
            heartbeat.unref?.();
          },
          cancel() {
            if (unsub) unsub();
            if (heartbeat) clearInterval(heartbeat);
          },
        });
        return new Response(stream, {
          status: 200,
          headers: {
            'content-type': 'text/event-stream; charset=utf-8',
            'cache-control': 'no-store',
            'connection': 'keep-alive',
            'x-content-type-options': 'nosniff',
          },
        });
      }

      return fail('NOT_FOUND', 404);
    } catch (err) {
      const code = String(err?.message || 'INVALID_REQUEST');
      const status = code.includes('NOT_FOUND') ? 404 : code === 'UNAUTHENTICATED' ? 401 : code === 'CROSS_ORIGIN_BLOCKED' ? 403 : 400;
      return fail(code.slice(0, 80), status);
    }
  };
}
