/**
 * RIAN Commander — Agent Rooms HTTP API, SSE real-time stream, and Web UI.
 *
 * Reuses existing OwnerCenterStore cookie sessions (__Host-rian_owner) and
 * TenantDirectory owner bearer tokens. Never implements a separate auth system.
 */
import {readFileSync} from 'node:fs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {probeAllAdapters} from './agent-room-adapters.mjs';

const CLIENT_JS = Buffer.concat([readFileSync(new URL('./agent-rooms-view.js', import.meta.url)),Buffer.from('\n'),readFileSync(new URL('./agent-rooms-client.js', import.meta.url))]);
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
<title>RIAN Commander — Agent Rooms | AI 협업</title>
<style>
:root{color-scheme:light;--ink:#17212e;--muted:#596778;--line:#e3e8ed;--surface:#fff;--bg:#f6f8fa;--accent:#216657;--focus:#258d79;--radius:12px;font:15px/1.6 "Pretendard","Noto Sans KR","Malgun Gothic",system-ui,sans-serif}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink)}button,input,select,textarea{font:inherit}button,a,summary,input,select,textarea{touch-action:manipulation}button:focus-visible,a:focus-visible,summary:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:3px solid #4da995;outline-offset:2px}a{color:var(--accent);text-decoration:none}button{border:1px solid transparent;border-radius:8px;padding:9px 13px;background:var(--accent);color:#fff;cursor:pointer;font-weight:600}button:hover{filter:brightness(.95)}button:disabled{opacity:.52;cursor:not-allowed}button.secondary{background:#fff;color:var(--ink);border-color:#d8e0e7}button.danger{background:#fff;color:#a52535;border-color:#e7b5bb}button.warn{background:#fff;color:#805115;border-color:#e3cfad}input,select,textarea{width:100%;border:1px solid #d2dae1;border-radius:8px;background:#fff;color:var(--ink);padding:10px 11px}textarea{resize:vertical;min-height:74px}label{display:block;font-size:13px;font-weight:600;color:var(--muted);margin:12px 0 4px}label input,label select,label textarea{display:block;margin-top:5px;font-weight:400;color:var(--ink)}h1,h2,h3,p{margin:0}h1{font-size:18px;letter-spacing:-.4px}h2{font-size:23px;line-height:1.4;letter-spacing:-.6px}h3{font-size:14px}small,.muted{font-size:12px;color:var(--muted)}.row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.stack{display:grid;gap:10px}.app-header{height:66px;padding:0 26px;display:flex;align-items:center;justify-content:space-between;background:#fff;border-bottom:1px solid var(--line)}.brand{display:flex;align-items:center;gap:11px}.mark{display:grid;place-items:center;width:34px;height:34px;background:#183f35;color:white;font-size:17px;font-weight:700;border-radius:10px}.app-header nav{font-size:13px}.layout{max-width:1800px;margin:auto;display:grid;grid-template-columns:254px minmax(0,1fr);min-height:calc(100dvh - 66px)}.sidebar{padding:22px 14px;border-right:1px solid var(--line);background:#f8fafb}.side-title{display:flex;justify-content:space-between;align-items:center;margin:0 5px 14px}.side-title h2{font-size:15px}.create-box{margin-bottom:18px;padding:0 3px}.create-box summary{list-style:none;cursor:pointer;text-align:center;color:#fff;background:var(--accent);border-radius:8px;font-weight:600;padding:10px}.create-box[open] summary{background:#e3ece9;color:var(--accent)}.create-box form{padding:12px 4px}.create-box form button{width:100%;margin-top:8px}.room-link{width:100%;text-align:left;background:transparent;color:var(--ink);font-weight:400;display:block;padding:12px 10px;margin:3px 0;border:1px solid transparent;overflow-wrap:anywhere}.room-link strong{font-size:14px;display:block;margin-bottom:5px}.room-link:hover{background:#edf1f3}.room-link[aria-current=true]{background:#e7f1ee;border-color:#c5ddd6;color:#174c3f}.room-link small{display:block;font-size:12px}.workspace{min-width:0;padding:24px 28px 32px}.connection-bar{padding:12px 14px;border:1px solid var(--line);background:#fff;border-radius:10px;margin-bottom:18px}.connection-bar summary{display:flex;justify-content:space-between;align-items:center;cursor:pointer;gap:12px;font-weight:600;font-size:13px}.provider-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:8px;margin-top:12px}.provider{border:1px solid var(--line);border-radius:9px;padding:9px;min-width:0}.provider strong{font-size:13px;display:block;overflow-wrap:anywhere}.provider small{display:block}.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#95a1ad;margin-right:5px;vertical-align:1px}.dot.ready{background:#28836b}.badge{display:inline-flex;align-items:center;border-radius:6px;padding:2px 7px;background:#edf0f3;color:#4d5968;font-size:11px;font-weight:600;white-space:nowrap}.badge.ok{background:#e7f3ed;color:#17654d}.badge.running{background:#e7effb;color:#275b9c}.badge.auth{background:#fcecef;color:#a52535}.badge.quota{background:#fff1d9;color:#825914}.room-layout{display:grid;grid-template-columns:minmax(0,1fr) 284px;gap:20px;align-items:start}.room-heading{padding:3px 0 16px;overflow-wrap:anywhere}.room-heading .row{justify-content:space-between;align-items:flex-start}.room-heading .muted{margin-top:4px}.room-heading details{font-size:13px;color:var(--muted);margin-top:8px}.room-heading details summary{cursor:pointer}.chat{background:#fff;border:1px solid var(--line);border-radius:var(--radius);min-width:0;overflow:hidden;display:flex;flex-direction:column;min-height:500px}.chat-header{padding:14px 18px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between}.chat-header h3{font-size:14px}.timeline{min-height:280px;max-height:60vh;overflow:auto;padding:20px 22px;scrollbar-gutter:stable;display:flex;flex-direction:column;gap:24px}.message{display:flex;gap:10px;align-items:flex-start;min-width:0}.avatar{width:32px;height:32px;flex:none;display:grid;place-items:center;background:#e7ecef;color:#344a59;border-radius:9px;font-size:12px;font-weight:700}.message.own .avatar{background:#dcece7;color:#235d4d}.message-main{min-width:0;flex:1}.message-meta{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:5px}.message-meta strong{font-size:13px}.message-meta small{font-size:11px}.message-body{font-size:14px;line-height:1.76;overflow-wrap:anywhere;white-space:pre-wrap}.message.own .message-body{background:#edf5f1;padding:10px 13px;border-radius:0 10px 10px 10px}.message-body p{margin:0 0 .6em;white-space:pre-wrap}.message-body h4{font-size:14px;margin:12px 0 5px}.message-body ul{padding-left:21px;margin:5px 0 10px}.message-body li{margin:3px 0}.message-body code{background:#eef1f4;border-radius:4px;padding:1px 4px;font-size:12px}.message-body pre,.artifact pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:12px;background:#f4f6f8;border:1px solid var(--line);border-radius:8px;font-size:12px;max-height:300px;overflow:auto}.composer{padding:15px 18px;border-top:1px solid var(--line);background:#fff;display:grid;gap:8px}.composer .row{justify-content:space-between}.composer select{width:auto;max-width:100%;font-size:13px}.composer textarea{min-height:82px;line-height:1.6}.composer button{min-width:90px}.panel{border:1px solid var(--line);background:#fff;border-radius:10px;margin-bottom:10px;min-width:0}.panel>summary{list-style:none;cursor:pointer;display:flex;justify-content:space-between;align-items:center;font-size:13px;font-weight:700;padding:13px 14px}.panel>summary::after{content:'+';font-size:17px;color:var(--muted)}.panel[open]>summary::after{content:'−'}.panel-body{padding:0 13px 13px}.panel-body form{margin-top:12px}.list-item{border-bottom:1px solid var(--line);padding:12px 0;overflow-wrap:anywhere}.list-item:last-child{border-bottom:none}.list-item strong{font-size:13px;display:block;margin:4px 0}.list-item button{font-size:12px;padding:6px 8px}.list-item select{font-size:12px;margin-top:6px}.task-title{line-height:1.5}.task-meta{font-size:11px;color:var(--muted);margin:4px 0}.progress{height:5px;background:#e9edf0;border-radius:4px;overflow:hidden;margin:7px 0}.progress>div{height:100%;background:#2f806b}.artifact summary{cursor:pointer;font-size:12px;font-weight:600}.artifact pre{max-height:240px}.empty{color:var(--muted);font-size:14px;padding:25px 8px;text-align:center}.notice{min-height:0;color:#225c4f;font-size:13px;margin-bottom:9px}.notice:empty{display:none}.notice.error{color:#a52535}.advanced{display:grid;gap:7px}.advanced button{text-align:left}.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}@media(max-width:1150px){.layout{grid-template-columns:212px minmax(0,1fr)}.workspace{padding:20px 20px 28px}.room-layout{grid-template-columns:minmax(0,1fr) 246px;gap:12px}}@media(max-width:950px){.room-layout{grid-template-columns:minmax(0,1fr)}.side-panels{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.panel{margin:0}.timeline{max-height:56vh}}@media(max-width:680px){.app-header{padding:0 15px;height:58px}.app-header .muted{display:none}.layout{display:block}.sidebar{padding:12px 12px 5px;border-right:0;border-bottom:1px solid var(--line)}.side-title{margin:0 4px 8px}.create-box{margin-bottom:6px}.rooms-list{display:flex;overflow:auto;gap:7px}.room-link{width:210px;flex:none;padding:9px}.workspace{padding:15px 12px 22px}.side-panels{display:block}.panel{margin-bottom:9px}.timeline{padding:14px 12px;min-height:230px;max-height:55vh}.chat-header,.composer{padding:12px}.room-heading h2{font-size:20px}.connection-bar{margin-bottom:12px}.message-body{font-size:14px}.avatar{width:29px;height:29px}.chat{min-height:410px}}

.app-header{position:sticky;top:0;z-index:20}.message-meta{align-items:baseline}.avatar.gpt{background:#e5f3eb;color:#1b6249}.avatar.claude{background:#fff0e3;color:#96531b}.avatar.gemini{background:#e7effe;color:#275ca8}.avatar.other{background:#eef0f3;color:#526174}.message-body{font-size:15px;line-height:1.75}.message-body h4{font-size:15px;color:#21352d}.message-body ol{padding-left:22px}.message-body hr{border:0;border-top:1px solid var(--line);margin:12px 0}.source-label{color:#3f5e6f;text-decoration:underline;text-decoration-style:dotted;text-underline-offset:3px}.table-scroll{overflow:auto;margin:10px 0;border:1px solid var(--line);border-radius:8px}.message-body table{border-collapse:collapse;width:100%;font-size:13px}.message-body th,.message-body td{padding:8px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line);overflow-wrap:anywhere;min-width:72px}.message-body th{background:#f4f6f7;color:#415060;font-weight:650}.message-body tr:last-child td{border-bottom:0}.message-body pre code{background:transparent;padding:0;font:inherit}.long-report{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:#fcfdfd}.long-report>summary{cursor:pointer;list-style:none;display:grid;gap:5px}.long-report>summary strong{font-size:12px;color:var(--accent)}.long-report>summary span{color:var(--muted);font-size:13px;overflow-wrap:anywhere}.long-report[open]>summary{padding-bottom:8px;border-bottom:1px solid var(--line);margin-bottom:12px}.long-report[open]>summary span{display:none}.task-error{color:#a52535;font-size:12px;margin:6px 0}.progress.active>div{background:#467eae}.task-success{color:#246e57;font-size:12px}.task-neutral{color:var(--muted);font-size:12px}.composer button{min-height:44px}.message.system .avatar{background:#fcecef;color:#a52535}.message.system .message-body{color:#a52535}.task-title{overflow-wrap:anywhere}.panel-body .list-item{padding:10px 0}.task-meta{font-size:12px}.message-body p{margin-bottom:.7em}.timeline{gap:22px}
@media(max-width:680px){.message-body{font-size:14px}.message-body th,.message-body td{padding:6px 8px}.long-report{padding:9px}.composer button{min-height:44px}}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important}}
</style>
</head>
<body>
<header class="app-header">
  <div class="brand"><span class="mark" aria-hidden="true">R</span><div><h1>RIAN AI 협업</h1><div class="muted">하나의 대화, 여러 AI</div></div></div>
  <nav aria-label="설정"><a href="/v2/permissions">연결 및 권한 설정</a></nav>
</header>
<main class="layout">
  <aside class="sidebar" aria-label="작업방 목록">
    <div class="side-title"><h2>작업방</h2></div>
    <details class="create-box" id="create-room-panel"><summary>+ 새 작업방</summary>
      <form id="create-room-form">
        <label>작업방 이름 <input name="name" required maxlength="120" placeholder="예: 리안 커맨더"></label>
        <label>목표 <textarea name="goal" rows="3" required placeholder="함께 해결할 일을 입력하세요"></textarea></label>
        <details><summary>프로젝트 설정</summary><label>프로젝트 ID <input name="project_id" required placeholder="lab-sample" value="lab-sample"></label></details>
        <button type="submit">작업방 만들기</button>
      </form>
    </details>
    <div id="rooms-list" class="rooms-list">작업방 불러오는 중...</div>
  </aside>
  <div class="workspace">
    <div id="notice" class="notice" role="status" aria-live="polite"></div>
    <details class="connection-bar" id="providers-panel"><summary><span id="connection-summary">AI 연결 확인 중</span><span class="muted">상세 보기</span></summary><div id="providers" class="provider-list"></div></details>
    <div id="room-detail"><div class="empty">작업방을 선택하면 AI들과 대화할 수 있습니다.</div></div>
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

      // The browser composer queues an actual local-worker task, not a fake chat reply.
      // No permission widening: reuse the room's existing participant and sandbox.
      if (method === 'POST' && sub === 'ask') {
        const body=await readJson(request),room=rooms.getRoom(actor,roomId,{includeArtifactContent:false});
        if(['PAUSED','STOPPED'].includes(room.state))return fail('ROOM_NOT_ACCEPTING_TASKS',409);
        const prompt=typeof body.body==='string'?body.body.trim():'';
        if(!prompt||prompt.length>10000)return fail('INVALID_MESSAGE_BODY',400);
        const local=room.participants.filter(p=>['claude-code','codex','antigravity'].includes(p.provider));
        const eligible=p=>['JOINED','ACTIVE'].includes(p.invite_state)||(p.invite_state==='ERROR'&&p.health_code==='TIMEOUT'&&!p.capabilities?.includes('continuity-v1'));
        const workers=rooms.listBridgeWorkers(actor).filter(b=>b.online);
        const connected=p=>workers.some(b=>{
          const info=b.providers?.[p.provider];
          if(info?.authOk!==true)return false;
          return !p.capabilities?.includes('continuity-v1')||info.continuity_bindings?.some(x=>x.room_id===roomId&&x.participant_id===p.participant_id);
        });
        let selected;
        if(body.participant_id==='all'){
          const seen=new Set();
          selected=local.filter(p=>p.sandbox==='read-only'&&eligible(p)&&connected(p)).filter(p=>{if(seen.has(p.provider))return false;seen.add(p.provider);return true;});
          if(!selected.length)return fail('AI_NOT_AVAILABLE',409);
        }else{
          const p=local.find(x=>x.participant_id===body.participant_id);
          if(!p||!eligible(p))return fail('AI_NOT_AVAILABLE',409);
          if(!connected(p))return fail('AI_NOT_CONNECTED',409);
          selected=[p];
        }
        const queued=[];let warning=null;
        for(const p of selected){
          try{
            const task=rooms.createTask(actor,roomId,{title:'[질문 응답] '+prompt.slice(0,80),kind:'research',prompt,assigneeId:p.participant_id,wave:1});
            const item={task,participant_id:p.participant_id,message:null};queued.push(item);
            try{item.message=rooms.postMessage(actor,roomId,{fromId:`owner:${actor.id}`,toId:p.participant_id,kind:'question',body:prompt,taskId:task.task_id,recordMemory:true});}
            catch{warning='TASK_QUEUED_MESSAGE_UNAVAILABLE';}
          }catch(e){if(!queued.length)throw e;warning='PARTIAL_DISPATCH';break;}
        }
        return json({task:queued[0]?.task,message:queued[0]?.message,queued,warning},warning?202:201);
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
