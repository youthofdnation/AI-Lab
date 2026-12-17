#!/usr/bin/env node
/**
 * RIAN Commander — Agent Rooms Local PC Outbound CLI Bridge Daemon.
 *
 * Outbound HTTPS polling only (zero inbound ports, zero firewall changes).
 * Connects the user's authenticated local official CLIs (Claude Code, Codex,
 * Antigravity/Gemini) to the isolated Agent Rooms staging service so ChatGPT,
 * Claude Web, Astra, and Mobile/PC web UI can directly dispatch tasks, exchange
 * Q&A, hand off work, and receive live results with zero manual copy-paste.
 *
 * Security:
 *  - Token is read from RIAN_ROOMS_BRIDGE_TOKEN_FILE or RIAN_ROOMS_BRIDGE_TOKEN env
 *    (never CLI arguments, never logged).
 *  - Workspace execution is strictly confined inside approvedRoot (default C:\DEV\AI).
 *  - Child CLI processes strip paid API key env vars so existing subscriptions are used.
 */
import {execFileSync} from 'node:child_process';
import {readFileSync, existsSync, statSync, realpathSync, readdirSync} from 'node:fs';
import {cpus, freemem, hostname, loadavg, platform, totalmem} from 'node:os';
import {resolve, isAbsolute, relative, sep} from 'node:path';
import {createDefaultAdapterRegistry, probeAllAdapters} from './agent-room-adapters.mjs';
import {LocalSessionRegistry,SESSION_CAPABILITY} from './agent-room-sessions.mjs';

const sleep = ms => new Promise(r => setTimeout(r, ms));
let cachedGpu = {at: 0, info: null};

export function collectHostTelemetry({activeTaskId = null} = {}) {
  const totalGb = totalmem() / (1024 ** 3);
  const freeGb = freemem() / (1024 ** 3);
  const usedGb = Math.max(0, totalGb - freeGb);
  const cpuList = cpus() || [];
  let cpuLoadPct = null;
  if (platform() !== 'win32') {
    const l1 = loadavg()[0] || 0;
    cpuLoadPct = Math.min(100, Math.round((l1 / Math.max(1, cpuList.length)) * 100));
  }
  const now = Date.now();
  if (now - cachedGpu.at > 60_000) {
    let gpu = null;
    try {
      const out = execFileSync('nvidia-smi', ['--query-gpu=name,memory.used,memory.total', '--format=csv,noheader,nounits'], {
        encoding: 'utf8', timeout: 2500, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true,
      }).trim().split(/\r?\n/)[0];
      if (out) {
        const [name, used, total] = out.split(',').map(s => s.trim());
        gpu = {gpu_name: name || null, gpu_vram_used_mb: Number(used) || 0, gpu_vram_total_mb: Number(total) || 0};
      }
    } catch { /* no GPU or nvidia-smi unavailable */ }
    cachedGpu = {at: now, info: gpu};
  }
  return {
    platform: platform(),
    device_type: platform() === 'win32' ? 'Windows' : platform() === 'darwin' ? 'Mac' : 'Linux',
    cpu_count: cpuList.length,
    cpu_load_pct: cpuLoadPct,
    ram_total_gb: Number(totalGb.toFixed(1)),
    ram_used_gb: Number(usedGb.toFixed(1)),
    ram_free_gb: Number(freeGb.toFixed(1)),
    ...(cachedGpu.info || {}),
    active_task_id: activeTaskId,
  };
}

function normalizeApprovedRoots(approvedRoot, approvedRoots = null) {
  const list = Array.isArray(approvedRoots) && approvedRoots.length ? approvedRoots : [approvedRoot];
  const roots = [...new Set(list.map(r => {
    if (typeof r !== 'string' || !r.trim()) throw Error('WORKSPACE_SCOPE_BLOCKED');
    return resolve(r.trim());
  }))];
  return roots;
}

function listWorkspaceHints(roots) {
  const hints = [...roots];
  for (const root of roots) {
    if (!existsSync(root)) continue;
    try {
      const dirs = readdirSync(root, {withFileTypes: true})
        .filter(d => d.isDirectory() && !d.name.startsWith('.'))
        .map(d => {
          const full = resolve(root, d.name);
          let mtime = 0;
          try { mtime = statSync(full).mtimeMs || 0; } catch {}
          const priority = /^(youngmin-r5|youngmin-base-110m|youngmin-intelligence-lab|youngmin-brain-growth|rian-commander-agent-rooms|rian-commander-p0-collab-exec)$/i.test(d.name) ? 2
            : /^(youngmin|rian-commander|foundation|rian-ai)/i.test(d.name) ? 1 : 0;
          return {name: d.name, full, priority, mtime};
        })
        .filter(x => x.priority > 0 || /^(salpion|ai-lab)/i.test(x.name))
        .sort((a, b) => (b.priority - a.priority) || (b.mtime - a.mtime) || a.name.localeCompare(b.name))
        .slice(0, 18);
      for (const item of dirs) hints.push(item.full);
    } catch { /* ignore unreadable dirs */ }
  }
  return hints.slice(0, 20);
}

export function resolveWorkspace(requestedWorkspace, approvedRoot, approvedRoots = null) {
  const roots = normalizeApprovedRoots(approvedRoot, approvedRoots);
  const explicit = requestedWorkspace != null && requestedWorkspace !== '';
  if (explicit && (typeof requestedWorkspace !== 'string' || !requestedWorkspace.trim())) {
    throw Error('WORKSPACE_SCOPE_BLOCKED');
  }
  // Only an omitted target may select the primary root. Resolve directory links
  // on disk, and reject identical relative names found in distinct roots.
  const matches = new Set();
  for (const path of explicit ? roots : roots.slice(0,1)) {
    try {
      const root = realpathSync(path);
      const candidate = explicit ? realpathSync(resolve(root, requestedWorkspace)) : root;
      const rel = relative(root, candidate);
      if (isAbsolute(rel) || rel === '..' || rel.startsWith('..' + sep)) continue;
      if (statSync(root).isDirectory() && statSync(candidate).isDirectory()) matches.add(candidate);
    } catch { /* unavailable root or missing target */ }
  }
  if (matches.size !== 1) throw Error('WORKSPACE_SCOPE_BLOCKED');
  return [...matches][0];
}

function buildBridgePrompt({room, task, participant}) {
  const parts = [
    `[RIAN Commander Agent Room: ${room.name} (project=${room.project_id})]`,
    `Your role: ${participant.role} (${participant.display_name} / ${participant.provider})`,
    `Room goal: ${room.goal}`,
    `Task [${task.kind}, Wave ${task.wave}]: ${task.title}`,
    '',
    '--- Direct Instructions ---',
    task.prompt,
  ];
  if (room.intervention_note) {
    parts.push('', '--- Owner Mid-Flight Intervention (HIGHEST PRIORITY) ---', room.intervention_note);
  }
  const peerMsgs = (room.messages || [])
    .filter(m => ['assignment', 'question', 'answer', 'share_result', 'handoff', 'intervention', 'chat', 'aggregation'].includes(m.kind))
    .slice(-12);
  if (peerMsgs.length) {
    parts.push('', '--- Shared Room Conversation & Full Approved Replies ---');
    const pNames = new Map((room.participants || []).map(p => [p.participant_id, `${p.display_name}(${p.provider}/${p.role})`]));
    for (const m of peerMsgs) {
      const sender = pNames.get(m.from_id) || (String(m.from_id).startsWith('owner:') ? 'Owner' : m.from_id);
      parts.push(`- [#${m.seq} ${sender} · ${m.kind}]: ${String(m.body || '').slice(0, 8000)}`);
    }
  }
  if (room.artifacts?.length) {
    parts.push('', '--- Latest Room Artifacts ---');
    const seen = new Set();
    for (const a of room.artifacts) {
      if (seen.has(a.artifact_key)) continue;
      seen.add(a.artifact_key);
      parts.push(`- ${a.artifact_key} v${a.version} (${a.title}): ${String(a.content || a.summary || '').slice(0, 6000)}`);
    }
  }
  if (room.memory?.records?.length) {
    parts.push('', `--- Shared ProjectMemory (head rev ${room.memory.head}) ---`);
    for (const rec of room.memory.records.slice(-8)) {
      parts.push(`- [rev ${rec.revision} ${rec.item?.kind}]: ${String(rec.item?.text || '').slice(0, 400)}`);
    }
  }
  const handoffs = (room.handoffs || []).filter(h => h.task_id === task.task_id);
  if (handoffs.length) {
    const latest = handoffs[0].packet;
    parts.push('', '--- Handoff Context From Previous AI ---', JSON.stringify({
      trigger: latest.trigger,
      from: latest.from,
      reason: latest.reason,
      pendingSteps: latest.pendingSteps,
      testSummary: latest.testSummary,
    }));
  }
  parts.push('', 'Keep your response concise, factual, grounded in real files/outputs, and free of any secrets.');
  return parts.join('\n');
}

export class AgentRoomBridge {
  #baseUrl;
  #token;
  #workerId;
  #approvedRoot;
  #approvedRoots;
  #adapters;
  #pollMs;
  #heartbeatMs;
  #reprobeMs;
  #stopping = false;
  #lastProbe = {};
  #lastProbeAt = 0;
  #lastHeartbeatAt = 0;
  #sessions = null;

  constructor({baseUrl, token, workerId = null, approvedRoot = process.cwd(), approvedRoots = null, adapters = null, pollMs = 2000, heartbeatMs = 15000, reprobeMs = 120000, sessionManifestPath = null, sessionStatePath = null}) {
    this.#baseUrl = String(baseUrl || '').replace(/\/+$/, '');
    this.#token = String(token || '').trim();
    if (!this.#baseUrl || !this.#token) throw Error('BRIDGE_URL_AND_TOKEN_REQUIRED');
    this.#workerId = (workerId || `bridge-${hostname()}`).replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 64);
    this.#approvedRoots = normalizeApprovedRoots(approvedRoot, approvedRoots);
    this.#approvedRoot = this.#approvedRoots[0];
    this.#adapters = adapters || createDefaultAdapterRegistry();
    this.#pollMs = pollMs;
    this.#heartbeatMs = heartbeatMs;
    this.#reprobeMs = reprobeMs;
    if(sessionManifestPath&&sessionStatePath)this.#sessions=new LocalSessionRegistry({manifestPath:sessionManifestPath,statePath:sessionStatePath,secret:this.#token,workerId:this.#workerId,approvedRoot:this.#approvedRoot});
    else if(sessionManifestPath||sessionStatePath)throw Error('SESSION_LOCAL_CONFIG_INCOMPLETE');
  }

  async #post(path, body) {
    const res = await fetch(`${this.#baseUrl}${path}`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${this.#token}`,
        'content-type': 'application/json',
        'user-agent': 'rian-agent-room-bridge/1.0',
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(30_000),
    });
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch { data = {raw: text.slice(0, 200)}; }
    if (!res.ok) throw Error(`BRIDGE_HTTP_${res.status}:${data.error || 'UNKNOWN'}`);
    return data;
  }

  probeLocalProviders() {
    const raw = probeAllAdapters(this.#adapters);
    const local = {};
    const checkedAt = Math.floor(Date.now() / 1000);
    for (const k of ['claude-code', 'codex', 'antigravity', 'ollama-local']) {
      if (raw[k]) {
        const execVerified = raw[k].executableVerified !== undefined ? !!raw[k].executableVerified : !!(raw[k].installed && raw[k].authOk);
        local[k] = {
          continuity_bindings: this.#sessions?.readyBindings(k,raw[k].version||'')||[],
          installed: !!raw[k].installed,
          authOk: !!raw[k].authOk && execVerified,
          executable_verified: execVerified,
          binary_source: raw[k].binarySource || 'unknown',
          loginExpiresAt: raw[k].loginExpiresAt || null,
          checked_at: checkedAt,
          version: raw[k].version || '',
          availableModels: raw[k].availableModels || [],
          healthCode: raw[k].healthCode || 'UNKNOWN',
          message: raw[k].message || '',
        };
      }
    }
    this.#lastProbe = local;
    this.#lastProbeAt = Date.now();
    return local;
  }

  readyProviders() {
    return Object.entries(this.#lastProbe).filter(([, v]) => v.authOk && v.executable_verified !== false).map(([k]) => k);
  }

  async sendHeartbeat(forceProbe = false, {activeTaskId = null} = {}) {
    const staleProbe = (Date.now() - this.#lastProbeAt) >= this.#reprobeMs;
    if (forceProbe || staleProbe || !Object.keys(this.#lastProbe).length) this.probeLocalProviders();
    for(const [provider,info] of Object.entries(this.#lastProbe))info.continuity_bindings=this.#sessions?.readyBindings(provider,info.version)||[];
    const out = await this.#post('/v2/rooms/api/bridge/heartbeat', {
      worker_id: this.#workerId,
      hostname: hostname(),
      providers: this.#lastProbe,
      workspace_hints: listWorkspaceHints(this.#approvedRoots),
      telemetry: collectHostTelemetry({activeTaskId}),
    });
    this.#lastHeartbeatAt = Date.now();
    return out;
  }

  async executeClaimed(claimed, {timeoutMs = null} = {}) {
    const {room, task, participant} = claimed;
    const adapter = this.#adapters.get(participant.provider);
    if (!adapter) {
      await this.#post('/v2/rooms/api/bridge/complete', {
        worker_id: this.#workerId,
        room_id: room.room_id,
        task_id: task.task_id,
        ok: false,
        error_code: 'CLI_UNAVAILABLE',
        error_detail: `로컬 브리지에 ${participant.provider} 어댑터 없음`,
      });
      return {ok: false, errorCode: 'CLI_UNAVAILABLE'};
    }

    let cwd,session=null;
    const continuity=participant.capabilities?.includes(SESSION_CAPABILITY)===true;
    const requestedWorkspace = task.workspace_path || room.workspace_path || null;
    const effectiveSandbox = continuity
      ? (participant.sandbox || 'read-only')
      : (task.sandbox || participant.sandbox || 'read-only');
    const effectiveTimeoutMs = timeoutMs || task.timeout_ms || (task.kind === 'implement' ? 300_000 : 240_000);
    try{
      cwd=resolveWorkspace(requestedWorkspace,this.#approvedRoot,this.#approvedRoots);
      if(continuity){
        if(!this.#sessions)throw Error('SESSION_OWNER_BINDING_REQUIRED');
        if(!requestedWorkspace)throw Error('SESSION_WORKSPACE_REQUIRED');
        const requested=isAbsolute(requestedWorkspace)?resolve(requestedWorkspace):resolve(this.#approvedRoot,requestedWorkspace);
        if(realpathSync(requested)!==realpathSync(cwd))throw Error('SESSION_WORKSPACE_SCOPE');
        session=this.#sessions.acquire({room,participant,task,cwd,version:this.#lastProbe[participant.provider]?.version||''});
      }
    }catch(e){
      const errorCode = e.message === 'WORKSPACE_SCOPE_BLOCKED' ? 'WORKSPACE_SCOPE_BLOCKED' : 'SESSION_BINDING_BLOCKED';
      await this.#post('/v2/rooms/api/bridge/complete',{worker_id:this.#workerId,room_id:room.room_id,task_id:task.task_id,ok:false,error_code:errorCode,error_detail: errorCode === 'WORKSPACE_SCOPE_BLOCKED' ? errorCode : /^SESSION_[A-Z_]+$/.test(e.message)?e.message:'SESSION_PREFLIGHT_FAILED'});
      return {ok:false,errorCode};
    }
    const fullPrompt = buildBridgePrompt({room, task, participant});
    const controller = new AbortController();
    const execStartedAt = Date.now();
    let pct = 15;
    let stage = `RUNNING_${participant.provider.toUpperCase()}`;

    const hbTimer = setInterval(async () => {
      try {
        const elapsedSec = Math.max(1, Math.round((Date.now() - execStartedAt) / 1000));
        const livePct = Math.min(92, Math.max(pct, 15 + Math.min(60, Math.floor(elapsedSec / 3))));
        const reply = await this.#post('/v2/rooms/api/bridge/progress', {
          worker_id: this.#workerId,
          room_id: room.room_id,
          task_id: task.task_id,
          progress_pct: livePct,
          progress_stage: `${stage} (${elapsedSec}s)`,
        });
        if (reply?.cancel) controller.abort();
      } catch { /* transient network error: keep task alive */ }
    }, 3000);
    hbTimer.unref?.();

    let res;
    try {
      res = await adapter.execute({
        prompt: fullPrompt,
        cwd,
        model: participant.model || '',
        effort: participant.effort || '',
        sandbox: effectiveSandbox,
        session:session?{mode:session.mode,sessionId:session.sessionId}:null,
        timeoutMs: effectiveTimeoutMs,
        signal: controller.signal,
        onProgress: ({pct: nextPct, stage: nextStage}) => {
          if (typeof nextPct === 'number') pct = nextPct;
          if (nextStage) stage = nextStage;
        },
      });
    } catch (err) {
      res={ok:false,error:{code:'EXECUTION_FAILED',summary:`로컬 AI 실행 예외: ${String(err?.message || 'unknown').slice(0, 180)}`}};
    } finally {
      clearInterval(hbTimer);
    }
    if(session){
      const returnedId=res?.rawMeta?.session_id||res?.rawMeta?.thread_id||null;
      const accepted=this.#sessions.settle(session,{ok:res?.ok===true&&!controller.signal.aborted,sessionId:returnedId});
      // Native identifiers stay local even if the provider happens to echo them.
      if(!accepted)res={ok:false,error:{code:'SESSION_RESUME_UNVERIFIED',summary:'세션 재개 결과를 검증하지 못했습니다. 임의의 새 세션을 실행하지 않습니다.'}};
      else{
        const clean=v=>[session.sessionId,returnedId].filter(Boolean).reduce((s,id)=>s.split(id).join('[SESSION_ID_REDACTED]'),String(v||''));
        res={...res,text:clean(res.text),summary:clean(res.summary),rawMeta:null};
      }
    }

    if (controller.signal.aborted) {
      return {ok: false, cancelled: true};
    }

    const completePayload = res.ok
      ? {
          worker_id: this.#workerId,
          room_id: room.room_id,
          task_id: task.task_id,
          ok: true,
          text: res.text || res.summary || '(완료)',
          summary: res.summary || String(res.text || '').slice(0, 600),
          model_used: res.modelUsed || participant.model || '',
          duration_ms: res.durationMs || 0,
        }
      : {
          worker_id: this.#workerId,
          room_id: room.room_id,
          task_id: task.task_id,
          ok: false,
          duration_ms: res.durationMs || 0,
          error_code: res.error?.code || 'EXECUTION_FAILED',
          error_detail: res.error?.summary || '로컬 AI CLI 실행 실패',
        };

    await this.#post('/v2/rooms/api/bridge/complete', completePayload);
    // Immediately re-probe local CLIs & sync heartbeat if availability/auth error occurred
    if (!res.ok && ['CLI_UNAVAILABLE', 'AUTH_ERROR'].includes(res.error?.code)) {
      try { await this.sendHeartbeat(true); } catch {}
    }
    console.log(JSON.stringify({
      event: 'BRIDGE_TASK_FINISHED',
      at: Math.floor(Date.now() / 1000),
      room_id: room.room_id,
      task_id: task.task_id,
      provider: participant.provider,
      sandbox: effectiveSandbox,
      cwd,
      ok: !!res.ok,
      error_code: res.ok ? null : (res.error?.code || 'EXECUTION_FAILED'),
      duration_ms: res.durationMs || 0,
    }));
    return res;
  }

  async pollOnce() {
    if (Date.now() - this.#lastHeartbeatAt >= this.#heartbeatMs) {
      await this.sendHeartbeat(false);
    }
    const providers = this.readyProviders();
    if (!providers.length) return null;
    const reply = await this.#post('/v2/rooms/api/bridge/claim', {
      worker_id: this.#workerId,
      providers,
    });
    if (!reply?.claimed) return null;
    console.log(JSON.stringify({
      event: 'BRIDGE_TASK_CLAIMED',
      at: Math.floor(Date.now() / 1000),
      room_id: reply.claimed.room.room_id,
      task_id: reply.claimed.task.task_id,
      provider: reply.claimed.participant.provider,
    }));
    return await this.executeClaimed(reply.claimed);
  }

  stop() {
    this.#stopping = true;
  }

  async runForever() {
    await this.sendHeartbeat(true);
    console.log(JSON.stringify({
      event: 'BRIDGE_STARTED',
      at: Math.floor(Date.now() / 1000),
      worker_id: this.#workerId,
      ready_providers: this.readyProviders(),
      approved_root: this.#approvedRoot,
    }));
    let backoff = this.#pollMs;
    while (!this.#stopping) {
      try {
        const ran = await this.pollOnce();
        backoff = this.#pollMs;
        await sleep(ran ? 300 : this.#pollMs);
      } catch (err) {
        console.warn(JSON.stringify({
          event: 'BRIDGE_POLL_ERROR',
          at: Math.floor(Date.now() / 1000),
          error: String(err?.message || 'ERROR').slice(0, 120),
          retry_ms: backoff,
        }));
        await sleep(backoff);
        backoff = Math.min(20_000, backoff * 2);
      }
    }
  }
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('agent-room-bridge.mjs')) {
  const url = process.env.RIAN_ROOMS_BRIDGE_URL || '';
  const tokenFile = process.env.RIAN_ROOMS_BRIDGE_TOKEN_FILE || '';
  const token = (tokenFile && existsSync(tokenFile) ? readFileSync(tokenFile, 'utf8').trim() : '') || process.env.RIAN_ROOMS_BRIDGE_TOKEN || '';
  const approvedRoot = process.env.RIAN_ROOMS_WORKSPACE_ROOT || 'C:\\DEV\\AI';
  const approvedRoots = process.env.RIAN_ROOMS_WORKSPACE_ROOTS
    ? process.env.RIAN_ROOMS_WORKSPACE_ROOTS.split(/[;,]/).map(s => s.trim()).filter(Boolean)
    : null;
  const bridge = new AgentRoomBridge({baseUrl:url,token,approvedRoot,approvedRoots,sessionManifestPath:process.env.RIAN_ROOMS_SESSION_BINDINGS_FILE||null,sessionStatePath:process.env.RIAN_ROOMS_SESSION_STATE_FILE||null});
  process.once('SIGINT', () => bridge.stop());
  process.once('SIGTERM', () => bridge.stop());
  bridge.runForever().catch(err => {
    console.error(JSON.stringify({event: 'BRIDGE_FATAL', error: String(err?.message || err).slice(0, 120)}));
    process.exit(1);
  });
}
