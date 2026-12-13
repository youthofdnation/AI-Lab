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
import {readFileSync, existsSync, statSync, realpathSync} from 'node:fs';
import {hostname} from 'node:os';
import {resolve, isAbsolute} from 'node:path';
import {createDefaultAdapterRegistry, probeAllAdapters} from './agent-room-adapters.mjs';
import {LocalSessionRegistry,SESSION_CAPABILITY} from './agent-room-sessions.mjs';

const sleep = ms => new Promise(r => setTimeout(r, ms));

function resolveWorkspace(roomWorkspace, approvedRoot) {
  const root = resolve(approvedRoot);
  if (!roomWorkspace) return root;
  const candidate = isAbsolute(roomWorkspace) ? resolve(roomWorkspace) : resolve(root, roomWorkspace);
  const normRoot = root.toLowerCase();
  const normCand = candidate.toLowerCase();
  if ((normCand === normRoot || normCand.startsWith(normRoot + '\\') || normCand.startsWith(normRoot + '/'))
      && existsSync(candidate) && statSync(candidate).isDirectory()) {
    return candidate;
  }
  return root;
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
    .filter(m => ['assignment', 'question', 'answer', 'share_result', 'handoff', 'intervention', 'chat'].includes(m.kind))
    .slice(-10);
  if (peerMsgs.length) {
    parts.push('', '--- Recent Room Messages (AI-to-AI / Owner) ---');
    for (const m of peerMsgs) {
      parts.push(`- [#${m.seq} ${m.kind}]: ${String(m.body || '').slice(0, 800)}`);
    }
  }
  if (room.artifacts?.length) {
    parts.push('', '--- Latest Room Artifacts ---');
    const seen = new Set();
    for (const a of room.artifacts) {
      if (seen.has(a.artifact_key)) continue;
      seen.add(a.artifact_key);
      parts.push(`- ${a.artifact_key} v${a.version} (${a.title}): ${String(a.summary || '').slice(0, 500)}`);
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
  #adapters;
  #pollMs;
  #heartbeatMs;
  #stopping = false;
  #lastProbe = {};
  #lastHeartbeatAt = 0;
  #sessions = null;

  constructor({baseUrl, token, workerId = null, approvedRoot = process.cwd(), adapters = null, pollMs = 2000, heartbeatMs = 15000, sessionManifestPath = null, sessionStatePath = null}) {
    this.#baseUrl = String(baseUrl || '').replace(/\/+$/, '');
    this.#token = String(token || '').trim();
    if (!this.#baseUrl || !this.#token) throw Error('BRIDGE_URL_AND_TOKEN_REQUIRED');
    this.#workerId = (workerId || `bridge-${hostname()}`).replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 64);
    this.#approvedRoot = resolve(approvedRoot);
    this.#adapters = adapters || createDefaultAdapterRegistry();
    this.#pollMs = pollMs;
    this.#heartbeatMs = heartbeatMs;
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
    for (const k of ['claude-code', 'codex', 'antigravity']) {
      if (raw[k]) {
        local[k] = {
          continuity_bindings: this.#sessions?.readyBindings(k,raw[k].version||'')||[],
          installed: !!raw[k].installed,
          authOk: !!raw[k].authOk,
          version: raw[k].version || '',
          healthCode: raw[k].healthCode || 'UNKNOWN',
          message: raw[k].message || '',
        };
      }
    }
    this.#lastProbe = local;
    return local;
  }

  readyProviders() {
    return Object.entries(this.#lastProbe).filter(([, v]) => v.authOk).map(([k]) => k);
  }

  async sendHeartbeat(forceProbe = false) {
    if (forceProbe || !Object.keys(this.#lastProbe).length) this.probeLocalProviders();
    for(const [provider,info] of Object.entries(this.#lastProbe))info.continuity_bindings=this.#sessions?.readyBindings(provider,info.version)||[];
    const out = await this.#post('/v2/rooms/api/bridge/heartbeat', {
      worker_id: this.#workerId,
      hostname: hostname(),
      providers: this.#lastProbe,
      workspace_hints: [this.#approvedRoot],
    });
    this.#lastHeartbeatAt = Date.now();
    return out;
  }

  async executeClaimed(claimed, {timeoutMs = 180_000} = {}) {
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
    try{
      cwd=resolveWorkspace(room.workspace_path,this.#approvedRoot);
      if(continuity){
        if(!this.#sessions)throw Error('SESSION_OWNER_BINDING_REQUIRED');
        if(!room.workspace_path)throw Error('SESSION_WORKSPACE_REQUIRED');
        const requested=isAbsolute(room.workspace_path)?resolve(room.workspace_path):resolve(this.#approvedRoot,room.workspace_path);
        if(realpathSync(requested)!==realpathSync(cwd))throw Error('SESSION_WORKSPACE_SCOPE');
        session=this.#sessions.acquire({room,participant,task,cwd,version:this.#lastProbe[participant.provider]?.version||''});
      }
    }catch(e){
      await this.#post('/v2/rooms/api/bridge/complete',{worker_id:this.#workerId,room_id:room.room_id,task_id:task.task_id,ok:false,error_code:'SESSION_BINDING_BLOCKED',error_detail: /^SESSION_[A-Z_]+$/.test(e.message)?e.message:'SESSION_PREFLIGHT_FAILED'});
      return {ok:false,errorCode:'SESSION_BINDING_BLOCKED'};
    }
    const fullPrompt = buildBridgePrompt({room, task, participant});
    const controller = new AbortController();
    let pct = 15;
    let stage = `RUNNING_${participant.provider.toUpperCase()}`;

    const hbTimer = setInterval(async () => {
      try {
        const reply = await this.#post('/v2/rooms/api/bridge/progress', {
          worker_id: this.#workerId,
          room_id: room.room_id,
          task_id: task.task_id,
          progress_pct: pct,
          progress_stage: stage,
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
        sandbox: participant.sandbox || 'read-only',
        session:session?{mode:session.mode,sessionId:session.sessionId}:null,
        timeoutMs,
        signal: controller.signal,
        onProgress: ({pct: nextPct, stage: nextStage}) => {
          if (typeof nextPct === 'number') pct = nextPct;
          if (nextStage) stage = nextStage;
        },
      });
    } catch {
      res={ok:false,error:{code:'EXECUTION_FAILED',summary:'로컬 AI 실행 실패'}};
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
    console.log(JSON.stringify({
      event: 'BRIDGE_TASK_FINISHED',
      at: Math.floor(Date.now() / 1000),
      room_id: room.room_id,
      task_id: task.task_id,
      provider: participant.provider,
      ok: !!res.ok,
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
  const bridge = new AgentRoomBridge({baseUrl:url,token,approvedRoot,sessionManifestPath:process.env.RIAN_ROOMS_SESSION_BINDINGS_FILE||null,sessionStatePath:process.env.RIAN_ROOMS_SESSION_STATE_FILE||null});
  process.once('SIGINT', () => bridge.stop());
  process.once('SIGTERM', () => bridge.stop());
  bridge.runForever().catch(err => {
    console.error(JSON.stringify({event: 'BRIDGE_FATAL', error: String(err?.message || err).slice(0, 120)}));
    process.exit(1);
  });
}
