/**
 * RIAN Commander — M1 iPad / Browser Foreground Compute & Control Node Registry.
 *
 * Honestly models iPadOS capabilities without bypassing Apple's sandbox:
 *  - can_exec: false, can_write: false, can_background_daemon: false, can_cli_agents: false
 *  - can_approve_passkey: true (Face ID / Touch ID WebAuthn for standard approvals)
 *  - can_control_rooms: true (Agent Rooms V2 + remote dispatch to Windows/Mac PCs)
 *  - can_foreground_webgpu: true when WebGPU adapter is verified on the foreground page
 *
 * Bounded foreground compute jobs:
 *  - webgpu.benchmark    : real WGSL GPU compute shader FLOPS/latency probe
 *  - webgpu.cosine_batch : real M1 GPU cosine similarity ranking for RAG/memory vectors
 *  - webgpu.infer_local  : bounded foreground local model prompt job
 *  - ui.review_card      : push interactive review card onto the iPad screen
 */
import {createHash, randomBytes, randomUUID} from 'node:crypto';

export const IPAD_JOB_KINDS = Object.freeze([
  'webgpu.benchmark',
  'webgpu.cosine_batch',
  'webgpu.infer_local',
  'ui.review_card',
]);

export const IPAD_NODE_MODES = Object.freeze(['console_only', 'compute_foreground']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ONLINE_TTL_SECONDS = 45;
const JOB_TTL_SECONDS = 180;
const MAX_PAYLOAD_BYTES = 64 * 1024;

function cleanText(v, max = 120) {
  if (typeof v !== 'string') return '';
  return v.replace(/[\x00-\x1f\x7f]/g, ' ').trim().slice(0, max);
}

export function classifyMemoryTier(cap = {}) {
  const maxBuf = Number(cap.webgpuMaxBufferBytes || 0);
  const devMem = Number(cap.deviceMemoryGb || 0);
  const isAppleGpu = /apple/i.test(String(cap.gpuRenderer || '') + ' ' + String(cap.gpuVendor || ''));
  const isIpad = cap.isIpad === true;
  if (devMem >= 16 || maxBuf >= 2 * 1024 * 1024 * 1024) {
    return {
      tier: isIpad ? 'IPAD_M_SERIES_16GB_CLASS' : 'HIGH_MEMORY_CLASS',
      recommendedLocalModels: ['Qwen2.5-7B-Q4', 'Llama-3.2-3B-Q4', 'Gemma-2-9B-Q4 (tight)'],
      maxSafeContext: 8192,
    };
  }
  if (isIpad && (cap.webgpuAvailable || isAppleGpu || maxBuf >= 256 * 1024 * 1024)) {
    return {
      tier: 'IPAD_M_SERIES_8GB_OR_HIGHER',
      recommendedLocalModels: ['Qwen2.5-3B-Q4', 'Llama-3.2-3B-Q4', 'Phi-3.5-mini-Q4'],
      maxSafeContext: 4096,
      note: 'iPadOS Safari는 개인정보 보호를 위해 정확한 총 RAM(8GB vs 16GB)을 직접 노출하지 않습니다. WebGPU 버퍼 한도 기준으로 안전 모델을 권장합니다.',
    };
  }
  return {
    tier: 'BROWSER_STANDARD',
    recommendedLocalModels: ['Qwen2.5-1.5B-Q4', 'Llama-3.2-1B-Q4'],
    maxSafeContext: 2048,
  };
}

export function sanitizeCapabilities(raw = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('INVALID_CAPABILITIES');
  const isIpad = raw.isIpad === true;
  const webgpuAvailable = raw.webgpuAvailable === true;
  const webgpuF16 = raw.webgpuF16 === true;
  const passkeyAvailable = raw.passkeyAvailable === true;
  const wakeLockAvailable = raw.wakeLockAvailable === true;
  const maxBuffer = Number.isFinite(Number(raw.webgpuMaxBufferBytes)) ? Math.max(0, Math.min(Number(raw.webgpuMaxBufferBytes), 64 * 1024 ** 3)) : 0;
  const maxStorage = Number.isFinite(Number(raw.webgpuMaxStorageBytes)) ? Math.max(0, Math.min(Number(raw.webgpuMaxStorageBytes), 64 * 1024 ** 3)) : 0;
  const devMem = Number.isFinite(Number(raw.deviceMemoryGb)) ? Math.max(0, Math.min(Number(raw.deviceMemoryGb), 256)) : 0;
  const touchPoints = Number.isInteger(raw.maxTouchPoints) ? Math.max(0, Math.min(raw.maxTouchPoints, 20)) : 0;
  const cap = {
    isIpad,
    platform: cleanText(raw.platform || (isIpad ? 'iPadOS' : 'Browser'), 40),
    gpuVendor: cleanText(raw.gpuVendor || '', 80),
    gpuArchitecture: cleanText(raw.gpuArchitecture || '', 80),
    gpuRenderer: cleanText(raw.gpuRenderer || '', 120),
    webgpuAvailable,
    webgpuF16,
    webgpuMaxBufferBytes: maxBuffer,
    webgpuMaxStorageBytes: maxStorage,
    deviceMemoryGb: devMem,
    hardwareConcurrency: Number.isInteger(raw.hardwareConcurrency) ? Math.max(1, Math.min(raw.hardwareConcurrency, 128)) : null,
    screen: cleanText(raw.screen || '', 40),
    maxTouchPoints: touchPoints,
    passkeyAvailable,
    wakeLockAvailable,
    pwaStandalone: raw.pwaStandalone === true,
    // Honest OS capability flags (never claim unsupported PC daemon/shell rights on iPadOS)
    can_exec: false,
    can_write: false,
    can_background_daemon: false,
    can_cli_agents: false,
    can_approve_passkey: passkeyAvailable,
    can_control_rooms: true,
    can_foreground_webgpu: webgpuAvailable,
  };
  cap.memoryProfile = classifyMemoryTier(cap);
  return cap;
}

export function validateIpadJobPayload(kind, payload) {
  if (!IPAD_JOB_KINDS.includes(kind)) throw Error('IPAD_KIND_NOT_SUPPORTED');
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw Error('INVALID_JOB_PAYLOAD');
  if (Buffer.byteLength(JSON.stringify(payload), 'utf8') > MAX_PAYLOAD_BYTES) throw Error('JOB_PAYLOAD_TOO_LARGE');

  if (kind === 'webgpu.benchmark') {
    const elements = payload.elements === undefined ? 65536 : payload.elements;
    const iterations = payload.iterations === undefined ? 64 : payload.iterations;
    if (!Number.isInteger(elements) || elements < 1024 || elements > 262144) throw Error('INVALID_BENCHMARK_ELEMENTS');
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 256) throw Error('INVALID_BENCHMARK_ITERATIONS');
    return {elements, iterations};
  }
  if (kind === 'webgpu.cosine_batch') {
    const query = payload.query;
    const candidates = payload.candidates;
    if (!Array.isArray(query) || query.length < 2 || query.length > 512 || !query.every(n => typeof n === 'number' && Number.isFinite(n))) {
      throw Error('INVALID_COSINE_QUERY');
    }
    if (!Array.isArray(candidates) || candidates.length < 1 || candidates.length > 128) throw Error('INVALID_COSINE_CANDIDATES');
    const cleanCands = candidates.map((c, idx) => {
      if (!c || typeof c !== 'object' || !Array.isArray(c.vector) || c.vector.length !== query.length || !c.vector.every(n => typeof n === 'number' && Number.isFinite(n))) {
        throw Error('INVALID_COSINE_CANDIDATE_VECTOR');
      }
      return {id: cleanText(String(c.id ?? idx), 80) || String(idx), vector: c.vector};
    });
    const topK = payload.topK === undefined ? Math.min(5, cleanCands.length) : payload.topK;
    if (!Number.isInteger(topK) || topK < 1 || topK > cleanCands.length) throw Error('INVALID_COSINE_TOPK');
    return {query, candidates: cleanCands, topK};
  }
  if (kind === 'webgpu.infer_local') {
    const prompt = cleanText(payload.prompt || '', 4000);
    if (!prompt) throw Error('INVALID_PROMPT');
    const maxTokens = payload.maxTokens === undefined ? 256 : payload.maxTokens;
    if (!Number.isInteger(maxTokens) || maxTokens < 16 || maxTokens > 1024) throw Error('INVALID_MAX_TOKENS');
    return {prompt, model: cleanText(payload.model || 'auto', 80), maxTokens};
  }
  if (kind === 'ui.review_card') {
    const title = cleanText(payload.title || '', 160);
    const summary = cleanText(payload.summary || '', 4000);
    if (!title || !summary) throw Error('INVALID_REVIEW_CARD');
    return {title, summary, roomId: cleanText(payload.roomId || '', 64) || null};
  }
  throw Error('IPAD_KIND_NOT_SUPPORTED');
}

export class IpadNodeManager {
  #store; #clock;
  constructor({store, clock = () => Date.now()}) {
    this.#store = store;
    this.#clock = clock;
    this.#ensureSchema();
  }
  #db() { return this.#store.db; }
  #now() { return Math.floor(this.#clock() / 1000); }
  #ensureSchema() {
    this.#db().exec(`
      CREATE TABLE IF NOT EXISTS browser_compute_nodes (
        id TEXT PRIMARY KEY,
        tenant TEXT NOT NULL,
        owner TEXT NOT NULL,
        label TEXT NOT NULL,
        device_class TEXT NOT NULL,
        capabilities_json TEXT NOT NULL,
        mode TEXT NOT NULL,
        last_heartbeat INTEGER NOT NULL,
        created INTEGER NOT NULL,
        updated INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_browser_nodes_owner ON browser_compute_nodes(tenant, owner, last_heartbeat);
      CREATE TABLE IF NOT EXISTS browser_compute_jobs (
        id TEXT PRIMARY KEY,
        tenant TEXT NOT NULL,
        owner TEXT NOT NULL,
        node_id TEXT NOT NULL REFERENCES browser_compute_nodes(id) ON DELETE CASCADE,
        room_id TEXT,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        state TEXT NOT NULL,
        result_json TEXT,
        metrics_json TEXT,
        error TEXT,
        created INTEGER NOT NULL,
        started INTEGER,
        finished INTEGER,
        expires INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_browser_jobs_node ON browser_compute_jobs(node_id, state, created);
      CREATE TABLE IF NOT EXISTS browser_compute_dock_tokens (
        node_id TEXT PRIMARY KEY REFERENCES browser_compute_nodes(id) ON DELETE CASCADE,
        tenant TEXT NOT NULL,
        owner TEXT NOT NULL,
        token_sha256 TEXT NOT NULL UNIQUE,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_browser_dock_token_sha ON browser_compute_dock_tokens(token_sha256);
      CREATE TABLE IF NOT EXISTS fleet_host_telemetry (
        tenant TEXT NOT NULL,
        owner TEXT NOT NULL,
        device_id TEXT NOT NULL,
        os_name TEXT NOT NULL,
        cpu_pct REAL NOT NULL,
        ram_total_gb REAL NOT NULL,
        ram_free_gb REAL NOT NULL,
        ram_used_pct REAL NOT NULL,
        ram_reserve_gb REAL NOT NULL,
        gpu_name TEXT,
        gpu_used_mib INTEGER,
        gpu_total_mib INTEGER,
        gpu_util_pct REAL,
        protected_gpu INTEGER NOT NULL DEFAULT 0,
        active_jobs INTEGER NOT NULL DEFAULT 0,
        capabilities_json TEXT NOT NULL,
        updated INTEGER NOT NULL,
        PRIMARY KEY (tenant, owner, device_id)
      );
      CREATE INDEX IF NOT EXISTS idx_fleet_telemetry_owner ON fleet_host_telemetry(tenant, owner, updated);
    `);
  }

  issueDockToken({tenant, owner, nodeId, ttlSeconds = 7 * 86400}) {
    if (typeof nodeId !== 'string' || !UUID_RE.test(nodeId)) throw Error('NODE_NOT_FOUND');
    const now = this.#now();
    const ttl = Math.max(3600, Math.min(Number(ttlSeconds) || 7 * 86400, 14 * 86400));
    const token = randomBytes(32).toString('base64url');
    const sha = createHash('sha256').update(token).digest('hex');
    return this.#store.transaction(() => {
      const node = this.#db().prepare('SELECT id FROM browser_compute_nodes WHERE id=? AND tenant=? AND owner=?').get(nodeId, tenant, owner);
      if (!node) throw Error('NODE_NOT_FOUND');
      this.#db().prepare(
        'INSERT INTO browser_compute_dock_tokens(node_id,tenant,owner,token_sha256,created,expires) VALUES(?,?,?,?,?,?) ' +
        'ON CONFLICT(node_id) DO UPDATE SET token_sha256=excluded.token_sha256, created=excluded.created, expires=excluded.expires'
      ).run(nodeId, tenant, owner, sha, now, now + ttl);
      this.#store.audit(tenant, owner, nodeId, 'IPAD_DOCK_TOKEN_ISSUED', now);
      return {dock_token: token, dock_token_expires_at: now + ttl};
    });
  }

  authenticateDockToken(rawToken) {
    if (typeof rawToken !== 'string' || !/^[A-Za-z0-9_-]{40,100}$/.test(rawToken.trim())) return null;
    const sha = createHash('sha256').update(rawToken.trim()).digest('hex');
    const row = this.#db().prepare('SELECT node_id, tenant, owner, expires FROM browser_compute_dock_tokens WHERE token_sha256=? AND expires>?')
      .get(sha, this.#now());
    if (!row) return null;
    return {nodeId: row.node_id, tenant: row.tenant, owner: row.owner, expires_at: row.expires};
  }

  #reap(now) {
    this.#db().prepare("UPDATE browser_compute_jobs SET state='EXPIRED', finished=? WHERE state IN ('QUEUED','RUNNING') AND expires<=?")
      .run(now, now);
  }

  #formatNode(row, now) {
    const cap = JSON.parse(row.capabilities_json);
    const online = (now - row.last_heartbeat) <= ONLINE_TTL_SECONDS;
    const status = !online ? 'OFFLINE' : (row.mode === 'compute_foreground' ? 'COMPUTE_READY' : 'CONSOLE_ONLINE');
    return {
      node_id: row.id,
      label: row.label,
      device_class: row.device_class,
      mode: row.mode,
      online,
      status,
      last_heartbeat: row.last_heartbeat,
      created_at: row.created,
      capabilities: cap,
    };
  }

  #formatJob(row) {
    return {
      job_id: row.id,
      node_id: row.node_id,
      room_id: row.room_id,
      kind: row.kind,
      payload: JSON.parse(row.payload_json),
      state: row.state,
      result: row.result_json ? JSON.parse(row.result_json) : null,
      metrics: row.metrics_json ? JSON.parse(row.metrics_json) : null,
      error: row.error || null,
      created_at: row.created,
      started_at: row.started,
      finished_at: row.finished,
      expires_at: row.expires,
    };
  }

  registerNode({tenant, owner, nodeId = null, label = 'iPad M1', mode = 'console_only', capabilities = {}}) {
    const now = this.#now();
    if (!IPAD_NODE_MODES.includes(mode)) throw Error('INVALID_NODE_MODE');
    const cleanLabel = cleanText(label, 80) || 'iPad M1';
    const cap = sanitizeCapabilities(capabilities);
    const deviceClass = cap.isIpad ? 'ipad_m1' : 'browser_node';
    const id = (typeof nodeId === 'string' && UUID_RE.test(nodeId)) ? nodeId : randomUUID();
    return this.#store.transaction(() => {
      const existing = this.#db().prepare('SELECT * FROM browser_compute_nodes WHERE id=?').get(id);
      if (existing && (existing.tenant !== tenant || existing.owner !== owner)) {
        throw Error('NODE_ACCESS_DENIED');
      }
      if (existing) {
        this.#db().prepare('UPDATE browser_compute_nodes SET label=?, device_class=?, capabilities_json=?, mode=?, last_heartbeat=?, updated=? WHERE id=?')
          .run(cleanLabel, deviceClass, JSON.stringify(cap), mode, now, now, id);
      } else {
        this.#db().prepare('INSERT INTO browser_compute_nodes(id,tenant,owner,label,device_class,capabilities_json,mode,last_heartbeat,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?)')
          .run(id, tenant, owner, cleanLabel, deviceClass, JSON.stringify(cap), mode, now, now, now);
      }
      this.#store.audit(tenant, owner, id, 'IPAD_NODE_REGISTERED', now);
      const row = this.#db().prepare('SELECT * FROM browser_compute_nodes WHERE id=?').get(id);
      return this.#formatNode(row, now);
    });
  }

  heartbeat({tenant, owner, nodeId, mode = null, capabilities = null}) {
    if (typeof nodeId !== 'string' || !UUID_RE.test(nodeId)) throw Error('NODE_NOT_FOUND');
    const now = this.#now();
    return this.#store.transaction(() => {
      this.#reap(now);
      const row = this.#db().prepare('SELECT * FROM browser_compute_nodes WHERE id=? AND tenant=? AND owner=?').get(nodeId, tenant, owner);
      if (!row) throw Error('NODE_NOT_FOUND');
      const nextMode = mode && IPAD_NODE_MODES.includes(mode) ? mode : row.mode;
      const nextCap = capabilities ? JSON.stringify(sanitizeCapabilities(capabilities)) : row.capabilities_json;
      this.#db().prepare('UPDATE browser_compute_nodes SET mode=?, capabilities_json=?, last_heartbeat=?, updated=? WHERE id=?')
        .run(nextMode, nextCap, now, now, nodeId);
      let claimed = null;
      if (nextMode === 'compute_foreground') {
        const nextJob = this.#db().prepare("SELECT * FROM browser_compute_jobs WHERE node_id=? AND tenant=? AND owner=? AND state='QUEUED' AND expires>? ORDER BY created ASC LIMIT 1")
          .get(nodeId, tenant, owner, now);
        if (nextJob) {
          this.#db().prepare("UPDATE browser_compute_jobs SET state='RUNNING', started=? WHERE id=? AND state='QUEUED'").run(now, nextJob.id);
          claimed = this.#formatJob(this.#db().prepare('SELECT * FROM browser_compute_jobs WHERE id=?').get(nextJob.id));
        }
      }
      const updated = this.#db().prepare('SELECT * FROM browser_compute_nodes WHERE id=?').get(nodeId);
      return {node: this.#formatNode(updated, now), job: claimed};
    });
  }

  listNodes({tenant, owner}) {
    const now = this.#now();
    this.#reap(now);
    const rows = this.#db().prepare('SELECT * FROM browser_compute_nodes WHERE tenant=? AND owner=? ORDER BY updated DESC LIMIT 20')
      .all(tenant, owner);
    return rows.map(r => this.#formatNode(r, now));
  }

  removeNode({tenant, owner, nodeId}) {
    if (typeof nodeId !== 'string' || !UUID_RE.test(nodeId)) throw Error('NODE_NOT_FOUND');
    const now = this.#now();
    return this.#store.transaction(() => {
      const res = this.#db().prepare('DELETE FROM browser_compute_nodes WHERE id=? AND tenant=? AND owner=?').run(nodeId, tenant, owner);
      if (res.changes !== 1) throw Error('NODE_NOT_FOUND');
      this.#store.audit(tenant, owner, nodeId, 'IPAD_NODE_REMOVED', now);
      return {removed: true, node_id: nodeId};
    });
  }

  dispatchJob({tenant, owner, nodeId = null, kind, payload = {}, roomId = null}) {
    const now = this.#now();
    const safePayload = validateIpadJobPayload(kind, payload);
    return this.#store.transaction(() => {
      this.#reap(now);
      let node;
      if (nodeId) {
        if (typeof nodeId !== 'string' || !UUID_RE.test(nodeId)) throw Error('NODE_NOT_FOUND');
        node = this.#db().prepare('SELECT * FROM browser_compute_nodes WHERE id=? AND tenant=? AND owner=?').get(nodeId, tenant, owner);
      } else {
        node = this.#db().prepare('SELECT * FROM browser_compute_nodes WHERE tenant=? AND owner=? ORDER BY last_heartbeat DESC LIMIT 1').get(tenant, owner);
      }
      if (!node) throw Error('IPAD_NODE_NOT_REGISTERED');
      const formatted = this.#formatNode(node, now);
      if (!formatted.online) throw Error('IPAD_NODE_OFFLINE');
      if (kind !== 'ui.review_card' && formatted.mode !== 'compute_foreground') {
        throw Error('IPAD_FOREGROUND_COMPUTE_NOT_ENABLED');
      }
      const id = randomUUID();
      this.#db().prepare('INSERT INTO browser_compute_jobs(id,tenant,owner,node_id,room_id,kind,payload_json,state,created,expires) VALUES(?,?,?,?,?,?,?,?,?,?)')
        .run(id, tenant, owner, node.id, roomId || null, kind, JSON.stringify(safePayload), 'QUEUED', now, now + JOB_TTL_SECONDS);
      this.#store.audit(tenant, owner, id, 'IPAD_JOB_DISPATCHED', now);
      return this.#formatJob(this.#db().prepare('SELECT * FROM browser_compute_jobs WHERE id=?').get(id));
    });
  }

  completeJob({tenant, owner, jobId, outcome, result = null, metrics = null, error = null}) {
    if (typeof jobId !== 'string' || !UUID_RE.test(jobId)) throw Error('JOB_NOT_FOUND');
    if (!['SUCCEEDED', 'FAILED', 'CANCELLED'].includes(outcome)) throw Error('INVALID_OUTCOME');
    const resultStr = result === null ? null : JSON.stringify(result);
    const metricsStr = metrics === null ? null : JSON.stringify(metrics);
    if (resultStr && Buffer.byteLength(resultStr, 'utf8') > MAX_PAYLOAD_BYTES) throw Error('RESULT_TOO_LARGE');
    const now = this.#now();
    return this.#store.transaction(() => {
      const row = this.#db().prepare('SELECT * FROM browser_compute_jobs WHERE id=? AND tenant=? AND owner=?').get(jobId, tenant, owner);
      if (!row) throw Error('JOB_NOT_FOUND');
      if (!['QUEUED', 'RUNNING'].includes(row.state)) throw Error('JOB_ALREADY_FINISHED');
      this.#db().prepare('UPDATE browser_compute_jobs SET state=?, result_json=?, metrics_json=?, error=?, finished=? WHERE id=?')
        .run(outcome, resultStr, metricsStr, error ? cleanText(String(error), 160) : null, now, jobId);
      this.#store.audit(tenant, owner, jobId, 'IPAD_JOB_' + outcome, now);
      return this.#formatJob(this.#db().prepare('SELECT * FROM browser_compute_jobs WHERE id=?').get(jobId));
    });
  }

  getJob({tenant, owner, jobId}) {
    if (typeof jobId !== 'string' || !UUID_RE.test(jobId)) throw Error('JOB_NOT_FOUND');
    const now = this.#now();
    this.#reap(now);
    const row = this.#db().prepare('SELECT * FROM browser_compute_jobs WHERE id=? AND tenant=? AND owner=?').get(jobId, tenant, owner);
    if (!row) throw Error('JOB_NOT_FOUND');
    return this.#formatJob(row);
  }

  listJobs({tenant, owner, limit = 20}) {
    const now = this.#now();
    this.#reap(now);
    const lim = Number.isInteger(limit) ? Math.max(1, Math.min(limit, 50)) : 20;
    return this.#db().prepare('SELECT * FROM browser_compute_jobs WHERE tenant=? AND owner=? ORDER BY created DESC LIMIT ?')
      .all(tenant, owner, lim).map(r => this.#formatJob(r));
  }

  reportHostTelemetry({tenant, owner, deviceId, metrics = {}}) {
    const dev = cleanText(String(deviceId || ''), 80);
    if (!dev || !/^[A-Za-z0-9._-]{2,80}$/.test(dev)) throw Error('INVALID_DEVICE_ID');
    const num = (v, lo, hi, def = 0) => {
      const n = Number(v);
      return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : def;
    };
    const optInt = (v, lo, hi) => (v === null || v === undefined ? null : Math.round(num(v, lo, hi, 0)));
    const caps = Array.isArray(metrics.capabilities)
      ? [...new Set(metrics.capabilities.filter(c => typeof c === 'string' && /^[a-z0-9_.-]{2,40}$/i.test(c)).slice(0, 20))]
      : [];
    const now = this.#now();
    this.#db().prepare(`
      INSERT INTO fleet_host_telemetry(
        tenant, owner, device_id, os_name, cpu_pct, ram_total_gb, ram_free_gb, ram_used_pct,
        ram_reserve_gb, gpu_name, gpu_used_mib, gpu_total_mib, gpu_util_pct, protected_gpu,
        active_jobs, capabilities_json, updated
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(tenant, owner, device_id) DO UPDATE SET
        os_name=excluded.os_name, cpu_pct=excluded.cpu_pct, ram_total_gb=excluded.ram_total_gb,
        ram_free_gb=excluded.ram_free_gb, ram_used_pct=excluded.ram_used_pct, ram_reserve_gb=excluded.ram_reserve_gb,
        gpu_name=excluded.gpu_name, gpu_used_mib=excluded.gpu_used_mib, gpu_total_mib=excluded.gpu_total_mib,
        gpu_util_pct=excluded.gpu_util_pct, protected_gpu=excluded.protected_gpu, active_jobs=excluded.active_jobs,
        capabilities_json=excluded.capabilities_json, updated=excluded.updated
    `).run(
      tenant, owner, dev,
      cleanText(metrics.os_name || 'unknown', 32),
      Number(num(metrics.cpu_pct, 0, 100, 0).toFixed(1)),
      Number(num(metrics.ram_total_gb, 0, 2048, 0).toFixed(2)),
      Number(num(metrics.ram_free_gb, 0, 2048, 0).toFixed(2)),
      Number(num(metrics.ram_used_pct, 0, 100, 0).toFixed(1)),
      Number(num(metrics.ram_reserve_gb, 1, 64, 4.0).toFixed(2)),
      metrics.gpu_name ? cleanText(metrics.gpu_name, 80) : null,
      optInt(metrics.gpu_used_mib, 0, 524288),
      optInt(metrics.gpu_total_mib, 0, 524288),
      metrics.gpu_util_pct === null || metrics.gpu_util_pct === undefined ? null : Number(num(metrics.gpu_util_pct, 0, 100, 0).toFixed(1)),
      metrics.protected_gpu ? 1 : 0,
      Math.round(num(metrics.active_jobs, 0, 64, 0)),
      JSON.stringify(caps),
      now,
    );
    return {ok: true, device_id: dev, updated: now};
  }

  #formatHostHealth(row, now) {
    const age = now - row.updated;
    const online = age <= 120;
    const usableRamGb = Math.max(0, Number((row.ram_free_gb - row.ram_reserve_gb).toFixed(2)));
    const overloaded = row.ram_used_pct >= 82 || row.cpu_pct >= 80 || usableRamGb <= 0.25;
    const busy = !overloaded && (row.ram_used_pct >= 70 || row.cpu_pct >= 65 || row.active_jobs >= 2);
    const pressureState = !online ? 'OFFLINE' : (overloaded ? 'PROTECTED_HOLD' : (busy ? 'BUSY' : 'OPTIMAL'));
    const ramScore = Math.max(0, 100 - row.ram_used_pct);
    const cpuScore = Math.max(0, 100 - row.cpu_pct);
    const headroomScore = !online ? 0 : Number(Math.max(0, Math.min(100, ramScore * 0.55 + cpuScore * 0.35 - row.active_jobs * 8)).toFixed(1));
    return {
      device_id: row.device_id,
      kind: 'pc_host',
      os_name: row.os_name,
      online,
      age_sec: age,
      pressure_state: pressureState,
      headroom_score: headroomScore,
      cpu_pct: row.cpu_pct,
      ram_total_gb: row.ram_total_gb,
      ram_free_gb: row.ram_free_gb,
      ram_used_pct: row.ram_used_pct,
      ram_reserve_gb: row.ram_reserve_gb,
      usable_ram_gb: usableRamGb,
      gpu_name: row.gpu_name,
      gpu_used_mib: row.gpu_used_mib,
      gpu_total_mib: row.gpu_total_mib,
      gpu_util_pct: row.gpu_util_pct,
      protected_gpu: Boolean(row.protected_gpu),
      active_jobs: row.active_jobs,
      capabilities: JSON.parse(row.capabilities_json || '[]'),
      updated: row.updated,
    };
  }

  listFleetHealth({tenant, owner}) {
    const now = this.#now();
    this.#reap(now);
    const hosts = this.#db().prepare('SELECT * FROM fleet_host_telemetry WHERE tenant=? AND owner=? ORDER BY device_id ASC')
      .all(tenant, owner).map(r => this.#formatHostHealth(r, now));
    const ipads = this.listNodes({tenant, owner}).map(n => {
      const cap = n.capabilities || {};
      const activeJobs = this.#db().prepare("SELECT COUNT(*) AS c FROM browser_compute_jobs WHERE node_id=? AND state IN ('QUEUED','RUNNING')").get(n.node_id).c;
      const ready = n.online && n.status === 'COMPUTE_READY' && cap.webgpuAvailable;
      return {
        device_id: n.label || n.node_id,
        node_id: n.node_id,
        kind: 'ipad_m1',
        os_name: cap.platform || 'iPadOS',
        online: n.online,
        age_sec: now - n.last_heartbeat,
        pressure_state: !n.online ? 'OFFLINE' : (ready ? (activeJobs > 0 ? 'BUSY' : 'OPTIMAL') : 'CONSOLE_ONLY'),
        headroom_score: ready ? Math.max(20, 88 - activeJobs * 25) : 0,
        webgpu_available: Boolean(cap.webgpuAvailable),
        webgpu_f16: Boolean(cap.webgpuF16),
        webgpu_max_buffer_gib: Number(((cap.webgpuMaxBufferBytes || 0) / 1073741824).toFixed(2)),
        active_jobs: activeJobs,
        capabilities: ready ? ['rag_rerank', 'webgpu_benchmark', 'ui_review_card'] : ['ui_review_card'],
        can_exec: false,
        can_background_daemon: false,
      };
    });
    return {hosts, ipads, updated: now};
  }

  recommendPlacement({tenant, owner, taskKind = 'rag_rerank', ramNeedGb = 0.2, vramNeedMib = 0, excludeDeviceId = null}) {
    const task = cleanText(String(taskKind || 'rag_rerank'), 40);
    const needRam = Math.max(0, Math.min(Number(ramNeedGb) || 0, 256));
    const needVram = Math.max(0, Math.min(Number(vramNeedMib) || 0, 131072));
    const fleet = this.listFleetHealth({tenant, owner});
    const candidates = [];
    const heldBack = [];

    for (const h of fleet.hosts) {
      const reasons = [];
      if (excludeDeviceId && h.device_id === excludeDeviceId) reasons.push('EXCLUDED_CALLER');
      if (!h.online) reasons.push('OFFLINE');
      if (h.pressure_state === 'PROTECTED_HOLD') reasons.push('OVERLOAD_GUARD_ACTIVE');
      if (h.usable_ram_gb < needRam) reasons.push('INSUFFICIENT_RAM_HEADROOM');
      if (h.capabilities.length && !h.capabilities.includes(task)) reasons.push('CAPABILITY_MISMATCH');
      if (needVram > 0) {
        const freeVram = (h.gpu_total_mib !== null && h.gpu_used_mib !== null) ? (h.gpu_total_mib - h.gpu_used_mib) : 0;
        if (h.protected_gpu) reasons.push('PROTECTED_GPU_RESERVED');
        else if (freeVram < needVram + 512) reasons.push('INSUFFICIENT_VRAM_HEADROOM');
      }
      if (reasons.length) {
        heldBack.push({device_id: h.device_id, kind: h.kind, pressure_state: h.pressure_state, reasons});
      } else {
        let score = h.headroom_score;
        if (task === 'whisper_stt' && h.capabilities.includes('whisper_mlx')) score += 18;
        if (task === 'llm_inference' && h.capabilities.includes('llm_31b')) score += 20;
        candidates.push({device_id: h.device_id, kind: h.kind, score: Number(score.toFixed(1)), pressure_state: h.pressure_state, ram_free_gb: h.ram_free_gb, cpu_pct: h.cpu_pct});
      }
    }

    for (const p of fleet.ipads) {
      const reasons = [];
      if (!p.online) reasons.push('OFFLINE');
      if (p.pressure_state === 'CONSOLE_ONLY') reasons.push('FOREGROUND_COMPUTE_PAUSED');
      if (!p.capabilities.includes(task)) reasons.push('IPAD_OS_SANDBOX_OR_UNSUPPORTED_TASK');
      if (needRam > Math.max(0.5, p.webgpu_max_buffer_gib)) reasons.push('IPAD_WEBGPU_BUFFER_LIMIT');
      if (reasons.length) {
        heldBack.push({device_id: p.device_id, node_id: p.node_id, kind: p.kind, pressure_state: p.pressure_state, reasons});
      } else {
        // Offloading RAG/WebGPU to idle 24h iPad frees PC RAM/CPU, so give affinity bonus!
        const bonus = (task === 'rag_rerank' || task === 'webgpu_benchmark') ? 14 : 0;
        candidates.push({device_id: p.device_id, node_id: p.node_id, kind: p.kind, score: Number((p.headroom_score + bonus).toFixed(1)), pressure_state: p.pressure_state});
      }
    }

    candidates.sort((a, b) => b.score - a.score);
    return {
      task_kind: task,
      recommended: candidates[0] || null,
      ranking: candidates,
      held_back: heldBack,
      fleet_summary: {
        online_hosts: fleet.hosts.filter(h => h.online).length,
        protected_hosts: fleet.hosts.filter(h => h.pressure_state === 'PROTECTED_HOLD').length,
        ready_ipads: fleet.ipads.filter(p => p.pressure_state === 'OPTIMAL' || p.pressure_state === 'BUSY').length,
      },
    };
  }

  getSharingSummary({tenant, owner}) {
    const now = this.#now();
    this.#reap(now);
    const fleet = this.listFleetHealth({tenant, owner});
    const jobRow = this.#db().prepare(`
      SELECT
        COUNT(*) AS total_jobs,
        SUM(CASE WHEN state='SUCCEEDED' THEN 1 ELSE 0 END) AS succeeded_jobs,
        SUM(CASE WHEN state='SUCCEEDED' AND kind IN ('webgpu.benchmark','webgpu.cosine_batch','webgpu.infer_local') THEN 1 ELSE 0 END) AS webgpu_jobs,
        SUM(CASE WHEN state='SUCCEEDED' AND kind='ui.review_card' THEN 1 ELSE 0 END) AS review_cards,
        SUM(CASE WHEN state='SUCCEEDED' AND created >= ? THEN 1 ELSE 0 END) AS jobs_24h
      FROM browser_compute_jobs WHERE tenant=? AND owner=?
    `).get(now - 86400, tenant, owner);
    const webgpuRows = this.#db().prepare(
      "SELECT metrics_json FROM browser_compute_jobs WHERE tenant=? AND owner=? AND state='SUCCEEDED' AND kind IN ('webgpu.benchmark','webgpu.cosine_batch') AND metrics_json IS NOT NULL ORDER BY created DESC LIMIT 20"
    ).all(tenant, owner);
    const msVals = webgpuRows.map(r => {
      try { return Number(JSON.parse(r.metrics_json)?.elapsed_ms); } catch { return NaN; }
    }).filter(n => Number.isFinite(n) && n >= 0);
    const avgWebgpuMs = msVals.length ? Number((msVals.reduce((a, b) => a + b, 0) / msVals.length).toFixed(1)) : null;

    const onlineHosts = fleet.hosts.filter(h => h.online);
    const totalRamGb = Number(onlineHosts.reduce((s, h) => s + (h.ram_total_gb || 0), 0).toFixed(1));
    const freeRamGb = Number(onlineHosts.reduce((s, h) => s + (h.ram_free_gb || 0), 0).toFixed(1));
    const totalVramMib = onlineHosts.reduce((s, h) => s + (h.gpu_total_mib || 0), 0);
    const usedVramMib = onlineHosts.reduce((s, h) => s + (h.gpu_used_mib || 0), 0);
    const readyIpads = fleet.ipads.filter(p => p.pressure_state === 'OPTIMAL' || p.pressure_state === 'BUSY').length;

    const pick = (task, ram = 0.2) => {
      const r = this.recommendPlacement({tenant, owner, taskKind: task, ramNeedGb: ram});
      return r.recommended ? r.recommended.device_id : null;
    };

    return {
      total_jobs: Number(jobRow.total_jobs || 0),
      succeeded_jobs: Number(jobRow.succeeded_jobs || 0),
      webgpu_jobs: Number(jobRow.webgpu_jobs || 0),
      review_cards: Number(jobRow.review_cards || 0),
      jobs_24h: Number(jobRow.jobs_24h || 0),
      avg_webgpu_ms: avgWebgpuMs,
      pool: {
        online_devices: onlineHosts.length + readyIpads,
        total_devices: fleet.hosts.length + fleet.ipads.length,
        protected_hosts: fleet.hosts.filter(h => h.pressure_state === 'PROTECTED_HOLD').length,
        total_ram_gb: totalRamGb,
        free_ram_gb: freeRamGb,
        used_ram_gb: Number(Math.max(0, totalRamGb - freeRamGb).toFixed(1)),
        total_vram_mib: totalVramMib,
        used_vram_mib: usedVramMib,
      },
      routing: {
        rag_rerank: pick('rag_rerank', 0.2),
        whisper_stt: pick('whisper_stt', 1.6),
        llm_inference: pick('llm_inference', 4.0),
        cpu_batch: pick('cpu_batch', 0.5),
      },
    };
  }
}
