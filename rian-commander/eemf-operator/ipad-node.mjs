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
}
