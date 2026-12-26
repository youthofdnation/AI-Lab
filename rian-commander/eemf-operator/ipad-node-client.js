/* RIAN Commander M1 iPad Resource & Companion Client (WebGPU + WakeLock + Fleet Sync) */
const BASE = '/v2/ipad';
const STORAGE_NODE_ID = 'rian-ipad-node-id-v1';
const STORAGE_LABEL = 'rian-ipad-node-label-v1';
const STORAGE_COMPUTE = 'rian-ipad-compute-v1';
const STORAGE_DOCK = 'rian-ipad-dock-v1';
const STORAGE_DOCK_TOKEN = 'rian-ipad-dock-token-v1';

const el = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

let nodeId = '';
try { nodeId = localStorage.getItem(STORAGE_NODE_ID) || ''; } catch {}
let dockToken = '';
try { dockToken = localStorage.getItem(STORAGE_DOCK_TOKEN) || ''; } catch {}
let computeMode = 'compute_foreground';
try {
  const savedMode = localStorage.getItem(STORAGE_COMPUTE);
  if (savedMode === 'console_only' || savedMode === 'compute_foreground') computeMode = savedMode;
} catch {}
let dockMode = true;
try {
  const savedDock = localStorage.getItem(STORAGE_DOCK);
  if (savedDock === '0') dockMode = false;
  else if (savedDock === '1') dockMode = true;
} catch {}
let dockCompletedCount = 0;
let dockLastSummary = '대기 중';
let clockTimer = null;
let driftTick = 0;
let wakeLock = null;
let detectedCaps = null;
let pollTimer = null;
let busyJob = false;

function setNotice(msg, isErr = false) {
  const n = el('ipad-notice');
  if (!n) return;
  n.textContent = msg;
  n.className = isErr ? 'notice err' : 'notice ok';
}

async function api(path, body = null) {
  const headers = body === null ? {} : {'content-type': 'application/json'};
  if (dockToken) headers['x-rian-dock-token'] = dockToken;
  const res = await fetch(BASE + '/api/' + path, {
    method: body === null ? 'GET' : 'POST',
    credentials: 'same-origin',
    headers,
    body: body === null ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) {
    dockToken = '';
    try { localStorage.removeItem(STORAGE_DOCK_TOKEN); } catch {}
    location.href = '/v2/permissions';
    throw Error('OWNER_LOGIN_REQUIRED');
  }
  const data = await res.json();
  if (!res.ok) throw Error(data.error || 'REQUEST_FAILED');
  return data;
}

function detectWebGLRenderer() {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
    if (!gl) return '';
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    return ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '') : String(gl.getParameter(gl.RENDERER) || '');
  } catch { return ''; }
}

async function probeHardware() {
  const ua = navigator.userAgent || '';
  const maxTouchPoints = navigator.maxTouchPoints || 0;
  const isIpad = /iPad/i.test(ua) || (/Macintosh/i.test(ua) && maxTouchPoints > 1);
  let webgpuAvailable = false, webgpuF16 = false, webgpuMaxBufferBytes = 0, webgpuMaxStorageBytes = 0;
  let gpuVendor = '', gpuArchitecture = '';
  if (navigator.gpu && typeof navigator.gpu.requestAdapter === 'function') {
    try {
      const adapter = await navigator.gpu.requestAdapter({powerPreference: 'high-performance'});
      if (adapter) {
        webgpuAvailable = true;
        webgpuF16 = adapter.features?.has?.('shader-f16') === true;
        webgpuMaxBufferBytes = Number(adapter.limits?.maxBufferSize || 0);
        webgpuMaxStorageBytes = Number(adapter.limits?.maxStorageBufferBindingSize || 0);
        const info = adapter.info || (typeof adapter.requestAdapterInfo === 'function' ? await adapter.requestAdapterInfo().catch(() => ({})) : {});
        gpuVendor = info?.vendor || '';
        gpuArchitecture = info?.architecture || '';
      }
    } catch {}
  }
  let passkeyAvailable = false;
  if (window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) {
    try { passkeyAvailable = await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch {}
  }
  const gpuRenderer = detectWebGLRenderer();
  const pwaStandalone = window.matchMedia?.('(display-mode: standalone)')?.matches === true || navigator.standalone === true;
  detectedCaps = {
    isIpad,
    platform: isIpad ? 'iPadOS' : (navigator.userAgentData?.platform || navigator.platform || 'Browser'),
    gpuVendor,
    gpuArchitecture,
    gpuRenderer,
    webgpuAvailable,
    webgpuF16,
    webgpuMaxBufferBytes,
    webgpuMaxStorageBytes,
    deviceMemoryGb: Number(navigator.deviceMemory || 0),
    hardwareConcurrency: Number(navigator.hardwareConcurrency || 0) || null,
    screen: `${window.screen?.width || 0}x${window.screen?.height || 0}@${window.devicePixelRatio || 1}x`,
    maxTouchPoints,
    passkeyAvailable,
    wakeLockAvailable: typeof navigator.wakeLock?.request === 'function',
    pwaStandalone,
  };
  return detectedCaps;
}

/* ---- Real Apple M1 WebGPU Compute Shaders (with honest CPU fallback) ---- */
async function runWebGpuBenchmark({elements = 65536, iterations = 64}) {
  const t0 = performance.now();
  if (navigator.gpu) {
    try {
      const adapter = await navigator.gpu.requestAdapter({powerPreference: 'high-performance'});
      if (adapter) {
        const device = await adapter.requestDevice();
        const byteSize = elements * 4;
        const outBuf = device.createBuffer({size: byteSize, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC});
        const readBuf = device.createBuffer({size: byteSize, usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ});
        const wgsl = `
          @group(0) @binding(0) var<storage, read_write> data: array<f32>;
          @compute @workgroup_size(64)
          fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
            let i = gid.x;
            if (i >= ${elements}u) { return; }
            var acc: f32 = f32(i % 1024u) * 0.001 + 1.0;
            for (var k: u32 = 0u; k < ${iterations}u; k = k + 1u) {
              acc = fma(acc, 1.000123, 0.000456);
            }
            data[i] = acc;
          }
        `;
        const module = device.createShaderModule({code: wgsl});
        const pipeline = device.createComputePipeline({layout: 'auto', compute: {module, entryPoint: 'main'}});
        const bindGroup = device.createBindGroup({layout: pipeline.getBindGroupLayout(0), entries: [{binding: 0, resource: {buffer: outBuf}}]});
        const g0 = performance.now();
        const enc = device.createCommandEncoder();
        const pass = enc.beginComputePass();
        pass.setPipeline(pipeline);
        pass.setBindGroup(0, bindGroup);
        pass.dispatchWorkgroups(Math.ceil(elements / 64));
        pass.end();
        enc.copyBufferToBuffer(outBuf, 0, readBuf, 0, byteSize);
        device.queue.submit([enc.finish()]);
        await readBuf.mapAsync(GPUMapMode.READ);
        const sample = new Float32Array(readBuf.getMappedRange()).slice(0, 4);
        readBuf.unmap();
        const elapsedMs = Math.max(0.1, performance.now() - g0);
        const flops = elements * iterations * 2;
        const gflops = Number(((flops / (elapsedMs / 1000)) / 1e9).toFixed(3));
        device.destroy();
        return {
          result: {ok: true, backend: 'webgpu', elements, iterations, checksumSample: Array.from(sample).map(x => Number(x.toFixed(5)))},
          metrics: {backend: 'webgpu', elapsed_ms: Number(elapsedMs.toFixed(2)), total_ms: Number((performance.now() - t0).toFixed(2)), gflops},
        };
      }
    } catch {}
  }
  // Honest CPU Float32 fallback when WebGPU is unavailable
  const out = new Float32Array(elements);
  const c0 = performance.now();
  for (let i = 0; i < elements; i++) {
    let acc = (i % 1024) * 0.001 + 1.0;
    for (let k = 0; k < iterations; k++) acc = acc * 1.000123 + 0.000456;
    out[i] = acc;
  }
  const elapsedMs = Math.max(0.1, performance.now() - c0);
  const gflops = Number((((elements * iterations * 2) / (elapsedMs / 1000)) / 1e9).toFixed(4));
  return {
    result: {ok: true, backend: 'cpu_fallback', elements, iterations, checksumSample: Array.from(out.slice(0, 4)).map(x => Number(x.toFixed(5)))},
    metrics: {backend: 'cpu_fallback', elapsed_ms: Number(elapsedMs.toFixed(2)), total_ms: Number((performance.now() - t0).toFixed(2)), gflops},
  };
}

async function runCosineBatch({query, candidates, topK}) {
  const t0 = performance.now();
  const dim = query.length;
  const count = candidates.length;
  let qNorm = 0;
  for (let d = 0; d < dim; d++) qNorm += query[d] * query[d];
  qNorm = Math.sqrt(qNorm) || 1;
  const qArr = new Float32Array(query.map(x => x / qNorm));
  const cArr = new Float32Array(count * dim);
  for (let i = 0; i < count; i++) {
    const v = candidates[i].vector;
    let n = 0;
    for (let d = 0; d < dim; d++) n += v[d] * v[d];
    n = Math.sqrt(n) || 1;
    for (let d = 0; d < dim; d++) cArr[i * dim + d] = v[d] / n;
  }

  let scores = null;
  let backend = 'cpu_fallback';
  if (navigator.gpu) {
    try {
      const adapter = await navigator.gpu.requestAdapter({powerPreference: 'high-performance'});
      if (adapter) {
        const device = await adapter.requestDevice();
        const qBuf = device.createBuffer({size: qArr.byteLength, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST});
        const cBuf = device.createBuffer({size: cArr.byteLength, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST});
        const outBuf = device.createBuffer({size: count * 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC});
        const readBuf = device.createBuffer({size: count * 4, usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ});
        device.queue.writeBuffer(qBuf, 0, qArr);
        device.queue.writeBuffer(cBuf, 0, cArr);
        const wgsl = `
          @group(0) @binding(0) var<storage, read> q: array<f32>;
          @group(0) @binding(1) var<storage, read> c: array<f32>;
          @group(0) @binding(2) var<storage, read_write> out: array<f32>;
          @compute @workgroup_size(64)
          fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
            let idx = gid.x;
            if (idx >= ${count}u) { return; }
            var dotv: f32 = 0.0;
            let base = idx * ${dim}u;
            for (var d: u32 = 0u; d < ${dim}u; d = d + 1u) {
              dotv = fma(q[d], c[base + d], dotv);
            }
            out[idx] = dotv;
          }
        `;
        const module = device.createShaderModule({code: wgsl});
        const pipeline = device.createComputePipeline({layout: 'auto', compute: {module, entryPoint: 'main'}});
        const bg = device.createBindGroup({
          layout: pipeline.getBindGroupLayout(0),
          entries: [
            {binding: 0, resource: {buffer: qBuf}},
            {binding: 1, resource: {buffer: cBuf}},
            {binding: 2, resource: {buffer: outBuf}},
          ],
        });
        const enc = device.createCommandEncoder();
        const pass = enc.beginComputePass();
        pass.setPipeline(pipeline);
        pass.setBindGroup(0, bg);
        pass.dispatchWorkgroups(Math.ceil(count / 64));
        pass.end();
        enc.copyBufferToBuffer(outBuf, 0, readBuf, 0, count * 4);
        device.queue.submit([enc.finish()]);
        await readBuf.mapAsync(GPUMapMode.READ);
        scores = Array.from(new Float32Array(readBuf.getMappedRange()));
        readBuf.unmap();
        device.destroy();
        backend = 'webgpu';
      }
    } catch {}
  }
  if (!scores) {
    scores = [];
    for (let i = 0; i < count; i++) {
      let s = 0;
      for (let d = 0; d < dim; d++) s += qArr[d] * cArr[i * dim + d];
      scores.push(s);
    }
  }
  const ranked = candidates.map((c, i) => ({id: c.id, score: Number(scores[i].toFixed(6))}))
    .sort((a, b) => b.score - a.score)
    .slice(0, topK);
  return {
    result: {ok: true, backend, dim, evaluated: count, ranked},
    metrics: {backend, elapsed_ms: Number((performance.now() - t0).toFixed(2)), evaluated: count},
  };
}

async function executeJob(job) {
  if (job.kind === 'webgpu.benchmark') return runWebGpuBenchmark(job.payload || {});
  if (job.kind === 'webgpu.cosine_batch') return runCosineBatch(job.payload || {});
  if (job.kind === 'ui.review_card') {
    const box = el('ipad-review-card');
    if (box) {
      box.hidden = false;
      box.innerHTML = `<h3>${esc(job.payload.title)}</h3><p>${esc(job.payload.summary)}</p>`;
    }
    const dt = el('dock-card-title');
    const db = el('dock-card-body');
    if (dt) dt.textContent = String(job.payload.title || '영민이 작업 요약');
    if (db) db.textContent = String(job.payload.summary || '');
    return {result: {ok: true, displayed: true}, metrics: {backend: 'ui', elapsed_ms: 1}};
  }
  return {
    result: {ok: false, error: 'LOCAL_LLM_WEIGHTS_NOT_LOADED_IN_BROWSER'},
    metrics: {backend: 'none', elapsed_ms: 0},
  };
}

async function toggleWakeLock(enable) {
  if (!enable) {
    if (wakeLock) { try { await wakeLock.release(); } catch {} wakeLock = null; }
    updateDockHud();
    return;
  }
  if (navigator.wakeLock?.request && !wakeLock) {
    try {
      wakeLock = await navigator.wakeLock.request('screen');
      wakeLock.addEventListener('release', () => {
        wakeLock = null;
        updateDockHud();
      });
    } catch {}
  }
  updateDockHud();
}

function updateDockClock() {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');
  const clk = el('dock-clock');
  if (clk) clk.textContent = `${hh}:${mm}`;
  const sec = el('dock-sec');
  if (sec) sec.textContent = `:${ss}`;
  const dt = el('dock-date');
  if (dt) {
    const days = ['일', '월', '화', '수', '목', '금', '토'];
    const pwaTag = detectedCaps?.pwaStandalone ? '전용 앱 실행 중' : 'Safari 거치대 모드';
    dt.textContent = `${now.getFullYear()}.${String(now.getMonth() + 1).padStart(2, '0')}.${String(now.getDate()).padStart(2, '0')} (${days[now.getDay()]}) · ${pwaTag}`;
  }
  // Gentle 60-second anti-burn-in pixel shift (max ±6px)
  driftTick += 1;
  if (driftTick % 60 === 0) {
    const inner = el('dock-inner');
    if (inner) {
      const dx = ((driftTick / 60) % 5 - 2) * 3;
      const dy = (((driftTick / 60) * 2) % 5 - 2) * 3;
      inner.style.transform = `translate(${dx}px, ${dy}px)`;
    }
  }
}

function barClass(pct) {
  return pct >= 80 ? 'crit' : pct >= 65 ? 'warn' : '';
}

function friendlyName(id) {
  return ({
    'Oui-MacStudio': 'Mac Studio',
    'DESKTOP-EEMFO3L': 'EEM PC',
    'DESKTOP-1QGT8D6': '1Q PC',
  })[id] || id;
}

function renderDockFleet(state) {
  const grid = el('dock-fleet-grid');
  if (!grid || !state) return;
  const hosts = state.fleet?.hosts || [];
  const ipads = state.fleet?.ipads || [];
  const cards = [];
  for (const h of hosts) {
    const cls = h.pressure_state === 'PROTECTED_HOLD' ? 'hold' : '';
    const chipCls = h.pressure_state === 'OPTIMAL' ? 'ok' : h.pressure_state === 'BUSY' ? 'busy' : h.pressure_state === 'PROTECTED_HOLD' ? 'hold' : 'off';
    const stateKo = {OPTIMAL: '여유(최적)', BUSY: '바쁨', PROTECTED_HOLD: '과부하 보호', OFFLINE: '오프라인'}[h.pressure_state] || h.pressure_state;
    const vramPct = h.gpu_total_mib ? Math.round((h.gpu_used_mib / h.gpu_total_mib) * 100) : null;
    const roleTag = h.stateless_only ? (h.worker_ready ? ' · 무저장 풀연산' : ' · 무저장') : '';
    const gpuHtml = vramPct !== null
      ? `<div class="meter"><div class="meter-label"><span>GPU · ${esc(h.gpu_name || 'GPU')}</span><span>${h.gpu_used_mib}/${h.gpu_total_mib}MiB (${vramPct}%)</span></div><div class="meter-track"><div class="meter-fill gpu" style="width:${Math.min(100, vramPct)}%"></div></div></div>`
      : `<div class="meter"><div class="meter-label"><span>GPU</span><span>${esc(h.gpu_name || '통합 GPU')}</span></div></div>`;
    cards.push(`
      <article class="dev-card ${cls}">
        <div class="dev-head">
          <div><div class="dev-name">${esc(friendlyName(h.device_id))}${roleTag}</div><div class="dev-sub">${esc(h.device_id)} · ${h.age_sec}초 전</div></div>
          <span class="dev-chip ${chipCls}">${esc(stateKo)} · ${h.headroom_score}점</span>
        </div>
        <div class="meter"><div class="meter-label"><span>CPU 사용률</span><span>${h.cpu_pct}%</span></div><div class="meter-track"><div class="meter-fill ${barClass(h.cpu_pct)}" style="width:${Math.min(100, h.cpu_pct)}%"></div></div></div>
        <div class="meter"><div class="meter-label"><span>RAM 사용률</span><span>${h.ram_used_pct}% (여유 ${h.ram_free_gb}/${h.ram_total_gb}GB)</span></div><div class="meter-track"><div class="meter-fill ${barClass(h.ram_used_pct)}" style="width:${Math.min(100, h.ram_used_pct)}%"></div></div></div>
        ${gpuHtml}
      </article>
    `);
  }
  for (const p of ipads) {
    const chipCls = p.pressure_state === 'OPTIMAL' ? 'ok' : p.pressure_state === 'BUSY' ? 'busy' : 'off';
    const stateKo = {OPTIMAL: '24h 대기(최적)', BUSY: '연산 중', CONSOLE_ONLY: '일시정지', OFFLINE: '오프라인'}[p.pressure_state] || p.pressure_state;
    const avgMs = state.sharing?.avg_webgpu_ms !== null && state.sharing?.avg_webgpu_ms !== undefined ? ` · 평균 ${state.sharing.avg_webgpu_ms}ms` : '';
    cards.push(`
      <article class="dev-card ipad">
        <div class="dev-head">
          <div><div class="dev-name">${esc(p.device_id)} (이 기기)</div><div class="dev-sub">iPadOS · ${p.age_sec}초 전</div></div>
          <span class="dev-chip ${chipCls}">${esc(stateKo)} · ${p.headroom_score}점</span>
        </div>
        <div class="meter"><div class="meter-label"><span>Apple M1 WebGPU</span><span>${p.webgpu_f16 ? 'FP16 활성' : '활성'} · 버퍼 ${p.webgpu_max_buffer_gib} GiB</span></div><div class="meter-track"><div class="meter-fill gpu" style="width:${p.active_jobs ? 85 : 22}%"></div></div></div>
        <div class="meter"><div class="meter-label"><span>공유 연산 처리</span><span>24h ${state.sharing?.jobs_24h ?? 0}건 / 누적 ${state.sharing?.webgpu_jobs ?? 0}건${avgMs}</span></div><div class="meter-track"><div class="meter-fill" style="width:${Math.min(100, (state.sharing?.succeeded_jobs || 0) * 12)}%"></div></div></div>
      </article>
    `);
  }
  grid.innerHTML = cards.join('') || '<article class="dev-card"><div class="dev-name">연결된 기기 데이터 수신 대기 중…</div></article>';

  const sh = state.sharing;
  if (sh) {
    const mp = el('dock-m-pool');
    if (mp) mp.textContent = `연결 기기: ${sh.pool.online_devices}/${sh.pool.total_devices}대${sh.pool.protected_hosts ? ` (보호 ${sh.pool.protected_hosts}대)` : ''}`;
    const mr = el('dock-m-ram');
    if (mr) mr.textContent = `통합 RAM: 여유 ${sh.pool.free_ram_gb} / ${sh.pool.total_ram_gb}GB`;
    const mj = el('dock-m-jobs');
    if (mj) mj.textContent = `공유 처리: 24h ${sh.jobs_24h}건 · 누적 ${sh.succeeded_jobs}건`;
    const rt = el('dock-routing');
    if (rt && sh.routing) {
      rt.innerHTML = `
        <span><strong>실시간 자동 배분</strong></span>
        <span>GPU 풀연산 → <strong>${esc(friendlyName(sh.routing.gpu_compute || '대기'))}</strong></span>
        <span>RAG 랭킹 → <strong>${esc(friendlyName(sh.routing.rag_rerank || '대기'))}</strong></span>
        <span>음성인식 → <strong>${esc(friendlyName(sh.routing.whisper_stt || '대기'))}</strong></span>
        <span>대형 LLM → <strong>${esc(friendlyName(sh.routing.llm_inference || '대기'))}</strong></span>
        <span>CPU 작업 → <strong>${esc(friendlyName(sh.routing.cpu_batch || '대기'))}</strong></span>
      `;
    }
  }
  const feed = el('dock-feed');
  if (feed) {
    const merged = [
      ...(state.jobs || []).map(j => ({...j, _node: 'iPad M1'})),
      ...(state.fleet_jobs || []).map(j => ({...j, _node: friendlyName(j.target_device_id)})),
    ].sort((a, b) => (b.created_at || 0) - (a.created_at || 0)).slice(0, 5);
    feed.innerHTML = merged.length ? merged.map(j => {
      const m = j.metrics || {};
      const tm = j.created_at ? new Date(j.created_at * 1000).toTimeString().slice(0, 5) : '--:--';
      const detail = j.state === 'SUCCEEDED'
        ? `${j._node} · ${m.backend || 'ok'} · ${m.elapsed_ms ?? '-'}ms${m.gflops ? ' · ' + m.gflops + ' GFLOPS' : ''}`
        : `${j._node} · ${j.state}`;
      return `<li><span>${esc(tm)} · <strong>${esc(j.kind)}</strong></span><span>${esc(detail)}</span></li>`;
    }).join('') : '<li><span>아직 공유 실행 이력이 없습니다.</span></li>';
  }
  const tip = el('dock-pwa-tip');
  if (tip && detectedCaps?.pwaStandalone) {
    tip.textContent = 'RIAN Fleet 전용 앱 실행 중 · 충전기 연결 + 자동 잠금 ‘안 함’ + 밝기 최저 권장';
  }
}

function updateDockHud(statusText = null, pillClass = null) {
  const ov = el('ipad-dock-overlay');
  if (ov) ov.hidden = !dockMode;
  const pill = el('dock-status-pill');
  if (pill) {
    if (statusText) {
      pill.textContent = statusText;
      pill.className = 'dock-pill ' + (pillClass || '');
    } else if (busyJob) {
      pill.textContent = '⚡ M1 WebGPU 공유 연산 실행 중';
      pill.className = 'dock-pill busy';
    } else if (nodeId && computeMode === 'compute_foreground') {
      pill.textContent = '● 4대 자원 공유 활성 · M1 WebGPU 대기';
      pill.className = 'dock-pill';
    } else {
      pill.textContent = '○ 콘솔 대기 모드 (노드 등록 필요)';
      pill.className = 'dock-pill off';
    }
  }
  const mw = el('dock-m-wakelock');
  if (mw) mw.textContent = wakeLock ? '화면 유지: Wake Lock ON' : '화면 유지: 자동잠금 ‘안 함’ 권장';
}

async function setDockMode(on) {
  dockMode = Boolean(on);
  try { localStorage.setItem(STORAGE_DOCK, dockMode ? '1' : '0'); } catch {}
  if (dockMode) {
    computeMode = 'compute_foreground';
    try { localStorage.setItem(STORAGE_COMPUTE, 'compute_foreground'); } catch {}
    if (!nodeId) {
      try { await registerThisIpad(); } catch {}
    }
    await toggleWakeLock(true);
    if (nodeId) heartbeatOnce();
  }
  updateDockClock();
  updateDockHud();
}

function renderCaps(cap, node = null) {
  const box = el('ipad-caps');
  if (!box || !cap) return;
  const mb = cap.webgpuMaxBufferBytes ? `${Math.round(cap.webgpuMaxBufferBytes / (1024 * 1024))} MB` : '미지원';
  const mem = node?.capabilities?.memoryProfile;
  box.innerHTML = `
    <div class="stat"><span>기기 판별</span><strong>${cap.isIpad ? 'iPad (iPadOS)' : esc(cap.platform)}</strong></div>
    <div class="stat"><span>GPU / WebGPU</span><strong>${cap.webgpuAvailable ? 'WebGPU 활성' : 'WebGPU 미확인'} ${cap.webgpuF16 ? '(FP16 지원)' : ''}</strong></div>
    <div class="stat"><span>GPU 렌더러</span><strong>${esc(cap.gpuRenderer || cap.gpuVendor || '확인 중')}</strong></div>
    <div class="stat"><span>WebGPU 최대 버퍼</span><strong>${mb}</strong></div>
    <div class="stat"><span>Face ID / Touch ID</span><strong>${cap.passkeyAvailable ? '사용 가능' : '미확인'}</strong></div>
    <div class="stat"><span>화면·터치</span><strong>${esc(cap.screen)} (${cap.maxTouchPoints}점)</strong></div>
    <div class="stat"><span>권장 로컬 모델</span><strong>${esc(mem ? mem.recommendedLocalModels.join(', ') : '등록 후 자동 산출')}</strong></div>
    <div class="stat"><span>OS 한계 고지</span><strong>백그라운드 데몬·셸 실행 불가 (포그라운드 전용)</strong></div>
  `;
}

function renderState(state) {
  const nodesBox = el('ipad-nodes-list');
  if (nodesBox) {
    nodesBox.innerHTML = (state.nodes || []).length ? state.nodes.map(n => `
      <article class="card">
        <div class="row"><strong>${esc(n.label)}</strong><span class="badge ${n.online ? 'on' : 'off'}">${esc(n.status)}</span></div>
        <p class="muted">WebGPU: ${n.capabilities.webgpuAvailable ? '지원' : '미지원'} · FP16: ${n.capabilities.webgpuF16 ? '예' : '아니오'} · 메모리 등급: ${esc(n.capabilities.memoryProfile?.tier || '-')}</p>
        <p class="muted">권장 로컬 모델: ${esc((n.capabilities.memoryProfile?.recommendedLocalModels || []).join(', '))}</p>
      </article>
    `).join('') : '<p class="muted">아직 등록된 iPad 노드가 없습니다. 상단의 [이 iPad M1 등록]을 누르세요.</p>';
  }
  const pcsBox = el('ipad-pcs-list');
  if (pcsBox) {
    const hosts = state.fleet?.hosts || [];
    if (hosts.length) {
      pcsBox.innerHTML = hosts.map(h => {
        const badgeCls = h.pressure_state === 'OPTIMAL' ? 'on' : 'off';
        const stateKo = {OPTIMAL: '여유(최적)', BUSY: '바쁨', PROTECTED_HOLD: '과부하 보호 중', OFFLINE: '오프라인'}[h.pressure_state] || h.pressure_state;
        const gpu = h.gpu_total_mib ? ` · GPU ${h.gpu_used_mib}/${h.gpu_total_mib}MiB` : '';
        return `
          <article class="card">
            <div class="row"><strong>${esc(h.device_id)}</strong><span class="badge ${badgeCls}">${esc(stateKo)} · 여유 ${h.headroom_score}점</span></div>
            <p class="muted">CPU ${h.cpu_pct}% · RAM ${h.ram_used_pct}% (여유 ${h.ram_free_gb}/${h.ram_total_gb}GB${gpu})</p>
            <p class="muted">역할: ${esc((h.capabilities || []).join(', ') || '기본')}</p>
          </article>`;
      }).join('');
    } else {
      pcsBox.innerHTML = (state.devices || []).length ? state.devices.map(d => `
        <article class="card">
          <div class="row"><strong>${esc(d.device)}</strong><span class="badge ${d.online ? 'on' : 'off'}">${d.online ? '온라인' : '오프라인'}</span></div>
          <p class="muted">허용 작업: ${esc((d.allowed_kinds || []).join(', ') || '기본')}</p>
        </article>
      `).join('') : '<p class="muted">실시간 PC 자원 보고를 대기 중입니다.</p>';
    }
  }
  const jobsBox = el('ipad-jobs-list');
  if (jobsBox) {
    const jobs = state.jobs || [];
    dockCompletedCount = jobs.filter(j => j.state === 'SUCCEEDED').length;
    const latest = jobs.find(j => j.state === 'SUCCEEDED');
    if (latest) {
      const m = latest.metrics || {};
      dockLastSummary = `${latest.kind} (${m.backend || 'ok'} ${m.elapsed_ms ?? '-'}ms${m.gflops ? ' · ' + m.gflops + ' GFLOPS' : ''})`;
      if (latest.kind === 'ui.review_card' && latest.payload) {
        const dt = el('dock-card-title');
        const db = el('dock-card-body');
        if (dt) dt.textContent = String(latest.payload.title || '영민이 작업 요약');
        if (db) db.textContent = String(latest.payload.summary || '');
      }
    }
    jobsBox.innerHTML = jobs.length ? jobs.map(j => `
      <li><strong>${esc(j.kind)}</strong> · ${esc(j.state)} ${j.metrics ? `(${esc(j.metrics.backend)} · ${esc(j.metrics.elapsed_ms)}ms${j.metrics.gflops ? ' · ' + j.metrics.gflops + ' GFLOPS' : ''})` : ''}</li>
    `).join('') : '<li class="muted">최근 iPad 연산 이력이 없습니다.</li>';
  }
  renderDockFleet(state);
  updateDockHud();
}

async function refreshState() {
  try {
    const state = await api('state');
    renderState(state);
    const mine = state.nodes?.find(n => n.node_id === nodeId);
    if (detectedCaps) renderCaps(detectedCaps, mine);
  } catch (e) {
    if (e.message !== 'OWNER_LOGIN_REQUIRED') setNotice(e.message, true);
  }
}

async function registerThisIpad() {
  const caps = await probeHardware();
  const labelInput = el('ipad-label');
  const label = (labelInput?.value || '').trim() || (caps.isIpad ? 'iPad M1' : 'RIAN Tablet Node');
  try { localStorage.setItem(STORAGE_LABEL, label); } catch {}
  const node = await api('register', {node_id: nodeId || undefined, label, mode: computeMode, capabilities: caps});
  nodeId = node.node_id;
  try { localStorage.setItem(STORAGE_NODE_ID, nodeId); } catch {}
  if (node.dock_token) {
    dockToken = node.dock_token;
    try { localStorage.setItem(STORAGE_DOCK_TOKEN, dockToken); } catch {}
  }
  renderCaps(caps, node);
  setNotice(`등록 완료: ${node.label} (${node.status})`);
  await refreshState();
}

async function heartbeatOnce() {
  if (!nodeId || busyJob) return;
  try {
    const reply = await api('heartbeat', {node_id: nodeId, mode: computeMode});
    if (reply.job) {
      busyJob = true;
      setNotice(`M1 포그라운드 작업 실행 중: ${reply.job.kind}`);
      updateDockHud(`⚡ 실행 중: ${reply.job.kind}`, 'busy');
      try {
        const out = await executeJob(reply.job);
        const outcome = out.result?.ok === false ? 'FAILED' : 'SUCCEEDED';
        await api(`jobs/${reply.job.job_id}/complete`, {outcome, result: out.result, metrics: out.metrics, error: out.result?.error || null});
        if (outcome === 'SUCCEEDED') {
          dockCompletedCount += 1;
          dockLastSummary = `${reply.job.kind} (${out.metrics?.backend || 'ok'} ${out.metrics?.elapsed_ms ?? '-'}ms${out.metrics?.gflops ? ' · ' + out.metrics.gflops + ' GFLOPS' : ''})`;
          if (reply.job.kind !== 'ui.review_card') {
            const dt = el('dock-card-title');
            const db = el('dock-card-body');
            if (dt) dt.textContent = `영민이 M1 GPU 연산 완료 (${reply.job.kind})`;
            if (db) db.textContent = `백엔드: ${out.metrics?.backend || 'webgpu'} · 소요: ${out.metrics?.elapsed_ms ?? '-'}ms${out.metrics?.gflops ? ' · ' + out.metrics.gflops + ' GFLOPS' : ''}`;
          }
        }
        setNotice(`완료 (${reply.job.kind}): ${out.metrics?.backend || ''} ${out.metrics?.elapsed_ms ?? ''}ms`);
      } catch (err) {
        await api(`jobs/${reply.job.job_id}/complete`, {outcome: 'FAILED', error: String(err.message || 'EXEC_ERROR')});
        setNotice(`작업 실패: ${err.message}`, true);
      } finally {
        busyJob = false;
        updateDockHud();
        await refreshState();
      }
    }
  } catch {}
}

async function init() {
  const savedLabel = (() => { try { return localStorage.getItem(STORAGE_LABEL) || ''; } catch { return ''; } })();
  if (el('ipad-label') && savedLabel) el('ipad-label').value = savedLabel;
  const caps = await probeHardware();
  renderCaps(caps, null);
  await refreshState();

  const syncToggleBtn = () => {
    const b = el('btn-toggle-compute');
    if (b) b.textContent = computeMode === 'compute_foreground' ? '포그라운드 M1 연산 모드 ON (중지)' : '포그라운드 M1 연산 모드 켜기';
  };
  syncToggleBtn();
  if ((!nodeId || !dockToken) && dockMode && !document.hidden) {
    try { await registerThisIpad(); } catch {}
  }
  if (nodeId && !document.hidden) {
    await toggleWakeLock(computeMode === 'compute_foreground');
    heartbeatOnce();
  }
  updateDockClock();
  updateDockHud();
  if (clockTimer) clearInterval(clockTimer);
  clockTimer = setInterval(() => {
    updateDockClock();
    if (!document.hidden && (dockMode || computeMode === 'compute_foreground') && !wakeLock) {
      toggleWakeLock(true).catch(() => {});
    }
  }, 1000);

  el('btn-dock-enter')?.addEventListener('click', () => setDockMode(true).catch(e => setNotice(e.message, true)));
  el('btn-dock-exit')?.addEventListener('click', () => setDockMode(false).catch(e => setNotice(e.message, true)));
  el('btn-dock-bench')?.addEventListener('click', () => el('btn-bench')?.click());
  el('btn-dock-refresh')?.addEventListener('click', () => refreshState());

  el('btn-register')?.addEventListener('click', async () => {
    try {
      await registerThisIpad();
      await toggleWakeLock(computeMode === 'compute_foreground');
      syncToggleBtn();
    } catch (e) { setNotice(e.message, true); }
  });
  el('btn-toggle-compute')?.addEventListener('click', async () => {
    if (!nodeId) await registerThisIpad();
    computeMode = computeMode === 'compute_foreground' ? 'console_only' : 'compute_foreground';
    try { localStorage.setItem(STORAGE_COMPUTE, computeMode); } catch {}
    await toggleWakeLock(computeMode === 'compute_foreground');
    syncToggleBtn();
    await api('heartbeat', {node_id: nodeId, mode: computeMode});
    setNotice(computeMode === 'compute_foreground' ? 'M1 포그라운드 연산 대기 시작 (화면 켜짐 유지)' : '제어 콘솔 전용 모드로 전환');
    await refreshState();
  });
  el('btn-bench')?.addEventListener('click', async () => {
    try {
      setNotice('M1 WebGPU 서버 왕복 벤치마크 실행 중...');
      if (!nodeId) await registerThisIpad();
      if (computeMode !== 'compute_foreground') {
        computeMode = 'compute_foreground';
        try { localStorage.setItem(STORAGE_COMPUTE, computeMode); } catch {}
        syncToggleBtn();
      }
      await api('heartbeat', {node_id: nodeId, mode: 'compute_foreground'});
      await api('dispatch', {node_id: nodeId, kind: 'webgpu.benchmark', payload: {elements: 65536, iterations: 64}});
      await heartbeatOnce();
    } catch (e) {
      setNotice(`벤치마크 오류: ${e.message}`, true);
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (!nodeId) return;
    if (document.hidden && computeMode === 'compute_foreground') {
      // Honestly pause foreground compute when iPadOS suspends/backgrounds Safari
      api('heartbeat', {node_id: nodeId, mode: 'console_only'}).catch(() => {});
    } else if (!document.hidden && computeMode === 'compute_foreground') {
      // Automatically resume foreground compute when Safari returns to the screen
      toggleWakeLock(true).catch(() => {});
      heartbeatOnce();
    }
  });

  if (pollTimer) clearInterval(pollTimer);
  let pollStep = 0;
  pollTimer = setInterval(() => {
    if (!document.hidden && nodeId) {
      heartbeatOnce();
      pollStep += 1;
      if (pollStep % 2 === 0) refreshState();
    }
  }, 4000);
}

init();
