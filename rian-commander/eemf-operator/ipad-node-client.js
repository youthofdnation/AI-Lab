/* RIAN Commander M1 iPad Resource & Companion Client (WebGPU + WakeLock + Fleet Sync) */
const BASE = '/v2/ipad';
const STORAGE_NODE_ID = 'rian-ipad-node-id-v1';
const STORAGE_LABEL = 'rian-ipad-node-label-v1';
const STORAGE_COMPUTE = 'rian-ipad-compute-v1';

const el = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

let nodeId = '';
try { nodeId = localStorage.getItem(STORAGE_NODE_ID) || ''; } catch {}
let computeMode = 'compute_foreground';
try {
  const savedMode = localStorage.getItem(STORAGE_COMPUTE);
  if (savedMode === 'console_only' || savedMode === 'compute_foreground') computeMode = savedMode;
} catch {}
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
  const res = await fetch(BASE + '/api/' + path, {
    method: body === null ? 'GET' : 'POST',
    credentials: 'same-origin',
    headers: body === null ? {} : {'content-type': 'application/json'},
    body: body === null ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) {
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
    return;
  }
  if (navigator.wakeLock?.request && !wakeLock) {
    try {
      wakeLock = await navigator.wakeLock.request('screen');
      wakeLock.addEventListener('release', () => { wakeLock = null; });
    } catch {}
  }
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
    pcsBox.innerHTML = (state.devices || []).length ? state.devices.map(d => `
      <article class="card">
        <div class="row"><strong>${esc(d.device)}</strong><span class="badge ${d.online ? 'on' : 'off'}">${d.online ? '온라인' : '오프라인'}</span></div>
        <p class="muted">허용 작업: ${esc((d.allowed_kinds || []).join(', ') || '기본')}</p>
      </article>
    `).join('') : '<p class="muted">연결된 PC 장치 정보를 불러오지 못했습니다.</p>';
  }
  const jobsBox = el('ipad-jobs-list');
  if (jobsBox) {
    jobsBox.innerHTML = (state.jobs || []).length ? state.jobs.map(j => `
      <li><strong>${esc(j.kind)}</strong> · ${esc(j.state)} ${j.metrics ? `(${esc(j.metrics.backend)} · ${esc(j.metrics.elapsed_ms)}ms${j.metrics.gflops ? ' · ' + j.metrics.gflops + ' GFLOPS' : ''})` : ''}</li>
    `).join('') : '<li class="muted">최근 iPad 연산 이력이 없습니다.</li>';
  }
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
      try {
        const out = await executeJob(reply.job);
        const outcome = out.result?.ok === false ? 'FAILED' : 'SUCCEEDED';
        await api(`jobs/${reply.job.job_id}/complete`, {outcome, result: out.result, metrics: out.metrics, error: out.result?.error || null});
        setNotice(`완료 (${reply.job.kind}): ${out.metrics?.backend || ''} ${out.metrics?.elapsed_ms ?? ''}ms`);
      } catch (err) {
        await api(`jobs/${reply.job.job_id}/complete`, {outcome: 'FAILED', error: String(err.message || 'EXEC_ERROR')});
        setNotice(`작업 실패: ${err.message}`, true);
      } finally {
        busyJob = false;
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
  if (nodeId && !document.hidden) {
    await toggleWakeLock(computeMode === 'compute_foreground');
    heartbeatOnce();
  }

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
  pollTimer = setInterval(() => {
    if (!document.hidden && nodeId) heartbeatOnce();
  }, 4000);
}

init();
