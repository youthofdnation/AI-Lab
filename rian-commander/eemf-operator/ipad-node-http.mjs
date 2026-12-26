/**
 * HTTP surface & PWA UI for RIAN Commander M1 iPad Companion & Foreground Compute Node.
 *
 *  GET  /v2/ipad                       - Touch-first iPad PWA UI (owner session checked in API)
 *  GET  /v2/ipad/manifest.json         - Standalone Apple/Web PWA manifest
 *  GET  /v2/ipad/app.js                - Client script (WebGPU + WakeLock + Fleet sync)
 *  GET  /v2/ipad/api/state             - Owner nodes, online PCs, recent iPad jobs
 *  POST /v2/ipad/api/register          - Register/update this iPad M1 node
 *  POST /v2/ipad/api/heartbeat         - Heartbeat + claim next queued foreground job
 *  POST /v2/ipad/api/dispatch          - Queue a bounded foreground job
 *  POST /v2/ipad/api/jobs/<id>/complete - Report compute result & metrics
 *  POST /v2/ipad/api/remove            - Unregister node
 */
import {readFileSync} from 'node:fs';
import {deflateSync} from 'node:zlib';
import {OwnerCenterStore} from './owner-center-store.mjs';

const CLIENT_JS = readFileSync(new URL('./ipad-node-client.js', import.meta.url));

function makeAppIconPng(size) {
  // Pure stdlib RGBA PNG generator for crisp iPad Home Screen PWA icon (dark glass + emerald-cyan ring + R mark)
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const cx = size / 2, cy = size / 2;
  const rOuter = size * 0.37, rInner = size * 0.29;
  for (let y = 0; y < size; y++) {
    const rowOff = y * (size * 4 + 1);
    raw[rowOff] = 0;
    for (let x = 0; x < size; x++) {
      const idx = rowOff + 1 + x * 4;
      const dx = x - cx, dy = y - cy;
      const dist = Math.hypot(dx, dy);
      // Dark navy-black background with subtle radial glow
      let r = 8 + Math.round(14 * (1 - Math.min(1, dist / (size * 0.7))));
      let g = 18 + Math.round(22 * (1 - Math.min(1, dist / (size * 0.7))));
      let b = 34 + Math.round(30 * (1 - Math.min(1, dist / (size * 0.7))));
      // Outer glowing cyan/emerald ring
      if (dist <= rOuter && dist >= rInner) {
        const t = (x + y) / (2 * size);
        r = Math.round(28 + 30 * (1 - t));
        g = Math.round(215 - 35 * t);
        b = Math.round(180 + 65 * t);
      }
      // Crisp geometric center 'R' / pulse bar mark
      const nx = (x - cx) / (size * 0.22);
      const ny = (y - cy) / (size * 0.22);
      const inStem = nx >= -0.58 && nx <= -0.26 && ny >= -0.68 && ny <= 0.68;
      const inTop = nx >= -0.58 && nx <= 0.38 && ny >= -0.68 && ny <= -0.38;
      const inMid = nx >= -0.58 && nx <= 0.35 && ny >= -0.10 && ny <= 0.18;
      const inRight = nx >= 0.16 && nx <= 0.46 && ny >= -0.68 && ny <= 0.14;
      const inLeg = ny >= 0.10 && ny <= 0.68 && Math.abs((nx - 0.02) - (ny - 0.10) * 0.78) <= 0.20;
      if (inStem || inTop || inMid || inRight || inLeg) {
        r = 236; g = 246; b = 255;
      }
      raw[idx] = r; raw[idx + 1] = g; raw[idx + 2] = b; raw[idx + 3] = 255;
    }
  }
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    crcTable[n] = c >>> 0;
  }
  const crc32 = buf => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const t = Buffer.from(type, 'ascii');
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);
    const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
    return Buffer.concat([len, t, data, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const ICON_180_PNG = makeAppIconPng(180);
const ICON_512_PNG = makeAppIconPng(512);
const JSON_HEADERS = {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff'};
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const json = (data, status = 200) => new Response(JSON.stringify(data), {status, headers: JSON_HEADERS});

function cookie(request, name) {
  const h = request.headers.get('cookie') || '';
  if (h.length > 4096) return null;
  return h.split(';').map(x => x.trim()).find(x => x.startsWith(name + '='))?.slice(name.length + 1) || null;
}

async function readJson(request) {
  if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') throw Error('INVALID_BODY');
  const text = await request.text();
  if (text.length > 96000) throw Error('BODY_TOO_LARGE');
  const val = JSON.parse(text);
  if (!val || typeof val !== 'object' || Array.isArray(val)) throw Error('INVALID_BODY');
  return val;
}

const IPAD_HTML = `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="RIAN Fleet">
<link rel="apple-touch-icon" sizes="180x180" href="/v2/ipad/icon-180.png">
<link rel="icon" type="image/png" sizes="180x180" href="/v2/ipad/icon-180.png">
<link rel="manifest" href="/v2/ipad/manifest.json">
<title>RIAN Fleet · iPad M1 실시간 자원 모니터</title>
<style>
  body{margin:0;background:#0a1322;color:#ecf3ff;font:16px/1.5 -apple-system,BlinkMacSystemFont,system-ui,sans-serif;padding:env(safe-area-inset-top) 16px env(safe-area-inset-bottom)}
  main{max-width:980px;margin:16px auto;display:grid;gap:14px}
  header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;padding:16px 20px;background:#13243b;border:1px solid #2e4869;border-radius:16px}
  header h1{margin:0;font-size:1.35rem}
  nav{display:flex;gap:8px;flex-wrap:wrap}
  nav a{color:#dff0ff;text-decoration:none;background:#1f3859;padding:10px 14px;border-radius:10px;font-weight:600;min-height:24px}
  section{background:#13243b;border:1px solid #2e4869;border-radius:16px;padding:18px}
  h2{margin:0 0 12px;font-size:1.1rem;color:#93d6ff}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px}
  .stat{background:#0e1c30;border:1px solid #263d5a;border-radius:12px;padding:12px}
  .stat span{display:block;font-size:.82rem;color:#8fa8c8}
  .stat strong{display:block;margin-top:4px;font-size:.98rem;word-break:keep-all}
  .controls{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:12px}
  input{background:#0b1728;color:#fff;border:1px solid #446082;border-radius:10px;padding:11px 13px;font:inherit;min-width:180px}
  button{background:#2563eb;color:#fff;border:0;border-radius:10px;padding:12px 16px;font:inherit;font-weight:600;cursor:pointer;min-height:46px}
  button.secondary{background:#243e60}
  .card{background:#0e1c30;border:1px solid #263d5a;border-radius:12px;padding:12px;margin-bottom:8px}
  .row{display:flex;justify-content:space-between;align-items:center;gap:8px}
  .badge{padding:3px 9px;border-radius:999px;font-size:.8rem;font-weight:700}
  .badge.on{background:#124534;color:#7ff0be}
  .badge.off{background:#3b2730;color:#ffb4a2}
  .muted{color:#9ab1ce;font-size:.9rem;margin:6px 0 0}
  .notice{padding:10px 14px;border-radius:10px;font-weight:600}
  .notice:empty{display:none}
  .notice.ok{background:#12382f;color:#8ef0c0;border-left:4px solid #34d399}
  .notice.err{background:#3d2229;color:#ffb899;border-left:4px solid #f97316}
  ul{padding-left:18px;margin:8px 0 0}
  li{margin:6px 0}
  #ipad-dock-overlay{position:fixed;inset:0;z-index:999;background:#000;color:#d6e2f0;overflow-y:auto;-webkit-overflow-scrolling:touch;padding:calc(env(safe-area-inset-top) + 14px) 18px calc(env(safe-area-inset-bottom) + 16px);box-sizing:border-box}
  #ipad-dock-overlay[hidden]{display:none}
  .dock-inner{max-width:1120px;width:100%;margin:0 auto;display:grid;gap:12px;transition:transform 1.2s ease}
  .dock-top{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding:6px 4px}
  .dock-clock-wrap{text-align:left}
  .dock-clock{font-size:clamp(2.8rem,7vw,4.6rem);font-weight:750;letter-spacing:.03em;color:#eef6ff;line-height:1;margin:0;font-variant-numeric:tabular-nums}
  .dock-sec{font-size:.42em;color:#6c86a3;font-weight:600;margin-left:4px}
  .dock-date{color:#768da8;font-size:.9rem;margin:4px 0 0}
  .dock-summary-col{display:flex;flex-direction:column;align-items:flex-end;gap:8px;flex:1;min-width:260px}
  .dock-pill{display:inline-flex;align-items:center;gap:8px;padding:7px 14px;border-radius:999px;background:#0a1926;border:1px solid #1b3d54;color:#7ff0be;font-weight:700;font-size:.88rem}
  .dock-pill.busy{border-color:#2563eb;color:#93c5fd}
  .dock-pill.off{border-color:#5c2832;color:#ffb4a2}
  .dock-pool-pills{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:6px;font-size:.8rem;color:#98b0cb}
  .dock-pool-pills span{background:#0b121c;border:1px solid #1c2c3f;padding:5px 10px;border-radius:999px;font-variant-numeric:tabular-nums}
  .dock-fleet-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px}
  .dev-card{background:#080e17;border:1px solid #1b2c40;border-radius:14px;padding:13px 15px;text-align:left}
  .dev-card.hold{border-color:#7c2d12;background:#120b08}
  .dev-card.ipad{border-color:#164e63;background:#07131a}
  .dev-head{display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:8px}
  .dev-name{font-size:.98rem;font-weight:700;color:#eaf3ff}
  .dev-sub{font-size:.76rem;color:#7188a3}
  .dev-chip{padding:2px 8px;border-radius:999px;font-size:.74rem;font-weight:700;white-space:nowrap}
  .dev-chip.ok{background:#0e3a2c;color:#7ff0be}
  .dev-chip.busy{background:#3f2d0f;color:#fcd34d}
  .dev-chip.hold{background:#4c1d1b;color:#fca5a5}
  .dev-chip.off{background:#222831;color:#8e9bad}
  .meter{margin:7px 0}
  .meter-label{display:flex;justify-content:space-between;font-size:.78rem;color:#9ab0c9;margin-bottom:3px;font-variant-numeric:tabular-nums}
  .meter-track{height:7px;background:#131e2c;border-radius:999px;overflow:hidden}
  .meter-fill{height:100%;border-radius:999px;background:#34d399;transition:width .5s ease}
  .meter-fill.warn{background:#f59e0b}
  .meter-fill.crit{background:#ef4444}
  .meter-fill.gpu{background:#38bdf8}
  .dock-routing{background:#070d15;border:1px solid #182738;border-radius:12px;padding:10px 14px;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;justify-content:space-between;font-size:.82rem;color:#9eb5cf;text-align:left}
  .dock-routing strong{color:#7dd3fc}
  .dock-bottom-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px}
  .dock-card{background:#080e17;border:1px solid #1b2c40;border-radius:14px;padding:13px 16px;text-align:left}
  .dock-card h3{margin:0 0 6px;font-size:.92rem;color:#93d6ff}
  .dock-card p{margin:0;color:#c2d1e5;font-size:.86rem;white-space:pre-wrap;word-break:break-word}
  .dock-feed{list-style:none;padding:0;margin:0;display:grid;gap:5px;font-size:.82rem;color:#a8bdd4}
  .dock-feed li{display:flex;justify-content:space-between;gap:8px;border-bottom:1px solid #121d2b;padding-bottom:4px}
  .dock-feed li:last-child{border-bottom:0;padding-bottom:0}
  .dock-actions{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;padding-top:2px}
  .dock-actions button{background:#102032;border:1px solid #253f5c;color:#cfe0f5;padding:9px 14px;min-height:40px;font-size:.85rem}
  .dock-tip{font-size:.76rem;color:#5b718a;margin:0;text-align:center}
</style>
</head>
<body>
<div id="ipad-dock-overlay" hidden>
  <div class="dock-inner" id="dock-inner">
    <div class="dock-top">
      <div class="dock-clock-wrap">
        <p class="dock-clock"><span id="dock-clock">--:--</span><span id="dock-sec" class="dock-sec">:00</span></p>
        <p id="dock-date" class="dock-date">RIAN 4대 통합 자원 모니터 · 24h 거치대 앱</p>
      </div>
      <div class="dock-summary-col">
        <div id="dock-status-pill" class="dock-pill">● M1 WebGPU 24h 대기 준비 중</div>
        <div class="dock-pool-pills">
          <span id="dock-m-pool">연결 기기: 확인 중</span>
          <span id="dock-m-ram">통합 RAM: 확인 중</span>
          <span id="dock-m-jobs">공유 처리: 0건</span>
          <span id="dock-m-wakelock">화면 유지: 확인 중</span>
        </div>
      </div>
    </div>

    <div id="dock-fleet-grid" class="dock-fleet-grid"></div>

    <div id="dock-routing" class="dock-routing">
      <span>실시간 자동 배분 계산 중…</span>
    </div>

    <div class="dock-bottom-grid">
      <div class="dock-card">
        <h3 id="dock-card-title">영민이 실시간 작업 현황</h3>
        <p id="dock-card-body">영민이(Mac Studio)나 EEM/1Q에서 분산 연산·요약이 들어오면 이곳에 실시간 표시됩니다.</p>
      </div>
      <div class="dock-card">
        <h3>최근 실제 자원 공유 이력</h3>
        <ul id="dock-feed" class="dock-feed"><li><span>실시간 공유 기록 불러오는 중…</span></li></ul>
      </div>
    </div>

    <div class="dock-actions">
      <button id="btn-dock-bench" type="button">M1 GPU 테스트 1회</button>
      <button id="btn-dock-refresh" type="button">지금 새로고침</button>
      <button id="btn-dock-exit" type="button">상세 설정 열기</button>
    </div>
    <p id="dock-pwa-tip" class="dock-tip">앱 설치: Safari 공유(□↑) → ‘홈 화면에 추가’ → 주소창 없는 전용 RIAN Fleet 앱으로 24h 거치 실행</p>
  </div>
</div>
<main>
  <header>
    <div>
      <h1>RIAN Commander · iPad M1 자원 노드</h1>
      <p class="muted">제어 콘솔 · Face ID/Touch ID 승인 · 포그라운드 M1 WebGPU 연산</p>
    </div>
    <nav>
      <a href="/v2/rooms">AI 협업방</a>
      <a href="/v2/permissions">권한 관리센터</a>
    </nav>
  </header>

  <div id="ipad-notice" class="notice" role="status" aria-live="polite"></div>
  <section id="ipad-review-card" hidden></section>

  <section>
    <h2>1. 이 iPad M1 자동 진단 및 Fleet 등록</h2>
    <div id="ipad-caps" class="grid"></div>
    <div class="controls">
      <input id="ipad-label" type="text" placeholder="기기 이름 (예: 내 iPad M1)" value="iPad M1">
      <button id="btn-register" type="button">이 iPad M1 자동 진단 및 등록</button>
      <button id="btn-dock-enter" type="button">충전 거치대(24h) 모드</button>
      <button id="btn-toggle-compute" class="secondary" type="button">포그라운드 M1 연산 모드 켜기</button>
      <button id="btn-bench" class="secondary" type="button">M1 WebGPU 벤치마크</button>
    </div>
    <p class="muted">Safari 공유 버튼 → ‘홈 화면에 추가’를 선택하면 전체 화면 전용 앱처럼 사용할 수 있습니다.</p>
  </section>

  <section>
    <h2>2. 등록된 iPad 노드 & 연결된 원격 PC (EEM · 1Q · Mac Studio)</h2>
    <div class="grid">
      <div><h3>iPad / 태블릿 노드</h3><div id="ipad-nodes-list"></div></div>
      <div><h3>원격 PC Fleet</h3><div id="ipad-pcs-list"></div></div>
    </div>
  </section>

  <section>
    <h2>3. 최근 M1 포그라운드 연산 이력</h2>
    <ul id="ipad-jobs-list"></ul>
  </section>

  <section>
    <h2>4. Tailscale · Mac Studio Sidecar 연동 안내</h2>
    <ul>
      <li><strong>원격 PC 직접 연결:</strong> iPad App Store에서 <code>Tailscale</code> 설치 후 동일 계정 로그인 → EEM(<code>DESKTOP-EEMFO3L</code>), 1Q(<code>DESKTOP-1QGT8D6</code>), Mac Studio(<code>jarvis-mac-controller</code>)와 사설망 연결.</li>
      <li><strong>Mac Studio 보조 화면:</strong> 동일 Apple ID로 로그인된 Mac Studio에서 <em>시스템 설정 → 디스플레이 → iPad 추가(Sidecar)</em> 선택 시 지연 없는 유·무선 듀얼 모니터로 즉시 활용.</li>
      <li><strong>Face ID / Touch ID 패스키:</strong> 상단 <em>권한 관리센터</em>에서 이 iPad를 패스키로 등록하면 원격 승인 단말로 사용 가능 (단, EEM PC 전용 BitLocker 진단은 EEM Windows Hello 유지).</li>
    </ul>
  </section>
</main>
<script src="/v2/ipad/app.js" defer></script>
</body>
</html>`;

export function createIpadNodeHandler({store, directory, queue = null, ipadNodes, approvers = [], publicOrigin, clock = () => Date.now()}) {
  const rpID = new URL(publicOrigin).hostname;
  const auth = new OwnerCenterStore({store, clock, rpID});
  const sameOrigin = req => req.headers.get('origin') === publicOrigin ||
    (req.headers.get('origin') === 'null' && req.headers.get('sec-fetch-site') === 'same-origin');
  const singleTenantOwner = tenantId => {
    const matches = (approvers || []).filter(a => a && a.tenantId === tenantId);
    return matches.length === 1 ? matches[0].ownerId : null;
  };

  return async function handle(request) {
    const url = new URL(request.url), path = url.pathname, method = request.method.toUpperCase();
    if (method === 'GET' && (path === '/v2/ipad' || path === '/v2/ipad/')) {
      return new Response(IPAD_HTML, {
        status: 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        },
      });
    }
    if (method === 'GET' && (path === '/v2/ipad/icon-180.png' || path === '/v2/ipad/icon-512.png')) {
      return new Response(path.endsWith('512.png') ? ICON_512_PNG : ICON_180_PNG, {
        status: 200,
        headers: {'content-type': 'image/png', 'cache-control': 'public, max-age=86400', 'x-content-type-options': 'nosniff'},
      });
    }
    if (method === 'GET' && path === '/v2/ipad/manifest.json') {
      return json({
        name: 'RIAN Fleet · 실시간 자원 모니터',
        short_name: 'RIAN Fleet',
        start_url: '/v2/ipad',
        scope: '/v2/',
        display: 'standalone',
        orientation: 'any',
        background_color: '#000000',
        theme_color: '#000000',
        icons: [
          {src: '/v2/ipad/icon-180.png', sizes: '180x180', type: 'image/png', purpose: 'any'},
          {src: '/v2/ipad/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any maskable'},
        ],
      });
    }
    if (method === 'GET' && path === '/v2/ipad/app.js') {
      return new Response(CLIENT_JS, {
        status: 200,
        headers: {'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff'},
      });
    }

    let s = auth.session(cookie(request, '__Host-rian_owner'));
    let viaBearer = false;
    let offloadAgentOnly = false;
    let actorDeviceId = null;
    let dockNodeId = null;
    if (!s) {
      const authHeader = request.headers.get('authorization');
      if (authHeader && directory) {
        try {
          const actor = directory.authenticate(authHeader);
          if (actor.kind === 'owner') {
            directory.assertOwner(actor);
            s = {tenant: actor.tenantId, owner: actor.id};
            viaBearer = true;
          } else if (actor.kind === 'agent' && /^youngmin-ipad-offload(?:-[a-z0-9_-]{1,32})?$/.test(actor.id)) {
            const ownerId = singleTenantOwner(actor.tenantId);
            if (ownerId) {
              directory.ownerFromVerifiedSession(actor.tenantId, ownerId);
              s = {tenant: actor.tenantId, owner: ownerId};
              viaBearer = true;
              offloadAgentOnly = true;
              actorDeviceId = actor.deviceId || null;
            }
          }
        } catch {}
      }
    }
    if (!s) {
      const dockTok = request.headers.get('x-rian-dock-token');
      const dockAuth = dockTok ? ipadNodes.authenticateDockToken(dockTok) : null;
      if (dockAuth) {
        s = {tenant: dockAuth.tenant, owner: dockAuth.owner};
        dockNodeId = dockAuth.nodeId;
      }
    }
    if (!s) return json({error: 'OWNER_LOGIN_REQUIRED'}, 401);

    try {
      if (method === 'GET' && path === '/v2/ipad/api/state') {
        const fleet = ipadNodes.listFleetHealth({tenant: s.tenant, owner: s.owner});
        const sharing = ipadNodes.getSharingSummary({tenant: s.tenant, owner: s.owner});
        const fleetJobs = ipadNodes.listFleetJobs({tenant: s.tenant, owner: s.owner, limit: 15});
        if (dockNodeId) {
          const ownNodes = ipadNodes.listNodes({tenant: s.tenant, owner: s.owner}).filter(n => n.node_id === dockNodeId);
          const ownJobs = ipadNodes.listJobs({tenant: s.tenant, owner: s.owner, limit: 20}).filter(j => j.node_id === dockNodeId);
          return json({owner: s.owner, tenant: s.tenant, nodes: ownNodes, jobs: ownJobs, fleet_jobs: fleetJobs, devices: [], fleet, sharing, dock_scoped: true});
        }
        const actor = directory.ownerFromVerifiedSession(s.tenant, s.owner);
        const devices = queue ? queue.devices(actor) : [];
        return json({
          owner: s.owner,
          tenant: s.tenant,
          nodes: ipadNodes.listNodes({tenant: s.tenant, owner: s.owner}),
          jobs: ipadNodes.listJobs({tenant: s.tenant, owner: s.owner, limit: 20}),
          fleet_jobs: fleetJobs,
          devices,
          fleet,
          sharing,
        });
      }
      if (method === 'GET' && path === '/v2/ipad/api/fleet/status') {
        return json(ipadNodes.listFleetHealth({tenant: s.tenant, owner: s.owner}));
      }
      if (method === 'GET') {
        if (dockNodeId) return json({error: 'ACCESS_DENIED'}, 403);
        const jm = /^\/v2\/ipad\/api\/jobs\/([0-9a-f-]{36})$/.exec(path);
        if (jm && UUID_RE.test(jm[1])) {
          return json(ipadNodes.getJob({tenant: s.tenant, owner: s.owner, jobId: jm[1]}));
        }
        const fjm = /^\/v2\/ipad\/api\/fleet\/jobs\/([0-9a-f-]{36})$/.exec(path);
        if (fjm && UUID_RE.test(fjm[1])) {
          return json(ipadNodes.getFleetJob({tenant: s.tenant, owner: s.owner, jobId: fjm[1]}));
        }
      }
      if (method === 'POST' && path.startsWith('/v2/ipad/api/')) {
        if (!viaBearer && !sameOrigin(request)) return json({error: 'CROSS_ORIGIN_BLOCKED'}, 403);
        const isFleetJobComplete = /^\/v2\/ipad\/api\/fleet\/jobs\/([0-9a-f-]{36})\/complete$/.exec(path);
        const agentAllowedPost = new Set([
          '/v2/ipad/api/dispatch',
          '/v2/ipad/api/fleet/telemetry',
          '/v2/ipad/api/fleet/recommend',
          '/v2/ipad/api/fleet/jobs/dispatch',
          '/v2/ipad/api/fleet/worker/poll',
        ]);
        if (offloadAgentOnly && !agentAllowedPost.has(path) && !isFleetJobComplete) return json({error: 'ACCESS_DENIED'}, 403);
        const body = await readJson(request);
        if (path === '/v2/ipad/api/fleet/telemetry') {
          if (dockNodeId) return json({error: 'ACCESS_DENIED'}, 403);
          return json(ipadNodes.reportHostTelemetry({
            tenant: s.tenant,
            owner: s.owner,
            deviceId: body.device_id,
            metrics: body.metrics || body,
          }));
        }
        if (path === '/v2/ipad/api/fleet/recommend') {
          return json(ipadNodes.recommendPlacement({
            tenant: s.tenant,
            owner: s.owner,
            taskKind: body.task_kind || 'rag_rerank',
            ramNeedGb: body.ram_need_gb ?? 0.2,
            vramNeedMib: body.vram_need_mib ?? 0,
            excludeDeviceId: body.exclude_device_id || null,
            requireWorker: Boolean(body.require_worker),
          }));
        }
        if (path === '/v2/ipad/api/fleet/jobs/dispatch') {
          if (dockNodeId) return json({error: 'ACCESS_DENIED'}, 403);
          return json(ipadNodes.dispatchFleetJob({
            tenant: s.tenant,
            owner: s.owner,
            targetDeviceId: body.target_device_id || null,
            sourceDeviceId: body.source_device_id || actorDeviceId || null,
            kind: body.kind,
            payload: body.payload || {},
          }));
        }
        if (path === '/v2/ipad/api/fleet/worker/poll') {
          if (dockNodeId) return json({error: 'ACCESS_DENIED'}, 403);
          const reqDev = String(body.device_id || actorDeviceId || '');
          if (offloadAgentOnly && actorDeviceId && reqDev !== actorDeviceId) {
            return json({error: 'ACCESS_DENIED'}, 403);
          }
          return json(ipadNodes.pollFleetWorker({
            tenant: s.tenant,
            owner: s.owner,
            deviceId: reqDev,
            metrics: body.metrics || null,
          }));
        }
        if (isFleetJobComplete && UUID_RE.test(isFleetJobComplete[1])) {
          if (dockNodeId) return json({error: 'ACCESS_DENIED'}, 403);
          return json(ipadNodes.completeFleetJob({
            tenant: s.tenant,
            owner: s.owner,
            jobId: isFleetJobComplete[1],
            deviceId: offloadAgentOnly ? actorDeviceId : null,
            outcome: body.outcome,
            result: body.result ?? null,
            metrics: body.metrics ?? null,
            error: body.error ?? null,
          }));
        }
        if (dockNodeId) {
          const isComplete = /^\/v2\/ipad\/api\/jobs\/([0-9a-f-]{36})\/complete$/.exec(path);
          if (path === '/v2/ipad/api/heartbeat') {
            if (body.node_id !== dockNodeId) return json({error: 'ACCESS_DENIED'}, 403);
          } else if (path === '/v2/ipad/api/dispatch') {
            if (body.node_id !== dockNodeId || body.kind !== 'webgpu.benchmark') return json({error: 'ACCESS_DENIED'}, 403);
          } else if (isComplete && UUID_RE.test(isComplete[1])) {
            const existing = ipadNodes.getJob({tenant: s.tenant, owner: s.owner, jobId: isComplete[1]});
            if (existing.node_id !== dockNodeId) return json({error: 'ACCESS_DENIED'}, 403);
          } else {
            return json({error: 'ACCESS_DENIED'}, 403);
          }
        }
        if (path === '/v2/ipad/api/register') {
          const node = ipadNodes.registerNode({
            tenant: s.tenant,
            owner: s.owner,
            nodeId: body.node_id || null,
            label: body.label || 'iPad M1',
            mode: body.mode || 'console_only',
            capabilities: body.capabilities || {},
          });
          const issued = ipadNodes.issueDockToken({tenant: s.tenant, owner: s.owner, nodeId: node.node_id});
          return json({...node, ...issued});
        }
        if (path === '/v2/ipad/api/heartbeat') {
          return json(ipadNodes.heartbeat({
            tenant: s.tenant,
            owner: s.owner,
            nodeId: body.node_id,
            mode: body.mode || null,
            capabilities: body.capabilities || null,
          }));
        }
        if (path === '/v2/ipad/api/dispatch') {
          return json(ipadNodes.dispatchJob({
            tenant: s.tenant,
            owner: s.owner,
            nodeId: body.node_id || null,
            kind: body.kind,
            payload: body.payload || {},
            roomId: body.room_id || null,
          }));
        }
        if (path === '/v2/ipad/api/remove') {
          return json(ipadNodes.removeNode({tenant: s.tenant, owner: s.owner, nodeId: body.node_id}));
        }
        const m = /^\/v2\/ipad\/api\/jobs\/([0-9a-f-]{36})\/complete$/.exec(path);
        if (m && UUID_RE.test(m[1])) {
          return json(ipadNodes.completeJob({
            tenant: s.tenant,
            owner: s.owner,
            jobId: m[1],
            outcome: body.outcome,
            result: body.result ?? null,
            metrics: body.metrics ?? null,
            error: body.error ?? null,
          }));
        }
      }
      return json({error: 'NOT_FOUND'}, 404);
    } catch (e) {
      const code = String(e?.message || 'INVALID_REQUEST');
      const safe = /^[A-Z][A-Z0-9_]{2,60}$/.test(code) ? code : 'INVALID_REQUEST';
      const status = safe.includes('NOT_FOUND') ? 404 : safe.includes('DENIED') ? 403 : safe.includes('OFFLINE') || safe.includes('ALREADY') ? 409 : 400;
      return json({error: safe}, status);
    }
  };
}
