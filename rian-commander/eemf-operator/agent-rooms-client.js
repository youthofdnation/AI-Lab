(function () {
  'use strict';
  const {esc, formatText, presentation, preview, brand, extractMentions} = globalThis.RIANRoomsView;
  const $ = id => document.getElementById(id);
  const LOCAL = new Set(['codex', 'claude-code', 'antigravity', 'ollama-local']);
  const drafts = new Map();
  const LABEL = {
    IDLE: '대기', PENDING: '대기', DISPATCHED: '전달됨', RUNNING: '실행 중', ACTIVE: '실행 중',
    JOINED: '참여 중', INVITED: '초대됨', AGGREGATING: '취합 중', COMPLETED: '완료',
    PAUSED: '일시 정지', STOPPED: '중단', FAILED: '실패', CANCELLED: '취소',
    HANDED_OFF: '인계됨', AUTH_ERROR: '인증 필요', RATE_LIMITED: '사용량 제한',
    QUOTA_LIMITED: '사용량 제한', QUOTA_EXCEEDED: '사용량 제한', ERROR: '오류',
    TIMEOUT: '시간 초과', OK: '정상', UNSUPPORTED_PROVIDER: '미지원',
    ACTIVE_INVITE: '활성', USED: '사용 완료', EXPIRED: '만료됨', REVOKED: '철회됨',
  };
  const ROLES = {coordinator: '총괄', researcher: '조사', implementer: '개발', reviewer: '검토', specialist: '전문가'};
  const CONN_LABELS = {
    assistant_session: 'AI 비서 · 기존 대화',
    subscription_cli: '구독 CLI',
    official_mcp: '공식 MCP',
    free_api: '무료 API',
    paid_api: '유료 API',
    local_llm: '로컬 AI',
    other_external: '기타 외부 AI',
  };
  const RESP_LABELS = {
    immediate: '즉시 응답 (자동 실행)',
    polling: '주기적 확인 / 도구 호출 응답',
    manual_join: '수동 참여 / 초대 응답',
    unsupported: '자동 응답 미지원',
  };

  let webPanel;
  let activeView = 'rooms';
  let selected = null, rendered = null, current = null, es = null;
  let refreshing = false, dirty = false, busy = false, lastTimeline = '';
  let providers = {}, bridges = [], catalog = [], categories = [], paidApiEnabled = false;
  let activeCategory = 'all', providerQuery = '', selectedInviteProvider = null, latestInviteResult = null;
  let executionsCache = [];

  const label = v => LABEL[v] || String(v || '—');
  const badgeClass = v => ['OK', 'JOINED', 'COMPLETED', 'CONNECTED', 'ACTIVE_INVITE'].includes(v) ? 'ok'
    : ['RUNNING', 'ACTIVE', 'AGGREGATING', 'INVITE_READY', 'LOCAL_READY'].includes(v) ? 'running'
    : ['FAILED', 'ERROR', 'AUTH_ERROR', 'TIMEOUT', 'REVOKED', 'EXPIRED'].includes(v) ? 'auth'
    : String(v).includes('LIMIT') || v === 'QUOTA_EXCEEDED' || v === 'PAID_DISABLED' ? 'quota' : '';
  const badge = (v, custom = null) => '<span class="badge ' + badgeClass(v) + '">' + esc(custom || label(v)) + '</span>';
  const notice = (msg, error = false) => { $('notice').textContent = msg; $('notice').classList.toggle('error', error); };
  const readableError = code => ({
    CHROME_SYNC_INACTIVE:'동기화가 종료됐습니다. V2 권한센터를 확인하세요.',
    CHROME_QUEUE_FULL:'현재 16건을 처리하고 있습니다. 완료 후 보내세요.',
    CHROME_PROMPT:'웹 3사에는 1자에서 2,000자까지 전송할 수 있습니다.',
    WEB_PANEL_REQUIRED:'선택한 작업방에서 대상 웹 패널을 모두 연결하고 일시정지를 해제하세요.',
    WEB_PANEL_TARGET:'대상 웹 서비스를 선택해 주세요.',
    REVIEW_SEALED:'이미 승인된 검토입니다. 새 검토에서 다시 요청하세요.',
    INVALID_REVIEW_SCOPE:'교차검토에 사용할 PC와 읽기 전용 권한을 확인하세요.',
    SENSITIVE_INPUT:'인증 정보로 보이는 내용이 포함되어 있습니다. 해당 부분을 제거한 후 다시 확인하세요.',
    MOBILE_KEY_REQUIRED: '먼저 권한센터에서 패스키를 등록해 주세요. 실행하지 않았습니다.',
    MOBILE_PROOF_REQUIRED: '새로고침 후 기기에서 인증해 주세요.',
    MOBILE_PROOF_REJECTED: '인증이 만료됐거나 유효하지 않습니다. 요청을 다시 확인해 주세요.',
    MOBILE_SCOPE_CHANGED: '대상 또는 명령이 달라져 실행을 중단했습니다.',
    MOBILE_BUSY: '다른 탭에서 인증 중입니다. 완료 후 다시 눌러 주세요.',
    MOBILE_UNSUPPORTED: '패스키를 지원하는 브라우저에서 열어 주세요.',
    MOBILE_TARGET_REQUIRED: '승인할 PC가 현재 온라인인지 확인하세요. 다른 장치로 보내지 않았습니다.',
    MOBILE_WORKSPACE_REQUIRED: '선택한 PC의 현재 작업 폴더를 다시 확인하세요.',
    MOBILE_REQUEST_CONFLICT: '앞서 보낸 요청과 내용이 다릅니다. 작업 이력을 확인하세요.',
    MOBILE_CONFIRM_REQUIRED: '실행 권한과 지시 내용을 확인해 주세요.',
    AI_NOT_CONNECTED: '선택한 AI가 연결되어 있지 않습니다. 로컬 브리지 또는 장치 상태를 확인하세요.',
    AI_NOT_AVAILABLE: '이 AI는 아직 작업방에서 응답할 수 없습니다.',
    ROOM_NOT_ACCEPTING_TASKS: '작업방이 일시 정지 또는 중단되어 있습니다.',
    ROOM_SELECTION_REQUIRED: '프로젝트에 여러 작업방이 있습니다. 작업방을 직접 선택해 주세요.',
    ROOM_WORKSPACE_MISMATCH: '선택한 작업방의 작업공간이 다릅니다. 별도 작업방을 선택하거나 생성하세요.',
    PROJECT_SCOPE_MISMATCH: '승인된 프로젝트 범위가 아닙니다.',
    WORKSPACE_SCOPE_BLOCKED: '승인된 작업공간을 확인하지 못해 실행을 차단했습니다.',
    UNAUTHENTICATED: '로그인 시간이 만료되었습니다. 연결 및 권한 설정에서 다시 로그인하세요.',
    OWNER_LOGIN_REQUIRED: '로그인이 필요합니다.',
    PAID_API_DISABLED: '유료 API는 기본 비활성화되어 있습니다. 구독 CLI 또는 무료/로컬 AI를 사용하세요.',
    INVITE_EXPIRED: '만료된 초대 코드입니다.',
    INVITE_REVOKED: '철회된 초대 코드입니다.',
    INVITE_ALREADY_USED: '이미 사용된 1회 초대 코드입니다.',
    INVITE_ROOM_MISMATCH: '다른 작업방의 초대 코드입니다.',
    DUPLICATE_PARTICIPANT_JOIN: '이미 동일 대화 세션이 이 작업방에 참여 중입니다.',
    AI_LOOP_LIMIT_REACHED: 'AI 간 자동 반복 한도에 도달하여 무한 루프를 차단했습니다.',
    NO_ELIGIBLE_PARTICIPANTS: '실행 가능한 참여 AI가 없습니다. 먼저 AI를 초대하고 연결하세요.',
    NOT_FOUND: '요청한 기능을 찾을 수 없습니다.',
  }[code] || '요청을 처리하지 못했습니다. (' + code + ')');

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      ...opts,
      headers: opts.body ? {'content-type': 'application/json'} : {},
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw Error(data.error || 'HTTP_' + res.status);
    return data;
  }

  async function action(fn, message) {
    if (busy) return false;
    busy = true;
    try {
      await fn();
      if (message) notice(message);
      await refresh();
      if (activeView === 'executions') await loadExecutions();
      return true;
    } catch (e) {
      notice(readableError(e.message), true);
      return false;
    } finally {
      busy = false;
      if (current) updateTargets(current);
    }
  }

  function switchView(view) {
    if(phonePending)return;
    if(view==='mobile'||view==='review'){
      setReview(view==='review');
      view='mobile';
    }
    activeView = view;
    document.querySelectorAll('.view').forEach(s => s.classList.toggle('active', s.id === 'view-' + view));
    document.querySelectorAll('.nav-tab').forEach(b => {
      if (b.dataset.view === (view==='mobile' && teamMode?'review':view)) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    });
    if (view === 'mobile')loadPhone();
    else stopDictation();
    if (view === 'hub') loadHub();
    if (view === 'executions') loadExecutions();
    if (view === 'providers') { renderProviderCatalog(); renderActiveInvites(); }
    if (view === 'devices') renderDevices();
    if (view === 'memory') renderMemoryView();
    if (view === 'settings') renderSettings();
  }

  function connected(p) {
    if (p.capabilities?.includes('room-collab-only')) return false;
    const info = providers[p.provider];
    return LOCAL.has(p.provider) && Boolean(info?.viaBridge && info?.authOk)
      && (!p.capabilities?.includes('continuity-v1') || info.continuity_bindings?.some(x => x.room_id === current?.room_id && x.participant_id === p.participant_id));
  }
  const eligible = p => connected(p) && (['JOINED', 'ACTIVE'].includes(p.invite_state) || (p.invite_state === 'ERROR' && p.health_code === 'TIMEOUT' && !p.capabilities?.includes('continuity-v1')));
  const broadcastTargets = room => [...new Set(room.participants.filter(p => eligible(p) && p.sandbox === 'read-only').map(p => p.provider))];
  const displayTime = ts => Number.isFinite(Number(ts)) ? new Date(Number(ts) * 1000).toLocaleString('ko-KR', {month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit'}) : '';
  const webSenders = new Map([['web:chatgpt-web','ChatGPT 웹'],['web:claude-web','Claude 웹'],['web:gemini-web','Gemini 웹']]);
  const nameFor = (id, room) => {
    if (webSenders.has(id)) return webSenders.get(id);
    const p = (room?.participants || []).find(x => x.participant_id === id);
    return p ? p.display_name : String(id || '').startsWith('owner:') ? '나' : id === 'system' ? '시스템' : '협업 메시지';
  };

  async function loadProviders() {
    try {
      const data = await api('/v2/rooms/api/providers');
      providers = data.providers || {};
      bridges = data.bridges || [];
      catalog = data.catalog || [];
      categories = data.categories || [];
      paidApiEnabled = data.paid_api_enabled === true;
      const connectedCount = catalog.filter(c => c.connected).length;
      const onlineDevs = bridges.filter(b => b.online).length;
      $('connection-summary').textContent = connectedCount + '개 로컬 AI · 장치 ' + onlineDevs + '대 온라인';
      $('header-dot').className = 'dot ' + (connectedCount > 0 ? 'ready' : '');
      renderProviderCategories();
      renderProviderCatalog();
      renderDevices();
      renderSettings();
      if (current) updateTargets(current);
    } catch {
      $('connection-summary').textContent = 'AI 연결 상태 확인 실패';
    }
  }

  function renderProviderCategories() {
    const box = $('provider-categories');
    if (!box) return;
    box.innerHTML = (categories.length ? categories : [{id: 'all', label: '전체'}]).map(c =>
      '<button type="button" class="cat-tab" data-cat="' + esc(c.id) + '" aria-pressed="' + (c.id === activeCategory) + '">' + esc(c.label) + '</button>'
    ).join('');
  }

  function renderProviderCatalog() {
    const box = $('provider-catalog');
    if (!box) return;
    const q = providerQuery.trim().toLowerCase();
    const list = catalog.filter(p => {
      if (activeCategory !== 'all' && p.category !== activeCategory) return false;
      if (q && !(p.id + ' ' + p.name + ' ' + p.limitation + ' ' + p.apiCostLabel).toLowerCase().includes(q)) return false;
      return true;
    });
    box.innerHTML = list.length ? list.map(p => {
      const visual = brand(p.id);
      const statusText = p.connected ? p.liveStatusLabel
        : p.connectionMode === 'assistant_session' || p.connectionMode === 'official_mcp'
          ? '초대 가능 · 실제 웹 인증 별도'
          : p.liveStatusLabel;
      const cardCls = 'provider-card' + (!p.supported ? ' unsupported' : '') + (p.paidBlocked ? ' paid-blocked' : '');
      const canConfigure = p.supported && !p.paidBlocked;
      return '<article class="' + cardCls + '">' +
        '<div class="row-between"><div class="row"><span class="avatar ' + visual.css + '">' + esc(p.shortName || visual.mark) + '</span><div><strong>' + esc(p.name) + '</strong><small>' + esc(CONN_LABELS[p.connectionMode] || p.connectionMode) + '</small></div></div>' + badge(p.liveStatus, statusText) + '</div>' +
        '<div class="meta-tags">' +
          '<span class="badge">' + esc(p.apiCostLabel || p.apiCost) + '</span>' +
          '<span class="badge">' + (p.requiresPc ? 'PC 연결 필요' : 'PC 연결 불필요') + '</span>' +
          '<span class="badge">' + esc(RESP_LABELS[p.responseMode] || p.responseMode) + '</span>' +
        '</div>' +
        '<small>' + esc(p.limitation) + '</small>' +
        '<div class="row-between"><small>' + (p.version ? '버전 ' + esc(p.version) : (p.autonomousWakeup ? '즉시 실행 가능' : '자동 호출 미지원')) + '</small>' +
          (canConfigure
            ? '<button type="button" class="secondary" data-select-invite="' + esc(p.id) + '">' + (p.requiresPc ? '작업방에 추가' : '초대 문구 생성') + '</button>'
            : '<button type="button" class="secondary" disabled>' + (p.paidBlocked ? '유료 API 잠금' : '연동 미지원') + '</button>') +
        '</div></article>';
    }).join('') : '<div class="empty">조건에 맞는 AI 공급자가 없습니다.</div>';
    renderInviteDrawer();
  }

  function renderInviteDrawer() {
    const box = $('provider-invite-drawer');
    if (!box) return;
    if (!selectedInviteProvider) {
      box.innerHTML = latestInviteResult ? renderInviteResultBox(latestInviteResult) : '';
      return;
    }
    const spec = catalog.find(x => x.id === selectedInviteProvider);
    if (!spec) { box.innerHTML = ''; return; }
    const modelOptions = (spec.availableModels || []).map(m => '<option value="' + esc(m) + '">' + esc(m) + '</option>').join('');
    box.innerHTML = '<div class="card"><div class="row-between"><h3>' + esc(spec.name) + ' 작업방 초대 설정</h3><button type="button" class="ghost" data-close-drawer="1">닫기</button></div>' +
      (!current ? '<p class="task-error">먼저 "AI 협업방" 탭에서 작업방을 선택하거나 생성하세요.</p>' :
      '<form id="provider-invite-form" class="stack">' +
        '<input type="hidden" name="provider" value="' + esc(spec.id) + '">' +
        '<div class="card-grid">' +
          '<label>표시 이름 <input name="display_name" value="' + esc(spec.name) + '" required maxlength="80"></label>' +
          '<label>역할 <select name="role"><option value="researcher">조사</option><option value="implementer">개발</option><option value="reviewer">검토</option><option value="coordinator">총괄</option><option value="specialist">전문가</option></select></label>' +
          '<label>모델 <input name="model" list="invite-model-list" placeholder="기본 모델"><datalist id="invite-model-list">' + modelOptions + '</datalist></label>' +
          '<label>연결 방식 <select name="connection_mode"><option value="' + esc(spec.connectionMode) + '">' + esc(CONN_LABELS[spec.connectionMode] || spec.connectionMode) + '</option><option value="official_mcp">공식 MCP</option></select></label>' +
          '<label>응답 방식 <select name="response_mode"><option value="' + esc(spec.responseMode) + '">' + esc(RESP_LABELS[spec.responseMode] || spec.responseMode) + '</option><option value="polling">주기적 확인</option><option value="manual_join">수동 참여</option></select></label>' +
          (spec.requiresPc ? '<label>실행 권한 <select name="sandbox"><option value="read-only">읽기 전용</option><option value="workspace-write">작업공간 쓰기</option></select></label>' : '<label>권한 범위 <input value="작업방 협업 전용 (PC 실행 권한 없음)" disabled></label>') +
        '</div>' +
        '<div class="row">' +
          (spec.requiresPc ? '<button type="submit" data-invite-mode="participant">로컬 AI 바로 추가</button>' : '') +
          '<button type="submit" class="' + (spec.requiresPc ? 'secondary' : '') + '" data-invite-mode="invite">1회 초대 코드 · 초대 문구 발급</button>' +
        '</div>' +
      '</form>') +
      (latestInviteResult ? renderInviteResultBox(latestInviteResult) : '') +
      '</div>';
  }

  function renderInviteResultBox(inv) {
    return '<div class="invite-box"><div class="row-between"><strong>초대 문구 발급 완료 (' + esc(inv.display_name) + ' · 코드 ' + esc(inv.invite_code) + ')</strong><button type="button" class="secondary" data-copy-invite="1">초대 문구 복사</button></div>' +
      '<small>비밀키·토큰이 포함되지 않으며 현재 작업방에만 유효합니다. (만료: ' + esc(displayTime(inv.expires_at)) + ')</small>' +
      '<pre id="latest-join-phrase">' + esc(inv.join_phrase) + '</pre></div>';
  }

  function renderActiveInvites() {
    const box = $('active-invites-list');
    if (!box) return;
    if (!current) { box.innerHTML = '<div class="empty">작업방을 선택하면 초대 목록이 표시됩니다.</div>'; return; }
    const invs = current.invites || [];
    box.innerHTML = invs.length ? invs.map(i =>
      '<div class="list-item row-between"><div>' + badge(i.status === 'ACTIVE' ? 'ACTIVE_INVITE' : i.status) + ' <strong>' + esc(i.display_name) + ' (' + esc(i.provider) + ' · ' + esc(ROLES[i.role] || i.role) + ')</strong><small>코드 ' + esc(i.code_hint) + ' · 사용 ' + Number(i.uses_count) + '/' + Number(i.max_uses) + ' · 만료 ' + esc(displayTime(i.expires_at)) + '</small></div>' +
      (i.status === 'ACTIVE' ? '<button type="button" class="danger" data-revoke-invite="' + esc(i.invite_id) + '">초대 철회</button>' : '') + '</div>'
    ).join('') : '<div class="empty">아직 발급된 작업방 초대가 없습니다.</div>';
  }

  async function loadExecutions() {
    try {
      const dev = $('exec-filter-device')?.value || '';
      const st = $('exec-filter-state')?.value || '';
      const qs = new URLSearchParams();
      if (dev) qs.set('device_id', dev);
      if (st) qs.set('state', st);
      const data = await api('/v2/rooms/api/executions' + (qs.toString() ? '?' + qs.toString() : ''));
      executionsCache = data.executions || [];
      bridges = data.bridges || bridges;
      renderExecutionsView();
    } catch (e) {
      notice(readableError(e.message), true);
    }
  }

  function renderExecutionsView() {
    const devSel = $('exec-filter-device');
    if (devSel) {
      const prev = devSel.value;
      devSel.innerHTML = '<option value="">전체 장치</option>' + bridges.map(b =>
        '<option value="' + esc(b.worker_id) + '">' + esc(b.hostname) + ' (' + esc(b.telemetry?.device_type || 'PC') + (b.online ? ' · 온라인' : ' · 오프라인') + ')</option>'
      ).join('');
      if ([...devSel.options].some(o => o.value === prev)) devSel.value = prev;
    }
    const running = executionsCache.filter(x => x.state === 'RUNNING').length;
    const pending = executionsCache.filter(x => x.state === 'PENDING').length;
    const done = executionsCache.filter(x => x.state === 'COMPLETED').length;
    const failed = executionsCache.filter(x => x.state === 'FAILED').length;
    $('exec-metrics').innerHTML =
      '<div class="metric"><small>실행 중</small><strong>' + running + '</strong></div>' +
      '<div class="metric"><small>대기 중</small><strong>' + pending + '</strong></div>' +
      '<div class="metric"><small>성공 완료</small><strong style="color:#14644b">' + done + '</strong></div>' +
      '<div class="metric"><small>실패 / 오류</small><strong style="color:#b02839">' + failed + '</strong></div>' +
      '<div class="metric"><small>온라인 실행 장치</small><strong>' + bridges.filter(b => b.online).length + ' / ' + bridges.length + '</strong></div>';

    const list = $('executions-list');
    list.innerHTML = executionsCache.length ? executionsCache.map(ex => {
      const isFailed = ex.state === 'FAILED';
      const isCancelled = ex.state === 'CANCELLED';
      const isDone = ex.state === 'COMPLETED';
      const isActive = !isFailed && !isCancelled && !isDone;
      const pct = isDone ? 100 : Math.min(99, Math.max(0, Number(ex.progress_pct || 0)));
      const b = bridges.find(x => x.worker_id === ex.fleet_device_id) || bridges.find(x => x.online);
      const tel = b?.telemetry || {};
      const resLine = tel.ram_total_gb ? ('RAM ' + tel.ram_used_gb + '/' + tel.ram_total_gb + 'GB' + (tel.gpu_name ? ' · GPU ' + tel.gpu_name + ' (' + tel.gpu_vram_used_mb + '/' + tel.gpu_vram_total_mb + 'MB)' : '')) : '자원 정보 대기';
      const bar = isFailed
        ? '<div class="progress failed"><div style="width:' + Math.max(10, pct) + '%"></div></div><div class="task-error">실패 (' + esc(ex.error_code || 'ERROR') + '): ' + esc(ex.error_detail || '작업 실패 — 완료로 표시하지 않음') + '</div>'
        : isCancelled
          ? '<div class="task-neutral">작업이 취소되었습니다.</div>'
          : isDone
            ? '<div class="progress done"><div style="width:100%"></div></div><div class="task-success">완료' + (ex.duration_ms ? ' (' + (ex.duration_ms / 1000).toFixed(1) + '초)' : '') + (ex.artifact_key ? ' · 산출물 ' + esc(ex.artifact_key) + ' v' + Number(ex.artifact_version || 1) : '') + '</div>'
            : '<div class="progress"><div style="width:' + pct + '%"></div></div><div class="task-neutral">' + esc(ex.progress_stage || '대기 중') + ' · ' + pct + '%</div>';

      return '<article class="exec-row ' + (isFailed ? 'failed' : '') + '">' +
        '<div class="row-between"><div class="row">' + badge(ex.state) + '<strong>' + esc(ex.title) + '</strong></div><small>' + esc(ex.room_name) + ' · Wave ' + Number(ex.wave || 1) + '</small></div>' +
        '<div class="meta-tags">' +
          '<span class="badge">AI: ' + esc(ex.participant?.display_name || '미지정') + (ex.participant?.model ? ' (' + esc(ex.participant.model) + ')' : '') + '</span>' +
          '<span class="badge">장치: ' + esc(ex.fleet_device_id || '자동 배정') + '</span>' +
          '<span class="badge">권한: ' + (ex.participant?.sandbox === 'workspace-write' ? '작업공간 쓰기' : '읽기 전용') + '</span>' +
          (ex.participant?.capabilities?.includes('continuity-v1') ? '<span class="badge ok">공식 세션 재개</span>' : '') +
          '<span class="badge">' + esc(resLine) + '</span>' +
        '</div>' +
        bar +
        '<div class="row">' +
          '<button type="button" class="secondary" data-jump-room="' + esc(ex.room_id) + '">작업방 보기</button>' +
          (isActive ? '<button type="button" class="danger" data-exec-cancel="' + esc(ex.room_id) + ':' + esc(ex.task_id) + '">작업 취소</button>' : '') +
        '</div></article>';
    }).join('') : '<div class="empty">표시할 원격 실행 작업이 없습니다.</div>';
  }

  function renderDevices() {
    const box = $('devices-list');
    if (!box) return;
    box.innerHTML = bridges.length ? bridges.map(b => {
      const tel = b.telemetry || {};
      const readyList = Object.entries(b.providers || {}).filter(([, v]) => v?.authOk).map(([k, v]) => k + (v.version ? ' (' + v.version + ')' : ''));
      const bindCount = Object.values(b.providers || {}).reduce((acc, v) => acc + (Array.isArray(v?.continuity_bindings) ? v.continuity_bindings.length : 0), 0);
      return '<article class="card stack">' +
        '<div class="row-between"><strong>' + esc(b.hostname) + '</strong>' + badge(b.online ? 'OK' : 'ERROR', b.online ? '온라인' : '오프라인 (' + Number(b.age_seconds || 0) + '초 전)') + '</div>' +
        '<div class="meta-tags">' +
          '<span class="badge">' + esc(tel.device_type || tel.platform || 'PC') + '</span>' +
          (tel.cpu_count ? '<span class="badge">CPU ' + Number(tel.cpu_count) + '코어</span>' : '') +
          (tel.ram_total_gb ? '<span class="badge">RAM ' + tel.ram_used_gb + '/' + tel.ram_total_gb + 'GB</span>' : '') +
          (tel.gpu_name ? '<span class="badge">GPU ' + esc(tel.gpu_name) + ' (' + tel.gpu_vram_used_mb + '/' + tel.gpu_vram_total_mb + 'MB)</span>' : '') +
          '<span class="badge">세션 바인딩 ' + bindCount + '건</span>' +
        '</div>' +
        '<small>워커 ID: ' + esc(b.worker_id) + '</small>' +
        '<small>작업공간 루트: ' + esc((b.workspace_hints || []).join(', ') || '미지정') + '</small>' +
        '<div><small>연결된 CLI:</small><div class="meta-tags" style="margin-top:4px">' + (readyList.length ? readyList.map(x => '<span class="badge ok">' + esc(x) + '</span>').join('') : '<span class="badge">없음</span>') + '</div></div>' +
      '</article>';
    }).join('') : '<div class="empty">등록된 온라인 PC 실행 브리지가 없습니다.</div>';
  }

  function renderMemoryView() {
    const box = $('memory-view-body');
    if (!box) return;
    if (!current) { box.innerHTML = '<div class="empty">작업방을 선택하면 공동 기억과 결과물이 표시됩니다.</div>'; return; }
    const recs = current.memory?.records || [];
    const arts = current.artifacts || [];
    const handoffs = current.handoffs || [];
    box.innerHTML =
      '<div class="card stack"><h3>ProjectMemory 기록 (프로젝트 ' + esc(current.project_id) + ' · 최신 리비전 ' + Number(current.memory_head_revision || 0) + ')</h3>' +
        (recs.length ? recs.slice().reverse().map(r => '<div class="list-item"><small>rev ' + Number(r.revision) + ' · ' + esc(r.item?.kind || '') + ' · ' + esc(r.author?.provider || '') + '</small><div>' + esc(r.item?.text || '') + '</div></div>').join('') : '<div class="empty">기록된 공동 기억이 없습니다.</div>') +
      '</div>' +
      '<div class="card stack"><h3>버전 관리 산출물 (' + arts.length + '개)</h3>' +
        (arts.length ? arts.map(a => '<details class="list-item"><summary><strong>' + esc(a.title || a.artifact_key) + ' · v' + Number(a.version) + '</strong> <small>SHA-256 ' + esc(String(a.sha256 || '').slice(0, 12)) + ' · ' + Number(a.byte_size || 0) + ' B</small></summary><div class="message-body" style="margin-top:8px">' + formatText(a.content || a.summary || '') + '</div></details>').join('') : '<div class="empty">산출물 없음</div>') +
      '</div>' +
      '<div class="card stack"><h3>AI 작업 인계 기록 (' + handoffs.length + '건)</h3>' +
        (handoffs.length ? handoffs.map(h => '<div class="list-item"><strong>' + esc(h.trigger) + ': ' + esc(h.packet?.from?.display_name || '미지정') + ' → ' + esc(h.packet?.to?.display_name || h.to_id) + '</strong><small>' + esc(h.packet?.reason || '') + '</small></div>').join('') : '<div class="empty">인계 기록 없음</div>') +
      '</div>';
  }

  function renderSettings() {
    const box = $('paid-api-status');
    if (box) box.innerHTML = paidApiEnabled ? badge('QUOTA_EXCEEDED', '유료 API 활성화됨') : badge('OK', '유료 API 비활성화 (기본 안전 상태)');
  }

  async function loadRooms() {
    const {rooms} = await api('/v2/rooms/api/rooms');
    $('rooms-list').innerHTML = rooms.length ? rooms.map(r =>
      '<button class="room-link" data-open-room="' + esc(r.room_id) + '" aria-current="' + (r.room_id === selected) + '">' +
      '<strong>' + esc(r.name) + '</strong><small>' + esc(r.project_id) + ' · ' + esc(presentation(r).label || label(r.state)) + ' · AI ' + Number(r.counts?.participants || 0) + '명 · ' + Number(r.counts?.tasks_done || 0) + '/' + Number(r.counts?.tasks_total || 0) + '</small></button>'
    ).join('') : '<div class="empty">작업방이 없습니다.</div>';
    if (!selected && rooms.length === 1) await openRoom(rooms[0].room_id);
    else if (!selected && rooms.length > 1) notice('프로젝트와 작업방을 선택해 주세요.');
  }

  function shell() {
    $('room-detail').innerHTML =
      '<div class="room-main">' +
        '<section class="chat-card" aria-label="AI 대화">' +
          '<div id="room-heading" class="chat-top"></div>' +
          '<div id="room-timeline" class="timeline" role="log" aria-label="대화 기록"></div>' +
          '<form id="sync-form" class="composer" hidden><label for="sync-text"><strong>웹 3사 연속 동기화</strong> <small id="sync-status"></small></label>'+
            '<textarea id="sync-text" name="prompt" rows="2" maxlength="2000" required placeholder="ChatGPT · Claude · Gemini에 보낼 새 질문"></textarea>'+
            '<div class="row-between"><a id="sync-manage" href="/v2/permissions#chrome-control">권한 관리</a><button type="submit">웹 3사로 보내기</button></div></form>'+
          '<form id="ask-form" class="composer">' +
            '<div id="mention-bar" class="mention-bar"></div>' +
            '<div class="composer-controls">' +
              '<label class="sr-only" for="ask-target">받는 AI</label><select id="ask-target" name="participant_id" required></select>' +
              '<label class="sr-only" for="ask-device">실행 장치</label><select id="ask-device" name="fleet_device_id"><option value="">장치 자동 선택</option></select>' +
              '<small id="ask-hint">연결된 AI에게 바로 전달</small>' +
            '</div>' +
            '<label class="sr-only" for="ask-body">메시지 입력</label>' +
            '<textarea id="ask-body" name="body" required maxlength="200000" placeholder="@멘션 또는 전체 AI를 선택해 업무를 지시하세요. 긴 전문도 잘리지 않고 공유됩니다."></textarea>' +
            '<div class="row-between"><small>승인된 작업방 메시지만 공유 · PC 실행은 승인된 로컬 브리지에서만 수행</small><button id="ask-send" type="submit">보내기</button></div>' +
          '</form>' +
        '</section>' +
        '<aside class="side-panels" aria-label="협업 관리">' +
          '<details class="panel" id="panel-tasks" open><summary>실행 작업 <small id="task-count"></small></summary><div class="panel-body" id="task-items"></div></details>' +
          '<details class="panel" id="panel-ai" open><summary>참여 AI <small id="ai-count"></small></summary><div class="panel-body"><div id="participant-items"></div><button type="button" class="secondary" style="width:100%;margin-top:8px" data-goto-invite="1">+ AI 초대 · 연결 설정</button></div></details>' +
          '<details class="panel" id="panel-artifacts"><summary>산출물 <small id="artifact-count"></small></summary><div id="artifact-items" class="panel-body"></div></details>' +
          '<details class="panel" id="panel-controls"><summary>작업방 제어</summary><div class="panel-body stack"><button data-command="auto-dist" class="secondary">업무 자동 분배</button><button data-command="run-all">실행 및 자동 취합</button><button data-command="aggregate" class="secondary">결과 취합</button><button data-command="pause" class="warn">일시 정지</button><button data-command="resume" class="secondary">다시 시작</button><button data-command="stop" class="danger">작업방 중단</button><form id="intervene-form"><label>중간 지시<input name="note" required placeholder="진행 중인 업무에 즉시 반영"></label><button class="secondary" type="submit" style="width:100%;margin-top:6px">지시 전달</button></form></div></details>' +
        '</aside>' +
      '</div>';
  }

  async function openRoom(roomId) {
    if (selected === roomId && rendered === roomId) return;
    if (selected && $('ask-body')) drafts.set(selected, {body: $('ask-body').value, target: $('ask-target').value});
    webPanel?.close();
    selected = roomId; current = null; rendered = null; lastTimeline = '';
    if (es) { es.close(); es = null; }
    try {
      const {room} = await api('/v2/rooms/api/rooms/' + roomId + '?include_content=1');
      if (selected !== roomId) return;
      renderRoom(room);
      const draft = drafts.get(roomId);
      if (draft) {
        $('ask-body').value = draft.body;
        if ([...$('ask-target').options].some(o => o.value === draft.target && !o.disabled)) $('ask-target').value = draft.target;
      }
      es = new EventSource('/v2/rooms/api/rooms/' + roomId + '/events?stream=1');
      const onEvent = () => { if (selected === roomId) refresh(); };
      es.onmessage = onEvent;
      ['task.created', 'task.progress', 'message.posted', 'artifact.published', 'handoff.created', 'room.state', 'room.coordinator_changed', 'participant.status', 'participant.quota_error', 'participant.auth_error', 'participant.invited', 'participant.joined', 'invite.created', 'invite.revoked'].forEach(t => es.addEventListener(t, onEvent));
      document.querySelectorAll('[data-open-room]').forEach(b => b.setAttribute('aria-current', String(b.dataset.openRoom === selected)));
    } catch (e) {
      if (selected === roomId) notice(readableError(e.message), true);
    }
  }

  async function refresh() {
    if (!selected) return;
    if (refreshing) { dirty = true; return; }
    refreshing = true;
    const id = selected;
    try {
      const {room} = await api('/v2/rooms/api/rooms/' + id + '?include_content=1');
      if (selected === id) {
        renderRoom(room);
        if (activeView === 'providers') renderActiveInvites();
        if (activeView === 'memory') renderMemoryView();
      }
      await loadRooms();
    } catch (e) {
      if (selected === id) notice(readableError(e.message), true);
    } finally {
      refreshing = false;
      if (dirty) { dirty = false; setTimeout(refresh, 150); }
    }
  }

  function updateTargets(room) {
    const target = $('ask-target');
    if (!target) return;
    $('ask-form').hidden=!!room.review_team;
    $('ask-form').style.display=room.review_team||(room.chrome_sync&&!room.participants.some(p=>LOCAL.has(p.provider)))?'none':'';
    if(room.mobile_worker){
      target.replaceChildren(new Option('휴대폰 명령','phone'));
      $('ask-device').replaceChildren(new Option(room.mobile_worker,room.mobile_worker));
      $('ask-send').disabled=busy;
      $('ask-hint').textContent='휴대폰 명령 화면에서 폴더와 실행 권한을 다시 확인합니다.';
      return;
    }
    const choices = room.participants.filter(p => LOCAL.has(p.provider) && !p.capabilities?.includes('room-collab-only'));
    const n = broadcastTargets(room).length;
    const coord = room.participants.find(p => p.participant_id === room.coordinator_id);
    const coordOpt = (coord && n >= 1) ? '<option value="coordinate">총괄 자율 분배 · 교차검토 · 취합 (' + esc(coord.display_name) + ')</option>' : '';
    const allOpt = n >= 2 ? '<option value="all">연결된 AI 전체 (' + n + '명 · 읽기 전용)</option>' : '';
    const html = choices.length
      ? choices.map(p => '<option value="' + esc(p.participant_id) + '" ' + (eligible(p) ? '' : 'disabled') + '>' + esc(p.display_name) + (eligible(p) ? '' : ' · 연결 대기') + '</option>').join('') + allOpt + coordOpt
      : '<option value="">먼저 연결된 AI를 초대하세요</option>';
    if (target.dataset.options !== html) {
      const val = target.value;
      target.innerHTML = html;
      target.dataset.options = html;
      if ([...target.options].some(o => o.value === val && !o.disabled)) target.value = val;
    }
    const devSel = $('ask-device');
    if (devSel) {
      const prevDev = devSel.value;
      const devHtml = '<option value="">장치 자동 선택</option>' + bridges.filter(b => b.online).map(b =>
        '<option value="' + esc(b.worker_id) + '">' + esc(b.hostname) + ' (' + esc(b.telemetry?.device_type || 'PC') + ')</option>'
      ).join('');
      if (devSel.dataset.options !== devHtml) {
        devSel.innerHTML = devHtml;
        devSel.dataset.options = devHtml;
        if ([...devSel.options].some(o => o.value === prevDev)) devSel.value = prevDev;
      }
    }
    const mentionBox = $('mention-bar');
    if (mentionBox) {
      mentionBox.innerHTML = '<small>빠른 멘션:</small>' +
        room.participants.map(p => '<button type="button" class="mention-chip" data-mention="' + esc(p.display_name) + '" data-mention-id="' + esc(p.participant_id) + '">@' + esc(p.display_name) + '</button>').join('') +
        (n >= 2 ? '<button type="button" class="mention-chip" data-mention="전체AI" data-mention-id="all">@전체AI</button>' : '');
    }
    const available = choices.some(p => eligible(p)) && !['STOPPED', 'PAUSED'].includes(room.state);
    $('ask-send').disabled = !available || busy;
    $('ask-hint').textContent = available ? '실제 연결된 AI로 전달됩니다.' : '연결된 AI 또는 활성 작업방이 필요합니다.';
  }

  function updateTimeline(room) {
    const el = $('room-timeline');
    const ms = room.messages || [];
    const signature = ms.map(m => m.message_id + ':' + m.seq).join('|') + '|' + (room.artifacts || []).map(a => a.artifact_id + ':' + a.version).join('|');
    if (lastTimeline === signature && el.childNodes.length) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 100 || !el.childNodes.length;
    const top = el.scrollTop;
    const expanded = new Set([...el.querySelectorAll('details[open][data-message]')].map(d => d.dataset.message));
    lastTimeline = signature;
    el.innerHTML = ms.length ? ms.map(m => {
      const own = String(m.from_id).startsWith('owner:');
      const p = room.participants.find(x => x.participant_id === m.from_id);
      const visual = brand(p?.provider);
      const from = nameFor(m.from_id, room);
      const to = m.to_id ? ' → ' + nameFor(m.to_id, room) : '';
      const artifact = (room.artifacts || []).find(a => a.artifact_id === m.artifact_id && a.version === m.artifact_version);
      const body = String(artifact?.content || m.body || '');
      const long = body.length > 650 || body.split('\n').length > 12;
      const title = m.kind === 'assignment' ? '업무 지시 전문' : m.kind === 'question' ? '질문 전문' : '답변 전문 (' + body.length.toLocaleString() + '자)';
      const roleTag = p ? (p.participant_id === room.coordinator_id ? '<span class="badge coord">총괄</span>' : '<span class="badge">' + esc(ROLES[p.role] || p.role) + '</span>') : '';
      const bodyHtml = long
        ? '<details class="long-report" data-message="' + esc(m.message_id) + '" ' + (expanded.has(m.message_id) ? 'open' : '') + '><summary><span>' + esc(preview(body)) + '</span><strong>' + esc(title) + ' 펼치기</strong></summary>' + formatText(body) + '</details>'
        : formatText(body);
      const artCard = artifact ? '<div class="artifact-inline"><span>산출물: <strong>' + esc(artifact.title || artifact.artifact_key) + '</strong> · v' + Number(artifact.version) + '</span><small>SHA-256 ' + esc(String(artifact.sha256 || '').slice(0, 12)) + '</small></div>' : '';
      return '<article class="message ' + (own ? 'own' : '') + (m.kind === 'system' ? ' system' : '') + '"><span class="avatar ' + visual.css + '" aria-hidden="true">' + esc(own ? '나' : visual.mark) + '</span><div class="message-main"><div class="message-meta"><strong>' + esc(from + to) + '</strong>' + roleTag + '<small>#' + Number(m.seq) + ' · ' + esc(displayTime(m.created_at)) + '</small></div><div class="message-body">' + bodyHtml + artCard + '</div></div></article>';
    }).join('') : '<div class="empty">아직 대화가 없습니다. 아래에서 @멘션 또는 AI를 선택해 첫 지시를 보내세요.</div>';
    el.scrollTop = nearBottom ? el.scrollHeight : top;
  }

  function renderRoom(room) {
    if (rendered !== room.room_id) {
      shell(); rendered = room.room_id; lastTimeline = '';
      webPanel=globalThis.createWebChatPanel($('room-detail'),room,api,
        ()=>selected===room.room_id && rendered===room.room_id,refresh);
    }
    webPanel.tick(room.messages?.at(-1)?.seq || 0);
    current = room;
    const sync=room.chrome_sync;
    const syncUrl='/v2/permissions#sync-settings?room='+encodeURIComponent(room.room_id);
    $('sync-manage').href=syncUrl;
    if($('sync-form').dataset.grant!==(sync?.id||'')){
      $('sync-text').value='';
      $('sync-form').dataset.grant=sync?.id||'';
    }
    $('sync-form').hidden=!sync;
    $('sync-form').style.display=sync?'block':'none';
    if(sync)$('sync-status').textContent=sync.host+' · 실행 '+sync.running+' · 대기 '+sync.queued;
    const coord = room.participants.find(p => p.participant_id === room.coordinator_id);
    const result = presentation(room);
    const roster = room.participants.map(p => {
      const isCoord = p.participant_id === room.coordinator_id;
      const isConn = connected(p);
      return '<span class="roster-chip ' + (isCoord ? 'coord' : '') + '"><span class="dot ' + (isConn ? 'ready' : p.health_code !== 'OK' ? 'error' : '') + '"></span>' +
        esc(p.display_name) + ' <small>' + esc(isCoord ? '총괄' : (ROLES[p.role] || p.role)) + '</small></span>';
    }).join('');
    $('room-heading').innerHTML =
      '<div class="row-between"><div class="row"><h2>' + esc(room.name) + '</h2>' + badge(result.state, result.label) + '</div>' +
        '<div class="row"><button type="button" data-web-open="1">웹 대화 이어가기</button>'+
        (room.mobile_worker?'':'<a href="'+esc(syncUrl)+'">'+(sync?'연속 동기화 관리':'3사 동기화 설정')+'</a>')+
        '<button type="button" class="secondary" data-copy-room-link="1">작업방 링크 복사</button><button type="button" data-goto-invite="1">+ AI 초대</button></div></div>' +
      '<div class="muted">총괄 ' + esc(coord?.display_name || '미지정') + ' · 프로젝트 ' + esc(room.project_id) + ' · 공동 기억 rev ' + Number(room.memory_head_revision || 0) + (room.workspace_path ? ' · 작업공간 ' + esc(room.workspace_path) : '') + '</div>' +
      '<div class="roster-strip">' + (roster || '<small>참여 AI 없음</small>') + '</div>';

    if(room.review_team){
      const final=room.tasks.find(t=>t.kind==='aggregate');
      const next=document.createElement('div');
      next.className='review-next';
      const label=document.createElement('strong');
      label.textContent='교차검토 · '+room.tasks.filter(t=>t.state==='COMPLETED').length+' / 5 완료';
      next.append(label);
      if(final?.state==='COMPLETED' && final.result?.text){
        const use=document.createElement('button');use.type='button';use.textContent='최종안으로 후속 검토';
        use.onclick=()=>{
          if(phonePending)return;
          if(final.result.text.length>23500){notice('최종안이 길어 자동으로 넣지 않았습니다. 필요한 부분만 선택하세요.');return;}
          if(phoneText.value && !confirm('작성 중인 요청을 이 최종안으로 교체할까요?'))return;
          pendingProject=room.project_id;
          switchView('review');resetImport();
          phoneText.value='[이전 최종안]\n'+final.result.text+'\n\n[추가 요청]\n';
          reviewCommand();phoneText.focus();
        };
        next.append(use);
      }
      $('room-heading').append(next);
    }
    updateTargets(room);
    updateTimeline(room);

    $('ai-count').textContent = room.participants.length + '명';
    $('participant-items').innerHTML = room.participants.map(p =>
      '<div class="list-item"><div class="row-between"><span><span class="dot ' + (connected(p) ? 'ready' : '') + '"></span> <strong>' + esc(p.display_name) + '</strong></span>' +
      (p.participant_id === room.coordinator_id ? '<span class="badge coord">총괄</span>' : '<button type="button" class="secondary" data-set-coord="' + esc(p.participant_id) + '">총괄 지정</button>') + '</div>' +
      '<small>' + esc(ROLES[p.role] || p.role) + ' · ' + esc(CONN_LABELS[p.connection_mode] || p.provider) + (p.capabilities?.includes('room-collab-only') ? ' · 협업 전용' : '') + '</small> ' +
      badge(p.health_code === 'OK' ? (connected(p) ? 'OK' : 'INVITED') : p.health_code) + '</div>'
    ).join('') || '<div class="empty">참여 AI 없음</div>';

    const tasks = room.tasks || [], finished = tasks.filter(t => t.state === 'COMPLETED').length;
    $('task-count').textContent = finished + '/' + tasks.length + (result.failed ? ' · 실패 ' + result.failed : '');
    const taskBox = $('task-items');
    if (!taskBox.contains(document.activeElement)) {
      const ordered = [...tasks].reverse().sort((a, b) => Number(['COMPLETED', 'FAILED', 'CANCELLED'].includes(a.state)) - Number(['COMPLETED', 'FAILED', 'CANCELLED'].includes(b.state)));
      taskBox.innerHTML = ordered.map(t => {
        const active = !['COMPLETED', 'FAILED', 'CANCELLED', 'STOPPED'].includes(t.state);
        const pct = t.state === 'COMPLETED' ? 100 : Math.max(0, Math.min(99, Number(t.progress_pct) || 0));
        const progress = t.state === 'FAILED'
          ? '<div class="progress failed"><div style="width:' + Math.max(10, pct) + '%"></div></div><div class="task-error">' + esc(t.error_code === 'TIMEOUT' ? '시간 초과 — 미완료' : t.error_detail || t.error_code || '작업 실패') + '</div>'
          : t.state === 'CANCELLED' ? '<div class="task-neutral">취소됨</div>'
          : t.state === 'COMPLETED' ? '<div class="task-success">성공적으로 완료</div>'
          : '<div class="progress"><div style="width:' + pct + '%"></div></div>';
        const options = room.participants.filter(p => LOCAL.has(p.provider) && p.participant_id !== t.assignee_id && !p.capabilities?.includes('room-collab-only')).map(p => '<option value="' + esc(p.participant_id) + '">' + esc(p.display_name) + '</option>').join('');
        return '<div class="list-item">' + badge(t.state) + '<strong>' + esc(t.title) + '</strong><small>' + esc(nameFor(t.assignee_id, room)) + (t.fleet_device_id ? ' · ' + esc(t.fleet_device_id) : '') + (active ? ' · ' + pct + '%' : '') + '</small>' + progress +
          (active ? '<div class="row" style="margin-top:6px">' + (options ? '<select aria-label="인계 대상 AI" style="width:auto;font-size:12px;padding:4px 8px" data-handoff-target="' + esc(t.task_id) + '">' + options + '</select><button type="button" class="secondary" data-handoff-btn="' + esc(t.task_id) + '">인계</button>' : '') + '<button type="button" class="danger" data-cancel-task="' + esc(t.task_id) + '">취소</button></div>' : '') + '</div>';
      }).join('') || '<div class="empty">작업 없음</div>';
    }

    const arts = room.artifacts || [];
    $('artifact-count').textContent = arts.length + '개';
    const artifactBox = $('artifact-items');
    const opened = new Set([...artifactBox.querySelectorAll('details[open]')].map(d => d.dataset.artifact));
    artifactBox.innerHTML = arts.map(a =>
      '<details class="list-item" data-artifact="' + esc(a.artifact_key + ':' + a.version) + '" ' + (opened.has(a.artifact_key + ':' + a.version) ? 'open' : '') + '>' +
      '<summary>' + esc(a.title || a.artifact_key) + ' · v' + Number(a.version) + '</summary>' +
      '<small>SHA-256 ' + esc(String(a.sha256 || '').slice(0, 12)) + '</small>' +
      '<div class="message-body" style="margin-top:6px">' + formatText(a.content || a.summary || '') + '</div></details>'
    ).join('') || '<div class="empty">산출물 없음</div>';
  }

  // Local-only selection. Imported text moves to the explicitly signed prompt,
  // never to a background upload, a shared room, or another provider by default.
  let teamMode=false,importEpoch=0,transcripts=[],pendingProject=null;
  function resetImport(){
    ++importEpoch;transcripts=[];
    $('review-file').value='';$('review-preview').textContent=$('review-feedback').textContent='';
    $('review-choice').replaceChildren(new Option('대화 선택',''));
  }
  function setReview(on){
    if(on!==teamMode){
      stopDictation();phoneText.value='';phoneRequest=null;resetImport();phoneStatus.textContent='';
      $('phone-provider').value='';$('phone-mode').value='read-only';
      $('phone-result').hidden=true;
    }
    teamMode=on;
    phoneForm.classList.toggle('review',on);
    for(const id of ['single-heading','provider-label','mode-label'])$(id).hidden=on;
    for(const id of ['review-flow','review-import','review-count'])$(id).hidden=!on;
    $('run-label').textContent=on?'교차검토 시작':'1회 실행';
    phoneText.maxLength=on?24000:4000;
    phoneText.placeholder=on?'무엇을 검토할까요? 예) 첨부한 회신 초안의 근거와 표현을 확인하고 최종안을 작성해 줘.':'예) 이 폴더의 프로젝트 이름과 실행 방법을 확인해 줘';
    if(on)$('phone-mode').value='read-only';
    reviewCommand();
  }
  function readHistory(name,text){
    if(!/\.json$/i.test(name))return [{label:'텍스트 원문',body:text}];
    const raw=JSON.parse(text),list=Array.isArray(raw)?raw:(Array.isArray(raw?.conversations)?raw.conversations:[raw]);
    return list.flatMap((item,i)=>{
      if(!item || typeof item!=='object')return [];
      let entries=item.chat_messages??item.messages;
      if(item.mapping&&item.current_node){
        const path=[],seen=new Set();let node=item.current_node;
        while(node){
          if(seen.has(node)||!Object.hasOwn(item.mapping,node))throw Error('invalid thread');
          seen.add(node);
          const el=item.mapping[node];if(el.message)path.push(el.message);node=el.parent;
        }
        entries=path.reverse();
      }
      if(!Array.isArray(entries))return [];
      const lines=[];
      for(const msg of entries){
        const role=msg?.author?.role||msg?.sender||msg?.role;
        if(!['user','human','assistant','model'].includes(role)||msg?.metadata?.is_visually_hidden_from_conversation)continue;
        const parts=msg.content?.parts??msg.parts??msg.content;
        const value=msg.text||(typeof parts==='string'?parts:Array.isArray(parts)?parts.map(p=>
          typeof p==='string'?p:(p?.type&&p.type!=='text'?'':p?.text||'')).filter(Boolean).join('\n'):'');
        if(typeof value==='string'&&value.trim())lines.push((['user','human'].includes(role)?'사용자':'AI')+' · '+value.trim());
      }
      return lines.length?[{label:(i+1)+'. '+String(item.title||item.name||'대화').slice(0,96),body:lines.join('\n\n')}]:[];
    });
  }
  $('review-file').onchange=async()=>{
    const file=$('review-file').files[0];resetImport();
    const epoch=importEpoch;
    if(!file||!teamMode)return;
    if(file.size>20*1024*1024||!/\.(md|txt|json)$/i.test(file.name)){
      $('review-feedback').textContent='20MB 이하의 TXT, MD, JSON 파일을 선택하세요.';return;
    }
    try{
      const data=await file.arrayBuffer();
      if(epoch!==importEpoch||phonePending||!teamMode)return;
      transcripts=readHistory(file.name,new TextDecoder('utf-8',{fatal:true}).decode(data));
      if(!transcripts.length)throw Error('empty');
      const select=$('review-choice');
      transcripts.forEach((x,i)=>select.add(new Option(x.label,String(i))));
      if(transcripts.length===1){select.value='0';select.onchange();}
      else $('review-feedback').textContent='이 요청에 필요한 대화 한 건을 선택하세요.';
    }catch{$('review-feedback').textContent='대화 형식을 읽지 못했습니다. UTF-8 텍스트로 저장해 주세요.';}
  };
  $('review-choice').onchange=()=>{
    const item=transcripts[$('review-choice').value];
    $('review-preview').textContent=item?.body||'';
    $('review-feedback').textContent=item?'선택한 본문 '+item.body.length+'자 · 추가한 후 전송 전에 수정할 수 있습니다.':'';
  };
  $('review-add').onclick=()=>{
    const item=transcripts[$('review-choice').value];
    if(!item||!teamMode||phonePending)return;
    const next=(phoneText.value+'\n\n[검토 자료]\n'+item.body).trim();
    if(next.length>24000){$('review-feedback').textContent='합계가 24,000자를 초과해 추가하지 않았습니다. 필요한 범위만 파일로 준비하세요.';return;}
    phoneText.value=next;resetImport();$('review-import').open=false;reviewCommand();phoneText.focus();
  };
  let phoneWorkers=[],recording=null,phoneEpoch=0,phoneRequest=null,lastRoom=null,phonePending=false;
  const phoneForm=$('phone-form'),phoneStatus=$('phone-status'),phoneText=$('phone-text');
  initOwnerDevice(null,msg=>{phoneStatus.textContent=msg;},'');
  function reviewCommand(){
    const worker=$('phone-worker'),mode=$('phone-mode');
    $('review-count').textContent=phoneText.value.length.toLocaleString('ko-KR')+' / 24,000자 · 공유할 수 있는 자료만 포함하세요.';
    $('phone-review').textContent=worker.value?[
      worker.selectedOptions[0].text,$('phone-folder').value,teamMode?'Claude · Gemini · Codex':$('phone-provider').value,
      mode.selectedOptions[0].text,phoneText.value.trim()].filter(Boolean).join(' · '):'';
  }
  phoneForm.addEventListener('input',reviewCommand);
  phoneForm.addEventListener('change',reviewCommand);
  async function signCommand(command){
    if(!window.SimpleWebAuthnBrowser?.browserSupportsWebAuthn())throw Error('MOBILE_UNSUPPORTED');
    const work=async()=>{
      const method=selectedMethod();
      phoneStatus.textContent=waitingFor(method);
      const options=await api('/v2/rooms/api/mobile/options',{method:'POST',body:command});
      const response=await window.SimpleWebAuthnBrowser.startAuthentication({
        optionsJSON:deviceOptions(options.optionsJSON,{method})
      });
      return {...command,challenge_id:options.challenge_id,response};
    };
    if(!navigator.locks?.request)return work();
    return navigator.locks.request('rian-owner-passkey',{ifAvailable:true},lock=>{
      if(!lock)throw Error('MOBILE_BUSY');
      return work();
    });
  }
  function options(id,hint,values){
    const el=$(id),old=el.value;
    el.replaceChildren(new Option(hint,''));
    for(const [id,label] of values)el.add(new Option(label,id));
    if(values.some(([id])=>id===old))el.value=old;
  }
  function phoneChoices(){
    const b=phoneWorkers.find(x=>x.worker_id===$('phone-worker').value);
    const names={codex:'Codex','claude-code':'Claude Code',antigravity:'Gemini', 'ollama-local':'Ollama'};
    options('phone-folder','작업 폴더 선택',(b?.workspace_hints||[]).map(x=>[x,x]));
    if(teamMode){
      const ready=b&&['claude-code','antigravity','codex'].every(p=>b.providers?.[p]?.authOk&&b.providers[p].executable_verified!==false);
      $('phone-provider').replaceChildren(new Option('공동 검토','review-team-v1'));
      $('phone-mode').value='read-only';
      phoneStatus.textContent=b&&!ready?'이 PC에서 Claude Code, Gemini, Codex 세 가지를 모두 연결해야 합니다.':'';
      return;
    }
    options('phone-provider','AI 선택',Object.entries(b?.providers||{}).filter(([k,v])=>
      Object.hasOwn(names,k)&&v.authOk&&v.executable_verified!==false).map(([k])=>[k,names[k]]));
  }
  async function loadPhone(){
    if(phonePending)return;
    const epoch=++phoneEpoch;
    try{
      const [fleet,list]=await Promise.all([api('/v2/rooms/api/providers'),api('/v2/rooms/api/rooms')]);
      if(epoch!==phoneEpoch||activeView!=='mobile')return;
      phoneWorkers=fleet.bridges.filter(x=>x.online);
      const projects=[...new Set(list.rooms.map(x=>x.project_id))];
      options('phone-project','프로젝트 선택',projects.map(x=>[x,x]));
      if(projects.length===1)$('phone-project').value=projects[0];
      if(pendingProject){
        if(projects.includes(pendingProject))$('phone-project').value=pendingProject;
        else {phoneText.value='';resetImport();}
        pendingProject=null;
      }
      options('phone-worker','실행할 PC 선택',phoneWorkers.map(b=>[b.worker_id,b.hostname+' · '+b.worker_id]));
      if(teamMode&&phoneWorkers.length===1)$('phone-worker').value=phoneWorkers[0].worker_id;
      phoneChoices();reviewCommand();
      if(!phoneWorkers.length)phoneStatus.textContent='사용 가능한 PC가 없습니다.';
    }catch(e){phoneStatus.textContent=readableError(e.message);}
  }
  $('phone-worker').onchange=()=>{
    $('phone-folder').value=$('phone-provider').value='';
    phoneChoices();reviewCommand();
  };
  $('phone-project').onchange=()=>{
    resetImport();pendingProject=null;$('phone-worker').value='';phoneChoices();
    $('phone-mode').value='read-only';
    phoneText.value='';phoneStatus.textContent='';$('phone-result').hidden=true;stopDictation();reviewCommand();
  };
  function stopDictation(){
    const old=recording;recording=null;
    $('phone-mic').textContent='음성 입력';
    if(old)old.abort();
  }
  const Recognition=window.SpeechRecognition||window.webkitSpeechRecognition;
  $('phone-mic').hidden=!Recognition;
  $('phone-mic').onclick=()=>{
    if(recording){stopDictation();return;}
    const rec=new Recognition();recording=rec;
    rec.lang='ko-KR';rec.continuous=false;rec.interimResults=false;
    rec.onresult=e=>{
      if(recording!==rec||activeView!=='mobile')return;
      const text=e.results[0][0].transcript;
      phoneText.value=(phoneText.value+' '+text).trim();reviewCommand();phoneText.focus();reviewCommand();
      phoneStatus.textContent='입력한 문장과 작업 대상을 확인하세요.';
    };
    rec.onerror=()=>{if(recording===rec)phoneStatus.textContent='키보드의 마이크로 입력해 주세요.';};
    rec.onend=()=>{if(recording===rec){recording=null;$('phone-mic').textContent='음성 입력';}};
    try{rec.start();$('phone-mic').textContent='듣기 중지';}
    catch{stopDictation();phoneStatus.textContent='키보드의 마이크로 입력해 주세요.';}
  };
  $('phone-result').onclick=()=>{if(lastRoom){switchView('rooms');openRoom(lastRoom);}};
  phoneForm.onsubmit=async e=>{
    e.preventDefault();
    if(phonePending)return;
    stopDictation();
    const data=Object.fromEntries(new FormData(phoneForm));
    data.prompt=data.prompt.trim();
    if(!data.prompt||!phoneForm.reportValidity())return;
    if(teamMode){
      if(data.target_provider!=='review-team-v1'||data.sandbox!=='read-only')return;
      if(data.prompt.length>24000){phoneStatus.textContent='24,000자 이내로 요청하세요.';return;}
      const b=phoneWorkers.find(x=>x.worker_id===data.fleet_device_id);
      if(!['claude-code','antigravity','codex'].every(p=>b?.providers?.[p]?.authOk&&b.providers[p].executable_verified!==false)){
        phoneStatus.textContent='세 AI가 모두 연결된 PC를 선택하세요.';return;
      }
    }else if(data.target_provider==='review-team-v1')return;
    const signature=JSON.stringify(data);
    reviewCommand();
    ++phoneEpoch; // An earlier fleet refresh must not change the target during verification.
    if(phoneRequest?.signature!==signature)phoneRequest={signature,id:crypto.randomUUID()};
    phonePending=true;
    for(const el of phoneForm.elements)el.disabled=true;
    try{
      const approved=await signCommand({...data,confirm:true,idempotency_key:phoneRequest.id});
      phoneStatus.textContent='서명을 확인하고 있습니다.';
      const r=await api('/v2/rooms/api/mobile',{method:'POST',body:approved});
      phoneRequest=null;lastRoom=r.room_id;resetImport();
      phoneText.value='';$('phone-mode').value='read-only';reviewCommand();
      $('phone-result').hidden=false;
      phoneStatus.textContent='작업 접수 · '+r.fleet_device_id;
      await loadRooms();
      if(activeView==='mobile'){phonePending=false;switchView('rooms');await openRoom(r.room_id);}
    }catch(e){
      phoneStatus.textContent=interrupted(e)?'인증을 마치지 않아 실행 요청을 보내지 않았습니다. '+retryAdvice():
        e instanceof TypeError?'연결이 끊겼습니다. 재시도 전에 작업방에서 접수 여부를 확인하세요.':readableError(e.message);
    }
    finally{phonePending=false;for(const el of phoneForm.elements)el.disabled=false;}
  };

  // --- 0. Unified AI Hub (Web Live + Local CLI + Official API strictly separated) ---
  let hubState = null;
  let hubEpoch = 0;
  let webRequest = null;
  function configureWebRoom(){
    const web=$('hub-exec-path').value==='web_live';
    const room=$('hub-panel-room');
    const focus=$('hub-focus-ai');
    room.hidden=!web;
    for(const option of focus.options){
      if(!['codex','chatgpt-web'].includes(option.value))continue;
      option.hidden=option.disabled=web?option.value==='codex':option.value==='chatgpt-web';
      if(option.selected && option.disabled)focus.value='';
    }
    const rooms=hubState?.execution_paths?.web_live?.panel_rooms || [];
    const prev=room.value;
    room.replaceChildren(new Option(rooms.length?'웹 패널 작업방 선택':'연결된 웹 패널 없음',''));
    for(const r of rooms)room.add(new Option(r.name+' · '+r.providers.join(', '),r.room_id));
    room.value=rooms.some(r=>r.room_id===prev)?prev:'';
  }
  $('hub-exec-path').addEventListener('change',configureWebRoom);
  async function loadHub(projectOverride = null) {
    try {
      const pid = projectOverride || $('hub-project')?.value || current?.project_id || '';
      const q = pid ? '?project_id=' + encodeURIComponent(pid) : '';
      const epoch=++hubEpoch;
      const data=await api('/v2/rooms/api/hub' + q);
      if(epoch!==hubEpoch)return;
      hubState=data;
      renderHub();
    } catch (e) {
      notice('통합 제어 상태를 불러오지 못했습니다: ' + e.message, true);
    }
  }

  function renderHub() {
    if (!hubState) return;
    const sel = $('hub-project');
    if (sel) {
      sel.innerHTML = (hubState.projects || [hubState.project_id]).map(p =>
        '<option value="' + esc(p) + '"' + (p === hubState.project_id ? ' selected' : '') + '>프로젝트: ' + esc(p) + '</option>'
      ).join('');
    }
    configureWebRoom();
    const webServices = hubState.execution_paths?.web_live?.services || [];
    const eem = hubState.execution_paths?.local_cli?.eem_pc || {};
    const cliProvs = hubState.execution_paths?.local_cli?.providers || [];
    const apiPath = hubState.execution_paths?.official_api || {};
    const anyAutoSync = webServices.some(s => s.connected && s.auto_sync && !s.sync_paused);
    const toggleBtn = $('hub-autosync-btn');
    if (toggleBtn) toggleBtn.textContent = anyAutoSync ? '서버 수집 허용 중 · 일시정지' : '자동 동기화 OFF (클릭해 켜기)';

    const labelMap = {'chatgpt-web': 'ChatGPT 웹', 'claude-web': 'Claude 웹', 'gemini-web': 'Gemini 웹'};
    const cards = webServices.map(s => {
      const dotCls = s.connected ? (s.sync_paused ? '' : 'ready') : '';
      const stateTxt = s.connected ? (s.live_panel_active ? '패널 등록됨' : '주소만 등록됨') : '○ 미연결';
      const syncTxt = s.connected ? (s.sync_paused ? '일시정지' : (s.auto_sync ? '서버 수집 허용 · 패널에서 별도 시작' : '수동')) : '웹 대화 미연결';
      const detail = [
        s.title ? '제목: ' + s.title : '',
        s.last_sync_at ? '최근: ' + displayTime(s.last_sync_at) : '',
        s.pending_count ? '대기 ' + s.pending_count + '건' : '',
        s.last_error ? '오류: ' + s.last_error + ' (재시도 ' + s.retry_count + ')' : '',
      ].filter(Boolean).join(' · ');
      return '<div class="metric">' +
        '<div class="row-between"><span class="muted">' + esc(labelMap[s.provider] || s.provider) + '</span><span class="badge">① 웹 대화</span></div>' +
        '<strong><span class="dot ' + dotCls + '"></span> ' + esc(stateTxt) + '</strong>' +
        '<small>' + esc(syncTxt + (detail ? ' · ' + detail : '')) + '</small></div>';
    });
    const readyClis = cliProvs.filter(p => p.online).map(p => p.provider + (p.version ? ' ' + p.version.split(' ')[0] : ''));
    cards.push(
      '<div class="metric">' +
      '<div class="row-between"><span class="muted">' + esc(eem.hostname || 'EEM PC') + '</span><span class="badge ok">② 로컬 CLI</span></div>' +
      '<strong><span class="dot ' + (eem.online ? 'ready' : 'error') + '"></span> ' + (eem.online ? '● 온라인' : '● 오프라인') + '</strong>' +
      '<small>' + esc(readyClis.length ? readyClis.join(' · ') : '연결된 로컬 CLI 없음') + '</small></div>'
    );
    cards.push(
      '<div class="metric">' +
      '<div class="row-between"><span class="muted">공식 API 경로</span><span class="badge quota">③ API</span></div>' +
      '<strong>' + (apiPath.enabled ? '활성화됨' : '비활성화 (비용 0원)') + '</strong>' +
      '<small>' + esc(apiPath.cost || '') + '</small></div>'
    );
    $('hub-status-grid').innerHTML = cards.join('');

    const histBox = $('hub-history');
    const reviews = hubState.recent_reviews || [];
    histBox.innerHTML = reviews.length
      ? reviews.map(r => '<div class="exec-row">' +
          '<div class="row-between"><strong>' + esc(r.name) + '</strong><span class="badge">' + esc(r.state) + ' · ' + r.tasks_done + '/' + r.tasks_total + '</span></div>' +
          (r.final_summary ? '<small>' + esc(r.final_summary.slice(0, 220)) + '</small>' : '<small class="muted">완료된 최종안 대기 중</small>') +
          '<div class="row"><button type="button" class="secondary" data-hub-open-room="' + esc(r.room_id) + '">작업방 열기</button></div></div>').join('')
      : '<div class="empty">이 프로젝트(' + esc(hubState.project_id) + ')에 기록된 검토 이력이 없습니다.</div>';
  }

  async function executeHubCommand(modeOverride = null) {
    if (!hubState) await loadHub();
    const projectId = $('hub-project')?.value || hubState?.project_id || 'lab-sample';
    const command = ($('hub-command')?.value || '').trim() || (modeOverride === 'recall_history' ? '이 프로젝트의 이전 검토 결과를 불러와.' : '현재 자료를 검토해 주세요.');
    const draftText = ($('hub-draft')?.value || '').trim();
    const executionPath = $('hub-exec-path')?.value || 'local_cli';
    const focusProvider = $('hub-focus-ai')?.value || null;
    const roomId = executionPath === 'web_live'
      ? $('hub-panel-room').value
      : (modeOverride === 'apply_selected' ? (current?.room_id || null) : null);
    if(projectId!==hubState?.project_id)return notice('프로젝트 정보를 다시 확인해 주세요.',true);
    let requestKey='hub-'+crypto.randomUUID();
    if(executionPath==='web_live' && modeOverride!=='recall_history'){
      const room=hubState.execution_paths.web_live.panel_rooms.find(r=>r.room_id===roomId);
      if(!room)return notice('먼저 대상 패널을 연결하고 작업방을 직접 선택하세요.',true);
      if(!draftText && !$('hub-command').value.trim())return notice('검토 자료 또는 지시를 입력하세요.',true);
      const contents=JSON.stringify([projectId,roomId,command,draftText,modeOverride,focusProvider]);
      if(webRequest?.contents===contents){
        if(webRequest.done)return notice('같은 요청이 이미 패널에 등록됐습니다. 대화별 수신 상태를 확인하세요.');
        requestKey=webRequest.key;
      }
      if(!confirm(projectId+' · '+room.name+'\n대상 '+(focusProvider||room.providers.join(', '))+'\n이 작업방에 요청을 기록하고 대상 패널에 표시합니다. 사이트 전송은 직접 확인합니다.'))return;
      webRequest={contents,key:requestKey};
    }
    await action(async () => {
      const res = await api('/v2/rooms/api/hub/command', {
        method: 'POST',
        body: {
          project_id: projectId,
          room_id: roomId,
          command,
          draft_text: draftText,
          mode: modeOverride,
          focus_provider: focusProvider,
          execution_path: executionPath,
          idempotency_key: requestKey,
        },
      });
      if(webRequest?.key===requestKey)webRequest.done=true;
      if($('hub-project').value!==projectId)return;
      const out = $('hub-output');
      if (res.delivery_state==='panel_queued') {
        out.textContent='#'+res.message_seq+' · '+res.linked_web_services.map(x=>x.provider).join(', ')+' · '+res.notice;
      } else if (res.mode === 'recall_history') {
        out.innerHTML = res.reviews?.length
          ? res.reviews.map(rv => '<div class="card"><strong>' + esc(rv.name) + ' · ' + esc(rv.final_title) + '</strong><pre style="white-space:pre-wrap;margin-top:8px">' + esc(rv.final_text) + '</pre></div>').join('')
          : '<div class="empty">이 프로젝트의 이전 완료 검토가 없습니다.</div>';
      } else {
        out.innerHTML = '<div class="card"><strong>실행 접수됨 (' + esc(res.mode) + ' · 경로: ' + esc(res.execution_path) + ')</strong>' +
          '<small>작업방 ' + esc(res.room_id || '-') + ' · SHA-256 ' + esc(String(res.content_sha256 || '').slice(0, 16)) + '</small>' +
          (res.room_id ? '<div class="row" style="margin-top:8px"><button type="button" data-hub-open-room="' + esc(res.room_id) + '">실행 작업방 열기</button></div>' : '') +
          '</div>';
      }
      await loadHub(projectId);
    }, modeOverride === 'recall_history' ? '이전 검토 결과 조회 완료' : 'AI 협업 명령 접수 완료');
  }

  $('hub-project')?.addEventListener('change', () => {
    $('hub-draft').value=$('hub-command').value=$('hub-panel-room').value='';
    $('hub-output').replaceChildren();
    webRequest=null;
    loadHub($('hub-project').value);
  });
  $('hub-refresh')?.addEventListener('click', () => loadHub());
  $('hub-run-nl')?.addEventListener('click', () => executeHubCommand(null));
  $('hub-autosync-btn')?.addEventListener('click', async () => {
    const pid = $('hub-project')?.value || hubState?.project_id;
    if (!pid) return;
    const webServices = hubState?.execution_paths?.web_live?.services || [];
    const anyOn = webServices.some(s => s.connected && s.auto_sync && !s.sync_paused);
    await action(async () => {
      const r = await api('/v2/rooms/api/hub/sync-toggle', {method: 'POST', body: {project_id: pid, auto_sync: !anyOn, paused: anyOn}});
      hubState = r.hub;
      renderHub();
    }, anyOn ? '프로젝트 자동 동기화를 일시정지했습니다.' : '프로젝트 자동 동기화를 켰습니다.');
  });
  $('hub-stop-btn')?.addEventListener('click', async () => {
    const pid = $('hub-project')?.value || hubState?.project_id;
    if (!pid || !confirm('이 프로젝트(' + pid + ')의 진행 중인 AI 작업을 모두 중지할까요?')) return;
    await action(async () => {
      const r = await api('/v2/rooms/api/hub/stop', {method: 'POST', body: {project_id: pid}});
      notice('중지 요청 완료 (' + (r.stopped?.length || 0) + '개 작업방)');
      await loadHub(pid);
    });
  });
  $('view-hub')?.addEventListener('click', ev => {
    const modeBtn = ev.target.closest('[data-hub-mode]');
    if (modeBtn) { executeHubCommand(modeBtn.dataset.hubMode); return; }
    const openBtn = ev.target.closest('[data-hub-open-room]');
    if (openBtn) { switchView('rooms'); openRoom(openBtn.dataset.hubOpenRoom); }
  });

  // Event wiring
  document.querySelector('.main-nav').addEventListener('click', ev => {
    const b = ev.target.closest('[data-view]');
    if (b) switchView(b.dataset.view);
  });
  $('rooms-list').addEventListener('click', ev => {
    const b = ev.target.closest('[data-open-room]');
    if (b) openRoom(b.dataset.openRoom);
  });
  $('create-room-form').addEventListener('submit', async ev => {
    ev.preventDefault();
    const form = ev.target, data = Object.fromEntries(new FormData(form).entries());
    if (!data.workspace_path) delete data.workspace_path;
    await action(async () => {
      const {room} = await api('/v2/rooms/api/rooms', {method: 'POST', body: data});
      form.reset();
      $('create-room-panel').open = false;
      await loadRooms();
      await openRoom(room.room_id);
    }, '작업방 생성 완료');
  });

  $('room-detail').addEventListener('submit', async ev => {
    ev.preventDefault();
    if (!current || busy) return;
    const form = ev.target, id = current.room_id, path = '/v2/rooms/api/rooms/' + id, body = Object.fromEntries(new FormData(form).entries());
    if(form.id==='sync-form'){
      const grant=current.chrome_sync;
      if(!grant)return;
      const input=$('sync-text'),button=form.querySelector('button');
      const prompt=input.value.trim();
      if(form.lastPrompt!==prompt||form.lastGrant!==grant.id){
        form.lastPrompt=prompt;form.lastGrant=grant.id;form.request=crypto.randomUUID();
      }
      input.disabled=button.disabled=true;
      await action(async()=>{
        await api('/v2/rooms/api/chrome/sync-submit',{method:'POST',body:{
          id:grant.id,project:current.project_id,room:id,request:form.request,prompt}});
        input.value='';form.lastPrompt=null;
      },'3사 전송 대기열에 등록했습니다.');
      input.disabled=button.disabled=false;
      return;
    }
    if (form.id === 'ask-form' && current.mobile_worker) {
      switchView('mobile');
      $('phone-text').value=body.body||'';
      notice('PC와 폴더를 다시 확인하고 휴대폰 명령에서 실행하세요.');
      return;
    }
    if (form.id === 'ask-form') {
      // Auto-select mentioned participant if user typed @name
      const mentions = extractMentions(body.body);
      if (mentions.includes('all') || mentions.includes('전체ai')) body.participant_id = 'all';
      else if (mentions.length) {
        const hit = current.participants.find(p => eligible(p) && mentions.some(m => p.display_name.toLowerCase().includes(m) || p.provider.toLowerCase() === m));
        if (hit) body.participant_id = hit.participant_id;
      }
      if (body.participant_id === 'all' && !confirm('연결된 읽기 전용 AI ' + broadcastTargets(current).length + '명에게 질문을 보낼까요?')) return;
      body.idempotency_key = 'ui-' + id.slice(0, 8) + '-' + Date.now();
      if (!body.fleet_device_id) delete body.fleet_device_id;
      const send = $('ask-send'); send.disabled = true;
      const ok = await action(async () => {
        const result = await api(path + '/ask', {method: 'POST', body});
        drafts.delete(id);
        if (selected === id && $('ask-body')) $('ask-body').value = '';
        notice(result.coordinated ? '총괄 AI가 병렬 분배·교차검토·취합 작업을 등록했습니다.' : (result.queued?.length || 1) + '개 AI에 지시를 전달했습니다.');
      });
      if (selected === id && current) updateTargets(current);
      if (!ok && selected === id && $('ask-body')) $('ask-body').focus();
    } else if (form.id === 'intervene-form') {
      await action(async () => { await api(path + '/intervene', {method: 'POST', body: {action: 'steer', note: body.note}}); form.reset(); }, '중간 지시 전달 완료');
    }
  });

  $('room-detail').addEventListener('click', async ev => {
    const b = ev.target.closest('button');
    if (!b || !current || (b.type === 'submit' && b.closest('form')) || busy) return;
    if (b.dataset.webOpen) { webPanel.show(); return; }
    if (b.dataset.gotoInvite) { switchView('providers'); return; }
    if (b.dataset.copyRoomLink) {
      const link = location.origin + '/v2/rooms';
      try { await navigator.clipboard.writeText(link); notice('작업방 링크를 복사했습니다: ' + link); }
      catch { notice('작업방 링크: ' + link); }
      return;
    }
    if (b.dataset.mention) {
      const ta = $('ask-body');
      if (ta) { ta.value = (ta.value ? ta.value + ' ' : '') + '@' + b.dataset.mention + ' '; ta.focus(); }
      const sel = $('ask-target');
      if (sel && b.dataset.mentionId && [...sel.options].some(o => o.value === b.dataset.mentionId && !o.disabled)) sel.value = b.dataset.mentionId;
      return;
    }
    const id = current.room_id, path = '/v2/rooms/api/rooms/' + id, command = b.dataset.command;
    let target = null, body = null, message = '';
    if (b.dataset.setCoord) { target = '/coordinator'; body = {participant_id: b.dataset.setCoord}; message = '총괄 AI 변경 완료'; }
    else if (b.dataset.handoffBtn) {
      const tid = b.dataset.handoffBtn;
      const sel = [...document.querySelectorAll('[data-handoff-target]')].find(x => x.dataset.handoffTarget === tid);
      if (!sel || !sel.value) return;
      target = '/handoff'; body = {task_id: tid, to_participant_id: sel.value, trigger: 'MANUAL_REQUEST', reason: '소유자 화면 인계'}; message = '작업 인계 완료';
    } else if (b.dataset.cancelTask) {
      if (!confirm('이 작업을 취소할까요?')) return;
      target = '/intervene'; body = {action: 'cancel_task', task_id: b.dataset.cancelTask}; message = '취소 요청 전달 완료';
    } else if (command === 'auto-dist') { target = '/tasks'; body = {auto_distribute: true}; message = '업무 분배 완료'; }
    else if (command === 'run-all') { target = '/run'; body = {auto_aggregate: true}; message = '실행 시작'; }
    else if (command === 'aggregate') { target = '/aggregate'; body = {}; message = '취합 요청 완료'; }
    else if (['pause', 'resume', 'stop'].includes(command)) {
      if (command === 'stop' && !confirm('작업방을 중단할까요?')) return;
      target = '/intervene'; body = {action: command}; message = '요청 전달 완료';
    }
    if (!target) return;
    b.disabled = true;
    await action(() => api(path + target, {method: 'POST', body}), message);
    if (b.isConnected) b.disabled = false;
  });

  // Providers / Invite view events
  $('provider-search').addEventListener('input', ev => { providerQuery = ev.target.value; renderProviderCatalog(); });
  $('provider-categories').addEventListener('click', ev => {
    const b = ev.target.closest('[data-cat]');
    if (!b) return;
    activeCategory = b.dataset.cat;
    renderProviderCategories();
    renderProviderCatalog();
  });
  $('view-providers').addEventListener('click', async ev => {
    const b = ev.target.closest('button');
    if (!b) return;
    if (b.id === 'refresh-providers') { await loadProviders(); notice('AI 연결 상태를 갱신했습니다.'); return; }
    if (b.dataset.selectInvite) { selectedInviteProvider = b.dataset.selectInvite; latestInviteResult = null; renderInviteDrawer(); return; }
    if (b.dataset.closeDrawer) { selectedInviteProvider = null; renderInviteDrawer(); return; }
    if (b.dataset.copyInvite) {
      const txt = $('latest-join-phrase')?.textContent || '';
      try { await navigator.clipboard.writeText(txt); notice('초대 문구를 복사했습니다.'); } catch { notice('초대 문구를 직접 복사하세요.'); }
      return;
    }
    if (b.dataset.revokeInvite && current) {
      await action(() => api('/v2/rooms/api/rooms/' + current.room_id + '/invites/' + b.dataset.revokeInvite + '/revoke', {method: 'POST'}), '초대를 철회했습니다.');
      renderActiveInvites();
    }
  });
  $('view-providers').addEventListener('submit', async ev => {
    if (ev.target.id !== 'provider-invite-form' || !current) return;
    ev.preventDefault();
    const mode = ev.submitter?.dataset?.inviteMode || 'invite';
    const data = Object.fromEntries(new FormData(ev.target).entries());
    if (mode === 'participant') {
      await action(async () => {
        await api('/v2/rooms/api/rooms/' + current.room_id + '/participants', {method: 'POST', body: data});
        selectedInviteProvider = null;
        renderInviteDrawer();
      }, 'AI를 작업방에 추가했습니다.');
    } else {
      await action(async () => {
        const res = await api('/v2/rooms/api/rooms/' + current.room_id + '/invites', {method: 'POST', body: data});
        latestInviteResult = res.invite;
        renderInviteDrawer();
        renderActiveInvites();
      }, '작업방 전용 1회 초대 문구를 발급했습니다.');
    }
  });

  // Executions & Devices view events
  $('refresh-executions').addEventListener('click', loadExecutions);
  $('exec-filter-device').addEventListener('change', loadExecutions);
  $('exec-filter-state').addEventListener('change', loadExecutions);
  $('refresh-devices').addEventListener('click', async () => { await loadProviders(); notice('장치 상태를 갱신했습니다.'); });
  $('executions-list').addEventListener('click', async ev => {
    const b = ev.target.closest('button');
    if (!b) return;
    if (b.dataset.jumpRoom) { switchView('rooms'); await openRoom(b.dataset.jumpRoom); return; }
    if (b.dataset.execCancel) {
      const [rid, tid] = b.dataset.execCancel.split(':');
      if (!confirm('이 원격 실행 작업을 취소할까요?')) return;
      await action(() => api('/v2/rooms/api/rooms/' + rid + '/intervene', {method: 'POST', body: {action: 'cancel_task', task_id: tid}}), '원격 작업을 취소했습니다.');
    }
  });

  if(location.hash==='#review')switchView('review');
  else if(location.hash==='#mobile')switchView('mobile');
  loadProviders();
  loadRooms().then(async()=>{
    const match=/^#room=([a-f0-9-]{36})(&panels=1)?$/.exec(location.hash);
    if(!match)return;
    if(!selected)await openRoom(match[1]);
    if(match[2]&&rendered===match[1]&&selected===match[1])webPanel?.show(true);
  }).catch(e => notice(readableError(e.message), true));
  setInterval(loadProviders, 20000);
  setInterval(refresh, 12000);
})();
