(function () {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const $ = id => document.getElementById(id);
  let selectedRoomId = null;
  let es = null;

  function notice(msg) {
    $('notice').textContent = msg;
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: opts.body ? {'content-type': 'application/json'} : {},
      ...opts,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw Error(data.error || `HTTP_${res.status}`);
    return data;
  }

  function badgeClass(state) {
    if (state === 'OK' || state === 'JOINED' || state === 'COMPLETED') return 'ok';
    if (state === 'QUOTA_LIMITED' || state === 'QUOTA_EXCEEDED' || state === 'RATE_LIMITED') return 'quota';
    if (state === 'AUTH_ERROR' || state === 'ERROR' || state === 'FAILED') return 'auth';
    if (state === 'ACTIVE' || state === 'RUNNING' || state === 'AGGREGATING') return 'running';
    return '';
  }

  async function loadProviders() {
    try {
      const {providers} = await api('/v2/rooms/api/providers');
      $('providers').innerHTML = Object.entries(providers).map(([k, p]) =>
        `<span class="badge ${badgeClass(p.healthCode)}">${esc(k)}: ${esc(p.healthCode)}${p.version ? ' · ' + esc(p.version) : ''}</span>`
      ).join('');
    } catch (e) {
      $('providers').textContent = '공급자 확인 실패: ' + e.message;
    }
  }

  async function loadRooms() {
    const {rooms} = await api('/v2/rooms/api/rooms');
    const el = $('rooms-list');
    if (!rooms.length) {
      el.textContent = '생성된 작업방이 없습니다.';
      return;
    }
    el.innerHTML = rooms.map(r => `
      <div class="list-item">
        <div><strong>${esc(r.name)}</strong> <span class="badge ${badgeClass(r.state)}">${esc(r.state)}</span></div>
        <div class="muted">프로젝트: ${esc(r.project_id)} · AI ${r.counts.participants} · 완료 ${r.counts.tasks_done}/${r.counts.tasks_total}</div>
        <button data-open-room="${esc(r.room_id)}">열기</button>
      </div>
    `).join('');
    el.querySelectorAll('[data-open-room]').forEach(btn => {
      btn.addEventListener('click', () => openRoom(btn.getAttribute('data-open-room')));
    });
  }

  async function openRoom(roomId) {
    selectedRoomId = roomId;
    if (es) { es.close(); es = null; }
    const {room} = await api(`/v2/rooms/api/rooms/${roomId}?include_content=1`);
    renderRoom(room);
    es = new EventSource(`/v2/rooms/api/rooms/${roomId}/events?stream=1`);
    es.onmessage = () => refreshSelected();
    ['task.progress', 'message.posted', 'artifact.published', 'handoff.created', 'room.state', 'participant.quota_error', 'participant.auth_error'].forEach(t => {
      es.addEventListener(t, () => refreshSelected());
    });
  }

  async function refreshSelected() {
    if (!selectedRoomId) return;
    try {
      const {room} = await api(`/v2/rooms/api/rooms/${selectedRoomId}?include_content=1`);
      renderRoom(room);
      loadRooms();
    } catch {}
  }

  function renderRoom(room) {
    const coord = room.participants.find(p => p.participant_id === room.coordinator_id);
    const pOptions = room.participants.map(p => `<option value="${esc(p.participant_id)}">${esc(p.display_name)} (${esc(p.provider)} / ${esc(p.role)})</option>`).join('');
    $('room-detail').innerHTML = `
      <section>
        <div class="row">
          <h2>${esc(room.name)}</h2>
          <span class="badge ${badgeClass(room.state)}">${esc(room.state)}</span>
          <span class="badge">프로젝트: ${esc(room.project_id)}</span>
          <span class="badge">공동 기억 rev ${room.memory_head_revision}</span>
        </div>
        <p>${esc(room.goal)}</p>
        <div class="muted">총괄 AI: <strong>${coord ? esc(coord.display_name + ' (' + coord.provider + ')') : '미지정'}</strong></div>
        ${room.intervention_note ? `<div class="list-item"><strong>사용자 개입 지시:</strong> ${esc(room.intervention_note)}</div>` : ''}
        <div class="row" style="margin-top:10px">
          <button id="btn-auto-dist">업무 자동 분배</button>
          <button id="btn-run-all">병렬 실행 및 자동 취합</button>
          <button id="btn-aggregate" class="secondary">최종 결과 취합</button>
          <button id="btn-pause" class="warn">일시 정지</button>
          <button id="btn-stop" class="danger">작업 중단</button>
        </div>
      </section>

      <section>
        <h3>참여 AI 및 상태 (사용량 한도 · 인증 오류 실시간 표시)</h3>
        ${room.participants.map(p => `
          <div class="list-item">
            <span class="badge ${badgeClass(p.invite_state)}">${esc(p.invite_state)}</span>
            <strong>${esc(p.display_name)}</strong> (${esc(p.provider)} · 역할: ${esc(p.role)}${p.model ? ' · 모델: ' + esc(p.model) : ''} · ${esc(p.sandbox)})
            ${p.health_code !== 'OK' ? `<span class="badge ${badgeClass(p.health_code)}">${esc(p.health_code)}: ${esc(p.health_message)}</span>` : ''}
            <button class="secondary" data-set-coord="${esc(p.participant_id)}">총괄 지정</button>
          </div>
        `).join('') || '<div class="muted">초대된 AI가 없습니다.</div>'}
        <form id="invite-form" class="row" style="margin-top:10px">
          <select name="provider"><option value="claude-code">Claude Code</option><option value="codex">Codex</option><option value="antigravity">Antigravity</option><option value="chatgpt-web">ChatGPT Web</option><option value="claude-web">Claude Web</option><option value="mcp-external">MCP External</option></select>
          <input name="display_name" placeholder="표시 이름" required>
          <select name="role"><option value="researcher">조사 (researcher)</option><option value="implementer">구현 (implementer)</option><option value="reviewer">검수 (reviewer)</option><option value="coordinator">총괄 (coordinator)</option></select>
          <input name="model" placeholder="모델 (선택)">
          <select name="sandbox"><option value="read-only">read-only</option><option value="workspace-write">workspace-write</option></select>
          <button type="submit">AI 초대 및 참여</button>
        </form>
      </section>

      <section>
        <h3>작업 분배 · 실시간 진행 상태 · AI 인계</h3>
        ${room.tasks.map(t => {
          const ap = room.participants.find(p => p.participant_id === t.assignee_id);
          return `<div class="list-item">
            <span class="badge ${badgeClass(t.state)}">${esc(t.state)}</span>
            <span class="badge">Wave ${t.wave}</span>
            <strong>${esc(t.title)}</strong> (${esc(t.kind)}) — 담당: ${ap ? esc(ap.display_name) : '미지정'}
            <div class="progress"><div style="width:${t.progress_pct}%"></div></div>
            <div class="muted">${t.progress_pct}% · ${esc(t.progress_stage)}${t.error_code ? ' · 오류: ' + esc(t.error_code) : ''}</div>
            ${room.participants.length > 1 ? `<div class="row"><select data-handoff-target="${esc(t.task_id)}" style="width:auto">${pOptions}</select><button class="secondary" data-handoff-btn="${esc(t.task_id)}">다른 AI로 인계</button><button class="danger" data-cancel-task="${esc(t.task_id)}">작업 취소</button></div>` : ''}
          </div>`;
        }).join('') || '<div class="muted">등록된 작업이 없습니다.</div>'}
      </section>

      <section>
        <h3>사용자 중간 개입</h3>
        <form id="intervene-form" class="row">
          <input name="note" placeholder="진행 중인 작업에 즉시 반영할 지시사항 입력" required>
          <button type="submit" class="warn">개입 지시 전달</button>
        </form>
      </section>

      <section>
        <h3>작업 결과물 및 버전 관리</h3>
        ${room.artifacts.map(a => `
          <div class="list-item">
            <strong>${esc(a.artifact_key)} v${a.version}</strong> — ${esc(a.title)} <span class="badge">sha256:${esc(a.sha256.slice(0, 10))}</span>
            ${a.memory_revision ? `<span class="badge ok">공동 기억 rev ${a.memory_revision}</span>` : ''}
            <pre>${esc((a.content || a.summary || '').slice(0, 2000))}</pre>
          </div>
        `).join('') || '<div class="muted">아직 생성된 결과물이 없습니다.</div>'}
      </section>

      <section>
        <h3>AI 간 메시지 및 결과 공유 (${room.messages.length})</h3>
        ${room.messages.slice(-15).map(m => `
          <div class="list-item">
            <span class="badge">#${m.seq} ${esc(m.kind)}</span> <strong>${esc(m.from_id)}</strong>${m.to_id ? ' → ' + esc(m.to_id) : ''}
            <pre>${esc(m.body.slice(0, 1200))}</pre>
          </div>
        `).join('') || '<div class="muted">메시지가 없습니다.</div>'}
      </section>
    `;

    $('invite-form')?.addEventListener('submit', async ev => {
      ev.preventDefault();
      const fd = new FormData(ev.target);
      await api(`/v2/rooms/api/rooms/${room.room_id}/participants`, {
        method: 'POST',
        body: Object.fromEntries(fd.entries()),
      });
      notice('AI 참여 완료');
      refreshSelected();
    });
    $('btn-auto-dist')?.addEventListener('click', async () => {
      await api(`/v2/rooms/api/rooms/${room.room_id}/tasks`, {method: 'POST', body: {auto_distribute: true}});
      notice('업무 자동 분배 완료');
      refreshSelected();
    });
    $('btn-run-all')?.addEventListener('click', async () => {
      await api(`/v2/rooms/api/rooms/${room.room_id}/run`, {method: 'POST', body: {auto_aggregate: true}});
      notice('병렬 실행 시작됨');
      refreshSelected();
    });
    $('btn-aggregate')?.addEventListener('click', async () => {
      await api(`/v2/rooms/api/rooms/${room.room_id}/aggregate`, {method: 'POST', body: {}});
      notice('최종 결과 취합 완료');
      refreshSelected();
    });
    $('btn-pause')?.addEventListener('click', async () => {
      await api(`/v2/rooms/api/rooms/${room.room_id}/intervene`, {method: 'POST', body: {action: 'pause'}});
      notice('작업방 일시 정지됨');
      refreshSelected();
    });
    $('btn-stop')?.addEventListener('click', async () => {
      await api(`/v2/rooms/api/rooms/${room.room_id}/intervene`, {method: 'POST', body: {action: 'stop'}});
      notice('작업방 중단 완료');
      refreshSelected();
    });
    $('intervene-form')?.addEventListener('submit', async ev => {
      ev.preventDefault();
      const note = new FormData(ev.target).get('note');
      await api(`/v2/rooms/api/rooms/${room.room_id}/intervene`, {method: 'POST', body: {action: 'steer', note}});
      notice('중간 개입 지시 반영됨');
      refreshSelected();
    });
    document.querySelectorAll('[data-set-coord]').forEach(b => b.addEventListener('click', async () => {
      await api(`/v2/rooms/api/rooms/${room.room_id}/coordinator`, {method: 'POST', body: {participant_id: b.getAttribute('data-set-coord')}});
      notice('총괄 AI 변경됨');
      refreshSelected();
    }));
    document.querySelectorAll('[data-handoff-btn]').forEach(b => b.addEventListener('click', async () => {
      const tid = b.getAttribute('data-handoff-btn');
      const sel = document.querySelector(`[data-handoff-target="${tid}"]`);
      await api(`/v2/rooms/api/rooms/${room.room_id}/handoff`, {method: 'POST', body: {task_id: tid, to_participant_id: sel.value, trigger: 'MANUAL_REQUEST', reason: 'UI 수동 인계'}});
      notice('작업 인계 완료');
      refreshSelected();
    }));
    document.querySelectorAll('[data-cancel-task]').forEach(b => b.addEventListener('click', async () => {
      const tid = b.getAttribute('data-cancel-task');
      await api(`/v2/rooms/api/rooms/${room.room_id}/intervene`, {method: 'POST', body: {action: 'cancel_task', task_id: tid}});
      notice('개별 작업 취소됨');
      refreshSelected();
    }));
  }

  $('create-room-form')?.addEventListener('submit', async ev => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const {room} = await api('/v2/rooms/api/rooms', {method: 'POST', body: Object.fromEntries(fd.entries())});
    ev.target.reset();
    notice('작업방 생성됨: ' + room.name);
    await loadRooms();
    await openRoom(room.room_id);
  });

  loadProviders();
  loadRooms();
})();
