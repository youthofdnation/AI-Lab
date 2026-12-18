import {site, canonical, fingerprint, putDraft, extractConversationMessages, buildWebRelayDraft} from './handoff.js';
import {pair, exchange} from './live-api.mjs';

const $ = id => document.getElementById(id);
const params = new URLSearchParams(location.search);
const tabId = Number(params.get('tab'));
const target = params.get('target');
// Durable local storage keyed by canonical URL target hash so browser restarts recover seamlessly!
const storage = chrome.storage.local;
const sessionKey = 'rian-live-v3-' + target;
const seen = new Set();

let session = null;
let cursor = 0;
let timer = null;
let generation = 0;
let pending = null;
let retry = 0;
let busy = false;
let autoSync = true;
let paused = false;
let syncedHashes = new Set();
let lastTitle = '';

function note(msg, error = false) {
  $('status').textContent = msg;
  $('status').classList.toggle('error', error);
}

function clearUi() {
  ++generation;
  clearTimeout(timer);
  session = null;
  pending = null;
  retry = 0;
  $('pair').hidden = $('write').hidden = $('stop').hidden = $('pause').hidden = $('controls').hidden = true;
  $('title').textContent = '대화 연결';
  $('scope').textContent = $('result').textContent = $('code').value = $('body').value = '';
  $('feed').replaceChildren();
  seen.clear();
}

async function persistState() {
  if (!session) return;
  await storage.set({
    [sessionKey]: {
      session,
      cursor,
      autoSync,
      paused,
      pending,
      syncedHashes: [...syncedHashes].slice(-200),
      lastTitle,
    },
  });
}

async function pin(epoch) {
  let ok = false;
  let tabUrl = '';
  try {
    const tab = await chrome.tabs.get(tabId);
    tabUrl = tab.url || '';
    ok = tab.active && !document.hidden && !tab.pendingUrl && Boolean(site(tabUrl)) && await fingerprint([canonical(tabUrl)]) === target;
  } catch {}
  if (generation !== epoch) return null;
  if (ok) return tabUrl;
  clearUi();
  note('원래 대화로 돌아가 확장 아이콘에서 다시 열어 주세요.', true);
  return null;
}

async function insertIntoActiveChat(item) {
  const epoch = generation;
  const tabUrl = await pin(epoch);
  if (!tabUrl || !session) return;
  const mode = $('relay-mode')?.value || 'independent_3';
  const draftText = buildWebRelayDraft({
    mode,
    sourceText: item.body,
    sourceLabel: item.origin === 'room' ? '협업방 AI' : '다른 웹 AI',
  });
  try {
    const [res] = await chrome.scripting.executeScript({
      target: {tabId},
      func: putDraft,
      args: [tabUrl, session.provider, draftText],
    });
    const code = res?.result;
    if (code === 'draft') {
      $('result').textContent = '입력창에 원클릭 삽입 완료 (내용 확인 후 전송 버튼 클릭)';
    } else if (code === 'busy') {
      $('result').textContent = '입력창에 이미 작성 중인 글이 있어 덮어쓰지 않았습니다.';
    } else if (code === 'large') {
      $('result').textContent = '입력창 길이 제한 초과: 원문을 나누어 전달하세요.';
    } else {
      $('result').textContent = '입력창 자동 삽입 실패: 원문 복사를 이용해 주세요.';
    }
  } catch {
    $('result').textContent = '입력창 접근 불가: 탭이 활성화되어 있는지 확인하세요.';
  }
}

function fill(item) {
  if (seen.has(item.id)) return;
  seen.add(item.id);
  const el = document.createElement('article');
  const bar = document.createElement('div');
  bar.className = 'item-bar';
  const label = document.createElement('small');
  label.textContent = '#' + item.seq + ' · ' + new Date(item.created * 1000).toLocaleTimeString('ko-KR');
  bar.append(label);
  if (!item.own) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'insert-btn';
    btn.textContent = '이 대화에 넣기';
    btn.onclick = () => insertIntoActiveChat(item);
    bar.append(btn);
  }
  el.classList.toggle('own', item.own);
  el.append(bar, document.createTextNode(item.body));
  $('feed').append(el);
}

async function closeSession(msg) {
  clearUi();
  note(msg, true);
  await storage.remove(sessionKey);
  if (await pin(generation)) $('pair').hidden = false;
}

async function harvestCompletedTurns(epoch, tabUrl, manual = false) {
  if (!session || paused || (!autoSync && !manual) || pending) return false;
  try {
    const [res] = await chrome.scripting.executeScript({
      target: {tabId},
      func: extractConversationMessages,
      args: [canonical(tabUrl), session.provider],
    });
    if (generation !== epoch) return false;
    const snap = res?.result;
    if (!snap?.ok) return false;
    if (snap.title) lastTitle = snap.title;
    if (snap.isGenerating) {
      if (manual) $('result').textContent = 'AI 답변 생성 중입니다. 완료되면 자동 수집됩니다.';
      return false;
    }
    for (const turn of snap.turns || []) {
      const turnHash = await fingerprint([target, turn.role, turn.text]);
      if (syncedHashes.has(turnHash)) continue;
      // Deterministic idempotency event_id prevents duplicates across retries & browser restarts!
      const eventId = 'webturn-' + turnHash.slice(0, 32);
      pending = {
        event_id: eventId,
        body: turn.text,
        role: turn.role,
        title: snap.title || lastTitle || undefined,
        attachments: turn.attachments || [],
        auto: !manual,
        turnHash,
      };
      await persistState();
      return true;
    }
    if (manual) $('result').textContent = '새로 완료된 메시지가 없습니다.';
  } catch { /* ignore transient scripting error */ }
  return false;
}

async function poll(epoch) {
  const tabUrl = await pin(epoch);
  if (!session || !tabUrl) return;
  const s = session;
  try {
    // 1. Check server-side sync_state (handles pause/resume from Hub UI cleanly)
    const state = await exchange(s, 'sync_state');
    if (generation !== epoch) return;
    if (state.sync_paused) {
      note('서버에서 동기화가 일시정지되었습니다 · #' + cursor);
    }

    // 2. Auto-harvest completed turns when autoSync ON and not paused
    if (!pending && !paused && autoSync && state.auto_sync && !state.sync_paused) {
      await harvestCompletedTurns(epoch, tabUrl, false);
    }

    // 3. Flush durable pending publish (idempotent across network drops & restarts!)
    if (pending) {
      const item = pending;
      const {turnHash, ...wirePayload} = item;
      const saved = await exchange(s, 'publish', wirePayload);
      if (generation !== epoch) return;
      if (turnHash) syncedHashes.add(turnHash);
      pending = null;
      if (!item.auto) $('body').value = '';
      $('result').textContent = (saved.duplicate ? '중복 방지됨 · ' : '') + '#' + saved.seq + ' 동기화 완료';
      await persistState();
    }

    // 4. Pull peer messages into live feed
    const page = await exchange(s, 'feed', {after: cursor});
    if (generation !== epoch) return;
    const list = $('feed');
    const bottom = list.scrollHeight - list.scrollTop - list.clientHeight < 50;
    page.events.forEach(fill);
    if (bottom) list.scrollTop = list.scrollHeight;
    if (page.cursor !== cursor) {
      cursor = page.cursor;
      await persistState();
    }
    retry = 0;
    const syncTag = paused ? '일시정지' : (autoSync ? '자동 수집 ON' : '수동 모드');
    note('연결됨 (' + syncTag + ') · #' + cursor + '까지 동기화 · ' + new Date(s.expires * 1000).toLocaleTimeString('ko-KR') + ' 만료');
    timer = setTimeout(() => poll(epoch), page.more ? 80 : 1800);
  } catch (e) {
    if (epoch !== generation) return;
    if (e.status === 401) return closeSession('연결이 종료되었습니다. 새 코드를 발급해 주세요.');
    if (e.status >= 400 && e.status < 500 && e.message !== 'LIVE_PAUSED' && e.status !== 429 && pending) {
      pending = null;
      await persistState();
      $('result').textContent = '저장되지 않았습니다. 민감한 값과 글 길이를 확인하세요.';
    }
    note(e.message === 'LIVE_PAUSED' ? '동기화 일시정지됨' : '네트워크 재연결 중 (재시도 ' + (retry + 1) + '회 · 중복 방지 키 유지)', true);
    timer = setTimeout(() => poll(epoch), Math.min(15000, 1000 * 2 ** retry++));
  } finally {
    if (generation === epoch) {
      $('body').readOnly = !!pending;
      $('send').disabled = !!pending;
    }
  }
}

function show(saved) {
  session = saved.session || saved;
  cursor = Number.isInteger(saved.cursor) ? saved.cursor : session.started;
  autoSync = saved.autoSync !== false;
  paused = saved.paused === true;
  pending = saved.pending || null;
  syncedHashes = new Set(Array.isArray(saved.syncedHashes) ? saved.syncedHashes : []);
  lastTitle = saved.lastTitle || '';
  $('pair').hidden = true;
  $('title').textContent = session.room + (lastTitle ? ' · ' + lastTitle : '');
  $('scope').textContent = session.project_id + ' · ' + session.provider + ' · 웹 대화 연동(web_live)';
  $('write').hidden = $('stop').hidden = $('pause').hidden = $('controls').hidden = false;
  $('autosync').checked = autoSync;
  $('pause').textContent = paused ? '재개' : '일시정지';
  $('send').disabled = $('body').readOnly = !!pending;
  poll(generation);
}

async function resume() {
  clearUi();
  const epoch = generation;
  if (!await pin(epoch)) return;
  const saved = (await storage.get(sessionKey))[sessionKey];
  if (generation !== epoch) return;
  const s = saved?.session || saved;
  if (s && s.target === target && s.expires * 1000 > Date.now()) return show(saved);
  $('pair').hidden = false;
  note('5분 이내에 발급한 일회용 패널 코드를 입력하세요. 연결 후 브라우저를 재시작해도 자동 복구됩니다.');
}

$('pair').onsubmit = async e => {
  e.preventDefault();
  const epoch = generation;
  const code = $('code').value.trim();
  if (busy || !await pin(epoch)) return;
  $('code').value = '';
  busy = true;
  try {
    const s = await pair(code, 'panel', target);
    if (generation !== epoch) return;
    const saved = {session: s, cursor: s.started, autoSync: true, paused: false, pending: null, syncedHashes: [], lastTitle: ''};
    await storage.set({[sessionKey]: saved});
    if (generation === epoch) show(saved);
  } catch {
    if (generation === epoch) note('연결 코드와 현재 대화 주소를 확인하세요.', true);
  } finally {
    busy = false;
  }
};

$('autosync').onchange = async () => {
  autoSync = $('autosync').checked;
  await persistState();
  $('result').textContent = autoSync ? '완료된 답변 자동 수집을 켰습니다.' : '자동 수집을 껐습니다 (수동 수집·전달 가능).';
};

$('pause').onclick = async () => {
  paused = !paused;
  $('pause').textContent = paused ? '재개' : '일시정지';
  await persistState();
  note(paused ? '동기화를 일시정지했습니다.' : '동기화를 재개했습니다.');
  if (!paused) { clearTimeout(timer); poll(++generation); }
};

$('collect-now').onclick = async () => {
  const epoch = generation;
  const tabUrl = await pin(epoch);
  if (!tabUrl || !session) return;
  const found = await harvestCompletedTurns(epoch, tabUrl, true);
  if (found) { clearTimeout(timer); poll(++generation); }
};

$('write').onsubmit = async e => {
  e.preventDefault();
  const body = $('body').value.trim();
  if (!session || !body || pending) return;
  pending = {event_id: crypto.randomUUID(), body, auto: false};
  await persistState();
  $('send').disabled = $('body').readOnly = true;
  $('result').textContent = '저장 중';
  clearTimeout(timer);
  poll(++generation);
};

$('stop').onclick = async () => {
  const s = session;
  if (!s) return;
  clearUi();
  try {
    await exchange(s, 'disconnect');
    await closeSession('연결이 종료되었습니다.');
  } catch {
    await closeSession('패널을 닫았습니다. 협업방에서 연결 중지를 확인하세요.');
  }
};

chrome.tabs.onUpdated.addListener((id, changes) => {
  if (id === tabId && ('url' in changes || changes.status === 'loading')) {
    clearUi();
    note('대화가 바뀌었습니다. 확장 아이콘에서 다시 열어 주세요.', true);
  }
});
chrome.tabs.onActivated.addListener(({tabId: id}) => { if (id === tabId) resume(); else clearUi(); });
document.addEventListener('visibilitychange', () => { if (document.hidden) clearUi(); else resume(); });
resume();
