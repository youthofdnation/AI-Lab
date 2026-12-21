import {site, canonical, fingerprint, putDraft, extractConversationMessages, buildWebRelayDraft} from './handoff.js';
import {pair, exchange} from './live-api.mjs';

const $ = id => document.getElementById(id);
const params = new URLSearchParams(location.search);
const tabId = Number(params.get('tab'));
const target = params.get('target');
// Scope the saved panel to an exact authorized conversation.
const storage = chrome.storage.local;
const sessionKey = 'rian-live-v3-' + target;
const seen = new Set();
const selection = new Map();
function updateSelection(){
  $('combine').hidden=!selection.size;
  $('combine').textContent='선택한 '+selection.size+'건 함께 넣기';
}

let session = null;
let cursor = 0;
let timer = null;
let generation = 0;
let pending = null;
let retry = 0;
let busy = false;
let autoSync = false;
let paused = false;
let checkpoint = null;
let candidate = '';
let echoedDraft = '';
let latestManual = '';
let serverPaused = false;
let lastTitle = '';
let retryDraft = null;
let mismatchCount = 0;
let inserting = false;
function clearRetry(){
  retryDraft=null;
  $('retry-actions').hidden=true;
}
$('discard-retry').onclick=()=>{clearRetry();$('result').textContent='입력을 취소했습니다.';};
$('retry-draft').onclick=()=>{
  if(retryDraft && retryDraft.epoch===generation && retryDraft.stream===session?.stream)
    insertIntoActiveChat(null,retryDraft);
  else clearRetry();
};

function note(msg, error = false) {
  $('status').textContent = msg;
  $('status').classList.toggle('error', error);
}

function clearUi() {
  ++generation;
  clearRetry();
  mismatchCount=0;
  clearTimeout(timer);
  session = null;
  pending = null;
  checkpoint = null;
  autoSync = serverPaused = paused = false;
  $('consent').hidden=true;
  $('autosync').checked=$('autosync').disabled=false;
  $('begin').disabled=false;
  $('destination').textContent='';
  latestManual = candidate = echoedDraft = '';
  retry = 0;
  $('pair').hidden = $('write').hidden = $('stop').hidden = $('pause').hidden = $('controls').hidden = true;
  $('title').textContent = '대화 연결';
  $('scope').textContent = $('result').textContent = $('code').value = $('body').value = '';
  $('feed').replaceChildren();
  seen.clear();
  selection.clear();
  updateSelection();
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
      revision: 34, checkpoint, latestManual, echoedDraft,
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

async function insertIntoActiveChat(item, retryItem=null) {
  if(inserting)return;
  const epoch = generation;
  const tabUrl = await pin(epoch);
  if (!tabUrl || epoch!==generation || !session || paused || serverPaused || inserting) return;
  if(retryItem && (retryItem!==retryDraft || retryItem.stream!==session.stream || retryItem.epoch!==epoch))return;
  clearRetry();
  const mode = $('relay-mode')?.value || 'independent_3';
  const draftText = retryItem ? retryItem.text : item.origin==='directive' ? item.body : buildWebRelayDraft({
    mode,
    sourceText: item.body,
    sourceLabel: item.origin === 'room' ? '협업방 AI' : '다른 웹 AI',
  });
  if(draftText.length>66000){
    $('result').textContent='검토문이 66,000자를 넘어 입력하지 않았습니다. 선택한 글 수를 줄여 주세요.';
    return;
  }
  inserting=true;
  try {
    const [res] = await chrome.scripting.executeScript({
      target: {tabId},
      func: putDraft,
      args: [tabUrl, session.provider, draftText, !!retryItem],
    });
    if(epoch!==generation)return;
    const code = res?.result;
    if (code === 'draft') {
      const hash=await fingerprint([draftText.trim()]);
      if(epoch!==generation)return;
      echoedDraft=hash;
      await persistState();
      if(epoch!==generation)return;
      $('result').textContent = '입력창에 원클릭 삽입 완료 (내용 확인 후 전송 버튼 클릭)';
    } else if (session.provider==='chatgpt-web' && ['unknown','empty','select'].includes(code)) {
      retryDraft={text:draftText,epoch,stream:session.stream};
      $('result').textContent='ChatGPT의 빈 메시지 입력창을 한 번 클릭한 다음 아래 버튼을 누르세요. ('+code.toUpperCase()+')';
      $('retry-actions').hidden=false;
    } else if (code === 'verify') {
      $('result').textContent='입력 결과를 확인할 수 없습니다. 중복 삽입을 피하려면 초안을 먼저 확인하세요. (VERIFY)';
    } else if (code === 'wrong') {
      $('result').textContent='원래 연결한 대화로 돌아가세요. (URL)';
    } else if (code === 'busy') {
      $('result').textContent = '입력창에 이미 작성 중인 글이 있어 덮어쓰지 않았습니다.';
    } else if (code === 'large') {
      $('result').textContent = '입력창 길이 제한 초과: 원문을 나누어 전달하세요.';
    } else {
      $('result').textContent = '빈 채팅 입력창이 하나인지 확인하세요. ('+(code==='empty'?'EMPTY':'UNKNOWN')+')';
    }
  } catch {
    if(epoch===generation)$('result').textContent='채팅 탭을 새로고침하고 패널을 다시 열어 주세요. (ACCESS)';
  } finally {
    inserting=false;
  }
}

$('relay-mode').onchange=()=>{if(retryDraft){clearRetry();$('result').textContent='전달 방식을 바꿨습니다. 보낼 글을 다시 선택하세요.';}};
$('combine').onclick=()=>{
  const items=[...selection.values()].sort((a,b)=>a.seq-b.seq);
  if(!items.length)return;
  const body=items.map(x=>'#'+x.seq+'\n'+x.body).join('\n\n---\n\n');
  insertIntoActiveChat({body,origin:'combined'});
};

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
    if(item.origin==='capture'){
      const box=document.createElement('input');
      box.type='checkbox';
      box.setAttribute('aria-label','#'+item.seq+' 함께 넣기');
      box.onchange=()=>{
        if(retryDraft){clearRetry();$('result').textContent='선택이 바뀌었습니다. 넣기를 다시 누르세요.';}
        if(box.checked)selection.set(item.id,item);
        else selection.delete(item.id);
        updateSelection();
      };
      bar.append(box);
    }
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

// Only advance from a verified prefix. A changed page, branch or virtualized
// conversation needs a fresh baseline. Never infer consent to import old turns.
async function stopCapture(reason) {
  clearRetry();
  mismatchCount=0;
  $('consent').hidden=true;
  autoSync=false;
  checkpoint=null;
  candidate='';
  $('autosync').checked=false;
  if(pending?.auto)pending=null;
  $('result').textContent=reason;
  await persistState();
}
async function snapshot(epoch,tabUrl){
  let res;
  try{
    [res]=await chrome.scripting.executeScript({
      target:{tabId},func:extractConversationMessages,args:[canonical(tabUrl),session.provider]
    });
  }catch{
    return {ok:false,reason:'tab_access'};
  }
  if(generation!==epoch)return null;
  if(!res?.result)return {ok:false,reason:'empty_result'};
  return res.result;
}
function blocked(snap){
  if(snap?.reason==='claude_scope')return 'Claude 질문과 답변을 구분할 수 없어 공유하지 않았습니다. (CLAUDE_SCOPE)';
  if(snap?.reason==='url_mismatch')return '연결한 대화와 주소가 다릅니다. 원래 대화에서 열어 주세요. (URL)';
  if(snap?.reason==='tab_access')return '탭 접근을 확인할 수 없습니다. 이 탭에서 R → 실시간 패널 열기를 눌러 주세요. (TAB)';
  if(!snap?.ok)return '대화 읽기 결과가 없습니다. 이 탭을 새로고침하고 R에서 다시 열어 주세요. (READ)';
  if(snap.isGenerating)return '답변 생성 신호가 남아 있습니다. 답변이 끝나면 다시 시도해 주세요. (STREAM)';
  if(snap.reason?.startsWith('work_') && !snap.turns?.length){
    const n='질문 후보 '+snap.questions+' · 답변 후보 '+snap.answers;
    return '대화 범위를 확인하지 못해 공유하지 않았습니다. '+n+' ('+snap.reason.toUpperCase()+')';
  }
  if(!snap.turns?.length)return '질문과 답변 본문을 찾지 못했습니다. 대화가 보이면 이 코드를 알려 주세요. (TEXT '+(snap.authors??0)+'/'+(snap.wrappers??0)+')';
  return '';
}
async function marker(turns,count){
  return {count, hash:await fingerprint([target,turns.slice(0,count)])};
}
async function harvestCompletedTurns(epoch,tabUrl,manual=false) {
  if(!session || paused || serverPaused || pending || (!autoSync && !manual))return false;
  const snap=await snapshot(epoch,tabUrl);
  if(epoch!==generation)return false;
  const reason=blocked(snap);
  if(reason){
    candidate='';
    if(manual)$('result').textContent=reason;
    else if(!snap?.isGenerating){
      // Give an unmounted conversation a short time to render. Never publish
      // from an empty/changed prefix or reset the baseline automatically.
      if(session.provider==='claude-web' && snap?.ok && !snap.turns?.length && ++mismatchCount<3)return false;
      await stopCapture(reason);
    }
    return false;
  }
  const turns=snap.turns;
  const at=manual?turns.length-1:checkpoint?.count;
  if(!manual){
    const valid=at>0 && at<=turns.length && (await marker(turns,at)).hash===checkpoint?.hash;
    if(generation!==epoch || !autoSync)return false;
    if(!valid){
      candidate='';
      if(session.provider==='claude-web' && ++mismatchCount<3)return false;
      await stopCapture('앞선 기록이 달라져 수집을 멈췄습니다. 대화를 확인한 뒤 다시 켜세요.');
      return false;
    }
    mismatchCount=0;
    if(at===turns.length){candidate='';return false;}
  }
  const turn=turns[at];
  if(turn.text.length>64000){
    await stopCapture('한 글이 64,000자를 넘어 전송하지 않았습니다. 원문을 나누어 주세요.');
    return false;
  }
  const next=await marker(turns,at+1);
  const hash=await fingerprint([turn.text.trim()]);
  if(epoch!==generation || pending || paused || serverPaused)return false;
  if(!manual){
    if(!autoSync)return false;
    // In Work mode wait for the entire question/answer pair to stabilize.
    const stable=snap.layout==='work' && turn.role==='user'
      ? (await marker(turns,at+2)).hash+'-q' : next.hash;
    if(epoch!==generation || !autoSync || pending || paused || serverPaused)return false;
    if(candidate!==stable){candidate=stable;return false;}
    candidate='';
    if(turn.role==='user' && hash===echoedDraft){
      echoedDraft='';
      checkpoint=next;
      await persistState();
      return false;
    }
  }else{
    if(autoSync){$('result').textContent='자동 수집 중입니다. 수동 공유하려면 자동 수집을 끄세요.';return false;}
    if(latestManual===next.hash){$('result').textContent='이미 공유한 글입니다.';return false;}
    const preview=turn.text.length>250?turn.text.slice(0,250)+'…':turn.text;
    if(!confirm(session.project_id+' · '+session.room+'\n마지막 글 '+turn.text.length+'자와 대화 제목, 첨부 이름을 공유할까요?\n'+preview))return false;
  }
  if(!await pin(epoch) || epoch!==generation || pending || paused || serverPaused || (!manual && !autoSync))return false;
  pending={event_id:'webturn-'+next.hash,body:turn.text,role:turn.role,
    title:snap.title||undefined,attachments:turn.attachments||[],auto:!manual,next};
  await persistState();
  return true;
}

async function poll(epoch) {
  const tabUrl = await pin(epoch);
  if (!session || !tabUrl) return;
  const s = session;
  try {
    // 1. Check server-side sync_state (handles pause/resume from Hub UI cleanly)
    const state = await exchange(s, 'sync_state');
    if (generation !== epoch) return;
    serverPaused=state.sync_paused || ['PAUSED','STOPPED'].includes(state.room_state);
    if(serverPaused)clearRetry();
    if((serverPaused || !state.auto_sync) && autoSync){
      await stopCapture('서버에서 수집을 중지했습니다. 재개 후 새 글만 수집하려면 다시 켜세요.');
    }
    if(epoch!==generation)return;
    if(paused || serverPaused){
      note('동기화 일시정지 · #'+cursor);
      timer=setTimeout(()=>poll(epoch),2200);
      return;
    }
    if(!pending && autoSync && state.auto_sync)await harvestCompletedTurns(epoch,tabUrl);
    if(epoch!==generation || paused)return;
    if(pending && (!pending.auto || (autoSync && state.auto_sync))){
      const item=pending;
      const {next,...wirePayload}=item;
      if(!await pin(epoch) || epoch!==generation || pending!==item || paused)return;
      const saved=await exchange(s,'publish',wirePayload);
      if(generation!==epoch || item!==pending)return;
      if(next){
        latestManual=next.hash;
        if(item.auto)checkpoint=next;
        lastTitle=item.title||lastTitle;
      }
      pending=null;
      if(!item.role)$('body').value='';
      if(!retryDraft)$('result').textContent=(saved.duplicate?'중복 방지됨 · ':'')+'#'+saved.seq+' 협업방 저장 완료';
      await persistState();
    }
    if(epoch!==generation)return;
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
      if(pending.auto)await stopCapture('수집이 중단되었습니다.');
      pending = null;
      await persistState();
      $('result').textContent = '저장되지 않았습니다. 민감한 값과 글 길이를 확인하세요.';
    }
    note(e.message === 'LIVE_PAUSED' ? '동기화 일시정지됨' : '네트워크 재연결 중 (재시도 ' + (retry + 1) + '회 · 중복 방지 키 유지)', true);
    timer = setTimeout(() => poll(epoch), Math.min(15000, 1000 * 2 ** retry++));
  } finally {
    if (generation === epoch) {
      $('body').readOnly = !!pending;
      $('send').disabled = !!pending || paused || serverPaused;
      $('collect-now').disabled=!!pending || paused || serverPaused || autoSync;
    }
  }
}

function show(saved) {
  session = saved.session || saved;
  // Rehydrate the view from the session boundary without persisting a plaintext feed.
  cursor = session.started;
  // 0.4.0 changes the Claude content boundary. Do not reuse an old
  // Claude fingerprint or silently publish an old automatic capture.
  const compatible=saved.revision===34 || (saved.revision===33 && session.provider!=='claude-web');
  checkpoint=compatible?saved.checkpoint:null;
  autoSync=!!checkpoint && saved.autoSync===true;
  paused = saved.paused === true;
  pending=(compatible || (saved.revision===33 && saved.pending?.auto===false)) ? saved.pending||null : null;
  if(!compatible && (saved.pending?.auto || saved.autoSync))$('result').textContent='이전 버전의 글은 보내지 않았습니다. 대화를 확인한 뒤 새 글 수집을 켜세요.';
  latestManual=saved.latestManual||'';
  echoedDraft=saved.echoedDraft||'';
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
  if(saved)await storage.remove(sessionKey);
  if(epoch!==generation)return;
  $('pair').hidden = false;
  note('5분 이내 발급한 코드를 입력하세요. 연결 후 새 글 수집은 직접 켜야 합니다.');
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
    const saved = {session: s, revision:34, cursor:s.started, autoSync:false, paused:false, pending:null, lastTitle: ''};
    await storage.set({[sessionKey]: saved});
    if (generation === epoch) show(saved);
  } catch {
    if (generation === epoch) note('연결 코드와 현재 대화 주소를 확인하세요.', true);
  } finally {
    busy = false;
  }
};

$('autosync').onchange=async()=>{
  clearRetry();
  if(!session)return;
  if($('autosync').checked){
    $('destination').textContent=session.project_id+' · '+session.room;
    $('result').textContent='';
    $('consent').hidden=false;
    $('begin').focus();
    return;
  }
  $('consent').hidden=true;
  if(!autoSync){
    $('result').textContent='수집을 취소했습니다.';
    return;
  }
  clearTimeout(timer);
  const epoch=++generation;
  try{await stopCapture('수집을 껐습니다.');}
  finally{if(epoch===generation && session)poll(epoch);}
};
$('cancel').onclick=()=>{
  $('consent').hidden=true;
  $('autosync').checked=false;
  $('result').textContent='수집을 취소했습니다.';
};
$('begin').onclick=async()=>{
  if(!session || $('consent').hidden || !$('autosync').checked || autoSync)return;
  $('consent').hidden=true;
  const epoch=++generation;
  clearTimeout(timer);
  const box=$('autosync');
  box.disabled=true;
  try{
    if(!box.checked)return await stopCapture('수집을 껐습니다.');
    const tabUrl=await pin(epoch);
    if(!tabUrl || !session)return;
    if(paused || serverPaused || pending)return await stopCapture('일시정지 또는 대기 중인 공유를 먼저 확인하세요.');
    $('result').textContent='대화 본문을 확인하고 있습니다.';
    const snap=await snapshot(epoch,tabUrl);
    if(epoch!==generation)return;
    const reason=blocked(snap);
    if(reason)return await stopCapture(reason);
    const base=await marker(snap.turns,snap.turns.length);
    if(epoch!==generation || !await pin(epoch))return;
    checkpoint=base;
    autoSync=true;
    const detail=snap.layout==='work'?'질문 '+(base.count/2)+'건 · 답변 '+(base.count/2)+'건 확인. ':'';
    $('result').textContent=detail+'기존 글 '+base.count+'건은 제외했습니다. 지금부터 새 글만 수집합니다.';
    await persistState();
  }catch{
    if(epoch===generation)await stopCapture('수집을 시작할 수 없습니다. 대화를 확인하세요.');
  }finally{
    box.disabled=false;
    if(epoch===generation)box.checked=autoSync;
    if(epoch===generation && session)poll(epoch);
  }
};

$('pause').onclick=async()=>{
  const epoch=++generation;
  clearTimeout(timer);
  clearRetry();
  paused=!paused;
  $('pause').textContent=paused?'재개':'일시정지';
  if(paused && autoSync)await stopCapture('수집을 멈췄습니다. 재개 후 직접 켜세요.');
  else await persistState();
  if(epoch===generation)poll(epoch);
};

$('collect-now').onclick=async()=>{
  clearRetry();
  const epoch=++generation;
  clearTimeout(timer);
  try{
    const tabUrl=await pin(epoch);
    if(tabUrl && session)await harvestCompletedTurns(epoch,tabUrl,true);
  }catch{
    if(epoch===generation)$('result').textContent='수집 실패 · 대화를 확인하세요.';
  }finally{if(epoch===generation && session)poll(epoch);}
};

$('write').onsubmit = async e => {
  e.preventDefault();
  const body = $('body').value.trim();
  if (!session || !body || pending || paused || serverPaused) return;
  clearRetry();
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
