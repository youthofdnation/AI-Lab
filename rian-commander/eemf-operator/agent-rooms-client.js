(function () {
  'use strict';
  const {esc,formatText,presentation,preview,brand}=globalThis.RIANRoomsView;
  const $ = id => document.getElementById(id);
  const LOCAL = new Set(['codex','claude-code','antigravity']);
  const drafts=new Map();
  const NAMES = {'chatgpt-web':'ChatGPT (웹)','claude-web':'Claude (웹)','codex':'Codex','claude-code':'Claude Code','antigravity':'Gemini · Antigravity','mcp-external':'외부 AI'};
  const LABEL = {IDLE:'대기',PENDING:'대기',DISPATCHED:'전달됨',RUNNING:'진행 중',ACTIVE:'실행 중',JOINED:'참여 중',INVITED:'초대됨',AGGREGATING:'취합 중',COMPLETED:'완료',PAUSED:'일시 정지',STOPPED:'중단',FAILED:'실패',CANCELLED:'취소',HANDED_OFF:'인계됨',AUTH_ERROR:'인증 필요',RATE_LIMITED:'사용량 제한',QUOTA_LIMITED:'사용량 제한',QUOTA_EXCEEDED:'사용량 제한',ERROR:'오류',TIMEOUT:'시간 초과',OK:'정상'};
  const ROLES = {coordinator:'총괄',researcher:'조사',implementer:'개발',reviewer:'검토',specialist:'전문가'};
  let selected = null, rendered = null, current = null, es = null, refreshing = false, dirty = false, providers = {}, busy = false, lastTimeline = '', pendingOpen = null;
  const label = v => LABEL[v] || String(v || '—');
  const badge = (v,custom=null) => '<span class="badge '+(['OK','JOINED','COMPLETED'].includes(v)?'ok':['RUNNING','ACTIVE','AGGREGATING'].includes(v)?'running':['FAILED','ERROR','AUTH_ERROR','TIMEOUT'].includes(v)?'auth':String(v).includes('LIMIT')||v==='QUOTA_EXCEEDED'?'quota':'')+'">'+esc(custom||label(v))+'</span>';
  const notice = (msg, error=false) => { $('notice').textContent=msg; $('notice').classList.toggle('error',error); };
  const readableError = code => ({AI_NOT_CONNECTED:'선택한 AI가 연결되어 있지 않습니다. 로컬 브리지를 확인하세요.',AI_NOT_AVAILABLE:'이 AI는 아직 작업방에서 응답할 수 없습니다.',ROOM_NOT_ACCEPTING_TASKS:'작업방이 일시 정지 또는 중단되어 있습니다.',UNAUTHENTICATED:'로그인 시간이 만료되었습니다. 연결 및 권한 설정에서 다시 로그인하세요.',OWNER_LOGIN_REQUIRED:'로그인이 필요합니다.',NOT_FOUND:'요청한 기능을 찾을 수 없습니다.'}[code] || '요청을 처리하지 못했습니다. ('+code+')');
  async function api(path, opts={}) {
    const res=await fetch(path,{credentials:'same-origin',...opts,headers:opts.body?{'content-type':'application/json'}:{},body:opts.body?JSON.stringify(opts.body):undefined});
    const data=await res.json().catch(()=>({}));
    if(!res.ok)throw Error(data.error||'HTTP_'+res.status);
    return data;
  }
  async function action(fn, message) {
    if(busy)return false;
    busy=true;
    try{await fn();if(message)notice(message);await refresh();return true;}
    catch(e){notice(readableError(e.message),true);return false;}
    finally{busy=false;if(current)updateTargets(current);}
  }
  function connected(p) {const info=providers[p.provider];return LOCAL.has(p.provider)&&Boolean(info?.viaBridge&&info?.authOk)&&(!p.capabilities?.includes('continuity-v1')||info.continuity_bindings?.some(x=>x.room_id===current?.room_id&&x.participant_id===p.participant_id));}
  const eligible=p=>connected(p)&&(['JOINED','ACTIVE'].includes(p.invite_state)||(p.invite_state==='ERROR'&&p.health_code==='TIMEOUT'&&!p.capabilities?.includes('continuity-v1')));
  const broadcastTargets=room=>[...new Set(room.participants.filter(p=>eligible(p)&&p.sandbox==='read-only').map(p=>p.provider))];
  async function loadProviders(){
    try{
      const data=await api('/v2/rooms/api/providers');providers=data.providers||{};
      const n=Object.entries(providers).filter(([k,p])=>LOCAL.has(k)&&p.viaBridge&&p.authOk).length;
      $('connection-summary').textContent=n+'개 로컬 AI 연결';
      $('providers').innerHTML=Object.entries(providers).map(([k,p])=>{
        const local=LOCAL.has(k),ready=local&&Boolean(p.viaBridge&&p.authOk);
        const status=ready?'온라인':local?(p.healthCode==='AUTH_ERROR'?'인증 필요':'연결되지 않음'):'외부 연결 준비 · 실제 웹 인증 별도';
        return '<div class="provider"><strong>'+esc(NAMES[k]||k)+'</strong><small><span class="dot '+(ready?'ready':'')+'"></span>'+esc(status)+'</small></div>';
      }).join('');
      if(current)updateTargets(current);
    }catch(e){$('connection-summary').textContent='AI 연결 상태 확인 실패';}
  }
  async function loadRooms(){
    const {rooms}=await api('/v2/rooms/api/rooms');
    $('rooms-list').innerHTML=rooms.length?rooms.map(r=>'<button class="room-link" data-open-room="'+esc(r.room_id)+'" aria-current="'+(r.room_id===selected)+'"><strong>'+esc(r.name)+'</strong><small>'+esc(presentation(r).label||label(r.state))+' · AI '+Number(r.counts?.participants||0)+'명 · '+Number(r.counts?.tasks_done||0)+'/'+Number(r.counts?.tasks_total||0)+'</small></button>').join(''):'<div class="empty">작업방이 없습니다.</div>';
    if(!selected&&rooms.length)await openRoom(rooms[0].room_id);
  }
  function shell(){
    $('room-detail').innerHTML='<div id="room-heading" class="room-heading"></div><div class="room-layout"><section class="chat" aria-label="AI 대화"><div class="chat-header"><h3>대화</h3><small id="message-count">0개 메시지</small></div><div id="room-timeline" class="timeline" role="log" aria-label="대화 기록"></div><form id="ask-form" class="composer"><div class="row"><label class="sr-only" for="ask-target">받는 AI</label><select id="ask-target" name="participant_id" required></select><small id="ask-hint">연결된 AI에게 바로 전달</small></div><label class="sr-only" for="ask-body">메시지 입력</label><textarea id="ask-body" name="body" required maxlength="10000" placeholder="AI에게 질문하거나 업무를 요청하세요."></textarea><div class="row"><small>선택한 AI의 기존 실행 권한을 사용합니다.</small><button id="ask-send" type="submit">보내기</button></div></form></section><aside class="side-panels" aria-label="협업 관리"><details class="panel" id="panel-tasks" open><summary>작업 <small id="task-count"></small></summary><div class="panel-body" id="task-items"></div></details><details class="panel" id="panel-ai"><summary>참여 AI <small id="ai-count"></small></summary><div class="panel-body"><div id="participant-items"></div><details><summary>+ AI 초대</summary><form id="invite-form"><label>AI 선택<select name="provider"><option value="claude-code">Claude Code</option><option value="codex">Codex</option><option value="antigravity">Gemini · Antigravity</option><option value="chatgpt-web">ChatGPT 웹 (별도 연결)</option><option value="claude-web">Claude 웹 (별도 연결)</option><option value="mcp-external">기타 외부 AI (별도 연결)</option></select></label><label>표시 이름<input name="display_name" placeholder="자동 지정 가능"></label><label>역할<select name="role"><option value="researcher">조사</option><option value="reviewer">검토</option><option value="implementer">개발</option><option value="coordinator">총괄</option></select></label><details><summary>고급 설정</summary><label>모델<input name="model" placeholder="기본 모델"></label><label>실행 권한<select name="sandbox"><option value="read-only">읽기 전용</option><option value="workspace-write">작업공간 쓰기</option></select></label></details><button type="submit">초대</button></form></details></div></details><details class="panel" id="panel-artifacts"><summary>결과물 <small id="artifact-count"></small></summary><div id="artifact-items" class="panel-body"></div></details><details class="panel" id="panel-controls"><summary>고급 작업 관리</summary><div class="panel-body advanced"><button data-command="auto-dist" class="secondary">업무 자동 분배</button><button data-command="run-all">실행 및 자동 취합</button><button data-command="aggregate" class="secondary">결과 취합</button><button data-command="pause" class="warn">일시 정지</button><button data-command="resume" class="secondary">다시 시작</button><button data-command="stop" class="danger">작업방 중단</button><form id="intervene-form"><label>중간 지시<input name="note" required placeholder="진행 중인 업무에 반영"></label><button class="secondary" type="submit">지시 전달</button></form></div></details></aside></div>';
  }
  async function openRoom(roomId){
    if(selected===roomId&&rendered===roomId)return;
    if(selected&&$('ask-body'))drafts.set(selected,{body:$('ask-body').value,target:$('ask-target').value});
    selected=roomId;
    current=null;
    rendered=null;
    lastTimeline='';
    if(es){es.close();es=null;}
    try{
      const {room}=await api('/v2/rooms/api/rooms/'+roomId+'?include_content=1');
      if(selected!==roomId)return;
      renderRoom(room);
      const draft=drafts.get(roomId);
      if(draft){$('ask-body').value=draft.body;if([...$('ask-target').options].some(o=>o.value===draft.target&&!o.disabled))$('ask-target').value=draft.target;}
      es=new EventSource('/v2/rooms/api/rooms/'+roomId+'/events?stream=1');
      const onEvent=()=>{if(selected===roomId)refresh();};
      es.onmessage=onEvent;
      ['task.created','task.progress','message.posted','artifact.published','handoff.created','room.state','room.coordinator_changed','participant.status','participant.quota_error','participant.auth_error','participant.invited'].forEach(t=>es.addEventListener(t,onEvent));
      document.querySelectorAll('[data-open-room]').forEach(b=>b.setAttribute('aria-current',String(b.dataset.openRoom===selected)));
    }catch(e){if(selected===roomId)notice(readableError(e.message),true);}
  }
  async function refresh(){
    if(!selected)return;
    if(refreshing){dirty=true;return;}
    refreshing=true;
    const id=selected;
    try{const {room}=await api('/v2/rooms/api/rooms/'+id+'?include_content=1');if(selected===id)renderRoom(room);await loadRooms();}
    catch(e){if(selected===id)notice(readableError(e.message),true);}
    finally{refreshing=false;if(dirty){dirty=false;setTimeout(refresh,150);}}
  }
  function updateTargets(room){
    const target=$('ask-target');if(!target)return;
    const choices=room.participants.filter(p=>LOCAL.has(p.provider)),n=broadcastTargets(room).length;
    const all=n>=2?'<option value="all">연결된 AI 전체 ('+n+'명 · 읽기 전용)</option>':'';
    const html=choices.length?choices.map(p=>'<option value="'+esc(p.participant_id)+'" '+(eligible(p)?'':'disabled')+'>'+esc(p.display_name)+(eligible(p)?(p.health_code==='TIMEOUT'?' · 재시도 가능':''):' · 응답 대기')+'</option>').join('')+all:'<option value="">먼저 AI를 초대하세요</option>';
    if(target.dataset.options!==html){const val=target.value;target.innerHTML=html;target.dataset.options=html;if([...target.options].some(o=>o.value===val&&!o.disabled))target.value=val;}
    const available=choices.some(p=>eligible(p))&&!['STOPPED','PAUSED'].includes(room.state);
    $('ask-send').disabled=!available||busy;
    $('ask-hint').textContent=available?'선택한 AI의 실제 응답을 받아옵니다.':'연결된 AI 또는 실행 가능한 작업방이 필요합니다.';
  }
  const displayTime = ts => Number.isFinite(Number(ts))?new Date(Number(ts)*1000).toLocaleString('ko-KR',{month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit'}):'';
  function nameFor(id,room){const p=room.participants.find(p=>p.participant_id===id);return p?p.display_name:String(id||'').startsWith('owner:')?'나':id==='system'?'시스템':'협업 메시지';}
  function updateTimeline(room){
    const el=$('room-timeline');const ms=room.messages||[];
    const signature=ms.map(m=>m.message_id+':'+m.seq).join('|')+'|'+(room.artifacts||[]).map(a=>a.artifact_id+':'+a.version).join('|');
    $('message-count').textContent=ms.length+'개 메시지';
    if(lastTimeline===signature&&el.childNodes.length)return;
    const nearBottom=el.scrollHeight-el.scrollTop-el.clientHeight<100||!el.childNodes.length;
    const top=el.scrollTop,expanded=new Set([...el.querySelectorAll('details[open][data-message]')].map(d=>d.dataset.message));
    lastTimeline=signature;
    el.innerHTML=ms.length?ms.map(m=>{
      const own=String(m.from_id).startsWith('owner:'),p=room.participants.find(p=>p.participant_id===m.from_id),visual=brand(p?.provider);
      const from=nameFor(m.from_id,room),to=m.to_id?' → '+nameFor(m.to_id,room):'';
      const artifact=(room.artifacts||[]).find(a=>a.artifact_id===m.artifact_id&&a.version===m.artifact_version);
      const body=String(artifact?.content||m.body||''),long=body.length>650||body.split('\n').length>12;
      const title=m.kind==='assignment'?'업무 지시 전문':m.kind==='question'?'질문 전문':'답변 전문';
      const bodyHtml=long?'<details class="long-report" data-message="'+esc(m.message_id)+'" '+(expanded.has(m.message_id)?'open':'')+'><summary><span>'+esc(preview(body))+'</span><strong>'+title+' 보기</strong></summary>'+formatText(body)+'</details>':formatText(body);
      return '<article class="message '+(own?'own':'')+(m.kind==='system'?' system':'')+'"><span class="avatar '+visual.css+'" aria-hidden="true">'+esc(own?'나':visual.mark)+'</span><div class="message-main"><div class="message-meta"><strong>'+esc(from+to)+'</strong><small>'+esc(displayTime(m.created_at))+'</small></div><div class="message-body">'+bodyHtml+'</div></div></article>';
    }).join(''):'<div class="empty">아직 대화가 없습니다. 아래에서 연결된 AI에게 첫 질문을 보내세요.</div>';
    el.scrollTop=nearBottom?el.scrollHeight:top;
  }
  function renderRoom(room){
    if(rendered!==room.room_id){shell();rendered=room.room_id;lastTimeline='';}
    current=room;
    const coord=room.participants.find(p=>p.participant_id===room.coordinator_id);
    const result=presentation(room);
    $('room-heading').innerHTML='<div class="row"><h2>'+esc(room.name)+'</h2>'+badge(result.state,result.label)+'</div><div class="muted">총괄 '+esc(coord?.display_name||'미지정')+' · 공동 기억 '+Number(room.memory_head_revision||0)+' · 프로젝트 '+esc(room.project_id)+'</div><details><summary>협업 목표</summary><p>'+esc(room.goal)+'</p></details>';
    updateTargets(room);updateTimeline(room);
    $('ai-count').textContent=room.participants.length+'명';
    $('participant-items').innerHTML=room.participants.map(p=>'<div class="list-item"><span class="dot '+(connected(p)?'ready':'')+'"></span>'+esc(p.display_name)+'<div class="task-meta">'+esc(ROLES[p.role]||p.role)+' · '+esc(p.sandbox==='workspace-write'?'작업공간 쓰기':'읽기 전용')+'</div>'+(!LOCAL.has(p.provider)?'<small>웹 연결 별도</small>':badge(p.health_code==='OK'?(connected(p)?'OK':'INVITED'):p.health_code))+(p.participant_id!==room.coordinator_id?'<button class="secondary" data-set-coord="'+esc(p.participant_id)+'">총괄 지정</button>':' <small>총괄</small>')+'</div>').join('')||'<div class="empty">참여 AI 없음</div>';
    const tasks=room.tasks||[],finished=tasks.filter(t=>t.state==='COMPLETED').length;
    $('task-count').textContent=finished+'/'+tasks.length+(result.failed?' · 실패 '+result.failed:'');
    const taskBox=$('task-items');
    // Do not replace an active handoff selector while the owner is using it.
    if(!taskBox.contains(document.activeElement)){
      const ordered=[...tasks].reverse().sort((a,b)=>Number(['COMPLETED','FAILED','CANCELLED'].includes(a.state))-Number(['COMPLETED','FAILED','CANCELLED'].includes(b.state)));
      taskBox.innerHTML=ordered.map(t=>{
        const active=!['COMPLETED','FAILED','CANCELLED','STOPPED'].includes(t.state);
        const pct=Math.max(0,Math.min(100,Number(t.progress_pct)||0));
        const progress=t.state==='FAILED'?'<div class="task-error">'+esc(t.error_code==='TIMEOUT'?'시간 초과 — 미완료':t.error_detail||t.error_code||'작업 실패')+'</div>':t.state==='CANCELLED'?'<div class="task-neutral">취소됨</div>':t.state==='COMPLETED'?'<div class="task-success">성공적으로 완료</div>':'<div class="progress active" role="progressbar" aria-valuenow="'+pct+'" aria-valuemin="0" aria-valuemax="100"><div style="width:'+pct+'%"></div></div>';
        const options=room.participants.filter(p=>LOCAL.has(p.provider)&&p.participant_id!==t.assignee_id).map(p=>'<option value="'+esc(p.participant_id)+'">'+esc(p.display_name)+'</option>').join('');
        return '<div class="list-item">'+badge(t.state)+'<strong class="task-title">'+esc(t.title)+'</strong><div class="task-meta">'+esc(nameFor(t.assignee_id,room))+(active?' · '+pct+'%':'')+'</div>'+progress+(active?'<details><summary class="muted">작업 관리</summary>'+(options?'<select aria-label="인계 대상 AI" data-handoff-target="'+esc(t.task_id)+'">'+options+'</select><button class="secondary" data-handoff-btn="'+esc(t.task_id)+'">인계</button>':'')+'<button class="danger" data-cancel-task="'+esc(t.task_id)+'">취소</button></details>':'')+'</div>';
      }).join('')||'<div class="empty">작업 없음</div>';
    }
    const arts=room.artifacts||[];
    $('artifact-count').textContent=arts.length+'개';
    const artifactBox=$('artifact-items'),opened=new Set([...artifactBox.querySelectorAll('details[open]')].map(d=>d.dataset.artifact));
    artifactBox.innerHTML=arts.map(a=>'<details class="list-item artifact" data-artifact="'+esc(a.artifact_key+':'+a.version)+'" '+(opened.has(a.artifact_key+':'+a.version)?'open':'')+'><summary>'+esc(a.title||a.artifact_key)+' · v'+Number(a.version)+'</summary><div class="muted">SHA-256 '+esc(String(a.sha256||'').slice(0,12))+'</div><div class="message-body">'+formatText(a.content||a.summary||'')+'</div></details>').join('')||'<div class="empty">결과물 없음</div>';
  }
  $('rooms-list').addEventListener('click',ev=>{const b=ev.target.closest('[data-open-room]');if(b)openRoom(b.dataset.openRoom);});
  $('create-room-form').addEventListener('submit',async ev=>{
    ev.preventDefault();const form=ev.target,data=Object.fromEntries(new FormData(form).entries());
    await action(async()=>{const {room}=await api('/v2/rooms/api/rooms',{method:'POST',body:data});form.reset();$('create-room-panel').open=false;await loadRooms();await openRoom(room.room_id);},'작업방 생성 완료');
  });
  $('room-detail').addEventListener('submit',async ev=>{
    ev.preventDefault();if(!current||busy)return;const form=ev.target,id=current.room_id,path='/v2/rooms/api/rooms/'+id,body=Object.fromEntries(new FormData(form).entries());
    if(form.id==='ask-form'){
      if(body.participant_id==='all'&&!confirm('연결된 읽기 전용 AI '+broadcastTargets(current).length+'명에게 질문을 보낼까요?'))return;
      const send=$('ask-send');send.disabled=true;
      const ok=await action(async()=>{const result=await api(path+'/ask',{method:'POST',body});drafts.delete(id);if(selected===id&&$('ask-body'))$('ask-body').value='';notice(result.warning?'일부 작업 또는 대화 기록을 확인해야 합니다. 자동 재시도하지 마세요.':(result.queued?.length||1)+'개 AI에 질문을 전달했습니다.');});
      if(selected===id&&current)updateTargets(current);
      if(!ok&&selected===id&&$('ask-body'))$('ask-body').focus();
    }else if(form.id==='invite-form'){
      await action(async()=>{await api(path+'/participants',{method:'POST',body});form.reset();},'AI 초대 완료. 실제 연결 상태는 상단에서 확인하세요.');
    }else if(form.id==='intervene-form'){
      await action(async()=>{await api(path+'/intervene',{method:'POST',body:{action:'steer',note:body.note}});form.reset();},'중간 지시 전달 완료');
    }
  });
  $('room-detail').addEventListener('click',async ev=>{
    const b=ev.target.closest('button');if(!b||!current||b.type==='submit'&&b.closest('form')||busy)return;
    const id=current.room_id,path='/v2/rooms/api/rooms/'+id;
    const command=b.dataset.command;let target=null,body=null,message='';
    if(b.dataset.setCoord){target='/coordinator';body={participant_id:b.dataset.setCoord};message='총괄 AI 변경 완료';}
    else if(b.dataset.handoffBtn){const tid=b.dataset.handoffBtn;const sel=[...document.querySelectorAll('[data-handoff-target]')].find(x=>x.dataset.handoffTarget===tid);if(!sel||!sel.value)return;target='/handoff';body={task_id:tid,to_participant_id:sel.value,trigger:'MANUAL_REQUEST',reason:'소유자 화면 인계'};message='작업 인계 완료';}
    else if(b.dataset.cancelTask){if(!confirm('이 작업을 취소할까요?'))return;target='/intervene';body={action:'cancel_task',task_id:b.dataset.cancelTask};message='취소 요청 전달 완료';}
    else if(command==='auto-dist'){target='/tasks';body={auto_distribute:true};message='업무 분배 완료';}
    else if(command==='run-all'){target='/run';body={auto_aggregate:true};message='실행 시작';}
    else if(command==='aggregate'){target='/aggregate';body={};message='취합 요청 완료';}
    else if(['pause','resume','stop'].includes(command)){if(command==='stop'&&!confirm('작업방을 중단할까요?'))return;target='/intervene';body={action:command};message='요청 전달 완료';}
    if(!target)return;
    b.disabled=true;await action(()=>api(path+target,{method:'POST',body}),message);if(b.isConnected)b.disabled=false;if(current)updateTargets(current);
  });
  loadProviders();
  loadRooms().catch(e=>notice(readableError(e.message),true));
  setInterval(loadProviders,20000);
  setInterval(refresh,12000);
})();
