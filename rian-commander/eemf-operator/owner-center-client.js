/* Browser-only permission center. Polling reads state; every grant needs a user click and WebAuthn. */
const base='/v2/permissions';
const notice=document.getElementById('notice');
const center=document.getElementById('center');
const receipt=document.getElementById('passkey-receipt');
const webauthn=window.SimpleWebAuthnBrowser;
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const when=value=>value===null?'직접 철회 시까지':value?new Date(value*1000).toLocaleString('ko-KR'):'—';
const notify=(message,error=false)=>{if(notice){notice.textContent=message;notice.setAttribute('role',error?'alert':'status');}};
const registrationComplete='패스키 등록이 완료되었습니다. 휴대폰에 연결 창이 남아 있으면 닫아도 됩니다.';
let registering=false;
let registeredKeys=0;
let unconfirmed=null;
function showRegistrationState(keys){
  const latest=keys.at(-1); // The server returns active credentials in creation order.
  const message=latest?'최근 패스키 등록 완료 · '+when(latest.created_at)+' · 사용 가능한 패스키 '+keys.length+'개':'';
  registeredKeys=keys.length;
  if(!memoryPage&&receipt && receipt.textContent!==message)receipt.textContent=message;
  if(!unconfirmed)return;
  if(keys.some(key=>key.id===unconfirmed.id)){
    unconfirmed=null;
    notify(registrationComplete);
  }else if(!unconfirmed.checked){
    unconfirmed.checked=true;
    notify('서버에 이번 패스키의 등록 기록이 아직 없습니다. 잠시 후에도 표시되지 않으면 다시 시도해 주세요.',true);
  }
}
async function post(path,data){
  const response=await fetch(base+'/api/'+path,{method:'POST',credentials:'same-origin',
    headers:{'content-type':'application/json'},body:JSON.stringify(data)});
  const result=await response.json();
  if(!response.ok)throw Object.assign(Error(result.error||'REQUEST_FAILED'),{status:response.status});
  return result;
}
function available(){
  if(!webauthn?.browserSupportsWebAuthn?.()){notify('이 브라우저에서 패스키를 사용할 수 없습니다. 휴대폰 Chrome/Safari 또는 Windows Chrome/Edge, Mac Safari에서 이 고정 주소를 열어 주세요.',true);return false;}
  return true;
}
let loggingIn=false;
const loginButton=document.getElementById('passkey-login');
const memoryPage=(loginButton||center)?.dataset?.memory==='1';
// Keep selection hints in the fragment through the same-origin login round trip.
// The destination is fixed. This is not a return URL or an approval payload.
function syncFragment(){
  return typeof location!=='undefined'&&/^#sync-settings(?:\?|$)/.test(location.hash)?location.hash:'';
}
if(memoryPage&&loginButton&&syncFragment()){
  document.title='AI 3사 연속 동기화 로그인 · RIAN';
  const intro=document.createElement('p');
  intro.textContent='AI 3사 연속 동기화 · 로그인 후 선택한 PC와 작업방의 승인 상태를 보여 드립니다. 로그인만으로 메시지를 보내지 않습니다.';
  loginButton.before(intro);
}
initOwnerDevice(loginButton,notify,memoryPage?location.origin+base+'/mobile':'');
let ceremonyBusy=false;
if(document.getElementById('memory-mobile-entry'))location.replace(base+'#phone');
function stageEvent(action,stage){
  // Fixed route segments only. Railway sees the stage, never a credential or response.
  if(!memoryPage)return;
  const route=selectedRoute();
  const mode=route==='desktop-key'||route==='desktop-local'?'desktop':route;
  fetch(base+'/api/passkey-event/'+action+'/'+mode+'/'+stage,{
    method:'POST',credentials:'omit',referrerPolicy:'no-referrer',keepalive:true,
    headers:{'content-type':'application/json'},body:'{}'
  }).catch(()=>{});
}
async function hasOwnerSession(){
  const status=await post('session',{});
  return status.active===true;
}
function continueMemory(){
  // A fragment-only navigation would keep the old login DOM.
  if(syncFragment()){location.replace(base+'/memory-entry'+syncFragment());return;}
  if(phoneMode||selectedRoute()==='desktop-hybrid')location.replace(base+'/mobile');
  else location.replace(base+'/memory-entry');
}
async function exclusiveCeremony(action,work){
  if(ceremonyBusy||registering)return;
  ceremonyBusy=true;
  const previous=center?.inert;
  if(center)center.inert=true;
  if(loginButton)loginButton.disabled=true;
  if(picker)picker.disabled=true;
  try{
    if(typeof navigator==='undefined'||!navigator.locks?.request)return await work();
    return await navigator.locks.request('rian-owner-passkey',{ifAvailable:true},async lock=>{
      if(lock)return work();
      stageEvent(action,'busy');
      notify('다른 탭에서 인증 중입니다. 진행 중인 요청은 유지됩니다. [BUSY]',true);
    });
  }finally{
    ceremonyBusy=false;
    if(center)center.inert=previous;
    if(loginButton)loginButton.disabled=false;
    if(picker)picker.disabled=false;
  }
}
async function memoryCeremony(action,payload,extra={}){
  return exclusiveCeremony(action,async()=>{
    let stage='options';
    try{
      if(action==='login'&&await hasOwnerSession()){
        stageEvent(action,'resumed');
        notify('기존 로그인을 확인했습니다. 권한센터로 이동합니다.');
        continueMemory();
        return;
      }
      const options=await post(action+'/options',payload);
      const method=selectedMethod();
      const request=deviceOptions(options.optionsJSON,{method});
      stage='signature';
      notify(waitingFor(method));
      const response=await webauthn.startAuthentication({optionsJSON:request});
      stage='verify';
      stageEvent(action,'signed');
      notify('패스키 응답을 받았습니다. 서버에서 서명을 검증합니다.');
      const proof={challenge_id:options.challenge_id,response};
      if(action==='approve')Object.assign(proof,extra,{kind:options.kind});
      const result=await post(action+'/verify',proof);
      if(action==='approve')return result;
      stage='session';
      if(result.ok!==true||!(await hasOwnerSession()))throw Error('SESSION_NOT_FOUND');
      notify('로그인 완료. 프로젝트를 확인해 주세요.');
      continueMemory();
    }catch(error){
      const code=stage==='signature'?({NotAllowedError:'not_allowed',AbortError:'interrupted',
        SecurityError:'security'}[error.name]||'browser_error'):
        stage==='options'?'options_failed':stage==='verify'?'verify_failed':'no_session';
      stageEvent(action,code);
      const serverCode=error.status&&/^[A-Z][A-Z0-9_]{1,60}$/.test(error.message)?error.message:code.toUpperCase();
      const reason=stage==='signature'&&interrupted(error)?'인증을 취소했거나 시간이 지났습니다. '+retryAdvice():
        stage==='signature'?'브라우저 서명을 받지 못했습니다. '+retryAdvice():
        stage==='options'?'인증 요청을 준비하지 못했습니다.':
        stage==='verify'?'서버 검증 결과를 확인하지 못했습니다.':'서버 검증 후 로그인 세션이 확인되지 않았습니다.';
      notify(reason+' ['+action+'/'+selectedRoute()+'/'+stage+' · '+serverCode+']',true);
      if(action==='approve'&&stage==='verify')await refresh(true);
    }
  });
}
if(memoryPage&&loginButton){
  // Cross-site navigation can omit Strict cookies on the initial HTML request.
  // Only a same-origin server check may establish that this session is live.
  loginButton.disabled=true;
  hasOwnerSession().then(active=>{
    if(active){stageEvent('login','resumed');continueMemory();}
    else loginButton.disabled=false;
  }).catch(()=>{loginButton.disabled=false;});
}
const scannedPhoneCode=()=>/^#[2-9A-HJ-NP-Z]{5}-[2-9A-HJ-NP-Z]{5}$/.test(location.hash)?location.hash.slice(1):'';
const recoveryCode=document.getElementById('recovery-pair-code');
if(recoveryCode)recoveryCode.value=scannedPhoneCode();
async function passkeyLogin(){
  if(loggingIn)return;
  if(!available())return;
  if(memoryPage)return memoryCeremony('login',{});
  loggingIn=true;
  if(picker)picker.disabled=true;
  if(loginButton)loginButton.disabled=true;
  notify(waitingFor(location.pathname===base+'/phone'?routes.phone:selectedMethod()));
  try{
    const options=await post('login/options',{});
    options.optionsJSON=deviceOptions(options.optionsJSON,{phoneOnly:location.pathname===base+'/phone'});
    const response=await webauthn.startAuthentication({optionsJSON:options.optionsJSON});
    await post('login/verify',{challenge_id:options.challenge_id,response});
    location.replace(location.pathname===base+'/phone'?base+'/phone'+(scannedPhoneCode()?location.hash:''):base);
  }catch(error){
    if(interrupted(error)){
      const recovery=document.getElementById('phone-recovery');
      if(recovery)recovery.open=true;
      notify(recovery?'패스키 서명을 받지 못했습니다. 아래에서 계정을 복구하면 같은 전송 연결을 계속할 수 있습니다.':
        '기기 인증을 마치지 못했습니다. '+retryAdvice(),true);
    }else if(error.message==='PASSKEY_NOT_REGISTERED'){
      notify('이 패스키는 권한센터에 등록된 키와 일치하지 않습니다. 등록할 때 사용한 기기의 패스키를 선택해 주세요.',true);
    }else notify('패스키 로그인 실패: '+error.message,true);
  }finally{loggingIn=false;if(picker)picker.disabled=false;if(loginButton)loginButton.disabled=false;}
}
document.getElementById('passkey-login')?.addEventListener('click',()=>passkeyLogin());

async function phoneCall(action,data={}){
  const response=await fetch(base+'/transfer-oauth/phone/'+action,{method:'POST',credentials:'same-origin',cache:'no-store',
    headers:{'content-type':'application/json'},body:JSON.stringify(data)});
  if(!response.ok)throw Object.assign(Error('PHONE_REQUEST_FAILED'),{status:response.status});
  return response.json();
}
async function waitForPhone(){
  let pair;
  try{pair=await phoneCall('start');}catch{
    notify('전송 연결을 열 수 없습니다. 요청을 시작한 앱에서 연결을 다시 열어 주세요.',true);return;
  }
  document.getElementById('desktop-code').textContent=pair.user_code;
  notify('휴대전화 본인 확인을 기다립니다.');
  async function check(){
    if(Date.now()>=pair.expires_at*1000){notify('연결 코드가 만료되었습니다. 요청을 시작한 앱에서 새 연결을 열어 주세요.',true);return;}
    try{
      const status=await phoneCall('status');
      if(status.redirect){notify('휴대전화 확인이 완료되었습니다. 요청 앱으로 돌아갑니다.');location.replace(status.redirect);return;}
    }catch(error){
      if(error.status && error.status<500){notify('이 연결이 종료되었습니다. 요청을 시작한 앱에서 확인해 주세요.',true);return;}
    }
    setTimeout(check,3000);
  }
  await check();
}
if(document.getElementById('phone-pair'))waitForPhone();

const phoneForm=document.getElementById('phone-code-form');
if(phoneForm){
  const review=document.getElementById('phone-review'),approve=document.getElementById('phone-approve');
  let reviewed=null;
  phoneForm.addEventListener('submit',async event=>{
    event.preventDefault();
    const code=document.getElementById('pair-code').value;
    try{
      const result=await phoneCall('review',{code});
      reviewed={code,id:result.id};
      document.getElementById('phone-details').textContent='PC에 표시된 연결 코드와 대조하세요. '+code+' · 요청 앱의 응답 주소 '+result.redirect+
        (result.scope.includes('offline_access')?' · 앱이 오프라인일 때도 접근 허용':' · 현재 연결에만 적용');
      phoneForm.hidden=true;review.hidden=false;notify('내 PC의 연결 요청인지 확인해 주세요.');
    }catch(error){notify(error.status===401?'로그인 세션이 만료되었습니다. 이 페이지를 다시 열어 주세요.':
      error.status===429?'시도가 많습니다. 1분 후 다시 확인해 주세요.':'유효한 연결 코드를 찾을 수 없습니다. PC에서 새 QR을 열고 현재 휴대전화 브라우저로 스캔하세요.',true);}
  });
  if(scannedPhoneCode()){
    document.getElementById('pair-code').value=scannedPhoneCode();
    phoneForm.requestSubmit();
  }
  approve.addEventListener('click',async()=>{
    if(!reviewed)return;
    approve.disabled=true;
    try{
      const result=await phoneCall('approve',reviewed);
      if(result.approved!==true)throw Error('APPROVAL_UNCONFIRMED');
      review.hidden=true;document.getElementById('phone-finish').hidden=false;
      notify('휴대전화 승인 완료. PC가 연결을 마치는 중입니다.');
      const until=Date.now()+600000;
      async function confirmConnection(){
        try{
          const receipt=await phoneCall('receipt',{id:reviewed.id});
          if(receipt.state==='connected'){notify('PC 연동 완료. 이 화면을 닫아도 됩니다.');return;}
        }catch(error){
          if(error.status && error.status<500){notify('휴대전화 승인은 처리됐지만 PC 연동 완료를 확인할 수 없습니다.',true);return;}
        }
        if(Date.now()<until)setTimeout(confirmConnection,3000);
        else notify('휴대전화 승인은 처리됐지만 PC 연동 완료 확인 시간이 지났습니다.',true);
      }
      await confirmConnection();
    }catch{notify('승인 결과를 확인할 수 없습니다. PC의 연결 상태를 확인해 주세요.',true);approve.disabled=false;}
  });
}

if(document.getElementById('continue-transfer-login'))location.replace(base);
if(document.getElementById('continue-memory-login'))location.replace(base+syncFragment());
document.getElementById('consent-memory')?.addEventListener('click',async event=>{
  const button=event.currentTarget;
  button.disabled=true;
  try{
    const result=await post('memory/consent',{id:button.dataset.id});
    location.assign(result.redirect);
  }catch{notify('프로젝트 승인이나 연결 요청이 만료됐습니다.',true);}
});
document.getElementById('cancel-memory')?.addEventListener('click',async()=>{
  const result=await fetch(base+'/memory-cancel',{method:'POST',credentials:'same-origin'});
  if(result.ok)location.replace(base);
});
document.getElementById('consent-transfer')?.addEventListener('click',async event=>{
  const button=event.currentTarget;button.disabled=true;
  try{
    const response=await fetch(base+'/transfer-oauth/consent',{method:'POST',credentials:'same-origin',
      headers:{'content-type':'application/json'},body:JSON.stringify({id:button.dataset.id})});
    if(!response.ok)throw Error('승인 요청이 만료됐거나 로그인한 소유자가 다릅니다.');
    const {redirect}=await response.json();location.assign(redirect);
  }catch(error){notify(error.message,true);button.disabled=false;}
});

const durations=[['day','24시간'],['week','7일'],['month','30일'],['until_revoked','직접 철회 시까지']];
const durationSelect=(current)=>'<select name="duration">'+durations.map(([value,label])=>
  '<option value="'+value+'"'+(current===value?' selected':'')+'>'+label+'</option>').join('')+'</select>';
const featureChoices=(features,allowed)=>allowed.map(feature=>'<label class="inline"><input type="checkbox" name="features" value="'+esc(feature)+'"'+
  (features.includes(feature)?' checked':'')+'> '+esc(feature)+'</label>').join('');
function scopeFrom(form){
  const data=new FormData(form);
  return {features:data.getAll('features'),duration:data.get('duration'),
    maxSyncDays:Number(data.get('maxSyncDays')),maxSyncMessages:Number(data.get('maxSyncMessages'))};
}
function scopeForm(id,features,allowed,duration,maxDays,maxMessages,buttonLabel,kind){
  return '<form data-action="'+kind+'" data-id="'+esc(id)+'"><p>허용 기능</p>'+featureChoices(features,allowed)+
    '<label>유효기간 '+durationSelect(duration)+'</label>'+
    '<label>동기화 최대 일수 <input type="number" name="maxSyncDays" min="1" max="14" value="'+esc(maxDays)+'" required></label>'+
    '<label>동기화 최대 건수 <input type="number" name="maxSyncMessages" min="1" max="1000" value="'+esc(maxMessages)+'" required></label>'+
    '<button type="submit">'+esc(buttonLabel)+'</button></form>';
}
const allMail=['mail.status','mail.sync','mail.search','mail.recent','mail.review_pending','mail.read'];
function memorySection(projects,hasKey=true){
  if(!projects?.length)return '';
  const labels={read:'조회',append:'기록 추가',review:'교차검토'};
  const guidance=hasKey?'기존 패스키로 승인할 수 있습니다. 허용할 AI 옆의 버튼을 선택하세요.':'프로젝트 접근을 승인하려면 먼저 패스키가 필요합니다.';
  return '<section><h2>AI별 프로젝트 접근 승인</h2><p>'+guidance+'</p><p>허용한 AI는 기존 기록과 승인 기간에 추가되는 기록을 볼 수 있습니다.</p>'+
    projects.map(p=>'<article><h3>'+esc(p.name)+' · '+esc(p.project_id)+'</h3><p>기록 '+esc(p.revision)+'건</p>'+
      p.clients.map(c=>'<p>'+esc(c.provider)+' · '+esc(c.client_id)+' · '+esc(c.permissions.map(k=>labels[k]).join(', '))+
        (c.redirect_uri?' · <code>'+esc(c.redirect_uri)+'</code>':'')+
        (c.expires_at?' · '+esc(when(c.expires_at))+' 만료 <button data-action="revoke-memory" data-id="'+esc(c.id)+'">즉시 철회</button>':
          ' <button data-action="approve-memory" data-id="'+esc(c.id)+'"'+(hasKey?'':' disabled')+'>'+esc(c.provider)+' '+esc(c.minutes)+'분간 허용 · <span data-method-label>'+selectedMethod().label+'</span></button>')+'</p>').join('')+
      '<details><summary>RIAN State 대화 요약 가져오기</summary><p>이 프로젝트의 AI에 공개할 수 있는 요약을 선택하고 전송할 내용을 확인하세요.</p>'+
      '<input type="file" aria-label="세션 요약 JSON" accept=".json" data-project="'+esc(p.project_id)+'">'+
      '<pre></pre><button disabled data-action="import-memory">확인한 요약 공유</button></details></article>').join('')+'</section>';
}
const memoryImports=new WeakMap();
center?.addEventListener('change',async event=>{
  const input=event.target;
  if(!input.matches('input[type=file][data-project]'))return;
  const details=input.closest('details'),button=details.querySelector('button'),preview=details.querySelector('pre');
  button.disabled=true;
  memoryImports.delete(button);
  preview.textContent='';
  const file=input.files[0];
  if(!file)return;
  try{
    if(file.size>64000)throw Error('64,000바이트 이하의 요약 파일을 선택하세요.');
    const session=JSON.parse(await file.text());
    if(input.files[0]!==file)return;
    if(session.project!==input.dataset.project||!session.records?.length)throw Error('프로젝트와 요약 형식을 확인하세요.');
    preview.textContent=JSON.stringify(session,null,2);
    memoryImports.set(button,session);
    button.disabled=false;
  }catch{preview.textContent='프로젝트 ID, 세션 요약 형식과 파일 크기(64,000바이트 이하)를 확인하세요.';}
});
async function approveMemory(button){
  if(!available())return;
  const session=memoryImports.get(button);
  const importing=button.dataset.action==='import-memory';
  if(importing&&!session)throw Error('먼저 공유할 요약을 선택하세요.');
  const payload=importing?{import_session:session}:{memory_id:button.dataset.id};
  const result=await memoryCeremony('approve',payload,importing?payload:{});
  if(!result)return;
  notify(importing?'프로젝트에 요약 '+result.added+'건을 추가했습니다.':'프로젝트 접근을 '+when(result.expires_at)+'까지 허용했습니다.');
  await refresh(true);
}
function memoryOwnerPanel(state){
  const count=state.passkeys.length, canManage=['password','google'].includes(state.auth_method);
  const projects=memorySection(state.memory_projects,count>0);
  const addKey=canManage?'<button data-action="register"'+(registering?' disabled':'')+'>'+
    (count?'다른 기기에 패스키 추가':'첫 패스키 등록')+'</button>':'';
  const manage=canManage&&count?'<details><summary>패스키 추가·철회</summary>'+
    '<p>새 기기에 패스키를 만들 때만 추가하세요. 프로젝트 승인에는 기존 패스키를 사용합니다.</p>'+addKey+
    state.passkeys.map(k=>'<p>패스키 …'+esc(k.id_suffix)+' · '+esc(when(k.created_at))+
      ' <button data-action="revoke-passkey" data-id="'+esc(k.id)+'">패스키 철회</button></p>').join('')+'</details>':'';
  const security='<section><h2>계정 관리</h2><p>'+esc(state.tenant)+' / '+esc(state.owner)+
    ' · 세션 만료 '+esc(when(state.session_expires_at))+'</p>'+manage+'<button data-action="logout">로그아웃</button></section>';
  const setup=count?'':(canManage?addKey:'<p>첫 등록에는 소유자 복구 인증이 필요합니다.</p>');
  return '<p>등록된 패스키 '+count+'개</p>'+setup+projects+security;
}
function render(state){
  const pending=state.requests.filter(p=>p.state==='PENDING'||p.renewable);
  const completed=state.requests.filter(p=>p.state==='APPROVED');
  const expired=state.requests.filter(p=>p.state==='EXPIRED'&&!p.renewable);
  const accountFor=id=>state.requests.find(p=>p.request_id===id)?.account||'이 계정';
  const standardSecurity='<section><h2>소유자 보안</h2><p>'+esc(state.tenant)+' / '+esc(state.owner)+
    ' · 로그인 방식: '+esc(state.auth_method)+' · 세션 만료: '+esc(when(state.session_expires_at))+'</p><p>등록된 패스키: '+
    state.passkeys.length+'개</p>'+(state.auth_method==='password'||state.auth_method==='google'?'<button data-action="register"'+(registering?' disabled':'')+'>패스키 등록</button>'+
      state.passkeys.map(k=>'<p>패스키 …'+esc(k.id_suffix)+' · '+esc(when(k.created_at))+
        ' <button data-action="revoke-passkey" data-id="'+esc(k.id)+'">패스키 철회</button></p>').join(''):'')+
    '<button data-action="logout">로그아웃</button></section>';
  center.innerHTML=(memoryPage?memoryOwnerPanel(state):standardSecurity)+
    (state.transfers?.length?'<section><h2>등록 PC 간 파일 전송</h2><p>원본 경로와 해시를 확인해 주세요. 승인 방식은 파일에 적용된 정책에 따라 표시됩니다. 기존 중계 전송의 파일 최대 10개만 일괄 선택할 수 있습니다.</p><button data-action="approve-transfer-batch">선택한 중계 파일 일괄 승인</button>'+
      state.transfers.map(t=>'<article><h3>'+esc(t.source_device)+' → '+esc(t.target_device)+(t.transport==='DIRECT'?' · 직접 mTLS':'')+'</h3><p>원본: <code>'+esc(t.source_path)+'</code>'+
        (t.model_scope?(t.model_scope.revoked?' · 모델 전송 권한 철회':
          ' · 수신 경로 <code>'+esc(t.model_scope.destination)+'</code> · 송신 볼륨 '+esc(t.model_scope.source_volume)+
          ' · 수신 볼륨 '+esc(t.model_scope.target_volume)+' · 사용 권한 '+esc(t.model_scope.ownership)+' / '+esc(t.model_scope.license)+
          ' · 반출 근거 '+esc(t.model_scope.rights_ref)):'')+
        (t.project?'<details><summary>'+esc(t.project)+'/'+esc(t.version)+'/'+(t.model_name?' · '+esc(t.model_name):'')+' · '+esc(t.completed_entries)+' / '+esc(t.entry_count)+'개 항목</summary>'+
          (t.entries||[]).map(e=>'<p>'+esc(e.type)+' <code>'+esc(e.path)+'</code> · '+esc(e.size)+' B · '+esc(e.sha256)+'</p>').join('')+'</details>':'')+
        (t.transport==='DIRECT'?' · 같은 파일 이어받기 승인 24시간 · 속도 '+esc(t.bytes_per_second||0)+' B/s · 예상 잔여 '+esc(t.eta_seconds??'—')+'초 · 송신 폴더 범위: '+esc(t.source_root_id)+' · 수신 폴더 범위: '+esc(t.target_root_id)+
          ' · 수신 주소: '+esc(t.target_endpoint)+' · 송신 인증서 SHA-256: <code>'+esc(t.source_cert_sha256)+'</code>':'')+
        ' · 크기: '+esc(t.size_bytes??'확인 중')+' bytes · SHA-256: <code>'+esc(t.sha256??'확인 중')+
        '</code></p><p>상태: '+esc(t.state)+' · 송신 에이전트: '+(t.source_agent_online?'온라인':'오프라인')+
        ' · 수신 에이전트: '+(t.target_agent_online?'온라인':'오프라인')+' · 만료: '+esc(when(t.expires_at))+
        (t.error?' · 오류: '+esc(t.error):'')+'</p>'+
        (t.state==='AWAITING_APPROVAL'?(t.transport==='DIRECT'?'':'<label><input type="checkbox" name="transfer_selected" value="'+esc(t.request_id)+'"> 이 파일을 일괄 승인 목록에 포함</label>')+'<button data-action="'+(t.click_allowed?'confirm-transfer':'approve-transfer')+'" data-sha="'+esc(t.sha256)+'" data-id="'+esc(t.request_id)+'">'+(t.click_allowed?'확인한 파일 한 건 전송 승인':t.project?'표시된 프로젝트 목록을 패스키로 승인':'이 파일만 패스키로 승인')+'</button>':'')+
        (['INSPECTING','AWAITING_APPROVAL','TRANSFERRING'].includes(t.state)?'<button data-action="cancel-transfer" data-id="'+esc(t.request_id)+'">전송 취소</button>':'')+
        '</article>').join('')+'</section>':'')+
    (memoryPage&&!pending.length&&!state.pending_jobs.length&&!state.grants.length?'':'<section><h2>승인 대기 <small>자동 갱신</small></h2>'+
    (pending.length?pending.map(p=>'<article><h3>'+esc(p.device)+' · '+esc(p.account)+'</h3><p>계정: '+esc(p.account_type)+
      ' · OAuth 연결 …'+esc(p.client_ref_suffix)+' · 상태: '+(p.state==='EXPIRED'?'원래 15분 경과, 같은 요청에서 승인 가능':'승인 대기')+
      ' · 최종 가능 시간: '+esc(when(p.renewable_until_at))+'</p>'+
      scopeForm(p.request_id,p.features,p.features,p.duration,p.max_days,p.max_messages,'패스키로 이 범위 승인','approve-policy')+'</article>').join(''):
      '<p>대기 중인 읽기 전용 정책이 없습니다. ChatGPT의 기존 MCP에서 최초 정책 요청을 준비하면 이곳에 자동 표시됩니다.</p>')+
    (state.pending_jobs.length?'<h3>작업별 승인 대기</h3>'+state.pending_jobs.map(j=>'<article><p>'+esc(j.device)+' · '+esc(j.label)+
      ' · '+esc(j.state)+'</p><ul>'+j.lines.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul><p><code>'+esc(JSON.stringify(j.params))+
      '</code></p><button data-action="approve-job" data-id="'+esc(j.job_id)+'">이번 작업만 승인 · <span data-method-label>'+selectedMethod().label+'</span></button>'+(j.kind==='storage.inventory'?'<button data-action="repeat-inventory" data-id="'+esc(j.job_id)+'">동일 장치 저장장치 조회를 24시간 동안 추가 12회 승인</button>':'')+'</article>').join(''):'')+
    '</section><section><h2>활성 권한</h2>'+(state.grants.length?state.grants.map(g=>{
      const p=state.requests.find(x=>x.request_id===g.grant_id);
      return '<article><h3>'+esc(g.device)+' · '+esc(g.account||accountFor(g.grant_id))+'</h3><p>'+esc(g.kind)+' · '+esc(g.state)+
        (p?' · OAuth 연결 …'+esc(p.client_ref_suffix):'')+
        ' · 만료: '+esc(when(g.expires_at))+' · 사용: '+esc(g.calls_used??0)+
        (g.runs_left===undefined?'':' · 남은 실행: '+esc(g.runs_left))+'</p><p>허용 기능: '+esc((g.features||[]).join(', ')||g.kind)+'</p>'+
        '<button data-action="revoke" data-id="'+esc(g.grant_id)+'">즉시 철회</button>'+
        (g.kind==='read.policy'&&p?scopeForm(g.grant_id,g.features,allMail,p.duration,p.max_days,p.max_messages,
          '변경 요청 만들기 (적용 전 패스키 재승인)','change-policy'):'')+'</article>';}).join(''):'<p>활성 권한이 없습니다.</p>')+
    '</section>')+'<section><h2>요청 상태와 실행 이력</h2><p>완료 요청 '+completed.length+'건 · 최종 만료 요청 '+expired.length+'건</p>'+
    '<ul>'+state.requests.filter(p=>p.state==='APPROVED'||(p.state==='EXPIRED'&&!p.renewable)).slice(0,20).map(p=>
      '<li>'+esc(p.device)+' · '+esc(p.account)+' · '+esc(p.state==='APPROVED'?(p.grant?.state||'APPROVED'):'EXPIRED')+
      ' · 요청 '+esc(p.request_id.slice(0,8))+'</li>').join('')+'</ul>'+
    '<div class="grid"><article><h3>최근 작업</h3><ul>'+state.jobs.map(j=>'<li>'+esc(j.device)+' · '+esc(j.kind)+' · '+esc(j.state)+
      ' · '+esc(when(j.created_at))+'</li>').join('')+'</ul></article><article><h3>승인·철회 감사 기록</h3><ul>'+state.audit.map(a=>
      '<li>'+esc(a.action)+' · '+esc(when(a.ts))+' · '+esc(a.object_id.slice(0,8))+'</li>').join('')+'</ul></article></div></section>';
}
let last='';
let stateRequest=0;
let appliedStateRequest=0;
async function refresh(force=false){
  if(!center||(!force&&(ceremonyBusy||registering)))return;
  const request=++stateRequest;
  try{
    const response=await fetch(base+'/api/state',{credentials:'same-origin',cache:'no-store'});
    if(request<appliedStateRequest||(!force&&(ceremonyBusy||registering)))return;
    if(response.status===401){appliedStateRequest=request;location.replace(base+syncFragment());return;}
    if(!response.ok)throw Error('상태 조회 실패');
    const data=await response.json(),serialized=JSON.stringify(data);
    if(request<appliedStateRequest||(!force&&(ceremonyBusy||registering)))return;
    appliedStateRequest=request;
    showRegistrationState(data.passkeys);
    if(force||serialized!==last){
      if(!force&&(document.activeElement?.closest('#center article')||center.querySelector('input[name=transfer_selected]:checked, details[open] input[data-project]')))return;
      last=serialized;render(data);
    }
  }catch(error){if(request===stateRequest && !notice?.textContent)notify(error.message,true);}
}
async function enroll(){
  if(ceremonyBusy||registering||!available())return;
  const phoneButton=document.getElementById('phone-register');
  const keyStatus=document.getElementById('phone-key-status');
  const report=keyStatus?(message,error=false)=>{
    keyStatus.textContent=message;keyStatus.setAttribute('role',error?'alert':'status');
  }:notify;
  registering=true;
  unconfirmed=null;
  if(phoneButton)phoneButton.disabled=true;
  if(picker)picker.disabled=true;
  report(phoneButton?'휴대전화에서 새 패스키 저장을 확인해 주세요.':'기기 인증 대기 중입니다. '+waitingFor(selectedMethod()));
  let credentialId;
  const phoneComplete=()=>{
    phoneButton.hidden=true;
    report('이 휴대전화의 패스키 등록이 완료되었습니다.');
  };
  try{
    const options=await post('register/options',{});
    options.optionsJSON=deviceOptions(options.optionsJSON,{register:true,phoneOnly:!!phoneButton});
    const response=await webauthn.startRegistration({optionsJSON:options.optionsJSON});
    credentialId=response.id;
    report('기기 인증을 받았습니다. 서버에서 패스키 등록을 확인하고 있습니다.');
    const result=await post('register/verify',{challenge_id:options.challenge_id,response});
    if(result.registered!==true)throw Error('등록 확인 응답을 받지 못했습니다.');
    if(phoneButton)phoneComplete();else notify(registrationComplete);
  }catch(error){
    const duplicate=error.code==='ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED'||error.name==='InvalidStateError';
    if(memoryPage&&!credentialId&&(duplicate||error.name==='NotAllowedError'||error.name==='AbortError')){
      const code=duplicate?'already_registered':error.name==='AbortError'?'interrupted':'not_allowed';
      stageEvent('register',code);
      const reason=duplicate?'이 기기에서 기존 패스키가 감지됐습니다.':'새 패스키 등록이 완료되지 않았습니다.';
      report(reason+(registeredKeys?' 기존 패스키로 AI별 프로젝트 접근을 승인할 수 있습니다.':' 계정 로그인은 유지됩니다.')+
        ' [register/'+code+']',!duplicate);
    }else if(phoneButton && duplicate){
      phoneButton.hidden=true;
      report('휴대전화가 기존 등록을 감지했습니다. 현재 소유자 세션으로 위의 PC 연결 코드를 입력하세요. 기존 패스키는 별도로 확인할 수 있습니다.');
    }else if(credentialId && !(error.status>=400 && error.status<500)){
      if(phoneButton){
        const state=await post('register/status',{id:credentialId}).catch(()=>null);
        if(state?.registered===true)phoneComplete();
        else report('서버에서 이번 패스키의 저장을 확인하지 못했습니다. 연결 상태를 확인해 주세요.',true);
      }else{
        unconfirmed={id:credentialId,checked:false};
        notify('서버의 등록 결과를 확인 중입니다. 이 페이지에서 결과를 확인해 주세요.');
      }
    }else if(error.name==='NotAllowedError' || error.name==='AbortError'){
      report('기기 인증이 완료되지 않았습니다. 이 페이지로 돌아와 등록을 다시 시작할 수 있습니다.',true);
    }else{
      report('패스키 등록을 완료하지 못했습니다. '+error.message,true);
    }
  }finally{
    registering=false;
    if(picker)picker.disabled=false;
    const button=phoneButton||center?.querySelector('button[data-action="register"]');
    if(button)button.disabled=false;
    await refresh(true);
  }
}
document.getElementById('phone-register')?.addEventListener('click',enroll);
document.getElementById('phone-check-key')?.addEventListener('click',async event=>{
  if(!available()||registering)return;
  const button=event.currentTarget,status=document.getElementById('phone-key-status');
  registering=true;button.disabled=true;status.setAttribute('role','status');
  try{
    const {challenge_id,optionsJSON}=await post('login/options',{current_owner:true});
    const response=await webauthn.startAuthentication({optionsJSON:deviceOptions(optionsJSON,{phoneOnly:true})});
    const result=await post('login/verify',{challenge_id,response,current_owner:true});
    if(result.verified!==true)throw Error('VERIFICATION_UNCONFIRMED');
    status.textContent='기존 패스키의 서명을 확인했습니다.';
  }catch{
    status.setAttribute('role','alert');status.textContent='기존 패스키 서명을 확인하지 못했습니다. 현재 소유자 세션으로 PC 연결을 계속할 수 있습니다.';
  }finally{registering=false;button.disabled=false;}
});
async function approvePolicy(form){
  if(!available())return;
  const request_id=form.dataset.id,scope=scopeFrom(form);
  notify('선택한 장치·계정·기능·기간에 대한 패스키 인증을 시작합니다.');
  const result=await memoryCeremony('approve',{request_id,scope});
  if(!result)return;
  notify('정책 등록 완료 · '+result.state+' · grant_id '+result.grant_id+' · 만료 '+when(result.expires_at));
  await refresh(true);
}
async function approveJob(id,repeat=false){
  if(!available())return;
  notify(repeat?'동일 장치의 저장장치 조회를 24시간 동안 추가 12회 승인합니다.':'이 작업 하나에 대한 패스키 인증을 시작합니다.');
  const result=await memoryCeremony('approve',{job_id:id,...(repeat?{scope:{repeat_inventory:true}}:{})});
  if(!result)return;
  notify('작업 승인 완료 · '+result.state+' · 작업 ID '+result.jobId);
  await refresh(true);
}
async function approveTransfer(id){
  if(!available())return;
  notify('표시된 원본 경로·크기·해시의 파일 한 개에 대한 패스키 인증을 시작합니다.');
  const result=await memoryCeremony('approve',{transfer_id:id});
  if(!result)return;
  notify('파일 전송 승인 완료 · '+result.state+' · 요청 '+result.request_id);
  await refresh(true);
}
async function approveTransferBatch(){
  if(!available())return;
  const ids=[...center.querySelectorAll('input[name=transfer_selected]:checked')].map(x=>x.value);
  if(ids.length<2||ids.length>10){notify('같은 송신·수신 경로의 확인된 파일 2~10개를 선택하세요.',true);return;}
  if(!confirm('화면에서 직접 선택한 '+ids.length+'개 파일만 승인합니다. 다른 파일이나 폴더는 포함되지 않습니다. 계속하시겠습니까?'))return;
  const result=await memoryCeremony('approve',{transfer_ids:ids});
  if(!result)return;
  notify('일괄 승인 결과 · '+result.state+' · 승인 '+result.admitted.length+'건 / 차단 '+result.blocked.length+'건',result.blocked.length>0);
  await refresh(true);
}
center?.addEventListener('submit',async event=>{
  const form=event.target.closest('form[data-action]');if(!form)return;
  event.preventDefault();
  if(ceremonyBusy||registering)return;
  const button=form.querySelector('button[type=submit]');if(button)button.disabled=true;
  try{
    if(form.dataset.action==='approve-policy')await approvePolicy(form);
    else if(form.dataset.action==='change-policy'){
      const result=await post('change',{grant_id:form.dataset.id,scope:scopeFrom(form)});
      notify('변경 요청이 생성됐습니다. 새 범위는 패스키로 승인할 때까지 적용되지 않습니다. 요청 ID '+result.request_id);
      await refresh(true);
    }
  }catch(error){notify('요청 실패: '+error.message,true);}
  finally{if(button?.isConnected)button.disabled=false;}
});
center?.addEventListener('click',async event=>{
  const button=event.target.closest('button[data-action]');if(!button)return;
  if(ceremonyBusy||registering)return;
  button.disabled=true;
  try{
    if(button.dataset.action==='register')await enroll();
    else if(['approve-memory','import-memory'].includes(button.dataset.action))await approveMemory(button);
    else if(button.dataset.action==='revoke-memory'){
      await post('memory/revoke',{memory_id:button.dataset.id});
      notify('프로젝트 접근을 철회했습니다.');
      await refresh(true);
    }
    else if(button.dataset.action==='repeat-inventory')await approveJob(button.dataset.id,true);
    else if(button.dataset.action==='approve-job')await approveJob(button.dataset.id);
    else if(button.dataset.action==='confirm-transfer'){
      await post('transfer/confirm',{id:button.dataset.id,sha256:button.dataset.sha});await refresh(true);
      notify('확인한 파일의 전송을 승인했습니다.');
    }
    else if(button.dataset.action==='approve-transfer')await approveTransfer(button.dataset.id);
    else if(button.dataset.action==='approve-transfer-batch')await approveTransferBatch();
    else if(button.dataset.action==='cancel-transfer'){
      if(confirm('이 파일 전송을 취소하시겠습니까?')){
        await post('transfer/cancel',{request_id:button.dataset.id});notify('파일 전송 취소 완료');await refresh(true);
      }
    }
    else if(button.dataset.action==='revoke'){
      if(confirm('이 권한을 즉시 철회하시겠습니까?')){
        const result=await post('revoke',{grant_id:button.dataset.id});
        notify('권한 철회 완료 · '+result.grant_id);await refresh(true);
      }
    }else if(button.dataset.action==='revoke-passkey'){
      if(confirm('이 패스키를 즉시 철회하시겠습니까?')){
        await post('passkey/revoke',{id:button.dataset.id});notify('패스키 철회 완료');await refresh(true);
      }
    }else if(button.dataset.action==='logout'){
      await post('logout',{});location.replace(base);
    }
  }catch(error){notify('요청 실패: '+error.message,true);}
  finally{if(button.isConnected)button.disabled=false;}
});
if(center){
  refresh(true);
  setInterval(()=>refresh(),5000);
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)refresh();});
}

// A sibling of the frequently refreshed owner card keeps selection stable.
if(typeof location!=='undefined'&&center&&location.pathname==='/v2/permissions'){
  const box=document.createElement('section');
  box.id='chrome-control';
  if(memoryPage)document.title='공동 기억 권한센터 · RIAN';
  box.innerHTML='<h2>승인 PC의 Chrome</h2>'+
    '<div id="sync-health" role="status" aria-atomic="true">Chrome 연결과 연속 승인 상태를 확인하고 있습니다.</div>'+
    '<label>PC 및 Chrome 프로필 <select id="chrome-device"></select></label>'+
    '<label>프로젝트 및 작업방 <select id="chrome-room"></select></label><div id="chrome-targets"></div>'+
    '<section id="sync-settings"><h3>연속 동기화</h3>'+
    '<p id="sync-summary" role="status" style="overflow-wrap:anywhere"></p>'+
    '<a id="sync-setup" hidden target="_blank" rel="noopener noreferrer">입력 패널 연결하기 ↗</a>'+
    '<div id="sync-list"></div><div id="sync-start">'+
    '<p>선택한 PC와 세 대화에만 적용합니다. 작업방에서 ‘웹 3사로 보내기’로 보낸 새 글은 자동으로 검토하고 답변을 저장합니다. Claude와 Gemini의 답변은 ChatGPT에도 전달됩니다.</p>'+
    '<label>승인 기간 <select id="sync-duration"><option value="3600">1시간</option><option value="86400">24시간</option><option value="604800">7일</option><option value="2592000" selected>Chrome 등록 만료까지 (최대 30일)</option></select></label>'+
    '<p>로그아웃 후에도 계속됩니다. 권한센터에서 중지하거나 등록을 해제하면 남은 전송을 취소합니다. Chrome과 세 대화 탭을 열어 두세요. 실행 중에는 탭이 전환됩니다. 1시간이 지난 대기 요청은 버립니다.</p>'+
    '<label id="sync-panel-label" hidden style="display:none"><input type="checkbox" id="sync-panels" style="width:auto"> <span></span></label>'+
    '<label><input style="width:auto" id="sync-test" type="checkbox" checked> 시작할 때 연결 시험 2회 (총 8번 전송, 시험 기록 저장)</label>'+
    '<div id="direct-disclosure" hidden><p><strong>시작 전</strong> ChatGPT, Claude, Gemini 대화를 각각 한 탭에서 여세요. 세 입력창에 남은 초안과 첨부는 따로 보관하고 비워 주세요. 확장의 3/3 표시는 세 대화를 읽었다는 뜻입니다.</p><p>이 PC의 위 세 대화에서 직접 보낸 새 질문과 답변을 이 작업방에 저장합니다. 새 질문은 다른 두 곳으로 보내고 Claude와 Gemini의 답변은 ChatGPT에 전달합니다. 첨부가 있는 대화 차례와 기존 기록은 제외합니다. 로그아웃 후에도 선택한 기간 동안 작동합니다. 탭이나 초안 때문에 전송하지 못하면 요청을 받은 시점부터 최대 1시간 동안 자동으로 다시 확인합니다. 입력창을 비우면 추가 승인 없이 전송됩니다. 기한이 지난 요청은 버리고 연속 승인은 유지합니다. 전송 여부를 확인할 수 없으면 중복 방지를 위해 중단합니다.</p></div>'+
    '<p><button id="sync-direct" hidden disabled>패스키로 3사 양방향 시작</button> <button id="sync-approve-all" hidden disabled>패스키로 3사 패널 포함 시작</button> <button id="sync-approve" disabled>패스키로 연속 동기화 시작</button></p>'+
    '</div><p id="sync-info" role="status"></p></section>'+
    '<div id="single-run"><h3>한 번만 실행</h3><label>검토할 글 (비우면 합성 연결 테스트) <textarea rows="3" cols="30" maxlength="2000"></textarea></label>'+
    '<p>ChatGPT, Claude, Gemini에 각 1회 전송합니다. Claude와 Gemini의 새 답변을 ChatGPT에 함께 보내고 네 번의 질문과 답변을 작업방에 저장합니다. 각 대화를 다시 열어 기록을 확인합니다. 최대 10분간 유효합니다.</p>'+
    '<button id="chrome-approve" disabled>패스키로 1회 승인하고 실행</button></div><button id="chrome-read">새로고침</button>'+
    '<p role="status"></p><div id="chrome-jobs"></div>';
  center.before(box);
  const find=q=>box.querySelector(q),dev=find('#chrome-device'),room=find('#chrome-room'),run=find('#chrome-approve');
  const msg=find('#chrome-jobs').previousElementSibling,targets=find('#chrome-targets'),jobs=find('#chrome-jobs');
  const call=async(action,data={})=>{
    const res=await fetch('/v2/rooms/api/chrome/'+action,{method:'POST',credentials:'same-origin',redirect:'error',
      cache:'no-store',headers:{'content-type':'application/json'},body:JSON.stringify(data)});
    const obj=await res.json();
    if(!res.ok)throw Error(obj.error||'CHROME_BLOCKED');
    return obj;
  };
  const status={queued:'순서 대기',active:'연속 동기화 중',ready:'대기 중',sending:'전송권 사용됨 · 응답 확인 중',verify:'재접속 확인 중',complete:'완료',expired:'만료',stopped:'중단',revoked:'철회'};
  const fill=(el,items,key,label)=>{
    const previous=el.value;
    el.replaceChildren(new Option('선택하세요',''),...items.map(x=>new Option(label(x),key(x))));
    el.value=previous;
    if(el.selectedIndex<0)el.selectedIndex=0;
  };
  let data,busy=false,reading=false,initial=true;
  let manualDevice=false,manualRoom=false,chosenDevice='',chosenRoom='';
  // URL hints narrow the visible choices. They never grant or enable forwarding.
  function preselect(){
    const targeted=syncFragment();
    const hints=new URLSearchParams(targeted.slice('#sync-settings?'.length));
    const matches=(key,value)=>!hints.has(key)||hints.get(key)===value;
    const enrolled=(data.enrolled||[]).filter(e=>matches('profile',e.profile.slice(0,8)));
    const choices=data.choices.filter(r=>matches('project',r.project)&&matches('room',r.room)&&matches('name',r.name));
    // Recover exactly the previous selection after an offline interval, never a different PC.
    if(chosenDevice&&data.profiles.some(p=>deviceKey(p)===chosenDevice))dev.value=chosenDevice;
    if(chosenRoom&&data.choices.some(r=>r.room===chosenRoom))room.value=chosenRoom;
    if(!manualDevice&&!dev.value&&enrolled.length===1){
      const profile=data.profiles.find(p=>deviceKey(p)===deviceKey(enrolled[0]));
      if(profile){chosenDevice=dev.value=deviceKey(profile);manualDevice=true;}
    }
    if(!manualRoom&&!room.value&&choices.length===1){
      chosenRoom=room.value=choices[0].room;
      manualRoom=true;
    }
    if(initial&&targeted)box.scrollIntoView({block:'start'});
    initial=false;
  }
  for(const el of box.querySelectorAll('select,textarea')){el.style.maxWidth='100%';el.style.boxSizing='border-box';}
  const pairing=document.createElement('details');
  pairing.innerHTML='<summary>이 PC의 Chrome 처음 등록하기</summary>'+
    '<p>설치한 PC에서 이 페이지의 R 아이콘을 눌러 V2 제어 연결을 허용하세요. 온라인 상태인 PC만 등록할 수 있습니다.</p>'+
    '<label>설치 창에 표시된 16자리 등록 번호 <input autocomplete="off" spellcheck="false" maxlength="24" placeholder="0000-0000-0000-0000"></label>'+
    '<button type="button" id="chrome-find">PC 확인</button><p role="status"></p>'+
    '<button type="button" id="chrome-pair" hidden>패스키로 이 Chrome 등록</button>'+
    '<p>직접 설치한 PC의 번호만 사용하세요. 등록은 30일간 유효합니다. 아래에서 연속 동기화 또는 1회 실행을 따로 승인하세요.</p>';
  dev.parentElement.before(pairing);
  const enrolled=document.createElement('div');
  pairing.after(enrolled);
  const field=pairing.querySelector('input'),lookup=find('#chrome-find'),accept=find('#chrome-pair');
  const info=pairing.querySelector('[role=status]');
  let candidate=null;
  const clearPair=()=>{candidate=null;accept.hidden=true;info.textContent='';};
  field.oninput=clearPair;
  const pairError=e=>({
    CHROME_PAIR_BRIDGE:'이 계정의 PC 연결 상태를 확인한 후 다시 시도하세요.',
    CHROME_PAIR_NOT_FOUND:'등록 번호를 확인하고 Chrome 확장에서 연결을 허용한 뒤 다시 시도하세요.',
    CHROME_PAIR_EXISTS:'이 PC에는 이미 등록된 Chrome이 있습니다.',
    CHROME_PASSKEY_REQUIRED:'권한센터에서 패스키를 먼저 등록하세요.'
  }[e.message]||'등록을 완료하지 못했습니다. PC 확인부터 다시 시도하세요.');
  lookup.onclick=async()=>{
    clearPair();
    const code=field.value.trim().toLowerCase().replace(/[- ]/g,'');
    if(!/^[a-f0-9]{16}$/.test(code)){info.textContent='설치 창의 16자리 등록 번호를 입력하세요.';return;}
    field.disabled=lookup.disabled=true;
    try{
      const who=await call('pair-info',{code});
      candidate={code,host:who.host,profile:who.profile,worker:who.worker};
      info.textContent='PC '+who.host+' · Chrome 프로필 '+who.profile.slice(0,8)+' · 본인이 설치한 PC와 프로필이 맞는지 확인하세요.';
      accept.hidden=false;
    }catch(e){info.textContent=pairError(e);}
    finally{field.disabled=lookup.disabled=false;}
  };
  accept.onclick=async()=>{
    if(!candidate||busy||!available())return;
    const item=candidate;
    busy=accept.disabled=lookup.disabled=field.disabled=run.disabled=true;
    try{
      await exclusiveCeremony('approve',async()=>{
        const o=await call('pair-options',item);
        const response=await webauthn.startAuthentication({optionsJSON:deviceOptions(o.optionsJSON,{method:selectedMethod()})});
        await call('pair',{...item,challenge_id:o.challenge_id,response});
        field.value='';clearPair();info.textContent='등록 완료. 잠시 후 아래 PC 목록에 표시됩니다.';
      });
    }catch(e){clearPair();info.textContent=pairError(e);}
    finally{busy=accept.disabled=lookup.disabled=field.disabled=false;await load();}
  };
  function showLinks(rows){
    enrolled.replaceChildren();
    for(const row of rows){
      const p=document.createElement('p'),b=document.createElement('button');
      p.textContent=row.host+' · Chrome '+row.profile.slice(0,8)+' · '+when(row.expires)+' 만료 ';
      b.textContent='Chrome 등록 해제';
      b.onclick=async()=>{
        if(!window.confirm(row.host+'의 연결을 해제하고 남은 전송을 중지할까요?'))return;
        try{await call('unpair',{device:row.device});await load();}
        catch{notify('등록 해제 상태를 확인하세요.',true);}
      };
      p.append(b);enrolled.append(p);
    }
  }
  const deviceKey=p=>[p.device,p.profile,p.host].join('/');
  const allSync=find('#sync-approve-all'),summary=find('#sync-summary');
  const startSync=find('#sync-approve'),testSync=find('#sync-test'),panels=find('#sync-panels');
  const duration=find('#sync-duration'),syncInfo=find('#sync-info'),syncList=find('#sync-list');
  const health=find('#sync-health'),setupLink=find('#sync-setup');
  const direct=find('#sync-direct');
  const normalTitle=document.title;
  let followId='',followUntil=0,focusedHold='';
  function followTest(rows){
    // Only follow a test started here. Never sign, retry or move focus from a hidden tab.
    if(!followId)return;
    const current=rows.find(x=>x.id===followId);
    if(!current||current.state!=='active'||current.acceptance?.passed===2||current.expiredTests+current.acceptance?.passed===2){
      followId='';followUntil=0;
      document.title=current?.reason==='PRECHECK_EXPIRED'||current?.expiredTests?'시험 기한 만료 · RIAN':normalTitle;
      return;
    }
    document.title=current.hold?(current.hold.reason.includes('_TAB_')?
      '대화 탭 확인 · RIAN':'입력창 확인 · RIAN'):'연결 시험 '+current.acceptance.passed+'/2 · RIAN';
  }
  const names={'chatgpt-web':'ChatGPT','claude-web':'Claude','gemini-web':'Gemini'};
  function clearResult(){
    syncInfo.textContent='';
    syncInfo.removeAttribute('data-binding');
  }
  let historyOpen=false;
  function renderSyncs(){
    syncList.replaceChildren();
    const history=document.createElement('details');
    const older=(data.syncs||[]).filter(g=>g.state!=='active');
    const heading=document.createElement('summary');
    heading.textContent='이전 동기화 기록 '+older.length+'건';
    history.open=historyOpen;
    history.addEventListener('toggle',()=>{if(history.isConnected)historyOpen=history.open;});
    history.append(heading);
    for(const g of data.syncs||[]){
      const line=document.createElement('p');
      const label=data.choices.find(r=>r.room===g.room)?.name||g.project;
      line.textContent=[label,g.host,status[g.state],g.reason==='PRECHECK_EXPIRED'?'시험 재개 기한 만료':g.reason,'완료 '+g.completed+'회','실행 '+g.running+'회',
        '대기 '+g.queued+'건',when(g.expires)+' 만료',g.panels.length?'입력 패널 '+g.panels.join(', '):''].filter(Boolean).join(' · ')+' ';
      if(g.state==='active'&&g.directInputs){
        line.textContent+='세 대화 직접 연결 · 대화 인식 '+g.ready.length+'/3 · ';
        if(g.acceptance?.tests)line.textContent+='시험 응답 감지 '+g.observed.length+'/3 · ';
        const origins=g.directOrigins||[];
        line.textContent+='직접 입력한 질문의 왕복 확인 '+origins.length+'/3'+
          (origins.length?' ('+origins.map(p=>names[p]).join(', ')+')':'')+' · ';
        if(origins.length<3)line.textContent+='연결 시험은 제외합니다. 각 사이트에서 보낸 새 질문이 다른 두 곳에 전달되고 최종 답변까지 저장되면 집계됩니다. ';
      }
      if(g.state==='active'&&!data.profiles.some(p=>p.device===g.device))
        line.textContent+='Chrome 응답 대기 중 · ';
      if(g.acceptance?.tests){
        const a=g.acceptance;
        line.textContent+='합성 시험 '+a.passed+'/2 · 재확인 '+a.verified+'/8 · 기록 '+a.records+'/16 ';
      }
      line.style.overflowWrap='anywhere';
      if(g.state==='active'){
        if(g.expiredTests)line.textContent+='기한이 지난 연결 시험 '+g.expiredTests+'건 · ';
        if(g.hold){
          const recheck=document.createElement('button');
          const note=document.createElement('strong');
          if(g.hold.automatic){
            note.append(g.hold.reason.startsWith('WAIT_TAB_')?'세 대화를 각각 한 탭에 열어 주세요. ':
              names[g.hold.provider]+' 입력창과 전송 버튼을 확인하세요. 초안과 첨부는 따로 보관한 후 입력창을 비워 주세요. ',
              when(g.hold.deadline)+'까지 자동으로 다시 확인합니다. ',document.createElement('br'));
          }else note.append(g.hold.reason.startsWith('HOLD_TAB_')?
            '세 대화를 각각 한 탭에 열어 주세요. 중복 탭도 확인하세요. ':
            'ChatGPT 입력창과 전송 버튼을 확인하세요. 남은 초안과 첨부는 따로 보관한 뒤 세 입력창을 모두 비워 주세요. ',
            when(g.hold.deadline)+'까지 재개 가능 ',document.createElement('br'));
          recheck.textContent=g.hold.automatic?'기다리지 않고 지금 다시 확인':'입력창 다시 확인하고 시험 재개';
          recheck.disabled=g.ready.length!==3;
          recheck.onclick=async()=>{
            recheck.disabled=true;
            try{
              await call('sync-recheck',{id:g.id,job:g.hold.id,hold:g.hold.reason});
              syncInfo.textContent='다시 확인합니다. 세 탭을 열어 두세요.';
            }catch{syncInfo.textContent='현재 시험 상태와 승인 기한을 확인하세요.';}
            await load();
          };
          recheck.dataset.recheck='true';
          line.prepend(note,recheck,document.createElement('br'));
        }
        const link=document.createElement('a');
        link.href='/v2/rooms#room='+encodeURIComponent(g.room);
        link.textContent='작업방 열기';
        const stop=document.createElement('button');
        stop.textContent='연속 동기화 중지';
        stop.onclick=async()=>{
          stop.disabled=true;
          try{await call('sync-stop',{id:g.id});syncInfo.textContent='중지했습니다. 이미 전송한 글은 사이트에 남습니다.';await load();}
          catch{syncInfo.textContent='중지 상태를 다시 확인하세요.';stop.disabled=false;}
        };
        line.append(link,' ',stop);
      }
      if(g.state==='active'&&g.hold)syncList.prepend(line);
      else if(g.state==='active')syncList.append(line);
      else history.append(line);
    }
    if(older.length)syncList.append(history);
  }
  function allPaired(r){
    return r?.panels?.length===3&&['chatgpt-web','claude-web','gemini-web'].every(k=>r.panels.includes(k));
  }
  function selection(){
    const r=data?.choices.find(x=>x.room===room.value);
    const d=data?.profiles.find(x=>deviceKey(x)===dev.value);
    targets.replaceChildren();
    for(const t of r?.targets||[]){
      const p=document.createElement('p');p.textContent=t.provider+' · '+t.url;
      p.style.overflowWrap='anywhere';targets.append(p);
    }
    const active=data?.syncs?.find(x=>x.state==='active'&&x.device===d?.device&&x.room===r?.room);
    const latest=data?.syncs?.find(x=>x.device===d?.device&&x.room===r?.room);
    const occupied=data?.syncs?.some(x=>x.state==='active'&&(x.device===d?.device||x.room===r?.room));
    const enrolledHere=d&&data.enrolled?.some(e=>deviceKey(e)===deviceKey(d));
    if(!busy&&syncInfo.dataset.binding&&syncInfo.dataset.binding!==active?.id)clearResult();
    const connection=!data?'상태 조회 실패':!d?data.profiles.length?'Chrome 선택 필요':'Chrome 오프라인':
      d.host+' · Chrome 온라인'+(enrolledHere?'':' · 등록 필요');
    const state=!data?'연결을 다시 확인하고 있습니다.':active?.hold?.automatic?'연속 승인 유효 · 자동 재확인 대기':active?.hold?'연속 승인 유효 · 전송 전 시험 보류':active?
      '연속 승인 유효 · '+(active.directInputs?'대화 인식 '+active.ready.length:'입력 패널 '+active.panels.length)+'/3 · 완료 '+active.completed+'회':
      occupied?'다른 연결에서 사용 중':!d||!r?'PC와 작업방 선택 대기':!enrolledHere?'등록 대기':'연속 승인 필요';
    const banner=connection+'  /  '+state;
    if(health.textContent!==banner)health.textContent=banner;
    health.dataset.state=active?.hold?'waiting':active?'active':!data||!d?'waiting':'ready';
    find('#sync-start').hidden=!!occupied;
    run.disabled=busy||!r||!d||occupied;
    startSync.disabled=run.disabled||!enrolledHere;
    direct.hidden=!!occupied||!r||!enrolledHere||!d?.inputClient;
    const directOnly=new URLSearchParams(syncFragment().slice('#sync-settings?'.length)).get('mode')==='direct';
    startSync.hidden=directOnly;
    find('#single-run').hidden=directOnly;
    direct.disabled=direct.hidden||startSync.disabled;
    find('#direct-disclosure').hidden=direct.hidden;
    startSync.title=!r||!d?'PC와 작업방을 선택하세요':occupied?'이미 연속 동기화 중입니다':startSync.disabled?'등록된 Chrome을 선택하세요':'';
    const tag=find('#sync-panel-label');
    tag.hidden=directOnly||!r?.panels?.length||allPaired(r);
    tag.style.display=tag.hidden?'none':'block';
    panels.disabled=busy||tag.hidden;
    if(tag.hidden||tag.dataset.binding!==r?.panelHash){panels.checked=false;tag.dataset.binding=r?.panelHash||'';}
    const sources=(r?.panels||[]).map(x=>names[x]||x).join(', ');
    const missing=Object.keys(names).filter(key=>!r?.panels?.includes(key)).map(key=>names[key]);
    setupLink.hidden=directOnly||!r||!missing.length||!direct.hidden||!!active?.directInputs;
    if(!setupLink.hidden){
      setupLink.href='/v2/rooms#room='+encodeURIComponent(r.room)+'&panels=1';
      setupLink.textContent=missing.join(' · ')+' 입력 패널 설정 열기 ↗';
    }else setupLink.removeAttribute('href');
    tag.querySelector('span').textContent=sources+' 패널에서 자동 수집한 새 질문도 다른 두 곳에 전송 (패널 연결 만료까지, 첨부 제외)';
    allSync.hidden=directOnly||!allPaired(r)||!!occupied;
    allSync.disabled=allSync.hidden||startSync.disabled;
    startSync.textContent=panels.checked?'패스키로 선택한 패널 포함 시작':'패스키로 작업방만 시작';
    const panelInfo=sources?'입력 패널 '+r.panels.length+'/3 · '+sources:'연결된 입력 패널 없음 · 작업방에서 보낸 질문만 처리합니다.';
    let explanation=!data?'현재 승인 상태를 확인할 수 없습니다.':
      !d&&!data.profiles.length?'등록된 PC에서 Chrome을 열고 R 아이콘의 V2 제어 연결을 확인하세요.':
      !r&&!data.choices.length?'작업방에서 ChatGPT, Claude, Gemini 대화를 연결하고 동기화를 허용하세요.':
      !d||!r?'등록된 온라인 Chrome과 작업방을 선택하세요.':
      active?r.name+' · 승인 완료 · '+when(active.expires)+' 만료. '+
        (active.panels.length?'승인된 입력 패널 '+active.panels.map(k=>names[k]).join(', '):'작업방에서 보낸 질문만 처리 중입니다.'):
      occupied?'다른 작업방이나 PC에 연속 승인이 있습니다. 실행 내역을 확인하세요.':
      !enrolledHere?'등록된 Chrome을 선택하세요.':
      [d.host,d.profile.slice(0,8),r.project,r.name,'승인 대기',direct.hidden?panelInfo:'3사 양방향 지원 · 패널 연결 코드가 필요 없습니다.'].join(' · ');
    if(allPaired(r)&&!startSync.disabled){
      explanation+=' · 3사 패널을 포함하면 각 패널에서 자동 수집한 새 질문을 다른 두 곳에도 보냅니다. 패널 연결 만료까지 적용하며 첨부는 제외합니다.';
    }
    if(d&&r&&!occupied&&missing.length&&direct.hidden)explanation+=' 0.4.1 양방향 연결기가 감지되면 패널 코드 없이 시작할 수 있습니다. 이전 버전은 아래에서 남은 패널을 연결하세요.';
    if(active?.directInputs){
      const waiting=Object.keys(names).filter(k=>!active.ready.includes(k)).map(k=>names[k]);
      explanation=r.name+' · 3사 양방향 승인 · '+when(active.expires)+' 만료 · '+(waiting.length?
        '입력 준비 대기 중 · '+waiting.join(', ')+' · 시험 또는 전송 중에는 기다려 주세요.':
        '대화 인식 3/3 · 세 대화에 직접 쓴 새 질문도 공유합니다.');
    }else if(active&&active.panels.length<3)explanation+=' 새로 연결한 패널은 기존 승인에 자동으로 추가되지 않습니다.';
    if(directOnly&&d&&r&&enrolledHere&&!occupied&&!d.inputClient)explanation='0.4.1 양방향 연결 신호 대기 중입니다. 세 탭과 R 아이콘의 연결 상태를 확인하세요.';
    if(!occupied&&latest?.reason==='PRECHECK_EXPIRED'&&!direct.hidden)
      explanation=r.name+' · 이전 시험의 재개 기한이 지나 연속 승인이 종료됐습니다. 세 입력창을 비운 뒤 아래에서 양방향 동기화를 새로 시작하세요.';
    if(active?.hold){
      explanation=active.hold.automatic?
        r.name+' · 전송 대기 중입니다. 탭과 입력창이 준비되면 같은 승인으로 자동 재개합니다.':
        r.name+' · 이번 시험은 첫 전송 전에 멈췄습니다. 기한 안에 아래 버튼으로 재개하면 패스키를 다시 입력할 필요가 없습니다.';
      if(active.id===syncInfo.dataset.binding)clearResult();
      if(!document.hidden&&focusedHold!==active.hold.id){
        focusedHold=active.hold.id;
        summary.scrollIntoView({block:'start'});
      }
    }
    else if(active?.expiredTests&&!active.running&&!active.queued)
      explanation=r.name+' · 연속 승인은 유효합니다. 연결 시험 '+active.acceptance.passed+'/2 완료 · 대기 기한이 지난 시험은 전송하지 않습니다. 새 질문을 기다립니다.';
    else if(active?.directInputs&&active.acceptance?.tests&&active.acceptance.passed<2)
      explanation=r.name+' · 양방향 승인 완료 · 대화 인식 '+active.ready.length+'/3 · 연결 시험 '+active.acceptance.passed+'/2 완료 · '+
        (active.running?'전송 중입니다. 탭을 전환하지 마세요.':active.ready.length<3?'대기 중인 탭 · '+Object.keys(names).filter(k=>!active.ready.includes(k)).map(k=>names[k]).join(', '):'전송 대기 중입니다.');
    if(summary.textContent!==explanation)summary.textContent=explanation;
    return {d,r};
  }
  dev.onchange=()=>{clearResult();manualDevice=true;chosenDevice=dev.value;selection();};
  room.onchange=()=>{clearResult();manualRoom=true;chosenRoom=room.value;selection();};
  panels.onchange=selection;
  window.addEventListener('hashchange',()=>{
    if(busy||!/^#sync-settings(?:\?|$)/.test(location.hash))return;
    initial=true;manualDevice=manualRoom=false;
    clearResult();chosenDevice=chosenRoom=dev.value=room.value='';panels.checked=false;
    selection();
    void load();
  });
  async function load(){
    if(reading||busy)return;
    reading=true;
    try{
      const next=await call('list');
      if(busy)return;
      data=next;
      showLinks(data.enrolled||[]);renderSyncs();followTest(data.syncs||[]);
      fill(dev,data.profiles,deviceKey,p=>p.host+' · '+(p.device.startsWith('chrome:')?'Chrome':p.device)+' · '+p.profile.slice(0,8));
      fill(room,data.choices,r=>r.room,r=>r.project+' · '+r.name);
      preselect();
      selection();
      msg.textContent=!data.profiles.length?'V2 Chrome 연결기가 온라인인 PC가 없습니다.':!data.choices.length?'세 대화를 연결하고 동기화를 허용한 작업방이 없습니다.':'';
      jobs.replaceChildren();
      for(const j of data.jobs){
        const p=document.createElement('p');
        p.textContent=[j.device,j.project,j.id.slice(0,8),status[j.state],j.step+'/4',j.reason?.startsWith('HOLD_')?'전송 전 보류':j.reason,
          ...j.receipts.map(r=>r.provider+' #'+r.question+' / #'+r.answer+(r.origin?' 원본':r.verified?' 확인':' 저장'))].filter(Boolean).join(' · ');
        if(['ready','sending','verify'].includes(j.state)){
          const b=document.createElement('button');b.textContent=j.sync_id?'연속 동기화 전체 중지':'남은 전송 중지';
          b.onclick=async()=>{try{await call('stop',{id:j.id});await load();}catch(e){notify(e.message,true);}};
          p.append(b);
        }
        jobs.append(p);
      }
    }catch(e){
      data=null;selection();
      startSync.disabled=allSync.disabled=run.disabled=true;
      syncList.textContent='현재 연속 동기화 상태를 확인할 수 없습니다. 연결이 복구되면 다시 표시합니다.';
      jobs.replaceChildren();
      msg.textContent='연결 상태를 확인할 수 없습니다. '+e.message;
    }
    finally{reading=false;}
  }
  async function authorize(continuous,includeAll=false,directInputs=false){
    const {d,r}=selection();
    if(!d||!r||busy||!available()||(continuous?startSync:run).disabled)return;
    if(includeAll&&(!continuous||!allPaired(r)||allSync.disabled))return;
    if(directInputs&&(!continuous||direct.disabled||direct.hidden||!d.inputClient))return;
    const withPanels=continuous&&!directInputs&&(includeAll||panels.checked);
    direct.disabled=true;
    busy=true;
    const input=find('textarea');
    startSync.disabled=allSync.disabled=testSync.disabled=panels.disabled=duration.disabled=input.disabled=run.disabled=room.disabled=dev.disabled=true;
    clearResult();
    syncInfo.textContent='승인 요청을 준비하고 있습니다.';
    let stage='waiting';
    try{
      const sum=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(r.targets)));
      const targetHash=Array.from(new Uint8Array(sum),v=>v.toString(16).padStart(2,'0')).join('');
      const cmd={...d,project:r.project,room:r.room,id:crypto.randomUUID(),targetHash,prompt:input.value.trim()};
      const prefix=continuous?'sync-':'';
      if(continuous)Object.assign(cmd,{prompt:'',duration:Number(duration.value),test:testSync.checked,
        panels:withPanels,panelHash:r.panelHash,...(directInputs?{directInputs:true,autoWait:true,...(testSync.checked?{preflight:true}:{})}:{})});
      await exclusiveCeremony('approve',async()=>{
        stage='options';
        const o=await call(prefix+'options',cmd);
        stage='signature';
        syncInfo.textContent='패스키 확인을 기다리고 있습니다.';
        const response=await webauthn.startAuthentication({optionsJSON:deviceOptions(o.optionsJSON,{method:selectedMethod()})});
        stage='verify';
        syncInfo.textContent='패스키 확인을 마쳤습니다. 서버의 승인 결과를 기다리고 있습니다.';
        const result=await call(prefix+'approve',{...cmd,challenge_id:o.challenge_id,response});
        if(continuous){
          if(directInputs&&cmd.test){
            followId=result.id;
            followUntil=Date.now()+600000;
          }
          syncInfo.dataset.binding=result.id;
          syncInfo.textContent='연속 동기화 승인 완료. '+(cmd.test?'시험 2회를 요청했습니다.':'새 요청을 기다립니다.');
        }else {clearResult();input.value='';notify('승인 완료. 전송과 재접속 결과는 Chrome 항목에 표시됩니다.');}
      });
      if(stage==='waiting')syncInfo.textContent='다른 인증이 진행 중입니다. 새 요청은 보내지 않았습니다.';
    }catch(e){
      syncInfo.textContent=stage==='verify'?'서버가 승인을 확인하지 못했습니다. 중복 요청 전에 실행 내역을 확인하세요.':
        stage==='signature'?'패스키 확인이 끝나지 않아 승인 요청을 보내지 않았습니다.':
        '승인 준비를 마치지 못했습니다. PC와 작업방의 연결 상태를 확인하세요.';
      if(/^[A-Z][A-Z_]{1,50}$/.test(e.message))syncInfo.textContent+=' ('+e.message+')';
    }
    finally{busy=false;testSync.disabled=panels.disabled=duration.disabled=input.disabled=dev.disabled=room.disabled=false;await load();}
  }
  allSync.onclick=()=>authorize(true,true);
  direct.onclick=()=>authorize(true,false,true);
  startSync.onclick=()=>authorize(true);
  run.onclick=()=>authorize(false);
  find('#chrome-read').onclick=load;
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)void load();});
  load();
  setInterval(()=>{if(!document.hidden||(followId&&Date.now()<followUntil))load();},5000);
}
