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
// A shared /mobile URL is an invitation, never evidence of the current device.
// Hints affect only the picker. The server verifies every credential and scope.
function onHandset(nav){
  const platform=nav.userAgentData?.platform||'';
  if(/Windows|Chrome OS/i.test(platform)||/Windows NT|CrOS/i.test(nav.userAgent))return false;
  if(/Android|iOS/i.test(platform)||/Android|iPhone|iPad|iPod/i.test(nav.userAgent))return true;
  return nav.userAgentData?.mobile===true||(/Macintosh/i.test(nav.userAgent)&&nav.maxTouchPoints>1);
}
const phoneMode=memoryPage&&onHandset(navigator);
const picker=document.getElementById('memory-auth-device');
const routeInfo=document.getElementById('memory-auth-info');
const shareButton=document.getElementById('memory-share');
const shareUrl=memoryPage?location.origin+base+'/mobile':'';
function selectedRoute(){
  if(phoneMode)return 'phone';
  return picker?.value==='hybrid'?'desktop-hybrid':'desktop';
}
function describeRoute(){
  if(!memoryPage)return;
  const hybrid=selectedRoute()==='desktop-hybrid';
  if(routeInfo)routeInfo.textContent=phoneMode?'휴대전화에서 직접 확인합니다. PC 연결은 필요 없습니다.':
    hybrid?'현재 PC에서 열렸습니다. 연결된 휴대전화의 패스키를 사용합니다. 연결이 어렵다면 휴대전화 브라우저에서 아래 주소를 직접 열어 주세요.':
    '현재 PC에서 열렸습니다. 브라우저의 패스키 선택 화면에서 인증 수단을 고르세요.';
  if(loginButton)loginButton.textContent=phoneMode?'이 휴대전화에서 패스키로 로그인':
    hybrid?'연결된 휴대전화로 PC 로그인':'PC에서 패스키 선택';
}
if(memoryPage){
  const desktop=document.getElementById('memory-desktop');
  if(desktop)desktop.hidden=phoneMode;
  if(!phoneMode&&picker){
    const address=document.getElementById('memory-address');
    if(address)address.textContent=shareUrl;
    let preference='';
    try{preference=sessionStorage.getItem('rian-memory-picker')||'';}catch{}
    picker.value=preference==='hybrid'||(!preference&&location.hash==='#phone')?'hybrid':'auto';
    picker.addEventListener('change',()=>{
      try{sessionStorage.setItem('rian-memory-picker',picker.value);}catch{}
      describeRoute();
    });
    if(shareButton&&typeof navigator.share==='function'){
      shareButton.hidden=false;
      shareButton.addEventListener('click',async()=>{
        try{await navigator.share({title:'RIAN 공동 기억',url:shareUrl});}
        catch(error){if(error.name!=='AbortError')notify('아래 주소를 휴대전화 브라우저에서 열 수 있습니다.',true);}
      });
    }
  }
  describeRoute();
}
let ceremonyBusy=false;
if(document.getElementById('memory-mobile-entry'))location.replace(base+'#phone');
function stageEvent(action,stage){
  // Fixed route segments only. Railway sees the stage, never a credential or response.
  const mode=selectedRoute();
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
    if(!navigator.locks?.request)return await work();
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
      const request={...options.optionsJSON,timeout:180000};
      const route=selectedRoute();
      if(route!=='desktop'){
        request.hints=[route==='phone'?'client-device':'hybrid'];
        // Preserve server-selected IDs without constraining a different device
        // to the transports reported when the key was originally registered.
        if(request.allowCredentials)request.allowCredentials=request.allowCredentials.map(({id,type})=>({id,type}));
      }
      stage='signature';
      notify(phoneMode?'이 휴대전화의 패스키 응답을 기다립니다.':route==='desktop-hybrid'?
        'PC에서 연결된 휴대전화의 응답을 기다립니다.':'PC 브라우저의 패스키 응답을 기다립니다.');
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
      const reason=stage==='signature'?'브라우저가 서명을 돌려주지 않아 서버에 제출되지 않았습니다.':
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
  notify('패스키 확인을 시작합니다…');
  try{
    const options=await post('login/options',{});
    if(location.pathname===base+'/phone')options.optionsJSON.hints=['client-device'];
    const response=await webauthn.startAuthentication({optionsJSON:options.optionsJSON});
    await post('login/verify',{challenge_id:options.challenge_id,response});
    location.replace(location.pathname===base+'/phone'?base+'/phone'+(scannedPhoneCode()?location.hash:''):base);
  }catch(error){
    if(error.name==='NotAllowedError'||error.name==='AbortError'){
      const recovery=document.getElementById('phone-recovery');
      if(recovery)recovery.open=true;
      notify(recovery?'패스키 서명을 받지 못했습니다. 아래에서 계정을 복구하면 같은 전송 연결을 계속할 수 있습니다.':
        '이 기기에서 전송 권한센터 패스키 확인을 마치지 못했습니다. 패스키를 저장한 기기 또는 암호 관리자를 선택해 주세요.',true);
    }else if(error.message==='PASSKEY_NOT_REGISTERED'){
      notify('이 패스키는 전송 권한센터에 등록된 키와 일치하지 않습니다. 등록할 때 사용한 기기의 패스키를 선택해 주세요.',true);
    }else notify('패스키 로그인 실패: '+error.message,true);
  }finally{loggingIn=false;}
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
if(document.getElementById('continue-memory-login'))location.replace(base);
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
          ' <button data-action="approve-memory" data-id="'+esc(c.id)+'"'+(hasKey?'':' disabled')+'>'+esc(c.provider)+' '+esc(c.minutes)+'분간 허용</button>')+'</p>').join('')+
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
    state.passkeys.length+'개</p>'+(state.auth_method==='password'||state.auth_method==='google'?'<button data-action="register"'+(registering?' disabled':'')+'>Windows Hello·Touch ID·모바일 패스키 등록</button>'+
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
      '</code></p><button data-action="approve-job" data-id="'+esc(j.job_id)+'">패스키로 이번 작업만 승인</button>'+(j.kind==='storage.inventory'?'<button data-action="repeat-inventory" data-id="'+esc(j.job_id)+'">동일 장치 저장장치 조회를 24시간 동안 추가 12회 승인</button>':'')+'</article>').join(''):'')+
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
  if(!center||(!force&&memoryPage&&(ceremonyBusy||registering)))return;
  const request=++stateRequest;
  try{
    const response=await fetch(base+'/api/state',{credentials:'same-origin',cache:'no-store'});
    if(request<appliedStateRequest||(!force&&memoryPage&&(ceremonyBusy||registering)))return;
    if(response.status===401){appliedStateRequest=request;location.replace(base);return;}
    if(!response.ok)throw Error('상태 조회 실패');
    const data=await response.json(),serialized=JSON.stringify(data);
    if(request<appliedStateRequest||(!force&&memoryPage&&(ceremonyBusy||registering)))return;
    appliedStateRequest=request;
    showRegistrationState(data.passkeys);
    if(force||serialized!==last){
      if(!force&&(document.activeElement?.closest('#center article')||center.querySelector('input[name=transfer_selected]:checked, details[open] input[data-project]')))return;
      last=serialized;render(data);
    }
  }catch(error){if(request===stateRequest && !notice?.textContent)notify(error.message,true);}
}
async function enroll(){
  if(registering || !available())return;
  const phoneButton=document.getElementById('phone-register');
  const keyStatus=document.getElementById('phone-key-status');
  const report=keyStatus?(message,error=false)=>{
    keyStatus.textContent=message;keyStatus.setAttribute('role',error?'alert':'status');
  }:notify;
  registering=true;
  unconfirmed=null;
  if(phoneButton)phoneButton.disabled=true;
  report(phoneButton?'휴대전화에서 새 패스키 저장을 확인해 주세요.':'기기 인증 대기 중입니다. 휴대폰 또는 Windows Hello에서 확인해 주세요.');
  let credentialId;
  const phoneComplete=()=>{
    phoneButton.hidden=true;
    report('이 휴대전화의 패스키 등록이 완료되었습니다.');
  };
  try{
    const options=await post('register/options',{});
    if(memoryPage){
      options.optionsJSON.timeout=180000;
      if(phoneMode)options.optionsJSON.hints=['client-device'];
      else if(selectedRoute()==='desktop-hybrid')options.optionsJSON.hints=['hybrid'];
    }
    if(phoneButton){
      options.optionsJSON.authenticatorSelection={...options.optionsJSON.authenticatorSelection,authenticatorAttachment:'platform'};
      options.optionsJSON.hints=['client-device'];
    }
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
    optionsJSON.hints=['client-device'];
    const response=await webauthn.startAuthentication({optionsJSON});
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
  const options=await post('approve/options',{request_id,scope});
  const response=await webauthn.startAuthentication({optionsJSON:options.optionsJSON});
  const result=await post('approve/verify',{challenge_id:options.challenge_id,response,kind:'approve_policy'});
  notify('정책 등록 완료 · '+result.state+' · grant_id '+result.grant_id+' · 만료 '+when(result.expires_at));
  await refresh(true);
}
async function approveJob(id,repeat=false){
  if(!available())return;
  notify(repeat?'동일 장치의 저장장치 조회를 24시간 동안 추가 12회 승인합니다.':'이 작업 하나에 대한 패스키 인증을 시작합니다.');
  const options=await post('approve/options',{job_id:id,...(repeat?{scope:{repeat_inventory:true}}:{})});
  const response=await webauthn.startAuthentication({optionsJSON:options.optionsJSON});
  const result=await post('approve/verify',{challenge_id:options.challenge_id,response,kind:'approve_job'});
  notify('작업 승인 완료 · '+result.state+' · 작업 ID '+result.jobId);
  await refresh(true);
}
async function approveTransfer(id){
  if(!available())return;
  notify('표시된 원본 경로·크기·해시의 파일 한 개에 대한 패스키 인증을 시작합니다.');
  const options=await post('approve/options',{transfer_id:id});
  const response=await webauthn.startAuthentication({optionsJSON:options.optionsJSON});
  const result=await post('approve/verify',{challenge_id:options.challenge_id,response,kind:options.kind||'approve_transfer'});
  notify('파일 전송 승인 완료 · '+result.state+' · 요청 '+result.request_id);
  await refresh(true);
}
async function approveTransferBatch(){
  if(!available())return;
  const ids=[...center.querySelectorAll('input[name=transfer_selected]:checked')].map(x=>x.value);
  if(ids.length<2||ids.length>10){notify('같은 송신·수신 경로의 확인된 파일 2~10개를 선택하세요.',true);return;}
  if(!confirm('화면에서 직접 선택한 '+ids.length+'개 파일만 승인합니다. 다른 파일이나 폴더는 포함되지 않습니다. 계속하시겠습니까?'))return;
  const options=await post('approve/options',{transfer_ids:ids});
  const response=await webauthn.startAuthentication({optionsJSON:options.optionsJSON});
  const result=await post('approve/verify',{challenge_id:options.challenge_id,response,kind:'approve_transfer_batch'});
  notify('일괄 승인 결과 · '+result.state+' · 승인 '+result.admitted.length+'건 / 차단 '+result.blocked.length+'건',result.blocked.length>0);
  await refresh(true);
}
center?.addEventListener('submit',async event=>{
  const form=event.target.closest('form[data-action]');if(!form)return;
  event.preventDefault();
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
  if(memoryPage&&(ceremonyBusy||registering))return;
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
