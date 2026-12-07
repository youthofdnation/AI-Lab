/* Browser-only permission center. Polling reads state; nothing is approved without an owner click.
 * Ordinary jobs: an approve/deny button in the logged-in session. Agent maintenance and SALPION shards: a
 * passkey per job. Modes per device (Always Ask, Auto, Deny) and standing grants change only by a click here.
 *
 * One WebAuthn ceremony at a time. SimpleWebAuthn aborts an in-flight ceremony whenever a new one
 * starts, and a phone serving the first one (QR code or linked-phone sign-in) then shows "something
 * went wrong, restart the process on the other device". So while a ceremony runs this page never
 * re-renders, never navigates and never starts a second ceremony. Before an error is shown the server
 * is asked whether the approval was recorded anyway. Outcomes are reported as coarse diagnostics. */
const base='/v2/permissions';
const CEREMONY_SECONDS=240;
const notice=document.getElementById('notice');
const pollLine=document.getElementById('poll');
const center=document.getElementById('center');
const webauthn=window.SimpleWebAuthnBrowser;
const CODE=/^[A-Z][A-Z0-9_]{2,60}$/;
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const when=value=>value===null?'직접 철회 시까지':value?new Date(value*1000).toLocaleString('ko-KR'):'—';
const notify=(message,error=false)=>{if(notice){notice.textContent=message;notice.setAttribute('role',error?'alert':'status');}};
const pollNote=message=>{if(pollLine)pollLine.textContent=message;};

class RequestError extends Error{
  constructor(code,status){super(code);this.name='RequestError';this.code=code;this.status=status;}
}
async function post(path,data,{keepalive=false}={}){
  let response;
  try{
    response=await fetch(base+'/api/'+path,{method:'POST',credentials:'same-origin',keepalive,
      headers:{'content-type':'application/json'},body:JSON.stringify(data)});
  }catch{throw new RequestError('NETWORK_ERROR',0);}
  const result=await response.json().catch(()=>({}));
  if(!response.ok)throw new RequestError(CODE.test(result.error)?result.error:'REQUEST_FAILED',response.status);
  return result;
}

// Coarse device facts for diagnostics: enumerations only, never the user agent string itself.
const ua=String(navigator.userAgent||'');
const ipad=/Macintosh/.test(ua)&&navigator.maxTouchPoints>1;
const client={
  os:/Android/.test(ua)?'android':/iPhone|iPad|iPod/.test(ua)||ipad?'ios':/Windows/.test(ua)?'windows':
    /Macintosh/.test(ua)?'macos':/Linux|CrOS/.test(ua)?'linux':'other',
  browser:/SamsungBrowser\//.test(ua)?'samsung':/Whale\//.test(ua)?'whale':/Edg(A|iOS)?\//.test(ua)?'edge':
    /Firefox\/|FxiOS\//.test(ua)?'firefox':/Chrome\/|CriOS\//.test(ua)?'chrome':/Safari\//.test(ua)?'safari':'other',
  mobile:/Mobi|Android|iPhone|iPad/.test(ua)||ipad,
  inapp:/; wv\)|KAKAOTALK|NAVER\(|Instagram|FBAN|FBAV|Line\//.test(ua),
  uvpa:null,hybrid:null};
const capabilities=(async()=>{
  const credentialClass=window.PublicKeyCredential;
  try{const v=await credentialClass?.isUserVerifyingPlatformAuthenticatorAvailable?.();if(typeof v==='boolean')client.uvpa=v;}catch{}
  try{const caps=await credentialClass?.getClientCapabilities?.();if(typeof caps?.hybridTransport==='boolean')client.hybrid=caps.hybridTransport;}catch{}
})();

const ERROR_NAMES=['NotAllowedError','AbortError','SecurityError','InvalidStateError','NotSupportedError','UnknownError','TypeError'];
const CLASS_OF={NotAllowedError:'not_allowed',AbortError:'aborted',SecurityError:'domain',InvalidStateError:'invalid_state',
  NotSupportedError:'not_supported',UnknownError:'authenticator'};
function classify(error){
  if(error instanceof RequestError)return error.code==='NETWORK_ERROR'?{cls:'network',name:'NetworkError',code:''}:
    {cls:'server',name:'ServerError',code:error.code};
  const name=String(error?.name||''),cause=String(error?.cause?.name||''),code=CODE.test(String(error?.code))?String(error.code):'';
  const effective=ERROR_NAMES.includes(name)?name:ERROR_NAMES.includes(cause)?cause:'Other';
  return {cls:CLASS_OF[effective]||(code==='ERROR_CEREMONY_ABORTED'?'aborted':'other'),name:effective,code};
}
const CLASS_TEXT={
  not_allowed:'패스키 창에서 인증이 취소되었거나 제한 시간이 지났거나, 이 기기·휴대폰의 브라우저·OS·패스키 제공자가 요청을 거절했습니다.',
  aborted:'패스키 인증이 이 화면에서 중단되었습니다.',
  domain:'이 주소에서는 등록된 패스키를 쓸 수 없습니다. ChatGPT가 준 고정 주소를 Chrome 또는 Safari에서 직접 여세요.',
  invalid_state:'이 기기의 패스키 상태와 맞지 않습니다(예: 이 기기에 이미 등록된 패스키).',
  not_supported:'이 브라우저 또는 앱 안의 화면은 패스키를 지원하지 않습니다. Chrome 또는 Safari에서 여세요.',
  authenticator:'패스키 제공자(휴대폰·보안키) 내부 오류입니다.',
  network:'네트워크 연결이 끊겼습니다.',
  other:'알 수 없는 오류입니다.'};
const SERVER_TEXT={
  CHALLENGE_NOT_FOUND:'인증 요청이 만료되었거나 이미 사용되었습니다. 버튼을 다시 누르면 새 요청으로 시작합니다.',
  PASSKEY_NOT_REGISTERED:'선택한 패스키가 이 관리센터에 등록된 패스키가 아닙니다. 패스키를 등록한 기기(또는 그 패스키가 동기화된 기기)로 인증하세요.',
  PASSKEY_VERIFICATION_FAILED:'패스키 서명 검증에 실패했습니다.',
  PASSKEY_COUNTER_REPLAY:'같은 패스키 응답이 두 번 쓰였습니다.',
  JOB_SCOPE_CHANGED:'승인을 기다리는 동안 작업 내용이 바뀌었습니다. 내용을 다시 확인하고 승인하세요.',
  APPROVAL_NOT_PENDING:'이 작업은 더 이상 승인 대기 상태가 아닙니다.',
  OWNER_LOGIN_REQUIRED:'관리센터 세션이 만료되었습니다. 다시 로그인하세요.',
  OWNER_RECOVERY_LOGIN_REQUIRED:'패스키 등록·철회는 Google 또는 복구 암호로 로그인한 세션에서만 할 수 있습니다.',
  PASSKEY_REGISTRATION_FAILED:'패스키 등록 응답을 검증하지 못했습니다.',
  OWNER_POLICY_DENY:'이 PC는 새 작업 차단(Deny) 모드입니다. 승인하려면 먼저 모드를 바꾸세요.',
  STEP_UP_REQUIRED:'Auto 모드와 범위 자동 승인은 최근 10분 안에 본인 확인이 필요합니다. "본인 다시 확인(패스키)"을 누르거나 다시 로그인하세요.',
  GRANT_NEEDS_AUTO_MODE:'범위 자동 승인은 그 PC가 Auto 모드일 때만 만들 수 있습니다.',
  GRANT_ALREADY_ACTIVE:'같은 범위의 자동 승인이 이미 있습니다.',
  GRANT_NEEDS_CLIENT:'요청한 앱을 알 수 없는 작업이라 범위 자동 승인을 만들 수 없습니다. 이번 작업만 승인하세요.',
  PASSKEY_APPROVAL_REQUIRED:'이 작업은 작업마다 패스키로만 승인합니다.',
  INVALID_GRANT:'기간(1~60분)과 횟수를 확인하세요.'};
const MODE_TEXT={ASK:'매번 승인 (Always Ask)',AUTO:'범위 자동 승인 (Auto)',DENY:'새 작업 차단 (Deny)'};
const modeText=m=>MODE_TEXT[m]||'모드 미선택 (기존 방식: 이미 만든 반복 승인 적용)';
const reason=c=>c.cls==='server'?(SERVER_TEXT[c.code]||'서버가 요청을 거절했습니다.'):CLASS_TEXT[c.cls];
const seconds=a=>Math.round((Date.now()-a.started)/1000);
const detail=(c,a)=>' ['+c.name+(c.code?' · '+c.code:'')+' · 단계 '+a.step+' · '+seconds(a)+'초]';

let active=null,prepared=null;
/** A tap during a ceremony is refused; the warning stays readable for 4 s before the timer resumes. */
function refuse(){
  active.refused=Date.now();
  notify('이미 패스키 인증이 진행 중입니다('+seconds(active)+'초 경과). 휴대폰이나 이 기기의 패스키 창에서 마치거나 취소한 뒤 다시 누르세요. 두 번째 요청은 진행 중인 인증을 취소하므로 시작하지 않습니다.',true);
}
function available(){
  if(!webauthn?.browserSupportsWebAuthn?.()){notify('이 브라우저에서 패스키를 사용할 수 없습니다. 앱 안의 화면이라면 휴대폰 Chrome/Safari 또는 Windows Chrome/Edge, Mac Safari에서 이 고정 주소를 열어 주세요.',true);return false;}
  return true;
}
async function report(phase,outcome,a,c=null,{attachment,jobId}={}){
  const ms=Math.min(900000,Math.max(0,Date.now()-a.started));
  await capabilities;   // settled long before any ceremony ends; never throws
  post('diag',{phase,outcome,step:a.step,class:c?c.cls:'none',error:c?c.name:'None',code:c?c.code:'',
    attachment:attachment==='platform'||attachment==='cross-platform'?attachment:'unknown',
    ms,hidden:Math.min(50,a.hidden),os:client.os,browser:client.browser,
    mobile:client.mobile,inapp:client.inapp,uvpa:client.uvpa,hybrid:client.hybrid,...(jobId?{job_id:jobId}:{})},{keepalive:true}).catch(()=>{});
}
/** Runs one ceremony; a second request while it runs is refused instead of aborting the first. */
async function ceremony(phase,run){
  if(active){refuse();return;}
  const a=active={phase,started:Date.now(),hidden:0,step:'options',refused:0};
  center?.setAttribute('aria-busy','true');
  const waiting=()=>{if(active===a&&a.step==='ceremony'&&Date.now()-a.refused>4000)notify('패스키 인증 대기 중 · '+seconds(a)+'초 / 최대 '+CEREMONY_SECONDS+'초. 휴대폰으로 인증하는 중이면 이 화면을 새로고침하거나 닫지 마세요.');};
  const ticker=setInterval(waiting,1000);
  try{await run(a,waiting);}
  catch(error){notify('요청 실패: '+(error?.message||'알 수 없는 오류'),true);}
  finally{clearInterval(ticker);active=null;center?.removeAttribute('aria-busy');}
  refresh(true);
}

async function passkeyLogin(){
  if(!available())return;
  let done=false;
  await ceremony('login',async(a,waiting)=>{
    try{
      notify('패스키 로그인을 준비합니다…');
      const minutes=Number(document.getElementById('minutes')?.value);
      const r=await post('login/options',[30,60,240,480].includes(minutes)?{minutes}:{});
      a.step='ceremony';waiting();
      const response=await webauthn.startAuthentication({optionsJSON:r.optionsJSON});
      a.step='verify';
      await post('login/verify',{challenge_id:r.challenge_id,response});
      report('login','succeeded',a,null,{attachment:response.authenticatorAttachment});
      done=true;
    }catch(error){
      const c=classify(error);
      notify('패스키 로그인 실패: '+reason(c)+detail(c,a),true);
      report('login','failed',a,c);
    }
  });
  if(done)location.replace(base);
}
document.getElementById('passkey-login')?.addEventListener('click',passkeyLogin);
document.getElementById('minutes')?.addEventListener('change',event=>{
  const google=document.getElementById('google-login');
  if(google)google.setAttribute('href',base+'/google/start?minutes='+encodeURIComponent(event.target.value));
});

async function enroll(){
  if(!available())return;
  await ceremony('register',async(a,waiting)=>{
    try{
      notify('패스키 등록을 준비합니다. Windows Hello, Touch ID 또는 휴대폰 인증을 확인하세요.');
      const r=await post('register/options',{});
      a.step='ceremony';waiting();
      const response=await webauthn.startRegistration({optionsJSON:r.optionsJSON});
      a.step='verify';
      await post('register/verify',{challenge_id:r.challenge_id,response});
      notify('패스키 등록 완료. 다음 로그인과 승인에서 암호를 다시 입력하지 않아도 됩니다.');
      report('register','succeeded',a,null,{attachment:response.authenticatorAttachment});
    }catch(error){
      const c=classify(error);
      notify('패스키 등록 실패: '+reason(c)+detail(c,a),true);
      report('register','failed',a,c);
    }
  });
}

async function stepUp(){
  if(!available())return;
  await ceremony('stepup',async a=>{
    try{
      notify('본인 확인용 패스키 인증을 준비합니다.');
      const r=await post('stepup/options',{});
      a.step='ceremony';
      const response=await webauthn.startAuthentication({optionsJSON:r.optionsJSON});
      a.step='verify';
      await post('stepup/verify',{challenge_id:r.challenge_id,response});
      notify('본인 확인 완료. 10분 동안 Auto 모드 전환과 범위 자동 승인을 할 수 있습니다.');
    }catch(error){const c=classify(error);notify('본인 확인 실패: '+reason(c)+detail(c,a),true);}
  });
}

async function approveJob(jobId,repeat=false){
  if(!available())return;
  const key=jobId+(repeat?'|repeat':'|once');
  await ceremony('approve',async(a,waiting)=>{
    let ready=prepared?.key===key&&prepared.expires-Date.now()>60000?prepared:null;
    prepared=null;
    try{
      if(!ready){
        notify(repeat?'동일 장치의 저장장치 조회를 24시간 동안 추가 12회 승인하는 패스키 인증을 준비합니다.':'이 작업 하나에 대한 패스키 인증을 준비합니다.');
        const r=await post('approve/options',{job_id:jobId,...(repeat?{scope:{repeat_inventory:true}}:{})});
        ready={key,challengeId:r.challenge_id,options:r.optionsJSON,expires:Date.now()+(Number(r.expires_in)||280)*1000};
      }
      a.step='ceremony';waiting();
      // The browser must never wait past the server's challenge lifetime.
      const timeout=Math.max(30000,Math.min(Number(ready.options.timeout)||CEREMONY_SECONDS*1000,ready.expires-Date.now()-10000));
      const response=await webauthn.startAuthentication({optionsJSON:{...ready.options,timeout}});
      a.step='verify';notify('패스키 확인 완료. 서버에 승인을 기록합니다…');
      const result=await post('approve/verify',{challenge_id:ready.challengeId,response,kind:'approve_job'});
      notify(result.sessionId?'원격 실행 세션 승인 완료 · 세션 ID '+result.sessionId+'. 기간 동안 범위 안의 일반 요청은 추가 승인 없이 실행됩니다.':
        '작업 승인 완료 · '+result.state+' · 작업 ID '+result.jobId);
      report('approve','succeeded',a,null,{attachment:response.authenticatorAttachment,jobId});
    }catch(error){
      const c=classify(error);
      // Only a ceremony that never reached the server leaves its challenge unused, so only that one is
      // kept: the next click then opens the passkey sheet at once, inside the click.
      if(a.step==='ceremony'&&ready&&ready.expires-Date.now()>60000)prepared=ready;
      const status=await post('approve/status',{job_id:jobId}).catch(()=>null);
      if(status?.approved){
        notify('작업 승인 완료(서버에서 확인) · 상태 '+status.state+' · 작업 ID '+jobId+'. 휴대폰에 오류가 보였다면 이미 끝난 이전 요청의 표시이니 무시하세요.');
        report('approve','recovered',a,c,{jobId});
      }else{
        const server=status?(status.awaiting?' 서버 확인: 승인은 기록되지 않았고 아직 승인 대기 중입니다.':' 서버 확인: 작업 상태 '+status.state+'.'):
          ' 서버 상태를 확인하지 못했습니다. 잠시 뒤 승인 대기 목록을 확인하세요.';
        notify('승인 실패: '+reason(c)+server+(prepared?' 같은 요청으로 바로 다시 인증하려면 승인 버튼을 다시 누르세요.':'')+detail(c,a),true);
        report('approve','failed',a,c,{jobId});
      }
    }
  });
}

const left=t=>{const s=Math.max(0,Math.round(t-Date.now()/1000));return s>=3600?Math.floor(s/3600)+'시간 '+Math.floor(s%3600/60)+'분':Math.floor(s/60)+'분';};
function pendingHtml(j){
  const how=j.approve_with||'passkey',deny=j.digest?'<button data-action="decide" data-decision="deny" data-id="'+esc(j.job_id)+'" data-digest="'+esc(j.digest)+'">거부</button>':'';
  const buttons=how==='click'?
    (j.mode==='DENY'?'<p class="muted">이 PC는 새 작업 차단 모드입니다. 승인하려면 아래에서 모드를 바꾸세요.</p>':
      '<button data-action="decide" data-decision="approve" data-id="'+esc(j.job_id)+'" data-digest="'+esc(j.digest)+'">승인</button>')+deny+
    (j.mode==='AUTO'&&j.auto_grantable?'<p><label class="inline">자동 승인 기간 <select data-grant="minutes"><option value="15">15분</option><option value="30">30분</option><option value="60" selected>60분</option></select></label>'+
      '<label class="inline">횟수 <select data-grant="runs"><option value="3">3회</option><option value="10" selected>10회</option><option value="30">30회</option></select></label>'+
      '<button data-action="decide-grant" data-id="'+esc(j.job_id)+'" data-digest="'+esc(j.digest)+'">승인 + 같은 범위 자동 승인</button></p>':'')+
    // The existing passkey repeat approval for storage inventory stays available outside Always Ask and Deny.
    (j.grantable&&j.mode!=='ASK'&&j.mode!=='DENY'?'<button data-action="repeat-inventory" data-id="'+esc(j.job_id)+'">패스키로 저장장치 조회 24시간·추가 12회 승인</button>':''):
    how==='passkey'?'<button data-action="approve-job" data-id="'+esc(j.job_id)+'">'+(j.kind==='exec.session'?'패스키로 이 원격 실행 세션 승인':'패스키로 이번 작업만 승인')+'</button>'+
      (j.grantable?'<button data-action="repeat-inventory" data-id="'+esc(j.job_id)+'">동일 장치 저장장치 조회를 24시간 동안 추가 12회 승인</button>':'')+deny:
    '<p class="muted">패스키 전용 작업이라 이 관리센터에서는 승인할 수 없습니다.</p>'+deny;
  return '<article><p>'+esc(j.device)+' · '+esc(j.label)+' · 만료 '+esc(when(j.expires_at))+(how==='click'?' · 버튼 승인':how==='passkey'?' · 패스키 승인':'')+'</p><ul>'+j.lines.map(x=>x.startsWith('⚠')?'<li style="color:#ffbd83;font-weight:600">'+esc(x)+'</li>':'<li>'+esc(x)+'</li>').join('')+'</ul><p><code>'+esc(JSON.stringify(j.params))+'</code></p>'+buttons+'</article>';
}
function render(state){
  // Oldest request first: a request that arrives later is added below and never moves the buttons above it.
  const pending=[...state.pending_jobs].reverse(),log=state.passkey_log||[],devices=state.devices||[],targets=state.sso_targets||[];
  const fresh=state.fresh_until&&state.fresh_until*1000>Date.now();
  center.innerHTML='<section><h2>소유자 보안</h2><p>'+esc(state.device)+' · 로그인 방식: '+esc(state.auth_method)+' · 세션 만료: '+esc(when(state.session_expires_at))+
    (state.session_expires_at?' (남은 시간 '+esc(left(state.session_expires_at))+')':'')+'</p><p class="muted">로그인만으로는 아무 작업도 승인되지 않습니다. 본인 확인: '+
    (fresh?esc(left(state.fresh_until))+' 동안 유효 (Auto 전환·범위 자동 승인 가능)':'필요 시 다시 확인')+'</p><p class="muted">소유자 식별자(다른 RIAN 서비스와 로그인 한 번 설정용): <code>'+esc(state.tenant)+'/'+esc(state.owner)+'</code></p><p>등록된 패스키: '+state.passkeys.length+'개</p>'+
    (state.auth_method==='password'||state.auth_method==='google'?'<button data-action="register">Windows Hello·Touch ID·모바일 패스키 등록</button>'+state.passkeys.map(k=>'<p>패스키 …'+esc(k.id_suffix)+' · '+esc(when(k.created_at))+' <button data-action="revoke-passkey" data-id="'+esc(k.id)+'">패스키 철회</button></p>').join(''):'')+
    (state.passkeys.length&&!fresh?'<button data-action="stepup">본인 다시 확인(패스키)</button>':'')+
    '<button data-action="logout">로그아웃</button><button data-action="logout-all">전체 로그아웃·권한 철회</button></section>'+
    '<section><h2>승인 대기 (이 스테이지의 모든 장치)</h2>'+
    (pending.length?'<p class="muted">패스키로 승인하는 작업은 버튼을 누른 뒤 PC에 QR 코드가 보이면 휴대폰으로 스캔해 확인하세요. 인증이 끝날 때까지 이 화면을 새로고침하지 마세요.</p>'+
      pending.map(pendingHtml).join(''):'<p>대기 중인 승인 요청이 없습니다.</p>')+'</section>'+
    (devices.length?'<section><h2>장치별 승인 정책</h2><p class="muted">모드는 여기서만 바뀝니다. AI는 모드나 자동 승인 범위를 바꿀 수 없습니다. Auto로 바꾸려면 최근 10분 안의 본인 확인이 필요합니다.</p><div class="grid">'+
      devices.map(d=>'<article><p><strong>'+esc(d.device)+'</strong><br>'+esc(modeText(d.mode))+'</p>'+
        ['ASK','AUTO','DENY'].filter(m=>m!==d.mode).map(m=>'<button data-action="mode" data-device="'+esc(d.device)+'" data-mode="'+m+'">'+esc(MODE_TEXT[m])+'</button>').join('')+'</article>').join('')+'</div></section>':'')+
    '<section><h2>활성 자동 승인</h2>'+(state.grants.length?state.grants.map(g=>'<article><p>'+esc(g.device)+' · '+esc(g.kind||'')+' · 남은 실행: '+esc(g.runs_left)+' · 만료: '+esc(when(g.expires_at))+
      (g.expires_at?' (남은 시간 '+esc(left(g.expires_at))+')':'')+(g.client_bound?' · 요청 앱 고정':'')+(g.paused?' · 매번 승인 모드라 일시 중지':'')+'</p><button data-action="revoke" data-id="'+esc(g.grant_id)+'">즉시 철회</button></article>').join('')+
      '<button data-action="revoke-all">모든 자동 승인 즉시 철회</button>':'<p>활성 권한 없음</p>')+
    '</section>'+((state.exec_sessions||[]).length?'<section><h2>활성 원격 실행 세션</h2>'+state.exec_sessions.map(x=>'<article><p>'+esc(x.device)+' · 남은 실행 '+esc(x.runs_left)+'/'+esc(x.max_runs)+' · 만료 '+esc(when(x.expires_at))+
      (x.expires_at?' (남은 시간 '+esc(left(x.expires_at))+')':'')+'</p><ul><li>허용 디렉터리: '+esc(x.roots.join(', '))+'</li><li>허용 기능: '+esc(x.capabilities.join(', '))+'</li><li>명령 범위: '+
      esc(x.command_policy.mode==='prefixes'?x.command_policy.prefixes.join(' | '):'위험하지 않은 명령')+'</li></ul><button data-action="revoke-exec" data-id="'+esc(x.session_id)+'">세션 즉시 철회</button></article>').join('')+'</section>':'')+
    '<section><h2>최근 작업</h2><ul>'+state.jobs.map(j=>'<li>'+esc(j.device)+' · '+esc(j.kind)+' · '+esc(j.state)+(j.via_grant?' · 자동 승인':'')+' · '+esc(when(j.created_at))+'</li>').join('')+'</ul></section>'+
    (targets.length?'<section><h2>다른 RIAN 관리센터</h2><p class="muted">이 로그인으로 다시 인증 없이 엽니다. 그곳에서의 권한 확대는 그곳에서 다시 확인해야 합니다.</p>'+
      targets.map(x=>'<form method="POST" action="'+base+'/sso/issue"><input type="hidden" name="audience" value="'+esc(x.index)+'"><button type="submit">'+esc(x.label)+' 열기</button></form>').join('')+'</section>':'')+
    '<section><h2>최근 패스키 인증 기록</h2>'+(log.length?'<ul>'+log.map(e=>'<li>'+esc(when(e.at))+' · '+esc(e.action)+(e.detail?' · <code>'+esc(e.detail)+'</code>':'')+'</li>').join('')+'</ul>':'<p>기록 없음</p>')+'</section>';
}
let last='',failures=0,poller=null;
function pollFailed(){failures++;pollNote('상태 자동 갱신 실패 '+failures+'회(네트워크). 승인 결과 메시지에는 영향이 없습니다.');}
function expired(){
  if(poller){clearInterval(poller);poller=null;}
  center.innerHTML='<section><h2>세션 만료</h2><p>관리센터 세션이 끝났습니다. 위 메시지를 확인한 뒤 <a href="'+base+'">다시 로그인</a>하세요.</p></section>';
}
async function refresh(force=false){
  if(!center||active)return;
  let response,data;
  try{response=await fetch(base+'/api/state',{credentials:'same-origin',cache:'no-store'});}
  catch{pollFailed();return;}
  if(active)return;
  if(response.status===401){expired();return;}
  try{if(!response.ok)throw Error('STATE');data=await response.json();}catch{pollFailed();return;}
  if(active)return;
  failures=0;pollNote('');
  const view=JSON.stringify({...data,audit:null});   // the audit list is not shown, so it must not cause a re-render
  if(force||view!==last){last=view;render(data);}
}
center?.addEventListener('click',async event=>{
  const button=event.target.closest('button[data-action]');if(!button)return;
  if(active){refuse();return;}
  button.disabled=true;
  try{
    const action=button.dataset.action;
    if(action==='register')await enroll();
    else if(action==='repeat-inventory')await approveJob(button.dataset.id,true);
    else if(action==='approve-job')await approveJob(button.dataset.id);
    else if(action==='stepup')await stepUp();
    else if(action==='decide'||action==='decide-grant'){
      const decision=action==='decide'?button.dataset.decision:'approve';
      const box=button.closest?.('article'),pick=name=>Number(box?.querySelector?.('select[data-grant="'+name+'"]')?.value);
      const grant=action==='decide-grant'?{minutes:pick('minutes'),runs:pick('runs')}:undefined;
      if(decision==='deny'&&!confirm('이 작업을 거부하시겠습니까? 실행되지 않습니다.'))return;
      const result=await post('decide',{job_id:button.dataset.id,decision,digest:button.dataset.digest,...(grant?{grant}:{})});
      notify(decision==='deny'?'거부 완료 · 작업 ID '+result.jobId:'승인 완료 · '+result.state+(result.grantId?' · 같은 범위 자동 승인 생성':'')+' · 작업 ID '+result.jobId);
      await refresh(true);
    }else if(action==='mode'){
      const mode=button.dataset.mode;
      if(confirm(button.dataset.device+'의 승인 모드를 '+MODE_TEXT[mode]+'(으)로 바꾸시겠습니까?')){
        await post('mode',{device:button.dataset.device,mode});notify('승인 모드 변경 · '+button.dataset.device+' · '+MODE_TEXT[mode]);await refresh(true);
      }
    }else if(action==='revoke-all'){
      if(confirm('모든 자동 승인을 즉시 철회하시겠습니까?')){const r=await post('revoke-all',{});notify('자동 승인 '+r.revoked+'개 철회');await refresh(true);}
    }else if(action==='logout-all'){
      if(confirm('이 관리센터의 모든 로그인을 끝내고, 자동 승인을 모두 철회하고, Auto 모드를 매번 승인으로 되돌리시겠습니까?')){
        await post('logout-all',{});location.replace(base);
      }
    }
    else if(action==='revoke'){
      if(confirm('이 권한을 즉시 철회하시겠습니까?')){
        const result=await post('revoke',{grant_id:button.dataset.id});
        notify('권한 철회 완료 · '+result.grant_id);await refresh(true);
      }
    }else if(action==='revoke-exec'){
      if(confirm('이 원격 실행 세션을 즉시 철회하시겠습니까? 대기 중인 실행은 취소되고 실행 중인 명령은 중지됩니다.')){
        const result=await post('exec/revoke',{session_id:button.dataset.id});
        notify('원격 실행 세션 철회 완료 · 취소 '+result.cancelled+'건 · 중지 요청 '+result.stopping+'건');await refresh(true);
      }
    }else if(action==='revoke-passkey'){
      if(confirm('이 패스키를 즉시 철회하시겠습니까?')){
        await post('passkey/revoke',{id:button.dataset.id});notify('패스키 철회 완료');await refresh(true);
      }
    }else if(action==='logout'){
      await post('logout',{});location.replace(base);
    }
  }catch(error){notify('요청 실패: '+(error instanceof RequestError?(SERVER_TEXT[error.code]||error.code):error.message),true);}
  finally{if(button.isConnected)button.disabled=false;}
});
document.addEventListener('visibilitychange',()=>{
  if(document.visibilityState==='hidden'){if(active)active.hidden++;}
  else refresh();
});
window.addEventListener('beforeunload',event=>{if(active){event.preventDefault();event.returnValue='';}});
if(center){refresh(true);poller=setInterval(()=>{if(document.visibilityState!=='hidden')refresh();},5000);}
