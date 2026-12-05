/* Browser-only permission center. Polling reads state; every grant needs a user click and WebAuthn.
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
  PASSKEY_REGISTRATION_FAILED:'패스키 등록 응답을 검증하지 못했습니다.'};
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
      const r=await post('login/options',{});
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

function render(state){
  // Oldest request first: a request that arrives later is added below and never moves the buttons above it.
  const pending=[...state.pending_jobs].reverse(),log=state.passkey_log||[];
  center.innerHTML='<section><h2>소유자 보안</h2><p>'+esc(state.device)+' · 로그인 방식: '+esc(state.auth_method)+' · 세션 만료: '+esc(when(state.session_expires_at))+'</p><p>등록된 패스키: '+state.passkeys.length+'개</p>'+
    (state.auth_method==='password'||state.auth_method==='google'?'<button data-action="register">Windows Hello·Touch ID·모바일 패스키 등록</button>'+state.passkeys.map(k=>'<p>패스키 …'+esc(k.id_suffix)+' · '+esc(when(k.created_at))+' <button data-action="revoke-passkey" data-id="'+esc(k.id)+'">패스키 철회</button></p>').join(''):'')+
    '<button data-action="logout">로그아웃</button></section><section><h2>승인 대기 (저장장치 조회·에이전트 유지보수·원격 실행)</h2>'+
    (pending.length?'<p class="muted">휴대폰으로 인증할 때: 버튼을 누른 뒤 PC에 QR 코드가 보이면 휴대폰 카메라로 스캔하고 휴대폰에서 지문·얼굴로 확인하세요. 인증이 끝날 때까지 이 화면을 새로고침하지 마세요.</p>'+
      pending.map(j=>'<article><p>'+esc(j.device)+' · '+esc(j.label)+' · 만료 '+esc(when(j.expires_at))+'</p><ul>'+j.lines.map(x=>x.startsWith('⚠')?'<li style="color:#ffbd83;font-weight:600">'+esc(x)+'</li>':'<li>'+esc(x)+'</li>').join('')+'</ul><p><code>'+esc(JSON.stringify(j.params))+'</code></p>'+
      '<button data-action="approve-job" data-id="'+esc(j.job_id)+'">'+(j.kind==='exec.session'?'패스키로 이 원격 실행 세션 승인':'패스키로 이번 작업만 승인')+'</button>'+
      (j.grantable?'<button data-action="repeat-inventory" data-id="'+esc(j.job_id)+'">동일 장치 저장장치 조회를 24시간 동안 추가 12회 승인</button>':'')+'</article>').join(''):'<p>대기 중인 승인 요청이 없습니다.</p>')+
    '</section><section><h2>활성 조회 권한</h2>'+(state.grants.length?state.grants.map(g=>'<article><p>'+esc(g.device)+' · 남은 실행: '+esc(g.runs_left)+' · 만료: '+esc(when(g.expires_at))+'</p><button data-action="revoke" data-id="'+esc(g.grant_id)+'">즉시 철회</button></article>').join(''):'<p>활성 권한 없음</p>')+
    '</section>'+((state.exec_sessions||[]).length?'<section><h2>활성 원격 실행 세션</h2>'+state.exec_sessions.map(x=>'<article><p>'+esc(x.device)+' · 남은 실행 '+esc(x.runs_left)+'/'+esc(x.max_runs)+' · 만료 '+esc(when(x.expires_at))+'</p><ul>'+
      '<li>허용 디렉터리: '+esc(x.roots.join(', '))+'</li><li>허용 기능: '+esc(x.capabilities.join(', '))+'</li><li>명령 범위: '+esc(x.command_policy.mode==='prefixes'?x.command_policy.prefixes.join(' | '):'위험하지 않은 명령')+'</li></ul>'+
      '<button data-action="revoke-exec" data-id="'+esc(x.session_id)+'">세션 즉시 철회</button></article>').join('')+'</section>':'')+
    '<section><h2>최근 작업</h2><ul>'+state.jobs.map(j=>'<li>'+esc(j.device)+' · '+esc(j.kind)+' · '+esc(j.state)+' · '+esc(when(j.created_at))+'</li>').join('')+'</ul></section>'+
    '<section><h2>최근 패스키 인증 기록</h2>'+(log.length?'<ul>'+log.map(e=>'<li>'+esc(when(e.at))+' · '+esc(e.action)+(e.detail?' · <code>'+esc(e.detail)+'</code>':'')+'</li>').join('')+'</ul>':'<p>기록 없음</p>')+'</section>';
}
let last='',failures=0,poller=null;
function pollFailed(){failures++;pollNote('상태 자동 갱신 실패 '+failures+'회(네트워크). 승인 결과 메시지에는 영향이 없습니다.');}
function expired(){
  if(poller){clearInterval(poller);poller=null;}
  center.innerHTML='<section><h2>세션 만료</h2><p>관리센터 세션(30분)이 끝났습니다. 위 메시지를 확인한 뒤 <a href="'+base+'">다시 로그인</a>하세요.</p></section>';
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
