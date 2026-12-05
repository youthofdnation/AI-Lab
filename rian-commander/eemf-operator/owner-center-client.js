/* Browser-only permission center. Polling reads state; every grant needs a user click and WebAuthn. */
const base='/v2/permissions';
const notice=document.getElementById('notice');
const center=document.getElementById('center');
const webauthn=window.SimpleWebAuthnBrowser;
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const when=value=>value===null?'직접 철회 시까지':value?new Date(value*1000).toLocaleString('ko-KR'):'—';
const notify=(message,error=false)=>{if(notice){notice.textContent=message;notice.setAttribute('role',error?'alert':'status');}};
async function post(path,data){
  const response=await fetch(base+'/api/'+path,{method:'POST',credentials:'same-origin',
    headers:{'content-type':'application/json'},body:JSON.stringify(data)});
  const result=await response.json();
  if(!response.ok)throw Error(result.error||'REQUEST_FAILED');
  return result;
}
function available(){
  if(!webauthn?.browserSupportsWebAuthn?.()){notify('이 브라우저에서 패스키를 사용할 수 없습니다. 휴대폰 Chrome/Safari 또는 Windows Chrome/Edge, Mac Safari에서 이 고정 주소를 열어 주세요.',true);return false;}
  return true;
}
async function passkeyLogin(){
  if(!available())return;
  notify('패스키 확인을 시작합니다…');
  try{
    const options=await post('login/options',{});
    const response=await webauthn.startAuthentication({optionsJSON:options.optionsJSON});
    await post('login/verify',{challenge_id:options.challenge_id,response});
    location.replace(base);
  }catch(error){notify('패스키 로그인 실패: '+error.message,true);}
}
document.getElementById('passkey-login')?.addEventListener('click',passkeyLogin);

function render(state){
  center.innerHTML='<section><h2>소유자 보안</h2><p>'+esc(state.device)+' · 로그인 방식: '+esc(state.auth_method)+' · 세션 만료: '+esc(when(state.session_expires_at))+'</p><p>등록된 패스키: '+state.passkeys.length+'개</p>'+
    (state.auth_method==='password'||state.auth_method==='google'?'<button data-action="register">Windows Hello·Touch ID·모바일 패스키 등록</button>'+state.passkeys.map(k=>'<p>패스키 …'+esc(k.id_suffix)+' · '+esc(when(k.created_at))+' <button data-action="revoke-passkey" data-id="'+esc(k.id)+'">패스키 철회</button></p>').join(''):'')+
    '<button data-action="logout">로그아웃</button></section><section><h2>저장장치 조회 승인 대기</h2>'+
    (state.pending_jobs.length?state.pending_jobs.map(j=>'<article><p>'+esc(j.device)+' · '+esc(j.label)+' · 만료 '+esc(when(j.expires_at))+'</p><ul>'+j.lines.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul><p><code>'+esc(JSON.stringify(j.params))+'</code></p>'+
      '<button data-action="approve-job" data-id="'+esc(j.job_id)+'">패스키로 이번 작업만 승인</button>'+
      (j.grantable?'<button data-action="repeat-inventory" data-id="'+esc(j.job_id)+'">동일 장치 저장장치 조회를 24시간 동안 추가 12회 승인</button>':'')+'</article>').join(''):'<p>대기 중인 저장장치 조회 요청이 없습니다.</p>')+
    '</section><section><h2>활성 조회 권한</h2>'+(state.grants.length?state.grants.map(g=>'<article><p>'+esc(g.device)+' · 남은 실행: '+esc(g.runs_left)+' · 만료: '+esc(when(g.expires_at))+'</p><button data-action="revoke" data-id="'+esc(g.grant_id)+'">즉시 철회</button></article>').join(''):'<p>활성 권한 없음</p>')+
    '</section><section><h2>최근 조회 작업</h2><ul>'+state.jobs.map(j=>'<li>'+esc(j.device)+' · '+esc(j.state)+' · '+esc(when(j.created_at))+'</li>').join('')+'</ul></section>';
}
let last='';
async function refresh(force=false){
  if(!center)return;
  try{
    const response=await fetch(base+'/api/state',{credentials:'same-origin',cache:'no-store'});
    if(response.status===401){location.replace(base);return;}
    if(!response.ok)throw Error('상태 조회 실패');
    const data=await response.json(),serialized=JSON.stringify(data);
    if(force||serialized!==last){
      if(!force&&document.activeElement?.closest('#center article'))return;
      last=serialized;render(data);
    }
  }catch(error){notify(error.message,true);}
}
async function enroll(){
  if(!available())return;
  notify('패스키 등록을 시작합니다. Windows Hello 또는 기기의 인증을 확인하세요.');
  const options=await post('register/options',{});
  const response=await webauthn.startRegistration({optionsJSON:options.optionsJSON});
  await post('register/verify',{challenge_id:options.challenge_id,response});
  notify('패스키 등록 완료. 다음 로그인과 승인에서 암호를 다시 입력하지 않아도 됩니다.');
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
center?.addEventListener('click',async event=>{
  const button=event.target.closest('button[data-action]');if(!button)return;
  button.disabled=true;
  try{
    if(button.dataset.action==='register')await enroll();
    else if(button.dataset.action==='repeat-inventory')await approveJob(button.dataset.id,true);
    else if(button.dataset.action==='approve-job')await approveJob(button.dataset.id);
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
if(center){refresh(true);setInterval(()=>refresh(),5000);}
