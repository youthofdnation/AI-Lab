/**
 * Fixed owner permission center, isolated to the V2 staging service.
 *
 * Unified approval: one owner login (30 minutes to 8 hours) approves nothing by itself. In that session every
 * pending job of the owner, on every device of this stage, is approved or denied with a button; agent
 * maintenance and SALPION shards keep one passkey assertion per job. Per device the owner chooses Always Ask,
 * Auto (standing grants made here, bound to the requesting client, apply) or Deny (no new work). Auto and a
 * new grant need the owner's presence within the last 10 minutes. No MCP tool can change any of this.
 */
import {createHash,createHmac,randomBytes,scryptSync,timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
import {OAuth2Client} from 'google-auth-library';
import {OwnerCenterStore,SESSION_MINUTES} from './owner-center-store.mjs';
import {issueOwnerAssertion,verifyOwnerAssertion,handoffPage} from './owner-sso.mjs';

const CLIENT=readFileSync(new URL('./owner-center-client.js',import.meta.url));
const BROWSER=readFileSync(new URL('./node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js',import.meta.url));
const JSON_HEADERS={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// WebAuthn recommends 300-600 s when user verification is required. A phone used across devices
// (QR scan, Bluetooth proximity, biometrics) often needs more than SimpleWebAuthn's 60 s default, and
// when the browser gives up first the phone reports a failure. Kept below the 300 s challenge
// lifetime, so a ceremony that finishes in time always meets an unexpired challenge.
const CEREMONY_MS=240000;
// Presence window before widening anything (Auto mode, a standing grant), and the bounds of a grant made here.
const STEP_UP_SECONDS=600,GRANT_MINUTES=60,GRANT_RUNS=60;
const MODES=['ASK','AUTO','DENY'];
const escapeHtml=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const sha=s=>createHash('sha256').update(s).digest('hex');
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{...JSON_HEADERS,...headers}});
const fail=(code,status=400)=>json({error:code},status);
// Lax: an approval link opened from ChatGPT (another site) still sees the login. Lax cookies are never sent on a
// cross-site POST, and every change here is a POST with this exact Origin (and, for forms, a session-bound ticket).
const sessionCookie=(token,maxAge)=>`__Host-rian_owner=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
const flowCookie=(token,maxAge)=>`__Host-rian_flow=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${maxAge}`;
const googleCookie=(token,maxAge)=>`__Host-rian_google=${token}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
function cookie(request,name){
  const header=request.headers.get('cookie')||'';
  if(header.length>4096)return null;
  return header.split(';').map(x=>x.trim()).find(x=>x.startsWith(name+'='))?.slice(name.length+1)||null;
}
async function body(request){
  if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')throw Error('INVALID_BODY');
  const text=await request.text();
  if(text.length>80000)throw Error('BODY_TOO_LARGE');
  const value=JSON.parse(text);
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('INVALID_BODY');
  return value;
}
function exact(v,keys,required=[]){
  if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).some(k=>!keys.includes(k))||required.some(k=>!Object.hasOwn(v,k)))
    throw Error('INVALID_BODY');
}
// How a passkey ceremony ended in the browser, so a phone, OS or passkey-provider failure can be told
// apart from a failure of this page or server. Enumerations and numbers only: no user agent string,
// no credential, no challenge.
const DIAG_ENUMS={phase:['login','register','approve'],outcome:['succeeded','failed','recovered'],
  step:['options','ceremony','verify'],
  class:['none','not_allowed','aborted','domain','invalid_state','not_supported','authenticator','network','server','other'],
  error:['None','NotAllowedError','AbortError','SecurityError','InvalidStateError','NotSupportedError','UnknownError','TypeError','NetworkError','ServerError','Other'],
  attachment:['platform','cross-platform','unknown'],os:['android','ios','windows','macos','linux','other'],
  browser:['chrome','edge','safari','samsung','whale','firefox','other']};
const DIAG_KEYS=[...Object.keys(DIAG_ENUMS),'code','ms','hidden','mobile','inapp','uvpa','hybrid'];
export function clientReport(x){
  exact(x,[...DIAG_KEYS,'job_id'],DIAG_KEYS);
  const flag=v=>v===null?'?':v?'1':'0';
  if(Object.entries(DIAG_ENUMS).some(([k,values])=>!values.includes(x[k]))||
    typeof x.code!=='string'||(x.code!==''&&!/^[A-Z][A-Z0-9_]{2,60}$/.test(x.code))||
    !Number.isSafeInteger(x.ms)||x.ms<0||x.ms>900000||!Number.isSafeInteger(x.hidden)||x.hidden<0||x.hidden>50||
    typeof x.mobile!=='boolean'||typeof x.inapp!=='boolean'||![true,false,null].includes(x.uvpa)||![true,false,null].includes(x.hybrid)||
    (x.job_id!==undefined&&(typeof x.job_id!=='string'||!UUID.test(x.job_id)))||
    (x.outcome==='succeeded')!==(x.class==='none')||(x.class==='none'&&(x.error!=='None'||x.code!=='')))
    throw Error('INVALID_DIAG');
  return {phase:x.phase,jobId:x.job_id??null,action:'PASSKEY_CLIENT_'+x.phase.toUpperCase()+'_'+x.outcome.toUpperCase(),
    detail:[x.job_id?'job='+x.job_id.slice(0,8):'','class='+x.class,'error='+x.error,x.code?'code='+x.code:'','step='+x.step,
      'ms='+x.ms,'hidden='+x.hidden,'device='+x.os+'/'+x.browser+(x.mobile?'/mobile':'')+(x.inapp?'/inapp':''),
      'attach='+x.attachment,'uvpa='+flag(x.uvpa),'hybrid='+flag(x.hybrid)].filter(Boolean).join(';')};
}
function html(content,status=200){
  return new Response('<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
    '<title>RIAN Commander 권한 관리</title><style>body{margin:0;background:#0b1423;color:#edf3ff;font:16px system-ui}main{max-width:1000px;margin:3vh auto;padding:24px}section,article{background:#172840;border:1px solid #344b67;border-radius:12px;padding:18px;margin:14px 0}h1,h2,h3{margin-top:0}p,li,small{color:#c4d0e3;line-height:1.5}button,input,select{font:inherit;padding:9px;border-radius:7px}button{background:#367afa;color:white;border:0;cursor:pointer;margin:4px}button:disabled,[aria-busy=true] button{opacity:.6}input[type=password],input[type=text]{width:min(100%,430px);box-sizing:border-box}label{display:block;margin:8px 0}label.inline{display:inline-block;margin-right:12px}code{overflow-wrap:anywhere}#notice{min-height:1.5em}[role=alert]{color:#ffbd83}[role=status]{color:#8fe6b0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}.muted{color:#9ab0cb}</style>'+content+
    '<script src="/v2/permissions/vendor.js" defer></script><script src="/v2/permissions/app.js" defer></script></html>',
    {status,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff',
      'referrer-policy':'no-referrer','content-security-policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
}

export function createOwnerCenter({store,queue,directory,approvers,publicOrigin,formSecret,deviceId,extraDevices=[],googleOwner=null,googleClient=null,ownerSso=null,label='Mac',clock=()=>Date.now(),log=()=>{}}){
  const rpID=new URL(publicOrigin).hostname;
  if(!/^https:\/\//.test(publicOrigin)&&!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(publicOrigin))throw Error('HTTPS_ORIGIN_REQUIRED');
  if(typeof formSecret!=='string'||Buffer.byteLength(formSecret)<48)throw Error('INVALID_FORM_SECRET');
  if(!Array.isArray(approvers)||approvers.length<1||approvers.length>32)throw Error('INVALID_APPROVERS');
  if(typeof deviceId!=='string'||!deviceId)throw Error('INVALID_OWNER_CENTER_DEVICE');
  // The center's own device plus the devices it approves remote execution for (same owner).
  if(!Array.isArray(extraDevices)||extraDevices.some(d=>typeof d!=='string'||!d||d===deviceId))throw Error('INVALID_OWNER_CENTER_DEVICE');
  const devices=[deviceId,...new Set(extraDevices)],IN='('+devices.map(()=>'?').join(',')+')';
  // A browser ceremony can represent only the configured owner of this device.
  const eligible=approvers.filter(a=>{
    try{for(const d of devices)directory.assertDevice(a.tenantId,d);directory.ownerFromVerifiedSession(a.tenantId,a.ownerId);return true;}catch{return false;}
  });
  if(eligible.length!==1)throw Error('AMBIGUOUS_OWNER_CENTER_OWNER');
  approvers=eligible;
  const owner=eligible[0],isOwner=(tenant,id)=>tenant===owner.tenantId&&id===owner.ownerId;
  if(googleOwner){
    if(typeof googleOwner.clientId!=='string'||!googleOwner.clientId.endsWith('.apps.googleusercontent.com')||
      typeof googleOwner.clientSecret!=='string'||googleOwner.clientSecret.length<16||
      typeof googleOwner.email!=='string'||googleOwner.email!==googleOwner.email.toLowerCase()||
      !approvers.some(a=>a.tenantId===googleOwner.tenantId&&a.ownerId===googleOwner.ownerId))
      throw Error('INVALID_GOOGLE_OWNER_CONFIGURATION');
    directory.ownerFromVerifiedSession(googleOwner.tenantId,googleOwner.ownerId);
  }
  const oauth=googleOwner?(googleClient||new OAuth2Client({clientId:googleOwner.clientId,
    clientSecret:googleOwner.clientSecret,redirectUri:publicOrigin+'/v2/permissions/google/callback'})):null;
  const auth=new OwnerCenterStore({store,clock,rpID});
  const now=()=>Math.floor(clock()/1000);
  const sameOrigin=request=>request.headers.get('origin')===publicOrigin||
    (request.headers.get('origin')==='null'&&request.headers.get('sec-fetch-site')==='same-origin');
  const rateKey=request=>createHmac('sha256',formSecret).update('center-login|'+
    (request.headers.get('x-forwarded-for')||'unknown').split(',')[0].trim().slice(0,80)).digest('hex');
  const session=request=>{const s=auth.session(cookie(request,'__Host-rian_owner'));return s&&isOwner(s.tenant,s.owner)?s:null;};
  const actor=s=>directory.ownerFromVerifiedSession(s.tenant,s.owner);
  const passkeys=s=>auth.credentials(s.tenant,s.owner);
  // Center kinds are approved with a passkey on the center's devices (the center's own device and the remote
  // execution devices): storage inventory, the RIAN agent's own maintenance, SALPION shards, remote execution.
  // Ordinary jobs of every device of the owner are approved with a button (approveWith below).
  const centerKind=kind=>kind==='storage.inventory'||kind.startsWith('agent.')||kind==='dev.test_shard'||kind.startsWith('exec.')||kind.startsWith('file.');
  const CENTER_KINDS="(kind='storage.inventory' OR kind LIKE 'agent.%' OR kind='dev.test_shard' OR kind LIKE 'exec.%' OR kind LIKE 'file.%')";
  const centerJob=(id,tenant,ownerId)=>typeof id==='string'&&UUID.test(id)?
    store.db.prepare(`SELECT id,state,approved_at,approval_expires FROM long_jobs WHERE id=? AND tenant=? AND owner=? AND device IN ${IN} AND ${CENTER_KINDS}`)
      .get(id,tenant,ownerId,...devices)??null:null;
  // Diagnostics are owner-only evidence, never a log sink: 20 reports per 10 minutes per session or login flow.
  const diagWindows=new Map();
  const diagAllowed=key=>{
    const t=now();
    for(const [k,w] of diagWindows)if(w.until<=t)diagWindows.delete(k);
    if([key,'all'].some(k=>(diagWindows.get(k)?.count??0)>=(k==='all'?200:20)))return false;
    for(const k of [key,'all']){const w=diagWindows.get(k);if(w)w.count++;else diagWindows.set(k,{count:1,until:t+600});}
    return true;
  };
  const storagePreview=(jobId,s)=>{
    const p=queue.approvalPreview(jobId);
    if(p.tenantId!==s.tenant||p.ownerId!==s.owner||!devices.includes(p.device)||
       !centerKind(p.kind)||p.state!=='AWAITING_APPROVAL')throw Error('APPROVAL_NOT_PENDING');
    return p;
  };
  /** "Current version" for a release approval: the newest agent.status/check result of this device. */
  const currentLines=(a,p)=>{
    if(!p.params?.release)return [];
    const latest=['agent.status','agent.update.check','agent.update.plan'].map(kind=>queue.latestSucceeded({actor:a,deviceId:p.device,kind}))
      .filter(Boolean).sort((x,y)=>y.finished-x.finished)[0];
    if(!latest)return ['현재 설치본: 아직 조회 결과 없음 (agent.status 또는 agent.update.check를 먼저 실행하면 여기에 표시)'];
    const files=latest.result?.files||latest.result?.installed||{};
    const when=new Date(latest.finished*1000).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
    return ['현재 설치본 (최근 조회 '+when+' 한국시간)',...Object.entries(p.params.release.files).map(([n,h])=>
      '현재 '+n+' · '+(files[n]?'SHA-256 '+files[n]+(files[n]===h?' (대상과 같음)':' → 위 대상으로 교체'):'없음 → 새로 설치'))];
  };
  const fresh=s=>s.auth_at!==null&&now()-s.auth_at<=STEP_UP_SECONDS;
  // How the owner approves this pending job here: a passkey (center kinds on the center device, as before),
  // a button (every other job), or not here (passkey-only work on another device).
  // A passkey for passkey-only work (agent maintenance, dangerous commands, a new execution session) and SALPION
  // shards, on the center's devices; a button for everything else; passkey-only work elsewhere is not approved here.
  const approveWith=p=>p.passkeyOnly||p.kind==='dev.test_shard'?(centerKind(p.kind)&&devices.includes(p.device)?'passkey':'none'):'click';
  const ownPending=(jobId,s)=>{
    const p=queue.approvalPreview(jobId);
    if(p.tenantId!==s.tenant||p.ownerId!==s.owner)throw Error('JOB_NOT_FOUND');   // another owner's job: not even confirmed
    if(p.state!=='AWAITING_APPROVAL')throw Error('APPROVAL_NOT_PENDING');
    return p;
  };
  const sub=()=>owner.tenantId+'/'+owner.ownerId;
  const summary=s=>{
    const a=actor(s);
    const pendingJobs=store.db.prepare("SELECT id FROM long_jobs WHERE tenant=? AND owner=? AND state='AWAITING_APPROVAL' ORDER BY created DESC LIMIT 50")
      .all(s.tenant,s.owner).map(x=>queue.approvalPreview(x.id)).filter(p=>p.state==='AWAITING_APPROVAL');
    const audit=store.db.prepare('SELECT object_id,action,ts FROM audit WHERE tenant=? AND actor=? ORDER BY id DESC LIMIT 80').all(s.tenant,s.owner);
    const jobs=store.db.prepare('SELECT id AS job_id,device,kind,state,created AS created_at,finished AS finished_at,outcome,grant_id FROM long_jobs WHERE tenant=? AND owner=? ORDER BY created DESC LIMIT 30')
      .all(s.tenant,s.owner).map(({grant_id,...j})=>({...j,via_grant:!!grant_id}));
    // What the owner can read back after a phone attempt: browser-reported ceremony outcomes and recorded approvals.
    const passkeyLog=store.db.prepare("SELECT object_id,action,ts FROM audit WHERE tenant=? AND actor=? AND (substr(action,1,15)='PASSKEY_CLIENT_' OR action IN ('LONG_JOB_APPROVED_WITH_PASSKEY','OWNER_CENTER_LOGIN_PASSKEY','PASSKEY_REGISTERED','PASSKEY_REVOKED')) ORDER BY id DESC LIMIT 12")
      .all(s.tenant,s.owner).map(r=>({action:r.action,at:r.ts,
        detail:r.action.startsWith('PASSKEY_CLIENT_')?r.object_id:r.action==='LONG_JOB_APPROVED_WITH_PASSKEY'?'job='+r.object_id.slice(0,8):''}));
    const seen=new Map(store.db.prepare('SELECT device,seen FROM agent_seen WHERE tenant=?').all(s.tenant).map(x=>[x.device,x.seen]));
    return {owner:s.owner,tenant:s.tenant,device:deviceId,center_devices:devices,session_expires_at:s.expires_at,auth_method:s.method,
      fresh_until:s.auth_at===null?null:s.auth_at+STEP_UP_SECONDS,
      passkeys:passkeys(s).map(k=>({id:k.id,id_suffix:k.id.slice(-8),created_at:k.created})),
      devices:directory.listOwnDevices(a).map(d=>({device:d.id,mode:queue.approvalMode(s.tenant,d.id),last_seen:seen.get(d.id)??null})),
      grants:queue.listGrants(a),
      exec_sessions:queue.kinds.names().includes('exec.session')?queue.listExecSessions(a):[],
      pending_jobs:pendingJobs.map(p=>({job_id:p.jobId,device:p.device,kind:p.kind,label:p.label,lines:[...currentLines(a,p),...p.lines],
        params:p.params,state:p.state,grantable:p.grantable&&p.kind==='storage.inventory'&&devices.includes(p.device),expires_at:p.approvalExpiresAt,
        approve_with:approveWith(p),mode:p.mode,auto_grantable:p.grantable&&!!p.clientRef&&approveWith(p)==='click',digest:jobDigest(p,null)})),
      sso_targets:(ownerSso?.audiences??[]).map((x,i)=>({index:i,label:x.label})),
      jobs,audit,passkey_log:passkeyLog};
  };
  const jobDigest=(p,grant)=>{
    const row=store.db.prepare('SELECT spec_sha,client_ref FROM long_jobs WHERE id=?').get(p.jobId);
    if(!row)throw Error('JOB_NOT_FOUND');
    return sha(JSON.stringify({id:p.jobId,tenant:p.tenantId,owner:p.ownerId,device:p.device,
      kind:p.kind,params:p.params,state:p.state,expires:p.approvalExpiresAt,grantable:p.grantable,
      spec_sha:row.spec_sha,client_ref:row.client_ref,grant:grant??null}));
  };
  /** One owner decision on one pending job, from a live session: approve (optionally with a grant) or deny. */
  const decide=(s,{jobId,decision,digest,grant=null})=>{
    const a=actor(s),p=ownPending(jobId,s);
    if(typeof digest!=='string'||digest!==jobDigest(p,null))throw Error('JOB_SCOPE_CHANGED');
    if(decision==='deny'){
      const r=queue.deny({actor:a,jobId:p.jobId});
      log('RIAN_APPROVAL_AUDIT '+JSON.stringify({event:'deny',job:p.jobId.slice(0,8),device:p.device,kind:p.kind}));
      return r;
    }
    if(decision!=='approve')throw Error('INVALID_DECISION');
    if(approveWith(p)!=='click')throw Error('PASSKEY_APPROVAL_REQUIRED');
    if(p.mode==='DENY')throw Error('OWNER_POLICY_DENY');
    let g=null;
    if(grant!==null){
      if(p.mode!=='AUTO')throw Error('GRANT_NEEDS_AUTO_MODE');
      if(!p.grantable)throw Error('GRANT_NOT_ALLOWED_FOR_KIND');
      if(!fresh(s))throw Error('STEP_UP_REQUIRED');
      const {minutes,runs}=grant;
      if(!Number.isInteger(minutes)||minutes<1||minutes>GRANT_MINUTES||!Number.isInteger(runs)||runs<1||runs>Math.min(GRANT_RUNS,queue.limits.grantMaxRuns))
        throw Error('INVALID_GRANT');
      g={minutes,maxRuns:runs,clientBound:true};
    }
    const r=queue.approve({approver:{tenantId:s.tenant,ownerId:s.owner},jobId:p.jobId,grant:g,method:'owner_click'});
    store.audit(s.tenant,s.owner,p.jobId,g?'LONG_JOB_APPROVED_BY_CLICK_WITH_GRANT':'LONG_JOB_APPROVED_BY_CLICK',now());
    log('RIAN_APPROVAL_AUDIT '+JSON.stringify({event:g?'approve_grant':'approve',job:p.jobId.slice(0,8),device:p.device,kind:p.kind}));
    return r;
  };
  const formTicket=(s,jobId)=>{const exp=Math.min(s.expires_at,now()+900),v=jobId+'.'+exp;
    return v+'.'+createHmac('sha256',formSecret).update('center-decide|'+s.sha+'|'+v).digest('hex');};
  const formTicketOK=(s,jobId,t)=>{
    const p=typeof t==='string'&&t.length<200?t.split('.'):[];
    if(p.length!==3||p[0]!==jobId||!/^\d+$/.test(p[1])||Number(p[1])<=now()||!/^[a-f0-9]{64}$/.test(p[2]))return false;
    return timingSafeEqual(createHmac('sha256',formSecret).update('center-decide|'+s.sha+'|'+p[0]+'.'+p[1]).digest(),Buffer.from(p[2],'hex'));
  };
  /** Buttons for /v2/approve/<id> when the job's owner is logged in here; null otherwise. */
  const clickApproval=(request,p)=>{
    const s=session(request);
    if(!s||p.tenantId!==s.tenant||p.ownerId!==s.owner||p.state!=='AWAITING_APPROVAL'||approveWith(p)==='none')return null;
    const when=t=>new Date(t*1000).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
    const head='<h1>RIAN Commander V2 작업 승인</h1><p>대상 PC: <strong>'+escapeHtml(p.device)+'</strong><br>작업: <strong>'+escapeHtml(p.label)+'</strong></p>'+
      '<ul>'+p.lines.map(l=>'<li>'+escapeHtml(l)+'</li>').join('')+'</ul><p>정확한 매개변수: <code>'+escapeHtml(JSON.stringify(p.params))+'</code><br>승인 요청 만료: '+
      escapeHtml(when(p.approvalExpiresAt))+' (한국시간)</p>';
    if(approveWith(p)==='passkey')return head+'<p>이 작업은 작업마다 패스키로 승인합니다. <a style="color:#9fcaff" href="/v2/permissions">권한 관리센터</a>에서 승인하세요.</p>';
    const hidden=(decision)=>'<input type="hidden" name="job_id" value="'+escapeHtml(p.jobId)+'"><input type="hidden" name="digest" value="'+jobDigest(p,null)+
      '"><input type="hidden" name="ticket" value="'+escapeHtml(formTicket(s,p.jobId))+'"><input type="hidden" name="decision" value="'+decision+'">';
    const grantForm=p.mode==='AUTO'&&p.grantable&&p.clientRef?'<form method="POST" action="/v2/permissions/decide"><fieldset><legend>범위 자동 승인 (Auto)</legend>'+hidden('approve')+
      '<p>같은 PC·같은 작업·같은 매개변수·같은 요청 앱에 한해 아래 기간·횟수 동안 버튼 없이 실행합니다.'+(fresh(s)?'':' 최근 10분 안에 본인 확인을 하지 않았으므로 권한 관리센터에서 패스키로 다시 확인하거나 다시 로그인한 뒤 만들 수 있습니다.')+'</p>'+
      '<label for="grant_minutes">기간(분, 1~60)</label><input id="grant_minutes" name="grant_minutes" type="number" min="1" max="60" value="60">'+
      '<label for="grant_runs">추가 실행 횟수 (1~'+Math.min(GRANT_RUNS,queue.limits.grantMaxRuns)+')</label><input id="grant_runs" name="grant_runs" type="number" min="1" max="'+Math.min(GRANT_RUNS,queue.limits.grantMaxRuns)+'" value="10">'+
      '<button type="submit"'+(fresh(s)?'':' disabled')+'>이번 작업 승인 + 범위 자동 승인</button></fieldset></form>':'';
    return head+'<p>권한 관리센터 로그인 세션('+escapeHtml(when(s.expires_at))+'까지)으로 처리합니다. 로그인만으로는 아무 작업도 승인되지 않으며, 아래 버튼을 눌러야 이 작업 하나가 승인됩니다.</p>'+
      '<form method="POST" action="/v2/permissions/decide">'+hidden('approve')+'<button type="submit">이 작업 승인</button></form>'+
      '<form method="POST" action="/v2/permissions/decide">'+hidden('deny')+'<button type="submit" style="background:#5b6b82">거부</button></form>'+grantForm+
      '<p><a style="color:#9fcaff" href="/v2/permissions">권한 관리센터</a></p>';
  };
  const resultPage=(title,body,status=200)=>html('<main><h1>'+escapeHtml(title)+'</h1><p>'+escapeHtml(body)+'</p><p><a href="/v2/permissions">권한 관리센터로 돌아가기</a></p></main>',status);
  const formBody=async request=>{
    if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded')throw Error('INVALID_BODY');
    const text=await request.text();
    if(text.length>4000)throw Error('BODY_TOO_LARGE');
    return new URLSearchParams(text);
  };
  const authenticationOptions=async credentials=>generateAuthenticationOptions({rpID,userVerification:'required',timeout:CEREMONY_MS,
    allowCredentials:credentials.map(k=>({id:k.id,transports:k.transports}))});
  const expiresIn=c=>Math.max(0,c.expires_at-now());
  const verifyAssertion=async(response,challenge,tenant=null,owner=null)=>{
    const credential=auth.credential(response?.id);
    if(!credential||!isOwner(credential.tenant,credential.owner)||(tenant!==null&&(credential.tenant!==tenant||credential.owner!==owner)))throw Error('PASSKEY_NOT_REGISTERED');
    const verified=await verifyAuthenticationResponse({response,expectedChallenge:challenge,expectedOrigin:publicOrigin,
      expectedRPID:rpID,requireUserVerification:true,credential:{id:credential.id,publicKey:credential.publicKey,
        counter:credential.counter,transports:credential.transports}});
    if(!verified.verified)throw Error('PASSKEY_VERIFICATION_FAILED');
    auth.advanceCounter(credential,verified.authenticationInfo.newCounter);
    return credential;
  };

  async function api(request,path,s){
    const x=await body(request);
    if(path==='/v2/permissions/api/login/options'){
      exact(x,['minutes']);
      if(x.minutes!==undefined&&!SESSION_MINUTES.includes(x.minutes))throw Error('INVALID_SESSION_LENGTH');
      const flow=randomBytes(32).toString('base64url'),options=await authenticationOptions([]);
      const challenge=auth.createChallenge({kind:'login',challenge:options.challenge,flowSha:sha(flow),scopeJson:JSON.stringify({minutes:x.minutes??30})});
      return json({challenge_id:challenge.id,optionsJSON:options,expires_in:expiresIn(challenge)},200,{'set-cookie':flowCookie(flow,300)});
    }
    if(path==='/v2/permissions/api/login/verify'){
      exact(x,['challenge_id','response'],['challenge_id','response']);
      const flow=cookie(request,'__Host-rian_flow');
      if(!flow)return fail('CHALLENGE_NOT_FOUND',403);
      const c=auth.consumeChallenge({id:x.challenge_id,kind:'login',flowSha:sha(flow)});
      const credential=await verifyAssertion(x.response,c.challenge);
      const minutes=c.scope_json?JSON.parse(c.scope_json).minutes:30;
      const created=auth.createSession({tenant:credential.tenant,owner:credential.owner,method:'passkey',minutes});
      return json({ok:true},200,{'set-cookie':sessionCookie(created.token,created.max_age)});
    }
    if(path==='/v2/permissions/api/diag'){
      const report=clientReport(x);
      let tenant=s?.tenant,actorId=s?.owner,limitKey=s?'session|'+s.sha:null;
      if(!s){
        // Without a session only a browser that started a passkey login here may report on that login.
        if(report.phase!=='login')return fail('OWNER_LOGIN_REQUIRED',401);
        const flow=cookie(request,'__Host-rian_flow');
        if(!flow||!auth.loginFlowSeen(sha(flow)))return fail('CHALLENGE_NOT_FOUND',403);
        tenant=owner.tenantId;actorId=owner.ownerId;limitKey='flow|'+sha(flow);
      }
      if(report.jobId&&!centerJob(report.jobId,tenant,actorId))throw Error('JOB_NOT_FOUND');
      if(!diagAllowed(limitKey))return fail('DIAG_RATE_LIMITED',429);
      store.audit(tenant,actorId,report.detail,report.action,now());
      log('RIAN_PASSKEY_CLIENT '+JSON.stringify({action:report.action,detail:report.detail}));
      return json({recorded:true});
    }
    if(!s)return fail('OWNER_LOGIN_REQUIRED',401);
    actor(s);
    if(path==='/v2/permissions/api/logout'){
      exact(x,[]);auth.logout(s);return json({ok:true},200,{'set-cookie':sessionCookie('',0)});
    }
    if(path==='/v2/permissions/api/decide'){
      exact(x,['job_id','decision','digest','grant'],['job_id','decision','digest']);
      if(x.grant!==undefined)exact(x.grant,['minutes','runs'],['minutes','runs']);
      return json(decide(s,{jobId:x.job_id,decision:x.decision,digest:x.digest,grant:x.grant??null}));
    }
    if(path==='/v2/permissions/api/mode'){
      // Narrowing (Always Ask, Deny) any time; Auto only right after the owner proved presence.
      exact(x,['device','mode'],['device','mode']);
      if(!MODES.includes(x.mode))throw Error('INVALID_APPROVAL_MODE');
      if(x.mode==='AUTO'&&!fresh(s))throw Error('STEP_UP_REQUIRED');
      const r=queue.setApprovalMode({actor:actor(s),deviceId:x.device,mode:x.mode});
      log('RIAN_APPROVAL_AUDIT '+JSON.stringify({event:'mode',device:x.device,mode:x.mode}));
      return json(r);
    }
    if(path==='/v2/permissions/api/revoke-all'){
      exact(x,[]);
      return json({revoked:queue.revokeAllGrants({actor:actor(s)}).length});
    }
    if(path==='/v2/permissions/api/logout-all'){
      // Every center session of this owner ends, every standing grant is revoked, and no device stays in Auto
      // (Deny stays Deny). Sessions on other RIAN services end with their own logout or expiry.
      exact(x,[]);
      const a=actor(s),revoked=queue.revokeAllGrants({actor:a}).length;
      for(const d of directory.listOwnDevices(a))if(queue.approvalMode(s.tenant,d.id)!=='DENY')queue.setApprovalMode({actor:a,deviceId:d.id,mode:'ASK'});
      const sessions=auth.logoutAll(s.tenant,s.owner);
      log('RIAN_APPROVAL_AUDIT '+JSON.stringify({event:'logout_all',sessions,revoked}));
      return json({ok:true,sessions,revoked},200,{'set-cookie':sessionCookie('',0)});
    }
    if(path==='/v2/permissions/api/stepup/options'){
      exact(x,[]);
      const keys=passkeys(s);
      if(!keys.length)throw Error('PASSKEY_NOT_REGISTERED');
      const options=await authenticationOptions(keys);
      const c=auth.createChallenge({kind:'step_up',challenge:options.challenge,tenant:s.tenant,owner:s.owner,sessionSha:s.sha});
      return json({challenge_id:c.id,optionsJSON:options,expires_in:expiresIn(c)});
    }
    if(path==='/v2/permissions/api/stepup/verify'){
      exact(x,['challenge_id','response'],['challenge_id','response']);
      const c=auth.consumeChallenge({id:x.challenge_id,kind:'step_up',tenant:s.tenant,owner:s.owner,sessionSha:s.sha});
      await verifyAssertion(x.response,c.challenge,s.tenant,s.owner);
      auth.touchAuth(s);
      return json({fresh_until:now()+STEP_UP_SECONDS});
    }
    if(path==='/v2/permissions/api/register/options'){
      exact(x,[]);
      if(!['password','google'].includes(s.method))return fail('OWNER_RECOVERY_LOGIN_REQUIRED',403);
      const existing=passkeys(s),userID=createHmac('sha256',formSecret).update('passkey-user|'+s.tenant+'|'+s.owner).digest();
      const options=await generateRegistrationOptions({rpName:'RIAN Commander V2',rpID,userName:s.owner,
        userID,attestationType:'none',supportedAlgorithmIDs:[-7,-257],timeout:CEREMONY_MS,
        excludeCredentials:existing.map(k=>({id:k.id,transports:k.transports})),
        authenticatorSelection:{residentKey:'required',userVerification:'required'}});
      const c=auth.createChallenge({kind:'register',challenge:options.challenge,tenant:s.tenant,owner:s.owner,sessionSha:s.sha});
      return json({challenge_id:c.id,optionsJSON:options,expires_in:expiresIn(c)});
    }
    if(path==='/v2/permissions/api/register/verify'){
      exact(x,['challenge_id','response'],['challenge_id','response']);
      if(!['password','google'].includes(s.method))return fail('OWNER_RECOVERY_LOGIN_REQUIRED',403);
      const c=auth.consumeChallenge({id:x.challenge_id,kind:'register',tenant:s.tenant,owner:s.owner,sessionSha:s.sha});
      const verified=await verifyRegistrationResponse({response:x.response,expectedChallenge:c.challenge,
        expectedOrigin:publicOrigin,expectedRPID:rpID,requireUserVerification:true});
      if(!verified.verified||!verified.registrationInfo?.credential)throw Error('PASSKEY_REGISTRATION_FAILED');
      auth.saveCredential({tenant:s.tenant,owner:s.owner,credential:verified.registrationInfo.credential,
        transports:x.response?.response?.transports||verified.registrationInfo.credential.transports||[]});
      return json({registered:true});
    }
    if(path==='/v2/permissions/api/passkey/revoke'){
      exact(x,['id'],['id']);
      if(!['password','google'].includes(s.method))return fail('OWNER_RECOVERY_LOGIN_REQUIRED',403);
      return json(auth.revokeCredential({tenant:s.tenant,owner:s.owner,id:x.id}));
    }
    if(path==='/v2/permissions/api/revoke'){
      exact(x,['grant_id'],['grant_id']);
      // Any standing grant of this owner (revoking only takes rights away).
      const a=actor(s),g=queue.listGrants(a).find(g=>g.grant_id===x.grant_id);
      if(!g)throw Error('GRANT_NOT_FOUND');
      return json(queue.revokeGrant({actor:a,grantId:x.grant_id}));
    }
    if(path==='/v2/permissions/api/exec/revoke'){
      // Ending a session only takes rights away, so the signed-in owner may do it without a passkey.
      exact(x,['session_id'],['session_id']);
      const a=actor(s);
      if(!queue.kinds.names().includes('exec.session')||!queue.listExecSessions(a).some(g=>g.session_id===x.session_id&&devices.includes(g.device)))throw Error('GRANT_NOT_FOUND');
      return json(queue.revokeExecSession({actor:a,sessionId:x.session_id}));
    }
    if(path==='/v2/permissions/api/approve/options'){
      exact(x,['job_id','scope'],['job_id']);
      const keys=passkeys(s);
      if(!keys.length)throw Error('PASSKEY_NOT_REGISTERED');
      const p=storagePreview(x.job_id,s);
      let grant=null;
      if(x.scope!==undefined){
        exact(x.scope,['repeat_inventory'],['repeat_inventory']);
        if(p.kind!=='storage.inventory'||!p.grantable||x.scope.repeat_inventory!==true)throw Error('INVALID_APPROVAL_SCOPE');
        if(p.mode==='ASK')throw Error('GRANT_NEEDS_AUTO_MODE');
        grant={minutes:1440,maxRuns:12};
      }
      const options=await authenticationOptions(keys);
      const c=auth.createChallenge({kind:'approve_job',challenge:options.challenge,tenant:s.tenant,owner:s.owner,
        sessionSha:s.sha,requestId:p.jobId,scopeHash:jobDigest(p,grant),scopeJson:JSON.stringify(grant)});
      return json({challenge_id:c.id,optionsJSON:options,expires_in:expiresIn(c)});
    }
    if(path==='/v2/permissions/api/approve/status'){
      // After a failed, cancelled or timed-out ceremony, or a lost response, the page asks whether the
      // approval was recorded anyway before it shows an error. Read-only, own center jobs only.
      exact(x,['job_id'],['job_id']);
      const row=centerJob(x.job_id,s.tenant,s.owner);
      if(!row)throw Error('JOB_NOT_FOUND');
      const viaPasskey=store.db.prepare("SELECT 1 FROM audit WHERE tenant=? AND actor=? AND object_id=? AND action='LONG_JOB_APPROVED_WITH_PASSKEY' LIMIT 1")
        .get(s.tenant,s.owner,row.id);
      return json({job_id:row.id,state:row.state,
        awaiting:row.state==='AWAITING_APPROVAL'&&(row.approval_expires===null||row.approval_expires>now()),
        approved:row.approved_at!==null,approved_with_passkey:!!viaPasskey,approved_at:row.approved_at});
    }
    if(path==='/v2/permissions/api/approve/verify'){
      exact(x,['challenge_id','response','kind'],['challenge_id','response','kind']);
      if(x.kind!=='approve_job')throw Error('INVALID_APPROVAL_TARGET');
      const c=auth.consumeChallenge({id:x.challenge_id,kind:'approve_job',tenant:s.tenant,owner:s.owner,sessionSha:s.sha});
      await verifyAssertion(x.response,c.challenge,s.tenant,s.owner);
      const p=storagePreview(c.request_id,s),grant=JSON.parse(c.scope_json);
      if(jobDigest(p,grant)!==c.scope_hash)throw Error('JOB_SCOPE_CHANGED');
      const result=queue.approve({approver:{tenantId:s.tenant,ownerId:s.owner},jobId:c.request_id,grant,method:'passkey'});
      store.audit(s.tenant,s.owner,c.request_id,'LONG_JOB_APPROVED_WITH_PASSKEY',now());
      return json(result);
    }
    return fail('NOT_FOUND',404);
  }

  async function handle(request){
    const url=new URL(request.url),path=url.pathname,method=request.method.toUpperCase();
    const googleMinutes=!url.search?30:url.searchParams.size===1&&/^\d{2,3}$/.test(url.searchParams.get('minutes')||'')&&
      SESSION_MINUTES.includes(Number(url.searchParams.get('minutes')))?Number(url.searchParams.get('minutes')):null;
    if(googleOwner&&method==='GET'&&path==='/v2/permissions/google/start'&&googleMinutes!==null&&!url.hash){
      const state=randomBytes(32).toString('base64url'),nonce=randomBytes(32).toString('base64url');
      const verifier=randomBytes(32).toString('base64url');
      const challenge=auth.createChallenge({kind:'google_login',challenge:nonce,flowSha:sha(state),
        scopeJson:JSON.stringify({verifier,minutes:googleMinutes})});
      const fullState=challenge.id+'.'+state;
      const destination=oauth.generateAuthUrl({access_type:'online',scope:['openid','email'],
        response_type:'code',prompt:'select_account',state:fullState,nonce,
        code_challenge:createHash('sha256').update(verifier).digest('base64url'),code_challenge_method:'S256'});
      return new Response(null,{status:303,headers:{location:destination,'cache-control':'no-store',
        'set-cookie':googleCookie(fullState,300),'referrer-policy':'no-referrer'}});
    }
    if(googleOwner&&method==='GET'&&path==='/v2/permissions/google/callback'){
      const received=url.searchParams.get('state'),code=url.searchParams.get('code');
      const clear=googleCookie('',0);
      if(url.searchParams.has('error')||url.searchParams.getAll('state').length!==1||
        url.searchParams.getAll('code').length!==1||url.searchParams.getAll('iss').length!==1||
        url.searchParams.get('iss')!=='https://accounts.google.com'||typeof received!=='string'||
        received!==cookie(request,'__Host-rian_google')||typeof code!=='string'||code.length<8||code.length>4096)
        return html('<main><h1>휴대폰 소유자 확인 실패</h1><p>Google 로그인 결과를 확인할 수 없습니다.</p><a href="/v2/permissions">관리센터로 돌아가기</a></main>',401);
      try{
        const [id,state]=received.split('.');
        if(!UUID.test(id)||!state||state.length!==43)throw Error('INVALID_STATE');
        const challenge=auth.consumeChallenge({id,kind:'google_login',flowSha:sha(state)});
        const {verifier,minutes=30}=JSON.parse(challenge.scope_json);
        const tokenResult=await oauth.getToken({code,codeVerifier:verifier,
          redirect_uri:publicOrigin+'/v2/permissions/google/callback'});
        const idToken=tokenResult.tokens?.id_token;
        if(typeof idToken!=='string')throw Error('ID_TOKEN_MISSING');
        const ticket=await oauth.verifyIdToken({idToken,audience:googleOwner.clientId});
        const claims=ticket.getPayload();
        if(!claims||!['https://accounts.google.com','accounts.google.com'].includes(claims.iss)||
          claims.aud!==googleOwner.clientId||claims.nonce!==challenge.challenge||
          claims.email_verified!==true||claims.email?.toLowerCase()!==googleOwner.email||!claims.sub)
          throw Error('OWNER_IDENTITY_MISMATCH');
        auth.bindGoogleIdentity({tenant:googleOwner.tenantId,owner:googleOwner.ownerId,subject:claims.sub});
        const created=auth.createSession({tenant:googleOwner.tenantId,owner:googleOwner.ownerId,method:'google',minutes});
        const response=new Response(null,{status:303,headers:{location:'/v2/permissions','cache-control':'no-store',
          'referrer-policy':'no-referrer'}});
        response.headers.append('set-cookie',clear);
        response.headers.append('set-cookie',sessionCookie(created.token,created.max_age));
        return response;
      }catch{
        return html('<main><h1>휴대폰 소유자 확인 실패</h1><p>계정 또는 인증 결과가 일치하지 않습니다. 권한은 변경되지 않았습니다.</p><a href="/v2/permissions">관리센터로 돌아가기</a></main>',401);
      }
    }
    // ChatGPT may append this tracking parameter to the fixed browser entry URL.
    // Strip only this exact harmless parameter from a GET landing-page request.
    // OAuth callbacks retain their existing checks; APIs and arbitrary queries stay denied.
    if(method==='GET'&&path==='/v2/permissions'&&!url.hash&&
      url.searchParams.size===1&&url.searchParams.get('utm_source')==='chatgpt.com'){
      return new Response(null,{status:303,headers:{location:'/v2/permissions',
        'cache-control':'no-store','referrer-policy':'no-referrer'}});
    }
    if(url.search||url.hash)return fail('NOT_FOUND',404);
    if(method==='GET'&&path==='/v2/permissions/vendor.js')return new Response(BROWSER,{headers:{'content-type':'text/javascript; charset=utf-8','cache-control':'public, max-age=86400','x-content-type-options':'nosniff'}});
    if(method==='GET'&&path==='/v2/permissions/app.js')return new Response(CLIENT,{headers:{'content-type':'text/javascript; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'}});
    const s=session(request);
    if(method==='GET'&&path==='/v2/permissions'){
      const lengths='<label for="minutes">로그인 유지시간</label><select id="minutes" name="minutes">'+
        SESSION_MINUTES.map(m=>'<option value="'+m+'"'+(m===60?' selected':'')+'>'+(m<60?m+'분':m/60+'시간')+'</option>').join('')+'</select>';
      return html(s?'<main><h1>RIAN Commander '+escapeHtml(label)+' 권한 관리센터</h1><p class="muted">이 스테이지의 소유자 장치 작업을 한곳에서 승인합니다. 일반 작업은 로그인 세션에서 승인·거부 버튼으로 처리하고, 에이전트 유지보수와 SALPION 시험은 작업마다 패스키로 승인합니다. 로그인만으로는 아무 작업도 승인되지 않습니다.</p><div id="notice" role="status"></div><p id="poll" class="muted" aria-live="polite"></p><div id="center"></div></main>':
        '<main><h1>RIAN Commander '+escapeHtml(label)+' 권한 관리센터</h1><section><p>한 번 로그인하면 고른 시간 동안 작업마다 다시 인증하지 않고 승인·거부 버튼으로 처리합니다. 로그인 자체는 아무 작업도 승인하지 않습니다. 최초 소유자 인증 후 패스키를 등록할 수 있습니다.</p>'+
        (googleOwner?'<p><a id="google-login" href="/v2/permissions/google/start">휴대폰 Google 계정으로 소유자 확인</a></p>':'')+
        '<form method="POST" action="/v2/permissions/login"><label for="password">소유자 복구 암호</label><input id="password" name="password" type="password" minlength="16" autocomplete="current-password" required>'+lengths+'<button type="submit">암호로 최초 인증 또는 복구</button></form><p>등록된 패스키가 있다면 아래 버튼을 사용하세요. 유지시간은 위에서 고른 값을 씁니다.</p><button id="passkey-login" type="button">패스키로 로그인</button><p id="notice" role="status"></p></section></main>');
    }
    if(method==='GET'&&path==='/v2/permissions/api/state'){
      if(!s)return fail('OWNER_LOGIN_REQUIRED',401);
      try{return json(summary(s));}catch{return fail('STATE_UNAVAILABLE',500);}
    }
    if(method==='POST'&&path==='/v2/permissions/login'){
      if(!sameOrigin(request))return html('<main><h1>다른 출처의 로그인 요청 차단</h1></main>',403);
      if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded')return fail('INVALID_BODY');
      const form=new URLSearchParams(await request.text()),password=form.get('password')||'',key=rateKey(request);
      const minutes=form.has('minutes')?Number(form.get('minutes')):30;
      if(!SESSION_MINUTES.includes(minutes))return fail('INVALID_SESSION_LENGTH');
      if(!auth.loginAllowed(key))return html('<main><h1>로그인 시도 횟수 초과</h1><p>잠시 뒤 같은 주소에서 다시 시도하세요.</p></main>',429);
      let matches=[];
      if(password.length>=16&&password.length<=256){
        for(const a of approvers){
          const hash=scryptSync(password,Buffer.from(a.salt,'hex'),32),known=Buffer.from(a.hash,'hex');
          if(timingSafeEqual(hash,known))matches.push(a);
        }
      }
      if(matches.length!==1){auth.failedLogin(key);return html('<main><h1>소유자 인증 실패</h1><p role="alert">암호가 일치하지 않습니다. 권한은 변경되지 않았습니다.</p><a href="/v2/permissions">관리센터로 돌아가기</a></main>',401);}
      auth.clearLoginFailure(key);
      const created=auth.createSession({tenant:matches[0].tenantId,owner:matches[0].ownerId,method:'password',minutes});
      return new Response(null,{status:303,headers:{location:'/v2/permissions','cache-control':'no-store','set-cookie':sessionCookie(created.token,created.max_age)}});
    }
    if(method==='POST'&&path==='/v2/permissions/decide'){
      // The approve/deny/grant form of /v2/approve/<id>: live session, this Origin, a ticket bound to the session.
      if(!sameOrigin(request))return resultPage('다른 출처의 승인 요청 차단','아무것도 승인되지 않았습니다.',403);
      if(!s)return resultPage('로그인이 필요합니다','권한 관리센터 세션이 없거나 만료되었습니다. 다시 로그인한 뒤 승인 링크를 여세요. 아무것도 승인되지 않았습니다.',401);
      let form;try{form=await formBody(request);}catch{return resultPage('잘못된 승인 양식','아무것도 승인되지 않았습니다.',400);}
      const jobId=form.get('job_id')||'';
      if(!formTicketOK(s,jobId,form.get('ticket')))return resultPage('승인 양식이 만료되었습니다','승인 링크를 다시 열어 주세요. 아무것도 승인되지 않았습니다.',409);
      const grant=form.has('grant_minutes')||form.has('grant_runs')?{minutes:Number(form.get('grant_minutes')),runs:Number(form.get('grant_runs'))}:null;
      try{
        const r=decide(s,{jobId,decision:form.get('decision'),digest:form.get('digest'),grant});
        return r.state==='APPROVAL_CANCELLED'?resultPage('거부했습니다','이 작업은 실행되지 않습니다.'):
          resultPage('승인 완료','작업이 대기열에 들어갔습니다. PC 에이전트가 가져가 실행합니다.'+(r.grantId?' 같은 범위의 다음 요청은 정한 기간·횟수 동안 버튼 없이 실행되고, 권한 관리센터에서 즉시 철회할 수 있습니다.':''));
      }catch(e){
        const code=/^[A-Z][A-Z0-9_]{2,60}$/.test(String(e?.message))?e.message:'INVALID_REQUEST';
        const text={APPROVAL_NOT_PENDING:'이미 처리되었거나 만료된 승인 요청입니다.',JOB_SCOPE_CHANGED:'승인 화면을 연 뒤 작업 내용이 바뀌었습니다. 승인 링크를 다시 여세요.',
          OWNER_POLICY_DENY:'이 PC는 새 작업 차단(Deny) 모드입니다.',STEP_UP_REQUIRED:'범위 자동 승인은 최근 10분 안에 본인 확인이 필요합니다. 권한 관리센터에서 패스키로 다시 확인하세요.',
          GRANT_NEEDS_AUTO_MODE:'범위 자동 승인은 이 PC가 Auto 모드일 때만 만들 수 있습니다.',PASSKEY_APPROVAL_REQUIRED:'이 작업은 패스키로만 승인합니다.'}[code]||'요청을 처리하지 못했습니다 ('+code+').';
        return resultPage('승인되지 않았습니다',text+' 아무것도 승인되지 않았습니다.',409);
      }
    }
    if(method==='POST'&&path==='/v2/permissions/sso/issue'&&ownerSso?.key){
      // Opens one configured RIAN service with this login: a one-minute assertion for that service only.
      if(!sameOrigin(request))return resultPage('다른 출처의 요청 차단','이동하지 않았습니다.',403);
      if(!s)return resultPage('로그인이 필요합니다','권한 관리센터에 먼저 로그인하세요.',401);
      let form;try{form=await formBody(request);}catch{return resultPage('잘못된 요청','이동하지 않았습니다.',400);}
      const target=ownerSso.audiences[Number(form.get('audience'))];
      if(!/^\d$/.test(form.get('audience')||'')||!target)return resultPage('잘못된 요청','이동하지 않았습니다.',400);
      const assertion=await issueOwnerAssertion({sso:ownerSso,iss:publicOrigin,aud:target.origin,sub:sub(),sessionExpires:s.expires_at,amr:s.method,now:now()});
      store.audit(s.tenant,s.owner,target.origin.slice(0,80),'OWNER_SSO_ISSUED',now());
      return handoffPage({accept:target.accept,label:target.label,assertion});
    }
    if(method==='POST'&&path==='/v2/permissions/sso'&&ownerSso?.trust?.size){
      // Sign-in from another RIAN service. Cross-site by design: the signed, audience-bound, single-use assertion
      // is the proof. The session it opens approves with a click; widening still needs presence here.
      let form;try{form=await formBody(request);}catch{return resultPage('로그인 이동 실패','요청을 읽을 수 없습니다.',400);}
      try{
        const v=await verifyOwnerAssertion({sso:ownerSso,assertion:form.get('assertion'),aud:publicOrigin,now:now(),origin:request.headers.get('origin')});
        if(!auth.useAssertion(v.jti,v.exp+60))throw Error('OWNER_SSO_REPLAYED');
        const created=auth.createSession({tenant:owner.tenantId,owner:owner.ownerId,method:'sso',expiresAt:v.sessionExpires});
        store.audit(owner.tenantId,owner.ownerId,v.iss.slice(0,80),'OWNER_SSO_ACCEPTED',now());
        return new Response(null,{status:303,headers:{location:'/v2/permissions','cache-control':'no-store','set-cookie':sessionCookie(created.token,created.max_age)}});
      }catch{
        return resultPage('로그인 이동 실패','다른 RIAN 서비스의 로그인 확인이 유효하지 않거나 만료되었거나 이미 쓰였습니다. 이 관리센터에서 직접 로그인하세요.',401);
      }
    }
    if(method==='POST'&&path.startsWith('/v2/permissions/api/')){
      if(!sameOrigin(request))return fail('CROSS_ORIGIN_BLOCKED',403);
      try{return await api(request,path,s);}catch(e){
        const code=String(e?.message||'INVALID_REQUEST');
        const publicCode=/^[A-Z][A-Z0-9_]{2,60}$/.test(code)?code:'INVALID_REQUEST';
        return fail(publicCode,['CHALLENGE_NOT_FOUND','PASSKEY_COUNTER_REPLAY','POLICY_SCOPE_CHANGED','JOB_SCOPE_CHANGED','APPROVAL_NOT_PENDING','READ_POLICY_ALREADY_ACTIVE',
          'OWNER_POLICY_DENY','GRANT_NEEDS_AUTO_MODE','GRANT_ALREADY_ACTIVE'].includes(publicCode)?409:
          ['STEP_UP_REQUIRED','PASSKEY_APPROVAL_REQUIRED'].includes(publicCode)?403:400);
      }
    }
    return fail('NOT_FOUND',404);
  }
  handle.clickApproval=clickApproval;
  return handle;
}
