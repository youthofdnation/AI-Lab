/** Fixed owner permission center, isolated to the V2 staging service. */
import {createHash,createHmac,randomBytes,scryptSync,timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
import {OAuth2Client} from 'google-auth-library';
import {OwnerCenterStore} from './owner-center-store.mjs';

const CLIENT=readFileSync(new URL('./owner-center-client.js',import.meta.url));
const BROWSER=readFileSync(new URL('./node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js',import.meta.url));
const JSON_HEADERS={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// WebAuthn recommends 300-600 s when user verification is required. A phone used across devices
// (QR scan, Bluetooth proximity, biometrics) often needs more than SimpleWebAuthn's 60 s default, and
// when the browser gives up first the phone reports a failure. Kept below the 300 s challenge
// lifetime, so a ceremony that finishes in time always meets an unexpired challenge.
const CEREMONY_MS=240000;
const escapeHtml=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const sha=s=>createHash('sha256').update(s).digest('hex');
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{...JSON_HEADERS,...headers}});
const fail=(code,status=400)=>json({error:code},status);
const sessionCookie=(token,maxAge)=>`__Host-rian_owner=${token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${maxAge}`;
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

export function createOwnerCenter({store,queue,directory,approvers,publicOrigin,formSecret,deviceId,extraDevices=[],googleOwner=null,googleClient=null,clock=()=>Date.now(),log=()=>{}}){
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
  // Storage inventory, the RIAN agent's own maintenance (agent.*) and owner-approved remote execution
  // (exec.*, file.*) on the center's devices only.
  const centerKind=kind=>kind==='storage.inventory'||kind.startsWith('agent.')||kind.startsWith('exec.')||kind.startsWith('file.');
  const CENTER_KINDS="(kind='storage.inventory' OR kind LIKE 'agent.%' OR kind LIKE 'exec.%' OR kind LIKE 'file.%')";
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
  const summary=s=>{
    const a=actor(s);
    const pendingJobs=store.db.prepare(`SELECT id FROM long_jobs WHERE tenant=? AND owner=? AND device IN ${IN} AND ${CENTER_KINDS} AND state='AWAITING_APPROVAL' ORDER BY created DESC LIMIT 50`)
      .all(s.tenant,s.owner,...devices).map(x=>queue.approvalPreview(x.id)).filter(p=>p.state==='AWAITING_APPROVAL');
    const audit=store.db.prepare('SELECT object_id,action,ts FROM audit WHERE tenant=? AND actor=? ORDER BY id DESC LIMIT 80').all(s.tenant,s.owner);
    const jobs=store.db.prepare(`SELECT id AS job_id,device,kind,state,created AS created_at,finished AS finished_at,outcome FROM long_jobs WHERE tenant=? AND owner=? AND device IN ${IN} AND ${CENTER_KINDS} ORDER BY created DESC LIMIT 30`).all(s.tenant,s.owner,...devices);
    // What the owner can read back after a phone attempt: browser-reported ceremony outcomes and recorded approvals.
    const passkeyLog=store.db.prepare("SELECT object_id,action,ts FROM audit WHERE tenant=? AND actor=? AND (substr(action,1,15)='PASSKEY_CLIENT_' OR action IN ('LONG_JOB_APPROVED_WITH_PASSKEY','OWNER_CENTER_LOGIN_PASSKEY','PASSKEY_REGISTERED','PASSKEY_REVOKED')) ORDER BY id DESC LIMIT 12")
      .all(s.tenant,s.owner).map(r=>({action:r.action,at:r.ts,
        detail:r.action.startsWith('PASSKEY_CLIENT_')?r.object_id:r.action==='LONG_JOB_APPROVED_WITH_PASSKEY'?'job='+r.object_id.slice(0,8):''}));
    return {owner:s.owner,tenant:s.tenant,device:deviceId,devices,session_expires_at:s.expires_at,auth_method:s.method,
      passkeys:passkeys(s).map(k=>({id:k.id,id_suffix:k.id.slice(-8),created_at:k.created})),
      grants:queue.listGrants(a).filter(g=>devices.includes(g.device)&&g.kind==='storage.inventory'),
      exec_sessions:queue.kinds.names().includes('exec.session')?queue.listExecSessions(a).filter(x=>devices.includes(x.device)):[],
      pending_jobs:pendingJobs.map(p=>({job_id:p.jobId,device:p.device,kind:p.kind,label:p.label,lines:[...currentLines(a,p),...p.lines],
        params:p.params,state:p.state,grantable:p.grantable,expires_at:p.approvalExpiresAt})),
      jobs,audit,passkey_log:passkeyLog};
  };
  const jobDigest=(p,grant)=>{
    const row=store.db.prepare('SELECT spec_sha,client_ref FROM long_jobs WHERE id=?').get(p.jobId);
    if(!row)throw Error('JOB_NOT_FOUND');
    return sha(JSON.stringify({id:p.jobId,tenant:p.tenantId,owner:p.ownerId,device:p.device,
      kind:p.kind,params:p.params,state:p.state,expires:p.approvalExpiresAt,grantable:p.grantable,
      spec_sha:row.spec_sha,client_ref:row.client_ref,grant:grant??null}));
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
      exact(x,[]);
      const flow=randomBytes(32).toString('base64url'),options=await authenticationOptions([]);
      const challenge=auth.createChallenge({kind:'login',challenge:options.challenge,flowSha:sha(flow)});
      return json({challenge_id:challenge.id,optionsJSON:options,expires_in:expiresIn(challenge)},200,{'set-cookie':flowCookie(flow,300)});
    }
    if(path==='/v2/permissions/api/login/verify'){
      exact(x,['challenge_id','response'],['challenge_id','response']);
      const flow=cookie(request,'__Host-rian_flow');
      if(!flow)return fail('CHALLENGE_NOT_FOUND',403);
      const c=auth.consumeChallenge({id:x.challenge_id,kind:'login',flowSha:sha(flow)});
      const credential=await verifyAssertion(x.response,c.challenge);
      const created=auth.createSession({tenant:credential.tenant,owner:credential.owner,method:'passkey'});
      return json({ok:true},200,{'set-cookie':sessionCookie(created.token,1800)});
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
      const a=actor(s),g=queue.listGrants(a).find(g=>g.grant_id===x.grant_id&&devices.includes(g.device)&&g.kind==='storage.inventory');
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

  return async function handle(request){
    const url=new URL(request.url),path=url.pathname,method=request.method.toUpperCase();
    if(googleOwner&&method==='GET'&&path==='/v2/permissions/google/start'&&!url.search){
      const state=randomBytes(32).toString('base64url'),nonce=randomBytes(32).toString('base64url');
      const verifier=randomBytes(32).toString('base64url');
      const challenge=auth.createChallenge({kind:'google_login',challenge:nonce,flowSha:sha(state),
        scopeJson:JSON.stringify({verifier})});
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
        const {verifier}=JSON.parse(challenge.scope_json);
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
        const created=auth.createSession({tenant:googleOwner.tenantId,owner:googleOwner.ownerId,method:'google'});
        const response=new Response(null,{status:303,headers:{location:'/v2/permissions','cache-control':'no-store',
          'referrer-policy':'no-referrer'}});
        response.headers.append('set-cookie',clear);
        response.headers.append('set-cookie',sessionCookie(created.token,1800));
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
      return html(s?'<main><h1>RIAN Commander Mac 권한 관리센터</h1><p class="muted">지정된 장치의 저장장치 메타데이터 조회와 RIAN 에이전트 유지보수(고정 커밋·SHA-256 업데이트, 매회 패스키 1회 승인)만 승인합니다. 파일 전송 또는 다른 작업의 권한은 변경하지 않습니다.</p><div id="notice" role="status"></div><p id="poll" class="muted" aria-live="polite"></p><div id="center"></div></main>':
        '<main><h1>RIAN Commander Mac 권한 관리센터</h1><section><p>최초 소유자 인증 후 패스키를 등록할 수 있습니다. 이후 Windows Hello, Touch ID 또는 호환 모바일 인증으로 로그인하고 승인합니다.</p>'+
        (googleOwner?'<p><a href="/v2/permissions/google/start">휴대폰 Google 계정으로 소유자 확인</a></p>':'')+
        '<form method="POST" action="/v2/permissions/login"><label for="password">소유자 복구 암호</label><input id="password" name="password" type="password" minlength="16" autocomplete="current-password" required><button type="submit">암호로 최초 인증 또는 복구</button></form><p>등록된 패스키가 있다면 아래 버튼을 사용하세요.</p><button id="passkey-login" type="button">패스키로 로그인</button><p id="notice" role="status"></p></section></main>');
    }
    if(method==='GET'&&path==='/v2/permissions/api/state'){
      if(!s)return fail('OWNER_LOGIN_REQUIRED',401);
      try{return json(summary(s));}catch{return fail('STATE_UNAVAILABLE',500);}
    }
    if(method==='POST'&&path==='/v2/permissions/login'){
      if(!sameOrigin(request))return html('<main><h1>다른 출처의 로그인 요청 차단</h1></main>',403);
      if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded')return fail('INVALID_BODY');
      const form=new URLSearchParams(await request.text()),password=form.get('password')||'',key=rateKey(request);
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
      const created=auth.createSession({tenant:matches[0].tenantId,owner:matches[0].ownerId,method:'password'});
      return new Response(null,{status:303,headers:{location:'/v2/permissions','cache-control':'no-store','set-cookie':sessionCookie(created.token,1800)}});
    }
    if(method==='POST'&&path.startsWith('/v2/permissions/api/')){
      if(!sameOrigin(request))return fail('CROSS_ORIGIN_BLOCKED',403);
      try{return await api(request,path,s);}catch(e){
        const code=String(e?.message||'INVALID_REQUEST');
        const publicCode=/^[A-Z][A-Z0-9_]{2,60}$/.test(code)?code:'INVALID_REQUEST';
        return fail(publicCode,['CHALLENGE_NOT_FOUND','PASSKEY_COUNTER_REPLAY','POLICY_SCOPE_CHANGED','JOB_SCOPE_CHANGED','APPROVAL_NOT_PENDING','READ_POLICY_ALREADY_ACTIVE'].includes(publicCode)?409:400);
      }
    }
    return fail('NOT_FOUND',404);
  };
}
