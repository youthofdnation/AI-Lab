/** Fixed owner permission center, isolated to the V2 staging service. */
import {createHash,createHmac,randomBytes,scryptSync,timingSafeEqual} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {generateRegistrationOptions,verifyRegistrationResponse,generateAuthenticationOptions,verifyAuthenticationResponse} from '@simplewebauthn/server';
import {OAuth2Client} from 'google-auth-library';
import QRCode from 'qrcode';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {DirectOwnerOAuth} from './direct-owner-oauth.mjs';
import {memoryFlowCookie} from './project-memory-oauth.mjs';
import {planReadPolicy} from './read-policy-scope.mjs';
import {validateScopedGrantScope,scopedGrantDigest} from './remote-exec-scope.mjs';

const CLIENT=Buffer.concat(['owner-device.js','owner-center-client.js'].map(file=>readFileSync(new URL(file,import.meta.url))));
const BROWSER=readFileSync(new URL('./node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js',import.meta.url));
const JSON_HEADERS={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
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
// Both cookie-based UIs must check the same RP, origin, user verification and counter.
export function ownerAssertions(auth,publicOrigin){
  const rpID=new URL(publicOrigin).hostname;
  const authenticationOptions=async credentials=>generateAuthenticationOptions({rpID,userVerification:'required',
    allowCredentials:credentials.map(k=>({id:k.id,transports:k.transports}))});
  const verifyAssertion=async(response,challenge,tenant=null,owner=null)=>{
    const credential=auth.credential(response?.id);
    if(!credential||(tenant!==null&&(credential.tenant!==tenant||credential.owner!==owner)))throw Error('PASSKEY_NOT_REGISTERED');
    const verified=await verifyAuthenticationResponse({response,expectedChallenge:challenge,expectedOrigin:publicOrigin,
      expectedRPID:rpID,requireUserVerification:true,credential:{id:credential.id,publicKey:credential.publicKey,
        counter:credential.counter,transports:credential.transports}});
    if(!verified.verified)throw Error('PASSKEY_VERIFICATION_FAILED');
    auth.advanceCounter(credential,verified.authenticationInfo.newCounter);
    return credential;
  };
  return {authenticationOptions,verifyAssertion};
}

const authStyle=`
  .auth{padding:16px 18px;margin:16px 0;background:#12243c;border:1px solid #345071;border-radius:14px}
  .auth strong{display:flex;align-items:center;gap:9px;color:#a2ddff;font-size:15px}
  .auth strong svg{width:21px;height:21px;flex:none}
  .auth select{max-width:100%;color:#eaf3ff;background:#0b182b;border:1px solid #506788;min-height:44px}
  .auth label{display:flex;align-items:center;flex-wrap:wrap;gap:10px 16px}
  .auth p{font-size:15px;margin:8px 0 0;word-break:keep-all;overflow-wrap:anywhere}
  .auth details{margin-top:10px;font-size:14px}
  summary{cursor:pointer;padding:8px 0}
  a{color:#91cdff}
  button{min-height:44px;font-weight:600;background:#205fd1}
  button:focus-visible,select:focus-visible,summary:focus-visible{outline:3px solid #9eeccb;outline-offset:3px}
  .owner-login{max-width:510px;margin:6vh auto}
  .owner-login h1{font-size:1.6rem;margin-bottom:10px}
  .owner-login #passkey-login{width:100%;margin:0;font-size:17px;min-height:50px}
  .owner-login #notice:empty{display:none}
  .owner-login #lab-recovery{margin-top:16px;color:#bdcbe1}
  .owner-login #lab-recovery input{display:block;margin-bottom:12px}
  main{overflow-wrap:anywhere}input[type=file]{max-width:100%}pre{white-space:pre-wrap}
  @media(max-width:540px){
    main,.owner-login{margin:0 auto;padding:20px 14px}h1{font-size:1.5rem}h2{font-size:1.18rem}
    section,article,.auth{padding:14px}.grid{grid-template-columns:minmax(0,1fr)}
    .auth select{width:100%}button{max-width:100%}button[data-action=approve-memory]{width:100%;margin:10px 0 0}
  }
`;
function html(content,status=200){
  return new Response('<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'+
    '<title>RIAN Commander 권한 관리</title><style>body{margin:0;background:#0b1423;color:#edf3ff;font:16px system-ui}main{max-width:1000px;margin:3vh auto;padding:24px}section,article{background:#172840;border:1px solid #344b67;border-radius:12px;padding:18px;margin:14px 0}h1,h2,h3{margin-top:0}p,li,small{color:#c4d0e3;line-height:1.5}button,input,select{font:inherit;padding:9px;border-radius:7px}button{background:#367afa;color:white;border:0;cursor:pointer;margin:4px}button:disabled{opacity:.6}input[type=password],input[type=text]{width:min(100%,430px);box-sizing:border-box}label{display:block;margin:8px 0}label.inline{display:inline-block;margin-right:12px}code{overflow-wrap:anywhere}#notice:not(:empty){position:sticky;top:.5rem;z-index:1;background:#172840;border:1px solid currentColor;border-radius:7px;padding:12px}#passkey-receipt{border-left:3px solid #8fe6b0;padding:8px 12px}#passkey-receipt:empty{display:none}[role=alert]{color:#ffbd83}[role=status]{color:#8fe6b0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px}.muted{color:#9ab0cb}'+authStyle+'</style>'+content+
    '<script src="/v2/permissions/vendor.js" defer></script><script src="/v2/permissions/app.js" defer></script></html>',
    {status,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff',
      'referrer-policy':'no-referrer','content-security-policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
}

export function createOwnerCenter({store,queue,directory,approvers,publicOrigin,formSecret,googleOwner=null,googleClient=null,transferIntents=null,directIssuer=null,memory=null,memoryOAuth=null,agentRoomsEnabled=false,clock=()=>Date.now()}){
  const rpID=new URL(publicOrigin).hostname;
  if(!/^https:\/\//.test(publicOrigin)&&!/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(publicOrigin))throw Error('HTTPS_ORIGIN_REQUIRED');
  if(typeof formSecret!=='string'||Buffer.byteLength(formSecret)<48)throw Error('INVALID_FORM_SECRET');
  if(!Array.isArray(approvers)||approvers.length<1||approvers.length>32)throw Error('INVALID_APPROVERS');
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
  const session=request=>auth.session(cookie(request,'__Host-rian_owner'));
  const actor=s=>directory.ownerFromVerifiedSession(s.tenant,s.owner);
  const directOAuth=directIssuer?new DirectOwnerOAuth(store,directIssuer,clock):null;
  const transferCookie=(value,ttl)=>'__Host-rian_transfer='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+ttl;
  const transferFlow=request=>cookie(request,'__Host-rian_transfer');
  const phonePage='/v2/permissions/phone';
  const phoneEnroll=phonePage+'/enroll';
  const phoneCodeForm='<form id="phone-code-form"><label for="pair-code">내 PC에 표시된 연결 코드</label><input id="pair-code" required maxlength="11" autocapitalize="characters" spellcheck="false" autocomplete="off"><button>요청 확인</button></form>'+
    '<div id="phone-review" hidden><p id="phone-details"></p><p>이 앱은 전송 경로와 상태를 조회하고 전송을 요청하거나 취소할 수 있습니다. 직접 시작한 연결인지 확인하세요.</p><button id="phone-approve">이 PC의 전송 연결 승인</button></div>';
  const passkeys=s=>auth.credentials(s.tenant,s.owner);
  // This selector only helps a returning phone find eligible credentials. It
  // cannot open a session. WebAuthn verification is required on every login.
  const hintName='__Host-rian_passkey_hint',hintAge=30*86400;
  const hintMac=(tenant,owner,payload)=>createHmac('sha256',formSecret)
    .update(JSON.stringify(['phone-key-selector',publicOrigin,tenant,owner,payload])).digest('base64url');
  const remember=(response,tenant,owner)=>{
    if(directOAuth){
      const payload=(now()+hintAge)+'.'+randomBytes(16).toString('base64url');
      response.headers.append('set-cookie',hintName+'='+payload+'.'+hintMac(tenant,owner,payload)+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+hintAge);
    }
    return response;
  };
  const remembered=request=>{
    const match=/^(\d{10})\.([\w-]{22})\.([\w-]{43})$/.exec(cookie(request,hintName)||'');
    if(!directOAuth||!match||Number(match[1])<=now()||Number(match[1])>now()+hintAge)return null;
    const owner=approvers.find(a=>timingSafeEqual(Buffer.from(match[3]),Buffer.from(hintMac(a.tenantId,a.ownerId,match[1]+'.'+match[2]))));
    return owner?{tenant:owner.tenantId,owner:owner.ownerId}:null;
  };
  const summary=s=>{
    const a=actor(s),requests=queue.listReadPolicyRequests(a,50);
    const pendingJobs=store.db.prepare("SELECT id FROM long_jobs WHERE tenant=? AND owner=? AND state IN ('AWAITING_APPROVAL','APPROVAL_EXPIRED') ORDER BY created DESC LIMIT 50")
      .all(s.tenant,s.owner).map(x=>queue.approvalPreview(x.id)).filter(p=>p.state==='AWAITING_APPROVAL'||p.renewable);
    const audit=store.db.prepare('SELECT object_id,action,ts FROM audit WHERE tenant=? AND actor=? ORDER BY id DESC LIMIT 80')
      .all(s.tenant,s.owner);
    return {owner:s.owner,tenant:s.tenant,session_expires_at:s.expires_at,auth_method:s.method,
      ...(memory?{memory_projects:memory.summary(a)}:{}),
      passkeys:passkeys(s).map(k=>({id:k.id,id_suffix:k.id.slice(-8),created_at:k.created})),
      requests:requests.map(p=>({request_id:p.request_id,device:p.device,account:p.account,account_type:p.account_type,
        client_ref_suffix:p.client_ref.slice(-8),
        features:p.features,duration:p.duration,max_days:p.max_days,max_messages:p.max_messages,state:p.state,
        renewable:p.renewable,renewable_until_at:p.renewable_until_at,replace_policy_id:p.replace_policy_id,grant:p.grant})),
      grants:queue.listGrants(a),
      scoped_grant_requests:queue.listScopedGrantRequests(a,30).filter(r=>r.state==='PENDING'||r.renewable),
      pending_jobs:pendingJobs.map(p=>({job_id:p.jobId,device:p.device,kind:p.kind,
        label:p.label,lines:p.lines,params:p.params,state:p.state,renewable:p.renewable})),
      jobs:queue.list({actor:a,limit:30}).map(j=>({job_id:j.job_id,device:j.device,kind:j.kind,label:j.label,state:j.state,
        created_at:j.created_at,started_at:j.started_at,finished_at:j.finished_at,outcome:j.outcome,exit_code:j.exit_code})),
      transfers:transferIntents?transferIntents.list(a):[],audit};
  };
  const scopeFor=(p,input)=>{
    exact(input,['features','duration','maxSyncDays','maxSyncMessages'],['features','duration','maxSyncDays','maxSyncMessages']);
    const plan=planReadPolicy({account:p.account,accountType:p.account_type,...input});
    if(plan.features.some(x=>!p.features.includes(x))||plan.maxSyncDays>p.max_days||plan.maxSyncMessages>p.max_messages)
      throw Error('POLICY_SCOPE_EXPANDED');
    return {features:plan.features,duration:plan.duration,maxSyncDays:plan.maxSyncDays,maxSyncMessages:plan.maxSyncMessages};
  };
  const policyDigest=(p,scope)=>sha(JSON.stringify({id:p.request_id,tenant:p.tenant,owner:p.owner,
    device:p.device,client_ref:p.client_ref,account:p.account,account_type:p.account_type,
    requested:p.features,duration:p.duration,max_days:p.max_days,max_messages:p.max_messages,
    replace_policy_id:p.replace_policy_id,scope}));
  const jobDigest=(p,grant)=>sha(JSON.stringify({id:p.jobId,tenant:p.tenantId,owner:p.ownerId,device:p.device,
    kind:p.kind,params:p.params,state:p.state,renewable:p.renewable,grant}));
  const transferDigest=p=>sha(JSON.stringify({id:p.request_id,tenant:p.tenant,owner:p.owner,
    client_ref:p.client_ref,src:p.source_device,dst:p.target_device,path:p.source_path,
    name:p.name,size:p.size_bytes,sha:p.sha256,expires:p.expires_at,state:p.state,
    project:p.project,version:p.version,model_name:p.model_name,entry_count:p.entry_count,max_job_seconds:p.max_job_seconds,transport:p.transport,source_root:p.source_root_id,target_root:p.target_root_id,
    source_cert:p.source_cert_sha256,target_endpoint:p.target_endpoint,model_scope:p.model_scope}));
  const transferBatchPreview=(s,ids)=>{
    if(!transferIntents)throw Error('TRANSFER_NOT_CONFIGURED');
    if(!Array.isArray(ids)||ids.length<2||ids.length>10||ids.some(id=>typeof id!=='string'||!UUID.test(id))||new Set(ids).size!==ids.length)
      throw Error('INVALID_TRANSFER_BATCH');
    const previews=[...ids].sort().map(id=>transferIntents.preview(actor(s),id));
    const first=previews[0];
    if(previews.some(p=>p.transport==='DIRECT'||p.state!=='AWAITING_APPROVAL'||p.tenant!==s.tenant||p.owner!==s.owner||
       p.source_device!==first.source_device||p.target_device!==first.target_device||p.client_ref!==first.client_ref))
      throw Error('TRANSFER_BATCH_SCOPE_MISMATCH');
    if(new Set(previews.map(p=>p.name.toLowerCase())).size!==previews.length)throw Error('DUPLICATE_DESTINATION_NAME');
    return {previews,digest:sha(JSON.stringify(previews.map(transferDigest)))};
  };
  const {authenticationOptions,verifyAssertion}=ownerAssertions(auth,publicOrigin);

  async function api(request,path,s){
    const x=await body(request);
    // Browser-only diagnostics. No challenge, key, raw exception or account identifier.
    // These are untrusted UI observations, never proof of authentication.
    if(memory&&path.startsWith('/v2/permissions/api/passkey-event/')){
      exact(x,[]);
      if(!/^\/v2\/permissions\/api\/passkey-event\/(login|approve|register)\/(phone|desktop|desktop-hybrid)\/(options_failed|busy|not_allowed|interrupted|security|browser_error|signed|verify_failed|no_session|resumed|already_registered)$/.test(path))
        return fail('INVALID_EVENT');
      return new Response(null,{status:204,headers:{'cache-control':'no-store'}});
    }
    if(memory&&path==='/v2/permissions/api/session'){
      exact(x,[]);
      return json({active:!!s});
    }
    if(path==='/v2/permissions/api/login/options'){
      const scoped=directOAuth&&x.current_owner===true;
      exact(x,scoped?['current_owner']:[]);
      if(scoped&&!s)return fail('OWNER_LOGIN_REQUIRED',401);
      const flow=randomBytes(32).toString('base64url');
      const selector=scoped?s:remembered(request);
      const keys=selector?passkeys(selector):[];
      const options=keys.length?await generateAuthenticationOptions({rpID,userVerification:'required',
        allowCredentials:keys.map(k=>({id:k.id}))}):await authenticationOptions([]);
      if(scoped&&!options.allowCredentials?.length)return fail('PASSKEY_NOT_REGISTERED',404);
      const binding=scoped?{tenant:s.tenant,owner:s.owner,sessionSha:s.sha}:{};
      const scopeJson=!scoped&&keys.length?JSON.stringify(selector):null;
      const challenge=auth.createChallenge({kind:'login',challenge:options.challenge,flowSha:sha(flow),scopeJson,...binding});
      return json({challenge_id:challenge.id,optionsJSON:options},200,{'set-cookie':flowCookie(flow,300)});
    }
    if(path==='/v2/permissions/api/login/verify'){
      const scoped=directOAuth&&x.current_owner===true;
      exact(x,scoped?['challenge_id','response','current_owner']:['challenge_id','response'],['challenge_id','response']);
      if(scoped&&!s)return fail('OWNER_LOGIN_REQUIRED',401);
      const flow=cookie(request,'__Host-rian_flow');
      if(!flow)return fail('CHALLENGE_NOT_FOUND',403);
      const binding=scoped?{tenant:s.tenant,owner:s.owner,sessionSha:s.sha}:{};
      const c=auth.consumeChallenge({id:x.challenge_id,kind:'login',flowSha:sha(flow),...binding});
      const selected=c.scope_json?JSON.parse(c.scope_json):c;
      const credential=await verifyAssertion(x.response,c.challenge,selected.tenant,selected.owner);
      if(scoped)return json({verified:true});
      const created=auth.createSession({tenant:credential.tenant,owner:credential.owner,method:'passkey'});
      return remember(json({ok:true},200,{'set-cookie':sessionCookie(created.token,1800)}),credential.tenant,credential.owner);
    }
    if(!s)return fail('OWNER_LOGIN_REQUIRED',401);
    if(directOAuth&&path==='/v2/permissions/api/register/status'){
      exact(x,['id'],['id']);
      const key=auth.credential(x.id);
      return json({registered:!!key&&key.tenant===s.tenant&&key.owner===s.owner});
    }
    if(directOAuth&&path==='/v2/permissions/api/transfer/confirm'&&transferIntents?.approveReviewed){
      exact(x,['id','sha256'],['id','sha256']);
      return json(transferIntents.approveReviewed(actor(s),x.id,x.sha256));
    }
    if(path==='/v2/permissions/api/logout'){
      exact(x,[]);auth.logout(s);
      const response=json({ok:true},200,{'set-cookie':sessionCookie('',0)});
      if(directOAuth)response.headers.append('set-cookie',hintName+'=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');
      return response;
    }
    if(path==='/v2/permissions/api/register/options'){
      exact(x,[]);
      if(!['password','google'].includes(s.method))return fail('OWNER_RECOVERY_LOGIN_REQUIRED',403);
      const existing=passkeys(s),userID=createHmac('sha256',formSecret).update('passkey-user|'+s.tenant+'|'+s.owner).digest();
      const options=await generateRegistrationOptions({rpName:'RIAN Commander V2',rpID,userName:s.owner,
        userID,attestationType:'none',supportedAlgorithmIDs:[-7,-257],
        excludeCredentials:existing.map(k=>({id:k.id,transports:k.transports})),
        authenticatorSelection:{residentKey:'required',userVerification:'required'}});
      const c=auth.createChallenge({kind:'register',challenge:options.challenge,tenant:s.tenant,owner:s.owner,sessionSha:s.sha});
      return json({challenge_id:c.id,optionsJSON:options});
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
    if(path==='/v2/permissions/api/change'){
      exact(x,['grant_id','scope'],['grant_id','scope']);
      const p=queue.prepareReadPolicyChange({actor:actor(s),grantId:x.grant_id,scope:x.scope});
      return json({request_id:p.request_id,state:p.state});
    }
    if(memoryOAuth&&path==='/v2/permissions/api/memory/consent'){
      exact(x,['id'],['id']);
      const redirect=memoryOAuth.consent(cookie(request,memoryOAuth.bindingName),s,x.id);
      return json({redirect},200,{'set-cookie':memoryFlowCookie('')});
    }
    if(memory&&path==='/v2/permissions/api/memory/revoke'){
      exact(x,['memory_id'],['memory_id']);
      return json(memory.setGrant(actor(s),x.memory_id,null));
    }
    if(path==='/v2/permissions/api/revoke'){
      exact(x,['grant_id'],['grant_id']);
      return json(queue.revokeGrant({actor:actor(s),grantId:x.grant_id}));
    }
    if(path==='/v2/permissions/api/job/cancel'){
      exact(x,['job_id'],['job_id']);
      return json(queue.cancel({actor:actor(s),jobId:x.job_id}));
    }
    if(path==='/v2/permissions/api/transfer/cancel'){
      exact(x,['request_id'],['request_id']);
      if(!transferIntents)throw Error('TRANSFER_NOT_CONFIGURED');
      return json(transferIntents.cancel(actor(s),x.request_id));
    }
    if(path==='/v2/permissions/api/approve/options'){
      const targets=['request_id','scoped_grant_request_id','job_id','transfer_id','transfer_ids'];
      if(memory)targets.push('memory_id','import_session');
      exact(x,[...targets,'scope']);
      if(targets.filter(k=>x[k]).length!==1)throw Error('INVALID_APPROVAL_TARGET');
      const keys=passkeys(s);
      if(!keys.length)throw Error('PASSKEY_NOT_REGISTERED');
      let kind,requestId,scopeHash,scopeJson=null;
      if(memory&&Object.hasOwn(x,'memory_id')){
        exact(x,['memory_id'],['memory_id']);
        kind='approve_memory';
        requestId=x.memory_id;
        scopeHash=memory.approvalHash(actor(s),requestId);
      }else if(memory&&Object.hasOwn(x,'import_session')){
        exact(x,['import_session'],['import_session']);
        kind='import_memory';
        scopeHash=memory.importScope(actor(s),x.import_session);
        requestId=x.import_session.session_id;
      }else if(x.transfer_ids){
        const batch=transferBatchPreview(s,x.transfer_ids);
        kind='approve_transfer_batch';requestId=batch.previews[0].request_id;scopeHash=batch.digest;
        scopeJson=JSON.stringify(batch.previews.map(p=>p.request_id));
      }else if(x.transfer_id){
        if(!transferIntents)throw Error('TRANSFER_NOT_CONFIGURED');
        const p=transferIntents.preview(actor(s),x.transfer_id);
        if(p.state!=='AWAITING_APPROVAL')throw Error('APPROVAL_NOT_PENDING');
        kind=p.transport==='DIRECT'?'approve_direct':'approve_transfer';requestId=p.request_id;scopeHash=transferDigest(p);
      }else if(x.scoped_grant_request_id){
        const p=queue.scopedGrantPreview(x.scoped_grant_request_id);
        if(p.tenant!==s.tenant||p.owner!==s.owner||!(p.state==='PENDING'||p.renewable))throw Error('APPROVAL_NOT_PENDING');
        const chosen=x.scope?validateScopedGrantScope(x.scope,{allowLoopbackOrigins:queue.kinds.allowLoopbackOrigins}):{
          allowedKinds:p.allowed_kinds,allowedPaths:p.allowed_paths,allowedOrigins:p.allowed_origins,
          allowSubmit:p.allow_submit,allowUpload:p.allow_upload,ttlMinutes:p.ttl_minutes,maxRuns:p.max_runs,label:p.label
        };
        if(chosen.allowedKinds.some(k=>!p.allowed_kinds.includes(k))||
          chosen.allowedPaths.some(fp=>!p.allowed_paths.includes(fp))||
          chosen.allowedOrigins.some(o=>!p.allowed_origins.includes(o))||
          (chosen.allowSubmit&&!p.allow_submit)||
          (chosen.allowUpload&&!p.allow_upload)||
          chosen.ttlMinutes>p.ttl_minutes||chosen.maxRuns>p.max_runs)throw Error('SCOPED_GRANT_WIDENED');
        kind='approve_scoped_grant';requestId=p.request_id;scopeHash=scopedGrantDigest(p,chosen);scopeJson=JSON.stringify(chosen);
      }else if(x.request_id){
        const p=queue.readPolicyPreview(x.request_id);
        if(p.tenant!==s.tenant||p.owner!==s.owner||!(p.state==='PENDING'||p.renewable))throw Error('APPROVAL_NOT_PENDING');
        const chosen=scopeFor(p,x.scope);
        kind='approve_policy';requestId=p.request_id;scopeHash=policyDigest(p,chosen);scopeJson=JSON.stringify(chosen);
      }else{
        const p=queue.approvalPreview(x.job_id);
        if(p.tenantId!==s.tenant||p.ownerId!==s.owner||!(p.state==='AWAITING_APPROVAL'||p.renewable))
          throw Error('APPROVAL_NOT_PENDING');
        let grant;
        if(x.scope!==undefined){
          exact(x.scope,['repeat_inventory'],['repeat_inventory']);
          if(p.kind!=='storage.inventory'||x.scope.repeat_inventory!==true)throw Error('INVALID_APPROVAL_SCOPE');
          grant={minutes:1440,maxRuns:12};
          scopeJson=JSON.stringify(grant);
        }
        kind='approve_job';requestId=p.jobId;scopeHash=jobDigest(p,grant);
      }
      const options=await authenticationOptions(keys);
      const c=auth.createChallenge({kind,challenge:options.challenge,tenant:s.tenant,owner:s.owner,
        sessionSha:s.sha,requestId,scopeHash,scopeJson});
      return json({challenge_id:c.id,kind,optionsJSON:options});
    }
    if(path==='/v2/permissions/api/approve/verify'){
      const keys=['challenge_id','response','kind'];
      if(memory&&x.kind==='import_memory')keys.push('import_session');
      exact(x,keys,keys);
      const kinds=['approve_policy','approve_scoped_grant','approve_job','approve_transfer','approve_direct','approve_transfer_batch'];
      if(memory)kinds.push('approve_memory','import_memory');
      if(!kinds.includes(x.kind))throw Error('INVALID_APPROVAL_TARGET');
      const c=auth.consumeChallenge({id:x.challenge_id,kind:x.kind,tenant:s.tenant,owner:s.owner,sessionSha:s.sha});
      await verifyAssertion(x.response,c.challenge,s.tenant,s.owner);
      if(c.kind==='approve_memory')return json(memory.setGrant(actor(s),c.request_id,c.scope_hash));
      if(c.kind==='import_memory')return json(memory.importSession(actor(s),x.import_session,c.scope_hash));
      if(c.kind==='approve_transfer_batch'){
        let batch;
        try{batch=transferBatchPreview(s,JSON.parse(c.scope_json));}catch{throw Error('TRANSFER_SCOPE_CHANGED');}
        if(batch.digest!==c.scope_hash)throw Error('TRANSFER_SCOPE_CHANGED');
        // Exact same route, OAuth client, file paths, sizes and hashes were
        // bound to the single assertion. Each file retains an independent
        // durable transfer and quota check; report partial admission honestly.
        const admitted=[],blocked=[];
        for(const p of batch.previews){
          try{admitted.push(transferIntents.approve(actor(s),p.request_id));}
          catch(e){
            blocked.push({request_id:p.request_id,error:/^[A-Z][A-Z0-9_]{2,60}$/.test(e?.message||'')?e.message:'TRANSFER_APPROVAL_FAILED'});
          }
        }
        return json({state:blocked.length?(admitted.length?'PARTIAL':'BLOCKED'):'TRANSFERRING',admitted,blocked});
      }
      if(c.kind==='approve_transfer'||c.kind==='approve_direct'){
        if(!transferIntents)throw Error('TRANSFER_NOT_CONFIGURED');
        const p=transferIntents.preview(actor(s),c.request_id);
        if((p.transport==='DIRECT')!==(c.kind==='approve_direct'))throw Error('TRANSFER_SCOPE_CHANGED');
        if(p.state!=='AWAITING_APPROVAL'||transferDigest(p)!==c.scope_hash)throw Error('TRANSFER_SCOPE_CHANGED');
        return json(transferIntents.approve(actor(s),c.request_id));
      }
      if(c.kind==='approve_scoped_grant'){
        const p=queue.scopedGrantPreview(c.request_id),chosen=JSON.parse(c.scope_json);
        if(p.tenant!==s.tenant||p.owner!==s.owner||scopedGrantDigest(p,chosen)!==c.scope_hash)
          throw Error('SCOPED_GRANT_SCOPE_CHANGED');
        const result=queue.approveScopedGrant({id:p.request_id,tenant:s.tenant,owner:s.owner,scopeOverride:chosen});
        store.audit(s.tenant,s.owner,p.request_id,'SCOPED_EXEC_GRANT_APPROVED_WITH_PASSKEY',now());
        return json(result);
      }
      if(c.kind==='approve_policy'){
        const p=queue.readPolicyPreview(c.request_id),chosen=JSON.parse(c.scope_json);
        if(p.tenant!==s.tenant||p.owner!==s.owner||policyDigest(p,chosen)!==c.scope_hash)
          throw Error('POLICY_SCOPE_CHANGED');
        const result=queue.approveReadPolicy({id:p.request_id,tenant:s.tenant,owner:s.owner,scopeOverride:chosen});
        store.audit(s.tenant,s.owner,p.request_id,'READ_POLICY_APPROVED_WITH_PASSKEY',now());
        return json(result);
      }
      const p=queue.approvalPreview(c.request_id);
      const grant=c.scope_json?JSON.parse(c.scope_json):undefined;
      if(p.tenantId!==s.tenant||p.ownerId!==s.owner||jobDigest(p,grant)!==c.scope_hash)throw Error('JOB_SCOPE_CHANGED');
      const result=queue.approve({approver:{tenantId:s.tenant,ownerId:s.owner},jobId:c.request_id,grant:grant??null});
      store.audit(s.tenant,s.owner,c.request_id,'LONG_JOB_APPROVED_WITH_PASSKEY',now());
      return json(result);
    }
    return fail('NOT_FOUND',404);
  }

  return async function handle(request){
    const url=new URL(request.url),path=url.pathname,method=request.method.toUpperCase();
    if(directOAuth && path.startsWith('/v2/permissions/transfer-oauth/')){
      const root='/v2/permissions/transfer-oauth/';
      if(method==='POST' && !url.search && (path===root+'prepare'||path===root+'redeem')){
        try{
          const service=directory.authenticate(request.headers.get('authorization'));
          directory.assertOwner(service);
          const data=await body(request);
          if(path===root+'prepare')return json({request_uri:directOAuth.prepare(service,data)},201);
          return json(directOAuth.redeem(service,data));
        }catch{return fail('INVALID_AUTHORIZATION_TRANSACTION',400);}
      }
      if(method==='GET' && path===root+'enter' && url.searchParams.size===1){
        try{
          const browser=directOAuth.bind(url.searchParams.get('request_uri'));
          const page=html('<main><h1>RIAN 직접 전송</h1><a id="continue-transfer-login" href="/v2/permissions">전송 권한센터에서 계속</a></main>');
          page.headers.set('set-cookie',transferCookie(browser,600));
          return page;
        }catch{return fail('AUTHORIZATION_EXPIRED',410);}
      }
      if(method==='POST'&&path===root+'consent'&&!url.search){
        if(request.headers.get('origin')!==publicOrigin)return fail('CROSS_ORIGIN_BLOCKED',403);
        try{
          const x=await body(request);exact(x,['id'],['id']);
          const redirect=directOAuth.authorize(transferFlow(request),session(request),x.id);
          return json({redirect},200,{'set-cookie':transferCookie('',0)});
        }catch{return fail('AUTHORIZATION_EXPIRED_OR_WRONG_OWNER',403);}
      }
      if(method==='POST'&&!url.search&&['phone/start','phone/status','phone/review','phone/approve','phone/receipt'].includes(path.slice(root.length))){
        if(request.headers.get('origin')!==publicOrigin)return fail('CROSS_ORIGIN_BLOCKED',403);
        const action=path.slice(root.length);
        try{
          const x=await body(request);
          if(action==='phone/start'||action==='phone/status'){
            exact(x,[]);
            return json(action==='phone/start'?directOAuth.startPhone(transferFlow(request),formSecret):directOAuth.pollPhone(transferFlow(request)));
          }
          const s=session(request);
          if(!s)return fail('OWNER_LOGIN_REQUIRED',401);
          if(action==='phone/receipt'){
            exact(x,['id'],['id']);
            return json(directOAuth.phoneReceipt(s,x.id));
          }
          exact(x,action==='phone/review'?['code']:['code','id'],action==='phone/review'?['code']:['code','id']);
          if(!directOAuth.allowPhoneLookup(s))return fail('TOO_MANY_ATTEMPTS',429);
          if(action==='phone/approve'){
            directOAuth.approvePhone(s,x.code,x.id);
            return json({approved:true});
          }
          const row=directOAuth.phoneRequest(s,x.code),data=directOAuth.data(row);
          return json({id:row.id,redirect:data.redirect,scope:data.scope,expires_at:row.expires});
        }catch{return fail(action==='phone/start'||action==='phone/status'?'AUTHORIZATION_EXPIRED':'PHONE_CODE_INVALID',410);}
      }
      return fail('NOT_FOUND',404);
    }
    if(googleOwner&&method==='GET'&&!url.search&&(path==='/v2/permissions/google/start'||(directOAuth&&path===phoneEnroll+'/google'))){
      const state=randomBytes(32).toString('base64url'),nonce=randomBytes(32).toString('base64url');
      const verifier=randomBytes(32).toString('base64url');
      const challenge=auth.createChallenge({kind:'google_login',challenge:nonce,flowSha:sha(state),
        scopeJson:JSON.stringify({verifier,phoneEnrollment:path===phoneEnroll+'/google'})});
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
        const {verifier,phoneEnrollment}=JSON.parse(challenge.scope_json);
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
        const response=new Response(null,{status:303,headers:{location:directOAuth&&phoneEnrollment===true?phoneEnroll:'/v2/permissions','cache-control':'no-store',
          'referrer-policy':'no-referrer'}});
        response.headers.append('set-cookie',clear);
        response.headers.append('set-cookie',sessionCookie(created.token,1800));
        return remember(response,googleOwner.tenantId,googleOwner.ownerId);
      }catch{
        return html('<main><h1>휴대폰 소유자 확인 실패</h1><p>계정 또는 인증 결과가 일치하지 않습니다. 권한은 변경되지 않았습니다.</p><a href="/v2/permissions">관리센터로 돌아가기</a></main>',401);
      }
    }
    if(url.search||url.hash)return fail('NOT_FOUND',404);
    if(method==='GET'&&path==='/v2/permissions/vendor.js')return new Response(BROWSER,{headers:{'content-type':'text/javascript; charset=utf-8','cache-control':'public, max-age=86400','x-content-type-options':'nosniff'}});
    if(method==='GET'&&path==='/v2/permissions/app.js')return new Response(CLIENT,{headers:{'content-type':'text/javascript; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'}});
    const s=session(request);
    // Enter on this origin before rendering the center. SameSite=Strict stays in force.
    if(memory&&method==='GET'&&path==='/v2/permissions/mobile'){
      return html('<main><h1>공동 기억 · 휴대전화 인증</h1><a id="memory-mobile-entry" href="/v2/permissions#phone">이 기기에서 계속</a></main>');
    }
    if(directOAuth&&method==='GET'&&path===phoneEnroll){
      const authorized=s&&['password','google'].includes(s.method);
      return html('<main><h1>이 휴대전화에 패스키 등록</h1><section>'+
        (authorized?'<p>소유자 확인을 마쳤습니다. 지금 PC 연결 코드를 입력할 수 있습니다.</p>'+phoneCodeForm+
          '<details id="phone-keys"><summary>휴대전화 패스키 관리</summary><button id="phone-register">이 휴대전화에 패스키 저장</button>'+
          '<button id="phone-check-key">기존 패스키 확인</button><p role="status" id="phone-key-status"></p></details>':
          '<p>이 휴대전화의 첫 등록에는 기존 소유자 확인이 필요합니다.</p>'+
          (googleOwner?'<p><a href="'+phoneEnroll+'/google">Google로 소유자 확인</a></p>':'')+
          '<form method="POST" action="/v2/permissions/login"><input type="hidden" name="flow" value="phone-enroll">'+
          '<label for="recovery">권한관리센터 복구 암호</label><input id="recovery" name="password" type="password" autocomplete="current-password" required>'+
          '<p>직접 전송 최초 설정에서 지정한 첫 번째 암호입니다.</p><button>소유자 확인</button></form>')+
        '<p role="status" aria-live="polite" id="notice"></p><a id="phone-finish" hidden href="/v2/permissions">권한센터에서 파일 전송 확인</a></section></main>');
    }
    if(directOAuth&&method==='GET'&&path===phonePage){
      return html('<main><h1>휴대전화로 전송 연결 확인</h1><section>'+
        (s?phoneCodeForm:
          '<p>전송 권한센터의 소유자 확인이 필요합니다.</p><button id="passkey-login">이 휴대전화에서 패스키로 인증</button>'+
          '<details id="phone-recovery"><summary>패스키를 사용할 수 없을 때 계정 복구</summary><form method="POST" action="/v2/permissions/login">'+
          '<input type="hidden" name="flow" value="phone-connect"><input type="hidden" id="recovery-pair-code" name="pair_code">'+
          '<label for="recovery">권한관리센터 복구 암호</label><input id="recovery" name="password" type="password" autocomplete="current-password" required><button>소유자 확인 후 요청 보기</button></form></details>')+
        '<p><a href="'+phoneEnroll+'">이 휴대전화에 패스키 처음 등록</a></p>'+
        '<p role="status" aria-live="polite" id="notice"></p><a id="phone-finish" hidden href="/v2/permissions">권한센터에서 파일 전송 확인</a></section></main>');
    }
    if(memory&&method==='GET'&&path==='/v2/permissions/memory-entry'){
      return html('<main><h1>공동 프로젝트 연결</h1><a id="continue-memory-login" href="/v2/permissions">권한센터에서 계속</a></main>');
    }
    if(method==='GET'&&path==='/v2/permissions'){
      if(memoryOAuth&&s){
        let pending;
        try{pending=memoryOAuth.pending(cookie(request,memoryOAuth.bindingName),s);}catch{pending=null;}
        if(pending){
          const labels={read:'조회',append:'기록 추가',review:'교차검토'};
          return html('<main><h1>공동 프로젝트 연결 승인</h1><section><h2>'+escapeHtml(pending.project)+' · '+escapeHtml(pending.projectId)+'</h2>'+
            '<p>'+escapeHtml(pending.provider)+' · '+escapeHtml(pending.permissions.map(p=>labels[p]).join(', '))+'</p>'+
            '<p>응답 주소 <code>'+escapeHtml(pending.redirect)+'</code></p><p>프로젝트 승인 만료 '+new Date(pending.expires*1000).toISOString()+'</p>'+
            (pending.refresh?'<p>승인 기간 중 이 앱의 연결을 자동 갱신합니다.</p>':'')+
            '<button id="consent-memory" data-id="'+escapeHtml(pending.id)+'">이 앱에 연결</button>'+
            '<button id="cancel-memory">취소</button><p role="status" id="notice"></p></section></main>');
        }
      }
      const pending=directOAuth?.pending(transferFlow(request));
      if(pending&&s){
        if(s.owner!==pending.owner||s.tenant!==pending.tenant)return fail('OWNER_SCOPE_MISMATCH',403);
        const target=new URL(directOAuth.data(pending).redirect);
        return html('<main><h1>직접 전송 연결 승인</h1><p>요청 앱의 응답 주소 <code>'+escapeHtml(target.href)+'</code></p>'+
          '<p>장치 간 전송 경로와 상태 조회, 요청 등록 및 취소에 사용됩니다. 파일 전송은 해당 요청의 승인 범위를 따릅니다.</p>'+
          '<button id="consent-transfer" data-id="'+escapeHtml(pending.id)+'">이 앱의 전송 연결 승인</button><p role="status" id="notice"></p></main>');
      }
      const devicePicker='<div class="auth"><strong><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 5.5V12c0 4 4 8 8 10 4-2 8-6 8-10V5.5Z"/><path d="m8 12 3 3 5-6"/></svg><span data-method-label>본인 인증</span></strong>'+
        '<div id="memory-desktop" hidden><label>인증 방법 <select id="memory-auth-device">'+
        '<option value="key">USB 보안키</option><option value="local">Windows Hello · Touch ID</option>'+
        '<option value="hybrid">연결된 휴대전화</option><option value="auto">브라우저에서 선택</option></select></label>'+
        (memory?'<details><summary>휴대전화에서 직접 열기</summary><p>휴대전화에서 로그인하면 그 기기에만 적용됩니다.</p>'+
          '<code id="memory-address"></code><br><button id="memory-share" type="button" hidden>주소만 공유</button></details>':'')+
        '</div><p id="memory-auth-info" aria-live="polite"></p></div>';
      if(directOAuth&&!s){
        const pair=pending?directOAuth.startPhone(transferFlow(request),formSecret):null;
        const pairingUrl=pair?publicOrigin+phonePage+'#'+pair.user_code:null;
        return html('<main><h1>RIAN 직접 전송 권한센터</h1><section>'+
        (pair?'<div id="phone-pair"><h2>휴대전화로 연결</h2><p>휴대전화에서 QR을 스캔하고 두 화면의 연결 코드가 같은지 확인하세요.</p>'+
          '<div style="max-width:200px">'+await QRCode.toString(pairingUrl,{type:'svg',margin:4,errorCorrectionLevel:'M'})+'</div>'+
          '<p>연결 코드 <strong id="desktop-code">'+pair.user_code+'</strong></p><a href="'+escapeHtml(pairingUrl)+'" target="_blank" rel="noopener">휴대전화용 페이지</a></div>':
          directOAuth.browserRequest(transferFlow(request))?'<div id="phone-pair"><strong id="desktop-code"></strong></div>':'')+
        devicePicker+'<button id="passkey-login" type="button">이 기기에 저장된 패스키로 로그인</button>'+
        (googleOwner?'<p><a href="/v2/permissions/google/start">Google로 로그인</a></p>':'')+
        '<details><summary>암호를 사용한 계정 복구</summary><form method="POST" action="/v2/permissions/login"><label>소유자 복구 암호 <input type="password" name="password" autocomplete="current-password" required></label><button>복구 인증</button></form></details><p id="notice" role="status"></p></section></main>');
      }
      if(memory&&!s){
        return html('<main class="owner-login"><h1>공동 기억 로그인</h1><p>RIAN Commander · 권한센터</p><section>'+devicePicker+
          '<button id="passkey-login" data-memory="1" type="button">패스키로 로그인</button><p id="notice" role="status" aria-live="polite"></p>'+
          (googleOwner?'<p><a href="/v2/permissions/google/start">Google 계정으로 소유자 확인</a></p>':'')+
          '<details id="lab-recovery"><summary>최초 인증 또는 계정 복구</summary><form method="POST" action="/v2/permissions/login"><label for="password">소유자 복구 암호</label><input id="password" name="password" type="password" minlength="16" autocomplete="current-password" required><button type="submit">소유자 확인</button></form></details></section></main>');
      }
      if(memory&&s){
        const method=({password:'복구 암호',passkey:'패스키',google:'Google'})[s.method];
        const roomsBanner=agentRoomsEnabled?'<section><h2>AI 협업 작업방 (Agent Rooms)</h2><p>ChatGPT · Claude Code · Codex · Antigravity(Gemini)가 직접 소통하고 공동 기억을 공유하는 작업방입니다.</p><p><a href="/v2/rooms" style="display:inline-block;background:#367afa;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none;font-weight:600">Agent Rooms 열기</a></p></section>':'';
        return html('<main><h1>공동 기억 권한센터</h1><p id="passkey-receipt" role="status" aria-atomic="true">로그인 완료 · '+escapeHtml(method)+' · '+escapeHtml(s.owner)+'</p>'+(agentRoomsEnabled?'<p><a href="/v2/rooms#mobile">PC에 작업 요청</a>　<a href="/v2/rooms">AI 협업 작업방</a></p>':'')+devicePicker+
          '<div id="notice" role="status" aria-atomic="true"></div><div id="center" data-memory="1"></div>'+roomsBanner+'</main>');
      }
      return html(s?'<main><h1>RIAN Commander 권한 관리센터</h1><p class="muted">승인 대기 요청을 자동 확인합니다. 새 링크가 필요하지 않습니다.</p>'+devicePicker+'<div id="notice" role="status" aria-atomic="true"></div><p id="passkey-receipt" role="status" aria-atomic="true"></p><div id="center"></div></main>':
        '<main class="owner-login"><h1>RIAN Commander 권한 관리센터</h1><section>'+devicePicker+
        '<button id="passkey-login" type="button">패스키로 로그인</button><p id="notice" role="status"></p>'+
        (googleOwner?'<p><a href="/v2/permissions/google/start">Google 계정으로 소유자 확인</a></p>':'')+
        '<details id="lab-recovery"><summary>최초 인증 또는 계정 복구</summary><form method="POST" action="/v2/permissions/login"><label for="password">소유자 복구 암호</label><input id="password" name="password" type="password" minlength="16" autocomplete="current-password" required><button type="submit">소유자 확인</button></form></details></section></main>');
    }
    if(method==='GET'&&path==='/v2/permissions/api/state'){
      if(!s)return fail('OWNER_LOGIN_REQUIRED',401);
      try{return json(summary(s));}catch{return fail('STATE_UNAVAILABLE',500);}
    }
    if(memoryOAuth&&method==='POST'&&path==='/v2/permissions/memory-cancel'&&sameOrigin(request)){
      return json({ok:true},200,{'set-cookie':memoryFlowCookie('')});
    }
    if(method==='POST'&&path==='/v2/permissions/login'){
      if(!sameOrigin(request))return html('<main><h1>다른 출처의 로그인 요청 차단</h1></main>',403);
      if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded')return fail('INVALID_BODY');
      const form=new URLSearchParams(await request.text()),password=form.get('password')||'',key=rateKey(request);
      const phoneCode=form.get('pair_code')||'';
      const returnPath=directOAuth&&form.get('flow')==='phone-connect'?phonePage+(/^[2-9A-HJ-NP-Z]{5}-[2-9A-HJ-NP-Z]{5}$/.test(phoneCode)?'#'+phoneCode:''):
        directOAuth&&form.get('flow')==='phone-enroll'?phoneEnroll:'/v2/permissions';
      if(!auth.loginAllowed(key))return html('<main><h1>로그인 시도 횟수 초과</h1><p>잠시 뒤 같은 주소에서 다시 시도하세요.</p></main>',429);
      let matches=[];
      if(password.length>=16&&password.length<=256){
        for(const a of approvers){
          const hash=scryptSync(password,Buffer.from(a.salt,'hex'),32),known=Buffer.from(a.hash,'hex');
          if(timingSafeEqual(hash,known))matches.push(a);
        }
      }
      if(matches.length!==1){auth.failedLogin(key);return html('<main><h1>소유자 인증 실패</h1><p role="alert">복구 암호가 일치하지 않습니다.</p><a href="'+returnPath+'">돌아가기</a></main>',401);}
      auth.clearLoginFailure(key);
      const created=auth.createSession({tenant:matches[0].tenantId,owner:matches[0].ownerId,method:'password'});
      return remember(new Response(null,{status:303,headers:{location:returnPath,'cache-control':'no-store','set-cookie':sessionCookie(created.token,1800)}}),
        matches[0].tenantId,matches[0].ownerId);
    }
    if(method==='POST'&&path.startsWith('/v2/permissions/api/')){
      if(!sameOrigin(request))return fail('CROSS_ORIGIN_BLOCKED',403);
      try{return await api(request,path,s);}catch(e){
        const code=String(e?.message||'INVALID_REQUEST');
        const publicCode=/^[A-Z][A-Z0-9_]{2,60}$/.test(code)?code:'INVALID_REQUEST';
        return fail(publicCode,['CHALLENGE_NOT_FOUND','PASSKEY_COUNTER_REPLAY','POLICY_SCOPE_CHANGED','JOB_SCOPE_CHANGED','TRANSFER_SCOPE_CHANGED','APPROVAL_NOT_PENDING','READ_POLICY_ALREADY_ACTIVE'].includes(publicCode)?409:400);
      }
    }
    return fail('NOT_FOUND',404);
  };
}
