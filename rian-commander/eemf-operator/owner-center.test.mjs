import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,AGENT_KIND_NAMES,EXEC_KIND_NAMES} from './long-job-kinds.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {createOwnerCenter} from './owner-center.mjs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {createStagingService,stagingConfigFromEnv} from './staging-server.mjs';
import {encodeCBOR} from '@levischuck/tiny-cbor';

const origin='https://center.example.test';
const sha=x=>createHash('sha256').update(x).digest('hex');
const b64=x=>Buffer.from(x).toString('base64url');
function syntheticPasskey(){
  const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const jwk=publicKey.export({format:'jwk'}),id=randomBytes(32),rpHash=createHash('sha256').update('center.example.test').digest();
  const cose=Buffer.from(encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]])));
  const clientData=(type,challenge,clientOrigin=origin)=>Buffer.from(JSON.stringify({type,challenge,origin:clientOrigin,crossOrigin:false}));
  return {
    id:b64(id),
    registration(challenge){
      const length=Buffer.alloc(2);length.writeUInt16BE(id.length);
      const authData=Buffer.concat([rpHash,Buffer.from([0x45]),Buffer.alloc(4),Buffer.alloc(16),length,id,cose]);
      const attestation=encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',new Uint8Array(authData)]]));
      return {id:b64(id),rawId:b64(id),type:'public-key',authenticatorAttachment:'platform',
        response:{clientDataJSON:b64(clientData('webauthn.create',challenge)),attestationObject:b64(attestation),transports:['internal']},
        clientExtensionResults:{}};
    },
    assertion(challenge,counter=1,{uv=true,clientOrigin=origin}={}){
      const count=Buffer.alloc(4);count.writeUInt32BE(counter);
      const authData=Buffer.concat([rpHash,Buffer.from([uv?0x05:0x01]),count]);
      const client=clientData('webauthn.get',challenge,clientOrigin);
      const signature=sign('sha256',Buffer.concat([authData,createHash('sha256').update(client).digest()]),privateKey);
      return {id:b64(id),rawId:b64(id),type:'public-key',response:{authenticatorData:b64(authData),
        clientDataJSON:b64(client),signature:b64(signature),userHandle:null},clientExtensionResults:{}};
    }
  };
}
function fixture(t,clock=()=>Date.now(),{agentReleases=null,remoteExec=false}={}){
  const dir=mkdtempSync(join(tmpdir(),'rian-owner-center-'));
  const filename=join(dir,'stage.db'),storageKey=randomBytes(32).toString('hex');
  const tokens=['oa','ob','aa','ab'].map(()=>randomBytes(40).toString('base64url'));
  const principals=['oa','ob','aa','ab'].map((id,i)=>({id,tenantId:i%2===0?'A':'B',
    kind:i<2?'owner':'agent',...(i>=2?{deviceId:i===2?'pcA':'pcB'}:{}),tokenSha256:sha(tokens[i])}));
  const devices=[{id:'pcA',tenantId:'A'},{id:'pcB',tenantId:'B'}];
  const directory=new TenantDirectory({principals,devices});
  const store=new StagingSqlite({filename,encryptionKeyHex:storageKey});
  const queue=new LongJobQueue({directory,store,clock,kinds:new LongJobKinds({allowStorageInventory:true,allowDiagnostics:true,agentReleases,allowRemoteExec:remoteExec}),
    deviceKinds:{pcA:['storage.inventory','diag.wait',...(agentReleases?AGENT_KIND_NAMES:[]),...(remoteExec?EXEC_KIND_NAMES:[])],pcB:['storage.inventory']}});
  const pw='synthetic-center-owner-password-'+randomBytes(6).toString('hex');
  const approvers=[{tenantId:'A',ownerId:'oa',...hashApprovalPassword(pw)},
    {tenantId:'B',ownerId:'ob',...hashApprovalPassword('different-synthetic-owner-password')}];
  const secret=randomBytes(48).toString('hex');
  const center=createOwnerCenter({deviceId:'pcA',store,queue,directory,approvers,publicOrigin:origin,formSecret:secret,clock});
  const oa=directory.authenticate('Bearer '+tokens[0]),ob=directory.authenticate('Bearer '+tokens[1]);
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const get=async(path,cookie='')=>center(new Request(origin+path,{headers:cookie?{cookie}:{}}));
  const post=async(path,data,cookie='',extra={})=>center(new Request(origin+path,{method:'POST',
    headers:{origin,'content-type':'application/json',...(cookie?{cookie}:{}),...extra},body:JSON.stringify(data)}));
  const login=async()=>{
    const response=await center(new Request(origin+'/v2/permissions/login',{method:'POST',
      headers:{origin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({password:pw})}));
    assert.equal(response.status,303);
    return response.headers.get('set-cookie').split(';')[0];
  };
  return {store,queue,directory,center,oa,ob,get,post,login,pw,secret,filename,storageKey,approvers,principals,devices,clock,tokens};
}
async function passkeySession(f,passkey){
  const passwordCookie=await f.login();
  const options=await (await f.post('/v2/permissions/api/register/options',{},passwordCookie)).json();
  const registered=await f.post('/v2/permissions/api/register/verify',{challenge_id:options.challenge_id,
    response:passkey.registration(options.optionsJSON.challenge)},passwordCookie);
  assert.equal(registered.status,200,await registered.clone().text());
  const login=await f.post('/v2/permissions/api/login/options',{}),loginOptions=await login.json();
  const loggedIn=await f.post('/v2/permissions/api/login/verify',{challenge_id:loginOptions.challenge_id,
    response:passkey.assertion(loginOptions.optionsJSON.challenge,1)},login.headers.get('set-cookie').split(';')[0]);
  assert.equal(loggedIn.status,200,await loggedIn.clone().text());
  return loggedIn.headers.get('set-cookie').split(';')[0];
}

test('agent maintenance: one fresh passkey approval per job, current and target files shown, no repeat scope',async t=>{
  const release={id:'mac-agent-test',device:'pcA',platform:'darwin',repo:'youthofdnation/AI-Lab',commit:'c'.repeat(40),
    base_path:'rian-commander/eemf-operator',files:{'rian-v2-agent.py':'1'.repeat(64),'rian_maintenance.py':'2'.repeat(64)},add_kinds:['storage.inventory']};
  const f=fixture(t,()=>Date.now(),{agentReleases:[release]}),passkey=syntheticPasskey();
  const cookie=await passkeySession(f,passkey);
  // A finished agent.status is what the approval screen shows as the current version.
  const status=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'agent.status',params:{}});
  f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:status.job_id,method:'passkey'});
  const agent=f.directory.authenticate('Bearer '+f.tokens[2]);
  const claimed=f.queue.claim({actor:agent,deviceId:'pcA'}).job;
  f.queue.complete({actor:agent,jobId:claimed.jobId,leaseToken:claimed.leaseToken,outcome:'SUCCEEDED',exitCode:0,
    output:JSON.stringify({ok:true,files:{'rian-v2-agent.py':'9'.repeat(64),'rian_mail_index.py':'8'.repeat(64)}})});
  const apply=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'agent.update.apply',params:{release_id:'mac-agent-test'}});
  const state=await (await f.get('/v2/permissions/api/state',cookie)).json();
  const pending=state.pending_jobs.find(j=>j.job_id===apply.job_id);
  assert.ok(pending,'maintenance jobs of this device are listed for approval');
  assert.equal(pending.grantable,false);
  assert.ok(pending.lines.some(l=>l.startsWith('현재 설치본 (최근 조회')));
  assert.ok(pending.lines.includes('현재 rian-v2-agent.py · SHA-256 '+'9'.repeat(64)+' → 위 대상으로 교체'));
  assert.ok(pending.lines.includes('현재 rian_maintenance.py · 없음 → 새로 설치'));
  assert.ok(pending.lines.includes('파일 rian-v2-agent.py · SHA-256 '+'1'.repeat(64)));
  assert.ok(pending.lines.some(l=>l.startsWith('롤백:'))&&pending.lines.some(l=>l.startsWith('영향 범위:')));
  assert.equal((await f.post('/v2/permissions/api/approve/options',{job_id:apply.job_id,scope:{repeat_inventory:true}},cookie)).status,400);
  const options=await (await f.post('/v2/permissions/api/approve/options',{job_id:apply.job_id},cookie)).json();
  const verify=assertion=>f.post('/v2/permissions/api/approve/verify',{challenge_id:options.challenge_id,kind:'approve_job',response:assertion},cookie);
  assert.equal((await verify(passkey.assertion(options.optionsJSON.challenge,2,{uv:false}))).status,400,'user verification required');
  const fresh=await (await f.post('/v2/permissions/api/approve/options',{job_id:apply.job_id},cookie)).json();
  const approved=await f.post('/v2/permissions/api/approve/verify',{challenge_id:fresh.challenge_id,kind:'approve_job',
    response:passkey.assertion(fresh.optionsJSON.challenge,2)},cookie);
  assert.equal(approved.status,200,await approved.clone().text());
  assert.equal((await approved.json()).state,'QUEUED');
  assert.equal(f.queue.listGrants(f.oa).length,0,'never a standing grant for maintenance');
  const again=await f.post('/v2/permissions/api/approve/verify',{challenge_id:fresh.challenge_id,kind:'approve_job',
    response:passkey.assertion(fresh.optionsJSON.challenge,3)},cookie);
  assert.equal(again.status,409,'the same approval cannot be replayed');
  const audit=(await (await f.get('/v2/permissions/api/state',cookie)).json()).audit;
  assert.ok(audit.some(a=>a.object_id===apply.job_id&&a.action==='LONG_JOB_APPROVED_WITH_PASSKEY'));
});

test('fixed permission center is opt-in, and only targets the designated storage device',async t=>{
  const f=fixture(t);
  const service=createStagingService({store:f.store,config:{artifactsEnabled:false,jobsEnabled:true,
    allowDiagnostics:true,allowStorageInventory:true,principals:f.principals,devices:f.devices,
    approvers:f.approvers,publicOrigin:origin,formSecret:f.secret,macOwnerCenterDevice:'pcA'},ownerCenterFactory:createOwnerCenter});
  await new Promise(resolve=>service.server.listen(0,'127.0.0.1',resolve));
  t.after(()=>new Promise(resolve=>service.server.close(resolve)));
  const root='http://127.0.0.1:'+service.server.address().port;
  assert.equal((await fetch(root+'/v2/permissions?utm_source=chatgpt.com',{redirect:'manual'})).status,303);
  assert.equal((await fetch(root+'/v2/permissions/api/state')).status,401);
  assert.equal((await fetch(root+'/v2/permissions?utm_source=other',{redirect:'manual'})).status,404);
  assert.match(await (await fetch(root+'/v2/permissions')).text(),/Mac 권한 관리센터/);
  assert.equal((await fetch(root+'/v2/permissions/vendor.js')).status,200);
  const health=await (await fetch(root+'/health')).json();
  assert.equal(health.macOwnerCenter,true);assert.equal(health.googleBootstrap,false);
});

test('real Google OAuth client starts only a code and PKCE identity flow',async t=>{
  const f=fixture(t),googleOwner={tenantId:'A',ownerId:'oa',email:'owner@example.test',
    clientId:'synthetic-client.apps.googleusercontent.com',clientSecret:'synthetic-client-secret-long-enough'};
  const center=createOwnerCenter({deviceId:'pcA',store:f.store,queue:f.queue,directory:f.directory,approvers:f.approvers,
    publicOrigin:origin,formSecret:f.secret,googleOwner});
  const response=await center(new Request(origin+'/v2/permissions/google/start'));
  assert.equal(response.status,303);
  const destination=new URL(response.headers.get('location'));
  assert.equal(destination.origin,'https://accounts.google.com');
  assert.equal(destination.searchParams.get('response_type'),'code');
  assert.equal(destination.searchParams.get('client_id'),googleOwner.clientId);
  assert.equal(destination.searchParams.get('redirect_uri'),origin+'/v2/permissions/google/callback');
  assert.equal(destination.searchParams.get('code_challenge_method'),'S256');
  assert.deepEqual(destination.searchParams.get('scope').split(' ').sort(),['email','openid']);
  assert.ok(destination.searchParams.get('nonce').length>=32);
  assert.equal(destination.searchParams.has('access_type')&&destination.searchParams.get('access_type'),'online');
});

test('mobile Google identity can enroll a passkey; passkey approval still needs that passkey (click approval: v2-approval-center.test.mjs)',async t=>{
  const f=fixture(t),passkey=syntheticPasskey();
  const clientId='synthetic-client.apps.googleusercontent.com';
  const googleOwner={tenantId:'A',ownerId:'oa',email:'owner@example.test',clientId,
    clientSecret:'synthetic-client-secret-long-enough'};
  let authorization,tokenExchange,subject='synthetic-google-sub',email='owner@example.test';
  const googleClient={
    generateAuthUrl(options){authorization=options;return 'https://accounts.google.com/o/oauth2/v2/auth?state='+encodeURIComponent(options.state);},
    async getToken(options){tokenExchange=options;return {tokens:{id_token:'synthetic-id-token'}};},
    async verifyIdToken({idToken,audience}){
      assert.equal(idToken,'synthetic-id-token');assert.equal(audience,clientId);
      return {getPayload:()=>({iss:'https://accounts.google.com',audience:clientId,aud:clientId,
        nonce:authorization.nonce,email,email_verified:true,sub:subject})};
    }
  };
  const center=createOwnerCenter({deviceId:'pcA',store:f.store,queue:f.queue,directory:f.directory,
    approvers:f.approvers,publicOrigin:origin,formSecret:f.secret,googleOwner,googleClient});
  const start=await center(new Request(origin+'/v2/permissions/google/start'));
  assert.equal(start.status,303);
  assert.equal(new URL(start.headers.get('location')).origin,'https://accounts.google.com');
  assert.equal(authorization.code_challenge_method,'S256');
  assert.deepEqual(authorization.scope,['openid','email']);
  const callbackUrl=state=>origin+'/v2/permissions/google/callback?code=synthetic-code&state='+
    encodeURIComponent(state)+'&iss=https%3A%2F%2Faccounts.google.com';
  const state=authorization.state,flowCookie=start.headers.get('set-cookie').split(';')[0];
  assert.equal((await center(new Request(callbackUrl(state).replace('accounts.google.com','attacker.example.test'),
    {headers:{cookie:flowCookie}}))).status,401,'a wrong authorization-server issuer is denied');
  const callback=await center(new Request(callbackUrl(state),
    {headers:{cookie:flowCookie}}));
  assert.equal(callback.status,303);
  assert.equal(tokenExchange.redirect_uri,origin+'/v2/permissions/google/callback');
  assert.ok(tokenExchange.codeVerifier.length>=43);
  const sessionCookie=callback.headers.getSetCookie().find(x=>x.startsWith('__Host-rian_owner=')).split(';')[0];
  const stateResponse=await center(new Request(origin+'/v2/permissions/api/state',{headers:{cookie:sessionCookie}}));
  assert.equal((await stateResponse.json()).auth_method,'google');
  assert.equal(f.store.db.prepare("SELECT COUNT(*) AS n FROM owner_identity_bindings WHERE tenant='A'").get().n,1);
  assert.equal((await center(new Request(callbackUrl(state),
    {headers:{cookie:flowCookie}}))).status,401,'the OAuth state is single-use');
  const changed=await center(new Request(origin+'/v2/permissions/google/start'));
  subject='different-google-account';
  assert.equal((await center(new Request(callbackUrl(authorization.state),
    {headers:{cookie:changed.headers.get('set-cookie').split(';')[0]}}))).status,401,
    'a different Google subject cannot take over the same owner');
  const wrongEmail=await center(new Request(origin+'/v2/permissions/google/start'));
  subject='synthetic-google-sub';email='other@example.test';
  assert.equal((await center(new Request(callbackUrl(authorization.state),
    {headers:{cookie:wrongEmail.headers.get('set-cookie').split(';')[0]}}))).status,401,
    'a different verified email cannot log in');
  const post=(path,data)=>center(new Request(origin+path,{method:'POST',headers:{origin,
    'content-type':'application/json',cookie:sessionCookie},body:JSON.stringify(data)}));
  const pending=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{},clientRef:'a'.repeat(32)});
  assert.equal((await post('/v2/permissions/api/approve/options',{job_id:pending.job_id})).status,400,
    'Google identity alone cannot approve a job');
  assert.equal(f.queue.get({actor:f.oa,jobId:pending.job_id}).state,'AWAITING_APPROVAL');
  const registration=await (await post('/v2/permissions/api/register/options',{})).json();
  assert.equal((await post('/v2/permissions/api/register/verify',{challenge_id:registration.challenge_id,
    response:passkey.registration(registration.optionsJSON.challenge)})).status,200);
  assert.equal(f.store.db.prepare("SELECT COUNT(*) AS n FROM passkey_credentials WHERE tenant='A'").get().n,1);
});

test('owner authentication, other tenant isolation and no approval without a passkey',async t=>{
  const f=fixture(t);
  assert.equal((await f.get('/v2/permissions/api/state')).status,401);
  const requested=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{},clientRef:'a'.repeat(32)});
  f.queue.request({actor:f.ob,deviceId:'pcB',kind:'storage.inventory',params:{}});
  const cookie=await f.login(),data=await (await f.get('/v2/permissions/api/state',cookie)).json();
  assert.equal(data.pending_jobs.length,1);assert.equal(data.pending_jobs[0].job_id,requested.job_id);
  assert.equal(data.grants.length,0);assert.equal(data.owner,'oa');
  assert.equal((await f.post('/v2/permissions/api/approve/options',{job_id:requested.job_id},cookie)).status,400);
  assert.equal((await f.post('/v2/permissions/api/revoke',{grant_id:requested.job_id},cookie,{origin:'https://attacker.example.test'})).status,403);
});

test('registration challenge is single-use, session-bound and survives a handler restart',async t=>{
  const f=fixture(t),cookie=await f.login();
  const response=await f.post('/v2/permissions/api/register/options',{},cookie),options=await response.json();
  assert.equal(response.status,200);
  assert.equal(options.optionsJSON.rp.id,'center.example.test');
  assert.equal(options.optionsJSON.authenticatorSelection.userVerification,'required');
  const restarted=createOwnerCenter({deviceId:'pcA',store:f.store,queue:f.queue,directory:f.directory,approvers:f.approvers,
    publicOrigin:origin,formSecret:f.secret,clock:f.clock});
  const invalid=await restarted(new Request(origin+'/v2/permissions/api/register/verify',{method:'POST',
    headers:{origin,cookie,'content-type':'application/json'},body:JSON.stringify({challenge_id:options.challenge_id,response:{id:'fake'}})}));
  assert.equal(invalid.status,400);
  const replay=await f.post('/v2/permissions/api/register/verify',{challenge_id:options.challenge_id,response:{id:'fake'}},cookie);
  assert.equal(replay.status,409);assert.equal((await replay.json()).error,'CHALLENGE_NOT_FOUND');
  const other=await f.login();
  const next=await f.post('/v2/permissions/api/register/options',{},cookie),nextOptions=await next.json();
  assert.equal((await f.post('/v2/permissions/api/register/verify',{challenge_id:nextOptions.challenge_id,response:{id:'fake'}},other)).status,409);
});

test('login password failures are rate limited without creating a center session',async t=>{
  const f=fixture(t);
  for(let i=0;i<5;i++){
    const r=await f.center(new Request(origin+'/v2/permissions/login',{method:'POST',
      headers:{origin,'content-type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({password:'wrong-synthetic-password-long-enough'})}));
    assert.equal(r.status,401);
  }
  const blocked=await f.center(new Request(origin+'/v2/permissions/login',{method:'POST',
    headers:{origin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({password:f.pw})}));
  assert.equal(blocked.status,429);
});

test('real WebAuthn registration, login, exact scope approval, client-bound grants, replay and revocation',async t=>{
  const f=fixture(t),passkey=syntheticPasskey(),passwordCookie=await f.login();
  const registrationOptions=await (await f.post('/v2/permissions/api/register/options',{},passwordCookie)).json();
  const registration=await f.post('/v2/permissions/api/register/verify',{
    challenge_id:registrationOptions.challenge_id,response:passkey.registration(registrationOptions.optionsJSON.challenge)},passwordCookie);
  assert.equal(registration.status,200,await registration.clone().text());
  const loginResponse=await f.post('/v2/permissions/api/login/options',{});
  const loginOptions=await loginResponse.json();
  const loggedIn=await f.post('/v2/permissions/api/login/verify',{challenge_id:loginOptions.challenge_id,
    response:passkey.assertion(loginOptions.optionsJSON.challenge,1)},loginResponse.headers.get('set-cookie').split(';')[0]);
  assert.equal(loggedIn.status,200,await loggedIn.clone().text());
  const cookie=loggedIn.headers.get('set-cookie').split(';')[0];
  const other=f.queue.request({actor:f.ob,deviceId:'pcB',kind:'storage.inventory',params:{}});
  const diag=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'diag.wait',params:{seconds:1}});
  assert.equal((await f.post('/v2/permissions/api/approve/options',{job_id:other.job_id},cookie)).status,409);
  assert.equal((await f.post('/v2/permissions/api/approve/options',{job_id:diag.job_id},cookie)).status,409);
  const noClient=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{}});
  assert.equal((await f.post('/v2/permissions/api/approve/options',{job_id:noClient.job_id,scope:{repeat_inventory:true}},cookie)).status,400);
  f.queue.cancel({actor:f.oa,jobId:noClient.job_id});
  const requested=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{},clientRef:'a'.repeat(32)});
  const scope={repeat_inventory:true};
  const opts=async()=>{const r=await f.post('/v2/permissions/api/approve/options',{job_id:requested.job_id,scope},cookie);assert.equal(r.status,200,await r.clone().text());return r.json();};
  const verify=(o,assertion)=>f.post('/v2/permissions/api/approve/verify',{challenge_id:o.challenge_id,kind:'approve_job',response:assertion},cookie);
  const one=await opts();
  assert.equal((await verify(one,passkey.assertion(one.optionsJSON.challenge,2,{uv:false}))).status,400);
  assert.equal((await verify(one,passkey.assertion(one.optionsJSON.challenge,2))).status,409);
  const two=await opts();
  assert.equal((await verify(two,passkey.assertion(two.optionsJSON.challenge,2,{clientOrigin:'https://attacker.example.test'}))).status,400);
  assert.equal(f.queue.listGrants(f.oa).length,0);
  const final=await opts();
  const approved=await verify(final,passkey.assertion(final.optionsJSON.challenge,2));
  assert.equal(approved.status,200,await approved.clone().text());
  assert.equal((await approved.json()).state,'QUEUED');
  assert.equal(f.queue.get({actor:f.oa,jobId:requested.job_id}).state,'QUEUED');
  const grant=f.queue.listGrants(f.oa)[0];
  assert.equal(grant.runs_left,12);assert.equal(grant.expires_at-grant.created_at,86400);
  assert.equal(f.queue.listGrants(f.ob).length,0);
  assert.equal((await verify(final,passkey.assertion(final.optionsJSON.challenge,3))).status,409);
  f.queue.cancel({actor:f.oa,jobId:requested.job_id});
  const next=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{},clientRef:'a'.repeat(32)});
  assert.equal(next.via_standing_grant,true);
  f.queue.cancel({actor:f.oa,jobId:next.job_id});
  const different=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{},clientRef:'b'.repeat(32)});
  assert.equal(different.state,'AWAITING_APPROVAL');
  assert.equal((await f.post('/v2/permissions/api/passkey/revoke',{id:passkey.id},passwordCookie)).status,200);
  const later=await f.post('/v2/permissions/api/login/options',{}),laterOptions=await later.json();
  assert.equal((await f.post('/v2/permissions/api/login/verify',{challenge_id:laterOptions.challenge_id,
    response:passkey.assertion(laterOptions.optionsJSON.challenge,3)},later.headers.get('set-cookie').split(';')[0])).status,400);

});

test('passkey ceremonies wait four minutes and every option says how long its challenge lives',async t=>{
  const f=fixture(t),passkey=syntheticPasskey(),passwordCookie=await f.login();
  const register=await (await f.post('/v2/permissions/api/register/options',{},passwordCookie)).json();
  const login=await (await f.post('/v2/permissions/api/login/options',{})).json();
  const cookie=await passkeySession(f,passkey);
  const job=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{}});
  const approve=await (await f.post('/v2/permissions/api/approve/options',{job_id:job.job_id},cookie)).json();
  for(const options of [register,login,approve]){
    assert.equal(options.optionsJSON.timeout,240000,'SimpleWebAuthn would otherwise default to 60 s');
    assert.ok(options.expires_in>=299&&options.expires_in<=300,'the browser timeout stays inside the challenge lifetime');
  }
  assert.equal(approve.optionsJSON.userVerification,'required');
  assert.match(await (await f.get('/v2/permissions',cookie)).text(),/<p id="poll" class="muted" aria-live="polite"><\/p>/);
});

test('approval status lets the page recheck a failed, cancelled or timed-out ceremony',async t=>{
  const f=fixture(t),passkey=syntheticPasskey(),cookie=await passkeySession(f,passkey);
  const job=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{}});
  const status=(id=job.job_id,c=cookie)=>f.post('/v2/permissions/api/approve/status',{job_id:id},c);
  const before=await (await status()).json();
  assert.deepEqual([before.state,before.awaiting,before.approved,before.approved_with_passkey],['AWAITING_APPROVAL',true,false,false]);
  const options=await (await f.post('/v2/permissions/api/approve/options',{job_id:job.job_id},cookie)).json();
  const approved=await f.post('/v2/permissions/api/approve/verify',{challenge_id:options.challenge_id,kind:'approve_job',
    response:passkey.assertion(options.optionsJSON.challenge,2)},cookie);
  assert.equal(approved.status,200,await approved.clone().text());
  const after=await (await status()).json();
  assert.deepEqual([after.state,after.awaiting,after.approved,after.approved_with_passkey],['QUEUED',false,true,true]);
  assert.equal(typeof after.approved_at,'number');
  const foreign=f.queue.request({actor:f.ob,deviceId:'pcB',kind:'storage.inventory',params:{}});
  assert.equal((await (await status(foreign.job_id)).json()).error,'JOB_NOT_FOUND','another owner\'s job is not even confirmed to exist');
  const diag=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'diag.wait',params:{seconds:1}});
  assert.equal((await (await status(diag.job_id)).json()).error,'JOB_NOT_FOUND','only jobs this center approves');
  assert.equal((await status('not-a-job')).status,400);
  assert.equal((await status(job.job_id,'')).status,401);
  assert.equal((await f.post('/v2/permissions/api/approve/status',{job_id:job.job_id,extra:1},cookie)).status,400);
});

test('browser diagnostics are strict enumerations, owner-bound, readable by the owner and rate limited',async t=>{
  const logged=[];
  const f=fixture(t),cookie=await f.login();
  const center=createOwnerCenter({deviceId:'pcA',store:f.store,queue:f.queue,directory:f.directory,approvers:f.approvers,
    publicOrigin:origin,formSecret:f.secret,log:x=>logged.push(x)});
  const job=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'storage.inventory',params:{}});
  const good={phase:'approve',outcome:'failed',step:'ceremony',class:'not_allowed',error:'NotAllowedError',
    code:'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY',attachment:'unknown',ms:61234,hidden:1,os:'android',browser:'chrome',
    mobile:true,inapp:false,uvpa:true,hybrid:null,job_id:job.job_id};
  const diag=(body,c=cookie)=>center(new Request(origin+'/v2/permissions/api/diag',{method:'POST',
    headers:{origin,'content-type':'application/json',...(c?{cookie:c}:{})},body:JSON.stringify(body)}));
  assert.equal((await diag(good)).status,200);
  const entry=(await (await f.get('/v2/permissions/api/state',cookie)).json()).passkey_log[0];
  assert.equal(entry.action,'PASSKEY_CLIENT_APPROVE_FAILED');
  assert.equal(entry.detail,'job='+job.job_id.slice(0,8)+';class=not_allowed;error=NotAllowedError;code=ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY;'+
    'step=ceremony;ms=61234;hidden=1;device=android/chrome/mobile;attach=unknown;uvpa=1;hybrid=?');
  assert.deepEqual(logged,['RIAN_PASSKEY_CLIENT '+JSON.stringify({action:entry.action,detail:entry.detail})]);
  for(const bad of [{...good,os:'Mozilla/5.0 (Linux; Android 14)'},{...good,ms:-1},{...good,hidden:51},{...good,outcome:'succeeded'},
    {...good,code:'free text'},{...good,class:'none',error:'None',code:''},{...good,uvpa:'yes'},{...good,job_id:'x'}])
    assert.equal((await (await diag(bad)).json()).error,'INVALID_DIAG',JSON.stringify(bad));
  assert.equal((await (await diag({...good,user_agent:'Mozilla/5.0'})).json()).error,'INVALID_BODY');
  const foreign=f.queue.request({actor:f.ob,deviceId:'pcB',kind:'storage.inventory',params:{}});
  assert.equal((await (await diag({...good,job_id:foreign.job_id})).json()).error,'JOB_NOT_FOUND');
  assert.equal((await diag(good,'')).status,401,'an approval report needs the owner session');
  const {job_id,...loginReport}={...good,phase:'login'};
  assert.equal((await diag(loginReport,'')).status,403,'a login report needs a login this browser started');
  const started=await f.post('/v2/permissions/api/login/options',{});
  assert.equal((await diag(loginReport,started.headers.get('set-cookie').split(';')[0])).status,200);
  let limited=0;
  for(let i=0;i<25;i++)if((await diag(good)).status===429)limited++;
  assert.equal(limited,6,'20 reports per session in 10 minutes');
});

test('remote execution: one passkey approval on the center opens a session, which the center can end at once',async t=>{
  const f=fixture(t,()=>Date.now(),{remoteExec:true}),passkey=syntheticPasskey();
  const cookie=await passkeySession(f,passkey);
  const work='/Users/o/work';
  const danger=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'exec.run',params:{shell:'zsh',command:'rm -rf build',cwd:work}});
  const req=f.queue.request({actor:f.oa,deviceId:'pcA',kind:'exec.session',
    params:{minutes:15,max_runs:2,roots:[work],capabilities:['run'],command_policy:{mode:'any_normal'}}});
  const state=await (await f.get('/v2/permissions/api/state',cookie)).json();
  const pd=state.pending_jobs.find(j=>j.job_id===danger.job_id),ps=state.pending_jobs.find(j=>j.job_id===req.job_id);
  assert.ok(pd.lines.some(l=>l.startsWith('⚠ 위험 명령')),'the danger is shown on the approval screen');
  assert.ok(ps.lines.some(l=>l.startsWith('기간: 15분'))&&ps.grantable===false);
  assert.equal((await f.post('/v2/permissions/api/approve/options',{job_id:req.job_id,scope:{repeat_inventory:true}},cookie)).status,400);
  const o=await (await f.post('/v2/permissions/api/approve/options',{job_id:req.job_id},cookie)).json();
  const v=await f.post('/v2/permissions/api/approve/verify',{challenge_id:o.challenge_id,kind:'approve_job',
    response:passkey.assertion(o.optionsJSON.challenge,2)},cookie);
  assert.equal(v.status,200,await v.clone().text());
  const body=await v.json();
  assert.equal(body.state,'SUCCEEDED');assert.match(body.sessionId,/^[0-9a-f-]{36}$/);
  const after=await (await f.get('/v2/permissions/api/state',cookie)).json();
  assert.deepEqual(after.exec_sessions.map(x=>[x.session_id,x.runs_left,x.roots]),[[body.sessionId,2,[work]]]);
  assert.equal(f.queue.request({actor:f.oa,deviceId:'pcA',kind:'exec.run',params:{shell:'zsh',command:'npm test',cwd:work}}).state,'QUEUED');
  assert.equal(f.queue.get({actor:f.oa,jobId:danger.job_id}).state,'AWAITING_APPROVAL','a dangerous command still needs its own approval');
  assert.equal((await f.post('/v2/permissions/api/exec/revoke',{session_id:'00000000-0000-4000-8000-000000000000'},cookie)).status,400);
  const revoked=await (await f.post('/v2/permissions/api/exec/revoke',{session_id:body.sessionId},cookie)).json();
  assert.deepEqual([revoked.state,revoked.cancelled],['REVOKED',1]);
  assert.equal((await (await f.get('/v2/permissions/api/state',cookie)).json()).exec_sessions.length,0);
  const status=await (await f.post('/v2/permissions/api/approve/status',{job_id:req.job_id},cookie)).json();
  assert.deepEqual([status.state,status.approved_with_passkey],['SUCCEEDED',true]);
});
