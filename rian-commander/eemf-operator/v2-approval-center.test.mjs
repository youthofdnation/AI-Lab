// Unified approval on the V2 stage: one owner login in the permission center, click approval for every
// ordinary job of the owner on every device of the stage, per-device Always Ask / Auto / Deny, client-bound
// standing grants made in the center, logout everywhere, and sign-in once from another RIAN service.
// Real queue, real SQLite, real center and approval handlers; only the agent side is played by the test.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,AGENT_KIND_NAMES} from './long-job-kinds.mjs';
import {createLongJobHandler,hashApprovalPassword} from './long-job-http.mjs';
import {createOwnerCenter} from './owner-center.mjs';
import {loadOwnerSso,issueOwnerAssertion,verifyOwnerAssertion} from './owner-sso.mjs';

const ORIGIN='https://center.example.test',OTHER='https://other.example.test';
const sha=x=>createHash('sha256').update(x).digest('hex');
const CLIENT_A='a'.repeat(32),CLIENT_B='b'.repeat(32);
const RELEASE={id:'mac-agent-2026-12-07',device:'pcA',platform:'darwin',repo:'youthofdnation/AI-Lab',commit:'b'.repeat(40),
  base_path:'rian-commander/eemf-operator',files:{'rian_maintenance.py':'2'.repeat(64),'rian-v2-agent.py':'1'.repeat(64)},add_kinds:[]};

function stage(t,{origin=ORIGIN,tenant='A',ownerSso=null,agentReleases=null}={}){
  const dir=mkdtempSync(join(tmpdir(),'rian-v2-approval-'));
  const store=new StagingSqlite({filename:join(dir,'stage.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const ids=['oa','ob','aa','aa2','ab'],tokens=Object.fromEntries(ids.map(i=>[i,randomBytes(40).toString('base64url')]));
  const principals=[{id:'oa',tenantId:tenant,kind:'owner'},{id:'ob',tenantId:'B',kind:'owner'},{id:'aa',tenantId:tenant,kind:'agent',deviceId:'pcA'},
    {id:'aa2',tenantId:tenant,kind:'agent',deviceId:'pcA2'},{id:'ab',tenantId:'B',kind:'agent',deviceId:'pcB'}].map(p=>({...p,tokenSha256:sha(tokens[p.id])}));
  const devices=[{id:'pcA',tenantId:tenant},{id:'pcA2',tenantId:tenant},{id:'pcB',tenantId:'B'}];
  const directory=new TenantDirectory({principals,devices});
  let now=Date.now();
  const clock=()=>now;
  const queue=new LongJobQueue({directory,store,clock,kinds:new LongJobKinds({allowStorageInventory:true,allowDiagnostics:true,agentReleases}),
    deviceKinds:{pcA:['storage.inventory','diag.wait',...(agentReleases?AGENT_KIND_NAMES:[])],pcA2:['diag.wait'],pcB:['storage.inventory','diag.wait']}});
  const pw='synthetic-owner-password-'+randomBytes(6).toString('hex');
  const approvers=[{tenantId:tenant,ownerId:'oa',...hashApprovalPassword(pw)},{tenantId:'B',ownerId:'ob',...hashApprovalPassword('another-synthetic-owner-password')}];
  const formSecret=randomBytes(48).toString('hex'),logs=[];
  const center=createOwnerCenter({deviceId:'pcA',store,queue,directory,approvers,publicOrigin:origin,formSecret,ownerSso,clock,log:x=>logs.push(x)});
  const jobs=createLongJobHandler({directory,queue,approvers,publicOrigin:origin,formSecret,ownerCenterDevice:'pcA',ownerClick:center.clickApproval,clock});
  const handle=r=>new URL(r.url).pathname.startsWith('/v2/permissions')?center(r):jobs(r);
  const actor=id=>directory.authenticate('Bearer '+tokens[id]);
  const get=(path,cookie='')=>handle(new Request(origin+path,{headers:cookie?{cookie}:{}}));
  const api=(path,data,cookie='',headers={})=>handle(new Request(origin+'/v2/permissions/api/'+path,{method:'POST',
    headers:{origin,'content-type':'application/json',...(cookie?{cookie}:{}),...headers},body:JSON.stringify(data)}));
  const form=(path,data,cookie='',headers={})=>handle(new Request(origin+path,{method:'POST',
    headers:{origin,'content-type':'application/x-www-form-urlencoded',...(cookie?{cookie}:{}),...headers},body:new URLSearchParams(data)}));
  const login=async(minutes)=>{
    const r=await form('/v2/permissions/login',{password:pw,...(minutes?{minutes:String(minutes)}:{})});
    assert.equal(r.status,303,await r.clone().text());
    return r.headers.get('set-cookie');
  };
  const cookieOf=setCookie=>setCookie.split(';')[0];
  const state=async cookie=>(await get('/v2/permissions/api/state',cookie)).json();
  const pending=async(cookie,jobId)=>(await state(cookie)).pending_jobs.find(j=>j.job_id===jobId);
  const request=(id,device,kind,params,clientRef=null)=>queue.request({actor:actor(id),deviceId:device,kind,params,clientRef});
  return {store,queue,directory,center,jobs,handle,actor,get,api,form,login,cookieOf,state,pending,request,pw,logs,origin,
    advance:s=>{now+=s*1000;},now:()=>Math.floor(now/1000)};
}

test('one login approves nothing; each job of the owner on every device is approved or denied by a click, once',async t=>{
  const f=stage(t);
  const onMac=f.request('oa','pcA','diag.wait',{seconds:1},CLIENT_A),onOther=f.request('oa','pcA2','diag.wait',{seconds:2},CLIENT_A);
  const foreign=f.request('ob','pcB','diag.wait',{seconds:1});
  const set=await f.login(240),cookie=f.cookieOf(set);
  assert.match(set,/SameSite=Lax/);assert.match(set,/Max-Age=14400/);assert.match(set,/HttpOnly/);assert.match(set,/^__Host-/);
  const s=await f.state(cookie);
  assert.deepEqual(s.pending_jobs.map(j=>j.job_id).sort(),[onMac.job_id,onOther.job_id].sort(),'both own devices, never another tenant');
  assert.ok(s.pending_jobs.every(j=>j.approve_with==='click'&&/^[a-f0-9]{64}$/.test(j.digest)));
  assert.deepEqual(s.devices.map(d=>[d.device,d.mode]),[['pcA',null],['pcA2',null]]);
  assert.equal(f.queue.get({actor:f.actor('oa'),jobId:onMac.job_id}).state,'AWAITING_APPROVAL','logging in approved nothing');
  const j=s.pending_jobs.find(x=>x.job_id===onOther.job_id);
  // CSRF and binding: wrong origin, no session, a changed digest, another owner's job.
  assert.equal((await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest},cookie,{origin:'https://attacker.example.test'})).status,403);
  assert.equal((await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest})).status,401);
  assert.equal((await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:'0'.repeat(64)},cookie)).json()).error,'JOB_SCOPE_CHANGED');
  assert.equal((await f.api('decide',{job_id:foreign.job_id,decision:'approve',digest:j.digest},cookie)).status,400);
  assert.equal(f.queue.get({actor:f.actor('ob'),jobId:foreign.job_id}).state,'AWAITING_APPROVAL');
  const ok=await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest},cookie);
  assert.equal(ok.status,200,await ok.clone().text());
  assert.deepEqual(await ok.json(),{jobId:j.job_id,state:'QUEUED',grantId:null});
  const replay=await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest},cookie);
  assert.equal(replay.status,409,'the same click cannot run the job twice');
  assert.equal(f.queue.claim({actor:f.actor('aa2'),deviceId:'pcA2'}).job.jobId,j.job_id,'dispatched exactly once');
  assert.equal(f.queue.claim({actor:f.actor('aa2'),deviceId:'pcA2'}).job,null);
  // Deny closes only the pending approval.
  const m=await f.pending(cookie,onMac.job_id);
  assert.deepEqual(await (await f.api('decide',{job_id:m.job_id,decision:'deny',digest:m.digest},cookie)).json(),{jobId:m.job_id,state:'APPROVAL_CANCELLED'});
  assert.equal(f.queue.claim({actor:f.actor('aa'),deviceId:'pcA'}).job,null,'a denied job is never dispatched');
  assert.ok(f.logs.some(x=>x.startsWith('RIAN_APPROVAL_AUDIT')&&x.includes('"deny"')));
  // After the login ends a click is refused.
  const later=f.request('oa','pcA','diag.wait',{seconds:3},CLIENT_A),lp=await f.pending(cookie,later.job_id);
  f.advance(4*3600+1);
  assert.equal((await f.api('decide',{job_id:lp.job_id,decision:'approve',digest:lp.digest},cookie)).status,401);
  assert.equal(f.queue.get({actor:f.actor('oa'),jobId:later.job_id}).state,'APPROVAL_EXPIRED');
});

test('session length is the owner\'s choice (30 min to 8 h); anything else is refused',async t=>{
  const f=stage(t);
  assert.match(await f.login(),/Max-Age=1800/);
  assert.match(await f.login(480),/Max-Age=28800/);
  assert.equal((await f.form('/v2/permissions/login',{password:f.pw,minutes:'600'})).status,400);
  const page=await (await f.get('/v2/permissions')).text();
  assert.match(page,/로그인 유지시간/);assert.match(page,/<option value="60" selected>1시간<\/option>/);
});

test('Deny stops new requests, approvals and dispatch on that device only; Always Ask pauses grants; Auto needs fresh presence',async t=>{
  const f=stage(t),cookie=f.cookieOf(await f.login(60));
  // A standing grant made the old way (password page, no mode chosen yet) keeps working until a mode is chosen.
  const first=f.request('oa','pcA','diag.wait',{seconds:5},CLIENT_A);
  f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:first.job_id,grant:{minutes:60,maxRuns:5}});
  f.queue.cancel({actor:f.actor('oa'),jobId:first.job_id});
  const legacy=f.request('oa','pcA','diag.wait',{seconds:5},CLIENT_B);
  assert.deepEqual([legacy.state,legacy.via_standing_grant],['QUEUED',true],'legacy grant, no mode chosen: as before');
  f.queue.cancel({actor:f.actor('oa'),jobId:legacy.job_id});
  // Always Ask: the grant stays but does not apply.
  assert.equal((await f.api('mode',{device:'pcA',mode:'ASK'},cookie)).status,200);
  for(const j of f.queue.list({actor:f.actor('oa'),limit:20}))if(!j.terminal)f.queue.cancel({actor:f.actor('oa'),jobId:j.job_id});
  const asked=f.request('oa','pcA','diag.wait',{seconds:5},CLIENT_A);
  assert.equal(asked.state,'AWAITING_APPROVAL');
  const g=(await f.state(cookie)).grants;
  assert.equal(g.length,1);assert.equal(g[0].paused,true);assert.equal(g[0].client_bound,false);
  // Auto is refused once the login is older than 10 minutes; narrowing is always allowed.
  f.advance(11*60);
  assert.equal((await (await f.api('mode',{device:'pcA',mode:'AUTO'},cookie)).json()).error,'STEP_UP_REQUIRED');
  assert.equal((await f.api('mode',{device:'pcA2',mode:'DENY'},cookie)).status,200);
  assert.equal((await f.api('mode',{device:'pcB',mode:'ASK'},cookie)).status,400,'another tenant\'s device');
  assert.equal((await f.api('mode',{device:'pcA',mode:'OFF'},cookie)).status,400);
  // Deny on pcA2: no new request, no approval, no dispatch; pcA is untouched.
  assert.throws(()=>f.request('oa','pcA2','diag.wait',{seconds:1},CLIENT_A),/OWNER_POLICY_DENY/);
  assert.equal(f.queue.claim({actor:f.actor('aa2'),deviceId:'pcA2'}).held,'OWNER_POLICY_DENY');
  assert.equal(f.queue.approvalMode('A','pcA'),'ASK');
  // A fresh login allows Auto, and the paused grant applies again.
  const fresh=f.cookieOf(await f.login(60));
  assert.equal((await f.api('mode',{device:'pcA',mode:'AUTO'},fresh)).status,200);
  f.queue.cancel({actor:f.actor('oa'),jobId:asked.job_id});
  const resumed=f.request('oa','pcA','diag.wait',{seconds:5},CLIENT_A);
  assert.deepEqual([resumed.state,resumed.via_standing_grant],['QUEUED',true],'the paused grant applies again in Auto');
  // A job queued before Deny is held, not dispatched, while Deny lasts.
  assert.equal((await f.api('mode',{device:'pcA',mode:'DENY'},fresh)).status,200);
  assert.equal(f.queue.claim({actor:f.actor('aa'),deviceId:'pcA'}).held,'OWNER_POLICY_DENY');
  assert.equal(f.request('ob','pcB','diag.wait',{seconds:1}).state,'AWAITING_APPROVAL','another owner\'s device is not affected');
  assert.ok(f.logs.some(x=>x.includes('"mode"')&&x.includes('"DENY"')));
});

test('Auto grants made in the center: same client, same exact job, bounded time and runs, revocable',async t=>{
  const f=stage(t),cookie=f.cookieOf(await f.login(60));
  const p=async id=>f.pending(cookie,id);
  const job=f.request('oa','pcA','diag.wait',{seconds:7},CLIENT_A);
  let j=await p(job.job_id);
  assert.equal((await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest,grant:{minutes:60,runs:2}},cookie)).json()).error,'GRANT_NEEDS_AUTO_MODE');
  assert.equal((await f.api('mode',{device:'pcA',mode:'AUTO'},cookie)).status,200);
  j=await p(job.job_id);
  assert.equal(j.auto_grantable,true);
  for(const bad of [{minutes:61,runs:2},{minutes:0,runs:2},{minutes:60,runs:0},{minutes:60,runs:61},{minutes:1.5,runs:2}])
    assert.equal((await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest,grant:bad},cookie)).json()).error,'INVALID_GRANT');
  const made=await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest,grant:{minutes:30,runs:2}},cookie)).json();
  assert.equal(made.state,'QUEUED');assert.ok(made.grantId);
  const [grant]=(await f.state(cookie)).grants;
  assert.equal(grant.client_bound,true);assert.equal(grant.expires_at-grant.created_at,1800);assert.equal(grant.runs_left,2);
  f.queue.cancel({actor:f.actor('oa'),jobId:job.job_id});
  // Another client, other params, another device: not covered.
  const otherClient=f.request('oa','pcA','diag.wait',{seconds:7},CLIENT_B);
  assert.equal(otherClient.state,'AWAITING_APPROVAL');f.queue.cancel({actor:f.actor('oa'),jobId:otherClient.job_id});
  const otherParams=f.request('oa','pcA','diag.wait',{seconds:8},CLIENT_A);
  assert.equal(otherParams.state,'AWAITING_APPROVAL');f.queue.cancel({actor:f.actor('oa'),jobId:otherParams.job_id});
  const noClient=f.request('oa','pcA','diag.wait',{seconds:7},null);
  assert.equal(noClient.state,'AWAITING_APPROVAL');f.queue.cancel({actor:f.actor('oa'),jobId:noClient.job_id});
  // The same request runs without a click, twice, then needs a click again.
  for(let i=0;i<2;i++){const r=f.request('oa','pcA','diag.wait',{seconds:7},CLIENT_A);assert.equal(r.state,'QUEUED');assert.equal(r.via_standing_grant,true);f.queue.cancel({actor:f.actor('oa'),jobId:r.job_id});}
  const third=f.request('oa','pcA','diag.wait',{seconds:7},CLIENT_A);
  assert.equal(third.state,'AWAITING_APPROVAL');
  // A grant needs presence within 10 minutes, and expires on time; revoke-all empties the list.
  f.advance(11*60);
  j=await p(third.job_id);
  assert.equal((await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest,grant:{minutes:60,runs:3}},cookie)).json()).error,'STEP_UP_REQUIRED');
  const again=f.cookieOf(await f.login(60));
  assert.ok((await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest,grant:{minutes:60,runs:3}},again)).json()).grantId);
  f.queue.cancel({actor:f.actor('oa'),jobId:third.job_id});
  f.advance(61*60);
  const afterExpiry=f.request('oa','pcA','diag.wait',{seconds:7},CLIENT_A);
  assert.equal(afterExpiry.state,'AWAITING_APPROVAL','a grant ends at its time');
  // Not grantable: storage inventory without a client reference.
  const fresh=f.cookieOf(await f.login(60));
  const inv=f.request('oa','pcA','storage.inventory',{},null),ij=await f.pending(fresh,inv.job_id);
  assert.equal(ij.auto_grantable,false);
  assert.equal((await (await f.api('decide',{job_id:ij.job_id,decision:'approve',digest:ij.digest,grant:{minutes:60,runs:3}},fresh)).json()).error,'GRANT_NOT_ALLOWED_FOR_KIND');
  assert.equal((await f.api('revoke-all',{},fresh)).status,200);
  assert.equal((await f.state(fresh)).grants.length,0);
});

test('agent maintenance keeps one passkey per job: no click, no grant, not from the approval link',async t=>{
  const f=stage(t,{agentReleases:[RELEASE]}),cookie=f.cookieOf(await f.login(60));
  const job=f.request('oa','pcA','agent.status',{},CLIENT_A),j=await f.pending(cookie,job.job_id);
  assert.equal(j.approve_with,'passkey');
  assert.equal((await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest},cookie)).json()).error,'PASSKEY_APPROVAL_REQUIRED');
  assert.throws(()=>f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:j.job_id,method:'owner_click'}),/PASSKEY_APPROVAL_REQUIRED/);
  const page=await (await f.get('/v2/approve/'+j.job_id,cookie)).text();
  assert.doesNotMatch(page,/name="decision"/);
  // The owner may still deny it with a click.
  assert.equal((await (await f.api('decide',{job_id:j.job_id,decision:'deny',digest:j.digest},cookie)).json()).state,'APPROVAL_CANCELLED');
});

test('the approval link shows buttons in a live owner session: session-bound ticket, exact origin, one use',async t=>{
  const f=stage(t),cookie=f.cookieOf(await f.login(60));
  const job=f.request('oa','pcA2','diag.wait',{seconds:4},CLIENT_A);
  const anonymous=await (await f.get('/v2/approve/'+job.job_id)).text();
  assert.match(anonymous,/type="password"/);assert.match(anonymous,/권한 관리센터 로그인/);
  const html=await (await f.get('/v2/approve/'+job.job_id,cookie)).text();
  assert.doesNotMatch(html,/type="password"/,'no password in a live session');
  assert.match(html,/로그인만으로는 아무 작업도 승인되지 않으며/);
  const field=name=>new RegExp('name="'+name+'" value="([^"]+)"').exec(html)[1];
  const data={job_id:field('job_id'),digest:field('digest'),ticket:field('ticket'),decision:'approve'};
  const other=f.cookieOf(await f.login(60));
  assert.equal((await f.form('/v2/permissions/decide',data,other)).status,409,'a ticket of another session');
  assert.equal((await f.form('/v2/permissions/decide',data,cookie,{origin:'https://attacker.example.test'})).status,403);
  assert.equal((await f.form('/v2/permissions/decide',data)).status,401);
  const ok=await f.form('/v2/permissions/decide',data,cookie);
  assert.equal(ok.status,200);assert.match(await ok.text(),/승인 완료/);
  assert.equal(f.queue.get({actor:f.actor('oa'),jobId:job.job_id}).state,'QUEUED');
  assert.equal((await f.form('/v2/permissions/decide',data,cookie)).status,409,'replay');
  f.queue.cancel({actor:f.actor('oa'),jobId:job.job_id});
  // Deny mode: the link offers nothing.
  assert.equal((await f.api('mode',{device:'pcA',mode:'DENY'},cookie)).status,200);
  const queued=f.request('oa','pcA2','diag.wait',{seconds:9},CLIENT_A);
  assert.equal((await f.api('mode',{device:'pcA2',mode:'DENY'},cookie)).status,200);
  const denied=await f.get('/v2/approve/'+queued.job_id,cookie);
  assert.equal(denied.status,409);assert.match(await denied.text(),/새 작업 차단\(Deny\) 모드/);
  // Always Ask: the password page offers no repeat approval and a stale repeat form approves once only.
  assert.equal((await f.api('mode',{device:'pcA2',mode:'ASK'},cookie)).status,200);
  const page=await (await f.get('/v2/approve/'+queued.job_id)).text();
  assert.doesNotMatch(page,/name="standing"/);
  const ticket=/name="ticket" value="([^"]+)"/.exec(page)[1];
  const r=await f.form('/v2/approve/'+queued.job_id,{ticket,password:f.pw,standing:'1',minutes:'60',runs:'3'});
  assert.equal(r.status,200);assert.match(await r.text(),/이번 1건만 승인/);
  assert.equal(f.queue.listGrants(f.actor('oa')).length,0);
});

test('logout everywhere ends every center session, revokes grants and leaves no device in Auto (Deny stays)',async t=>{
  const f=stage(t),a=f.cookieOf(await f.login(60)),b=f.cookieOf(await f.login(480));
  assert.equal((await f.api('mode',{device:'pcA',mode:'AUTO'},a)).status,200);
  assert.equal((await f.api('mode',{device:'pcA2',mode:'DENY'},a)).status,200);
  const job=f.request('oa','pcA','diag.wait',{seconds:6},CLIENT_A),j=await f.pending(a,job.job_id);
  assert.ok((await (await f.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest,grant:{minutes:60,runs:5}},a)).json()).grantId);
  const out=await f.api('logout-all',{},b);
  assert.equal(out.status,200);assert.match(out.headers.get('set-cookie'),/Max-Age=0/);
  assert.deepEqual(await out.json(),{ok:true,sessions:2,revoked:1});
  assert.equal((await f.get('/v2/permissions/api/state',a)).status,401);
  assert.equal((await f.get('/v2/permissions/api/state',b)).status,401);
  assert.equal(f.queue.approvalMode('A','pcA'),'ASK');assert.equal(f.queue.approvalMode('A','pcA2'),'DENY');
  assert.equal(f.queue.listGrants(f.actor('oa')).length,0);
});

test('the center page and the client script render modes, grants and buttons on PC and phone',async t=>{
  const f=stage(t),cookie=f.cookieOf(await f.login(60));
  const html=await (await f.get('/v2/permissions',cookie)).text();
  assert.match(html,/name="viewport" content="width=device-width,initial-scale=1"/);
  assert.match(html,/로그인만으로는 아무 작업도 승인되지 않습니다/);
  assert.match(html,/grid-template-columns:repeat\(auto-fit,minmax\(280px,1fr\)\)/);
  const client=await (await f.get('/v2/permissions/app.js')).text();
  for(const text of ['장치별 승인 정책','활성 자동 승인','모든 자동 승인 즉시 철회','전체 로그아웃·권한 철회','본인 다시 확인(패스키)','다른 RIAN 관리센터','data-action="decide"','소유자 식별자'])
    assert.ok(client.includes(text),text);
});

async function keyPair(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  return {publicKey:publicKey.export({type:'spki',format:'der'}).toString('base64url'),signingKey:privateKey.export({type:'pkcs8',format:'der'}).toString('base64url')};
}

test('sign in once: a one-minute, audience-bound, single-use owner assertion opens the other center without its password',async t=>{
  const keys=await keyPair(),wrong=await keyPair();
  const issuerSso=await loadOwnerSso({signingKey:keys.signingKey,audiences:[{origin:OTHER,accept:OTHER+'/v2/permissions/sso',label:'EEM V2 관리센터'}]},ORIGIN);
  const rpSso=await loadOwnerSso({trust:[{iss:ORIGIN,publicKey:keys.publicKey,sub:'A/oa'}]},OTHER);
  const issuer=stage(t,{ownerSso:issuerSso}),rp=stage(t,{origin:OTHER,tenant:'E',ownerSso:rpSso});
  const cookie=issuer.cookieOf(await issuer.login(240));
  assert.deepEqual((await issuer.state(cookie)).sso_targets,[{index:0,label:'EEM V2 관리센터'}]);
  assert.equal((await issuer.form('/v2/permissions/sso/issue',{audience:'0'})).status,401);
  assert.equal((await issuer.form('/v2/permissions/sso/issue',{audience:'0'},cookie,{origin:'https://attacker.example.test'})).status,403);
  const handoff=await issuer.form('/v2/permissions/sso/issue',{audience:'0'},cookie);
  assert.equal(handoff.status,200);
  assert.match(handoff.headers.get('content-security-policy'),new RegExp("form-action "+OTHER.replace(/\./g,'\\.')+";"));
  assert.equal(handoff.headers.get('referrer-policy'),'strict-origin');
  const page=await handoff.text();
  assert.equal(/action="([^"]+)"/.exec(page)[1],OTHER+'/v2/permissions/sso');
  const assertion=/name="assertion" value="([^"]+)"/.exec(page)[1];
  const accept=(value,origin=ORIGIN)=>rp.handle(new Request(OTHER+'/v2/permissions/sso',{method:'POST',
    headers:{origin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({assertion:value})}));
  assert.equal((await accept(assertion,'https://attacker.example.test')).status,401,'posted from another site');
  const ok=await accept(assertion);
  assert.equal(ok.status,303);assert.equal(ok.headers.get('location'),'/v2/permissions');
  const rpCookie=rp.cookieOf(ok.headers.get('set-cookie'));
  const s=await rp.state(rpCookie);
  assert.equal(s.owner,'oa');assert.equal(s.tenant,'E');assert.equal(s.auth_method,'sso');assert.equal(s.fresh_until,null);
  assert.ok(s.session_expires_at<=issuer.now()+4*3600,'never longer than the issuer\'s session');
  assert.equal((await accept(assertion)).status,401,'single use');
  // The session clicks, but cannot widen anything or enroll a passkey without presence on this service.
  const job=rp.request('oa','pcA','diag.wait',{seconds:1},CLIENT_A),j=await rp.pending(rpCookie,job.job_id);
  assert.equal((await rp.api('decide',{job_id:j.job_id,decision:'approve',digest:j.digest},rpCookie)).status,200);
  assert.equal((await (await rp.api('mode',{device:'pcA',mode:'AUTO'},rpCookie)).json()).error,'STEP_UP_REQUIRED');
  assert.equal((await (await rp.api('register/options',{},rpCookie)).json()).error,'OWNER_RECOVERY_LOGIN_REQUIRED');
  // Wrong audience, wrong key, wrong owner, expired, tampered: all refused.
  const now=issuer.now(),mk=(o={})=>issueOwnerAssertion({sso:o.sso??issuerSso,iss:ORIGIN,aud:o.aud??OTHER,sub:o.sub??'A/oa',sessionExpires:now+3600,amr:'password',now:o.now??now});
  const forged=await loadOwnerSso({signingKey:wrong.signingKey,audiences:[{origin:OTHER,accept:OTHER+'/x',label:'x'}]},ORIGIN);
  for(const bad of [await mk({aud:'https://third.example.test'}),await mk({sso:forged}),await mk({sub:'A/other'}),await mk({now:now-120})]){
    assert.equal((await accept(bad)).status,401);
  }
  const good=await mk(),[payload,sig]=good.split('.');
  const tampered=Buffer.from(JSON.stringify({...JSON.parse(Buffer.from(payload,'base64url')),sx:now+86400})).toString('base64url')+'.'+sig;
  assert.equal((await accept(tampered)).status,401);
  await assert.rejects(verifyOwnerAssertion({sso:rpSso,assertion:good,aud:OTHER,now:now+61}),/OWNER_SSO_REJECTED/);
  // A center without trust configured has no sign-in endpoint.
  assert.equal((await issuer.form('/v2/permissions/sso',{assertion:good})).status,404);
});

test('owner sign-in configuration is strict',async()=>{
  const keys=await keyPair();
  for(const bad of [{extra:1},{audiences:[{origin:OTHER,accept:OTHER+'/x',label:'x'}]},
    {signingKey:keys.signingKey,audiences:[{origin:OTHER,accept:'https://elsewhere.example.test/x',label:'x'}]},
    {signingKey:keys.signingKey,audiences:[{origin:ORIGIN,accept:ORIGIN+'/x',label:'self'}]},
    {trust:[{iss:'http://plain.example.test',publicKey:keys.publicKey,sub:'A/oa'}]},
    {trust:[{iss:OTHER,publicKey:keys.publicKey,sub:'A/oa'},{iss:OTHER,publicKey:keys.publicKey,sub:'A/oa'}]}])
    await assert.rejects(loadOwnerSso(bad,ORIGIN),/INVALID_OWNER_SSO/);
  assert.equal(await loadOwnerSso(null,ORIGIN),null);
});
