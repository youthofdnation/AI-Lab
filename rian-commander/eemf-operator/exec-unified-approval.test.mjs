// Remote execution under unified approval: ordinary commands and file jobs are approved with a button in a live
// owner session of the permission center (never on the password page); dangerous commands and a new execution
// session need a passkey; execution sessions follow the device mode (Always Ask pauses them, Deny blocks) and are
// bound to the OAuth client whose request created them; revoking everything also ends execution sessions.
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,EXEC_KIND_NAMES} from './long-job-kinds.mjs';
import {FleetPolicy,REMOTE_EXEC} from './fleet-policy.mjs';
import {createLongJobHandler,hashApprovalPassword} from './long-job-http.mjs';
import {createOwnerCenter} from './owner-center.mjs';

const ORIGIN='https://rian-exec-center.example.test',ROOT='/Users/o/work';
const sha=b=>createHash('sha256').update(b).digest('hex');
const CLIENT_A='a'.repeat(32),CLIENT_B='b'.repeat(32);
const cmd=(command,over={})=>({shell:'zsh',command,cwd:ROOT+'/proj',timeout_seconds:60,...over});
const scope=(over={})=>({minutes:15,max_runs:3,roots:[ROOT],capabilities:['run','read','write'],command_policy:{mode:'any_normal'},...over});

function stage(t){
  const dir=mkdtempSync(join(tmpdir(),'rian-exec-center-'));
  const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const tkn=Object.fromEntries(['oa','ob','aa','ab'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:'mac',tenantId:'A'},{id:'pcB',tenantId:'B'}],
    principals:[['oa','A','owner'],['ob','B','owner'],['aa','A','agent','mac'],['ab','B','agent','pcB']]
      .map(([id,tenantId,kind,deviceId])=>({id,tenantId,kind,...(deviceId?{deviceId}:{}),tokenSha256:sha(tkn[id])}))});
  const kinds=new LongJobKinds({allowFleet:true,allowRemoteExec:true,allowStorageInventory:true});
  const fleet=new FleetPolicy({version:1,denylist:{deviceIds:['excluded']},devices:['mac','pcB'].map(id=>({id,hostname:id,status:'ACTIVE',maxConcurrent:4,
    allowedKinds:[...EXEC_KIND_NAMES,'fleet.inventory'],dataClasses:['synthetic',REMOTE_EXEC]}))},{knownKinds:new Set(kinds.names())});
  const queue=new LongJobQueue({directory,store,kinds,fleet});
  const pw='synthetic-owner-password-'+randomBytes(6).toString('hex');
  const approvers=[{tenantId:'A',ownerId:'oa',...hashApprovalPassword(pw)},{tenantId:'B',ownerId:'ob',...hashApprovalPassword('another-synthetic-owner-password')}];
  const formSecret=randomBytes(48).toString('hex');
  const center=createOwnerCenter({deviceId:'mac',store,queue,directory,approvers,publicOrigin:ORIGIN,formSecret});
  const jobs=createLongJobHandler({directory,queue,approvers,publicOrigin:ORIGIN,formSecret,ownerCenterDevice:['mac'],ownerClick:center.clickApproval});
  const handle=r=>new URL(r.url).pathname.startsWith('/v2/permissions')?center(r):jobs(r);
  const actor=x=>directory.authenticate('Bearer '+tkn[x]);
  const oa=actor('oa');
  const request=(kind,params,clientRef=CLIENT_A)=>queue.request({actor:oa,deviceId:'mac',kind,params,clientRef});
  const form=(path,data,cookie='')=>handle(new Request(ORIGIN+path,{method:'POST',
    headers:{origin:ORIGIN,'content-type':'application/x-www-form-urlencoded',...(cookie?{cookie}:{})},body:new URLSearchParams(data)}));
  const api=(path,data,cookie)=>handle(new Request(ORIGIN+'/v2/permissions/api/'+path,{method:'POST',
    headers:{origin:ORIGIN,'content-type':'application/json',cookie},body:JSON.stringify(data)}));
  const login=async()=>(await form('/v2/permissions/login',{password:pw,minutes:'60'})).headers.get('set-cookie').split(';')[0];
  const pending=async(cookie,id)=>(await (await handle(new Request(ORIGIN+'/v2/permissions/api/state',{headers:{cookie}}))).json()).pending_jobs.find(j=>j.job_id===id);
  const state=async cookie=>(await handle(new Request(ORIGIN+'/v2/permissions/api/state',{headers:{cookie}}))).json();
  const passkeyApprove=jobId=>queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId,method:'passkey'});
  return {queue,handle,oa,aa:actor('aa'),request,form,api,login,pending,state,pw,passkeyApprove};
}

test('an ordinary command is approved with a button in the center, never on the password page; a dangerous one needs a passkey',async t=>{
  const f=stage(t),cookie=await f.login();
  const r=f.request('exec.run',cmd('npm test'));
  const p=await f.pending(cookie,r.job_id);
  assert.equal(p.approve_with,'click');
  // The approval link: no password form without a session, buttons with one; the password POST is refused.
  const anonymous=await f.handle(new Request(ORIGIN+'/v2/approve/'+r.job_id));
  assert.equal(anonymous.status,403);
  const text=await anonymous.text();
  assert.doesNotMatch(text,/type="password"/);assert.match(text,/권한 관리센터에서 승인하는 작업/);
  assert.match(await (await f.handle(new Request(ORIGIN+'/v2/approve/'+r.job_id,{headers:{cookie}}))).text(),/name="decision" value="approve"/);
  assert.equal((await f.form('/v2/approve/'+r.job_id,{ticket:'x',password:f.pw})).status,403);
  // One click in the live session.
  const ok=await (await f.api('decide',{job_id:r.job_id,decision:'approve',digest:p.digest},cookie)).json();
  assert.equal(ok.state,'QUEUED');
  const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
  assert.deepEqual([job.kind,job.approval,job.scope],['exec.run','owner',null]);
  // A dangerous command: passkey only.
  const d=f.request('exec.run',cmd('git reset --hard'));
  const dp=await f.pending(cookie,d.job_id);
  assert.equal(dp.approve_with,'passkey');
  assert.ok(dp.lines.some(l=>l.startsWith('⚠')));
  assert.equal((await (await f.api('decide',{job_id:d.job_id,decision:'approve',digest:dp.digest},cookie)).json()).error,'PASSKEY_APPROVAL_REQUIRED');
  assert.equal((await f.handle(new Request(ORIGIN+'/v2/approve/'+d.job_id,{headers:{cookie}}))).status,403);
  // It can still be denied with a click.
  assert.equal((await (await f.api('decide',{job_id:d.job_id,decision:'deny',digest:dp.digest},cookie)).json()).state,'APPROVAL_CANCELLED');
  // A file read is a click too; a new execution session is passkey only.
  const read=f.request('file.read',{path:ROOT+'/a.txt'});
  assert.equal((await f.pending(cookie,read.job_id)).approve_with,'click');
  const s=f.request('exec.session',scope());
  assert.equal((await f.pending(cookie,s.job_id)).approve_with,'passkey');
});

test('execution sessions follow the device mode and the requesting client; revoking everything ends them',async t=>{
  const f=stage(t),cookie=await f.login();
  // Always Ask: a new session is not created.
  assert.equal((await f.api('mode',{device:'mac',mode:'ASK'},cookie)).status,200);
  const refused=f.request('exec.session',scope());
  assert.throws(()=>f.passkeyApprove(refused.job_id),/GRANT_NEEDS_AUTO_MODE/);
  f.queue.cancel({actor:f.oa,jobId:refused.job_id});
  // Auto: the session works for the same client and an ordinary command in scope only.
  assert.equal((await f.api('mode',{device:'mac',mode:'AUTO'},cookie)).status,200);
  const sid=f.passkeyApprove(f.request('exec.session',scope({max_runs:5})).job_id).sessionId;
  const first=f.request('exec.run',cmd('npm test'));
  assert.deepEqual([first.state,first.via_exec_session],['QUEUED',true]);
  assert.equal(f.request('exec.run',cmd('npm run lint'),CLIENT_B).state,'AWAITING_APPROVAL','another app cannot use the session');
  assert.equal(f.request('exec.run',cmd('git reset --hard')).state,'AWAITING_APPROVAL','dangerous: never through a session');
  // Always Ask pauses it; Deny blocks new work outright.
  assert.equal((await f.api('mode',{device:'mac',mode:'ASK'},cookie)).status,200);
  assert.equal(f.request('exec.run',cmd('npm run build')).state,'AWAITING_APPROVAL','paused in Always Ask');
  assert.equal((await f.api('mode',{device:'mac',mode:'DENY'},cookie)).status,200);
  assert.throws(()=>f.request('exec.run',cmd('npm run docs')),/OWNER_POLICY_DENY/);
  assert.equal((await f.api('mode',{device:'mac',mode:'AUTO'},cookie)).status,200);
  const s=await f.state(cookie);
  assert.deepEqual(s.exec_sessions.map(x=>x.session_id),[sid]);
  // Revoke everything: the session ends, a queued run from it is cancelled.
  const out=await (await f.api('revoke-all',{},cookie)).json();
  assert.equal(out.revoked,1);
  assert.equal((await f.state(cookie)).exec_sessions.length,0);
  assert.equal(f.queue.get({actor:f.oa,jobId:first.job_id}).state,'CANCELLED');
  assert.equal(f.request('exec.run',cmd('npm test --watch=false')).state,'AWAITING_APPROVAL');
});
