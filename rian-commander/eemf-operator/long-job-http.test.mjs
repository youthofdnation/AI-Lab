import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds} from './long-job-kinds.mjs';
import {FleetPolicy} from './fleet-policy.mjs';
import {stagingConfigFromEnv,ownerApprovalCoverage,createStagingService} from './staging-server.mjs';
import {createLongJobHandler,hashApprovalPassword,clientRefFor} from './long-job-http.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const ORIGIN='https://rian-commander-tenant-staging.example.test';
function fixture(t, withFleet=false, withStorage=false, {approverTenants=['A','B']}={}){
 const dir=mkdtempSync(join(tmpdir(),'rian-ljhttp-'));
 const tkn=Object.fromEntries(['oa','ob','aa','ab'].map(x=>[x,randomBytes(40).toString('base64url')]));
 const directory=new TenantDirectory({devices:[{id:'pcA',tenantId:'A'},{id:'pcB',tenantId:'B'}],
  principals:[['oa','A','owner'],['ob','B','owner'],['aa','A','agent','pcA'],['ab','B','agent','pcB']]
   .map(([id,tenantId,kind,deviceId])=>({id,tenantId,kind,...(deviceId?{deviceId}:{}),tokenSha256:sha(tkn[id])}))});
 const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
 const kinds=new LongJobKinds({allowDiagnostics:true,allowFleet:withFleet,allowStorageInventory:withStorage});
 const fleet=withFleet?new FleetPolicy({version:1,denylist:{hostnames:['DENIED-PC']},devices:[
  {id:'pcA',hostname:'pcA',status:withStorage?'ACTIVE':'QUARANTINED',
   allowedKinds:withStorage?['diag.wait','fleet.inventory','storage.inventory','mail.search','salpion.worker.start']:['fleet.inventory'],
   maxConcurrent:1,gpuSlots:0,dataClasses:withStorage?['synthetic','storage_metadata']:['synthetic']},
  {id:'pcB',hostname:'pcB',status:'QUARANTINED',allowedKinds:['fleet.inventory'],maxConcurrent:1,gpuSlots:0,dataClasses:['synthetic']}
 ]},{knownKinds:new Set(kinds.names())}):null;
 const queue=new LongJobQueue({directory,store,kinds,fleet});
 const pwA='synthetic-owner-A-password-'+randomBytes(4).toString('hex'),pwB='synthetic-owner-B-password-'+randomBytes(4).toString('hex');
 const approvers=[{tenantId:'A',ownerId:'oa',...hashApprovalPassword(pwA)},{tenantId:'B',ownerId:'ob',...hashApprovalPassword(pwB)}].filter(a=>approverTenants.includes(a.tenantId));
 const handler=createLongJobHandler({directory,queue,approvers,publicOrigin:ORIGIN,formSecret:randomBytes(48).toString('hex')});
 t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
 const rpc=async(who,method,params={},extra={})=>{
  const r=await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+tkn[who],'content-type':'application/json',...extra},body:JSON.stringify({jsonrpc:'2.0',id:7,method,params})}));
  return {status:r.status,body:r.status===202?null:await r.json()};
 };
 const tool=async(who,name,args,headers={})=>{
  const {body}=await rpc(who,'tools/call',{name,arguments:args},headers);
  const textOut=body.result.content[0].text;
  return body.result.isError?{error:textOut}:JSON.parse(textOut);
 };
 const agentCall=async(who,path,payload)=>{
  const r=await handler(new Request(ORIGIN+path,{method:'POST',headers:{authorization:'Bearer '+tkn[who],'content-type':'application/json'},body:JSON.stringify(payload)}));
  return {status:r.status,body:await r.json()};
 };
 const approvePage=async(jobId)=>{
  const r=await handler(new Request(ORIGIN+'/v2/approve/'+jobId));
  const html=await r.text();
  return {status:r.status,html,ticket:/name="ticket" value="([^"]+)"/.exec(html)?.[1]};
 };
 const submit=async(jobId,fields,origin=ORIGIN)=>{
  const r=await handler(new Request(ORIGIN+'/v2/approve/'+jobId,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded',...(origin?{origin}:{})},body:new URLSearchParams(fields).toString()}));
  return {status:r.status,html:await r.text()};
 };
 return {tkn,rpc,tool,agentCall,approvePage,submit,pwA,pwB,queue,directory,handler};
}

test('MCP: tools list has no approve tool; start returns job_id + approval_url immediately',async t=>{
 const f=fixture(t);
 const list=await f.rpc('oa','tools/list');
 const names=list.body.result.tools.map(x=>x.name);
 assert.deepEqual(names,['rian_v2_devices','rian_v2_start_job','rian_v2_job_status','rian_v2_list_jobs','rian_v2_cancel_job','rian_v2_list_grants','rian_v2_revoke_grant']);
 assert.ok(!names.some(n=>/approve/.test(n)));
 const t0=Date.now();
 const s=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'diag.wait',params:{seconds:60}});
 assert.ok(Date.now()-t0<2000,'no synchronous execution wait');
 assert.equal(s.state,'AWAITING_APPROVAL');
 assert.equal(s.approval_url,ORIGIN+'/v2/approve/'+s.job_id);
 assert.match(s.guidance,/승인/);
 assert.equal((await f.rpc('oa','notifications/initialized')).status,202);
 assert.equal((await f.rpc('aa','tools/list')).status,401,'agent token is not an owner');
 const anon=await f.handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',headers:{'content-type':'application/json'},body:'{}'}));
 assert.equal(anon.status,401,'anonymous MCP call rejected');
});

test('scoped inventory MCP uses existing approval and rejects other arguments or tenant',async t=>{
 const f=fixture(t,true);
 const list=await f.rpc('oa','tools/list');
 assert.ok(list.body.result.tools.some(x=>x.name==='rian_v2_request_inventory'));
 const result=await f.tool('oa','rian_v2_request_inventory',{device:'pcA'});
 assert.equal(result.state,'AWAITING_APPROVAL');
 assert.equal(result.approval_url,ORIGIN+'/v2/approve/'+result.job_id);
 assert.equal((await f.tool('oa','rian_v2_request_inventory',{device:'pcA',argv:['cmd']})).error,'INVALID_ARGUMENTS');
 assert.equal((await f.tool('oa','rian_v2_request_inventory',{device:'auto'})).error,'INVALID_ARGUMENTS');
 assert.equal((await f.tool('oa','rian_v2_request_inventory',{device:'pcB'})).error,'NOT_FOUND');
 assert.equal((await f.agentCall('aa','/v2/agent/claim',{deviceId:'pcA'})).body.job,null);
 const page=await f.approvePage(result.job_id);
 assert.equal((await f.submit(result.job_id,{ticket:page.ticket,password:f.pwA})).status,200);
 const claim=await f.agentCall('aa','/v2/agent/claim',{deviceId:'pcA'});
 assert.equal(claim.body.job.kind,'fleet.inventory');
 assert.deepEqual(claim.body.job.params,{});
});

test('staging enrolls the metadata class only on the configured active storage device',()=>{
 const member=id=>({id,hostname:id,status:'ACTIVE',maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']});
 const fleet={version:1,denylist:{deviceIds:['excluded']},devices:[member('mac'),member('compute')]};
 const env={RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_ALLOW_FLEET:'1',RIAN_STAGE_STORAGE_INVENTORY:'1',
   RIAN_STAGE_STORAGE_INVENTORY_DEVICE:'mac',RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify(fleet),
   RIAN_STAGE_DEVICES_JSON:'[]',RIAN_STAGE_PRINCIPALS_JSON:'[{"tenantId":"A"},{"tenantId":"B"}]'};
 const policy=new FleetPolicy(stagingConfigFromEnv(env).fleetPolicy);
 assert.deepEqual(policy.device('mac').dataClasses,['synthetic','storage_metadata']);
 assert.equal(policy.device('mac').privateDataApproved,false);
 assert.deepEqual(policy.device('compute'),new FleetPolicy(fleet).device('compute'));
 assert.throws(()=>policy.assertDispatchable('mac','fleet.inventory',{dataClass:'storage_metadata'}),/DATA_CLASS_NOT_ALLOWED/);
 assert.throws(()=>policy.assertDispatchable('mac','fleet.inventory',{dataClass:'private'}),/DATA_CLASS_NOT_ALLOWED/);
 assert.throws(()=>policy.assertDispatchable('compute','storage.inventory',{dataClass:'storage_metadata'}),/KIND_NOT_ALLOWED/);
 const off=stagingConfigFromEnv({...env,RIAN_STAGE_STORAGE_INVENTORY:'0'});
 assert.deepEqual(off.fleetPolicy,fleet);
});

test('storage inventory has a device and client bound grant independent of workload data',async t=>{
 const f=fixture(t,true,true);
 const ref={'x-rian-client-ref':clientRefFor('first-client')};
 const request=(headers=ref)=>f.tool('oa','rian_v2_storage_inventory',{device:'pcA'},headers);
 const start=(kind,params,dataClass)=>f.tool('oa','rian_v2_start_job',{device:'pcA',kind,params,fleet:{dataClass}},ref);
 assert.equal((await f.tool('ob','rian_v2_storage_inventory',{device:'pcA'},ref)).error,'NOT_FOUND');
 assert.equal((await f.tool('ob','rian_v2_storage_inventory',{device:'pcB'},ref)).error,'DEVICE_QUARANTINED');
 assert.equal((await f.tool('oa','rian_v2_storage_inventory',{device:'pcA',path:'/'},ref)).error,'INVALID_ARGUMENTS');
 for(const label of ['public','private','synthetic'])assert.ok((await start('storage.inventory',{},label)).error);
 assert.ok((await start('mail.search',{query:'test'},'storage_metadata')).error);
 assert.ok((await start('fleet.inventory',{},'storage_metadata')).error);
 assert.ok((await start('salpion.worker.start',{},'storage_metadata')).error);
 const diagnostic=await start('diag.wait',{seconds:1},'synthetic');
 assert.equal(diagnostic.state,'AWAITING_APPROVAL');
 await f.tool('oa','rian_v2_cancel_job',{job_id:diagnostic.job_id});
 const initial=await request();
 assert.equal(initial.state,'AWAITING_APPROVAL');
 assert.equal(initial.fleet.data_class,'storage_metadata');
 const claim=async()=>(await f.agentCall('aa','/v2/agent/claim',{deviceId:'pcA'})).body.job;
 assert.equal(await claim(),null);
 const ticket=(await f.approvePage(initial.job_id)).ticket;
 const approved=await f.submit(initial.job_id,{ticket,password:f.pwA,standing:'1',minutes:'15',runs:'3'});
 assert.equal(approved.status,200);
 const one=await claim();
 assert.equal(one.kind,'storage.inventory');
 assert.deepEqual(one.params,{});
 const complete=job=>f.agentCall('aa','/v2/agent/jobs/'+job.jobId+'/complete',
   {leaseToken:job.leaseToken,outcome:'SUCCEEDED',exitCode:0,output:'{"ok":true,"disks":[],"volumes":[]}'});
 assert.equal((await complete(one)).body.state,'SUCCEEDED');
 const otherClient=await request({'x-rian-client-ref':clientRefFor('second-client')});
 assert.equal(otherClient.state,'AWAITING_APPROVAL');
 await f.tool('oa','rian_v2_cancel_job',{job_id:otherClient.job_id});
 assert.equal((await request()).via_standing_grant,true);
 const repeated=await claim();
 const {grants}=await f.tool('oa','rian_v2_list_grants',{});
 assert.equal(grants.length,1);
 assert.equal((await f.tool('ob','rian_v2_revoke_grant',{grant_id:grants[0].grant_id})).error,'NOT_FOUND');
 assert.equal((await f.tool('oa','rian_v2_revoke_grant',{grant_id:grants[0].grant_id})).state,'REVOKED');
 assert.notEqual((await complete(repeated)).status,200);
 assert.equal((await f.tool('oa','rian_v2_job_status',{job_id:repeated.jobId})).state,'CANCELLED');
 assert.equal((await request()).state,'AWAITING_APPROVAL');
});

test('real browsers can submit the approval form (Origin is not nulled by the referrer policy)',async t=>{
 const f=fixture(t);
 const s=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'mail.sync',params:{days:1,maxMessages:1}});
 const get=await f.handler(new Request(ORIGIN+'/v2/approve/'+s.job_id));
 // Fetch spec: a POST under referrer policy "no-referrer" carries "Origin: null".
 assert.equal(get.headers.get('referrer-policy'),'same-origin');
 const ticket=/name="ticket" value="([^"]+)"/.exec(await get.text())[1];
 const post=(headers,password=f.pwA)=>f.handler(new Request(ORIGIN+'/v2/approve/'+s.job_id,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded',...headers},body:new URLSearchParams({ticket,password})}));
 assert.equal((await post({origin:'null','sec-fetch-site':'cross-site'})).status,403);
 assert.equal((await post({origin:'null'})).status,403,'null origin without browser fetch metadata stays blocked');
 assert.equal((await post({origin:'https://evil.example','sec-fetch-site':'same-origin'})).status,403);
 const ok=await post({origin:'null','sec-fetch-site':'same-origin'});
 assert.equal(ok.status,200);assert.match(await ok.text(),/승인 완료/);
});

test('approval page: exact scope, origin check, CSRF ticket, wrong password, then queued',async t=>{
 const f=fixture(t);
 const s=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'mail.sync',params:{days:14,maxMessages:1000}});
 const p=await f.approvePage(s.job_id);
 assert.equal(p.status,200);
 assert.match(p.html,/pcA/);assert.match(p.html,/최근 14일, 최대 1000건/);assert.match(p.html,/메일 발송·삭제/);
 assert.match(p.html,/승인 서비스\(<code>rian-commander-tenant-staging\.example\.test<\/code>\)/,'names this service, not a device family');
 assert.doesNotMatch(p.html,/Mac/);
 assert.equal((await f.submit(s.job_id,{ticket:p.ticket,password:f.pwA},'https://evil.example')).status,403);
 assert.equal((await f.submit(s.job_id,{ticket:p.ticket,password:f.pwA},null)).status,403);
 const badTicket=await f.submit(s.job_id,{ticket:'forged.1.2.3',password:f.pwA});
 assert.equal(badTicket.status,409);assert.match(badTicket.html,/만료/);
 const badPassword=await f.submit(s.job_id,{ticket:p.ticket,password:f.pwB,standing:'1',minutes:'60',runs:'3'});
 assert.equal(badPassword.status,401);assert.match(badPassword.html,/일치하지 않습니다/,'tenant B password cannot approve tenant A');
 assert.match(badPassword.html,/승인되지 않았습니다/);
 assert.match(badPassword.html,/name="standing" value="1" style="width:auto" checked/);
 assert.match(badPassword.html,/name="minutes" type="number" min="1" max="1440" value="60"/);
 assert.match(badPassword.html,/name="runs" type="number" min="1" max="50" value="3"/);
 assert.ok(!badPassword.html.includes(f.pwB),'submitted credential is never echoed');
 const link=ORIGIN+'/v2/approve/'+s.job_id;
 const tracked=await f.handler(new Request(link+'?utm_source=chatgpt.com'));
 assert.equal(tracked.status,303);assert.equal(tracked.headers.get('location'),'/v2/approve/'+s.job_id);
 for(const suffix of ['?utm_source=other','?utm_source=chatgpt.com&next=https://evil.example','?utm_source=chatgpt.com&utm_source=chatgpt.com'])
   assert.equal((await f.handler(new Request(link+suffix))).status,404);
 assert.equal((await f.handler(new Request(link+'?utm_source=chatgpt.com',{method:'POST',body:new URLSearchParams({ticket:p.ticket,password:f.pwA}),headers:{origin:ORIGIN}}))).status,404);
 assert.equal((await f.tool('oa','rian_v2_job_status',{job_id:s.job_id})).state,'AWAITING_APPROVAL');
 const ok=await f.submit(s.job_id,{ticket:p.ticket,password:f.pwA,standing:'1',minutes:'1440',runs:'3'});
 assert.equal(ok.status,200);assert.match(ok.html,/승인 완료/);assert.match(ok.html,/반복 승인 3회/);
 assert.equal((await f.tool('oa','rian_v2_job_status',{job_id:s.job_id})).state,'QUEUED');
 assert.equal((await f.approvePage(s.job_id)).status,409,'approval cannot be replayed');
 const grants=await f.tool('oa','rian_v2_list_grants',{});
 assert.equal(grants.grants.length,1);assert.equal(grants.grants[0].runs_left,3);
});

test('owner without an approver: no password field, no attempt counting, job stays pending',async t=>{
 const f=fixture(t,false,false,{approverTenants:['B']});
 const s=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'diag.wait',params:{seconds:5}});
 const p=await f.approvePage(s.job_id);
 assert.equal(p.status,503);
 assert.match(p.html,/승인자가 이 서비스에 등록되어 있지 않습니다/);assert.match(p.html,/OWNER_APPROVER_NOT_CONFIGURED/);
 assert.doesNotMatch(p.html,/name="password"/);assert.equal(p.ticket,undefined,'nothing to type a password into');
 assert.equal((await f.submit(s.job_id,{password:f.pwA},'https://evil.example')).status,403,'origin check still comes first');
 for(let i=0;i<12;i++){
  const r=await f.submit(s.job_id,{ticket:'forged.1.2.3',password:'any-password-long-enough-'+i});
  assert.equal(r.status,503,'never 401/409/429: these are not password guesses');
 }
 assert.equal((await f.tool('oa','rian_v2_job_status',{job_id:s.job_id})).state,'AWAITING_APPROVAL');
 const other=await f.tool('ob','rian_v2_start_job',{device:'pcB',kind:'diag.wait',params:{seconds:5}});
 const q=await f.approvePage(other.job_id);
 assert.equal(q.status,200);assert.match(q.html,/name="password"/);
 assert.equal((await f.submit(other.job_id,{ticket:q.ticket,password:f.pwB})).status,200,'a configured tenant still approves');
});

test('storage inventory without a client reference offers and approves a single run only',async t=>{
 const f=fixture(t,true,true);
 const s=await f.tool('oa','rian_v2_storage_inventory',{device:'pcA'});
 assert.equal(s.state,'AWAITING_APPROVAL');
 const p=await f.approvePage(s.job_id);
 assert.equal(p.status,200);
 assert.match(p.html,/반복 승인 대상이 아니며/);assert.doesNotMatch(p.html,/name="standing"/);
 assert.throws(()=>f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:s.job_id,grant:{minutes:5,maxRuns:1}}),/GRANT_NOT_ALLOWED_FOR_KIND/);
 // A stale form that still carries the repeat option approves this one run and creates no grant.
 const ok=await f.submit(s.job_id,{ticket:p.ticket,password:f.pwA,standing:'1',minutes:'1440',runs:'10'});
 assert.equal(ok.status,200);assert.match(ok.html,/승인 완료/);assert.match(ok.html,/이번 1건만 승인했습니다/);
 assert.equal((await f.tool('oa','rian_v2_job_status',{job_id:s.job_id})).state,'QUEUED');
 assert.equal((await f.tool('oa','rian_v2_list_grants',{})).grants.length,0);
});

test('owner approval coverage: startup warning and /health counts',async t=>{
 const principals=[{id:'oa',tenantId:'A',kind:'owner'},{id:'ob',tenantId:'B',kind:'owner'},{id:'aa',tenantId:'A',kind:'agent',deviceId:'pcA'}];
 assert.deepEqual(ownerApprovalCoverage(principals,[{tenantId:'A',ownerId:'oa'}]),{owners:2,withApprover:1});
 assert.deepEqual(ownerApprovalCoverage(principals,[{tenantId:'B',ownerId:'oa'}]),{owners:2,withApprover:0},'tenant and owner must both match');
 assert.deepEqual(ownerApprovalCoverage(principals,null),{owners:2,withApprover:0},'RIAN_STAGE_APPROVERS_JSON unset');
 const dir=mkdtempSync(join(tmpdir(),'rian-ljhealth-'));
 const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
 const logs=[];
 const {server}=createStagingService({store,log:x=>logs.push(x),config:{jobsEnabled:true,artifactsEnabled:false,allowDiagnostics:true,
  devices:[{id:'pcA',tenantId:'A'},{id:'pcB',tenantId:'B'}],
  principals:principals.map(p=>({...p,tokenSha256:sha(randomBytes(40))})),
  approvers:[{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-A-password-health')}],
  publicOrigin:'http://127.0.0.1',formSecret:randomBytes(48).toString('hex')}});
 t.after(()=>{server.close();store.close();rmSync(dir,{recursive:true,force:true});});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 const health=await (await fetch('http://127.0.0.1:'+server.address().port+'/health')).json();
 assert.equal(health.jobsEnabled,true);
 assert.deepEqual(health.ownerApprovals,{owners:2,withApprover:1});
 assert.deepEqual(logs,['RIAN_APPROVER_COVERAGE {"owners":2,"withApprover":1}']);
});

test('password attempts are rate limited per tenant and client',async t=>{
 const f=fixture(t);
 const s=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'diag.wait',params:{seconds:3}});
 const {ticket}=await f.approvePage(s.job_id);
 for(let i=0;i<5;i++)await f.submit(s.job_id,{ticket,password:'wrong-password-but-long-enough'});
 assert.equal((await f.submit(s.job_id,{ticket,password:f.pwA})).status,429);
});

test('agent API: claim, heartbeat with progress, complete; owner sees result via MCP',async t=>{
 const f=fixture(t);
 const s=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'diag.wait',params:{seconds:30},request_key:'req-'+randomBytes(8).toString('hex')});
 const {ticket}=await f.approvePage(s.job_id);
 await f.submit(s.job_id,{ticket,password:f.pwA});
 assert.equal((await f.agentCall('ab','/v2/agent/claim',{deviceId:'pcB'})).body.job,null);
 assert.equal((await f.agentCall('ab','/v2/agent/claim',{deviceId:'pcA'})).status,404,'other tenant agent denied');
 assert.equal((await f.agentCall('oa','/v2/agent/claim',{deviceId:'pcA'})).status,401,'owner token is not an agent');
 const c=await f.agentCall('aa','/v2/agent/claim',{deviceId:'pcA'});
 const job=c.body.job;assert.equal(job.jobId,s.job_id);
 const hb=await f.agentCall('aa','/v2/agent/jobs/'+job.jobId+'/heartbeat',{leaseToken:job.leaseToken,progress:{percent:40,stage:'waiting',done:12,total:30}});
 assert.equal(hb.status,200);assert.equal(hb.body.cancel,false);
 assert.equal((await f.agentCall('aa','/v2/agent/jobs/'+job.jobId+'/heartbeat',{leaseToken:randomBytes(32).toString('base64url')})).status,409);
 assert.equal((await f.agentCall('aa','/v2/agent/jobs/'+job.jobId+'/heartbeat',{leaseToken:job.leaseToken,progress:{stage:'<script>'}})).status,400);
 const mid=await f.tool('oa','rian_v2_job_status',{job_id:s.job_id});
 assert.deepEqual(mid.progress,{percent:40,stage:'waiting',done:12,total:30});
 assert.equal((await f.tool('ob','rian_v2_job_status',{job_id:s.job_id})).error,'NOT_FOUND');
 const waiter=f.tool('oa','rian_v2_job_status',{job_id:s.job_id,wait_seconds:5});
 await new Promise(r=>setTimeout(r,300));
 const done=await f.agentCall('aa','/v2/agent/jobs/'+job.jobId+'/complete',{leaseToken:job.leaseToken,outcome:'SUCCEEDED',exitCode:0,output:JSON.stringify({ok:true,waited_seconds:30})});
 assert.equal(done.body.state,'SUCCEEDED');
 const final=await waiter;
 assert.equal(final.state,'SUCCEEDED','long-poll returns as soon as the state changes');
 assert.equal(final.result.waited_seconds,30);
 const again=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'diag.wait',params:{seconds:30},request_key:'req-x'});
 assert.equal(again.error,'INVALID_REQUEST_KEY');
});

test('mail.read always needs its own approval; send/delete kinds do not exist',async t=>{
 const f=fixture(t);
 const r=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'mail.read',params:{messageId:'c'.repeat(40)}});
 const p=await f.approvePage(r.job_id);
 assert.match(p.html,/1건/);assert.match(p.html,/반복 승인 대상이 아니며/);
 assert.equal((await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'mail.send',params:{}})).error,'UNKNOWN_JOB_KIND');
 assert.equal((await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'mail.sync',params:{days:180,maxMessages:3000}})).error,'MAIL_SCOPE_DENIED');
 assert.equal((await f.tool('oa','rian_v2_start_job',{device:'pcB',kind:'diag.wait',params:{seconds:1}})).error,'NOT_FOUND','tenant A cannot target tenant B PC');
 assert.equal((await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'diag.wait',params:{seconds:1},argv:['cmd']})).error,'INVALID_ARGUMENTS');
});

test('client reference digest matches the gateway formula and never carries the raw client id',()=>{
 const ref=clientRefFor('rian.client-id-example');
 assert.match(ref,/^[a-f0-9]{32}$/);
 assert.equal(ref,createHash('sha256').update('rian-v2-client|rian.client-id-example').digest('hex').slice(0,32));
});

test('spoofed X-Forwarded-For cannot bypass the per-job password attempt limit',async t=>{
 const f=fixture(t);
 const s=await f.tool('oa','rian_v2_start_job',{device:'pcA',kind:'diag.wait',params:{seconds:4}});
 const {ticket}=await f.approvePage(s.job_id);
 const post=(ip,password)=>f.handler(new Request(ORIGIN+'/v2/approve/'+s.job_id,{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded',origin:ORIGIN,'x-forwarded-for':ip},body:new URLSearchParams({ticket,password}).toString()}));
 for(let i=0;i<10;i++)await post('10.0.0.'+i,'wrong-password-but-long-enough');
 assert.equal((await post('10.9.9.9',f.pwA)).status,429);
});
