/**
 * SALPION regression shards on the Mac (dev.test_shard, repo form), server side: the shared rules, the device and
 * time window (request, approval and dispatch), a passkey for every job, one shard open per device behind control
 * jobs, the declared memory as the reservation, the declared run time, and the staging switch.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,validateSalpionShard,SALPION_REPO} from './long-job-kinds.mjs';
import {FleetPolicy} from './fleet-policy.mjs';
import {createLongJobHandler,hashApprovalPassword} from './long-job-http.mjs';
import {stagingConfigFromEnv} from './staging-server.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const ORIGIN='https://rian-salpion.example.test';
const CASES=JSON.parse(readFileSync(new URL('./dev-test-shard-cases.json',import.meta.url),'utf8'));
const canonical=(c={})=>{
  const p=structuredClone(CASES.base);
  for(const [path,value] of Object.entries(c.set||{})){const keys=path.split('.');let n=p;for(const k of keys.slice(0,-1))n=n[k];n[keys.at(-1)]=value;}
  for(const path of c.delete||[]){const keys=path.split('.');let n=p;for(const k of keys.slice(0,-1))n=n[k];delete n[keys.at(-1)];}
  return p;
};
const MAC='Oui-MacStudio.local',OTHER='DESKTOP-S0UV4D1';
const OLD={suite:'commander-node',commit:'a'.repeat(40),shard:0,shards:2};

test('the server applies the rules the Mac applies (shared cases)',()=>{
  assert.ok(CASES.cases.length>=50);
  for(const c of CASES.cases){
    const p=canonical(c);
    if(c.ok)assert.deepEqual(validateSalpionShard(p),p,c.name);
    else assert.throws(()=>validateSalpionShard(p),/INVALID_PARAMS/,c.name);
  }
});

test('a short request gets SALPION\'s defaults and pins, so the Mac always receives the full canonical form',()=>{
  const short={repo:SALPION_REPO+'.git',commit:CASES.base.commit,shard:{id:'browser-full',paths:CASES.base.shard.paths}};
  assert.deepEqual(validateSalpionShard(short),{...CASES.base,shard:{...CASES.base.shard,pytest_args:[]}});
  assert.deepEqual(validateSalpionShard({...short,limits:{max_rss_mib:4096}}).limits,{timeout_s:3600,max_threads:4,max_rss_mib:4096,pause_on_memory_pressure:'warn'});
  // As SALPION's contract writes it: the unpinned name means the pinned package.
  assert.deepEqual(validateSalpionShard({...short,test_only_deps:['imageio-ffmpeg','playwright==1.60.0']}).test_only_deps,['imageio-ffmpeg==0.8.2','playwright==1.60.0']);
  assert.ok(validateSalpionShard(short).test_only_deps.includes('av==19.0.2'),'what the 9ffd1d8 suite needs to collect is in by default');
  assert.throws(()=>validateSalpionShard({...short,network:'loopback'}),/INVALID_PARAMS/);
  assert.throws(()=>validateSalpionShard({...short,limits:{pause_on_memory_pressure:'critical'}}),/INVALID_PARAMS/);
});

test('only where the owner enabled it: the listed device, the SALPION form only, until the end time',()=>{
  const now=Date.UTC(2026,11,6,12,0,0);
  assert.throws(()=>new LongJobKinds({allowFleet:true}).canonical(MAC,'dev.test_shard',canonical()),/DEV_TEST_NOT_ENABLED/);
  assert.throws(()=>new LongJobKinds({devTest:{devices:[MAC],until:now/1000+3600}}),/DEV_TEST_REQUIRES_FLEET/);
  assert.throws(()=>new LongJobKinds({allowFleet:true,devTest:{devices:[],until:now/1000+3600}}),/INVALID_DEV_TEST_CONFIGURATION/);
  assert.equal(new LongJobKinds({allowFleet:true}).get('dev.test_shard').salpion,undefined,'not advertised unless enabled');
  let t=now;
  const kinds=new LongJobKinds({allowFleet:true,devTest:{devices:[MAC],until:now/1000+3600},clock:()=>t});
  const spec=kinds.get('dev.test_shard');
  const c=kinds.canonical(MAC,'dev.test_shard',canonical());
  assert.deepEqual(Object.keys(c.params),['commit','env','extras','limits','python','repo','shard','test_only_deps','venv']);
  assert.throws(()=>kinds.canonical('DESKTOP-1QGT8D6','dev.test_shard',canonical()),/DEV_TEST_DEVICE_NOT_ALLOWED/,'never 1Q');
  assert.throws(()=>kinds.canonical(MAC,'dev.test_shard',OLD),/DEV_TEST_REPO_FORM_ONLY/,'no password-approved suite form on the enabled Mac');
  assert.deepEqual(kinds.canonical(OTHER,'dev.test_shard',OLD).params,OLD,'the suite form elsewhere is unchanged');
  const lines=spec.describe(c.params).join('\n');
  for(const s of [CASES.base.commit,'browser-full','시험 경로 2개','⚠ 이 커밋의 시험 코드가 이 Mac에서 실행됨','macOS 샌드박스','샌드박스를 쓸 수 없으면 실행하지 않음',
    '이 Mac에서만 실행','experiments/의 이미지·영상과 모델 가중치는 받지 않음','PyPI 휠만','av==19.0.2','Playwright Chromium','RAM 예약 8192 MiB',
    '시작 조건 여유 16384 MiB','CPU 80% 이하','압력 위험이면 중단','시험 최대 60분','작업 전체 최대 3시간 0분','2026-12-06 13:00 UTC까지','승인·시작 때도 확인','매회 패스키 승인'])
    assert.ok(lines.includes(s),s);
  assert.deepEqual([spec.leaseSeconds,spec.lockGroupFor(c.params),spec.priorityFor(c.params),spec.runtimeFor(c.params),spec.ramFor(c.params)],
    [600,'salpion-qa',-50,10800,8192]);
  assert.equal(spec.expiredFor(c.params),false);
  t=now+3600_000;
  assert.equal(spec.expiredFor(c.params),true);
  assert.throws(()=>kinds.canonical(MAC,'dev.test_shard',canonical()),/DEV_TEST_PERMISSION_EXPIRED/);
});

function setup(t,{clock}={}){
  const dir=mkdtempSync(join(tmpdir(),'rian-salpion-'));
  const tkn=Object.fromEntries(['oa','am','ao'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:MAC,tenantId:'A'},{id:OTHER,tenantId:'A'}],
    principals:[['oa','A','owner'],['am','A','agent',MAC],['ao','A','agent',OTHER]].map(([id,tenantId,kind,deviceId])=>({id,tenantId,kind,...(deviceId?{deviceId}:{}),tokenSha256:sha(tkn[id])}))});
  const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const kinds=new LongJobKinds({allowFleet:true,devTest:{devices:[MAC],until:Math.floor(Date.now()/1000)+86400},...(clock?{clock}:{})});
  const fleet=new FleetPolicy({version:1,denylist:{deviceIds:['DESKTOP-1QGT8D6']},devices:[
    {id:MAC,hostname:MAC,status:'ACTIVE',maxConcurrent:1,allowedKinds:['dev.test_shard','fleet.inventory'],dataClasses:['synthetic','public']},
    {id:OTHER,hostname:OTHER,status:'ACTIVE',maxConcurrent:1,allowedKinds:['dev.test_shard'],dataClasses:['public']}]},{knownKinds:new Set(kinds.names())});
  const queue=new LongJobQueue({directory,store,kinds,fleet});
  const handler=createLongJobHandler({directory,queue,approvers:[{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-qa')}],
    publicOrigin:ORIGIN,formSecret:randomBytes(48).toString('hex'),ownerCenterDevice:MAC});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const tool=async(name,args)=>{
    const r=(await (await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+tkn.oa,'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})}))).json()).result;
    return r.isError?{error:r.content[0].text}:JSON.parse(r.content[0].text);
  };
  const listed=async()=>(await (await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+tkn.oa,'content-type':'application/json'},
    body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list',params:{}})}))).json()).result.tools;
  return {queue,handler,tool,listed,directory,tkn,owner:directory.authenticate('Bearer '+tkn.oa),
    agent:directory.authenticate('Bearer '+tkn.am),other:directory.authenticate('Bearer '+tkn.ao)};
}
const shardReq=(id='browser-full',over={})=>({repo:SALPION_REPO,commit:CASES.base.commit,shard:{id,paths:CASES.base.shard.paths,pytest_args:CASES.base.shard.pytest_args},...over});

test('every SALPION job needs its own passkey, reserves its memory, gets its run time and stays behind control jobs',async t=>{
  const {queue,handler,tool,listed,owner,agent,other}=setup(t);
  assert.match((await listed()).find(x=>x.name==='rian_v2_start_job').description,/SALPION regression shard/);
  const job=await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:shardReq()});
  assert.equal(job.state,'AWAITING_APPROVAL');
  assert.equal(job.approval_url,ORIGIN+'/v2/permissions','approved in the permission center');
  const preview=queue.approvalPreview(job.job_id);
  assert.deepEqual([preview.passkeyOnly,preview.grantable,preview.maxRuntimeSeconds,preview.lockGroup],[true,false,7200+3600,'salpion-qa']);
  assert.match(preview.label,/SALPION 회귀시험.*샌드박스/);
  assert.equal((await handler(new Request(ORIGIN+'/v2/approve/'+job.job_id))).status,403,'the password page refuses it');
  const approver={tenantId:'A',ownerId:'oa'};
  assert.throws(()=>queue.approve({approver,jobId:job.job_id,method:'password'}),/PASSKEY_APPROVAL_REQUIRED/);
  assert.throws(()=>queue.approve({approver,jobId:job.job_id,grant:{minutes:60,maxRuns:3},method:'passkey'}),/GRANT_NOT_ALLOWED_FOR_KIND/);
  // One SALPION shard open per device: a second one waits for the first to finish.
  assert.match((await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:shardReq('core-full')})).error,/^ACTIVE_JOB_CONFLICT/);
  assert.equal(queue.approve({approver,jobId:job.job_id,method:'passkey'}).state,'QUEUED');
  const active=queue.fleetActive(owner).find(x=>x.job_id===job.job_id);
  assert.deepEqual([active.ramMiB,active.priority],[8192,-50],'the declared memory is the reservation; the shard yields to control jobs');
  const raised=await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:shardReq('core-2',{commit:'1'.repeat(40)})});
  assert.match(raised.error,/^ACTIVE_JOB_CONFLICT/);
  const claimed=queue.claim({actor:agent,deviceId:MAC}).job;
  assert.deepEqual([claimed.kind,claimed.maxRuntimeSeconds,claimed.leaseSeconds],['dev.test_shard',7200+3600,600]);
  assert.deepEqual(claimed.params,validateSalpionShard(canonical()),'the Mac gets the full canonical form');
  // The suite form: refused on the enabled Mac, unchanged on another PC (password, grants, 30 min, 2 GiB).
  assert.equal((await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:OLD})).error,'DEV_TEST_REPO_FORM_ONLY');
  const old=await tool('rian_v2_start_job',{device:OTHER,kind:'dev.test_shard',params:OLD});
  const p2=queue.approvalPreview(old.job_id);
  assert.deepEqual([p2.passkeyOnly,p2.grantable,p2.maxRuntimeSeconds,p2.lockGroup],[false,true,1800,null]);
  assert.equal(queue.approve({approver,jobId:old.job_id,method:'password'}).state,'QUEUED');
  assert.equal(queue.fleetActive(owner).find(x=>x.job_id===old.job_id).ramMiB,2048);
  assert.equal(queue.claim({actor:other,deviceId:OTHER}).job.maxRuntimeSeconds,1800);
  assert.equal((await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:{...shardReq('core-3'),shard:{id:'core-3',paths:['tests'],pytest_args:['-p','no:skipping']}}})).error,'INVALID_PARAMS');
});

test('the end time holds at approval and at dispatch, not only at the request',async t=>{
  let now=Date.now();
  const {queue,tool,agent}=setup(t,{clock:()=>now});
  const approver={tenantId:'A',ownerId:'oa'};
  const a=await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:shardReq()});
  now+=2*86400_000;
  assert.throws(()=>queue.approve({approver,jobId:a.job_id,method:'passkey'}),/DEV_TEST_PERMISSION_EXPIRED/);
  now=Date.now();
  const b=queue.approvalPreview(a.job_id);
  assert.equal(b.state,'AWAITING_APPROVAL');
  assert.equal(queue.approve({approver,jobId:a.job_id,method:'passkey'}).state,'QUEUED');
  now+=2*86400_000;
  assert.equal(queue.claim({actor:agent,deviceId:MAC}).job,null,'approved in time but not started in time: never dispatched');
  assert.equal(queue.approvalPreview(a.job_id).state,'CANCELLED');
});

test('staging turns it on only for the permission-center Mac, within 30 days, and an expired switch keeps the service up',()=>{
  const now=Date.now();
  const iso=ms=>new Date(ms).toISOString().slice(0,19)+'Z';
  const env={RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_ALLOW_FLEET:'1',RIAN_STAGE_STORAGE_INVENTORY:'1',RIAN_STAGE_STORAGE_INVENTORY_DEVICE:MAC,
    RIAN_STAGE_MAC_OWNER_CENTER:'1',
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify([{id:'oa',tenantId:'A',kind:'owner'},{id:'ob',tenantId:'B',kind:'owner'}]),
    RIAN_STAGE_DEVICES_JSON:JSON.stringify([{id:MAC,tenantId:'A'},{id:'pcB',tenantId:'B'}]),
    RIAN_STAGE_APPROVERS_JSON:JSON.stringify([{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-qa')}]),
    RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:['DESKTOP-1QGT8D6']},devices:[{id:MAC,hostname:MAC,status:'ACTIVE',
      maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']}]}),
    RIAN_STAGE_DEV_TEST_DEVICES:JSON.stringify([MAC]),RIAN_STAGE_DEV_TEST_UNTIL:iso(now+7*86400_000)};
  const cfg=stagingConfigFromEnv(env);
  const member=cfg.fleetPolicy.devices.find(d=>d.id===MAC);
  assert.ok(member.allowedKinds.includes('dev.test_shard')&&member.dataClasses.includes('public'));
  assert.deepEqual(cfg.devTest.devices,[MAC]);
  assert.ok(Math.abs(cfg.devTest.until-Math.floor((now+7*86400_000)/1000))<=1);
  for(const [over,code] of [[{RIAN_STAGE_DEV_TEST_DEVICES:JSON.stringify(['DESKTOP-1QGT8D6'])},/DEV_TEST_REQUIRES_OWNER_CENTER_DEVICE/],
    [{RIAN_STAGE_MAC_OWNER_CENTER:'0'},/DEV_TEST_REQUIRES_OWNER_CENTER_DEVICE/],
    [{RIAN_STAGE_DEV_TEST_UNTIL:iso(now+31*86400_000)},/INVALID_DEV_TEST_UNTIL/],
    [{RIAN_STAGE_DEV_TEST_UNTIL:'next week'},/INVALID_DEV_TEST_UNTIL/],[{RIAN_STAGE_DEV_TEST_UNTIL:''},/INVALID_DEV_TEST_UNTIL/],
    [{RIAN_STAGE_DEV_TEST_DEVICES:''},/INVALID_DEV_TEST_DEVICES/],[{RIAN_STAGE_DEV_TEST_DEVICES:'[]'},/INVALID_DEV_TEST_DEVICES/],
    [{RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:['x']},devices:[{id:MAC,hostname:MAC,status:'QUARANTINED',quarantineReason:'test',
      maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']}]})},/DEV_TEST_DEVICE_NOT_ACTIVE|INVENTORY_DEVICE_NOT_ACTIVE/]])
    assert.throws(()=>stagingConfigFromEnv({...env,...over}),code,JSON.stringify(over));
  const expired=stagingConfigFromEnv({...env,RIAN_STAGE_DEV_TEST_UNTIL:iso(now-60_000)});
  assert.equal(expired.devTest,undefined,'past the end time the switch is off');
  assert.equal(expired.devTestExpired,true);
  assert.ok(!expired.fleetPolicy.devices.find(d=>d.id===MAC).allowedKinds.includes('dev.test_shard'));
  const off=stagingConfigFromEnv({...env,RIAN_STAGE_DEV_TEST_DEVICES:'',RIAN_STAGE_DEV_TEST_UNTIL:''});
  assert.equal(off.devTest,undefined);
  assert.ok(!off.fleetPolicy.devices.find(d=>d.id===MAC).allowedKinds.includes('dev.test_shard'),'off unless both variables are set');
});
