/**
 * SALPION regression shards on the Mac (dev.test_shard, repo form), server side: the shared rules, the device and
 * time window, a passkey for every job, the declared memory as the reservation and the declared run time.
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
const MAC='Oui-MacStudio.local';
const OLD={suite:'commander-node',commit:'a'.repeat(40),shard:0,shards:2};

test('the server applies the rules the Mac applies (shared cases)',()=>{
  assert.ok(CASES.cases.length>=40);
  for(const c of CASES.cases){
    const p=canonical(c);
    if(c.ok)assert.deepEqual(validateSalpionShard(p),p,c.name);
    else assert.throws(()=>validateSalpionShard(p),/INVALID_PARAMS/,c.name);
  }
});

test('a short request gets SALPION\'s defaults, so the Mac always receives the full canonical form',()=>{
  const short={repo:SALPION_REPO+'.git',commit:CASES.base.commit,shard:{id:'browser-full',paths:CASES.base.shard.paths}};
  assert.deepEqual(validateSalpionShard(short),{...CASES.base,shard:{...CASES.base.shard,pytest_args:[]}});
  assert.deepEqual(validateSalpionShard({...short,limits:{max_rss_mib:4096}}).limits,{timeout_s:3600,max_threads:4,max_rss_mib:4096,pause_on_memory_pressure:'warn'});
  assert.throws(()=>validateSalpionShard({...short,network:'loopback'}),/INVALID_PARAMS/);
});

test('only where the owner enabled it: the listed device, until the end time',()=>{
  const now=Date.UTC(2026,11,6,12,0,0);
  assert.throws(()=>new LongJobKinds({allowFleet:true}).canonical(MAC,'dev.test_shard',canonical()),/DEV_TEST_NOT_ENABLED/);
  assert.throws(()=>new LongJobKinds({devTest:{devices:[MAC],until:now/1000+3600}}),/DEV_TEST_REQUIRES_FLEET/);
  assert.throws(()=>new LongJobKinds({allowFleet:true,devTest:{devices:[],until:now/1000+3600}}),/INVALID_DEV_TEST_CONFIGURATION/);
  let t=now;
  const kinds=new LongJobKinds({allowFleet:true,devTest:{devices:[MAC],until:now/1000+3600},clock:()=>t});
  const c=kinds.canonical(MAC,'dev.test_shard',canonical());
  assert.deepEqual(Object.keys(c.params),['commit','env','extras','limits','python','repo','shard','test_only_deps','venv']);
  assert.throws(()=>kinds.canonical('DESKTOP-1QGT8D6','dev.test_shard',canonical()),/DEV_TEST_DEVICE_NOT_ALLOWED/,'never 1Q');
  const lines=kinds.get('dev.test_shard').describe(c.params).join('\n');
  for(const s of [CASES.base.commit,'browser-full','시험 경로 2개','이 Mac에서만 실행','experiments/의 이미지·영상과 모델 가중치는 받지 않음','PyPI 휠만',
    'Playwright Chromium','RAM 예약 8192 MiB','시작 시 여유 16384 MiB','메모리 압력 경고','시험 최대 60분','2026-12-06 13:00 UTC까지','매회 패스키 승인'])
    assert.ok(lines.includes(s),s);
  assert.deepEqual(kinds.canonical(MAC,'dev.test_shard',OLD).params,OLD,'the original suite form is unchanged');
  t=now+3600_000;
  assert.throws(()=>kinds.canonical(MAC,'dev.test_shard',canonical()),/DEV_TEST_PERMISSION_EXPIRED/);
  assert.deepEqual(kinds.canonical(MAC,'dev.test_shard',OLD).params,OLD);
});

test('every SALPION job needs its own passkey, reserves its memory and gets its run time; the suite form keeps its old rules',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'rian-salpion-'));
  const tkn=Object.fromEntries(['oa','am'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:MAC,tenantId:'A'}],
    principals:[['oa','A','owner'],['am','A','agent',MAC]].map(([id,tenantId,kind,deviceId])=>({id,tenantId,kind,...(deviceId?{deviceId}:{}),tokenSha256:sha(tkn[id])}))});
  const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const kinds=new LongJobKinds({allowFleet:true,devTest:{devices:[MAC],until:Math.floor(Date.now()/1000)+86400}});
  const fleet=new FleetPolicy({version:1,denylist:{deviceIds:['DESKTOP-1QGT8D6']},devices:[
    {id:MAC,hostname:MAC,status:'ACTIVE',maxConcurrent:1,allowedKinds:['dev.test_shard','fleet.inventory'],dataClasses:['synthetic','public']}]},{knownKinds:new Set(kinds.names())});
  const queue=new LongJobQueue({directory,store,kinds,fleet});
  const handler=createLongJobHandler({directory,queue,approvers:[{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-qa')}],
    publicOrigin:ORIGIN,formSecret:randomBytes(48).toString('hex'),ownerCenterDevice:MAC});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const tool=async(name,args)=>{
    const r=(await (await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+tkn.oa,'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})}))).json()).result;
    return r.isError?{error:r.content[0].text}:JSON.parse(r.content[0].text);
  };
  const job=await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:{repo:SALPION_REPO,commit:CASES.base.commit,
    shard:{id:'browser-full',paths:CASES.base.shard.paths,pytest_args:CASES.base.shard.pytest_args}}});
  assert.equal(job.state,'AWAITING_APPROVAL');
  assert.equal(job.approval_url,ORIGIN+'/v2/permissions','approved in the permission center');
  const preview=queue.approvalPreview(job.job_id);
  assert.deepEqual([preview.passkeyOnly,preview.grantable,preview.maxRuntimeSeconds],[true,false,7200+3600]);
  assert.match(preview.label,/SALPION 회귀시험/);
  const page=await handler(new Request(ORIGIN+'/v2/approve/'+job.job_id));
  assert.equal(page.status,403,'the password page refuses it');
  const approver={tenantId:'A',ownerId:'oa'};
  assert.throws(()=>queue.approve({approver,jobId:job.job_id,method:'password'}),/PASSKEY_APPROVAL_REQUIRED/);
  assert.throws(()=>queue.approve({approver,jobId:job.job_id,grant:{minutes:60,maxRuns:3},method:'passkey'}),/GRANT_NOT_ALLOWED_FOR_KIND/);
  assert.equal(queue.approve({approver,jobId:job.job_id,method:'passkey'}).state,'QUEUED');
  const owner=directory.authenticate('Bearer '+tkn.oa);
  assert.equal(queue.fleetActive(owner).find(x=>x.job_id===job.job_id).ramMiB,8192,'the declared memory is the reservation');
  const claimed=queue.claim({actor:directory.authenticate('Bearer '+tkn.am),deviceId:MAC}).job;
  assert.equal(claimed.kind,'dev.test_shard');
  assert.equal(claimed.maxRuntimeSeconds,7200+3600);
  assert.deepEqual(claimed.params,validateSalpionShard(canonical()),'the Mac gets the full canonical form');
  // The original suite form: password page or grant as before, its own run time and memory.
  const old=await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:OLD});
  const p2=queue.approvalPreview(old.job_id);
  assert.deepEqual([p2.passkeyOnly,p2.grantable,p2.maxRuntimeSeconds],[false,true,1800]);
  assert.equal(queue.approve({approver,jobId:old.job_id,method:'password'}).state,'QUEUED');
  assert.equal(queue.fleetActive(owner).find(x=>x.job_id===old.job_id).ramMiB,2048);
  assert.equal((await tool('rian_v2_start_job',{device:MAC,kind:'dev.test_shard',params:{...canonical(),commit:'1'.repeat(40),shard:{id:'x',paths:['tests'],pytest_args:['--run-real-model']}}})).error,'INVALID_PARAMS');
});

test('staging turns it on only for the permission-center Mac, with an end time within 30 days',()=>{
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
    [{RIAN_STAGE_DEV_TEST_UNTIL:iso(now-60_000)},/INVALID_DEV_TEST_UNTIL/],[{RIAN_STAGE_DEV_TEST_UNTIL:iso(now+31*86400_000)},/INVALID_DEV_TEST_UNTIL/],
    [{RIAN_STAGE_DEV_TEST_UNTIL:'next week'},/INVALID_DEV_TEST_UNTIL/],[{RIAN_STAGE_DEV_TEST_UNTIL:''},/INVALID_DEV_TEST_UNTIL/],
    [{RIAN_STAGE_DEV_TEST_DEVICES:''},/INVALID_DEV_TEST_DEVICES/],[{RIAN_STAGE_DEV_TEST_DEVICES:'[]'},/INVALID_DEV_TEST_DEVICES/],
    [{RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:['x']},devices:[{id:MAC,hostname:MAC,status:'QUARANTINED',quarantineReason:'test',
      maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']}]})},/DEV_TEST_DEVICE_NOT_ACTIVE|INVENTORY_DEVICE_NOT_ACTIVE/]])
    assert.throws(()=>stagingConfigFromEnv({...env,...over}),code,JSON.stringify(over));
  const off=stagingConfigFromEnv({...env,RIAN_STAGE_DEV_TEST_DEVICES:'',RIAN_STAGE_DEV_TEST_UNTIL:''});
  assert.equal(off.devTest,undefined);
  assert.ok(!off.fleetPolicy.devices.find(d=>d.id===MAC).allowedKinds.includes('dev.test_shard'),'off unless both variables are set');
});
