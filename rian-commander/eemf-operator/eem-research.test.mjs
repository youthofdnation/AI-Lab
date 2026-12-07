/**
 * EEM restricted AI research, server side: the kinds exist only with RIAN_STAGE_EEM_RESEARCH_JSON, only for that
 * device, only with its pinned model; R11 only once the SHA-256 is pinned; one approval may add exactly one more R11
 * run; the research device holds no mail or remote-execution kind; other devices and kinds are unchanged.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,RESEARCH_KIND_NAMES,validateResearchConfig} from './long-job-kinds.mjs';
import {FleetPolicy} from './fleet-policy.mjs';
import {createLongJobHandler,hashApprovalPassword} from './long-job-http.mjs';
import {stagingConfigFromEnv,createStagingService} from './staging-server.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const EEM='DESKTOP-EEMFO3L',MAC='Oui-MacStudio.local',PIN='ab'.repeat(32),MODEL='gemma3:4b-it-qat';
const ORIGIN='https://rian-research.example.test';

test('research kinds: only that device, only its pinned model, R11 only once pinned',()=>{
  assert.throws(()=>validateResearchConfig({device:EEM,model:'Qwen3:8B'}),/INVALID_EEM_RESEARCH_CONFIGURATION/);
  assert.throws(()=>new LongJobKinds({research:{device:EEM,model:MODEL}}),/EEM_RESEARCH_REQUIRES_FLEET/);
  const early=new LongJobKinds({allowFleet:true,research:{device:EEM,model:MODEL}});
  assert.ok(early.names().includes('research.inventory')&&early.names().includes('research.model_hash'));
  assert.ok(!early.names().includes('youngmin.r11'),'no R11 before the SHA-256 is pinned');
  const k=new LongJobKinds({allowFleet:true,research:{device:EEM,model:MODEL,modelSha256:PIN}});
  assert.deepEqual(RESEARCH_KIND_NAMES.filter(n=>k.names().includes(n)),RESEARCH_KIND_NAMES);
  assert.deepEqual(k.canonical(EEM,'research.inventory',{}).params,{});
  assert.deepEqual(k.canonical(EEM,'research.model_hash',{}).params,{model:MODEL});
  assert.deepEqual(k.canonical(EEM,'youngmin.r11',{}).params,{campaign:'R11',model:MODEL,model_sha256:PIN});
  for(const kind of RESEARCH_KIND_NAMES)assert.throws(()=>k.canonical(MAC,kind,{}),/RESEARCH_DEVICE_NOT_ALLOWED/,kind);
  assert.throws(()=>k.canonical(EEM,'research.model_hash',{model:'qwen3:8b'}),/RESEARCH_MODEL_NOT_PINNED/);
  assert.throws(()=>k.canonical(EEM,'youngmin.r11',{model_sha256:'0'.repeat(64)}),/R11_PARAMS_NOT_THE_APPROVED_SCOPE/);
  assert.throws(()=>k.canonical(EEM,'research.inventory',{cmd:'Get-Process'}),/INVALID_PARAMS/);
  const r11=k.get('youngmin.r11');
  assert.deepEqual([r11.gpu,r11.lockGroup,r11.maxRuntimeSeconds,r11.grantable,r11.dataClass,r11.grantLimit],[true,'gpu',900,true,'synthetic',{runs:1,minutes:60}]);
  const lines=r11.describe(k.canonical(EEM,'youngmin.r11',{}).params).join('\n');
  for(const s of ['RTX3070',MODEL,'합성 입력만','최대 2회','소유자 취소 1회','동시 1개','합계 15분','추가 비용 0원','작업 전용 Ollama 서버','VRAM 반환',
    '기존 Ollama 서비스','새 다운로드','Qwen','A100','일반 PowerShell 실행 권한 없음','반복 승인 1회'])assert.ok(lines.includes(s),s);
  assert.ok(!new LongJobKinds({allowFleet:true}).names().some(n=>RESEARCH_KIND_NAMES.includes(n)),'off unless configured');
});

test('one approval of the first R11 run may add exactly one more run; inventory needs one approval and may repeat',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'rian-research-'));
  const tkn=Object.fromEntries(['oa','ae'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:EEM,tenantId:'A'},{id:MAC,tenantId:'A'}],
    principals:[['oa','A','owner'],['ae','A','agent',EEM]].map(([id,tenantId,kind,deviceId])=>({id,tenantId,kind,...(deviceId?{deviceId}:{}),tokenSha256:sha(tkn[id])}))});
  const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const kinds=new LongJobKinds({allowFleet:true,research:{device:EEM,model:MODEL,modelSha256:PIN}});
  const fleet=new FleetPolicy({version:1,denylist:{deviceIds:['DESKTOP-1QGT8D6']},devices:[
    {id:EEM,hostname:EEM,status:'ACTIVE',maxConcurrent:1,gpuSlots:1,allowedKinds:RESEARCH_KIND_NAMES,dataClasses:['synthetic']},
    {id:MAC,hostname:MAC,status:'ACTIVE',maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']}]},{knownKinds:new Set(kinds.names())});
  const queue=new LongJobQueue({directory,store,kinds,fleet});
  const handler=createLongJobHandler({directory,queue,approvers:[{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-r11')}],
    publicOrigin:ORIGIN,formSecret:randomBytes(48).toString('hex')});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const tool=async(name,args)=>{
    const r=(await (await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+tkn.oa,'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})}))).json()).result;
    return r.isError?{error:r.content[0].text}:JSON.parse(r.content[0].text);
  };
  const listed=(await (await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+tkn.oa,'content-type':'application/json'},
    body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list',params:{}})}))).json()).result.tools;
  const desc=listed.find(x=>x.name==='rian_v2_start_job').description;
  assert.match(desc,/research\.inventory/);assert.match(desc,/youngmin\.r11/);
  const approver={tenantId:'A',ownerId:'oa'};
  const first=await tool('rian_v2_start_job',{device:EEM,kind:'youngmin.r11',params:{}});
  assert.equal(first.state,'AWAITING_APPROVAL');
  assert.throws(()=>queue.approve({approver,jobId:first.job_id,grant:{minutes:60,maxRuns:2},method:'password'}),/GRANT_EXCEEDS_APPROVED_SCOPE/);
  assert.throws(()=>queue.approve({approver,jobId:first.job_id,grant:{minutes:120,maxRuns:1},method:'password'}),/GRANT_EXCEEDS_APPROVED_SCOPE/);
  assert.equal(queue.approve({approver,jobId:first.job_id,grant:{minutes:60,maxRuns:1},method:'password'}).state,'QUEUED');
  const claimed=queue.claim({actor:directory.authenticate('Bearer '+tkn.ae),deviceId:EEM}).job;
  assert.deepEqual([claimed.kind,claimed.params,claimed.maxRuntimeSeconds],['youngmin.r11',{campaign:'R11',model:MODEL,model_sha256:PIN},900]);
  // While it runs, the same request is the same job (one GPU run at a time).
  const again=await tool('rian_v2_start_job',{device:EEM,kind:'youngmin.r11',params:{}});
  assert.deepEqual([again.job_id,again.deduplicated],[first.job_id,true]);
  const agent=directory.authenticate('Bearer '+tkn.ae);
  queue.complete({actor:agent,jobId:first.job_id,leaseToken:claimed.leaseToken,outcome:'SUCCEEDED',exitCode:0,
    output:JSON.stringify({ok:true,gpu_release:{before_mib:1000,after_mib:1000,leftover_pids:[]}})});
  // The second run (the owner-cancel test) runs under that one approval: queued, not awaiting approval again.
  const second=await tool('rian_v2_start_job',{device:EEM,kind:'youngmin.r11',params:{}});
  assert.deepEqual([second.state,second.via_standing_grant],['QUEUED',true]);
  const s2=queue.claim({actor:agent,deviceId:EEM}).job;
  queue.complete({actor:agent,jobId:second.job_id,leaseToken:s2.leaseToken,outcome:'CANCELLED',exitCode:130,
    output:JSON.stringify({ok:true,cancelled_by_owner:true,gpu_release:{before_mib:1000,after_mib:1000,leftover_pids:[]}})});
  const third=await tool('rian_v2_start_job',{device:EEM,kind:'youngmin.r11',params:{}});
  assert.equal(third.state,'AWAITING_APPROVAL','the approval covered exactly one more run');
  assert.match((await tool('rian_v2_start_job',{device:MAC,kind:'youngmin.r11',params:{}})).error,/^(KIND_NOT_ALLOWED_FOR_DEVICE|RESEARCH_DEVICE_NOT_ALLOWED)$/,
    'the fleet policy refuses it first, the kind itself refuses it too');
  assert.equal((await tool('rian_v2_start_job',{device:EEM,kind:'mail.search',params:{query:'x'}})).error,'KIND_NOT_ALLOWED_FOR_DEVICE');
  const inv=await tool('rian_v2_start_job',{device:EEM,kind:'research.inventory',params:{}});
  assert.equal(inv.state,'AWAITING_APPROVAL');
});

test('staging: the research device must be ACTIVE, research-only, and have a GPU slot for R11; the EEM mail stage is another service',()=>{
  const env={RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_ALLOW_FLEET:'1',
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify([{id:'oa',tenantId:'A',kind:'owner'},{id:'ob',tenantId:'B',kind:'owner'}]),
    RIAN_STAGE_DEVICES_JSON:JSON.stringify([{id:EEM,tenantId:'A'},{id:'pcB',tenantId:'B'}]),
    RIAN_STAGE_APPROVERS_JSON:JSON.stringify([{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-r11')}]),
    RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:['DESKTOP-1QGT8D6']},devices:[{id:EEM,hostname:EEM,status:'ACTIVE',
      maxConcurrent:1,gpuSlots:1,allowedKinds:['diag.wait'],dataClasses:['synthetic']}]}),
    RIAN_STAGE_EEM_RESEARCH_JSON:JSON.stringify({device:EEM,model:MODEL,model_sha256:PIN})};
  const cfg=stagingConfigFromEnv(env);
  const member=cfg.fleetPolicy.devices.find(d=>d.id===EEM);
  assert.ok(RESEARCH_KIND_NAMES.every(k=>member.allowedKinds.includes(k)));
  assert.deepEqual(cfg.research,{device:EEM,model:MODEL,modelSha256:PIN});
  const unpinned=stagingConfigFromEnv({...env,RIAN_STAGE_EEM_RESEARCH_JSON:JSON.stringify({device:EEM,model:MODEL})});
  assert.ok(!unpinned.fleetPolicy.devices.find(d=>d.id===EEM).allowedKinds.includes('youngmin.r11'));
  const policy=over=>JSON.stringify({version:1,denylist:{deviceIds:['DESKTOP-1QGT8D6']},devices:[{id:EEM,hostname:EEM,status:'ACTIVE',maxConcurrent:1,gpuSlots:1,
    allowedKinds:['diag.wait'],dataClasses:['synthetic'],...over}]});
  for(const [over,code] of [[{RIAN_STAGE_FLEET_POLICY_JSON:policy({allowedKinds:['mail.search']})},/EEM_RESEARCH_DEVICE_MUST_BE_RESEARCH_ONLY/],
    [{RIAN_STAGE_FLEET_POLICY_JSON:policy({gpuSlots:0})},/EEM_RESEARCH_DEVICE_NEEDS_ONE_GPU_SLOT/],
    [{RIAN_STAGE_FLEET_POLICY_JSON:policy({status:'QUARANTINED',quarantineReason:'x'})},/EEM_RESEARCH_DEVICE_NOT_ACTIVE/],
    [{RIAN_STAGE_EEM_RESEARCH_JSON:JSON.stringify({device:EEM,model:'qwen3:8b',extra:1})},/INVALID_EEM_RESEARCH_CONFIGURATION/]])
    assert.throws(()=>stagingConfigFromEnv({...env,...over}),code,JSON.stringify(over));
  const off=stagingConfigFromEnv({...env,RIAN_STAGE_EEM_RESEARCH_JSON:''});
  assert.equal(off.research,undefined);
});

test('staging boots with exactly what the research installer prints (device without kinds, fleet entry with them)',()=>{
  const dir=mkdtempSync(join(tmpdir(),'rian-research-boot-'));
  const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  try{
    // The installer's register_on_server for the research profile (install-v2-agent-windows.py registration()).
    const reg={principal:{id:'agent-research-desktop-eemfo3l',tenantId:'A',kind:'agent',deviceId:EEM,tokenSha256:sha(randomBytes(40))},
      device:{id:EEM,tenantId:'A'},
      fleet_device:{id:EEM,hostname:EEM,role:'EEM restricted AI research (separate from the mail agent)',status:'ACTIVE',maxConcurrent:1,
        gpuSlots:1,ramReserveMiB:8192,allowedKinds:['research.inventory','research.model_hash'],dataClasses:['synthetic']}};
    const macFleet={id:MAC,hostname:MAC,status:'ACTIVE',maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']};
    const env=(over={})=>({RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_ALLOW_FLEET:'1',RIAN_STAGE_PUBLIC_URL:ORIGIN,RIAN_STAGE_FORM_SECRET:randomBytes(32).toString('hex'),
      RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify([{id:'oa',tenantId:'A',kind:'owner',tokenSha256:sha('o')},{id:'ob',tenantId:'B',kind:'owner',tokenSha256:sha('p')},reg.principal]),
      RIAN_STAGE_DEVICES_JSON:JSON.stringify([{id:MAC,tenantId:'A'},{id:'pcB',tenantId:'B'},over.device||reg.device]),
      RIAN_STAGE_APPROVERS_JSON:JSON.stringify([{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-boot')}]),
      RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:over.deny||['DESKTOP-1QGT8D6']},devices:[macFleet,reg.fleet_device]}),
      RIAN_STAGE_EEM_RESEARCH_JSON:JSON.stringify({device:EEM,model:MODEL})});
    const boot=over=>createStagingService({store,config:stagingConfigFromEnv(env(over))});
    const {server}=boot();
    server.close();
    assert.throws(()=>boot({device:{...reg.device,allowedKinds:['research.inventory']}}),/FLEET_POLICY_OWNS_DEVICE_KINDS/,
      'with a fleet policy the device entry must not carry kinds');
    assert.throws(()=>boot({deny:['DESKTOP-1QGT8D6',EEM]}),/FLEET_POLICY_DENIED_DEVICE_LISTED|FLEET_DENIED_DEVICE_REGISTERED/,'EEM must leave this stage\'s denylist');
  }finally{store.close();rmSync(dir,{recursive:true,force:true});}
});
