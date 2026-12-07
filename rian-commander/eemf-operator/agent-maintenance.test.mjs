import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,AGENT_KIND_NAMES,validateAgentReleases,rootTooBroad} from './long-job-kinds.mjs';
import {FleetPolicy,AGENT_MAINTENANCE} from './fleet-policy.mjs';
import {createLongJobHandler,hashApprovalPassword} from './long-job-http.mjs';
import {stagingConfigFromEnv} from './staging-server.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const ORIGIN='https://rian-maintenance.example.test';
const release=(over={})=>({id:'mac-agent-2026-12-05',device:'pcA',platform:'darwin',repo:'youthofdnation/AI-Lab',
  commit:'b'.repeat(40),base_path:'rian-commander/eemf-operator',
  files:{'rian_maintenance.py':'2'.repeat(64),'rian-v2-agent.py':'1'.repeat(64)},add_kinds:['storage.inventory'],...over});

test('releases come only from configuration, pinned to the repository, commit, agent files and SHA-256',()=>{
  const [r]=validateAgentReleases([release()]);
  assert.deepEqual(Object.keys(r),['id','device','platform','repo','commit','base_path','files','add_kinds']);
  assert.deepEqual(Object.keys(r.files),['rian-v2-agent.py','rian_maintenance.py'],'fixed order: the release becomes job params');
  for(const [over,code] of [[{repo:'someone/AI-Lab'},/SOURCE_NOT_ALLOWED/],[{base_path:'elsewhere'},/SOURCE_NOT_ALLOWED/],
    [{commit:'main'},/INVALID_AGENT_RELEASES/],[{files:{'../x.py':'1'.repeat(64)}},/FILES_NOT_ALLOWED/],
    [{files:{'rian-v2-agent.py':'zz'}},/FILES_NOT_ALLOWED/],[{files:{}},/FILES_NOT_ALLOWED/],[{platform:'linux'},/INVALID_AGENT_RELEASES/],
    [{add_kinds:['rm -rf']},/INVALID_AGENT_RELEASES/],[{url:'https://evil.example'},/INVALID_AGENT_RELEASES/]])
    assert.throws(()=>validateAgentReleases([release(over)]),code);
  assert.throws(()=>validateAgentReleases([release(),release()]),/INVALID_AGENT_RELEASES/,'duplicate ids');
});

test('a release may carry the PC\'s local exec policy: checked like on the PC and shown on the approval screen',()=>{
  const policy={roots:['/Users/o/work','/Volumes/Samsung2TB/projects'],shells:['zsh','bash'],max_timeout_seconds:3600,allow_stdin:true,max_parallel:4};
  const enable=release({id:'mac-agent-exec-b',files:{'rian_exec.py':'3'.repeat(64)},add_kinds:['exec.run','file.read'],exec_policy:policy});
  const [r]=validateAgentReleases([enable]);
  assert.deepEqual(Object.keys(r),['id','device','platform','repo','commit','base_path','files','add_kinds','exec_policy']);
  assert.deepEqual(r.exec_policy,policy);
  for(const [p,code] of [[{...policy,roots:['/']},/EXEC_POLICY_ROOT_TOO_BROAD/],[{...policy,roots:['/Users']},/EXEC_POLICY_ROOT_TOO_BROAD/],
    [{...policy,roots:['/System/Library/x']},/EXEC_POLICY_ROOT_TOO_BROAD/],[{...policy,roots:['/Volumes/']},/EXEC_POLICY_ROOT_TOO_BROAD/],
    [{...policy,roots:['/Users/o']},/EXEC_POLICY_ROOT_TOO_BROAD/],[{...policy,roots:['/Volumes/Samsung2TB']},/EXEC_POLICY_ROOT_TOO_BROAD/],
    [{...policy,roots:['work']},/INVALID_EXEC_POLICY/],[{...policy,roots:['/Users/o/work/../..']},/INVALID_EXEC_POLICY/],
    [{...policy,shells:['powershell']},/INVALID_EXEC_POLICY/],[{...policy,max_timeout_seconds:0},/INVALID_EXEC_POLICY/],
    [{...policy,network:true},/INVALID_EXEC_POLICY/],[{roots:policy.roots},/INVALID_EXEC_POLICY/]])
    assert.throws(()=>validateAgentReleases([{...enable,exec_policy:p}]),code,JSON.stringify(p));
  const {exec_policy,...noPolicy}=enable;
  assert.throws(()=>validateAgentReleases([noPolicy]),/EXEC_POLICY_REQUIRED_FOR_EXEC_KINDS/);
  const win={...policy,roots:['D:\\work'],shells:['powershell','cmd']};
  assert.deepEqual(validateAgentReleases([release({platform:'win32',add_kinds:['exec.run'],exec_policy:win})])[0].exec_policy.shells,['powershell','cmd']);
  for(const root of ['C:\\','c:/','C:\\Program Files\\x','C:\\Users\\'])
    assert.throws(()=>validateAgentReleases([release({platform:'win32',add_kinds:['exec.run'],exec_policy:{...win,roots:[root]}})]),/EXEC_POLICY_ROOT_TOO_BROAD/,root);
  const kinds=new LongJobKinds({agentReleases:[enable]});
  const lines=kinds.get('agent.update.apply').describe(kinds.canonical('pcA','agent.update.apply',{release_id:'mac-agent-exec-b'}).params).join('\n');
  for(const s of ['⚠ 이 PC의 원격 실행을 켬','/Users/o/work, /Volumes/Samsung2TB/projects','셸 zsh, bash','명령 최대 60분','실행 중 입력 허용','동시 실행 4개','토큰 폴더는 파일 도구로 열 수 없음',
    '영향 범위: agent.json은 허용 작업 추가와 로컬 실행 정책(exec) 설정 외에 그대로'])
    assert.ok(lines.includes(s),s);
  const rollback=kinds.get('agent.update.rollback').describe({update_id:'11111111-1111-4111-8111-111111111111'}).join('\n');
  assert.ok(rollback.includes('새로 추가한 파일(예: rian_exec.py)은 지우고'),'the rollback screen says the added module and the policy go away');
});

test('the allowed-root rule is the same as on the PC (shared cases with rian_exec.py and rian_maintenance.py)',()=>{
  const {roots}=JSON.parse(readFileSync(new URL('./exec-policy-cases.json',import.meta.url),'utf8'));
  assert.ok(roots.length>=40);
  for(const [root,family,refused] of roots)assert.equal(rootTooBroad(root,family==='win32'?'win32':'darwin'),refused,root);
});

test('a release may name a work folder under the home folder (macOS), never the home itself or a Windows path form',()=>{
  const exec={roots:['~/rian-exec-test'],shells:['zsh'],max_timeout_seconds:600,allow_stdin:true,max_parallel:2};
  const withPolicy=(p,over={})=>release({add_kinds:['exec.run'],files:{'rian_exec.py':'3'.repeat(64)},exec_policy:p,...over});
  assert.deepEqual(validateAgentReleases([withPolicy(exec)])[0].exec_policy.roots,['~/rian-exec-test']);
  for(const bad of ['~','~/','~/..','~/../x','~root/x','~/a/../b','~\\x'])
    assert.throws(()=>validateAgentReleases([withPolicy({...exec,roots:[bad]})]),/INVALID_EXEC_POLICY/,bad);
  const lines=new LongJobKinds({agentReleases:[withPolicy(exec)]}).get('agent.update.apply').describe({release_id:'mac-agent-2026-12-05',release:validateAgentReleases([withPolicy(exec)])[0]}).join('\n');
  assert.match(lines,/~ = 이 PC의 에이전트 사용자 홈 폴더/);
});

test('maintenance kinds expand a release id for their own device only, are never grantable and need a passkey',()=>{
  const kinds=new LongJobKinds({agentReleases:[release(),release({id:'other-pc-release',device:'pcB'})]});
  for(const k of AGENT_KIND_NAMES){
    const spec=kinds.get(k);
    assert.equal(spec.grantable,false,k);assert.equal(spec.passkeyOnly,true,k);assert.equal(spec.dataClass,AGENT_MAINTENANCE,k);
  }
  const c=kinds.canonical('pcA','agent.update.apply',{release_id:'mac-agent-2026-12-05'});
  assert.deepEqual(c.params,{release:validateAgentReleases([release()])[0]});
  assert.throws(()=>kinds.canonical('pcA','agent.update.apply',{release_id:'other-pc-release'}),/AGENT_RELEASE_NOT_ALLOWED/);
  assert.throws(()=>kinds.canonical('pcA','agent.update.apply',{release_id:'mac-agent-2026-12-05',files:{}}),/INVALID_PARAMS/);
  assert.throws(()=>kinds.canonical('pcA','agent.update.rollback',{update_id:'../x'}),/INVALID_PARAMS/);
  const lines=kinds.get('agent.update.apply').describe(c.params).join('\n');
  for(const s of ['대상 PC: pcA','b'.repeat(40),'파일 rian-v2-agent.py · SHA-256 '+'1'.repeat(64),'재시작 대상','백업','롤백','영향 범위: agent.json은 허용 작업 추가 외에 그대로','1회 승인 전용'])
    assert.ok(lines.includes(s),s);
  assert.ok(!lines.includes('로컬 실행 정책'),'a release without an exec policy does not mention one');
  assert.deepEqual(kinds.releasesFor('pcB').map(r=>r.id),['other-pc-release']);
  assert.equal(new LongJobKinds().names().some(k=>k.startsWith('agent.')),false,'off unless releases are configured');
});

test('fleet policy keeps agent maintenance in its own data class',()=>{
  const p=new FleetPolicy({version:1,denylist:{deviceIds:['excluded']},devices:[{id:'mac',hostname:'mac',status:'ACTIVE',maxConcurrent:1,
    allowedKinds:['agent.status','fleet.inventory'],dataClasses:['synthetic',AGENT_MAINTENANCE]}]});
  p.assertDispatchable('mac','agent.status',{dataClass:AGENT_MAINTENANCE});
  assert.throws(()=>p.assertDispatchable('mac','agent.status',{dataClass:'synthetic'}),/DATA_CLASS_NOT_ALLOWED/);
  assert.throws(()=>p.assertDispatchable('mac','fleet.inventory',{dataClass:AGENT_MAINTENANCE}),/DATA_CLASS_NOT_ALLOWED/);
});

test('staging enables maintenance only on the permission-center device, with that device\'s releases',()=>{
  const mac='Oui-MacStudio.local';
  const env={RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_ALLOW_FLEET:'1',RIAN_STAGE_STORAGE_INVENTORY:'1',RIAN_STAGE_STORAGE_INVENTORY_DEVICE:mac,
    RIAN_STAGE_MAC_OWNER_CENTER:'1',
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify([{id:'oa',tenantId:'A',kind:'owner'},{id:'ob',tenantId:'B',kind:'owner'}]),
    RIAN_STAGE_DEVICES_JSON:JSON.stringify([{id:mac,tenantId:'A'},{id:'pcB',tenantId:'B'}]),
    RIAN_STAGE_APPROVERS_JSON:JSON.stringify([{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-maint')}]),
    RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:['excluded']},devices:[{id:mac,hostname:mac,status:'ACTIVE',
      maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']}]}),
    RIAN_STAGE_AGENT_MAINTENANCE:'1',RIAN_STAGE_AGENT_MAINTENANCE_DEVICE:mac,
    RIAN_STAGE_AGENT_RELEASES_JSON:JSON.stringify([release({device:mac})])};
  const cfg=stagingConfigFromEnv(env);
  const member=cfg.fleetPolicy.devices.find(d=>d.id===mac);
  assert.ok(AGENT_KIND_NAMES.every(k=>member.allowedKinds.includes(k)));
  assert.ok(member.dataClasses.includes(AGENT_MAINTENANCE));
  assert.deepEqual(cfg.agentReleases.map(r=>r.id),['mac-agent-2026-12-05']);
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_MAC_OWNER_CENTER:'0'}),/AGENT_MAINTENANCE_REQUIRES_OWNER_CENTER/);
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_AGENT_RELEASES_JSON:JSON.stringify([release({device:'pcB'})])}),/AGENT_RELEASE_DEVICE_MISMATCH/);
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_AGENT_MAINTENANCE:'0'}),/AGENT_MAINTENANCE_NOT_ENABLED/);
  const off=stagingConfigFromEnv({...env,RIAN_STAGE_AGENT_MAINTENANCE:'0',RIAN_STAGE_AGENT_RELEASES_JSON:''});
  assert.equal(off.agentReleases,undefined);
  assert.ok(!off.fleetPolicy.devices.find(d=>d.id===mac).allowedKinds.some(k=>k.startsWith('agent.')));
});

test('MCP maintenance requests go to the permission center; the password page and grants are refused; the agent gets the pinned release',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'rian-maint-'));
  const tkn=Object.fromEntries(['oa','ob','aa'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:'pcA',tenantId:'A'},{id:'pcB',tenantId:'B'}],
    principals:[['oa','A','owner'],['ob','B','owner'],['aa','A','agent','pcA']]
      .map(([id,tenantId,kind,deviceId])=>({id,tenantId,kind,...(deviceId?{deviceId}:{}),tokenSha256:sha(tkn[id])}))});
  const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const kinds=new LongJobKinds({allowFleet:true,agentReleases:[release()]});
  const fleet=new FleetPolicy({version:1,denylist:{deviceIds:['excluded']},devices:[
    {id:'pcA',hostname:'pcA',status:'ACTIVE',maxConcurrent:1,allowedKinds:[...AGENT_KIND_NAMES,'fleet.inventory'],dataClasses:['synthetic',AGENT_MAINTENANCE]},
    {id:'pcB',hostname:'pcB',status:'ACTIVE',maxConcurrent:1,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']}]},{knownKinds:new Set(kinds.names())});
  const queue=new LongJobQueue({directory,store,kinds,fleet});
  const approvers=[{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-maint')}];
  const handler=createLongJobHandler({directory,queue,approvers,publicOrigin:ORIGIN,formSecret:randomBytes(48).toString('hex'),ownerCenterDevice:'pcA'});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const rpc=async(who,method,params={})=>(await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',
    headers:{authorization:'Bearer '+tkn[who],'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})}))).json();
  const tool=async(who,name,args)=>{const r=(await rpc(who,'tools/call',{name,arguments:args})).result;return r.isError?{error:r.content[0].text}:JSON.parse(r.content[0].text);};

  const listed=(await rpc('oa','tools/list')).result.tools;
  assert.ok(listed.some(x=>x.name==='rian_v2_agent_maintenance')&&listed.some(x=>x.name==='rian_v2_agent_releases'));
  assert.ok(!listed.find(x=>x.name==='rian_v2_start_job').inputSchema.properties.kind.enum.some(k=>k.startsWith('agent.')));
  assert.deepEqual((await tool('oa','rian_v2_agent_releases',{device:'pcA'})).releases.map(r=>r.commit),['b'.repeat(40)]);
  assert.equal((await tool('oa','rian_v2_agent_releases',{device:'pcB'})).error,'NOT_FOUND','another tenant\'s PC');
  assert.equal((await tool('oa','rian_v2_agent_maintenance',{device:'pcA',action:'apply',release_id:'unknown-release'})).error,'AGENT_RELEASE_NOT_ALLOWED');
  assert.equal((await tool('oa','rian_v2_agent_maintenance',{device:'pcA',action:'apply',release_id:'mac-agent-2026-12-05',update_id:randomBytes(4).toString('hex')})).error,'INVALID_ARGUMENTS');
  assert.equal((await tool('oa','rian_v2_agent_maintenance',{device:'pcA',action:'shell'})).error,'INVALID_ARGUMENTS');
  assert.equal((await tool('oa','rian_v2_start_job',{device:'pcA',kind:'agent.status',params:{}})).error,'USE_RIAN_V2_AGENT_MAINTENANCE');

  const job=await tool('oa','rian_v2_agent_maintenance',{device:'pcA',action:'apply',release_id:'mac-agent-2026-12-05'});
  assert.equal(job.state,'AWAITING_APPROVAL');
  assert.equal(job.approval_url,ORIGIN+'/v2/permissions');
  const page=await handler(new Request(ORIGIN+'/v2/approve/'+job.job_id));
  assert.equal(page.status,403);assert.match(await page.text(),/패스키로만 승인/);
  const post=await handler(new Request(ORIGIN+'/v2/approve/'+job.job_id,{method:'POST',headers:{origin:ORIGIN,'content-type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams({ticket:'x',password:'synthetic-owner-password-maint'}).toString()}));
  assert.equal(post.status,403);
  const approver={tenantId:'A',ownerId:'oa'};
  assert.throws(()=>queue.approve({approver,jobId:job.job_id}),/PASSKEY_APPROVAL_REQUIRED/);
  assert.throws(()=>queue.approve({approver,jobId:job.job_id,method:'password'}),/PASSKEY_APPROVAL_REQUIRED/);
  assert.throws(()=>queue.approve({approver,jobId:job.job_id,grant:{minutes:60,maxRuns:2},method:'passkey'}),/GRANT_NOT_ALLOWED_FOR_KIND/);
  assert.equal(queue.approve({approver,jobId:job.job_id,method:'passkey'}).state,'QUEUED');

  const agent=directory.authenticate('Bearer '+tkn.aa);
  const claimed=queue.claim({actor:agent,deviceId:'pcA'}).job;
  assert.equal(claimed.kind,'agent.update.apply');
  assert.deepEqual(claimed.params,{release:JSON.parse(JSON.stringify(validateAgentReleases([release()])[0]))});
  assert.equal(claimed.leaseSeconds,240);assert.equal(claimed.maxRuntimeSeconds,900);
  const status=await tool('oa','rian_v2_agent_maintenance',{device:'pcA',action:'status'});
  assert.equal(status.error,'ACTIVE_JOB_CONFLICT:'+job.job_id,'one maintenance job at a time per PC');
});
