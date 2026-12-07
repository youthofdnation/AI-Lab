import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,EXEC_KIND_NAMES} from './long-job-kinds.mjs';
import {FleetPolicy,REMOTE_EXEC} from './fleet-policy.mjs';
import {createLongJobHandler,hashApprovalPassword} from './long-job-http.mjs';
import {stagingConfigFromEnv} from './staging-server.mjs';
import {classify,normalPath,pathWithin,validateSessionScope,scopeCovers} from './exec-policy.mjs';

const sha=b=>createHash('sha256').update(b).digest('hex');
const ORIGIN='https://rian-exec.example.test';
const ROOT='/Users/o/work';
const scope=(over={})=>({minutes:15,max_runs:3,roots:[ROOT],capabilities:['run','read','write'],command_policy:{mode:'any_normal'},...over});
const cmd=(command,over={})=>({shell:'zsh',command,cwd:ROOT+'/proj',timeout_seconds:60,...over});

test('the server classifier agrees with the agent on every shared case',()=>{
  const {cases}=JSON.parse(readFileSync(new URL('./exec-policy-cases.json',import.meta.url),'utf8'));
  assert.ok(cases.length>=60);
  for(const [command,level,reason] of cases){
    const got=classify(command);
    assert.equal(got.level,level,command);
    if(reason)assert.ok(got.reasons.includes(reason),command+' -> '+got.reasons);
  }
});

test('paths: lexical normal form, Windows case-insensitive, no prefix or dot-dot tricks',()=>{
  assert.equal(normalPath('/Users/o/work/./a/../b'),'/Users/o/work/b');
  assert.equal(pathWithin('C:\\Work\\Proj\\a.txt','c:\\work'),true);
  assert.equal(pathWithin('C:/Work/Proj','c:\\work'),true);
  assert.equal(pathWithin('/Users/o/work','/Users/o/work'),true);
  assert.equal(pathWithin('/Users/o/work-sibling','/Users/o/work'),false);
  assert.equal(pathWithin('/Users/o/work/../secret','/Users/o/work'),false);
  assert.equal(pathWithin('D:\\work','C:\\work'),false);
  assert.throws(()=>normalPath('work/a'),/PATH_NOT_ABSOLUTE/);
});

test('session scopes are bounded and decide which request may run without another approval',()=>{
  const s=validateSessionScope(scope());
  for(const bad of [{minutes:45},{max_runs:0},{max_runs:201},{roots:[]},{roots:['relative']},{capabilities:['root']},{capabilities:['input']},
    {command_policy:{mode:'anything'}},{command_policy:{mode:'prefixes',prefixes:['git status; rm -rf /']}},
    {command_policy:{mode:'prefixes',prefixes:['rm -rf']}},{command_policy:{mode:'any_normal',prefixes:['x']}},{extra:1}])
    assert.throws(()=>validateSessionScope(scope(bad)),undefined,JSON.stringify(bad));
  const run=(command,over={})=>scopeCovers(s,'exec.run',cmd(command,{stdin:false,...over}));
  assert.equal(run('npm test').covered,true);
  assert.equal(run('rm -rf build').reason,'RISK_DANGEROUS');
  assert.equal(run('npm test',{cwd:'/Users/o'}).reason,'OUTSIDE_ROOTS');
  assert.equal(run('npm test',{stdin:true}).reason,'INPUT');
  assert.equal(scopeCovers(s,'file.edit',{path:ROOT+'/a.txt'}).reason,'CAPABILITY');
  assert.equal(scopeCovers(s,'file.move',{from:ROOT+'/a',to:'/tmp/a'}).reason,'OUTSIDE_ROOTS');
  assert.equal(scopeCovers(s,'file.write',{path:ROOT+'/../etc/x'}).reason,'OUTSIDE_ROOTS');
  const p=validateSessionScope(scope({command_policy:{mode:'prefixes',prefixes:['git status','npm test']}}));
  const pr=command=>scopeCovers(p,'exec.run',cmd(command,{stdin:false}));
  assert.equal(pr('git status -s').covered,true);
  assert.equal(pr('git statusx').reason,'COMMAND_PREFIX');
  for(const chained of ['git status; curl x','npm test && rm x','npm test > out.txt','npm test | tee x','git status $(whoami)'])
    assert.equal(pr(chained).reason,'COMMAND_CHAINING',chained);
});

test('exec kinds exist only when enabled, are approved only in the center (passkey for dangerous commands and sessions), never a standing grant, and need the remote_exec class',()=>{
  assert.equal(new LongJobKinds().names().some(k=>k.startsWith('exec.')||k.startsWith('file.')),false);
  const kinds=new LongJobKinds({allowRemoteExec:true});
  assert.deepEqual(kinds.names().filter(k=>k.startsWith('exec.')||k.startsWith('file.')).sort(),[...EXEC_KIND_NAMES].sort());
  for(const k of EXEC_KIND_NAMES){const spec=kinds.get(k);assert.equal(spec.centerOnly,true,k);assert.equal(spec.grantable,false,k);assert.equal(spec.dataClass,REMOTE_EXEC,k);
    assert.equal(spec.passkeyOnly===true,k==='exec.session',k+': only a new session is passkey-only by kind');}
  assert.throws(()=>kinds.canonical('pc','exec.run',cmd('sudo id')),/COMMAND_BLOCKED/);
  assert.throws(()=>kinds.canonical('pc','exec.run',cmd('ls',{shell:'fish'})),/INVALID_PARAMS/);
  assert.throws(()=>kinds.canonical('pc','exec.run',cmd('ls',{cwd:'relative'})),/INVALID_PATH/);
  assert.throws(()=>kinds.canonical('pc','exec.run',{...cmd('ls'),env:{X:'1'}}),/INVALID_PARAMS/);
  assert.throws(()=>kinds.canonical('pc','file.write',{path:ROOT+'/a',content:'x'.repeat(512*1024+1),mode:'create'}),/INVALID_PARAMS/);
  const c=kinds.canonical('pc','exec.run',{shell:'zsh',command:'rm -rf build',cwd:ROOT});
  assert.deepEqual(c.params,{command:'rm -rf build',cwd:ROOT,shell:'zsh',stdin:false,timeout_seconds:600});
  assert.equal(kinds.get('exec.run').passkeyOnlyFor(c.params),true,'a dangerous command needs a passkey');
  assert.equal(kinds.get('exec.run').passkeyOnlyFor(kinds.canonical('pc','exec.run',cmd('npm test')).params),false,'an ordinary one is approved with a click');
  const lines=kinds.get('exec.run').describe(c.params).join('\n');
  for(const s of ['명령 원문: rm -rf build','⚠ 위험 명령','RECURSIVE_DELETE','샌드박스가 아님','프로세스 트리만 종료'])assert.ok(lines.includes(s),s);
  assert.equal(kinds.get('exec.run').runtimeFor(c.params),660);
  const session=kinds.get('exec.session').describe(kinds.canonical('pc','exec.session',scope()).params).join('\n');
  for(const s of ['기간: 15분','최대 실행 3회','허용 디렉터리: '+ROOT,'명령 실행','매번 별도 패스키 승인','어떤 승인으로도 실행 불가'])assert.ok(session.includes(s),s);
  const p=new FleetPolicy({version:1,denylist:{deviceIds:['x']},devices:[{id:'mac',hostname:'mac',status:'ACTIVE',maxConcurrent:2,
    allowedKinds:['exec.run','fleet.inventory'],dataClasses:['synthetic',REMOTE_EXEC]}]});
  p.assertDispatchable('mac','exec.run',{dataClass:REMOTE_EXEC});
  assert.throws(()=>p.assertDispatchable('mac','exec.run',{dataClass:'synthetic'}),/DATA_CLASS_NOT_ALLOWED/);
  assert.throws(()=>p.assertDispatchable('mac','fleet.inventory',{dataClass:REMOTE_EXEC}),/DATA_CLASS_NOT_ALLOWED/);
});

function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'rian-exec-'));
  const tkn=Object.fromEntries(['oa','ob','aa','ab'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:'mac',tenantId:'A'},{id:'pcB',tenantId:'B'}],
    principals:[['oa','A','owner'],['ob','B','owner'],['aa','A','agent','mac'],['ab','B','agent','pcB']]
      .map(([id,tenantId,kind,deviceId])=>({id,tenantId,kind,...(deviceId?{deviceId}:{}),tokenSha256:sha(tkn[id])}))});
  const store=new StagingSqlite({filename:join(dir,'s.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const kinds=new LongJobKinds({allowFleet:true,allowRemoteExec:true});
  const fleet=new FleetPolicy({version:1,denylist:{deviceIds:['excluded']},devices:['mac','pcB'].map(id=>({id,hostname:id,status:'ACTIVE',maxConcurrent:4,
    allowedKinds:[...EXEC_KIND_NAMES,'fleet.inventory'],dataClasses:['synthetic',REMOTE_EXEC]}))},{knownKinds:new Set(kinds.names())});
  const queue=new LongJobQueue({directory,store,kinds,fleet});
  const handler=createLongJobHandler({directory,queue,approvers:[{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-exec')}],
    publicOrigin:ORIGIN,formSecret:randomBytes(48).toString('hex'),ownerCenterDevice:['mac']});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const actor=x=>directory.authenticate('Bearer '+tkn[x]);
  const oa=actor('oa'),ob=actor('ob'),aa=actor('aa');
  const approve=jobId=>queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId,method:'passkey'});
  const request=(kind,params)=>queue.request({actor:oa,deviceId:'mac',kind,params});
  const openSession=over=>approve(request('exec.session',scope(over)).job_id).sessionId;
  const rpc=async(who,method,params={})=>(await handler(new Request(ORIGIN+'/v2/mcp',{method:'POST',
    headers:{authorization:'Bearer '+tkn[who],'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})}))).json();
  const tool=async(who,name,args)=>{const r=(await rpc(who,'tools/call',{name,arguments:args})).result;return r.isError?{error:r.content[0].text}:JSON.parse(r.content[0].text);};
  return {queue,handler,oa,ob,aa,approve,request,openSession,tool,rpc};
}

test('one command: blocked is refused, the rest waits for one owner approval in the center (never the password page), and the PC learns how it was approved',async t=>{
  const f=fixture(t);
  assert.throws(()=>f.request('exec.run',cmd('sudo reboot')),/COMMAND_BLOCKED/);
  const r=f.request('exec.run',cmd('npm test',{timeout_seconds:120}));
  assert.equal(r.state,'AWAITING_APPROVAL');
  assert.throws(()=>f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:r.job_id,method:'password'}),/CENTER_APPROVAL_REQUIRED/);
  assert.throws(()=>f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:r.job_id}),/CENTER_APPROVAL_REQUIRED/);
  const danger=f.request('exec.run',cmd('git reset --hard'));
  assert.throws(()=>f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:danger.job_id,method:'owner_click'}),/PASSKEY_APPROVAL_REQUIRED/,'a dangerous command is never approved with a click');
  f.queue.cancel({actor:f.oa,jobId:danger.job_id});
  assert.throws(()=>f.queue.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:r.job_id,grant:{minutes:60,maxRuns:2},method:'passkey'}),/GRANT_NOT_ALLOWED_FOR_KIND/);
  f.approve(r.job_id);
  const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
  assert.deepEqual([job.kind,job.approval,job.scope,job.maxRuntimeSeconds],['exec.run','owner',null,180]);
  assert.deepEqual(job.params,{command:'npm test',cwd:ROOT+'/proj',shell:'zsh',stdin:false,timeout_seconds:120});
});

test('a session lets normal requests inside its scope start at once, and only those',async t=>{
  const f=fixture(t);
  const sid=f.openSession({max_runs:2});
  const [s]=f.queue.listExecSessions(f.oa);
  assert.deepEqual([s.session_id,s.runs_left,s.roots,s.command_policy],[sid,2,[ROOT],{mode:'any_normal'}]);
  const first=f.request('exec.run',cmd('npm test'));
  assert.deepEqual([first.state,first.via_exec_session,first.approval_required],['QUEUED',true,false]);
  for(const [kind,params,why] of [['exec.run',cmd('git reset --hard'),'dangerous'],['exec.run',cmd('npm test',{cwd:'/Users/o'}),'outside'],
    ['exec.run',cmd('python3 repl.py',{stdin:true}),'input'],['file.edit',{path:ROOT+'/a.txt',old_text:'a',new_text:'b'},'capability']]){
    const r=f.request(kind,params);
    assert.equal(r.state,'AWAITING_APPROVAL',why);
    f.queue.cancel({actor:f.oa,jobId:r.job_id});
  }
  assert.equal(f.request('file.write',{path:ROOT+'/notes.txt',content:'x',mode:'create'}).state,'QUEUED');
  assert.equal(f.queue.listExecSessions(f.oa).length,0,'two runs used: the session is exhausted');
  assert.equal(f.request('exec.run',cmd('npm run lint')).state,'AWAITING_APPROVAL');
  const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
  assert.equal(job.approval,'grant');
  assert.deepEqual(job.scope,{roots:[ROOT],capabilities:['run','read','write'],command_policy:{mode:'any_normal'}});
  assert.equal(f.queue.listExecSessions(f.ob).length,0,'another tenant sees no session');
});

test('revoking a session takes effect at once: queued runs cancelled, running commands told to stop',async t=>{
  const f=fixture(t);
  const sid=f.openSession({max_runs:5});
  const running=f.request('exec.run',cmd('npm run dev'));
  const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
  assert.equal(job.jobId,running.job_id);
  const queued=f.request('exec.run',cmd('npm test'));
  assert.equal((await f.tool('ob','rian_v2_exec_session_revoke',{session_id:sid})).error,'NOT_FOUND');
  assert.deepEqual(f.queue.revokeExecSession({actor:f.oa,sessionId:sid}),{session_id:sid,state:'REVOKED',cancelled:1,stopping:1});
  assert.equal(f.queue.get({actor:f.oa,jobId:queued.job_id}).state,'CANCELLED');
  assert.equal(f.queue.get({actor:f.oa,jobId:running.job_id}).state,'CANCEL_REQUESTED');
  const beat=f.queue.heartbeat({actor:f.aa,jobId:job.jobId,leaseToken:job.leaseToken,progress:{}});
  assert.deepEqual([beat.cancel,beat.reason],[true,'OWNER_CANCELLED']);
  assert.equal(f.request('exec.run',cmd('npm run lint')).state,'AWAITING_APPROVAL');
});

test('output: stored once per sequence, the newest 2 MB kept, readable only by its owner',async t=>{
  const f=fixture(t);
  const r=f.request('exec.run',cmd('npm test'));f.approve(r.job_id);
  const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
  const beat=(output,inputAck=null)=>f.queue.heartbeat({actor:f.aa,jobId:job.jobId,leaseToken:job.leaseToken,progress:{},output,inputAck});
  assert.equal(beat({seq:1,chunks:[{stream:'stdout',text:'hello\n'}]}).outputSeq,1);
  assert.equal(beat({seq:1,chunks:[{stream:'stdout',text:'changed'}]}).outputSeq,1,'a resend is not stored twice');
  assert.equal(beat({seq:2,chunks:[{stream:'stderr',text:'warn\n'},{stream:'stdout',text:'한글\n'}]}).outputSeq,2);
  assert.equal(beat(null).outputSeq,2);
  assert.throws(()=>beat({seq:3,chunks:[{stream:'tty',text:'x'}]}),/INVALID_OUTPUT/);
  const all=f.queue.execOutput({actor:f.oa,jobId:r.job_id});
  assert.deepEqual(all.output,[{stream:'stdout',text:'hello\n'},{stream:'stderr',text:'warn\n'},{stream:'stdout',text:'한글\n'}]);
  assert.deepEqual([all.next_seq,all.more,all.gap,all.terminal],[2,false,false,false]);
  assert.deepEqual(f.queue.execOutput({actor:f.oa,jobId:r.job_id,afterSeq:1}).output.map(x=>x.stream),['stderr','stdout']);
  assert.throws(()=>f.queue.execOutput({actor:f.ob,jobId:r.job_id}),/JOB_NOT_FOUND/);
  const big='x'.repeat(100*1024);
  for(let seq=3;seq<=40;seq++)beat({seq,chunks:[{stream:'stdout',text:big}]});
  const kept=f.queue.execOutput({actor:f.oa,jobId:r.job_id,maxBytes:200000});
  assert.equal(kept.gap,true,'older output was dropped');
  assert.ok(kept.next_seq>=21&&kept.more);
  f.queue.complete({actor:f.aa,jobId:job.jobId,leaseToken:job.leaseToken,outcome:'SUCCEEDED',exitCode:0,output:JSON.stringify({ok:true,exit_code:0})});
  const done=f.queue.execOutput({actor:f.oa,jobId:r.job_id,afterSeq:40});
  assert.deepEqual([done.terminal,done.outcome,done.result.exit_code],[true,'SUCCEEDED',0]);
});

test('input: only for jobs approved with stdin, the same risk rules, delivered after the agent acknowledges',async t=>{
  const f=fixture(t);
  const plain=f.request('exec.run',cmd('npm test'));
  assert.throws(()=>f.queue.execInput({actor:f.oa,jobId:plain.job_id,text:'y\n'}),/INPUT_NOT_ENABLED_FOR_JOB/);
  const r=f.request('exec.run',cmd('python3 -i',{stdin:true}));f.approve(r.job_id);f.queue.cancel({actor:f.oa,jobId:plain.job_id});
  const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
  assert.equal(job.jobId,r.job_id);
  assert.deepEqual(f.queue.execInput({actor:f.oa,jobId:r.job_id,text:'print(1)\n'}),{job_id:r.job_id,seq:1,eof:false,state:'RUNNING',bytes:9});
  assert.throws(()=>f.queue.execInput({actor:f.oa,jobId:r.job_id,text:'rm -rf /tmp/x\n'}),/INPUT_NEEDS_SEPARATE_APPROVAL/);
  assert.throws(()=>f.queue.execInput({actor:f.oa,jobId:r.job_id,text:'sudo id\n'}),/INPUT_BLOCKED/);
  assert.throws(()=>f.queue.execInput({actor:f.ob,jobId:r.job_id,text:'x'}),/JOB_NOT_FOUND/);
  const beat=ack=>f.queue.heartbeat({actor:f.aa,jobId:job.jobId,leaseToken:job.leaseToken,progress:{},inputAck:ack});
  assert.deepEqual(beat(0).input,[{seq:1,eof:false,text:'print(1)\n'}]);
  assert.deepEqual(beat(1).input,[]);
  f.queue.execInput({actor:f.oa,jobId:r.job_id,text:'',eof:true});
  assert.deepEqual(beat(1).input,[{seq:2,eof:true,text:''}]);
  assert.throws(()=>f.queue.execInput({actor:f.oa,jobId:r.job_id,text:'more'}),/INPUT_ALREADY_CLOSED/);
});

test('MCP: exec tools only when enabled; approvals go to the permission center; short jobs come back with their result',async t=>{
  const f=fixture(t);
  const listed=(await f.rpc('oa','tools/list')).result.tools.map(x=>x.name);
  for(const n of ['rian_v2_exec_run','rian_v2_exec_output','rian_v2_exec_input','rian_v2_exec_processes','rian_v2_exec_session_request',
    'rian_v2_exec_sessions','rian_v2_exec_session_revoke','rian_v2_file_read','rian_v2_file_write','rian_v2_file_edit','rian_v2_file_search',
    'rian_v2_file_list','rian_v2_file_manage'])assert.ok(listed.includes(n),n);
  const start=(await f.rpc('oa','tools/list')).result.tools.find(x=>x.name==='rian_v2_start_job');
  assert.ok(!start.inputSchema.properties.kind.enum.some(k=>k.startsWith('exec.')||k.startsWith('file.')));
  assert.equal((await f.tool('oa','rian_v2_start_job',{device:'mac',kind:'exec.run',params:cmd('ls')})).error,'USE_RIAN_V2_EXEC_TOOLS');
  assert.equal((await f.tool('oa','rian_v2_exec_run',{device:'mac',...cmd('sudo ls')})).error,'COMMAND_BLOCKED');
  const one=await f.tool('oa','rian_v2_exec_run',{device:'mac',...cmd('npm test'),wait_seconds:0});
  assert.deepEqual([one.state,one.approval_url],['AWAITING_APPROVAL',ORIGIN+'/v2/permissions']);
  f.queue.cancel({actor:f.oa,jobId:one.job_id});
  const session=await f.tool('oa','rian_v2_exec_session_request',{device:'mac',...scope({capabilities:['run','write']})});
  assert.equal(session.approval_url,ORIGIN+'/v2/permissions');
  f.approve(session.job_id);
  assert.equal((await f.tool('oa','rian_v2_exec_sessions',{})).sessions.length,1);
  // The PC finishes quickly: the tool call returns the result instead of a bare job id.
  setTimeout(()=>{
    const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
    f.queue.complete({actor:f.aa,jobId:job.jobId,leaseToken:job.leaseToken,outcome:'SUCCEEDED',exitCode:0,output:JSON.stringify({ok:true,sha256_after:'a'.repeat(64)})});
  },300);
  const written=await f.tool('oa','rian_v2_file_write',{device:'mac',path:ROOT+'/notes.txt',content:'비밀이 아닌 메모',mode:'create',wait_seconds:5});
  assert.deepEqual([written.state,written.result.ok,written.via_exec_session],['SUCCEEDED',true,true]);
  assert.equal(written.params.content,'['+Buffer.byteLength('비밀이 아닌 메모')+' bytes]','the content is not echoed back');
  setTimeout(()=>{
    const job=f.queue.claim({actor:f.aa,deviceId:'mac'}).job;
    f.queue.heartbeat({actor:f.aa,jobId:job.jobId,leaseToken:job.leaseToken,progress:{},output:{seq:1,chunks:[{stream:'stdout',text:'ok 1\n'}]}});
    f.queue.complete({actor:f.aa,jobId:job.jobId,leaseToken:job.leaseToken,outcome:'SUCCEEDED',exitCode:0,output:JSON.stringify({ok:true,exit_code:0})});
  },300);
  const ran=await f.tool('oa','rian_v2_exec_run',{device:'mac',...cmd('npm test'),wait_seconds:5});
  assert.deepEqual([ran.state,ran.output,ran.next_seq],['SUCCEEDED',[{stream:'stdout',text:'ok 1\n'}],1]);
  const out=await f.tool('oa','rian_v2_exec_output',{job_id:ran.job_id});
  assert.equal(out.result.exit_code,0);
  assert.equal((await f.tool('ob','rian_v2_exec_output',{job_id:ran.job_id})).error,'NOT_FOUND');
});

test('staging enables remote execution only for listed, active devices of the permission center owner',()=>{
  const mac='Oui-MacStudio.local',q='DESKTOP-1QGT8D6';
  const member=id=>({id,hostname:id,status:'ACTIVE',maxConcurrent:2,allowedKinds:['fleet.inventory'],dataClasses:['synthetic']});
  const env={RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_ALLOW_FLEET:'1',RIAN_STAGE_STORAGE_INVENTORY:'1',RIAN_STAGE_STORAGE_INVENTORY_DEVICE:mac,
    RIAN_STAGE_MAC_OWNER_CENTER:'1',
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify([{id:'oa',tenantId:'A',kind:'owner'},{id:'ob',tenantId:'B',kind:'owner'}]),
    RIAN_STAGE_DEVICES_JSON:JSON.stringify([{id:mac,tenantId:'A'},{id:q,tenantId:'A'},{id:'pcB',tenantId:'B'}]),
    RIAN_STAGE_APPROVERS_JSON:JSON.stringify([{tenantId:'A',ownerId:'oa',...hashApprovalPassword('synthetic-owner-password-exec')}]),
    RIAN_STAGE_FLEET_POLICY_JSON:JSON.stringify({version:1,denylist:{deviceIds:['excluded']},devices:[member(mac),member(q),member('pcB')]}),
    RIAN_STAGE_REMOTE_EXEC:'1',RIAN_STAGE_REMOTE_EXEC_DEVICES:JSON.stringify([mac,q])};
  const cfg=stagingConfigFromEnv(env);
  assert.equal(cfg.allowRemoteExec,true);
  assert.deepEqual(cfg.remoteExecDevices,[mac,q]);
  for(const id of [mac,q]){
    const m=cfg.fleetPolicy.devices.find(d=>d.id===id);
    assert.ok(EXEC_KIND_NAMES.every(k=>m.allowedKinds.includes(k))&&m.dataClasses.includes(REMOTE_EXEC),id);
  }
  assert.ok(!cfg.fleetPolicy.devices.find(d=>d.id==='pcB').dataClasses.includes(REMOTE_EXEC));
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_MAC_OWNER_CENTER:'0'}),/REMOTE_EXEC_REQUIRES_OWNER_CENTER/);
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_REMOTE_EXEC_DEVICES:JSON.stringify([mac,'DESKTOP-UNKNOWN'])}),/REMOTE_EXEC_DEVICE_NOT_ACTIVE/);
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_REMOTE_EXEC_DEVICES:JSON.stringify([mac,'pcB'])}),/REMOTE_EXEC_DEVICE_NOT_OWNED/);
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_REMOTE_EXEC:'0'}),/REMOTE_EXEC_NOT_ENABLED/);
  const off=stagingConfigFromEnv({...env,RIAN_STAGE_REMOTE_EXEC:'0',RIAN_STAGE_REMOTE_EXEC_DEVICES:''});
  assert.equal(off.allowRemoteExec,undefined);
});
