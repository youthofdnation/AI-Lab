/**
 * Remote execution across real processes: the staging service (in this process) and the Python V2
 * agent as its own OS process over loopback HTTP. Temporary directories and synthetic commands only.
 *
 * Proves: a passkey-approved session scope -> commands start without another approval -> live
 * stdout/stderr while running -> input into a running command -> cancel stops the process tree ->
 * a hard-killed agent restarts and the running command's output continues with no gap -> file
 * write and read inside the roots -> a dangerous command still waits for its own approval.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir,homedir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {StagingSqlite} from './staging-sqlite.mjs';
import {createStagingService} from './staging-server.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {EXEC_KIND_NAMES,rootTooBroad} from './long-job-kinds.mjs';

const HERE=fileURLToPath(new URL('.',import.meta.url));
const PYTHON=process.env.PYTHON||(process.platform==='win32'?'python':'python3');
const WIN=process.platform==='win32',SHELL=WIN?'cmd':'sh';
// The agent refuses allowed roots inside system folders, and macOS keeps temporary files in one
// (/var/folders -> /private/var): there the test's folders go under the home folder instead.
const BASE=rootTooBroad(realpathSync(tmpdir()),WIN?'win32':'darwin')?homedir():tmpdir();
const sha=b=>createHash('sha256').update(b).digest('hex');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const children=new Set();

function launch(cfg){
  const p=spawn(PYTHON,['rian-v2-agent.py','run','--config',cfg],{cwd:HERE,stdio:['ignore','pipe','pipe'],windowsHide:true});
  p.lines=[];children.add(p);
  const take=b=>{for(const l of b.toString('utf8').split(/\r?\n/))if(l.trim())p.lines.push(l);};
  p.stdout.on('data',take);p.stderr.on('data',take);p.on('exit',()=>children.delete(p));
  return p;
}
async function hardKill(p){if(p.exitCode!==null)return;const gone=new Promise(r=>p.once('exit',r));p.kill('SIGKILL');await gone;}

test('remote execution across real processes: session, live output, input, cancel, agent restart',{timeout:240000},async t=>{
  const dir=mkdtempSync(join(BASE,'rian-exec-e2e-'));
  const work=join(dir,'work');mkdirSync(work);
  const tokens={oa:randomBytes(40).toString('base64url'),aa:randomBytes(40).toString('base64url')};
  const store=new StagingSqlite({filename:join(dir,'stage.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const device='E2E-EXEC';
  const {server,jobs}=createStagingService({store,config:{artifactsEnabled:false,jobsEnabled:true,allowRemoteExec:true,
    principals:[{id:'oa',tenantId:'A',kind:'owner',tokenSha256:sha(tokens.oa)},{id:'aa',tenantId:'A',kind:'agent',deviceId:device,tokenSha256:sha(tokens.aa)}],
    devices:[{id:device,tenantId:'A',allowedKinds:[...EXEC_KIND_NAMES]}],
    approvers:[{tenantId:'A',ownerId:'oa',...hashApprovalPassword('e2e-exec-owner-'+randomBytes(8).toString('hex'))}],
    publicOrigin:'http://127.0.0.1',formSecret:randomBytes(48).toString('hex')}});
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const relay='http://127.0.0.1:'+server.address().port;
  // Like a real install: the agent's own home (config, state, token) is apart from the work folders.
  const home=join(dir,'agent-home');mkdirSync(home);
  writeFileSync(join(home,'agent.token'),tokens.aa);
  const agentCfg=join(home,'agent.json');
  writeFileSync(agentCfg,JSON.stringify({relay_url:relay,device_id:device,token_file:join(home,'agent.token'),state_dir:join(home,'state'),
    allowed_kinds:EXEC_KIND_NAMES.filter(k=>k!=='exec.session'),allow_test_loopback:true,poll_seconds:1,
    exec:{roots:[work],shells:WIN?['cmd','powershell']:['sh','bash','zsh'],max_timeout_seconds:3600,allow_stdin:true,max_parallel:4}}));
  t.after(async()=>{for(const c of [...children])await hardKill(c);await new Promise(r=>server.close(r));store.close();await sleep(500);rmSync(dir,{recursive:true,force:true,maxRetries:5});});

  const rpc=async(name,args)=>{
    const r=await (await fetch(relay+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+tokens.oa,'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}})})).json();
    if(r.result.isError)throw Error(r.result.content[0].text);
    return JSON.parse(r.result.content[0].text);
  };
  const script=(name,body)=>{const p=join(work,name);writeFileSync(p,body);return '"'+PYTHON+'" "'+p+'"';};
  const output=async(jobId,until,ms=60000)=>{
    let text='',next=0,last;const end=Date.now()+ms;
    while(Date.now()<end){
      last=await rpc('rian_v2_exec_output',{job_id:jobId,after_seq:next,wait_seconds:2});
      for(const c of last.output)text+=c.text;next=last.next_seq;
      if(until(text,last))return {text,last};
      if(last.terminal)break;
    }
    throw Error('timed out; output so far: '+text.slice(-300)+' | state: '+JSON.stringify(last&&{state:last.state,outcome:last.outcome,result:last.result})+
      ' | agent: '+(globalThis.__agentLines?.().slice(-15).join(' || ')||''));
  };

  // The owner approves a session once (in the permission center, with a passkey).
  const request=await rpc('rian_v2_exec_session_request',{device,minutes:15,max_runs:20,roots:[work],capabilities:['run','input','read','write'],command_policy:{mode:'any_normal'}});
  assert.equal(request.state,'AWAITING_APPROVAL');
  jobs.approve({approver:{tenantId:'A',ownerId:'oa'},jobId:request.job_id,method:'passkey'});
  let agent=launch(agentCfg);
  globalThis.__agentLines=()=>agent.lines;

  // 1. Live output while the command still runs, then the full result.
  const ticks=script('ticks.py','import sys,time\nfor i in range(6):\n    print("tick",i,flush=True)\n    time.sleep(0.5)\nprint("done-err",file=sys.stderr,flush=True)\n');
  const run=await rpc('rian_v2_exec_run',{device,command:ticks,cwd:work,shell:SHELL,wait_seconds:0});
  assert.deepEqual([run.state,run.via_exec_session],['QUEUED',true],'inside the session: no new approval');
  const live=await output(run.job_id,(text,o)=>text.includes('tick 1'));
  assert.equal(live.last.terminal,false,'output arrives while the command is running');
  const all=await output(run.job_id,(text,o)=>o.terminal);
  for(let i=0;i<6;i++)assert.match(live.text+all.text,new RegExp('tick '+i));
  assert.match(all.text,/done-err/);
  assert.deepEqual([all.last.outcome,all.last.result.exit_code],['SUCCEEDED',0]);

  // 2. Input into a running command.
  const echo=script('echo_input.py','import sys\nfor line in sys.stdin:\n    print("got:"+line.strip(),flush=True)\n');
  const interactive=await rpc('rian_v2_exec_run',{device,command:echo,cwd:work,shell:SHELL,stdin:true,wait_seconds:0});
  await rpc('rian_v2_exec_input',{job_id:interactive.job_id,text:'hello 안녕\n'});
  await rpc('rian_v2_exec_input',{job_id:interactive.job_id,text:'',eof:true});
  const echoed=await output(interactive.job_id,(text,o)=>o.terminal);
  assert.match(echoed.text,/got:hello 안녕/);
  assert.equal(echoed.last.outcome,'SUCCEEDED');

  // 3. Cancel stops the command's own process tree.
  const sleeper=script('sleeper.py','import subprocess,sys,time\nsubprocess.Popen([sys.executable,"-c","import time; time.sleep(120)"])\nprint("sleeping",flush=True)\ntime.sleep(120)\n');
  const long=await rpc('rian_v2_exec_run',{device,command:sleeper,cwd:work,shell:SHELL,wait_seconds:0});
  await output(long.job_id,text=>text.includes('sleeping'));
  await rpc('rian_v2_cancel_job',{job_id:long.job_id});
  const stopped=await output(long.job_id,(text,o)=>o.terminal,30000);
  assert.deepEqual([stopped.last.outcome,stopped.last.result.stopped],['CANCELLED','CANCELLED']);

  // 4. The agent is hard-killed mid-run; the detached runner keeps going and output resumes without a gap.
  const slow=script('slow.py','import time\nfor i in range(12):\n    print("step",i,flush=True)\n    time.sleep(0.5)\n');
  const survive=await rpc('rian_v2_exec_run',{device,command:slow,cwd:work,shell:SHELL,wait_seconds:0});
  const before=await output(survive.job_id,text=>text.includes('step 1'));
  await hardKill(agent);
  await sleep(2500);
  agent=launch(agentCfg);
  let text=before.text,next=before.last.next_seq,last;
  for(const end=Date.now()+60000;Date.now()<end;){
    last=await rpc('rian_v2_exec_output',{job_id:survive.job_id,after_seq:next,wait_seconds:2});
    for(const c of last.output)text+=c.text;next=last.next_seq;
    if(last.terminal)break;
  }
  assert.equal(last.outcome,'SUCCEEDED');
  for(let i=0;i<12;i++)assert.equal((text.match(new RegExp('step '+i+'\\r?\\n','g'))||[]).length,1,'step '+i+' exactly once in:\n'+text);

  // 5. Files inside the roots, and a dangerous command that still waits for its own approval.
  const wrote=await rpc('rian_v2_file_write',{device,path:join(work,'note.txt'),content:'첫 줄\n둘째 줄\n',mode:'create',wait_seconds:15});
  assert.deepEqual([wrote.state,wrote.result.ok],['SUCCEEDED',true]);
  const read=await rpc('rian_v2_file_read',{device,path:join(work,'note.txt'),offset:1,length:1,wait_seconds:15});
  assert.deepEqual([read.state,read.result.text,read.result.total_lines],['SUCCEEDED','둘째 줄\n',2]);
  const outside=await rpc('rian_v2_file_read',{device,path:join(home,'agent.token'),wait_seconds:0});
  assert.equal(outside.state,'AWAITING_APPROVAL','outside the session roots: needs its own approval');
  const danger=await rpc('rian_v2_exec_run',{device,command:WIN?'rmdir /s /q build':'rm -rf build',cwd:work,shell:SHELL,wait_seconds:0});
  assert.equal(danger.state,'AWAITING_APPROVAL');
});
