import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {fixture,url} from './web-chat-fixture.mjs';
import {conversationLink} from './web-chat-links.mjs';
import {canonical,site} from './web-chat-extension/handoff.js';

const providers=['claude-code','antigravity','codex'];
async function prepare(t){
  const f=await fixture(t);
  const renew=(ps=providers)=>f.rooms.registerBridgeHeartbeat(f.actor,{workerId:'approved',hostname:'pc',
    providers:Object.fromEntries(ps.map(p=>[p,{authOk:true,installed:true,executable_verified:true}])),workspaceHints:['clean']});
  renew();
  f.post('old-content-not-approved');
  const {auth}=f.issue('web-a');
  const args={target_provider:'auto',kind:'aggregate',sandbox:'read-only',room_name:'review:메일',
    title:'검토',fleet_device_id:'approved',workspace_path:'clean',prompt:'점검 계획 검토',idempotency_key:randomUUID()};
  const start=(extra={})=>f.rpc(auth,'rian_v2_room_dispatch',{...args,...extra});
  const claim=()=>f.rooms.claimNextPendingTask(f.actor,{workerId:'approved',providers});
  const done=(c,text)=>f.rooms.bridgeComplete(f.actor,c.room.room_id,c.task.task_id,{workerId:'approved',ok:true,text});
  return {f,renew,auth,args,start,claim,done};
}
test('Two independent opinions, two full cross reviews, final synthesis and one stable receipt across restart',async t=>{
  const {f,auth,start,claim,done}=await prepare(t);
  const a=await start();assert.equal(a.steps?.length,5,JSON.stringify(a));
  assert.equal((await start()).room_id,a.room_id);
  assert.ok(!(await start({prompt:'changed'})).room_id);
  const first=[claim(),claim()];
  assert.equal(claim(),null);
  assert.equal(new Set(first.map(c=>c.participant.provider)).size,2);
  for(const c of first){
    assert.equal(c.task.sandbox,'read-only');
    assert.equal(c.room.messages,undefined);assert.equal(c.room.memory,undefined);
    assert.doesNotMatch(c.task.prompt,/old-content-not-approved|first-result/);
    done(c,'first-result'+'한'.repeat(12000)+'-end-'+c.participant.provider);
  }
  await f.stop();await f.start();
  const second=[claim(),claim()];
  assert.equal(claim(),null);
  for(const c of second){
    assert.equal(c.task.wave,2);
    assert.ok(c.task.prompt.includes('-end-antigravity')&&c.task.prompt.includes('-end-claude-code'));
    assert.ok(!c.task.prompt.includes('opinion2'));
    done(c,'opinion2-'+c.participant.provider);
  }
  const z=claim();assert.equal(z.task.task_id,a.task_id);assert.equal(z.participant.provider,'codex');
  for(const p of providers.slice(0,2)){
    assert.ok(z.task.prompt.includes('opinion2-'+p));assert.ok(z.task.prompt.includes('-end-'+p));
  }
  done(z,'final text');
  const status=await f.rpc(auth,'rian_v2_room_status',{room_id:a.room_id});
  assert.equal(status.state,'COMPLETED');assert.equal(status.tasks.length,5);
  assert.equal(status.tasks.at(-1).result_text,'final text');
  assert.doesNotMatch(JSON.stringify(status),/old-content-not-approved/);
  assert.equal((await start()).task_id,a.task_id);
  assert.equal(claim(),null);
});
test('No other worker, unapproved project, workspace-write, missing provider or duplicate scope',async t=>{
  const {f,start,renew,claim}=await prepare(t);
  for(const edit of [{sandbox:'workspace-write'},{target_provider:'codex'},{kind:'implement'},{project_id:'project-b'},
    {workspace_path:'other'},{fleet_device_id:'another'},{prompt:'a'.repeat(24001)},{idempotency_key:''}]){
    assert.ok(!(await start(edit)).room_id);
  }
  renew(['codex','antigravity']);assert.ok(!(await start()).room_id);
  assert.equal(claim(),null);assert.equal(f.rooms.listRooms(f.actor).length,1);
});
test('A failed reviewer cancels dependent work, not the other independent reply',async t=>{
  const {f,start,claim,done}=await prepare(t);const a=await start();const c=claim();
  f.rooms.bridgeComplete(f.actor,a.room_id,c.task.task_id,{workerId:'approved',ok:false,errorCode:'TIMEOUT'});
  done(claim(),'remaining result');assert.equal(claim(),null);
  const room=f.rooms.getRoom(f.actor,a.room_id);
  assert.equal(room.state,'FAILED');
  assert.equal(room.tasks.filter(t=>t.state==='CANCELLED').length,3);
  assert.equal(room.tasks.at(-1).error_code,'UPSTREAM_FAILED');
});
test('Do not generate a summary if peer text would need truncation',async t=>{
  const {f,start,claim,done}=await prepare(t);const a=await start();
  done(claim(),'x'.repeat(40000));done(claim(),'y'.repeat(40000));
  assert.equal(claim(),null);
  const r=f.rooms.getRoom(f.actor,a.room_id);
  assert.equal(r.state,'FAILED');assert.equal(r.tasks.at(-1).state,'CANCELLED');
  assert.equal(r.tasks[2].error_code,'REVIEW_INCOMPLETE');
});
test('HTTP requires explicit read-only scope, retries do not duplicate work',async t=>{
  const {f,args}=await prepare(t);
  const submit=async extra=>{
    const r=await fetch(f.base+'/v2/rooms/api/mobile',{method:'POST',headers:{authorization:'Bearer '+f.own,'content-type':'application/json'},
      body:JSON.stringify({...args,confirm:true,project_id:'project-a',target_provider:'review-team-v1',...extra})});
    return [r.status,await r.json()];
  };
  assert.equal((await submit({sandbox:'workspace-write'}))[0],400);
  assert.equal((await submit({confirm:false}))[0],400);
  const results=await Promise.all(Array.from({length:4},()=>submit({})));
  assert.ok(results.every(r=>r[0]===201));assert.equal(new Set(results.map(r=>r[1].task_id)).size,1);
  assert.equal(f.rooms.getRoom(f.actor,results[0][1].room_id).tasks.length,5);
});
test('Only known display-only query parameters retain the exact service and conversation id',()=>{
  const claude='https://claude.ai/chat/'+randomUUID();
  for(const [base,param,provider] of [[claude,'?artifact='+randomUUID(),'claude-web'],[url,'?hl=ko','gemini-web'],[url,'?hl=ko-KR','gemini-web']]){
    const input=base+param;
    assert.equal(site(input),provider);assert.equal(canonical(input),base);assert.equal(conversationLink(provider,input).value,base);
    for(const bad of [input+'#text',input+'&next=other',input+'?x',base+'?token=key',base+'?artifact=bad',base+'?hl=ko%2Fbad',base.replace('https:','http:')]){
      assert.ok(!site(bad));assert.throws(()=>conversationLink(provider,bad));
    }
  }
});
