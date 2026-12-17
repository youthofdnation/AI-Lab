import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {fixture} from './web-chat-fixture.mjs';
import {callRoomTool} from './agent-rooms-mcp.mjs';
function heartbeat(f,workerId,hostname='test-pc'){
  f.rooms.registerBridgeHeartbeat(f.actor,{hostname,workerId,providers:{codex:{authOk:true,installed:true,executable_verified:true}},workspaceHints:['test-workspace']});
}
function draft(){
  return {target_provider:'codex',title:'Test a spoken command',prompt:'상태를 확인해 줘',room_name:'mobile:check',
    fleet_device_id:'bridge-a',workspace_path:'test-workspace',idempotency_key:randomUUID(),kind:'research'};
}
const send=(f,args)=>callRoomTool({rooms:f.rooms,actor:f.actor,scopedProjectId:'project-a',name:'rian_v2_room_dispatch',args});
const claim=(f,workerId)=>f.rooms.claimNextPendingTask(f.actor,{workerId,providers:['codex']});
test('Voice command is pinned to the approved worker, defaults to read-only, never shares project context and returns the result',async t=>{
  const f=await fixture(t);
  f.post('do not share other messages');
  const before=f.rooms.getRoom(f.actor,f.room).memory.head;
  heartbeat(f,'bridge-a');heartbeat(f,'bridge-b','bridge-a');
  const a=draft();
  const result=await send(f,a);
  assert.notEqual(result.room_id,f.room);
  assert.equal((await send(f,a)).task_id,result.task_id);
  await assert.rejects(send(f,{...a,prompt:'changed'}),/CONFLICT/);
  await assert.rejects(send(f,{...a,project_id:'other'}),/PROJECT_SCOPE/);
  await assert.rejects(send(f,{...a,fleet_device_id:'bridge-b'}),/MOBILE_TARGET/);
  await assert.rejects(send(f,{...a,workspace_path:'another'}),/MOBILE_WORKSPACE/);
  await assert.rejects(send(f,{...a,fleet_device_id:undefined}),/MOBILE_TARGET/);
  assert.equal(claim(f,'bridge-b'),null);
  const claimed=claim(f,'bridge-a');
  assert.equal(claimed.task.sandbox,'read-only');
  assert.equal(claimed.task.prompt,a.prompt);
  assert.equal(claimed.room.memory,undefined);assert.equal(claimed.room.messages,undefined);
  assert.equal(claim(f,'bridge-a'),null);
  const done=f.rooms.bridgeComplete(f.actor,result.room_id,result.task_id,{workerId:'bridge-a',ok:true,text:'PHONE_ACCEPTED'});
  assert.equal(done.task.state,'COMPLETED');
  assert.equal(f.rooms.getRoom(f.actor,result.room_id).memory,null);
  assert.equal(f.rooms.getRoom(f.actor,f.room).memory.head,before);
  assert.equal(f.rooms.findOrCreateProjectRoom(f.actor,{projectId:'project-a'}).room_id,f.room);
  const result2=await send(f,{...a,room_id:result.room_id,idempotency_key:randomUUID(),sandbox:'workspace-write'});
  assert.notEqual(result2.task_id,result.task_id);
  assert.equal(claim(f,'bridge-a').task.sandbox,'workspace-write');
  f.advance(62);
  await assert.rejects(send(f,draft()),/MOBILE_TARGET/);
});
test('Phone HTTP requires owner and confirmation, validates project and does not broadcast on retry',async t=>{
  const f=await fixture(t);
  heartbeat(f,'bridge-a');
  const data={...draft(),project_id:'project-a',confirm:true,sandbox:'read-only'};
  const post=async(d,key=f.own)=>{
    const response=await fetch(f.base+'/v2/rooms/api/mobile',{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+key},body:JSON.stringify(d)});
    return [response.status,await response.json()];
  };
  assert.equal((await post(data,f.other))[0],404);
  assert.equal((await post(data,f.cli))[0],401);
  assert.equal((await post({...data,confirm:false}))[0],400);
  assert.equal((await post({...data,fleet_device_id:''}))[0],400);
  const replies=await Promise.all(Array.from({length:8},()=>post(data)));
  assert.deepEqual(replies.map(x=>x[0]),Array(8).fill(201));
  assert.equal(new Set(replies.map(x=>x[1].task_id)).size,1);
  assert.equal(f.rooms.getRoom(f.actor,replies[0][1].room_id).tasks.length,1);
});
test('The actual project-scoped MCP endpoint accepts explicit mobile dispatch and status',async t=>{
  const f=await fixture(t);heartbeat(f,'bridge-a');
  const auth=f.issue('web-a').auth;
  const r=await f.rpc(auth,'rian_v2_room_dispatch',draft());
  assert.ok(r.task_id,JSON.stringify(r));
  assert.equal(r.fleet_device_id,'bridge-a');
  const status=await f.rpc(auth,'rian_v2_room_status',{room_id:r.room_id});
  assert.equal(status.tasks[0].task_id,r.task_id);
  assert.notEqual(status.room_id,f.room);
});
