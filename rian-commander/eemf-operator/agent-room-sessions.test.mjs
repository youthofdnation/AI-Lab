import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {LocalSessionRegistry,sessionArgs,validateSessionSpec} from './agent-room-sessions.mjs';

function fixture(t,{mode='existing',provider='codex',clock=()=>Date.now()}={}){
  const root=mkdtempSync(join(tmpdir(),'rian-session-'));
  const ws=join(root,'workspace'),priv=join(root,'private');
  mkdirSync(ws);mkdirSync(priv,{mode:0o700});
  const room={tenant_id:'synthetic-tenant',owner_id:'synthetic-owner',project_id:'synth-alpha',room_id:randomUUID(),workspace_path:ws};
  const participant={participant_id:randomUUID(),provider,sandbox:'read-only',capabilities:['continuity-v1']};
  const id=randomUUID(),task={task_id:randomUUID()},version='qualified-fixture';
  const b={...room,participant_id:participant.participant_id,provider,worker_id:'synthetic-worker',workspace_realpath:ws,sandbox:'read-only',cli_version:version,approved_until:Math.floor(clock()/1000)+3600,mode,session_id:mode==='existing'?id:null,native_idle_confirmed:mode==='existing'};
  const manifestPath=join(priv,'bindings.json'),statePath=join(priv,'state.db');
  writeFileSync(manifestPath,JSON.stringify({version:1,bindings:[b]}),{mode:0o600});
  const params={manifestPath,statePath,secret:'synthetic-test-only-secret-0000000000',workerId:'synthetic-worker',approvedRoot:ws,clock};
  const registry=new LocalSessionRegistry(params);
  t.after(()=>{registry.close();rmSync(root,{recursive:true,force:true});});
  return {registry,params,id,args:{room,participant,task,cwd:ws,version}};
}
test('persistent native session is explicitly bound, encrypted, and serialized across two registries',t=>{
  const {registry,params,id,args}=fixture(t);
  const l=registry.acquire(args);
  assert.equal(l.mode,'resume');assert.equal(l.sessionId,id);
  const second=new LocalSessionRegistry(params);
  assert.throws(()=>second.acquire({...args,task:{task_id:randomUUID()}}),/SESSION_BUSY_OR_BLOCKED/);
  assert.equal(registry.settle(l,{ok:true,sessionId:id}),true);
  const next=second.acquire({...args,task:{task_id:randomUUID()}});
  assert.equal(next.sessionId,id);
  assert.equal(second.settle(next,{ok:true,sessionId:id}),true);
  second.close();
  assert.equal(readFileSync(params.statePath).includes(Buffer.from(id)),false);
});
test('new approved session persists its returned ID, failure blocks rather than starts a fresh session',t=>{
  const {registry,args}=fixture(t,{mode:'new'});
  const l=registry.acquire(args),id=randomUUID();
  assert.equal(l.mode,'new');assert.equal(l.sessionId,null);
  assert.equal(registry.settle(l,{ok:true,sessionId:id}),true);
  const next=registry.acquire({...args,task:{task_id:randomUUID()}});
  assert.equal(next.mode,'resume');assert.equal(next.sessionId,id);
  assert.equal(registry.settle(next,{ok:true,sessionId:randomUUID()}),false);
  assert.throws(()=>registry.acquire({...args,task:{task_id:randomUUID()}}),/SESSION_BUSY_OR_BLOCKED/);
});
test('binding rejects cross-project, write elevation and CLI version drift',t=>{
  const {registry,args}=fixture(t);
  assert.throws(()=>registry.acquire({...args,room:{...args.room,project_id:'different'}}),/SESSION_SCOPE_MISMATCH/);
  assert.throws(()=>registry.acquire({...args,participant:{...args.participant,sandbox:'workspace-write'}}),/SESSION_SCOPE_MISMATCH/);
  assert.throws(()=>registry.acquire({...args,version:'unqualified'}),/SESSION_SCOPE_MISMATCH/);
  assert.throws(()=>registry.acquire({...args,room:{...args.room,room_id:randomUUID()}}),/SESSION_OWNER_BINDING_REQUIRED/);
});
test('native command construction preserves explicit ID and read-only restrictions',()=>{
  const id=randomUUID(),s={mode:'resume',sessionId:id};
  const codex=sessionArgs('codex',s,{cwd:'/synthetic',outFile:'/synthetic/out.txt'});
  assert.ok(codex.includes('resume'));assert.deepEqual(codex.slice(-2),[id,'-']);assert.ok(codex.includes('read-only'));assert.ok(codex.includes('--skip-git-repo-check'));assert.ok(!codex.includes('--ephemeral'));
  const claude=sessionArgs('claude-code',s,{cwd:'/synthetic'});
  assert.deepEqual(claude.slice(-2),['--resume',id]);assert.ok(claude.includes('--restricted'));assert.ok(!claude.includes('--no-session-persistence'));
  assert.throws(()=>validateSessionSpec(s,'workspace-write'),/SESSION_WRITE_NOT_QUALIFIED/);
  assert.throws(()=>sessionArgs('antigravity',s,{cwd:'/synthetic'}),/SESSION_PROVIDER_NOT_QUALIFIED/);
  assert.throws(()=>validateSessionSpec({mode:'resume',sessionId:'latest'},'read-only'),/SESSION_ID_INVALID/);
});

test('local owner revocation invalidates a cached binding immediately',t=>{
  const {registry,args,params}=fixture(t);
  assert.equal(registry.readyBindings('codex',args.version).length,1);
  writeFileSync(params.manifestPath,JSON.stringify({version:1,bindings:[]}),{mode:0o600});
  assert.equal(registry.readyBindings('codex',args.version).length,0);
  assert.throws(()=>registry.acquire(args),/SESSION_APPROVAL_CHANGED/);
});


test('a session lease finishing after owner approval expiry is blocked, never made ready',t=>{
  let now=Date.now();
  const {registry,args,id}=fixture(t,{clock:()=>now});
  const lease=registry.acquire(args);
  now+=3601*1000;
  assert.equal(registry.settle(lease,{ok:true,sessionId:id}),false);
  assert.equal(registry.readyBindings('codex',args.version).length,0);
  assert.throws(()=>registry.acquire(args),/SESSION_APPROVAL_EXPIRED/);
});
