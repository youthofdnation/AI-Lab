import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,createHmac} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {StagingSqlite} from './staging-sqlite.mjs';
import {TenantDirectory,OwnerTransferApproval} from './tenant-artifact-core.mjs';
import {DirectTransferControl,validateDirectRoute} from './direct-transfer-control.mjs';
import {DurableTenantArtifactBroker} from './durable-tenant-artifacts.mjs';
import {TransferIntents} from './transfer-intents.mjs';
import {createTransferHandler} from './transfer-http.mjs';
import {readModelTransfer} from './model-transfer-view.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const route={sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',sourceRootId:'research',targetRootId:'external-1',
  sourceCertSha256:'a'.repeat(64),targetEndpoint:'https://100.112.91.106:38443'};

function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'rian-direct-control-'));
  const tokens=Object.fromEntries(['owner','source','target','other'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:'SOURCE',tenantId:'A'},{id:'TARGET',tenantId:'A'},{id:'OTHER',tenantId:'B'}],
    principals:[{id:'owner',tenantId:'A',kind:'owner',tokenSha256:sha(tokens.owner)},
      {id:'source',tenantId:'A',kind:'agent',deviceId:'SOURCE',tokenSha256:sha(tokens.source)},
      {id:'target',tenantId:'A',kind:'agent',deviceId:'TARGET',tokenSha256:sha(tokens.target)},
      {id:'other',tenantId:'B',kind:'owner',tokenSha256:sha(tokens.other)}]});
  const actors=Object.fromEntries(Object.keys(tokens).map(x=>[x,directory.authenticate('Bearer '+tokens[x])]));
  let now=1796025600000,store;
  const secret=randomBytes(32),encryptionKeyHex=randomBytes(32).toString('hex');
  const open=()=>{
    store=new StagingSqlite({filename:join(dir,'state.db'),encryptionKeyHex});
    return new DirectTransferControl({store,directory,routes:[route],secret,clock:()=>now});
  };
  t.after(()=>{store?.close();rmSync(dir,{recursive:true,force:true});});
  const control=open();
  return {control,actors,tokens,directory,store,secret,reopen:()=>{store.close();return open();},advance:n=>{now+=n*1000;}};
}

test('shared model view requires authenticated receipt and never implies install permission',t=>{
  const f=fixture(t),c=f.control,a=f.actors,ref='c'.repeat(32);
  const req=c.request({actor:a.owner,sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',
    sourceRootId:'research',targetRootId:'external-1',sourcePath:'models/nano.bin',
    requestKey:'model-view-test-001',clientRef:ref});
  const model={name:'test-model',version:'test-v1',sha256:sha('data'),size_bytes:4};
  c.manifest({actor:a.source,id:req.request_id,sizeBytes:4,sha256:model.sha256});
  c.approve(a.owner,req.request_id);
  const args={control:c,actor:a.owner,requestId:req.request_id,clientRef:ref,model};
  assert.equal(readModelTransfer(args).destination.state,'TRANSFER_NOT_COMPLETE');
  assert.throws(()=>readModelTransfer({...args,actor:a.other}),/DIRECT_NOT_FOUND/);
  assert.throws(()=>readModelTransfer({...args,clientRef:'d'.repeat(32)}),/DIRECT_NOT_FOUND/);
  c.acknowledge({actor:a.target,id:req.request_id,sha256:model.sha256});
  assert.equal(c.active({actor:a.target,id:req.request_id}).active,false);
  assert.equal(c.receipt({actor:a.source,id:req.request_id}).state,'DELIVERED');
  assert.throws(()=>c.receipt({actor:a.target,id:req.request_id}),/ACCESS_DENIED/);
  assert.throws(()=>c.receipt({actor:a.other,id:req.request_id}),/DIRECT_NOT_FOUND/);
  const view=readModelTransfer(args);
  assert.equal(view.destination.state,'RECEIVED_HASH_VERIFIED');
  assert.equal(view.destination.current_presence,'NOT_RECHECKED');
  assert.equal(view.installation.requires_separate_approval,true);
  assert.equal(view.execution.state,'NOT_AUTHORIZED_BY_TRANSFER');
  assert.equal(readModelTransfer({...args,model:{...model,sha256:'b'.repeat(64)}}).destination.state,'MANIFEST_MISMATCH');
});

test('direct grant binds source certificate, path and root; cancel denies active check',t=>{
  const f=fixture(t),c=f.control,a=f.actors;
  const input={actor:a.owner,sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',sourceRootId:'research',
    targetRootId:'external-1',sourcePath:'models/run.bin',requestKey:'synthetic-request-001',clientRef:'b'.repeat(32)};
  const request=c.request(input);
  assert.equal(request.state,'INSPECTING');
  assert.equal(c.request(input).request_id,request.request_id);
  assert.throws(()=>c.request({...input,targetRootId:'whole-disk'}),/DIRECT_ROUTE_NOT_ALLOWED/);
  assert.deepEqual(c.next(a.source),{kind:'direct_inspect',request_id:request.request_id,
    source_root_id:'research',source_path:'models/run.bin'});
  assert.deepEqual(c.next(a.target),{kind:'idle'});
  const digest=sha('synthetic');
  assert.throws(()=>c.manifest({actor:a.target,id:request.request_id,sizeBytes:9,sha256:digest}),/ACCESS_DENIED/);
  c.manifest({actor:a.source,id:request.request_id,sizeBytes:9,sha256:digest});
  assert.equal(c.preview(a.owner,request.request_id).source_path,'models/run.bin');
  assert.throws(()=>c.preview(a.other,request.request_id),/DIRECT_NOT_FOUND/);
  c.approve(a.owner,request.request_id);
  const task=c.next(a.source);
  assert.equal(task.kind,'direct_send');
  assert.equal(task.target_endpoint,route.targetEndpoint);
  const [raw64,mac64]=task.grant.split('.'),raw=Buffer.from(raw64,'base64url');
  assert.equal(createHmac('sha256',f.secret).update(raw).digest('base64url'),mac64);
  assert.deepEqual(JSON.parse(raw),{id:request.request_id,source_device:'SOURCE',target_device:'TARGET',
    root_id:'external-1',relative_path:'models/run.bin',size:9,sha256:digest,expires:Math.floor(1796025600000/1000)+900,
    source_cert_sha256:'a'.repeat(64)});
  const active=c.active({actor:a.target,id:request.request_id});
  assert.equal(active.active,true);
  assert.equal(active.grant_sha256,sha(task.grant));
  c.progress({actor:a.source,id:request.request_id,bytes:4});
  assert.throws(()=>c.progress({actor:a.source,id:request.request_id,bytes:3}),/INVALID_DIRECT_PROGRESS/);
  c.cancel(a.owner,request.request_id);
  assert.equal(c.active({actor:a.target,id:request.request_id}).active,false);
  assert.throws(()=>c.acknowledge({actor:a.target,id:request.request_id,sha256:digest}),/DIRECT_ACK_DENIED/);
});

test('receiver acknowledgement is exact and expiry is enforced',t=>{
  const f=fixture(t),c=f.control,a=f.actors;
  const request=c.request({actor:a.owner,sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',sourceRootId:'research',
    targetRootId:'external-1',sourcePath:'x.bin',requestKey:'synthetic-request-002',clientRef:'b'.repeat(32)});
  c.manifest({actor:a.source,id:request.request_id,sizeBytes:3,sha256:sha('abc')});
  c.approve(a.owner,request.request_id);
  assert.throws(()=>c.acknowledge({actor:a.source,id:request.request_id,sha256:sha('abc')}),/ACCESS_DENIED/);
  assert.throws(()=>c.acknowledge({actor:a.target,id:request.request_id,sha256:sha('wrong')}),/DIRECT_ACK_DENIED/);
  assert.equal(c.acknowledge({actor:a.target,id:request.request_id,sha256:sha('abc')}).state,'DELIVERED');
  assert.throws(()=>c.cancel(a.owner,request.request_id),/DELIVERED_CANNOT_CANCEL/);
  const later=c.request({actor:a.owner,sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',sourceRootId:'research',
    targetRootId:'external-1',sourcePath:'y.bin',requestKey:'synthetic-request-003',clientRef:'b'.repeat(32)});
  c.manifest({actor:a.source,id:later.request_id,sizeBytes:1,sha256:sha('a')});
  c.approve(a.owner,later.request_id);
  f.advance(901);
  assert.equal(c.active({actor:a.target,id:later.request_id}).active,false);
  assert.throws(()=>c.renew({actor:a.target,id:later.request_id,sha256:sha('a')}));
  assert.throws(()=>c.renew({actor:a.source,id:later.request_id,sha256:sha('b')}));
  const lease=c.renew({actor:a.source,id:later.request_id,sha256:sha('a')});
  assert.equal(c.active({actor:a.target,id:later.request_id}).grant_sha256,sha(lease.grant));
  f.advance(86400);
  assert.throws(()=>c.renew({actor:a.source,id:later.request_id,sha256:sha('a')}));

});

test('a paused source task releases the queue and retains its verified scope on retry',t=>{
  const f=fixture(t),c=f.control,a=f.actors;
  const input={actor:a.owner,sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',sourceRootId:'research',
    targetRootId:'external-1',sourcePath:'test.bin',requestKey:'temporary-outage-synthetic',clientRef:'b'.repeat(32)};
  const id=c.request(input).request_id;
  assert.throws(()=>c.pause({actor:a.target,id,code:'NETWORK_UNAVAILABLE'}));
  c.pause({actor:a.source,id,code:'NETWORK_UNAVAILABLE'});
  assert.equal(c.next(a.source).kind,'idle');
  f.advance(31);
  assert.equal(c.next(a.source).request_id,id);
  c.pause({actor:a.source,id,code:'RELEASE_NOT_APPROVED'});
  assert.equal(c.next(a.source).kind,'idle');
  assert.equal(c.status({actor:a.owner,id,clientRef:input.clientRef}).state,'FAILED');
});

test('direct state and scoped grant survive control-plane restart',t=>{
  const f=fixture(t),a=f.actors;
  const r=f.control.request({actor:a.owner,sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',
    sourceRootId:'research',targetRootId:'external-1',sourcePath:'checkpoint.bin',
    requestKey:'restart-synthetic-001',clientRef:'b'.repeat(32)});
  f.control.manifest({actor:a.source,id:r.request_id,sizeBytes:1024,sha256:sha('checkpoint')});
  f.control.approve(a.owner,r.request_id);
  const before=f.control.next(a.source).grant;
  const restarted=f.reopen();
  assert.equal(restarted.next(a.source).grant,before);
  assert.equal(restarted.active({actor:a.target,id:r.request_id}).active,true);
  restarted.cancel(a.owner,r.request_id);
  assert.equal(restarted.active({actor:a.target,id:r.request_id}).active,false);
});

test('one reviewed release binds directories, file digests, leases, audit, and holder receipts',t=>{
  const f=fixture(t),c=f.control,a=f.actors,ref='a'.repeat(32),digest=sha('file');
  const input={actor:a.owner,sourceDeviceId:'SOURCE',targetDeviceId:'TARGET',sourceRootId:'research',targetRootId:'external-1',
    sourcePath:'models/v1',project:'AI',version:'v1',modelName:'model',requestKey:'synthetic-project-v1',clientRef:ref};
  const id=c.request(input).request_id;
  assert.equal(c.next(a.source).kind,'direct_inspect_project');
  const entries=[{path:input.sourcePath,type:'directory',sha256:sha(''),size:0},
    {path:'models/v1/file.bin',type:'file',sha256:digest,size:4}];
  assert.throws(()=>c.projectManifest({actor:a.source,id,entries:[...entries,{...entries[1],path:'elsewhere.bin'}]}));
  assert.throws(()=>c.projectManifest({actor:a.target,id,entries}));
  c.projectManifest({actor:a.source,id,entries});
  assert.equal(c.next(a.source).kind,'idle');
  assert.deepEqual(c.preview(a.owner,id).entries,entries);
  c.approve(a.owner,id);
  assert.equal(c.active({actor:a.target,id}).active,false);
  const folder=c.next(a.source);
  assert.equal(JSON.parse(Buffer.from(folder.grant.split('.')[0],'base64url')).entry_type,'directory');
  c.acknowledge({actor:a.target,id:folder.request_id,sha256:sha('')});
  const file=c.next(a.source);
  assert.equal(file.source_path,'models/v1/file.bin');
  let assets=c.assets({actor:a.owner,clientRef:ref,project:'AI',version:'v1'}).assets;
  assert.equal(assets[0].verified_destination,null);
  f.advance(901);
  assert.throws(()=>c.acknowledge({actor:a.target,id:file.request_id,sha256:digest}));
  c.renew({actor:a.source,id:file.request_id,sha256:digest});
  c.acknowledge({actor:a.target,id:file.request_id,sha256:digest});
  assert.equal(c.status({actor:a.owner,id,clientRef:ref}).state,'DELIVERED');
  assets=c.assets({actor:a.owner,clientRef:ref,project:'AI',version:'v1'}).assets;
  assert.deepEqual([assets[0].verified_destination,assets[0].sha256,assets[0].model_name],['TARGET',digest,'model']);
  assert.equal(c.assets({actor:a.other,clientRef:ref,project:'AI',version:'v1'}).assets.length,0);
  const again=c.request({...input,requestKey:'synthetic-project-v2'}).request_id;
  c.projectManifest({actor:a.source,id:again,entries}); c.approve(a.owner,again);
  const pending=c.next(a.source); c.cancel(a.owner,again);
  assert.equal(c.active({actor:a.target,id:pending.request_id}).active,false);
  assert.throws(()=>c.renew({actor:a.source,id:pending.request_id,sha256:sha('')}));
});
test('direct route rejects public endpoints',()=>{
  for(const endpoint of ['https://example.com:443','https://100.128.0.1:443','http://100.112.91.106:80',
    'https://100.112.91.106','https://100.112.91.106:443/path'])
    assert.throws(()=>validateDirectRoute({...route,targetEndpoint:endpoint}),/INVALID_DIRECT_ENDPOINT/);
});

test('MCP and agent endpoints expose direct control metadata but no file bytes',async t=>{
  const f=fixture(t),approval=new OwnerTransferApproval(randomBytes(64).toString('hex'));
  const broker=new DurableTenantArtifactBroker({directory:f.directory,approval,store:f.store});
  const legacy=new TransferIntents({store:f.store,directory:f.directory,approval,broker,
    allowedPairs:[{sourceDeviceId:'SOURCE',targetDeviceId:'TARGET'}]});
  const handler=createTransferHandler({directory:f.directory,intents:legacy,direct:f.control,
    publicOrigin:'https://transfer.example.test'});
  const ref='b'.repeat(32);
  const call=(token,method,path,data)=>handler(new Request('https://transfer.example.test'+path,{method,
    headers:{authorization:'Bearer '+token,'content-type':'application/json','x-rian-client-ref':ref},
    ...(data?{body:JSON.stringify(data)}:{})}));
  const rpc=async(name,args)=>{
    const res=await call(f.tokens.owner,'POST','/v2/mcp',
      {jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}});
    return (await res.json()).result;
  };
  const listed=await call(f.tokens.owner,'POST','/v2/mcp',{jsonrpc:'2.0',id:1,method:'tools/list'});
  assert.ok((await listed.json()).result.tools.some(x=>x.name==='rian_v2_request_direct_transfer'));
  const result=await rpc('rian_v2_request_direct_transfer',{source_device:'SOURCE',target_device:'TARGET',
    source_root_id:'research',target_root_id:'external-1',source_path:'folder/file.bin',request_key:'direct-http-request-001'});
  assert.equal(result.isError,undefined);
  const id=JSON.parse(result.content[0].text).request_id;
  assert.equal((await (await call(f.tokens.source,'GET','/v2/direct-requests/next')).json()).kind,'direct_inspect');
  const m=await call(f.tokens.source,'POST','/v2/direct-requests/'+id+'/manifest',
    {size_bytes:4,sha256:sha('test')});
  assert.equal((await m.json()).state,'AWAITING_APPROVAL');
  f.control.approve(f.actors.owner,id); // The owner-center passkey path calls this in service mode.
  assert.equal((await (await call(f.tokens.target,'GET','/v2/direct-requests/'+id+'/active')).json()).active,true);
  assert.equal((await (await call(f.tokens.source,'GET','/v2/direct-requests/next')).json()).kind,'direct_send');
  const progress=await call(f.tokens.source,'POST','/v2/direct-requests/'+id+'/progress',{bytes:2});
  assert.equal((await progress.json()).progress_bytes,2);
  const receiptPath='/v2/direct-requests/'+id+'/receipt';
  assert.equal((await (await call(f.tokens.source,'GET',receiptPath)).json()).state,'TRANSFERRING');
  assert.equal((await call(f.tokens.target,'GET',receiptPath)).status,404);
  assert.equal((await call(f.tokens.source,'POST',receiptPath,{})).status,404);
  const rejectedBody=await call(f.tokens.source,'POST','/v2/direct-requests/'+id+'/progress',{bytes:3,payload:'sample-file-bytes'});
  assert.notEqual(rejectedBody.status,200);
  assert.notEqual((await call(f.tokens.source,'POST','/v2/direct-requests/'+id+'/chunk',{payload:'sample-file-bytes'})).status,200);
  assert.equal(f.store.db.prepare('SELECT count(*) AS n FROM transfers').get().n,0);
  const denied=await call(f.tokens.source,'GET','/v2/direct-requests/'+id+'/active');
  assert.equal(denied.status,404);
  await rpc('rian_v2_cancel_transfer',{request_id:id});
  assert.equal((await (await call(f.tokens.target,'GET','/v2/direct-requests/'+id+'/active')).json()).active,false);
});
