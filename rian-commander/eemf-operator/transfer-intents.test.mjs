import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {StagingSqlite} from './staging-sqlite.mjs';
import {TenantDirectory,OwnerTransferApproval} from './tenant-artifact-core.mjs';
import {DurableTenantArtifactBroker} from './durable-tenant-artifacts.mjs';
import {TransferIntents,safeTransferPath} from './transfer-intents.mjs';
import {createTransferHandler} from './transfer-http.mjs';
import {createStagingArtifactHandler} from './tenant-artifact-http.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
function fixture(t,{multi=false}={}){
  const dir=mkdtempSync(join(tmpdir(),'rian-transfer-')),file=join(dir,'state.db');
  const secret=randomBytes(32).toString('hex'),tokens=Object.fromEntries(['owner','source','target','third','other'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const directory=new TenantDirectory({devices:[{id:'DESKTOP-1QGT8D6',tenantId:'A'},{id:'DESKTOP-EEMFO3L',tenantId:'A'},{id:'DESKTOP-S0UV4D1',tenantId:'A'},{id:'OTHER',tenantId:'B'}],
    principals:[{id:'owner',tenantId:'A',kind:'owner',tokenSha256:sha(tokens.owner)},
      {id:'source',tenantId:'A',kind:'agent',deviceId:'DESKTOP-1QGT8D6',tokenSha256:sha(tokens.source)},
      {id:'target',tenantId:'A',kind:'agent',deviceId:'DESKTOP-EEMFO3L',tokenSha256:sha(tokens.target)},
      {id:'third',tenantId:'A',kind:'agent',deviceId:'DESKTOP-S0UV4D1',tokenSha256:sha(tokens.third)},
      {id:'other',tenantId:'B',kind:'owner',tokenSha256:sha(tokens.other)}]});
  const actors=Object.fromEntries(Object.keys(tokens).map(k=>[k,directory.authenticate('Bearer '+tokens[k])]));
  const approval=new OwnerTransferApproval(randomBytes(64).toString('hex'));
  let millis=1796025600000,store;
  const open=()=>{
    store=new StagingSqlite({filename:file,encryptionKeyHex:secret});
    const broker=new DurableTenantArtifactBroker({directory,approval,store,clock:()=>millis});
    return {store,broker,intents:new TransferIntents({store,directory,approval,broker,
      allowedPairs:[{sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L'},
        ...(multi?[{sourceDeviceId:'DESKTOP-EEMFO3L',targetDeviceId:'DESKTOP-1QGT8D6'},
          {sourceDeviceId:'DESKTOP-S0UV4D1',targetDeviceId:'DESKTOP-EEMFO3L'}]:[])],clock:()=>millis})};
  };
  t.after(()=>{store?.close();rmSync(dir,{recursive:true,force:true});});
  return {open,close:()=>{store?.close();store=null;},actors,tokens,directory,advance:n=>{millis+=n*1000;},file};
}

test('one exact 1Q to EEM request needs manifest and owner approval, then survives restart',t=>{
  const f=fixture(t);let {store,broker,intents}=f.open();const bytes=Buffer.from('approved synthetic transfer');
  const input={actor:f.actors.owner,sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',
    sourcePath:'reviews/result.txt',clientRef:'a'.repeat(32),requestKey:'approved-synthetic-001'};
  const requested=intents.request(input);
  assert.equal(requested.state,'INSPECTING');
  assert.equal(requested.source_agent_online,false);
  assert.deepEqual(intents.next(f.actors.source),{kind:'inspect',request_id:requested.request_id,source_path:'reviews/result.txt'});
  assert.equal(intents.status({actor:f.actors.owner,id:requested.request_id,clientRef:'a'.repeat(32)}).source_agent_online,true);
  assert.deepEqual(intents.next(f.actors.target),{kind:'idle'});
  assert.throws(()=>intents.manifest({actor:f.actors.target,id:requested.request_id,name:'result.txt',sizeBytes:bytes.length,sha256:sha(bytes)}),/ACCESS_DENIED/);
  assert.equal(intents.manifest({actor:f.actors.source,id:requested.request_id,name:'result.txt',sizeBytes:bytes.length,sha256:sha(bytes)}).state,'AWAITING_APPROVAL');
  assert.deepEqual(intents.next(f.actors.source),{kind:'idle'});
  assert.throws(()=>intents.status({actor:f.actors.owner,id:requested.request_id,clientRef:'b'.repeat(32)}),/TRANSFER_REQUEST_NOT_FOUND/);
  assert.throws(()=>intents.preview(f.actors.other,requested.request_id),/TRANSFER_REQUEST_NOT_FOUND/);
  const approved=intents.approve(f.actors.owner,requested.request_id);
  assert.equal(approved.state,'TRANSFERRING');
  assert.equal(intents.next(f.actors.source).kind,'upload');
  const transferId=approved.transfer_id;
  assert.equal(broker.upload({actor:f.actors.source,transferId,index:0,base64:bytes.toString('base64'),chunkSha256:sha(bytes)}).state,'STORED');
  assert.equal(broker.finalize(f.actors.source,transferId).state,'READY');
  assert.equal(intents.next(f.actors.target).kind,'download');
  f.close();({store,broker,intents}=f.open());
  assert.equal(intents.status({actor:f.actors.owner,id:requested.request_id,clientRef:'a'.repeat(32)}).transfer_state,'READY');
  assert.equal(intents.next(f.actors.target).transfer_id,transferId);
  assert.equal(Buffer.from(broker.download({actor:f.actors.target,transferId,index:0}).base64,'base64').toString(),bytes.toString());
  broker.acknowledge({actor:f.actors.target,transferId,receivedSha256:sha(bytes)});
  assert.equal(intents.status({actor:f.actors.owner,id:requested.request_id,clientRef:'a'.repeat(32)}).state,'DELIVERED');
  assert.deepEqual(intents.next(f.actors.target),{kind:'idle'});
});

test('MCP request and agent manifest are scoped to the OAuth connection; raw broker creation is closed',async t=>{
  const f=fixture(t),{broker,intents}=f.open();
  const handler=createTransferHandler({directory:f.directory,intents,publicOrigin:'https://transfer.example.test'});
  const artifact=createStagingArtifactHandler({directory:f.directory,broker,intentOnly:true});
  const ref='a'.repeat(32),otherRef='b'.repeat(32);
  const req=(token,method,path,payload,clientRef=ref)=>new Request('https://transfer.example.test'+path,
    {method,headers:{authorization:'Bearer '+token,'content-type':'application/json','x-rian-client-ref':clientRef},
      ...(payload?{body:JSON.stringify(payload)}:{})});
  const mcp=async(token,name,args,clientRef=ref)=>{
    const result=await handler(req(token,'POST','/v2/mcp',{jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}},clientRef));
    return (await result.json()).result;
  };
  const created=await mcp(f.tokens.owner,'rian_v2_request_transfer',{
    source_device:'DESKTOP-1QGT8D6',target_device:'DESKTOP-EEMFO3L',source_path:'safe.txt',request_key:'unique-request-key-001'});
  assert.equal(created.isError,undefined);
  const summary=JSON.parse(created.content[0].text);
  assert.equal(summary.state,'INSPECTING');
  assert.equal((await (await handler(req(f.tokens.source,'GET','/v2/transfer-requests/next'))).json()).source_path,'safe.txt');
  const denied=await mcp(f.tokens.owner,'rian_v2_transfer_status',{request_id:summary.request_id},otherRef);
  assert.equal(denied.isError,true);
  const bytes=Buffer.from('synthetic');
  const result=await handler(req(f.tokens.source,'POST','/v2/transfer-requests/'+summary.request_id+'/manifest',
    {name:'safe.txt',size_bytes:bytes.length,sha256:sha(bytes)}));
  assert.equal((await result.json()).state,'AWAITING_APPROVAL');
  assert.equal((await (await handler(req(f.tokens.source,'GET','/v2/transfer-requests/next'))).json()).kind,'idle');
  assert.equal((await artifact(req(f.tokens.owner,'POST','/v2/transfers',{}))).status,403);
  assert.equal((await mcp(f.tokens.owner,'rian_v2_cancel_transfer',{request_id:summary.request_id},otherRef)).isError,true);
  assert.equal(JSON.parse((await mcp(f.tokens.owner,'rian_v2_transfer_status',{request_id:summary.request_id})).content[0].text).state,'AWAITING_APPROVAL');
});

test('paths, direction, changed manifests and cancellation fail closed',t=>{
  const f=fixture(t),{intents}=f.open();
  for(const path of ['../secret','a/../b','a\\b','C:/secret','/absolute','NUL.txt','x//y','x/.','x/',
    '.ssh/id_rsa','AppData/Local/token.txt','project/.env','private.pfx'])
    assert.throws(()=>safeTransferPath(path),/INVALID_SOURCE_PATH/);
  const input={actor:f.actors.owner,sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',
    sourcePath:'safe.bin',clientRef:'a'.repeat(32),requestKey:'safe-request-key-001'};
  assert.throws(()=>intents.request({...input,sourceDeviceId:'DESKTOP-EEMFO3L',targetDeviceId:'DESKTOP-1QGT8D6'}),/TRANSFER_PAIR_NOT_ALLOWED/);
  const requested=intents.request(input);
  assert.equal(intents.request(input).request_id,requested.request_id);
  assert.throws(()=>intents.request({...input,sourcePath:'other.bin'}),/IDEMPOTENCY_CONFLICT/);
  intents.manifest({actor:f.actors.source,id:requested.request_id,name:'safe.bin',sizeBytes:3,sha256:sha('abc')});
  assert.throws(()=>intents.manifest({actor:f.actors.source,id:requested.request_id,name:'safe.bin',sizeBytes:3,sha256:sha('def')}),/MANIFEST_CONFLICT/);
  assert.equal(intents.cancel(f.actors.owner,requested.request_id).state,'CANCELLED');
  assert.throws(()=>intents.approve(f.actors.owner,requested.request_id),/TRANSFER_APPROVAL_EXPIRED/);
  assert.deepEqual(intents.next(f.actors.source),{kind:'idle'});
});

test('unapproved request expiry blocks passkey approval and device polling',t=>{
  const f=fixture(t),{intents}=f.open();
  const request=intents.request({actor:f.actors.owner,sourceDeviceId:'DESKTOP-1QGT8D6',
    targetDeviceId:'DESKTOP-EEMFO3L',sourcePath:'synthetic.txt',clientRef:'a'.repeat(32),
    requestKey:'synthetic-expiry-001'});
  intents.manifest({actor:f.actors.source,id:request.request_id,name:'synthetic.txt',sizeBytes:3,sha256:sha('abc')});
  f.advance(86401);
  assert.equal(intents.status({actor:f.actors.owner,id:request.request_id,clientRef:'a'.repeat(32)}).state,'EXPIRED');
  assert.throws(()=>intents.approve(f.actors.owner,request.request_id),/TRANSFER_APPROVAL_EXPIRED/);
  assert.deepEqual(intents.next(f.actors.source),{kind:'idle'});
});

test('registered devices may both send and receive only on explicit directed routes',t=>{
  const f=fixture(t,{multi:true}),{intents,broker}=f.open();
  const a='DESKTOP-1QGT8D6',b='DESKTOP-EEMFO3L',c='DESKTOP-S0UV4D1';
  const input={actor:f.actors.owner,sourceDeviceId:b,targetDeviceId:a,sourcePath:'reverse.bin',clientRef:'a'.repeat(32),requestKey:'reverse-route-test-001'};
  const reverse=intents.request(input);
  const third=intents.request({...input,sourceDeviceId:c,targetDeviceId:b,sourcePath:'third.bin',requestKey:'third-device-test-001'});
  assert.throws(()=>intents.request({...input,sourceDeviceId:a,targetDeviceId:c,requestKey:'denied-route-test-001'}),/TRANSFER_PAIR_NOT_ALLOWED/);
  assert.throws(()=>intents.request({...input,sourceDeviceId:b,targetDeviceId:b,requestKey:'same-device-test-001'}),/TRANSFER_PAIR_NOT_ALLOWED/);
  assert.throws(()=>intents.request({...input,targetDeviceId:'OTHER',requestKey:'cross-tenant-test-001'}),/ACCESS_DENIED/);
  assert.throws(()=>intents.next(f.actors.target),/TRANSFER_ROLE_REQUIRED/);
  assert.deepEqual(intents.next(f.actors.target,'destination'),{kind:'idle'});
  // Receiving heartbeat must not mark this same host's sender worker online.
  assert.equal(intents.status({actor:f.actors.owner,id:reverse.request_id,clientRef:input.clientRef}).source_agent_online,false);
  assert.equal(intents.status({actor:f.actors.owner,id:third.request_id,clientRef:input.clientRef}).target_agent_online,true);
  assert.equal(intents.next(f.actors.target,'source').request_id,reverse.request_id);
  assert.equal(intents.next(f.actors.third,'source').request_id,third.request_id);
  assert.throws(()=>intents.next(f.actors.third,'destination'),/ACCESS_DENIED/);
  const bytes=Buffer.from('reverse direction synthetic');
  intents.manifest({actor:f.actors.target,id:reverse.request_id,name:'reverse.bin',sizeBytes:bytes.length,sha256:sha(bytes)});
  const approved=intents.approve(f.actors.owner,reverse.request_id);
  assert.equal(intents.next(f.actors.target,'source').kind,'upload');
  assert.deepEqual(intents.next(f.actors.target,'destination'),{kind:'idle'});
  assert.equal(broker.upload({actor:f.actors.target,transferId:approved.transfer_id,index:0,base64:bytes.toString('base64'),chunkSha256:sha(bytes)}).state,'STORED');
  assert.equal(broker.finalize(f.actors.target,approved.transfer_id).state,'READY');
  assert.equal(intents.next(f.actors.source,'destination').kind,'download');
  assert.deepEqual(intents.next(f.actors.source,'source'),{kind:'idle'});
});

test('batch preparation is atomic and idempotent; no upload or grant before inspected manifests',t=>{
  const f=fixture(t,{multi:true}),{store,intents}=f.open();
  const args={actor:f.actors.owner,sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',
    sourcePaths:['docs/one.txt','docs/two.bin'],clientRef:'a'.repeat(32),requestKey:'batch-preparation-test-001'};
  const a=intents.requestBatch(args);
  assert.equal(a.requests.length,2);
  assert(a.requests.every(r=>r.state==='INSPECTING'));
  assert.deepEqual(intents.requestBatch(args).requests.map(r=>r.request_id),a.requests.map(r=>r.request_id));
  assert.throws(()=>intents.requestBatch({...args,sourcePaths:['docs/one.txt','docs/three.bin']}),/IDEMPOTENCY_CONFLICT/);
  assert.throws(()=>intents.requestBatch({...args,sourcePaths:['docs/one.txt','docs/three.bin'],clientRef:'b'.repeat(32)}),/IDEMPOTENCY_CONFLICT/);
  assert.throws(()=>intents.requestBatch({...args,sourcePaths:['valid.txt','../invalid.txt'],requestKey:'batch-invalid-path-001'}),/INVALID_SOURCE_PATH/);
  assert.throws(()=>intents.requestBatch({...args,sourcePaths:['a/same.txt','b/SAME.txt'],requestKey:'batch-duplicate-name-01'}),/DUPLICATE_DESTINATION_NAME/);
  assert.throws(()=>intents.approve(f.actors.owner,a.requests[0].request_id),/TRANSFER_APPROVAL_EXPIRED/);
  assert.equal(store.db.prepare('SELECT COUNT(*) n FROM transfer_intents').get().n,2);
  assert.equal(store.db.prepare('SELECT COUNT(*) n FROM transfers').get().n,0);
  const routes=intents.routes(f.actors.owner,args.clientRef);
  assert.equal(routes.routes.length,3);
  assert.deepEqual(intents.routes(f.actors.other,args.clientRef).routes,[]);
  assert.throws(()=>intents.routes(f.actors.source,args.clientRef),/ACCESS_DENIED/);
  assert.throws(()=>intents.routes(f.actors.owner,null),/INVALID_TRANSFER_REQUEST/);
});
