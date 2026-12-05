import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingSqlite} from './staging-sqlite.mjs';
import {createStagingService,stagingConfigFromEnv} from './staging-server.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {CommanderModelClient} from './model-registry-client.mjs';
import {DirectTransferControl} from './direct-transfer-control.mjs';
import {ModelRegistry} from './model-registry.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const token=()=>randomBytes(40).toString('base64url');
const files=v=>['same.bin','delta.bin'].map((path,i)=>{
  const data=i?'synthetic '+v:'synthetic repeated shard';
  return {path,sha256:sha(data),size_bytes:Buffer.byteLength(data)};
});
function release(version){
  return {model_id:'model',name:'Synthetic checkpoint',version,kind:'CHECKPOINT',format:'fixture',precision:'bytes',
    source:'synthetic training fixture',license:'fixture only',ownership:'RIAN',rights_ref:'synthetic-owner-release',
    folder:version,files:files(version),central_device:'central',allowed_routes:[['compute','central'],['central','compute']],
    gpu:'fixture',min_vram_bytes:0,code_revision:'fixture-revision',dataset_ref:'generated'};
}

test('SALPION API and Commander transfer two checkpoint versions and an execution copy over loopback mTLS',{timeout:120000},async t=>{
  const python=spawn(process.env.PYTHON??'python',['-u','model-registry-peer.test.py'],{stdio:['pipe','pipe','inherit']});
  const lines=createInterface({input:python.stdout})[Symbol.asyncIterator]();
  const read=async()=>{const {value,done}=await lines.next();assert.ok(!done,'synthetic peer exited early');return JSON.parse(value);};
  const write=x=>python.stdin.write(JSON.stringify(x)+'\n');
  const gone=new Promise(resolve=>python.once('close',resolve));
  t.after(async()=>{if(python.exitCode===null)python.stdin.end('{"op":"stop"}\n');await gone;});
  const seed=await read(),tokens=Object.fromEntries(['owner','other','compute','central','client','second','native'].map(id=>[id,token()]));
  const pairs=[{sourceDeviceId:'compute',targetDeviceId:'central'},{sourceDeviceId:'central',targetDeviceId:'compute'}];
  const principals=['owner','other','compute','central'].map((id,i)=>({id,tenantId:id==='other'?'B':'A',kind:i<2?'owner':'agent',
    ...(i<2?{}:{deviceId:id}),tokenSha256:sha(tokens[id])}));
  const project={tenant:'A',owner:'owner',client_ref:'a'.repeat(32),project:'demo',token_sha256:sha(tokens.client),
    locations:['compute','central'].map(device=>({device,root:device,role:device==='compute'?'COMPUTE':'CENTRAL',volume_id:device+'-vol'})),
    releases:[release('v1'),release('v2'),{...release('v3'),ownership:'COMPANY'}]};
  const devices=['compute','central'].map(id=>({id,tenantId:'A'}));
  if(seed.native){
    project.locations.push(seed.native);
    devices.push({id:seed.native.device,tenantId:'A'});
    principals.push({id:'native',tenantId:'A',kind:'agent',deviceId:seed.native.device,tokenSha256:sha(tokens.native)});
  }
  const other={...project,client_ref:'b'.repeat(32),project:'other',token_sha256:sha(tokens.second),releases:[]};
  const env={RIAN_STAGE_API_ENABLED:'1',RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_TRANSFER_ENABLED:'1',RIAN_STAGE_DIRECT_ENABLED:'1',
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify(principals),RIAN_STAGE_DEVICES_JSON:JSON.stringify(devices),
    RIAN_STAGE_TRANSFER_PAIRS_JSON:JSON.stringify(pairs),RIAN_STAGE_DIRECT_SECRET_HEX:seed.secret,
    RIAN_STAGE_DIRECT_ROUTES_JSON:JSON.stringify(pairs.map(p=>({...p,sourceRootId:p.sourceDeviceId,targetRootId:p.targetDeviceId,
      sourceCertSha256:seed.cert,targetEndpoint:'https://100.64.0.1:18443'}))),RIAN_STAGE_PUBLIC_URL:'https://stage.example.test',
    RIAN_STAGE_FORM_SECRET:token(),RIAN_STAGE_APPROVAL_SECRET:token(),RIAN_STAGE_APPROVERS_JSON:JSON.stringify(['owner','other'].map((ownerId,i)=>({
      ownerId,tenantId:i?'B':'A',...hashApprovalPassword(token())}))),RIAN_STAGE_MODEL_REGISTRY_JSON:JSON.stringify([project,other])};
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_DIRECT_ENABLED:'0'}),/REGISTRY_REQUIRES_DIRECT/);
  assert.throws(()=>stagingConfigFromEnv({...env,RIAN_STAGE_MODEL_REGISTRY_JSON:JSON.stringify([{...project,token_sha256:sha(tokens.owner)}])}),/INVALID_MODEL_REGISTRY/);
  const dir=mkdtempSync(join(tmpdir(),'rian-model-test-'));
  const store=new StagingSqlite({filename:join(dir,'registry.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const service=createStagingService({store,config:stagingConfigFromEnv(env)}),direct=service.directTransferControl;
  await new Promise(r=>service.server.listen(0,'127.0.0.1',r));
  t.after(async()=>{await new Promise(r=>service.server.close(r));store.close();rmSync(dir,{recursive:true,force:true});});
  const url='http://127.0.0.1:'+service.server.address().port,endpoint=url+'/v2/registry/mcp';
  const client=(key,scope='demo')=>new CommanderModelClient({endpoint,token:tokens[key],project:scope,allowLoopbackTest:true});
  const salpion=client('client'),second=client('second','other'),owner=service.transferDirectory.authenticate('Bearer '+tokens.owner);
  write({url,compute:tokens.compute,central:tokens.central,native:tokens.native});
  const peer=async(op,source,version)=>{write({op,source,version});return read();};
  const rpc=(path,key,body)=>fetch(url+path,{method:'POST',headers:{authorization:'Bearer '+tokens[key],'content-type':'application/json'},
    body:JSON.stringify(body)});
  assert.ok(!(await rpc('/v2/mcp','client',{method:'tools/list'})).ok);
  assert.equal((await rpc('/v2/registry/mcp','owner',{method:'tools/list'})).status,403);
  await assert.rejects(client('client','other').models());
  assert.equal((await second.models()).models.length,0);
  assert.equal((await salpion.devices()).devices[0].fresh,false);
  assert.equal((await peer('observe','compute','v1')).verified,2);
  assert.equal((await salpion.devices()).devices[0].resources.mounted,true);
  const query=(version)=>salpion.models({model_id:'model',version}).then(r=>r.models[0]);
  assert.equal((await query('v1')).copies[0].verification,'SHA256_MATCH');
  if(seed.native){
    assert.equal((await peer('native')).file_count,2);
    const device=(await salpion.devices()).devices.find(d=>d.device===seed.native.device);
    const copy=(await query('v1')).copies.find(c=>c.device===seed.native.device);
    assert.equal(device.resources.mounted,true);assert.equal(copy.verification,'SHA256_MATCH');
    t.diagnostic('NATIVE_OBSERVATION '+JSON.stringify({device,copy,synthetic_files:files('v1')}));
  }
  const input=(version,source,target,key)=>({version,source,target,model_id:'model',request_key:key});
  await assert.rejects(salpion.sync(input('v3','compute','central','denied-company-model')));
  for(const [version,source,target,key,chunks] of [
    ['v1','compute','central','checkpoint-first-001',2],['v2','compute','central','checkpoint-delta-002',1],
    ['v2','compute','central','checkpoint-repeat-03',0],['v2','central','compute','execution-cache-0004',0]]){
    const args=input(version,source,target,key);
    const {request_id:id}=await salpion.sync(args);
    assert.equal((await salpion.sync(args)).request_id,id);
    await assert.rejects(second.status(id));
    await assert.rejects(second.cancel(id));
    assert.equal((await peer('drain',source,version)).body_bytes,0);
    assert.equal((await salpion.status(id)).state,'AWAITING_APPROVAL');
    const scope=direct.preview(owner,id).model_scope;
    assert.equal(scope.destination,'demo/model/'+version+'/'+version);assert.equal(scope.target_volume,target+'-vol');
    direct.approve(owner,id);  // test owner decision; production uses the existing passkey ceremony
    const receipt=await peer('drain',source,version);
    assert.equal(receipt.chunks,chunks);
    t.diagnostic('SYNTHETIC_TRANSFER '+JSON.stringify({version,source,target,chunks:receipt.chunks,bytes:receipt.body_bytes,hashes:receipt.verified}));
    assert.deepEqual(receipt.verified,Object.fromEntries(files(version).map(f=>[f.path,f.sha256])));
    assert.equal((await salpion.status(id)).state,'DELIVERED');
    const record=await query(version);
    assert.equal(record.transfer_state,'DELIVERED');
    assert.ok(record.copies.filter(c=>['central','compute'].includes(c.device)).every(c=>c.verification==='SHA256_MATCH'&&c.execution==='UNKNOWN'));
  }
  const pending=await salpion.sync(input('v1','central','compute','checkpoint-cancel-05'));
  assert.equal((await salpion.cancel(pending.request_id)).state,'CANCELLED');
  const mismatch=await salpion.sync(input('v1','central','compute','checkpoint-mismatch-06'));
  const task=direct.next(service.transferDirectory.authenticate('Bearer '+tokens.central));
  const malicious=[{path:task.source_path,type:'directory',size:0,sha256:sha('')},...files('v1').map(f=>({type:'file',
    path:task.source_path+'/'+f.path,sha256:sha('changed'),size:f.size_bytes}))];
  assert.throws(()=>direct.projectManifest({actor:service.transferDirectory.authenticate('Bearer '+tokens.central),id:mismatch.request_id,entries:malicious}),/MODEL_MANIFEST_MISMATCH/);
  await salpion.cancel(mismatch.request_id);
  assert.throws(()=>new ModelRegistry({store,directory:service.transferDirectory,projects:[{...project,releases:[{...release('v1'),
    files:[{path:'same.bin',sha256:sha('changed'),size_bytes:7}]}]}]}),/INVALID_MODEL_REGISTRY/);
  const revive=await salpion.sync(input('v1','central','compute','registry-policy-test-07'));
  await peer('drain','central','v1');
  direct.approve(owner,revive.request_id);
  const agent=id=>service.transferDirectory.authenticate('Bearer '+tokens[id]);
  const sending=direct.next(agent('central'));
  assert.equal(direct.active({actor:agent('compute'),id:sending.request_id}).active,true);
  const reopen=projects=>new DirectTransferControl({store,directory:service.transferDirectory,secret:Buffer.from(seed.secret,'hex'),
    routes:JSON.parse(env.RIAN_STAGE_DIRECT_ROUTES_JSON),registry:projects?new ModelRegistry({store,directory:service.transferDirectory,projects}):null});
  for(const reopened of [reopen(null),reopen([{...project,releases:project.releases.map(r=>({...r,rights_ref:null}))}]),
                        reopen([{...project,releases:project.releases.map(r=>({...r,rights_ref:'different-authorization'}))}]),
                        reopen([{...project,locations:project.locations.map(n=>n.device==='compute'?{...n,volume_id:'replacement'}:n)}])]){
    assert.equal(reopened.active({actor:agent('compute'),id:sending.request_id}).active,false);
    assert.equal(reopened.next(agent('central')).kind,'idle');
  }
  assert.equal(reopen([project]).active({actor:agent('compute'),id:sending.request_id}).active,true);
  await salpion.cancel(revive.request_id);
  const unmounted={project:'demo',root:'central',volume_id:'central-vol',resources:{gpu:null,vram_bytes:null,free_bytes:null,
    total_bytes:null,mounted:false,worker:'UNKNOWN'},models:[]};
  assert.ok(!(await rpc('/v2/direct-requests/registry/observe','compute',unmounted)).ok);
  assert.ok((await rpc('/v2/direct-requests/registry/observe','central',unmounted)).ok);
  assert.equal((await query('v1')).copies[1].verification,'VOLUME_UNAVAILABLE');
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM transfers').get().n,0);
  store.db.prepare('DELETE FROM direct_transfer_intents WHERE id=?').run(revive.request_id);  // simulate normal history retention
  assert.deepEqual(await salpion.status(revive.request_id),{request_id:revive.request_id,state:'CANCELLED',archived:true});
  assert.equal((await query('v1')).transfer_state,'CANCELLED');
});
