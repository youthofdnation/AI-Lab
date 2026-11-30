/** Real loopback HTTP service plus two separate Python worker processes and a synthetic file. */
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {promisify} from 'node:util';
import {execFile} from 'node:child_process';
import {StagingSqlite} from './staging-sqlite.mjs';
import {createStagingService,stagingConfigFromEnv} from './staging-server.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';

const execute=promisify(execFile),sha=x=>createHash('sha256').update(x).digest('hex');
test('two enrolled PCs transfer approved synthetic files in both directions over real HTTP',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'rian-transfer-process-'));
  const sourceRoot=join(dir,'source'),inbox=join(dir,'inbox');
  for(const p of [sourceRoot,inbox])mkdirSync(p);
  const bytes=randomBytes(131123),name='synthetic-result.bin';writeFileSync(join(sourceRoot,name),bytes);
  const tokens=Object.fromEntries(['owner','source','target','other'].map(x=>[x,randomBytes(40).toString('base64url')]));
  const principals=[{id:'owner',tenantId:'A',kind:'owner',tokenSha256:sha(tokens.owner)},
    {id:'source',tenantId:'A',kind:'agent',deviceId:'DESKTOP-1QGT8D6',tokenSha256:sha(tokens.source)},
    {id:'target',tenantId:'A',kind:'agent',deviceId:'DESKTOP-EEMFO3L',tokenSha256:sha(tokens.target)},
    {id:'other',tenantId:'B',kind:'owner',tokenSha256:sha(tokens.other)}];
  const devices=[{id:'DESKTOP-1QGT8D6',tenantId:'A'},{id:'DESKTOP-EEMFO3L',tenantId:'A'},{id:'OTHER',tenantId:'B'}];
  const approvers=[{tenantId:'A',ownerId:'owner',...hashApprovalPassword('synthetic-owner-password-long')},
    {tenantId:'B',ownerId:'other',...hashApprovalPassword('different-synthetic-password-long')}];
  const envConfig={RIAN_STAGE_API_ENABLED:'1',RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_TRANSFER_ENABLED:'1',
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify(principals),RIAN_STAGE_DEVICES_JSON:JSON.stringify(devices),
    RIAN_STAGE_APPROVERS_JSON:JSON.stringify(approvers),RIAN_STAGE_PUBLIC_URL:'http://127.0.0.1:3000',
    RIAN_STAGE_FORM_SECRET:randomBytes(48).toString('hex'),RIAN_STAGE_APPROVAL_SECRET:randomBytes(48).toString('hex'),
    RIAN_STAGE_TRANSFER_PAIRS_JSON:JSON.stringify([{sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L'},
      {sourceDeviceId:'DESKTOP-EEMFO3L',targetDeviceId:'DESKTOP-1QGT8D6'}])};
  const config=stagingConfigFromEnv(envConfig);
  assert.equal(config.transferPairs.length,2);
  assert.equal(config.transferMaxBytes,8*1024*1024);
  assert.equal(stagingConfigFromEnv({...envConfig,RIAN_STAGE_TRANSFER_LARGE_FILES:'1'}).transferMaxBytes,64*1024*1024);
  assert.throws(()=>stagingConfigFromEnv({...envConfig,RIAN_STAGE_TRANSFER_LARGE_FILES:'1',RIAN_STAGE_TRANSFER_ENABLED:'0'}),/LARGE_FILES_REQUIRE_TRANSFER_MODE/);
  assert.throws(()=>stagingConfigFromEnv({...envConfig,RIAN_STAGE_TRANSFER_LARGE_FILES:'yes'}),/INVALID_TRANSFER_SIZE_CONFIG/);

  for(const bad of [
    [{sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'OTHER'}],
    [{sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-1QGT8D6'}],
    [{sourceDeviceId:'UNKNOWN',targetDeviceId:'DESKTOP-EEMFO3L'}],
    [config.transferPairs[0],config.transferPairs[0]]
  ])assert.throws(()=>stagingConfigFromEnv({...envConfig,RIAN_STAGE_TRANSFER_PAIRS_JSON:JSON.stringify(bad)}),/INVALID_TRANSFER_PAIR_CONFIG/);
  const store=new StagingSqlite({filename:join(dir,'stage.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  const service=createStagingService({store,config});
  await new Promise(resolve=>service.server.listen(0,'127.0.0.1',resolve));
  t.after(async()=>{await new Promise(resolve=>service.server.close(resolve));store.close();rmSync(dir,{recursive:true,force:true});});
  const endpoint='http://127.0.0.1:'+service.server.address().port,ref='a'.repeat(32);
  const rpc=async(name,args,token=tokens.owner,clientRef=ref)=>{
    const response=await fetch(endpoint+'/v2/mcp',{method:'POST',headers:{authorization:'Bearer '+token,
      'content-type':'application/json','x-rian-client-ref':clientRef},body:JSON.stringify({jsonrpc:'2.0',id:1,
      method:'tools/call',params:{name,arguments:args}})});
    assert.equal(response.status,200);
    const result=(await response.json()).result;
    assert.equal(result.isError,undefined,result.content?.[0]?.text);
    return JSON.parse(result.content[0].text);
  };
  const worker=async(role,{token=tokens[role],workerRole=role==='source'?'source':'destination',workerRoot=role==='source'?sourceRoot:inbox}={})=>{
    const script='import importlib.util, os, json; s=importlib.util.spec_from_file_location("agent", os.environ["RIAN_AGENT_FILE"]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); c=a.Client(os.environ["RIAN_ARTIFACT_RELAY_URL"],os.environ["RIAN_ARTIFACT_DEVICE_TOKEN"],allow_test_loopback=True); print(json.dumps(a.run_once(c,os.environ["RIAN_ROLE"],os.environ["RIAN_ROOT"])))';
    const env={...process.env,RIAN_AGENT_FILE:join(import.meta.dirname,'tenant-artifact-agent.py'),
      RIAN_ARTIFACT_RELAY_URL:endpoint,RIAN_ARTIFACT_DEVICE_TOKEN:token,
      RIAN_ROLE:workerRole,RIAN_ROOT:workerRoot};
    const {stdout}=await execute('python',['-c',script],{env,timeout:30000});
    return JSON.parse(stdout.trim());
  };
  const routes=await rpc('rian_v2_transfer_routes',{});
  assert.equal(routes.routes.length,2);
  assert.equal(routes.max_file_bytes,8*1024*1024);
  const batch=await rpc('rian_v2_request_transfer_batch',{source_device:'DESKTOP-1QGT8D6',target_device:'DESKTOP-EEMFO3L',
    source_paths:['one.txt','two.txt'],request_key:'synthetic-mcp-batch-001'});
  assert.equal(batch.requests.length,2);
  assert(batch.requests.every(r=>r.state==='INSPECTING'));
  for(const r of batch.requests)assert.equal((await rpc('rian_v2_cancel_transfer',{request_id:r.request_id})).state,'CANCELLED');
  const created=await rpc('rian_v2_request_transfer',{source_device:'DESKTOP-1QGT8D6',target_device:'DESKTOP-EEMFO3L',
    source_path:name,request_key:'synthetic-process-file-001'});
  assert.equal(created.state,'INSPECTING');
  assert.equal((await worker('source')).state,'AWAITING_APPROVAL');
  const before=await rpc('rian_v2_transfer_status',{request_id:created.request_id});
  assert.equal(before.sha256,sha(bytes));
  assert.equal(before.size_bytes,bytes.length);
  const owner=service.transferDirectory.authenticate('Bearer '+tokens.owner);
  service.transferIntents.approve(owner,created.request_id); // Passkey proof is independently tested in transfer-owner-center.test.mjs.
  assert.equal((await worker('source')).state,'READY');
  assert.equal((await worker('target')).state,'DELIVERED');
  assert.deepEqual(readFileSync(join(inbox,name)),bytes);
  assert.equal((await rpc('rian_v2_transfer_status',{request_id:created.request_id})).state,'DELIVERED');
  // Distinct source/inbox directories on each host. The same device token
  // identifies the PC; its explicitly installed worker role selects tasks.
  const reverseRoot=join(dir,'eem-source'),reverseInbox=join(dir,'1q-inbox');
  mkdirSync(reverseRoot);mkdirSync(reverseInbox);
  const reverseBytes=randomBytes(90031),reverseName='reverse-synthetic.bin';
  writeFileSync(join(reverseRoot,reverseName),reverseBytes);
  const rev=await rpc('rian_v2_request_transfer',{source_device:'DESKTOP-EEMFO3L',target_device:'DESKTOP-1QGT8D6',
    source_path:reverseName,request_key:'synthetic-reverse-file-001'});
  const send={token:tokens.target,workerRole:'source',workerRoot:reverseRoot};
  const receive={token:tokens.source,workerRole:'destination',workerRoot:reverseInbox};
  assert.equal((await worker('target',send)).state,'AWAITING_APPROVAL');
  service.transferIntents.approve(owner,rev.request_id);
  assert.equal((await worker('target',send)).state,'READY');
  assert.equal((await worker('source',receive)).state,'DELIVERED');
  assert.deepEqual(readFileSync(join(reverseInbox,reverseName)),reverseBytes);
  assert.deepEqual(readFileSync(join(reverseRoot,reverseName)),reverseBytes,'source preserved');
  assert.equal((await rpc('rian_v2_transfer_status',{request_id:rev.request_id})).state,'DELIVERED');
  const cross=await fetch(endpoint+'/v2/transfer-requests/next',{headers:{authorization:'Bearer '+tokens.other}});
  assert.equal(cross.status,404);
});
