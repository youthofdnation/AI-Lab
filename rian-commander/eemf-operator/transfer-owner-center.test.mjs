import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {encodeCBOR} from '@levischuck/tiny-cbor';
import {TenantDirectory,OwnerTransferApproval} from './tenant-artifact-core.mjs';
import {DurableTenantArtifactBroker} from './durable-tenant-artifacts.mjs';
import {TransferIntents} from './transfer-intents.mjs';
import {DirectTransferControl,combinedTransferIntents} from './direct-transfer-control.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds} from './long-job-kinds.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {createOwnerCenter} from './owner-center.mjs';

const origin='https://transfer.example.test',sha=x=>createHash('sha256').update(x).digest('hex');
const b64=x=>Buffer.from(x).toString('base64url');
function passkey(){
  const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const jwk=publicKey.export({format:'jwk'}),id=randomBytes(32),rpHash=createHash('sha256').update('transfer.example.test').digest();
  const cose=Buffer.from(encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]])));
  const data=(type,challenge)=>Buffer.from(JSON.stringify({type,challenge,origin,crossOrigin:false}));
  return {
    registration(challenge){const len=Buffer.alloc(2);len.writeUInt16BE(id.length);
      const auth=Buffer.concat([rpHash,Buffer.from([0x45]),Buffer.alloc(4),Buffer.alloc(16),len,id,cose]);
      const att=encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',new Uint8Array(auth)]]));
      return {id:b64(id),rawId:b64(id),type:'public-key',authenticatorAttachment:'platform',response:{clientDataJSON:b64(data('webauthn.create',challenge)),attestationObject:b64(att),transports:['internal']},clientExtensionResults:{}};
    },
    assertion(challenge,counter=1){const count=Buffer.alloc(4);count.writeUInt32BE(counter);
      const auth=Buffer.concat([rpHash,Buffer.from([0x05]),count]),client=data('webauthn.get',challenge);
      const signature=sign('sha256',Buffer.concat([auth,createHash('sha256').update(client).digest()]),privateKey);
      return {id:b64(id),rawId:b64(id),type:'public-key',response:{authenticatorData:b64(auth),clientDataJSON:b64(client),signature:b64(signature),userHandle:null},clientExtensionResults:{}};
    }
  };
}

test('an exact inspected transfer needs one real WebAuthn assertion and cannot replay',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'rian-transfer-center-'));
  const store=new StagingSqlite({filename:join(dir,'stage.db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  t.after(()=>{store.close();rmSync(dir,{recursive:true,force:true});});
  const tokens=Object.fromEntries(['owner','source','target','other'].map(k=>[k,randomBytes(40).toString('base64url')]));
  const principals=[{id:'owner',tenantId:'A',kind:'owner',tokenSha256:sha(tokens.owner)},
    {id:'source',tenantId:'A',kind:'agent',deviceId:'DESKTOP-1QGT8D6',tokenSha256:sha(tokens.source)},
    {id:'target',tenantId:'A',kind:'agent',deviceId:'DESKTOP-EEMFO3L',tokenSha256:sha(tokens.target)},
    {id:'other',tenantId:'B',kind:'owner',tokenSha256:sha(tokens.other)}];
  const devices=[{id:'DESKTOP-1QGT8D6',tenantId:'A'},{id:'DESKTOP-EEMFO3L',tenantId:'A'},{id:'OTHER',tenantId:'B'}];
  const directory=new TenantDirectory({principals,devices}),approval=new OwnerTransferApproval(randomBytes(64).toString('hex'));
  const broker=new DurableTenantArtifactBroker({directory,approval,store});
  const intents=new TransferIntents({store,directory,approval,broker,allowedPairs:[{sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L'}]});
  const direct=new DirectTransferControl({store,directory,secret:randomBytes(32),routes:[{
    sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',sourceRootId:'research',
    targetRootId:'external-1',sourceCertSha256:'a'.repeat(64),targetEndpoint:'https://100.112.91.106:38443'}]});
  const queue=new LongJobQueue({directory,store,kinds:new LongJobKinds({})});
  const password='synthetic-transfer-owner-password',approvers=[{tenantId:'A',ownerId:'owner',...hashApprovalPassword(password)},
    {tenantId:'B',ownerId:'other',...hashApprovalPassword('different-synthetic-owner-password')}];
  const center=createOwnerCenter({store,queue,directory,approvers,publicOrigin:origin,
    formSecret:randomBytes(48).toString('hex'),transferIntents:combinedTransferIntents(intents,direct)});
  const owner=directory.authenticate('Bearer '+tokens.owner),source=directory.authenticate('Bearer '+tokens.source);
  const bytes=Buffer.from('synthetic file for exact passkey approval');
  const request=intents.request({actor:owner,sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',
    sourcePath:'safe/result.txt',clientRef:'a'.repeat(32),requestKey:'synthetic-center-request-001'});
  intents.manifest({actor:source,id:request.request_id,name:'result.txt',sizeBytes:bytes.length,sha256:sha(bytes)});
  const post=(path,value,cookie='')=>center(new Request(origin+path,{method:'POST',headers:{origin,
    'content-type':'application/json',...(cookie?{cookie}:{})},body:JSON.stringify(value)}));
  const login=await center(new Request(origin+'/v2/permissions/login',{method:'POST',headers:{origin,
    'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({password})}));
  assert.equal(login.status,303);const cookie=login.headers.get('set-cookie').split(';')[0];
  const state=await (await center(new Request(origin+'/v2/permissions/api/state',{headers:{cookie}}))).json();
  assert.equal(state.transfers[0].source_path,'safe/result.txt');
  assert.equal(state.transfers[0].sha256,sha(bytes));
  const denied=await post('/v2/permissions/api/approve/options',{transfer_id:request.request_id},cookie);
  assert.equal(denied.status,400,'owner login alone cannot approve a transfer');
  const key=passkey(),registration=await (await post('/v2/permissions/api/register/options',{},cookie)).json();
  assert.equal((await post('/v2/permissions/api/register/verify',{challenge_id:registration.challenge_id,
    response:key.registration(registration.optionsJSON.challenge)},cookie)).status,200);
  const options=await (await post('/v2/permissions/api/approve/options',{transfer_id:request.request_id},cookie)).json();
  assert.equal(intents.preview(owner,request.request_id).state,'AWAITING_APPROVAL');
  const approved=await post('/v2/permissions/api/approve/verify',{challenge_id:options.challenge_id,
    kind:'approve_transfer',response:key.assertion(options.optionsJSON.challenge)},cookie);
  assert.equal(approved.status,200,await approved.clone().text());
  assert.equal((await approved.json()).state,'TRANSFERRING');
  assert.equal(intents.next(source).kind,'upload');
  assert.equal((await post('/v2/permissions/api/approve/verify',{challenge_id:options.challenge_id,
    kind:'approve_transfer',response:key.assertion(options.optionsJSON.challenge,2)},cookie)).status,409);
  const batchInput={actor:owner,sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',clientRef:'a'.repeat(32),
    sourcePaths:['safe/alpha.txt','safe/beta.txt'],requestKey:'synthetic-center-batch-001'};
  const batch=intents.requestBatch(batchInput).requests;
  for(const r of batch)intents.manifest({actor:source,id:r.request_id,name:r.name,sizeBytes:bytes.length,sha256:sha(bytes)});
  const ids=batch.map(r=>r.request_id);
  const foreign=intents.request({...batchInput,sourcePath:'safe/foreign.txt',clientRef:'b'.repeat(32),requestKey:'synthetic-foreign-client-001'});
  intents.manifest({actor:source,id:foreign.request_id,name:foreign.name,sizeBytes:bytes.length,sha256:sha(bytes)});
  assert.equal((await post('/v2/permissions/api/approve/options',{transfer_ids:[ids[0],foreign.request_id]},cookie)).status,400);
  const batchOptions=await (await post('/v2/permissions/api/approve/options',{transfer_ids:ids},cookie)).json();
  assert(batchOptions.challenge_id);
  const result=await post('/v2/permissions/api/approve/verify',{challenge_id:batchOptions.challenge_id,
    kind:'approve_transfer_batch',response:key.assertion(batchOptions.optionsJSON.challenge,2)},cookie);
  assert.equal(result.status,200,await result.clone().text());
  const accepted=await result.json();
  assert.equal(accepted.state,'TRANSFERRING');
  assert.equal(accepted.admitted.length,2);assert.equal(accepted.blocked.length,0);
  assert.equal(intents.preview(owner,foreign.request_id).state,'AWAITING_APPROVAL');
  assert.equal((await post('/v2/permissions/api/approve/verify',{challenge_id:batchOptions.challenge_id,
    kind:'approve_transfer_batch',response:key.assertion(batchOptions.optionsJSON.challenge,3)},cookie)).status,409);
  const changed=intents.requestBatch({...batchInput,sourcePaths:['safe/gamma.txt','safe/delta.txt'],requestKey:'synthetic-changed-batch-001'}).requests;
  for(const r of changed)intents.manifest({actor:source,id:r.request_id,name:r.name,sizeBytes:bytes.length,sha256:sha(bytes)});
  const changedOptions=await (await post('/v2/permissions/api/approve/options',{transfer_ids:changed.map(r=>r.request_id)},cookie)).json();
  intents.cancel(owner,changed[0].request_id);
  const changedResult=await post('/v2/permissions/api/approve/verify',{challenge_id:changedOptions.challenge_id,
    kind:'approve_transfer_batch',response:key.assertion(changedOptions.optionsJSON.challenge,3)},cookie);
  assert.equal(changedResult.status,409);
  assert.equal(intents.preview(owner,changed[1].request_id).state,'AWAITING_APPROVAL');
  const directRequest=direct.request({actor:owner,sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',
    sourceRootId:'research',targetRootId:'external-1',sourcePath:'safe/direct.bin',
    clientRef:'a'.repeat(32),requestKey:'synthetic-direct-center-001'});
  direct.manifest({actor:source,id:directRequest.request_id,sizeBytes:bytes.length,sha256:sha(bytes)});
  const directOptions=await (await post('/v2/permissions/api/approve/options',{transfer_id:directRequest.request_id},cookie)).json();
  assert.equal(directOptions.kind,'approve_direct');
  const directApproved=await post('/v2/permissions/api/approve/verify',{challenge_id:directOptions.challenge_id,
    kind:'approve_direct',response:key.assertion(directOptions.optionsJSON.challenge,4)},cookie);
  assert.equal(directApproved.status,200,await directApproved.clone().text());
  assert.equal(direct.next(source).kind,'direct_send');
  assert.equal((await post('/v2/permissions/api/approve/verify',{challenge_id:directOptions.challenge_id,
    kind:'approve_direct',response:key.assertion(directOptions.optionsJSON.challenge,5)},cookie)).status,409);
  const group=direct.request({actor:owner,sourceDeviceId:'DESKTOP-1QGT8D6',targetDeviceId:'DESKTOP-EEMFO3L',
    sourceRootId:'research',targetRootId:'external-1',sourcePath:'project',project:'synthetic',version:'v1',
    clientRef:'a'.repeat(32),requestKey:'synthetic-project-center-001'});
  const entries=[{path:'project',type:'directory',size:0,sha256:sha('')},
    {path:'project/empty',type:'directory',size:0,sha256:sha('')},
    {path:'project/item.bin',type:'file',size:bytes.length,sha256:sha(bytes)}];
  direct.projectManifest({actor:source,id:group.request_id,entries});
  const projectOptions=await (await post('/v2/permissions/api/approve/options',{transfer_id:group.request_id},cookie)).json();
  assert.equal(projectOptions.kind,'approve_direct');
  const groupApproved=await post('/v2/permissions/api/approve/verify',{challenge_id:projectOptions.challenge_id,
    kind:'approve_direct',response:key.assertion(projectOptions.optionsJSON.challenge,6)},cookie);
  assert.equal(groupApproved.status,200,await groupApproved.clone().text());
  assert.equal(direct.preview(owner,group.request_id).entry_count,3);
  assert.equal(direct.preview(owner,group.request_id).state,'TRANSFERRING');
});
