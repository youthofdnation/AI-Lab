/** One-passkey, exact-path transfer requests over the existing encrypted broker. */
import {randomBytes,randomUUID,createHash} from 'node:crypto';
import {TenantDirectory,OwnerTransferApproval,ARTIFACT_MAX_BYTES,validateArtifactLimit} from './tenant-artifact-core.mjs';
import {DurableTenantArtifactBroker} from './durable-tenant-artifacts.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';

const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const KEY=/^[A-Za-z0-9_-]{16,80}$/;
const REF=/^[a-f0-9]{16,64}$/;
const SHA=/^[a-f0-9]{64}$/;
const FAILURE=new Set(['SOURCE_FILE_INVALID','SOURCE_HASH_MISMATCH','PATH_OUTSIDE_APPROVED_ROOT',
  'SYMLINK_NOT_ALLOWED','SENSITIVE_PATH_DENIED','DESTINATION_EXISTS_DIFFERENT_CONTENT','APPROVED_ROOT_NOT_DIRECTORY',
  'APPROVED_INBOX_INVALID','ATOMIC_COMMIT_UNAVAILABLE','FULL_FILE_HASH_MISMATCH']);
const SENSITIVE_SEGMENT=/^(?:\.ssh|\.aws|\.azure|\.kube|\.docker|\.git|appdata|credentials|secrets|rian-secure-backups|ntuser\.dat|id_rsa|id_ed25519)$/i;
const SENSITIVE_FILE=/(?:^\.env(?:\.|$)|\.(?:pem|pfx|p12|key|kdbx|ost|pst|eml|msg)$)/i;

export function safeTransferPath(value){
  if(typeof value!=='string'||value.length<1||value.length>240||value.startsWith('/')||
    /[\\\x00-\x1f\x7f<>:"|?*]/.test(value))throw Error('INVALID_SOURCE_PATH');
  const parts=value.split('/');
  if(parts.some(x=>!x||x==='.'||x==='..'||x.endsWith('.')||x.endsWith(' ')||
    /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(x)||
    SENSITIVE_SEGMENT.test(x)||SENSITIVE_FILE.test(x)))throw Error('INVALID_SOURCE_PATH');
  const name=parts.at(-1).normalize('NFC');
  if(name.length>120)throw Error('INVALID_SOURCE_PATH');
  return {path:value.normalize('NFC'),name};
}

export class TransferIntents {
  #store;#directory;#approval;#broker;#pairs;#clock;#maxBytes;
  constructor({store,directory,approval,broker,allowedPairs,clock=()=>Date.now(),maxBytes=ARTIFACT_MAX_BYTES}){
    if(!(store instanceof StagingSqlite)||!(directory instanceof TenantDirectory)||
      !(approval instanceof OwnerTransferApproval)||!(broker instanceof DurableTenantArtifactBroker)||
      !Array.isArray(allowedPairs)||!allowedPairs.length)throw Error('INVALID_TRANSFER_CONFIG');
    this.#store=store;this.#directory=directory;this.#approval=approval;this.#broker=broker;
    this.#clock=clock;this.#maxBytes=validateArtifactLimit(maxBytes);this.#pairs=new Set(allowedPairs.map(p=>{
      if(!p||typeof p.sourceDeviceId!=='string'||typeof p.targetDeviceId!=='string'||
        p.sourceDeviceId===p.targetDeviceId)throw Error('INVALID_TRANSFER_PAIR');
      return JSON.stringify([p.sourceDeviceId,p.targetDeviceId]);
    }));
  }
  get maxBytes(){return this.#maxBytes;}
  #now(){return Math.floor(this.#clock()/1000);}
  #row(actor,id){
    this.#directory.assertActor(actor);
    if(typeof id!=='string'||!UUID.test(id))throw Error('TRANSFER_REQUEST_NOT_FOUND');
    const row=this.#store.db.prepare('SELECT * FROM transfer_intents WHERE id=? AND tenant=?').get(id,actor.tenantId);
    if(!row)throw Error('TRANSFER_REQUEST_NOT_FOUND');
    return row;
  }
  #path(row){return this.#store.decrypt({cipher:row.source_path_cipher,iv:row.source_path_iv,tag:row.source_path_tag},
    'transfer-path|'+row.tenant+'|'+row.id).toString('utf8');}
  #state(row){return row.state==='INSPECTING'||row.state==='AWAITING_APPROVAL'?
    (row.expires<=this.#now()?'EXPIRED':row.state):row.state;}
  #summary(row,{includePath=false}={}){
    let state=this.#state(row),transfer=null;
    const seen=this.#store.db.prepare('SELECT device,role,seen FROM transfer_role_seen WHERE tenant=? AND ((device=? AND role=\'source\') OR (device=? AND role=\'destination\'))')
      .all(row.tenant,row.src,row.dst);
    const lastSeen=new Map(seen.map(x=>[x.device,x.seen]));
    if(row.transfer_id&&state==='TRANSFERRING'){
      try{
        const owner=this.#directory.ownerFromVerifiedSession(row.tenant,row.owner);
        transfer=this.#broker.status(owner,row.transfer_id);
        if(['DELIVERED','CANCELLED','FAILED_INTEGRITY'].includes(transfer.state))state=transfer.state;
      }catch{state='EXPIRED';}
    }
    return {request_id:row.id,state,source_device:row.src,target_device:row.dst,name:row.name,
      ...(includePath?{source_path:this.#path(row)}:{}),size_bytes:row.size,sha256:row.sha,
      max_file_bytes:this.#maxBytes,transfer_id:row.transfer_id,transfer_state:transfer?.state??null,
      uploaded_chunks:transfer?.uploadedChunks??null,total_chunks:transfer?.totalChunks??null,
      error:row.error,expires_at:row.expires,created_at:row.created,
      source_agent_last_seen_at:lastSeen.get(row.src)??null,target_agent_last_seen_at:lastSeen.get(row.dst)??null,
      source_agent_online:(lastSeen.get(row.src)??0)>this.#now()-30,
      target_agent_online:(lastSeen.get(row.dst)??0)>this.#now()-30,
      approval_required:state==='AWAITING_APPROVAL'};
  }
  request({actor,sourceDeviceId,targetDeviceId,sourcePath,clientRef,requestKey}){
    return this.#store.transaction(()=>this.#requestLocked({actor,sourceDeviceId,targetDeviceId,sourcePath,clientRef,requestKey}));
  }
  #requestLocked({actor,sourceDeviceId,targetDeviceId,sourcePath,clientRef,requestKey}){
    this.#directory.assertOwner(actor);
    this.#directory.assertDevice(actor.tenantId,sourceDeviceId);
    this.#directory.assertDevice(actor.tenantId,targetDeviceId);
    if(!this.#pairs.has(JSON.stringify([sourceDeviceId,targetDeviceId])))throw Error('TRANSFER_PAIR_NOT_ALLOWED');
    if(typeof clientRef!=='string'||!REF.test(clientRef)||typeof requestKey!=='string'||!KEY.test(requestKey))
      throw Error('INVALID_TRANSFER_REQUEST');
    const safe=safeTransferPath(sourcePath),id=randomUUID(),now=this.#now();
    {
      const old=this.#store.db.prepare('SELECT * FROM transfer_intents WHERE tenant=? AND owner=? AND request_key=?')
        .get(actor.tenantId,actor.id,requestKey);
      if(old){
        if(old.src!==sourceDeviceId||old.dst!==targetDeviceId||this.#path(old)!==safe.path||old.client_ref!==clientRef)
          throw Error('IDEMPOTENCY_CONFLICT');
        return this.#summary(old);
      }
      const pending=this.#store.db.prepare("SELECT COUNT(*) AS n FROM transfer_intents WHERE tenant=? AND owner=? AND expires>? AND state IN ('INSPECTING','AWAITING_APPROVAL')").get(actor.tenantId,actor.id,now).n;
      if(pending>=50)throw Error('TRANSFER_REQUEST_QUOTA_EXCEEDED');
      const enc=this.#store.encrypt(Buffer.from(safe.path,'utf8'),'transfer-path|'+actor.tenantId+'|'+id);
      this.#store.db.prepare('INSERT INTO transfer_intents(id,tenant,owner,client_ref,src,dst,source_path_cipher,source_path_iv,source_path_tag,name,request_key,state,created,expires) VALUES(?,?,?,?,?,?,?,?,?,?,?,\'INSPECTING\',?,?)')
        .run(id,actor.tenantId,actor.id,clientRef,sourceDeviceId,targetDeviceId,enc.cipher,enc.iv,enc.tag,
          safe.name,requestKey,now,now+86400);
      this.#store.audit(actor.tenantId,actor.id,id,'TRANSFER_INSPECTION_REQUESTED',now);
      return this.#summary(this.#store.db.prepare('SELECT * FROM transfer_intents WHERE id=?').get(id));
    }
  }
  requestBatch({actor,sourceDeviceId,targetDeviceId,sourcePaths,clientRef,requestKey}){
    this.#directory.assertOwner(actor);
    if(typeof clientRef!=='string'||!REF.test(clientRef)||typeof requestKey!=='string'||!KEY.test(requestKey)||
      !Array.isArray(sourcePaths)||sourcePaths.length<2||sourcePaths.length>10)throw Error('INVALID_TRANSFER_BATCH');
    const files=sourcePaths.map(safeTransferPath);
    if(new Set(files.map(f=>f.name.toLowerCase())).size!==files.length)
      throw Error('DUPLICATE_DESTINATION_NAME');
    const spec=createHash('sha256').update(JSON.stringify([sourceDeviceId,targetDeviceId,clientRef,files.map(f=>f.path)])).digest('hex');
    return this.#store.transaction(()=>{
      const old=this.#store.db.prepare('SELECT * FROM transfer_batches WHERE tenant=? AND owner=? AND request_key=?')
        .get(actor.tenantId,actor.id,requestKey);
      if(old){
        if(old.spec_sha!==spec)throw Error('IDEMPOTENCY_CONFLICT');
        return {requests:JSON.parse(old.request_ids).map(id=>this.status({actor,id,clientRef})),approval_required:true,max_file_bytes:this.#maxBytes};
      }
      const requests=files.map((f,i)=>this.#requestLocked({actor,sourceDeviceId,targetDeviceId,sourcePath:f.path,clientRef,
        requestKey:'batch_'+createHash('sha256').update(JSON.stringify([requestKey,i])).digest('hex')}));
      this.#store.db.prepare('INSERT INTO transfer_batches(tenant,owner,request_key,spec_sha,request_ids,created) VALUES(?,?,?,?,?,?)')
        .run(actor.tenantId,actor.id,requestKey,spec,JSON.stringify(requests.map(r=>r.request_id)),this.#now());
      return {requests,approval_required:true,max_file_bytes:this.#maxBytes};
    });
  }
  routes(actor,clientRef){
    this.#directory.assertOwner(actor);
    if(typeof clientRef!=='string'||!REF.test(clientRef))throw Error('INVALID_TRANSFER_REQUEST');
    const own=new Set(this.#directory.listOwnDevices(actor).map(d=>d.id));
    const seen=this.#store.db.prepare('SELECT device,role,seen FROM transfer_role_seen WHERE tenant=?').all(actor.tenantId);
    const online=(device,role)=>seen.some(s=>s.device===device&&s.role===role&&s.seen>this.#now()-30);
    return {max_file_bytes:this.#maxBytes,routes:[...this.#pairs].map(p=>JSON.parse(p)).filter(([src,dst])=>own.has(src)&&own.has(dst)).map(([src,dst])=>({
      source_device:src,target_device:dst,source_agent_online:online(src,'source'),target_agent_online:online(dst,'destination')
    }))};
  }
  manifest({actor,id,sizeBytes,sha256,name}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.src);
    if(this.#state(row)!=='INSPECTING'&&this.#state(row)!=='AWAITING_APPROVAL')throw Error('INSPECTION_NOT_PENDING');
    if(name!==row.name||!Number.isSafeInteger(sizeBytes)||sizeBytes<1||sizeBytes>this.#maxBytes||
      typeof sha256!=='string'||!SHA.test(sha256))throw Error('INVALID_MANIFEST');
    return this.#store.transaction(()=>{
      const fresh=this.#row(actor,id);
      if(fresh.state==='AWAITING_APPROVAL'){
        if(fresh.size!==sizeBytes||fresh.sha!==sha256)throw Error('MANIFEST_CONFLICT');
        return this.#summary(fresh);
      }
      if(this.#state(fresh)!=='INSPECTING')throw Error('INSPECTION_NOT_PENDING');
      const now=this.#now();
      this.#store.db.prepare("UPDATE transfer_intents SET state='AWAITING_APPROVAL',size=?,sha=?,inspected=? WHERE id=?")
        .run(sizeBytes,sha256,now,id);
      this.#store.audit(row.tenant,actor.id,id,'TRANSFER_MANIFEST_INSPECTED',now);
      return this.#summary(this.#row(actor,id));
    });
  }
  preview(actor,id){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id)throw Error('TRANSFER_REQUEST_NOT_FOUND');
    return {...this.#summary(row,{includePath:true}),tenant:row.tenant,owner:row.owner,client_ref:row.client_ref};
  }
  approve(actor,id){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id||this.#state(row)!=='AWAITING_APPROVAL')throw Error('TRANSFER_APPROVAL_EXPIRED');
    if(!this.#pairs.has(JSON.stringify([row.src,row.dst])))throw Error('TRANSFER_PAIR_NOT_ALLOWED');
    const now=this.#now(),proof=this.#approval.issue({tenantId:row.tenant,ownerId:row.owner,
      sourceDeviceId:row.src,targetDeviceId:row.dst,sizeBytes:row.size,sha256:row.sha,
      expiresAt:now+120,nonce:randomBytes(16).toString('hex')});
    const created=this.#broker.begin({actor,sourceDeviceId:row.src,targetDeviceId:row.dst,name:row.name,
      sizeBytes:row.size,sha256:row.sha,approvalProof:proof,idempotencyKey:row.id});
    try{
      this.#store.transaction(()=>{
        const fresh=this.#row(actor,id);
        if(this.#state(fresh)!=='AWAITING_APPROVAL'&&fresh.transfer_id!==created.transferId)throw Error('TRANSFER_STATE_CHANGED');
        this.#store.db.prepare("UPDATE transfer_intents SET state='TRANSFERRING',transfer_id=?,approved=? WHERE id=?")
          .run(created.transferId,now,id);
        this.#store.audit(row.tenant,actor.id,id,'TRANSFER_APPROVED_WITH_PASSKEY',now);
      });
    }catch(e){
      try{this.#broker.cancel(actor,created.transferId);}catch{}
      throw e;
    }
    return this.preview(actor,id);
  }
  status({actor,id,clientRef}){
    const row=this.#row(actor,id);this.#directory.assertOwner(actor);
    if(row.owner!==actor.id||row.client_ref!==clientRef)throw Error('TRANSFER_REQUEST_NOT_FOUND');
    return this.#summary(row);
  }
  list(actor,limit=50){
    this.#directory.assertOwner(actor);
    return this.#store.db.prepare('SELECT * FROM transfer_intents WHERE tenant=? AND owner=? ORDER BY created DESC LIMIT ?')
      .all(actor.tenantId,actor.id,Math.max(1,Math.min(limit,50))).map(row=>this.#summary(row,{includePath:true}));
  }
  next(actor,role=null){
    this.#directory.assertActor(actor);if(actor.kind!=='agent')throw Error('ACCESS_DENIED');
    const pairs=[...this.#pairs].map(p=>JSON.parse(p));
    const canSend=pairs.some(p=>p[0]===actor.deviceId),canReceive=pairs.some(p=>p[1]===actor.deviceId);
    // Older one-role agents can continue using /next; a dual-role device
    // must specify which worker/root is polling. Never send it a wrong-role task.
    if(role===null){
      if(canSend&&canReceive)throw Error('TRANSFER_ROLE_REQUIRED');
      role=canSend?'source':canReceive?'destination':null;
    }
    if((role==='source'&&!canSend)||(role==='destination'&&!canReceive)||
      !['source','destination'].includes(role))throw Error('ACCESS_DENIED');
    this.#store.db.prepare('INSERT INTO transfer_role_seen(tenant,device,role,seen) VALUES(?,?,?,?) ON CONFLICT(tenant,device,role) DO UPDATE SET seen=excluded.seen')
      .run(actor.tenantId,actor.deviceId,role,this.#now());
    // Completed or cancelled broker rows must not crowd active work out of the poll window.
    const now=this.#now();
    const rows=role==='source'
      ?this.#store.db.prepare("SELECT i.* FROM transfer_intents i LEFT JOIN transfers t ON t.id=i.transfer_id WHERE i.tenant=? AND i.src=? AND i.expires>? AND (i.state='INSPECTING' OR (i.state='TRANSFERRING' AND t.state='UPLOADING' AND t.expires>?)) ORDER BY i.created,i.id LIMIT 50").all(actor.tenantId,actor.deviceId,now,now)
      :this.#store.db.prepare("SELECT i.* FROM transfer_intents i JOIN transfers t ON t.id=i.transfer_id WHERE i.tenant=? AND i.dst=? AND i.expires>? AND i.state='TRANSFERRING' AND t.state='READY' AND t.expires>? ORDER BY i.created,i.id LIMIT 50").all(actor.tenantId,actor.deviceId,now,now);
    for(const row of rows){
      if(!this.#pairs.has(JSON.stringify([row.src,row.dst])))continue;
      if(role==='source'&&row.src===actor.deviceId&&row.state==='INSPECTING')return {kind:'inspect',request_id:row.id,source_path:this.#path(row)};
      if(!row.transfer_id)continue;
      let transfer;
      try{transfer=this.#broker.status(actor,row.transfer_id);}catch{continue;}
      if(role==='source'&&row.src===actor.deviceId&&transfer.state==='UPLOADING')
        return {kind:'upload',request_id:row.id,transfer_id:row.transfer_id,source_path:this.#path(row)};
      if(role==='destination'&&row.dst===actor.deviceId&&transfer.state==='READY')
        return {kind:'download',request_id:row.id,transfer_id:row.transfer_id};
    }
    return {kind:'idle'};
  }
  fail({actor,id,code}){
    const row=this.#row(actor,id);
    if(!FAILURE.has(code)||!['INSPECTING','TRANSFERRING'].includes(this.#state(row))||
      actor.kind!=='agent'||![row.src,row.dst].includes(actor.deviceId))throw Error('INVALID_TRANSFER_FAILURE');
    if(row.state==='INSPECTING'&&actor.deviceId!==row.src)throw Error('ACCESS_DENIED');
    if(row.state==='TRANSFERRING'&&actor.deviceId===row.src&&!['SOURCE_FILE_INVALID','SOURCE_HASH_MISMATCH','PATH_OUTSIDE_APPROVED_ROOT','SYMLINK_NOT_ALLOWED','SENSITIVE_PATH_DENIED','APPROVED_ROOT_NOT_DIRECTORY'].includes(code))
      throw Error('INVALID_TRANSFER_FAILURE');
    if(row.transfer_id){
      try{this.#broker.cancel(this.#directory.ownerFromVerifiedSession(row.tenant,row.owner),row.transfer_id);}
      catch(e){if(e?.message!=='NOT_FOUND_OR_EXPIRED')throw e;}
    }
    this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE transfer_intents SET state='FAILED',error=? WHERE id=? AND state IN ('INSPECTING','TRANSFERRING')").run(code,id);
      if(changed.changes!==1)throw Error('TRANSFER_STATE_CHANGED');
      this.#store.audit(row.tenant,actor.id,id,'TRANSFER_FAILED',this.#now());
    });
    return this.#summary(this.#row(actor,id));
  }
  cancel(actor,id,clientRef=null){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id||(clientRef!==null&&row.client_ref!==clientRef))throw Error('TRANSFER_REQUEST_NOT_FOUND');
    if(this.#summary(row).state==='DELIVERED')throw Error('DELIVERED_CANNOT_CANCEL');
    if(row.transfer_id){
      try{this.#broker.cancel(actor,row.transfer_id);}
      catch(e){if(e?.message!=='NOT_FOUND_OR_EXPIRED')throw e;}
    }
    this.#store.transaction(()=>{
      this.#store.db.prepare("UPDATE transfer_intents SET state='CANCELLED' WHERE id=?").run(id);
      this.#store.audit(row.tenant,actor.id,id,'TRANSFER_CANCELLED',this.#now());
    });
    return this.#summary(this.#row(actor,id));
  }
}
