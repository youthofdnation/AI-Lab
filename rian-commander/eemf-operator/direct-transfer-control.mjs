/** Durable, byte-free direct transfer control plane for Commander V2 staging. */
import {createHash,createHmac,randomUUID} from 'node:crypto';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {safeTransferPath} from './transfer-intents.mjs';

const SHA=/^[a-f0-9]{64}$/;
const KEY=/^[A-Za-z0-9_-]{16,80}$/;
const REF=/^[a-f0-9]{16,64}$/;
const ROOT=/^[A-Za-z0-9_-]{1,64}$/;
const MAX=64*1024**3;
const encode=x=>Buffer.from(x).toString('base64url');

export function validateDirectRoute(route){
  if(!route||typeof route!=='object'||Array.isArray(route)||
    Object.keys(route).sort().join(',')!=='sourceCertSha256,sourceDeviceId,sourceRootId,targetDeviceId,targetEndpoint,targetRootId'||
    typeof route.sourceDeviceId!=='string'||typeof route.targetDeviceId!=='string'||route.sourceDeviceId===route.targetDeviceId||
    !ROOT.test(route.sourceRootId)||!ROOT.test(route.targetRootId)||!SHA.test(route.sourceCertSha256))
    throw Error('INVALID_DIRECT_ROUTE');
  let url;
  try{url=new URL(route.targetEndpoint);}catch{throw Error('INVALID_DIRECT_ENDPOINT');}
  const octets=url.hostname.split('.').map(Number);
  if(url.protocol!=='https:'||url.username||url.password||url.pathname!=='/'||url.search||url.hash||
    !url.port||octets.length!==4||octets.some(x=>!Number.isInteger(x)||x<0||x>255)||
    octets[0]!==100||octets[1]<64||octets[1]>127)throw Error('INVALID_DIRECT_ENDPOINT');
  return Object.freeze({...route,targetEndpoint:url.origin});
}

export class DirectTransferControl {
  #store;#directory;#routes;#secret;#clock;
  constructor({store,directory,routes,secret,clock=()=>Date.now()}){
    if(!(store instanceof StagingSqlite)||!(directory instanceof TenantDirectory)||
      !Array.isArray(routes)||!routes.length||!Buffer.isBuffer(secret)||secret.length<32)
      throw Error('INVALID_DIRECT_CONFIG');
    this.#store=store;this.#directory=directory;this.#clock=clock;this.#secret=secret;
    this.#routes=new Map();
    for(const raw of routes){
      const r=validateDirectRoute(raw),key=JSON.stringify([r.sourceDeviceId,r.targetDeviceId,r.sourceRootId,r.targetRootId]);
      if(this.#routes.has(key))throw Error('DUPLICATE_DIRECT_ROUTE');
      this.#routes.set(key,r);
    }
  }
  #now(){return Math.floor(this.#clock()/1000);}
  #path(row){return this.#store.decrypt({cipher:row.path_cipher,iv:row.path_iv,tag:row.path_tag},
    'direct-path|'+row.tenant+'|'+row.id).toString('utf8');}
  #row(actor,id){
    this.#directory.assertActor(actor);
    if(typeof id!=='string'||!/^[-a-f0-9]{36}$/.test(id))throw Error('DIRECT_NOT_FOUND');
    const row=this.#store.db.prepare('SELECT * FROM direct_transfer_intents WHERE id=? AND tenant=?').get(id,actor.tenantId);
    if(!row)throw Error('DIRECT_NOT_FOUND');
    return row;
  }
  #route(row){
    const route=this.#routes.get(JSON.stringify([row.src,row.dst,row.source_root,row.target_root]));
    if(!route||route.sourceCertSha256!==row.source_cert_sha256||route.targetEndpoint!==row.target_endpoint)
      throw Error('DIRECT_ROUTE_REVOKED');
    return route;
  }
  #state(row){return row.state==='DELIVERED'||row.state==='CANCELLED'||row.state==='FAILED'?row.state:
    row.expires<=this.#now()?'EXPIRED':row.state;}
  #summary(row,includePath=false){
    const seen=this.#store.db.prepare("SELECT device,role,seen FROM transfer_role_seen WHERE tenant=? AND ((device=? AND role='source') OR (device=? AND role='destination'))")
      .all(row.tenant,row.src,row.dst);
    const online=(device,role)=>seen.some(x=>x.device===device&&x.role===role&&x.seen>this.#now()-30);
    return {request_id:row.id,transport:'DIRECT',state:this.#state(row),source_device:row.src,
      target_device:row.dst,source_root_id:row.source_root,target_root_id:row.target_root,
      source_cert_sha256:row.source_cert_sha256,target_endpoint:row.target_endpoint,
      ...(includePath?{source_path:this.#path(row)}:{}),name:row.name,size_bytes:row.size,
      sha256:row.sha256,progress_bytes:row.progress,expires_at:row.expires,error:row.error,
      source_agent_online:online(row.src,'source'),target_agent_online:online(row.dst,'destination'),
      approval_required:this.#state(row)==='AWAITING_APPROVAL'};
  }
  #seen(actor,role){
    this.#store.db.prepare('INSERT INTO transfer_role_seen(tenant,device,role,seen) VALUES(?,?,?,?) ON CONFLICT(tenant,device,role) DO UPDATE SET seen=excluded.seen')
      .run(actor.tenantId,actor.deviceId,role,this.#now());
  }
  routes(actor){
    this.#directory.assertOwner(actor);
    const own=new Set(this.#directory.listOwnDevices(actor).map(d=>d.id));
    return [...this.#routes.values()].filter(r=>own.has(r.sourceDeviceId)&&own.has(r.targetDeviceId))
      .map(r=>({source_device:r.sourceDeviceId,target_device:r.targetDeviceId,
        source_root_id:r.sourceRootId,target_root_id:r.targetRootId,target_endpoint:r.targetEndpoint}));
  }
  owns(id){return !!this.#store.db.prepare('SELECT 1 FROM direct_transfer_intents WHERE id=?').get(id);}
  request({actor,sourceDeviceId,targetDeviceId,sourceRootId,targetRootId,sourcePath,requestKey,clientRef}){
    this.#directory.assertOwner(actor);
    this.#directory.assertDevice(actor.tenantId,sourceDeviceId);
    this.#directory.assertDevice(actor.tenantId,targetDeviceId);
    const route=this.#routes.get(JSON.stringify([sourceDeviceId,targetDeviceId,sourceRootId,targetRootId]));
    if(!route)throw Error('DIRECT_ROUTE_NOT_ALLOWED');
    if(typeof requestKey!=='string'||!KEY.test(requestKey)||typeof clientRef!=='string'||!REF.test(clientRef))
      throw Error('INVALID_DIRECT_REQUEST');
    const safe=safeTransferPath(sourcePath),now=this.#now();
    return this.#store.transaction(()=>{
      const old=this.#store.db.prepare('SELECT * FROM direct_transfer_intents WHERE tenant=? AND owner=? AND request_key=?')
        .get(actor.tenantId,actor.id,requestKey);
      if(old){
        if(old.src!==sourceDeviceId||old.dst!==targetDeviceId||old.source_root!==sourceRootId||
          old.target_root!==targetRootId||this.#path(old)!==safe.path||old.client_ref!==clientRef)
          throw Error('IDEMPOTENCY_CONFLICT');
        return this.#summary(old);
      }
      const id=randomUUID(),enc=this.#store.encrypt(Buffer.from(safe.path),'direct-path|'+actor.tenantId+'|'+id);
      this.#store.db.prepare(`INSERT INTO direct_transfer_intents
        (id,tenant,owner,client_ref,src,dst,source_root,target_root,source_cert_sha256,target_endpoint,path_cipher,path_iv,path_tag,name,state,created,expires,request_key,progress)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'INSPECTING',?,?,?,0)`)
        .run(id,actor.tenantId,actor.id,clientRef,sourceDeviceId,targetDeviceId,sourceRootId,targetRootId,
          route.sourceCertSha256,route.targetEndpoint,enc.cipher,enc.iv,enc.tag,safe.name,now,now+86400,requestKey);
      this.#store.audit(actor.tenantId,actor.id,id,'DIRECT_INSPECTION_REQUESTED',now);
      return this.#summary(this.#row(actor,id));
    });
  }
  manifest({actor,id,sizeBytes,sha256}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.src);
    if(this.#state(row)!=='INSPECTING'||!Number.isSafeInteger(sizeBytes)||sizeBytes<1||sizeBytes>MAX||
      typeof sha256!=='string'||!SHA.test(sha256))throw Error('INVALID_DIRECT_MANIFEST');
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET state='AWAITING_APPROVAL',size=?,sha256=? WHERE id=? AND state='INSPECTING'")
        .run(sizeBytes,sha256,id);
      if(changed.changes!==1)throw Error('DIRECT_STATE_CHANGED');
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_MANIFEST_INSPECTED',this.#now());
      return this.#summary(this.#row(actor,id));
    });
  }
  preview(actor,id){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id)throw Error('DIRECT_NOT_FOUND');
    return {...this.#summary(row,true),tenant:row.tenant,owner:row.owner,client_ref:row.client_ref,
      source_cert_sha256:this.#route(row).sourceCertSha256,target_endpoint:this.#route(row).targetEndpoint};
  }
  #grant(row){
    const route=this.#route(row);
    const claims={id:row.id,source_device:row.src,target_device:row.dst,root_id:row.target_root,
      relative_path:this.#path(row),size:row.size,sha256:row.sha256,expires:row.expires,
      source_cert_sha256:route.sourceCertSha256};
    const raw=Buffer.from(JSON.stringify(claims));
    return encode(raw)+'.'+createHmac('sha256',this.#secret).update(raw).digest('base64url');
  }
  approve(actor,id){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id||this.#state(row)!=='AWAITING_APPROVAL')throw Error('DIRECT_APPROVAL_EXPIRED');
    this.#route(row);
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET state='TRANSFERRING',expires=? WHERE id=? AND state='AWAITING_APPROVAL'")
        .run(this.#now()+900,id);
      if(changed.changes!==1)throw Error('DIRECT_STATE_CHANGED');
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_APPROVED_WITH_PASSKEY',this.#now());
      return this.#summary(this.#row(actor,id));
    });
  }
  next(actor){
    this.#directory.assertActor(actor);
    if(actor.kind!=='agent')throw Error('ACCESS_DENIED');
    this.#seen(actor,'source');
    const row=this.#store.db.prepare("SELECT * FROM direct_transfer_intents WHERE tenant=? AND src=? AND expires>? AND state IN ('INSPECTING','TRANSFERRING') ORDER BY created LIMIT 1")
      .get(actor.tenantId,actor.deviceId,this.#now());
    if(!row)return {kind:'idle'};
    if(row.state==='INSPECTING')return {kind:'direct_inspect',request_id:row.id,source_root_id:row.source_root,
      source_path:this.#path(row)};
    return {kind:'direct_send',request_id:row.id,source_root_id:row.source_root,source_path:this.#path(row),
      target_endpoint:this.#route(row).targetEndpoint,grant:this.#grant(row)};
  }
  active({actor,id}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.dst);
    this.#seen(actor,'destination');
    let routeActive=true;
    try{this.#route(row);}catch{routeActive=false;}
    const active=routeActive&&this.#state(row)==='TRANSFERRING';
    return {active,grant_sha256:active?createHash('sha256').update(this.#grant(row)).digest('hex'):null,
      expires_at:row.expires};
  }
  progress({actor,id,bytes}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.src);
    this.#route(row);
    if(this.#state(row)!=='TRANSFERRING'||!Number.isSafeInteger(bytes)||bytes<row.progress||bytes>row.size)
      throw Error('INVALID_DIRECT_PROGRESS');
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET progress=? WHERE id=? AND state='TRANSFERRING' AND progress<=?")
        .run(bytes,id,bytes);
      if(changed.changes!==1)throw Error('INVALID_DIRECT_PROGRESS');
      return this.#summary(this.#row(actor,id));
    });
  }
  acknowledge({actor,id,sha256}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.dst);
    this.#route(row);
    if(row.state==='DELIVERED'&&sha256===row.sha256)return this.#summary(row);
    if(this.#state(row)!=='TRANSFERRING'||sha256!==row.sha256)throw Error('DIRECT_ACK_DENIED');
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET state='DELIVERED',progress=size WHERE id=? AND state='TRANSFERRING'").run(id);
      if(changed.changes!==1)throw Error('DIRECT_STATE_CHANGED');
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_DELIVERED',this.#now());
      return this.#summary(this.#row(actor,id));
    });
  }
  receipt({actor,id}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.src);
    // Historical destination acknowledgement, not a renewed data-plane grant.
    // This also reconciles a lost final response after active() becomes false.
    return {request_id:row.id,state:this.#state(row),target_device:row.dst,
      size_bytes:row.size,sha256:row.sha256};
  }
  cancel(actor,id,clientRef=null){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id||(clientRef!==null&&row.client_ref!==clientRef))throw Error('DIRECT_NOT_FOUND');
    if(this.#state(row)==='DELIVERED')throw Error('DELIVERED_CANNOT_CANCEL');
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET state='CANCELLED' WHERE id=? AND state!='DELIVERED'").run(id);
      if(changed.changes!==1)throw Error('DIRECT_STATE_CHANGED');
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_CANCELLED',this.#now());
      return this.#summary(this.#row(actor,id));
    });
  }
  status({actor,id,clientRef}){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id||row.client_ref!==clientRef)throw Error('DIRECT_NOT_FOUND');
    return this.#summary(row);
  }
  list(actor){
    this.#directory.assertOwner(actor);
    return this.#store.db.prepare('SELECT * FROM direct_transfer_intents WHERE tenant=? AND owner=? ORDER BY created DESC LIMIT 50')
      .all(actor.tenantId,actor.id).map(row=>this.#summary(row,true));
  }
}

export function combinedTransferIntents(legacy,direct){
  if(!legacy||!(direct instanceof DirectTransferControl))throw Error('INVALID_TRANSFER_CONFIG');
  const choose=id=>direct.owns(id)?direct:legacy;
  return {
    list:actor=>[...legacy.list(actor),...direct.list(actor)],
    preview:(actor,id)=>choose(id).preview(actor,id),
    approve:(actor,id)=>choose(id).approve(actor,id),
    cancel:(actor,id,clientRef)=>choose(id).cancel(actor,id,clientRef)
  };
}
