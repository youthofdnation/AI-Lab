/** Durable, byte-free direct transfer control plane for Commander V2 staging. */
import {createHash,createPrivateKey,createPublicKey,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {safeTransferPath} from './transfer-intents.mjs';

const SHA=/^[a-f0-9]{64}$/;
const KEY=/^[A-Za-z0-9_-]{16,80}$/;
const REF=/^[a-f0-9]{16,64}$/;
const ROOT=/^[A-Za-z0-9_-]{1,64}$/;
const MAX=512*1024**3;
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

function signingKey(store){
  const name='direct-grant-ed25519-v1';
  return store.transaction(()=>{
    const saved=store.db.prepare('SELECT cipher,iv,tag FROM meta WHERE key=?').get(name);
    if(saved){
      const der=store.decrypt(saved,name);
      try{
        const key=createPrivateKey({key:der,type:'pkcs8',format:'der'});
        if(key.asymmetricKeyType!=='ed25519')throw Error('INVALID_DIRECT_SIGNER');
        return key;
      }finally{der.fill(0);}
    }
    const {privateKey}=generateKeyPairSync('ed25519');
    const der=privateKey.export({type:'pkcs8',format:'der'});
    try{
      const {cipher,iv,tag}=store.encrypt(der,name);
      store.db.prepare('INSERT INTO meta(key,cipher,iv,tag) VALUES(?,?,?,?)').run(name,cipher,iv,tag);
    }finally{der.fill(0);}
    return privateKey;
  });
}

export class DirectTransferControl {
  #store;#directory;#routes;#signer;#clock;#clickScopes;
  constructor({store,directory,routes,registry=null,clickScopes=[],clock=()=>Date.now()}){
    if(!(store instanceof StagingSqlite)||!(directory instanceof TenantDirectory)||
      !Array.isArray(routes))
      throw Error('INVALID_DIRECT_CONFIG');
    this.#store=store;this.#directory=directory;this.#clock=clock;this.#signer=signingKey(store);
    const fields=['source_device','target_device','source_root_id','target_root_id','source_path','source_cert_sha256','target_endpoint','size_bytes','sha256','valid_until'].sort().join(',');
    if(!Array.isArray(clickScopes)||clickScopes.length>32||clickScopes.some(s=>!s||Object.keys(s).sort().join(',')!==fields||
       !SHA.test(s.sha256)||!SHA.test(s.source_cert_sha256)||!Number.isSafeInteger(s.size_bytes)||s.size_bytes<=0||
       !Number.isSafeInteger(s.valid_until)||safeTransferPath(s.source_path).path!==s.source_path))throw Error('INVALID_DIRECT_CLICK_SCOPE');
    this.#clickScopes=clickScopes.map(s=>Object.freeze({...s}));
    this.registry=registry;
    if(registry)registry.direct=this;
    this.#routes=new Map();
    for(const raw of routes){
      const r=validateDirectRoute(raw),key=JSON.stringify([r.sourceDeviceId,r.targetDeviceId,r.sourceRootId,r.targetRootId]);
      if(this.#routes.has(key))throw Error('DUPLICATE_DIRECT_ROUTE');
      this.#routes.set(key,r);
    }
  }
  publicKey(){return createPublicKey(this.#signer).export({type:'spki',format:'pem'});}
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
  #modelPolicy(row){
    if(this.registry)return this.registry.policy(row);
    const bound=this.#store.db.prepare('SELECT 1 FROM model_requests WHERE request_id=coalesce((SELECT project_id FROM direct_members WHERE id=?),?)').get(row.id,row.id);
    if(bound)throw Error('DIRECT_ROUTE_REVOKED');
    return null;
  }
  #route(row){
    this.#modelPolicy(row);
    const route=this.#routes.get(JSON.stringify([row.src,row.dst,row.source_root,row.target_root]));
    if(!route||route.sourceCertSha256!==row.source_cert_sha256||route.targetEndpoint!==row.target_endpoint)
      throw Error('DIRECT_ROUTE_REVOKED');
    return route;
  }
  #state(row){return row.state==='DELIVERED'||row.state==='CANCELLED'||row.state==='FAILED'?row.state:
    (row.state==='TRANSFERRING'?Math.max(row.approved_until,row.expires):row.expires)<=this.#now()?'EXPIRED':row.state;}
  #project(id){return this.#store.db.prepare('SELECT project,version,model_name FROM direct_projects WHERE id=?').get(id);}
  #members(id){return this.#store.db.prepare('SELECT i.*,m.entry_type FROM direct_members m JOIN direct_transfer_intents i ON i.id=m.id WHERE m.project_id=? ORDER BY i.rowid').all(id);}
  #summary(row,includePath=false){
    const group=this.#project(row.id);
    const entries=group?this.#members(row.id):[];

    const progress=group?entries.reduce((sum,e)=>sum+e.progress,0):row.progress;
    const rate=group?entries.filter(e=>e.state==='TRANSFERRING'&&e.updated_at>this.#now()-30).reduce((sum,e)=>sum+e.bytes_per_second,0):row.bytes_per_second;
    const seen=this.#store.db.prepare("SELECT device,role,seen FROM transfer_role_seen WHERE tenant=? AND ((device=? AND role='source') OR (device=? AND role='destination'))")
      .all(row.tenant,row.src,row.dst);
    const online=(device,role)=>seen.some(x=>x.device===device&&x.role===role&&x.seen>this.#now()-30);
    return {request_id:row.id,transport:'DIRECT',state:this.#state(row),source_device:row.src,
      target_device:row.dst,source_root_id:row.source_root,target_root_id:row.target_root,
      source_cert_sha256:row.source_cert_sha256,target_endpoint:row.target_endpoint,
      ...(includePath?{source_path:this.#path(row),model_scope:this.registry?.approvalScope(row)}:{}),
      ...(group?{...group,entry_count:entries.length,completed_entries:entries.filter(e=>e.state==='DELIVERED').length,
        ...(includePath?{entries:entries.map(e=>({path:this.#path(e),type:e.entry_type,size:e.size,sha256:e.sha256}))}:{})}:{}),name:row.name,size_bytes:row.size,
      sha256:row.sha256,progress_bytes:progress,bytes_per_second:rate,eta_seconds:progress===row.size?0:rate?Math.ceil((row.size-progress)/rate):null,max_job_seconds:86400,expires_at:row.expires,error:row.error,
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
  request({actor,sourceDeviceId,targetDeviceId,sourceRootId,targetRootId,sourcePath,requestKey,clientRef,project=null,version=null,modelName=null,registryBinding=null}){
    this.#directory.assertOwner(actor);
    this.#directory.assertDevice(actor.tenantId,sourceDeviceId);
    this.#directory.assertDevice(actor.tenantId,targetDeviceId);
    const route=this.#routes.get(JSON.stringify([sourceDeviceId,targetDeviceId,sourceRootId,targetRootId]));
    if(!route)throw Error('DIRECT_ROUTE_NOT_ALLOWED');
    if(typeof requestKey!=='string'||!KEY.test(requestKey)||typeof clientRef!=='string'||!REF.test(clientRef))
      throw Error('INVALID_DIRECT_REQUEST');
    if(project!==null&&(!ROOT.test(project)||!ROOT.test(version)||typeof project!=="string"||typeof version!=="string"))throw Error("INVALID_DIRECT_PROJECT");
    if(modelName!==null&&(!project||typeof modelName!=="string"||!ROOT.test(modelName)))throw Error("INVALID_MODEL_NAME");
    const safe=safeTransferPath(sourcePath),now=this.#now();
    return this.#store.transaction(()=>{
      const old=this.#store.db.prepare('SELECT * FROM direct_transfer_intents WHERE tenant=? AND owner=? AND request_key=?')
        .get(actor.tenantId,actor.id,requestKey);
      if(old){
        const binding=this.registry?.binding(old.id);
        if((binding?.scope??null)!==(registryBinding?.scope??null)||(binding?.release_key??null)!==(registryBinding?.key??null))throw Error('IDEMPOTENCY_CONFLICT');
        const group=this.#project(old.id);
        if((group?.project??null)!==project||(group?.version??null)!==version||(group?.model_name??null)!==modelName)throw Error("IDEMPOTENCY_CONFLICT");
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
      if(project!==null)this.#store.db.prepare('INSERT INTO direct_projects(id,project,version,model_name) VALUES(?,?,?,?)').run(id,project,version,modelName);
      if(registryBinding)this.registry.bind(id,registryBinding);
      this.#store.audit(actor.tenantId,actor.id,id,'DIRECT_INSPECTION_REQUESTED',now);
      return this.#summary(this.#row(actor,id));
    });
  }
  manifest({actor,id,sizeBytes,sha256}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.src);
    if(this.#project(id)||this.#state(row)!=='INSPECTING'||!Number.isSafeInteger(sizeBytes)||sizeBytes<1||sizeBytes>MAX||
      typeof sha256!=='string'||!SHA.test(sha256))throw Error('INVALID_DIRECT_MANIFEST');
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET state='AWAITING_APPROVAL',size=?,sha256=? WHERE id=? AND state='INSPECTING'")
        .run(sizeBytes,sha256,id);
      if(changed.changes!==1)throw Error('DIRECT_STATE_CHANGED');
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_MANIFEST_INSPECTED',this.#now());
      return this.#summary(this.#row(actor,id));
    });
  }
  projectManifest({actor,id,entries}){
    const row=this.#row(actor,id);
    this.#directory.assertAgent(actor,row.tenant,row.src);
    if(!this.#project(id)||this.#state(row)!=='INSPECTING'||!Array.isArray(entries)||!entries.length||entries.length>256)throw Error('INVALID_PROJECT_MANIFEST');
    this.#route(row);
    const policy=this.#modelPolicy(row);
    const base=this.#path(row),seen=new Map(),emptyHash=createHash('sha256').update('').digest('hex');
    let total=0;
    const manifest=entries.map(entry=>{
      if(!entry||Object.keys(entry).sort().join(',')!=='path,sha256,size,type')throw Error('INVALID_PROJECT_ENTRY');
      const {path,name}=safeTransferPath(entry.path);
      if(path!==entry.path||!(path===base||path.startsWith(base+'/'))||!['directory','file'].includes(entry.type)||
        !Number.isSafeInteger(entry.size)||entry.size<0||!SHA.test(entry.sha256)||typeof entry.sha256!=='string'||
        (entry.type==='directory'&&entry.size!==0)||(entry.size===0&&entry.sha256!==emptyHash))throw Error('INVALID_PROJECT_ENTRY');
      const group=this.#project(id);
      if(policy)this.registry.destination(policy,path);
      else safeTransferPath([group.project,group.version,path].join('/'));
      const key=path.normalize('NFC').toLowerCase();
      if(seen.has(key))throw Error('DUPLICATE_PROJECT_ENTRY');
      seen.set(key,entry.type);
      total+=entry.size;
      if(total>MAX)throw Error('PROJECT_SIZE_LIMIT');
      return {path,type:entry.type,size:entry.size,sha256:entry.sha256};
    }).sort((a,b)=>a.path<b.path?-1:1);
    this.registry?.validateManifest(policy,manifest);
    const exact=new Map(manifest.map(e=>[e.path,e.type]));
    if(exact.get(base)!=='directory'||manifest.some(e=>e.path!==base&&exact.get(e.path.slice(0,e.path.lastIndexOf('/')))!=='directory'))throw Error('INCOMPLETE_PROJECT_TREE');
    return this.#store.transaction(()=>{
      const add=this.#store.db.prepare(`INSERT INTO direct_transfer_intents
        (id,tenant,owner,client_ref,src,dst,source_root,target_root,source_cert_sha256,target_endpoint,path_cipher,path_iv,path_tag,name,state,created,expires,request_key,progress,size,sha256)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'PROJECT_PENDING',?,?,?,0,?,?)`);
      for(const e of manifest){
        const child=randomUUID(),enc=this.#store.encrypt(Buffer.from(e.path),'direct-path|'+row.tenant+'|'+child);
        add.run(child,row.tenant,row.owner,row.client_ref,row.src,row.dst,row.source_root,row.target_root,row.source_cert_sha256,row.target_endpoint,
          enc.cipher,enc.iv,enc.tag,safeTransferPath(e.path).name,row.created,row.expires,child,e.size,e.sha256);
        const group=this.#project(id);
        const prior=e.type==='file'?this.#store.db.prepare("SELECT i.id FROM direct_transfer_intents i JOIN direct_members m ON i.id=m.id JOIN direct_projects p ON m.project_id=p.id WHERE i.tenant=? AND i.owner=? AND i.client_ref=? AND i.src=? AND i.dst=? AND i.target_root=? AND i.source_root=? AND i.sha256=? AND i.size=? AND i.state='DELIVERED' AND p.project=? AND m.entry_type='file' ORDER BY i.created DESC LIMIT 1")
          .get(row.tenant,row.owner,row.client_ref,row.src,row.dst,row.target_root,row.source_root,e.sha256,e.size,group.project):null;
        this.#store.db.prepare('INSERT INTO direct_members(id,project_id,entry_type,reuse_id) VALUES(?,?,?,?)').run(child,id,e.type,prior?.id??null);
        this.registry?.rememberReuse(policy,child,e);
      }
      const digest=createHash('sha256').update(JSON.stringify(manifest)).digest('hex');
      this.#store.db.prepare("UPDATE direct_transfer_intents SET state='AWAITING_APPROVAL',size=?,sha256=? WHERE id=?").run(total,digest,id);
      this.registry?.inspected(policy);
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_PROJECT_MANIFEST',this.#now());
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
    const claims={id:row.id,source_root_id:row.source_root,source_device:row.src,target_device:row.dst,root_id:row.target_root,
      relative_path:this.#path(row),size:row.size,sha256:row.sha256,expires:row.expires,
      source_cert_sha256:route.sourceCertSha256,target_endpoint:route.targetEndpoint};
    const member=this.#store.db.prepare('SELECT entry_type FROM direct_members WHERE id=?').get(row.id);
    if(member){
      const group=this.#store.db.prepare("SELECT p.project,p.version FROM direct_projects p JOIN direct_members m ON p.id=m.project_id WHERE m.id=?").get(row.id);
      claims.entry_type=member.entry_type;
      const policy=this.#modelPolicy(row);
      if(policy){
        claims.storage_role=policy.t.role;
        claims.volume_id=policy.t.volume_id;
        const hint=this.registry.reusePath(row.id,policy);
        if(hint)claims.reuse_path=hint;
        claims.destination_path=this.registry.destination(policy,claims.relative_path);
      }else claims.destination_path=safeTransferPath([group.project,group.version,claims.relative_path].join('/')).path;
      if(member.entry_type==='file'){
        // Freeze reuse decisions with the inspected manifest. The live grant
        // digest must never change because another job finished in the meantime.
        const entry=this.#store.db.prepare("SELECT reuse_id FROM direct_members WHERE id=?").get(row.id);
        if(entry.reuse_id)claims.reuse_id=entry.reuse_id;
      }
    }
    const raw=Buffer.from(JSON.stringify(claims));
    return encode(raw)+'.'+sign(null,raw,this.#signer).toString('base64url');
  }
  #clickAllowed(view){
    return view.state==='AWAITING_APPROVAL'&&!view.project&&!view.model_scope&&this.#clickScopes.some(scope=>
      scope.valid_until>this.#now()&&Object.entries(scope).every(([key,value])=>key==='valid_until'||view[key]===value));
  }
  approveReviewed(actor,id,sha256){
    const view=this.preview(actor,id);
    if(view.sha256!==sha256||!this.#clickAllowed(view))throw Error('PASSKEY_REQUIRED');
    return this.#approve(actor,id,'DIRECT_APPROVED_WITH_OWNER_CLICK');
  }
  approve(actor,id){return this.#approve(actor,id,'DIRECT_APPROVED_WITH_PASSKEY');}
  #approve(actor,id,auditEvent){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id||this.#state(row)!=='AWAITING_APPROVAL')throw Error('DIRECT_APPROVAL_EXPIRED');
    this.#route(row);
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET state='TRANSFERRING',expires=?,approved_until=?,updated_at=? WHERE id=? AND state='AWAITING_APPROVAL'")
        .run(this.#now()+900,this.#now()+86400,this.#now(),id);
      if(changed.changes!==1)throw Error('DIRECT_STATE_CHANGED');
      if(this.#project(id))this.#store.db.prepare("UPDATE direct_transfer_intents SET state='TRANSFERRING',expires=?,approved_until=?,updated_at=? WHERE id IN (SELECT id FROM direct_members WHERE project_id=?) AND state='PROJECT_PENDING'")
        .run(this.#now()+900,this.#now()+86400,this.#now(),id);
      this.#store.audit(row.tenant,actor.id,id,auditEvent,this.#now());
      return this.#summary(this.#row(actor,id));
    });
  }
  next(actor){
    this.#directory.assertActor(actor);
    if(actor.kind!=='agent')throw Error('ACCESS_DENIED');
    this.#seen(actor,'source');
    const candidates=this.#store.db.prepare("SELECT * FROM direct_transfer_intents WHERE tenant=? AND src=? AND max(expires,approved_until)>? AND state IN ('INSPECTING','TRANSFERRING') AND retry_after<=? AND (state='INSPECTING' OR id NOT IN (SELECT id FROM direct_projects)) ORDER BY created,rowid")
      .iterate(actor.tenantId,actor.deviceId,this.#now(),this.#now());
    let row;
    for(const candidate of candidates){
      try{this.#route(candidate);}
      catch(e){if(['ACCESS_DENIED','DIRECT_ROUTE_REVOKED'].includes(e.message))continue;throw e;}
      row=candidate;break;
    }
    if(!row)return {kind:'idle'};
    this.#route(row);
    const policy=this.#modelPolicy(row);
    const source=policy?{source_volume_id:policy.s.volume_id,source_role:policy.s.role,model_id:policy.r.model_id}:{};
    const group=this.#project(row.id);
    if(group)return {kind:'direct_inspect_project',request_id:row.id,source_root_id:row.source_root,source_path:this.#path(row),...group,...source};
    if(row.state==='INSPECTING')return {kind:'direct_inspect',request_id:row.id,source_root_id:row.source_root,
      source_path:this.#path(row)};
    const release=this.#store.db.prepare("SELECT p.project,p.version FROM direct_members m JOIN direct_projects p ON p.id=m.project_id WHERE m.id=?").get(row.id);
    return {kind:'direct_send',...source,progress_bytes:row.progress,...(release?{release}:{}),request_id:row.id,source_root_id:row.source_root,source_path:this.#path(row),
      target_endpoint:this.#route(row).targetEndpoint,grant:this.#grant(row)};
  }
  renew({actor,id,sha256}){
    return this.#store.transaction(()=>{
      const row=this.#row(actor,id);
      this.#directory.assertAgent(actor,row.tenant,row.src);
      this.#route(row);
      if(this.#project(id)||row.state!=='TRANSFERRING'||row.approved_until<=this.#now()||row.sha256!==sha256)throw Error('DIRECT_RENEWAL_DENIED');
      this.#seen(actor,'source');
      this.#store.db.prepare('UPDATE direct_transfer_intents SET expires=? WHERE id=?').run(Math.min(this.#now()+900,row.approved_until),id);
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_LEASE_RENEWED',this.#now());
      return {grant:this.#grant(this.#row(actor,id))};
    });
  }
  pause({actor,id,code}){
    const transient=['NETWORK_UNAVAILABLE','DIRECT_CONNECTIVITY_UNVERIFIED','CONTROL_UNAVAILABLE','INSUFFICIENT_SPACE',
      'EXTERNAL_MOUNT_ATTESTATION_FAILED','DESTINATION_MOUNT_LOST','TRANSFER_IO_ERROR'];
    const permanent=['RELEASE_NOT_APPROVED','RELEASE_HASH_MISMATCH','SOURCE_HASH_MISMATCH','SOURCE_CHANGED','SOURCE_FILE_INVALID',
      'SOURCE_ROOT_NOT_APPROVED','PEER_NOT_ENROLLED','PEER_CERTIFICATE_MISMATCH','PEER_CERTIFICATE_REVOKED','DESTINATION_EXISTS',
      'SYMLINK_NOT_ALLOWED','RELEASE_SIZE_LIMIT','SENSITIVE_PATH_DENIED'];
    if(!transient.includes(code)&&!permanent.includes(code))throw Error('INVALID_DIRECT_ERROR');
    return this.#store.transaction(()=>{
      const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.src);
      if(!['INSPECTING','TRANSFERRING'].includes(this.#state(row)))throw Error('DIRECT_STATE_CHANGED');
      const failed=permanent.includes(code);
      this.#store.db.prepare('UPDATE direct_transfer_intents SET state=?,error=?,retry_after=?,bytes_per_second=0 WHERE id=?')
        .run(failed?'FAILED':row.state,code,this.#now()+30,id);
      const member=this.#store.db.prepare('SELECT project_id FROM direct_members WHERE id=?').get(id);
      if(failed)this.registry?.terminal(member?.project_id??id,'FAILED');
      if(failed&&member){
        this.#store.db.prepare("UPDATE direct_transfer_intents SET state='FAILED',error=? WHERE id=?").run(code,member.project_id);
        this.#store.db.prepare("UPDATE direct_transfer_intents SET state='CANCELLED' WHERE state='TRANSFERRING' AND id IN (SELECT id FROM direct_members WHERE project_id=?)").run(member.project_id);
      }
      if(row.error!==code)this.#store.audit(row.tenant,actor.id,id,failed?'DIRECT_FAILED':'DIRECT_RETRY_SCHEDULED',this.#now());
      return {state:failed?'FAILED':'PAUSED'};
    });
  }
  active({actor,id}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.dst);
    this.#seen(actor,'destination');
    let routeActive=true;
    try{this.#route(row);}catch{routeActive=false;}
    const active=!this.#project(id)&&routeActive&&row.expires>this.#now()&&row.state==='TRANSFERRING';
    return {active,grant_sha256:active?createHash('sha256').update(this.#grant(row)).digest('hex'):null,
      expires_at:row.expires};
  }
  progress({actor,id,bytes}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.src);
    this.#route(row);
    if(this.#project(id)||this.#state(row)!=='TRANSFERRING'||row.expires<=this.#now()||!Number.isSafeInteger(bytes)||bytes<row.progress||bytes>row.size)
      throw Error('INVALID_DIRECT_PROGRESS');
    return this.#store.transaction(()=>{
      this.#seen(actor,'source');
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET progress=?,updated_at=?,bytes_per_second=?,error=NULL WHERE id=? AND state='TRANSFERRING' AND progress<=?")
        .run(bytes,this.#now(),Math.round((bytes-row.progress)/Math.max(1,this.#now()-row.updated_at)),id,bytes);
      if(changed.changes!==1)throw Error('INVALID_DIRECT_PROGRESS');
      return this.#summary(this.#row(actor,id));
    });
  }
  acknowledge({actor,id,sha256}){
    const row=this.#row(actor,id);this.#directory.assertAgent(actor,row.tenant,row.dst);
    this.#route(row);
    if(row.state==='DELIVERED'&&sha256===row.sha256)return this.#summary(row);
    if(this.#project(id)||this.#state(row)!=='TRANSFERRING'||row.expires<=this.#now()||sha256!==row.sha256)throw Error('DIRECT_ACK_DENIED');
    return this.#store.transaction(()=>{
      const changed=this.#store.db.prepare("UPDATE direct_transfer_intents SET state='DELIVERED',progress=size,error=NULL WHERE id=? AND state='TRANSFERRING'").run(id);
      if(changed.changes!==1)throw Error('DIRECT_STATE_CHANGED');
      const member=this.#store.db.prepare('SELECT project_id FROM direct_members WHERE id=?').get(id);
      if(member){
        const children=this.#members(member.project_id);
        const done=children.every(c=>c.state==='DELIVERED');
        if(done&&this.registry){
          this.registry.delivered(this.#modelPolicy(row));
          this.registry.terminal(member.project_id,'DELIVERED');
        }
        this.#store.db.prepare("UPDATE direct_transfer_intents SET progress=?,state=? WHERE id=? AND state='TRANSFERRING'")
          .run(children.reduce((n,c)=>n+c.progress,0),done?'DELIVERED':'TRANSFERRING',member.project_id);
      }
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
      this.#store.db.prepare("UPDATE direct_transfer_intents SET state='CANCELLED' WHERE state!='DELIVERED' AND id IN (SELECT id FROM direct_members WHERE project_id=?)").run(id);
      this.registry?.terminal(id,'CANCELLED');
      this.#store.audit(row.tenant,actor.id,id,'DIRECT_CANCELLED',this.#now());
      return this.#summary(this.#row(actor,id));
    });
  }
  status({actor,id,clientRef}){
    this.#directory.assertOwner(actor);const row=this.#row(actor,id);
    if(row.owner!==actor.id||row.client_ref!==clientRef)throw Error('DIRECT_NOT_FOUND');
    return this.#summary(row);
  }
  assets({actor,clientRef,project,version,after=0}){
    this.#directory.assertOwner(actor);
    if(!Number.isSafeInteger(after)||after<0||!ROOT.test(project)||!ROOT.test(version)||!REF.test(clientRef))throw Error('INVALID_CATALOG_QUERY');
    const rows=this.#store.db.prepare("SELECT i.rowid AS cursor,p.model_name,i.name,i.size,i.sha256,i.src,i.dst,i.state,i.id FROM direct_projects p JOIN direct_members m ON m.project_id=p.id JOIN direct_transfer_intents i ON i.id=m.id WHERE i.tenant=? AND i.owner=? AND i.client_ref=? AND p.project=? AND p.version=? AND m.entry_type='file' AND i.rowid>? ORDER BY i.rowid LIMIT 100")
      .all(actor.tenantId,actor.id,clientRef,project,version,after);
    return {project,version,assets:rows.map(r=>({model_name:r.model_name,name:r.name,sha256:r.sha256,size_bytes:r.size,
      inspected_source:r.src,verified_destination:r.state==='DELIVERED'?r.dst:null,state:r.state,request_id:r.id})),
      next_cursor:rows.length===100?rows.at(-1).cursor:null};
  }
  list(actor){
    this.#directory.assertOwner(actor);
    return this.#store.db.prepare('SELECT * FROM direct_transfer_intents WHERE tenant=? AND owner=? AND id NOT IN (SELECT id FROM direct_members) ORDER BY created DESC LIMIT 50')
      .all(actor.tenantId,actor.id).map(row=>{
        const view=this.#summary(row,true);
        return {...view,click_allowed:this.#clickAllowed(view)};
      });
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
