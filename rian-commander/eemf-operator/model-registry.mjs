/** Project-scoped release catalog. Enrollments and export evidence come from operator configuration. */
import {createHash,timingSafeEqual} from 'node:crypto';
import {safeTransferPath} from './transfer-intents.mjs';

const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const scopeOf=p=>JSON.stringify([p.tenant,p.owner,p.client_ref,p.project]);
const refOk=v=>typeof v==='string'&&/^[a-f0-9]{16,64}$/.test(v);
const tag=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,64}$/.test(v);
const label=v=>typeof v==='string'&&v.length>0&&v.length<=256&&!/[\x00-\x1f]/.test(v);
const sha=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const bytes=v=>Number.isSafeInteger(v)&&v>=0;
const denied=()=>{throw Error('ACCESS_DENIED');};
function array(v,max){return Array.isArray(v)&&v.length<=max;}
function valid(ok){if(!ok)throw Error('INVALID_MODEL_REGISTRY');}
function fields(obj,names){
  if(!obj||typeof obj!=='object'||Array.isArray(obj)||Object.keys(obj).some(k=>!names.includes(k)))throw Error('INVALID_ARGUMENTS');
}
const keyOf=r=>JSON.stringify([r.model_id,r.version]);
const eligible=r=>['RIAN','LICENSED'].includes(r.ownership)&&label(r.license)&&label(r.rights_ref);

function transferPolicy(r,s,t){
  return digest([r.rights_ref,r.license,r.ownership,r.central_device,s.device,s.root,s.role,s.volume_id,t.device,t.root,t.role,t.volume_id]);
}

function releaseRecord(r,locations){
  valid(tag(r.model_id)&&tag(r.version)&&label(r.name)&&label(r.format)&&label(r.precision)&&
    ['MODEL','CHECKPOINT'].includes(r.kind)&&label(r.source)&&label(r.gpu)&&bytes(r.min_vram_bytes)&&
    ['RIAN','LICENSED','COMPANY','CUSTOMER','UNKNOWN'].includes(r.ownership)&&
    (r.license===null||label(r.license))&&(r.rights_ref===null||label(r.rights_ref))&&
    (!r.code_revision||label(r.code_revision))&&(!r.dataset_ref||label(r.dataset_ref)));
  valid(locations.get(r.central_device)?.role==='CENTRAL'&&array(r.files,240)&&r.files.length&&array(r.allowed_routes,128));
  const directory=safeTransferPath(r.folder).path;
  const seen=new Set(),files=r.files.map(f=>{
    const path=safeTransferPath(f.path).path;
    valid(bytes(f.size_bytes)&&sha(f.sha256)&&!seen.has(path.toLowerCase()));
    seen.add(path.toLowerCase());
    return {path,size_bytes:f.size_bytes,sha256:f.sha256};
  }).sort((a,b)=>a.path<b.path?-1:1);
  for(const f of files){
    safeTransferPath([r.version,directory,f.path].join('/'));
    const parts=f.path.toLowerCase().split('/');
    while(parts.pop()&&parts.length)valid(!seen.has(parts.join('/')));
  }
  const size=files.reduce((n,f)=>n+f.size_bytes,0);
  valid(size<=512*1024**3);
  for(const route of r.allowed_routes){
    valid(Array.isArray(route)&&route.length===2&&route[0]!==route[1]&&route.every(id=>locations.has(id))&&
      route.includes(r.central_device)&&route.some(id=>locations.get(id).role==='COMPUTE'));
  }
  const manifest_sha256=digest(files);
  return {...r,folder:directory,files,size_bytes:size,manifest_sha256,sha256:files.length===1?files[0].sha256:manifest_sha256};
}

export class ModelRegistry {
  #store; #directory; #projects=new Map(); #clock; #clients=[];
  constructor({store,directory,projects,clock=()=>Date.now()}){
    this.#store=store;this.#directory=directory;this.#clock=clock;
    valid(array(projects,128)&&projects.length);
    store.transaction(()=>{
      for(const raw of projects){
        const p=structuredClone(raw);
        valid(label(p.tenant)&&label(p.owner)&&refOk(p.client_ref)&&tag(p.project)&&array(p.locations,64)&&p.locations.length&&array(p.releases,1024));
        valid(sha(p.token_sha256)&&!this.#clients.some(c=>c.hash.toString('hex')===p.token_sha256));
        this.#clients.push({hash:Buffer.from(p.token_sha256,'hex'),actor:directory.ownerFromVerifiedSession(p.tenant,p.owner),ref:p.client_ref,project:p.project});
        const scope=scopeOf(p),locations=new Map(),releases=new Map();
        valid(!this.#projects.has(scope));
        for(const node of p.locations){
          directory.assertDevice(p.tenant,node.device);
          valid(tag(node.root)&&['CENTRAL','COMPUTE'].includes(node.role)&&label(node.volume_id)&&!locations.has(node.device));
          locations.set(node.device,node);
        }
        for(const rawRelease of p.releases){
          const r=releaseRecord(rawRelease,locations),key=keyOf(r);
          valid(![...releases.keys()].some(id=>id.toLowerCase()===key.toLowerCase()));
          for(const file of r.files)safeTransferPath([p.project,r.model_id,r.version,r.folder,file.path].join('/'));
          const immutable=digest([r.model_id,r.name,r.version,r.kind,r.format,r.precision,r.source,r.code_revision??null,r.dataset_ref??null,r.folder,r.files]);
          store.db.prepare('INSERT OR IGNORE INTO model_versions(scope,release_key,fingerprint) VALUES(?,?,?)').run(scope,key,immutable);
          valid(store.db.prepare('SELECT fingerprint FROM model_versions WHERE scope=? AND release_key=?').get(scope,key).fingerprint===immutable);
          releases.set(key,r);
        }
        this.#projects.set(scope,{...p,scope,locations,releases});
      }
    });
  }
  #now(){return Math.floor(this.#clock()/1000);}
  authenticate(header){
    const match=typeof header==='string'&&/^Bearer ([A-Za-z0-9_-]{40,256})$/.exec(header);
    if(!match)denied();
    const hash=createHash('sha256').update(match[1]).digest();
    return this.#clients.find(c=>timingSafeEqual(hash,c.hash))??denied();
  }
  #scope(actor,ref,project){
    this.#directory.assertOwner(actor);
    return this.#projects.get(scopeOf({tenant:actor.tenantId,owner:actor.id,client_ref:ref,project}))??denied();
  }
  #copy(scope,key,device,volume){
    return this.#store.db.prepare('SELECT verification,verified_at,layout,execution,execution_at FROM model_copies WHERE scope=? AND release_key=? AND device=? AND volume=?').get(scope,key,device,volume);
  }
  #publicCopy(p,key,n){
    const copy=this.#copy(p.scope,key,n.device,n.volume_id);
    return {device:n.device,storage_root:n.root,role:n.role==='COMPUTE'?'EXECUTION_CACHE':p.releases.get(key).central_device===n.device?'ORIGINAL':'CENTRAL_STORAGE',
      verification:copy?.verification??'UNKNOWN',verified_at:copy?.verified_at??null,
      execution:copy?.execution_at&&this.#now()-copy.execution_at<=300?copy.execution:'UNKNOWN',execution_at:copy?.execution_at??null};
  }
  models(actor,ref,args){
    fields(args,['project','model_id','version','after']);const p=this.#scope(actor,ref,args.project);
    const offset=args.after??0;if(!bytes(offset))throw Error('INVALID_ARGUMENTS');
    const all=[...p.releases.values()].filter(r=>(args.model_id===undefined||args.model_id===r.model_id)&&(args.version===undefined||args.version===r.version));
    return {models:all.slice(offset,offset+25).map(r=>{
      const key=keyOf(r);
      const last=this.#store.db.prepare('SELECT * FROM model_history WHERE scope=? AND release_key=? ORDER BY rowid DESC LIMIT 1').get(p.scope,key);
      return {project:p.project,model_id:r.model_id,name:r.name,version:r.version,kind:r.kind,format:r.format,precision:r.precision,
        size_bytes:r.size_bytes,sha256:r.sha256,manifest_sha256:r.manifest_sha256,file_count:r.files.length,...(args.model_id&&args.version?{files:r.files}:{}),
        source:r.source,code_revision:r.code_revision??null,dataset_ref:r.dataset_ref??null,license:r.license,ownership:r.ownership,
        rights_ref:r.rights_ref,central_device:r.central_device,central_root:p.locations.get(r.central_device).root,
        gpu:r.gpu,min_vram_bytes:r.min_vram_bytes,transfer_request:last?.request_id??null,
        transfer_state:last?this.#transferState(actor,ref,last):'NONE',
        copies:[...p.locations.values()].map(n=>this.#publicCopy(p,key,n))};
    }),next:offset+25<all.length?offset+25:null};
  }
  devices(actor,ref,args){
    fields(args,['project']);const p=this.#scope(actor,ref,args.project);
    return {devices:[...p.locations.values()].map(n=>{
      const sample=this.#store.db.prepare('SELECT payload,observed_at FROM model_devices WHERE scope=? AND device=? AND volume=?').get(p.scope,n.device,n.volume_id);
      return {device:n.device,role:n.role,root:n.root,volume_id:n.volume_id,
        resources:sample?JSON.parse(sample.payload):null,observed_at:sample?.observed_at??null,
        fresh:!!sample&&this.#now()-sample.observed_at<=300};
    })};
  }
  request(actor,ref,args){
    fields(args,['project','model_id','version','source','target','request_key']);
    const p=this.#scope(actor,ref,args.project),key=keyOf(args),r=p.releases.get(key);
    if(!r||!eligible(r)||!r.allowed_routes.some(([s,t])=>s===args.source&&t===args.target))denied();
    const s=p.locations.get(args.source),t=p.locations.get(args.target);
    const sourceCopy=this.#copy(p.scope,key,s.device,s.volume_id);
    const previous=this.#store.db.prepare('SELECT m.* FROM model_requests m JOIN direct_transfer_intents i ON i.id=m.request_id WHERE i.tenant=? AND i.owner=? AND i.request_key=?').get(p.tenant,p.owner,args.request_key);
    const layout=previous?.source_layout??sourceCopy?.layout;
    const directory=layout==='DELIVERED'?[p.project,r.model_id,r.version,r.folder].join('/'):r.folder;
    return this.direct.request({actor,clientRef:ref,sourceDeviceId:s.device,targetDeviceId:t.device,sourceRootId:s.root,
      targetRootId:t.root,sourcePath:directory,project:p.project,version:r.version,modelName:r.model_id,requestKey:args.request_key,
      registryBinding:{scope:p.scope,key,layout:directory===r.folder?'SOURCE':'DELIVERED',volume:t.volume_id,sourceVolume:s.volume_id,policySha:transferPolicy(r,s,t)}});
  }
  #transferState(actor,ref,last){
    if(last.terminal_state)return last.terminal_state;
    return this.direct.owns(last.request_id)?this.direct.status({actor,id:last.request_id,clientRef:ref}).state:'EXPIRED';
  }
  terminal(id,state){
    this.#store.db.prepare('UPDATE model_history SET terminal_state=? WHERE request_id=?').run(state,id);
  }
  bind(id,b){
    this.#store.db.prepare('INSERT INTO model_history(request_id,scope,release_key,created) VALUES(?,?,?,?)').run(id,b.scope,b.key,this.#now());
    this.#store.db.prepare('INSERT INTO model_requests(request_id,scope,release_key,source_layout,dst_volume,src_volume,policy_sha) VALUES(?,?,?,?,?,?,?)')
      .run(id,b.scope,b.key,b.layout,b.volume,b.sourceVolume,b.policySha);
  }
  binding(id){return this.#store.db.prepare('SELECT m.* FROM model_requests m WHERE m.request_id=coalesce((SELECT project_id FROM direct_members WHERE id=?),?)').get(id,id);}
  policy(row){
    const b=this.binding(row.id);if(!b)return null;
    const p=this.#projects.get(b.scope),r=p?.releases.get(b.release_key),s=p?.locations.get(row.src),t=p?.locations.get(row.dst);
    if(!r||!eligible(r)||s?.root!==row.source_root||t?.root!==row.target_root||s?.volume_id!==b.src_volume||t?.volume_id!==b.dst_volume||
      transferPolicy(r,s,t)!==b.policy_sha||!r.allowed_routes.some(([src,dst])=>src===row.src&&dst===row.dst))denied();
    return {b,p,r,s,t,sourceDir:b.source_layout==='SOURCE'?r.folder:[p.project,r.model_id,r.version,r.folder].join('/')};
  }
  approvalScope(row){
    try{
      const pol=this.policy(row);
      if(!pol)return undefined;
      return {destination:this.destination(pol,pol.sourceDir),source_volume:pol.s.volume_id,target_volume:pol.t.volume_id,
        source_role:pol.s.role,target_role:pol.t.role,ownership:pol.r.ownership,license:pol.r.license,rights_ref:pol.r.rights_ref,policy_sha:pol.b.policy_sha};
    }catch(e){if(e.message==='ACCESS_DENIED')return {revoked:true};throw e;}
  }
  destination(pol,path){
    if(path!==pol.sourceDir&&!path.startsWith(pol.sourceDir+'/'))denied();
    return safeTransferPath([pol.p.project,pol.r.model_id,pol.r.version,pol.r.folder].join('/')+path.slice(pol.sourceDir.length)).path;
  }
  validateManifest(pol,entries){
    if(!pol)return;
    const files=new Map(pol.r.files.map(f=>[pol.sourceDir+'/'+f.path,f])),dirs=new Set([pol.sourceDir]);
    for(const path of files.keys()){
      let parent=path.slice(0,path.lastIndexOf('/'));
      while(parent!==pol.sourceDir){dirs.add(parent);parent=parent.slice(0,parent.lastIndexOf('/'));}
    }
    if(entries.length!==files.size+dirs.size)throw Error('MODEL_MANIFEST_MISMATCH');
    for(const item of entries){
      const f=files.get(item.path);
      if(item.type==='directory'?!dirs.has(item.path):!f||item.size!==f.size_bytes||item.sha256!==f.sha256)throw Error('MODEL_MANIFEST_MISMATCH');
    }
  }
  #record(p,key,n,state,layout){
    this.#store.db.prepare(`INSERT INTO model_copies(scope,release_key,device,volume,verification,verified_at,layout) VALUES(?,?,?,?,?,?,?)
      ON CONFLICT(scope,release_key,device,volume) DO UPDATE SET verification=excluded.verification,verified_at=excluded.verified_at,layout=excluded.layout`)
      .run(p.scope,key,n.device,n.volume_id,state,this.#now(),layout);
  }
  rememberReuse(pol,id,entry){
    if(!pol||entry.type!=='file')return;
    const copies=this.#store.db.prepare("SELECT release_key,layout FROM model_copies WHERE scope=? AND device=? AND volume=? AND verification='SHA256_MATCH' ORDER BY verified_at DESC")
      .all(pol.p.scope,pol.t.device,pol.t.volume_id);
    for(const copy of copies){
      const r=pol.p.releases.get(copy.release_key);
      if(!r||!eligible(r))continue;
      const file=r.files.find(f=>f.sha256===entry.sha256&&f.size_bytes===entry.size);
      if(!file)continue;
      const base=copy.layout==='SOURCE'?r.folder:[pol.p.project,r.model_id,r.version,r.folder].join('/');
      const path=safeTransferPath(base+'/'+file.path).path;
      const enc=this.#store.encrypt(Buffer.from(path),'registry-reuse|'+id);
      this.#store.db.prepare('INSERT INTO model_reuse(member,release_key,cipher,iv,tag) VALUES(?,?,?,?,?)').run(id,copy.release_key,enc.cipher,enc.iv,enc.tag);
      break;
    }
  }
  reusePath(id,policy){
    const hint=this.#store.db.prepare('SELECT release_key,cipher,iv,tag FROM model_reuse WHERE member=?').get(id);
    if(hint&&!eligible(policy.p.releases.get(hint.release_key)??{}))denied();
    return hint?this.#store.decrypt(hint,'registry-reuse|'+id).toString('utf8'):null;
  }
  inspected(pol){if(pol)this.#record(pol.p,pol.b.release_key,pol.s,'SHA256_MATCH',pol.sourceDir===pol.r.folder?'SOURCE':'DELIVERED');}
  delivered(pol){if(pol)this.#record(pol.p,pol.b.release_key,pol.t,'SHA256_MATCH','DELIVERED');}
  receipt(actor,ref,args,cancel=false){
    fields(args,['project','request_id']);const p=this.#scope(actor,ref,args.project);
    const last=this.#store.db.prepare('SELECT * FROM model_history WHERE scope=? AND request_id=?').get(p.scope,args.request_id);
    if(!last)denied();
    if(!this.direct.owns(last.request_id)){
      if(cancel)throw Error('DIRECT_STATE_CHANGED');
      return {request_id:last.request_id,state:this.#transferState(actor,ref,last),archived:true};
    }
    return cancel?this.direct.cancel(actor,args.request_id,ref):this.direct.status({actor,id:args.request_id,clientRef:ref});
  }
  observe(actor,args){
    fields(args,['project','root','volume_id','resources','models']);
    this.#directory.assertAgent(actor,actor.tenantId,actor.deviceId);
    const scopes=[...this.#projects.values()].filter(p=>p.tenant===actor.tenantId&&p.project===args.project&&p.locations.get(actor.deviceId)?.root===args.root&&p.locations.get(actor.deviceId)?.volume_id===args.volume_id);
    if(!scopes.length)denied();
    const g=args.resources;fields(g,['gpu','vram_bytes','free_bytes','total_bytes','mounted','worker','worker_installed']);
    if(!(g.gpu===null||label(g.gpu))||!(g.vram_bytes===null||bytes(g.vram_bytes))||
      typeof g.mounted!=='boolean'||!(g.worker_installed==null||typeof g.worker_installed==='boolean')||!['READY','MISSING','UNKNOWN'].includes(g.worker)||
      !(g.mounted?bytes(g.free_bytes)&&bytes(g.total_bytes)&&g.free_bytes<=g.total_bytes:g.free_bytes===null&&g.total_bytes===null)||
      !array(args.models,128))throw Error('INVALID_DEVICE_OBSERVATION');
    return this.#store.transaction(()=>{
      for(const p of scopes){
        const node=p.locations.get(actor.deviceId);
        this.#store.db.prepare('INSERT INTO model_devices(scope,device,volume,payload,observed_at) VALUES(?,?,?,?,?) ON CONFLICT(scope,device,volume) DO UPDATE SET payload=excluded.payload,observed_at=excluded.observed_at')
          .run(p.scope,node.device,node.volume_id,JSON.stringify(g),this.#now());
        if(!g.mounted)this.#store.db.prepare("UPDATE model_copies SET verification='VOLUME_UNAVAILABLE',verified_at=?,execution='UNKNOWN',execution_at=? WHERE scope=? AND device=? AND volume=?")
          .run(this.#now(),this.#now(),p.scope,node.device,node.volume_id);
        for(const item of args.models){
          fields(item,['model_id','version','files','layout','execution']);
          const key=keyOf(item),r=p.releases.get(key);if(!r)continue;
          if(!['SOURCE','DELIVERED'].includes(item.layout)||!array(item.files,240)||!['UNKNOWN','STOPPED','RUNNING'].includes(item.execution))throw Error('INVALID_DEVICE_OBSERVATION');
          const files=item.files.map(f=>{fields(f,['path','size_bytes','sha256']);if(!label(f.path)||!bytes(f.size_bytes)||!sha(f.sha256))throw Error('INVALID_DEVICE_OBSERVATION');return {path:f.path,size_bytes:f.size_bytes,sha256:f.sha256};}).sort((a,b)=>a.path<b.path?-1:1);
          const state=!g.mounted?'VOLUME_UNAVAILABLE':digest(files)===r.manifest_sha256?'SHA256_MATCH':'MISSING_OR_MISMATCH';
          this.#record(p,key,node,state,item.layout);
          this.#store.db.prepare('UPDATE model_copies SET execution=?,execution_at=? WHERE scope=? AND release_key=? AND device=? AND volume=?')
            .run(state==='SHA256_MATCH'?item.execution:'UNKNOWN',this.#now(),p.scope,key,node.device,node.volume_id);
        }
      }
      return {accepted:true};
    });
  }
}
