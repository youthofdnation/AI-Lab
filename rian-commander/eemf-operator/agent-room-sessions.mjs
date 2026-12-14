/**
 * Local-only, explicitly approved native CLI session continuity.
 * Never scans chat history, never accepts a session ID from a room prompt,
 * never publishes session IDs. Initial release is read-only, opt-in.
 */
import {createHash,createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {existsSync,realpathSync,lstatSync,readFileSync,openSync,closeSync} from 'node:fs';
import {dirname,resolve,relative,isAbsolute,sep} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

export const SESSION_CAPABILITY='continuity-v1';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SUPPORTED=new Set(['claude-code','codex']);
const sha=v=>createHash('sha256').update(v).digest('hex');
const assert=(ok,code)=>{if(!ok)throw Error(code);};
const inside=(root,p)=>{const r=relative(root,p);return r===''||(!isAbsolute(r)&&r!=='..'&&!r.startsWith('..'+sep));};
const exactPath=p=>process.platform==='win32'?realpathSync(p).toLowerCase():realpathSync(p);

function privateFile(path,root,{create=false}={}){
  assert(typeof path==='string'&&isAbsolute(path),'SESSION_PRIVATE_PATH_REQUIRED');
  const full=resolve(path),parent=realpathSync(dirname(full));
  assert(!inside(root,parent),'SESSION_STORE_IN_WORKSPACE');
  const parentInfo=lstatSync(parent);
  assert(parentInfo.isDirectory()&&!parentInfo.isSymbolicLink(),'SESSION_PRIVATE_DIRECTORY_REQUIRED');
  if(process.platform!=='win32')assert((parentInfo.mode&0o077)===0,'SESSION_DIRECTORY_PERMISSIONS');
  if(!existsSync(full)&&create){const fd=openSync(full,'wx',0o600);closeSync(fd);}
  const st=lstatSync(full);
  assert(st.isFile()&&!st.isSymbolicLink(),'SESSION_FILE_INVALID');
  assert(!inside(root,realpathSync(full)),'SESSION_STORE_IN_WORKSPACE');
  if(process.platform!=='win32')assert((st.mode&0o077)===0,'SESSION_FILE_PERMISSIONS');
  return full;
}

function bindingScope(b){
  return [b.tenant_id,b.owner_id,b.project_id,b.room_id,b.participant_id,b.provider,b.worker_id,b.workspace_realpath,b.sandbox,b.cli_version];
}
export function validateSessionSpec(session,sandbox){
  if(session==null)return null;
  assert(sandbox==='read-only','SESSION_WRITE_NOT_QUALIFIED');
  assert(session.mode==='new'||session.mode==='resume','SESSION_MODE_INVALID');
  assert(session.mode==='new'?session.sessionId==null:UUID.test(session.sessionId||''),'SESSION_ID_INVALID');
  return session;
}

export function sessionArgs(provider,session,{cwd,model='',effort='',outFile}={}){
  validateSessionSpec(session,'read-only');
  assert(session&&SUPPORTED.has(provider),'SESSION_PROVIDER_NOT_QUALIFIED');
  assert(typeof cwd==='string'&&cwd.length>0,'SESSION_WORKSPACE_REQUIRED');
  if(provider==='claude-code'){
    const args=['-p','--output-format','json','--permission-mode','plan','--tools','Read,Glob,Grep','--restricted','--strict-mcp-config'];
    if(model)args.push('--model',model);
    if(effort)args.push('--effort',effort);
    if(session.mode==='resume')args.push('--resume',session.sessionId);
    return args;
  }
  assert(typeof outFile==='string'&&outFile.length>0,'SESSION_OUTPUT_REQUIRED');
  if(session.mode==='resume'){
    const args=['-a','never','-s','read-only','exec','resume','--json','--skip-git-repo-check','-o',outFile];
    if(model)args.push('-m',model);
    args.push(session.sessionId,'-');
    return args;
  }
  const args=['-a','never','exec','--json','--sandbox','read-only','--skip-git-repo-check','-C',cwd,'-o',outFile];
  if(model)args.push('-m',model);
  args.push('-');
  return args;
}

/** The manifest is installed only by the local owner. Never read room-provided paths. */
export class LocalSessionRegistry{
  #db;#key;#bindings;#root;#worker;#clock;#manifestPath;#manifestDigest;
  constructor({manifestPath,statePath,secret,workerId,approvedRoot,clock=()=>Date.now()}){
    assert(typeof secret==='string'&&secret.length>=24,'SESSION_LOCAL_KEY_REQUIRED');
    this.#root=realpathSync(approvedRoot);
    this.#worker=workerId;
    this.#clock=clock;
    const manifestFile=privateFile(manifestPath,this.#root);
    const raw=readFileSync(manifestFile,'utf8');
    this.#manifestPath=manifestFile;
    this.#manifestDigest=sha(raw);
    assert(Buffer.byteLength(raw)<=64000,'SESSION_MANIFEST_TOO_LARGE');
    const manifest=JSON.parse(raw);
    assert(manifest.version===1&&Array.isArray(manifest.bindings)&&manifest.bindings.length<=50,'SESSION_MANIFEST_INVALID');
    const keys=new Set(),ids=new Set();
    this.#bindings=manifest.bindings.map(b=>{
      assert(b&&typeof b==='object'&&bindingScope(b).every(v=>typeof v==='string'&&v.length>0&&v.length<=500),'SESSION_BINDING_INVALID');
      assert(UUID.test(b.room_id)&&UUID.test(b.participant_id)&&SUPPORTED.has(b.provider)&&b.worker_id===workerId,'SESSION_BINDING_SCOPE');
      assert(b.sandbox==='read-only','SESSION_WRITE_NOT_QUALIFIED');
      assert(Number.isInteger(b.approved_until)&&b.approved_until>Math.floor(clock()/1000)&&b.approved_until<=Math.floor(clock()/1000)+30*86400,'SESSION_APPROVAL_EXPIRED');
      assert(b.mode==='new'||b.mode==='existing','SESSION_MODE_INVALID');
      assert(b.mode==='new'?b.session_id==null:(UUID.test(b.session_id||'')&&b.native_idle_confirmed===true),'SESSION_OWNER_BINDING_REQUIRED');
      const real=realpathSync(b.workspace_realpath);
      assert(inside(this.#root,real)&&lstatSync(real).isDirectory(),'SESSION_WORKSPACE_SCOPE');
      assert(exactPath(b.workspace_realpath)===exactPath(real),'SESSION_WORKSPACE_SCOPE');
      const key=sha(JSON.stringify(bindingScope(b)));
      const roomKey=b.room_id+':'+b.participant_id;
      assert(!keys.has(roomKey),'SESSION_DUPLICATE_BINDING');keys.add(roomKey);
      if(b.session_id){const id=b.provider+':'+b.session_id.toLowerCase();assert(!ids.has(id),'SESSION_DUPLICATE_ID');ids.add(id);}
      return {...b,key,realpath:real,approvalFingerprint:sha(JSON.stringify([b.mode,b.session_id||null]))};
    });
    const dbFile=privateFile(statePath,this.#root,{create:true});
    assert(dbFile!==manifestFile,'SESSION_STORE_CONFLICT');
    this.#key=createHash('sha256').update('RIAN-LOCAL-SESSION-V1\0').update(secret).digest();
    this.#db=new DatabaseSync(dbFile);
    this.#db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=DELETE; CREATE TABLE IF NOT EXISTS bindings (k TEXT PRIMARY KEY, approval TEXT NOT NULL, state TEXT NOT NULL, task TEXT, nonce BLOB, tag BLOB, cipher BLOB)");
  }
  close(){this.#db.close();}
  #seal(id,key){
    if(!id)return [null,null,null];
    const nonce=randomBytes(12),c=createCipheriv('aes-256-gcm',this.#key,nonce);
    c.setAAD(Buffer.from(key));
    const cipher=Buffer.concat([c.update(id,'utf8'),c.final()]);
    return [nonce,c.getAuthTag(),cipher];
  }
  #open(row,key){
    if(!row.cipher)return null;
    try{const d=createDecipheriv('aes-256-gcm',this.#key,Buffer.from(row.nonce));d.setAAD(Buffer.from(key));d.setAuthTag(Buffer.from(row.tag));return Buffer.concat([d.update(Buffer.from(row.cipher)),d.final()]).toString('utf8');}
    catch{throw Error('SESSION_STATE_UNREADABLE');}
  }
  #tx(fn){this.#db.exec('BEGIN IMMEDIATE');try{const r=fn();this.#db.exec('COMMIT');return r;}catch(e){this.#db.exec('ROLLBACK');throw e;}}
  #manifestCurrent(){
    try{return sha(readFileSync(privateFile(this.#manifestPath,this.#root),'utf8'))===this.#manifestDigest;}catch{return false;}
  }
  readyBindings(provider,version){
    if(!this.#manifestCurrent())return [];
    return this.#bindings.filter(b=>b.provider===provider&&b.cli_version===version&&b.approved_until>Math.floor(this.#clock()/1000)).filter(b=>{
      const r=this.#db.prepare('SELECT state,approval FROM bindings WHERE k=?').get(b.key);
      return !r||(r.state==='READY'&&r.approval===b.approvalFingerprint);
    }).map(b=>({room_id:b.room_id,participant_id:b.participant_id}));
  }
  acquire({room,participant,task,cwd,version}){
    assert(this.#manifestCurrent(),'SESSION_APPROVAL_CHANGED');
    const b=this.#bindings.find(x=>x.room_id===room.room_id&&x.participant_id===participant.participant_id);
    assert(b,'SESSION_OWNER_BINDING_REQUIRED');
    assert(b.tenant_id===room.tenant_id&&b.owner_id===room.owner_id&&b.project_id===room.project_id&&b.provider===participant.provider&&b.worker_id===this.#worker&&b.sandbox===participant.sandbox&&b.cli_version===version,'SESSION_SCOPE_MISMATCH');
    assert(b.approved_until>Math.floor(this.#clock()/1000),'SESSION_APPROVAL_EXPIRED');
    assert(room.workspace_path&&exactPath(cwd)===exactPath(b.realpath),'SESSION_WORKSPACE_SCOPE');
    assert(UUID.test(task.task_id),'SESSION_TASK_INVALID');
    return this.#tx(()=>{
      const row=this.#db.prepare('SELECT * FROM bindings WHERE k=?').get(b.key);
      let id=b.session_id||null;
      if(row){
        assert(row.approval===b.approvalFingerprint,'SESSION_APPROVAL_CHANGED');
        assert(row.state==='READY','SESSION_BUSY_OR_BLOCKED');
        id=this.#open(row,b.key);
        assert(UUID.test(id||''),'SESSION_ID_MISSING');
        this.#db.prepare("UPDATE bindings SET state='LOCKED',task=? WHERE k=?").run(task.task_id,b.key);
      }else{
        let nonce=null,tag=null,cipher=null;
        if(id){const a=this.#seal(id,b.key);nonce=a[0];tag=a[1];cipher=a[2];}
        this.#db.prepare("INSERT INTO bindings(k,approval,state,task,nonce,tag,cipher) VALUES(?,?,'LOCKED',?,?,?,?)").run(b.key,b.approvalFingerprint,task.task_id,nonce,tag,cipher);
      }
      return {bindingKey:b.key,taskId:task.task_id,mode:id?'resume':'new',sessionId:id};
    });
  }
  settle(lease,{ok,sessionId}){
    return this.#tx(()=>{
      const row=this.#db.prepare('SELECT * FROM bindings WHERE k=?').get(lease.bindingKey);
      assert(row&&row.state==='LOCKED'&&row.task===lease.taskId,'SESSION_LEASE_MISMATCH');
      const b=this.#bindings.find(x=>x.key===lease.bindingKey);
      const valid=this.#manifestCurrent()&&b&&b.approved_until>Math.floor(this.#clock()/1000)&&row.approval===b.approvalFingerprint&&ok===true&&UUID.test(sessionId||'')&&(!lease.sessionId||lease.sessionId.toLowerCase()===sessionId.toLowerCase());
      if(!valid){this.#db.prepare("UPDATE bindings SET state='BLOCKED',task=NULL WHERE k=?").run(lease.bindingKey);return false;}
      const a=this.#seal(sessionId,lease.bindingKey);
      this.#db.prepare("UPDATE bindings SET state='READY',task=NULL,nonce=?,tag=?,cipher=? WHERE k=?").run(a[0],a[1],a[2],lease.bindingKey);
      return true;
    });
  }
}
