/**
 * RIAN Commander V2 durable long-running job queue (staging service only).
 *
 * Replaces the legacy Relay's ~28 second synchronous wait (112 x 250 ms) with:
 *   request -> job_id immediately -> owner approval (browser, password) or an
 *   exact-scope standing grant -> agent claim with a secret lease token ->
 *   heartbeats with bounded progress -> encrypted result stored durably.
 *
 * Safety properties
 *  - Tenant/owner/device scoped through TenantDirectory; other tenants get
 *    JOB_NOT_FOUND, never a hint that a job exists.
 *  - A job is dispatched at most once. It is never re-queued after a claim, a
 *    restart, a lease loss or a failure. Lost leases become UNKNOWN_DO_NOT_RETRY.
 *  - A server restart keeps RUNNING jobs RUNNING and grants the agent a short
 *    grace period, so a 15 minute mail sync survives a redeploy and its result is
 *    still collected. Only the holder of the lease token can report progress or
 *    the result, so a duplicate or stale agent cannot complete someone else's run.
 *  - Duplicate prevention: per-owner request keys, plus one active job per
 *    (tenant, device, lock group) - e.g. only one mail index sync at a time.
 *  - Approvals expire, can be cancelled, and standing grants are bound to the
 *    exact (device, kind, canonical params) hash with a run and time budget.
 *  - Params and results are AES-256-GCM encrypted at rest (StagingSqlite).
 *    Audit rows hold IDs and event names only.
 */
import {randomUUID,randomBytes,createHash,timingSafeEqual} from 'node:crypto';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {StagingSqlite} from './staging-sqlite.mjs';
import {LongJobKinds} from './long-job-kinds.mjs';
import {FleetPolicy,verifyGpuRelease} from './fleet-policy.mjs';
import {classify,scopeCovers} from './exec-policy.mjs';

const KEY=/^[A-Za-z0-9_-]{16,80}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STAGE=/^[a-z][a-z0-9_]{0,31}$/;
const sha=x=>createHash('sha256').update(x).digest('hex');
const ACTIVE=['AWAITING_APPROVAL','QUEUED','RUNNING','CANCEL_REQUESTED'];
const RUNNING=['RUNNING','CANCEL_REQUESTED'];
const OUTCOMES={SUCCEEDED:'SUCCEEDED',FAILED:'FAILED',CANCELLED:'CANCELLED',TIMED_OUT:'TIMED_OUT',INTERRUPTED:'INTERRUPTED'};
const TERMINAL=new Set(['SUCCEEDED','FAILED','CANCELLED','TIMED_OUT','INTERRUPTED','APPROVAL_CANCELLED','APPROVAL_EXPIRED','EXPIRED','UNKNOWN_DO_NOT_RETRY']);
/** The owner's approval modes for one device (unified approval). No stored mode: grants apply as before. */
export const APPROVAL_MODES=Object.freeze(['ASK','AUTO','DENY']);
export const LONG_JOB_LIMITS=Object.freeze({approvalTtlSeconds:900,queueTtlSeconds:21600,bootGraceSeconds:180,maxOpenPerDevice:5,maxResultBytes:100000,onlineSeconds:60,lateResultSeconds:86400,grantMaxMinutes:1440,grantMaxRuns:50,mailBodyRetentionSeconds:3600});
const placeholder=(n)=>Array(n).fill('?').join(',');
// Remote execution: newest output kept per job, how long output outlives the job, input limits.
const EXEC_OUTPUT_KEEP=2*1024*1024,EXEC_OUTPUT_RETENTION=86400,EXEC_INPUT_MAX=16384,EXEC_INPUT_ITEMS=1024;
const STREAMS=['stdout','stderr','system'];

/** Korean guidance shown to ChatGPT so it never asks the user to rerun PowerShell or to retry blindly. */
export function longJobGuidance(state){
  return ({
    AWAITING_APPROVAL:'소유자 승인 대기 중입니다. approval_url을 브라우저에서 열어 정확한 범위를 확인하고 승인하세요. 아직 아무것도 실행되지 않았습니다.',
    QUEUED:'승인 완료, PC 에이전트가 가져가기를 기다리는 중입니다. PC가 꺼져 있으면 켜지는 즉시 실행됩니다.',
    RUNNING:'PC에서 실행 중입니다. 진행률은 job_status로 확인하세요. 같은 작업을 다시 요청하지 마세요.',
    CANCEL_REQUESTED:'취소를 요청했습니다. PC 에이전트가 안전한 지점에서 중단하면 CANCELLED로 바뀝니다.',
    SUCCEEDED:'완료되었습니다. result에 결과가 있습니다.',
    FAILED:'PC에서 실패로 끝났습니다. result의 오류 코드를 확인하세요. 자동 재시도하지 않습니다.',
    CANCELLED:'취소되었습니다.',
    TIMED_OUT:'승인된 최대 실행 시간을 넘겨 PC에서 중단했습니다.',
    INTERRUPTED:'PC 에이전트가 재시작되는 동안 실행 프로세스가 끝나 결과를 확인할 수 없습니다. 중복 위험이 없는지 확인한 뒤 새로 요청하세요.',
    APPROVAL_CANCELLED:'승인 요청이 취소되었습니다. 실행되지 않았습니다.',
    APPROVAL_EXPIRED:'승인 요청이 만료되었습니다. 실행되지 않았습니다.',
    EXPIRED:'승인 후 PC가 정해진 시간 안에 작업을 가져가지 않아 만료되었습니다. 실행되지 않았습니다.',
    UNKNOWN_DO_NOT_RETRY:'PC와의 연결이 끊겨 실행 여부를 알 수 없습니다. 같은 작업을 자동 재시도하지 마세요. 늦게 도착한 결과는 자동으로 반영됩니다.'
  })[state]||'상태를 확인할 수 없습니다.';
}

export class LongJobQueue {
  #store;#directory;#kinds;#clock;#limits;#deviceKinds;#fleet;
  /**
   * deviceKinds (optional): Map/entries of deviceId -> allowed kind names. A listed device can
   * only be asked for those kinds (server-side, before any approval page); unlisted devices keep
   * every configured kind. The PC agent still enforces its own local allowlist independently.
   *
   * fleet (optional FleetPolicy): turns on pool scheduling. Then the policy is the device
   * allowlist (a device outside it gets nothing), the denylist is checked on every request and
   * claim, a device runs at most `maxConcurrent` jobs and `gpuSlots` GPU jobs at once (the rest
   * wait QUEUED, highest priority first), and a finished GPU job gets a memory hand-back verdict.
   */
  constructor({directory,store,kinds=new LongJobKinds(),clock=()=>Date.now(),limits={},deviceKinds=null,fleet=null}){
    if(!(directory instanceof TenantDirectory)||!(store instanceof StagingSqlite)||!(kinds instanceof LongJobKinds)||typeof clock!=='function')throw Error('INVALID_LONG_JOB_QUEUE');
    if(fleet!==null&&!(fleet instanceof FleetPolicy))throw Error('INVALID_LONG_JOB_QUEUE');
    if(fleet&&deviceKinds)throw Error('FLEET_POLICY_OWNS_DEVICE_KINDS');
    this.#store=store;this.#directory=directory;this.#kinds=kinds;this.#clock=clock;this.#fleet=fleet;
    this.#limits=Object.freeze({...LONG_JOB_LIMITS,...limits});
    this.#deviceKinds=new Map();
    const known=new Set(kinds.names());
    for(const [device,list] of fleet?fleet.deviceKinds():deviceKinds instanceof Map?deviceKinds:Object.entries(deviceKinds||{})){
      if(typeof device!=='string'||!Array.isArray(list)||!list.length||!list.every(k=>typeof k==='string'&&known.has(k)))throw Error('INVALID_DEVICE_KINDS');
      this.#deviceKinds.set(device,new Set(list));
    }
  }
  #kindAllowed(deviceId,kind){
    if(kind==='storage.inventory'&&!this.#deviceKinds.get(deviceId)?.has(kind))return false;

    if(this.#fleet){if(this.#fleet.isDenied(deviceId))return false;return !!this.#deviceKinds.get(deviceId)?.has(kind);}
    const allowed=this.#deviceKinds.get(deviceId);return !allowed||allowed.has(kind);
  }
  get kinds(){return this.#kinds;}
  get fleet(){return this.#fleet;}
  get limits(){return this.#limits;}
  #now(){return Math.floor(this.#clock()/1000);}
  #db(){return this.#store.db;}
  #aad(kind,j){return 'long-job-'+kind+'|'+j.tenant+'|'+j.id;}
  #params(j){return JSON.parse(this.#store.decrypt({cipher:j.params_cipher,iv:j.params_iv,tag:j.params_tag},this.#aad('params',j)).toString('utf8'));}
  #result(j){
    if(j.result_cipher===null||j.result_cipher===undefined)return null;
    return JSON.parse(this.#store.decrypt({cipher:j.result_cipher,iv:j.result_iv,tag:j.result_tag},this.#aad('result',j)).toString('utf8'));
  }
  #audit(j,actorId,event){this.#store.audit(j.tenant,actorId,j.id,event,this.#now());}
  #row(id){return this.#db().prepare('SELECT * FROM long_jobs WHERE id=?').get(id);}
  /** Storage inventory grants are bound to the requesting client (spec_sha includes client_ref). */
  #grantAllowed(j,kind,params){
    const g=typeof kind.grantableFor==='function'?kind.grantableFor(params===undefined?this.#params(j):params)===true:!!kind.grantable;
    return g&&!(j.kind==='storage.inventory'&&!j.client_ref);
  }
  // A kind may decide these from its params (dev.test_shard: SALPION's repo form needs a passkey every time;
  // exec.run: only a dangerous command needs one, an ordinary one is approved with a click).
  #passkeyOnly(kind,params){return typeof kind.passkeyOnlyFor==='function'?kind.passkeyOnlyFor(params)===true:kind.passkeyOnly===true;}
  #runtime(kind,params){return typeof kind.runtimeFor==='function'?Math.min(kind.maxRuntimeSeconds,kind.runtimeFor(params)):kind.maxRuntimeSeconds;}
  #label(kind,params){return typeof kind.labelFor==='function'&&params?kind.labelFor(params):kind.label;}
  #lockGroup(kind,params){return typeof kind.lockGroupFor==='function'?kind.lockGroupFor(params):kind.lockGroup;}
  #expired(kind,params){return typeof kind.expiredFor==='function'&&kind.expiredFor(params)===true;}
  #execGrant(id){return typeof id==='string'?this.#db().prepare('SELECT * FROM exec_grants WHERE id=?').get(id):undefined;}
  #execScope(g){return JSON.parse(this.#store.decrypt({cipher:g.scope_cipher,iv:g.scope_iv,tag:g.scope_tag},'exec-grant|'+g.tenant+'|'+g.id).toString('utf8'));}
  /**
   * The first active session of this owner and device whose scope covers the request, or null. A session is bound
   * to the OAuth client whose request created it (the source job's client reference), like a center grant.
   */
  #matchExecGrant(actor,deviceId,kind,params,now,clientRef){
    const rows=this.#db().prepare("SELECT g.*,lj.client_ref AS source_client FROM exec_grants g LEFT JOIN long_jobs lj ON lj.id=g.source_job WHERE g.tenant=? AND g.owner=? AND g.device=? AND g.state='ACTIVE' AND g.expires>? AND g.runs_left>0 ORDER BY g.expires")
      .all(actor.tenantId,actor.id,deviceId,now);
    return rows.find(g=>(!g.source_client||g.source_client===clientRef)&&scopeCovers(this.#execScope(g),kind,params).covered)||null;
  }
  #ownedRow(actor,jobId){
    this.#directory.assertOwner(actor);
    if(typeof jobId!=='string'||!UUID.test(jobId))throw Error('JOB_NOT_FOUND');
    const j=this.#db().prepare('SELECT * FROM long_jobs WHERE id=? AND tenant=?').get(jobId,actor.tenantId);
    if(!j)throw Error('JOB_NOT_FOUND');
    return j;
  }
  #agentRow(actor,jobId){
    this.#directory.assertActor(actor);
    if(actor.kind!=='agent'||typeof jobId!=='string'||!UUID.test(jobId))throw Error('JOB_NOT_FOUND');
    const j=this.#db().prepare('SELECT * FROM long_jobs WHERE id=? AND tenant=? AND device=?').get(jobId,actor.tenantId,actor.deviceId);
    if(!j)throw Error('JOB_NOT_FOUND');
    return j;
  }
  #leaseOK(j,token){
    if(typeof token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(token)||typeof j.lease_sha!=='string')return false;
    return timingSafeEqual(Buffer.from(sha(token),'hex'),Buffer.from(j.lease_sha,'hex'));
  }
  #summary(j,{withResult=true}={}){
    const terminal=TERMINAL.has(j.state);
    let params=null;try{params=this.#params(j);}catch{params=null;}
    const kind=(()=>{try{return this.#kinds.get(j.kind);}catch{return null;}})();
    return {job_id:j.id,device:j.device,kind:j.kind,label:(kind&&this.#label(kind,params))||j.kind,params,state:j.state,terminal,
      created_at:j.created,approval_expires_at:j.state==='AWAITING_APPROVAL'?j.approval_expires:null,
      approved_at:j.approved_at,started_at:j.started,heartbeat_at:j.heartbeat_at,finished_at:j.finished,
      run_deadline:j.run_deadline,via_standing_grant:!!j.grant_id,
      progress:j.progress_pct===null&&j.progress_stage===null?null:{percent:j.progress_pct,stage:j.progress_stage,done:j.progress_done,total:j.progress_total},
      outcome:j.outcome,exit_code:j.exit_code,
      result:withResult&&terminal?this.#result(j):null,
      result_purged:terminal&&j.kind==='mail.read'&&j.result_cipher===null&&j.outcome==='SUCCEEDED',
      retry_automatically:false,guidance:longJobGuidance(j.state),...this.#fleetSummary(j)};
  }
  /** Validated fleet facts for a new job, or null without a fleet policy. Never trusts caller-owned flags. */
  #fleetRequest(deviceId,kind,spec,req,params){
    if(!this.#fleet){if(req!==null&&req!==undefined)throw Error('FLEET_NOT_ENABLED');return null;}
    const r=req===null||req===undefined?{}:req;
    if(typeof r!=='object'||Array.isArray(r)||Object.keys(r).some(k=>!['priority','cpu','ramMiB','vramMiB','dataClass','workUnits','placement'].includes(k)))throw Error('INVALID_FLEET_REQUEST');
    const n=(v,d,lo,hi)=>{const x=v===undefined?d:v;if(!Number.isInteger(x)||x<lo||x>hi)throw Error('INVALID_FLEET_REQUEST');return x;};
    const needsGpu=spec.gpu===true;
    // A kind's own data class is the floor: a caller cannot relabel private work as synthetic.
    const declaredClass=spec.dataClass??'private';
    const dataClass=r.dataClass===undefined?declaredClass:r.dataClass;
    if((kind==='storage.inventory'||kind.startsWith('agent.')||kind.startsWith('exec.')||kind.startsWith('file.')||spec.dataClass==='private') && dataClass!==declaredClass)throw Error('INVALID_FLEET_REQUEST');
    this.#fleet.assertDispatchable(deviceId,kind,{needsGpu,dataClass});
    // Work units: the kind knows its size (e.g. hash units); the caller may only state it for kinds that do not.
    const units=typeof spec.workUnits==='function'?spec.workUnits(params):n(r.workUnits,1,1,1_000_000);
    // Memory: the kind's own need is the floor, so a caller cannot squeeze heavy work onto a PC by understating it.
    const ramMiB=Math.max(spec.ramMiB||0,typeof spec.ramFor==='function'?spec.ramFor(params):0,n(r.ramMiB,0,0,1<<20));
    // A kind may cap the priority (SALPION shards stay behind maintenance and control jobs, whatever the caller asks).
    const cap=typeof spec.priorityFor==='function'?spec.priorityFor(params):null;
    const priority=typeof cap==='number'?Math.min(cap,n(r.priority,cap,-100,100)):n(r.priority,0,-100,100);
    return {priority,needsGpu,cpu:n(r.cpu,1,1,256),ramMiB,vramMiB:n(r.vramMiB,needsGpu?512:0,0,1<<18),dataClass,workUnits:units};
  }
  /** Not-yet-terminal fleet jobs with what they reserve (for placement). */
  fleetActive(actor){
    this.#directory.assertOwner(actor);
    // Running jobs first: placement treats the first maxConcurrent entries per device as occupying it.
    return this.#db().prepare(`SELECT lj.id,lj.device,lj.kind,lj.state,fj.priority,fj.needs_gpu,fj.cpu,fj.ram_mib,fj.vram_mib,fj.work_units FROM long_jobs lj JOIN fleet_jobs fj ON fj.job_id=lj.id WHERE lj.tenant=? AND lj.state IN (${placeholder(ACTIVE.length)}) ORDER BY CASE WHEN lj.state IN ('RUNNING','CANCEL_REQUESTED') THEN 0 ELSE 1 END,lj.created`)
      .all(actor.tenantId,...ACTIVE).map(x=>({job_id:x.id,device:x.device,kind:x.kind,state:x.state,priority:x.priority,needsGpu:!!x.needs_gpu,cpu:x.cpu,ramMiB:x.ram_mib,vramMiB:x.vram_mib,workUnits:x.work_units}));
  }
  /** Measured seconds per work unit for one kind, per device: median of its last `window` SUCCEEDED jobs. */
  fleetThroughput({actor,kind,window=20}){
    this.#directory.assertOwner(actor);
    const rows=this.#db().prepare("SELECT lj.device,lj.started,lj.finished,fj.work_units FROM long_jobs lj JOIN fleet_jobs fj ON fj.job_id=lj.id WHERE lj.tenant=? AND lj.kind=? AND lj.state='SUCCEEDED' AND lj.started IS NOT NULL AND lj.finished IS NOT NULL ORDER BY lj.finished DESC").all(actor.tenantId,kind);
    const by=new Map();
    for(const x of rows){const l=by.get(x.device)||[];if(l.length<window){l.push(Math.max(1,x.finished-x.started)/Math.max(1,x.work_units));by.set(x.device,l);}}
    return new Map([...by].map(([d,l])=>{const s=[...l].sort((a,b)=>a-b);return [d,{unitSeconds:Math.round(s[Math.floor(s.length/2)]*1000)/1000,samples:s.length}];}));
  }
  /** The newest SUCCEEDED result of one kind on one device (e.g. its last inventory). */
  latestSucceeded({actor,deviceId,kind}){
    this.#directory.assertOwner(actor);
    const j=this.#db().prepare("SELECT * FROM long_jobs WHERE tenant=? AND device=? AND kind=? AND state='SUCCEEDED' ORDER BY finished DESC LIMIT 1").get(actor.tenantId,deviceId,kind);
    return j?{job_id:j.id,finished:j.finished,result:this.#result(j)}:null;
  }
  #fleetSummary(j){
    if(!this.#fleet)return {};
    const f=this.#db().prepare('SELECT * FROM fleet_jobs WHERE job_id=?').get(j.id);
    if(!f)return {};
    return {fleet:{priority:f.priority,needs_gpu:!!f.needs_gpu,reserved:{cpu:f.cpu,ram_mib:f.ram_mib,vram_mib:f.vram_mib},
      data_class:f.data_class,gpu_release:f.gpu_release?JSON.parse(f.gpu_release):null}};
  }
  #reapLocked(now,where='',args=[]){
    const db=this.#db(),changed=[];
    const rows=db.prepare("SELECT id,tenant,state FROM long_jobs WHERE ((state='AWAITING_APPROVAL' AND approval_expires<=?) OR (state='QUEUED' AND queue_deadline<=?) OR (state IN ('RUNNING','CANCEL_REQUESTED') AND lease_until<=?))"+where).all(now,now,now,...args);
    for(const r of rows){
      const next=r.state==='AWAITING_APPROVAL'?'APPROVAL_EXPIRED':r.state==='QUEUED'?'EXPIRED':'UNKNOWN_DO_NOT_RETRY';
      const done=db.prepare('UPDATE long_jobs SET state=?,finished=?,lease_sha=CASE WHEN ?=\'UNKNOWN_DO_NOT_RETRY\' THEN lease_sha ELSE NULL END WHERE id=? AND state=?').run(next,now,next,r.id,r.state);
      if(done.changes===1){this.#store.audit(r.tenant,'system',r.id,'LONG_JOB_'+next,now);changed.push(r.id);}
    }
    db.prepare("UPDATE long_job_grants SET state='EXPIRED' WHERE state='ACTIVE' AND expires<=?").run(now);
    db.prepare("UPDATE exec_grants SET state='EXPIRED' WHERE state='ACTIVE' AND expires<=?").run(now);
    // Command output is kept for a day after the job ends; queued input only while the job can still read it.
    db.prepare("DELETE FROM long_job_output WHERE job_id IN (SELECT id FROM long_jobs WHERE kind='exec.run' AND finished IS NOT NULL AND finished<=? AND state NOT IN ('RUNNING','CANCEL_REQUESTED'))").run(now-EXEC_OUTPUT_RETENTION);
    db.prepare("DELETE FROM long_job_input WHERE job_id IN (SELECT id FROM long_jobs WHERE kind='exec.run' AND state NOT IN ('QUEUED','RUNNING','CANCEL_REQUESTED'))").run();
    // A selected mail body is kept (encrypted) only long enough for the owner to read it.
    db.prepare("UPDATE long_jobs SET result_cipher=NULL,result_iv=NULL,result_tag=NULL WHERE kind='mail.read' AND result_cipher IS NOT NULL AND finished<=?").run(now-this.#limits.mailBodyRetentionSeconds);
    return changed.length;
  }
  reap(){const now=this.#now();return this.#store.transaction(()=>this.#reapLocked(now));}
  /** Called once at service boot. Never re-queues: only extends the lease of in-flight runs by a grace period. */
  recoverAfterRestart(){
    const now=this.#now(),grace=this.#limits.bootGraceSeconds;
    return this.#store.transaction(()=>{
      const rows=this.#db().prepare(`SELECT id,tenant,lease_until FROM long_jobs WHERE state IN (${placeholder(RUNNING.length)})`).all(...RUNNING);
      for(const r of rows){
        this.#db().prepare('UPDATE long_jobs SET lease_until=? WHERE id=?').run(Math.max(r.lease_until||0,now+grace),r.id);
        this.#store.audit(r.tenant,'system',r.id,'LONG_JOB_LEASE_RESTART_GRACE',now);
      }
      return {runningPreserved:rows.length,expired:this.#reapLocked(now)};
    });
  }
  devices(actor){
    const own=this.#directory.listOwnDevices(actor),now=this.#now();
    const seen=new Map(this.#db().prepare('SELECT device,seen FROM agent_seen WHERE tenant=?').all(actor.tenantId).map(x=>[x.device,x.seen]));
    return own.map(d=>({device:d.id,online:(seen.get(d.id)||0)>now-this.#limits.onlineSeconds,last_seen:seen.get(d.id)||null,
      ...(this.#deviceKinds.has(d.id)?{allowed_kinds:[...this.#deviceKinds.get(d.id)]}:{})}));
  }
  /** Owner request. Returns immediately with a job id; never waits for execution. */
  request({actor,deviceId,kind,params,requestKey,clientRef=null,fleet=null}){
    this.#directory.assertOwner(actor);
    if(this.#fleet&&this.#fleet.isDenied(deviceId))throw Error('DEVICE_DENIED');
    this.#directory.assertDevice(actor.tenantId,deviceId);
    const mode=this.approvalMode(actor.tenantId,deviceId);
    if(mode==='DENY')throw Error('OWNER_POLICY_DENY');
    if(!this.#kindAllowed(deviceId,kind))throw Error(this.#fleet&&this.#fleet.ids().includes(deviceId)&&this.#fleet.device(deviceId).status==='QUARANTINED'?'DEVICE_QUARANTINED':'KIND_NOT_ALLOWED_FOR_DEVICE');
    if(requestKey!==undefined&&requestKey!==null&&(typeof requestKey!=='string'||!KEY.test(requestKey)))throw Error('INVALID_REQUEST_KEY');
    if(clientRef!==null&&(typeof clientRef!=='string'||!/^[a-f0-9]{16,64}$/.test(clientRef)))throw Error('INVALID_CLIENT_REF');
    const {kind:spec,params:safe,specSha:canonicalSha}=this.#kinds.canonical(deviceId,kind,params);
    const specSha=kind==='storage.inventory'?sha(JSON.stringify([canonicalSha,clientRef])):canonicalSha;

    const fl=this.#fleetRequest(deviceId,kind,spec,fleet,safe);
    const now=this.#now(),db=this.#db();
    return this.#store.transaction(()=>{
      this.#reapLocked(now,' AND tenant=? AND device=?',[actor.tenantId,deviceId]);
      if(requestKey){
        const old=db.prepare('SELECT * FROM long_jobs WHERE tenant=? AND owner=? AND request_key=?').get(actor.tenantId,actor.id,requestKey);
        if(old){
          if(old.spec_sha!==specSha)throw Error('IDEMPOTENCY_CONFLICT');
          return {...this.#summary(old,{withResult:false}),deduplicated:true};
        }
      }
      const lockGroup=this.#lockGroup(spec,safe);
      const active=lockGroup
        ?db.prepare(`SELECT * FROM long_jobs WHERE tenant=? AND device=? AND lock_group=? AND state IN (${placeholder(ACTIVE.length)}) ORDER BY created LIMIT 1`).get(actor.tenantId,deviceId,lockGroup,...ACTIVE)
        :db.prepare(`SELECT * FROM long_jobs WHERE tenant=? AND device=? AND spec_sha=? AND state IN (${placeholder(ACTIVE.length)}) ORDER BY created LIMIT 1`).get(actor.tenantId,deviceId,specSha,...ACTIVE);
      if(active){
        if(active.spec_sha===specSha)return {...this.#summary(active,{withResult:false}),deduplicated:true};
        throw Error('ACTIVE_JOB_CONFLICT:'+active.id);
      }
      const open=db.prepare(`SELECT COUNT(*) AS n FROM long_jobs WHERE tenant=? AND device=? AND state IN (${placeholder(ACTIVE.length)})`).get(actor.tenantId,deviceId,...ACTIVE).n;
      if(open>=this.#limits.maxOpenPerDevice)throw Error('QUEUE_FULL');
      const id=randomUUID();
      // Always Ask pauses standing grants and remote execution sessions (they stay, and apply again in Auto). A
      // grant made in the permission center is bound to the OAuth client whose request it approved.
      const grant=mode!=='ASK'&&(typeof spec.grantableFor==='function'?spec.grantableFor(safe)===true:spec.grantable)?db.prepare("SELECT * FROM long_job_grants WHERE tenant=? AND owner=? AND device=? AND kind=? AND spec_sha=? AND state='ACTIVE' AND expires>? AND runs_left>0 AND (client_ref IS NULL OR client_ref=?) ORDER BY expires LIMIT 1")
        .get(actor.tenantId,actor.id,deviceId,kind,specSha,now,clientRef):null;
      // Remote execution runs without another approval only inside an approved, unexpired session scope.
      const session=!grant&&mode!=='ASK'&&spec.execCapability?this.#matchExecGrant(actor,deviceId,kind,safe,now,clientRef):null;
      const via=grant||session;
      const row={id,tenant:actor.tenantId};
      const enc=this.#store.encrypt(Buffer.from(JSON.stringify(safe),'utf8'),this.#aad('params',row));
      const state=via?'QUEUED':'AWAITING_APPROVAL';
      let queueDeadline=via?now+(spec.queueTtlSeconds??this.#limits.queueTtlSeconds):null;
      if(grant && kind==='storage.inventory')queueDeadline=Math.min(queueDeadline,grant.expires);
      if(session)queueDeadline=Math.min(queueDeadline,session.expires);
      db.prepare('INSERT INTO long_jobs(id,tenant,owner,client_ref,request_key,spec_sha,device,kind,lock_group,params_cipher,params_iv,params_tag,state,grant_id,created,approval_expires,queue_deadline,approved_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
        .run(id,actor.tenantId,actor.id,clientRef,requestKey||null,specSha,deviceId,kind,lockGroup,enc.cipher,enc.iv,enc.tag,state,via?via.id:null,now,
          via?null:now+this.#limits.approvalTtlSeconds,queueDeadline,via?now:null);
      if(fl)db.prepare('INSERT INTO fleet_jobs(job_id,priority,needs_gpu,cpu,ram_mib,vram_mib,data_class,work_units) VALUES(?,?,?,?,?,?,?,?)')
        .run(id,fl.priority,fl.needsGpu?1:0,fl.cpu,fl.ramMiB,fl.vramMiB,fl.dataClass,fl.workUnits);
      if(grant){
        const left=grant.runs_left-1;
        db.prepare("UPDATE long_job_grants SET runs_left=?,state=? WHERE id=?").run(left,left>0?'ACTIVE':'EXHAUSTED',grant.id);
        this.#store.audit(actor.tenantId,actor.id,grant.id,'LONG_JOB_GRANT_USED',now);
      }
      if(session){
        const left=session.runs_left-1;
        db.prepare("UPDATE exec_grants SET runs_left=?,state=? WHERE id=?").run(left,left>0?'ACTIVE':'EXHAUSTED',session.id);
        this.#store.audit(actor.tenantId,actor.id,session.id,'EXEC_SESSION_USED',now);
      }
      this.#store.audit(actor.tenantId,actor.id,id,grant?'LONG_JOB_QUEUED_BY_GRANT':session?'LONG_JOB_QUEUED_BY_EXEC_SESSION':'LONG_JOB_AWAITING_APPROVAL',now);
      return {...this.#summary(this.#row(id),{withResult:false}),deduplicated:false,approval_required:!via,...(spec.execCapability?{via_exec_session:!!session}:{})};
    });
  }
  /** Unauthenticated approval page preview: the job id is an unguessable UUID shown only to its owner. */
  approvalPreview(jobId){
    if(typeof jobId!=='string'||!UUID.test(jobId))throw Error('JOB_NOT_FOUND');
    const j=this.#row(jobId);
    if(!j)throw Error('JOB_NOT_FOUND');
    const now=this.#now();
    if(j.state==='AWAITING_APPROVAL'&&j.approval_expires<=now){this.reap();return this.approvalPreview(jobId);}
    const kind=this.#kinds.get(j.kind),params=this.#params(j);
    return {jobId:j.id,tenantId:j.tenant,ownerId:j.owner,device:j.device,kind:j.kind,label:this.#label(kind,params),lines:kind.describe(params),params,
      state:j.state,approvalExpiresAt:j.approval_expires,maxRuntimeSeconds:this.#runtime(kind,params),grantable:this.#grantAllowed(j,kind,params),
      passkeyOnly:this.#passkeyOnly(kind,params),centerOnly:kind.centerOnly===true,lockGroup:this.#lockGroup(kind,params),mode:this.approvalMode(j.tenant,j.device),clientRef:j.client_ref};
  }
  /**
   * The approval HTTP handler calls this only after verifying the tenant owner's
   * password, the permission center only after a fresh passkey assertion (method 'passkey').
   * `approver` is {tenantId, ownerId} from that verification, never from the request body.
   * Kinds marked passkeyOnly (agent self-maintenance) refuse every other approval method.
   * method 'owner_click': an approve button in a live owner session of the permission center.
   * A device in Deny mode takes no approval; in Always Ask no standing grant is created.
   * grant.clientBound: the grant applies only to requests of the same OAuth client (client_ref).
   */
  approve({approver,jobId,grant=null,method=null}){
    if(!approver||typeof approver.tenantId!=='string'||typeof approver.ownerId!=='string')throw Error('ACCESS_DENIED');
    const now=this.#now(),db=this.#db();
    return this.#store.transaction(()=>{
      this.#reapLocked(now);
      const j=typeof jobId==='string'&&UUID.test(jobId)?this.#row(jobId):null;
      if(!j||j.tenant!==approver.tenantId||j.owner!==approver.ownerId)throw Error('JOB_NOT_FOUND');
      if(j.state!=='AWAITING_APPROVAL')throw Error('APPROVAL_NOT_PENDING');
      const kind=this.#kinds.get(j.kind);
      const mode=this.approvalMode(j.tenant,j.device);
      if(mode==='DENY')throw Error('OWNER_POLICY_DENY');
      if(this.#passkeyOnly(kind,this.#params(j))&&method!=='passkey')throw Error('PASSKEY_APPROVAL_REQUIRED');
      // Remote execution is never approved on the password page: a button in the center, or a passkey there.
      if(kind.centerOnly===true&&method!=='passkey'&&method!=='owner_click')throw Error('CENTER_APPROVAL_REQUIRED');
      if(this.#expired(kind,this.#params(j)))throw Error('DEV_TEST_PERMISSION_EXPIRED');
      if(kind.noDispatch){
        // An approved session request becomes a time-limited scope. Nothing is sent to the PC. Like any standing
        // grant it is not created while the device is in Always Ask.
        if(grant!==null)throw Error('GRANT_NOT_ALLOWED_FOR_KIND');
        if(mode==='ASK')throw Error('GRANT_NEEDS_AUTO_MODE');
        const p=this.#params(j),gid=randomUUID(),expires=now+p.minutes*60;
        const scope={roots:p.roots,capabilities:p.capabilities,command_policy:p.command_policy};
        const enc=this.#store.encrypt(Buffer.from(JSON.stringify(scope),'utf8'),'exec-grant|'+j.tenant+'|'+gid);
        db.prepare("INSERT INTO exec_grants(id,tenant,owner,device,scope_cipher,scope_iv,scope_tag,created,expires,runs_left,max_runs,state,source_job) VALUES(?,?,?,?,?,?,?,?,?,?,?,'ACTIVE',?)")
          .run(gid,j.tenant,j.owner,j.device,enc.cipher,enc.iv,enc.tag,now,expires,p.max_runs,p.max_runs,j.id);
        const result={ok:true,session_id:gid,device:j.device,expires_at:expires,max_runs:p.max_runs,...scope};
        const r=this.#store.encrypt(Buffer.from(JSON.stringify(result),'utf8'),this.#aad('result',j));
        const changed=db.prepare("UPDATE long_jobs SET state='SUCCEEDED',outcome='SUCCEEDED',exit_code=0,approved_at=?,finished=?,approval_expires=NULL,result_sha=?,result_cipher=?,result_iv=?,result_tag=?,progress_pct=100 WHERE id=? AND state='AWAITING_APPROVAL'")
          .run(now,now,sha(JSON.stringify(result)),r.cipher,r.iv,r.tag,j.id);
        if(changed.changes!==1)throw Error('APPROVAL_NOT_PENDING');
        this.#audit(j,approver.ownerId,'LONG_JOB_APPROVED');
        this.#store.audit(j.tenant,approver.ownerId,gid,'EXEC_SESSION_CREATED',now);
        return {jobId:j.id,state:'SUCCEEDED',grantId:null,sessionId:gid};
      }
      let grantId=null;
      if(grant!==null){
        if(!this.#grantAllowed(j,kind))throw Error('GRANT_NOT_ALLOWED_FOR_KIND');
        if(mode==='ASK')throw Error('GRANT_NEEDS_AUTO_MODE');
        const {minutes,maxRuns}=grant,clientBound=grant.clientBound===true;
        if(clientBound&&!j.client_ref)throw Error('GRANT_NEEDS_CLIENT');
        if(!Number.isInteger(minutes)||minutes<1||minutes>this.#limits.grantMaxMinutes||!Number.isInteger(maxRuns)||maxRuns<1||maxRuns>this.#limits.grantMaxRuns)throw Error('INVALID_GRANT');
        // A kind with an approved scope (e.g. Youngmin R11: two runs in all) caps what one approval may add.
        if(kind.grantLimit&&(maxRuns>kind.grantLimit.runs||minutes>kind.grantLimit.minutes))throw Error('GRANT_EXCEEDS_APPROVED_SCOPE');
        const dup=db.prepare("SELECT id FROM long_job_grants WHERE tenant=? AND owner=? AND device=? AND kind=? AND spec_sha=? AND state='ACTIVE' AND expires>?").get(j.tenant,j.owner,j.device,j.kind,j.spec_sha,now);
        if(dup)throw Error('GRANT_ALREADY_ACTIVE');
        grantId=randomUUID();
        db.prepare("INSERT INTO long_job_grants(id,tenant,owner,device,kind,spec_sha,created,expires,runs_left,state,client_ref) VALUES(?,?,?,?,?,?,?,?,?,'ACTIVE',?)")
          .run(grantId,j.tenant,j.owner,j.device,j.kind,j.spec_sha,now,now+minutes*60,maxRuns,clientBound?j.client_ref:null);
        this.#store.audit(j.tenant,approver.ownerId,grantId,'LONG_JOB_GRANT_CREATED',now);
      }
      const changed=db.prepare("UPDATE long_jobs SET state='QUEUED',approved_at=?,queue_deadline=?,approval_expires=NULL WHERE id=? AND state='AWAITING_APPROVAL'").run(now,now+(kind.queueTtlSeconds??this.#limits.queueTtlSeconds),j.id);
      if(changed.changes!==1)throw Error('APPROVAL_NOT_PENDING');
      this.#audit(j,approver.ownerId,'LONG_JOB_APPROVED');
      return {jobId:j.id,state:'QUEUED',grantId};
    });
  }
  /** The owner's deny button: closes a pending approval only (never a queued or running job). */
  deny({actor,jobId}){
    const j=this.#ownedRow(actor,jobId),now=this.#now();
    if(j.owner!==actor.id)throw Error('JOB_NOT_FOUND');
    return this.#store.transaction(()=>{
      const done=this.#db().prepare("UPDATE long_jobs SET state='APPROVAL_CANCELLED',finished=?,approval_expires=NULL WHERE id=? AND state='AWAITING_APPROVAL'").run(now,j.id);
      if(done.changes!==1)throw Error('APPROVAL_NOT_PENDING');
      this.#audit(j,actor.id,'LONG_JOB_APPROVAL_DENIED');
      return {jobId:j.id,state:'APPROVAL_CANCELLED'};
    });
  }
  /** The owner's approval mode for one device: null (never chosen), ASK, AUTO or DENY. */
  approvalMode(tenantId,deviceId){
    return this.#db().prepare('SELECT mode FROM owner_approval_modes WHERE tenant=? AND device=?').get(tenantId,deviceId)?.mode??null;
  }
  /** Set by the owner in the permission center only: there is no MCP tool for it. */
  setApprovalMode({actor,deviceId,mode}){
    this.#directory.assertOwner(actor);
    if(!APPROVAL_MODES.includes(mode))throw Error('INVALID_APPROVAL_MODE');
    this.#directory.assertDevice(actor.tenantId,deviceId);
    const now=this.#now();
    this.#db().prepare('INSERT INTO owner_approval_modes(tenant,device,mode,owner,updated) VALUES(?,?,?,?,?) ON CONFLICT(tenant,device) DO UPDATE SET mode=excluded.mode,owner=excluded.owner,updated=excluded.updated')
      .run(actor.tenantId,deviceId,mode,actor.id,now);
    this.#store.audit(actor.tenantId,actor.id,deviceId,'APPROVAL_MODE_'+mode,now);
    return {device:deviceId,mode};
  }
  /** Revoke everything that lets work run without a click: standing grants and remote execution sessions. */
  revokeAllGrants({actor}){
    const grants=this.listGrants(actor).map(g=>this.revokeGrant({actor,grantId:g.grant_id}));
    const sessions=this.#kinds.names().includes('exec.session')?this.listExecSessions(actor).map(x=>this.revokeExecSession({actor,sessionId:x.session_id})):[];
    return [...grants,...sessions];
  }
  cancel({actor,jobId}){
    const j=this.#ownedRow(actor,jobId),now=this.#now();
    if(TERMINAL.has(j.state))return this.#summary(j,{withResult:false});
    const next=j.state==='AWAITING_APPROVAL'?'APPROVAL_CANCELLED':j.state==='QUEUED'?'CANCELLED':'CANCEL_REQUESTED';
    return this.#store.transaction(()=>{
      const done=this.#db().prepare('UPDATE long_jobs SET state=?,finished=CASE WHEN ?=\'CANCEL_REQUESTED\' THEN NULL ELSE ? END WHERE id=? AND state=?').run(next,next,now,j.id,j.state);
      if(done.changes!==1)throw Error('JOB_STATE_CHANGED');
      this.#audit(j,actor.id,'LONG_JOB_'+next);
      return this.#summary(this.#row(j.id),{withResult:false});
    });
  }
  get({actor,jobId}){
    this.reap();
    return this.#summary(this.#ownedRow(actor,jobId));
  }
  list({actor,limit=10}){
    this.#directory.assertOwner(actor);
    if(!Number.isInteger(limit)||limit<1||limit>50)throw Error('INVALID_LIMIT');
    this.reap();
    return this.#db().prepare('SELECT * FROM long_jobs WHERE tenant=? ORDER BY created DESC,rowid DESC LIMIT ?').all(actor.tenantId,limit).map(j=>this.#summary(j,{withResult:false}));
  }
  listGrants(actor){
    this.#directory.assertOwner(actor);
    this.reap();
    return this.#db().prepare("SELECT id,device,kind,created,expires,runs_left,state,client_ref FROM long_job_grants WHERE tenant=? AND owner=? AND state='ACTIVE' ORDER BY expires").all(actor.tenantId,actor.id)
      .map(g=>({grant_id:g.id,device:g.device,kind:g.kind,created_at:g.created,expires_at:g.expires,runs_left:g.runs_left,state:g.state,
        client_bound:!!g.client_ref,paused:this.approvalMode(actor.tenantId,g.device)==='ASK'}));
  }
  revokeGrant({actor,grantId}){
    this.#directory.assertOwner(actor);
    if(typeof grantId!=='string'||!UUID.test(grantId))throw Error('GRANT_NOT_FOUND');
    return this.#store.transaction(()=>{
      const g=this.#db().prepare('SELECT * FROM long_job_grants WHERE id=? AND tenant=? AND owner=?').get(grantId,actor.tenantId,actor.id);
      if(!g)throw Error('GRANT_NOT_FOUND');
      this.#db().prepare("UPDATE long_job_grants SET state='REVOKED',runs_left=0 WHERE id=?").run(g.id);
      const now=this.#now();
      if(g.kind==='storage.inventory'){
        const stopped=this.#db().prepare(`UPDATE long_jobs SET state='CANCELLED',finished=?,lease_sha=NULL
          WHERE tenant=? AND owner=? AND grant_id=? AND kind='storage.inventory'
          AND state IN ('QUEUED','RUNNING','CANCEL_REQUESTED') RETURNING id`).all(now,g.tenant,g.owner,g.id);
        this.#db().prepare(`UPDATE long_jobs SET lease_sha=NULL WHERE tenant=? AND owner=? AND grant_id=?
          AND kind='storage.inventory' AND state='UNKNOWN_DO_NOT_RETRY'`).run(g.tenant,g.owner,g.id);
        for(const job of stopped)this.#store.audit(g.tenant,actor.id,job.id,'LONG_JOB_CANCELLED_BY_GRANT_REVOCATION',now);
      }
      this.#store.audit(g.tenant,actor.id,g.id,'LONG_JOB_GRANT_REVOKED',now);
      return {grant_id:g.id,state:'REVOKED'};
    });
  }
  /** Agent claims the oldest approved job for its own device. Exactly-once dispatch. */
  #pickQueued(actor,deviceId,now){
    const db=this.#db();
    if(!this.#fleet)return db.prepare("SELECT * FROM long_jobs WHERE tenant=? AND device=? AND state='QUEUED' AND queue_deadline>? ORDER BY approved_at ASC,created ASC LIMIT 1").get(actor.tenantId,deviceId,now);
    const d=this.#fleet.device(deviceId);
    const running=db.prepare(`SELECT lj.kind,COALESCE(fj.needs_gpu,0) AS gpu FROM long_jobs lj LEFT JOIN fleet_jobs fj ON fj.job_id=lj.id WHERE lj.tenant=? AND lj.device=? AND lj.state IN (${placeholder(RUNNING.length)})`).all(actor.tenantId,deviceId,...RUNNING);
    if(running.length>=d.maxConcurrent)return {held:'CONCURRENCY_LIMIT'};
    const gpuBusy=running.filter(x=>x.gpu).length>=d.gpuSlots;
    // After a GPU job whose memory did not verifiably come back, only the hand-back probe may use the GPU.
    const last=db.prepare("SELECT fj.gpu_release FROM long_jobs lj JOIN fleet_jobs fj ON fj.job_id=lj.id WHERE lj.tenant=? AND lj.device=? AND fj.needs_gpu=1 AND fj.gpu_release IS NOT NULL ORDER BY lj.finished DESC,fj.rowid DESC LIMIT 1").get(actor.tenantId,deviceId);
    const suspect=!!last&&JSON.parse(last.gpu_release).state!=='VERIFIED';
    const rows=db.prepare("SELECT lj.*,COALESCE(fj.priority,0) AS fleet_priority,COALESCE(fj.needs_gpu,0) AS fleet_gpu FROM long_jobs lj LEFT JOIN fleet_jobs fj ON fj.job_id=lj.id WHERE lj.tenant=? AND lj.device=? AND lj.state='QUEUED' AND lj.queue_deadline>? ORDER BY fleet_priority DESC,lj.approved_at ASC,lj.created ASC LIMIT 50").all(actor.tenantId,deviceId,now);
    const j=rows.find(x=>!(x.fleet_gpu&&(gpuBusy||(suspect&&x.kind!=='fleet.gpu_probe'))));
    return j||(rows.length?{held:suspect&&!gpuBusy?'GPU_RELEASE_UNVERIFIED':'GPU_SLOT_BUSY'}:undefined);
  }
  claim({actor,deviceId}){
    if(this.#fleet&&this.#fleet.isDenied(deviceId))throw Error('DEVICE_DENIED');
    this.#directory.assertAgent(actor,actor.tenantId,deviceId);
    const now=this.#now(),db=this.#db();
    return this.#store.transaction(()=>{
      db.prepare('INSERT INTO agent_seen(tenant,device,seen) VALUES(?,?,?) ON CONFLICT(tenant,device) DO UPDATE SET seen=excluded.seen').run(actor.tenantId,deviceId,now);
      this.#reapLocked(now,' AND tenant=? AND device=?',[actor.tenantId,deviceId]);
      if(this.approvalMode(actor.tenantId,deviceId)==='DENY')return {job:null,held:'OWNER_POLICY_DENY'};
      const j=this.#pickQueued(actor,deviceId,now);
      if(!j)return {job:null};
      if(j.held)return {job:null,held:j.held};
      if(!this.#kindAllowed(deviceId,j.kind)){
        // Queued before the device allowlist was tightened: never dispatch, close it explicitly.
        db.prepare("UPDATE long_jobs SET state='CANCELLED',finished=? WHERE id=? AND state='QUEUED'").run(now,j.id);
        this.#audit(j,'system','LONG_JOB_KIND_NOT_ALLOWED_FOR_DEVICE');
        return {job:null};
      }
      const kind=this.#kinds.get(j.kind);
      if(this.#fleet && j.kind==='storage.inventory'){
        const recorded=db.prepare('SELECT data_class FROM fleet_jobs WHERE job_id=?').get(j.id);
        if(recorded?.data_class!==kind.dataClass || !this.#fleet.device(deviceId).dataClasses.includes(kind.dataClass)){
          db.prepare("UPDATE long_jobs SET state='CANCELLED',finished=? WHERE id=? AND state='QUEUED'").run(now,j.id);
          this.#audit(j,'system','LONG_JOB_STORAGE_POLICY_CHANGED');
          return {job:null};
        }
      }
      let exec=null;
      if(kind.execCapability){
        // The PC learns how this job was approved: 'owner' (one owner approval) or 'grant' (session scope,
        // which it checks again with real paths). A revoked session never dispatches.
        const g=this.#execGrant(j.grant_id);
        if(g&&g.state==='REVOKED'){
          db.prepare("UPDATE long_jobs SET state='CANCELLED',finished=? WHERE id=? AND state='QUEUED'").run(now,j.id);
          this.#audit(j,'system','LONG_JOB_CANCELLED_BY_SESSION_REVOCATION');
          return {job:null};
        }
        exec=g?{approval:'grant',scope:this.#execScope(g)}:{approval:'owner',scope:null};
      }
      const params=this.#params(j);
      if(this.#expired(kind,params)){
        // Approved inside the permission window but not started before its end: closed, never dispatched.
        db.prepare("UPDATE long_jobs SET state='CANCELLED',finished=? WHERE id=? AND state='QUEUED'").run(now,j.id);
        this.#audit(j,'system','LONG_JOB_PERMISSION_EXPIRED');
        return {job:null};
      }
      const token=randomBytes(32).toString('base64url');
      const runtime=this.#runtime(kind,params);
      const changed=db.prepare("UPDATE long_jobs SET state='RUNNING',started=?,run_deadline=?,lease_sha=?,lease_until=?,heartbeat_at=? WHERE id=? AND state='QUEUED'")
        .run(now,now+runtime,sha(token),now+kind.leaseSeconds,now,j.id);
      if(changed.changes!==1)throw Error('JOB_CLAIM_CONFLICT');
      this.#audit(j,actor.id,'LONG_JOB_DISPATCHED');
      return {job:{jobId:j.id,kind:j.kind,params,leaseToken:token,leaseSeconds:kind.leaseSeconds,maxRuntimeSeconds:runtime,runDeadline:now+runtime,...(exec||{})}};
    });
  }
  heartbeat({actor,jobId,leaseToken,progress={},output=null,inputAck=null}){
    const now=this.#now();
    if(output!==null&&(!output||typeof output!=='object'||Array.isArray(output)||Object.keys(output).some(k=>!['seq','chunks'].includes(k))||
      !Number.isInteger(output.seq)||output.seq<1||output.seq>1e9||!Array.isArray(output.chunks)||!output.chunks.length||output.chunks.length>64||
      !output.chunks.every(c=>c&&typeof c==='object'&&!Array.isArray(c)&&Object.keys(c).length===2&&STREAMS.includes(c.stream)&&typeof c.text==='string')))throw Error('INVALID_OUTPUT');
    if(inputAck!==null&&(!Number.isInteger(inputAck)||inputAck<0))throw Error('INVALID_INPUT_ACK');
    if(!progress||typeof progress!=='object'||Array.isArray(progress)||Object.keys(progress).some(k=>!['percent','stage','done','total'].includes(k)))throw Error('INVALID_PROGRESS');
    const {percent=null,stage=null,done=null,total=null}=progress;
    if(percent!==null&&(!Number.isInteger(percent)||percent<0||percent>100))throw Error('INVALID_PROGRESS');
    if(stage!==null&&(typeof stage!=='string'||!STAGE.test(stage)))throw Error('INVALID_PROGRESS');
    for(const n of [done,total])if(n!==null&&(!Number.isInteger(n)||n<0||n>10_000_000))throw Error('INVALID_PROGRESS');
    return this.#store.transaction(()=>{
      const j=this.#agentRow(actor,jobId);
      if(!this.#leaseOK(j,leaseToken))throw Error('LEASE_MISMATCH');
      if(!RUNNING.includes(j.state))return {state:j.state,cancel:true,reason:'NOT_RUNNING'};
      if(j.lease_until<=now)throw Error('LEASE_EXPIRED');
      const kind=this.#kinds.get(j.kind);
      const overtime=now>=j.run_deadline;
      this.#db().prepare('UPDATE long_jobs SET heartbeat_at=?,lease_until=?,progress_pct=COALESCE(?,progress_pct),progress_stage=COALESCE(?,progress_stage),progress_done=COALESCE(?,progress_done),progress_total=COALESCE(?,progress_total) WHERE id=?')
        .run(now,Math.min(now+kind.leaseSeconds,j.run_deadline+kind.leaseSeconds),percent,stage,done,total,j.id);
      this.#db().prepare('INSERT INTO agent_seen(tenant,device,seen) VALUES(?,?,?) ON CONFLICT(tenant,device) DO UPDATE SET seen=excluded.seen').run(j.tenant,j.device,now);
      const cancel=j.state==='CANCEL_REQUESTED'||overtime;
      return {state:j.state,cancel,reason:j.state==='CANCEL_REQUESTED'?'OWNER_CANCELLED':overtime?'MAX_RUNTIME':null,
        ...(kind.streams?this.#exchangeStreams(j,output,inputAck,now):{})};
    });
  }
  /** Stores a command's output (a resent seq is ignored) and hands out queued input after inputAck. */
  #exchangeStreams(j,output,inputAck,now){
    const db=this.#db();
    let last=db.prepare('SELECT MAX(seq) AS s FROM long_job_output WHERE job_id=?').get(j.id).s||0;
    if(output&&output.seq>last){
      const data=JSON.stringify(output.chunks),bytes=Buffer.byteLength(data,'utf8');
      const enc=this.#store.encrypt(Buffer.from(data,'utf8'),'long-job-output|'+j.tenant+'|'+j.id+'|'+output.seq);
      db.prepare('INSERT INTO long_job_output(job_id,seq,at,bytes,cipher,iv,tag) VALUES(?,?,?,?,?,?,?)').run(j.id,output.seq,now,bytes,enc.cipher,enc.iv,enc.tag);
      last=output.seq;
      let total=db.prepare('SELECT COALESCE(SUM(bytes),0) AS n FROM long_job_output WHERE job_id=?').get(j.id).n;
      while(total>EXEC_OUTPUT_KEEP){
        const old=db.prepare('SELECT seq,bytes FROM long_job_output WHERE job_id=? ORDER BY seq LIMIT 1').get(j.id);
        if(!old||old.seq===last)break;
        db.prepare('DELETE FROM long_job_output WHERE job_id=? AND seq=?').run(j.id,old.seq);
        total-=old.bytes;
      }
    }
    const input=inputAck===null?[]:db.prepare('SELECT seq,eof,cipher,iv,tag FROM long_job_input WHERE job_id=? AND seq>? ORDER BY seq LIMIT 32').all(j.id,inputAck)
      .map(r=>({seq:r.seq,eof:!!r.eof,text:this.#store.decrypt({cipher:r.cipher,iv:r.iv,tag:r.tag},'long-job-input|'+j.tenant+'|'+j.id+'|'+r.seq).toString('utf8')}));
    return {outputSeq:last,input};
  }
  /** Owner view of a command's output after `afterSeq` (oldest first), with the final result once it ended. */
  execOutput({actor,jobId,afterSeq=0,maxBytes=60000}){
    if(!Number.isInteger(afterSeq)||afterSeq<0||!Number.isInteger(maxBytes)||maxBytes<1000||maxBytes>200000)throw Error('INVALID_ARGUMENTS');
    this.reap();
    const j=this.#ownedRow(actor,jobId);
    if(j.kind!=='exec.run')throw Error('NOT_A_COMMAND_JOB');
    const db=this.#db();
    const first=db.prepare('SELECT MIN(seq) AS s FROM long_job_output WHERE job_id=?').get(j.id).s;
    const rows=db.prepare('SELECT seq,cipher,iv,tag FROM long_job_output WHERE job_id=? AND seq>? ORDER BY seq LIMIT 200').all(j.id,afterSeq);
    const output=[];let used=0,next=afterSeq;
    for(const r of rows){
      const chunks=JSON.parse(this.#store.decrypt({cipher:r.cipher,iv:r.iv,tag:r.tag},'long-job-output|'+j.tenant+'|'+j.id+'|'+r.seq).toString('utf8'));
      const size=chunks.reduce((n,c)=>n+c.text.length,0);
      if(output.length&&used+size>maxBytes)break;
      for(const c of chunks){const prev=output[output.length-1];if(prev&&prev.stream===c.stream)prev.text+=c.text;else output.push({stream:c.stream,text:c.text});}
      used+=size;next=r.seq;
    }
    const s=this.#summary(j);
    return {job_id:j.id,device:j.device,state:j.state,terminal:s.terminal,output,next_seq:next,
      more:rows.length>0&&next<rows[rows.length-1].seq||rows.length===200,
      // Older output was dropped (2 MB per job is kept) or already purged.
      gap:first!==null&&first!==undefined&&afterSeq<first-1,
      outcome:j.outcome,exit_code:j.exit_code,result:s.terminal?s.result:null,guidance:s.guidance};
  }
  /** Queue input for a running command that was approved with stdin. Same risk rules as a command. */
  execInput({actor,jobId,text,eof=false}){
    if(typeof text!=='string'||text.length>EXEC_INPUT_MAX||typeof eof!=='boolean'||(!text.length&&!eof))throw Error('INVALID_ARGUMENTS');
    const risk=classify(text);
    if(risk.level==='blocked')throw Error('INPUT_BLOCKED');
    if(risk.level==='dangerous')throw Error('INPUT_NEEDS_SEPARATE_APPROVAL');
    const now=this.#now();
    return this.#store.transaction(()=>{
      const j=this.#ownedRow(actor,jobId);
      if(j.kind!=='exec.run'||this.#params(j).stdin!==true)throw Error('INPUT_NOT_ENABLED_FOR_JOB');
      if(!['QUEUED','RUNNING'].includes(j.state))throw Error('JOB_NOT_RUNNING');
      const db=this.#db(),n=db.prepare('SELECT COUNT(*) AS n,MAX(seq) AS s,MAX(eof) AS e FROM long_job_input WHERE job_id=?').get(j.id);
      if(n.e)throw Error('INPUT_ALREADY_CLOSED');
      if(n.n>=EXEC_INPUT_ITEMS)throw Error('INPUT_QUEUE_FULL');
      const seq=(n.s||0)+1,enc=this.#store.encrypt(Buffer.from(text,'utf8'),'long-job-input|'+j.tenant+'|'+j.id+'|'+seq);
      db.prepare('INSERT INTO long_job_input(job_id,seq,at,eof,cipher,iv,tag) VALUES(?,?,?,?,?,?,?)').run(j.id,seq,now,eof?1:0,enc.cipher,enc.iv,enc.tag);
      this.#audit(j,actor.id,'EXEC_INPUT_QUEUED');
      return {job_id:j.id,seq,eof,state:j.state,bytes:Buffer.byteLength(text,'utf8')};
    });
  }
  listExecSessions(actor){
    this.#directory.assertOwner(actor);
    this.reap();
    return this.#db().prepare("SELECT * FROM exec_grants WHERE tenant=? AND owner=? AND state='ACTIVE' ORDER BY expires").all(actor.tenantId,actor.id)
      .map(g=>({session_id:g.id,device:g.device,created_at:g.created,expires_at:g.expires,runs_left:g.runs_left,max_runs:g.max_runs,state:g.state,...this.#execScope(g)}));
  }
  /** Immediate: no new run, queued runs cancelled, running commands asked to stop (process tree). */
  revokeExecSession({actor,sessionId}){
    this.#directory.assertOwner(actor);
    if(typeof sessionId!=='string'||!UUID.test(sessionId))throw Error('GRANT_NOT_FOUND');
    return this.#store.transaction(()=>{
      const db=this.#db(),now=this.#now();
      const g=db.prepare('SELECT * FROM exec_grants WHERE id=? AND tenant=? AND owner=?').get(sessionId,actor.tenantId,actor.id);
      if(!g)throw Error('GRANT_NOT_FOUND');
      db.prepare("UPDATE exec_grants SET state='REVOKED',runs_left=0 WHERE id=?").run(g.id);
      const queued=db.prepare("UPDATE long_jobs SET state='CANCELLED',finished=? WHERE tenant=? AND grant_id=? AND state='QUEUED' RETURNING id").all(now,g.tenant,g.id);
      const running=db.prepare("UPDATE long_jobs SET state='CANCEL_REQUESTED' WHERE tenant=? AND grant_id=? AND state='RUNNING' RETURNING id").all(g.tenant,g.id);
      for(const x of queued)this.#store.audit(g.tenant,actor.id,x.id,'LONG_JOB_CANCELLED_BY_SESSION_REVOCATION',now);
      for(const x of running)this.#store.audit(g.tenant,actor.id,x.id,'LONG_JOB_STOP_REQUESTED_BY_SESSION_REVOCATION',now);
      this.#store.audit(g.tenant,actor.id,g.id,'EXEC_SESSION_REVOKED',now);
      return {session_id:g.id,state:'REVOKED',cancelled:queued.length,stopping:running.length};
    });
  }
  /**
   * Agent reports the final outcome. Idempotent for the same lease + result so
   * an agent can safely resend after a network failure or a server restart.
   * A late but authentic result also resolves UNKNOWN_DO_NOT_RETRY.
   */
  complete({actor,jobId,leaseToken,outcome,exitCode,output}){
    if(!Object.hasOwn(OUTCOMES,outcome))throw Error('INVALID_RESULT');
    if(!Number.isInteger(exitCode)||exitCode<-1||exitCode>255||typeof output!=='string'||Buffer.byteLength(output,'utf8')>this.#limits.maxResultBytes)throw Error('INVALID_RESULT');
    const now=this.#now(),resultSha=sha(JSON.stringify([outcome,exitCode,output]));
    return this.#store.transaction(()=>{
      const j=this.#agentRow(actor,jobId);
      if(!this.#leaseOK(j,leaseToken))throw Error('LEASE_MISMATCH');
      if(TERMINAL.has(j.state)&&j.state!=='UNKNOWN_DO_NOT_RETRY'){
        if(j.result_sha===resultSha)return {jobId:j.id,state:j.state,duplicate:true};
        throw Error('JOB_ALREADY_FINISHED');
      }
      if(j.state==='UNKNOWN_DO_NOT_RETRY'&&now>(j.finished||now)+this.#limits.lateResultSeconds)throw Error('LATE_RESULT_REJECTED');
      if(!RUNNING.includes(j.state)&&j.state!=='UNKNOWN_DO_NOT_RETRY')throw Error('JOB_NOT_RUNNING');
      let parsed=output;try{parsed=JSON.parse(output);}catch{}
      const enc=this.#store.encrypt(Buffer.from(JSON.stringify(parsed),'utf8'),this.#aad('result',j));
      const late=j.state==='UNKNOWN_DO_NOT_RETRY';
      this.#db().prepare('UPDATE long_jobs SET state=?,outcome=?,exit_code=?,finished=?,result_sha=?,result_cipher=?,result_iv=?,result_tag=?,progress_pct=CASE WHEN ?=\'SUCCEEDED\' THEN 100 ELSE progress_pct END WHERE id=?')
        .run(outcome,outcome,exitCode,now,resultSha,enc.cipher,enc.iv,enc.tag,outcome,j.id);
      this.#audit(j,actor.id,late?'LONG_JOB_LATE_RESULT_ACCEPTED':'LONG_JOB_'+outcome);
      let gpuRelease;
      if(this.#fleet&&this.#db().prepare('SELECT needs_gpu FROM fleet_jobs WHERE job_id=?').get(j.id)?.needs_gpu){
        // Every GPU job, successful or not, must show its memory came back; otherwise the slot is suspect.
        gpuRelease=verifyGpuRelease(parsed);
        this.#db().prepare('UPDATE fleet_jobs SET gpu_release=? WHERE job_id=?').run(JSON.stringify(gpuRelease),j.id);
        this.#audit(j,'system','FLEET_GPU_RELEASE_'+gpuRelease.state);
      }
      return {jobId:j.id,state:outcome,duplicate:false,late,...(gpuRelease?{gpu_release:gpuRelease}:{})};
    });
  }
}
