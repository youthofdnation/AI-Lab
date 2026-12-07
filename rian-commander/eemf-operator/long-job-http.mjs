/**
 * RIAN Commander V2 long-job HTTP surface for the isolated staging service.
 *
 *  POST /v2/mcp                         owner bearer (the OAuth Gateway holds it) - JSON-RPC MCP tools
 *  POST /v2/agent/claim                 device bearer - claim the next approved job for this device
 *  POST /v2/agent/jobs/<id>/heartbeat   device bearer + lease token - progress, cancel signal
 *  POST /v2/agent/jobs/<id>/complete    device bearer + lease token - encrypted result
 *  GET  /v2/approve/<id>                owner approval page (exact scope preview)
 *  POST /v2/approve/<id>                owner password -> QUEUED, optional exact-scope standing grant
 *
 * There is deliberately NO MCP tool that approves a job: approval needs the
 * tenant owner's password in a browser page served by this service, or (storage
 * inventory, agent maintenance, remote execution) a passkey in the permission center.
 */
import {createHmac,randomBytes,scryptSync,timingSafeEqual,createHash} from 'node:crypto';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {fleetToolDefs,callFleetTool,placeAuto} from './fleet-http.mjs';

const MAX_BODY=110_000;
const JSON_HEADERS={'cache-control':'no-store','content-type':'application/json; charset=utf-8','x-content-type-options':'nosniff'};
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const json=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:JSON_HEADERS});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const escapeHtml=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

async function readBody(request,max=MAX_BODY){
  const reader=request.body?.getReader();
  if(!reader)return Buffer.alloc(0);
  const chunks=[];let len=0;
  try{
    for(;;){const {done,value}=await reader.read();if(done)break;len+=value.byteLength;if(len>max){await reader.cancel();throw Error('BODY_TOO_LARGE');}chunks.push(value);}
  }finally{reader.releaseLock();}
  return Buffer.concat(chunks);
}
async function jsonBody(request){
  if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')throw Error('INVALID_BODY');
  try{const v=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(await readBody(request)));if(!v||typeof v!=='object'||Array.isArray(v))throw 0;return v;}
  catch(e){if(e?.message==='BODY_TOO_LARGE')throw e;throw Error('INVALID_BODY');}
}
function exact(obj,keys,required=[]){
  if(!obj||typeof obj!=='object'||Array.isArray(obj)||Object.keys(obj).some(k=>!keys.includes(k))||required.some(k=>!Object.hasOwn(obj,k)))throw Error('INVALID_ARGUMENTS');
}
/** Stable, non-sensitive error codes only (never raw exception text with paths or data). */
export function publicError(e){
  const m=String(e?.message||'');
  if(/^ACTIVE_JOB_CONFLICT:[0-9a-f-]{36}$/.test(m))return m;
  if(/^MAIL_SCOPE_DENIED/.test(m))return 'MAIL_SCOPE_DENIED';
  if(/^FLEET_NO_ELIGIBLE_DEVICE:[A-Za-z0-9._=,-]{0,300}$/.test(m))return m;   // device ids + reason codes only
  if(['ACCESS_DENIED','JOB_NOT_FOUND','GRANT_NOT_FOUND'].includes(m))return 'NOT_FOUND';
  if(/^[A-Z][A-Z0-9_]{2,60}$/.test(m))return m;
  return 'INVALID_REQUEST';
}

export function hashApprovalPassword(password,saltHex=randomBytes(16).toString('hex')){
  if(typeof password!=='string'||password.length<16||password.length>256)throw Error('WEAK_APPROVAL_PASSWORD');
  return {salt:saltHex,hash:scryptSync(password,Buffer.from(saltHex,'hex'),32).toString('hex')};
}

const MAINTENANCE_ACTIONS={status:'agent.status',health:'agent.health',check:'agent.update.check',plan:'agent.update.plan',
  apply:'agent.update.apply',update_status:'agent.update.status',rollback:'agent.update.rollback'};
function maintenanceTools(kindNames){
  if(!kindNames.includes('agent.status'))return [];
  return [
    {name:'rian_v2_agent_releases',description:'List the pinned RIAN agent releases (commit, files with SHA-256, kinds to add) the owner may approve for one PC. Read only.',
      inputSchema:{type:'object',properties:{device:{type:'string'}},required:['device'],additionalProperties:false}},
    {name:'rian_v2_agent_maintenance',description:'Maintain the RIAN agent on one PC with RIAN Commander itself. action: status | health (read-only reports), check | plan (compare with a pinned release_id, read-only), apply (install that pinned release: back up, verify SHA-256, validate, restart only this agent, wait for reconnection, roll back on failure), update_status | rollback (by update_id). Every job needs one owner approval with a registered passkey in the permission center; none can be pre-approved. No command, path or URL is accepted.',
      inputSchema:{type:'object',properties:{device:{type:'string'},action:{type:'string',enum:Object.keys(MAINTENANCE_ACTIONS)},
        release_id:{type:'string'},update_id:{type:'string'},request_key:{type:'string',pattern:'^[A-Za-z0-9_-]{16,80}$'}},
        required:['device','action'],additionalProperties:false}}
  ];
}
const WAIT={type:'integer',minimum:0,maximum:20,description:'Seconds to wait for the result (default 8).'};
const KEY_SCHEMA={type:'string',pattern:'^[A-Za-z0-9_-]{16,80}$'};
const FILE_TOOLS={rian_v2_file_read:'file.read',rian_v2_file_write:'file.write',rian_v2_file_edit:'file.edit',
  rian_v2_file_search:'file.search',rian_v2_file_list:'file.list'};
const MANAGE={info:'file.info',mkdir:'file.mkdir',move:'file.move'};
function execTools(kindNames){
  if(!kindNames.includes('exec.run'))return [];
  const obj=(properties,required)=>({type:'object',properties:{device:{type:'string'},...properties,wait_seconds:WAIT,request_key:KEY_SCHEMA},required:['device',...required],additionalProperties:false});
  const approval='Inside an approved session scope (rian_v2_exec_session_request) it runs at once; otherwise the owner approves it once with a passkey (approval_url). ';
  return [
    {name:'rian_v2_exec_run',description:'Run one shell command on a PC and stream its output. '+approval+'Dangerous commands (recursive delete, service/registry/schedule changes, remote code execution, force git) always need their own approval; blocked commands (privilege elevation, disk format, power off, security controls off, accounts, credential stores) are refused. shell: zsh|bash|sh (macOS/Linux) or powershell|cmd (Windows). cwd must be inside the allowed roots. stdin:true lets rian_v2_exec_input send input. Not a sandbox: it runs as the signed-in user. Returns job_id, and with wait_seconds the first output or the result.',
      inputSchema:obj({command:{type:'string',maxLength:8000},cwd:{type:'string'},shell:{type:'string',enum:['zsh','bash','sh','powershell','cmd']},
        timeout_seconds:{type:'integer',minimum:1,maximum:43200},stdin:{type:'boolean'}},['command','cwd','shell'])},
    {name:'rian_v2_exec_output',description:'Read a command\'s stdout/stderr after after_seq (send back next_seq to continue). wait_seconds (0-20) waits for new output or the end. Includes exit code and result when it ended.',
      inputSchema:{type:'object',properties:{job_id:{type:'string'},after_seq:{type:'integer',minimum:0},max_bytes:{type:'integer',minimum:1000,maximum:200000},wait_seconds:WAIT},required:['job_id'],additionalProperties:false}},
    {name:'rian_v2_exec_input',description:'Send input to a running command that was started with stdin:true (e.g. answer a prompt, drive a REPL). eof:true closes its input. Input passes the same risk rules: dangerous or blocked text is refused.',
      inputSchema:{type:'object',properties:{job_id:{type:'string'},text:{type:'string',maxLength:16384},eof:{type:'boolean'}},required:['job_id','text'],additionalProperties:false}},
    {name:'rian_v2_exec_processes',description:'List processes on a PC (read only): PID, parent, name, CPU, memory; marks processes started by RIAN commands. To stop a command use rian_v2_cancel_job on its job (only that command\'s process tree is stopped). '+approval,
      inputSchema:obj({},[])},
    {name:'rian_v2_exec_session_request',description:'Ask the owner to approve, once with a passkey, a time-limited remote execution session for one PC: minutes 15|30|60, max_runs 1-200, roots (absolute directories, max 8), capabilities (run, input, processes, read, search, write, edit) and command_policy {mode:any_normal} or {mode:prefixes, prefixes:[...]} (single commands only). Until it expires, is used up or is revoked, requests inside the scope run without another approval. Returns approval_url.',
      inputSchema:{type:'object',properties:{device:{type:'string'},minutes:{type:'integer',enum:[15,30,60]},max_runs:{type:'integer',minimum:1,maximum:200},
        roots:{type:'array',items:{type:'string'},minItems:1,maxItems:8},capabilities:{type:'array',items:{type:'string',enum:['run','input','processes','read','search','write','edit']},minItems:1},
        command_policy:{type:'object'},request_key:KEY_SCHEMA},required:['device','minutes','max_runs','roots','capabilities','command_policy'],additionalProperties:false}},
    {name:'rian_v2_exec_sessions',description:'List active remote execution sessions with their scope, expiry and remaining runs.',inputSchema:{type:'object',properties:{},additionalProperties:false}},
    {name:'rian_v2_exec_session_revoke',description:'Revoke a remote execution session immediately: no new run starts, queued runs are cancelled and running commands are stopped.',
      inputSchema:{type:'object',properties:{session_id:{type:'string'}},required:['session_id'],additionalProperties:false}},
    {name:'rian_v2_file_read',description:'Read a text file on a PC by lines (offset from 0, negative from the end; length up to 5000 lines, about 60 KB). Returns text, total_lines and SHA-256. '+approval,
      inputSchema:obj({path:{type:'string'},offset:{type:'integer'},length:{type:'integer',minimum:1,maximum:5000}},['path'])},
    {name:'rian_v2_file_write',description:'Write a text file on a PC atomically. mode: create (fails if it exists) | overwrite (needs the file\'s current expected_sha256, so unseen changes are never overwritten) | append. Up to 512 KB. '+approval,
      inputSchema:obj({path:{type:'string'},content:{type:'string'},mode:{type:'string',enum:['create','overwrite','append']},expected_sha256:{type:'string'}},['path','content','mode'])},
    {name:'rian_v2_file_edit',description:'Replace exact text in a file on a PC. Changes nothing unless old_text occurs exactly expected_count times (default 1); expected_sha256 guards against concurrent edits. '+approval,
      inputSchema:obj({path:{type:'string'},old_text:{type:'string'},new_text:{type:'string'},expected_count:{type:'integer',minimum:1,maximum:1000},expected_sha256:{type:'string'}},['path','old_text','new_text'])},
    {name:'rian_v2_file_search',description:'Search files on a PC under root by name (glob or substring) and/or content (substring, case-insensitive); skips .git, node_modules and similar; 20 s, 20,000 files, up to max_results. '+approval,
      inputSchema:obj({root:{type:'string'},name:{type:'string'},content:{type:'string'},max_results:{type:'integer',minimum:1,maximum:200}},['root'])},
    {name:'rian_v2_file_list',description:'List a directory on a PC (depth 1-3, up to 1000 entries). '+approval,
      inputSchema:obj({path:{type:'string'},depth:{type:'integer',minimum:1,maximum:3}},['path'])},
    {name:'rian_v2_file_manage',description:'File metadata and moves on a PC. action info {path}: size, time, SHA-256; mkdir {path}; move {from,to}: never overwrites. '+approval,
      inputSchema:obj({action:{type:'string',enum:['info','mkdir','move']},path:{type:'string'},from:{type:'string'},to:{type:'string'}},['action'])}
  ];
}
function tools(kinds){
  const kindNames=kinds.names(),workKinds=kindNames.filter(k=>!k.startsWith('agent.')&&!k.startsWith('exec.')&&!k.startsWith('file.'));
  return [...maintenanceTools(kindNames),...execTools(kindNames),...(kindNames.includes('storage.inventory')?[{name:'rian_v2_storage_inventory',description:'Read disk, partition, mount and volume metadata using the device inventory grant.',inputSchema:{type:'object',properties:{device:{type:'string'},request_key:{type:'string'}},required:['device'],additionalProperties:false}}]:[]),
    {name:'rian_v2_devices',description:'List this tenant\'s registered PCs and whether each V2 agent is online. Read only.',inputSchema:{type:'object',properties:{},additionalProperties:false}},
    {name:'rian_v2_start_job',description:'Start a long-running remote job and return job_id IMMEDIATELY (no 28 s limit). If no exact-scope standing grant exists, the result contains approval_url for the owner to approve once in a browser. Kinds: mail.sync {days 1-14, maxMessages 1-1000} merges new mail into the local index with automatic backup; mail.search {query, limit 1-20} returns metadata only; mail.read {messageId} returns ONE selected message body and always needs its own approval'+(kindNames.includes('diag.wait')?'; diag.wait {seconds 1-900} is a synthetic progress-only test job':'')+(kindNames.includes('salpion.worker.start')?'; salpion.worker.status/start/stop {} checks or controls only the locally pinned Mac Nano worker, with separate owner approval for every start/stop':'')+(kindNames.includes('research.inventory')?'; research.inventory {} (read-only CPU/RAM/GPU/VRAM, GPU process PIDs and owners, Python/Ollama runtimes, model sizes and digests, running research services) and research.model_hash {} (SHA-256 of the pinned Ollama model, with progress) on the EEM research agent':'')+(kindNames.includes('youngmin.r11')?'; youngmin.r11 {} runs the approved Youngmin R11 scope on EEM (pinned model, synthetic input, at most 2 runs: one completes, one the owner cancels with rian_v2_cancel_job; 15 min in all)':'')+(kindNames.includes('dev.test_shard')&&kinds.get('dev.test_shard').salpion===true?'; dev.test_shard {repo:"https://github.com/youthofdnation/rian-vision-reliability", commit:40-hex, shard:{id, paths:["tests/..."], pytest_args}, limits?} runs one SALPION regression shard on the Mac where the owner enabled it (passkey approval for every job; result has per-test outcomes, durations, env manifest and max RSS)':'')+'. Never sends, deletes or moves mail. Re-sending the same request returns the same job (duplicate prevention).',
      inputSchema:{type:'object',properties:{device:{type:'string'},kind:{type:'string',enum:workKinds},params:{type:'object'},request_key:{type:'string',pattern:'^[A-Za-z0-9_-]{16,80}$'}},required:['device','kind','params'],additionalProperties:false}},
    {name:'rian_v2_job_status',description:'Get state, progress and (when finished) the result of a job. wait_seconds (0-20) waits for a change. Never retry a job whose state is RUNNING or UNKNOWN_DO_NOT_RETRY.',
      inputSchema:{type:'object',properties:{job_id:{type:'string'},wait_seconds:{type:'integer',minimum:0,maximum:20}},required:['job_id'],additionalProperties:false}},
    {name:'rian_v2_list_jobs',description:'List recent jobs of this tenant (no results).',inputSchema:{type:'object',properties:{limit:{type:'integer',minimum:1,maximum:50}},additionalProperties:false}},
    {name:'rian_v2_cancel_job',description:'Cancel a pending approval, a queued job, or request a running job to stop safely.',inputSchema:{type:'object',properties:{job_id:{type:'string'}},required:['job_id'],additionalProperties:false}},
    {name:'rian_v2_list_grants',description:'List active exact-scope standing grants (owner pre-approvals) and their remaining runs.',inputSchema:{type:'object',properties:{},additionalProperties:false}},
    {name:'rian_v2_revoke_grant',description:'Revoke a standing grant immediately.',inputSchema:{type:'object',properties:{grant_id:{type:'string'}},required:['grant_id'],additionalProperties:false}}
  ];
}
const text=v=>({content:[{type:'text',text:JSON.stringify(v)}]});

/**
 * ownerClick (optional, from the permission center): given the request and a pending job's preview, returns the
 * approve/deny buttons for a live owner session of that job's owner, or null. Logging in approves nothing.
 */
export function createLongJobHandler({directory,queue,approvers,publicOrigin,formSecret,ownerCenterDevice=null,ownerClick=null,clock=()=>Date.now()}){
  // One device or several: the permission center approves center kinds for each of them.
  const centerDevices=new Set([].concat(ownerCenterDevice??[]));
  if(!(directory instanceof TenantDirectory)||!(queue instanceof LongJobQueue))throw Error('INVALID_LONG_JOB_HANDLER');
  if(typeof publicOrigin!=='string'||!/^https?:\/\/[^/?#]+$/.test(publicOrigin))throw Error('INVALID_PUBLIC_ORIGIN');
  if(!/^https:\/\//.test(publicOrigin)&&!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(publicOrigin))throw Error('HTTPS_ORIGIN_REQUIRED');
  if(typeof formSecret!=='string'||Buffer.byteLength(formSecret)<48)throw Error('INVALID_FORM_SECRET');
  const approverMap=new Map();
  for(const a of approvers||[]){
    if(!a||typeof a.tenantId!=='string'||typeof a.ownerId!=='string'||!/^[a-f0-9]{32}$/.test(a.salt||'')||!/^[a-f0-9]{64}$/.test(a.hash||''))throw Error('INVALID_APPROVER');
    approverMap.set(a.tenantId+'|'+a.ownerId,a);
  }
  const failures=new Map();
  const nowS=()=>Math.floor(clock()/1000);
  const formTicket=(jobId,exp)=>{const nonce=randomBytes(12).toString('hex'),v=jobId+'.'+exp+'.'+nonce;return v+'.'+createHmac('sha256',formSecret).update('rian-v2-approve|'+v).digest('hex');};
  const ticketOK=(t,jobId)=>{
    if(typeof t!=='string'||t.length>300)return false;
    const p=t.split('.');if(p.length!==4||p[0]!==jobId||!/^\d+$/.test(p[1])||!/^[a-f0-9]{24}$/.test(p[2])||!/^[a-f0-9]{64}$/.test(p[3]))return false;
    const want=createHmac('sha256',formSecret).update('rian-v2-approve|'+p.slice(0,3).join('.')).digest();
    return timingSafeEqual(want,Buffer.from(p[3],'hex'))&&Number(p[1])>nowS();
  };
  const passwordOK=(approver,password)=>{
    if(!approver||typeof password!=='string'||password.length<16||password.length>256)return false;
    return timingSafeEqual(scryptSync(password,Buffer.from(approver.salt,'hex'),32),Buffer.from(approver.hash,'hex'));
  };
  const page=(body,status=200)=>new Response('<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RIAN Commander V2 승인</title><style>body{background:#0b1423;color:#e3ebfa;font:16px system-ui;margin:0}main{max-width:560px;margin:6vh auto;padding:28px;background:#172840;border:1px solid #334965;border-radius:16px}li,p{color:#c4d0e3;line-height:1.7}input,button{box-sizing:border-box;width:100%;padding:12px;border-radius:8px;font:inherit}button{background:#367afa;color:#fff;border:0;margin-top:16px;font-weight:600}fieldset{border:1px solid #334965;border-radius:10px;margin-top:14px}code{overflow-wrap:anywhere}</style><main>'+body+'</main></html>',
    // 'same-origin', not 'no-referrer': with no-referrer browsers send "Origin: null" on the
    // approval form POST (Fetch spec), so the Origin check below rejected every real browser.
    {status,headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','referrer-policy':'same-origin','x-content-type-options':'nosniff','content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}});
  const approvalUrl=id=>publicOrigin+'/v2/approve/'+id;
  // Storage inventory and agent maintenance on the owner-center device are approved there, with a passkey.
  const centerKind=kind=>kind==='storage.inventory'||kind.startsWith('agent.')||kind==='dev.test_shard'||kind.startsWith('exec.')||kind.startsWith('file.');
  const withApproval=s=>s.state==='AWAITING_APPROVAL'?{...s,approval_url:centerDevices.has(s.device)&&centerKind(s.kind)?publicOrigin+'/v2/permissions':approvalUrl(s.job_id)}:s;
  const passkeyOnlyPage=preview=>page('<h1>권한 관리센터에서 패스키로만 승인할 수 있는 작업입니다</h1>'+
    '<p>대상 PC: <strong>'+escapeHtml(preview.device)+'</strong><br>작업: <strong>'+escapeHtml(preview.label)+'</strong></p>'+
    '<p>에이전트 유지보수는 암호로 승인할 수 없습니다. 등록된 패스키로 권한 관리센터에서 1회 승인하세요. 이 화면에서는 아무것도 승인되지 않았습니다.</p>'+
    (centerDevices.has(preview.device)?'<p><a style="color:#9fcaff" href="/v2/permissions">Google 인증·패스키 권한 관리센터</a></p>':''),403);
  const centerOnlyPage=preview=>page('<h1>권한 관리센터에서 승인하는 작업입니다</h1>'+
    '<p>대상 PC: <strong>'+escapeHtml(preview.device)+'</strong><br>작업: <strong>'+escapeHtml(preview.label)+'</strong></p>'+
    '<p>원격 명령·파일 작업은 암호 승인 화면으로 승인할 수 없습니다. 권한 관리센터에 로그인하면 이 작업을 버튼으로 승인하거나 거부할 수 있습니다. 이 화면에서는 아무것도 승인되지 않았습니다.</p>'+
    (ownerClick?'<p><a style="color:#9fcaff" href="/v2/permissions">권한 관리센터</a></p>':''),403);
  const serviceHost=new URL(publicOrigin).host;
  const approverFor=preview=>approverMap.get(preview.tenantId+'|'+preview.ownerId);

  const execEnabled=()=>queue.kinds.names().includes('exec.run');
  /** Waits up to `wait` seconds for a job to end (or to wait for approval), like a short synchronous call. */
  async function settle(actor,r,wait){
    let s=r;const until=Date.now()+wait*1000;
    while(!s.terminal&&s.state!=='AWAITING_APPROVAL'&&Date.now()<until){await sleep(Math.min(400,until-Date.now()));s=queue.get({actor,jobId:r.job_id});}
    const out=s===r?s:{...s,deduplicated:r.deduplicated,approval_required:r.approval_required,via_exec_session:r.via_exec_session};
    // A written file's content is not echoed back: its size is enough.
    return withApproval(out.params&&typeof out.params.content==='string'?{...out,params:{...out.params,content:'['+Buffer.byteLength(out.params.content,'utf8')+' bytes]'}}:out);
  }
  const waitArg=v=>{const w=v===undefined?8:v;if(!Number.isInteger(w)||w<0||w>20)throw Error('INVALID_ARGUMENTS');return w;};
  async function callExecTool(actor,name,args,clientRef){
    const start=(kind,device,params)=>{
      if(typeof device!=='string'||!device||device.length>80)throw Error('INVALID_ARGUMENTS');
      return withApproval(queue.request({actor,deviceId:device,kind,params,requestKey:args.request_key,clientRef}));
    };
    if(name==='rian_v2_exec_run'){
      exact(args,['device','command','cwd','shell','timeout_seconds','stdin','wait_seconds','request_key'],['device','command','cwd','shell']);
      const wait=waitArg(args.wait_seconds);
      const params=Object.fromEntries(['shell','command','cwd','timeout_seconds','stdin'].filter(k=>args[k]!==undefined).map(k=>[k,args[k]]));
      const r=await settle(actor,start('exec.run',args.device,params),wait);
      if(r.state==='AWAITING_APPROVAL')return r;
      const out=queue.execOutput({actor,jobId:r.job_id});
      return {...r,output:out.output,next_seq:out.next_seq,more:out.more};
    }
    if(name==='rian_v2_exec_output'){
      exact(args,['job_id','after_seq','max_bytes','wait_seconds'],['job_id']);
      const wait=waitArg(args.wait_seconds??0),after=args.after_seq??0,until=Date.now()+wait*1000;
      let out=queue.execOutput({actor,jobId:args.job_id,afterSeq:after,maxBytes:args.max_bytes??60000});
      while(!out.output.length&&!out.terminal&&Date.now()<until){await sleep(Math.min(500,until-Date.now()));out=queue.execOutput({actor,jobId:args.job_id,afterSeq:after,maxBytes:args.max_bytes??60000});}
      return out;
    }
    if(name==='rian_v2_exec_input'){
      exact(args,['job_id','text','eof'],['job_id','text']);
      return queue.execInput({actor,jobId:args.job_id,text:args.text,eof:args.eof??false});
    }
    if(name==='rian_v2_exec_processes'){
      exact(args,['device','wait_seconds','request_key'],['device']);
      return settle(actor,start('exec.processes',args.device,{}),waitArg(args.wait_seconds));
    }
    if(name==='rian_v2_exec_session_request'){
      exact(args,['device','minutes','max_runs','roots','capabilities','command_policy','request_key'],['device','minutes','max_runs','roots','capabilities','command_policy']);
      const {device,request_key,...scope}=args;
      return start('exec.session',device,scope);
    }
    if(name==='rian_v2_exec_sessions'){exact(args,[]);return {sessions:queue.listExecSessions(actor)};}
    if(name==='rian_v2_exec_session_revoke'){exact(args,['session_id'],['session_id']);return queue.revokeExecSession({actor,sessionId:args.session_id});}
    if(Object.hasOwn(FILE_TOOLS,name)||name==='rian_v2_file_manage'){
      const kind=name==='rian_v2_file_manage'?MANAGE[args.action]:FILE_TOOLS[name];
      if(!kind)throw Error('INVALID_ARGUMENTS');
      const {device,wait_seconds,request_key,action,...params}=args;
      const wait=waitArg(wait_seconds);
      return settle(actor,start(kind,device,params),wait);
    }
    return undefined;
  }
  async function callTool(actor,name,args,clientRef){
    if(!args||typeof args!=='object'||Array.isArray(args))throw Error('INVALID_ARGUMENTS');
    if(name==='rian_v2_devices'){exact(args,[]);return {devices:queue.devices(actor)};}
    if(name==='rian_v2_request_inventory'){
      if(!queue.fleet)throw Error('UNKNOWN_TOOL');
      exact(args,['device','request_key'],['device']);
      if(typeof args.device!=='string'||args.device==='auto'||!args.device.length||args.device.length>80)throw Error('INVALID_ARGUMENTS');
      return withApproval(queue.request({actor,deviceId:args.device,kind:'fleet.inventory',params:{},requestKey:args.request_key,clientRef}));
    }
    if(name==='rian_v2_storage_inventory' && queue.kinds.names().includes('storage.inventory')){
      exact(args,['device','request_key'],['device']);
      return withApproval(queue.request({actor,deviceId:args.device,kind:'storage.inventory',params:{},requestKey:args.request_key,clientRef}));
    }
    if(name==='rian_v2_agent_releases' && queue.kinds.names().includes('agent.status')){
      exact(args,['device'],['device']);
      if(typeof args.device!=='string')throw Error('INVALID_ARGUMENTS');
      directory.assertDevice(actor.tenantId,args.device);  // another tenant's PC reads as NOT_FOUND
      return {device:args.device,releases:queue.kinds.releasesFor(args.device)};
    }
    if(name==='rian_v2_agent_maintenance' && queue.kinds.names().includes('agent.status')){
      exact(args,['device','action','release_id','update_id','request_key'],['device','action']);
      const kind=MAINTENANCE_ACTIONS[args.action];
      if(typeof args.device!=='string'||!kind)throw Error('INVALID_ARGUMENTS');
      const params=['check','plan','apply'].includes(args.action)?{release_id:args.release_id}:
        ['update_status','rollback'].includes(args.action)?{update_id:args.update_id}:{};
      const extra=Object.keys(args).filter(k=>!['device','action','request_key'].includes(k));
      if(extra.some(k=>!Object.hasOwn(params,k))||Object.keys(params).some(k=>params[k]===undefined))throw Error('INVALID_ARGUMENTS');
      return withApproval(queue.request({actor,deviceId:args.device,kind,params,requestKey:args.request_key,clientRef}));
    }
    if(execEnabled()){const r=await callExecTool(actor,name,args,clientRef);if(r!==undefined)return r;}
    if(name==='rian_v2_start_job'){
      exact(args,['device','kind','params','request_key',...(queue.fleet?['fleet']:[])],['device','kind','params']);
      if(typeof args.device!=='string')throw Error('INVALID_ARGUMENTS');
      if(typeof args.kind==='string'&&args.kind.startsWith('agent.'))throw Error('USE_RIAN_V2_AGENT_MAINTENANCE');
      if(typeof args.kind==='string'&&(args.kind.startsWith('exec.')||args.kind.startsWith('file.')))throw Error('USE_RIAN_V2_EXEC_TOOLS');
      let device=args.device,placement;
      if(queue.fleet&&device==='auto')({device,placement}=placeAuto(queue,actor,args.kind,args.fleet,Math.floor(clock()/1000),args.params));
      const r=withApproval(queue.request({actor,deviceId:device,kind:args.kind,params:args.params,requestKey:args.request_key,clientRef,fleet:queue.fleet?args.fleet??null:null}));
      return placement?{...r,placement}:r;
    }
    if(name==='rian_v2_job_status'){
      exact(args,['job_id','wait_seconds'],['job_id']);
      const wait=args.wait_seconds===undefined?0:args.wait_seconds;
      if(!Number.isInteger(wait)||wait<0||wait>20)throw Error('INVALID_ARGUMENTS');
      let s=queue.get({actor,jobId:args.job_id});
      const first=JSON.stringify([s.state,s.progress]),until=Date.now()+wait*1000;
      while(!s.terminal&&Date.now()<until){await sleep(Math.min(1000,until-Date.now()));s=queue.get({actor,jobId:args.job_id});if(JSON.stringify([s.state,s.progress])!==first)break;}
      return withApproval(s);
    }
    if(name==='rian_v2_list_jobs'){exact(args,['limit']);return {jobs:queue.list({actor,limit:args.limit===undefined?10:args.limit}).map(withApproval)};}
    if(name==='rian_v2_cancel_job'){exact(args,['job_id'],['job_id']);return queue.cancel({actor,jobId:args.job_id});}
    if(name==='rian_v2_list_grants'){exact(args,[]);return {grants:queue.listGrants(actor)};}
    if(name==='rian_v2_revoke_grant'){exact(args,['grant_id'],['grant_id']);return queue.revokeGrant({actor,grantId:args.grant_id});}
    const fleetResult=callFleetTool(queue,actor,name,args,Math.floor(clock()/1000),exact);
    if(fleetResult!==undefined)return fleetResult;
    throw Error('UNKNOWN_TOOL');
  }

  const authenticate=(request,kind)=>{
    let actor;try{actor=directory.authenticate(request.headers.get('authorization'));}catch{throw Error('UNAUTHENTICATED');}
    if(actor.kind!==kind)throw Error('UNAUTHENTICATED');
    return actor;
  };
  async function mcp(request){
    const actor=authenticate(request,'owner');
    const clientRef=request.headers.get('x-rian-client-ref');
    const x=await jsonBody(request),id=x.id??null;
    if(x.method==='notifications/initialized')return new Response(null,{status:202});
    let result;
    if(x.method==='initialize')result={protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'rian-commander-v2-jobs',version:'2.0.0'}};
    else if(x.method==='tools/list')result={tools:[...tools(queue.kinds),...fleetToolDefs(queue)]};
    else if(x.method==='ping')result={};
    else if(x.method==='tools/call'){
      try{result=text(await callTool(actor,x.params?.name,x.params?.arguments??{},clientRef&&/^[a-f0-9]{16,64}$/.test(clientRef)?clientRef:null));}
      catch(e){result={isError:true,content:[{type:'text',text:publicError(e)}]};}
    }else return json({jsonrpc:'2.0',id,error:{code:-32601,message:'Unknown method'}});
    return json({jsonrpc:'2.0',id,result});
  }

  // Explicit failure response without disclosing credentials or form contents.
  const approvalRejected=(jobId,reason)=>console.warn('RIAN_APPROVAL_REJECTED '+JSON.stringify({job_id:jobId,reason}));
  const alertBox=(msg,detail)=>'<p role="alert" style="border:2px solid #ffbd83;padding:12px;color:#ffbd83"><strong>'+escapeHtml(msg)+'</strong><br>'+escapeHtml(detail)+'</p>';
  // Without an approver for this job's owner no password can ever match. Say so before anything
  // is typed (no password field) and keep these requests out of the password attempt counters.
  function approverMissingPage(preview){
    approvalRejected(preview.jobId,'OWNER_APPROVER_NOT_CONFIGURED');
    return page('<h1>이 서비스에서는 아직 승인할 수 없습니다</h1>'+
      alertBox('이 작업 소유자의 승인자가 이 서비스에 등록되어 있지 않습니다. 어떤 암호를 입력해도 승인되지 않으니 입력하지 마세요.','작업은 실행되지 않았습니다. 서비스 관리자가 승인자 설정(RIAN_STAGE_APPROVERS_JSON)을 확인해야 합니다.')+
      '<p>대상 PC: <strong>'+escapeHtml(preview.device)+'</strong><br>작업: <strong>'+escapeHtml(preview.label)+'</strong><br>오류 코드: <code>OWNER_APPROVER_NOT_CONFIGURED</code></p>',503);
  }
  const denyModePage=preview=>page('<h1>이 PC는 새 작업 차단(Deny) 모드입니다</h1>'+
    '<p>대상 PC: <strong>'+escapeHtml(preview.device)+'</strong><br>작업: <strong>'+escapeHtml(preview.label)+'</strong></p>'+
    '<p>소유자가 권한 관리센터에서 이 PC의 새 작업을 막아 두었습니다. 승인할 수 없고, 아무것도 실행되지 않았습니다.</p>'+
    (ownerClick?'<p><a style="color:#9fcaff" href="/v2/permissions">권한 관리센터</a></p>':''),409);
  function approvalPage(preview,msg='',status=200,submitted=null){
    const exp=nowS()+600,ticket=formTicket(preview.jobId,exp);
    // Always Ask: a standing grant is not offered (and is not created from a stale form).
    const grantable=preview.grantable&&preview.mode!=='ASK';
    const when=t=>new Date(t*1000).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'});
    const chosen=(key,fallback,max)=>{const n=Number(submitted?.get(key));return Number.isInteger(n)&&n>=1&&n<=max?n:fallback;};
    const repeat=grantable&&submitted?.get('standing')==='1';
    return page('<h1>'+ (msg?'승인되지 않았습니다':'RIAN Commander V2 작업 승인')+'</h1>'+
      (msg?alertBox(msg,'작업은 실행되지 않았습니다.'):'')+
      (centerDevices.has(preview.device)&&preview.kind==='storage.inventory'?'<p><a style="color:#9fcaff" href="/v2/permissions">Google 인증·패스키 권한 관리센터</a></p>':'')+
      '<p>대상 PC: <strong>'+escapeHtml(preview.device)+'</strong><br>작업: <strong>'+escapeHtml(preview.label)+'</strong></p>'+
      '<ul>'+preview.lines.map(l=>'<li>'+escapeHtml(l)+'</li>').join('')+'</ul>'+
      '<p>정확한 매개변수: <code>'+escapeHtml(JSON.stringify(preview.params))+'</code><br>최대 실행 시간: '+Math.round(preview.maxRuntimeSeconds/60)+'분 · 승인 요청 만료: '+escapeHtml(when(preview.approvalExpiresAt))+' (한국시간)</p>'+
      '<p>임의 명령, PowerShell, 다른 PC, 메일 발송·삭제는 포함되지 않습니다. 승인 전에는 아무것도 실행되지 않습니다.</p>'+

      '<form method="POST" action="/v2/approve/'+escapeHtml(preview.jobId)+'"><input type="hidden" name="ticket" value="'+escapeHtml(ticket)+'">'+
      (ownerClick?'<p>권한 관리센터에 로그인되어 있으면 암호 없이 승인·거부 버튼으로 처리합니다: <a style="color:#9fcaff" href="/v2/permissions">권한 관리센터 로그인</a></p>':'')+
      (grantable?'<fieldset><legend>반복 승인 (선택)</legend><label><input type="checkbox" name="standing" value="1" style="width:auto"'+(repeat?' checked':'')+'> 같은 PC·같은 작업·같은 매개변수에 한해 아래 기간·횟수 동안 암호 없이 다시 실행 허용</label>'+
        '<label for="minutes">기간(분, 1~1440)</label><input id="minutes" name="minutes" type="number" min="1" max="1440" value="'+chosen('minutes',1440,1440)+'">'+
        '<label for="runs">추가 실행 횟수 (1~50)</label><input id="runs" name="runs" type="number" min="1" max="50" value="'+chosen('runs',10,50)+'"></fieldset>'
        :'<p>이 작업은 반복 승인 대상이 아니며 이번 1건만 승인됩니다.'+(preview.grantable?' (이 PC는 매번 승인 모드입니다.)':'')+'</p>')+
      '<p>이 승인 서비스(<code>'+escapeHtml(serviceHost)+'</code>)에 등록된 소유자 승인 암호가 필요합니다. ChatGPT 로그인 암호나 다른 서비스의 승인 암호와 같다고 가정하지 마세요.</p><label for="password">소유자 승인 암호</label><input id="password" name="password" type="password" minlength="16" autocomplete="current-password" required>'+
      '<button type="submit">이 범위로 승인</button></form>',status);
  }

  async function approve(request,jobId){
    const origin=request.headers.get('origin');
    // A browser that still sends "Origin: null" is accepted only with its own same-origin fetch
    // metadata (Sec-Fetch-Site cannot be set by page scripts). The HMAC ticket and password still apply.
    const sameOriginBrowser=origin==='null'&&request.headers.get('sec-fetch-site')==='same-origin';
    if(origin!==publicOrigin&&!sameOriginBrowser)return page('<h1>다른 출처의 승인 요청 차단</h1>',403);
    if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/x-www-form-urlencoded')return page('<h1>잘못된 승인 양식</h1>',400);
    let form;try{form=new URLSearchParams(new TextDecoder('utf-8',{fatal:true}).decode(await readBody(request,8000)));}catch{return page('<h1>잘못된 승인 양식</h1>',400);}
    let preview;try{preview=queue.approvalPreview(jobId);}catch{return page('<h1>작업을 찾을 수 없습니다.</h1>',404);}
    if(preview.state!=='AWAITING_APPROVAL')return page('<h1>이미 처리되었거나 만료된 승인 요청입니다.</h1><p>현재 상태: '+escapeHtml(preview.state)+'</p>',409);
    if(preview.passkeyOnly)return passkeyOnlyPage(preview);
    if(preview.mode==='DENY')return denyModePage(preview);
    if(preview.centerOnly)return centerOnlyPage(preview);
    const approver=approverFor(preview);
    if(!approver)return approverMissingPage(preview);
    if(!ticketOK(form.get('ticket'),jobId)){approvalRejected(jobId,'FORM_TICKET_INVALID_OR_EXPIRED');return approvalPage(preview,'승인 양식이 유효하지 않거나 만료되었습니다. 새 양식이 표시되었습니다.',409,form);}
    const ip=(request.headers.get('x-forwarded-for')||'local').split(',')[0].trim().slice(0,60),key=preview.tenantId+'|'+ip;
    // Per client and per job: a spoofed X-Forwarded-For cannot buy unlimited guesses for one job.
    const jobKey='job|'+jobId;
    let f=failures.get(key);if(!f||f.until<nowS())f={count:0,until:nowS()+600};
    let g=failures.get(jobKey);if(!g||g.until<nowS())g={count:0,until:nowS()+900};
    if(f.count>=5||g.count>=10)return page('<h1>암호 시도 횟수 초과</h1><p>잠시 뒤 다시 시도하세요.</p>',429);
    if(!passwordOK(approver,form.get('password')||'')){
      f.count++;g.count++;failures.set(key,f);failures.set(jobKey,g);
      approvalRejected(jobId,'OWNER_CREDENTIAL_REJECTED');
      return approvalPage(preview,'승인 암호가 일치하지 않습니다. 브라우저 자동완성이나 다른 서비스의 암호가 들어갔을 수 있으니 같은 값을 반복해서 보내지 마세요.',401,form);
    }
    failures.delete(key);
    // A stale form can still carry the repeat option for a job that cannot hold a grant (storage
    // inventory without a client reference): approve this one run only, never a broader grant.
    const repeatRequested=form.get('standing')==='1';
    let grant=null;
    const grantable=preview.grantable&&preview.mode!=='ASK';
    if(repeatRequested&&grantable){
      const minutes=Number(form.get('minutes')),maxRuns=Number(form.get('runs'));
      grant={minutes,maxRuns};
    }
    try{
      const r=queue.approve({approver:{tenantId:preview.tenantId,ownerId:preview.ownerId},jobId,grant});
      return page('<h1>승인 완료</h1><p>작업이 대기열에 들어갔습니다. PC 에이전트가 가져가 실행하며, ChatGPT에서 rian_v2_job_status로 진행률과 결과를 확인할 수 있습니다.</p>'+
        (r.grantId?'<p>반복 승인 '+escapeHtml(String(grant.maxRuns))+'회 / '+escapeHtml(String(grant.minutes))+'분이 같은 범위에 한해 적용됩니다. ChatGPT의 rian_v2_revoke_grant로 즉시 취소할 수 있습니다.</p>':'')+
        (repeatRequested&&!grantable?'<p>이 작업은 반복 승인 대상이 아니거나 이 PC가 매번 승인 모드여서 이번 1건만 승인했습니다.</p>':''));
    }catch(e){return page('<h1>승인하지 못했습니다</h1><p>'+escapeHtml(publicError(e))+'</p>',409);}
  }

  async function agent(request,path){
    const actor=authenticate(request,'agent');
    const body=await jsonBody(request);
    if(path==='/v2/agent/claim'){exact(body,['deviceId'],['deviceId']);return json(queue.claim({actor,deviceId:body.deviceId}));}
    const m=/^\/v2\/agent\/jobs\/([0-9a-f-]{36})\/(heartbeat|complete)$/.exec(path);
    if(!m)return json({error:'NOT_FOUND'},404);
    if(m[2]==='heartbeat'){exact(body,['leaseToken','progress','output','inputAck'],['leaseToken']);
      return json(queue.heartbeat({actor,jobId:m[1],leaseToken:body.leaseToken,progress:body.progress??{},output:body.output??null,inputAck:body.inputAck??null}));}
    exact(body,['leaseToken','outcome','exitCode','output'],['leaseToken','outcome','exitCode','output']);
    return json(queue.complete({actor,jobId:m[1],...body}));
  }

  return async function handle(request){
    const url=new URL(request.url),path=url.pathname,method=request.method.toUpperCase();
    try{
      const approveMatch=/^\/v2\/approve\/([0-9a-f-]{36})$/.exec(path);
      if(method==='GET'&&approveMatch&&UUID.test(approveMatch[1])&&!url.hash&&url.searchParams.size===1&&url.searchParams.get('utm_source')==='chatgpt.com'){
        return new Response(null,{status:303,headers:{location:path,'cache-control':'no-store','referrer-policy':'no-referrer'}});
      }
      if(url.search||url.hash)return json({error:'NOT_FOUND'},404);
      if(approveMatch&&UUID.test(approveMatch[1])){
        if(method==='GET'){
          let preview;try{preview=queue.approvalPreview(approveMatch[1]);}catch{return page('<h1>작업을 찾을 수 없습니다.</h1>',404);}
          if(preview.state!=='AWAITING_APPROVAL')return page('<h1>이미 처리되었거나 만료된 승인 요청입니다.</h1><p>현재 상태: '+escapeHtml(preview.state)+'</p>',409);
          if(preview.passkeyOnly)return passkeyOnlyPage(preview);
          if(preview.mode==='DENY')return denyModePage(preview);
          const click=ownerClick?.(request,preview);
          if(click)return page(click);
          if(preview.centerOnly)return centerOnlyPage(preview);
          if(!approverFor(preview))return approverMissingPage(preview);
          return approvalPage(preview);
        }
        if(method==='POST')return await approve(request,approveMatch[1]);
      }
      if(method==='POST'&&path==='/v2/mcp')return await mcp(request);
      if(method==='POST'&&path.startsWith('/v2/agent/'))return await agent(request,path);
      return json({error:'NOT_FOUND'},404);
    }catch(e){
      const code=publicError(e);
      if(code==='UNAUTHENTICATED')return json({error:code},401);
      if(code==='NOT_FOUND')return json({error:'NOT_FOUND'},404);
      if(code==='BODY_TOO_LARGE')return json({error:code},413);
      if(/LEASE|CONFLICT|NOT_RUNNING|ALREADY|LATE/.test(code))return json({error:code},409);
      return json({error:code},400);
    }
  };
}
export const _test={publicError};
export const clientRefFor=clientId=>createHash('sha256').update('rian-v2-client|'+clientId).digest('hex').slice(0,32);
