/**
 * RIAN Commander V2 long-running job kinds.
 *
 * The server never sends argv, a shell string, a working directory or a file
 * path to an agent. A job is only (kind, bounded params). Each agent keeps its
 * own local allowlist and builds the fixed local operation itself, so a
 * compromised relay cannot turn a mail sync into an arbitrary command.
 *
 * The one deliberate exception is the owner-approved remote execution family
 * (exec.*, file.*; REMOTE-EXECUTION.md): it carries a command or a path, and it
 * exists only when the server is configured for it (allowRemoteExec), only for
 * devices whose fleet policy holds the remote_exec data class, only on PCs whose
 * own config enables the kinds with a local exec policy, and every job is
 * approved with a passkey, once or through a time-limited session scope.
 *
 * Mail bounds are NOT re-invented here: they come from the reviewed
 * `planOutlookOperation` scope (1-14 day sync, <=1000 messages, one hex message
 * ID per read, metadata-only search). No kind can send, delete or move mail.
 */
import {createHash} from 'node:crypto';
import {STORAGE_METADATA,AGENT_MAINTENANCE,REMOTE_EXEC} from './fleet-policy.mjs';
import {classify,validateSessionScope,absolutePath,SHELLS,MAX_COMMAND,MAX_TIMEOUT} from './exec-policy.mjs';
import {planOutlookOperation} from './outlook-ops-scope.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
function exactKeys(params,allowed,required=allowed){
  if(!params||typeof params!=='object'||Array.isArray(params))throw Error('INVALID_PARAMS');
  if(Object.keys(params).some(k=>!allowed.includes(k))||required.some(k=>!Object.hasOwn(params,k)))throw Error('INVALID_PARAMS');
}
function plan(request){
  try{return planOutlookOperation(request);}catch(e){throw Error('MAIL_SCOPE_DENIED:'+String(e.message).slice(0,40));}
}

const MAIL_KINDS={
  'mail.sync':{
    label:'업무메일 색인 동기화 (신규 메일 병합, 기존 색인 자동 백업)',
    lockGroup:'mail-index',maxRuntimeSeconds:3600,leaseSeconds:120,grantable:true,
    validate(p){
      exactKeys(p,['days','maxMessages']);
      const planned=plan({kind:'sync',days:p.days,maxMessages:p.maxMessages});
      if(planned.mode!=='DURABLE_BACKGROUND_JOB_REQUIRED'||planned.maySend||planned.mayDelete||planned.mayWriteMailbox)throw Error('MAIL_SCOPE_DENIED');
      return {days:p.days,maxMessages:p.maxMessages};
    },
    describe:p=>['최근 '+p.days+'일, 최대 '+p.maxMessages+'건을 읽기 전용(IMAP EXAMINE / BODY.PEEK)으로 가져와 로컬 색인에 병합',
      '기존 색인은 쓰기 전에 자동 백업, 계정이 다르면 아무것도 바꾸지 않고 중단','메일 발송·삭제·이동·읽음 표시 변경 없음']
  },
  'mail.search':{
    label:'업무메일 메타데이터 검색 (제목·보낸사람·날짜만)',
    lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:true,
    validate(p){
      exactKeys(p,['query','limit'],['query']);
      const limit=p.limit===undefined?20:p.limit;
      plan({kind:'search',query:p.query,limit});
      return {query:p.query,limit};
    },
    describe:p=>['검색어와 일치하는 메일의 제목·보낸사람·날짜·메시지 ID만 최대 '+p.limit+'건','본문은 반환하지 않음']
  },
  'mail.read':{
    label:'선택한 메일 1건 본문 읽기',
    lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:false,
    validate(p){
      exactKeys(p,['messageId']);
      plan({kind:'read',messageId:p.messageId});
      return {messageId:p.messageId};
    },
    describe:p=>['메시지 ID '+p.messageId+' 단 1건의 본문만 (최대 64KB)','다른 메일·첨부파일·폴더는 열지 않음','본문은 서버 로그·감사 기록에 남기지 않음']
  }
};

const DIAG_KINDS={
  'diag.wait':{
    label:'합성 장시간 진단 작업 (대기·진행률 보고만, 파일·메일 접근 없음)',
    lockGroup:'diag',maxRuntimeSeconds:960,leaseSeconds:45,grantable:true,
    validate(p){
      exactKeys(p,['seconds']);
      if(!Number.isInteger(p.seconds)||p.seconds<1||p.seconds>900)throw Error('INVALID_PARAMS');
      return {seconds:p.seconds};
    },
    describe:p=>[p.seconds+'초 동안 대기하며 진행률만 보고','파일·메일·네트워크 접근 없음']
  }
};

const intIn=(v,lo,hi)=>{if(!Number.isInteger(v)||v<lo||v>hi)throw Error('INVALID_PARAMS');return v;};
/**
 * Fleet kinds (RIAN AI Fleet pool). Each agent builds the fixed local operation itself; none of
 * them takes a path, a command, a model name or a data file from the server. `gpu: true` kinds
 * share one 'gpu' lock group per PC and get a GPU memory hand-back check on completion.
 * `dataClass` is what the job touches: inventory/bench/probe only read the machine or make
 * synthetic tensors, so they are 'synthetic'.
 */
const FLEET_KINDS={
  'salpion.worker.status':{
    label:'Mac SALPION Nano AI 워커 상태 조회 (읽기 전용)',
    lockGroup:'salpion-worker',maxRuntimeSeconds:120,leaseSeconds:45,grantable:true,ramMiB:128,gpu:false,dataClass:'synthetic',
    validate(p){exactKeys(p,[]);return {};},
    describe:()=>['이 PC에 미리 등록된 Nano 워커의 프로세스 소유권, 로컬 상태, 모델 SHA-256 및 루프백 health만 조회',
      '토큰·영상·파일 내용·명령줄은 반환하지 않음']
  },
  'salpion.worker.start':{
    label:'Mac SALPION Nano AI 워커 시작 (고정된 로컬 구성, 매회 소유자 승인)',
    lockGroup:'salpion-worker',maxRuntimeSeconds:180,leaseSeconds:45,grantable:false,ramMiB:2048,gpu:false,dataClass:'synthetic',
    validate(p){exactKeys(p,[]);return {};},
    describe:()=>['이 PC의 소유자 구성에 고정된 Python·스크립트·Nano 가중치 SHA-256·개인 토큰 파일만 사용',
      '워커는 127.0.0.1에만 바인드, Tailscale/Serve·방화벽·ACL 변경 없음',
      '현재 메모리 압력 및 보호 서비스 확인 후 시작; 반복 승인 불가']
  },
  'salpion.worker.stop':{
    label:'Mac SALPION Nano AI 워커 종료 (소유 프로세스만, 매회 소유자 승인)',
    lockGroup:'salpion-worker',maxRuntimeSeconds:120,leaseSeconds:45,grantable:false,ramMiB:128,gpu:false,dataClass:'synthetic',
    validate(p){exactKeys(p,[]);return {};},
    describe:()=>['RIAN이 시작하고 PID·시작 시각·명령 정체성이 일치하는 Nano 워커 프로세스에만 종료 신호',
      'Youngmin 연구, LM Studio, Ollama, n8n, Docker 등 다른 프로세스는 건드리지 않음; 반복 승인 불가']
  },
  'fleet.inventory':{
    label:'장비 자원 읽기 (CPU·RAM·GPU·디스크·암호화·실행환경·AI 프로세스 이름, 읽기 전용)',
    lockGroup:'fleet-inventory',maxRuntimeSeconds:180,leaseSeconds:60,grantable:true,ramMiB:128,gpu:false,dataClass:'synthetic',
    validate(p){exactKeys(p,[]);return {};},
    describe:()=>['CPU·RAM·GPU·디스크 사용량, 디스크 암호화 상태, OS·CUDA·PyTorch 버전, AI 서버 프로세스 이름 및 Windows GPU 엔진의 PID·프로세스 이름·점유율 표본만 읽음',
      '프로세스 명령줄·파일 내용·인증정보는 읽지 않음, 아무것도 바꾸거나 종료하지 않음']
  },
  'fleet.cpu_bench':{
    label:'합성 CPU 작업 1조각 (SHA-256 연쇄 계산, 파일·네트워크 접근 없음)',
    lockGroup:null,maxRuntimeSeconds:900,leaseSeconds:45,grantable:true,ramMiB:64,gpu:false,dataClass:'synthetic',workUnits:p=>p.units,
    validate(p){exactKeys(p,['chunk','units']);return {chunk:intIn(p.chunk,0,9999),units:intIn(p.units,1,200)};},
    describe:p=>['조각 '+p.chunk+': SHA-256 연쇄 '+p.units+'단위 계산 후 결과 해시와 걸린 시간만 보고','파일·네트워크·GPU 접근 없음']
  },
  'fleet.blob_verify':{
    label:'모델·백업 저장소 무결성 검사 (파일 이름=SHA-256인 저장소를 PC 안에서 해시 대조, 내용 반출 없음)',
    lockGroup:null,maxRuntimeSeconds:3600,leaseSeconds:60,grantable:true,ramMiB:256,gpu:false,dataClass:'public',
    validate(p){
      exactKeys(p,['store','shard','shards']);
      if(typeof p.store!=='string'||!/^[a-z][a-z0-9-]{1,31}$/.test(p.store))throw Error('INVALID_PARAMS');
      const shards=intIn(p.shards,1,64),shard=intIn(p.shard,0,63);if(shard>=shards)throw Error('INVALID_PARAMS');
      return {store:p.store,shard,shards};
    },
    describe:p=>['이 PC 설정에 등록된 저장소 "'+p.store+'"의 '+(p.shard+1)+'/'+p.shards+' 조각만 읽어 SHA-256을 파일 이름과 대조',
      '저장소 위치는 PC가 자기 설정에서 정함(서버는 이름만 보냄), 결과는 개수·바이트·불일치 파일 이름뿐','아무것도 쓰거나 옮기지 않음']
  },
  'dev.test_shard':{
    label:'코드 테스트 1조각 실행 (PC 설정의 고정 명령, 지정 커밋의 깨끗한 체크아웃에서만)',
    lockGroup:null,maxRuntimeSeconds:1800,leaseSeconds:60,grantable:true,ramMiB:2048,gpu:false,dataClass:'public',
    validate(p){
      exactKeys(p,['suite','commit','shard','shards']);
      if(typeof p.suite!=='string'||!/^[a-z][a-z0-9-]{1,31}$/.test(p.suite))throw Error('INVALID_PARAMS');
      if(typeof p.commit!=='string'||!/^[0-9a-f]{40}$/.test(p.commit))throw Error('INVALID_PARAMS');
      const shards=intIn(p.shards,1,64),shard=intIn(p.shard,0,63);if(shard>=shards)throw Error('INVALID_PARAMS');
      return {suite:p.suite,commit:p.commit,shard,shards};
    },
    describe:p=>['테스트 묶음 "'+p.suite+'"의 '+(p.shard+1)+'/'+p.shards+' 조각을 커밋 '+p.commit.slice(0,12)+'에서 실행',
      '명령과 체크아웃 위치는 PC 자기 설정이 정함, 체크아웃이 그 커밋이 아니거나 변경된 파일이 있으면 실행하지 않음',
      '결과는 통과/실패와 마지막 출력 일부(2KB)만']
  },
  'fleet.gpu_probe':{
    label:'GPU 할당·반환 확인 (합성 텐서 할당 후 하위 프로세스 종료, 메모리 반환 측정)',
    lockGroup:'gpu',maxRuntimeSeconds:300,leaseSeconds:45,grantable:true,ramMiB:512,gpu:true,dataClass:'synthetic',
    validate(p){exactKeys(p,['mib']);return {mib:intIn(p.mib,16,2048)};},
    describe:p=>[p.mib+' MiB 합성 텐서를 하위 프로세스에서 할당·해제','하위 프로세스 종료 후 GPU 메모리가 작업 전 수준으로 돌아왔는지 측정',
      '보호 대상 GPU 프로세스(운영 서버 등)가 있으면 시작하지 않음']
  },
  'youngmin.qlora_probe':{
    label:'Youngmin QLoRA 학습 가능성 사전 시험 (무작위 가중치·합성 토큰, 비공개 데이터 없음)',
    lockGroup:'gpu',maxRuntimeSeconds:3600,leaseSeconds:60,grantable:false,ramMiB:6144,gpu:true,dataClass:'synthetic',
    validate(p){
      exactKeys(p,['seqLen','batch','steps','rank','gradCheckpointing']);
      if(typeof p.gradCheckpointing!=='boolean')throw Error('INVALID_PARAMS');
      return {seqLen:intIn(p.seqLen,64,2048),batch:intIn(p.batch,1,8),steps:intIn(p.steps,1,20),rank:intIn(p.rank,4,64),gradCheckpointing:p.gradCheckpointing};
    },
    describe:p=>['공개 Qwen3-8B 구조를 무작위 가중치로 4-bit 적재 (가중치 다운로드·비공개 데이터 없음)',
      '합성 토큰 seq '+p.seqLen+', batch '+p.batch+', LoRA r'+p.rank+', '+p.steps+'스텝, gradient checkpointing '+(p.gradCheckpointing?'켬':'끔'),
      '최대 VRAM·적재 시간·스텝 시간 측정, 끝나면 GPU 메모리 반환 확인','매번 소유자 승인 필요 (반복 승인 불가)']
  }
};
export const FLEET_KIND_NAMES=Object.freeze(Object.keys(FLEET_KINDS));

/**
 * Self-maintenance of the RIAN agent (rian_maintenance.py on the PC). The server never sends a URL,
 * path or command: only a pinned release from staging configuration (repository, 40-hex commit, agent
 * file names with SHA-256, kinds to add) or an update id. Every one needs the owner's passkey in the
 * permission center, once per job: none is grantable and the password approval page refuses them.
 */
export const AGENT_KIND_NAMES=Object.freeze(['agent.status','agent.health','agent.update.check','agent.update.plan',
  'agent.update.apply','agent.update.status','agent.update.rollback']);
const AGENT_FILES=new Set(['rian-v2-agent.py','rian_maintenance.py','rian_exec.py','rian_mail_index.py','tenant-artifact-agent.py',
  'storage_inventory.py','rian_fleet_tasks.py','rian_ai_worker.py','youngmin_qlora_measure.py']);
const RELEASE_KEYS='add_kinds,base_path,commit,device,files,id,platform,repo';
const RELEASE_KEYS_WITH_POLICY='add_kinds,base_path,commit,device,exec_policy,files,id,platform,repo';
const PLATFORM_SHELLS={darwin:['zsh','bash','sh'],win32:['powershell','cmd']};
// Roots that would make the directory rules meaningless or expose the system: refused as allowed roots.
// Same lists as rian_maintenance.py / rian_exec.py on the PC (POSIX lists used for macOS).
const BROAD_EXACT={darwin:['/','/users','/volumes','/opt','/home'],win32:['c:\\users']};
const SYSTEM_UNDER={darwin:['/system','/library','/applications','/usr','/bin','/sbin','/etc','/private','/var','/dev','/cores','/proc','/sys','/boot','/root'],
  win32:['c:\\windows','c:\\program files','c:\\program files (x86)','c:\\programdata']};
// One level below these is a whole home folder (keys, keychains, browser profiles) or a whole volume.
const ONE_BELOW={darwin:['/users','/home','/volumes'],win32:['c:\\users']};
/** A disk, a system folder, the all-users folder, a whole home folder or a whole volume (exec-policy-cases.json "roots"). */
export function rootTooBroad(root,platform){
  const fam=platform==='win32'?'win32':'darwin',sep=fam==='win32'?'\\':'/';
  let r=String(root).replace(fam==='win32'?/[\\/]+/g:/\/+/g,sep).toLowerCase();
  if(r.endsWith(sep))r=r.slice(0,-1);
  if(!r||(fam==='win32'&&/^[a-z]:$/.test(r)))return true;
  return BROAD_EXACT[fam].includes(r)||SYSTEM_UNDER[fam].some(s=>r===s||r.startsWith(s+sep))||
    ONE_BELOW[fam].some(s=>r.startsWith(s+sep)&&!r.slice(s.length+1).includes(sep));
}
/** The PC's local remote-execution policy a release may set (checked again on the PC). All keys required. */
export function validateExecPolicy(p,platform){
  if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).sort().join(',')!=='allow_stdin,max_parallel,max_timeout_seconds,roots,shells')throw Error('INVALID_EXEC_POLICY');
  const abs=platform==='win32'?/^[A-Za-z]:[\\/]/:/^\//;
  if(!Array.isArray(p.roots)||p.roots.length<1||p.roots.length>16||new Set(p.roots).size!==p.roots.length||
    !p.roots.every(r=>typeof r==='string'&&r.length<=1024&&abs.test(r)&&!/[\0\r\n]/.test(r)&&!/(^|[\\/])\.\.?([\\/]|$)/.test(r)))throw Error('INVALID_EXEC_POLICY');
  if(p.roots.some(r=>rootTooBroad(r,platform)))throw Error('EXEC_POLICY_ROOT_TOO_BROAD');
  const shells=PLATFORM_SHELLS[platform];
  if(!shells||!Array.isArray(p.shells)||!p.shells.length||new Set(p.shells).size!==p.shells.length||!p.shells.every(s=>shells.includes(s)))throw Error('INVALID_EXEC_POLICY');
  if(!Number.isInteger(p.max_timeout_seconds)||p.max_timeout_seconds<1||p.max_timeout_seconds>43200||typeof p.allow_stdin!=='boolean'||
    !Number.isInteger(p.max_parallel)||p.max_parallel<1||p.max_parallel>16)throw Error('INVALID_EXEC_POLICY');
  return Object.freeze({roots:Object.freeze([...p.roots]),shells:Object.freeze([...p.shells]),max_timeout_seconds:p.max_timeout_seconds,
    allow_stdin:p.allow_stdin,max_parallel:p.max_parallel});
}
const isExecKind=k=>k.startsWith('exec.')||k.startsWith('file.');
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Pinned agent releases from configuration, rebuilt in a fixed key order (they become job params). */
export function validateAgentReleases(raw){
  if(!Array.isArray(raw)||raw.length>20)throw Error('INVALID_AGENT_RELEASES');
  const ids=new Set();
  return Object.freeze(raw.map(r=>{
    if(!r||typeof r!=='object'||Array.isArray(r)||![RELEASE_KEYS,RELEASE_KEYS_WITH_POLICY].includes(Object.keys(r).sort().join(',')))throw Error('INVALID_AGENT_RELEASES');
    if(typeof r.id!=='string'||!/^[a-z0-9][a-z0-9.-]{2,63}$/.test(r.id)||ids.has(r.id))throw Error('INVALID_AGENT_RELEASES');
    ids.add(r.id);
    if(typeof r.device!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(r.device)||!['darwin','win32'].includes(r.platform))throw Error('INVALID_AGENT_RELEASES');
    if(r.repo!=='youthofdnation/AI-Lab'||r.base_path!=='rian-commander/eemf-operator')throw Error('AGENT_RELEASE_SOURCE_NOT_ALLOWED');
    if(typeof r.commit!=='string'||!/^[0-9a-f]{40}$/.test(r.commit))throw Error('INVALID_AGENT_RELEASES');
    const names=r.files&&typeof r.files==='object'&&!Array.isArray(r.files)?Object.keys(r.files).sort():[];
    if(!names.length||names.length>AGENT_FILES.size||names.some(n=>!AGENT_FILES.has(n)||typeof r.files[n]!=='string'||!/^[0-9a-f]{64}$/.test(r.files[n])))
      throw Error('AGENT_RELEASE_FILES_NOT_ALLOWED');
    if(!Array.isArray(r.add_kinds)||r.add_kinds.length>32||new Set(r.add_kinds).size!==r.add_kinds.length||
      r.add_kinds.some(k=>typeof k!=='string'||!/^[a-z][a-z0-9_.]{2,63}$/.test(k)))throw Error('INVALID_AGENT_RELEASES');
    // Remote execution kinds only arrive together with the PC's local policy for them.
    if(r.add_kinds.some(isExecKind)&&r.exec_policy===undefined)throw Error('EXEC_POLICY_REQUIRED_FOR_EXEC_KINDS');
    const policy=r.exec_policy===undefined?null:validateExecPolicy(r.exec_policy,r.platform);
    return Object.freeze({id:r.id,device:r.device,platform:r.platform,repo:r.repo,commit:r.commit,base_path:r.base_path,
      files:Object.freeze(Object.fromEntries(names.map(n=>[n,r.files[n]]))),add_kinds:Object.freeze([...r.add_kinds]),
      ...(policy?{exec_policy:policy}:{})});
  }));
}

function agentKinds(releases){
  const release=(p,deviceId)=>{
    exactKeys(p,['release_id']);
    const r=releases.find(x=>x.id===p.release_id&&x.device===deviceId);
    if(!r)throw Error('AGENT_RELEASE_NOT_ALLOWED');
    return {release:r};
  };
  const updateId=p=>{exactKeys(p,['update_id']);if(typeof p.update_id!=='string'||!UUID.test(p.update_id))throw Error('INVALID_PARAMS');return {update_id:p.update_id};};
  const none=p=>{exactKeys(p,[]);return {};};
  const base={lockGroup:'agent-maintenance',dataClass:AGENT_MAINTENANCE,grantable:false,passkeyOnly:true,ramMiB:64,gpu:false,maxRuntimeSeconds:180,leaseSeconds:60};
  const restartTarget=r=>r.platform==='darwin'?'이 PC의 RIAN 에이전트 LaunchAgent(company.rian.commander.v2.agent)만':'Windows 예약 작업 재시작은 아직 지원하지 않음 (PC가 거부)';
  const releaseLines=r=>['대상 PC: '+r.device+' ('+r.platform+')','릴리스: '+r.id+' · 고정 커밋 '+r.commit+' ('+r.repo+')',
    ...Object.entries(r.files).map(([n,h])=>'파일 '+n+' · SHA-256 '+h),
    'PC 허용 작업 추가: '+(r.add_kinds.length?r.add_kinds.join(', '):'없음'),
    ...(r.exec_policy?['⚠ 이 PC의 원격 실행을 켬 — 로컬 실행 정책 설정: 허용 디렉터리 '+r.exec_policy.roots.join(', '),
      '셸 '+r.exec_policy.shells.join(', ')+' · 명령 최대 '+Math.round(r.exec_policy.max_timeout_seconds/60)+'분 · 실행 중 입력 '+(r.exec_policy.allow_stdin?'허용':'불허')+' · 동시 실행 '+r.exec_policy.max_parallel+'개',
      '켠 뒤에도 모든 명령·파일 작업은 매번 또는 시간 제한 세션으로 패스키 승인, 위험 명령은 개별 승인, 차단 명령은 실행 불가. 에이전트 자신의 설치·상태·토큰 폴더는 파일 도구로 열 수 없음']:[])];
  return {
    'agent.status':{...base,label:'RIAN 에이전트 상태 조회 (설치 파일 SHA-256·지원 작업·실행 상태, 읽기 전용)',validate:none,
      describe:()=>['설치된 에이전트 파일의 SHA-256, 지원·허용 작업, LaunchAgent 상태, 최근 업데이트 기록만 조회','장치 토큰·메일·설정 값은 반환하지 않으며 아무것도 바꾸지 않음']},
    'agent.health':{...base,label:'RIAN 에이전트 정상 여부 점검 (읽기 전용)',validate:none,
      describe:()=>['에이전트 자체 status 검사(설정·모듈·메일 색인 개수), LaunchAgent 상태, 마지막 서버 연결 시각만 확인','아무것도 바꾸지 않음']},
    'agent.update.check':{...base,label:'RIAN 에이전트 업데이트 확인 (설치본과 고정 릴리스 해시 비교, 읽기 전용)',validate:release,
      describe:p=>[...releaseLines(p.release),'설치본 파일 해시와 비교만 하며 아무것도 바꾸지 않음']},
    'agent.update.plan':{...base,label:'RIAN 에이전트 업데이트 계획 (변경 파일·재시작·백업·롤백 확인, 읽기 전용)',validate:release,
      describe:p=>[...releaseLines(p.release),'재시작 대상: '+restartTarget(p.release),'바뀌는 파일·추가 작업·실행 중 작업 수만 보고하며 아무것도 바꾸지 않음']},
    'agent.update.apply':{...base,label:'RIAN 에이전트 업데이트 적용 (고정 커밋·SHA-256, 매회 패스키 1회 승인)',maxRuntimeSeconds:900,leaseSeconds:240,validate:release,
      describe:p=>[...releaseLines(p.release),
        '재시작 대상: '+restartTarget(p.release),
        '사전 검증: 다운로드한 파일의 SHA-256 일치와 새 에이전트 자체 status 검사를 통과해야만 교체, 다른 작업이 실행 중이면 시작하지 않음',
        '백업: 기존 에이전트 파일과 agent.json을 PC 안 state/maintenance/backups/<이 작업 ID>에 저장',
        '롤백: 재시작 후 새 에이전트가 서버에 다시 연결되지 않거나 검사에 실패하면 자동 복구, 성공 후에도 agent.update.rollback(별도 패스키 승인)으로 복구',
        '영향 범위: agent.json은 허용 작업 추가'+(p.release.exec_policy?'와 로컬 실행 정책(exec) 설정':'')+' 외에 그대로. 장치 토큰·OAuth·패스키·메일 색인·승인 정책은 변경하지 않고 SALPION 워커·Ollama·MLX·학습 프로세스는 종료하지 않음',
        '1회 승인 전용 (반복 승인 불가)']},
    'agent.update.status':{...base,label:'RIAN 에이전트 업데이트 진행 기록 조회 (읽기 전용)',validate:updateId,
      describe:p=>['업데이트 '+p.update_id+'의 단계별 기록과 결과만 조회']},
    'agent.update.rollback':{...base,label:'RIAN 에이전트 이전 버전 복구 (매회 패스키 1회 승인)',maxRuntimeSeconds:900,leaseSeconds:240,validate:updateId,
      describe:p=>['업데이트 '+p.update_id+' 직전에 PC 안에 저장한 에이전트 파일과 agent.json으로 복구',
        '그 업데이트가 새로 추가한 파일(예: rian_exec.py)은 지우고, 허용 작업과 로컬 실행 정책도 agent.json과 함께 이전 상태로 돌아감',
        '현재 파일이 그 업데이트 직후와 다르면 복구하지 않음 (더 나중 변경을 덮어쓰지 않음)',
        '복구 전 현재 상태도 다시 백업하고, 재시작 후 재연결·검사에 실패하면 자동으로 되돌림','재시작 대상: 이 PC의 RIAN 에이전트만','1회 승인 전용 (반복 승인 불가)']}
  };
}

const CAP_KO={run:'명령 실행',input:'실행 중 입력',processes:'프로세스 목록',read:'파일 읽기·목록',search:'파일 검색',write:'파일 쓰기·폴더 생성·이동',edit:'파일 정밀 편집'};
export const EXEC_KIND_NAMES=Object.freeze(['exec.run','exec.processes','exec.session','file.read','file.list','file.info','file.search','file.write','file.edit','file.mkdir','file.move']);
function execKinds(){
  const base={lockGroup:null,dataClass:REMOTE_EXEC,grantable:false,passkeyOnly:true,ramMiB:64,gpu:false,maxRuntimeSeconds:120,leaseSeconds:60,
    // An approved command should not start hours later when a PC comes back online.
    queueTtlSeconds:1800};
  const text=(v,lo,hi)=>typeof v==='string'&&v.length>=lo&&v.length<=hi&&!v.includes('\0');
  const int=(v,d,lo,hi)=>{const x=v===undefined?d:v;if(!Number.isInteger(x)||x<lo||x>hi)throw Error('INVALID_PARAMS');return x;};
  const path=v=>{if(!absolutePath(v))throw Error('INVALID_PATH');return v;};
  const digest=v=>{if(v!==undefined&&(typeof v!=='string'||!/^[0-9a-f]{64}$/.test(v)))throw Error('INVALID_PARAMS');return v;};
  const clean=o=>Object.fromEntries(Object.entries(o).filter(([,v])=>v!==undefined));
  const notSandbox='이 PC에 로그인한 사용자 권한으로 실행되며 샌드박스가 아님 (허용 디렉터리는 시작 위치와 파일 도구만 제한)';
  const file=(label,capability,keys,required,build,describe)=>({...base,label,execCapability:capability,
    validate(p){exactKeys(p,keys,required);return clean(build(p));},describe:p=>[...describe(p),notSandbox]});
  return {
    'exec.run':{...base,label:'원격 명령 실행',execCapability:'run',streams:true,maxRuntimeSeconds:MAX_TIMEOUT+120,leaseSeconds:30,
      runtimeFor:p=>p.timeout_seconds+60,
      validate(p){
        exactKeys(p,['shell','command','cwd','timeout_seconds','stdin'],['shell','command','cwd']);
        if(!SHELLS.includes(p.shell)||!text(p.command,1,MAX_COMMAND)||!/\S/.test(p.command))throw Error('INVALID_PARAMS');
        const stdin=p.stdin===undefined?false:p.stdin;
        if(typeof stdin!=='boolean')throw Error('INVALID_PARAMS');
        if(classify(p.command).level==='blocked')throw Error('COMMAND_BLOCKED');
        return {shell:p.shell,command:p.command,cwd:path(p.cwd),timeout_seconds:int(p.timeout_seconds,600,1,MAX_TIMEOUT),stdin};
      },
      describe(p){
        const r=classify(p.command),t=p.timeout_seconds;
        return ['셸: '+p.shell+' · 작업 디렉터리: '+p.cwd,'명령 원문: '+p.command,
          '제한 시간: '+(t>=60?Math.round(t/60)+'분':t+'초')+' (넘기거나 취소하면 이 명령이 시작한 프로세스 트리만 종료)',
          p.stdin?'실행 중 입력 전달 허용 (입력도 위험 명령 검사를 거침)':'실행 중 입력 전달 없음',
          r.level==='dangerous'?'⚠ 위험 명령 ('+r.reasons.join(', ')+'): 세션 승인으로는 실행되지 않으며 이번 1건만 승인':'위험 등급: 일반',
          '출력은 실시간 저장(암호화, 작업당 최근 2MB)되고 종료 코드와 함께 결과에 남음',notSandbox];
      }},
    'exec.processes':{...base,label:'프로세스 목록 조회 (읽기 전용)',execCapability:'processes',maxRuntimeSeconds:60,
      validate(p){exactKeys(p,[]);return {};},
      describe:()=>['PID·부모 PID·이름·CPU·메모리를 조회하고 RIAN이 시작한 프로세스를 표시','아무것도 종료하거나 바꾸지 않음']},
    'exec.session':{...base,label:'원격 실행 세션 승인 (기간·횟수·범위 제한)',noDispatch:true,maxRuntimeSeconds:60,
      validate:p=>validateSessionScope(p),
      describe:p=>['기간: '+p.minutes+'분 · 최대 실행 '+p.max_runs+'회 (승인하면 바로 시작, 권한센터에서 즉시 철회 가능)',
        '허용 디렉터리: '+p.roots.join(', '),'허용 기능: '+p.capabilities.map(c=>CAP_KO[c]).join(', '),
        '명령 범위: '+(p.command_policy.mode==='prefixes'?'다음으로 시작하는 단일 명령만 — '+p.command_policy.prefixes.join(' | '):'위험하지 않은 명령'),
        '위험 명령(재귀 삭제·서비스·레지스트리·원격 코드 실행 등)은 이 세션과 관계없이 매번 별도 패스키 승인',
        '차단 명령(권한 상승·디스크 포맷·전원·보안 기능 끄기·계정·자격증명 저장소)은 어떤 승인으로도 실행 불가',notSandbox]},
    'file.read':file('파일 읽기','read',['path','offset','length'],['path'],
      p=>({path:path(p.path),offset:int(p.offset,0,-10_000_000,10_000_000),length:int(p.length,500,1,5000)}),
      p=>['읽기: '+p.path+' (줄 '+p.offset+'부터 최대 '+p.length+'줄, 응답 약 60KB까지)']),
    'file.list':file('폴더 목록','read',['path','depth'],['path'],p=>({path:path(p.path),depth:int(p.depth,1,1,3)}),
      p=>['목록: '+p.path+' (깊이 '+p.depth+')']),
    'file.info':file('파일 정보','read',['path'],['path'],p=>({path:path(p.path)}),p=>['정보: '+p.path+' (크기·시각·SHA-256)']),
    'file.search':file('파일 검색','search',['root','name','content','max_results'],['root'],p=>{
        if(p.name===undefined&&p.content===undefined)throw Error('INVALID_PARAMS');
        if(p.name!==undefined&&!text(p.name,1,200))throw Error('INVALID_PARAMS');
        if(p.content!==undefined&&!text(p.content,1,500))throw Error('INVALID_PARAMS');
        return {root:path(p.root),name:p.name,content:p.content,max_results:int(p.max_results,50,1,200)};},
      p=>['검색 위치: '+p.root,(p.name?'이름: '+p.name+' ':'')+(p.content?'내용: '+p.content:''),'최대 20초·파일 2만 개·결과 '+p.max_results+'개']),
    'file.write':file('파일 쓰기','write',['path','content','mode','expected_sha256'],['path','content','mode'],p=>{
        if(typeof p.content!=='string'||Buffer.byteLength(p.content,'utf8')>512*1024||!['create','overwrite','append'].includes(p.mode))throw Error('INVALID_PARAMS');
        return {path:path(p.path),content:p.content,mode:p.mode,expected_sha256:digest(p.expected_sha256)};},
      p=>['쓰기: '+p.path+' · 방식 '+({create:'새 파일',overwrite:'덮어쓰기',append:'이어 쓰기'})[p.mode]+' · '+Buffer.byteLength(p.content,'utf8')+'바이트',
        p.mode==='overwrite'?'기존 파일의 현재 SHA-256('+(p.expected_sha256||'없음')+')이 맞을 때만 교체':'원자적 쓰기(임시 파일 후 교체)']),
    'file.edit':file('파일 정밀 편집','edit',['path','old_text','new_text','expected_count','expected_sha256'],['path','old_text','new_text'],p=>{
        if(!text(p.old_text,1,65536)||typeof p.new_text!=='string'||p.new_text.length>65536)throw Error('INVALID_PARAMS');
        return {path:path(p.path),old_text:p.old_text,new_text:p.new_text,expected_count:int(p.expected_count,1,1,1000),expected_sha256:digest(p.expected_sha256)};},
      p=>['편집: '+p.path+' · 정확히 '+p.expected_count+'곳 일치할 때만 바꿈 (다르면 변경 없음)','바꿀 내용: '+p.old_text.slice(0,200)+' → '+p.new_text.slice(0,200)]),
    'file.mkdir':file('폴더 만들기','write',['path'],['path'],p=>({path:path(p.path)}),p=>['폴더 만들기: '+p.path]),
    'file.move':file('파일 이동·이름 바꾸기','write',['from','to'],['from','to'],p=>({from:path(p.from),to:path(p.to)}),
      p=>['이동: '+p.from+' → '+p.to+' (대상이 있으면 거부)'])
  };
}

export class LongJobKinds {
  #kinds;
  #releases;
  constructor({allowStorageInventory=false,allowDiagnostics=false,allowFleet=false,agentReleases=null,allowRemoteExec=false}={}){
    this.#releases=agentReleases===null?null:validateAgentReleases(agentReleases);
    this.#kinds=new Map(Object.entries({...MAIL_KINDS,...(allowStorageInventory ? {
      'storage.inventory': {label:'저장장치 메타데이터 조회',lockGroup:'storage-inventory',maxRuntimeSeconds:180,dataClass:STORAGE_METADATA,
        leaseSeconds:60,grantable:true,validate(params){exactKeys(params,[]);return {};},
        describe:()=>['물리 디스크, 파티션, 마운트된 볼륨의 식별자·파일시스템·용량·암호화 상태 조회']}
    }:{}),...(allowDiagnostics===true?DIAG_KINDS:{}),...(allowFleet===true?FLEET_KINDS:{}),
      ...(this.#releases?agentKinds(this.#releases):{}),...(allowRemoteExec===true?execKinds():{})}));
  }
  /** Releases the owner may approve for one device (configuration only). */
  releasesFor(deviceId){return this.#releases?this.#releases.filter(r=>r.device===deviceId):[];}
  names(){return [...this.#kinds.keys()];}
  get(kind){
    const k=typeof kind==='string'?this.#kinds.get(kind):undefined;
    if(!k)throw Error('UNKNOWN_JOB_KIND');
    return k;
  }
  /** Returns the canonical (re-built, never caller-owned) params and their exact spec hash. */
  canonical(deviceId,kind,params){
    const k=this.get(kind);
    const safe=k.validate(params,deviceId);
    const ordered=Object.fromEntries(Object.keys(safe).sort().map(x=>[x,safe[x]]));
    return {kind:k,params:ordered,specSha:sha(JSON.stringify(['rian-long-job-v1',deviceId,kind,ordered]))};
  }
}
