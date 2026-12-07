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
      // SALPION's repo form exists only where the owner enabled it (LongJobKinds devTest), never by default.
      if(p&&typeof p==='object'&&!Array.isArray(p)&&Object.hasOwn(p,'repo'))throw Error('DEV_TEST_NOT_ENABLED');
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
 * SALPION regression shards on the Mac: dev.test_shard in its "repo" form, as SALPION asked for it in
 * rian-vision-reliability docs/handoff/DEV_TEST_SHARD_CONTRACT.md (9c1fc56). The PC fixes the repository, the
 * workspace, the dependency allowlist and the environment; a job carries only a commit, a shard (test paths plus
 * allowlisted pytest options) and limits. Same rules as rian_fleet_tasks.validate_salpion (dev-test-shard-cases.json).
 */
export const SALPION_REPO='https://github.com/youthofdnation/rian-vision-reliability';
const SALPION_VENV='~/salpion-mac/qa-venv';
const SALPION_EXTRAS=Object.freeze(['dev','video','road-map','api']);
// What the 9ffd1d8 suite imports beyond the pyproject extras (av, PIL, scipy, requests to collect; psutil at run time),
// pinned, macOS arm64 cp312 wheels. "imageio-ffmpeg" as SALPION's contract writes it means the pinned one.
const SALPION_DEPS=Object.freeze(['imageio-ffmpeg==0.8.2','playwright==1.60.0','av==19.0.2','pillow==12.3.0','scipy==1.18.1',
  'requests==2.34.2','psutil==7.2.2']);
const SALPION_DEP_ALIAS=Object.freeze({'imageio-ffmpeg':'imageio-ffmpeg==0.8.2'});
const SALPION_ENV=Object.freeze({PYTHONPATH:'src',SALPION_QA_BROWSER_CHANNEL:'chromium'});
const SALPION_LABEL='SALPION 회귀시험 분할 실행 (Mac 전용, 고정 저장소·커밋의 시험 코드를 샌드박스에서 실행, 매회 패스키 승인)';
const TEST_PATH=/^tests(\/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}){0,8}$/;
const PYTEST_EXPR=/^[A-Za-z0-9_ ()[\].:-]{1,200}$/;
const PYTEST_FLAG=/^(-r[fEsxXpPaA]{1,10}|-q{1,2}|-v{1,2}|-x|--exitfirst|--strict-markers|--continue-on-collection-errors|--tb=(short|long|line|native|no|auto)|--durations=\d{1,3}|--maxfail=\d{1,4}|--color=(yes|no|auto))$/;
// Only the cache plugin may be switched off: -p no:skipping would disable SALPION's real-model and cloud-egress gates.
const PLUGINS_OFF=Object.freeze(['no:cacheprovider']);
function pytestArgsOk(a){
  if(!Array.isArray(a)||a.length>80||!a.every(x=>typeof x==='string'&&x.length<=220))return false;
  for(let i=0;i<a.length;){
    const x=a[i],next=a[i+1];
    if(x==='-p'&&PLUGINS_OFF.includes(next))i+=2;
    else if((x==='-k'||x==='-m')&&typeof next==='string'&&PYTEST_EXPR.test(next))i+=2;
    else if(x.startsWith('--ignore=')&&TEST_PATH.test(x.slice('--ignore='.length)))i+=1;
    else if(PYTEST_FLAG.test(x))i+=1;
    else return false;
  }
  return true;
}
const isObj=x=>!!x&&typeof x==='object'&&!Array.isArray(x);
/** Canonical params of one SALPION shard (defaults filled in, so the PC always gets all nine keys). */
export function validateSalpionShard(p){
  const fail=()=>{throw Error('INVALID_PARAMS');};
  if(!isObj(p))fail();
  exactKeys(p,['repo','commit','shard','python','venv','extras','test_only_deps','env','limits'],['repo','commit','shard']);
  if(typeof p.repo!=='string'||p.repo.replace(/\.git$/,'')!==SALPION_REPO)fail();
  if(typeof p.commit!=='string'||!/^[0-9a-f]{40}$/.test(p.commit))fail();
  const s=p.shard;
  if(!isObj(s))fail();
  exactKeys(s,['id','paths','pytest_args'],['id','paths']);
  if(typeof s.id!=='string'||!/^[a-z][a-z0-9-]{1,31}$/.test(s.id))fail();
  if(!Array.isArray(s.paths)||s.paths.length<1||s.paths.length>64||!s.paths.every(x=>typeof x==='string'&&TEST_PATH.test(x))||new Set(s.paths).size!==s.paths.length)fail();
  const args=s.pytest_args??[];
  if(!pytestArgsOk(args))fail();
  if((p.python??'3.12')!=='3.12'||(p.venv??SALPION_VENV)!==SALPION_VENV)fail();
  const list=(v,allowed,alias={})=>{
    const x=Array.isArray(v)?v.map(y=>typeof y==='string'&&Object.hasOwn(alias,y)?alias[y]:y):v??[...allowed];
    if(!Array.isArray(x)||!x.every(y=>typeof y==='string'&&allowed.includes(y))||new Set(x).size!==x.length)fail();
    return [...x];
  };
  const extras=list(p.extras,SALPION_EXTRAS),deps=list(p.test_only_deps,SALPION_DEPS,SALPION_DEP_ALIAS);
  if(!extras.includes('dev'))fail();  // pytest itself
  const env=p.env??SALPION_ENV;
  if(!isObj(env)||!Object.entries(env).every(([k,v])=>Object.hasOwn(SALPION_ENV,k)&&SALPION_ENV[k]===v))fail();
  const l=p.limits??{};
  if(!isObj(l))fail();
  exactKeys(l,['timeout_s','max_threads','max_rss_mib','pause_on_memory_pressure'],[]);
  const limits={timeout_s:intIn(l.timeout_s??3600,60,7200),max_threads:intIn(l.max_threads??4,1,8),max_rss_mib:intIn(l.max_rss_mib??8192,1024,16384),
    pause_on_memory_pressure:l.pause_on_memory_pressure??'warn'};
  // SALPION's contract pauses at the warning level; critical pressure stops the run. Not a requester's choice.
  if(limits.pause_on_memory_pressure!=='warn')fail();
  return {repo:SALPION_REPO,commit:p.commit,shard:{id:s.id,paths:[...s.paths],pytest_args:[...args]},python:'3.12',venv:SALPION_VENV,
    extras,test_only_deps:deps,env:Object.fromEntries(Object.keys(SALPION_ENV).filter(k=>Object.hasOwn(env,k)).map(k=>[k,env[k]])),limits};
}
const salpionRuntime=p=>Math.min(14400,7200+p.limits.timeout_s);
function salpionLines(p,until){
  const s=p.shard,l=p.limits,ign=s.pytest_args.filter(a=>a.startsWith('--ignore=')),opts=s.pytest_args.filter(a=>!a.startsWith('--ignore='));
  const run=salpionRuntime(p);
  return ['SALPION 회귀시험 분할 "'+s.id+'" — 저장소 youthofdnation/rian-vision-reliability, 커밋 '+p.commit,
    '시험 경로 '+s.paths.length+'개: '+s.paths.slice(0,6).join(', ')+(s.paths.length>6?' 외 '+(s.paths.length-6)+'개':'')+
      (ign.length?' · 제외 '+ign.length+'개':'')+(opts.length?' · pytest 옵션 '+opts.join(' '):''),
    '⚠ 이 커밋의 시험 코드가 이 Mac에서 실행됨: macOS 샌드박스 안에서만 (RIAN 에이전트·키체인·SSH·Git·클라우드 자격 증명 읽기 금지, 쓰기는 실행 폴더·체크아웃·임시 폴더만, 네트워크는 loopback만). 샌드박스를 쓸 수 없으면 실행하지 않음',
    '이 Mac에서만 실행 (1Q 등 운영 장치에는 배치하지 않음). ~/salpion-mac/ 아래 venv(Python 3.12)와 Chromium만 사용, 시스템 전역 설치 없음',
    '코드: Mac에 이미 있는 GitHub 접근으로 이 저장소의 이 커밋만 받음 (experiments/의 이미지·영상과 모델 가중치는 받지 않음), git이 커밋 SHA 검증',
    '의존성: pyproject 선택 묶음 '+p.extras.join(', ')+(p.test_only_deps.length?' + '+p.test_only_deps.join(', '):'')+' (PyPI 휠만, Mac 사용자 pip 설정 무시)'+
      (p.test_only_deps.includes('playwright==1.60.0')?', Playwright Chromium':'')+' — 준비 단계에만 네트워크',
    'Mac에 Python 3.12가 없으면 고정 빌드(python-build-standalone 3.12.16, SHA-256 고정)를 ~/salpion-mac/python에 받음 · 첫 준비 때 디스크 쓰기 약 2 GB',
    '자원: 스레드 '+l.max_threads+'개·낮은 우선순위, RAM 예약 '+l.max_rss_mib+' MiB(브라우저 포함 프로세스 트리 합계, 넘으면 중단), 시작 조건 여유 '+(l.max_rss_mib+8192)+
      ' MiB·CPU 80% 이하·메모리 압력 정상, 압력 경고나 여유 4 GiB 미만이면 일시정지(합계 최대 30분), 압력 위험이면 중단',
    '시간: 시험 최대 '+Math.round(l.timeout_s/60)+'분, 작업 전체 최대 '+Math.floor(run/3600)+'시간 '+Math.round(run%3600/60)+'분(준비·대기 포함)',
    '결과: 시험별 결과·생략 사유, 소요 시간, 실행 환경(env-manifest), 최대 RSS를 작업 결과로 반환 (크면 통과 외 시험 + 통과 수·해시), 전체 파일은 Mac ~/salpion-mac/runs/<작업 ID>/에 보관, 자동 재실행 없음',
    '공공 CCTV·AI-Hub 데이터·운영 비밀은 보내지 않음, 시험 영상은 시험 코드가 만드는 합성 영상뿐',
    '권한 기간: '+new Date(until*1000).toISOString().slice(0,16).replace('T',' ')+' UTC까지 (승인·시작 때도 확인) · 매회 패스키 승인 (반복 승인 불가)'];
}
/** dev.test_shard with the SALPION repo form enabled for `devices` until `until` (epoch seconds). */
function devTestKind(base,devices,until,clock){
  const repoForm=p=>isObj(p)&&Object.hasOwn(p,'repo');
  return {...base,maxRuntimeSeconds:14400,
    // Heartbeats keep extending it; a short network gap must not cancel a multi-hour shard.
    leaseSeconds:600,
    salpion:true,
    validate(p,deviceId){
      // On the enabled Mac only the SALPION form: the suite form there would bring password approval and grants back.
      if(!repoForm(p)){if(devices.includes(deviceId))throw Error('DEV_TEST_REPO_FORM_ONLY');return base.validate(p);}
      if(!devices.includes(deviceId))throw Error('DEV_TEST_DEVICE_NOT_ALLOWED');
      if(Math.floor(clock()/1000)>=until)throw Error('DEV_TEST_PERMISSION_EXPIRED');
      return validateSalpionShard(p);
    },
    labelFor:p=>repoForm(p)?SALPION_LABEL:base.label,
    describe:p=>repoForm(p)?salpionLines(p,until):base.describe(p),
    // Setup (code, Python, packages, Chromium) up to ~1 h, waits and pauses up to 2 x 30 min, then the tests.
    runtimeFor:p=>repoForm(p)?salpionRuntime(p):base.maxRuntimeSeconds,
    ramFor:p=>repoForm(p)?p.limits.max_rss_mib:base.ramMiB,
    passkeyOnlyFor:p=>repoForm(p),
    grantableFor:p=>!repoForm(p)&&base.grantable===true,
    // One SALPION shard open per device (the Mac runs one at a time); maintenance and worker control go first.
    lockGroupFor:p=>repoForm(p)?'salpion-qa':base.lockGroup,
    priorityFor:p=>repoForm(p)?-50:null,
    // The permission window holds at approval and at dispatch too, not only when the job is requested.
    expiredFor:p=>repoForm(p)&&Math.floor(clock()/1000)>=until};
}

/**
 * Restricted AI research on one GPU PC (EEM), run by a separate research agent (rian_research_tasks.py), never the
 * mail agent. The server only names this PC's pinned model; the PC checks it against its own pin. Enabled by
 * RIAN_STAGE_EEM_RESEARCH_JSON; youngmin.r11 only once the model's SHA-256 is pinned there (after the inventory and
 * the hash job have shown it).
 */
export const RESEARCH_KIND_NAMES=Object.freeze(['research.inventory','research.model_hash','youngmin.r11']);
const RESEARCH_MODEL=/^[a-z0-9][a-z0-9._-]{0,63}(:[a-z0-9][a-z0-9._-]{0,63})?$/;
export function validateResearchConfig(c){
  if(!isObj(c)||Object.keys(c).some(k=>!['device','model','model_sha256'].includes(k))||typeof c.device!=='string'||!/^[A-Za-z0-9][A-Za-z0-9_.-]{2,62}$/.test(c.device)||
    typeof c.model!=='string'||!RESEARCH_MODEL.test(c.model)||(c.model_sha256!=null&&(typeof c.model_sha256!=='string'||!/^[0-9a-f]{64}$/.test(c.model_sha256))))
    throw Error('INVALID_EEM_RESEARCH_CONFIGURATION');
  return Object.freeze({device:c.device,model:c.model,modelSha256:c.model_sha256??null});
}
function researchKinds({device,model,modelSha256}){
  const onDevice=d=>{if(d!==device)throw Error('RESEARCH_DEVICE_NOT_ALLOWED');};
  const base={leaseSeconds:60,gpu:false,dataClass:'synthetic',ramMiB:64};
  const kinds={
    'research.inventory':{...base,label:'연구 자원 인벤토리 (읽기 전용: CPU·RAM·GPU·VRAM·GPU 프로세스와 소유자·Python·Ollama·모델 크기·실행 중 서비스)',
      lockGroup:null,maxRuntimeSeconds:300,grantable:true,
      validate(p,deviceId){onDevice(deviceId);exactKeys(p,[]);return {};},
      describe:()=>['EEM 연구 전용 에이전트가 이 PC의 자원 상태만 읽음 (업무메일 에이전트와 분리, 메일·파일 내용·명령 없음)',
        'GPU 프로세스는 PID·이름·사용 메모리·소유자·RIAN 작업 여부, Ollama 모델은 이름·크기·digest만','아무것도 바꾸거나 멈추지 않음']},
    'research.model_hash':{...base,label:'고정 모델 SHA-256 검증 ('+model+', 읽기 전용, 진행률 조회)',lockGroup:'research-hash',maxRuntimeSeconds:1800,grantable:true,ramMiB:128,
      validate(p,deviceId){onDevice(deviceId);exactKeys(p,['model'],[]);if((p.model??model)!==model)throw Error('RESEARCH_MODEL_NOT_PINNED');return {model};},
      describe:()=>['Ollama 저장소에서 '+model+'의 manifest와 모든 파일을 SHA-256으로 검증 (큰 파일도 진행률로 조회)',
        '파일 내용은 보내지 않고 digest·크기·일치 여부만, 결과는 R11 실행 전 확인 기록으로 PC에 남김','새 다운로드 없음, 아무것도 바꾸지 않음']}};
  if(modelSha256)kinds['youngmin.r11']={...base,label:'Youngmin R11 제한형 모델 실행 (EEM RTX3070, 고정 '+model+', 합성 입력)',
    lockGroup:'gpu',maxRuntimeSeconds:900,grantable:true,gpu:true,ramMiB:4096,
    // The approved scope is two runs: approving the first may allow exactly one more, within an hour.
    grantLimit:{runs:1,minutes:60},
    validate(p,deviceId){
      onDevice(deviceId);exactKeys(p,['campaign','model','model_sha256'],[]);
      if((p.campaign??'R11')!=='R11'||(p.model??model)!==model||(p.model_sha256??modelSha256)!==modelSha256)throw Error('R11_PARAMS_NOT_THE_APPROVED_SCOPE');
      return {campaign:'R11',model,model_sha256:modelSha256};
    },
    describe:()=>['기존 승인 범위 그대로: EEM RTX3070, '+model+' (SHA-256 '+modelSha256.slice(0,16)+'… 고정), 합성 입력만',
      '전체 최대 2회 (정상 완료 1회 + 소유자 취소 1회), 동시 1개, 합계 15분, 추가 비용 0원 — PC가 자기 기록으로도 강제',
      '작업 전용 Ollama 서버를 loopback 포트에 띄워 실행하고 끝나면 종료, 서버 프로세스 소멸과 VRAM 반환을 측정해 보고',
      'PC의 기존 Ollama 서비스와 다른 GPU 작업은 멈추거나 바꾸지 않음 (VRAM이 부족하면 시작하지 않음)',
      '새 다운로드·다른 모델(Qwen 등)·A100·운영 서비스 종료 없음, 일반 PowerShell 실행 권한 없음',
      '첫 실행 승인 때 반복 승인 1회(60분 이내)를 고르면 두 번째(소유자 취소 시험)는 다시 승인하지 않음']};
  return kinds;
}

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
  // "~/folder" (macOS, Linux): a work folder under the agent user's home, created empty by the apply step if missing.
  const home=platform==='win32'?null:/^~\/(?!\.\.?(\/|$))[^\/\0\r\n]+(\/[^\/\0\r\n]+)*\/?$/;
  if(!Array.isArray(p.roots)||p.roots.length<1||p.roots.length>16||new Set(p.roots).size!==p.roots.length||
    !p.roots.every(r=>typeof r==='string'&&r.length<=1024&&(abs.test(r)||!!home?.test(r))&&!/[\0\r\n]/.test(r)&&!/(^|[\\/])\.\.?([\\/]|$)/.test(r)))throw Error('INVALID_EXEC_POLICY');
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
    ...(r.exec_policy?['⚠ 이 PC의 원격 실행을 켬 — 로컬 실행 정책 설정: 허용 디렉터리 '+r.exec_policy.roots.join(', ')+
      (r.exec_policy.roots.some(x=>x.startsWith('~/'))?' (~ = 이 PC의 에이전트 사용자 홈 폴더. 없으면 그 폴더 하나만 빈 폴더로 새로 만듦)':''),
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
/**
 * Unified approval: remote execution is approved only in the permission center (centerOnly: never on the password
 * page). An ordinary command or file job is approved there with a button in a live owner session; a dangerous
 * command and a new execution session (a widening of rights) need one passkey assertion each.
 */
function execKinds(){
  const base={lockGroup:null,dataClass:REMOTE_EXEC,grantable:false,centerOnly:true,ramMiB:64,gpu:false,maxRuntimeSeconds:120,leaseSeconds:60,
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
      runtimeFor:p=>p.timeout_seconds+60,passkeyOnlyFor:p=>classify(p.command).level==='dangerous',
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
          r.level==='dangerous'?'⚠ 위험 명령 ('+r.reasons.join(', ')+'): 세션으로는 실행되지 않으며 이번 1건만 패스키로 승인':'위험 등급: 일반 (로그인 세션에서 버튼으로 승인)',
          '출력은 실시간 저장(암호화, 작업당 최근 2MB)되고 종료 코드와 함께 결과에 남음',notSandbox];
      }},
    'exec.processes':{...base,label:'프로세스 목록 조회 (읽기 전용)',execCapability:'processes',maxRuntimeSeconds:60,
      validate(p){exactKeys(p,[]);return {};},
      describe:()=>['PID·부모 PID·이름·CPU·메모리를 조회하고 RIAN이 시작한 프로세스를 표시','아무것도 종료하거나 바꾸지 않음']},
    'exec.session':{...base,label:'원격 실행 세션 승인 (기간·횟수·범위 제한)',noDispatch:true,maxRuntimeSeconds:60,passkeyOnly:true,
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
  constructor({allowStorageInventory=false,allowDiagnostics=false,allowFleet=false,agentReleases=null,devTest=null,research=null,allowRemoteExec=false,clock=()=>Date.now()}={}){
    this.#releases=agentReleases===null?null:validateAgentReleases(agentReleases);
    this.#kinds=new Map(Object.entries({...MAIL_KINDS,...(allowStorageInventory ? {
      'storage.inventory': {label:'저장장치 메타데이터 조회',lockGroup:'storage-inventory',maxRuntimeSeconds:180,dataClass:STORAGE_METADATA,
        leaseSeconds:60,grantable:true,validate(params){exactKeys(params,[]);return {};},
        describe:()=>['물리 디스크, 파티션, 마운트된 볼륨의 식별자·파일시스템·용량·암호화 상태 조회']}
    }:{}),...(allowDiagnostics===true?DIAG_KINDS:{}),...(allowFleet===true?FLEET_KINDS:{}),
      ...(this.#releases?agentKinds(this.#releases):{}),...(allowRemoteExec===true?execKinds():{})}));
    if(devTest!==null){
      // SALPION shards: only on the listed devices and only until the owner's end time.
      if(allowFleet!==true)throw Error('DEV_TEST_REQUIRES_FLEET');
      const devices=Array.isArray(devTest?.devices)?[...devTest.devices]:[];
      if(!devices.length||!devices.every(d=>typeof d==='string'&&d)||!Number.isInteger(devTest.until))throw Error('INVALID_DEV_TEST_CONFIGURATION');
      this.#kinds.set('dev.test_shard',devTestKind(FLEET_KINDS['dev.test_shard'],Object.freeze(devices),devTest.until,clock));
    }
    if(research!==null){
      if(allowFleet!==true)throw Error('EEM_RESEARCH_REQUIRES_FLEET');
      for(const [name,spec] of Object.entries(researchKinds(validateResearchConfig({device:research.device,model:research.model,model_sha256:research.modelSha256??research.model_sha256}))))
        this.#kinds.set(name,spec);
    }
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
