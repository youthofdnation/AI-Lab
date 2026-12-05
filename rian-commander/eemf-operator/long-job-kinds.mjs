/**
 * RIAN Commander V2 long-running job kinds.
 *
 * The server never sends argv, a shell string, a working directory or a file
 * path to an agent. A job is only (kind, bounded params). Each agent keeps its
 * own local allowlist and builds the fixed local operation itself, so a
 * compromised relay cannot turn a mail sync into an arbitrary command.
 *
 * Mail bounds are NOT re-invented here: they come from the reviewed
 * `planOutlookOperation` scope (1-14 day sync, <=1000 messages, one hex message
 * ID per read, metadata-only search). No kind can send, delete or move mail.
 */
import {createHash} from 'node:crypto';
import {planOutlookOperation} from './outlook-ops-scope.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
function exactKeys(params,allowed,required=allowed){
  if(!params||typeof params!=='object'||Array.isArray(params))throw Error('INVALID_PARAMS');
  if(Object.keys(params).some(k=>!allowed.includes(k))||required.some(k=>!Object.hasOwn(params,k)))throw Error('INVALID_PARAMS');
}
function plan(request){
  try{return planOutlookOperation(request);}catch(e){throw Error('MAIL_SCOPE_DENIED:'+String(e.message).slice(0,40));}
}
function recentParams(p,{folder=false}={}){
  exactKeys(p,folder?['days','limit','offset','folder']:['days','limit','offset'],['days']);
  const limit=p.limit===undefined?20:p.limit,offset=p.offset===undefined?0:p.offset;
  if(!Number.isInteger(p.days)||p.days<1||p.days>14||!Number.isInteger(limit)||limit<1||limit>20||
    !Number.isInteger(offset)||offset<0||offset>500)throw Error('MAIL_SCOPE_DENIED');
  if(p.folder!==undefined&&(typeof p.folder!=='string'||!p.folder.trim()||p.folder.length>120||/[\x00-\x1f\x7f]/.test(p.folder)))throw Error('MAIL_SCOPE_DENIED');
  return {days:p.days,limit,offset,...(p.folder===undefined?{}:{folder:p.folder})};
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
      exactKeys(p,['query','limit','offset','since','until','sender','recipient','folder'],['query']);
      const limit=p.limit===undefined?20:p.limit;
      plan({kind:'search',query:p.query,limit});
      const offset=p.offset===undefined?0:p.offset;
      if(!Number.isInteger(offset)||offset<0||offset>500)throw Error('MAIL_SCOPE_DENIED');
      for(const key of ['sender','recipient','folder'])if(p[key]!==undefined&&
        (typeof p[key]!=='string'||!p[key].trim()||p[key].length>120||/[\x00-\x1f\x7f]/.test(p[key])))throw Error('MAIL_SCOPE_DENIED');
      for(const key of ['since','until'])if(p[key]!==undefined&&
        (typeof p[key]!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d)$/.test(p[key])||!Number.isFinite(Date.parse(p[key]))))throw Error('MAIL_SCOPE_DENIED');
      if(p.since!==undefined&&p.until!==undefined&&Date.parse(p.since)>Date.parse(p.until))throw Error('MAIL_SCOPE_DENIED');
      return {query:p.query,limit,offset,...Object.fromEntries(['since','until','sender','recipient','folder'].filter(k=>p[k]!==undefined).map(k=>[k,p[k]]))};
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

/** Opt-in metadata-only jobs; no caller-supplied mailbox path/account or executable. */
const bounded=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
const filterText=v=>typeof v==='string'&&v.length>=1&&v.length<=120&&!/[\x00-\x1f\x7f]/.test(v);
const RECENT_KINDS={
  'mail.review_pending':{
    label:'회신 대조 후보 조회',lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:true,
    validate(p){exactKeys(p,['days','limit','offset'],['days']);const {days,limit=20,offset=0}=p;
      if(!bounded(days,1,14)||!bounded(limit,1,20)||!bounded(offset,0,1000))throw Error('INVALID_PARAMS');
      return {days,limit,offset};},
    describe:p=>['최근 '+p.days+'일 받은메일과 로컬 발신 색인의 제목 대조 후보','발신 폴더가 없으면 미확인으로 표시','본문·첨부파일 없음']
  },
  'mail.status':{
    label:'업무메일 로컬 색인 상태 (본문 없음)',lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:true,
    validate(p){exactKeys(p,[]);return {};},
    describe:()=>['로컬 색인 건수, 최신 동기화 시각 및 수신·발신 분류 가능 여부만 확인','메일 본문 및 인증정보 반환 없음']
  },
  'mail.recent':{
    label:'최근 업무메일 목록 (메타데이터, 페이지 조회)',lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:true,
    validate(p){
      exactKeys(p,['days','limit','offset','folder','sender','recipient','query'],['days']);
      const {days,limit=20,offset=0,folder='all'}=p;
      if(!bounded(days,1,14)||!bounded(limit,1,20)||!bounded(offset,0,1000)||!['all','inbox','sent'].includes(folder))throw Error('INVALID_PARAMS');
      for(const k of ['sender','recipient','query'])if(p[k]!==undefined&&!filterText(p[k]))throw Error('INVALID_PARAMS');
      return {days,limit,offset,folder,...Object.fromEntries(['sender','recipient','query'].filter(k=>p[k]!==undefined).map(k=>[k,p[k]]))};
    },
    describe:p=>['최근 '+p.days+'일, 최대 '+p.limit+'건씩 메타데이터 조회 (본문 및 첨부파일 없음)','폴더 분류와 발신·수신 정보가 없는 메일은 미확인으로 처리']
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

export class LongJobKinds {
  #kinds;
  constructor({allowStorageInventory=false,allowAiInventory=false,allowDiagnostics=false,allowMailReviewTools=false}={}){
    this.#kinds=new Map(Object.entries({...MAIL_KINDS,...(allowAiInventory ? {
      'ai.inventory': {label:'등록 AI 장비 읽기 조회',lockGroup:'ai-inventory',maxRuntimeSeconds:30,
        leaseSeconds:45,grantable:true,validate(p){exactKeys(p,['profile_sha256']);
          if(typeof p.profile_sha256!=='string'||! /^[a-f0-9]{64}$/.test(p.profile_sha256))throw Error('INVALID_PROFILE_PIN');
          return {profile_sha256:p.profile_sha256};},
        describe:p=>['GPU·VRAM·온도·RAM·Commit·등록 저장소 여유 공간만 조회',
          '등록된 CUDA 환경·워커 상태 파일·모델 존재/크기만 읽기, 모델 내용 해시는 재검증하지 않음',
          '프로필 SHA256 '+p.profile_sha256+'에 한정. 셸·임의 명령·모델 실행·설치·파일 변경·프로세스 종료 권한 없음']}
    }:{}),...(allowStorageInventory ? {
      'storage.inventory': {label:'저장장치 메타데이터 조회',lockGroup:'storage-inventory',maxRuntimeSeconds:180,
        leaseSeconds:60,grantable:true,validate(params){exactKeys(params,[]);return {};},
        describe:()=>['물리 디스크, 파티션, 마운트된 볼륨의 식별자·파일시스템·용량·암호화 상태 조회']}
    }:{}),...(allowMailReviewTools===true?RECENT_KINDS:{}),...(allowDiagnostics===true?DIAG_KINDS:{})}));
  }
  names(){return [...this.#kinds.keys()];}
  get(kind){
    const k=typeof kind==='string'?this.#kinds.get(kind):undefined;
    if(!k)throw Error('UNKNOWN_JOB_KIND');
    return k;
  }
  /** Returns the canonical (re-built, never caller-owned) params and their exact spec hash. */
  canonical(deviceId,kind,params){
    const k=this.get(kind);
    const safe=k.validate(params);
    const ordered=Object.fromEntries(Object.keys(safe).sort().map(x=>[x,safe[x]]));
    return {kind:k,params:ordered,specSha:sha(JSON.stringify(['rian-long-job-v1',deviceId,kind,ordered]))};
  }
}
