/**
 * RIAN Commander V2 long-running job kinds.
 *
 * The server never sends argv, a shell string, a working directory or a file
 * path to an agent. A job is only (kind, bounded params). Each agent keeps its
 * own local allowlist and builds the fixed local operation itself, so a
 * compromised relay cannot turn a mail sync into an arbitrary command.
 *
 * Sync/read bounds reuse `planOutlookOperation` (1-14 days, <=1000 messages,
 * one hex ID). Dedicated search validates data separately from legacy CLI
 * arguments; it returns metadata only. No kind can send, delete or move mail.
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
function searchText(value,{empty=false}={}){
  return typeof value==='string'&&value.length<=120&&(empty||value.trim().length>0)&&!/[\x00-\x1f\x7f]/.test(value);
}
// Dedicated jobs pass data to Python, never argv. Keep the legacy CLI planner
// unchanged; an empty query here means a bounded, filtered metadata listing.
function dateBound(value,end=false){
  if(typeof value!=='string'||!/^\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:Z|[+-]\d\d:\d\d))?$/.test(value))throw Error('MAIL_DATE_INVALID');
  const day=Date.parse(value.slice(0,10)+'T00:00:00Z');
  if(!Number.isFinite(day)||new Date(day).toISOString().slice(0,10)!==value.slice(0,10))throw Error('MAIL_DATE_INVALID');
  const n=value.length===10?day+(end?86399999:0):Date.parse(value);
  if(!Number.isFinite(n)||(value.length>10&&(Number(value.slice(11,13))>23||Number(value.slice(14,16))>59||Number(value.slice(17,19))>59)))throw Error('MAIL_DATE_INVALID');
  return n;
}

const MAIL_KINDS={
  'mail.sync':{
    label:'업무메일 색인 동기화 (신규 메일 병합, 기존 색인 자동 백업)',
    lockGroup:'mail-index',maxRuntimeSeconds:3600,leaseSeconds:120,grantable:true,
    validate(p){
      if(p?.mode==='full'){
        exactKeys(p,['mode','maxMessages']);
        if(!Number.isInteger(p.maxMessages)||p.maxMessages<1||p.maxMessages>1000)throw Error('MAIL_SCOPE_DENIED');
        return {mode:'full',maxMessages:p.maxMessages};
      }
      exactKeys(p,['days','maxMessages']);
      const planned=plan({kind:'sync',days:p.days,maxMessages:p.maxMessages});
      if(planned.mode!=='DURABLE_BACKGROUND_JOB_REQUIRED'||planned.maySend||planned.mayDelete||planned.mayWriteMailbox)throw Error('MAIL_SCOPE_DENIED');
      return {days:p.days,maxMessages:p.maxMessages};
    },
    describe:p=>[p.mode==='full'?'보관 중인 전체 메일을 14일 구간씩 최대 '+p.maxMessages+'건 읽기 전용으로 색인하고 커서에서 재개':
      '최근 '+p.days+'일, 최대 '+p.maxMessages+'건을 읽기 전용(IMAP EXAMINE / BODY.PEEK)으로 가져와 로컬 색인에 병합',
      '기존 색인은 쓰기 전에 자동 백업, 계정이 다르면 아무것도 바꾸지 않고 중단','메일 발송·삭제·이동·읽음 표시 변경 없음']
  },
  'mail.search':{
    label:'업무메일 검색 (제목·본문 검색, 메타데이터만 반환)',
    lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:true,
    validate(p){
      exactKeys(p,['query','limit','offset','since','until','sender','recipient','folder'],['query']);
      const limit=p.limit===undefined?20:p.limit;
      if(!searchText(p.query,{empty:true})||p.query.trimStart().startsWith('-'))throw Error('MAIL_QUERY_INVALID');
      if(!Number.isInteger(limit)||limit<1||limit>20)throw Error('MAIL_LIMIT_INVALID');
      const offset=p.offset===undefined?0:p.offset;
      if(!Number.isInteger(offset)||offset<0||offset>500)throw Error('MAIL_OFFSET_INVALID');
      for(const key of ['sender','recipient','folder'])if(p[key]!==undefined&&
        !searchText(p[key]))throw Error('MAIL_FILTER_INVALID');
      const since=p.since===undefined?null:dateBound(p.since),until=p.until===undefined?null:dateBound(p.until,true);
      if(since!==null&&until!==null&&since>until)throw Error('MAIL_DATE_RANGE_INVALID');
      return {query:p.query,limit,offset,...Object.fromEntries(['since','until','sender','recipient','folder'].filter(k=>p[k]!==undefined).map(k=>[k,p[k]]))};
    },
    describe:p=>['로컬 제목·본문 검색 후 메타데이터와 첨부파일 정보만 최대 '+p.limit+'건','빈 검색어는 필터 목록 조회, 날짜만 지정하면 UTC 해당 날짜 전체','본문과 첨부파일 내용은 반환하지 않음']
  },
  'mail.read':{
    label:'선택한 메일 1건 본문 또는 승인된 첨부파일 읽기',
    lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:false,
    validate(p){
      exactKeys(p,['messageId','attachmentIndex'],['messageId']);
      plan({kind:'read',messageId:p.messageId});
      if(p.attachmentIndex===undefined)return {messageId:p.messageId};
      if(!Number.isInteger(p.attachmentIndex)||p.attachmentIndex<0||p.attachmentIndex>49)throw Error('INVALID_ATTACHMENT_INDEX');
      return {messageId:p.messageId,attachmentIndex:p.attachmentIndex};
    },
    describe:p=>p.attachmentIndex===undefined?['메시지 ID '+p.messageId+' 단 1건의 본문만 (최대 64KB)',
      '다른 메일·첨부파일·폴더는 열지 않음','본문은 서버 로그·감사 기록에 남기지 않음']:
      ['검색으로 확인한 메일 '+p.messageId+'의 첨부파일 '+p.attachmentIndex+'번만 읽기 전용으로 재조회',
       '별도 첨부 정책과 PC 허용이 필요하며 최대 48KiB 반환','실행·저장·메일 상태 변경 없음']
  }
};

/** Opt-in metadata-only jobs; no caller-supplied mailbox path/account or executable. */
const bounded=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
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
    validate(p){exactKeys(p,['coverageOffset','coverageLimit'],[]);
      const {coverageOffset=0,coverageLimit=20}=p;
      if(!bounded(coverageOffset,0,10000)||!bounded(coverageLimit,1,20))throw Error('INVALID_PARAMS');
      return {...(p.coverageOffset===undefined?{}:{coverageOffset}),
        ...(p.coverageLimit===undefined?{}:{coverageLimit})};},
    describe:()=>['로컬 색인 건수, 최신 동기화 시각 및 수신·발신 분류 가능 여부만 확인','메일 본문 및 인증정보 반환 없음']
  },
  'mail.recent':{
    label:'최근 업무메일 목록 (메타데이터, 페이지 조회)',lockGroup:null,maxRuntimeSeconds:120,leaseSeconds:60,grantable:true,
    validate(p){
      exactKeys(p,['days','limit','offset','folder','sender','recipient','query'],['days']);
      const {days,limit=20,offset=0,folder='all'}=p;
      if(!bounded(days,1,14)||!bounded(limit,1,20)||!bounded(offset,0,1000)||!['all','inbox','sent'].includes(folder))throw Error('INVALID_PARAMS');
      for(const k of ['sender','recipient','query'])if(p[k]!==undefined&&!searchText(p[k],{empty:k==='query'}))throw Error(k==='query'?'MAIL_QUERY_INVALID':'MAIL_FILTER_INVALID');
      if(p.query?.trimStart().startsWith('-'))throw Error('MAIL_QUERY_INVALID');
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
  constructor({allowStorageInventory=false,allowDiagnostics=false,allowMailReviewTools=false}={}){
    this.#kinds=new Map(Object.entries({...MAIL_KINDS,...(allowStorageInventory ? {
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
