// The permission center page script with the real SimpleWebAuthn browser bundle, in a minimal browser
// double: no real passkey, no network. A test controls when the "passkey sheet" answers.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const CLIENT=readFileSync(new URL('./owner-center-client.js',import.meta.url),'utf8');
const BROWSER=readFileSync(new URL('./node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js',import.meta.url),'utf8');
const ANDROID_CHROME='Mozilla/5.0 (Linux; Android 14; SM-S918N) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
const JOB='0f8fad5b-d9cb-469f-a165-70867728950e',LATER='7c9e6679-7425-40de-944b-e07fc1f90ae7';
const settle=async()=>{for(let i=0;i<40;i++)await new Promise(resolve=>setImmediate(resolve));};
const pendingJob=(id,expires)=>({job_id:id,device:'Oui-MacStudio.local',kind:'storage.inventory',label:'저장장치 조회 '+id.slice(0,4),
  lines:['읽기 전용 메타데이터'],params:{},state:'AWAITING_APPROVAL',grantable:true,expires_at:expires});
const stateWith=(over={})=>({owner:'oa',tenant:'A',device:'Oui-MacStudio.local',session_expires_at:2e9,auth_method:'passkey',
  passkeys:[{id:'Y3JlZGVudGlhbA',id_suffix:'ZGVudGlhbA',created_at:1}],grants:[],pending_jobs:[pendingJob(JOB,2e9)],
  jobs:[],audit:[],passkey_log:[],...over});
const credential=(attachment='cross-platform')=>({id:'Y3JlZGVudGlhbA',rawId:new Uint8Array([99,114,101,100]).buffer,type:'public-key',
  authenticatorAttachment:attachment,getClientExtensionResults:()=>({}),
  response:{authenticatorData:new Uint8Array([1,2,3]).buffer,clientDataJSON:new Uint8Array([4,5,6]).buffer,
    signature:new Uint8Array([7,8,9]).buffer,userHandle:null}});
const domError=(name,message='The operation either timed out or was not allowed.')=>Object.assign(new Error(message),{name});

function page({source=CLIENT,ua=ANDROID_CHROME,login=false,state=stateWith()}={}){
  const element=id=>({id,textContent:'',html:'',renders:0,attrs:{},handlers:{},
    get innerHTML(){return this.html;},set innerHTML(value){this.html=value;this.renders++;},
    setAttribute(k,v){this.attrs[k]=String(v);},removeAttribute(k){delete this.attrs[k];},
    addEventListener(type,fn){(this.handlers[type]??=[]).push(fn);}});
  const el=login?{notice:element('notice'),'passkey-login':element('passkey-login')}:
    {notice:element('notice'),poll:element('poll'),center:element('center')};
  const calls=[],timers=[],sheets=[],listeners={};
  const routes={
    state:()=>({status:200,body:state}),
    'approve/options':()=>({status:200,body:{challenge_id:'c-'+calls.filter(c=>c.path==='approve/options').length,expires_in:300,
      optionsJSON:{challenge:'Y2hhbGxlbmdlLWZvci10aGUtdGVzdC0xMjM0NTY3ODkw',timeout:240000,rpId:'center.example.test',
        userVerification:'required',allowCredentials:[{id:'Y3JlZGVudGlhbA',type:'public-key',transports:['hybrid','internal']}]}}}),
    'approve/verify':()=>({status:200,body:{jobId:JOB,state:'QUEUED',grantId:null}}),
    'approve/status':()=>({status:200,body:{job_id:JOB,state:'AWAITING_APPROVAL',awaiting:true,approved:false,approved_with_passkey:false,approved_at:null}}),
    'login/options':()=>({status:200,body:{challenge_id:'l-1',expires_in:300,optionsJSON:{challenge:'bG9naW4tY2hhbGxlbmdlLTEyMzQ1Njc4OTAxMjM0NTY3OA',
      timeout:240000,rpId:'center.example.test',userVerification:'required'}}}),
    'login/verify':()=>({status:200,body:{ok:true}}),
    diag:()=>({status:200,body:{recorded:true}})};
  async function fetch(url,init={}){
    const path=url.replace('/v2/permissions/api/','');
    calls.push({path,body:init.body?JSON.parse(init.body):null});
    const r=await routes[path]();
    return {ok:r.status>=200&&r.status<300,status:r.status,json:async()=>r.body};
  }
  // The "passkey sheet": stays open until the test answers it; an abort closes it like a browser does.
  const credentials={get(options){
    return new Promise((resolve,reject)=>{
      const sheet={options,resolve,reject,aborted:false};
      options.signal?.addEventListener('abort',()=>{sheet.aborted=true;reject(options.signal.reason);});
      sheets.push(sheet);
    });
  }};
  const sandbox={console,AbortController,AbortSignal,atob,btoa,fetch,confirm:()=>true,
    setInterval:(fn,ms)=>timers.push({fn,ms,on:true}),clearInterval:id=>{if(timers[id-1])timers[id-1].on=false;},
    navigator:{userAgent:ua,maxTouchPoints:5,credentials},
    // A clicked button that becomes disabled loses focus, so the focused element is never inside the list.
    document:{visibilityState:'visible',activeElement:{closest:()=>null},getElementById:id=>el[id]??null,
      addEventListener:(type,fn)=>(listeners[type]??=[]).push(fn)},
    location:{replaced:[],replace(url){this.replaced.push(url);}},
    PublicKeyCredential:Object.assign(function PublicKeyCredential(){},{
      isUserVerifyingPlatformAuthenticatorAvailable:async()=>true,getClientCapabilities:async()=>({hybridTransport:true})})};
  sandbox.window=sandbox;
  sandbox.addEventListener=(type,fn)=>(listeners['window:'+type]??=[]).push(fn);
  vm.createContext(sandbox);
  vm.runInContext(BROWSER,sandbox);
  vm.runInContext(source,sandbox);
  return {el,calls,sheets,routes,sandbox,listeners,
    setState(next){state=next;},
    tick(ms){for(const t of timers)if(t.on&&t.ms===ms)t.fn();},
    click(action,id=JOB){
      const button={dataset:{action,id},disabled:false,isConnected:true};
      return el.center.handlers.click[0]({target:{closest:()=>button}});
    },
    count:path=>calls.filter(c=>c.path===path).length,
    diag:()=>calls.filter(c=>c.path==='diag').map(c=>c.body)};
}

test('SimpleWebAuthn aborts an in-flight ceremony when another starts: why the page allows only one',async()=>{
  const p=page();await settle();
  const lib=p.sandbox.SimpleWebAuthnBrowser,{optionsJSON}=p.routes['approve/options']().body;
  const first=lib.startAuthentication({optionsJSON}).catch(error=>error);
  await settle();
  const second=lib.startAuthentication({optionsJSON});
  await settle();
  assert.equal(p.sheets.length,2);
  assert.equal(p.sheets[0].aborted,true,'the first sheet, possibly served by a phone, is cancelled');
  assert.equal((await first).code,'ERROR_CEREMONY_ABORTED');
  p.sheets[1].resolve(credential());
  assert.equal((await second).id,'Y3JlZGVudGlhbA');
});

test('one ceremony at a time: polling neither re-renders nor starts a second ceremony',async()=>{
  const p=page();await settle();
  assert.equal(p.el.center.renders,1);
  const first=p.click('approve-job');await settle();
  assert.equal(p.sheets.length,1);
  assert.equal(p.sheets[0].options.publicKey.timeout,240000);
  assert.equal(p.el.center.attrs['aria-busy'],'true');
  // Other jobs progress and ChatGPT creates the next request while the owner is on the phone.
  p.setState(stateWith({jobs:[{job_id:LATER,device:'Oui-MacStudio.local',kind:'agent.status',state:'RUNNING',created_at:5}],
    audit:[{object_id:LATER,action:'LONG_JOB_AWAITING_APPROVAL',ts:5}]}));
  const polled=p.count('state');
  p.tick(5000);await settle();
  assert.equal(p.count('state'),polled,'no state request while the passkey sheet is open');
  assert.equal(p.el.center.renders,1,'the buttons are not re-rendered under the owner');
  p.tick(1000);
  assert.match(p.el.notice.textContent,/패스키 인증 대기 중 · \d+초 \/ 최대 240초/);
  let prevented=false;
  p.listeners['window:beforeunload'][0]({preventDefault(){prevented=true;}});
  assert.equal(prevented,true,'leaving the page during a ceremony asks first');
  await p.click('approve-job');
  await p.click('repeat-inventory');
  assert.equal(p.sheets.length,1);
  assert.equal(p.sheets[0].aborted,false,'the phone keeps its request');
  assert.equal(p.count('approve/options'),1);
  p.tick(1000);
  assert.match(p.el.notice.textContent,/이미 패스키 인증이 진행 중/,'the warning is not overwritten by the next timer tick');
  assert.equal(p.el.notice.attrs.role,'alert');
  p.sheets[0].resolve(credential('cross-platform'));await first;await settle();
  assert.match(p.el.notice.textContent,/작업 승인 완료 · QUEUED/);
  assert.equal(p.count('approve/verify'),1);
  assert.equal(p.el.center.renders,2,'rendered again once the ceremony is over');
  assert.equal(p.el.center.attrs['aria-busy'],undefined);
  const [report]=p.diag();
  assert.equal(report.outcome,'succeeded');assert.equal(report.attachment,'cross-platform');assert.equal(report.job_id,JOB);
});

test('a failed ceremony is checked with the server: an approval recorded anyway is shown as success',async()=>{
  const p=page();await settle();
  p.routes['approve/status']=()=>({status:200,body:{job_id:JOB,state:'QUEUED',awaiting:false,approved:true,approved_with_passkey:true,approved_at:10}});
  const run=p.click('approve-job');await settle();
  p.sheets[0].reject(domError('NotAllowedError'));await run;await settle();
  assert.match(p.el.notice.textContent,/작업 승인 완료\(서버에서 확인\) · 상태 QUEUED/);
  assert.equal(p.el.notice.attrs.role,'status');
  const [report]=p.diag();
  assert.deepEqual([report.outcome,report.class,report.error,report.step],['recovered','not_allowed','NotAllowedError','ceremony']);
});

test('a verify response lost on the network is recovered from the server, not shown as a failure',async()=>{
  const p=page();await settle();
  p.routes['approve/verify']=()=>{throw new TypeError('Failed to fetch');};
  p.routes['approve/status']=()=>({status:200,body:{job_id:JOB,state:'RUNNING',awaiting:false,approved:true,approved_with_passkey:true,approved_at:10}});
  const run=p.click('approve-job');await settle();
  p.sheets[0].resolve(credential('platform'));await run;await settle();
  assert.match(p.el.notice.textContent,/작업 승인 완료\(서버에서 확인\)/);
  const [report]=p.diag();
  assert.deepEqual([report.outcome,report.class,report.step],['recovered','network','verify']);
});

test('a ceremony that never reached the server keeps its challenge, so a retry opens the sheet at once',async()=>{
  const p=page();await settle();
  const run=p.click('approve-job');await settle();
  p.sheets[0].reject(domError('NotAllowedError'));await run;await settle();
  assert.equal(p.el.notice.attrs.role,'alert');
  assert.match(p.el.notice.textContent,/^승인 실패: .*서버 확인: 승인은 기록되지 않았고 아직 승인 대기 중입니다\. 같은 요청으로 바로 다시 인증하려면/);
  assert.match(p.el.notice.textContent,/\[NotAllowedError · ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY · 단계 ceremony · \d+초\]$/);
  assert.equal(p.diag()[0].outcome,'failed');
  const retry=p.click('approve-job');await settle();
  assert.equal(p.count('approve/options'),1,'no new challenge request before the sheet opens');
  assert.equal(p.sheets.length,2);
  p.sheets[1].resolve(credential('platform'));await retry;await settle();
  assert.equal(p.calls.find(c=>c.path==='approve/verify').body.challenge_id,'c-1');
  assert.match(p.el.notice.textContent,/작업 승인 완료/);
});

test('neither a polling error nor an expired session replaces a result or navigates away',async()=>{
  const p=page();await settle();
  const run=p.click('approve-job');await settle();
  p.routes.state=()=>{throw new TypeError('Failed to fetch');};
  p.sheets[0].resolve(credential());await run;await settle();
  assert.match(p.el.notice.textContent,/작업 승인 완료/);
  assert.match(p.el.poll.textContent,/상태 자동 갱신 실패 1회/);
  p.routes.state=()=>({status:401,body:{error:'OWNER_LOGIN_REQUIRED'}});
  p.tick(5000);await settle();
  assert.match(p.el.notice.textContent,/작업 승인 완료/);
  assert.deepEqual(p.sandbox.location.replaced,[]);
  assert.match(p.el.center.innerHTML,/세션 만료/);
});

test('later requests are listed below earlier ones; diagnostics carry only coarse device facts',async()=>{
  // The server lists the newest request first.
  const p=page({state:stateWith({pending_jobs:[pendingJob(LATER,3e9),pendingJob(JOB,2e9)]})});await settle();
  const html=p.el.center.innerHTML;
  assert.ok(html.indexOf(JOB)<html.indexOf(LATER),'an arriving request never moves the buttons above it');
  const run=p.click('approve-job');await settle();
  p.sheets[0].reject(domError('NotAllowedError'));await run;await settle();
  const [report]=p.diag();
  assert.deepEqual(Object.keys(report).sort(),['attachment','browser','class','code','error','hidden','hybrid','inapp','job_id','mobile','ms','os','outcome','phase','step','uvpa']);
  assert.deepEqual([report.os,report.browser,report.mobile,report.inapp,report.uvpa,report.hybrid],['android','chrome',true,false,true,true]);
  assert.ok(!JSON.stringify(report).includes('Mozilla'),'never the user agent string');
});

test('a second tap on passkey login starts no second ceremony; navigation waits for success',async()=>{
  const p=page({login:true});await settle();
  const click=p.el['passkey-login'].handlers.click[0];
  const first=click();await settle();
  await click();
  assert.equal(p.sheets.length,1);
  assert.match(p.el.notice.textContent,/이미 패스키 인증이 진행 중/);
  assert.deepEqual(p.sandbox.location.replaced,[]);
  p.sheets[0].resolve(credential('platform'));await first;await settle();
  assert.deepEqual(p.sandbox.location.replaced,['/v2/permissions']);
});
