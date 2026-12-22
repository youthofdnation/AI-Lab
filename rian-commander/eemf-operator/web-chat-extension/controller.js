import {cycle,chromeIO} from './cycle.js';
import {directMonitor,readTarget} from './direct.js';
const monitor=directMonitor((...args)=>readTarget(chrome.tabs,chrome.scripting,...args));
const channel='company.rian.chrome_v2';
const hosts={origins:['https://chatgpt.com/*','https://claude.ai/*','https://gemini.google.com/*']};
let working=false,epoch=0;
const alarm='rian-v2-queue';
const local=chrome.storage.local;
let port=null,waiter=null,timer=null;
function disconnect(){
  const old=port;port=null;
  if(old)old.disconnect();
  if(waiter){clearTimeout(waiter.timer);waiter.reject(Error('NETWORK'));waiter=null;}
}
async function exchange(data){
  if(waiter)throw Error('NETWORK');
  if(!port){
    const active=chrome.runtime.connectNative(channel);
    port=active;
    active.onMessage.addListener(x=>{
      if(active!==port||!waiter)return;
      clearTimeout(waiter.timer);
      waiter.resolve(x);waiter=null;
    });
    active.onDisconnect.addListener(()=>{
      void chrome.runtime.lastError;
      if(active===port)disconnect();
    });
  }
  return new Promise((resolve,reject)=>{
    waiter={resolve,reject,timer:setTimeout(disconnect,16000)};
    try{port.postMessage(data);}catch{disconnect();}
  });
}
let lastStatus='';
async function show(status,text){
  if(lastStatus===status)return;
  lastStatus=status;
  await local.set({chromeLast:status});
  await chrome.action.setBadgeText({text});
}
async function check(){
  if(working)return;
  working=true;
  clearTimeout(timer);
  const started=epoch;
  let again=0;
  try{
    const {chromeEnabled,chromeProfile}=await local.get(['chromeEnabled','chromeProfile']);
    if(!chromeEnabled||!chromeProfile||!(await chrome.permissions.contains(hosts)))return;
    let inputProtocol=false;
    const api=async data=>{
      if(started!==epoch&&data.op!=='fail')throw Error('STOP');
      const result=await exchange({...data,profile:chromeProfile});
      if(!result||result.error)throw Error(result?.error||'NETWORK');
      if(data.op==='hello')inputProtocol=result.idle&&result.directV1===true;
      if(data.op==='hello'&&!result.idle)await show('승인된 작업 실행 중','RUN');
      return result;
    };
    const state=await cycle({api,io:chromeIO(chrome.tabs,chrome.scripting),running:()=>epoch===started});
    again=3500;
    if(inputProtocol&&state==='idle'&&epoch===started){
      const ready=await monitor.poll(api,()=>epoch===started);
      if(epoch!==started)return;
      if(ready!==null){
        await show('양방향 동기화 · 입력 준비 '+ready+'/3',ready+'/3');
        return;
      }
    }
    if(started===epoch)await show(state==='complete'?'4회 전송 및 재접속 검증 완료':'V2 승인 대기',state==='complete'?'4/4':'ON');
  }catch(e){
    if(started===epoch)await show('중단 · '+(/^[A-Z_]{1,50}$/.test(e.message)?e.message:'PC 연결기 확인 필요'),'!');
  }finally{
    working=false;
    if(started===epoch&&again)timer=setTimeout(check,again);
    else disconnect();
  }
}
async function enable(enabled){
  monitor.reset();
  epoch++;clearTimeout(timer);disconnect();
  if(enabled){
    const {chromeProfile}=await local.get('chromeProfile');
    await local.set({chromeEnabled:true,chromeProfile:chromeProfile||crypto.randomUUID()});
    await chrome.alarms.create(alarm,{periodInMinutes:1});
    void check();
  }else{
    await chrome.alarms.clear(alarm);
    await local.set({chromeEnabled:false});
    await show('PC 제어 중지','');
  }
}
chrome.runtime.onMessage.addListener((m,sender,reply)=>{
  if(sender.id!==chrome.runtime.id||sender.url!==chrome.runtime.getURL('popup.html')||typeof m?.enableV2!=='boolean')return;
  enable(m.enableV2).then(()=>reply(true),()=>reply(false));
  return true;
});
chrome.alarms.onAlarm.addListener(a=>{if(a.name===alarm)void check();});
async function resumeProfile(){
  const version=epoch;
  const saved=await local.get(['chromeEnabled','chromeProfile']);
  if(!saved.chromeEnabled||!saved.chromeProfile||!await chrome.permissions.contains(hosts)||epoch!==version)return;
  await chrome.alarms.create(alarm,{periodInMinutes:1});
  if(epoch===version)void check();
}
chrome.runtime.onStartup.addListener(resumeProfile);
chrome.runtime.onInstalled.addListener(resumeProfile);
void resumeProfile();
chrome.permissions.onRemoved.addListener(p=>{if(p.origins?.some(x=>hosts.origins.includes(x)))void enable(false);});
