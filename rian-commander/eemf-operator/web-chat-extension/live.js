import {site,canonical,fingerprint} from './handoff.js';
import {pair,exchange} from './live-api.mjs';

const $=id=>document.getElementById(id);
const params=new URLSearchParams(location.search);
const tabId=Number(params.get('tab')),target=params.get('target');
const storage=chrome.storage.session,key='live-'+tabId+'-'+target;
const seen=new Set();
let session,cursor,timer,generation=0,pending,retry=0,busy=false;

function note(msg,error=false){
  $('status').textContent=msg;
  $('status').classList.toggle('error',error);
}
function clear(){
  ++generation;
  clearTimeout(timer);
  session=null;pending=null;retry=0;
  $('pair').hidden=$('write').hidden=$('stop').hidden=true;
  $('title').textContent='대화 연결';
  $('scope').textContent=$('result').textContent=$('code').value=$('body').value='';
  $('feed').replaceChildren();seen.clear();
}
async function pin(epoch){
  let ok=false;
  try{
    const tab=await chrome.tabs.get(tabId);
    ok=tab.active && !document.hidden && !tab.pendingUrl && site(tab.url) && await fingerprint([canonical(tab.url)])===target;
  }catch{}
  if(generation!==epoch)return false;
  if(ok)return true;
  clear();
  note('원래 대화로 돌아가 확장 아이콘에서 다시 열어 주세요.',true);
  return false;
}
function fill(item){
  if(seen.has(item.id))return;
  seen.add(item.id);
  const el=document.createElement('article'),label=document.createElement('small');
  label.textContent='#'+item.seq+' · '+new Date(item.created*1000).toLocaleTimeString('ko-KR');
  el.classList.toggle('own',item.own);
  el.append(label,document.createTextNode(item.body));
  $('feed').append(el);
}
async function closeSession(msg){
  clear();note(msg,true);
  await storage.remove(key);
  if(await pin(generation))$('pair').hidden=false;
}
async function poll(epoch){
  if(!session||!await pin(epoch))return;
  const s=session;
  try{
    if(pending){
      const item=pending;
      const saved=await exchange(s,'publish',item);
      if(!await pin(epoch))return;
      pending=null;
      $('body').value='';
      $('result').textContent='#'+saved.seq+' 저장 완료';
    }
    const page=await exchange(s,'feed',{after:cursor});
    if(!await pin(epoch))return;
    const list=$('feed');
    const bottom=list.scrollHeight-list.scrollTop-list.clientHeight<50;
    page.events.forEach(fill);
    if(bottom)list.scrollTop=list.scrollHeight;
    cursor=page.cursor;retry=0;
    note('연결됨 · #'+cursor+'까지 확인 · '+new Date(s.expires*1000).toLocaleTimeString('ko-KR')+' 만료');
    timer=setTimeout(()=>poll(epoch),page.more?50:1500);
  }catch(e){
    if(epoch!==generation)return;
    if(e.status===401)return closeSession('연결이 종료되었습니다. 새 코드를 발급해 주세요.');
    if(e.status>=400 && e.status<500 && e.message!=='LIVE_PAUSED' && e.status!==429 && pending){
      pending=null;
      $('result').textContent='저장되지 않았습니다. 민감한 값과 글 길이를 확인하세요.';
    }
    note(e.message==='LIVE_PAUSED'?'작업방 일시 중지':'재연결 중 · 미확인 글은 같은 번호로 재시도합니다.',true);
    timer=setTimeout(()=>poll(epoch),Math.min(15000,1000*2**retry++));
  }finally{
    if(generation===epoch){
      $('body').readOnly=!!pending;
      $('send').disabled=!!pending;
    }
  }
}
function show(s){
  session=s;cursor=s.started;
  $('pair').hidden=true;
  $('title').textContent=s.room;
  $('scope').textContent=s.project_id+' · '+s.provider+' · '+(s.scope==='room'?'새 공개 대화 포함':'공유 글만');
  $('write').hidden=$('stop').hidden=false;
  $('send').disabled=$('body').readOnly=false;
  poll(generation);
}
async function resume(){
  clear();
  const epoch=generation;
  if(!await pin(epoch))return;
  const s=(await storage.get(key))[key];
  if(!await pin(epoch))return;
  if(s && s.target===target && s.expires*1000>Date.now())return show(s);
  $('pair').hidden=false;
  note('5분 이내에 발급한 일회용 패널 코드를 입력하세요.');
}
$('pair').onsubmit=async e=>{
  e.preventDefault();
  const epoch=generation,code=$('code').value.trim();
  if(busy||!await pin(epoch))return;
  $('code').value='';busy=true;
  try{
    const s=await pair(code,'panel',target);
    if(!await pin(epoch))return;
    await storage.set({[key]:s});
    if(await pin(epoch))show(s);
  }catch{if(generation===epoch)note('연결 코드와 현재 대화 주소를 확인하세요.',true);}
  finally{busy=false;}
};
$('write').onsubmit=async e=>{
  e.preventDefault();
  const body=$('body').value.trim();
  if(!session||!body||pending)return;
  pending={event_id:crypto.randomUUID(),body};
  $('send').disabled=$('body').readOnly=true;
  $('result').textContent='저장 중';
  clearTimeout(timer);
  poll(++generation);
};
$('stop').onclick=async()=>{
  const s=session;
  if(!s)return;
  clear();
  try{
    await exchange(s,'disconnect');
    await closeSession('연결이 종료되었습니다.');
  }catch{await closeSession('패널을 닫았습니다. 협업방에서 연결 중지를 확인하세요.');}
};
chrome.tabs.onUpdated.addListener((id,changes)=>{
  if(id===tabId && ('url' in changes || changes.status==='loading')){
    clear();note('대화가 바뀌었습니다. 확장 아이콘에서 다시 열어 주세요.',true);
  }
});
chrome.tabs.onActivated.addListener(({tabId:id})=>{if(id===tabId)resume();else clear();});
document.addEventListener('visibilitychange',()=>{if(document.hidden)clear();else resume();});
resume();
