import {origin,canonical,site,commander,readSelection,putDraft,fingerprint} from './handoff.js';

const $=id=>document.getElementById(id);
const status=(msg,bad=false)=>{$('status').textContent=msg;$('status').classList.toggle('error',bad);};
const header=(name,text)=>{$('title').textContent=name;$('detail').textContent=text;};
const blocked='연결을 확인할 수 없습니다. 협업방의 미리보기를 다시 열고 시작해 주세요.';
function button(label,work) {
  const el=document.createElement('button');
  el.textContent=label;
  el.addEventListener('click',async()=>{
    const buttons=[...document.querySelectorAll('button')];
    buttons.forEach(b=>b.disabled=true);
    try{await work();}
    catch{status(blocked,true);}
    finally{buttons.forEach(b=>b.disabled=false);}
  });
  $('choices').append(el);
}
async function run(tabId,func,...args) {
  const [main]=await chrome.scripting.executeScript({target:{tabId},func,args});
  return main?.result;
}
const identity=x=>fingerprint([x.link,x.provider,x.target]);
const store=chrome.storage.session;
const labels={'gemini-web':'Gemini','chatgpt-web':'ChatGPT','claude-web':'Claude'};
const current=async()=> (await chrome.tabs.query({active:true,currentWindow:true}))[0];
const fresh=async(key)=> (await store.get(key))[key];
const messages={
  wrong:'연결한 웹 대화 주소가 다릅니다.',
  unknown:'입력창을 하나로 확인할 수 없습니다. 협업방에서 원문 복사를 이용하세요.',
  busy:'입력창에 초안이 있거나 편집할 수 없습니다. 덮어쓰지 않았습니다.',
  large:'입력창 제한을 넘었습니다. 협업방에서 TXT를 저장해 첨부하세요.',
  verify:'입력된 글이 원문과 일치하는지 확인하지 못했습니다. 보내기 전에 전체 내용을 확인하세요.',
  draft:'초안을 넣었습니다. 내용을 확인한 후 웹에서 보내고 협업방에서 확인 위치를 저장하세요.'
};

async function start(tab) {
  const batch=await run(tab.id,commander,origin,'inspect');
  if(!batch || site(batch.target)!==batch.provider)throw Error();
  header(batch.name,labels[batch.provider]+' · #'+batch.from+'–#'+batch.through+'\n'+batch.target+
    '\n대화가 열리면 확장 아이콘을 한 번 더 눌러 주세요.');
  button('지정한 웹 대화 열기',async()=>{
    const item=await run(tab.id,commander,origin,'inspect');
    if(!item || item.digest!==batch.digest || await identity(item)!==await identity(batch))throw Error();
    // Open inactive first. Activating a new tab closes the popup and can interrupt writes.
    const dest=await chrome.tabs.create({url:item.target,active:false});
    const key='tab-'+dest.id;
    const now=Date.now();
    await store.set({[key]:{source:tab.id,match:await identity(item),digest:item.digest,
      draftUntil:now+120000,replyUntil:now+15*60000}});
    await chrome.tabs.update(dest.id,{active:true});
  });
}

async function destination(tab) {
  const key='tab-'+tab.id;
  const token=await fresh(key);
  if(!token || token.replyUntil<Date.now())throw Error();
  const check=async mode=>{
    const saved=await fresh(key);
    const item=await run(token.source,commander,origin,mode);
    if(!saved || saved.match!==token.match || !item || item.target!==canonical(tab.url) ||
       site(item.target)!==item.provider || await identity(item)!==token.match ||
       (await current()).id!==tab.id || Date.now()>saved.replyUntil)throw Error();
    if(mode==='draft' && (item.digest!==saved.digest || Date.now()>saved.draftUntil))throw Error();
    return item;
  };
  const info=await check('binding');
  header(info.name,labels[info.provider]+' · '+info.target+'\n대화와 계정을 확인하세요. 답변을 가져올 때는 먼저 원하는 부분을 선택하세요.');
  if(token.draftUntil>=Date.now())button('빈 입력창에 초안 넣기',async()=>{
    const draft=await check('draft');
    const outcome=await run(tab.id,putDraft,tab.url,draft.provider,draft.text);
    if(outcome==='draft' || outcome==='verify') {
      await store.set({[key]:{...token,draftUntil:0}});
      [...$('choices').children].find(b=>b.textContent==='빈 입력창에 초안 넣기')?.remove();
    }
    status(messages[outcome] || blocked,outcome!=='draft');
  });
  button('선택한 답변을 협업방 초안으로',async()=>{
    const link=await check('binding');
    const text=await run(tab.id,readSelection,tab.url);
    if(!text){status('답변을 1~32,000자 범위로 먼저 선택하세요.',true);return;}
    if(!await run(token.source,commander,origin,'return',link.link,text)){
      status('협업방 연결과 기존 답변 초안을 확인하세요. 덮어쓰지 않았습니다.',true);return;
    }
    await store.remove(key);
    await chrome.tabs.update(token.source,{active:true});
  });
}

export async function init(){
  const tab=await current();
  const all=await store.get(null);
  const expired=Object.keys(all).filter(key=>key.startsWith('tab-') && all[key].replyUntil<Date.now());
  if(expired.length)await store.remove(expired);
  if(!tab?.url)throw Error();
  const where=new URL(tab.url);
  if(where.origin===origin && where.pathname==='/v2/rooms')return start(tab);
  if(site(tab.url)){
    if(!chrome.sidePanel)return destination(tab);
    header(labels[site(tab.url)],'현재 대화 주소에 연결된 리안 협업방을 엽니다.');
    const target=await fingerprint([canonical(tab.url)]);
    await chrome.sidePanel.setOptions({tabId:tab.id,path:'live.html?tab='+tab.id+'&target='+target,enabled:true});
    // Open directly on the click so Chrome retains the user gesture.
    button('실시간 패널 열기',()=>chrome.sidePanel.open({tabId:tab.id}));
    if(await fresh('tab-'+tab.id))await destination(tab);
    return;
  }
  if(where.origin===origin&&where.pathname==='/v2/permissions')return;
  throw Error();
}
init().catch(()=>{header('협업방에서 시작하세요',blocked);});

const isCenter=async()=>{
  try{const u=new URL((await current()).url);return u.origin===origin&&u.pathname==='/v2/permissions';}
  catch{return false;}
};
if($('control-state')&&chrome.runtime?.connectNative&&chrome.permissions&&await isCenter()){
  header('V2 권한센터','승인된 PC와 이 프로필을 연결합니다. 사이트 전송은 패스키로 승인한 작업에만 허용됩니다.');
  const control=document.createElement('button'),state=$('control-state');
  control.hidden=true;state.before(control);
  const origins=['https://chatgpt.com/*','https://claude.ai/*','https://gemini.google.com/*'];
  let on=false;
  const render=async()=>{
    const x=await chrome.storage.local.get(['chromeEnabled','chromeProfile','chromeLast']);
    on=!!x.chromeEnabled;
    state.textContent=(x.chromeProfile?.slice(0,8)||'')+' '+(x.chromeLast||'');
    control.textContent=on?'이 PC의 V2 제어 중지':'V2 제어 연결 허용';
    control.hidden=false;
  };
  control.onclick=async()=>{
    control.disabled=true;
    try{
      if(!on&&!await chrome.permissions.request({origins}))return;
      const enabled=!on;
      await chrome.runtime.sendMessage({enableV2:enabled});
      if(!enabled)await chrome.permissions.remove({origins});
      await render();
    }catch{state.textContent='V2 연결기를 확인하세요.';}
    finally{control.disabled=false;}
  };
  render();
}
