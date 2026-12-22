// No draft contents, cookies, history or panel codes are sent. Only completed
// turns appended to a stable baseline in the explicitly approved document qualify.
import {canonical,site,extractConversationMessages,fingerprint} from './handoff.js';
const providers=['chatgpt-web','claude-web','gemini-web'];
const blank=()=>({grant:'',ready:[],markers:[]});

// In the extension's isolated world, keep only a local send counter. A restored
// conversation, programmatic click or history expansion cannot authorize a turn.
export function userSendCount(url,grant){
  if(self!==top || location.href!==url)return null;
  const key='__rianExplicitSendV1';
  let state=globalThis[key];
  if(!state||state.grant!==grant||state.url!==url){
    state?.stop();
    const controller=new AbortController();
    const opts={capture:true,passive:true,signal:controller.signal};
    state={url,grant,count:0,stop:()=>{controller.abort();clearTimeout(state.timer);}};
    globalThis[key]=state;
    const note=e=>{
      if(!e.isTrusted||document.hidden||location.href!==url||!e.target?.closest||
         e.target.closest('aside,nav,header,[role=dialog],pre,code'))return;
      if(e.type==='click'){
        if(!e.target.closest('button[data-testid="send-button"],button[data-testid="composer-submit-button"],button.send-button,button[aria-label="Send message"],button[aria-label="Send prompt"],button[aria-label="메시지 보내기"],button[aria-label="프롬프트 보내기"],button[aria-label="보내기"]'))return;
      }else if(e.key!=='Enter'||e.shiftKey||e.isComposing||e.repeat||
        !e.target.closest('#prompt-textarea,form textarea,rich-textarea,[contenteditable=true].ProseMirror,[contenteditable=true][role=textbox]'))return;
      state.count++;
    };
    document.addEventListener('click',note,opts);
    document.addEventListener('keydown',note,opts);
  }
  clearTimeout(state.timer);
  state.timer=setTimeout(()=>{state.stop();delete globalThis[key];},25000);
  return state.count;
}

export async function readTarget(tabs,scripting,url,provider,grant){
  const list=(await tabs.query({url:new URL(url).origin+'/*'})).filter(t=>!t.incognito&&canonical(t.url)===url);
  if(list.length!==1||list[0].pendingUrl||list[0].discarded||list[0].status!=='complete')return null;
  const tab=list[0];
  const [hit]=await scripting.executeScript({target:{tabId:tab.id},func:userSendCount,args:[tab.url,grant]});
  if(!hit?.documentId||!Number.isSafeInteger(hit.result))return null;
  const [result]=await scripting.executeScript({target:{tabId:tab.id,documentIds:[hit.documentId]},
    func:extractConversationMessages,args:[url,provider]});
  const end=await tabs.get(tab.id);
  if(end.incognito||end.pendingUrl||end.url!==tab.url||hit.documentId!==result?.documentId||!result.result?.ok)return null;
  return {doc:hit.documentId,count:hit.result,generating:result.result.isGenerating,turns:result.result.turns};
}

export function directMonitor(read,now=Date.now){
  let report=blank(),states=new Map();
  const reset=()=>{report=blank();states.clear();};
  async function poll(api,running){
    const plan=await api({op:'watch',...report});
    if(!running()||!plan.enabled||!(plan.expires*1000>now())||
        !plan.grant||plan.targets?.length!==3||
        !providers.every((p,i)=>site(plan.targets[i])===p&&canonical(plan.targets[i])===plan.targets[i])){
      reset();
      return null;
    }
    const {grant,targets}=plan;
    if(report.grant!==grant)reset();
    const hits=await Promise.all(targets.map(async (url,i)=>{
      try{return await read(url,providers[i],grant);}catch{return null;}
    }));
    if(!running()||now()>=plan.expires*1000){reset();return null;}
    const ready=[],markers=['','',''],out=[];
    for(const [i,url] of targets.entries()){
      const s=hits[i],provider=providers[i];
      if(!s){states.delete(url);continue;}
      let st=states.get(url);
      if(st?.doc!==s.doc){
        st={doc:s.doc,seenCount:s.count};
        states.set(url,st);
      }
      if(st.seenCount!==s.count){st.seenCount=s.count;st.intentUntil=now()+3600000;}
      const turns=s.turns;
      if(s.generating||!turns?.length||turns.at(-1).role!=='assistant'){
        st.last=null;
        continue;
      }
      const target=await fingerprint([url]);
      const ahash=await fingerprint([target,turns]);
      // Do not accept a partial answer, a rewritten prefix or a first read.
      if(st.last!==ahash){st.last=ahash;continue;}
      const [q,a]=turns.slice(-2);
      if(q?.role!=='user'||a?.role!=='assistant'||!q.text.trim()||!a.text.trim())continue;
      if(!st.base||st.base!==ahash){
        const eligible=st.base&&s.count>st.count&&st.intentUntil>now()&&turns.length===st.size+2&&
          !q.attachments?.length&&!a.attachments?.length&&q.text.length<=2000&&a.text.length<=30000&&
          !/^RIAN-/i.test(q.text.trim())&&await fingerprint([target,turns.slice(0,-2)])===st.base;
        if(eligible){
          out.push({op:'input',grant,provider,url,question:q.text,answer:a.text,
            qhash:await fingerprint([target,turns.slice(0,-1)]),ahash,attachments:false});
        }else{
          st.base=ahash;st.size=turns.length;st.count=s.count;
        }
      }
      const marker=q.text.split(' ',1)[0];
      if(/^RIAN-[a-f0-9-]{36}-[1-4]$/.test(marker)&&a.text.trim()===marker+'-OK')markers[i]=marker;
      ready.push(provider);
    }
    report={grant,ready,markers};
    if(ready.length===3&&out.length){
      // Recheck enrollment and grant immediately before publishing, including
      // readiness of the two destinations. Replays have stable event hashes.
      const check=await api({op:'watch',...report});
      if(!check.enabled||check.grant!==grant||check.targets?.some((url,i)=>url!==targets[i])){reset();return null;}
      for(const x of out){
        if(!running()||now()>=plan.expires*1000)break;
        const saved=await api(x);
        if(!saved.id)throw Error('INPUT');
        const st=states.get(x.url);
        st.base=x.ahash;st.size+=2;st.count=hits[providers.indexOf(x.provider)].count;
      }
    }
    return ready.length;
  }
  return {poll,reset};
}
