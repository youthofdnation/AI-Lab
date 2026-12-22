import {site,canonical,extractConversationMessages,putDraft,fingerprint} from './handoff.js';
const requireOK=(ok,why)=>{if(!ok)throw Error(why);};
const delay=ms=>new Promise(done=>setTimeout(done,ms));

// Injected only into the top frame of the exact approved conversation.
export function sendGate(url,provider,text,send){
  if(self!==top||location.href!==url||document.hidden)return false;
  const shown=x=>x.getClientRects().length&&!x.closest('[hidden],[inert],[aria-hidden=true]')&&
    getComputedStyle(x).visibility==='visible'&&getComputedStyle(x).opacity!=='0';
  if([...document.querySelectorAll('[role=dialog],dialog[open],iframe[src*="captcha"],[data-is-streaming=true],button[data-testid="stop-button"],button[aria-label*="중지"],button[aria-label*="Stop"]')].some(shown))return false;
  const el=document.activeElement;
  if(!el||!shown(el)||el.closest('aside,nav,header,[role=dialog]')||(!el.isContentEditable&&!el.matches('textarea')))return false;
  let form=el.closest('form,#composer-root,[data-testid="composer"],[data-testid="chat-input"],.input-area-container,fieldset');
  // Work may render a standalone composer. Match only the named editor inside
  // the known composer container, never a nearby or page-wide send button.
  if(!form&&provider==='chatgpt-web'&&el.id==='prompt-textarea'){
    form=el.closest('#composer-background,[data-testid="composer-root"],[data-type="unified-composer"]');
    if(!form||form.closest('article,[role="search"],[data-message-author-role],[data-turn]')||
       [...form.querySelectorAll('textarea,[contenteditable=true],[contenteditable="plaintext-only"]')].filter(shown).length!==1)return false;
  }
  if(!form||Array.from(form.querySelectorAll('input[type=file]')).some(x=>x.files?.length)||
     form.querySelector('[data-testid*="attachment-preview"],[data-testid*="file-pill"],[data-testid="file-thumbnail"],.attachment-preview,[data-file-id],.uploaded-file')||
     el.querySelector('img,video,[contenteditable=false]'))return false;
  const values=el.matches('textarea')?[el.value]:[el.innerText];
  if(el.isContentEditable&&Array.from(el.children).every(x=>x.matches('div,p')&&!x.querySelector('div,p'))){
    values.push(Array.from(el.childNodes).map(x=>x.textContent).join('\n'));
  }
  if(!values.some(x=>x.replace(/\r\n?/g,'\n')===text))return false;
  const selectors={
    'chatgpt-web':'button[data-testid="send-button"],button[data-testid="composer-submit-button"],button[aria-label="Send prompt"],button[aria-label="프롬프트 보내기"]',
    'claude-web':'button[aria-label="Send message"],button[aria-label="메시지 보내기"],button[data-testid="send-button"]',
    'gemini-web':'button.send-button,button[aria-label="Send message"],button[aria-label="메시지 보내기"],button[aria-label="보내기"]'
  };
  const buttons=[...form.querySelectorAll(selectors[provider])].filter(b=>shown(b)&&
    !b.matches(':disabled,[aria-disabled=true]')&&!b.closest('nav,aside,[role=dialog]')&&
    !/voice|음성|중지|stop|cancel|취소/i.test(b.getAttribute('aria-label')||''));
  if(buttons.length!==1)return false;
  if(send)buttons[0].click();
  return true;
}

// A reload must not discard a new draft or an unsent attachment.
export function safeToReload(href){
  if(self!==top||document.hidden||location.href!==href)return false;
  const visible=n=>n.getClientRects().length&&!n.closest('aside,nav,[hidden],[inert],[aria-hidden=true]');
  if([...document.querySelectorAll('[role=dialog],dialog[open],iframe[src*="captcha"],[data-testid*="file-pill"],[data-testid*="attachment-preview"],.attachment-preview')].some(visible))return false;
  if([...document.querySelectorAll('input[type=file]')].some(x=>x.files?.length))return false;
  return ![...document.querySelectorAll('textarea,[contenteditable=true],[contenteditable=plaintext-only]')].some(x=>visible(x)&&
    ((x.value||x.textContent).trim()||x.querySelector('img,video,[contenteditable=false]')));
}

export async function cycle({api,io,running=()=>true,sleep=delay,now=Date.now}){
  let plan;
  try{
    for(let n=0;n<4;n++){
      plan=await api({op:'hello'});
      if(plan.idle)return 'idle';
      const {id,step,url,provider,text,marker,deadline,state}=plan;
      requireOK(state!=='uncertain','UNCERTAIN');
      requireOK(['ready','verify'].includes(state)&&canonical(url)===url&&site(url)===provider&&
        provider===['chatgpt-web','claude-web','gemini-web','chatgpt-web'][step]&&
        marker==='RIAN-'+id+'-'+(step+1)&&text.startsWith(marker+' '),'CHANGED');
      const guard=()=>requireOK(running()&&now()<deadline*1000,'STOP');
      guard();
      const send=(op,more={})=>api({op,id,step,url,...more});
      if(io.requireTargets){
        requireOK(plan.targets?.length===3&&plan.targets.every((u,i)=>u===canonical(u)&&
          site(u)===['chatgpt-web','claude-web','gemini-web'][i]),'TAB');
        await io.requireTargets(plan.targets);
      }
      const tab=await io.open(url);
      const inject=(func,...args)=>io.inject(tab,func,args);
      const snapshot=()=>inject(extractConversationMessages,url,provider);
      const read=async(checking,prior=null)=>{
        let prev='',count=0;
        for(let i=0;i<125;i++){
          guard();
          const s=await snapshot();
          if(!s?.ok||s.isGenerating||!s.turns?.length){prev='';count=0;await sleep(950);continue;}
          const list=s.turns;
          if(prior){
            if(list.length<=prior.length+1){await sleep(950);continue;}
            requireOK(list.length===prior.length+2&&JSON.stringify(list.slice(0,-2))===JSON.stringify(prior),'CHANGED');
          }
          if(checking){
            const [q,a]=list.slice(-2);
            if(!q||q.text!==text||q.role!=='user'||a.role!=='assistant'||!a.text.trim()){
              if(i<8){await sleep(950);continue;}
              throw Error('RESULT');
            }
            requireOK(!q.attachments.length&&!a.attachments.length,'RESULT');
          }
          const next=await fingerprint(list);
          count=next===prev?count+1:1;prev=next;
          if(count>=(checking?3:2))return list;
          await sleep(950);
        }
        throw Error('TIMEOUT');
      };
      if(state==='ready'){
        const before=await read(false);
        requireOK(before.at(-1).role==='assistant'&&!before.some(t=>t.text.includes(marker)),'CHANGED');
        guard();
        requireOK(await inject(putDraft,tab.href,provider,text)==='draft','COMPOSER');
        // Some editors enable Send after rendering. Never insert twice or
        // repeat a claim. Each read still requires the exact approved draft.
        let ready=false;
        for(let probe=0;probe<5;probe++){
          await sleep(300);
          guard();
          if(await inject(sendGate,tab.href,provider,text,false)){ready=true;break;}
        }
        requireOK(ready,'COMPOSER');
        const last=await snapshot();
        requireOK(last?.ok&&!last.isGenerating&&JSON.stringify(last.turns)===JSON.stringify(before),'CHANGED');
        guard();
        const claimed=await send('claim',{text});
        guard();
        requireOK(claimed.state==='sending','STOP');
        requireOK(await inject(sendGate,tab.href,provider,text,true),'UNCERTAIN');
        const after=await read(true,before);
        const target=await fingerprint([url]);
        guard();
        const result=await send('capture',{question:text,answer:after.at(-1).text.trim(),
          qhash:await fingerprint([target,after.slice(0,-1)]),ahash:await fingerprint([target,after])});
        requireOK(result.state==='verify','RESULT');
      }
      guard();
      requireOK(await inject(safeToReload,tab.href),'CHANGED');
      guard();
      await io.reload(tab);
      const again=await read(true);
      guard();
      const stored=await send('verified',{question:again.at(-2).text,answer:again.at(-1).text.trim()});
      if(stored.state==='complete')return 'complete';
      requireOK(stored.state==='ready','CHECK');
    }
    throw Error('CHECK');
  }catch(e){
    if(plan?.id)await api({op:'fail',id:plan.id,step:plan.step,reason:e.message}).catch(()=>{});
    throw e;
  }
}

export function chromeIO(tabs,scripting){
  const waitReady=async(tab,previous)=>{
    for(let i=0;i<90;i++){
      const current=await tabs.get(tab.id);
      requireOK(current.active&&!current.incognito&&canonical(current.url)===tab.url&&
        (!current.pendingUrl||canonical(current.pendingUrl)===tab.url),'TAB');
      if(current.status==='complete'&&!current.pendingUrl){
        const [info]=await scripting.executeScript({target:{tabId:tab.id},func:()=>({href:location.href,visible:!document.hidden})});
        if(info.documentId&&previous!==info.documentId&&info.result.visible&&info.result.href===current.url){
          tab.href=current.url;tab.document=info.documentId;return tab;
        }
      }
      await delay(350);
    }
    throw Error('TAB');
  };
  return {
    async requireTargets(urls){
      for(const url of urls){
        const tabsForChat=(await tabs.query({url:new URL(url).origin+'/*'})).filter(x=>!x.incognito&&canonical(x.url)===url);
        requireOK(tabsForChat.length===1&&!tabsForChat[0].pendingUrl,'TAB');
      }
    },
    async open(url){
      const candidates=(await tabs.query({url:new URL(url).origin+'/*'})).filter(x=>!x.incognito&&canonical(x.url)===url);
      requireOK(candidates.length===1&&!candidates[0].pendingUrl,'TAB');
      const id=candidates[0].id;
      await tabs.update(id,{active:true});
      return waitReady({id,url});
    },
    async inject(tab,func,args){
      const current=await tabs.get(tab.id);
      requireOK(current.active&&!current.pendingUrl&&!current.incognito&&current.url===tab.href,'TAB');
      const [reply]=await scripting.executeScript({target:{tabId:tab.id,documentIds:[tab.document]},func,args});
      requireOK(reply?.documentId===tab.document,'TAB');
      return reply.result;
    },
    async reload(tab){
      const current=await tabs.get(tab.id);
      requireOK(current.active&&!current.pendingUrl&&!current.incognito&&current.url===tab.href,'TAB');
      await tabs.reload(tab.id);
      return waitReady(tab,tab.document);
    }
  };
}
