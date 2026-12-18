// Only public, explicitly allowed origins. This edition targets the staging UI.
export const origin='https://rian-memory-lab-staging.up.railway.app';
const routes=[
  ['gemini-web',/^https:\/\/gemini\.google\.com\/(?:u\/\d+\/)?app\/[a-zA-Z0-9_-]{8,100}$/],
  ['chatgpt-web',/^https:\/\/chatgpt\.com\/(?:g\/g-[a-zA-Z0-9_-]+\/)?c\/[a-zA-Z0-9_-]{8,100}$/],
  ['claude-web',/^https:\/\/claude\.ai\/chat\/[a-zA-Z0-9_-]{8,100}$/]
];
// Do not hash or store a display parameter as a conversation identity.
// Reject extra parameters, fragments, credentials and non-canonical paths.
export function canonical(url) {
  if(typeof url!=='string'||url.length>=320||/[\s\\#]/.test(url))return '';
  const [path,...q]=url.split('?');
  const base=path.replace(/\/$/,'');
  const service=routes.find(([,pattern])=>pattern.test(base))?.[0];
  if(!service || q.length>1)return '';
  if(!q.length)return base;
  if(service==='gemini-web' && /^hl=[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8}){0,2}$/.test(q[0]))return base;
  if(service==='claude-web' && /^artifact=[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(q[0]))return base;
  return '';
}
export function site(url) {
  const id=canonical(url);
  return routes.find(([,pattern])=>pattern.test(id))?.[0];
}
export async function fingerprint(values) {
  const data=new TextEncoder().encode(JSON.stringify(values));
  const bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',data));
  return Array.from(bytes,n=>n.toString(16).padStart(2,'0')).join('');
}

// Functions below run in the top frame, isolated from the page's JavaScript.
// No session cookies, browser history, pages in the background or service APIs are scraped.
export async function commander(expectedOrigin,mode,expectedLink='',selected='') {
  if(location.origin!==expectedOrigin || location.pathname!=='/v2/rooms' || self!==top)return null;
  const panel=document.querySelector('dialog.web-chat-dialog[open]');
  if(!panel)return null;
  const {room,project,link}=panel.dataset;
  const target=panel.querySelector('.web-step a')?.href;
  const provider=panel.querySelector('[data-site][aria-pressed=true]')?.dataset.site;
  const isCurrent=()=>panel.isConnected && panel.open && panel.dataset.link===link &&
    panel.dataset.room===room && panel.querySelector('.web-step a')?.href===target;
  if(!link || (expectedLink && link!==expectedLink) || !provider || !target ||
     !/^[a-f0-9-]{36}$/.test(room))return null;
  const base='/v2/rooms/api/rooms/'+room+'/web-chats';
  const opts={credentials:'same-origin',redirect:'error',cache:'no-store'};
  const res=await fetch(base+'?project_id='+encodeURIComponent(project),opts);
  if(!res.ok)return null;
  const state=await res.json();
  const saved=state.links.find(l=>l.link_id===link && l.provider===provider);
  if(!isCurrent() || state.room_id!==room || state.project_id!==project || saved?.url!==target)return null;
  if(mode==='return'){
    const field=panel.querySelector('#web-reply');
    if(!field || field.value || !selected.trim() || selected.length>32000)return null;
    field.closest('details').open=true;
    field.value=selected;
    field.dispatchEvent(new Event('input',{bubbles:true}));
    field.focus();
    return true;
  }
  const info={link,provider,target,name:panel.querySelector('h2 + small').textContent};
  if(mode==='binding')return info;
  const view=panel.querySelector('#web-transcript[readonly]');
  if(!view || Number(view.dataset.from)!==saved.after+1)return null;
  const response=await fetch(base,{...opts,method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({project_id:project,action:'preview',provider,link_id:link,
      after:saved.after,through:Number(view.dataset.through)})});
  if(!response.ok)return null;
  const batch=await response.json();
  if(!isCurrent() || !view.isConnected || batch.digest!==view.dataset.digest ||
     batch.text.replace(/\r\n?/g,'\n')!==view.value)return null;
  return {...info,digest:batch.digest,from:batch.from,through:batch.through,
    ...(mode==='draft'?{text:batch.text}:{})};
}

export function readSelection(target) {
  if(location.href!==target || self!==top)return '';
  const picked=window.getSelection();
  if(!picked || picked.isCollapsed || picked.rangeCount!==1)return '';
  const root=picked.getRangeAt(0).commonAncestorContainer;
  if(root===document.body||root===document.documentElement||root===document)return '';
  const text=picked.toString().trim();
  return text.length<=32000 ? text : '';
}

export function putDraft(target,provider,text) {
  if(location.href!==target || self!==top || !text)return 'wrong';
  const selectors={
    'gemini-web':'rich-textarea .ql-editor[contenteditable=true],rich-textarea [contenteditable=true][role=textbox]',
    'chatgpt-web':'#prompt-textarea[contenteditable=true],textarea#prompt-textarea',
    'claude-web':'div.ProseMirror[contenteditable=true][role=textbox],div.ProseMirror[contenteditable=true][data-placeholder]'
  };
  const nodes=Array.from(document.querySelectorAll(selectors[provider])).filter(el=>
    el.getClientRects().length && getComputedStyle(el).visibility==='visible' && !el.closest('[inert],[aria-hidden=true]'));
  if(nodes.length!==1)return 'unknown';
  const field=nodes[0], plain=field instanceof HTMLTextAreaElement;
  // Chromium renders paragraph margins as extra blank lines in innerText.
  // Compare paragraph content line by line, preserving actual empty paragraphs.
  const value=()=>{
    if(plain)return field.value;
    const blocks=Array.from(field.childNodes);
    if(blocks.length && blocks.every(n=>n.nodeName==='P' && !n.querySelector('br:not(:only-child)')))
      return blocks.map(p=>p.textContent).join('\n');
    return field.innerText;
  };
  const clean=s=>s.replace(/\r\n?/g,'\n');
  const empty=()=>plain?!field.value:!field.textContent && !field.querySelector('img,video,svg,a,button,[contenteditable=false]');
  if(field.disabled || field.readOnly || field.getAttribute('aria-disabled')==='true' || !empty())return 'busy';
  if(plain && field.maxLength>=0 && text.length>field.maxLength)return 'large';
  field.focus();
  if(location.href!==target || !field.isConnected || document.activeElement!==field || !empty())return 'busy';
  if(plain) {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(field,text);
    field.dispatchEvent(new InputEvent('input',{inputType:'insertText',data:text,bubbles:true}));
  }else{
    const range=document.createRange();
    range.selectNodeContents(field);
    range.collapse(true);
    const sel=window.getSelection();
    sel.removeAllRanges();sel.addRange(range);
    document.execCommand('insertText',false,text);
  }
  if(location.href!==target || !field.isConnected || clean(value())!==clean(text))return 'verify';
  return 'draft';
}
