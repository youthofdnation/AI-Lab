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

export async function putDraft(target,provider,text,selected=false) {
  const hosts={'chatgpt-web':'chatgpt.com','claude-web':'claude.ai','gemini-web':'gemini.google.com'};
  const same=()=>location.href===target && self===top && location.protocol==='https:' &&
    location.hostname===hosts[provider] && !document.hidden;
  if(!same() || typeof text!=='string' || !text.trim())return 'wrong';
  const editable='textarea,[contenteditable="true"],[contenteditable="plaintext-only"],[contenteditable=""]';
  const skip='nav,aside,[role="dialog"],[role="search"],[role="navigation"],[role="complementary"],[role="searchbox"],[role="menu"],[hidden],[inert],[aria-hidden="true"],[data-testid*="sidebar" i],[data-testid*="artifact" i],[data-testid*="summary" i],[data-testid^="conversation-turn-"],[data-message-author-role],[data-turn],article,pre,code';
  const visible=el=>el && el.matches(editable) && !el.closest(skip) &&
    !el.parentElement?.closest('[contenteditable=true],[contenteditable="plaintext-only"]') &&
    el.getClientRects().length && el.getBoundingClientRect().width>0 && el.getBoundingClientRect().height>0 &&
    getComputedStyle(el).visibility==='visible' && getComputedStyle(el).opacity!=='0' &&
    !/search|검색/i.test([el.id,el.name,el.getAttribute('aria-label'),el.getAttribute('placeholder'),el.getAttribute('data-placeholder')].join(' '));
  const candidates=Array.from(document.querySelectorAll(editable)).filter(visible);
  const inComposer=el=>el.closest('#composer-root,#composer-background,[data-testid="composer"],[data-testid="composer-input"],[data-testid="composer-root"],[data-testid="prompt-textarea"],[data-type="unified-composer"],[data-testid="chat-input"]');
  const matching=candidates.filter(el=>{
    if(provider==='gemini-web')return el.closest('rich-textarea') && el.matches('.ql-editor,[role="textbox"]');
    if(provider==='claude-web')return el.matches('div.ProseMirror[role="textbox"],div.ProseMirror[data-placeholder]');
    const hint=[el.getAttribute('placeholder'),el.getAttribute('aria-label'),el.getAttribute('data-placeholder'),
      el.querySelector('[data-placeholder]')?.getAttribute('data-placeholder')].join(' ');
    return el.id==='prompt-textarea' || inComposer(el) || /ChatGPT로 Work 시작|Message ChatGPT|Ask anything|무엇이든 물어보세요|ChatGPT에 메시지/i.test(hint) ||
      (el.matches('textarea,.ProseMirror,[role="textbox"],[data-lexical-editor]') &&
       el.closest('form')?.querySelector('[data-testid="send-button"],[data-testid="composer-speech-button"],[data-testid="composer-plus-btn"],[data-testid="composer-submit-button"]'));
  });
  // A second explicit action may use the exact empty editor selected by the user.
  // Never guess on the basis of the first or last textbox in a page.
  let field;
  if(selected && provider==='chatgpt-web'){
    field=document.activeElement;
    if(!candidates.includes(field) || (matching.length && !matching.includes(field)))return 'select';
  }else{
    if(matching.length!==1)return 'unknown';
    field=matching[0];
  }
  const plain=field instanceof HTMLTextAreaElement;
  const blocked=()=>!field.isConnected || !visible(field) || field.matches(':disabled,[readonly]') ||
    field.closest('[aria-disabled=true],[aria-readonly=true]') || (!plain && !field.isContentEditable);
  const empty=()=>plain?!field.value:!field.textContent &&
    !field.querySelector('img,video,svg,a,button,[contenteditable=false],input,textarea');
  const norm=s=>s.replace(/\r\n?/g,'\n');
  if(blocked() || !empty())return 'busy';
  if(plain && field.maxLength>=0 && text.length>field.maxLength)return 'large';
  field.focus();
  if(!same() || blocked() || document.activeElement!==field || !empty())return 'busy';
  if(plain){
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
  // Let the editor reconcile (including controlled textareas). Never retry on
  // partial insertion and never submit or synthesize an Enter key.
  await new Promise(resolve=>setTimeout(resolve,100));
  if(!same() || blocked())return 'verify';
  if(empty())return 'empty';
  const values=[plain?field.value:field.innerText];
  if(!plain){
    const blocks=Array.from(field.childNodes);
    // Chromium can start with a bare text node and use <div><br></div>
    // for each empty line. innerText counts these as two line breaks.
    if(blocks.length && blocks.every((n,i)=>(i===0 && n.nodeType===3) ||
       (['P','DIV'].includes(n.nodeName) && !n.querySelector('div,p') &&
        (!n.querySelector('br') || (n.childNodes.length===1 && n.firstChild.nodeName==='BR')))))
      values.push(blocks.map(p=>p.textContent).join('\n'));
  }
  return values.some(v=>norm(v)===norm(text))?'draft':'verify';
}

/**
 * Extracts completed conversation messages strictly from the active, approved chat container
 * (never whole-page menus, sidebars, other project titles, or account headers).
 * Preserves Markdown tables, fenced code blocks, headings, lists, and long answers,
 * distinguishes user vs assistant turns, detects live generation completion, and reports
 * attachment/artifact presence metadata only.
 */
export function extractConversationMessages(expectedCanonical, provider) {
  if (self !== top) return {ok: false, reason: 'not_top_frame'};
  const cleanUrl = location.href.split('?')[0].split('#')[0].replace(/\/$/, '');
  if (cleanUrl !== expectedCanonical) return {ok: false, reason: 'url_mismatch'};

  const isVisible = el => Boolean(el && !el.closest('[hidden],[inert],[aria-hidden="true"]') &&
    el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none');

  // 1. Detect active response generation (streaming) so partial answers are NEVER prematurely collected
  const stopSelectors = {
    'chatgpt-web': 'button[data-testid="stop-button"], button[aria-label*="Stop generating"], button[aria-label*="생성 중지"],button[aria-label*="응답 중지"],button[aria-label="Stop streaming" i]',
    'claude-web': '[data-is-streaming="true"], button[aria-label*="Stop Response"], button[aria-label*="응답 중지"]',
    'gemini-web': 'button[aria-label*="Stop response"], button[aria-label*="응답 중지"], .response-container-footer mat-progress-bar',
  };
  const isGenerating = Array.from(document.querySelectorAll(stopSelectors[provider] || '')).some(isVisible);

  // 2. Clean conversation title (strip provider suffix, max 140 chars)
  const rawTitle = String(document.title || '').replace(/\s*[-|·]\s*(ChatGPT|Claude|Google Gemini|Gemini)\s*$/i, '').trim();
  const title = rawTitle && !/^(ChatGPT|Claude|Gemini)$/i.test(rawTitle) ? rawTitle.slice(0, 140) : '';

  // 3. DOM-to-Markdown converter preserving tables, code blocks, lists, headings & long text
  const toMarkdown = root => {
    if (!root) return '';
    const render = node => {
      if (!node) return '';
      if (node.nodeType === 3) return node.nodeValue || '';
      if (node.nodeType !== 1) return '';
      const tag = node.tagName;
      if (['SCRIPT', 'STYLE', 'NOSCRIPT', 'SVG', 'NAV', 'HEADER', 'FOOTER'].includes(tag)) return '';
      if (tag === 'BUTTON' && !node.closest('table')) return '';
      if (tag === 'BR') return '\n';
      if (tag === 'HR') return '\n---\n';
      if (tag === 'PRE') {
        const codeEl = node.querySelector('code');
        const langMatch = /language-([a-zA-Z0-9_+-]+)/.exec(codeEl?.className || '');
        const lang = langMatch ? langMatch[1] : '';
        const codeText = (codeEl ? codeEl.textContent : node.textContent) || '';
        return '\n```' + lang + '\n' + codeText.replace(/\n+$/, '') + '\n```\n';
      }
      if (tag === 'CODE') {
        const t = node.textContent || '';
        return t.includes('\n') ? '\n```\n' + t + '\n```\n' : '`' + t.replace(/`/g, '\\`') + '`';
      }
      if (tag === 'TABLE') {
        const rows = Array.from(node.querySelectorAll('tr')).map(tr =>
          Array.from(tr.children).map(cell => (cell.innerText || cell.textContent || '').replace(/\s+/g, ' ').replace(/\|/g, '\\|').trim())
        ).filter(r => r.length > 0);
        if (!rows.length) return '';
        const head = rows[0];
        const lines = [
          '| ' + head.join(' | ') + ' |',
          '| ' + head.map(() => '---').join(' | ') + ' |',
          ...rows.slice(1).map(r => '| ' + head.map((_, idx) => r[idx] || '').join(' | ') + ' |'),
        ];
        return '\n' + lines.join('\n') + '\n';
      }
      const inner = Array.from(node.childNodes).map(render).join('');
      if (/^H[1-6]$/.test(tag)) return '\n' + '#'.repeat(Number(tag[1])) + ' ' + inner.trim() + '\n';
      if (tag === 'P') return '\n' + inner.trim() + '\n';
      if (tag === 'LI') {
        const parent = node.parentElement;
        const prefix = parent && parent.tagName === 'OL'
          ? (Array.from(parent.children).indexOf(node) + 1) + '. '
          : '- ';
        return '\n' + prefix + inner.trim();
      }
      if (tag === 'UL' || tag === 'OL') return '\n' + inner.trim() + '\n';
      if (tag === 'STRONG' || tag === 'B') return inner.trim() ? '**' + inner.trim() + '**' : '';
      if (tag === 'BLOCKQUOTE') return '\n' + inner.trim().split('\n').map(l => '> ' + l).join('\n') + '\n';
      return inner;
    };
    return render(root).replace(/\n{3,}/g, '\n\n').trim();
  };

  // 4. Locate strict conversation turn nodes per provider (excludes nav/sidebar/account DOM)
  const extractAttachments = turnEl => {
    const found = [];
    const seenNames = new Set();
    const sel = '[data-testid*="attachment"],[data-testid*="file"],[data-testid*="artifact"],[class*="artifact"],a[download]';
    for (const a of turnEl.querySelectorAll(sel)) {
      const label = (a.getAttribute('aria-label') || a.getAttribute('title') || a.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 60);
      if (label && !seenNames.has(label)) {
        seenNames.add(label);
        found.push({name: label, kind: /artifact/i.test(a.className + (a.getAttribute('data-testid') || '')) ? 'artifact' : 'attachment'});
      }
    }
    return found.slice(0, 8);
  };

  const turns = [];
  if (provider === 'chatgpt-web') {
    // Some layouts identify the turn on its section instead of the author on its body.
    // Never fall back to scanning a whole article, the page text or the composer.
    const excluded='nav,aside,header,footer,form,[role="navigation"],[role="complementary"],[role="dialog"],[contenteditable="true"],[hidden],[inert],[aria-hidden="true"]';
    const author='[data-message-author-role]';
    const wrapper='[data-turn="user"],[data-turn="assistant"],[data-testid^="conversation-turn-"],[data-turn-id]';
    const nodes=document.querySelectorAll(author+','+wrapper);
    const emitted=new Set();
    let wrappers=0, authors=0;
    for(const n of nodes){
      if(n.closest(excluded))continue;
      const primary=n.hasAttribute('data-message-author-role');
      let role=n.getAttribute('data-message-author-role');
      if(primary) authors++;
      else {
        wrappers++;
        if(n.closest(author)||n.querySelector(author)||n.querySelector(wrapper))continue;
        role=n.getAttribute('data-turn');
        if(!role){
          const speaker=n.querySelector(':scope > h5.sr-only,:scope > h6.sr-only,:scope > [data-testid="turn-author"]')?.textContent.trim().replace(/[:：]$/,'').trim();
          if(/^(나의 말|You said)$/i.test(speaker))role='user';
          if(/^(ChatGPT의 말|ChatGPT said)$/i.test(speaker))role='assistant';
        }
      }
      if(!['user','assistant'].includes(role))continue;
      const selector=role==='user'?'.whitespace-pre-wrap,[data-testid="user-message"],.user-message-bubble-color':'.markdown,[data-testid="assistant-message"]';
      const candidates=Array.from(n.querySelectorAll(selector)).filter(e=>!e.closest(excluded) && !e.closest('button,pre,code'));
      const outer=candidates.filter(e=>!candidates.some(other=>other!==e && other.contains(e)));
      if(!primary && outer.length!==1)continue;
      const body=outer[0] || n;
      if(emitted.has(body))continue;
      const text=toMarkdown(body);
      if(!text)continue;
      emitted.add(body);
      turns.push({role,text,attachments:extractAttachments(n.closest('article') || n)});
    }
    if(!turns.length){
      // Work layout: no author/turn attributes. Require a visible question plus an
      // answer in the same conversation branch. Do not serialize their common parent.
      const q='div.text-size-chat.whitespace-pre-wrap';
      const rich='[data-markdown-text-style="assistant-message"]';
      const prose='.markdown-prose-text';
      const ignore=excluded+',button,[role="button"],[role="menu"],[role="listbox"],[role="toolbar"],[role="textbox"],[role="tooltip"],[data-testid*="sidebar"],[data-testid*="composer"],[data-testid*="summary"],[data-testid*="artifact"],[data-testid*="suggestion"],[data-message-author-role="tool"]';
      const usable=n=>!n.closest(ignore) && !n.closest('pre,code') && isVisible(n);
      const questions=[...document.querySelectorAll(q)].filter(n=>usable(n) && !n.closest(prose) && !n.parentElement?.closest(q));
      const roots=new Set([...document.querySelectorAll(rich)].filter(n=>usable(n) &&
        !n.closest(q) && !n.querySelector(q) && !n.querySelector('textarea,[contenteditable="true"]')));
      const answers=[...document.querySelectorAll(rich+','+prose)].filter(n=>{
        if(!usable(n) || n.closest(q) || n.parentElement?.closest(prose))return false;
        if(!n.matches(prose) && !roots.has(n))return false;
        for(let parent=n.parentElement;parent;parent=parent.parentElement)if(roots.has(parent))return false;
        return true;
      });
      const stats={authors,wrappers,questions:questions.length,answers:answers.length};
      const reject=reason=>({ok:true,provider,title,isGenerating,count:0,turns:[],...stats,reason});
      if(!questions.length || !answers.length)return reject('work_missing');
      const order=(a,b)=>!!(a.compareDocumentPosition(b)&Node.DOCUMENT_POSITION_FOLLOWING);
      const branch=(a,b)=>{
        let n=b;
        while(n.parentElement && !n.parentElement.contains(a))n=n.parentElement;
        return n;
      };
      const cleanMessage=n=>{
        const copy=n.cloneNode(true);
        for(const child of copy.querySelectorAll(ignore+',textarea,input,select,script,style,svg,.sr-only'))child.remove();
        return toMarkdown(copy);
      };
      let scope=null;
      const pairs=[];
      for(const [i,question] of questions.entries()){
        const after=questions[i+1];
        const group=answers.filter(a=>order(question,a) && (!after || order(a,after)));
        if(!group.length){
          if(after)return reject('work_gap');
          // A typed or newly submitted question is not a completed exchange.
          return {...reject('work_wait'),isGenerating:true};
        }
        if(question.closest('main,[role="main"]')!==group[0].closest('main,[role="main"]'))return reject('work_scope');
        const branchQ=branch(group[0],question);
        const branchA=branch(question,group[0]);
        const common=branchA.parentElement;
        if(!common || common===document.body || common===document.documentElement ||
          branchQ===branchA || !branchQ.contains(question) || branchA.contains(question))return reject('work_scope');
        if(scope && scope!==common && !scope.contains(common) && !common.contains(scope)){
          const list=branch(scope,common).parentElement;
          if(!list || list===document.body || list===document.documentElement)return reject('work_scope');
          if(scope.closest('main,[role="main"]')!==common.closest('main,[role="main"]'))return reject('work_scope');
        }
        if(!scope)scope=common;
        const same=group.filter(el=>branchA.contains(el));
        // Some Work builds mark the whole Markdown answer. Other builds mark
        // individual paragraphs. Keep only marked blocks in that answer branch.
        const markdownRoot=group[0].closest('.markdown,.markdown-prose,[data-markdown-text-style="assistant-message"]');
        const body=markdownRoot && branchA.contains(markdownRoot) && !markdownRoot.querySelector(q)
          ? [markdownRoot] : same;
        const questionText=cleanMessage(question);
        const answerText=body.map(cleanMessage).filter(Boolean).join('\n\n');
        if(!questionText || !answerText)return reject('work_empty');
        if(branchA.matches('.result-streaming,[data-streaming="true"],[data-is-streaming="true"]') || branchA.querySelector('[data-is-streaming="true"],.result-streaming,[data-streaming="true"]')){
          return {...reject('work_stream'),isGenerating:true};
        }
        pairs.push({role:'user',text:questionText,attachments:extractAttachments(question)},
          {role:'assistant',text:answerText,attachments:body.flatMap(extractAttachments).slice(0,8)});
      }
      return {ok:true,provider,title,isGenerating,count:pairs.length,turns:pairs,layout:'work',...stats};
    }
  } else if (provider === 'claude-web') {
    // A streaming container can wrap the response, accessible heading, time and
    // actions. A toolbar rerender must not change the hash of a completed turn.
    const user='[data-testid="user-message"]';
    const shell='[data-is-streaming]';
    const response='.font-claude-response,[data-testid="assistant-message"]';
    const ignore='nav,aside,form,header,footer,[contenteditable=true],[role="navigation"],[role="dialog"],[role="tooltip"],[role="toolbar"],[role="menu"],[data-testid*="sidebar"],[data-testid*="thinking"],[data-testid*="timestamp"],.sr-only,.visually-hidden,[hidden],[inert],[aria-hidden="true"]';
    const chromeUI=ignore+',button,[role="button"],[role="status"],[aria-live="polite"].sr-only,time,[data-testid="message-actions"],[data-testid="message-timestamp"],[data-testid="copy-turn-action-button"],[data-state="closed"][aria-haspopup]';
    const inScope=n=>!n.closest(ignore) && !n.closest('pre,code');
    const content=n=>{
      const copy=n.cloneNode(true);
      // Keep intentionally repeated text, legitimate times, headings and code.
      for(const e of copy.querySelectorAll(chromeUI))if(!e.closest('pre,code'))e.remove();
      // Only strip a structural label from the wrapper. A heading inside a
      // response is part of the author's content, even when it starts identically.
      if(n.matches(shell) && !n.matches(response+','+user))for(const e of copy.querySelectorAll('h3,h4,h5,h6,span,div')){
        if(e.closest('pre,code,.standard-markdown,.markdown') || e.children.length)continue;
        const s=e.textContent.trim();
        if(e.matches('h3,h4,h5,h6') && /^(?:Claude (?:응답|response|said)|사용자 질문|You said)\s*[:：]/i.test(s)){
          const rest=e.nextElementSibling?.textContent.trim()||'';
          const label=s.replace(/^[^:：]*[:：]\s*/,'').trim();
          if(rest && (!label || rest.startsWith(label)))e.remove();
        } else if(e.matches('span,div') && !e.closest('p,table,li,blockquote') &&
          /^(?:지금(?:오전|오후)\s*\d{1,2}:\d{2}){1,2}$/.test(s) && e.parentElement?.querySelector('p,.font-claude-response,[data-testid="message-actions"]'))e.remove();
      }
      return toMarkdown(copy);
    };
    for(const n of document.querySelectorAll(user+','+shell+','+response)){
      if(!inScope(n) || n.parentElement?.closest(user+','+shell+','+response))continue;
      const isUser=n.matches(user);
      // Refuse a container with conflicting authors. Never read its whole text.
      if(!isUser && n.querySelector(user))return {ok:false,reason:'claude_scope'};
      const blocks=!isUser && n.matches(shell)
        ? Array.from(n.querySelectorAll(response)).filter(b=>inScope(b) && !n.contains(b.parentElement?.closest(response))) : [];
      const bodies=blocks.length?blocks:[n];
      const text=bodies.map(content).filter(Boolean).join('\n\n');
      if(text)turns.push({role:isUser?'user':'assistant',text,attachments:extractAttachments(n)});
    }
  } else if (provider === 'gemini-web') {
    const nodes = document.querySelectorAll('user-query, model-response');
    for (const n of nodes) {
      if (n.closest('nav, aside')) continue;
      const isUser = n.tagName === 'USER-QUERY';
      const contentNode = n.querySelector('.query-text, message-content, .markdown') || n;
      const text = toMarkdown(contentNode);
      if (text) turns.push({role: isUser ? 'user' : 'assistant', text, attachments: extractAttachments(n)});
    }
  }

  return {ok: true, provider, title, isGenerating, count: turns.length, turns};
}

/**
 * Formats a cross-AI relay prompt for one-click insertion into the active conversation composer.
 */
export function buildWebRelayDraft({mode = 'independent_3', sourceText = '', sourceLabel = '다른 AI'}) {
  const clean = String(sourceText || '').trim();
  if (!clean) return '';
  if (mode === 'raw') return clean;
  const guides = {
    independent_3: `[RIAN 교차검토 · 독립 분석 요청]\n아래 ${sourceLabel}의 내용을 검토하고 누락된 위험, 사실 오류, 논리적 허점과 개선 대안을 한국어로 정리해 주세요.`,
    cross_review: `[RIAN 교차검토 · 상호 반박 요청]\n아래 ${sourceLabel}의 의견 중 타당한 부분(수용)과 틀리거나 근거가 부족한 부분(반박)을 구분해 근거와 수정안을 제시해 주세요.`,
    synthesize: `[RIAN 교차검토 · 최종 통합 요청]\n아래 ${sourceLabel}의 검토 결과를 반영해 (1) 최종안 본문, (2) 합의 사항, (3) 남은 이견 및 확인 필요 사항으로 정리해 주세요.`,
  };
  return (guides[mode] || guides.independent_3) + '\n\n---\n' + clean;
}
