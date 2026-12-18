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

  const isVisible = el => Boolean(el && el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none');

  // 1. Detect active response generation (streaming) so partial answers are NEVER prematurely collected
  const stopSelectors = {
    'chatgpt-web': 'button[data-testid="stop-button"], button[aria-label*="Stop generating"], button[aria-label*="생성 중지"]',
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
    const nodes = document.querySelectorAll('[data-message-author-role]');
    for (const n of nodes) {
      if (n.closest('nav, aside')) continue;
      const role = n.getAttribute('data-message-author-role') === 'user' ? 'user' : 'assistant';
      const contentNode = n.querySelector('.markdown, .whitespace-pre-wrap') || n;
      const text = toMarkdown(contentNode);
      if (text) turns.push({role, text: text.slice(0, 31500), attachments: extractAttachments(n.closest('article') || n)});
    }
  } else if (provider === 'claude-web') {
    const nodes = document.querySelectorAll('[data-testid="user-message"], .font-claude-response, [data-is-streaming]');
    const seenEl = new Set();
    for (const n of nodes) {
      if (n.closest('nav, aside') || seenEl.has(n)) continue;
      if (n.parentElement && seenEl.has(n.parentElement)) continue;
      seenEl.add(n);
      const isUser = n.matches('[data-testid="user-message"]');
      const text = toMarkdown(n);
      if (text) turns.push({role: isUser ? 'user' : 'assistant', text: text.slice(0, 31500), attachments: extractAttachments(n.parentElement || n)});
    }
  } else if (provider === 'gemini-web') {
    const nodes = document.querySelectorAll('user-query, model-response');
    for (const n of nodes) {
      if (n.closest('nav, aside')) continue;
      const isUser = n.tagName === 'USER-QUERY';
      const contentNode = n.querySelector('.query-text, message-content, .markdown') || n;
      const text = toMarkdown(contentNode);
      if (text) turns.push({role: isUser ? 'user' : 'assistant', text: text.slice(0, 31500), attachments: extractAttachments(n)});
    }
  }

  return {ok: true, provider, title, isGenerating, count: turns.length, turns: turns.slice(-20)};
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
