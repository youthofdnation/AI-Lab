// Optional Playwright test. Every HTTP request is intercepted. No live accounts,
// external AI, agent bridge, or real browser profile. The Chrome API is simulated.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {existsSync,readFileSync} from 'node:fs';
import {fixture,url,chat} from './web-chat-fixture.mjs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {syntheticPasskey} from './test-passkey.mjs';
import * as extension from './web-chat-extension/handoff.js';
const {chromium}=createRequire(import.meta.url)('playwright');
const executablePath=process.env.CHROMIUM_PATH || (existsSync('/usr/bin/chromium')?'/usr/bin/chromium':undefined);
const rich='<rich-textarea><div class="ql-editor" contenteditable="true" role="textbox"><p><br></p></div></rich-textarea>';
const popupHost='https://extension.example.test';
const sourceFile=name=>readFileSync(new URL('./web-chat-extension/'+name,import.meta.url),'utf8');
async function setup(t){
  const browser=await chromium.launch({executablePath,headless:true,args:['--disable-background-networking']});
  t.after(async()=>browser.close());
  const f=await fixture(t);
  const ctx=await browser.newContext({locale:'ko-KR',viewport:{width:1440,height:960},serviceWorkers:'block'});
  const session=new OwnerCenterStore({store:f.store,rpID:new URL(f.origin).hostname})
    .createSession({tenant:'first',owner:'ann',method:'password'});
  await ctx.addCookies([{name:'__Host-rian_owner',value:session.token,url:f.origin,secure:true,httpOnly:true,sameSite:'Strict'}]);
  const errors=[];
  ctx.on('page',p=>{p.setDefaultTimeout(4500);p.on('pageerror',e=>errors.push(e.message));});
  await ctx.route('**/*',async route=>{
    const req=route.request(),u=new URL(req.url());
    if(u.origin===f.origin && u.pathname.startsWith('/v2/rooms')) {
      if(u.pathname.endsWith('/events'))return route.fulfill({status:204,body:''});
      const headers=await req.allHeaders();
      // Simulate the extension's host permission only in this intercepted browser.
      const cross=u.pathname.endsWith('/web-live') ? {'access-control-allow-origin':popupHost,
        'access-control-allow-methods':'POST','access-control-allow-headers':'authorization, content-type'}:{};
      if(req.method()==='OPTIONS')return route.fulfill({status:204,headers:cross,body:''});
      const res=await fetch(f.base+u.pathname+u.search,{method:req.method(),redirect:'error',
        headers:{...(headers.authorization?{authorization:headers.authorization}:{}),cookie:headers.cookie||'',origin:headers.origin||'','content-type':'application/json'},body:req.postData()||undefined});
      return route.fulfill({status:res.status,contentType:res.headers.get('content-type'),
        headers:{...cross,'content-security-policy':res.headers.get('content-security-policy')||''},body:await res.text()});
    }
    if(u.origin===popupHost && /^\/((popup|live)\.(html|css|js)|handoff\.js|live-api\.mjs)$/.test(u.pathname)){
      const path=u.pathname.slice(1);
      const type=path.endsWith('js')?'application/javascript':path.endsWith('.css')?'text/css':'text/html';
      return route.fulfill({contentType:type+'; charset=utf-8',body:sourceFile(path).replace(extension.origin,f.origin)});
    }
    if(extension.site(u.href))return route.fulfill({contentType:'text/html; charset=utf-8',
      body:'<!DOCTYPE html><main><p id="answer">새로운 의견 하나</p>'+rich+'<button id="send">전송</button></main>'});
    return route.abort();
  });
  const p=await ctx.newPage();
  // Local fixture: register a test authenticator and sign actual one-use server challenges.
  const key=syntheticPasskey(f.origin);
  const register=async(suffix,data)=>fetch(f.base+'/v2/permissions/api/register/'+suffix,{
    method:'POST',headers:{cookie:'__Host-rian_owner='+session.token,origin:f.origin,'content-type':'application/json'},
    body:JSON.stringify(data)}).then(res=>res.json());
  const challenge=await register('options',{});
  assert.ok((await register('verify',{challenge_id:challenge.challenge_id,response:key.registration(challenge.optionsJSON.challenge)})).registered);
  let count=0;
  await p.exposeFunction('signTestChallenge',challenge=>key.assertion(challenge,++count));
  await p.addInitScript(()=>{window.SimpleWebAuthnBrowser={browserSupportsWebAuthn:()=>true,
    startAuthentication:({optionsJSON})=>window.signTestChallenge(optionsJSON.challenge)};});
  p.on('dialog',d=>d.accept());
  return {f,ctx,p,errors};
}
async function open(p) {
  await p.click('[data-web-open]');
  await p.click('[data-site="gemini-web"]');
}
async function preview(p,f){
  f.post('지난 회의에서 확인한 항목입니다.');
  f.post('정식 출시 전에 무엇부터 검증해야 할까요?');
  f.post('여러 사용자가 동시에 요청할 때도 같은 작업이 한 번만 실행되는지 확인해 봅시다.');
  await p.goto(f.origin+'/v2/rooms');
  await open(p);
  await p.fill('#web-url',url);
  await p.fill('#web-start','2');
  await p.click('[data-web="bind"]');
  await p.click('[data-web="preview"]');
  await p.waitForSelector('#web-transcript');
  const text=await p.inputValue('#web-transcript');
  assert.match(text,/#2–#3/);
  assert.doesNotMatch(text,/지난 회의/);
  return text;
}
test('Desktop and mobile owner panel, file contents, stale range and cursor after reload',async t=>{
  const {f,p,errors}=await setup(t);
  const text=await preview(p,f);
  assert.ok(await p.isDisabled('[data-web="confirm"]'));
  if(process.env.RIAN_DEMO_PNG)await p.screenshot({path:process.env.RIAN_DEMO_PNG});
  await p.click('.web-range summary');
  await p.fill('#web-end','2');
  await p.click('[data-web="limit"]');
  await p.waitForFunction(()=>document.querySelector('#web-transcript')?.dataset.through==='2');
  assert.doesNotMatch(await p.inputValue('#web-transcript'),/여러 사용자/);
  await p.click('[data-web="back"]');
  await p.click('[data-web="preview"]');
  await p.waitForSelector('#web-transcript');
  const [download]=await Promise.all([p.waitForEvent('download'),p.click('[data-web="download"]')]);
  assert.equal(readFileSync(await download.path(),'utf8'),text);
  assert.equal(f.list().links[0].after,1);
  await p.setViewportSize({width:390,height:844});
  assert.ok(await p.locator('dialog[open]').evaluate(el=>el.scrollWidth<=el.clientWidth && el.getBoundingClientRect().right<=innerWidth));
  f.post('미리보기 뒤에 들어온 새 기록');
  await p.check('#web-visible');
  await p.click('[data-web="confirm"]');
  await p.waitForFunction(()=>document.querySelector('#web-pending')?.textContent==='1');
  await p.reload();
  await open(p);
  await p.click('[data-web="preview"]');
  assert.match(await p.inputValue('#web-transcript'),/#4–#4/);
  assert.equal(f.list().links[0].after,3);
  await p.click('dialog .ghost');
  await p.click('[data-web-open]');
  await p.click('[data-site="claude-web"]');
  assert.equal(await p.inputValue('#web-url'),'');
  assert.deepEqual(errors,[]);
});

test('Toolbar flow with simulated Chrome API, exact tab, draft only, selected text and human confirmation',{timeout:20000},async t=>{
  const {f,ctx,p,errors}=await setup(t);
  const transcript=await preview(p,f);
  const popup=await ctx.newPage();
  const wake=Promise.withResolvers();
  const tabs={1:p};
  const memory={};
  let active=1;
  await popup.exposeFunction('testChrome',async(op,a,b,c)=>{
    if(op==='query')return [{id:active,url:tabs[active].url()}];
    if(op==='create'){
      assert.equal(a.url,url);assert.equal(a.active,false);
      const web=await ctx.newPage();
      tabs[2]=web;
      await web.goto(url);
      return {id:2};
    }
    if(op==='update'){active=a;wake.resolve(a);return {};}
    if(op==='get')return a==null?memory:{[a]:memory[a]};
    if(op==='set')return Object.assign(memory,a);
    if(op==='remove'){for(const k of [a].flat())delete memory[k];return true;}
    if(op==='execute'){
      const page=tabs[a];
      // Execute the exact production function in a clean page, under the simulated tab grant.
      const result=await page.evaluate('('+extension[b].toString()+')(...'+JSON.stringify(c)+')');
      return [{result}];
    }
    throw Error('unexpected operation');
  });
  await popup.addInitScript(()=>{
    const call=op=>(...args)=>window.testChrome(op,...args);
    Object.assign(window.chrome ||= {},{tabs:{query:call('query'),create:call('create'),update:call('update')},
      storage:{session:{get:call('get'),set:call('set'),remove:call('remove')}},
      scripting:{executeScript:({target,func,args})=>window.testChrome('execute',target.tabId,func.name,args)}});
  });
  const launch=()=>popup.goto(popupHost+'/popup.html');
  await launch();
  await popup.getByText('지정한 웹 대화 열기').click();
  assert.equal(await wake.promise,2);
  assert.equal(active,2);
  assert.ok(!JSON.stringify(memory).includes('출시') && !JSON.stringify(memory).includes(url));
  const web=tabs[2];
  await web.evaluate(()=>{window.sent=0;document.querySelector('#send').onclick=()=>window.sent++;});
  await web.evaluate(()=>history.replaceState({},'','/app/differentchat'));
  await launch();
  await popup.getByText('협업방에서 시작하세요').waitFor();
  assert.equal(await popup.locator('button').count(),0);
  await web.evaluate(href=>history.replaceState({},'',href),url);
  await launch();
  await popup.getByText('빈 입력창에 초안 넣기').click();
  await popup.getByText('초안을 넣었습니다.',{exact:false}).waitFor();
  assert.equal(await web.locator('.ql-editor > p').evaluateAll(nodes=>nodes.map(n=>n.textContent).join('\n')),transcript);
  assert.equal(await web.evaluate(()=>window.sent),0);
  assert.equal(f.list().links[0].after,1);
  await web.evaluate(()=>window.getSelection().selectAllChildren(document.querySelector('#answer')));
  await popup.getByText('선택한 답변을 협업방 초안으로').click();
  await p.waitForFunction(()=>document.querySelector('#web-reply')?.value==='새로운 의견 하나');
  assert.equal(f.list().head,3);
  await p.fill('#web-reply','A'.repeat(32001));
  await p.click('[data-web="reply"]');
  await p.getByText('답변이 32,000자를 넘었습니다.',{exact:false}).waitFor();
  assert.equal(f.list().head,3);
  await p.fill('#web-reply','새로운 의견 하나');
  await p.click('[data-web="reply"]');
  await p.getByText('작업방 #4에 기록했습니다.').waitFor();
  assert.equal(f.list().head,4);
  assert.equal(f.rooms.getRoom(f.actor,f.room).tasks.length,0);
  assert.deepEqual(errors,[]);
});

test('Empty compose only for Gemini, ChatGPT and Claude. No cross-chat writes, ambiguity or overwrite',async t=>{
  const {p}=await setup(t);
  for(const [target,html] of [[url,rich],[chat,'<textarea id="prompt-textarea"></textarea>'],
    ['https://claude.ai/chat/123456789abc','<div role="textbox" class="ProseMirror" contenteditable="true"><p><br></p></div>']]){
    await p.goto(target);
    const put=(href=target)=>p.evaluate('('+extension.putDraft.toString()+')(...'+JSON.stringify([href,extension.site(target),'first\n\n한글 💬'])+')');
    await p.setContent(html+html);assert.equal(await put(),'unknown');
    await p.setContent(html);assert.equal(await put(target+'x'),'wrong');
    assert.equal(await put(),'draft');
    assert.equal(await put(),'busy');
  }
});

test('Closed, revoked or modified previews cannot populate the extension',async t=>{
  const {f,p}=await setup(t);
  const text=await preview(p,f);
  const get=()=>p.evaluate('('+extension.commander.toString()+')('+JSON.stringify(f.origin)+',"draft")');
  assert.equal((await get()).text,text);
  await p.evaluate(()=>{document.querySelector('#web-transcript').value='tampered';});
  assert.equal(await get(),null);
  await p.evaluate(s=>{document.querySelector('#web-transcript').value=s;},text);
  const l=f.list().links[0];
  f.act('unlink',{link_id:l.link_id,after:l.after});
  assert.equal(await get(),null);
  await p.click('dialog .ghost');
  assert.equal(await get(),null);
});

test('The owner can release just one item to the approved OAuth client, revoke it, then unlink',async t=>{
  const {p,f,errors}=await setup(t);
  const {auth}=f.issue('web-a');
  f.post('소유자가 선택한 항목 <b>내용</b>');
  f.post('보류한 별도 항목');
  await p.goto(f.origin+'/v2/rooms');
  await p.click('[data-web-open]');
  await p.fill('#web-url',chat);
  await p.fill('#web-start','1');
  await p.click('[data-web="bind"]');
  await p.click('[data-web="preview"]');
  await p.click('.web-range summary');
  await p.fill('#web-end','1');
  await p.click('[data-web="limit"]');
  await p.waitForFunction(()=>document.querySelector('#web-transcript')?.dataset.through==='1');
  await p.getByText('웹 커넥터로 가져오기').click();
  await p.click('[data-web="release"]');
  await p.waitForSelector('#web-instruction');
  const l=f.list().links[0];
  const instruction=await p.inputValue('#web-instruction');
  assert.ok(!instruction.includes(chat) && instruction.includes(l.release.release_id));
  const payload={room_id:f.room,release_id:l.release.release_id};
  const result=await f.rpc(auth,'rian_v2_web_chat_read',payload);
  assert.match(result.text,/<b>내용<\/b>/);
  assert.doesNotMatch(result.text,/보류한/);
  assert.equal(f.list().links[0].after,0);
  await p.click('[data-web="withdraw"]');
  await p.waitForSelector('#web-instruction',{state:'detached'});
  assert.equal(await f.rpc(auth,'rian_v2_web_chat_read',payload),'WEB_RELEASE_NOT_FOUND');
  await p.click('[data-web="unlink"]');
  await p.waitForSelector('#web-url');
  assert.equal(f.list().links.length,0);
  assert.equal(f.list().head,2);
  assert.deepEqual(errors,[]);
});

test('Pair a simulated Chrome panel, exchange both ways, replay once and erase on SPA navigation',async t=>{
  const {f,p,ctx,errors}=await setup(t);
  await preview(p,f);
  await p.click('[data-web="back"]');
  await p.click('.web-live summary');
  await p.click('[data-web="pair-panel"]');
  await p.waitForSelector('#live-code');
  const code=await p.inputValue('#live-code');
  assert.match(code,/^rp1_/);
  const panel=await ctx.newPage();
  await panel.addInitScript(url=>{
    const tab={url,id:17,active:true};
    window.chrome ||= {};
    window.chrome.tabs={query:async()=>[tab],get:async()=>tab,
      onActivated:{addListener:fn=>window.active=fn},onUpdated:{addListener:fn=>window.changed=fn}};
    window.chrome.sidePanel={setOptions:async o=>window.options=o,open:async o=>window.opened=o};
    window.chrome.storage={session:{get:async k=>k?{[k]:JSON.parse(sessionStorage.getItem(k)||'null')}:{},
      set:async o=>Object.entries(o).forEach(([k,v])=>sessionStorage.setItem(k,JSON.stringify(v))),
      remove:async k=>sessionStorage.removeItem(k)}};
    window.chrome.storage.local=window.chrome.storage.session;
  },url);
  await panel.goto(popupHost+'/popup.html');
  await panel.click('button');
  assert.equal(await panel.evaluate(()=>window.opened.tabId),17);
  const path=await panel.evaluate(()=>window.options.path);
  assert.ok(!path.includes(url));
  await panel.goto(popupHost+'/'+path);
  await panel.fill('#code',code);
  await panel.click('#pair button');
  await panel.waitForSelector('#body');
  await p.fill('#live-note','첫 글 <b>테스트</b>');
  await p.click('[data-web="live-note"]');
  await panel.waitForSelector('#feed article');
  assert.equal(await panel.locator('#feed b').count(),0);
  assert.match(await panel.innerText('#feed'),/첫 글/);
  await panel.fill('#body','정상 수신 확인');
  await panel.click('#send');
  await panel.waitForSelector('#feed article.own');
  assert.equal(f.list().head,5);
  await panel.reload();
  await panel.waitForSelector('#feed article.own');
  assert.equal(await panel.locator('#feed article').count(),2);
  assert.ok(!await panel.evaluate(()=>JSON.stringify(sessionStorage).includes('정상 수신')));
  await panel.evaluate(()=>window.changed(17,{url:'https://gemini.google.com/app/otherproject'}));
  assert.equal(await panel.innerText('#feed'),'');
  assert.ok(await panel.isHidden('#write'));
  assert.deepEqual(errors,[]);
});

test('Phone-sized Korean speech draft needs confirmation and exact PC selection before dispatch',async t=>{
  const {f,p,errors}=await setup(t);
  f.rooms.registerBridgeHeartbeat(f.actor,{workerId:'bridge-phone',hostname:'phone-target',
    workspaceHints:['test-folder'],providers:{codex:{installed:true,authOk:true,executable_verified:true}}});
  await p.setViewportSize({width:390,height:844});
  await p.addInitScript(()=>{
    window.SpeechRecognition=class {
      start(){this.onresult({results:[[{transcript:'설치 버전을 확인해 줘'}]]});this.onend();}
      abort(){}
    };
  });
  await p.goto(f.origin+'/v2/rooms#mobile');
  await p.selectOption('#phone-worker','bridge-phone');
  await p.selectOption('#phone-folder','test-folder');
  await p.selectOption('#phone-provider','codex');
  await p.click('#phone-mic');
  assert.equal(await p.inputValue('#phone-text'),'설치 버전을 확인해 줘');
  assert.equal(f.rooms.listRooms(f.actor).length,1);
  assert.ok(await p.locator('#phone-form').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  await p.click('#phone-submit');
  await p.waitForFunction(()=>document.querySelector('#phone-status').textContent.includes('작업 접수'));
  const mobile=f.rooms.listRooms(f.actor).find(x=>x.mobile_worker);
  assert.equal(mobile.mobile_worker,'bridge-phone');
  await p.waitForSelector('[data-open-room="'+mobile.room_id+'"][aria-current="true"]');
  assert.equal(f.rooms.getRoom(f.actor,mobile.room_id).tasks[0].prompt,'설치 버전을 확인해 줘');
  assert.deepEqual(errors,[]);
});

test('Review screen previews one local thread, sends only on approval, and opens a separate room',async t=>{
  const {f,p,errors}=await setup(t);
  const providers=Object.fromEntries(['claude-code','antigravity','codex'].map(n=>[n,{authOk:true,installed:true,executable_verified:true}]));
  f.rooms.registerBridgeHeartbeat(f.actor,{workerId:'bridge-team',hostname:'target',workspaceHints:['test-folder'],providers});
  await p.setViewportSize({width:390,height:844});
  await p.goto(f.origin+'/v2/rooms#review');
  await p.selectOption('#phone-folder','test-folder');
  await p.click('#review-import summary');
  await p.setInputFiles('#review-file',{name:'conversations.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify([
    {title:'unrelated',chat_messages:[{sender:'human',text:'must-not-share'}]},
    {title:'approved',mapping:{a:{message:{author:{role:'user'},content:{parts:['draft']}}},
      b:{parent:'a',message:{author:{role:'assistant'},content:{parts:['second']}}},
      c:{parent:'a',message:{author:{role:'assistant'},content:{parts:['other-branch']}}}},current_node:'b'}]))});
  await p.selectOption('#review-choice','1');
  assert.match(await p.innerText('#review-preview'),/second/);
  await p.fill('#phone-text','검토해 줘');
  await p.click('#review-add');
  assert.equal(f.rooms.listRooms(f.actor).length,1);
  assert.ok(await p.locator('#phone-form').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  await p.click('#phone-submit');
  await p.waitForSelector('.review-next');
  const r=f.rooms.listRooms(f.actor).find(x=>x.review_team);
  assert.ok(r);const full=f.rooms.getRoom(f.actor,r.room_id);
  assert.equal(full.tasks.length,5);
  for(const task of full.tasks){assert.match(task.prompt,/second/);assert.doesNotMatch(task.prompt,/must-not-share|other-branch/);}
  assert.deepEqual(errors,[]);
});

test('Web Hub queues an insertable directive in the selected panel. Opt-in excludes history, preserves repeated turns, blocks oversized input and survives reload', {timeout:24000}, async t=>{
  const {f,p,ctx,errors}=await setup(t);
  const link=f.act('bind',{url,start_after:0}).links[0];
  const {code}=f.act('live_start',{link_id:link.link_id,mode:'panel',scope:'shared',confirm:true});
  const panel=await ctx.newPage();
  panel.on('dialog',d=>d.accept());
  await panel.addInitScript(url=>{
    const tab={url,id:17,active:true};
    window.chrome ||= {};
    window.chrome.tabs={get:async()=>tab,onActivated:{addListener(){}},onUpdated:{addListener(){}}};
    window.chrome.storage={local:{
      get:async k=>({[k]:JSON.parse(localStorage.getItem(k)||'null')}),
      set:async obj=>Object.entries(obj).forEach(([k,v])=>localStorage.setItem(k,JSON.stringify(v))),
      remove:async k=>localStorage.removeItem(k)
    }};
    const timeout=window.setTimeout.bind(window);
    window.setTimeout=(fn,n,...a)=>timeout(fn,n===1800?100:n,...a);
    window.turns=JSON.parse(localStorage.getItem('fixture-history')||'null')||[{role:'user',text:'HISTORY-DO-NOT-SHARE'},{role:'assistant',text:'OLD-ANSWER'}];
    window.chrome.scripting={executeScript:async({func,args})=>{
      if(func.name==='putDraft'){window.draft=args[2];return [{result:'draft'}];}
      if(func.name!=='extractConversationMessages')throw Error('unknown');
      return [{result:{ok:true,turns:structuredClone(window.turns),isGenerating:false,title:'Synthetic'}}];
    }};
  },url);
  await panel.goto(popupHost+'/live.html?tab=17&target='+await extension.fingerprint([url]));
  await panel.fill('#code',code);
  await panel.click('#pair button');
  await panel.waitForSelector('#body');
  assert.equal(await panel.isChecked('#autosync'),false);
  await p.goto(f.origin+'/v2/rooms');
  await p.click('button[data-view="hub"]');
  await p.selectOption('#hub-exec-path','web_live');
  await p.selectOption('#hub-panel-room',f.room);
  await p.selectOption('#hub-focus-ai','antigravity');
  await p.fill('#hub-draft','HUB-MARKER');
  await p.click('[data-hub-mode="single"]');
  await panel.waitForSelector('#feed .insert-btn');
  assert.match(await p.innerText('#hub-output'),/패널/);
  assert.equal(f.list().head,1);
  await panel.click('#feed .insert-btn');
  assert.match(await panel.evaluate(()=>window.draft),/HUB-MARKER/);
  assert.equal((await panel.evaluate(()=>window.draft)).match(/RIAN /g).length,1);
  await panel.check('#autosync');
  await panel.waitForFunction(()=>document.querySelector('#result').textContent.includes('기존 글'));
  await panel.evaluate(()=>window.turns.push({role:'user',text:window.draft},
    {role:'assistant',text:'반복'},{role:'assistant',text:'반복'}));
  await panel.waitForFunction(()=>document.querySelectorAll('#feed article.own').length===2);
  assert.equal(f.list().head,3);
  assert.doesNotMatch(await panel.innerText('#feed'),/HISTORY|OLD-ANSWER/);
  await panel.evaluate(()=>localStorage.setItem('fixture-history',JSON.stringify(window.turns)));
  await panel.reload();
  await panel.waitForFunction(()=>document.querySelectorAll('#feed article').length===3);
  assert.equal(await panel.isChecked('#autosync'),true);
  // Add two peer responses to the same room via paired synthetic streams.
  for(const [provider,target,body] of [['chatgpt-web',chat,'Opinion-A'],['claude-web','https://claude.ai/chat/123456789abc','Opinion-B']]){
    const peer=f.act('bind',{provider,url:target,start_after:0}).links.find(x=>x.provider===provider);
    const {code}=f.act('live_start',{provider,link_id:peer.link_id,mode:'panel',scope:'shared',confirm:true});
    const {pair,exchange}=await import('./web-chat-extension/live-api.mjs');
    const conn=await pair(code,'panel',await extension.fingerprint([target]),f.base);
    await exchange(conn,'publish',{event_id:'peer-message-'+provider,role:'assistant',body,auto:true},f.base);
  }
  await panel.waitForFunction(()=>document.querySelectorAll('.item-bar input').length===2);
  for(const box of await panel.locator('.item-bar input').all())await box.check();
  await panel.selectOption('#relay-mode','synthesize');
  await panel.click('#combine');
  await panel.waitForFunction(()=>window.draft?.includes('Opinion-B'));
  assert.match(await panel.evaluate(()=>window.draft),/최종 통합[\s\S]*Opinion-A[\s\S]*Opinion-B/);
  await panel.evaluate(()=>window.turns.push({role:'assistant',text:'가'.repeat(64001)}));
  await panel.waitForFunction(()=>document.querySelector('#result').textContent.includes('64,000'));
  assert.equal(await panel.isChecked('#autosync'),false);
  assert.equal(f.list().head,5);
  assert.deepEqual(errors,[]);
});

test('Three website fixtures extract more than 20 turns without dropping a long final answer',async t=>{
  const {p,errors}=await setup(t);
  for(const [target,element] of [[chat,'div data-message-author-role="assistant"'],
    ['https://claude.ai/chat/123456789abc','div class="font-claude-response"'],[url,'model-response']]){
    await p.goto(target);
    const turn=x=>'<'+element+'>'+x+'</'+element.split(' ')[0]+'>';
    const last='가'.repeat(36000)+'END';
    await p.setContent('<aside>'+turn('NOT-A-TURN')+'</aside><main>'+Array.from({length:27},(_,n)=>turn(n)).join('')+turn(last)+'</main>');
    const result=await p.evaluate('('+extension.extractConversationMessages.toString()+')(...'+JSON.stringify([target,extension.site(target)])+')');
    assert.equal(result.turns.length,28);
    assert.equal(result.turns.at(-1).text,last);
  }
  assert.deepEqual(errors,[]);
});
