import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {callRoomTool} from './agent-rooms-mcp.mjs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {fixture,chat,url as gem} from './web-chat-fixture.mjs';
import {syntheticPasskey} from './test-passkey.mjs';
import {fingerprint} from './web-chat-extension/handoff.js';
import {cycle,chromeIO} from './web-chat-extension/cycle.js';
import {createRequire} from 'node:module';
const claude='https://claude.ai/chat/aaaaaaaa-bbbb-4444-aaaa-cccccccccccc';
const sha=x=>createHash('sha256').update(x).digest('hex');
const token=()=>randomBytes(40).toString('base64url');
async function setup(t){
  const f=await fixture(t),dev=token(),other=token();
  await f.stop();
  f.config.devices.push({id:'B',tenantId:'first'});
  f.config.principals.push(...[dev,other].map((x,i)=>({id:'bridge-'+i,kind:'agent',tenantId:'first',
    deviceId:i?'B':'test',tokenSha256:sha(x)})));
  await f.start();
  const auth=new OwnerCenterStore({store:f.store,rpID:new URL(f.origin).hostname});
  const session=auth.createSession({tenant:'first',owner:'ann',method:'password'});
  const cookie='__Host-rian_owner='+session.token;
  const post=async(path,body,cred=null,origin=f.origin)=>{
    const r=await fetch(f.base+'/v2/'+path,{method:'POST',headers:{'content-type':'application/json',
      ...(cred?{authorization:'Bearer '+cred}:{cookie,origin})},body:JSON.stringify(body)});
    return {status:r.status,...await r.json()};
  };
  const owner=(verb,x={},...rest)=>post('rooms/api/chrome/'+verb,x,...rest);
  const profile=randomUUID(),host='FIXTURE-PC';
  const device=(x,cred=dev)=>post('rooms/api/bridge/chrome',{profile,host,...x},cred);
  f.act('bind',{url:chat,provider:'chatgpt-web',start_after:0});
  f.act('bind',{url:claude,provider:'claude-web',start_after:0});
  f.act('bind',{url:gem,provider:'gemini-web',start_after:0});
  const key=syntheticPasskey(f.origin);
  const r=await post('permissions/api/register/options',{});
  assert.equal((await post('permissions/api/register/verify',{challenge_id:r.challenge_id,response:key.registration(r.optionsJSON.challenge)})).registered,true);
  assert.equal((await device({op:'hello'})).idle,true);
  const listing=await owner('list');
  const targetHash=await fingerprint(listing.choices[0].targets);
  const cmd={id:randomUUID(),device:'test',profile,host,room:f.room,project:'project-a',targetHash,prompt:''};
  let counter=0;
  async function sign(p=cmd){
    const o=await owner('options',p);
    assert.ok(o.optionsJSON,o.error);
    return {...p,challenge_id:o.challenge_id,response:key.assertion(o.optionsJSON.challenge,++counter)};
  }
  async function approve(p=cmd){
    const r=await owner('approve',await sign(p));
    assert.equal(r.id,p.id,r.error);
  }
  return {f,auth,key,session,device,owner,cmd,sign,approve,dev,other};
}
test('V2 device and fresh passkey bind every field; an old session, another project, device and replay fail',async t=>{
  const {f,device,owner,cmd,sign,other}=await setup(t);
  assert.equal((await owner('list',{},f.own)).status,403);
  assert.equal((await owner('list',{},null,'https://elsewhere.invalid')).status,403);
  assert.equal((await device({op:'hello'},f.own)).status,403);
  assert.equal((await owner('options',{...cmd,project:'project-b'})).status,403);
  assert.equal((await owner('approve',cmd)).status,403);
  const tamper=await sign();
  assert.equal((await owner('approve',{...tamper,prompt:'different'})).status,403);
  assert.equal((await owner('approve',tamper)).status,403);
  const ok=await sign();
  assert.equal((await owner('approve',ok)).id,cmd.id);
  assert.equal((await owner('approve',ok)).status,403);
  assert.equal((await device({op:'hello'},other)).idle,true);
  assert.equal((await device({op:'hello',profile:randomUUID()})).idle,true);
  assert.equal((await device({op:'hello'})).id,cmd.id);
});
test('Only one claim across simultaneous calls and durable restart, revocation prevents further work',async t=>{
  const {f,device,owner,approve,cmd}=await setup(t);
  await approve();
  const job=await device({op:'hello'});
  assert.equal((await device({...job,op:'claim',url:claude})).status,403);
  const two=await Promise.all([0,1].map(()=>device({...job,op:'claim'})));
  assert.deepEqual(two.map(r=>r.status).sort(),[200,403]);
  await f.stop();await f.start();
  assert.equal((await device({op:'hello'})).state,'uncertain');
  assert.equal((await device({...job,op:'claim'})).status,403);
  assert.ok((await owner('stop',cmd)).stopped);
  assert.equal((await device({op:'hello'})).idle,true);
});
for(const why of ['deadline','credential','logout','pause','unlink']){
  test('V2 invalidation before send: '+why,async t=>{
    const {f,auth,key,session,approve,device}=await setup(t);
    await approve();
    const job=await device({op:'hello'});
    if(why==='deadline')f.advance(601);
    if(why==='credential')auth.revokeCredential({tenant:'first',owner:'ann',id:key.id});
    if(why==='logout')auth.logout(session);
    if(why==='pause')f.act('sync_toggle',{link_id:f.list().links.find(x=>x.provider==='gemini-web').link_id,paused:true});
    if(why==='unlink')f.act('unlink',{after:0,link_id:f.list().links.find(x=>x.provider==='gemini-web').link_id});
    assert.equal((await device({...job,op:'claim'})).status,403);
  });
}
test('V2 accepts exact room receipts, rejects changed reload and coalesces a panel capture',async t=>{
  const {f,approve,device}=await setup(t);
  await approve();
  const job=await device({op:'hello'});
  await device({...job,op:'claim'});
  const row=f.store.db.prepare("SELECT * FROM agent_web_links WHERE provider='chatgpt-web'").get();
  const qhash=sha('question'),ahash=sha('answer');
  f.links.live.record(f.actor,row,'capture','webturn-'+qhash,'[ChatGPT · 리안 패널 · 사용자 질문]\n'+job.text,'web:chatgpt-web');
  const report={...job,question:job.text,answer:job.marker+'-OK',qhash,ahash};
  assert.equal((await device({...report,op:'capture',answer:'wrong'})).status,403);
  assert.equal((await device({...report,op:'capture'})).state,'verify');
  assert.equal((await device({...report,op:'capture'})).status,403);
  assert.equal(f.list().head,2);
  assert.equal((await device({...report,op:'verified',answer:'changed'})).status,403);
  assert.equal((await device({...report,op:'verified'})).state,'ready');
  assert.equal((await device({op:'hello'})).url,claude);
});


// The browser renderer, draft functions, HTTP APIs, WebAuthn verification and DB are real.
// Network is intercepted. Provider pages and the extension transport are local doubles.
const chromiumPath=process.env.CHROMIUM_PATH;
for(const standalone of [false,true,'sync'])test((standalone==='sync'?'Continuous Chrome':standalone?'Paired Chrome':'Device agent')+' · Three sites, two peer replies into ChatGPT, 8 distinct receipts and 4 persistent reloads',{skip:!chromiumPath},async t=>{
  const {chromium}=createRequire(import.meta.url)('playwright');
  const s=standalone?await pairFixture(t):await setup(t);
  const {f,owner}=s;
  const device=x=>s.device(x,standalone?s.secret:s.dev);
  if(standalone){
    s.pulse();await s.hello();
    const {device:id}=await owner('pair',await s.signPair());
    await s.hello();
    const auto=standalone==='sync';
    const command={...s.cmd,device:id,...(auto?{test:true,panels:false,duration:604800}:{})};
    const o=await owner(auto?'sync-options':'options',command);
    const accepted=await owner(auto?'sync-approve':'approve',{...command,challenge_id:o.challenge_id,response:s.key.assertion(o.optionsJSON.challenge,2)});
    assert.equal(accepted.id,command.id);
  }else await s.approve();
  const browser=await chromium.launch({executablePath:chromiumPath,headless:true,args:['--disable-background-networking']});
  t.after(()=>browser.close());
  const ctx=await browser.newContext({serviceWorkers:'block'});
  const page=await ctx.newPage();
  const sources=[chat,claude,gem];
  const clicks=[],reloads=[];
  const form=[
    '<textarea id="prompt-textarea"></textarea><button type="button" data-testid="send-button">Send</button>',
    '<div class="ProseMirror" role="textbox" contenteditable="true"></div><button type="button" aria-label="Send message">Send</button>',
    '<rich-textarea><div class="ql-editor" contenteditable="true" role="textbox"></div></rich-textarea><button type="button" class="send-button">Send</button>'
  ];
  await page.route('**/*',route=>{
    const i=sources.indexOf(route.request().url());
    if(i<0)return route.abort();
    return route.fulfill({contentType:'text/html',body:'<main></main><aside>OUTSIDE</aside><form>'+form[i]+'</form>'});
  });
  const init=async i=>page.evaluate(i=>{
    const el=document.querySelector('textarea,[contenteditable=true]');
    function append(role,text){
      const tag=i===2?(role==='user'?'user-query':'model-response'):'div';
      const n=document.createElement(tag);
      if(i===0)n.dataset.messageAuthorRole=role;
      if(i===1)n.dataset.testid=role==='user'?'user-message':'assistant-message';
      n.textContent=text;document.querySelector('main').append(n);
    }
    const history=JSON.parse(localStorage.getItem('history')||'null')||[['user','EXCLUDED'],['assistant','OLD']];
    history.forEach(x=>append(...x));
    document.querySelector('button').onclick=()=>{
      const q=el.value||el.innerText;
      const a=q.split(' ')[0]+'-OK';
      if(el.matches('textarea'))el.value='';else el.textContent='';
      history.push(['user',q],['assistant',a]);append('user',q);append('assistant',a);
      localStorage.setItem('history',JSON.stringify(history));
    };
  },i);
  const io={
    async open(url){await page.goto(url);await init(sources.indexOf(url));return {href:url};},
    async inject(tab,fn,args){
      // Simulate a delayed Send button once for each continuous cycle step.
      if(standalone==='sync'&&fn.name==='sendGate'&&!args[3]&&!tab.delayed){
        tab.delayed=true;
        await page.locator('button').evaluate(b=>{b.disabled=true;});
        const blocked=await page.evaluate('('+String(fn)+')(...'+JSON.stringify(args)+')');
        assert.equal(blocked,false);
        await page.locator('button').evaluate(b=>{b.disabled=false;});
        return blocked;
      }
      const result=await page.evaluate('('+String(fn)+')(...'+JSON.stringify(args)+')');
      if(fn.name==='sendGate'&&args[3]&&result)clicks.push(args[2]);
      return result;
    },
    async reload(tab){await page.reload();await init(sources.indexOf(tab.href));reloads.push(tab.href);}
  };
  const api=async x=>{
    const y=await device(x);
    assert.equal(y.status,200,y.error);
    return y;
  };
  assert.equal(await cycle({io,api,sleep:()=>Promise.resolve()}),'complete');
  assert.deepEqual(reloads,[chat,claude,gem,chat]);
  assert.equal(clicks.length,4);
  assert.ok(clicks[3].includes(clicks[1].split(' ')[0]+'-OK')&&clicks[3].includes(clicks[2].split(' ')[0]+'-OK'));
  assert.equal(f.list().head,8);
  const [job]=(await owner('list')).jobs.filter(j=>j.state==='complete');
  if(standalone==='sync'){
    assert.equal(await cycle({io,api,sleep:()=>Promise.resolve()}),'complete');
    assert.deepEqual(reloads,[...sources,chat,...sources,chat]);
    assert.equal(new Set(clicks).size,8);
    assert.ok(clicks[7].includes(clicks[5].split(' ')[0]+'-OK')&&!clicks[7].includes(clicks[1].split(' ')[0]));
    assert.equal(f.list().head,16);
    assert.equal((await owner('list')).syncs[0].completed,2);
  }
  assert.equal(job.state,'complete');
  const query=project=>callRoomTool({rooms:f.rooms,actor:f.actor,scopedProjectId:project,name:'rian_v2_room_status',args:{room_id:f.room}});
  const report=(await query('project-a')).chrome_cycle;
  assert.equal(report.execution_path,'web_live');
  assert.equal(report.verified_steps,4);
  assert.doesNotMatch(JSON.stringify(report),/https|profile|answer_id/);
  await assert.rejects(query('project-b'),/ROOM_NOT_FOUND/);
  assert.deepEqual(job.receipts.map(r=>[r.question,r.answer,r.verified]),[[1,2,true],[3,4,true],[5,6,true],[7,8,true]]);
  assert.equal(await cycle({io,api}),'idle');
  assert.equal(clicks.length,standalone==='sync'?8:4);
  assert.ok(f.rooms.getRoom(f.actor,f.room).messages.every(x=>!/EXCLUDED|OUTSIDE|OLD/.test(x.body)));
});
test('Chrome rejects duplicate tabs, stale documents, and unapproved page changes',async()=>{
  const tab={active:true,incognito:false,url:chat,id:1,status:'complete'};
  const io=chromeIO({query:async()=>[tab,tab],get:async()=>tab},{});
  await assert.rejects(io.open(chat),/TAB/);
  await assert.rejects(io.inject({id:1,href:claude},()=>{},[]),/TAB/);
  const other=chromeIO({get:async()=>tab},{executeScript:async()=>[{documentId:'other'}]});
  await assert.rejects(other.inject({id:1,href:chat,document:'abc'},()=>{},[]),/TAB/);
});

for(const withPanels of [false,true,'direct'])
test('V2 permission center on a phone viewport selects only exact targets and requires a gesture for '+(withPanels==='direct'?'direct input':withPanels?'three panels':'room only'),{skip:!chromiumPath,timeout:30000},async t=>{
  const {chromium}=createRequire(import.meta.url)('playwright');
  const {f,key,session,device,code,pulse,hello,cmd,secret}=await pairFixture(t);
  pulse();await hello();
  const browser=await chromium.launch({executablePath:chromiumPath,headless:true,args:['--disable-background-networking']});
  t.after(()=>browser.close());
  const page=await browser.newPage({serviceWorkers:'block',viewport:{width:390,height:850}});
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.setDefaultTimeout(8000);
  let signCount=0,forceLogin=false,hideChrome=false;
  await page.exposeFunction('testSign',challenge=>key.assertion(challenge,++signCount));
  await page.route('**/*',async route=>{
    const req=route.request(),url=new URL(req.url());
    if(url.origin!==f.origin)return route.abort();
    if(url.pathname.endsWith('/events'))return route.fulfill({status:204});
    if(url.pathname==='/v2/permissions/vendor.js')return route.fulfill({contentType:'text/javascript',
      body:'window.SimpleWebAuthnBrowser={browserSupportsWebAuthn:()=>true,startAuthentication:({optionsJSON})=>window.testSign(optionsJSON.challenge)};'});
    const omit=forceLogin&&url.pathname==='/v2/permissions';
    if(omit)forceLogin=false;
    const res=await fetch(f.base+url.pathname+url.search,{method:req.method(),redirect:'manual',
      headers:{cookie:omit?'':'__Host-rian_owner='+session.token,origin:f.origin,'content-type':'application/json'},body:req.postData()||undefined});
    if(hideChrome&&url.pathname.endsWith('/chrome/list')){
      const body=await res.json();
      return route.fulfill({json:{...body,profiles:[]}});
    }
    return route.fulfill({status:res.status,contentType:res.headers.get('content-type'),
      headers:{'content-security-policy':res.headers.get('content-security-policy')||''},body:await res.text()});
  });
  await page.goto(f.origin+'/v2/permissions');
  try{
    await page.click('#chrome-control details summary');
    await page.fill('#chrome-control details input',code.toUpperCase());
    await page.click('#chrome-find');
    await page.click('#chrome-pair');
    await page.waitForFunction(()=>document.querySelector('#chrome-control details [role=status]').textContent.includes('등록 완료'));
    assert.equal((await hello()).idle,true);
    await page.selectOption('#chrome-device',{index:1});
    await page.selectOption('#chrome-room',f.room);
    assert.ok((await page.innerText('#chrome-targets')).includes(chat));
    assert.ok((await page.innerText('#chrome-targets')).includes(claude));
    assert.ok((await page.innerText('#chrome-targets')).includes(gem));
    await page.click('#chrome-approve');
    await page.waitForSelector('#chrome-jobs button');
    assert.equal((await device({op:'hello'})).state,'ready');
    await page.click('#chrome-jobs button');
    await page.waitForFunction(()=>!document.querySelector('#chrome-jobs button'));
    assert.ok((await device({op:'hello'})).idle);
    assert.deepEqual(errors,[]);
    assert.ok(await page.locator('#chrome-control').evaluate(el=>el.scrollWidth<=el.clientWidth));
    // Only an unambiguous enrolled Chrome may be selected. No login,
    // forwarding or passkey prompt is triggered by opening a link.
    await page.reload();
    await page.waitForSelector('#sync-approve:enabled');
    assert.match(await page.inputValue('#chrome-device'),/^chrome:/);
    assert.equal(await page.inputValue('#chrome-room'),f.room);
    assert.equal(await page.isVisible('#sync-panel-label'),false);
    assert.equal(await page.isVisible('#sync-approve-all'),false);
    assert.match(await page.innerText('#sync-summary'),/입력 패널 없음/);
    assert.match(await page.innerText('#sync-health'),/온라인.*승인 필요/);
    assert.equal(await page.getAttribute('#sync-setup','href'),'/v2/rooms#room='+f.room+'&panels=1');
    hideChrome=true;
    await page.click('#chrome-read');
    await page.waitForFunction(()=>document.querySelector('#sync-health').textContent.includes('오프라인'));
    assert.ok(await page.isDisabled('#sync-approve'));
    hideChrome=false;
    await page.click('#chrome-read');
    await page.waitForSelector('#sync-approve:enabled');
    assert.ok((await page.inputValue('#chrome-device')).includes(cmd.profile));
    // Cross-site navigation can omit the login cookie on the initial HTML load.
    // The session confirmation must not discard a mismatched target or trigger a grant.
    const mismatch='#sync-settings?room='+randomUUID()+'&profile='+cmd.profile.slice(0,8);
    forceLogin=true;
    await page.goto('about:blank');
    await page.goto(f.origin+'/v2/permissions'+mismatch);
    await page.waitForSelector('#chrome-device option:nth-child(2)',{state:'attached'});
    assert.equal(new URL(page.url()).hash,mismatch);
    assert.equal(await page.inputValue('#chrome-room'),'');
    assert.ok(await page.isDisabled('#sync-approve'));
    assert.equal(signCount,2);
    const exact='#sync-settings?room='+f.room;
    // A shortcut to panel setup opens the missing provider, without pairing it.
    await page.goto(f.origin+'/v2/rooms#room='+f.room+'&panels=1');
    await page.waitForSelector('.web-chat-dialog[open] .web-live[open]');
    assert.ok(await page.isHidden('#live-code'));
    await page.click('.web-chat-dialog button[aria-label="닫기"]');
    assert.equal(await page.getAttribute('#room-heading a[href*="sync-settings"]','href'),'/v2/permissions'+exact);
    await page.click('#room-heading a[href*="sync-settings"]');
    await page.waitForSelector('#sync-approve:enabled');
    assert.equal(await page.inputValue('#chrome-room'),f.room);
    await page.selectOption('#chrome-room','');
    await page.click('#chrome-read');
    await page.waitForLoadState('networkidle');
    assert.equal(await page.inputValue('#chrome-room'),'');
    const path=f.origin+'/v2/permissions#sync-settings?project=';
    await page.goto(path+'other&profile=xxxx0000');
    await page.waitForFunction(()=>document.querySelector('#chrome-device').value==='');
    assert.equal(await page.inputValue('#chrome-room'),'');
    assert.ok(await page.isDisabled('#sync-approve'));
    assert.equal(await page.isVisible('#sync-direct'),false);
    if(withPanels==='direct'){
      assert.equal((await device({op:'watch',grant:'',ready:[],markers:[]},secret)).enabled,false);
      await page.goto(path+'project-a&profile='+cmd.profile.slice(0,8)+'&mode=direct');
      await page.waitForSelector('#sync-direct:enabled');
      assert.ok(await page.isHidden('#sync-approve'));
      assert.ok(await page.isHidden('#single-run'));
      assert.equal(await page.isVisible('#sync-setup'),false);
      assert.equal(await page.isVisible('#direct-disclosure'),true);
      assert.equal(signCount,2);
      await page.click('#sync-direct');
    }else if(withPanels){
      const pair=link=>{
        const {code}=f.act('live_start',{provider:link.provider,link_id:link.link_id,mode:'panel',scope:'shared',confirm:true});
        f.links.live.handle(f.svc.directory,code,{action:'pair',target:sha(JSON.stringify([link.url])),mode:'panel'});
      };
      const [one,two,three]=f.list().links;
      pair(one);
      await page.goto(path+'project-a&profile='+cmd.profile.slice(0,8));
      await page.waitForSelector('#sync-approve:enabled');
      assert.equal(await page.inputValue('#chrome-room'),f.room);
      assert.equal(await page.isVisible('#sync-approve-all'),false);
      assert.equal(await page.isChecked('#sync-panels'),false);
      assert.match(await page.innerText('#sync-summary'),/1\/3/);
      pair(two);pair(three);
      await page.click('#chrome-read');
      await page.waitForSelector('#sync-approve-all:enabled');
      assert.equal(await page.isChecked('#sync-panels'),false);
      assert.equal(signCount,2);
      assert.ok((await hello()).idle);
      await page.click('#sync-approve-all');
    }else{
      await page.goto(path+'project-a&profile='+cmd.profile.slice(0,8));
      await page.waitForSelector('#sync-approve:enabled');
      assert.equal(signCount,2);
      await page.click('#sync-approve');
    }
    await page.waitForSelector('#sync-list button');
    assert.equal(signCount,3);
    assert.match(await page.innerText('#sync-health'),withPanels===true?/승인 유효.*3\/3/:/승인 유효.*0\/3/);
    assert.equal(await page.isVisible('#sync-start'),false);
    assert.ok((await page.innerText('#sync-list')).includes('대기 2건'));
    if(withPanels==='direct')assert.match(await page.innerText('#sync-list'),/세 대화 직접 연결/);
    else if(withPanels)assert.match(await page.innerText('#sync-list'),/입력 패널 chatgpt-web, claude-web, gemini-web/);
    else assert.doesNotMatch(await page.innerText('#sync-list'),/입력 패널/);
    assert.ok(await page.locator('#chrome-control').evaluate(el=>el.scrollWidth<=el.clientWidth));
    if(withPanels==='direct'){
      // The extension can read all three tabs even when the first composer is busy.
      await page.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});});
      const initial=await device(emptyReport,secret);
      await device({...emptyReport,grant:initial.grant,ready:providers},secret);
      const first=await hello();
      assert.equal(first.step,0);
      const held=await device({op:'fail',id:first.id,step:first.step,reason:'COMPOSER'},secret);
      assert.equal(held.state,'queued');
      // No click or visibility event wakes the status view while the AI tab is active.
      await page.waitForSelector('#sync-list [data-recheck]:enabled');
      assert.match(await page.title(),/입력창 확인/);
      await page.evaluate(()=>{delete document.hidden;document.dispatchEvent(new Event('visibilitychange'));});
      assert.match(await page.innerText('#sync-health'),/자동 재확인 대기/);
      assert.match(await page.innerText('#sync-summary'),/자동 재개/);
      assert.match(await page.innerText('#sync-list'),/ChatGPT 입력창.*초안과 첨부/);
      assert.ok((await hello()).idle);
      await page.click('#sync-list [data-recheck]');
      await page.waitForFunction(()=>!document.querySelector('#sync-list [data-recheck]'));
      assert.doesNotMatch(await page.title(),/입력창 확인/);
      assert.equal(signCount,3);
    }
    const roomPath=await page.getAttribute('#sync-list a','href');
    await page.goto(f.origin+roomPath);
    await page.fill('#sync-text','테스트 전용 안건');
    await page.click('#sync-form button');
    await page.waitForFunction(()=>document.querySelector('#sync-status')?.textContent.includes('대기 3'));
    await page.goto(f.origin+'/v2/permissions');
    await page.click('#sync-list button');
    await page.waitForFunction(()=>document.querySelector('#sync-list')?.textContent.includes('철회'));
    assert.match(await page.innerText('#sync-health'),/승인 필요/);
    assert.equal((await hello()).idle,true);
    assert.equal(signCount,3);
    assert.deepEqual(errors,[]);
  }catch(e){throw Error(e.message+' '+errors.join(',')+' '+(await page.innerText('body')).slice(0,580));}
});

test('Work editor stays inside a single named composer with the exact draft and button',{skip:!chromiumPath},async t=>{
  const {sendGate}=await import('./web-chat-extension/cycle.js');
  const {putDraft}=await import('./web-chat-extension/handoff.js');
  const {chromium}=createRequire(import.meta.url)('playwright');
  const browser=await chromium.launch({executablePath:chromiumPath,headless:true,args:['--disable-background-networking']});
  t.after(()=>browser.close());
  const page=await browser.newPage();
  await page.route('**/*',r=>r.fulfill({contentType:'text/html',body:'<main></main>'}));
  await page.goto(chat);
  const editor='<div contenteditable="true" id="prompt-textarea" class="ProseMirror" role="textbox"><p data-placeholder="ChatGPT로 Work 시작"><br></p></div>';
  const send='<button type="button" data-testid="send-button">전송</button>';
  const render=html=>page.evaluate(html=>{
    document.querySelector('main').innerHTML=html;
    window.clicks=0;
    document.querySelectorAll('button').forEach(b=>b.onclick=()=>window.clicks++);
  },html);
  const run=(fn,...args)=>page.evaluate('('+String(fn)+')(...'+JSON.stringify([chat,'chatgpt-web','approved',...args])+')');
  for(const attr of ['id="composer-background"','data-testid="composer-root"','data-type="unified-composer"']){
    await render('<div '+attr+'>'+editor+send+'</div>');
    assert.equal(await run(putDraft),'draft');
    assert.equal(await run(sendGate,false),true);
    assert.equal(await run(sendGate,true),true);
    assert.equal(await page.evaluate(()=>window.clicks),1);
  }
  for(const markup of [
    '<div>'+editor+send+'</div>',
    '<div id="composer-background">'+editor+'</div>'+send,
    '<div id="composer-background">'+editor+send+send+'</div>',
    '<div id="composer-background">'+editor+send+'<textarea>user</textarea></div>',
    '<div id="composer-background">'+editor+send+'<div class="attachment-preview">file</div></div>'
  ]){
    await render(markup);
    assert.equal(await run(putDraft),markup.includes('<textarea>')?'unknown':'draft');
    assert.equal(await run(sendGate,true),false);
    assert.equal(await page.evaluate(()=>window.clicks),0);
  }
});
test('No click on attachment, changed draft, dialog, duplicated button, wrong URL; reload never discards a draft',{skip:!chromiumPath},async t=>{
  const {sendGate,safeToReload}=await import('./web-chat-extension/cycle.js');
  const {chromium}=createRequire(import.meta.url)('playwright');
  const browser=await chromium.launch({executablePath:chromiumPath,headless:true,args:['--disable-background-networking']});
  t.after(()=>browser.close());
  const page=await browser.newPage();
  await page.route('**/*',r=>r.fulfill({contentType:'text/html',body:'<form><textarea id="prompt-textarea">exact</textarea><button type="button" data-testid="send-button">Send</button></form>'}));
  await page.goto(chat);
  await page.focus('textarea');
  await page.evaluate(()=>{window.clicks=0; document.querySelector('button').onclick=()=>window.clicks++;});
  const gate=(url=chat,text='exact',send=true)=>page.evaluate('('+String(sendGate)+')(...'+JSON.stringify([url,'chatgpt-web',text,send])+')');
  assert.equal(await gate(chat,'exact',false),true);
  assert.equal(await gate(claude),false);
  assert.equal(await gate(chat,'wrong'),false);
  for(const tag of ['<div class="attachment-preview">attached</div>','<div role="dialog">check</div>','<button data-testid="send-button">Send</button>']){
    await page.evaluate(tag=>document.querySelector('form').insertAdjacentHTML('beforeend',tag),tag);
    assert.equal(await gate(),false);
    await page.evaluate(()=>document.querySelector('form').lastChild.remove());
  }
  assert.equal(await page.evaluate(safeToReload,chat),false);
  assert.equal(await page.evaluate(()=>window.clicks),0);
});

test('Custom approval sends only its current peer answers into the final message and never the existing room history',async t=>{
  const {f,cmd,device,approve}=await setup(t);
  f.post('EXCLUDED-HISTORY');
  const prompt='색상 두 가지를 비교해 줘.';
  await approve({...cmd,prompt});
  const raw=f.store.db.prepare('SELECT cipher FROM chrome_cycles_v1').get();
  assert.equal(Buffer.from(raw.cipher).includes(Buffer.from(prompt)),false);
  for(let i=0;i<4;i++){
    const j=await device({op:'hello'});
    assert.equal(j.step,i);
    assert.ok(j.text.includes(prompt));
    assert.doesNotMatch(j.text,/EXCLUDED-HISTORY|SAMPLE-0/);
    if(i===3){
      assert.match(j.text,/SAMPLE-1/);
      assert.match(j.text,/SAMPLE-2/);
    }else assert.doesNotMatch(j.text,/SAMPLE/);
    const r={id:j.id,step:i,url:j.url};
    assert.equal((await device({...r,op:'claim',text:j.text})).state,'sending');
    const data={...r,question:j.text,answer:'SAMPLE-'+i};
    assert.equal((await device({...data,op:'capture',qhash:sha('q'+i),ahash:sha('a'+i)})).state,'verify');
    assert.equal((await device({...data,op:'verified'})).step,i+1);
  }
  assert.equal((await device({op:'hello'})).idle,true);
  assert.equal(f.list().head,9);
});

async function pairFixture(t){
  const s=await setup(t),{f,device,owner,cmd,key}=s;
  const secret='rcv1_'+randomBytes(32).toString('base64url');
  const code=sha(secret).slice(0,16);
  const pulse=()=>f.rooms.registerBridgeHeartbeat(f.actor,{workerId:'bridge-'+cmd.host,hostname:cmd.host});
  const hello=(d={})=>device({op:'hello',...d},secret);
  async function signPair(){
    const info=await owner('pair-info',{code});
    assert.equal(info.host,cmd.host);
    const body={host:info.host,profile:info.profile,worker:info.worker,code};
    const options=await owner('pair-options',body);
    return {...body,challenge_id:options.challenge_id,response:key.assertion(options.optionsJSON.challenge,1)};
  }
  return {...s,secret,code,pulse,hello,signPair};
}
test('Browser enrollment requires owner-scoped bridge, matching profile, fresh passkey and a separate send approval',async t=>{
  const {f,cmd,code,secret,pulse,device,owner,hello,signPair,key}=await pairFixture(t);
  assert.equal((await hello()).device,'PAIR_REQUIRED');
  assert.equal((await owner('pair-info',{code})).status,403);
  pulse();
  assert.equal((await owner('pair-info',{code},f.own)).status,403);
  assert.equal((await owner('pair-info',{code},null,'https://other.invalid')).status,403);
  assert.equal((await owner('pair-info',{code:'bad'})).status,403);
  const req=await signPair();
  assert.equal((await owner('pair',{...req,profile:randomUUID()})).status,403);
  assert.equal((await owner('pair',{...req,host:'wrong'})).status,403);
  assert.equal((await device({op:'claim'},secret)).status,403);
  const p=await owner('pair',req);
  assert.match(p.device,/^chrome:/);
  assert.equal((await owner('pair',req)).status,403);
  assert.equal((await hello({host:'wrong'})).status,403);
  assert.equal((await hello({profile:randomUUID()})).status,403);
  assert.equal((await hello()).idle,true);
  let data=await owner('list');
  assert.equal(data.enrolled.length,1);
  assert(!JSON.stringify(data).includes(code));
  assert(!JSON.stringify(data).includes(secret));
  const to={...cmd,device:p.device};
  const o=await owner('options',to);
  assert.equal((await owner('approve',{...to,challenge_id:o.challenge_id,response:key.assertion(o.optionsJSON.challenge,2)})).id,cmd.id);
  const job=await hello();
  assert.equal(job.id,cmd.id);
  const unrelated=await fetch(f.base+'/v2/rooms/api/bridge/heartbeat',{method:'POST',headers:{authorization:'Bearer '+secret,'content-type':'application/json'},body:'{}'});
  assert.equal(unrelated.status,401);
  await f.stop();await f.start();
  assert.equal((await hello()).id,cmd.id);
  assert.equal((await owner('unpair',{device:p.device})).unpaired,true);
  assert.equal((await device({...job,op:'claim'},secret)).status,403);
  assert.equal((await hello()).device,'PAIR_REQUIRED');
  data=await owner('list');
  assert.equal(data.enrolled.length,0);
  assert.equal(data.jobs[0].state,'revoked');
});
test('Enrollment rejects stale requests, invalidated passkeys and offline workers',async t=>{
  const {f,code,pulse,owner,hello,signPair,auth,key}=await pairFixture(t);
  pulse();await hello();
  const req=await signPair();
  f.advance(95);pulse();
  assert.equal((await owner('pair',req)).status,403);
  assert.equal((await owner('pair-info',{code})).status,403);
  await hello();
  const next=await signPair();
  assert.match((await owner('pair',next)).device,/^chrome:/);
  f.advance(65);
  assert.equal((await hello()).status,403);
  pulse();
  assert.equal((await hello()).idle,true);
  auth.revokeCredential({tenant:'first',owner:'ann',id:key.id});
  assert.equal((await owner('list')).enrolled.length,0);
  assert.equal((await hello()).device,'PAIR_REQUIRED');
});

async function prepareSync(t){
  const s=await pairFixture(t);
  s.pulse();await s.hello();
  const {device}=await s.owner('pair',await s.signPair());
  await s.hello();
  const cmd={...s.cmd,id:randomUUID(),device,duration:86400,panels:false,test:false};
  let counter=1;
  async function proof(p=cmd){
    const o=await s.owner('sync-options',p);
    assert.ok(o.optionsJSON,o.error);
    return {...p,challenge_id:o.challenge_id,response:s.key.assertion(o.optionsJSON.challenge,++counter)};
  }
  async function begin(p=cmd){
    const r=await s.owner('sync-approve',await proof(p));
    assert.equal(r.id,p.id,r.error);
  }
  const submit=(prompt='새 질문',request=randomUUID(),extra={})=>s.owner('sync-submit',{...cmd,request,prompt,...extra});
  const api=x=>s.device(x,s.secret);
  return {...s,cmd,proof,begin,submit,api};
}
async function finish(s,expected=[0,1,2,3]){
  const logs=[];
  for(const step of expected){
    const p=await s.hello();
    assert.equal(p.step,step,JSON.stringify(p));
    assert.equal((await s.api({...p,op:'claim'})).state,'sending');
    const pair={...p,question:p.text,answer:p.marker+'-OK',qhash:sha(p.marker+'q'),ahash:sha(p.marker+'a')};
    assert.equal((await s.api({...pair,op:'capture'})).state,'verify');
    const r=await s.api({...pair,op:'verified'});
    assert.equal(r.state,step===3?'complete':'ready',r.error);
    logs.push(p);
  }
  return logs;
}
test('Continuous sync uses its own challenge and binds mode, duration, test, panel, grant and device',async t=>{
  const s=await prepareSync(t);
  const {cmd,owner,f}=s;
  for(const patch of [{test:true},{duration:3600},{id:randomUUID()}]){
    const proof=await s.proof();
    assert.equal((await owner('sync-approve',{...proof,...patch})).status,403);
    assert.equal((await owner('sync-approve',proof)).status,403);
  }
  assert.equal((await owner('approve',await s.proof())).status,403);
  assert.equal((await owner('sync-options',{...cmd,panels:true})).status,403);
  assert.equal((await owner('sync-options',{...cmd,device:'test'})).status,403);
  assert.equal((await owner('sync-options',{...cmd,duration:1e10})).status,403);
  const one=await owner('options',cmd);
  assert.equal((await owner('sync-approve',{...cmd,challenge_id:one.challenge_id,response:s.key.assertion(one.optionsJSON.challenge,9)})).status,403);
  await s.begin();
  assert.equal((await owner('sync-options',cmd)).status,403);
  assert.equal((await owner('options',cmd)).status,403);
  for(const patch of [{id:randomUUID()},{room:randomUUID()},{project:'project-b'},{prompt:' '},{prompt:'가'.repeat(2001)}])
    assert.equal((await s.submit('ok',randomUUID(),patch)).status,403);
  assert.equal((await owner('sync-submit',cmd,f.own)).status,403);
  assert.equal((await owner('sync-submit',cmd,null,'https://example.org')).status,403);
  f.post('prior text');assert.equal((await s.hello()).idle,true);
});
test('Continuous sync restarts, outlives a cookie and drains encrypted owner requests without self-relay',async t=>{
  const s=await prepareSync(t);
  const {f,cmd,owner}=s;
  await s.begin();
  const key=randomUUID();
  const a=await s.submit('FIRST-ONLY',key);
  assert.equal((await s.submit('FIRST-ONLY',key)).id,a.id);
  assert.equal((await s.submit('changed',key)).status,403);
  const b=await s.submit('SECOND-ONLY');
  assert.notEqual(a.id,b.id);
  assert.ok(!JSON.stringify(await owner('list')).includes('FIRST-ONLY'));
  f.advance(1900);
  await f.stop();await f.start();s.pulse();
  assert.equal((await owner('list')).status,401);
  const first=await finish(s);
  assert.ok(first.every(j=>j.id===a.id&&j.text.includes('FIRST-ONLY')&&!j.text.includes('SECOND-ONLY')));
  assert.ok(first[3].text.includes(first[1].marker+'-OK')&&first[3].text.includes(first[2].marker+'-OK'));
  const second=await finish(s);
  assert.ok(second.every(j=>j.id===b.id&&j.text.includes('SECOND-ONLY')&&!j.text.includes('FIRST-ONLY')));
  assert.equal(f.list().head,16);
  assert.equal((await s.hello()).idle,true);
  assert.equal(f.store.db.prepare("SELECT count(*) n FROM passkey_challenges WHERE kind='approve_chrome_sync' AND used=1").get().n,1);
  assert.equal(f.store.db.prepare("SELECT state FROM chrome_sync_grants WHERE id=?").get(cmd.id).state,'active');
});
for(const why of ['stop','unpair','credential','unlink','pause','expiry','uncertain','timeout']){
  test('Continuous sync blocks both new claims and pending work after '+why,async t=>{
    const s=await prepareSync(t);
    const {f,cmd,owner}=s;
    await s.begin({...cmd,test:true,duration:3600});
    const plan=await s.hello();
    assert.equal(plan.state,'ready');
    if(why==='stop')assert.ok((await owner('sync-stop',cmd)).stopped);
    if(why==='unpair')await owner('unpair',cmd);
    if(why==='credential')s.auth.revokeCredential({tenant:'first',owner:'ann',id:s.key.id});
    if(why==='unlink'||why==='pause'){
      const link_id=f.list().links.find(x=>x.provider==='gemini-web').link_id;
      if(why==='pause'){
        f.act('sync_toggle',{link_id,paused:true});f.act('sync_toggle',{link_id,paused:false});
      }else f.act('unlink',{link_id,after:0});
    }
    if(why==='expiry'||why==='timeout'){f.advance(why==='expiry'?3601:601);s.pulse();}
    if(why==='uncertain'){
      await s.api({...plan,op:'claim'});
      assert.equal((await s.hello()).state,'uncertain');
      await s.api({...plan,op:'fail',reason:'UNCERTAIN'});
    }
    assert.equal((await s.api({...plan,op:'claim'})).status,403);
    await owner('list');
    const next=await s.hello();
    assert.ok(!next.id);
    assert.equal(f.store.db.prepare("SELECT count(*) n FROM chrome_cycles_v1 WHERE state IN ('queued','ready','sending','verify')").get().n,0);
    assert.equal((await s.submit()).status===200,false);
  });
}
for(const provider of ['chatgpt-web','claude-web','gemini-web']){
  test('Continuous sync accepts fresh paired '+provider+' input once and never echoes it back',async t=>{
    const s=await prepareSync(t);
    const {f,cmd,owner}=s;
    const link=f.list().links.find(l=>l.provider===provider);
    const open=()=>{
      const {code}=f.act('live_start',{provider,link_id:link.link_id,mode:'panel',scope:'shared',confirm:true});
      const target=sha(JSON.stringify([link.url]));
      const handle=(token,x)=>f.links.live.handle(f.svc.directory,token,{target,mode:'panel',...x});
      const p=handle(code,{action:'pair'});
      return (role,body,more={})=>handle(p.token,{...p,action:'publish',auto:true,role,body,event_id:'webturn-'+sha(randomUUID()),...more});
    };
    const put=open();
    put('user','기존 글');
    const panelHash=(await owner('list')).choices[0].panelHash;
    await s.begin({...cmd,panels:true,panelHash});
    put('assistant','기존 답변');
    put('user','RIAN-test fake');put('assistant','auto');
    put('user','file',{attachments:['X']});put('assistant','ignore');
    put('user','manual',{auto:false});put('assistant','ignore');
    assert.ok((await s.hello()).idle);
    const event_id='webturn-'+sha('source');
    put('user','OWNER-QUESTION',{event_id});put('assistant','PEER-ANSWER');
    put('user','OWNER-QUESTION',{event_id});put('assistant','echo');
    const order=['chatgpt-web','claude-web','gemini-web','chatgpt-web'];
    const steps=[0,1,2,3].filter(i=>i===3||order[i]!==provider);
    const rounds=await finish(s,steps);
    assert.ok(rounds.every(j=>j.text.includes('OWNER-QUESTION')));
    if(provider!=='chatgpt-web')assert.match(rounds.at(-1).text,/PEER-ANSWER/);
    assert.ok((await s.hello()).idle);
    const fresh=open();
    fresh('user','replacement');fresh('assistant','replacement answer');
    assert.ok((await s.hello()).idle);
  });
}

test('Continuous queue expires stale waiting work without sending it, and enforces its cap',async t=>{
  const s=await prepareSync(t);
  await s.begin();
  for(let i=0;i<16;i++)assert.equal((await s.submit('enqueue '+i)).status,200);
  assert.equal((await s.submit()).error,'CHROME_QUEUE_FULL');
  s.f.advance(3601);s.pulse();
  assert.equal((await s.hello()).idle,true);
  assert.equal(s.f.store.db.prepare("SELECT count(*) n FROM chrome_cycles_v1 WHERE state='expired'").get().n,16);
  assert.equal(s.f.list().head,0);
});
test('Continuous cancellation between send and result never promotes the next round or stores a late reply',async t=>{
  const s=await prepareSync(t);
  await s.begin({...s.cmd,test:true});
  const p=await s.hello();
  assert.equal((await s.api({...p,op:'claim'})).state,'sending');
  await s.owner('sync-stop',s.cmd);
  assert.equal((await s.api({...p,op:'capture',question:p.text,answer:p.marker+'-OK',qhash:sha('q'),ahash:sha('a')})).status,403);
  assert.equal((await s.hello()).idle,true);
  assert.equal(s.f.list().head,0);
});
test('Continuous acceptance reconciles both persisted synthetic rounds without counting regular questions or repeated receipts',async t=>{
  const s=await prepareSync(t);
  await s.begin({...s.cmd,test:true});
  await s.submit('separate input');
  await finish(s);
  assert.deepEqual((await s.owner('list')).syncs[0].acceptance,{tests:2,passed:1,verified:4,records:8});
  await finish(s);await finish(s);
  await s.f.stop();await s.f.start();s.pulse();
  assert.equal((await s.hello()).idle,true);
  const info=(await s.owner('list')).syncs[0];
  assert.equal(info.completed,3);
  assert.deepEqual(info.acceptance,{tests:2,passed:2,verified:8,records:16});
  assert.ok(!('credential' in info)&&!('profile' in info));
  const db=s.f.store.db;
  const [a,b]=db.prepare('SELECT id,receipts FROM chrome_cycles_v1 ORDER BY rowid').all();
  db.prepare('UPDATE chrome_cycles_v1 SET receipts=? WHERE id=?').run(a.receipts,b.id);
  assert.deepEqual((await s.owner('list')).syncs[0].acceptance,{tests:2,passed:1,verified:4,records:8});
});

test('Staging Chrome heartbeat distinguishes an idle pairing from verified synthetic runs without disclosing the device',async t=>{
  const old=process.env.RIAN_STAGE_ONLY;
  t.after(()=>{if(old===undefined)delete process.env.RIAN_STAGE_ONLY;else process.env.RIAN_STAGE_ONLY=old;});
  process.env.RIAN_STAGE_ONLY='1';
  const signals=[];
  t.mock.method(console,'info',(...args)=>{if(args[0]?.startsWith('RIAN_SYNC_V1'))signals.push(args.join(' '));});
  const s=await prepareSync(t);
  assert.equal(signals.filter(line=>line.includes('no_active_grant')).length,1);
  await s.begin({...s.cmd,test:true});
  await finish(s);await finish(s);
  await s.f.stop();await s.f.start();s.pulse();
  assert.equal((await s.hello()).idle,true);
  assert.match(signals.at(-1),/^RIAN_SYNC_V1 acceptance [a-f0-9]{12} tests 2 passed 2 verified 8 records 16 panels 0$/);
  assert.ok(!signals.some(line=>[s.cmd.host,s.cmd.profile,s.cmd.room,s.cmd.device,s.cmd.id].some(id=>id&&line.includes(id))));
});

import {directMonitor,userSendCount,readTarget} from './web-chat-extension/direct.js';
const emptyReport={op:'watch',grant:'',ready:[],markers:[]};
const providers=['chatgpt-web','claude-web','gemini-web'];
async function preparePreflight(t){
  const s=await prepareSync(t);
  await s.api(emptyReport);
  await s.begin({...s.cmd,directInputs:true,test:true,preflight:true});
  const ready=(ready=providers)=>s.api({...emptyReport,grant:s.cmd.id,ready});
  const fail=plan=>s.api({op:'fail',id:plan.id,step:plan.step,reason:'COMPOSER'});
  return {...s,ready,fail};
}
test('Startup preflight is bound to new direct test consent',async t=>{
  const s=await prepareSync(t);
  await s.api(emptyReport);
  const cmd={...s.cmd,test:true};
  assert.equal((await s.owner('sync-options',{...cmd,preflight:true})).status,403);
  const proof=await s.proof({...cmd,directInputs:true});
  assert.equal((await s.owner('sync-approve',{...proof,preflight:true})).status,403);
});
test('Direct tests wait for all readers and resume a held first step once under the same consent',async t=>{
  const s=await preparePreflight(t);
  assert.equal((await s.hello()).idle,true);
  await s.ready(providers.slice(0,2));
  assert.equal((await s.hello()).idle,true);
  await s.ready();
  const plan=await s.hello();
  assert.equal(plan.step,0);
  assert.equal((await s.fail(plan)).state,'queued');
  assert.equal((await s.hello()).idle,true);
  const g=(await s.owner('list')).syncs[0];
  const req={id:g.id,job:g.hold.id,hold:g.hold.reason};
  assert.equal(req.job,plan.id);
  const retry=(x=req,...args)=>s.owner('sync-recheck',x,...args);
  assert.equal((await retry(req,null,'https://elsewhere.invalid')).status,403);
  assert.equal((await retry({...req,hold:'HOLD_COMPOSER_invalid'})).status,403);
  assert.equal((await retry({...req,job:randomUUID()})).status,403);
  await s.ready([]);
  assert.equal((await retry()).status,403);
  await s.ready();
  assert.ok((await retry()).resumed);
  assert.equal((await retry()).status,403);
  assert.equal((await finish(s))[0].id,plan.id);
  assert.notEqual((await finish(s))[0].id,plan.id);
  assert.equal(s.f.list().head,16);
  assert.equal(s.f.store.db.prepare("SELECT count(*) n FROM passkey_challenges WHERE kind='approve_chrome_sync' AND used=1").get().n,1);
});
for(const cause of ['stop','expiry','claim'])
test('No preflight recovery after '+cause,async t=>{
  const s=await preparePreflight(t);
  await s.ready();
  const plan=await s.hello();
  if(cause==='claim'){
    assert.equal((await s.api({...plan,op:'claim'})).state,'sending');
    assert.equal((await s.fail(plan)).state,'stopped');
  }else{
    assert.equal((await s.api({op:'fail',id:plan.id,step:0,reason:'TAB'})).state,'queued');
    const g=(await s.owner('list')).syncs[0];
    if(cause==='stop')await s.owner('sync-stop',s.cmd);
    else {s.f.advance(601);s.pulse();}
    await s.ready();
    assert.equal((await s.owner('sync-recheck',{id:g.id,job:g.hold.id,hold:g.hold.reason})).status,403);
  }
  assert.equal((await s.hello()).idle,true);
  assert.equal(s.f.list().head,0);
  assert.notEqual(s.f.store.db.prepare("SELECT state FROM chrome_sync_grants WHERE id=?").get(s.cmd.id).state,'active');
});
test('Direct reader requires fresh distinct consent, authenticated device, all three tabs and the original grant',async t=>{
  const s=await prepareSync(t);
  const cmd={...s.cmd,directInputs:true};
  assert.equal((await s.owner('sync-options',cmd)).status,403);
  assert.equal((await s.device(emptyReport)).status,403);
  assert.equal((await s.api(emptyReport)).enabled,false);
  const proof=await s.proof();
  assert.equal((await s.owner('sync-approve',{...proof,directInputs:true})).status,403);
  assert.equal((await s.owner('sync-options',{...cmd,panels:true})).status,403);
  await s.begin();
  assert.equal((await s.api(emptyReport)).enabled,false);
  await s.owner('sync-stop',cmd);
  cmd.id=randomUUID();
  await s.begin(cmd);
  const watch={...emptyReport,grant:cmd.id,ready:providers};
  const input={op:'input',grant:cmd.id,url:chat,provider:providers[0],question:'NEW',answer:'SAVED',
    attachments:false,qhash:sha('q'),ahash:sha('a')};
  assert.equal((await s.api(input)).status,403);
  assert.deepEqual((await s.api(watch)).targets,[chat,claude,gem]);
  assert.equal((await s.device(input)).status,403);
  for(const patch of [{grant:s.cmd.id},{url:gem},{attachments:true},{provider:providers[1]},
    {question:'RIAN-replay'},{question:'x'.repeat(2001)},{host:'WRONG'},{profile:randomUUID()}])
    assert.equal((await s.api({...input,...patch})).status,403);
  assert.equal(s.f.list().head,0);
  assert.equal((await s.api(input)).duplicate,false);
  assert.equal((await s.api(input)).duplicate,true);
  assert.equal(s.f.list().head,2);
  await s.owner('sync-stop',cmd);
  assert.equal((await s.api(input)).status,403);
  assert.equal((await s.api(watch)).enabled,false);
  assert.ok((await s.hello()).idle);
});
test('Direct evidence counts each originating site once with all eight distinct room records, survives restart, and excludes trials and room messages',async t=>{
  const old=process.env.RIAN_STAGE_ONLY;
  t.after(()=>{if(old===undefined)delete process.env.RIAN_STAGE_ONLY;else process.env.RIAN_STAGE_ONLY=old;});
  process.env.RIAN_STAGE_ONLY='1';
  const signals=[];
  t.mock.method(console,'info',(...args)=>{if(args[0]?.startsWith('RIAN_SYNC_V1'))signals.push(args.join(' '));});
  const s=await preparePreflight(t),grant=s.cmd.id;
  const origins=async()=>(await s.owner('list')).syncs[0].directOrigins;
  await s.ready();
  await finish(s);await finish(s);
  await s.submit('ROOM-ONLY');await finish(s);
  assert.deepEqual(await origins(),[]);
  const jobs=[];
  for(const [n,i] of [0,0,1,2].entries()){
    const msg={op:'input',grant,url:[chat,claude,gem][i],provider:providers[i],
      question:'PRIVATE-TURN-'+n,answer:'PRIVATE-RESULT-'+n,attachments:false,qhash:sha('in'+n),ahash:sha('out'+n)};
    const made=await s.api(msg);
    assert.equal(made.duplicate,false);
    assert.equal((await s.api(msg)).duplicate,true);
    assert.deepEqual(await origins(),providers.slice(0,n===1?1:i));
    await finish(s,[0,1,2,3].filter(v=>v!==i));
    assert.deepEqual(await origins(),providers.slice(0,i+1));
    jobs.push(made.id);
  }
  await s.f.stop();await s.f.start();s.pulse();
  assert.equal((await s.hello()).idle,true);
  assert.deepEqual(await origins(),providers);
  assert.match(signals.at(-1),/^RIAN_SYNC_V1 roundtrip [a-f0-9]{12} origins 3$/);
  assert.ok(!signals.some(line=>['PRIVATE-','ROOM-ONLY',s.cmd.host,s.cmd.profile,s.cmd.room,s.cmd.device,grant,...jobs,...providers].some(v=>line.includes(v))));
  const db=s.f.store.db;
  const load=id=>JSON.parse(db.prepare('SELECT receipts FROM chrome_cycles_v1 WHERE id=?').get(id).receipts);
  const last=load(jobs[3]);
  for(const bad of [
    load(jobs[2]),
    last.map((p,i)=>i===3?{...p,verified:false}:p),
    last.map((p,i)=>i===3?last[0]:p),
    last.map((p,i)=>i===2?{...p,answer_id:randomUUID()}:p),
    last.map((p,i)=>i===1?{...p,provider:providers[2]}:p)
  ]){
    db.prepare('UPDATE chrome_cycles_v1 SET receipts=? WHERE id=?').run(JSON.stringify(bad),jobs[3]);
    assert.deepEqual(await origins(),providers.slice(0,2));
  }
  assert.equal(db.prepare("SELECT count(*) n FROM passkey_challenges WHERE kind='approve_chrome_sync' AND used=1").get().n,1);
  await s.owner('sync-stop',s.cmd);
  await s.api(emptyReport);
  await s.begin({...s.cmd,id:randomUUID(),directInputs:true});
  assert.deepEqual(await origins(),[]);
});
test('Direct mode sees the three test tails, preserves a single ceremony beyond 8h and excludes old, changed and attached turns',async t=>{
  const s=await prepareSync(t);
  const grant=s.cmd.id;
  await s.api(emptyReport);
  await s.begin({...s.cmd,directInputs:true,test:true});
  await finish(s);
  const last=await finish(s);
  const docs=[3,1,2].map(i=>({doc:randomUUID(),count:0,turns:[
    {text:last[i].text,role:'user',attachments:[]},{text:last[i].marker+'-OK',role:'assistant',attachments:[]}]}));
  const detector=directMonitor(async (u,p)=>docs[providers.indexOf(p)],()=>0);
  const poll=async()=>detector.poll(s.api,()=>true);
  await poll();await poll();await poll();
  const g=(await s.owner('list')).syncs[0];
  assert.deepEqual(g.observed,providers);assert.deepEqual(g.ready,providers);
  assert.equal(g.acceptance.passed,2);assert.equal(g.acceptance.records,16);
  function add(doc,text,attachments=[]){
    doc.turns.push({role:'user',text,attachments},{role:'assistant',text:'OK',attachments:[]});
  }
  add(docs[0],'PRELOADED');
  docs[1].count++;add(docs[1],'FILE',['skip']);
  docs[2].count++;add(docs[2],'RIAN-auto');
  await poll();await poll();
  docs[1].count++;docs[1].turns[0].text='rewritten';add(docs[1],'SKIP');
  docs[0].doc=randomUUID();docs[0].count++;add(docs[0],'REOPENED');
  await poll();await poll();
  assert.equal(s.f.list().head,16);
  assert.ok((await s.hello()).idle);
  s.f.advance(9*3600);
  s.pulse();
  await poll();
  docs[1].count++;add(docs[1],'OWNER');
  docs[1].generating=true;
  await poll();await poll();assert.equal(s.f.list().head,16);
  docs[1].generating=false;
  await poll();await poll();await poll();
  assert.equal(s.f.list().head,18);
  const next=await finish(s,[0,2,3]);
  assert.ok(next.every(j=>j.text.includes('OWNER')));
  assert.equal((await s.owner('list')).status,401);
  assert.ok((await s.hello()).idle);
  assert.equal(s.f.store.db.prepare("SELECT count(*) n FROM passkey_challenges WHERE kind='approve_chrome_sync' AND used=1").get().n,1);
  s.f.advance(16*3600);s.pulse();
  assert.equal((await s.api({...emptyReport,grant})).enabled,false);
});
test('Three isolated provider DOMs with trusted clicks, keyboard, tab checks, loop guard and peer synthesis',{skip:!chromiumPath},async t=>{
  const s=await prepareSync(t);
  const browser=await createRequire(import.meta.url)('playwright').chromium.launch({executablePath:chromiumPath,headless:true});
  t.after(()=>browser.close());
  const ctx=await browser.newContext({serviceWorkers:'block'});
  const urls=[chat,claude,gem],pages=[];
  await ctx.route('**/*',r=>r.fulfill({contentType:'text/html',body:'<main></main><form><textarea id="prompt-textarea"></textarea><button type="button" data-testid="send-button">Send</button></form>'}));
  for(const [i,u] of urls.entries()){
    const page=await ctx.newPage();pages.push(page);await page.goto(u);
    await page.evaluate(i=>{
      function append(user,text){
        const el=document.createElement(i===2?user?'user-query':'model-response':'div');
        if(i===0)el.dataset.messageAuthorRole=user?'user':'assistant';
        if(i===1)el.dataset.testid=user?'user-message':'assistant-message';
        el.textContent=text;document.querySelector('main').append(el);
      }
      append(true,'OLD');append(false,'PREVIOUS');
      const box=document.querySelector('textarea');
      const send=()=>{append(true,box.value);append(false,'RESULT-'+i);box.value='';};
      document.querySelector('button').onclick=send;
      box.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();send();}};
    },i);
  }
  const metadata=urls.map((url,id)=>({id,url,status:'complete'}));
  const tabs={get:async id=>metadata[id],query:async()=>metadata};
  const scripting={executeScript:async({target,func,args})=>{
    const result=await pages[target.tabId].evaluate('('+String(func)+')(...'+JSON.stringify(args)+')');
    return [{result,documentId:'doc'+target.tabId}];
  }};
  const monitor=directMonitor((...args)=>readTarget(tabs,scripting,...args),()=>0);
  const poll=()=>monitor.poll(s.api,()=>true);
  assert.equal(await poll(),null);
  await s.begin({...s.cmd,directInputs:true});
  assert.equal(await poll(),0);
  assert.equal(await poll(),3);
  metadata.push(metadata[0]);
  assert.equal(await poll(),2);
  metadata.pop();await poll();await poll();
  await pages[0].fill('textarea','PROGRAMMATIC');
  await pages[0].evaluate(()=>document.querySelector('button').click());
  await poll();await poll();
  assert.equal(s.f.list().head,0);
  for(const [i,p] of pages.entries()){
    await p.bringToFront();
    await p.fill('textarea','FRESH-'+i);
    if(i===1)await p.press('textarea','Enter');else await p.click('button');
    await poll();await poll();await poll();
    const plans=await finish(s,[0,1,2,3].filter(j=>j!==i));
    assert.ok(plans.every(j=>j.text.includes('FRESH-'+i)&&!j.text.includes('OLD')));
    if(i)assert.ok(plans.at(-1).text.includes('RESULT-'+i));
    assert.ok((await s.hello()).idle);
  }
  assert.equal(s.f.list().head,24);
});

async function waitingSync(t,extra={}){
  const s=await prepareSync(t);
  await s.api(emptyReport);
  await s.begin({...s.cmd,test:true,preflight:true,directInputs:true,autoWait:true,...extra});
  const ready=(ready=providers)=>s.api({...emptyReport,grant:s.cmd.id,ready});
  const fail=(p,reason='COMPOSER')=>s.api({op:'fail',id:p.id,step:p.step,reason});
  const advance=n=>{s.f.advance(n);s.pulse();};
  const info=async()=>(await s.owner('list')).syncs[0];
  await ready();
  return {...s,ready,fail,advance,info};
}

test('Auto wait must be covered by the new direct signature',async t=>{
  const s=await prepareSync(t);
  await s.api(emptyReport);
  assert.equal((await s.owner('sync-options',{...s.cmd,autoWait:true})).status,403);
  const x={...s.cmd,directInputs:true,test:true,preflight:true};
  const before=await s.proof(x);
  assert.equal((await s.owner('sync-approve',{...before,autoWait:true})).status,403);
  const {autoWait,...after}=await s.proof({...x,autoWait:true});
  assert.equal((await s.owner('sync-approve',after)).status,403);
});

test('Auto wait resumes a draft on reconnect past ten minutes, one approval and no extra sends',async t=>{
  const s=await waitingSync(t);
  const p=await s.hello();
  assert.equal((await s.fail(p)).state,'queued');
  const hold=(await s.info()).hold;
  assert.ok(hold.automatic);
  assert.equal(hold.provider,providers[0]);
  assert.equal((await s.api({...p,op:'claim'})).status,403);
  assert.equal((await s.hello()).idle,true);
  await s.f.stop();await s.f.start();s.advance(650);
  assert.equal((await s.hello()).idle,true);
  await s.ready(providers.slice(0,2));assert.ok((await s.hello()).idle);
  await s.ready();
  const retry=await s.hello();
  assert.equal(retry.id,p.id);assert.equal(retry.marker,p.marker);
  assert.equal((await s.fail(retry,'TAB')).state,'queued');
  assert.equal((await s.info()).hold.deadline,hold.deadline);
  s.advance(181);await s.ready();
  await finish(s);await s.ready();await finish(s);
  assert.equal((await s.hello()).idle,true);
  const g=await s.info();
  assert.equal(g.state,'active');
  assert.deepEqual(g.acceptance,{tests:2,passed:2,verified:8,records:16});
  assert.equal(s.f.store.db.prepare("SELECT count(*) n FROM audit WHERE action='CHROME_SYNC_GRANTED'").get().n,1);
});

test('Auto wait discards stale tests but keeps a valid grant for all three fresh origins',async t=>{
  const s=await waitingSync(t);
  await s.fail(await s.hello());
  s.advance(3601);await s.ready();
  assert.ok((await s.hello()).idle);
  assert.equal((await s.owner('list')).status,401);
  const db=s.f.store.db;
  assert.equal(db.prepare("SELECT count(*) n FROM chrome_cycles_v1 WHERE state='expired' AND reason='QUEUE_EXPIRED'").get().n,2);
  for(const [i,provider] of providers.entries()){
    const req={op:'input',grant:s.cmd.id,url:[chat,claude,gem][i],provider,
      question:'NEW-'+i,answer:'SOURCE-'+i,attachments:false,qhash:sha('q'+i),ahash:sha('a'+i)};
    assert.equal((await s.api(req)).duplicate,false);
    const p=await s.hello();
    assert.equal((await s.fail(p)).state,'queued');
    assert.equal((await s.hello()).idle,true);
    s.advance(21);await s.ready();
    const plans=await finish(s,[0,1,2,3].filter(j=>i!==j));
    assert.equal(plans[0].id,p.id);
    assert.equal((await s.api(req)).duplicate,true);
    assert.ok((await s.hello()).idle);
  }
  assert.equal(db.prepare("SELECT count(*) n FROM chrome_cycles_v1 WHERE state='complete' AND step=4").get().n,3);
  assert.equal(db.prepare("SELECT state FROM chrome_sync_grants WHERE id=?").get(s.cmd.id).state,'active');
  assert.equal(db.prepare("SELECT count(*) n FROM audit WHERE action='CHROME_SYNC_GRANTED'").get().n,1);
  assert.equal(s.f.list().head,24);
});
test('Auto wait can only resume the outstanding step, never a previous receipt',async t=>{
  const s=await waitingSync(t);
  const [first]=await finish(s,[0]);
  const second=await s.hello();
  await s.fail(second);
  assert.equal((await s.info()).hold.provider,providers[1]);
  s.advance(21);await s.ready();
  assert.equal((await s.hello()).marker,second.marker);
  assert.equal((await s.api({...first,op:'claim'})).status,403);
  await finish(s,[1,2,3]);
  assert.equal((await s.info()).acceptance.passed,1);
  assert.equal(s.f.list().head,8);
});
for(const cause of ['stop','expiry','claim','uncertain','offline'])
test('Auto wait bounds after '+cause,async t=>{
  const s=await waitingSync(t,{duration:3600});
  const p=await s.hello();
  if(cause==='offline'){
    s.advance(601);await s.ready();
    assert.ok((await s.hello()).idle);
    s.advance(181);await s.ready();
    assert.equal((await s.hello()).id,p.id);
    assert.equal((await s.info()).state,'active');
    return;
  }
  if(cause==='claim'||cause==='uncertain'){
    assert.equal((await s.api({...p,op:'claim'})).state,'sending');
    if(cause==='claim')assert.equal((await s.fail(p)).state,'stopped');
    else s.advance(601);
  }else{
    await s.fail(p);
    if(cause==='stop')await s.owner('sync-stop',s.cmd);
    else s.advance(3601);
  }
  await s.ready();
  assert.ok((await s.hello()).idle);
  assert.notEqual(s.f.store.db.prepare('SELECT state FROM chrome_sync_grants WHERE id=?').get(s.cmd.id).state,'active');
  assert.equal(s.f.list().head,0);
});
