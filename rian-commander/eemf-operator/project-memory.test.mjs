import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync,mkdirSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {execFile,spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {promisify} from 'node:util';
import {once} from 'node:events';
import {StagingSqlite} from './staging-sqlite.mjs';
import {createStagingService,stagingConfigFromEnv} from './staging-server.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';
import {syntheticPasskey} from './test-passkey.mjs';

const origin = 'https://center.example.test';
const sha = x => createHash('sha256').update(x).digest('hex');
const random = () => randomBytes(40).toString('base64url');
const session = {
  project:'RIAN', session_id:'demo-chat', notion_sync:true,
  records:[{source:'chat-summary',content:'합성 프로젝트 인수인계',status:'test',recorded_at:'2026-12-10T01:00:00Z'}]
};

async function fixture(t,web=false) {
  const dir = mkdtempSync(join(tmpdir(),'rian-memory-'));
  const storage = {filename:join(dir,'stage.db'),encryptionKeyHex:randomBytes(32).toString('hex')};
  let now = Date.now(), service, db, base, counter = 0;
  const password = random();
  const tokens = {chatgpt:random(),antigravity:random(),claude:random(),gemini:random(),codex:random(),other:random(),owner:random(),device:random()};
  const client = (clientId,permissions) => ({clientId,provider:clientId,tokenSha256:sha(tokens[clientId]),minutes:10,permissions});
  const projects = [
    {tenantId:'A',ownerId:'oa',projectId:'RIAN',projectName:'Synthetic',clients:[
      client('chatgpt',['read','append','review']),client('gemini',['read','review']),
      client('claude',['read','append']),client('codex',['read'])]},
    {tenantId:'A',ownerId:'oa',projectId:'other',projectName:'Second',clients:[client('other',['read','review'])]},
    {tenantId:'B',ownerId:'ob',projectId:'RIAN',projectName:'Private',clients:[{...client('other',['read']),tokenSha256:sha(random())}]}
  ];
  if(web)projects[0].clients.push(
    client('antigravity',['read','append','review']),
    {clientId:'web-chat',provider:'chatgpt',redirectUri:'https://chatgpt.com/connector_platform_oauth_redirect',minutes:60,permissions:['read','append']},
    {clientId:'web-claude',provider:'claude',redirectUri:'https://claude.ai/api/mcp/auth_callback',minutes:60,permissions:['read','review']}
  );
  const config = stagingConfigFromEnv({
    RIAN_STAGE_JOBS_ENABLED:'1',RIAN_STAGE_PUBLIC_URL:origin,RIAN_STAGE_FORM_SECRET:random(),
    RIAN_STAGE_APPROVERS_JSON:JSON.stringify([{tenantId:'A',ownerId:'oa',...hashApprovalPassword(password)},
      {tenantId:'B',ownerId:'ob',...hashApprovalPassword(random())}]),
    RIAN_STAGE_PRINCIPALS_JSON:JSON.stringify([{id:'oa',tenantId:'A',kind:'owner',tokenSha256:sha(tokens.owner)},
      {id:'ob',tenantId:'B',kind:'owner',tokenSha256:sha(random())},
      {id:'agent',kind:'agent',tenantId:'A',deviceId:'pc',tokenSha256:sha(tokens.device)}]),
    RIAN_STAGE_DEVICES_JSON:JSON.stringify([{id:'pc',tenantId:'A'}]),RIAN_STAGE_COLLABORATION_JSON:JSON.stringify(projects)
  });
  async function start() {
    db = new StagingSqlite(storage);
    service = createStagingService({store:db,config,clock:()=>now});
    service.server.listen(0,'127.0.0.1');
    await once(service.server,'listening');
    base = 'http://127.0.0.1:'+service.server.address().port;
  }
  async function stop() {
    await new Promise(resolve=>service.server.close(resolve));
    db.close();
  }
  await start();
  t.after(async()=>{await stop();rmSync(dir,{recursive:true,force:true});});
  const login = await fetch(base+'/v2/permissions/login',{method:'POST',headers:{origin},redirect:'manual',body:new URLSearchParams({password})});
  assert.equal(login.status,303);
  const cookie = login.headers.getSetCookie()[0].split(';')[0];
  const api = async (path,payload) => {
    const res = await fetch(base+'/v2/permissions/api/'+path,{
      headers:{origin,cookie,'content-type':'application/json'},
      ...(payload ? {method:'POST',body:JSON.stringify(payload)} : {})
    });
    return res.json();
  };
  const key = syntheticPasskey();
  const reg = await api('register/options',{});
  const registered = await api('register/verify',{challenge_id:reg.challenge_id,response:key.registration(reg.optionsJSON.challenge)});
  assert.equal(registered.error,undefined);
  const state = await api('state');
  assert.deepEqual(state.memory_projects.map(p=>p.name),['Synthetic','Second']);
  const ids = Object.fromEntries(state.memory_projects.flatMap(p=>p.clients.map(c=>[c.client_id,c.id])));
  assert.ok(!JSON.stringify(state).includes(sha(tokens.chatgpt)));
  async function proof(payload) {
    const options = await api('approve/options',payload);
    assert.equal(options.error,undefined);
    return {challenge_id:options.challenge_id,response:key.assertion(options.optionsJSON.challenge,++counter),
      kind:options.kind,...(payload.import_session ? payload : {})};
  }
  async function approve(id) {
    const result = await api('approve/verify',await proof({memory_id:ids[id]}));
    assert.equal(result.id,ids[id],JSON.stringify(result));
  }
  async function rpc(client,method,params={},path='/v2/collaboration/mcp',extra={}) {
    const res = await fetch(base+path,{method:'POST',headers:{authorization:'Bearer '+tokens[client],'content-type':'application/json',...extra},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
    const payload = await res.json();
    if (!res.ok) return {error:payload.error,status:res.status};
    if (payload.error) return {error:payload.error.message};
    if (payload.result.isError) return {error:payload.result.content[0].text};
    return payload.result.structuredContent ?? payload.result;
  }
  const call = (client,name,args={}) => rpc(client,'tools/call',{name:'rian_v2_memory_'+name,arguments:args});
  return {api,ids,approve,proof,rpc,call,dir,config,db,tokens,base,cookie,key,server:service.server,
    advance:ms=>{now+=ms;},restart:async()=>{await stop();await start();}};
}

test('memory mobile entry uses first-party cookies, verifies login and keeps grants separate',async t=>{
  const f=await fixture(t,true), root=f.base+'/v2/permissions';
  const request=(route,body={},cookie='',from=origin)=>fetch(root+'/api/'+route,{
    method:'POST',headers:{'content-type':'application/json',origin:from,cookie},body:JSON.stringify(body)});
  const entry=await fetch(root+'/mobile');
  assert.equal(entry.status,200);
  assert.match(await entry.text(),/memory-mobile-entry/);
  assert.equal(entry.headers.has('set-cookie'),false);
  assert.deepEqual(await (await request('session')).json(),{active:false});
  assert.deepEqual(await f.api('session',{}),{active:true});
  assert.equal((await request('session',{},f.cookie,'https://wrong.example.test')).status,403);
  const event='passkey-event/login/phone/signed';
  assert.equal((await request(event)).status,204);
  assert.equal((await request(event,{response:'not accepted'})).status,400);
  assert.equal((await request(event+'-unknown')).status,400);
  assert.equal((await request(event,{},'','https://wrong.example.test')).status,403);
  assert.equal((await request('state')).ok,false);
  assert.deepEqual(await (await request('session')).json(),{active:false});
  for(const mode of ['no-uv','wrong-origin','valid']){
    const start=await request('login/options');
    const flow=start.headers.getSetCookie()[0].split(';')[0];
    const {challenge_id,optionsJSON}=await start.json();
    assert.equal(optionsJSON.rpId,'center.example.test');
    assert.equal(optionsJSON.userVerification,'required');
    const proof={challenge_id,response:f.key.assertion(optionsJSON.challenge,1,{
      uv:mode!=='no-uv',clientOrigin:mode==='wrong-origin'?'https://wrong.example.test':origin})};
    const res=await request('login/verify',proof,flow);
    if(mode!=='valid'){assert.equal(res.ok,false);assert.equal(res.headers.has('set-cookie'),false);continue;}
    assert.equal(res.status,200);
    const sc=res.headers.getSetCookie()[0];
    assert.match(sc,/Secure; HttpOnly; SameSite=Strict/);
    const login=sc.split(';')[0];
    assert.deepEqual(await (await request('session',{},login)).json(),{active:true});
    const state=await (await fetch(root+'/api/state',{headers:{cookie:login}})).json();
    assert.equal(state.auth_method,'passkey');
    assert.ok(state.memory_projects.flatMap(p=>p.clients).every(c=>!c.expires_at));
    assert.equal((await request('login/verify',proof,flow)).status,409);
    const open=await (await request('approve/options',{memory_id:f.ids.claude},login)).json();
    assert.equal(open.optionsJSON.userVerification,'required');
    assert.deepEqual(open.optionsJSON.allowCredentials.map(k=>k.id),[f.key.id]);
    const approval={kind:open.kind,challenge_id:open.challenge_id,response:f.key.assertion(open.optionsJSON.challenge,2)};
    assert.equal((await request('approve/verify',approval,f.cookie)).status,409);
    assert.equal((await request('approve/verify',approval,login)).status,200);
    assert.equal((await request('approve/verify',approval,login)).status,409);
    const summary=await f.api('state');
    assert.deepEqual(summary.memory_projects.flatMap(p=>p.clients).filter(c=>c.expires_at).map(c=>c.id),[f.ids.claude]);
  }
});

test('existing owner ceremony binds exact project, client, duration and single-use proof',async t=>{
  const f=await fixture(t);
  for(const who of ['owner','device','gemini'])assert.equal((await f.rpc(who,'tools/list')).status,403);
  const stale=await f.proof({memory_id:f.ids.gemini});
  await f.api('memory/revoke',{memory_id:f.ids.gemini});
  assert.equal((await f.api('approve/verify',stale)).error,'MEMORY_SCOPE_CHANGED');
  const fresh=await f.proof({memory_id:f.ids.gemini});
  assert.equal((await f.api('approve/verify',fresh)).id,f.ids.gemini);
  assert.equal((await f.api('approve/verify',fresh)).error,'CHALLENGE_NOT_FOUND');
  const catalog=await f.rpc('gemini','tools/list');
  assert.deepEqual(catalog.tools.map(t=>t.name),['rian_v2_memory_resume','rian_v2_memory_history','rian_v2_memory_review']);
  assert.equal((await f.call('gemini','append')).error,'Unknown tool');
  assert.equal((await f.rpc('gemini','tools/list',{},undefined,{origin:'https://elsewhere.invalid'})).status,403);
  assert.ok((await f.rpc('gemini','tools/list',{},'/v2/mcp')).error);
  await f.api('memory/revoke',{memory_id:f.ids.gemini});
  assert.equal((await f.call('gemini','history')).status,403);
  await f.approve('claude');
  const originalToken=f.config.collaboration[0].clients[2].tokenSha256;
  const modified=structuredClone(f.config);
  modified.collaboration[0].clients[2].permissions.push('review');
  const alternate=createStagingService({store:f.db,config:modified});
  alternate.server.listen(0,'127.0.0.1');
  await once(alternate.server,'listening');
  try{
    const res=await fetch('http://127.0.0.1:'+alternate.server.address().port+'/v2/collaboration/mcp',{
      method:'POST',headers:{authorization:'Bearer '+f.tokens.claude,'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/list'})
    });
    assert.equal(res.status,403,'an existing approval cannot be used for expanded permissions');
  }finally{await new Promise(resolve=>alternate.server.close(resolve));}
  f.advance(600000);
  assert.equal((await f.call('claude','history')).status,403);
  assert.throws(()=>stagingConfigFromEnv({RIAN_STAGE_COLLABORATION_JSON:'[]'}),/REQUIRES_OWNER_CENTER/);
  const invalid=structuredClone(f.config);
  invalid.collaboration[0].clients[0].tokenSha256=sha(f.tokens.owner);
  assert.throws(()=>createStagingService({store:f.db,config:invalid}),/DUPLICATE_MEMORY_CREDENTIAL/);
  invalid.collaboration[0].clients[0].tokenSha256=originalToken;
  assert.throws(()=>createStagingService({store:f.db,config:invalid}),/DUPLICATE_MEMORY_CREDENTIAL/);
});

test('approved session import, parallel retries, blind project boundaries, cross-review and durable resume',async t=>{
  const f=await fixture(t);
  for(const who of ['chatgpt','claude','gemini','codex','other'])await f.approve(who);
  const proof=await f.proof({import_session:session});
  const changed=structuredClone(session);
  changed.records[0].content='tampered';
  assert.equal((await f.api('approve/verify',{...proof,import_session:changed})).error,'MEMORY_SCOPE_CHANGED');
  const publish=async data=>f.api('approve/verify',await f.proof({import_session:data}));
  assert.equal((await publish(session)).added,1);
  assert.equal((await publish(session)).added,0);
  assert.equal((await publish(changed)).error,'MEMORY_REQUEST_CONFLICT');
  assert.equal((await f.call('claude','resume')).records[0].item.text,session.records[0].content);
  const analysis={request_key:'analysis-1',kind:'analysis',text:'Synthetic finding',evidence:['demo@v1']};
  const attempts=await Promise.all([1,2,3].map(()=>f.call('chatgpt','append',analysis)));
  assert.equal(attempts.filter(a=>a.duplicate).length,2);
  assert.ok(attempts.every(a=>a.revision===2));
  assert.equal((await f.call('chatgpt','append',{...analysis,text:'changed'})).error,'MEMORY_REQUEST_CONFLICT');
  assert.equal((await f.call('chatgpt','append',{...analysis,author:'claude'})).error,'INVALID_ARGUMENTS');
  assert.equal((await f.call('chatgpt','append',{...analysis,text:'Bearer '+random()})).error,'SENSITIVE_INPUT');
  const review={request_key:'check',review_of:2,verdict:'needs_evidence',text:'Missing raw evidence'};
  assert.equal((await f.call('chatgpt','review',review)).error,'INDEPENDENT_REVIEW_REQUIRED');
  assert.equal((await f.call('other','review',review)).error,'ANALYSIS_NOT_FOUND');
  assert.equal((await f.call('other','resume')).head,0);
  assert.equal((await f.call('other','history',{project:'RIAN'})).error,'INVALID_ARGUMENTS');
  assert.equal((await f.call('gemini','review',review)).revision,3);
  const first=await f.call('codex','history',{limit:1});
  assert.equal(first.next_after,1);
  const task={task_id:'collect',kind:'task',text:'Collect evidence'};
  for(const status of ['open','blocked','done'])await f.call('claude','append',{...task,request_key:status,status});
  const file={kind:'report',artifact_id:'r1',version:'v1',text:'Report',request_key:'report'};
  assert.equal((await f.call('claude','append',file)).error,'INVALID_ARGUMENTS');
  assert.equal((await f.call('claude','append',{...file,sha256:sha('synthetic')})).revision,7);
  const rest=await f.call('codex','history',{after:first.next_after,through:first.through});
  assert.deepEqual(rest.records.map(r=>r.revision),[2,3]);
  assert.equal(rest.next_after,null);
  assert.equal(rest.records[1].author.provider,'gemini');
  assert.throws(()=>f.db.db.exec('UPDATE memory_events SET kind=kind'),/IMMUTABLE_MEMORY/);
  assert.throws(()=>f.db.db.exec('DELETE FROM memory_events'),/IMMUTABLE_MEMORY/);
  assert.ok(f.db.db.prepare('SELECT cipher FROM memory_events').all().every(r=>!Buffer.from(r.cipher).includes('Synthetic finding')));
  assert.doesNotMatch(JSON.stringify(f.db.db.prepare('SELECT * FROM audit').all()),/Synthetic finding|Missing raw evidence/);
  await f.restart();
  const resumed=await f.call('codex','resume');
  assert.deepEqual(resumed.records.map(r=>r.revision),[1,2,3,6,7]);
  assert.equal(resumed.records[3].item.status,'done');
  assert.equal((await f.call('codex','history',{kind:'task'})).records.length,3);
  assert.ok((await f.call('chatgpt','append',analysis)).duplicate);
  await f.call('claude','append',{...file,request_key:'report2',version:'v2',sha256:sha('synthetic2')});
  await f.call('claude','append',{...analysis,text:'A second perspective'});
  const snapshot=await f.call('codex','resume');
  assert.deepEqual(snapshot.records.filter(r=>r.item.kind==='analysis').map(r=>r.author.provider),['chatgpt','claude']);
  assert.deepEqual(snapshot.records.filter(r=>r.item.kind==='report').map(r=>r.item.version),['v2']);
  assert.deepEqual((await f.call('codex','history',{kind:'report'})).records.map(r=>r.item.version),['v1','v2']);
});

test('web OAuth binds the registered callback, PKCE, project, owner browser and grant generation',async t=>{
  const f=await fixture(t,true);
  const resource=origin+'/v2/collaboration/mcp';
  const discovery=await fetch(f.base+'/.well-known/oauth-protected-resource/v2/collaboration/mcp');
  assert.equal((await discovery.json()).resource,resource);
  const meta=await (await fetch(f.base+'/.well-known/oauth-authorization-server')).json();
  assert.deepEqual(meta.scopes_supported,['project:memory','offline_access']);
  const endpoint=f.base+'/v2/collaboration/oauth/';
  const register=redirect=>fetch(endpoint+'register',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({redirect_uris:[redirect]})});
  const chat='https://chatgpt.com/connector_platform_oauth_redirect',claude='https://claude.ai/api/mcp/auth_callback';
  assert.equal((await register(chat)).status,400);
  await f.approve('web-chat');
  await f.approve('web-claude');
  assert.equal((await register('https://chatgpt.com/connector/oauth/unknown')).status,400);
  const grant=async (redirect_uri,offline)=>{
    const {client_id}=await (await register(redirect_uri)).json();
    const verifier=random(),state=random();
    const params=new URLSearchParams({client_id,resource,redirect_uri,state,response_type:'code',
      scope:offline?'project:memory offline_access':'project:memory',
      code_challenge_method:'S256',code_challenge:createHash('sha256').update(verifier).digest('base64url')});
    const begin=await fetch(endpoint+'authorize?'+params,{redirect:'manual'});
    assert.equal(begin.status,303);
    const flow=begin.headers.getSetCookie()[0].split(';')[0];
    const cookie=f.cookie+'; '+flow;
    const page=await (await fetch(f.base+'/v2/permissions',{headers:{cookie}})).text();
    const id=page.match(/id="consent-memory" data-id="([\w-]+)"/)?.[1];
    assert.ok(id);
    const consent=async browser=>fetch(f.base+'/v2/permissions/api/memory/consent',{method:'POST',
      headers:{cookie:browser,origin,'content-type':'application/json'},body:JSON.stringify({id})});
    assert.equal((await consent(f.cookie)).status,400);
    const callback=new URL((await (await consent(cookie)).json()).redirect);
    assert.equal(callback.origin+callback.pathname,redirect_uri);
    assert.equal(callback.searchParams.get('state'),state);
    assert.equal((await consent(cookie)).status,400);
    const exchange=values=>fetch(endpoint+'token',{method:'POST',body:new URLSearchParams({client_id,resource,...values})});
    const input={grant_type:'authorization_code',redirect_uri,code:callback.searchParams.get('code'),code_verifier:verifier};
    assert.equal((await exchange({...input,code_verifier:random()})).status,400);
    const issued=await (await exchange(input)).json();
    assert.ok(issued.access_token);
    assert.equal((await exchange(input)).status,400);
    return {issued,refresh:refresh_token=>exchange({grant_type:'refresh_token',refresh_token})};
  };
  const first=await grant(chat,true),second=await grant(claude,false);
  assert.equal(second.issued.refresh_token,undefined);
  f.tokens.chat=first.issued.access_token;
  f.tokens.web=second.issued.access_token;
  const result=await f.call('chat','append',{kind:'analysis',request_key:'test',text:'web contribution'});
  assert.equal(result.revision,1);
  assert.equal((await f.call('web','resume')).records[0].author.provider,'chatgpt');
  assert.equal((await f.call('web','append')).error,'Unknown tool');
  // These are protocol identities in a fixture, not claims about running applications.
  await f.approve('claude');
  await f.approve('antigravity');
  for (const who of ['claude','antigravity']) {
    const shared=await f.call(who,'resume');
    assert.equal(shared.records[0].item.text,'web contribution');
    const receipt=await f.call(who,'append',{kind:'analysis',request_key:'test',text:who+' fixture observation'});
    assert.equal(receipt.duplicate,false);
  }
  for (const who of ['chat','claude','antigravity']) {
    const records=(await f.call(who,'history')).records;
    assert.deepEqual(records.map(r=>r.author.provider),['chatgpt','claude','antigravity']);
  }
  await f.api('memory/revoke',{memory_id:f.ids.antigravity});
  assert.equal((await f.call('antigravity','resume')).status,401);
  assert.equal((await f.call('claude','resume')).head,3);
  assert.equal((await second.refresh(first.issued.refresh_token)).status,400);
  await f.api('memory/revoke',{memory_id:f.ids['web-claude']});
  assert.equal((await f.call('web','history')).status,401);
  await f.approve('web-claude');
  assert.equal((await f.call('web','history')).status,401);
  f.advance(1800000);
  assert.equal((await f.call('chat','history')).status,401);
  const renewed=await (await first.refresh(first.issued.refresh_token)).json();
  assert.equal((await first.refresh(first.issued.refresh_token)).status,400);
  f.tokens.chat=renewed.access_token;
  assert.equal((await f.call('chat','resume')).head,3);
  f.advance(1800000);
  assert.equal((await first.refresh(renewed.refresh_token)).status,400);

  // Friendly browser HTML guidance when owner grant is expired or client_id is stale after config update,
  // without issuing cookies/codes or loosening non-HTML/unknown-redirect validation.
  const chatParams = (cid, redir=chat) => new URLSearchParams({
    client_id:cid, resource, redirect_uri:redir, state:random(), response_type:'code',
    scope:'project:memory', code_challenge_method:'S256', code_challenge:createHash('sha256').update(random()).digest('base64url')
  });
  const expiredHtml = await fetch(endpoint+'authorize?'+chatParams('rian.memory.'+f.ids['web-chat']),{
    headers:{accept:'text/html'}, redirect:'manual'
  });
  assert.equal(expiredHtml.status,403);
  assert.equal(expiredHtml.headers.has('set-cookie'),false);
  assert.match(expiredHtml.headers.get('content-type')||'',/text\/html/);
  const expiredBody = await expiredHtml.text();
  assert.match(expiredBody,/연결 승인 기간이 만료되었습니다/);
  assert.match(expiredBody,/\/v2\/permissions/);
  assert.doesNotMatch(expiredBody,/Synthetic|memory-lab/);

  const staleHtml = await fetch(endpoint+'authorize?'+chatParams('rian.memory.'+'0'.repeat(64)),{
    headers:{accept:'text/html'}, redirect:'manual'
  });
  assert.equal(staleHtml.status,403);
  assert.equal(staleHtml.headers.has('set-cookie'),false);
  assert.match(await staleHtml.text(),/연결 설정이 갱신되어 재등록이 필요합니다/);

  const nonHtml = await fetch(endpoint+'authorize?'+chatParams('rian.memory.'+f.ids['web-chat']),{redirect:'manual'});
  assert.equal(nonHtml.status,400);
  assert.deepEqual(await nonHtml.json(),{error:'invalid_request'});

  const unknownRedir = await fetch(endpoint+'authorize?'+chatParams('rian.memory.'+f.ids['web-chat'],'https://evil.example/cb'),{
    headers:{accept:'text/html'}, redirect:'manual'
  });
  assert.equal(unknownRedir.status,400);
  assert.deepEqual(await unknownRedir.json(),{error:'invalid_request'});
});

function cliEnv(user,token){
  const env={USERPROFILE:user,LOCALAPPDATA:user,APPDATA:user,RIAN_MEMORY_TOKEN:token,NO_COLOR:'1'};
  for(const key of ['SystemRoot','Path','TEMP','TMP','ComSpec','PATHEXT','WINDIR'])if(process.env[key])env[key]=process.env[key];
  return env;
}
const claude=process.env.RIAN_TEST_CLAUDE_CLI;
if(claude)test('Claude Code checks the scoped HTTP connection with no model request',async t=>{
  const f=await fixture(t);
  await f.approve('claude');
  const user=join(f.dir,'profile'),work=join(f.dir,'workspace'),settings=join(user,'.claude');
  mkdirSync(work);
  mkdirSync(settings,{recursive:true});
  const config={mcpServers:{'rian-memory':{type:'http',url:f.base+'/v2/collaboration/mcp',
    headers:{Authorization:'Bearer ${RIAN_MEMORY_TOKEN}'}}}};
  writeFileSync(join(settings,'.claude.json'),JSON.stringify(config));
  const env={...cliEnv(user,f.tokens.claude),CLAUDE_CONFIG_DIR:settings,
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:'1',DISABLE_AUTOUPDATER:'1'};
  const {stdout,stderr}=await promisify(execFile)(claude,['mcp','list'],{cwd:work,env,timeout:30000,windowsHide:true});
  const report=(stdout+stderr).replaceAll(f.tokens.claude,'[redacted]');
  t.diagnostic(report.trim().slice(0,500));
  assert.match(report,/rian-memory.*\bConnected\b/);
});

const codex=process.env.RIAN_TEST_CODEX_CLI;
if(codex)test('Codex app-server lists only the tools granted to its own MCP credential',async t=>{
  const f=await fixture(t);
  await f.approve('codex');
  const user=join(f.dir,'profile'),work=join(f.dir,'workspace');
  mkdirSync(join(user,'.codex'),{recursive:true});
  mkdirSync(work);
  const child=spawn(codex,['app-server','-c','mcp_servers.rian_memory.url="'+f.base+'/v2/collaboration/mcp"',
    '-c','mcp_servers.rian_memory.bearer_token_env_var="RIAN_MEMORY_TOKEN"','-c','analytics.enabled=false'],
    {cwd:work,env:cliEnv(user,f.tokens.codex),windowsHide:true,timeout:20000,stdio:['pipe','pipe','ignore']});
  const send=value=>child.stdin.write(JSON.stringify(value)+'\n');
  const lines=createInterface({input:child.stdout});
  send({id:1,method:'initialize',params:{clientInfo:{name:'rian_test',version:'1.0.0'},capabilities:{experimentalApi:true}}});
  try{
    for await(const line of lines){
      const rpc=JSON.parse(line);
      if(rpc.id===1){
        assert.equal(rpc.error,undefined);
        send({method:'initialized',params:{}});
        send({id:2,method:'mcpServerStatus/list',params:{serverName:'rian_memory',detail:'toolsAndAuthOnly'}});
      }else if(rpc.id===2){
        assert.equal(rpc.error,undefined);
        const remote=rpc.result.data.find(x=>x.name==='rian_memory');
        assert.ok(remote);
        const names=Object.values(remote.tools).map(x=>x.name).sort();
        t.diagnostic('Codex tools: '+names.join(', '));
        assert.deepEqual(names,['rian_v2_memory_history','rian_v2_memory_resume']);
        return;
      }
    }
    assert.fail('Codex closed before returning the tool catalog');
  }finally{
    lines.close();
    child.stdin.end();
    if(child.exitCode===null)await once(child,'exit');
  }
});

const gemini = process.env.RIAN_TEST_GEMINI_CLI;
if (gemini) test('Gemini CLI connects to the approved Commander HTTP endpoint and pings it without inference',async t=>{
  const f=await fixture(t);
  await f.approve('gemini');
  const user=join(f.dir,'profile'),work=join(f.dir,'workspace'),settings=join(user,'.gemini');
  mkdirSync(work);
  mkdirSync(settings,{recursive:true});
  const config={mcpServers:{'rian-memory':{httpUrl:f.base+'/v2/collaboration/mcp',
    headers:{Authorization:'Bearer ${RIAN_MEMORY_TOKEN}'},trust:false}},telemetry:{enabled:false}};
  writeFileSync(join(settings,'settings.json'),JSON.stringify(config));
  writeFileSync(join(settings,'trustedFolders.json'),JSON.stringify({[work]:'TRUST_FOLDER'}));
  const methods=[];
  f.server.prependListener('request',req=>{
    if(req.url!=='/v2/collaboration/mcp'||req.method!=='POST')return;
    const chunks=[];
    req.on('data',chunk=>chunks.push(chunk));
    req.on('end',()=>methods.push(JSON.parse(Buffer.concat(chunks).toString()).method));
  });
  const env={...cliEnv(user,f.tokens.gemini),GEMINI_CLI_HOME:user,GEMINI_CLI_NO_RELAUNCH:'1',GEMINI_TELEMETRY_ENABLED:'false'};
  const {stdout,stderr}=await promisify(execFile)(process.execPath,[gemini,'mcp','list'],{cwd:work,env,timeout:30000});
  const report=(stdout+stderr).replaceAll(f.tokens.gemini,'[redacted]');
  t.diagnostic(report.trim().slice(0,500));
  t.diagnostic('Commander received '+methods.join(', '));
  assert.match(report,/\bConnected\b/);
  assert.ok(methods.includes('initialize')&&methods.includes('notifications/initialized')&&methods.includes('ping'));
  // Optional pinned Gemini bundle. The CLI list command itself stops after ping.
  if(!process.env.RIAN_TEST_GEMINI_CLIENT)return;
  const {Client,createTransport}=await import(pathToFileURL(process.env.RIAN_TEST_GEMINI_CLIENT).href);
  const client=new Client({name:'rian-synthetic',version:'1.0.0'});
  const transport=await createTransport('rian-memory',{
    httpUrl:config.mcpServers['rian-memory'].httpUrl,headers:{Authorization:'Bearer '+f.tokens.gemini},trust:false
  },false,{isTrustedFolder:()=>true,sanitizationConfig:{enableEnvironmentVariableRedaction:true,
    allowedEnvironmentVariables:[],blockedEnvironmentVariables:[]}});
  await client.connect(transport);
  try{
    const {tools}=await client.listTools();
    assert.deepEqual(tools.map(t=>t.name),['rian_v2_memory_resume','rian_v2_memory_history','rian_v2_memory_review']);
    await f.approve('claude');
    const source=await f.call('claude','append',{request_key:'analysis',kind:'analysis',text:'2 + 2 = 4'});
    const context=await client.callTool({name:'rian_v2_memory_resume',arguments:{}});
    assert.equal(context.structuredContent.records[0].item.text,'2 + 2 = 4');
    const response=await client.callTool({name:'rian_v2_memory_review',arguments:{
      request_key:'review',review_of:source.revision,verdict:'agree',text:'Four items counted independently.'}});
    assert.equal(response.structuredContent.revision,2);
    assert.equal((await f.call('claude','history')).records[1].author.provider,'gemini');
    t.diagnostic('Gemini MCP client: tools/list, resume, review, peer readback passed');
  }finally{await client.close();}
});
