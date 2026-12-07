/**
 * Unified approval in the real Owner Gateway (gateway.ts) under Node: OAuth client -> MCP request -> owner center
 * login -> click / password / auto decisions. Only the EEM relay is a stand-in (it records every call and whether
 * it carried the owner-approval proof). Time is moved with a clock offset, never by waiting.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,generateKeyPairSync} from 'node:crypto';
import {loadOwnerSso,issueOwnerAssertion,verifyOwnerAssertion} from './owner-sso.mjs';

const ORIGIN='https://gw.example.test',PASSWORD=randomBytes(24).toString('base64url');
const BACKEND='https://rian-commander-relay-production.up.railway.app/mcp/eemf-owner';
const realNow=Date.now;let skew=0;Date.now=()=>realNow()+skew;
const relayCalls=[];
// Sign-in once: the gateway trusts a V2 permission center (STAGE) and may open it; both sides hold only their own key.
const STAGE='https://stage.example.test';
const ed=()=>{const k=generateKeyPairSync('ed25519');return {pub:k.publicKey.export({type:'spki',format:'der'}).toString('base64url'),key:k.privateKey.export({type:'pkcs8',format:'der'}).toString('base64url')};};
const gwKeys=ed(),stageKeys=ed();
const SSO_JSON=JSON.stringify({signingKey:gwKeys.key,audiences:[{origin:STAGE,accept:STAGE+'/v2/permissions/sso',label:'Mac 권한 관리센터'}],
  trust:[{iss:STAGE,publicKey:stageKeys.pub,sub:'A/oa'}]});
const realFetch=globalThis.fetch;
globalThis.fetch=async(url,init={})=>{
  if(String(url)!==BACKEND)return realFetch(url,init);
  const body=JSON.parse(init.body),h=new Headers(init.headers);
  relayCalls.push({name:body.params.name,args:body.params.arguments,approved:h.has('x-rian-eemf-approved')});
  const text=JSON.stringify({ok:true,result:{exit_code:0,stdout:'ok',content:'x',entries:[]}});
  return new Response(JSON.stringify({jsonrpc:'2.0',id:1,result:{content:[{type:'text',text}]}}),{headers:{'content-type':'application/json'}});
};
let handler=null;
globalThis.Bun={env:{RIAN_GATEWAY_PUBLIC_URL:ORIGIN,RIAN_OAUTH_SIGNING_SECRET:randomBytes(40).toString('base64url'),RIAN_OWNER_PASSWORD:PASSWORD,
  RIAN_EEMF_BACKEND_URL:BACKEND,RIAN_EEMF_GATEWAY_TOKEN:randomBytes(40).toString('base64url'),RIAN_EEMF_APPROVAL_SECRET:randomBytes(40).toString('base64url'),RIAN_OWNER_SSO_JSON:SSO_JSON},
  serve(o){handler=o.fetch;return {};}};
const gw=await import('./gateway.ts');
assert.ok(handler,'the gateway registered its request handler');

const call=(path,{method='GET',headers={},form=null,json=null}={})=>handler(new Request(ORIGIN+path,{method,redirect:'manual',
  headers:{...(form?{'content-type':'application/x-www-form-urlencoded'}:{}),...(json?{'content-type':'application/json'}:{}),...headers},
  ...(form?{body:new URLSearchParams(form).toString()}:{}),...(json?{body:JSON.stringify(json)}:{})}));
const cookieOf=(r,name)=>r.headers.getSetCookie().find(c=>c.startsWith(name+'='));
const csrfIn=html=>/name="csrf" value="([^"]+)"/.exec(html)?.[1];

async function oauthClient(redirect){
  const reg=await (await call('/oauth/register',{method:'POST',json:{redirect_uris:[redirect]}})).json();
  const verifier=randomBytes(40).toString('base64url'),challenge=createHash('sha256').update(verifier).digest('base64url');
  const q=new URLSearchParams({response_type:'code',client_id:reg.client_id,redirect_uri:redirect,scope:'eemf:operate',code_challenge:challenge,code_challenge_method:'S256',resource:ORIGIN+'/mcp',state:'s'});
  const page=await (await call('/oauth/authorize?'+q)).text();
  const request=/name="request" value="([^"]+)"/.exec(page)[1].replaceAll('&amp;','&');
  const back=await call('/oauth/approve',{method:'POST',form:{request,password:PASSWORD}});
  const code=new URL(back.headers.get('location')).searchParams.get('code');
  const tok=await (await call('/oauth/token',{method:'POST',form:{grant_type:'authorization_code',code,code_verifier:verifier,client_id:reg.client_id,redirect_uri:redirect,resource:ORIGIN+'/mcp'}})).json();
  assert.ok(tok.access_token,'OAuth token issued');
  return async(name,args)=>{
    const r=await (await call('/mcp',{method:'POST',headers:{authorization:'Bearer '+tok.access_token},json:{jsonrpc:'2.0',id:1,method:'tools/call',params:{name,arguments:args}}})).json();
    return r.result.isError?{error:r.result.content[0].text}:JSON.parse(r.result.content[0].text);
  };
}
async function ownerLogin(extra={}){
  const first=await call('/operator');
  const loginCookie=cookieOf(first,'__Host-rian_owner_login').split(';')[0];
  const r=await call('/operator/login',{method:'POST',headers:{cookie:loginCookie,origin:ORIGIN},form:{csrf:csrfIn(await first.text()),password:PASSWORD,minutes:'60',...extra}});
  assert.equal(r.status,200,'owner logged in');
  const set=cookieOf(r,'__Host-rian_owner_portal');
  return {cookie:set.split(';')[0],set,login:cookieOf(first,'__Host-rian_owner_login')};
}
const page=async(o,path='/operator')=>{const r=await call(path,{headers:{cookie:o.cookie}});return {status:r.status,html:await r.text()};};
async function post(o,path,form,{origin=ORIGIN,csrf}={}){
  const token=csrf??csrfIn((await page(o)).html);
  const r=await call(path,{method:'POST',headers:{cookie:o.cookie,...(origin?{origin}:{})},form:{csrf:token,...form}});
  return {status:r.status,html:await r.text()};
}
const idOf=url=>url.slice(url.lastIndexOf('/')+1);
function reset(){gw.approvalPolicy.mode='ASK';gw.autoGrants.clear();relayCalls.length=0;skew=0;}

const A=await oauthClient('https://chatgpt.com/connector_platform_oauth_redirect');
const B=await oauthClient('https://claude.ai/api/mcp/auth_callback');
const cmd=(argv,cwd='Documents')=>({argv,cwd,timeout:30});

test('login approves nothing; a logged-in owner approves a pending job by click, once, without a password',async()=>{
  reset();
  const job=await A('rian_eemf_request_command',cmd(['python','--version']));
  assert.equal(job.status,'PENDING_APPROVAL');assert.equal(job.owner_mode,'ASK');
  const o=await ownerLogin();
  assert.match(o.set,/HttpOnly/);assert.match(o.set,/SameSite=Lax/);assert.match(o.login,/SameSite=Strict/);
  assert.equal(relayCalls.length,0,'logging in ran nothing');
  const view=await page(o,new URL(job.approval_url).pathname);
  assert.equal(view.status,200);assert.match(view.html,/승인하고 실행/);
  assert.doesNotMatch(view.html,/name="password"/,'an ordinary job asks no password in a logged-in session');
  const anonymous=await (await call(new URL(job.approval_url).pathname)).text();
  assert.match(anonymous,/name="password"/,'without a session the password page stays');
  const done=await post(o,'/operator/decide',{action_id:job.action_id,decision:'approve'});
  assert.equal(done.status,200);assert.match(done.html,/실행했습니다/);
  assert.deepEqual(relayCalls.map(c=>[c.name,c.approved]),[['rian_eemf_run_command',true]]);
  assert.equal((await A('rian_eemf_action_status',{action_id:job.action_id})).status,'COMPLETE');
  const again=await post(o,'/operator/decide',{action_id:job.action_id,decision:'approve'});
  assert.equal(again.status,409,'a replayed approval runs nothing');assert.equal(relayCalls.length,1);
});

test('the existing password approval page still works without a session',async()=>{
  reset();
  const job=await A('rian_eemf_request_command',cmd(['git','--version']));
  const html=await (await call(new URL(job.approval_url).pathname)).text();
  const request=/name="request" value="([^"]+)"/.exec(html)[1];
  const r=await call('/action/approve',{method:'POST',headers:{origin:ORIGIN},form:{request,approval_mode:'once',password:PASSWORD}});
  assert.equal(r.status,200);assert.equal(relayCalls.length,1);assert.ok(relayCalls[0].approved);
});

test('a decision needs a live owner session, the gateway origin and a CSRF ticket of that same session',async()=>{
  reset();
  const o1=await ownerLogin(),o2=await ownerLogin();
  const job=await A('rian_eemf_request_command',cmd(['node','--version']));
  const form={action_id:job.action_id,decision:'approve'};
  assert.equal((await call('/operator/decide',{method:'POST',headers:{origin:ORIGIN},form:{csrf:'x.y',...form}})).status,401,'no session');
  assert.equal((await post(o1,'/operator/decide',form,{origin:'https://evil.example'})).status,403,'foreign origin');
  assert.equal((await post(o1,'/operator/decide',form,{origin:null})).status,403,'no origin');
  const other=csrfIn((await page(o2)).html);
  assert.equal((await post(o1,'/operator/decide',form,{csrf:other})).status,403,'CSRF ticket of another session');
  assert.equal((await post(o1,'/operator/decide',form,{csrf:'forged.ticket'})).status,403,'forged ticket');
  skew=61*60*1000;
  const expired=await post(o1,'/operator/decide',form,{csrf:'any.thing'});
  assert.equal(expired.status,401,'after the login expires the click is refused');assert.match(expired.html,/로그인이 만료/);
  skew=0;
  assert.equal(relayCalls.length,0);
  const denied=await post(o1,'/operator/decide',{action_id:job.action_id,decision:'deny'});
  assert.equal(denied.status,200);assert.equal(relayCalls.length,0,'deny runs nothing');
  assert.equal((await A('rian_eemf_action_status',{action_id:job.action_id})).status,'DENIED');
});

test('high-risk work needs the password on that job, even right after login',async()=>{
  reset();
  for(const argv of [['powershell','-Command','Get-Date'],['cmd','/c','dir'],['python','-c','print(1)'],['node','-e','1'],['git','push','origin','main'],
    ['python','-m','pip','install','x'],['npm','install'],['python','boot.py','https://example.test/x'],['python','show.py','token.txt'],['C:\\Windows\\System32\\reg.exe','query','HKLM']])
    assert.ok(gw.riskOf('rian_eemf_run_command',{argv}),argv.join(' '));
  for(const argv of [['git','-c','core.pager=calc','log'],['python3.11','-c','1'],['git','--exec-path=x','status']])
    assert.ok(gw.riskOf('rian_eemf_run_command',{argv}),argv.join(' '));
  for(const argv of [['python','--version'],['git','status'],['python','-m','pytest','-q'],['npm','test'],['git','log','-p'],['pytest','-q','-x']])
    assert.equal(gw.riskOf('rian_eemf_run_command',{argv}),'',argv.join(' '));
  assert.ok(gw.riskOf('rian_eemf_write_file',{path:'Documents/run.ps1'}));
  assert.equal(gw.riskOf('rian_eemf_write_file',{path:'Documents/notes.md'}),'');
  const o=await ownerLogin();
  const job=await A('rian_eemf_request_command',cmd(['git','push','origin','main'],'Documents/repo'));
  assert.match((await page(o,new URL(job.approval_url).pathname)).html,/name="password" maxlength="299" autocomplete="current-password" required/);
  assert.equal((await post(o,'/operator/decide',{action_id:job.action_id,decision:'approve'})).status,401,'no click approval for high-risk work');
  assert.equal((await post(o,'/operator/decide',{action_id:job.action_id,decision:'approve',password:'wrong-password-wrong-password'})).status,401);
  assert.equal(relayCalls.length,0);
  assert.equal((await post(o,'/operator/decide',{action_id:job.action_id,decision:'approve',password:PASSWORD})).status,200);
  assert.equal(relayCalls.length,1);
});

test('DENY blocks new jobs, sessions and approvals; reads still work; no MCP tool can read or change the mode',async()=>{
  reset();
  const o=await ownerLogin();
  const before=await A('rian_eemf_request_command',cmd(['python','--version']));
  assert.equal((await post(o,'/operator/policy',{mode:'DENY'})).status,200);
  assert.equal(gw.approvalPolicy.mode,'DENY');
  assert.match((await A('rian_eemf_request_command',cmd(['python','--version']))).error,/OWNER_POLICY_DENY/);
  assert.match((await A('rian_eemf_request_write',{path:'Documents/a.md',content:'x'})).error,/OWNER_POLICY_DENY/);
  assert.match((await A('rian_eemf_request_trusted_session',{profile:'dev-version-checks-v1'})).error,/OWNER_POLICY_DENY/);
  assert.equal((await post(o,'/operator/decide',{action_id:before.action_id,decision:'approve'})).status,409);
  assert.equal(relayCalls.length,0);
  assert.ok(!(await A('rian_eemf_read_file',{path:'Documents/a.md'})).error,'reads are not jobs');
  const src=(await import('node:fs')).readFileSync(new URL('./gateway.ts',import.meta.url),'utf8');
  const toolNames=[...src.matchAll(/\{name:"(rian_eemf_[a-z_]+)"/g)].map(x=>x[1]);
  assert.ok(toolNames.length>=9&&toolNames.every(n=>!/policy|mode|grant|approve/.test(n)),'no MCP tool touches the approval policy: '+toolNames);
  assert.match((await A('rian_eemf_set_approval_mode',{mode:'AUTO'})).error,/denied|Unknown/i);
  assert.equal(gw.approvalPolicy.mode,'DENY');
});

test('AUTO needs a recent password; grants run only inside their scope and client, until time or runs end or revoke',async()=>{
  reset();
  let o=await ownerLogin();
  assert.equal((await post(o,'/operator/policy',{mode:'AUTO'})).status,200,'right after login no second password');
  assert.equal((await post(o,'/operator/policy',{mode:'ASK'})).status,200);
  skew=11*60*1000;
  assert.equal((await post(o,'/operator/policy',{mode:'AUTO'})).status,401,'later, AUTO needs the password again');
  assert.equal((await post(o,'/operator/policy',{mode:'AUTO',password:PASSWORD})).status,200);
  skew=0;o=await ownerLogin();
  const first=await A('rian_eemf_request_command',cmd(['git','status'],'Documents/proj'));
  assert.equal(first.status,'PENDING_APPROVAL');assert.equal(first.owner_mode,'AUTO');
  assert.match((await page(o,new URL(first.approval_url).pathname)).html,/자동 승인에 추가/);
  const made=await post(o,'/operator/decide',{action_id:first.action_id,decision:'grant',grant_prefix:'2',grant_tree:'1',grant_minutes:'60',grant_runs:'2'});
  assert.equal(made.status,200);assert.match(made.html,/자동 승인됩니다/);
  assert.equal(gw.autoGrants.size,1);assert.equal(relayCalls.length,1);
  const auto=await A('rian_eemf_request_command',cmd(['git','status'],'Documents/proj/sub'));
  assert.equal(auto.status,'COMPLETE');assert.equal(auto.approved_by,'owner_auto_grant');assert.equal(auto.grant_remaining_runs,1);
  assert.equal(relayCalls.length,2);assert.ok(relayCalls[1].approved);
  assert.equal((await B('rian_eemf_request_command',cmd(['git','status'],'Documents/proj'))).status,'PENDING_APPROVAL','another client gets nothing');
  assert.equal((await A('rian_eemf_request_command',cmd(['git','log'],'Documents/proj'))).status,'PENDING_APPROVAL','outside the command prefix');
  assert.equal((await A('rian_eemf_request_command',cmd(['git','status'],'Documents/other'))).status,'PENDING_APPROVAL','outside the folder');
  assert.equal((await A('rian_eemf_request_command',{argv:['git','status'],cwd:'Documents/proj',timeout:90})).status,'PENDING_APPROVAL','longer timeout');
  assert.equal((await A('rian_eemf_request_command',cmd(['git','status','--short'],'Documents/proj'))).status,'COMPLETE','inside the prefix');
  assert.equal((await A('rian_eemf_request_command',cmd(['git','status'],'Documents/proj'))).status,'PENDING_APPROVAL','runs used up');
  assert.equal(relayCalls.length,3);
  // High-risk work never becomes a grant, even with the password.
  const risky=await A('rian_eemf_request_command',cmd(['git','push'],'Documents/proj'));
  const refused=await post(o,'/operator/decide',{action_id:risky.action_id,decision:'grant',grant_minutes:'60',grant_runs:'5',password:PASSWORD});
  assert.equal(refused.status,400);assert.match(refused.html,/고위험/);
  // Scope limits on the form itself.
  const narrow=await A('rian_eemf_request_command',cmd(['python','-m','pytest'],'Documents/proj'));
  assert.equal((await post(o,'/operator/decide',{action_id:narrow.action_id,decision:'grant',grant_prefix:'1',grant_minutes:'60',grant_runs:'5'})).status,400,'executable alone is too broad');
  assert.equal((await post(o,'/operator/decide',{action_id:narrow.action_id,decision:'grant',grant_prefix:'3',grant_minutes:'61',grant_runs:'5'})).status,400,'over 60 minutes');
  assert.equal((await post(o,'/operator/decide',{action_id:narrow.action_id,decision:'grant',grant_prefix:'3',grant_minutes:'5',grant_runs:'3'})).status,200);
  skew=6*60*1000;o=await ownerLogin();
  assert.equal((await A('rian_eemf_request_command',cmd(['python','-m','pytest'],'Documents/proj'))).status,'PENDING_APPROVAL','grant time is over');
  skew=0;o=await ownerLogin();
  const third=await A('rian_eemf_request_command',cmd(['npm','test'],'Documents/proj'));
  assert.equal((await post(o,'/operator/decide',{action_id:third.action_id,decision:'grant',grant_prefix:'2',grant_minutes:'60',grant_runs:'10'})).status,200);
  const center=(await page(o)).html;
  const gid=[...center.matchAll(/name="grant" value="([^"]+)"/g)].map(x=>x[1]);
  assert.ok(gid.length>=1);
  assert.equal((await post(o,'/operator/policy',{mode:'ASK'})).status,200);
  assert.equal((await A('rian_eemf_request_command',cmd(['npm','test'],'Documents/proj'))).status,'PENDING_APPROVAL','grants rest outside AUTO');
  const askGrant=await A('rian_eemf_request_command',cmd(['npm','test'],'Documents/proj'));
  assert.equal((await post(o,'/operator/decide',{action_id:askGrant.action_id,decision:'grant',grant_prefix:'2',grant_minutes:'60',grant_runs:'10'})).status,409,'no new grant outside AUTO');
  assert.equal((await post(o,'/operator/policy',{mode:'AUTO'})).status,200);
  for(const g of gid)assert.equal((await post(o,'/operator/revoke',{grant:g})).status,200);
  assert.equal((await A('rian_eemf_request_command',cmd(['npm','test'],'Documents/proj'))).status,'PENDING_APPROVAL','revoked at once');
});

test('write grants: the same file, or a folder tree; overwrite only if the approved job overwrote',async()=>{
  reset();
  const o=await ownerLogin({mode:'AUTO'});
  assert.equal(gw.approvalPolicy.mode,'AUTO','the mode can be chosen at login');
  const w=await A('rian_eemf_request_write',{path:'Documents/proj/notes.md',content:'a'});
  assert.equal((await post(o,'/operator/decide',{action_id:w.action_id,decision:'grant',grant_tree:'1',grant_minutes:'30',grant_runs:'5'})).status,200);
  assert.equal((await A('rian_eemf_request_write',{path:'Documents/proj/sub/b.md',content:'b'})).status,'COMPLETE');
  assert.equal((await A('rian_eemf_request_write',{path:'Documents/proj/c.md',content:'c',overwrite:true})).status,'PENDING_APPROVAL','overwrite was not approved');
  assert.equal((await A('rian_eemf_request_write',{path:'Documents/proj/run.ps1',content:'c'})).status,'PENDING_APPROVAL','high-risk file type');
  assert.equal((await A('rian_eemf_request_write',{path:'Documents/elsewhere/d.md',content:'d'})).status,'PENDING_APPROVAL');
});

test('logout-all ends every owner session, revokes grants and sessions, and returns to ASK',async()=>{
  reset();
  const o=await ownerLogin({mode:'AUTO'}),o2=await ownerLogin();
  const job=await A('rian_eemf_request_command',cmd(['git','status'],'Documents/proj'));
  await post(o,'/operator/decide',{action_id:job.action_id,decision:'grant',grant_prefix:'2',grant_minutes:'60',grant_runs:'10'});
  assert.equal(gw.autoGrants.size,1);
  const pending=await A('rian_eemf_request_command',cmd(['python','--version']));
  const out=await post(o,'/operator/logout-all',{});
  assert.equal(out.status,200);assert.match(out.html,/모든 로그인을 끝내고/);
  assert.equal(gw.approvalPolicy.mode,'ASK');assert.equal(gw.autoGrants.size,0);
  for(const s of [o,o2])assert.match((await page(s)).html,/소유자 로그인/,'every session is gone');
  assert.equal((await post(o2,'/operator/decide',{action_id:pending.action_id,decision:'approve'},{csrf:'a.b'})).status,401);
  assert.equal((await A('rian_eemf_request_command',cmd(['git','status'],'Documents/proj'))).status,'PENDING_APPROVAL');
});

test('owner center lists pending jobs, policy, grants and history, escapes what the AI sent, and fits a phone',async()=>{
  reset();
  const o=await ownerLogin();
  await A('rian_eemf_request_write',{path:'Documents/<b>x</b>.md',content:'<script>alert(1)</script>'});
  await A('rian_eemf_request_command',cmd(['powershell','-Command','Get-Date']));
  const html=(await page(o)).html;
  for(const s of ['승인 대기','장치별 승인 정책','활성 자동 승인','작업 이력','전체 로그아웃·권한 철회','name="viewport"','@media(max-width:840px)'])assert.ok(html.includes(s),s);
  assert.ok(!html.includes('<b>x</b>')&&html.includes('&lt;b&gt;x&lt;/b&gt;.md'),'paths from the AI are escaped');
  assert.match(html,/고위험: 셸·시스템/);assert.match(html,/암호로 승인/);
});

test('scope rules as functions: bounded prefix, allowed executables, time and runs',()=>{
  const f=o=>new URLSearchParams(o),item=(argv,cwd='Documents/p')=>({operation:'rian_eemf_run_command',args:{argv,cwd,timeout:30},clientId:'rian.c'});
  assert.throws(()=>gw.grantScope(item(['notepad','a.txt']),f({grant_prefix:'2',grant_minutes:'10',grant_runs:'1'})),/명령 범위/);
  assert.throws(()=>gw.grantScope(item(['git','status']),f({grant_prefix:'2',grant_minutes:'0',grant_runs:'1'})),/유효시간/);
  assert.throws(()=>gw.grantScope(item(['git','status']),f({grant_prefix:'2',grant_minutes:'10',grant_runs:'61'})),/유효시간/);
  const g=gw.grantScope(item(['git','status']),f({grant_prefix:'2',grant_minutes:'10',grant_runs:'3'}));
  assert.ok(gw.grantMatch(g,'rian.c','rian_eemf_run_command',{argv:['git','status'],cwd:'Documents/p',timeout:30}));
  assert.ok(!gw.grantMatch(g,'rian.c','rian_eemf_run_command',{argv:['git','status'],cwd:'Documents/p/x',timeout:30}),'subfolders only when chosen');
  assert.ok(!gw.grantMatch(g,'rian.other','rian_eemf_run_command',{argv:['git','status'],cwd:'Documents/p',timeout:30}));
  assert.ok(!gw.grantMatch(g,'rian.c','rian_eemf_write_file',{path:'Documents/p/a.md'}));
  assert.ok(!gw.grantMatch(g,'rian.c','rian_eemf_run_command',{argv:['git','status'],cwd:'Documents/pother',timeout:30}),'a sibling folder with the same prefix');
  const tree=gw.grantScope(item(['git','status']),f({grant_prefix:'2',grant_tree:'1',grant_minutes:'10',grant_runs:'3'}));
  assert.ok(gw.grantMatch(tree,'rian.c','rian_eemf_run_command',{argv:['git','status','-s'],cwd:'Documents/p/x/y',timeout:30}));
  assert.ok(!gw.grantMatch(tree,'rian.c','rian_eemf_run_command',{argv:['git','status'],cwd:'Documents/pother',timeout:30}),'a tree grant does not leak to a sibling');
  const exact=gw.grantScope(item(['git','status']),f({grant_minutes:'10',grant_runs:'3'}));
  assert.ok(!gw.grantMatch(exact,'rian.c','rian_eemf_run_command',{argv:['git','status','--short'],cwd:'Documents/p',timeout:30}),'exact means exact');
  assert.ok(gw.grantScope(item(['nvidia-smi']),f({grant_minutes:'10',grant_runs:'3'})).exact,'a one-word command can be granted exactly');
  assert.throws(()=>gw.grantScope(item(['nvidia-smi','-q']),f({grant_prefix:'1',grant_minutes:'10',grant_runs:'3'})),/명령 범위/,'never the executable alone');
  for(const k of [1,2])assert.equal(gw.grantScope(item(['git','status']),f({grant_minutes:'10',grant_runs:String(k)})).remaining,k);
});

test('sign in once with a V2 permission center: one-minute, single-use, audience-bound; no widening without the password here',async()=>{
  reset();
  const stageSso=await loadOwnerSso({signingKey:stageKeys.key,audiences:[{origin:ORIGIN,accept:ORIGIN+'/operator/sso',label:'EEM Gateway'}]},STAGE);
  const n=()=>Math.floor(Date.now()/1000);
  const assertion=await issueOwnerAssertion({sso:stageSso,iss:STAGE,aud:ORIGIN,sub:'A/oa',sessionExpires:n()+3600,amr:'passkey',now:n()});
  const accept=(value,origin=STAGE)=>call('/operator/sso',{method:'POST',headers:{origin},form:{assertion:value}});
  assert.equal((await accept(assertion,'https://attacker.example.test')).status,401);
  const r=await accept(assertion);
  assert.equal(r.status,303);assert.equal(r.headers.get('location'),'/operator');
  const set=cookieOf(r,'__Host-rian_owner_portal');
  assert.match(set,/SameSite=Lax/);assert.match(set,/HttpOnly/);
  const maxAge=Number(/Max-Age=(\d+)/.exec(set)[1]);assert.ok(maxAge<=3600&&maxAge>3500,'ends with the issuer session');
  const o={cookie:set.split(';')[0]};
  assert.match((await page(o)).html,/소유자 로그인됨/,'logged in without this gateway password');
  assert.equal((await accept(assertion)).status,401,'single use');
  for(const bad of [await issueOwnerAssertion({sso:stageSso,iss:STAGE,aud:'https://elsewhere.example.test',sub:'A/oa',sessionExpires:n()+3600,amr:'passkey',now:n()}),
    await issueOwnerAssertion({sso:stageSso,iss:STAGE,aud:ORIGIN,sub:'B/ob',sessionExpires:n()+3600,amr:'passkey',now:n()}),
    await issueOwnerAssertion({sso:stageSso,iss:STAGE,aud:ORIGIN,sub:'A/oa',sessionExpires:n()+3600,amr:'passkey',now:n()-120})])
    assert.equal((await accept(bad)).status,401);
  // Click approval works; Auto needs this gateway's owner password.
  const job=await A('rian_eemf_request_command',cmd(['python','--version']));
  assert.equal((await post(o,'/operator/decide',{action_id:idOf(job.approval_url),decision:'approve'})).status,200);
  assert.equal(relayCalls.length,1);
  assert.equal((await post(o,'/operator/policy',{mode:'AUTO'})).status,401,'AUTO is not reachable through another service');
  assert.equal(gw.approvalPolicy.mode,'ASK');
  // The gateway opens the V2 center the same way; the V2 code verifies the gateway's assertion.
  const html=(await page(o)).html;
  assert.match(html,/다른 RIAN 관리센터/);assert.match(html,/Mac 권한 관리센터 열기/);
  const csrf=csrfIn(html);
  const issued=await call('/operator/sso/issue',{method:'POST',headers:{cookie:o.cookie,origin:ORIGIN},form:{csrf,audience:'0'}});
  assert.equal(issued.status,200);
  assert.match(issued.headers.get('content-security-policy'),/form-action https:\/\/stage\.example\.test;/);
  const handoff=await issued.text();
  assert.equal(/action="([^"]+)"/.exec(handoff)[1],STAGE+'/v2/permissions/sso');
  const forStage=/name="assertion" value="([^"]+)"/.exec(handoff)[1];
  const stageTrust=await loadOwnerSso({trust:[{iss:ORIGIN,publicKey:gwKeys.pub,sub:'eem-gateway-owner'}]},STAGE);
  const v=await verifyOwnerAssertion({sso:stageTrust,assertion:forStage,aud:STAGE,now:n(),origin:ORIGIN});
  assert.equal(v.iss,ORIGIN);assert.equal(v.amr,'sso');assert.ok(v.sessionExpires<=n()+3600);
  assert.equal((await call('/operator/sso/issue',{method:'POST',headers:{cookie:o.cookie,origin:ORIGIN},form:{csrf,audience:'5'}})).status,400);
});

test('logout-all keeps a device in Deny; it only lowers Auto to Ask',async()=>{
  reset();
  const o=await ownerLogin({mode:'DENY'});
  assert.equal(gw.approvalPolicy.mode,'DENY');
  const out=await post(o,'/operator/logout-all',{});
  assert.equal(out.status,200);assert.match(out.html,/차단 그대로/);
  assert.equal(gw.approvalPolicy.mode,'DENY');
  reset();
});
