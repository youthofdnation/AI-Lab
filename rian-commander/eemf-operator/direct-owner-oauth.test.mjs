import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomBytes,scryptSync} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingSqlite} from './staging-sqlite.mjs';
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {createOwnerCenter} from './owner-center.mjs';

test('transfer gateway completes PKCE using consent from the existing center session',async t=>{
  const root=mkdtempSync(join(tmpdir(),'rian-direct-login-'));
  const store=new StagingSqlite({filename:join(root,'db'),encryptionKeyHex:randomBytes(32).toString('hex')});
  t.after(()=>{store.close();rmSync(root,{recursive:true,force:true});});
  const issuer='https://gateway.example',origin='https://center.example',redirect='http://127.0.0.1:40001/callback';
  const password=randomBytes(32).toString('hex'),bearer=randomBytes(40).toString('hex'),salt=randomBytes(16);
  const directory=new TenantDirectory({devices:[{id:'MAC',tenantId:'A'}],principals:[{id:'owner',tenantId:'A',kind:'owner',
    tokenSha256:createHash('sha256').update(bearer).digest('hex')}]});
  const center=createOwnerCenter({store,queue:{},directory,publicOrigin:origin,directIssuer:issuer,
    formSecret:randomBytes(48).toString('hex'),approvers:[{ownerId:'owner',tenantId:'A',salt:salt.toString('hex'),hash:scryptSync(password,salt,32).toString('hex')}]});
  let gateway;
  const realFetch=globalThis.fetch,originalBun=globalThis.Bun;
  globalThis.Bun={env:{RIAN_GATEWAY_PUBLIC_URL:issuer,RIAN_OAUTH_SIGNING_SECRET:randomBytes(48).toString('hex'),
    RIAN_V2_DIRECT_GATEWAY:'1',RIAN_V2_MCP_URL:origin+'/v2/mcp',RIAN_V2_OWNER_TOKEN:bearer},serve:o=>{gateway=o.fetch;}};
  globalThis.fetch=async(url,init)=>{assert.equal(new URL(url).origin,origin);return center(new Request(url,init));};
  t.after(()=>{globalThis.fetch=realFetch;globalThis.Bun=originalBun;});
  await import('./gateway.ts');
  const req=(path,init)=>gateway(new Request(issuer+path,init));
  const post=(url,data,headers={})=>new Request(url,{method:'POST',body:JSON.stringify(data),
    headers:{'content-type':'application/json',origin,...headers}});
  const tx=await (await gateway(post(issuer+'/oauth/register',{redirect_uris:[redirect],token_endpoint_auth_method:'none'}))).json();
  const verifier=randomBytes(36).toString('base64url');
  const query=new URLSearchParams({client_id:tx.client_id,redirect_uri:redirect,response_type:'code',scope:'eemf:operate',
    state:'opaque-client-state',code_challenge_method:'S256',resource:issuer+'/mcp',code_challenge:createHash('sha256').update(verifier).digest('base64url')});
  const auth=await req('/oauth/authorize?'+query);assert.equal(auth.status,303);
  const entered=await center(new Request(auth.headers.get('location')));assert.equal(entered.status,200);
  assert.equal((await center(new Request(auth.headers.get('location')))).status,410);
  const flow=entered.headers.get('set-cookie').split(';')[0],id=flow.split('=')[1].split('.')[0];
  const consent=origin+'/v2/permissions/transfer-oauth/consent';
  assert.equal((await center(post(consent,{id},{cookie:flow}))).status,403);
  const login=await center(new Request(origin+'/v2/permissions/login',{method:'POST',headers:{origin},
    body:new URLSearchParams({password})}));
  const cookies=flow+'; '+login.headers.get('set-cookie').split(';')[0];
  const view=await center(new Request(origin+'/v2/permissions',{headers:{cookie:cookies}}));
  assert.match(await view.text(),/이 앱의 전송 연결 승인/);
  assert.equal((await center(post(consent,{id},{origin:issuer,cookie:cookies}))).status,403);
  const approved=await center(post(consent,{id},{cookie:cookies}));
  const callback=new URL((await approved.json()).redirect);
  assert.equal(callback.origin+callback.pathname,redirect);assert.equal(callback.searchParams.get('iss'),issuer);
  assert.equal(callback.searchParams.get('state'),'opaque-client-state');
  assert.equal((await center(post(consent,{id},{cookie:cookies}))).status,403);
  const exchange=changes=>req('/oauth/token',{method:'POST',body:new URLSearchParams({grant_type:'authorization_code',
    client_id:tx.client_id,redirect_uri:redirect,code_verifier:verifier,code:callback.searchParams.get('code'),resource:issuer+'/mcp',...changes})});
  assert.equal((await exchange({code_verifier:randomBytes(40).toString('base64url')})).status,400);
  assert.equal((await exchange({redirect_uri:'http://127.0.0.1:40002/callback'})).status,400);
  const token=await (await exchange({})).json();assert.ok(token.access_token);assert.equal(token.refresh_token,undefined);
  assert.equal((await exchange({})).status,400);assert.equal((await req('/oauth/approve',{method:'POST'})).status,404);
});
