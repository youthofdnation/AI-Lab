// Run in its own Bun process. All clients, secrets and approvals are fixtures.
import {test,expect,setSystemTime} from 'bun:test';
import {randomBytes,createHash} from 'node:crypto';
const rand=()=>randomBytes(32).toString('base64url');
const issuer='https://rian-v2-mac-gateway-stage-staging.up.railway.app';
const upstream='https://rian-v2-mac-stage-staging.up.railway.app';
const callback='https://chatgpt.com/connector_platform_oauth_redirect';
const resource=issuer+'/mcp';
const owner=rand();
const handle=rand(),binding=rand(),receipt=rand();
let gateway,prepared,approved=true,offline=false;
const call=(path,opts={})=>gateway(new Request(Bun.env.RIAN_GATEWAY_PUBLIC_URL+path,opts));
const send=(path,data)=>call(path,{method:'POST',body:new URLSearchParams(data)});
async function checkMacRefresh(client_id,data){
  const claims=token=>JSON.parse(Buffer.from(token.split('.')[1],'base64url').toString());
  const at=sec=>setSystemTime(new Date(sec*1000));
  const rotate=(refresh_token,target=resource)=>send('/oauth/token',{
    grant_type:'refresh_token',client_id,resource:target,refresh_token
  });
  const week=7*24*3600;
  const first=claims(data.refresh_token);
  try{
    at(claims(data.access_token).exp);
    const expired=await call('/mcp',{method:'POST',headers:{authorization:'Bearer '+data.access_token},
      body:JSON.stringify({id:1,jsonrpc:'2.0',method:'initialize'})});
    expect(expired.status).toBe(401);
    // Reproduce the interval between the last successful exchange and the failed reconnect.
    at(first.iat+43*3600+23*60+10);
    expect((await rotate(data.refresh_token,upstream+'/v2/mcp')).status).toBe(400);
    const next=await rotate(data.refresh_token);
    expect(next.status).toBe(200);
    expect(first.exp-first.iat).toBe(week);
    const second=await next.json();
    expect(second.expires_in).toBe(1800);
    expect((await rotate(data.refresh_token)).status).toBe(400);
    const renewed=claims(second.refresh_token);
    expect(renewed.exp-renewed.iat).toBe(week);
    at(renewed.exp-1);
    const last=await rotate(second.refresh_token);
    expect(last.status).toBe(200);
    const third=await last.json();
    at(claims(third.refresh_token).iat+week);
    const stale=await rotate(third.refresh_token);
    expect(stale.status).toBe(400);
    expect((await stale.json()).error).toBe('invalid_grant');
  }finally{setSystemTime();}
}
const original=Bun.serve,net=globalThis.fetch;
const settings={RIAN_GATEWAY_PUBLIC_URL:issuer,RIAN_OAUTH_SIGNING_SECRET:rand(),RIAN_OWNER_PASSWORD:rand(),
 RIAN_EEMF_BACKEND_URL:'',RIAN_V2_MCP_URL:upstream+'/v2/mcp',RIAN_V2_OWNER_TOKEN:owner,RIAN_TEST_MODE:'0'};
const prev=Object.fromEntries(Object.keys(settings).map(k=>[k,Bun.env[k]]));
const stub=async(url,opts)=>{
  expect(opts.headers.authorization).toBe('Bearer '+owner);
  expect(opts.redirect).toBe('error');
  const data=JSON.parse(opts.body);
  if(url===upstream+'/v2/permissions/mac-oauth/prepare'){
    prepared=data;
    return Response.json({request_uri:handle,binding});
  }
  expect(url).toBe(upstream+'/v2/permissions/mac-oauth/redeem');
  if(data.binding!==binding||data.receipt!==receipt)return Response.json({error:'invalid_request'},{status:400});
  return Response.json({approved});
};
test('V2 Mac owner interaction and existing client PKCE round trip',async()=>{
  try{
    Object.assign(Bun.env,settings);
    Bun.serve=opts=>{gateway=opts.fetch};
    globalThis.fetch=stub;
    await import('./gateway.ts?mac-reconnect');
    const health=await call('/health');
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({owner_center:'v2',access_ttl_seconds:1800,
      offline_refresh_idle_seconds:604800,manual_approval_required:true});
    expect((await send('/oauth/approve',{})).status).toBe(410);
    const reg=await call('/oauth/register',{method:'POST',body:JSON.stringify({redirect_uris:[callback]})});
    const {client_id}=await reg.json();
    for(const [allow,refresh,wrong] of [[false,false,false],[true,true,false],[true,false,false],[true,true,true]]){
      approved=allow;
      offline=refresh;
      const state=rand(),verifier=rand(),challenge=createHash('sha256').update(verifier).digest('base64url');
      const q=new URLSearchParams({client_id,redirect_uri:callback,response_type:'code',resource,state,
        code_challenge:challenge,code_challenge_method:'S256',scope:'eemf:operate'+(offline?' offline_access':'')});
      expect((await call('/oauth/authorize?'+q+'&state=duplicate')).status).toBe(400);
      const start=await call('/oauth/authorize?'+q);
      expect(start.status).toBe(303);
      expect(start.headers.get('location')).toBe(upstream+'/v2/permissions/mac-oauth/enter?request_uri='+handle);
      expect(prepared).toEqual({target:'chatgpt.com',offline});
      const cookie=start.headers.get('set-cookie').split(';')[0];
      const path='/oauth/v2/complete?receipt='+receipt;
      expect((await call(path)).status).toBe(400);
      const complete=await call(path,{headers:{cookie}});
      expect((await call(path,{headers:{cookie}})).status).toBe(400);
      const url=new URL(complete.headers.get('location'));
      expect(url.origin+url.pathname).toBe(callback);
      expect(url.searchParams.get('state')).toBe(state);
      expect(url.searchParams.get('iss')).toBe(issuer);
      if(!allow){
        expect(url.searchParams.has('code')).toBeFalse();
        expect(url.searchParams.get('error')).toBe('access_denied');
        continue;
      }
      const code=url.searchParams.get('code');
      const fields={grant_type:'authorization_code',client_id,resource,redirect_uri:callback,code,code_verifier:wrong?rand():verifier};
      const token=await send('/oauth/token',fields);
      expect(token.status).toBe(wrong?400:200);
      if(!wrong){
        const data=await token.json();
        expect(data.scope).toBe('eemf:operate');
        expect(data.expires_in).toBe(1800);
        expect(Boolean(data.refresh_token)).toBe(offline);
        const r=await call('/mcp',{method:'POST',headers:{authorization:'Bearer '+data.access_token},
           body:JSON.stringify({id:1,jsonrpc:'2.0',method:'initialize'})});
        expect(r.status).toBe(200);
        if(offline)await checkMacRefresh(client_id,data);
        else expect((await send('/oauth/token',{grant_type:'refresh_token',client_id,resource,
          refresh_token:data.access_token})).status).toBe(400);
      }
      expect((await send('/oauth/token',{...fields,code_verifier:verifier})).status).toBe(400);
    }
  }finally{
    Bun.serve=original;
    globalThis.fetch=net;
    for(const [key,value] of Object.entries(prev))if(value===undefined)delete Bun.env[key];else Bun.env[key]=value;
  }
});

test('non-Mac gateway retains its one-day refresh lifetime',async()=>{
  const origin='https://legacy.example',target=origin+'/mcp';
  const previousMode=Bun.env.RIAN_MAC_V2_GATEWAY;
  try{
    Object.assign(Bun.env,settings,{RIAN_GATEWAY_PUBLIC_URL:origin,RIAN_MAC_V2_GATEWAY:'0',RIAN_V2_MCP_URL:''});
    Bun.serve=opts=>{gateway=opts.fetch};
    globalThis.fetch=async()=>{throw Error('unexpected network call')};
    await import('./gateway.ts?non-mac');
    const reg=await call('/oauth/register',{method:'POST',body:JSON.stringify({redirect_uris:[callback]})});
    const {client_id}=await reg.json();
    const verifier=rand(),challenge=createHash('sha256').update(verifier).digest('base64url');
    const q=new URLSearchParams({client_id,redirect_uri:callback,response_type:'code',resource:target,
      state:rand(),code_challenge:challenge,code_challenge_method:'S256',scope:'eemf:operate offline_access'});
    const page=await (await call('/oauth/authorize?'+q)).text();
    const request=page.match(/name="request" value="([^"]+)"/)?.[1];
    expect(Boolean(request)).toBeTrue();
    const redirect=await send('/oauth/approve',{request,password:settings.RIAN_OWNER_PASSWORD});
    const code=new URL(redirect.headers.get('location')).searchParams.get('code');
    const data=await (await send('/oauth/token',{grant_type:'authorization_code',client_id,resource:target,
      redirect_uri:callback,code,code_verifier:verifier})).json();
    expect(data.expires_in).toBe(1800);
    const claims=JSON.parse(Buffer.from(data.refresh_token.split('.')[1],'base64url').toString());
    expect(claims.exp-claims.iat).toBe(86400);
    setSystemTime(new Date(claims.exp*1000));
    expect((await send('/oauth/token',{grant_type:'refresh_token',client_id,resource:target,
      refresh_token:data.refresh_token})).status).toBe(400);
  }finally{
    setSystemTime();
    Bun.serve=original;
    globalThis.fetch=net;
    for(const [key,value] of Object.entries({...prev,RIAN_MAC_V2_GATEWAY:previousMode})){
      if(value===undefined)delete Bun.env[key];else Bun.env[key]=value;
    }
  }
});
