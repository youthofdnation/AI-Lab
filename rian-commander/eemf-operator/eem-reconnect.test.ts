// Run in its own Bun process. All clients, secrets and approvals are fixtures.
import {test,expect} from 'bun:test';
import {randomBytes,createHash} from 'node:crypto';
const rand=()=>randomBytes(32).toString('base64url');
const issuer='https://rian-v2-eemf-gateway-stage-staging.up.railway.app';
const upstream='https://rian-v2-eemf-mail-stage-staging.up.railway.app';
const callback='https://chatgpt.com/connector_platform_oauth_redirect';
const resource=issuer+'/mcp';
const owner=rand();
const handle=rand(),binding=rand(),receipt=rand();
let gateway,prepared,approved=true,offline=false;
const call=(path,opts={})=>gateway(new Request(issuer+path,opts));
const send=(path,data)=>call(path,{method:'POST',body:new URLSearchParams(data)});
const original=Bun.serve,net=globalThis.fetch;
const settings={RIAN_GATEWAY_PUBLIC_URL:issuer,RIAN_OAUTH_SIGNING_SECRET:rand(),RIAN_OWNER_PASSWORD:rand(),
 RIAN_EEMF_BACKEND_URL:'',RIAN_V2_MCP_URL:upstream+'/v2/mcp',RIAN_V2_OWNER_TOKEN:owner,RIAN_TEST_MODE:'0'};
const prev=Object.fromEntries(Object.keys(settings).map(k=>[k,Bun.env[k]]));
const stub=async(url,opts)=>{
  expect(opts.headers.authorization).toBe('Bearer '+owner);
  expect(opts.redirect).toBe('error');
  const data=JSON.parse(opts.body);
  if(url===upstream+'/v2/permissions/eem-oauth/prepare'){
    prepared=data;
    return Response.json({request_uri:handle,binding});
  }
  expect(url).toBe(upstream+'/v2/permissions/eem-oauth/redeem');
  if(data.binding!==binding||data.receipt!==receipt)return Response.json({error:'invalid_request'},{status:400});
  return Response.json({approved});
};
test('V2 EEM owner interaction and existing client PKCE round trip',async()=>{
  try{
    Object.assign(Bun.env,settings);
    Bun.serve=opts=>{gateway=opts.fetch};
    globalThis.fetch=stub;
    await import('./gateway.ts?eem-reconnect');
    expect((await call('/health')).status).toBe(200);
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
      expect(start.headers.get('location')).toBe(upstream+'/v2/permissions/eem-oauth/enter?request_uri='+handle);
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
        expect(Boolean(data.refresh_token)).toBe(offline);
        const r=await call('/mcp',{method:'POST',headers:{authorization:'Bearer '+data.access_token},
           body:JSON.stringify({id:1,jsonrpc:'2.0',method:'initialize'})});
        expect(r.status).toBe(200);
      }
      expect((await send('/oauth/token',{...fields,code_verifier:verifier})).status).toBe(400);
    }
  }finally{
    Bun.serve=original;
    globalThis.fetch=net;
    for(const [key,value] of Object.entries(prev))if(value===undefined)delete Bun.env[key];else Bun.env[key]=value;
  }
});
