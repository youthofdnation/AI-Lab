/** Opt-in public web clients. Reuse Commander owner sessions, PKCE and one-use authorization codes. */
import {createHash,randomBytes} from 'node:crypto';
import {DirectOwnerOAuth} from './direct-owner-oauth.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const prefix = '/v2/collaboration/oauth/';
const metadata = '/.well-known/oauth-protected-resource/v2/collaboration/mcp';
const discovery = ['/.well-known/oauth-authorization-server','/.well-known/oauth-protected-resource',metadata];
const clientId = client => 'rian.memory.'+client.id;
const boundId = client => clientId(client)+'.'+client.generation;
const invalid = (error,status=400) => Response.json({error},{status});
const bindingName = '__Host-rian_memory_flow';
export const memoryFlowCookie = value => bindingName+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+(value?600:0);

export function createMemoryOAuth({memory,store,clock,publicOrigin}) {
  const flow = new DirectOwnerOAuth(store,publicOrigin,clock,'memory');
  const now = () => Math.floor(clock()/1000);
  const scopes = [flow.scope,'offline_access'];
  const endpoint = publicOrigin+prefix;
  const clientFor = id => {
    if (!/^rian\.memory\.[a-f0-9]{64}$/.test(id)) throw Error('INVALID_CLIENT');
    return memory.webClientById(id.slice('rian.memory.'.length));
  };
  const pending = (browser,session) => {
    const row = flow.pending(browser);
    if (!row || !session || row.tenant !== session.tenant || row.owner !== session.owner) return null;
    const request = flow.data(row);
    const client = memory.webClient(request.redirect);
    if (boundId(client) !== request.client_id) return null;
    return {id:row.id,provider:client.provider,project:client.projectName,projectId:client.projectId,
      permissions:client.permissions,expires:client.expires,redirect:client.redirect,refresh:request.scope.includes('offline_access')};
  };
  function issue(client,refresh) {
    const start = now();
    if (client.expires <= start) throw Error('INVALID_GRANT');
    const expires = Math.min(start+1800,client.expires);
    store.db.prepare('DELETE FROM memory_tokens WHERE expires<=?').run(start);
    function mint(type,until) {
      const token = randomBytes(32).toString('base64url');
      store.db.prepare('INSERT INTO memory_tokens VALUES (?,?,?,?,?)').run(sha(token),client.id,client.generation,type,until);
      return token;
    }
    const tokens = {access_token:mint('access',expires),token_type:'Bearer',expires_in:expires-start,scope:flow.scope};
    if (refresh) {
      tokens.refresh_token = mint('refresh',client.expires);
      tokens.scope += ' offline_access';
    }
    store.audit(client.actor.tenantId,client.actor.id,client.id,'MEMORY_OAUTH_ISSUED',start);
    return tokens;
  }
  function exchange(params) {
    const client = clientFor(params.get('client_id'));
    if (params.get('resource') !== flow.resource) throw Error('INVALID_GRANT');
    if (params.get('grant_type') === 'authorization_code') {
      const approved = flow.redeem(client.actor,{client_id:boundId(client),code:params.get('code'),
        redirect:params.get('redirect_uri'),resource:flow.resource,verifier:params.get('code_verifier')});
      return store.transaction(()=>issue(client,approved.scope.split(' ').includes('offline_access')));
    }
    if (params.get('grant_type') !== 'refresh_token') throw Error('INVALID_GRANT');
    return store.transaction(()=>{
      const spent = store.db.prepare(`DELETE FROM memory_tokens WHERE sha=? AND client=? AND generation=?
        AND type='refresh' AND expires>?`).run(sha(params.get('refresh_token')||''),client.id,client.generation,now());
      if (!spent.changes) throw Error('INVALID_GRANT');
      return issue(client,true);
    });
  }
  async function handle(request) {
    const {pathname,searchParams:q} = new URL(request.url);
    const method = request.method;
    if (discovery.includes(pathname) && method === 'GET') {
      if (pathname === discovery[0]) return Response.json({
        issuer:publicOrigin,authorization_endpoint:endpoint+'authorize',registration_endpoint:endpoint+'register',
        token_endpoint:endpoint+'token',response_types_supported:['code'],grant_types_supported:['authorization_code','refresh_token'],
        code_challenge_methods_supported:['S256'],token_endpoint_auth_methods_supported:['none'],scopes_supported:scopes,
        authorization_response_iss_parameter_supported:true
      });
      return Response.json({resource:flow.resource,authorization_servers:[publicOrigin],scopes_supported:scopes});
    }
    const type = request.headers.get('content-type')?.split(';')[0];
    if (pathname === prefix+'register' && method === 'POST' && type === 'application/json') {
      // Resolve exactly one preconfigured callback. DCR has no authority to establish a new scope.
      try {
        const data = await request.json();
        if (!Array.isArray(data.redirect_uris) || data.redirect_uris.length !== 1 ||
            (data.token_endpoint_auth_method ?? 'none') !== 'none') return invalid('invalid_client_metadata');
        const client = memory.webClient(data.redirect_uris[0]);
        return Response.json({client_id:clientId(client),redirect_uris:[client.redirect],token_endpoint_auth_method:'none',
          response_types:['code'],grant_types:['authorization_code','refresh_token']},{status:201});
      } catch { return invalid('invalid_redirect_uri'); }
    }
    if (pathname === prefix+'authorize' && method === 'GET') {
      try {
        const client = clientFor(q.get('client_id'));
        if (new Set(q.keys()).size !== q.size || q.get('redirect_uri') !== client.redirect || q.get('response_type') !== 'code' ||
            q.get('code_challenge_method') !== 'S256' || !q.get('state') || !q.get('code_challenge')) return invalid('invalid_request');
        const handle = flow.prepare(client.actor,{client_id:boundId(client),redirect:client.redirect,resource:q.get('resource'),
          scope:q.get('scope'),challenge:q.get('code_challenge'),state:q.get('state')});
        return new Response(null,{status:303,headers:{location:publicOrigin+'/v2/permissions/memory-entry',
          'set-cookie':memoryFlowCookie(flow.bind(handle)),'referrer-policy':'no-referrer'}});
      } catch { return invalid('invalid_request'); }
    }
    if (pathname === prefix+'token' && method === 'POST' && type === 'application/x-www-form-urlencoded') {
      try {
        const params = new URLSearchParams(await request.text());
        if (new Set(params.keys()).size !== params.size) return invalid('invalid_request');
        return Response.json(exchange(params));
      } catch { return invalid('invalid_grant'); }
    }
    return invalid('not_found',404);
  }
  return {
    bindingName,handle,
    matches:url=>url.startsWith(prefix)||discovery.includes(url),
    challenge:'Bearer resource_metadata="'+publicOrigin+metadata+'", scope="'+flow.scope+'"',
    pending,
    consent(browser,session,id) {
      if (!id || pending(browser,session)?.id !== id) throw Error('MEMORY_SCOPE_CHANGED');
      return flow.authorize(browser,session,id);
    }
  };
}
