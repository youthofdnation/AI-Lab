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

function guidanceHtml(reason, publicOrigin) {
  const stale = reason === 'stale_client';
  const title = stale ? '연결 설정이 갱신되어 재등록이 필요합니다' : '연결 승인 기간이 만료되었습니다';
  const body = stale
    ? '연결 유효기간 등 보안 설정이 갱신되어 이전 연결 ID가 만료되었습니다. 아래 권한관리센터에서 연결을 승인한 뒤, ChatGPT 또는 Claude 앱 설정에서 기존 커넥터를 삭제하고 다시 추가(새로고침)해 주세요.'
    : '권한관리센터의 AI 연결 승인 기간이 만료되었습니다. 아래 권한관리센터에서 해당 AI 연결을 다시 승인한 뒤, ChatGPT 또는 Claude 화면으로 돌아가 &lsquo;다시 연결&rsquo;을 눌러 주세요.';
  const cta = stale ? '권한관리센터 열기' : '권한관리센터에서 다시 승인하기';
  const permUrl = publicOrigin + '/v2/permissions';
  const html = `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<title>${title} — RIAN Commander</title>`
    + `<style>:root{font:15px/1.6 system-ui,-apple-system,"Malgun Gothic",sans-serif;color:#16202c;background:#f4f7f9}`
    + `body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px}`
    + `.card{max-width:460px;width:100%;background:#fff;border:1px solid #dce4ec;border-radius:16px;padding:26px 24px;box-shadow:0 8px 24px rgba(15,30,45,.06)}`
    + `h1{margin:0 0 10px;font-size:20px;line-height:1.35;color:#16202c}`
    + `p{margin:0 0 18px;color:#4a5867;font-size:14.5px}`
    + `ol{margin:0 0 20px;padding-left:20px;color:#334150;font-size:14px}li{margin:6px 0}`
    + `.btn{display:inline-block;width:100%;box-sizing:border-box;text-align:center;padding:12px 16px;border-radius:10px;background:#1d6454;color:#fff;font-weight:700;text-decoration:none}`
    + `.btn:hover{filter:brightness(.94)}.hint{margin-top:12px;font-size:12.5px;color:#6c7a89}</style></head><body>`
    + `<main class="card"><h1>${title}</h1><p>${body}</p>`
    + `<ol><li>아래 버튼으로 권한관리센터에 로그인합니다.</li><li>연결할 AI 항목의 <strong>승인(허용)</strong> 버튼을 누릅니다.</li>`
    + `<li>${stale ? 'ChatGPT/Claude 앱 설정에서 기존 커넥터를 삭제 후 다시 추가합니다.' : '원래 ChatGPT/Claude 화면으로 돌아가 <strong>다시 연결</strong>을 누릅니다.'}</li></ol>`
    + `<a class="btn" href="${permUrl}">${cta}</a>`
    + `<p class="hint">보안을 위해 소유자 승인 없이 외부 AI에 토큰을 자동 발급하지 않습니다.</p></main></body></html>`;
  return new Response(html, {
    status: 403,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
    },
  });
}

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
      } catch {
        const wantsHtml = (request.headers.get('accept') || '').includes('text/html');
        const cid = q.get('client_id') || '';
        const redir = q.get('redirect_uri') || '';
        if (wantsHtml && q.get('response_type') === 'code' && /^rian\.memory\.[a-f0-9]{64}$/.test(cid)) {
          const reason = memory.webClientStatus(cid.slice('rian.memory.'.length), redir);
          if (reason === 'expired' || reason === 'stale_client') return guidanceHtml(reason, publicOrigin);
        }
        return invalid('invalid_request');
      }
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
