/** Google desktop clients use the existing mail queue and passkey-bound read policies. */
import {createHash,randomBytes} from 'node:crypto';
import {planReadPolicy} from './read-policy-scope.mjs';
import {OwnerCenterStore} from './owner-center-store.mjs';

// This public staging build can authorize only the synthetic fixture.
const device='TEST-MAIL-01';
const profiles={
  antigravity:{name:'Google Antigravity',id:'https://antigravity.google/oauth/client-metadata.json',
    redirect:'https://antigravity.google/oauth-callback'},
  gemini_cli:{name:'Gemini CLI',id:'rian.synthetic.gemini-cli',redirect:'http://127.0.0.1:8765/oauth/callback'}
};
const features=['mail.status','mail.sync','mail.search','mail.recent','mail.review_pending','mail.read'];
const digest=value=>createHash('sha256').update(value).digest('hex');
const random=()=>randomBytes(32).toString('base64url');
const tokenPattern=/^[\w-]{43}$/;
const resourcePath='/v2/google-mail/mcp';
const authPath='/v2/google-mail/oauth/';
const discovery='/.well-known/oauth-protected-resource';
const issuerMetadata='/.well-known/oauth-authorization-server';
const scope='mail:read';
const fail=(error,status=400)=>Response.json({error},{status});
const requireScope=ok=>{if(!ok)throw Error('GOOGLE_MAIL_SCOPE_DENIED');};
export const googleRef=ref=>typeof ref==='string'&&/^ee0f000[12][a-f0-9]{56}$/.test(ref);
export const flowCookie=value=>'__Host-rian_google_mail='+value+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+(value?300:0);

export function googleMailAccess({store,queue,directory,config,clock}) {
  const settings=config.googleMail;
  const issuer=config.publicOrigin;
  const origin=new URL(issuer);
  requireScope(issuer===origin.origin&&origin.protocol==='https:'&&config.allowMailReviewTools);
  const member=config.devices.find(d=>d.id===device);
  const owners=config.approvers.filter(a=>a.tenantId===member?.tenantId);
  requireScope(owners.length===1&&Array.isArray(member?.allowedKinds));
  const actor=directory.ownerFromVerifiedSession(member.tenantId,owners[0].ownerId);
  const account=settings.account;
  const now=()=>Math.floor(clock()/1000);
  const ownerStore=new OwnerCenterStore({store,clock,rpID:origin.hostname});
  const resource=issuer+resourcePath;
  const clients=new Map();
  requireScope(Array.isArray(settings.clients)&&settings.clients.length>0);
  for(const spec of settings.clients){
    const {provider,approvalRef,features:allowed,maxDays,maxMessages}=spec;
    requireScope(Object.hasOwn(profiles,provider)&&!clients.has(provider)&&Number.isInteger(maxDays)&&Number.isInteger(maxMessages)&&
      typeof approvalRef==='string'&&/^[\w.-]{3,80}$/.test(approvalRef)&&
      Array.isArray(allowed)&&allowed.every(k=>features.includes(k)&&member.allowedKinds.includes(k)));
    const plan=planReadPolicy({account,accountType:'outlook',features:allowed,duration:'day',maxSyncDays:maxDays,maxSyncMessages:maxMessages});
    requireScope(plan.account==='synthetic.user@example.test');
    const binding=JSON.stringify([issuer,provider,actor.tenantId,actor.id,device,plan.accountFp,approvalRef,plan.features,plan.maxSyncDays,plan.maxSyncMessages]);
    const ref=(provider==='antigravity'?'ee0f0001':'ee0f0002')+digest(binding).slice(0,56);
    clients.set(provider,{...profiles[provider],provider,ref,plan,approvalRef});
  }
  const db=store.db;
  db.exec("CREATE TABLE IF NOT EXISTS google_mail_tokens (sha TEXT PRIMARY KEY,type TEXT NOT NULL,ref TEXT NOT NULL,policy TEXT NOT NULL,expires INTEGER NOT NULL,challenge TEXT,offline INTEGER NOT NULL,session_sha TEXT)");
  const findClient=ref=>[...clients.values()].find(c=>c.ref===ref);
  const isOwner=s=>s&&s.tenant===actor.tenantId&&s.owner===actor.id;
  function active(client,id=null){
    requireScope(client);
    const row=db.prepare("SELECT * FROM read_policies WHERE tenant=? AND owner=? AND device=? AND client_ref=? AND account_fp=? AND account_type='outlook' AND state='ACTIVE' AND expires>? ORDER BY created DESC LIMIT 1")
      .get(actor.tenantId,actor.id,device,client.ref,client.plan.accountFp,now());
    requireScope(row&&(!id||id===row.id)&&row.max_days<=client.plan.maxSyncDays&&row.max_messages<=client.plan.maxSyncMessages&&
      row.expires-row.created<=86400&&JSON.parse(row.features).every(f=>client.plan.features.includes(f)));
    return row;
  }
  function audit(client,objectId,action){
    store.audit(actor.tenantId,actor.id,objectId,'MAIL_'+client.provider.toUpperCase()+'_'+action,now());
  }
  function requestPolicy(s,provider){
    const client=clients.get(provider);
    requireScope(isOwner(s)&&client);
    const result=queue.prepareReadPolicy({actor,deviceId:device,clientRef:client.ref,scope:client.plan});
    audit(client,result.request_id||result.grant_id||client.ref,'REQUEST');
    return result;
  }
  function validatePolicy(p,chosen){
    const client=findClient(p.client_ref);
    requireScope(client&&isOwner(p)&&p.account===client.plan.account&&p.account_type==='outlook'&&p.device===device&&
      chosen.duration==='day'&&chosen.maxSyncDays<=client.plan.maxSyncDays&&chosen.maxSyncMessages<=client.plan.maxSyncMessages&&
      chosen.features.every(f=>client.plan.features.includes(f)));
  }
  function describe(s){
    if(!isOwner(s))return [];
    return [...clients.values()].map(c=>({provider:c.provider,name:c.name,device,account:c.plan.account,features:c.plan.features,
      max_days:c.plan.maxSyncDays,max_messages:c.plan.maxSyncMessages,approval_ref:c.approvalRef}));
  }
  function mint(type,client,policy,expires,{challenge=null,offline=false,session=null}={}){
    const token=random();
    db.prepare('DELETE FROM google_mail_tokens WHERE expires<=?').run(now());
    db.prepare('INSERT INTO google_mail_tokens VALUES(?,?,?,?,?,?,?,?)')
      .run(digest(token),type,client.ref,policy.id,expires,challenge,Number(offline),session);
    return token;
  }
  function resolve(token,type){
    requireScope(typeof token==='string'&&tokenPattern.test(token));
    const row=db.prepare('SELECT * FROM google_mail_tokens WHERE sha=? AND type=? AND expires>?').get(digest(token),type,now());
    requireScope(row);
    const client=findClient(row.ref);
    return {client,policy:active(client,row.policy),row};
  }
  function authenticate(request){
    const match=/^Bearer ([\w-]{43})$/.exec(request.headers.get('authorization')||'');
    requireScope(match&&!request.headers.has('x-rian-client-ref'));
    return {...resolve(match[1],'access'),actor,device};
  }
  function authorize(q){
    const client=[...clients.values()].find(c=>c.id===q.get('client_id'));
    const policy=active(client);
    const scopes=(q.get('scope')||scope).split(' ');
    requireScope(q.size===new Set(q.keys()).size&&q.get('redirect_uri')===client.redirect&&q.get('resource')===resource&&
      q.get('response_type')==='code'&&q.get('code_challenge_method')==='S256'&&tokenPattern.test(q.get('code_challenge'))&&
      q.get('state')&&q.get('state').length<=2048&&scopes.includes(scope)&&scopes.every(s=>s===scope||s==='offline_access'));
    const secret=random();
    const challenge=ownerStore.createChallenge({kind:'mail_oauth',tenant:actor.tenantId,owner:actor.id,
      challenge:q.get('code_challenge'),flowSha:digest(secret),requestId:policy.id,scopeHash:client.ref,
      scopeJson:JSON.stringify({state:q.get('state'),offline:scopes.includes('offline_access')})});
    return new Response(null,{status:303,headers:{location:issuer+'/v2/permissions/google-mail-entry',
      'set-cookie':flowCookie(challenge.id+'.'+secret),'referrer-policy':'no-referrer'}});
  }
  function pending(s,browser){
    if(!isOwner(s)||!browser)return null;
    const [id,secret]=browser.split('.');
    if(!tokenPattern.test(secret))return null;
    const row=db.prepare("SELECT * FROM passkey_challenges WHERE id=? AND kind='mail_oauth' AND tenant=? AND owner=? AND flow_sha=? AND used=0 AND expires>?")
      .get(id,s.tenant,s.owner,digest(secret),now());
    if(!row)return null;
    const client=findClient(row.scope_hash),policy=active(client,row.request_id);
    return {id,provider:client.provider,name:client.name,account:client.plan.account,approvalRef:client.approvalRef,features:JSON.parse(policy.features),days:policy.max_days,
      messages:policy.max_messages,offline:JSON.parse(row.scope_json).offline,expires:policy.expires,redirect:client.redirect};
  }
  function cancel(s,browser){
    const preview=pending(s,browser);
    if(!preview)return;
    ownerStore.consumeChallenge({id:preview.id,kind:'mail_oauth',tenant:s.tenant,owner:s.owner,flowSha:digest(browser.split('.')[1])});
    audit(clients.get(preview.provider),preview.id,'CANCEL');
  }
  function consent(s,browser,id){
    const preview=pending(s,browser);
    requireScope(preview&&preview.id===id);
    const row=ownerStore.consumeChallenge({id,kind:'mail_oauth',tenant:s.tenant,owner:s.owner,flowSha:digest(browser.split('.')[1])});
    const client=clients.get(preview.provider),policy=active(client,row.request_id);
    const {state,offline}=JSON.parse(row.scope_json);
    const code=mint('code',client,policy,Math.min(now()+90,policy.expires,s.expires_at),{challenge:row.challenge,offline,session:s.sha});
    const url=new URL(client.redirect);
    url.searchParams.set('code',code);
    url.searchParams.set('state',state);
    url.searchParams.set('iss',issuer);
    audit(client,policy.id,'CONSENT');
    return url.href;
  }
  function exchange(form){
    return store.transaction(()=>{
      const code=form.get('grant_type')==='authorization_code';
      requireScope((code||form.get('grant_type')==='refresh_token')&&new Set(form.keys()).size===form.size&&
        (form.get('resource')===resource||!form.has('resource')));
      const {client,policy,row}=resolve(form.get(code?'code':'refresh_token'),code?'code':'refresh');
      requireScope(client.id===form.get('client_id')&&(!form.has('scope')||
        form.get('scope').split(' ').every(s=>s===scope||(s==='offline_access'&&row.offline))));
      if(code){
        const verifier=form.get('code_verifier');
        requireScope(form.get('redirect_uri')===client.redirect&&/^[\w.~-]{43,128}$/.test(verifier)&&
          createHash('sha256').update(verifier).digest('base64url')===row.challenge&&
          db.prepare('SELECT 1 FROM owner_center_sessions WHERE sha=? AND expires>?').get(row.session_sha,now()));
      }
      requireScope(db.prepare('DELETE FROM google_mail_tokens WHERE sha=?').run(row.sha).changes===1);
      const expires=Math.min(now()+1800,policy.expires);
      const result={access_token:mint('access',client,policy,expires),token_type:'Bearer',expires_in:expires-now(),scope};
      if(row.offline){
        result.refresh_token=mint('refresh',client,policy,policy.expires,{offline:true});
        result.scope+=' offline_access';
      }
      audit(client,policy.id,code?'ISSUED':'REFRESH');
      return result;
    });
  }
  async function handle(request){
    const {pathname,searchParams}=new URL(request.url);
    if(request.method==='GET'&&pathname===issuerMetadata)return Response.json({
      issuer,authorization_endpoint:issuer+authPath+'authorize',token_endpoint:issuer+authPath+'token',
      client_id_metadata_document_supported:clients.has('antigravity'),response_types_supported:['code'],
      grant_types_supported:['authorization_code','refresh_token'],token_endpoint_auth_methods_supported:['none'],
      code_challenge_methods_supported:['S256'],scopes_supported:[scope,'offline_access'],authorization_response_iss_parameter_supported:true});
    if(request.method==='GET'&&[discovery,discovery+resourcePath].includes(pathname))
      return Response.json({resource,authorization_servers:[issuer],scopes_supported:[scope,'offline_access']});
    if(request.method==='GET'&&pathname===authPath+'authorize'){
      try{return authorize(searchParams);}catch{return fail('invalid_request');}
    }
    if(request.method==='POST'&&pathname===authPath+'token'&&request.headers.get('content-type')?.split(';')[0]==='application/x-www-form-urlencoded'){
      try{return Response.json(exchange(new URLSearchParams(await request.text())));}catch{return fail('invalid_grant');}
    }
    return fail('not_found',404);
  }
  return {describe,requestPolicy,validatePolicy,pending,consent,cancel,authenticate,audit,handle,
    name:ref=>findClient(ref)?.name,
    matches:url=>url.startsWith(authPath)||[issuerMetadata,discovery,discovery+resourcePath].includes(url),
    challenge:'Bearer resource_metadata="'+issuer+discovery+resourcePath+'", scope="'+scope+'"'};
}
