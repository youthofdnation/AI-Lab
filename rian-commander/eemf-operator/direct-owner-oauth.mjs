import {createHash,randomBytes} from 'node:crypto';

const random=()=>randomBytes(32).toString('base64url');
const digest=value=>createHash('sha256').update(value).digest('base64url');
const opaque=/^[A-Za-z0-9_-]{43}$/;
const lifetime=600;

export function registeredRedirect(value){
  if(typeof value!=='string'||value.length>1024)return false;
  try{
    const u=new URL(value);
    if(u.username||u.password||u.search||u.hash)return false;
    if(u.protocol==='http:'&&u.hostname==='127.0.0.1')return /^\/callback(?:\/[\w-]+)?\/?$/.test(u.pathname);
    if(u.protocol!=='https:'||u.port)return false;
    if(u.hostname==='chatgpt.com')return u.pathname==='/connector_platform_oauth_redirect'||/^\/connector\/oauth\/[\w-]+$/.test(u.pathname);
    return ['claude.ai','claude.com'].includes(u.hostname)&&u.pathname==='/api/mcp/auth_callback';
  }catch{return false;}
}

// Browser interaction and the one-use code live at the permission center.
// The gateway remains the issuer and authenticates both back-channel calls.
export class DirectOwnerOAuth {
  constructor(store,issuer,clock=()=>Date.now()){
    if(new URL(issuer).origin!==issuer||!issuer.startsWith('https://'))throw Error('INVALID_TRANSFER_ISSUER');
    this.store=store;this.issuer=issuer;this.now=()=>Math.floor(clock()/1000);
    store.db.exec(`CREATE TABLE IF NOT EXISTS direct_oauth_requests (
      id TEXT PRIMARY KEY, tenant TEXT NOT NULL, owner TEXT NOT NULL, expires INTEGER NOT NULL,
      browser TEXT, code TEXT UNIQUE, session_sha TEXT, cipher BLOB NOT NULL, iv BLOB NOT NULL, tag BLOB NOT NULL
    ); CREATE INDEX IF NOT EXISTS direct_oauth_expires ON direct_oauth_requests(expires)`);
  }
  prepare(actor,data){
    if(actor.kind!=='owner'||!data||Object.keys(data).sort().join(',')!=='challenge,client_id,redirect,resource,scope,state'||
       !opaque.test(data.challenge)||typeof data.client_id!=='string'||!/^rian\.[\w.-]{1,2995}$/.test(data.client_id)||
       !registeredRedirect(data.redirect)||data.resource!==this.issuer+'/mcp'||typeof data.state!=='string'||data.state.length>2048||
       !['eemf:operate','eemf:operate offline_access','offline_access eemf:operate'].includes(data.scope))
      throw Error('INVALID_AUTHORIZATION_REQUEST');
    return this.store.transaction(()=>{
      this.store.db.prepare('DELETE FROM direct_oauth_requests WHERE expires<=?').run(this.now());
      if(this.store.db.prepare('SELECT count(*) AS n FROM direct_oauth_requests').get().n>=1024)throw Error('TOO_MANY_REQUESTS');
      const handle=random(),id=digest(handle);
      const {cipher,iv,tag}=this.store.encrypt(Buffer.from(JSON.stringify(data)),'direct-oauth|'+id);
      this.store.db.prepare('INSERT INTO direct_oauth_requests(id,tenant,owner,expires,cipher,iv,tag) VALUES (?,?,?,?,?,?,?)')
        .run(id,actor.tenantId,actor.id,this.now()+lifetime,cipher,iv,tag);
      return handle;
    });
  }
  bind(handle){
    if(!opaque.test(handle))throw Error('AUTHORIZATION_EXPIRED');
    const id=digest(handle),browser=random();
    if(this.store.db.prepare('UPDATE direct_oauth_requests SET browser=? WHERE id=? AND browser IS NULL AND expires>?')
      .run(digest(browser),id,this.now()).changes!==1)throw Error('AUTHORIZATION_EXPIRED');
    return id+'.'+browser;
  }
  pending(cookie){
    if(typeof cookie!=='string')return null;
    const fields=cookie.split('.');
    if(fields.length!==2||!fields.every(s=>opaque.test(s)))return null;
    return this.store.db.prepare('SELECT * FROM direct_oauth_requests WHERE id=? AND browser=? AND code IS NULL AND expires>?')
      .get(fields[0],digest(fields[1]),this.now())||null;
  }
  data(row){return JSON.parse(this.store.decrypt(row,'direct-oauth|'+row.id).toString());}
  authorize(cookie,session,id){
    return this.store.transaction(()=>{
      const row=this.pending(cookie);
      if(!row||row.id!==id||!session||row.tenant!==session.tenant||row.owner!==session.owner)throw Error('OWNER_SCOPE_MISMATCH');
      const code=random(),request=this.data(row),url=new URL(request.redirect);
      this.store.db.prepare('UPDATE direct_oauth_requests SET code=?,session_sha=?,expires=? WHERE id=?')
        .run(digest(code),session.sha,Math.min(this.now()+90,session.expires_at),row.id);
      this.store.audit(row.tenant,row.owner,row.id,'DIRECT_OAUTH_CONSENT',this.now());
      url.searchParams.set('code',code);url.searchParams.set('iss',this.issuer);
      if(request.state)url.searchParams.set('state',request.state);
      return url.toString();
    });
  }
  redeem(actor,{code,client_id,redirect,resource,verifier}){
    if(actor.kind!=='owner'||!opaque.test(code)||typeof verifier!=='string'||!/^[\w.~-]{43,128}$/.test(verifier))throw Error('INVALID_GRANT');
    return this.store.transaction(()=>{
      const row=this.store.db.prepare(`SELECT r.* FROM direct_oauth_requests r JOIN owner_center_sessions s ON s.sha=r.session_sha
        WHERE r.code=? AND r.tenant=? AND r.owner=? AND s.tenant=r.tenant AND s.owner=r.owner AND r.expires>? AND s.expires>?`)
        .get(digest(code),actor.tenantId,actor.id,this.now(),this.now());
      if(!row)throw Error('INVALID_GRANT');
      const request=this.data(row);
      if(request.client_id!==client_id||request.redirect!==redirect||request.resource!==resource||request.challenge!==digest(verifier))throw Error('INVALID_GRANT');
      this.store.db.prepare('DELETE FROM direct_oauth_requests WHERE id=?').run(row.id);
      return {authorized:true,scope:request.scope};
    });
  }
}
