import {createHash,createHmac,randomBytes} from 'node:crypto';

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
  constructor(store,issuer,clock=()=>Date.now(),purpose='transfer'){
    if(new URL(issuer).origin!==issuer||!issuer.startsWith('https://'))throw Error('INVALID_TRANSFER_ISSUER');
    if(!['transfer','memory'].includes(purpose))throw Error('INVALID_OAUTH_PURPOSE');
    this.resource=issuer+(purpose==='memory'?'/v2/collaboration/mcp':'/mcp');
    this.scope=purpose==='memory'?'project:memory':'eemf:operate';
    this.consentEvent=purpose==='memory'?'MEMORY_OAUTH_CONSENT':'DIRECT_OAUTH_CONSENT';
    this.store=store;this.issuer=issuer;this.now=()=>Math.floor(clock()/1000);
    store.db.exec(`CREATE TABLE IF NOT EXISTS direct_oauth_requests (
      id TEXT PRIMARY KEY, tenant TEXT NOT NULL, owner TEXT NOT NULL, expires INTEGER NOT NULL,
      browser TEXT, code TEXT UNIQUE, session_sha TEXT, cipher BLOB NOT NULL, iv BLOB NOT NULL, tag BLOB NOT NULL
    ); CREATE INDEX IF NOT EXISTS direct_oauth_expires ON direct_oauth_requests(expires);
    CREATE TABLE IF NOT EXISTS direct_oauth_phone (
      request_id TEXT PRIMARY KEY REFERENCES direct_oauth_requests(id) ON DELETE CASCADE,
      code_hash TEXT NOT NULL UNIQUE, approved_session TEXT, cipher BLOB, iv BLOB, tag BLOB
    ); CREATE TABLE IF NOT EXISTS direct_oauth_phone_attempts (
      session_sha TEXT PRIMARY KEY REFERENCES owner_center_sessions(sha) ON DELETE CASCADE,
      attempts INTEGER NOT NULL, reset_at INTEGER NOT NULL
    ); CREATE TABLE IF NOT EXISTS direct_oauth_phone_receipts (
      request_id TEXT PRIMARY KEY, session_sha TEXT NOT NULL REFERENCES owner_center_sessions(sha) ON DELETE CASCADE,
      expires INTEGER NOT NULL
    )`);
  }
  prepare(actor,data){
    if(actor.kind!=='owner'||!data||Object.keys(data).sort().join(',')!=='challenge,client_id,redirect,resource,scope,state'||
       !opaque.test(data.challenge)||typeof data.client_id!=='string'||!/^rian\.[\w.-]{1,2995}$/.test(data.client_id)||
       !registeredRedirect(data.redirect)||data.resource!==this.resource||typeof data.state!=='string'||data.state.length>2048||
       ![this.scope,this.scope+' offline_access','offline_access '+this.scope].includes(data.scope))
      throw Error('INVALID_AUTHORIZATION_REQUEST');
    return this.store.transaction(()=>{
      this.store.db.prepare('DELETE FROM direct_oauth_requests WHERE expires<=?').run(this.now());
      this.store.db.prepare('DELETE FROM direct_oauth_phone_receipts WHERE expires<=?').run(this.now());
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
  browserRequest(cookie){
    if(typeof cookie!=='string')return null;
    const fields=cookie.split('.');
    if(fields.length!==2||!fields.every(s=>opaque.test(s)))return null;
    return this.store.db.prepare('SELECT * FROM direct_oauth_requests WHERE id=? AND browser=? AND expires>?')
      .get(fields[0],digest(fields[1]),this.now())||null;
  }
  pending(cookie){
    const row=this.browserRequest(cookie);
    return row&&!row.code?row:null;
  }
  data(row){
    const request=JSON.parse(this.store.decrypt(row,'direct-oauth|'+row.id).toString());
    if(request.resource!==this.resource)throw Error('INVALID_GRANT');
    return request;
  }
  // The phone receives a user code, never the browser binding or the OAuth code.
  // The signed-in owner compares it with the PC and confirms the registered callback.
  startPhone(cookie,secret){
    const row=this.browserRequest(cookie);
    if(!row)throw Error('AUTHORIZATION_EXPIRED');
    if(row.code&&!this.store.db.prepare('SELECT 1 FROM direct_oauth_phone WHERE request_id=? AND cipher IS NOT NULL').get(row.id))
      throw Error('AUTHORIZATION_EXPIRED');
    const alphabet='23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
    const bytes=createHmac('sha256',secret).update('direct-phone|'+row.id).digest();
    const code=Array.from(bytes.subarray(0,10),n=>alphabet[n&31]).join('');
    this.store.db.prepare('INSERT INTO direct_oauth_phone(request_id,code_hash) VALUES (?,?) ON CONFLICT(request_id) DO NOTHING')
      .run(row.id,digest(code));
    return {user_code:code.slice(0,5)+'-'+code.slice(5),expires_at:row.expires};
  }
  phoneRequest(session,input){
    const code=typeof input==='string'?input.trim().toUpperCase().replace('-',''):'';
    if(!session||!/^[2-9A-HJ-NP-Z]{10}$/.test(code))throw Error('PHONE_CODE_INVALID');
    const row=this.store.db.prepare(`SELECT r.* FROM direct_oauth_requests r JOIN direct_oauth_phone p ON p.request_id=r.id
      WHERE p.code_hash=? AND p.approved_session IS NULL AND r.code IS NULL AND r.expires>? AND r.tenant=? AND r.owner=?`)
      .get(digest(code),this.now(),session.tenant,session.owner);
    if(!row)throw Error('PHONE_CODE_INVALID');
    return row;
  }
  allowPhoneLookup(session){
    const row=this.store.db.prepare(`INSERT INTO direct_oauth_phone_attempts(session_sha,attempts,reset_at) VALUES (?,1,?)
      ON CONFLICT(session_sha) DO UPDATE SET attempts=CASE WHEN reset_at<=? THEN 1 ELSE attempts+1 END,
      reset_at=CASE WHEN reset_at<=? THEN excluded.reset_at ELSE reset_at END RETURNING attempts`)
      .get(session.sha,this.now()+60,this.now(),this.now());
    return row.attempts<=10;
  }
  approvePhone(session,input,id){
    return this.store.transaction(()=>{
      const row=this.phoneRequest(session,input);
      if(row.id!==id)throw Error('PHONE_CODE_INVALID');
      this.store.db.prepare('UPDATE direct_oauth_phone SET approved_session=? WHERE request_id=?').run(session.sha,row.id);
      this.store.audit(row.tenant,row.owner,row.id,'DIRECT_OAUTH_PHONE_CONSENT',this.now());
    });
  }
  pollPhone(cookie){
    return this.store.transaction(()=>{
      const row=this.browserRequest(cookie);
      if(!row)throw Error('AUTHORIZATION_EXPIRED');
      const pair=this.store.db.prepare('SELECT * FROM direct_oauth_phone WHERE request_id=?').get(row.id);
      if(!pair)throw Error('AUTHORIZATION_EXPIRED');
      if(!pair.approved_session)return {state:'pending'};
      const session=this.store.db.prepare('SELECT sha,expires AS expires_at FROM owner_center_sessions WHERE sha=? AND tenant=? AND owner=? AND expires>?')
        .get(pair.approved_session,row.tenant,row.owner,this.now());
      if(!session)throw Error('AUTHORIZATION_EXPIRED');
      const aad='direct-phone-return|'+row.id;
      if(row.code){
        if(!pair.cipher)throw Error('AUTHORIZATION_EXPIRED');
        return {redirect:this.store.decrypt(pair,aad).toString()};
      }
      const redirect=this.issue(row,session);
      const {cipher,iv,tag}=this.store.encrypt(Buffer.from(redirect),aad);
      this.store.db.prepare('UPDATE direct_oauth_phone SET cipher=?,iv=?,tag=? WHERE request_id=?')
        .run(cipher,iv,tag,row.id);
      return {redirect};
    });
  }
  phoneReceipt(session,id){
    if(typeof id!=='string'||!opaque.test(id))throw Error('AUTHORIZATION_EXPIRED');
    if(this.store.db.prepare('SELECT 1 FROM direct_oauth_phone_receipts WHERE request_id=? AND session_sha=? AND expires>?')
      .get(id,session.sha,this.now()))return {state:'connected'};
    if(this.store.db.prepare(`SELECT 1 FROM direct_oauth_phone p JOIN direct_oauth_requests r ON r.id=p.request_id
      WHERE p.request_id=? AND p.approved_session=? AND r.expires>?`).get(id,session.sha,this.now()))return {state:'approved'};
    throw Error('AUTHORIZATION_EXPIRED');
  }
  issue(row,session){
    const code=random(),request=this.data(row),url=new URL(request.redirect);
    this.store.db.prepare('UPDATE direct_oauth_requests SET code=?,session_sha=?,expires=? WHERE id=?')
      .run(digest(code),session.sha,Math.min(this.now()+90,session.expires_at,row.expires),row.id);
    this.store.audit(row.tenant,row.owner,row.id,this.consentEvent,this.now());
    url.searchParams.set('code',code);url.searchParams.set('iss',this.issuer);
    if(request.state)url.searchParams.set('state',request.state);
    return url.toString();
  }
  authorize(cookie,session,id){
    return this.store.transaction(()=>{
      const row=this.pending(cookie);
      if(!row||row.id!==id||!session||row.tenant!==session.tenant||row.owner!==session.owner)throw Error('OWNER_SCOPE_MISMATCH');
      return this.issue(row,session);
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
      this.store.db.prepare(`INSERT INTO direct_oauth_phone_receipts(request_id,session_sha,expires)
        SELECT request_id,approved_session,? FROM direct_oauth_phone WHERE request_id=? AND approved_session=? AND cipher IS NOT NULL`)
        .run(this.now()+lifetime,row.id,row.session_sha);
      this.store.db.prepare('DELETE FROM direct_oauth_requests WHERE id=?').run(row.id);
      return {authorized:true,scope:request.scope};
    });
  }
}
