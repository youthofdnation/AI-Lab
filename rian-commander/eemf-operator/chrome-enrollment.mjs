// Per-install credentials are restricted to the Chrome endpoint. A pairing is
// not a job grant. A run or continuous sync requires separate scoped owner authorization.
import {createHash, randomUUID} from 'node:crypto';
const sha=x=>createHash('sha256').update(x).digest('hex');
const uuid=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const check=(value,err='CHROME_PAIR_INVALID')=>{if(!value)throw Error(err);};
const life=30*86400;
export function chromeEnrollment({store,rooms,directory,authStore,authenticationOptions,verifyAssertion,clock}){
  const db=store.db, now=()=>Math.floor(clock()/1000), pending=new Map();
  db.exec(`CREATE TABLE IF NOT EXISTS chrome_enrollments(
    hash TEXT PRIMARY KEY,tenant TEXT NOT NULL,owner TEXT NOT NULL,worker TEXT NOT NULL,
    device TEXT NOT NULL UNIQUE,profile TEXT NOT NULL,host TEXT NOT NULL,
    credential TEXT NOT NULL,expires INTEGER NOT NULL,UNIQUE(tenant,owner,worker));`);
  const columns='device,profile,host,worker,expires';
  function drop(row){
    const args=[row.tenant,row.owner,row.device];
    db.prepare("UPDATE chrome_cycles_v1 SET state='revoked' WHERE tenant=? AND owner=? AND device=? AND state IN ('ready','sending','verify')").run(...args);
    db.prepare('DELETE FROM chrome_profiles_v1 WHERE tenant=? AND owner=? AND device=?').run(...args);
    db.prepare('DELETE FROM chrome_enrollments WHERE tenant=? AND owner=? AND device=?').run(...args);
    store.audit(row.tenant,row.owner,row.device,'CHROME_UNPAIRED',now());
  }
  function expire(){
    for(const [k,v] of pending)if(now()-v.seen>90)pending.delete(k);
    for(const r of db.prepare(`SELECT * FROM chrome_enrollments e WHERE expires<=? OR NOT EXISTS
      (SELECT 1 FROM passkey_credentials c WHERE c.id=e.credential AND c.tenant=e.tenant AND c.owner=e.owner AND c.status='ACTIVE')`).all(now())){
      store.transaction(()=>drop(r));
    }
  }
  function list(actor){
    return db.prepare('SELECT '+columns+' FROM chrome_enrollments WHERE tenant=? AND owner=?').all(actor.tenantId,actor.id);
  }
  function current(actor,host){
    const links=rooms.listBridgeWorkers(actor).filter(b=>b.online&&b.hostname.toUpperCase()===host.toUpperCase()&&b.worker_id==="bridge-"+b.hostname);
    check(links.length===1,'CHROME_PAIR_BRIDGE');
    return links[0].worker_id;
  }
  function authenticate(header,x){
    const token=/^Bearer (rcv1_[a-zA-Z0-9_-]{43})$/.exec(header)?.[1];
    check(token&&typeof x?.profile==='string'&&uuid.test(x.profile)&&typeof x.host==='string'&&/^[A-Za-z0-9._-]{1,80}$/.test(x.host));
    const hash=sha(token),code=hash.slice(0,16);
    const r=db.prepare('SELECT * FROM chrome_enrollments WHERE hash=?').get(hash);
    if(!r){
      check(x.op==='hello'&&Object.keys(x).length===3);
      // No owner data, persistent writes, or execution privileges before approval.
      const old=pending.get(code);
      if(old)check(old.hash===hash&&old.host===x.host&&old.profile===x.profile);
      else if(pending.size>=128){
        for(const [k,v] of pending)if(now()-v.seen>90)pending.delete(k);
        check(pending.size<128,'CHROME_PAIR_BUSY');
      }
      pending.set(code,{hash,host:x.host,profile:x.profile,seen:now()});
      return null;
    }
    check(r.profile===x.profile&&r.host===x.host&&now()<r.expires&&authStore.credential(r.credential));
    const actor=directory.ownerFromVerifiedSession(r.tenant,r.owner);
    check(current(actor,r.host)===r.worker);
    return {actor,deviceId:r.device,via:'chrome-profile'};
  }
  function binding(actor,code){
    check(typeof code==='string'&&/^[a-f0-9]{16}$/.test(code));
    const p=pending.get(code);
    check(p&&now()-p.seen<=90,'CHROME_PAIR_NOT_FOUND');
    const worker=current(actor,p.host);
    check(!list(actor).some(r=>r.worker===worker),'CHROME_PAIR_EXISTS');
    return {...p,worker,scope:sha(JSON.stringify(['chrome-enroll-v1',actor.tenantId,actor.id,p.hash,p.host,p.profile,worker,life]))};
  }
  async function owner(auth,action,x,stillLoggedIn){
    check(auth.via==='cookie','CHROME_OWNER_REQUIRED');
    const {actor,session:{tenant,owner,sha:sessionSha}}=auth;
    if(action==='unpair'){
      const row=list(actor).find(r=>r.device===x.device);
      check(row);
      store.transaction(()=>drop({...row,tenant,owner}));
      return {unpaired:true};
    }
    const p=binding(actor,x.code);
    const proof={kind:'pair_chrome',tenant,owner,sessionSha};
    if(action==='pair-info')return {host:p.host,profile:p.profile,worker:p.worker};
    check(x.host===p.host&&x.profile===p.profile&&x.worker===p.worker);
    if(action==='pair-options'){
      const keys=authStore.credentials(tenant,owner);
      check(keys.length,'CHROME_PASSKEY_REQUIRED');
      const optionsJSON=await authenticationOptions(keys);
      const challenge=authStore.createChallenge({...proof,challenge:optionsJSON.challenge,scopeHash:p.scope});
      return {challenge_id:challenge.id,optionsJSON};
    }
    check(action==='pair');
    const challenge=authStore.consumeChallenge({...proof,id:x.challenge_id});
    check(challenge.scope_hash===p.scope);
    const key=await verifyAssertion(x.response,challenge.challenge,tenant,owner);
    check(stillLoggedIn()&&authStore.credential(key.id)&&binding(actor,x.code).scope===p.scope);
    const device='chrome:'+randomUUID(),expires=now()+life;
    store.transaction(()=>{
      db.prepare('INSERT INTO chrome_enrollments VALUES (?,?,?,?,?,?,?,?,?)')
        .run(p.hash,tenant,owner,p.worker,device,p.profile,p.host,key.id,expires);
      store.audit(tenant,owner,device,'CHROME_PAIRED',now());
    });
    pending.delete(x.code);
    return {device,expires};
  }
  return {authenticate,owner,expire,list};
}
