// A standing grant is a separate, signed capability. No cookie or passkey response
// is saved for replay. The PC still receives a single, short-lived plan at a time.
import {createHash,randomUUID} from 'node:crypto';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const requireOk=(value,error='CHROME_SYNC_SCOPE')=>{if(!value)throw Error(error);};
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const live="('ready','sending','verify')";
const pending="('queued','ready','sending','verify')";
const sources=['chatgpt-web','claude-web','gemini-web'];
const waitLimit=3600, backlog=16;
export function chromeSync({store,rooms,now,links,scope,order,limit}){
  const db=store.db;
  // Session-independent, short-lived client readiness. This grants no access.
  const readers=new Map();
  function reader(device,profile){
    const r=readers.get(device);
    return r?.profile===profile&&r.at>now()-60?r:null;
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS chrome_sync_grants(
      id TEXT PRIMARY KEY,tenant TEXT NOT NULL,owner TEXT NOT NULL,device TEXT NOT NULL,
      profile TEXT NOT NULL,host TEXT NOT NULL,project TEXT NOT NULL,room TEXT NOT NULL,
      targets TEXT NOT NULL,streams TEXT NOT NULL,credential TEXT NOT NULL,
      created INTEGER NOT NULL,expires INTEGER NOT NULL,state TEXT NOT NULL,reason TEXT);
    CREATE UNIQUE INDEX IF NOT EXISTS chrome_sync_device ON chrome_sync_grants(device) WHERE state='active';
    CREATE UNIQUE INDEX IF NOT EXISTS chrome_sync_room ON chrome_sync_grants(room) WHERE state='active';
    CREATE TABLE IF NOT EXISTS chrome_sync_items(
      id TEXT PRIMARY KEY,grant_id TEXT NOT NULL,request TEXT NOT NULL,
      source TEXT NOT NULL,UNIQUE(grant_id,request));
    CREATE TABLE IF NOT EXISTS chrome_sync_inputs(
      grant_id TEXT NOT NULL,stream TEXT NOT NULL,message TEXT NOT NULL,created INTEGER NOT NULL,
      PRIMARY KEY(grant_id,stream));
    CREATE INDEX IF NOT EXISTS chrome_sync_pending ON chrome_cycles_v1(session,state);
    CREATE TRIGGER IF NOT EXISTS chrome_sync_closed AFTER UPDATE OF state ON chrome_sync_grants
      WHEN NEW.state<>'active' BEGIN
        UPDATE chrome_cycles_v1 SET state='revoked',reason=NEW.reason
          WHERE session='sync:'||NEW.id AND state IN ${pending};
        DELETE FROM chrome_sync_inputs WHERE grant_id=NEW.id;
      END;
    CREATE TRIGGER IF NOT EXISTS chrome_sync_unpaired AFTER DELETE ON chrome_enrollments BEGIN
      UPDATE chrome_sync_grants SET state='revoked',reason='UNPAIRED' WHERE device=OLD.device AND state='active';
    END;
    CREATE TRIGGER IF NOT EXISTS chrome_sync_unlinked AFTER DELETE ON agent_web_links BEGIN
      UPDATE chrome_sync_grants SET state='revoked',reason='LINK_CHANGED' WHERE room=OLD.room_id AND state='active';
    END;
    CREATE TRIGGER IF NOT EXISTS chrome_sync_disabled AFTER UPDATE OF auto_sync,sync_paused ON agent_web_links
      WHEN NEW.auto_sync=0 OR NEW.sync_paused=1 BEGIN
        UPDATE chrome_sync_grants SET state='revoked',reason='LINK_CHANGED' WHERE room=OLD.room_id AND state='active';
      END;
    CREATE TRIGGER IF NOT EXISTS chrome_sync_paused AFTER UPDATE OF state ON agent_rooms
      WHEN NEW.state IN ('PAUSED','STOPPED','ARCHIVED') BEGIN
        UPDATE chrome_sync_grants SET state='revoked',reason='ROOM_STOP' WHERE room=OLD.id AND state='active';
      END;
    CREATE TRIGGER IF NOT EXISTS chrome_sync_failed AFTER UPDATE OF state ON chrome_cycles_v1
      WHEN NEW.session LIKE 'sync:%' AND NEW.state IN ('stopped','expired','revoked') AND OLD.state IN ${live} BEGIN
        UPDATE chrome_sync_grants SET state='stopped',reason=coalesce(NEW.reason,'RUN_STOP')
          WHERE id=substr(NEW.session,6) AND state='active';
      END;
  `);
  // New signed scopes only. A saved wait never grants a second send after a claim.
  const autoWait=g=>JSON.parse(g.streams).some(s=>s.direct===true&&s.autoWait===true);
  const waiting=/^WAIT_(TAB|COMPOSER)_([0-9]+)_[a-f0-9-]{36}$/;
  function defer(g,j,why){
    if(j.state!=='ready'||!['TAB','COMPOSER'].includes(why)||!autoWait(g))return null;
    const at=now(),age=at-j.created,delay=age<60?20:age<300?60:180;
    const until=Math.min(g.expires,j.created+waitLimit);
    return {deadline:until,reason:'WAIT_'+why+'_'+(at+delay)+'_'+randomUUID()};
  }
  function expire(){
    for(const [key,r] of readers)if(r.at<=now()-60)readers.delete(key);
    db.prepare(`UPDATE chrome_sync_grants SET state='expired',reason='GRANT_EXPIRED' WHERE state='active' AND
      (expires<=? OR NOT EXISTS (SELECT 1 FROM chrome_enrollments e WHERE e.device=chrome_sync_grants.device
        AND e.tenant=chrome_sync_grants.tenant AND e.owner=chrome_sync_grants.owner AND e.profile=chrome_sync_grants.profile
        AND e.host=chrome_sync_grants.host AND e.expires>?)
      OR NOT EXISTS (SELECT 1 FROM passkey_credentials c WHERE c.id=chrome_sync_grants.credential
        AND c.tenant=chrome_sync_grants.tenant AND c.owner=chrome_sync_grants.owner AND c.status='ACTIVE'))`).run(now(),now());
    // A disconnected worker cannot have sent a ready step. A sending or verify
    // step remains subject to the original fail-closed timeout below.
    const lost=db.prepare("SELECT id,session,step,state,created FROM chrome_cycles_v1 WHERE state='ready' AND session LIKE 'sync:%' AND deadline<=?").all(now());
    for(const j of lost){
      const g=db.prepare("SELECT streams,expires FROM chrome_sync_grants WHERE id=? AND state='active' AND expires>?").get(j.session.slice(5),now());
      const w=g&&defer(g,j,'TAB');
      if(w)db.prepare("UPDATE chrome_cycles_v1 SET state='queued',reason=?,deadline=? WHERE id=? AND state='ready' AND step=? AND deadline<=?")
        .run(w.reason,w.deadline,j.id,j.step,now());
    }
    db.prepare(`UPDATE chrome_sync_grants SET state='stopped',reason='PRECHECK_EXPIRED'
      WHERE state='active' AND id IN (SELECT substr(session,6) FROM chrome_cycles_v1
      WHERE state='queued' AND reason GLOB 'HOLD_*' AND session LIKE 'sync:%' AND deadline<=?)`).run(now());
    db.prepare("UPDATE chrome_cycles_v1 SET state='expired',reason='QUEUE_EXPIRED' WHERE state='queued' AND deadline<=?").run(now());
    db.prepare('DELETE FROM chrome_sync_inputs WHERE created<=?').run(now()-limit);
    db.prepare('DELETE FROM chrome_sync_items WHERE grant_id IN (SELECT id FROM chrome_sync_grants WHERE expires<?)').run(now()-7*86400);
    db.prepare("DELETE FROM chrome_sync_grants WHERE expires<? AND state<>'active'").run(now()-7*86400);
  }
  function panelSources(room){
    const streams=db.prepare(`SELECT s.id,l.provider,s.expires FROM agent_web_live s JOIN agent_web_links l ON l.id=s.link_id
      WHERE l.room_id=? AND s.mode='panel' AND s.paired=1 AND s.expires>? ORDER BY l.provider`).all(room,now());
    return {providers:streams.map(x=>x.provider),hash:hash(streams),streams};
  }
  function binding(actor,x){
    requireOk(x.prompt==='' && [3600,86400,604800,2592000].includes(x.duration)
      && typeof x.test==='boolean' && typeof x.panels==='boolean');
    const e=db.prepare(`SELECT * FROM chrome_enrollments WHERE device=? AND tenant=? AND owner=? AND profile=? AND host=? AND expires>?`)
      .get(x.device,actor.tenantId,actor.id,x.profile,x.host,now());
    requireOk(e,'CHROME_PAIR_REQUIRED');
    const targets=hash(links(actor,x.room,x.project));
    requireOk(targets===x.targetHash,'CHROME_LINK_CHANGED');
    const p=panelSources(x.room);
    requireOk(x.preflight===undefined||(x.preflight===true&&x.directInputs===true&&x.test));
    requireOk(x.autoWait===undefined||(x.autoWait===true&&x.directInputs===true));
    if(x.directInputs===true){
      requireOk(!x.panels && !!reader(x.device,x.profile),'CHROME_INPUT_CLIENT_REQUIRED');
      // Distinct consent. Neither a room-only nor a legacy panel assertion can
      // be used for reading the three conversations under the enrollment.
      const streams=sources.map(provider=>({provider,direct:true,...(x.autoWait?{autoWait:true}:{}),...(x.preflight?{preflight:true}:{})}));
      const signed=hash(['chrome-direct-input-v1',scope(actor,x),targets,e.worker,e.expires,
        x.duration,x.test,streams,backlog,waitLimit,limit,order]);
      return {signed,targets,streams,expires:Math.min(e.expires,now()+x.duration)};
    }
    requireOk(x.directInputs===undefined||x.directInputs===false);
    if(x.panels)requireOk(p.streams.length && x.panelHash===p.hash,'CHROME_PANEL_CHANGED');
    const streams=x.panels?p.streams:[];
    const signed=hash(['chrome-continuous-v1',scope(actor,x),targets,e.worker,e.expires,
      x.duration,x.test,streams,backlog,waitLimit,limit,order]);
    return {signed,targets,streams,expires:Math.min(e.expires,now()+x.duration)};
  }
  function free(x){
    requireOk(!db.prepare("SELECT 1 FROM chrome_sync_grants WHERE state='active' AND (device=? OR room=?)")
      .get(x.device,x.room),'CHROME_ALREADY_RUNNING');
  }
  function issue(actor,x,credential,signed){
    const info=binding(actor,x);
    requireOk(signed===info.signed);
    store.transaction(()=>{
      free(x);
      requireOk(!db.prepare("SELECT 1 FROM chrome_cycles_v1 WHERE state IN "+live+" AND (device=? OR room=?)")
        .get(x.device,x.room),'CHROME_ALREADY_RUNNING');
      db.prepare("INSERT INTO chrome_sync_grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'active',NULL)")
        .run(x.id,actor.tenantId,actor.id,x.device,x.profile,x.host,x.project,x.room,info.targets,
          JSON.stringify(info.streams),credential,now(),info.expires);
      store.audit(actor.tenantId,actor.id,x.id,'CHROME_SYNC_GRANTED',now());
      if(x.test){
        const g=grant(actor,x.id);
        for(const n of [1,2])enqueue(actor,g,'test-'+n,'','test');
      }
    });
    return {id:x.id,expires:info.expires};
  }
  function grant(actor,id){
    const g=db.prepare("SELECT * FROM chrome_sync_grants WHERE id=? AND tenant=? AND owner=? AND state='active' AND expires>?")
      .get(id,actor.tenantId,actor.id,now());
    requireOk(g,'CHROME_SYNC_INACTIVE');
    return g;
  }
  function valid(actor,g){
    requireOk(g.targets===hash(links(actor,g.room,g.project)),'CHROME_LINK_CHANGED');
  }
  function enqueue(actor,g,request,prompt,source,origin=null){
    valid(actor,g);
    const previous=db.prepare('SELECT id FROM chrome_sync_items WHERE grant_id=? AND request=?').get(g.id,request);
    if(previous){
      const j=db.prepare('SELECT * FROM chrome_cycles_v1 WHERE id=?').get(previous.id);
      requireOk(j&&JSON.parse(store.decrypt(j,'chrome:'+j.id).toString())===prompt,'CHROME_DUPLICATE');
      return {id:j.id,duplicate:true};
    }
    const session='sync:'+g.id;
    const count=db.prepare("SELECT count(*) n FROM chrome_cycles_v1 WHERE session=? AND state IN "+pending).get(session).n;
    requireOk(count<backlog,'CHROME_QUEUE_FULL');
    const id=randomUUID(),key=scope(actor,{...g,id,prompt},false);
    const s=store.encrypt(Buffer.from(JSON.stringify(prompt)),'chrome:'+id);
    // Keep the source pair in provider order as the other receipts are inserted.
    const receipts=origin?[origin.receipt]:[];
    const first=origin?.index===0?1:0;
    db.prepare("INSERT INTO chrome_cycles_v1 VALUES(?,?,?,?,?,?,?,?,?,?,?,?, 'queued',?,?,?,NULL,?,?,?)")
      .run(id,g.tenant,g.owner,g.device,g.profile,g.host,g.project,g.room,key,session,g.credential,
        Math.min(now()+waitLimit,g.expires),first,JSON.stringify(receipts),now(),s.cipher,s.iv,s.tag);
    db.prepare('INSERT INTO chrome_sync_items VALUES(?,?,?,?)').run(id,g.id,request,source);
    return {id,duplicate:false};
  }
  function submit(actor,x){
    requireOk(uuid.test(x.request)&&typeof x.prompt==='string'&&x.prompt.trim()&&x.prompt.trim().length<=2000,'CHROME_PROMPT');
    return store.transaction(()=>{
      const g=grant(actor,x.id);
      requireOk(g.room===x.room&&g.project===x.project);
      return enqueue(actor,g,x.request,x.prompt.trim(),'room');
    });
  }
  function stop(actor,id){
    const g=grant(actor,id);
    db.prepare("UPDATE chrome_sync_grants SET state='revoked',reason='OWNER_STOP' WHERE id=?").run(g.id);
    store.audit(g.tenant,g.owner,g.id,'CHROME_SYNC_REVOKED',now());
    return {stopped:true};
  }
  // Only a newly signed direct startup test can wait for the owner. Any claim,
  // receipt, timeout or uncertain send retains the original fail-closed behavior.
  function firstTest(g,j){
    return j.session==='sync:'+g.id && j.step===0 && j.receipts==='[]' &&
      JSON.parse(g.streams).some(s=>s.direct===true&&s.preflight===true) &&
      !!db.prepare("SELECT 1 FROM chrome_sync_items WHERE id=? AND grant_id=? AND source='test'").get(j.id,g.id);
  }
  function waitPlan(actor,j,why){
    if(!j.session.startsWith('sync:')||j.state!=='ready')return null;
    return defer(grant(actor,j.session.slice(5)),j,why);
  }
  function canWait(actor,j,why){
    if(j.state!=='ready'||!['TAB','COMPOSER'].includes(why)||!j.session.startsWith('sync:'))return false;
    return firstTest(grant(actor,j.session.slice(5)),j);
  }
  function retry(actor,x){
    const g=grant(actor,x.id);
    const j=db.prepare("SELECT * FROM chrome_cycles_v1 WHERE id=? AND state='queued' AND deadline>?").get(x.job,now());
    requireOk(j&&j.session==='sync:'+g.id&&j.reason===x.hold&&
      ((autoWait(g)&&waiting.test(j.reason))||(firstTest(g,j)&&/^HOLD_(TAB|COMPOSER)_/.test(j.reason))),'CHROME_RECHECK_STALE');
    valid(actor,g);
    requireOk(readiness(g).ready.length===3,'CHROME_TABS_NOT_READY');
    const changed=db.prepare("UPDATE chrome_cycles_v1 SET reason=NULL WHERE id=? AND state='queued' AND reason=?")
      .run(j.id,j.reason);
    requireOk(changed.changes===1);
    store.audit(g.tenant,g.owner,g.id,'CHROME_TEST_RECHECK',now());
    return {resumed:true};
  }
  function promote(auth,ids){
    if(auth.via!=='chrome-profile')return;
    const g=db.prepare(`SELECT * FROM chrome_sync_grants WHERE tenant=? AND owner=? AND device=? AND profile=? AND host=? AND state='active'`).get(...ids);
    if(!g)return;
    const j=db.prepare("SELECT * FROM chrome_cycles_v1 WHERE session=? AND state='queued' ORDER BY rowid LIMIT 1").get('sync:'+g.id);
    if(!j)return;
    if(j.reason){
      const wait=waiting.exec(j.reason);
      if(!wait||!autoWait(g)||Number(wait[2])>now())return;
    }
    if((autoWait(g)||firstTest(g,j))&&readiness(g).ready.length!==3)return;
    try{valid(auth.actor,g);}catch{stop(auth.actor,g.id);return;}
    db.prepare(`UPDATE chrome_cycles_v1 SET state='ready',reason=NULL,deadline=? WHERE id=? AND state='queued' AND deadline>?
      AND NOT EXISTS(SELECT 1 FROM chrome_cycles_v1 WHERE (device=? OR room=?) AND state IN ${live})`)
      .run(Math.min(g.expires,now()+limit,autoWait(g)?j.created+waitLimit:Infinity),j.id,now(),g.device,g.room);
  }
  function checkJob(auth,j){
    if(!j.session.startsWith('sync:'))return;
    requireOk(auth.via==='chrome-profile');
    const g=grant(auth.actor,j.session.slice(5));
    requireOk(['device','profile','host','room','project','credential'].every(k=>g[k]===j[k]));
    valid(auth.actor,g);
  }
  // Reconcile synthetic acceptance on reconnect even when the original
  // progress events were missed. No message content is read or exported.
  function testAudit(g){
    const items=db.prepare(`SELECT j.id,j.state,j.step,j.receipts FROM chrome_sync_items i
      JOIN chrome_cycles_v1 j ON j.id=i.id AND j.session='sync:'||i.grant_id
      WHERE i.grant_id=? AND i.source='test' AND i.request IN ('test-1','test-2')
        AND j.tenant=? AND j.owner=? AND j.room=? AND j.project=? AND j.device=?
        AND j.profile=? AND j.host=? AND j.credential=? ORDER BY i.rowid`)
      .all(g.id,g.tenant,g.owner,g.room,g.project,g.device,g.profile,g.host,g.credential);
    const stats={tests:items.length,passed:0,verified:0,records:0};
    if(!items.length)return stats;
    const record=db.prepare(`SELECT m.id FROM agent_room_messages m JOIN agent_web_origin w ON w.message_id=m.id
      WHERE m.room_id=? AND m.seq=? AND m.from_id=? AND w.channel='capture' AND w.source_provider=?`);
    const seen=new Set();
    for(const j of items){
      const pairs=JSON.parse(j.receipts);
      let valid=0;
      for(let i=0;i<order.length;i++){
        const p=pairs[i],provider=order[i];
        if(!p?.verified||p.origin||p.provider!==provider||p.answer<=p.question)continue;
        const q=record.get(g.room,p.question,'web:'+provider,provider);
        const a=record.get(g.room,p.answer,'web:'+provider,provider);
        if(!q||!a||a.id!==p.answer_id||seen.has(q.id)||seen.has(a.id))continue;
        seen.add(q.id);seen.add(a.id);valid++;
      }
      stats.verified+=valid;
      if(j.state==='complete'&&j.step===4&&pairs.length===4&&valid===4)stats.passed++;
    }
    stats.records=seen.size;
    return stats;
  }
  const isDirect=g=>JSON.parse(g.streams).some(s=>s.direct===true);
  // A trial or a ready tab is not evidence of a user turn. For each source
  // reconcile one completed round with the original pair, both peer pairs
  // and the final ChatGPT pair. Inspect only receipt and provenance metadata.
  function directOrigins(g){
    if(!isDirect(g))return [];
    const rows=db.prepare(`SELECT i.request,j.receipts FROM chrome_sync_items i
      JOIN chrome_cycles_v1 j ON j.id=i.id AND j.session='sync:'||i.grant_id
      WHERE i.grant_id=? AND i.source='direct' AND j.state='complete' AND j.step=4
        AND j.tenant=? AND j.owner=? AND j.room=? AND j.project=? AND j.device=?
        AND j.profile=? AND j.host=? AND j.credential=? ORDER BY i.rowid DESC`)
      .iterate(g.id,g.tenant,g.owner,g.room,g.project,g.device,g.profile,g.host,g.credential);
    const message=db.prepare(`SELECT m.id FROM agent_room_messages m JOIN agent_web_origin w ON w.message_id=m.id
      WHERE m.room_id=? AND m.seq=? AND m.from_id=? AND w.channel='capture' AND w.source_provider=?`);
    const verified=new Set(),used=new Set();
    for(const row of rows){
      let pairs;
      try{pairs=JSON.parse(row.receipts);}catch{continue;}
      if(!Array.isArray(pairs)||pairs.length!==order.length)continue;
      const origin=pairs.findIndex(p=>p?.origin===true);
      if(origin<0||origin>=sources.length||verified.has(order[origin]))continue;
      const ids=new Set();
      const valid=order.every((provider,i)=>{
        const p=pairs[i];
        if(p?.provider!==provider||p.verified!==(i!==origin)||(i!==origin&&p.origin)||
          !Number.isSafeInteger(p.question)||!Number.isSafeInteger(p.answer)||p.answer<=p.question)return false;
        const q=message.get(g.room,p.question,'web:'+provider,provider);
        const a=message.get(g.room,p.answer,'web:'+provider,provider);
        if(!q||!a||a.id!==p.answer_id||(i===origin&&q.id!==row.request)||used.has(q.id)||used.has(a.id))return false;
        ids.add(q.id);ids.add(a.id);
        return true;
      });
      if(!valid||ids.size!==8)continue;
      for(const id of ids)used.add(id);
      verified.add(order[origin]);
      if(verified.size===sources.length)break;
    }
    return sources.filter(p=>verified.has(p));
  }
  function readiness(g){
    if(!isDirect(g))return {};
    const r=reader(g.device,g.profile);
    return {directInputs:true,ready:r?.id===g.id?r.ready:[],observed:r?.id===g.id?r.observed:[]};
  }
  function watch(auth,ids,x){
    requireOk(auth.via==='chrome-profile');
    const [,,device,profile]=ids;
    const g=db.prepare(`SELECT * FROM chrome_sync_grants WHERE tenant=? AND owner=? AND device=?
      AND profile=? AND host=? AND state='active' AND expires>?`).get(...ids,now());
    if(!g||!isDirect(g)){
      readers.set(device,{profile,at:now()});
      return {enabled:false};
    }
    valid(auth.actor,g);
    const targets=links(auth.actor,g.room,g.project);
    const ready=[],observed=[];
    if(x.grant===g.id && Array.isArray(x.ready) && Array.isArray(x.markers)){
      const trial=db.prepare(`SELECT c.id FROM chrome_sync_items i JOIN chrome_cycles_v1 c ON c.id=i.id
        WHERE i.grant_id=? AND i.source='test' AND i.request='test-2' AND c.state='complete'`).get(g.id);
      for(const [i,provider] of sources.entries()){
        if(x.ready.includes(provider))ready.push(provider);
        if(trial&&x.markers[i]==='RIAN-'+trial.id+'-'+(i===0?4:i+1))observed.push(provider);
      }
    }
    const prev=readers.get(device);
    if(prev?.id===g.id)for(const p of prev.observed)if(!observed.includes(p))observed.push(p);
    readers.set(device,{profile,at:now(),id:g.id,ready,observed});
    return {enabled:true,grant:g.id,expires:g.expires,targets:targets.map(t=>t.url)};
  }
  function input(auth,ids,x){
    requireOk(auth.via==='chrome-profile' && uuid.test(x.grant));
    const g=grant(auth.actor,x.grant);
    requireOk(isDirect(g)&&g.device===ids[2]&&g.profile===ids[3]&&g.host===ids[4]);
    valid(auth.actor,g);
    const r=reader(g.device,g.profile);
    requireOk(r?.id===g.id && r.ready.length===3);
    const index=sources.indexOf(x.provider);
    const target=links(auth.actor,g.room,g.project)[index];
    requireOk(target&&target.url===x.url&&x.attachments===false);
    requireOk(typeof x.question==='string'&&x.question.trim()&&x.question.length<=2000&&
      !/^RIAN-/i.test(x.question.trim())&&typeof x.answer==='string'&&x.answer.trim()&&x.answer.length<=30000);
    requireOk([x.qhash,x.ahash].every(h=>typeof h==='string'&&/^[a-f0-9]{64}$/.test(h))&&x.qhash!==x.ahash);
    const row=db.prepare('SELECT * FROM agent_web_links WHERE room_id=? AND id=?').get(g.room,target.id);
    const name=['ChatGPT','Claude','Gemini'][index];
    const format=(role,body)=>'['+name+' · 리안 패널 · '+role+']\n'+body.trim();
    const qbody=format('사용자 질문',x.question),abody=format('AI 답변',x.answer);
    rooms.validateMessage(qbody);
    rooms.validateMessage(abody);
    const save=(hash,body)=>rooms.webChats.live.record(auth.actor,row,'capture','webturn-'+hash,
      body,'web:'+x.provider,{sourceProvider:x.provider});
    const q=save(x.qhash,qbody),a=save(x.ahash,abody);
    requireOk(q.seq<a.seq);
    const prior=db.prepare('SELECT grant_id FROM chrome_sync_items WHERE request=? LIMIT 1').get(q.message_id);
    requireOk(!prior||prior.grant_id===g.id,'CHROME_DUPLICATE');
    const origin={index,receipt:{provider:x.provider,question:q.seq,answer:a.seq,
      answer_id:a.message_id,verified:false,origin:true}};
    return store.transaction(()=>enqueue(auth.actor,g,q.message_id,x.question.trim(),'direct',origin));
  }
  function acceptance(ids){
    const g=db.prepare(`SELECT * FROM chrome_sync_grants WHERE tenant=? AND owner=? AND device=?
      AND profile=? AND host=? AND state='active' AND expires>?`).get(...ids,now());
    if(!g)return null;
    const panels=JSON.parse(g.streams).filter(s=>s.expires>now()&&
      db.prepare('SELECT 1 FROM agent_web_live WHERE id=? AND paired=1').get(s.id)).length;
    return {...testAudit(g),panels,...(isDirect(g)?{directCount:directOrigins(g).length}:{})};
  }
  function list(actor,room=null){
    const grants=db.prepare(`SELECT * FROM chrome_sync_grants
      WHERE tenant=? AND owner=? AND (? IS NULL OR room=?) ORDER BY (state='active') DESC,rowid DESC LIMIT 12`)
      .all(actor.tenantId,actor.id,room,room);
    return grants.map(row=>{
      const {streams,tenant,owner,credential,profile,...g}=row;
      const stats=db.prepare(`SELECT count(*) FILTER(WHERE state='queued') queued,
        count(*) FILTER(WHERE state IN ${live}) running,count(*) FILTER(WHERE state='complete') completed
        FROM chrome_cycles_v1 WHERE session=?`).get('sync:'+g.id);
      const hold=row.state==='active'?db.prepare("SELECT id,reason,deadline,step FROM chrome_cycles_v1 WHERE session=? AND state='queued' AND (reason GLOB 'HOLD_*' OR reason GLOB 'WAIT_*') ORDER BY rowid LIMIT 1").get('sync:'+g.id):null;
      const wait=hold&&waiting.exec(hold.reason);
      if(wait)Object.assign(hold,{automatic:true,provider:order[hold.step],next:Number(wait[2])});
      const expiredTests=autoWait(row)?db.prepare("SELECT count(*) n FROM chrome_sync_items i JOIN chrome_cycles_v1 j ON j.id=i.id WHERE i.grant_id=? AND i.source='test' AND j.state='expired'").get(g.id).n:0;
      return {...g,...stats,...readiness(row),hold,expiredTests,acceptance:testAudit(row),
        ...(row.state==='active'&&isDirect(row)?{directOrigins:directOrigins(row)}:{}),
        panels:JSON.parse(streams).filter(s=>s.expires>now()&&
        db.prepare('SELECT 1 FROM agent_web_live WHERE id=? AND paired=1').get(s.id)).map(s=>s.provider)};
    });
  }
  // Only new, paired, explicitly approved panel streams can originate a round.
  // Ordinary room history, connector replies and our own marked turns never trigger it.
  rooms.webChats.live.onPanelTurn=(actor,s,x,saved)=>{
    const g=db.prepare("SELECT * FROM chrome_sync_grants WHERE room=? AND project=? AND tenant=? AND owner=? AND state='active' AND expires>?")
      .get(s.room_id,s.project,actor.tenantId,actor.id,now());
    if(!g||!JSON.parse(g.streams).some(p=>p.id===s.id&&p.provider===s.provider&&p.expires>now()))return;
    const args=[g.id,s.id];
    const prior=db.prepare('SELECT * FROM chrome_sync_inputs WHERE grant_id=? AND stream=?').get(...args);
    db.prepare('DELETE FROM chrome_sync_inputs WHERE grant_id=? AND stream=?').run(...args);
    if(x.auto!==true||x.attachments?.length||!/^webturn-[a-f0-9]{64}$/.test(x.event_id)||
        x.target_providers?.length||x.review_round||/^RIAN-/i.test(x.body.trim()))return;
    if(x.role==='user'){
      if(x.body.trim().length<=2000)db.prepare('INSERT INTO chrome_sync_inputs VALUES(?,?,?,?)').run(...args,saved.message_id,now());
      return;
    }
    if(!prior||prior.created<=now()-limit||x.role!=='assistant'||x.body.length>30000)return;
    try{
      const q=rooms.getMessage(actor,g.room,prior.message);
      const prompt=q.body.split('\n').slice(1).join('\n');
      const origin={index:sources.indexOf(s.provider),receipt:{provider:s.provider,question:q.seq,answer:saved.seq,
        answer_id:saved.message_id,verified:false,origin:true}};
      store.transaction(()=>enqueue(actor,g,prior.message,prompt,'panel',origin));
    }catch{
      db.prepare("UPDATE chrome_sync_grants SET state='stopped',reason='PANEL_INPUT' WHERE id=?").run(g.id);
    }
  };
  return {expire,panelSources,binding,free,issue,submit,stop,promote,checkJob,list,acceptance,watch,input,reader,waitPlan,canWait,retry};
}
