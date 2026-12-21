// One owner-authorized stream per conversation and transport. A delivery receipt
// and a human check in a provider's website are deliberately separate.
import {createHash,randomBytes,randomUUID} from 'node:crypto';

const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const key=prefix=>prefix+randomBytes(32).toString('base64url');
const requireOK=(ok,code='LIVE_INVALID')=>{if(!ok)throw Error(code);};
const clients=['panel','connector'];
const publicKinds=new Set(['chat','question','answer','share_result','aggregation']);
const names={'chatgpt-web':'ChatGPT','claude-web':'Claude','gemini-web':'Gemini'};
const idPattern=/^[a-zA-Z0-9_.:-]{8,145}$/;
const stamp=(x)=>Number.isSafeInteger(x)&&x>=0;
const exposure=['shared','room'];
const unreadable='LIVE_UNAUTHORIZED';

export class WebLive {
  constructor(store,rooms,clock){
    this.db=store.db;
    this.store=store;
    this.rooms=rooms;
    this.now=()=>Math.floor(clock()/1000);
    // Keep an opaque project pin after unlink so a past conversation cannot
    // silently become another project's destination. No URL or body is retained.
    this.db.exec('CREATE TABLE IF NOT EXISTS agent_web_project_pins ('+
      'identity_hash TEXT PRIMARY KEY, project_hash TEXT NOT NULL);'+
      'CREATE TABLE IF NOT EXISTS agent_web_origin ('+
      'message_id TEXT PRIMARY KEY REFERENCES agent_room_messages(id) ON DELETE CASCADE,'+
      'identity_hash TEXT NOT NULL, channel TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE);'+
      'CREATE TABLE IF NOT EXISTS agent_web_live ('+
      'link_id TEXT NOT NULL REFERENCES agent_web_links(id) ON DELETE CASCADE, mode TEXT NOT NULL,'+
      'id TEXT NOT NULL UNIQUE, project TEXT NOT NULL, scope TEXT NOT NULL, started INTEGER NOT NULL,'+
      'token_hash TEXT NOT NULL UNIQUE, paired INTEGER NOT NULL, expires INTEGER NOT NULL,'+
      'session_seconds INTEGER NOT NULL, cursor INTEGER NOT NULL, offer_seq INTEGER, offer_key TEXT, lease TEXT, lease_until INTEGER,'+
      'last_ack TEXT, PRIMARY KEY(link_id,mode));');
    const ensureCol=(tbl,col,def)=>{
      const cols=this.db.prepare(`PRAGMA table_info(${tbl})`).all();
      if(!cols.some(c=>c.name===col))this.db.exec(`ALTER TABLE ${tbl} ADD COLUMN ${col} ${def}`);
    };
    ensureCol('agent_web_origin','content_sha256','TEXT');
    ensureCol('agent_web_origin','source_provider','TEXT');
    ensureCol('agent_web_origin','target_providers_json','TEXT');
    ensureCol('agent_web_origin','review_round','INTEGER NOT NULL DEFAULT 0');
    const existing=this.db.prepare('SELECT l.identity_hash,r.project_id FROM agent_web_links l JOIN agent_rooms r ON l.room_id=r.id').all();
    for(const row of existing)this.pin(row.identity_hash,row.project_id);
  }
  pin(identity,project){
    const hash=digest([identity,project]);
    this.db.prepare('INSERT OR IGNORE INTO agent_web_project_pins VALUES (?,?)').run(identity,hash);
    const record=this.db.prepare('SELECT project_hash FROM agent_web_project_pins WHERE identity_hash=?').get(identity);
    requireOK(record.project_hash===hash,'WEB_PROJECT_PINNED');
  }

  head(room){
    return this.db.prepare('SELECT COALESCE(MAX(seq),0) AS n FROM agent_room_messages WHERE room_id=?').get(room).n;
  }
  status(row){
    return this.db.prepare('SELECT mode,scope,started,cursor,paired,expires,offer_seq FROM agent_web_live WHERE link_id=? AND expires>?')
      .all(row.id,this.now());
  }
  origin(msg){
    return this.db.prepare('SELECT identity_hash,channel,target_providers_json FROM agent_web_origin WHERE message_id=?').get(msg);
  }

  // An explicit web review goes only to the current room’s paired browser panels.
  // Do not widen the allowlist for ordinary assignments or create an API delivery.
  queueReview(actor,room,project,providers,key,body){
    this.rooms.assertRoomProject(actor,room,project);
    const targets=[...new Set(providers)].sort();
    requireOK(targets.length>0 && targets.every(p=>Object.hasOwn(names,p)),'WEB_PANEL_TARGET');
    const active=this.db.prepare(`SELECT l.provider FROM agent_web_links l
      JOIN agent_web_live s ON s.link_id=l.id JOIN agent_rooms r ON r.id=l.room_id
      WHERE l.room_id=? AND s.project=? AND s.mode='panel' AND s.paired=1 AND s.expires>?
      AND l.sync_paused=0 AND r.state NOT IN ('PAUSED','STOPPED')`).all(room,project,this.now());
    requireOK(targets.every(p=>active.some(link=>link.provider===p)),'WEB_PANEL_REQUIRED');
    return this.record(actor,{room_id:room, identity_hash:'hub:'+room},'directive',
      digest(['hub',key]),body,'owner:'+actor.id,{sourceProvider:'owner',targetProviders:targets,reviewRound:1});
  }

  // The association is committed WITH the encrypted message. Never trust
  // author labels or text prefixes supplied by a participant.
  record(actor,row,channel,externalId,body,fromId,meta={}){
    requireOK(typeof externalId==='string' && idPattern.test(externalId));
    this.rooms.validateMessage(body);
    const round=Number(meta.reviewRound||0);
    requireOK(Number.isInteger(round) && round>=0 && round<=5,'MAX_REVIEW_ROUNDS_REACHED');
    if(Array.isArray(meta.targetProviders) && meta.sourceProvider && meta.targetProviders.includes(meta.sourceProvider)){
      throw Error('SELF_RELAY_FORBIDDEN');
    }
    const contentSha=createHash('sha256').update(String(body).replace(/\r\n?/g,'\n')).digest('hex');
    const eventHash=digest(['web-live-v1',row.room_id,row.identity_hash,channel,externalId]);
    const previous=this.db.prepare('SELECT message_id FROM agent_web_origin WHERE event_hash=?').get(eventHash);
    const msg=previous?this.rooms.getMessage(actor,row.room_id,previous.message_id):
      this.rooms.postMessage(actor,row.room_id,{kind:channel==='directive'?'assignment':'chat',fromId,body,recordMemory:false,
        webOrigin:{identity:row.identity_hash,channel,eventHash}});
    requireOK(msg.body===body,'WEB_REPLY_CONFLICT');
    if(previous && channel==='directive'){
      requireOK(this.origin(previous.message_id).target_providers_json===JSON.stringify(meta.targetProviders),'WEB_REPLY_CONFLICT');
    }
    if(!previous){
      this.db.prepare('UPDATE agent_web_origin SET content_sha256=?, source_provider=?, target_providers_json=?, review_round=? WHERE message_id=?')
        .run(contentSha, meta.sourceProvider||row.provider||null, meta.targetProviders?JSON.stringify(meta.targetProviders):null, round, msg.message_id);
      if(row.id){
        this.db.prepare('UPDATE agent_web_links SET last_sync_at=?, last_error=NULL, retry_count=0 WHERE id=?')
          .run(this.now(), row.id);
      }
    }
    return {seq:msg.seq,duplicate:!!previous||!!msg.deduplicated,content_sha256:contentSha,message_id:msg.message_id};
  }
  manage(actor,row,input){
    const {action,mode,scope,project_id:project}=input;
    if(action==='live_note'){
      requireOK(typeof input.body==='string' && input.body.trim() && input.body.length<=32000);
      // Shared notes originate in this room, not in the provider shown by the tab.
      return this.record(actor,{...row,identity_hash:'room:'+row.room_id},'note',input.request_id,
        '[실시간 공유]\n'+input.body.trim(),'owner:'+actor.id);
    }
    requireOK(clients.includes(mode));
    if(action==='live_stop'){
      this.db.prepare('DELETE FROM agent_web_live WHERE link_id=? AND mode=?').run(row.id,mode);
      this.store.audit(actor.tenantId,actor.id,row.room_id,'LIVE_REVOKED',this.now());
      return {stopped:true};
    }
    requireOK(action==='live_start' && exposure.includes(scope) && input.confirm===true);
    // A machine relay receives only explicit shared messages. A dedicated
    // room may mirror its new public posts into the owner's private panels.
    requireOK(scope!=='room'||(mode==='panel' && input.dedicated_room===true),'LIVE_SCOPE_REQUIRED');
    const duration=mode==='connector' && input.long_lived===true ? 30*86400 : 8*3600;
    const code=key('rp1_'),expires=this.now()+300;
    const started=this.head(row.room_id);
    this.store.transaction(()=>{
      this.db.prepare('DELETE FROM agent_web_live WHERE link_id=? AND mode=?').run(row.id,mode);
      this.db.prepare('INSERT INTO agent_web_live(link_id,mode,id,project,scope,started,token_hash,paired,expires,session_seconds,cursor) VALUES (?,?,?,?,?,?,?,0,?,?,?)')
        .run(row.id,mode,randomUUID(),project,scope,started,digest(code),expires,duration,started);
      this.store.audit(actor.tenantId,actor.id,row.room_id,'LIVE_PAIR_CREATED',this.now());
    });
    return {code,expires,started,mode,scope};
  }

  // Only a hash of the canonical URL crosses the pairing boundary. All
  // subsequent calls are bound to the server-generated stream and its target.
  handle(directory,credential,input){
    const {action,target}=input;
    requireOK(/^r[ps]1_[A-Za-z0-9_-]{43}$/.test(credential),unreadable);
    const g=this.db.prepare('SELECT s.*,l.provider,l.identity_hash,l.room_id,l.cipher,l.iv,l.tag,l.auto_sync,l.sync_paused,l.conversation_id,l.last_sync_at,r.tenant,r.owner,r.name,r.state '+
      'FROM agent_web_live s JOIN agent_web_links l ON s.link_id=l.id '+
      'JOIN agent_rooms r ON r.id=l.room_id AND r.project_id=s.project WHERE s.token_hash=? AND s.expires>?')
      .get(digest(credential),this.now());
    requireOK(g,unreadable);
    const actor=directory.ownerFromVerifiedSession(g.tenant,g.owner);
    this.rooms.assertRoomProject(actor,g.room_id,g.project);
    const aad=JSON.stringify(['web-link-v1',g.room_id,g.provider,g.link_id]);
    const url=this.store.decrypt(g,aad).toString('utf8');
    requireOK(target===digest([url]) && input.mode===g.mode,unreadable);
    if(action==='pair'){
      requireOK(!g.paired&&credential.startsWith('rp1_'),unreadable);
      const token=key('rs1_'),expires=this.now()+g.session_seconds;
      const edit=this.db.prepare('UPDATE agent_web_live SET paired=1,token_hash=?,expires=? WHERE id=? AND token_hash=? AND paired=0')
        .run(digest(token),expires,g.id,digest(credential));
      requireOK(edit.changes===1,unreadable);
      return {token,stream:g.id,provider:g.provider,project_id:g.project,room_id:g.room_id,
        room:g.name,scope:g.scope,mode:g.mode,started:g.started,expires};
    }
    requireOK(g.paired===1 && credential.startsWith('rs1_') && input.stream===g.id &&
      input.project_id===g.project && input.room_id===g.room_id && input.provider===g.provider,unreadable);
    if(action==='disconnect'){
      this.db.prepare('DELETE FROM agent_web_live WHERE id=?').run(g.id);
      return {stopped:true};
    }
    if(action==='sync_state'){
      return {
        room_id:g.room_id, project_id:g.project, provider:g.provider,
        conversation_id:g.conversation_id||null,
        room_state:g.state, auto_sync:g.auto_sync!==0, sync_paused:g.sync_paused===1,
        cursor:g.cursor, head:this.head(g.room_id), last_sync_at:g.last_sync_at||null, expires:g.expires,
      };
    }
    requireOK(!['STOPPED','PAUSED'].includes(g.state),'LIVE_PAUSED');
    if(action==='publish'){
      const capture=g.mode==='panel' && (input.role==='user'||input.role==='assistant');
      requireOK(typeof input.body==='string' && input.body.trim() && input.body.length<=(capture?64000:32000));
      if(input.auto===true && (g.sync_paused===1 || g.auto_sync===0))throw Error('LIVE_PAUSED');
      // Connector deliveries echoed by the transport are not inbound posts.
      if(input.echo_of!=null){
        requireOK(g.mode==='connector' && typeof input.echo_of==='string' && /^[a-f0-9]{64}$/.test(input.echo_of));
        return {ignored:true};
      }
      if(typeof input.title==='string' && input.title.trim() && input.title.length<=160){
        const tEnc=this.store.encrypt(Buffer.from(input.title.trim(),'utf8'),JSON.stringify(['web-title-v1',g.room_id,g.provider,g.link_id]));
        this.db.prepare('UPDATE agent_web_links SET title_cipher=?,title_iv=?,title_tag=? WHERE id=?')
          .run(tEnc.cipher,tEnc.iv,tEnc.tag,g.link_id);
      }
      const roleTag=input.role==='user'?'사용자 질문':input.role==='assistant'?'AI 답변':null;
      const attachNote=Array.isArray(input.attachments)&&input.attachments.length
        ? '\n[첨부/산출물 감지: '+input.attachments.slice(0,8).map(a=>String(a?.name||a||'파일').slice(0,60)).join(', ')+']'
        : '';
      const label=g.mode==='panel'?(roleTag?`리안 패널 · ${roleTag}`:'리안 패널'):'연결기';
      const body='['+names[g.provider]+' · '+label+']\n'+input.body.trim()+attachNote;
      const saved=this.record(actor,{...g,id:g.link_id},capture?'capture':g.mode,input.event_id,body,'web:'+g.provider,{
        sourceProvider:g.provider,
        targetProviders:Array.isArray(input.target_providers)?input.target_providers:null,
        reviewRound:Number.isInteger(input.review_round)?input.review_round:0,
      });
      if(capture&&!saved.duplicate&&this.onPanelTurn)this.onPanelTurn(actor,g,input,saved);
      return saved;
    }
    if(action==='feed'){
      requireOK(g.mode==='panel',unreadable);
      const after=input.after??g.started;
      requireOK(stamp(after) && after>=g.started && after<=this.head(g.room_id),'LIVE_CURSOR');
      return this.batch(actor,g,after,false);
    }
    requireOK(g.mode==='connector',unreadable);
    if(action==='take')return this.take(actor,g);
    if(action==='ack'){
      requireOK(typeof input.delivery_id==='string' && input.delivery_id.length===64);
      if(g.last_ack===input.delivery_id)return {duplicate:true,cursor:g.cursor};
      requireOK(g.offer_key===input.delivery_id && g.lease===input.lease && g.lease_until>this.now(),'LIVE_STALE');
      const updated=this.db.prepare('UPDATE agent_web_live SET cursor=offer_seq,last_ack=offer_key,offer_seq=NULL,offer_key=NULL,lease=NULL,lease_until=NULL WHERE id=? AND lease=?')
        .run(g.id,g.lease);
      requireOK(updated.changes===1,'LIVE_STALE');
      return {duplicate:false,cursor:g.offer_seq};
    }
    throw Error('LIVE_INVALID');
  }
  batch(actor,g,after,relay){
    const {messages,head_seq}=this.rooms.listMessages(actor,g.room_id,{afterSeq:after,limit:50});
    const events=[];
    let cursor=after,bytes=0;
    for(const m of messages){
      requireOK(m.seq===cursor+1,'WEB_HISTORY_GAP');
      const src=this.origin(m.message_id);
      const announced=src?.channel==='note'||src?.channel==='panel';
      // A machine reply can appear in panels but never starts an AI loop.
      const targeted=src?.channel==='directive' && JSON.parse(src.target_providers_json||'[]').includes(g.provider);
      const visible=relay ? announced && src.identity_hash!==g.identity_hash :
        src?.channel==='directive' ? targeted :
        src?.channel==='capture' ||
        announced || src?.channel==='connector' || (g.scope==='room' && publicKinds.has(m.kind) && !m.to_id);
      if(visible){
        const n=Buffer.byteLength(m.body);
        if(events.length&&bytes+n>256000)break;
        bytes+=n;
        events.push({id:m.message_id,seq:m.seq,body:m.body,created:m.created_at,kind:m.kind,
          origin:src?.channel||'room',own:src?.identity_hash===g.identity_hash});
      }
      cursor=m.seq;
      if(relay && events.length)break;
    }
    return {events,cursor,more:cursor<head_seq};
  }
  take(actor,g){
    if(g.offer_key && g.lease_until>this.now())return {busy:true};
    const next=this.batch(actor,g,g.cursor,true);
    const item=next.events[0];
    if(!item){
      requireOK(!g.offer_key,'LIVE_STALE');
      if(next.cursor!==g.cursor)this.db.prepare('UPDATE agent_web_live SET cursor=? WHERE id=?').run(next.cursor,g.id);
      return {more:next.more};
    }
    const delivery_id=digest([g.identity_hash,g.room_id,item.id]);
    requireOK(!g.offer_key||g.offer_key===delivery_id,'LIVE_STALE');
    const lease=randomUUID(),until=this.now()+60;
    const changed=this.db.prepare('UPDATE agent_web_live SET offer_seq=?,offer_key=?,lease=?,lease_until=? WHERE id=? AND cursor=? AND (lease_until IS NULL OR lease_until<=?)')
      .run(item.seq,delivery_id,lease,until,g.id,g.cursor,this.now());
    return changed.changes?{delivery_id,lease,until,item}:{busy:true};
  }
}
