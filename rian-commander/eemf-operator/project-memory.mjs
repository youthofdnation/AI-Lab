/** Project-scoped data only. A collaboration credential is never a Commander owner or device. */
import {createHash} from 'node:crypto';
import {registeredRedirect} from './direct-owner-oauth.mjs';

const sha = value => createHash('sha256').update(value).digest('hex');
const digest = value => sha(JSON.stringify(value));
const identifier = value => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(value);
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const plain = value => value && typeof value === 'object' && !Array.isArray(value);
const validText = (value, limit) => typeof value === 'string' && value.trim() && value.length <= limit &&
  !/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(value);
const sensitive = /-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+\S+|\b(?:gh[pousr]_|github_pat_|sk-[A-Za-z0-9_-]{12})|(?:password|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*\S+|https?:\/\/[^\s/]+@/i;
function check(ok, error = 'INVALID_ARGUMENTS') {
  if (!ok) throw Error(error);
}
function fields(value, allowed) {
  check(plain(value) && Object.keys(value).every(key => allowed.includes(key)));
}
function content(value, limit = 4000) {
  check(validText(value, limit));
  check(!sensitive.test(value), 'SENSITIVE_INPUT');
  return value;
}

export const entryKinds = ['overview','context','progress','task','decision','analysis','evidence','report','file','instruction','next'];
export const taskStates = ['open','in_progress','blocked','done'];
export const verdicts = ['agree','disagree','needs_evidence'];

function entry(args, review) {
  const common = ['request_key','text','evidence'];
  fields(args, review ? [...common,'review_of','verdict'] : [...common,'kind','task_id','status','artifact_id','version','sha256']);
  check(identifier(args.request_key));
  const item = {kind: review ? 'review' : args.kind, text: content(args.text)};
  if (args.evidence !== undefined) {
    check(Array.isArray(args.evidence) && args.evidence.length <= 8);
    item.evidence = args.evidence.map(ref => content(ref, 300));
  }
  if (review) {
    check(Number.isSafeInteger(args.review_of) && args.review_of > 0 && verdicts.includes(args.verdict));
    return {...item, review_of: args.review_of, verdict: args.verdict};
  }
  check(entryKinds.includes(args.kind));
  if (args.kind === 'task') {
    check(identifier(args.task_id) && taskStates.includes(args.status));
    item.task_id = args.task_id;
    item.status = args.status;
  } else check(args.task_id === undefined && args.status === undefined);
  if (['file','report'].includes(args.kind)) {
    check(identifier(args.artifact_id) && identifier(args.version) && hash(args.sha256));
    item.artifact_id = args.artifact_id;
    item.version = args.version;
    item.sha256 = args.sha256;
  } else check(args.artifact_id === undefined && args.version === undefined && args.sha256 === undefined);
  return item;
}

function loadProjects(config, directory, allowEmpty = false) {
  const projects = new Map(), clients = new Map(), web = new Map();
  const used = new Set([...config.principals.map(p => p.tokenSha256), ...(config.modelProjects || []).map(p => p.token_sha256)]);
  const definitions = config.collaboration ?? (allowEmpty ? [] : null);
  check(config.jobsEnabled && Array.isArray(definitions) && (allowEmpty || definitions.length) && definitions.length <= 64, 'INVALID_COLLABORATION');
  for (const project of definitions) {
    fields(project, ['tenantId','ownerId','projectId','projectName','clients']);
    const {tenantId,ownerId,projectId,projectName} = project;
    directory.ownerFromVerifiedSession(tenantId, ownerId);
    check(config.approvers.some(a => a.tenantId === tenantId && a.ownerId === ownerId), 'INVALID_COLLABORATION_OWNER');
    const scope = digest([tenantId,ownerId,projectId]);
    check(identifier(projectId) && validText(projectName,120) && !projects.has(scope), 'INVALID_MEMORY_PROJECT');
    check(Array.isArray(project.clients) && project.clients.length && project.clients.length <= 32);
    const target = {scope,tenantId,ownerId,projectId,projectName,clients:[]};
    projects.set(scope,target);
    const ids = new Set();
    for (const client of project.clients) {
      fields(client, ['clientId','provider','tokenSha256','permissions','minutes','redirectUri']);
      const {clientId,provider,tokenSha256,permissions,minutes,redirectUri} = client;
      check(identifier(clientId) && identifier(provider) && !ids.has(clientId) && provider === provider.toLowerCase(), 'INVALID_MEMORY_CLIENT');
      if (redirectUri !== undefined) {
        check(tokenSha256 === undefined && registeredRedirect(redirectUri) && redirectUri.startsWith('https://') &&
          new URL(redirectUri).href === redirectUri && !web.has(redirectUri), 'INVALID_MEMORY_REDIRECT');
        check(provider === (new URL(redirectUri).hostname === 'chatgpt.com' ? 'chatgpt' : 'claude'), 'INVALID_MEMORY_PROVIDER');
      } else {
        check(hash(tokenSha256) && !used.has(tokenSha256), 'DUPLICATE_MEMORY_CREDENTIAL');
        used.add(tokenSha256);
      }
      check(Array.isArray(permissions) && permissions.includes('read') && new Set(permissions).size === permissions.length &&
        permissions.every(p => ['read','append','review'].includes(p)), 'INVALID_MEMORY_PERMISSIONS');
      check(Number.isInteger(minutes) && minutes >= 1 && minutes <= 10080, 'INVALID_MEMORY_DURATION');
      ids.add(clientId);
      const id = digest([scope,projectName,clientId,provider,tokenSha256 ?? redirectUri,[...permissions].sort(),minutes]);
      const principal = {id,clientId,provider,minutes,permissions:[...permissions],target,redirectUri};
      if (redirectUri) web.set(redirectUri,principal);
      else clients.set(tokenSha256,principal);
      target.clients.push(principal);
    }
  }
  return {projects, clients, web};
}

export class ProjectMemory {
  #store;
  #directory;
  #clock;
  #projects;
  #clients;
  #web;
  constructor({store,directory,config,clock = Date.now,allowEmpty = false}) {
    this.#store = store;
    this.#directory = directory;
    this.#clock = clock;
    const {projects,clients,web} = loadProjects(config,directory,allowEmpty);
    this.#projects = projects;
    this.#clients = clients;
    this.#web = web;
    store.db.exec(`
      CREATE TABLE IF NOT EXISTS memory_grants (
        id TEXT PRIMARY KEY, generation INTEGER NOT NULL, expires INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS memory_tokens (
        sha TEXT PRIMARY KEY, client TEXT NOT NULL, generation INTEGER NOT NULL,
        type TEXT NOT NULL, expires INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS memory_events (
        scope TEXT NOT NULL, revision INTEGER NOT NULL, dedup TEXT NOT NULL,
        kind TEXT NOT NULL, topic TEXT NOT NULL, cipher BLOB NOT NULL, iv BLOB NOT NULL, tag BLOB NOT NULL,
        PRIMARY KEY (scope,revision), UNIQUE (scope,dedup)
      );
      CREATE INDEX IF NOT EXISTS memory_topics ON memory_events(scope,kind,topic,revision);
      CREATE TRIGGER IF NOT EXISTS memory_immutable BEFORE UPDATE ON memory_events
        BEGIN SELECT RAISE(ABORT,'IMMUTABLE_MEMORY'); END;
      CREATE TRIGGER IF NOT EXISTS memory_no_delete BEFORE DELETE ON memory_events
        BEGIN SELECT RAISE(ABORT,'IMMUTABLE_MEMORY'); END;
    `);
  }

  #now() { return Math.floor(this.#clock()/1000); }
  #grant(id) {
    return this.#store.db.prepare('SELECT generation,expires FROM memory_grants WHERE id=?').get(id) || {generation:0,expires:0};
  }
  #owned(actor) {
    this.#directory.assertOwner(actor);
    return [...this.#projects.values()].filter(p => p.tenantId === actor.tenantId && p.ownerId === actor.id);
  }
  #client(actor,id) {
    const client = this.#owned(actor).flatMap(p => p.clients).find(c => c.id === id);
    check(client,'MEMORY_SCOPE_CHANGED');
    return client;
  }
  summary(actor) {
    return this.#owned(actor).map(p => ({
      project_id:p.projectId, name:p.projectName, revision:this.#head(p.scope),
      clients:p.clients.map(({id,clientId,provider,permissions,minutes,redirectUri}) => {
        const {expires} = this.#grant(id);
        return {id,client_id:clientId,provider,permissions,minutes,redirect_uri:redirectUri,expires_at:expires > this.#now() ? expires : null};
      })
    }));
  }
  approvalHash(actor,id) {
    const client = this.#client(actor,id);
    const grant = this.#grant(id);
    check(grant.expires <= this.#now(),'MEMORY_ALREADY_ACTIVE');
    return digest([client.id,grant.generation]);
  }
  get hasWebClients() { return this.#web.size > 0; }
  webClient(redirect) {
    const client = this.#web.get(redirect);
    check(client,'ACCESS_DENIED');
    const {id,clientId,provider,permissions,target} = client;
    const {tenantId,ownerId,projectId,projectName} = target;
    const {generation,expires} = this.#grant(id);
    check(expires > this.#now(),'ACCESS_DENIED');
    const actor = this.#directory.ownerFromVerifiedSession(tenantId,ownerId);
    return {id,clientId,provider,permissions,actor,projectId,projectName,generation,expires,redirect};
  }
  webClientById(id) {
    const client = [...this.#web.values()].find(c => c.id === id);
    check(client,'ACCESS_DENIED');
    return this.webClient(client.redirectUri);
  }
  webClientStatus(id, redirect) {
    const byRedirect = this.#web.get(redirect);
    if (!byRedirect) return 'unknown';
    if (byRedirect.id === id) return this.#grant(id).expires > this.#now() ? 'active' : 'expired';
    return /^[a-f0-9]{64}$/.test(id) ? 'stale_client' : 'unknown';
  }
  setGrant(actor,id,approvalHash) {
    return this.#store.transaction(() => {
      const client = this.#client(actor,id);
      const approved = approvalHash !== null;
      if (approved) check(this.approvalHash(actor,id) === approvalHash,'MEMORY_SCOPE_CHANGED');
      const expires = approved ? this.#now() + client.minutes * 60 : 0;
      this.#store.db.prepare('DELETE FROM memory_tokens WHERE client=?').run(id);
      this.#store.db.prepare(`INSERT INTO memory_grants VALUES (?,1,?)
        ON CONFLICT(id) DO UPDATE SET expires=excluded.expires,generation=generation+1`).run(id,expires);
      this.#store.audit(actor.tenantId,actor.id,id,approved ? 'MEMORY_APPROVED' : 'MEMORY_REVOKED',this.#now());
      return {id,expires_at:expires};
    });
  }

  #head(scope) {
    return this.#store.db.prepare('SELECT COALESCE(MAX(revision),0) AS head FROM memory_events WHERE scope=?').get(scope).head;
  }
  #read(row) {
    const aad = JSON.stringify(['rian:memory:1',row.scope,row.revision,row.dedup,row.kind,row.topic]);
    return JSON.parse(this.#store.decrypt(row,aad).toString('utf8'));
  }
  #append(target,author,key,item) {
    const scope = target.scope;
    const dedup = digest([author,key]);
    const existing = this.#store.db.prepare('SELECT * FROM memory_events WHERE scope=? AND dedup=?').get(scope,dedup);
    if (existing) {
      const original = this.#read(existing);
      check(digest(original.item) === digest(item),'MEMORY_REQUEST_CONFLICT');
      return {revision:existing.revision,duplicate:true};
    }
    if (item.kind === 'review') {
      const analysis = this.#store.db.prepare("SELECT * FROM memory_events WHERE scope=? AND revision=? AND kind='analysis'").get(scope,item.review_of);
      check(analysis,'ANALYSIS_NOT_FOUND');
      check(this.#read(analysis).author.provider !== author.provider,'INDEPENDENT_REVIEW_REQUIRED');
    }
    const revision = this.#head(scope)+1;
    // Project the latest state per task, artifact, analyst and independent reviewer.
    let topic = '';
    if (item.task_id || item.artifact_id) topic = sha(item.task_id ?? item.artifact_id);
    if (item.kind === 'analysis') topic = digest(author);
    if (item.kind === 'review') topic = digest([item.review_of,author]);
    const record = {revision,recorded_at:this.#now(),author,item};
    const aad = JSON.stringify(['rian:memory:1',scope,revision,dedup,item.kind,topic]);
    const {cipher,iv,tag} = this.#store.encrypt(Buffer.from(JSON.stringify(record)),aad);
    this.#store.db.prepare('INSERT INTO memory_events VALUES (?,?,?,?,?,?,?,?)')
      .run(scope,revision,dedup,item.kind,topic,cipher,iv,tag);
    return {revision,duplicate:false};
  }

  // Only an authenticated owner can publish selected RIAN State chat_sessions summaries.
  importScope(actor,session) {
    fields(session,['project','session_id','notion_sync','records']);
    const target = this.#owned(actor).find(p => p.projectId === session.project);
    check(target && identifier(session.session_id),'INVALID_SESSION_PROJECT');
    check(Array.isArray(session.records) && session.records.length && session.records.length <= 100,'INVALID_SESSION');
    if (session.notion_sync !== undefined) check(typeof session.notion_sync === 'boolean');
    for (const record of session.records) {
      fields(record,['source','status','content','recorded_at']);
      content(record.source,100);
      content(record.content);
      content(record.status,80);
      check(typeof record.recorded_at === 'string' && record.recorded_at.length <= 40 && Number.isFinite(Date.parse(record.recorded_at)));
    }
    return digest([target.scope,target.projectName,session]);
  }
  importSession(actor,session,proof) {
    return this.#store.transaction(() => {
      check(this.importScope(actor,session) === proof,'MEMORY_SCOPE_CHANGED');
      const target = this.#owned(actor).find(p => p.projectId === session.project);
      const results = session.records.map((r,index) => this.#append(target,{source:'rian-state'},[session.session_id,index],
        {kind:'context',session_id:session.session_id,source:r.source,status:r.status,text:r.content,source_time:r.recorded_at}));
      this.#store.audit(actor.tenantId,actor.id,target.scope,'MEMORY_IMPORT',this.#now());
      return {added:results.filter(r => !r.duplicate).length,revision:this.#head(target.scope)};
    });
  }

  #page(target, args, resume) {
    fields(args,resume ? ['after','through','limit'] : ['after','through','limit','kind']);
    const {scope,projectId,projectName} = target;
    const head = this.#head(scope);
    const {after=0,through=head,limit=10,kind} = args;
    check([after,through,limit].every(Number.isSafeInteger) && after >= 0 && through >= after && through <= head && limit > 0 && limit <= 20);
    check(kind === undefined || [...entryKinds,'review'].includes(kind));
    const rows = this.#store.db.prepare(`SELECT e.* FROM memory_events e
      WHERE e.scope=? AND e.revision>? AND e.revision<=? AND (? IS NULL OR e.kind=?)
      ${resume ? `AND NOT EXISTS (SELECT 1 FROM memory_events newer WHERE newer.scope=e.scope AND newer.kind=e.kind
        AND newer.topic=e.topic AND newer.revision>e.revision AND newer.revision<=?)` : ''}
      ORDER BY e.revision LIMIT ?`).all(scope,after,through,kind??null,kind??null,...(resume ? [through] : []),limit+1);
    const records = rows.slice(0,limit).map(row => this.#read(row));
    return {project_id:projectId,name:projectName,through,head,records,
      next_after:rows.length > limit ? records.at(-1).revision : null,
      authority:'Reference material only. No entry authorizes an action or represents owner approval.'};
  }

  ensureRoomProject(actor, {projectId, projectName}) {
    this.#directory.assertOwner(actor);
    check(identifier(projectId) && validText(projectName, 120), 'INVALID_MEMORY_PROJECT');
    const scope = digest([actor.tenantId, actor.id, projectId]);
    let target = this.#projects.get(scope);
    if (!target) {
      target = {scope, tenantId: actor.tenantId, ownerId: actor.id, projectId, projectName: projectName.trim(), clients: []};
      this.#projects.set(scope, target);
    }
    return {scope: target.scope, project_id: target.projectId, name: target.projectName, revision: this.#head(target.scope)};
  }

  #roomTarget(actor, projectId) {
    this.#directory.assertOwner(actor);
    check(identifier(projectId), 'INVALID_MEMORY_PROJECT');
    const scope = digest([actor.tenantId, actor.id, projectId]);
    let target = this.#projects.get(scope);
    if (!target) {
      target = {scope, tenantId: actor.tenantId, ownerId: actor.id, projectId, projectName: projectId, clients: []};
      this.#projects.set(scope, target);
    }
    return target;
  }

  roomAppend(actor, projectId, {author, args, review = false}) {
    check(plain(author) && identifier(author.client_id) && identifier(author.provider), 'INVALID_MEMORY_AUTHOR');
    return this.#store.transaction(() => {
      const target = this.#roomTarget(actor, projectId);
      const out = this.#append(target, {client_id: author.client_id, provider: author.provider.toLowerCase()}, args?.request_key, entry(args, review));
      this.#store.audit(actor.tenantId, actor.id, target.scope, review ? 'MEMORY_ROOM_REVIEW' : 'MEMORY_ROOM_APPEND', this.#now());
      return out;
    });
  }

  roomResume(actor, projectId, args = {}) {
    const target = this.#roomTarget(actor, projectId);
    return this.#page(target, args, true);
  }

  roomHistory(actor, projectId, args = {}) {
    const target = this.#roomTarget(actor, projectId);
    return this.#page(target, args, false);
  }

  authenticateClient(header) {
    const token = /^Bearer ([A-Za-z0-9_-]{40,256})$/.exec(header || '');
    check(token, 'ACCESS_DENIED');
    const key = sha(token[1]);
    let client = this.#clients.get(key);
    if (!client && this.hasWebClients) {
      const row = this.#store.db.prepare(`SELECT t.client FROM memory_tokens t JOIN memory_grants g
        ON g.id=t.client AND g.generation=t.generation WHERE t.sha=? AND t.type='access' AND t.expires>?`).get(key, this.#now());
      if (row) client = [...this.#web.values()].find(c => c.id === row.client);
    }
    check(client, 'ACCESS_DENIED');
    check(this.#grant(client.id).expires > this.#now(), 'ACCESS_DENIED');
    const {target, clientId, provider, permissions} = client;
    const actor = this.#directory.ownerFromVerifiedSession(target.tenantId, target.ownerId);
    return {actor, target, clientId, provider, permissions,
      webProvider: client.redirectUri ? provider+'-web' : null};
  }

  dispatch(header,operation) {
    const token = /^Bearer ([A-Za-z0-9_-]{40,256})$/.exec(header || '');
    check(token,'ACCESS_DENIED');
    const key = sha(token[1]);
    return this.#store.transaction(() => {
      let client = this.#clients.get(key);
      if (!client && this.hasWebClients) {
        const row = this.#store.db.prepare(`SELECT t.client FROM memory_tokens t JOIN memory_grants g
          ON g.id=t.client AND g.generation=t.generation WHERE t.sha=? AND t.type='access' AND t.expires>?`).get(key,this.#now());
        if (row) client = [...this.#web.values()].find(c => c.id === row.client);
      }
      check(client,'ACCESS_DENIED');
      check(this.#grant(client.id).expires > this.#now(),'ACCESS_DENIED');
      const {target,clientId,provider,permissions} = client;
      const result = operation(permissions, (action,args) => {
        const permission = ['history','resume'].includes(action) ? 'read' : action;
        check(permissions.includes(permission),'ACCESS_DENIED');
        let output;
        if (permission === 'read') output = this.#page(target,args,action === 'resume');
        else output = this.#append(target,{client_id:clientId,provider},args?.request_key,entry(args,action === 'review'));
        this.#store.audit(target.tenantId,target.ownerId,client.id,'MEMORY_'+action.toUpperCase(),this.#now());
        return output;
      });
      return result;
    });
  }
}
