/**
 * Composes the isolated staging service: health, the existing artifact API and
 * the V2 long-running job API. Shared by staging-entry.mjs (Railway volume) and
 * by local/CI end-to-end tests (temporary directories, loopback only).
 * Never import into the legacy production Relay.
 */
import {createServer} from 'node:http';
import {StagingSqlite} from './staging-sqlite.mjs';
import {TenantDirectory,OwnerTransferApproval,ARTIFACT_MAX_BYTES,ARTIFACT_LARGE_MAX_BYTES} from './tenant-artifact-core.mjs';
import {DurableTenantArtifactBroker} from './durable-tenant-artifacts.mjs';
import {createStagingArtifactHandler} from './tenant-artifact-http.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds} from './long-job-kinds.mjs';
import {createLongJobHandler} from './long-job-http.mjs';
import {createOwnerCenter} from './owner-center.mjs';
import {ModelRegistry} from './model-registry.mjs';
import {ProjectMemory} from './project-memory.mjs';
import {memoryHandler} from './project-memory-http.mjs';
import {createMemoryOAuth} from './project-memory-oauth.mjs';
import {TransferIntents} from './transfer-intents.mjs';
import {createTransferHandler} from './transfer-http.mjs';
import {DirectTransferControl,combinedTransferIntents,validateDirectRoute} from './direct-transfer-control.mjs';
import {AgentRooms} from './agent-rooms.mjs';
import {AgentRoomRunner} from './agent-room-runner.mjs';
import {createAgentRoomsHandler} from './agent-rooms-http.mjs';
import {IpadNodeManager} from './ipad-node.mjs';
import {createIpadNodeHandler} from './ipad-node-http.mjs';

const LIMIT=110000;
function parseJson(text,label){
  try{return JSON.parse(text||'null');}catch{throw Error('INVALID_'+label);}
}
/** Reads only explicit configuration; there is no global admin token fallback. */
export function stagingConfigFromEnv(env){
  const artifactsEnabled=env.RIAN_STAGE_API_ENABLED==='1',jobsEnabled=env.RIAN_STAGE_JOBS_ENABLED==='1';
  const transferEnabled=env.RIAN_STAGE_TRANSFER_ENABLED==='1';
  const directEnabled=env.RIAN_STAGE_DIRECT_ENABLED==='1';
  const directOnly=env.RIAN_STAGE_DIRECT_ONLY==='1';
  if(env.RIAN_STAGE_DIRECT_ONLY!==undefined&&!['0','1'].includes(env.RIAN_STAGE_DIRECT_ONLY))throw Error('INVALID_DIRECT_CONFIG');
  if(directOnly&&(!directEnabled||!jobsEnabled||transferEnabled||artifactsEnabled))throw Error('DIRECT_ONLY_REQUIRES_ISOLATED_CONTROL');
  if(env.RIAN_STAGE_DIRECT_ENABLED!==undefined&&!['0','1'].includes(env.RIAN_STAGE_DIRECT_ENABLED))throw Error('INVALID_DIRECT_CONFIG');
  if(directEnabled&&!transferEnabled&&!directOnly)throw Error('DIRECT_REQUIRES_TRANSFER_MODE');
  if(env.RIAN_STAGE_TRANSFER_LARGE_FILES!==undefined&&!['0','1'].includes(env.RIAN_STAGE_TRANSFER_LARGE_FILES))throw Error('INVALID_TRANSFER_SIZE_CONFIG');
  if(env.RIAN_STAGE_TRANSFER_LARGE_FILES==='1'&&!transferEnabled)throw Error('LARGE_FILES_REQUIRE_TRANSFER_MODE');
  if(transferEnabled&&(!artifactsEnabled||!jobsEnabled))throw Error('TRANSFER_REQUIRES_OWNER_CENTER_AND_ARTIFACTS');
  const cfg={allowStorageInventory:env.RIAN_STAGE_STORAGE_INVENTORY==="1",artifactsEnabled,jobsEnabled,transferEnabled,directEnabled,agentRoomsEnabled:env.RIAN_STAGE_AGENT_ROOMS_ENABLED==='1',transferMaxBytes:env.RIAN_STAGE_TRANSFER_LARGE_FILES==='1'?ARTIFACT_LARGE_MAX_BYTES:ARTIFACT_MAX_BYTES,allowDiagnostics:env.RIAN_STAGE_ALLOW_DIAGNOSTICS==='1',allowMailReviewTools:env.RIAN_STAGE_MAIL_REVIEW_TOOLS==='1'};
  if(artifactsEnabled||jobsEnabled){
    cfg.principals=parseJson(env.RIAN_STAGE_PRINCIPALS_JSON,'TENANT_CONFIGURATION');
    cfg.devices=parseJson(env.RIAN_STAGE_DEVICES_JSON,'TENANT_CONFIGURATION');
    if(!Array.isArray(cfg.principals)||!Array.isArray(cfg.devices)||new Set(cfg.principals.map(p=>p.tenantId)).size<2)throw Error('INDEPENDENT_TEST_TENANTS_REQUIRED');
  }
  if(artifactsEnabled)cfg.artifactApprovalSecret=env.RIAN_STAGE_APPROVAL_SECRET||'';
  if(transferEnabled){
    cfg.transferPairs=parseJson(env.RIAN_STAGE_TRANSFER_PAIRS_JSON,'TRANSFER_PAIRS');
    // Explicit directed pairs only. Registration alone grants no transfer access.
    const registered=new Map(cfg.devices.map(d=>[d.id,d.tenantId]));
    const enrolled=new Set(cfg.principals.filter(p=>p.kind==='agent'&&registered.get(p.deviceId)===p.tenantId).map(p=>p.deviceId));
    const unique=new Set();
    if(!Array.isArray(cfg.transferPairs)||!cfg.transferPairs.length||cfg.transferPairs.length>256)throw Error('INVALID_TRANSFER_PAIR_CONFIG');
    for(const p of cfg.transferPairs){
      if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).length!==2||
        typeof p.sourceDeviceId!=='string'||typeof p.targetDeviceId!=='string'||
        p.sourceDeviceId===p.targetDeviceId||!enrolled.has(p.sourceDeviceId)||!enrolled.has(p.targetDeviceId)||
        registered.get(p.sourceDeviceId)!==registered.get(p.targetDeviceId))throw Error('INVALID_TRANSFER_PAIR_CONFIG');
      const key=JSON.stringify([p.sourceDeviceId,p.targetDeviceId]);
      if(unique.has(key))throw Error('INVALID_TRANSFER_PAIR_CONFIG');
      unique.add(key);
    }
  }
  if(env.RIAN_STAGE_MODEL_REGISTRY_JSON!==undefined){
    if(!directEnabled)throw Error('REGISTRY_REQUIRES_DIRECT_MODE');
    cfg.modelProjects=parseJson(env.RIAN_STAGE_MODEL_REGISTRY_JSON,'MODEL_REGISTRY');
    if(!Array.isArray(cfg.modelProjects)||cfg.modelProjects.some(p=>cfg.principals.some(a=>a.tokenSha256===p?.token_sha256)))throw Error('INVALID_MODEL_REGISTRY');
  }
  if(directEnabled){
    cfg.directOnly=directOnly;
    if(directOnly&&env.RIAN_STAGE_DIRECT_CLICK_SCOPES_JSON)cfg.clickScopes=parseJson(env.RIAN_STAGE_DIRECT_CLICK_SCOPES_JSON,'DIRECT_CLICK_SCOPES');
    cfg.directRoutes=parseJson(env.RIAN_STAGE_DIRECT_ROUTES_JSON,'DIRECT_ROUTES');
    if(!Array.isArray(cfg.directRoutes)||(!directOnly&&!cfg.directRoutes.length)||cfg.directRoutes.length>20)
      throw Error('INVALID_DIRECT_ROUTE_CONFIG');
    const registered=new Map(cfg.devices.map(d=>[d.id,d.tenantId]));
    const enrolled=new Set(cfg.principals.filter(p=>p.kind==='agent'&&registered.get(p.deviceId)===p.tenantId).map(p=>p.deviceId));
    const pairs=new Set((cfg.transferPairs||[]).map(p=>JSON.stringify([p.sourceDeviceId,p.targetDeviceId])));
    cfg.directRoutes=cfg.directRoutes.map(raw=>{
      const r=validateDirectRoute(raw);
      if(!enrolled.has(r.sourceDeviceId)||!enrolled.has(r.targetDeviceId)||
        registered.get(r.sourceDeviceId)!==registered.get(r.targetDeviceId)||
        (!directOnly&&!pairs.has(JSON.stringify([r.sourceDeviceId,r.targetDeviceId]))))throw Error('INVALID_DIRECT_ROUTE_CONFIG');
      return r;
    });
  }
  if(jobsEnabled){
    if(directOnly)cfg.directIssuer=env.RIAN_STAGE_DIRECT_GATEWAY_ORIGIN||null;
    cfg.approvers=parseJson(env.RIAN_STAGE_APPROVERS_JSON,'APPROVER_CONFIGURATION');
    cfg.publicOrigin=(env.RIAN_STAGE_PUBLIC_URL||'').replace(/\/+$/,'');
    cfg.formSecret=env.RIAN_STAGE_FORM_SECRET||'';
    cfg.googleOwner=env.RIAN_STAGE_GOOGLE_OWNER_JSON?parseJson(env.RIAN_STAGE_GOOGLE_OWNER_JSON,'GOOGLE_OWNER_CONFIGURATION'):null;
    if(cfg.googleOwner){
      const g=cfg.googleOwner;
      if(typeof g!=='object'||Array.isArray(g)||!g||
        Object.keys(g).some(k=>!['deviceId','email','clientId','clientSecret'].includes(k))||
        typeof g.deviceId!=='string')throw Error('INVALID_GOOGLE_OWNER_CONFIGURATION');
      const device=cfg.devices.find(d=>d.id===g.deviceId);
      const owners=cfg.approvers.filter(a=>a.tenantId===device?.tenantId);
      if(!device||owners.length!==1)throw Error('AMBIGUOUS_GOOGLE_OWNER_CONFIGURATION');
      cfg.googleOwner={...g,tenantId:owners[0].tenantId,ownerId:owners[0].ownerId};
    }
  }
  if(env.RIAN_STAGE_COLLABORATION_JSON!==undefined){
    if(!jobsEnabled||directOnly)throw Error('COLLABORATION_REQUIRES_OWNER_CENTER');
    cfg.collaboration=parseJson(env.RIAN_STAGE_COLLABORATION_JSON,'COLLABORATION');
    if(!Array.isArray(cfg.collaboration)||!cfg.collaboration.length)throw Error('INVALID_COLLABORATION');
  }
  return cfg;
}

export function createStagingService({store,config,clock=()=>Date.now(),log=()=>{},roomAdapters=null}){
  if(!(store instanceof StagingSqlite))throw Error('INVALID_STORE');
  let artifactHandler=null,jobHandler=null,ownerCenter=null,jobs=null,directory=null,transferHandler=null,intents=null,direct=null,agentRooms=null,agentRoomRunner=null,agentRoomsHandler=null,ipadNodes=null,ipadHandler=null;
  if(config.artifactsEnabled||config.jobsEnabled)directory=new TenantDirectory({principals:config.principals,devices:config.devices});
  const memory=(config.collaboration||config.agentRoomsEnabled) ? new ProjectMemory({store,directory,config,clock,allowEmpty:config.agentRoomsEnabled===true}) : null;
  const memoryOAuth=memory?.hasWebClients ? createMemoryOAuth({memory,store,clock,publicOrigin:config.publicOrigin}) : null;
  let collaboration=null;
  if(config.artifactsEnabled){
    const maxBytes=config.transferEnabled?(config.transferMaxBytes??ARTIFACT_MAX_BYTES):ARTIFACT_MAX_BYTES;
    const approval=new OwnerTransferApproval(config.artifactApprovalSecret,{maxBytes});
    const broker=new DurableTenantArtifactBroker({directory,approval,store,clock,maxBytes});
    if(config.transferEnabled){
      intents=new TransferIntents({store,directory,approval,broker,allowedPairs:config.transferPairs,clock,maxBytes});
    }
    artifactHandler=createStagingArtifactHandler({directory,broker,intentOnly:config.transferEnabled});
  }
  if(config.directEnabled)direct=new DirectTransferControl({store,directory,routes:config.directRoutes,clickScopes:config.clickScopes,
    clock,registry:config.modelProjects?new ModelRegistry({store,directory,projects:config.modelProjects,clock}):null});
  if(intents||direct)transferHandler=createTransferHandler({directory,intents,direct,publicOrigin:config.publicOrigin});
  let recovery=null;
  if(config.jobsEnabled){
    // Optional per-device allowlist: RIAN_STAGE_DEVICES_JSON [{id,tenantId,allowedKinds:["diag.wait"]}]
    const deviceKinds=new Map((config.devices||[]).filter(d=>d&&d.allowedKinds!==undefined).map(d=>[d.id,d.allowedKinds]));
    jobs=new LongJobQueue({directory,store,kinds:new LongJobKinds({allowStorageInventory:config.allowStorageInventory===true,allowDiagnostics:config.allowDiagnostics===true,allowMailReviewTools:config.allowMailReviewTools===true}),clock,deviceKinds});
    recovery=jobs.recoverAfterRestart();
    jobHandler=createLongJobHandler({directory,queue:jobs,approvers:config.approvers,publicOrigin:config.publicOrigin,formSecret:config.formSecret,clock});
    ownerCenter=createOwnerCenter({store,queue:jobs,directory,memory,memoryOAuth,agentRoomsEnabled:config.agentRoomsEnabled===true,approvers:config.approvers,publicOrigin:config.publicOrigin,
      formSecret:config.formSecret,googleOwner:config.googleOwner,directIssuer:config.directIssuer,
      transferIntents:intents&&direct?combinedTransferIntents(intents,direct):(direct||intents),clock});
    ipadNodes=new IpadNodeManager({store,clock});
    ipadHandler=createIpadNodeHandler({store,directory,queue:jobs,ipadNodes,approvers:config.approvers,publicOrigin:config.publicOrigin,clock});
    if(config.agentRoomsEnabled){
      agentRooms=new AgentRooms({store,directory,memory,clock});
      agentRoomRunner=new AgentRoomRunner({rooms:agentRooms,adapters:roomAdapters});
      agentRoomsHandler=createAgentRoomsHandler({store,directory,rooms:agentRooms,runner:agentRoomRunner,memory,approvers:config.approvers,publicOrigin:config.publicOrigin,clock});
    }
  }
  collaboration=memory ? memoryHandler(memory,config.publicOrigin,memoryOAuth,agentRooms ? {rooms:agentRooms,runner:agentRoomRunner,clock,ipadNodes} : null) : null;
  const reaper=jobs?setInterval(()=>{try{jobs.reap();store.sweep(Math.floor(clock()/1000));}catch{log('RIAN_STAGING_REAP_FAILED');}},5000):null;
  reaper?.unref?.();
  const server=createServer(async(req,res)=>{
    res.setHeader('cache-control','no-store');
    res.setHeader('x-content-type-options','nosniff');
    if(req.method==='GET'&&req.url==='/health'){
      res.writeHead(200,{'content-type':'application/json'});
      res.end(JSON.stringify({ok:true,app:'rian-commander-staging',durable:true,apiEnabled:!!artifactHandler,jobsEnabled:!!jobHandler,agentRoomsEnabled:!!agentRoomsHandler}));
      return;
    }
    if(direct&&req.method==='GET'&&req.url==='/v2/direct-grant-public-key'){
      res.writeHead(200,{'content-type':'application/x-pem-file'});
      res.end(direct.publicKey());
      return;
    }
    const url=req.url||'';
    // Browser entry links may acquire tracking parameters or a trailing slash.
    // Canonicalize ONLY these navigation GETs; never alter OAuth/API requests,
    // cookies, origin checks, or authorization. The destination is fixed.
    if(req.method==='GET'){
      const path=url.split('?',1)[0];
      const canonical=ownerCenter&&(path==='/v2/permissions'||path==='/v2/permissions/')?'/v2/permissions':
        agentRoomsHandler&&(path==='/'||path==='/v2/rooms'||path==='/v2/rooms/')?'/v2/rooms':null;
      if(canonical&&url!==canonical){
        res.writeHead(303,{location:canonical});
        res.end();
        return;
      }
    }
    const target=url==='/v2/permissions'||url.startsWith('/v2/permissions/')?ownerCenter:
      ipadHandler&&(url==='/v2/ipad'||url.startsWith('/v2/ipad/'))?ipadHandler:
      agentRoomsHandler&&(url==='/v2/rooms'||url.startsWith('/v2/rooms/'))?agentRoomsHandler:
      url==='/v2/collaboration/mcp'?collaboration:
      memoryOAuth?.matches(url)?memoryOAuth.handle:
      transferHandler&&(url==='/v2/mcp'||url==='/v2/registry/mcp'||url.startsWith('/v2/transfer-requests/')||url.startsWith('/v2/direct-requests/'))?transferHandler:
      url.startsWith('/v2/mcp')||url.startsWith('/v2/agent/')||url.startsWith('/v2/approve/')||url.startsWith('/v2/policy/')?(transferHandler?null:jobHandler):url.startsWith('/v2/')?artifactHandler:null;
    if(!target){res.writeHead(404,{'content-type':'application/json'});res.end('{"error":"NOT_FOUND"}');return;}
    const chunks=[];let size=0;
    try{
      for await(const chunk of req){size+=chunk.byteLength;if(size>(/^(?:\/v2\/direct-requests\/[a-f0-9-]{36}\/project-manifest)$/.test(url)&&direct?192*1024:LIMIT)){res.writeHead(413);res.end();return;}chunks.push(chunk);}
      const body=Buffer.concat(chunks),headers=new Headers();
      for(const [name,value] of Object.entries(req.headers))if(typeof value==='string')headers.set(name,value);
      const request=new Request('http://staging.internal'+url,{method:req.method,headers,...(body.length?{body}:{})});
      const response=await target(request);
      const responseHeaders=Object.fromEntries(response.headers.entries());
      const setCookies=response.headers.getSetCookie?.()||[];
      if(setCookies.length)responseHeaders['set-cookie']=setCookies;
      res.writeHead(response.status,responseHeaders);
      if((response.headers.get('content-type')||'').includes('text/event-stream')&&response.body){
        const reader=response.body.getReader();
        req.on('close',()=>{reader.cancel().catch(()=>{});});
        try{
          for(;;){
            const {done,value}=await reader.read();
            if(done)break;
            res.write(Buffer.from(value));
          }
        }catch{} finally{if(!res.writableEnded)res.end();}
      }else{
        res.end(Buffer.from(await response.arrayBuffer()));
      }
    }catch{
      if(!res.headersSent){res.writeHead(400,{'content-type':'application/json'});res.end('{"error":"INVALID_REQUEST"}');}
    }
  });
  server.on('close',()=>{if(reaper)clearInterval(reaper);});
  return {server,jobs,recovery,transferIntents:intents,directTransferControl:direct,transferDirectory:transferHandler?directory:null,
    agentRooms,agentRoomRunner,ipadNodes,memory,directory,
    artifactsEnabled:!!artifactHandler,jobsEnabled:!!jobHandler,transferEnabled:!!transferHandler,agentRoomsEnabled:!!agentRoomsHandler};
}
