/**
 * Composes the isolated staging service: health, the existing artifact API and
 * the V2 long-running job API. Shared by staging-entry.mjs (Railway volume) and
 * by local/CI end-to-end tests (temporary directories, loopback only).
 * Never import into the legacy production Relay.
 */
import {createServer} from 'node:http';
import {StagingSqlite} from './staging-sqlite.mjs';
import {TenantDirectory,OwnerTransferApproval} from './tenant-artifact-core.mjs';
import {DurableTenantArtifactBroker} from './durable-tenant-artifacts.mjs';
import {createStagingArtifactHandler} from './tenant-artifact-http.mjs';
import {LongJobQueue} from './durable-long-jobs.mjs';
import {LongJobKinds,AGENT_KIND_NAMES,EXEC_KIND_NAMES,validateAgentReleases,validateResearchConfig,RESEARCH_KIND_NAMES} from './long-job-kinds.mjs';
import {createLongJobHandler} from './long-job-http.mjs';
import {FleetPolicy,STORAGE_METADATA,AGENT_MAINTENANCE,REMOTE_EXEC} from './fleet-policy.mjs';

const LIMIT=110000;
function parseJson(text,label){
  try{return JSON.parse(text||'null');}catch{throw Error('INVALID_'+label);}
}
/** Reads only explicit configuration; there is no global admin token fallback. */
export function stagingConfigFromEnv(env){
  const artifactsEnabled=env.RIAN_STAGE_API_ENABLED==='1',jobsEnabled=env.RIAN_STAGE_JOBS_ENABLED==='1';
  const cfg={allowStorageInventory:env.RIAN_STAGE_STORAGE_INVENTORY==="1",artifactsEnabled,jobsEnabled,allowDiagnostics:env.RIAN_STAGE_ALLOW_DIAGNOSTICS==='1'};
  if(artifactsEnabled||jobsEnabled){
    cfg.principals=parseJson(env.RIAN_STAGE_PRINCIPALS_JSON,'TENANT_CONFIGURATION');
    cfg.devices=parseJson(env.RIAN_STAGE_DEVICES_JSON,'TENANT_CONFIGURATION');
    if(!Array.isArray(cfg.principals)||!Array.isArray(cfg.devices)||new Set(cfg.principals.map(p=>p.tenantId)).size<2)throw Error('INDEPENDENT_TEST_TENANTS_REQUIRED');
  }
  if(artifactsEnabled)cfg.artifactApprovalSecret=env.RIAN_STAGE_APPROVAL_SECRET||'';
  if(jobsEnabled){
    cfg.approvers=parseJson(env.RIAN_STAGE_APPROVERS_JSON,'APPROVER_CONFIGURATION');
    cfg.publicOrigin=(env.RIAN_STAGE_PUBLIC_URL||'').replace(/\/+$/,'');
    cfg.formSecret=env.RIAN_STAGE_FORM_SECRET||'';
    // RIAN AI Fleet: the roster, roles, denylist and quarantine come only from this variable.
    if(env.RIAN_STAGE_ALLOW_FLEET==='1')cfg.fleetPolicy=parseJson(env.RIAN_STAGE_FLEET_POLICY_JSON,'FLEET_POLICY');
  }
  if(cfg.allowStorageInventory && env.RIAN_STAGE_STORAGE_INVENTORY_DEVICE){
    const roster=cfg.fleetPolicy?.devices??cfg.devices;
    const member=roster?.find(d=>d.id===env.RIAN_STAGE_STORAGE_INVENTORY_DEVICE);
    if(!member || !Array.isArray(member.allowedKinds) || (cfg.fleetPolicy && member.status!=='ACTIVE'))
      throw Error('INVENTORY_DEVICE_NOT_ACTIVE_OR_ALLOWLIST_MISSING');
    if(cfg.fleetPolicy){
      if(!Array.isArray(member.dataClasses)||!member.dataClasses.length)throw Error('INVENTORY_DEVICE_DATA_CLASSES_MISSING');
      member.dataClasses=[...new Set([...member.dataClasses,STORAGE_METADATA])];
    }
    member.allowedKinds=[...new Set([...member.allowedKinds,'storage.inventory'])];
  }
  if(env.RIAN_STAGE_MAC_OWNER_CENTER==='1'){
    const deviceId=env.RIAN_STAGE_STORAGE_INVENTORY_DEVICE;
    if(!cfg.jobsEnabled||!cfg.allowStorageInventory||deviceId!=='Oui-MacStudio.local')throw Error('INVALID_MAC_OWNER_CENTER_DEVICE');
    const device=cfg.devices.find(d=>d.id===deviceId);
    const owners=(cfg.approvers||[]).filter(a=>a.tenantId===device?.tenantId);
    if(!device||owners.length!==1||!cfg.principals.some(p=>p.kind==='owner'&&p.tenantId===owners[0].tenantId&&p.id===owners[0].ownerId))
      throw Error('AMBIGUOUS_OWNER_CENTER_OWNER');
    cfg.macOwnerCenterDevice=deviceId;
    if(env.RIAN_STAGE_GOOGLE_OWNER_JSON){
      const g=parseJson(env.RIAN_STAGE_GOOGLE_OWNER_JSON,'GOOGLE_OWNER_CONFIGURATION');
      if(!g||g.deviceId!==deviceId||typeof g.email!=='string'||typeof g.clientId!=='string'||typeof g.clientSecret!=='string')
        throw Error('INVALID_GOOGLE_OWNER_CONFIGURATION');
      cfg.googleOwner={email:g.email,clientId:g.clientId,clientSecret:g.clientSecret,deviceId,tenantId:owners[0].tenantId,ownerId:owners[0].ownerId};
    }
  }else if(env.RIAN_STAGE_GOOGLE_OWNER_JSON)throw Error('MAC_OWNER_CENTER_NOT_ENABLED');
  // Unified approval on a stage without the Mac center (e.g. the EEM V2 stage): the same permission center for
  // the single owner of this device, with click approval and modes, but no Google login and no passkey-only work.
  if(env.RIAN_STAGE_OWNER_CENTER_DEVICE){
    const deviceId=env.RIAN_STAGE_OWNER_CENTER_DEVICE;
    if(cfg.macOwnerCenterDevice||!cfg.jobsEnabled)throw Error('INVALID_OWNER_CENTER_DEVICE');
    const device=cfg.devices.find(d=>d.id===deviceId);
    const owners=(cfg.approvers||[]).filter(a=>a.tenantId===device?.tenantId);
    if(!device||owners.length!==1||!cfg.principals.some(p=>p.kind==='owner'&&p.tenantId===owners[0].tenantId&&p.id===owners[0].ownerId))
      throw Error('AMBIGUOUS_OWNER_CENTER_OWNER');
    cfg.ownerCenterDevice=deviceId;
  }
  // Sign-in once across RIAN services: {signingKey?, audiences?, trust?} (owner-sso.mjs). Needs a permission center.
  if(env.RIAN_STAGE_OWNER_SSO_JSON){
    if(!cfg.macOwnerCenterDevice&&!cfg.ownerCenterDevice)throw Error('OWNER_SSO_REQUIRES_OWNER_CENTER');
    cfg.ownerSsoRaw=parseJson(env.RIAN_STAGE_OWNER_SSO_JSON,'OWNER_SSO_CONFIGURATION');
  }
  // RIAN agent self-maintenance: pinned releases only, approved with a passkey in the permission
  // center, so it is enabled only for the device that center serves.
  if(env.RIAN_STAGE_AGENT_MAINTENANCE==='1'){
    const deviceId=env.RIAN_STAGE_AGENT_MAINTENANCE_DEVICE;
    if(!cfg.fleetPolicy||!deviceId||cfg.macOwnerCenterDevice!==deviceId)throw Error('AGENT_MAINTENANCE_REQUIRES_OWNER_CENTER');
    const member=cfg.fleetPolicy.devices?.find(d=>d.id===deviceId);
    if(!member||member.status!=='ACTIVE'||!Array.isArray(member.allowedKinds)||!Array.isArray(member.dataClasses))
      throw Error('AGENT_MAINTENANCE_DEVICE_NOT_ACTIVE');
    cfg.agentReleases=validateAgentReleases(parseJson(env.RIAN_STAGE_AGENT_RELEASES_JSON||'[]','AGENT_RELEASES'));
    if(cfg.agentReleases.some(r=>r.device!==deviceId))throw Error('AGENT_RELEASE_DEVICE_MISMATCH');
    member.allowedKinds=[...new Set([...member.allowedKinds,...AGENT_KIND_NAMES])];
    member.dataClasses=[...new Set([...member.dataClasses,AGENT_MAINTENANCE])];
  }else if(env.RIAN_STAGE_AGENT_RELEASES_JSON)throw Error('AGENT_MAINTENANCE_NOT_ENABLED');
  // EEM restricted AI research: a separate research agent registered as its own device entry, research kinds only.
  // The EEM mail stage is another service and is not touched; here the research device may hold no mail kind.
  if(env.RIAN_STAGE_EEM_RESEARCH_JSON){
    const research=validateResearchConfig(parseJson(env.RIAN_STAGE_EEM_RESEARCH_JSON,'EEM_RESEARCH_CONFIGURATION'));
    const member=cfg.fleetPolicy?.devices?.find(d=>d.id===research.device);
    if(!member||member.status!=='ACTIVE'||!Array.isArray(member.allowedKinds)||!Array.isArray(member.dataClasses))throw Error('EEM_RESEARCH_DEVICE_NOT_ACTIVE');
    if(member.allowedKinds.some(k=>k.startsWith('mail.')||k.startsWith('exec.')||k.startsWith('file.')))throw Error('EEM_RESEARCH_DEVICE_MUST_BE_RESEARCH_ONLY');
    const kinds=RESEARCH_KIND_NAMES.filter(k=>k!=='youngmin.r11'||research.modelSha256);
    if(kinds.includes('youngmin.r11')&&!(member.gpuSlots>=1))throw Error('EEM_RESEARCH_DEVICE_NEEDS_ONE_GPU_SLOT');
    member.allowedKinds=[...new Set([...member.allowedKinds,...kinds])];
    member.dataClasses=[...new Set([...member.dataClasses,'synthetic'])];
    cfg.research=research;
  }
  // Owner-approved remote execution (REMOTE-EXECUTION.md): only for listed devices of the permission
  // center's owner that the fleet policy keeps ACTIVE. Approved in that center: a button in a live owner session
  // for ordinary commands and file jobs, a passkey for dangerous commands and for a new execution session.
  if(env.RIAN_STAGE_REMOTE_EXEC==='1'){
    const devices=parseJson(env.RIAN_STAGE_REMOTE_EXEC_DEVICES||'[]','REMOTE_EXEC_DEVICES');
    const center=cfg.macOwnerCenterDevice||cfg.ownerCenterDevice;
    if(!cfg.fleetPolicy||!center||!Array.isArray(devices)||!devices.length||devices.length>8||
      new Set(devices).size!==devices.length||!devices.every(d=>typeof d==='string'&&d.length>0))throw Error('REMOTE_EXEC_REQUIRES_OWNER_CENTER');
    // The EEM research agent stays research-only.
    if(cfg.research&&devices.includes(cfg.research.device))throw Error('REMOTE_EXEC_NOT_ON_RESEARCH_DEVICE');
    const centerTenant=cfg.devices.find(d=>d.id===center)?.tenantId;
    for(const id of devices){
      const member=cfg.fleetPolicy.devices?.find(d=>d.id===id);
      if(!member||member.status!=='ACTIVE'||!Array.isArray(member.allowedKinds)||!Array.isArray(member.dataClasses))throw Error('REMOTE_EXEC_DEVICE_NOT_ACTIVE');
      if(cfg.devices.find(d=>d.id===id)?.tenantId!==centerTenant)throw Error('REMOTE_EXEC_DEVICE_NOT_OWNED');
      member.allowedKinds=[...new Set([...member.allowedKinds,...EXEC_KIND_NAMES])];
      member.dataClasses=[...new Set([...member.dataClasses,REMOTE_EXEC])];
    }
    cfg.allowRemoteExec=true;
    cfg.remoteExecDevices=devices;
  }else if(env.RIAN_STAGE_REMOTE_EXEC_DEVICES)throw Error('REMOTE_EXEC_NOT_ENABLED');
  // SALPION regression shards (dev.test_shard, repo form): only the device the permission center serves (each job
  // needs a passkey there), only while the owner's end time has not passed. Off unless both variables are set.
  if(env.RIAN_STAGE_DEV_TEST_DEVICES||env.RIAN_STAGE_DEV_TEST_UNTIL){
    const devices=parseJson(env.RIAN_STAGE_DEV_TEST_DEVICES||'null','DEV_TEST_CONFIGURATION');
    const until=Date.parse(env.RIAN_STAGE_DEV_TEST_UNTIL||'');
    if(!Array.isArray(devices)||!devices.length||!devices.every(d=>typeof d==='string'))throw Error('INVALID_DEV_TEST_DEVICES');
    if(!cfg.fleetPolicy||!cfg.macOwnerCenterDevice||devices.some(d=>d!==cfg.macOwnerCenterDevice))throw Error('DEV_TEST_REQUIRES_OWNER_CENTER_DEVICE');
    const now=Date.now();
    if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d)?Z$/.test(env.RIAN_STAGE_DEV_TEST_UNTIL||'')||!Number.isFinite(until)||until>now+30*86400_000)
      throw Error('INVALID_DEV_TEST_UNTIL');
    // After the end time the switch simply stays off: a restart must not take the whole service down.
    if(until<=now){cfg.devTestExpired=true;return cfg;}
    for(const id of devices){
      const member=cfg.fleetPolicy.devices?.find(d=>d.id===id);
      if(!member||member.status!=='ACTIVE'||!Array.isArray(member.allowedKinds)||!Array.isArray(member.dataClasses))throw Error('DEV_TEST_DEVICE_NOT_ACTIVE');
      member.allowedKinds=[...new Set([...member.allowedKinds,'dev.test_shard'])];
      member.dataClasses=[...new Set([...member.dataClasses,'public'])];
    }
    cfg.devTest={devices,until:Math.floor(until/1000)};
  }
  return cfg;
}

/**
 * Owner principals that have an approver. An owner without one can create jobs that no password
 * can ever approve, so this is logged at startup and reported (counts only) by /health.
 */
export function ownerApprovalCoverage(principals,approvers){
  const keys=new Set((Array.isArray(approvers)?approvers:[]).map(a=>a?.tenantId+'|'+a?.ownerId));
  const owners=(Array.isArray(principals)?principals:[]).filter(p=>p?.kind==='owner');
  return {owners:owners.length,withApprover:owners.filter(p=>keys.has(p.tenantId+'|'+p.id)).length};
}

export function createStagingService({store,config,ownerCenterFactory=null,clock=()=>Date.now(),log=()=>{}}){
  if(!(store instanceof StagingSqlite))throw Error('INVALID_STORE');
  let artifactHandler=null,jobHandler=null,jobs=null,directory=null,ownerApprovals=null,ownerCenter=null;
  if(config.artifactsEnabled||config.jobsEnabled)directory=new TenantDirectory({principals:config.principals,devices:config.devices});
  if(config.artifactsEnabled){
    const approval=new OwnerTransferApproval(config.artifactApprovalSecret);
    artifactHandler=createStagingArtifactHandler({directory,broker:new DurableTenantArtifactBroker({directory,approval,store,clock})});
  }
  let recovery=null;
  if(config.jobsEnabled){
    // Optional per-device allowlist: RIAN_STAGE_DEVICES_JSON [{id,tenantId,allowedKinds:["diag.wait"]}]
    const deviceKinds=new Map((config.devices||[]).filter(d=>d&&d.allowedKinds!==undefined).map(d=>[d.id,d.allowedKinds]));
    const allowFleet=config.fleetPolicy!==undefined;
    const kinds=new LongJobKinds({allowStorageInventory:config.allowStorageInventory===true,allowDiagnostics:config.allowDiagnostics===true,allowFleet,
      agentReleases:config.agentReleases??null,devTest:config.devTest??null,research:config.research??null,allowRemoteExec:config.allowRemoteExec===true,clock});
    let fleet=null;
    if(allowFleet){
      fleet=new FleetPolicy(config.fleetPolicy,{knownKinds:new Set(kinds.names())});
      // A denylisted PC must not even hold a device token on the central node.
      if((config.devices||[]).some(d=>fleet.isDenied(d.id)))throw Error('FLEET_DENIED_DEVICE_REGISTERED');
      if(deviceKinds.size)throw Error('FLEET_POLICY_OWNS_DEVICE_KINDS');
    }
    jobs=new LongJobQueue({directory,store,kinds,clock,deviceKinds:fleet?null:deviceKinds,fleet});
    recovery=jobs.recoverAfterRestart();
    const centerDevice=config.macOwnerCenterDevice||config.ownerCenterDevice||null;
    if(centerDevice){
      if(typeof ownerCenterFactory!=='function')throw Error('MAC_OWNER_CENTER_FACTORY_REQUIRED');
      // config.ownerSso: the loaded form of ownerSsoRaw (staging-entry.mjs awaits loadOwnerSso before this).
      if(config.ownerSsoRaw&&!config.ownerSso)throw Error('OWNER_SSO_NOT_LOADED');
      ownerCenter=ownerCenterFactory({store,queue:jobs,directory,approvers:config.approvers,publicOrigin:config.publicOrigin,
        formSecret:config.formSecret,deviceId:centerDevice,googleOwner:config.googleOwner??null,ownerSso:config.ownerSso??null,
        label:config.macOwnerCenterDevice?'Mac':'V2',clock,log,extraDevices:(config.remoteExecDevices||[]).filter(d=>d!==centerDevice)});
    }
    jobHandler=createLongJobHandler({directory,queue:jobs,approvers:config.approvers,publicOrigin:config.publicOrigin,formSecret:config.formSecret,
      ownerCenterDevice:ownerCenter?[centerDevice,...(config.remoteExecDevices||[])]:null,ownerClick:ownerCenter?.clickApproval??null,clock});
    ownerApprovals=ownerApprovalCoverage(config.principals,config.approvers);
    if(ownerApprovals.withApprover<ownerApprovals.owners)log('RIAN_APPROVER_COVERAGE '+JSON.stringify(ownerApprovals));
  }
  const reaper=jobs?setInterval(()=>{try{jobs.reap();store.sweep(Math.floor(clock()/1000));}catch{log('RIAN_STAGING_REAP_FAILED');}},5000):null;
  reaper?.unref?.();
  const server=createServer(async(req,res)=>{
    res.setHeader('cache-control','no-store');
    res.setHeader('x-content-type-options','nosniff');
    if(req.method==='GET'&&req.url==='/health'){
      res.writeHead(200,{'content-type':'application/json'});
      res.end(JSON.stringify({ok:true,app:'rian-commander-staging',durable:true,apiEnabled:!!artifactHandler,jobsEnabled:!!jobHandler,...(ownerApprovals?{ownerApprovals}:{}),...(ownerCenter?{...(config.macOwnerCenterDevice?{macOwnerCenter:true}:{ownerCenter:true}),googleBootstrap:!!config.googleOwner,ownerSso:!!config.ownerSso}:{})}));
      return;
    }
    const url=req.url||'';
    const target=(url==='/v2/permissions'||url.startsWith('/v2/permissions?')||url.startsWith('/v2/permissions/'))?ownerCenter:url.startsWith('/v2/mcp')||url.startsWith('/v2/agent/')||url.startsWith('/v2/approve/')?jobHandler:url.startsWith('/v2/')?artifactHandler:null;
    if(!target){res.writeHead(404,{'content-type':'application/json'});res.end('{"error":"NOT_FOUND"}');return;}
    const chunks=[];let size=0;
    try{
      for await(const chunk of req){size+=chunk.byteLength;if(size>LIMIT){res.writeHead(413);res.end();return;}chunks.push(chunk);}
      const body=Buffer.concat(chunks),headers=new Headers();
      for(const [name,value] of Object.entries(req.headers))if(typeof value==='string')headers.set(name,value);
      const request=new Request('http://staging.internal'+url,{method:req.method,headers,...(body.length?{body}:{})});
      const response=await target(request);
      const responseHeaders=Object.fromEntries(response.headers.entries());
      const cookies=response.headers.getSetCookie?.()||[];
      if(cookies.length)responseHeaders['set-cookie']=cookies;
      res.writeHead(response.status,responseHeaders);
      res.end(Buffer.from(await response.arrayBuffer()));
    }catch{
      if(!res.headersSent){res.writeHead(400,{'content-type':'application/json'});res.end('{"error":"INVALID_REQUEST"}');}
    }
  });
  server.on('close',()=>{if(reaper)clearInterval(reaper);});
  return {server,jobs,recovery,artifactsEnabled:!!artifactHandler,jobsEnabled:!!jobHandler};
}
