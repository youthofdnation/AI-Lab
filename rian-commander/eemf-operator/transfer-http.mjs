/** Exact registered-device transfer tools and agent task API. Owner approval is browser-only. */
import {TenantDirectory} from './tenant-artifact-core.mjs';
import {TransferIntents} from './transfer-intents.mjs';
import {DirectTransferControl} from './direct-transfer-control.mjs';
import {registryRpc} from './model-registry-http.mjs';
import {publicError} from './long-job-http.mjs';

const HEADERS={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
const json=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:HEADERS});
const exact=(v,fields,required=fields)=>{
  if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).some(k=>!fields.includes(k))||required.some(k=>!Object.hasOwn(v,k)))throw Error('INVALID_ARGUMENTS');
};
async function body(request,limit=4096){
  if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')throw Error('INVALID_BODY');
  const raw=await request.text();if(raw.length>limit)throw Error('BODY_TOO_LARGE');
  try{const value=JSON.parse(raw);exact(value,Object.keys(value));return value;}catch{throw Error('INVALID_BODY');}
}
const TOOLS=[
  {name:'rian_v2_transfer_routes',description:'List only permitted enrolled-device transfer routes and role-specific online status. Read only.',inputSchema:{type:'object',properties:{},additionalProperties:false}},
  {name:'rian_v2_request_transfer_batch',description:'Prepare 2–10 exact file copies on one permitted route. No upload before owner approves the inspected manifest(s). No wildcard or directory recursion.',inputSchema:{type:'object',properties:{source_device:{type:'string'},target_device:{type:'string'},source_paths:{type:'array',items:{type:'string'},minItems:2,maxItems:10},request_key:{type:'string'}},required:['source_device','target_device','source_paths','request_key'],additionalProperties:false}},
  {name:'rian_v2_request_transfer',description:'Prepare one exact file copy between two explicitly enrolled devices on an approved directed route in the same tenant. Returns a request ID; source inspection then separate owner passkey approval at the fixed permission center are required. Default maximum 8 MiB; a separately configured large-file pilot supports 64 MiB. The actual limit is returned as max_file_bytes. No shell or unrestricted file access.',inputSchema:{type:'object',properties:{source_device:{type:'string'},target_device:{type:'string'},source_path:{type:'string'},request_key:{type:'string'}},required:['source_device','target_device','source_path','request_key'],additionalProperties:false}},
  {name:'rian_v2_transfer_status',description:'Check exact transfer progress for this owner and OAuth connection. No approval can be given through this tool.',inputSchema:{type:'object',properties:{request_id:{type:'string'}},required:['request_id'],additionalProperties:false}},
  {name:'rian_v2_cancel_transfer',description:'Cancel one pending or active exact-file transfer; a delivered file remains in the approved destination inbox.',inputSchema:{type:'object',properties:{request_id:{type:'string'}},required:['request_id'],additionalProperties:false}}
];
const projectFields=['source_device','target_device','source_root_id','target_root_id','source_path','request_key','project','version'];
const DIRECT_TOOLS=[
  {name:'rian_v2_direct_assets',description:'List inspected project files and acknowledged destination copies for this project version and connection. A delivery receipt grants no execution rights.',inputSchema:{type:'object',properties:{project:{type:'string'},version:{type:'string'},after:{type:'integer',minimum:0}},required:['project','version'],additionalProperties:false}},
  {name:'rian_v2_request_direct_project',description:'Inspect a locally released project version. One owner passkey binds every listed path and hash for 24 hours.',inputSchema:{type:'object',properties:Object.fromEntries([...projectFields,'model_name'].map(k=>[k,{type:'string'}])),required:projectFields,additionalProperties:false}},
  {name:'rian_v2_direct_routes',description:'List only explicitly enrolled direct routes and their scoped source/destination roots. Read only.',inputSchema:{type:'object',properties:{},additionalProperties:false}},
  {name:'rian_v2_request_direct_transfer',description:'Prepare one exact scoped file for direct mTLS transfer. Source inspection and separate owner passkey approval are required. File bytes never pass through Railway.',inputSchema:{type:'object',properties:{source_device:{type:'string'},target_device:{type:'string'},source_root_id:{type:'string'},target_root_id:{type:'string'},source_path:{type:'string'},request_key:{type:'string'}},required:['source_device','target_device','source_root_id','target_root_id','source_path','request_key'],additionalProperties:false}}
];
export function createTransferHandler({directory,intents,direct=null,publicOrigin}){
  if(!(directory instanceof TenantDirectory)||(!intents&&!direct)||(intents!=null&&!(intents instanceof TransferIntents))||!/^https:\/\/[^/?#]+$/.test(publicOrigin)&&!/^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/.test(publicOrigin))throw Error('INVALID_TRANSFER_HANDLER');
  if(direct!==null&&!(direct instanceof DirectTransferControl))throw Error('INVALID_DIRECT_CONFIG');
  const center=publicOrigin+'/v2/permissions';
  const sharedNames=new Set(['rian_v2_transfer_status','rian_v2_cancel_transfer']);
  const catalog=[...TOOLS.filter(t=>intents||sharedNames.has(t.name)),...(direct?DIRECT_TOOLS:[])];
  const names=new Set(catalog.map(t=>t.name));
  return async request=>{
    try{
      const url=new URL(request.url),path=url.pathname,method=request.method.toUpperCase();
      if(url.search||url.hash)return json({error:'NOT_FOUND'},404);
      if(path==='/v2/registry/mcp')return direct?.registry?registryRpc(request,direct.registry,publicOrigin):json({error:'NOT_FOUND'},404);
      const actor=directory.authenticate(request.headers.get('authorization'));
      if(path==='/v2/mcp'&&method==='POST'){
        if(actor.kind!=='owner')throw Error('ACCESS_DENIED');
        const x=await body(request),id=x.id??null;
        if(x.method==='notifications/initialized')return new Response(null,{status:202});
        let result;
        if(x.method==='initialize')result={protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'rian-transfer-stage',version:'1.0.0'}};
        else if(x.method==='tools/list')result={tools:catalog};
        else if(x.method==='ping')result={};
        else if(x.method==='tools/call'){
          try{
            const name=x.params?.name,args=x.params?.arguments??{},ref=request.headers.get('x-rian-client-ref');
            if(!names.has(name))throw Error('UNKNOWN_TOOL');
            if(name==='rian_v2_direct_assets')exact(args,['project','version','after'],['project','version']);
            else if(name==='rian_v2_request_direct_project')exact(args,[...projectFields,'model_name'],projectFields);
            else exact(args,name==='rian_v2_transfer_routes'||name==='rian_v2_direct_routes'?[]:
              name==='rian_v2_request_transfer_batch'?['source_device','target_device','source_paths','request_key']:
              name==='rian_v2_request_transfer'?['source_device','target_device','source_path','request_key']:
              name==='rian_v2_request_direct_transfer'?['source_device','target_device','source_root_id','target_root_id','source_path','request_key']:['request_id']);
            let out;
            if(name==='rian_v2_direct_assets'&&direct)out=direct.assets({actor,clientRef:ref,...args});
            else if(name==='rian_v2_transfer_routes')out=intents.routes(actor,ref);
            else if(name==='rian_v2_direct_routes'&&direct)out={routes:direct.routes(actor)};
            else if(name==='rian_v2_request_transfer_batch')out=intents.requestBatch({actor,sourceDeviceId:args.source_device,targetDeviceId:args.target_device,sourcePaths:args.source_paths,requestKey:args.request_key,clientRef:ref});
            else if(name==='rian_v2_request_transfer')out=intents.request({actor,sourceDeviceId:args.source_device,targetDeviceId:args.target_device,sourcePath:args.source_path,requestKey:args.request_key,clientRef:ref});
            else if(['rian_v2_request_direct_transfer','rian_v2_request_direct_project'].includes(name)&&direct)out=direct.request({actor,sourceDeviceId:args.source_device,targetDeviceId:args.target_device,
              sourceRootId:args.source_root_id,targetRootId:args.target_root_id,sourcePath:args.source_path,requestKey:args.request_key,clientRef:ref,project:args.project,version:args.version,modelName:args.model_name});
            else if(sharedNames.has(name)){
              const control=direct&&(!intents||direct.owns(args.request_id))?direct:intents;
              out=name==='rian_v2_transfer_status'?control.status({actor,id:args.request_id,clientRef:ref}):control.cancel(actor,args.request_id,ref);
            }
            else throw Error('UNKNOWN_TOOL');
            result={content:[{type:'text',text:JSON.stringify({...out,management_url:center})}]};
          }catch(e){result={isError:true,content:[{type:'text',text:publicError(e)}]};}
        }else return json({jsonrpc:'2.0',id,error:{code:-32601,message:'Unknown method'}});
        return json({jsonrpc:'2.0',id,result});
      }
      if(actor.kind!=='agent')throw Error('ACCESS_DENIED');
      if(direct?.registry&&path==='/v2/direct-requests/registry/observe'&&method==='POST')return json(direct.registry.observe(actor,await body(request,96*1024)));
      if(direct&&path==='/v2/direct-requests/next'&&method==='GET')return json(direct.next(actor));
      const d=/^\/v2\/direct-requests\/([0-9a-f-]{36})\/(manifest|project-manifest|progress|active|ack|renew|receipt|pause)$/.exec(path);
      if(direct&&d){
        if(d[2]==='active'&&method==='GET')return json(direct.active({actor,id:d[1]}));
        if(d[2]==='receipt'&&method==='GET')return json(direct.receipt({actor,id:d[1]}));
        if(method!=='POST'||d[2]==='active'||d[2]==='receipt')return json({error:'NOT_FOUND'},404);
        const x=await body(request,d[2]==='project-manifest'?192*1024:4096);
        if(d[2]==='project-manifest'){
          exact(x,['entries']);
          return json(direct.projectManifest({actor,id:d[1],entries:x.entries}));
        }
        if(d[2]==='manifest'){
          exact(x,['size_bytes','sha256']);
          return json(direct.manifest({actor,id:d[1],sizeBytes:x.size_bytes,sha256:x.sha256}));
        }
        if(d[2]==='pause'){
          exact(x,['code']);
          return json(direct.pause({actor,id:d[1],code:x.code}));
        }
        if(d[2]==='progress'){
          exact(x,['bytes']);
          return json(direct.progress({actor,id:d[1],bytes:x.bytes}));
        }
        exact(x,['sha256']);
        if(d[2]==='renew')return json(direct.renew({actor,id:d[1],sha256:x.sha256}));
        return json(direct.acknowledge({actor,id:d[1],sha256:x.sha256}));
      }
      if(!intents)return json({error:'NOT_FOUND'},404);
      const poll=/^\/v2\/transfer-requests\/next(?:\/(source|destination))?$/.exec(path);
      if(poll&&method==='GET')return json(intents.next(actor,poll[1]||null));
      const m=/^\/v2\/transfer-requests\/([0-9a-f-]{36})\/(manifest|fail)$/.exec(path);
      if(!m||method!=='POST')return json({error:'NOT_FOUND'},404);
      const x=await body(request);
      if(m[2]==='manifest'){
        exact(x,['size_bytes','sha256','name']);
        return json(intents.manifest({actor,id:m[1],sizeBytes:x.size_bytes,sha256:x.sha256,name:x.name}));
      }
      exact(x,['code']);
      return json(intents.fail({actor,id:m[1],code:x.code}));
    }catch(e){const code=publicError(e);return json({error:code},code==='NOT_FOUND'?404:400);}
  };
}
