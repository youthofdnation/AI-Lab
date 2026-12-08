/** Metadata-only Commander interface for project clients. Project tokens have no agent or passkey authority. */
import {publicError} from './long-job-http.mjs';

const contract=[
  ['devices','List enrolled devices, storage capacity, GPU samples and worker readiness.',[],[]],
  ['models','List model versions, integrity observations, holders and delivery receipts. Select one version for its exact file hashes.',[],['model_id','version','after']],
  ['sync','Request a reviewed model copy or checkpoint return through Commander.', ['model_id','version','source','target','request_key'],[]],
  ['status','Read progress, speed, ETA and approval state for a project transfer.',['request_id'],[]],
  ['cancel','Cancel this project transfer.',['request_id'],[]]
];
export const registryTools=contract.map(([name,description,required,optional])=>({
  name:'rian_v2_registry_'+name,description,inputSchema:{type:'object',required:['project',...required],
    properties:Object.fromEntries(['project',...required,...optional].map(k=>[k,k==='after'?{type:'integer',minimum:0}:{type:'string'}])),additionalProperties:false}
}));
export async function registryRpc(request,registry,publicOrigin){
  const json=(obj,status=200)=>Response.json(obj,{status,headers:{'cache-control':'no-store'}});
  if(request.method!=='POST')return json({error:'NOT_FOUND'},404);
  let client;
  try{client=registry.authenticate(request.headers.get('authorization'));}catch{return json({error:'ACCESS_DENIED'},403);}
  if(request.headers.get('content-type')?.split(';')[0]!=='application/json')return json({error:'INVALID_BODY'},400);
  const raw=await request.text();if(Buffer.byteLength(raw)>4096)return json({error:'BODY_TOO_LARGE'},413);
  let x;try{x=JSON.parse(raw);}catch{return json({error:'INVALID_BODY'},400);}
  if(!x||x.jsonrpc!=='2.0')return json({error:'INVALID_REQUEST'},400);
  const id=x.id??null;
  if(x.method==='notifications/initialized')return new Response(null,{status:202});
  let result;
  if(x.method==='initialize')result={protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'rian-model-registry',version:'1.0.0'}};
  else if(x.method==='ping')result={};
  else if(x.method==='tools/list')result={tools:registryTools};
  else if(x.method==='tools/call'){
    try{
      const name=x.params?.name,args=x.params?.arguments,tool=registryTools.find(t=>t.name===name);
      if(!tool||!args||args.project!==client.project)throw Error('ACCESS_DENIED');
      if(tool.inputSchema.required.some(k=>typeof args[k]!=='string'||!args[k]))throw Error('INVALID_ARGUMENTS');
      const op=name.slice('rian_v2_registry_'.length),a=client.actor,r=client.ref;
      let out;
      if(op==='devices')out=registry.devices(a,r,args);
      else if(op==='models')out=registry.models(a,r,args);
      else if(op==='sync')out={...registry.request(a,r,args),management_url:publicOrigin+'/v2/permissions'};
      else out=registry.receipt(a,r,args,op==='cancel');
      result={content:[{type:'text',text:JSON.stringify(out)}]};
    }catch(e){result={isError:true,content:[{type:'text',text:publicError(e)}]};}
  }else return json({jsonrpc:'2.0',id,error:{code:-32601,message:'Unknown method'}});
  return json({jsonrpc:'2.0',id,result});
}
