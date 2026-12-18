// Opt-in relay for a compatible, owner-operated adapter. Never uses website credentials.
import {readFileSync,writeFileSync,lstatSync,existsSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {pair,exchange} from './web-chat-extension/live-api.mjs';
import {apiAdapter,settings} from './web-live-providers.mjs';
import {site,canonical,fingerprint} from './web-chat-extension/handoff.js';

const check=(value,message='ADAPTER_PROTOCOL')=>{if(!value)throw Error(message);};
const route=s=>({project_id:s.project_id,room_id:s.room_id,provider:s.provider,target:s.target,stream:s.stream});
function verify(actual,wanted){
  for(const field of Object.keys(wanted))check(actual?.[field]===wanted[field],'WRONG_DESTINATION');
}

export function adapter(endpoint,secret){
  const url=new URL(endpoint);
  check(url.href===url.origin+'/' && (url.protocol==='https:'||
    (url.protocol==='http:' && ['127.0.0.1','[::1]'].includes(url.hostname))),'INVALID_ENDPOINT');
  check(typeof secret==='string'&&secret.length>=24 && !/^r[ps]1_/.test(secret),'INVALID_ADAPTER_KEY');
  return async (action,scope,payload={})=>{
    const headers={'Content-Type':'application/json',Authorization:'Bearer '+secret};
    if(action==='deliver')headers['Idempotency-Key']=payload.delivery_id;
    const res=await fetch(url.origin+'/v1/rian/'+action,{method:'POST',credentials:'omit',
      redirect:'error',signal:AbortSignal.timeout(15000),headers,body:JSON.stringify({scope,...payload})});
    check(res.ok,'ADAPTER_UNAVAILABLE');
    const obj=await res.json();
    verify(obj.scope,scope);
    return obj;
  };
}

// Each adapter starts a fresh, empty inbound queue for this stream. It must
// retain an event until ACK, and durably deduplicate deliveries across retries.
export async function step(s,send,base){
  const scope=route(s);
  const call=(action,data)=>exchange(s,action,data,base);
  const packet=await call('take');
  // Verify scope with the adapter before supplying any room content.
  const pending=await send('next',scope);
  verify(pending.scope,scope);
  check(pending.durable_ids===true);
  if(pending.event){
    const {body,event_id,echo_of}=pending.event;
    const receipt=await call('publish',{body,event_id,echo_of});
    check(receipt.ignored || Number.isSafeInteger(receipt.seq));
    const ack=await send('ack',scope,{event_id});
    check(ack.event_id===event_id);
  }
  if(packet.item){
    const {delivery_id,lease,item}=packet;
    // Never give the receiver a room credential or a lease.
    const receipt=await send('deliver',scope,{delivery_id,seq:item.seq,body:item.body});
    check(receipt.delivery_id===delivery_id && receipt.stored===true);
    await call('ack',{delivery_id,lease});
  }
  return !!(pending.event||packet.item||packet.more);
}

export async function connect(env,base){
  const {RIAN_ADAPTER:endpoint,RIAN_ADAPTER_KEY:secret,RIAN_WEB_URL:url,RIAN_SESSION_FILE:file,
    RIAN_PROJECT:project_id,RIAN_ROOM:room_id,RIAN_PAIR_CODE:code}=env;
  const config=env.RIAN_ALLOW_API ? settings(env,site(url)) : null;
  check(!config || !endpoint,'INVALID_SETTINGS');
  const transport=config?null:adapter(endpoint,secret);
  check(site(url)&&file&&project_id&&room_id,'INVALID_SETTINGS');
  const pinned={target:await fingerprint([canonical(url)]),provider:site(url),room_id,project_id,mode:'connector',
    adapter_id:await fingerprint(config?['api',config]:[new URL(endpoint).origin,secret])};
  let s;
  if(code){
    check(!existsSync(file)&&!existsSync(file+'.receipts.sqlite'),'EEXIST');
    s={...await pair(code,'connector',pinned.target,base),adapter_id:pinned.adapter_id};
    verify(s,pinned);
    // Do not replace another project or follow links. Use a new file per grant.
    writeFileSync(file,JSON.stringify(s),{flag:'wx',mode:0o600});
  }else{
    const st=lstatSync(file);
    check(st.isFile() && (process.platform==='win32' || (st.mode&0o077)===0),'INSECURE_SESSION');
    s=JSON.parse(readFileSync(file,'utf8'));
    verify(s,pinned);
  }
  return {s,transport:transport||apiAdapter(s,file,config)};
}

async function main(){
  process.umask(0o077);
  const {s,transport}=await connect(process.env);
  let backoff=1000;
  console.log('RIAN relay ready');
  while(Date.now()<s.expires*1000){
    try{
      const active=await step(s,transport);
      backoff=1000;
      await delay(active?100:1500);
    }catch(e){
      if(e.status===401||['PROVIDER_HOLD','API_LIMIT_OR_HOLD','WRONG_DESTINATION','ADAPTER_PROTOCOL','WEB_REPLY_CONFLICT','SENSITIVE_INPUT','LIVE_INVALID'].includes(e.message))throw e;
      console.warn(e.message==='LIVE_PAUSED'?'Room paused':'Waiting to retry');
      await delay(backoff);
      backoff=Math.min(backoff*2,30000);
    }
  }
  console.log('Session expired');
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)main().catch(e=>{
  console.error('Relay stopped. Check pairing, queue and destination settings.',
    /^(API_OPT_IN_REQUIRED|API_LIMIT_OR_HOLD|PROVIDER_HOLD|WRONG_DESTINATION|ADAPTER_PROTOCOL|LIVE_UNAUTHORIZED|SENSITIVE_INPUT|WEB_REPLY_CONFLICT|EEXIST|ENOENT)$/.test(e.code||e.message)?e.code||e.message:'');
  process.exitCode=1;
});
