// Local API connector. No browser profile or provider web transcript is accessed.
// Provider calls can be billable. A reserved but incomplete call is held for
// reconciliation instead of repeating an ambiguous remote side effect.
import {DatabaseSync} from 'node:sqlite';
import {createCipheriv,createDecipheriv,createHash,randomBytes} from 'node:crypto';
import {chmodSync,lstatSync,existsSync} from 'node:fs';

const check=(ok,why='PROVIDER_HOLD')=>{if(!ok)throw Error(why);};
const keys={'chatgpt-web':'OPENAI_API_KEY','claude-web':'ANTHROPIC_API_KEY','gemini-web':'GEMINI_API_KEY'};
export function settings(env,provider){
  const model=env.RIAN_MODEL,secret=env[keys[provider]],limit=Number(env.RIAN_MAX_CALLS);
  const history=Number(env.RIAN_CONTEXT_TURNS||0);
  check(env.RIAN_ALLOW_API===provider && typeof secret==='string' && secret.length>=12 &&
    !/^r[ps]1_/.test(secret) && typeof model==='string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(model) &&
    Number.isSafeInteger(limit) && limit>=1 && limit<=10000 &&
    Number.isSafeInteger(history) && history>=0 && history<=6,'API_OPT_IN_REQUIRED');
  return {model,secret,provider,limit,history};
}

async function complete(config,turns,send){
  const {model,provider,secret}=config;
  const headers={'Content-Type':'application/json'};
  let url,payload,read;
  if(provider==='chatgpt-web'){
    url='https://api.openai.com/v1/responses';
    headers.Authorization='Bearer '+secret;
    payload={model,input:turns,store:false,max_output_tokens:4096};
    read=data=>{
      check(data.status==='completed');
      return data.output.filter(o=>o.type==='message').flatMap(o=>o.content).filter(c=>c.type==='output_text').map(c=>c.text);
    };
  }else if(provider==='claude-web'){
    url='https://api.anthropic.com/v1/messages';
    headers.Authorization='Bearer '+secret;
    headers['anthropic-version']='2026-10-21';
    payload={model,messages:turns,max_tokens:4096};
    read=data=>{
      check(['end_turn','stop_sequence'].includes(data.stop_reason));
      return data.content.filter(c=>c.type==='text').map(c=>c.text);
    };
  }else{
    check(provider==='gemini-web');
    url='https://generativelanguage.googleapis.com/v1beta/models/'+model+':generateContent';
    headers['x-goog-api-key']=secret;
    payload={contents:turns.map(t=>({role:t.role==='user'?'user':'model',parts:[{text:t.content}]})),
      generationConfig:{maxOutputTokens:4096}};
    read=data=>{
      const first=data.candidates?.[0];
      check(first?.finishReason==='STOP');
      return first.content.parts.filter(p=>!p.thought && typeof p.text==='string').map(p=>p.text);
    };
  }
  const response=await send(url,{method:'POST',headers,redirect:'error',credentials:'omit',
    signal:AbortSignal.timeout(110000),body:JSON.stringify(payload)});
  check(response.ok);
  const text=read(await response.json()).join('\n').trim();
  check(text && text.length<=31980);
  return text;
}

export function apiAdapter(s,file,config,send=fetch){
  check(config.provider===s.provider,'WRONG_DESTINATION');
  const path=file+'.receipts.sqlite';
  if(existsSync(path))check(lstatSync(path).isFile(),'INSECURE_SESSION');
  const db=new DatabaseSync(path);
  if(process.platform!=='win32')chmodSync(path,0o600);
  db.exec("PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS receipts ("+
    "id TEXT PRIMARY KEY, stream TEXT NOT NULL, seq INTEGER NOT NULL, state TEXT NOT NULL, data BLOB, UNIQUE(stream,seq));");
  const key=createHash('sha256').update('rian-live-ledger-v1:'+s.token).digest();
  const seal=(id,data)=>{
    const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,nonce);
    cipher.setAAD(Buffer.from(id));
    const body=Buffer.concat([cipher.update(JSON.stringify(data),'utf8'),cipher.final()]);
    return Buffer.concat([nonce,cipher.getAuthTag(),body]);
  };
  const open=row=>{
    const data=Buffer.from(row.data);
    const decipher=createDecipheriv('aes-256-gcm',key,data.subarray(0,12));
    decipher.setAAD(Buffer.from(row.id));
    decipher.setAuthTag(data.subarray(12,28));
    return JSON.parse(Buffer.concat([decipher.update(data.subarray(28)),decipher.final()]).toString());
  };
  const transport=async(action,scope,input={})=>{
    check(['room_id','project_id','provider','target','stream'].every(k=>scope[k]===s[k]),'WRONG_DESTINATION');
    const stream=s.stream;
    if(action==='next'){
      const row=db.prepare("SELECT * FROM receipts WHERE stream=? AND state='ready' ORDER BY seq LIMIT 1").get(stream);
      const event=row?{event_id:row.id,body:'[API]\n'+open(row).answer}:null;
      return {scope,durable_ids:true,event};
    }
    if(action==='ack'){
      const changed=db.prepare("UPDATE receipts SET state='done' WHERE id=? AND stream=? AND state IN ('ready','done')").run(input.event_id,stream);
      check(changed.changes===1);
      db.prepare("UPDATE receipts SET data=NULL WHERE stream=? AND state='done' AND id NOT IN "+
        "(SELECT id FROM receipts WHERE stream=? AND state='done' ORDER BY seq DESC LIMIT ?)").run(stream,stream,config.history);
      return {scope,event_id:input.event_id};
    }
    const {delivery_id:id,body,seq}=input;
    check(action==='deliver' && /^[a-f0-9]{64}$/.test(id));
    const previous=db.prepare('SELECT stream,seq,state FROM receipts WHERE id=?').get(id);
    if(previous){
      check(previous.stream===stream && previous.seq===seq && previous.state!=='reserved');
      return {scope,delivery_id:id,stored:true};
    }
    const rows=db.prepare("SELECT id,data FROM receipts WHERE stream=? AND state='done' ORDER BY seq DESC LIMIT ?")
      .all(stream,config.history).reverse();
    const turns=rows.flatMap(row=>{
      const {question,answer}=open(row);
      return [{role:'user',content:question},{role:'assistant',content:answer}];
    });
    const reserved=db.prepare("INSERT INTO receipts(id,stream,seq,state) SELECT ?,?,?,'reserved' "+
      "WHERE (SELECT COUNT(*) FROM receipts WHERE stream=?)<? AND NOT EXISTS "+
      "(SELECT 1 FROM receipts WHERE stream=? AND state='reserved')").run(id,stream,seq,stream,config.limit,stream);
    check(reserved.changes===1,'API_LIMIT_OR_HOLD');
    try{
      const answer=await complete(config,[...turns,{role:'user',content:body}],send);
      db.prepare("UPDATE receipts SET state='ready',data=? WHERE id=?").run(seal(id,{question:body,answer}),id);
    }catch{throw Error('PROVIDER_HOLD');}
    return {scope,delivery_id:id,stored:true};
  };
  transport.close=()=>db.close();
  return transport;
}
