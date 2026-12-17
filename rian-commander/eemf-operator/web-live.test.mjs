import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,createHash} from 'node:crypto';
import {fixture,chat,url,provider} from './web-chat-fixture.mjs';

const target=url=>createHash('sha256').update(JSON.stringify([url])).digest('hex');
const sites=[['gemini-web',url],['chatgpt-web',chat],['claude-web','https://claude.ai/chat/11111111-2222-3333-4444-555555555555']];
function link(f,index=0,room=f.room,project='project-a'){
  const [provider,url]=sites[index];
  const action=(action,p={})=>f.links.owner(f.actor,room,{project_id:project,provider,action,...p});
  const row=action('bind',{url,start_after:0}).links.find(l=>l.provider===provider);
  const owner=(key,p={})=>action(key,{link_id:row.link_id,...p});
  async function http(token,q){
    const res=await fetch(f.base+'/v2/rooms/api/web-live',{method:'POST',headers:{
      'content-type':'application/json',authorization:'Bearer '+token},body:JSON.stringify(q)});
    const o=await res.json();
    if(!res.ok)throw Error(o.error||String(res.status));
    return o;
  }
  const start=(mode='panel',scope='shared')=>owner('live_start',{mode,scope,confirm:true,dedicated_room:scope==='room'});
  async function pair(code,mode='panel'){
    const data=await http(code,{action:'pair',mode,target:target(url)});
    const base={target:target(url),mode,stream:data.stream,project_id:project,room_id:room,provider};
    const send=(action,more={})=>http(data.token,{...base,action,...more});
    return {data,send,base};
  }
  return {row,owner,provider,url,http,start,pair,connect:(mode='panel',scope)=>pair(start(mode,scope).code,mode)};
}

test('Single-use pairing, web URL pinning, expiry, rotation, unlink, explicit grant',async t=>{
  const f=await fixture(t),a=link(f);
  assert.throws(()=>a.owner('live_start',{mode:'panel',scope:'shared'}),/INVALID/);
  assert.throws(()=>a.owner('live_start',{mode:'panel',scope:'room',confirm:true}),/SCOPE/);
  assert.throws(()=>a.start('connector','room'),/SCOPE/);
  const old=a.start(); f.advance(301);
  await assert.rejects(a.pair(old.code),/UNAUTHORIZED/);
  const {code}=a.start();
  await assert.rejects(a.http(code,{action:'pair',target:target(chat),mode:'panel'}),/UNAUTHORIZED/);
  const one=await a.pair(code);
  await assert.rejects(a.pair(code),/UNAUTHORIZED/);
  for(const swapped of [{room_id:randomUUID()},{project_id:'other'},{stream:randomUUID()},{provider:'claude-web'},{mode:'connector'},{target:target(chat)}])
    await assert.rejects(one.send('feed',swapped),/UNAUTHORIZED/);
  await assert.rejects(one.send('take'),/UNAUTHORIZED/);
  await assert.rejects(a.http(f.own,{action:'feed'}),/UNAUTHORIZED/);
  const noOwner=await fetch(f.base+'/v2/rooms/api/rooms/'+f.room+'/web-chats?project_id=project-a',
    {headers:{authorization:'Bearer '+one.data.token}});
  assert.equal(noOwner.status,401);
  const db=JSON.stringify(f.store.db.prepare('SELECT * FROM agent_web_live').all());
  for(const secret of [code,one.data.token,url]){
    assert.ok(!db.includes(secret));assert.ok(!JSON.stringify(f.list()).includes(secret)||secret===url);
  }
  const two=await a.connect();
  await assert.rejects(one.send('feed'),/UNAUTHORIZED/);
  f.advance(28801);
  await assert.rejects(two.send('feed'),/UNAUTHORIZED/);
  const three=await a.connect();
  a.owner('live_stop',{mode:'panel'});
  await assert.rejects(three.send('publish',{body:'x',event_id:randomUUID()}),/UNAUTHORIZED/);
  const four=await a.connect();
  a.owner('unlink',{after:0});
  await assert.rejects(four.send('feed'),/UNAUTHORIZED/);
});

test('Three panels follow a shared room without leaking old data, assignments, private projects or other tenants',async t=>{
  const f=await fixture(t);
  f.post('old');
  const [a,b,c]=sites.map((v,i)=>link(f,i));
  const [x,y,z]=await Promise.all([a.connect(),b.connect('panel','room'),c.connect()]);
  const other=f.create('other');
  f.rooms.postMessage(f.actor,other,{fromId:'owner:ann',body:'other project'});
  const second=f.svc.directory.authenticate('Bearer '+f.other);
  assert.throws(()=>f.links.owner(second,f.room,{action:'live_start',project_id:'project-a',provider,link_id:a.row.link_id}),/ROOM_NOT_FOUND/);
  f.post('dedicated conversation');
  f.rooms.postMessage(f.actor,f.room,{kind:'assignment',fromId:'owner:ann',body:'command'});
  f.rooms.postMessage(f.actor,f.room,{kind:'chat',fromId:'owner:ann',body:'private',toId:'owner:ann'});
  a.owner('live_note',{body:'shared 한글',request_id:randomUUID()});
  const id=randomUUID();
  const v=await x.send('publish',{body:'panel reply',event_id:id});
  assert.equal(v.seq,6);
  for(const panel of [x,y,z]){
    const feed=await panel.send('feed');
    assert.deepEqual(feed.events.map(m=>m.seq),panel===y?[2,5,6]:[5,6]);
    assert.equal(feed.events.at(-1).own,panel===x);
    assert.equal(feed.cursor,6);
    assert.deepEqual((await panel.send('feed',{after:6})).events,[]);
    await assert.rejects(panel.send('feed',{after:0}),/CURSOR/);
  }
  assert.equal(f.rooms.getRoom(f.actor,f.room).tasks.length,0);
  assert.ok(f.list().links.every(l=>!l.after&&!l.checked_at));
});

test('Concurrent retries, new IDs for repeated text, conflict, restart, stable paged feed',async t=>{
  const f=await fixture(t),a=link(f),p=await a.connect(),id=randomUUID();
  const publish=(body='same',event_id=id)=>p.send('publish',{body,event_id});
  const replies=await Promise.all(Array.from({length:12},()=>publish()));
  assert.equal(replies.filter(x=>!x.duplicate).length,1);
  await assert.rejects(publish('different'),/CONFLICT/);
  await assert.rejects(publish(p.data.token,randomUUID()),/SENSITIVE/);
  await assert.rejects(publish('x'.repeat(32001),randomUUID()),/INVALID/);
  assert.equal((await publish('same',randomUUID())).seq,2);
  f.advance(90);await f.stop();await f.start();
  assert.equal((await publish()).seq,1);
  for(let i=0;i<57;i++)a.owner('live_note',{body:'post '+i,request_id:randomUUID()});
  const first=await p.send('feed');assert.ok(first.more);
  const second=await p.send('feed',{after:first.cursor});
  const ids=[...first.events,...second.events].map(x=>x.id);
  assert.equal(ids.length,59);assert.equal(new Set(ids).size,59);
});

test('Durable source marker blocks only the actual originating conversation in manual and MCP previews',async t=>{
  const f=await fixture(t),a=link(f),b=link(f,1);
  const args={request_id:randomUUID(),body:'private answer'};
  a.owner('reply',args);
  const only=a.owner('preview');
  assert.equal(only.text,'');assert.deepEqual(only.omitted,[1]);
  assert.throws(()=>a.owner('release',{after:0,through:1,digest:only.digest}),/NO_OUTBOUND/);
  assert.match(b.owner('preview').text,/private answer/);
  f.post('[Gemini 웹 · 소유자 전달]\nnot an imported reply');
  const mixed=a.owner('preview');
  assert.deepEqual(mixed.omitted,[1]);assert.match(mixed.text,/not an imported/);
  assert.doesNotMatch(mixed.text,/private answer/);
  assert.equal(a.owner('reply',args).duplicate,true);
  assert.equal(f.list().head,2);
  assert.ok(f.list().links.every(l=>l.after===0));
});

test('Leased connector redelivery uses one stable key after restart and lost acknowledgments; no AI reply loop',async t=>{
  const f=await fixture(t),a=link(f),b=link(f,1);
  const pa=await a.connect(),pb=await b.connect(),ca=await a.connect('connector'),cb=await b.connect('connector');
  f.post('do not export');
  await pa.send('publish',{body:'single source',event_id:'source-42'});
  assert.equal((await ca.send('take')).item,undefined);
  const [first,other]=await Promise.all([cb.send('take'),cb.send('take')]);
  const old=first.item?first:other;
  assert.ok(first.busy||other.busy);
  assert.match(old.item.body,/single source/);
  await assert.rejects(cb.send('feed'),/UNAUTHORIZED/);
  await f.stop();await f.start();f.advance(61);
  const again=await cb.send('take');
  assert.equal(old.delivery_id,again.delivery_id);assert.notEqual(old.lease,again.lease);
  await assert.rejects(cb.send('ack',old),/STALE/);
  const body='independent response';
  assert.ok((await cb.send('publish',{echo_of:again.delivery_id,body:old.item.body})).ignored);
  const feedback={event_id:'external-42',body};
  assert.equal((await cb.send('publish',feedback)).seq,3);
  assert.ok((await cb.send('publish',feedback)).duplicate);
  assert.equal((await cb.send('ack',again)).cursor,2);
  assert.ok((await cb.send('ack',again)).duplicate);
  assert.ok(!(await cb.send('take')).item);
  assert.ok(!(await ca.send('take')).item);
  assert.match((await pb.send('feed')).events.at(-1).body,/independent response/);
  assert.equal(f.list().head,3);
  assert.ok(f.list().links.every(l=>l.after===0));
});

import {createServer} from 'node:http';
import {once} from 'node:events';
import {join} from 'node:path';
import {step,connect,adapter} from './web-live-relay.mjs';

test('A real loopback adapter resumes both directions across lost responses, guards scope changes and expires',async t=>{
  const f=await fixture(t),a=link(f);
  const grant=a.owner('live_start',{mode:'connector',confirm:true,scope:'shared',long_lived:true});
  const secret=randomUUID(),inbox=new Map(),reply={body:'작업 결과',event_id:'remote-42'};
  let loseAck=true,loseDelivery=true,acked=false,wrong=false;
  const server=createServer(async(req,res)=>{
    let raw='';
    for await(const chunk of req)raw+=chunk;
    assert.equal(req.headers.authorization,'Bearer '+secret);
    assert.ok(!raw.includes('rs1_')&&!raw.includes('lease')&&!raw.includes('rp1_'));
    const {scope,event_id,delivery_id,body}=JSON.parse(raw);
    const response={scope:wrong?{...scope,room_id:'other'}:scope};
    if(req.url.endsWith('/next')){
      response.event=acked?null:reply;response.durable_ids=true;
    }else if(req.url.endsWith('/ack')){
      assert.equal(event_id,reply.event_id);
      if(loseAck){loseAck=false;res.writeHead(503);res.end();return;}
      acked=true;response.event_id=event_id;
    }else{
      assert.equal(req.url,'/v1/rian/deliver');
      assert.equal(req.headers['idempotency-key'],delivery_id);
      if(!inbox.has(delivery_id))inbox.set(delivery_id,body);
      else assert.equal(inbox.get(delivery_id),body);
      if(loseDelivery){loseDelivery=false;res.writeHead(503);res.end();return;}
      Object.assign(response,{stored:true,delivery_id});
    }
    res.end(JSON.stringify(response));
  }).listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>{server.closeAllConnections();server.close();});
  const env={RIAN_ADAPTER:'http://127.0.0.1:'+server.address().port,RIAN_ADAPTER_KEY:secret,
    RIAN_SESSION_FILE:join(f.dir,'session'),RIAN_WEB_URL:url,RIAN_ROOM:f.room,RIAN_PROJECT:'project-a'};
  assert.throws(()=>adapter('http://example.com',secret));
  const relay=await connect({...env,RIAN_PAIR_CODE:grant.code},f.base);
  assert.ok(relay.s.expires-grant.expires===30*86400-300);
  await assert.rejects(connect({...env,RIAN_PROJECT:'elsewhere'},f.base),/WRONG_DESTINATION/);
  await assert.rejects(connect({...env,RIAN_ADAPTER_KEY:randomUUID()},f.base),/WRONG_DESTINATION/);
  a.owner('live_note',{body:'프로젝트 공유',request_id:randomUUID()});
  await assert.rejects(step(relay.s,relay.transport,f.base),/ADAPTER_UNAVAILABLE/);
  assert.equal(f.list().head,2);f.advance(61);
  const restart=await connect(env,f.base);
  const poll=()=>step(restart.s,restart.transport,f.base);
  await assert.rejects(poll(),/ADAPTER_UNAVAILABLE/);
  assert.equal(f.list().head,2);assert.equal(inbox.size,1);
  f.advance(61);
  assert.ok(await poll());
  assert.equal(await poll(),false);
  assert.equal(inbox.size,1);
  assert.match([...inbox.values()][0],/프로젝트 공유/);
  a.owner('live_note',{body:'두 번째',request_id:randomUUID()});
  wrong=true;
  await assert.rejects(poll(),/WRONG_DESTINATION/);
  assert.equal(inbox.size,1);
  f.advance(30*86400);
  await assert.rejects(poll(),/UNAUTHORIZED/);
});

import {apiAdapter,settings} from './web-live-providers.mjs';
import {readFileSync} from 'node:fs';

test('All three API formats, isolated context, encrypted replies, durable receipts and no repeated billing attempt',async t=>{
  const f=await fixture(t);
  const bindings=sites.map((_,i)=>link(f,i));
  const connections=await Promise.all(bindings.map(b=>b.connect('connector')));
  const cases=[
    ['GEMINI_API_KEY','generativelanguage.googleapis.com',{candidates:[{finishReason:'STOP',content:{parts:[{thought:true,text:'internal'},{text:'verified answer'}]}}]}],
    ['OPENAI_API_KEY','api.openai.com',{status:'completed',output:[{type:'message',content:[{type:'output_text',text:'verified answer'}]}]}],
    ['ANTHROPIC_API_KEY','api.anthropic.com',{stop_reason:'end_turn',content:[{type:'text',text:'verified answer'}]}]
  ];
  bindings[0].owner('live_note',{request_id:randomUUID(),body:'synthetic first turn'});
  bindings[0].owner('live_note',{request_id:randomUUID(),body:'synthetic second turn'});
  bindings[0].owner('live_note',{request_id:randomUUID(),body:'over limit'});
  for(let i=0;i<3;i++){
    const {data,base}=connections[i],s={...data,...base};
    const provider=s.provider,[variable,host,response]=cases[i];
    const env={RIAN_MODEL:'example-model',RIAN_MAX_CALLS:'2',RIAN_CONTEXT_TURNS:'1',[variable]:randomUUID()};
    assert.throws(()=>settings(env,provider),/OPT_IN/);
    const config=settings({...env,RIAN_ALLOW_API:provider},provider);
    const file=join(f.dir,'api-'+i);
    const calls=[];
    const fake=async(url,init)=>{
      assert.equal(new URL(url).hostname,host);
      assert.equal(init.redirect,'error');
      assert.ok(Object.values(init.headers).some(h=>h.includes(env[variable])));
      assert.ok(!init.body.includes(s.room_id)&&!init.body.includes(s.token));
      calls.push(init.body);
      return Response.json(response);
    };
    const transport=apiAdapter(s,file,config,fake);
    await step(s,transport,f.base);
    assert.equal(calls.length,1);
    transport.close();
    const again=apiAdapter(s,file,config,fake);
    try{
      await step(s,again,f.base);
      assert.equal(calls.length,2);
      assert.doesNotMatch(calls[0],/verified answer/);
      assert.match(calls[1],/verified answer/);
      assert.doesNotMatch(calls[1],/internal/);
      await assert.rejects(step(s,again,f.base),/API_LIMIT/);
      assert.equal(calls.length,2);
    }finally{again.close();}
    assert.doesNotMatch(readFileSync(file+'.receipts.sqlite').toString('utf8'),/verified answer|synthetic first/);
  }
  assert.equal(f.list().head,9);
  assert.equal(f.rooms.getRoom(f.actor,f.room).tasks.length,0);
});

test('Uncertain API completion is held across restart instead of replaying a potentially charged call',async t=>{
  const f=await fixture(t),b=link(f);
  const {data,base}=await b.connect('connector'),s={...data,...base};
  b.owner('live_note',{request_id:randomUUID(),body:'check only once'});
  const file=join(f.dir,'hold');
  let calls=0;
  const make=()=>apiAdapter(s,file,{history:0,provider:s.provider,model:'test',limit:9,secret:randomUUID()},
    async()=>{calls++;throw Error('unknown response');});
  for(let i=0;i<2;i++){
    const adapter=make();
    await assert.rejects(step(s,adapter,f.base),/PROVIDER_HOLD/);
    adapter.close();
    f.advance(61);
  }
  assert.equal(calls,1);assert.equal(f.list().head,1);
});

test('An old project remains pinned even after unlink, URL aliasing and server restart',async t=>{
  const f=await fixture(t),a=link(f),other=f.create('project-b');
  const session=await a.connect();
  a.owner('unlink',{after:0});
  await f.stop();await f.start();
  assert.throws(()=>f.links.owner(f.actor,other,{action:'bind',url:url.replace('/app/','/u/1/app/'),
    provider,start_after:0,project_id:'project-b'}),/WEB_PROJECT_PINNED/);
  const rebound=link(f);
  assert.notEqual(a.row.link_id,rebound.row.link_id);
  await assert.rejects(session.send('feed'),/UNAUTHORIZED/);
  assert.deepEqual(rebound.row.live,[]);
});
