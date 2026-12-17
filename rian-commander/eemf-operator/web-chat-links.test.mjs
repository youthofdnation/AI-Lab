import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {conversationLink} from './web-chat-links.mjs';
import {fixture,provider,url,chat} from './web-chat-fixture.mjs';

test('Only exact HTTPS private conversation URLs are accepted; web and CLI are distinct',()=>{
  assert.equal(conversationLink(provider,url+'/').value,url);
  assert.equal(conversationLink('chatgpt-web',chat).value,chat);
  assert.equal(conversationLink('claude-web','https://claude.ai/chat/abcdefgh').chat,'abcdefgh');
  assert.throws(()=>conversationLink('antigravity',url));
  for(const bad of [url+'?foo=1',url+'#x',url+'/../test',url.replace('https','http'),
    url.replace('google.com','google.com.invalid'),url.replace('app','share'),url.replace('https://','https://name@'),
    chat,'https://gemini.google.com/app','file:///tmp/fake','javascript:alert(0)']){
    assert.throws(()=>conversationLink(provider,bad),/INVALID_WEB_URL/);
  }
});

test('Custom starting point, encrypted binding, tenant and project checks, durable cursor and stale tabs',async t=>{
  const f=await fixture(t);
  f.post('do not include this historical note');f.post('두 번째 메시지');
  const l=f.act('bind',{url,start_after:1}).links[0];
  const ref={link_id:l.link_id,after:1};
  assert.equal(l.checked_at,null);
  assert.equal(f.list().links[0].url,url);
  const row=f.store.db.prepare('SELECT * FROM agent_web_links').get();
  assert.ok(!JSON.stringify(row).includes(url) && !Buffer.from(row.cipher).includes(Buffer.from(url)));
  assert.ok(!JSON.stringify(f.rooms.getRoom(f.actor,f.room)).includes(url));
  const b=f.svc.directory.authenticate('Bearer '+f.other);
  assert.throws(()=>f.links.list(b,f.room,'project-a'),/ROOM_NOT_FOUND/);
  assert.throws(()=>f.act('unlink',{...ref,project_id:'project-b'}),/ROOM_NOT_FOUND/);
  const room2=f.create('project-b');
  assert.throws(()=>f.links.owner(f.actor,room2,{action:'bind',url:url.replace('/app/','/u/0/app/'),
    start_after:0,project_id:'project-b',provider}),/WEB_ALREADY_LINKED/);
  assert.throws(()=>f.act('bind',{url,start_after:30}),/INVALID_WEB_START/);
  const p=f.act('preview',ref);
  assert.match(p.text,/두 번째/);assert.doesNotMatch(p.text,/historical/);
  f.post('posted after preview');
  const ack={...ref,digest:p.digest,through:p.through};
  assert.throws(()=>f.act('confirm',ack),/WEB_CONFIRM_REQUIRED/);
  assert.throws(()=>f.act('confirm',{...ack,visible_in_chat:true,through:3}),/WEB_LINK_STALE/);
  assert.equal(f.list().links[0].after,1);
  f.act('confirm',{...ack,visible_in_chat:true});
  assert.throws(()=>f.act('confirm',{...ack,visible_in_chat:true}),/WEB_LINK_STALE/);
  await f.stop();await f.start();
  assert.equal(f.list().links[0].after,2);
  assert.throws(()=>f.act('preview',ref),/WEB_LINK_STALE/);
  assert.match(f.act('preview',{...ref,after:2}).text,/posted after preview/);
  f.act('unlink',{...ref,after:2});
  f.act('bind',{url,start_after:3});
  assert.throws(()=>f.act('preview',ref),/WEB_LINK_STALE/);
  assert.equal(f.rooms.listMessages(f.actor,f.room).messages.length,3);
});

test('Owner HTTP only, same-origin writes, reply provenance and no task execution',async t=>{
  const f=await fixture(t);
  const root=f.base+'/v2/rooms/api/rooms/'+f.room+'/web-chats';
  const session=new OwnerCenterStore({store:f.store,rpID:new URL(f.origin).hostname})
    .createSession({tenant:'first',owner:'ann',method:'passkey'});
  const submit=(origin,headers={cookie:'__Host-rian_owner='+session.token})=>fetch(root,{method:'POST',
    headers:{origin,...headers,'content-type':'application/json'},
    body:JSON.stringify({project_id:'project-a',action:'bind',provider,url,start_after:0})});
  assert.equal((await fetch(root)).status,401);
  assert.equal((await submit('https://elsewhere.invalid')).status,403);
  assert.equal((await submit(f.origin,{authorization:'Bearer '+f.other})).status,404);
  const res=await submit(f.origin);
  assert.equal(res.status,200);
  assert.equal(res.headers.get('cache-control'),'no-store');
  const l=(await res.json()).links[0];
  const reply={link_id:l.link_id,request_id:randomUUID(),body:'참고 의견'};
  assert.equal(f.act('reply',reply).seq,1);
  assert.ok(f.act('reply',reply).duplicate);
  assert.throws(()=>f.act('reply',{...reply,body:'changed'}),/WEB_REPLY_CONFLICT/);
  assert.throws(()=>f.act('reply',{...reply,body:'access_token=test-fixture'}),/SENSITIVE_INPUT/);
  const room=f.rooms.getRoom(f.actor,f.room);
  assert.equal(room.tasks.length,0);
  assert.match(room.messages[0].body,/Gemini 웹 · 소유자 전달/);
});

test('OAuth-bound, revocable fixed window via MCP, lossless chunks, reply and no implicit confirmation',async t=>{
  const f=await fixture(t);
  const a=f.issue('web-a'),b=f.issue('web-b');f.issue('plain');
  const read='rian_v2_web_chat_read',reply='rian_v2_web_chat_reply';
  assert.ok((await f.rpc(a.auth)).includes(read));
  assert.ok(!(await f.rpc(b.auth)).includes(reply));
  assert.ok(!(await f.rpc(f.cli)).includes(read));
  f.post('중요한 시작'+'🪴'.repeat(12090)+'검토 근거 끝');
  const l=f.act('bind',{provider:'chatgpt-web',url:chat,start_after:0}).links[0];
  assert.deepEqual(l.clients.map(c=>c.id),['web-a']);
  const ref={link_id:l.link_id,provider:l.provider,after:0};
  const p=f.act('preview',ref);
  const release=()=>f.act('release',{...ref,through:p.through,digest:p.digest,client_id:'web-a'}).links[0].release;
  const req={room_id:f.room,release_id:release().release_id};
  f.post('not in released batch');
  assert.equal(await f.rpc(b.auth,read,req),'WEB_RELEASE_NOT_FOUND');
  assert.equal(await f.rpc(a.auth,read,{...req,room_id:f.create('project-b')}),'ROOM_NOT_FOUND');
  let offset=0,assembled='';
  do {
    const part=await f.rpc(a.auth,read,{...req,offset});
    assert.equal(part.digest,p.digest);
    assert.ok(part.text.isWellFormed());
    assembled+=part.text;offset=part.next_offset;
  }while(offset!=null);
  assert.equal(assembled,p.text);assert.match(assembled,/검토 근거 끝/);
  assert.doesNotMatch(assembled,/not in released batch|chatgpt\.com/);
  const feedback={...req,request_id:randomUUID(),body:'검토 완료'};
  assert.equal((await f.rpc(a.auth,reply,feedback)).seq,3);
  assert.ok((await f.rpc(a.auth,reply,feedback)).duplicate);
  assert.equal(f.rooms.getRoom(f.actor,f.room).messages.at(-1).from_id,'web:chatgpt-web');
  assert.equal(f.list().links[0].after,0);
  f.act('withdraw',{...ref,release_id:req.release_id});
  assert.equal(await f.rpc(a.auth,read,req),'WEB_RELEASE_NOT_FOUND');
  req.release_id=release().release_id;
  f.svc.memory.setGrant(f.actor,a.id,null);
  const a2=f.issue('web-a');
  assert.equal(await f.rpc(a2.auth,read,req),'WEB_RELEASE_NOT_FOUND');
  req.release_id=release().release_id;
  f.advance(901);
  assert.equal(await f.rpc(a2.auth,read,req),'WEB_RELEASE_NOT_FOUND');
  assert.equal(f.rooms.getRoom(f.actor,f.room).tasks.length,0);
});

test('Large messages are not cut, later batches must follow contiguous indices',async t=>{
  const f=await fixture(t);
  f.post('a'.repeat(97000)+'end-of-record');
  for(let i=0;i<32;i++) f.post('reply '+i);
  const l=f.act('bind',{url,start_after:0}).links[0];
  const get=()=>f.act('preview',{link_id:l.link_id});
  const ack=p=>f.act('confirm',{link_id:l.link_id,after:p.from-1,digest:p.digest,through:p.through,visible_in_chat:true});
  const first=get();assert.equal(first.through,1);assert.match(first.text,/end-of-record/);
  ack(first);
  const next=get();assert.equal(next.from,2);assert.equal(next.through,31);ack(next);
  assert.equal(get().from,32);assert.equal(get().through,33);
});

test('Independent cursors, explicit last message, read-only Claude and revoked access after owner check',async t=>{
  const f=await fixture(t);
  const b=f.issue('web-b');
  f.post('first note');
  f.post('hold the rest');
  f.act('bind',{url,start_after:0});
  const otherUrl='https://claude.ai/chat/12345678-aaaa-4444-bbbb-aaaaaaaaaaaa';
  const l=f.act('bind',{provider:'claude-web',url:otherUrl,start_after:0}).links.find(x=>x.provider==='claude-web');
  const ref={link_id:l.link_id,provider:l.provider,after:0,through:1};
  const p=f.act('preview',ref);
  assert.doesNotMatch(p.text,/hold the rest/);
  const details={...ref,digest:p.digest,client_id:'web-b'};
  const result=f.act('release',details).links.find(x=>x.provider===l.provider);
  const req={room_id:f.room,release_id:result.release.release_id};
  assert.equal((await f.rpc(b.auth,'rian_v2_web_chat_read',req)).text,p.text);
  assert.throws(()=>f.links.tool(f.actor,'project-a',l.provider,'web-b','reply',{...req,body:'wrong permission',request_id:randomUUID()}),/WEB_RELEASE_NOT_FOUND/);
  assert.throws(()=>f.act('release',details),/WEB_GRANT_UNAVAILABLE/);
  f.act('confirm',{...details,visible_in_chat:true});
  const cursors=Object.fromEntries(f.list().links.map(x=>[x.provider,x.after]));
  assert.deepEqual(cursors,{'claude-web':1,'gemini-web':0});
  assert.equal(await f.rpc(b.auth,'rian_v2_web_chat_read',req),'WEB_RELEASE_NOT_FOUND');
  assert.equal(f.list().head,2);
  const ownerRoute=f.base+'/v2/rooms/api/rooms/'+f.room+'/web-chats?project_id=project-a';
  assert.equal((await fetch(ownerRoute,{headers:{authorization:'Bearer '+b.auth}})).status,401);
});

const marker='한글 연결 시험\n\n테스트 본문 · 예시 55';
test('Three provider HTTP round trips from #55 only, separate acknowledgments, restarts and no job execution',async t=>{
  const f=await fixture(t);
  for(let i=0;i<54;i++)f.post('Excluded synthetic history '+i);
  f.post(marker);
  const targets=[['chatgpt-web',chat],['claude-web','https://claude.ai/chat/11111111-2222-3333-4444-555555555555'],['gemini-web',url]];
  async function post(provider,action,args={}){
    const res=await fetch(f.base+'/v2/rooms/api/rooms/'+f.room+'/web-chats',{method:'POST',headers:{authorization:'Bearer '+f.own,'content-type':'application/json'},body:JSON.stringify({project_id:'project-a',provider,action,...args})});
    assert.equal(res.status,200);return await res.json();
  }
  for(const [provider,url] of targets)await post(provider,'bind',{url,start_after:54});
  for(const [i,[provider]] of targets.entries()){
    const link_id=f.list().links.find(l=>l.provider===provider).link_id;
    const scope={link_id,after:54,through:55};
    const preview=await post(provider,'preview',scope);
    assert.equal(preview.from,55);assert.equal(preview.through,55);
    assert.ok(preview.text.endsWith(marker));
    assert.doesNotMatch(preview.text,/Excluded synthetic|Simulated web reply/);
    await post(provider,'confirm',{...scope,digest:preview.digest,visible_in_chat:true});
    const reply={link_id,body:'Simulated web reply '+provider,request_id:randomUUID()};
    assert.equal((await post(provider,'reply',reply)).seq,56+i);
    assert.equal((await post(provider,'reply',reply)).duplicate,true);
    await f.stop();await f.start();
    for(const [j,[key]] of targets.entries()){
      assert.equal(f.list().links.find(x=>x.provider===key).after,j<=i?55:54);
    }
  }
  assert.equal(f.list().head,58);
  for(const l of f.list().links){
    const link_id=l.link_id;
    assert.equal((await post(l.provider,'preview',{link_id,after:55})).from,56);
    await post(l.provider,'unlink',{link_id,after:55});
  }
  assert.equal(f.list().links.length,0);assert.equal(f.list().head,58);
  assert.equal(f.rooms.getRoom(f.actor,f.room).tasks.length,0);
});
