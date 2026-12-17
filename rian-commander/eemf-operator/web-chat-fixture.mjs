// Local synthetic data only. This file is not part of the staging image.
import {once} from 'node:events';
import {createHash,randomBytes} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {StagingSqlite} from './staging-sqlite.mjs';
import {createStagingService} from './staging-server.mjs';
import {hashApprovalPassword} from './long-job-http.mjs';

const token=()=>randomBytes(40).toString('base64url');
const sha=x=>createHash('sha256').update(x).digest('hex');
export const provider='gemini-web';
export const url='https://gemini.google.com/app/1234567890abcdef';
export const chat='https://chatgpt.com/c/aaaaaaaa-bbbb-4444-aaaa-cccccccccccc';

export async function fixture(t){
  const dir=mkdtempSync(join(tmpdir(),'rian-web-test-'));
  const options={filename:join(dir,'test.db'),encryptionKeyHex:randomBytes(32).toString('hex')};
  const origin='https://workspace.example.test';
  const own=token(),other=token(),cli=token();
  const config={jobsEnabled:true,agentRoomsEnabled:true,artifactsEnabled:false,
    publicOrigin:origin,formSecret:token(),principals:[
      {id:'ann',tenantId:'first',kind:'owner',tokenSha256:sha(own)},
      {id:'bob',tenantId:'second',kind:'owner',tokenSha256:sha(other)}
    ],approvers:[{tenantId:'first',ownerId:'ann',...hashApprovalPassword(token())}],
    devices:[{id:'test',tenantId:'first'}],collaboration:[{
      tenantId:'first',ownerId:'ann',projectId:'project-a',projectName:'Synthetic room',clients:[
        {clientId:'web-a',provider:'chatgpt',redirectUri:'https://chatgpt.com/connector_platform_oauth_redirect',permissions:['read','append'],minutes:60},
        {clientId:'web-b',provider:'claude',redirectUri:'https://claude.ai/api/mcp/auth_callback',permissions:['read'],minutes:60},
        {clientId:'plain',provider:'chatgpt',tokenSha256:sha(cli),permissions:['read','append'],minutes:60}
      ]
    }]};
  let now=Date.now();
  const f={config,dir,own,other,cli,origin,advance:seconds=>now+=seconds*1000};
  f.start=async()=>{
    f.store=new StagingSqlite(options);
    f.svc=createStagingService({config,store:f.store,clock:()=>now});
    f.svc.server.listen(0,'127.0.0.1');
    await once(f.svc.server,'listening');
    f.base='http://127.0.0.1:'+f.svc.server.address().port;
    f.actor=f.svc.directory.authenticate('Bearer '+own);
    f.rooms=f.svc.agentRooms;
    f.links=f.rooms.webChats;
  };
  f.stop=async()=>{await new Promise(resolve=>f.svc.server.close(resolve));f.store.close();};
  await f.start();
  t.after(async()=>{await f.stop();rmSync(dir,{recursive:true,force:true});});
  f.create=(projectId='project-a')=>f.rooms.createRoom(f.actor,{projectId,name:'리안 커맨더 상용화 검토 · 예시',goal:'Synthetic review'}).room_id;
  f.room=f.create();
  f.post=body=>f.rooms.postMessage(f.actor,f.room,{kind:'chat',fromId:'owner:ann',body});
  f.list=()=>f.links.list(f.actor,f.room,'project-a');
  f.act=(action,extra={})=>f.links.owner(f.actor,f.room,{action,project_id:'project-a',provider,...extra});
  f.issue=(clientId)=>{
    const memory=f.svc.memory;
    const {id}=memory.summary(f.actor)[0].clients.find(c=>c.client_id===clientId);
    memory.setGrant(f.actor,id,memory.approvalHash(f.actor,id));
    const auth=token();
    // Synthetic OAuth fixture only. Real HTTP requests still validate token, grant and caller.
    f.store.db.prepare("INSERT INTO memory_tokens(sha,client,generation,type,expires) SELECT ?,id,generation,'access',expires FROM memory_grants WHERE id=?").run(sha(auth),id);
    return {auth,id};
  };
  f.rpc=async(auth,name,args)=>{
    const res=await fetch(f.base+'/v2/collaboration/mcp',{method:'POST',
      headers:{authorization:'Bearer '+auth,'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method:name?'tools/call':'tools/list',params:{name,arguments:args}})});
    const x=await res.json();
    return x.result?.structuredContent??x.result?.tools?.map(t=>t.name)??x.result?.content?.[0].text??x.error?.message??res.status;
  };
  return f;
}
