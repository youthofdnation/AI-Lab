import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {setImmediate as settle} from 'node:timers/promises';

const client=['owner-device.js','owner-center-client.js'].map(file=>readFileSync(new URL(file,import.meta.url),'utf8')).join('\n');
const key=id=>({id,id_suffix:id.slice(-8),created_at:1796778000});

async function openPage({keys=[],register,verify,memory=false}={}){
  const state={passkeys:keys,requests:[],pending_jobs:[],grants:[],jobs:[],audit:[],auth_method:'password'};
  const notice={textContent:'',setAttribute(){}};
  const receipt={textContent:''};
  const listeners={};
  const button={dataset:{action:'register'},isConnected:true,closest(){return this;}};
  const center={dataset:memory?{memory:'1'}:{},innerHTML:'',querySelector:selector=>selector.startsWith('button')?button:null,
    addEventListener:(name,fn)=>{listeners[name]=fn;}};
  const document={hidden:false,getElementById:id=>({center,notice,'passkey-receipt':receipt})[id],
    addEventListener:(name,fn)=>{listeners[name]=fn;}};
  const webauthn={browserSupportsWebAuthn:()=>true,startRegistration:register};
  const fetch=async url=>{
    let result;
    if(url.endsWith('/api/state'))result=structuredClone(state);
    else if(url.endsWith('/register/options'))result={challenge_id:'example',optionsJSON:{}};
    else if(url.endsWith('/register/verify'))result=await verify(state);
    else throw Error('Unexpected request '+url);
    return {status:200,ok:true,json:async()=>result};
  };
  runInNewContext(client,{document,window:{SimpleWebAuthnBrowser:webauthn},fetch,
    setInterval:fn=>{listeners.poll=fn;},navigator:{userAgent:'Mozilla/5.0 (Windows NT 10.0)',maxTouchPoints:0},
    location:{origin:'https://memory.example.test',hash:'',replace(){throw Error('Unexpected navigation');}}});
  await settle();
  return {state,notice,receipt,button,center,listeners,click:()=>listeners.click({target:button})};
}

test('an existing server registration has a receipt on first load and following a mobile resume',async()=>{
  const page=await openPage({keys:[key('first')]});
  assert.match(page.receipt.textContent,/최근 패스키 등록 완료.*1개/);
  page.state.passkeys.push(key('second'));
  page.listeners.visibilitychange();
  await settle();
  assert.match(page.receipt.textContent,/2개/);
  page.state.passkeys=[];
  await page.listeners.poll();
  assert.equal(page.receipt.textContent,'');
});

test('the permission center shows only configured project actions and escapes untrusted labels',async()=>{
  // The actual memory owner center is rendered with data-memory="1".
  const page=await openPage({memory:true});
  assert.doesNotMatch(page.center.innerHTML,/approve-memory/);
  page.state.memory_projects=[{project_id:'demo',name:'A <script> B',revision:3,clients:[{
    id:'scope',client_id:'gemini',provider:'gemini',minutes:15,expires_at:null,permissions:['read','review']
  }]}];
  await page.listeners.poll();
  assert.match(page.center.innerHTML,/A &lt;script&gt; B/);
  assert.match(page.center.innerHTML,/조회, 교차검토/);
  assert.match(page.center.innerHTML,/data-action="approve-memory" data-id="scope" disabled/);
  assert.doesNotMatch(page.center.innerHTML,/data-action="revoke-memory"/);
  page.state.passkeys.push(key('project-key'));
  await page.listeners.poll();
  assert.match(page.center.innerHTML,/data-action="approve-memory" data-id="scope">/);
  assert.doesNotMatch(page.center.innerHTML,/data-action="approve-memory" data-id="scope" disabled/);
  page.state.memory_projects[0].clients[0].expires_at=1900000000;
  await page.listeners.poll();
  assert.match(page.center.innerHTML,/data-action="revoke-memory" data-id="scope"/);
  assert.doesNotMatch(page.center.innerHTML,/data-action="approve-memory"/);
});

test('registration shows waiting and verification, prevents duplicate prompts, then confirms',async()=>{
  let finishDevice,finishVerify;
  let prompts=0;
  const page=await openPage({register:()=>{prompts++;return new Promise(r=>{finishDevice=r;});},
    verify:async state=>{await new Promise(r=>{finishVerify=r;});state.passkeys.push(key('current'));return {registered:true};}});
  const click=page.click();
  await settle();
  await page.click();
  assert.equal(prompts,1);
  assert.match(page.notice.textContent,/기기 인증 대기/);
  finishDevice({id:'current'});
  await settle();
  assert.match(page.notice.textContent,/서버에서.*확인/);
  assert.equal(page.receipt.textContent,'');
  finishVerify();
  await click;
  assert.match(page.notice.textContent,/등록이 완료/);
  assert.match(page.receipt.textContent,/1개/);
  assert.equal(page.button.disabled,false);
});

test('a lost verification response is reconciled only against the same active credential',async()=>{
  const page=await openPage({keys:[key('unrelated')],register:async()=>({id:'current'}),
    verify:async()=>{throw TypeError('network error');}});
  await page.click();
  assert.match(page.notice.textContent,/이번 패스키의 등록 기록이 아직 없습니다/);
  page.state.passkeys.push(key('current'));
  await page.listeners.poll();
  assert.match(page.notice.textContent,/등록이 완료/);
  assert.match(page.receipt.textContent,/2개/);
});

test('a cancelled phone prompt does not display a new success or submit verification',async()=>{
  const page=await openPage({register:async()=>{throw Object.assign(Error('cancelled'),{name:'NotAllowedError'});}});
  await page.click();
  assert.match(page.notice.textContent,/기기 인증이 완료되지 않았습니다/);
  assert.equal(page.receipt.textContent,'');
});

test('phone enrollment reports only server-confirmed writes and treats an existing authenticator separately',async()=>{
  for(const confirmed of [true,false,'duplicate']){
    let click,created=false;
    const notice={textContent:'PC 연결 대기',setAttribute(){}},keyStatus={setAttribute(){}},button={addEventListener:(_,fn)=>{click=fn;}};
    const document={getElementById:id=>({'phone-register':button,'phone-key-status':keyStatus,notice})[id]};
    const webauthn={browserSupportsWebAuthn:()=>true,startRegistration:async({optionsJSON})=>{
      assert.equal(optionsJSON.authenticatorSelection.authenticatorAttachment,'platform');
      assert.equal(optionsJSON.authenticatorSelection.userVerification,'required');
      assert.equal(optionsJSON.hints[0],'client-device');
      if(confirmed==='duplicate')throw Object.assign(Error('previously registered'),{code:'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED'});
      created=true;return {id:'new-phone-key'};
    }};
    const fetch=async(url,init)=>{
      let result;
      if(url.endsWith('register/options'))result={challenge_id:'test',optionsJSON:{authenticatorSelection:{userVerification:'required'}}};
      else if(url.endsWith('register/verify'))throw new TypeError('response lost');
      else if(url.endsWith('register/status')){
        assert.deepEqual(JSON.parse(init.body),{id:'new-phone-key'});result={registered:confirmed};
      }else throw Error('unexpected endpoint');
      return {ok:true,json:async()=>result};
    };
    runInNewContext(client,{document,window:{SimpleWebAuthnBrowser:webauthn},fetch});
    await click();assert.equal(created,confirmed!=='duplicate');
    assert.equal(keyStatus.textContent.includes('등록이 완료'),confirmed===true);
    assert.equal(keyStatus.textContent.includes('기존 등록을 감지'),confirmed==='duplicate');
    assert.equal(notice.textContent,'PC 연결 대기');
  }
});

test('a scanned phone code survives recovery and previews only; consent remains a separate click',async()=>{
  const code='2ABCD-3EFGH',calls=[],notice={setAttribute(){}},location={hash:'#'+code};
  const load=elements=>runInNewContext(client,{document:{getElementById:id=>elements[id]},window:{},location,
    fetch:async(url,options)=>{
      calls.push([url,JSON.parse(options.body)]);
      return {ok:true,json:async()=>({id:'request-id',redirect:'http://127.0.0.1:51000/callback',scope:'eemf:operate'})};
    }});
  const recovery={};load({'recovery-pair-code':recovery});
  assert.equal(recovery.value,code);assert.deepEqual(calls,[]);
  const form={addEventListener:(type,fn)=>{form[type]=fn;},requestSubmit(){this.submit({preventDefault(){}});}};
  const details={},input={},approve={addEventListener(){}};
  load({notice,'phone-code-form':form,'phone-review':{},'phone-approve':approve,'pair-code':input,'phone-details':details});
  await settle();
  assert.equal(input.value,code);assert.equal(form.hidden,true);
  assert.deepEqual(calls,[['/v2/permissions/transfer-oauth/phone/review',{code}]]);
  assert.ok(details.textContent.includes(code));
});
