import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {setImmediate as tick} from 'node:timers/promises';
const script=['owner-device.js','owner-center-client.js'].map(file=>readFileSync(new URL(file,import.meta.url),'utf8')).join('\n');
const base='/v2/permissions';
function browser({active=false,blocked=false,phone=true,fragment=phone?'#phone':'',
  ua=phone?'Android':'Windows NT 10.0',platform=phone?'Android':'Windows',saved='',dropped=false,
  localStorage,sign=async()=>({id:'test-only'})}={}){
  const requests=[],navigations=[],calls=[];
  const button={dataset:{memory:'1'},addEventListener(_,cb){this.click=cb;}};
  const notice={setAttribute(){}};
  const desktop={hidden:true},routeInfo={},address={},shared=[];
  const picker={value:'auto',addEventListener(_,cb){this.change=cb;}};
  const share={hidden:true,addEventListener(_,cb){this.click=cb;}};
  const ctx={localStorage,
    navigator:{userAgent:ua,userAgentData:{mobile:phone,platform},share:async data=>shared.push(data),
      locks:{request:async(name,options,fn)=>fn(blocked?null:{name})}},
    sessionStorage:{getItem:()=>saved,setItem:(_,v)=>{saved=v;}},
    location:{origin:'https://example.test',hash:fragment,pathname:base,replace:href=>navigations.push(href)},
    window:{SimpleWebAuthnBrowser:{browserSupportsWebAuthn:()=>true,startAuthentication:async({optionsJSON})=>{
      calls.push(optionsJSON);
      return sign();
    }}},
    document:{getElementById:id=>({'passkey-login':button,notice,'memory-desktop':desktop,'memory-auth-device':picker,
      'memory-auth-info':routeInfo,'memory-address':address,'memory-share':share})[id]||null},
    fetch:async(url,options)=>{
      const path=url.slice((base+'/api/').length);
      requests.push(path);
      if(path.startsWith('passkey-event/')){
        assert.equal(options.credentials,'omit');
        assert.equal(options.body,'{}');
        return {ok:true};
      }
      const body=JSON.parse(options.body);
      let data={};
      if(path==='session')data={active};
      else if(path.endsWith('/options'))data={challenge_id:'demo',kind:'approve_memory',
        optionsJSON:{challenge:'opaque',userVerification:'required',rpId:'example.test',
        allowCredentials:[{type:'public-key',id:'test-only',transports:['hybrid']}]}};
      else if(path.endsWith('/verify')){
        assert.equal(body.challenge_id,'demo');
        if(path==='login/verify')active=!dropped;
        data={ok:true};
      }else throw Error('unexpected request');
      return {ok:true,json:async()=>data};
    }
  };
  vm.runInNewContext(script,ctx);
  return {ctx,requests,navigations,calls,button,notice,desktop,routeInfo,picker,address,share,shared};
}
test('an active session navigates without a second WebAuthn exchange',async()=>{
  const b=browser({active:true,phone:false});await tick();
  assert.deepEqual(b.navigations,[base+'/memory-entry']);
  assert.equal(b.calls.length,0);
  assert.equal(b.requests.includes('login/options'),false);
});
test('phone uses local credentials, preserves IDs and waits for a verified session',async()=>{
  const b=browser();await tick();await b.button.click();
  const opts=b.calls[0];
  assert.equal(opts.hints[0],'client-device');
  assert.equal(opts.timeout,180000);
  assert.equal(opts.userVerification,'required');
  assert.equal(opts.allowCredentials[0].id,'test-only');
  assert.equal(opts.allowCredentials[0].transports,undefined);
  assert.deepEqual(b.navigations,[base+'/mobile']);
  assert.deepEqual(b.requests.slice(-3),['passkey-event/login/phone/signed','login/verify','session']);
  const lost=browser({dropped:true});await tick();await lost.button.click();
  assert.deepEqual(lost.navigations,[]);
  assert.match(lost.notice.textContent,/NO_SESSION/);
});
test('simultaneous approvals cannot interrupt the first assertion',async()=>{
  let release;
  const b=browser({sign:()=>new Promise(resolve=>{release=resolve;})});await tick();
  const first=b.ctx.memoryCeremony('approve',{memory_id:'first'});await tick();
  await b.ctx.memoryCeremony('approve',{memory_id:'second'});
  assert.equal(b.calls.length,1);
  release({id:'test-only'});await first;
  assert.equal(b.requests.filter(p=>p==='approve/verify').length,1);
  const locked=browser({blocked:true});await tick();await locked.button.click();
  assert.equal(locked.calls.length,0);
  assert.match(locked.notice.textContent,/BUSY/);
});
test('phone browser rejection is distinct from a server rejection and never posts a grant',async()=>{
  const b=browser({sign:async()=>{throw Object.assign(Error('redacted'),{name:'NotAllowedError'});}});
  await tick();await b.button.click();
  assert.match(b.notice.textContent,/login\/phone\/signature · NOT_ALLOWED/);
  assert.equal(b.requests.at(-1),'passkey-event/login/phone/not_allowed');
  assert.equal(b.requests.includes('login/verify'),false);
  assert.equal(b.button.disabled,false);
});
test('Windows opening the phone link favors a paired device and never calls itself a phone',async()=>{
  const b=browser({phone:false,fragment:'#phone'});await tick();
  assert.equal(b.desktop.hidden,false);
  assert.match(b.routeInfo.textContent,/현재 PC/);
  assert.match(b.button.textContent,/PC 로그인/);
  assert.equal(b.calls.length,0);
  await b.button.click();
  await b.ctx.memoryCeremony('approve',{memory_id:'first'});
  for(const request of b.calls){
    assert.deepEqual([...request.hints],['hybrid']);
    assert.equal(request.userVerification,'required');
    assert.equal(request.allowCredentials[0].id,'test-only');
  }
  assert.equal(b.calls.length,2);
  assert.ok(b.requests.includes('passkey-event/approve/desktop-hybrid/signed'));
  assert.equal(b.requests.some(x=>x.includes('/phone/')),false);
});
test('Windows failure is labeled desktop-hybrid and does not prompt again',async()=>{
  const b=browser({phone:false,fragment:'#phone',sign:async()=>{throw Object.assign(Error(),{name:'NotAllowedError'});}});
  await tick();await b.button.click();await tick();
  assert.equal(b.calls.length,1);
  assert.equal(b.requests.at(-1),'passkey-event/login/desktop-hybrid/not_allowed');
  assert.match(b.notice.textContent,/desktop-hybrid\/signature/);
  assert.equal(b.requests.includes('login/verify'),false);
});
test('desktop picker remains usable and the share action sends only the fixed public URL',async()=>{
  const b=browser({phone:false,fragment:'#phone',saved:'auto'});await tick();
  assert.equal(b.picker.value,'auto');
  assert.equal(b.shared.length,0);
  await b.share.click();
  assert.equal(b.shared[0].url,'https://example.test/v2/permissions/mobile');
  assert.equal(b.requests.length,1);
  await b.button.click();assert.equal(b.calls[0].hints,undefined);
  b.picker.value='hybrid';b.picker.change();
  assert.equal(b.ctx.selectedRoute(),'desktop-hybrid');
});
test('a real handset uses its local picker even with no fragment or a stale PC preference',async()=>{
  for(const ua of ['Android','iPhone']){
    const b=browser({phone:true,fragment:'',ua,platform:ua,saved:'hybrid'});await tick();
    assert.equal(b.desktop.hidden,true);
    await b.button.click();
    assert.deepEqual([...b.calls[0].hints],['client-device']);
    assert.ok(b.requests.includes('passkey-event/login/phone/signed'));
  }
});

function accountState(count=1,method='password'){
  return {owner:'example',tenant:'lab',auth_method:method,session_expires_at:2000000000,
    passkeys:count?[{id:'k',id_suffix:'demo',created_at:123}]:[],
    memory_projects:[{project_id:'test',name:'Test',revision:0,
      clients:[{provider:'claude',client_id:'sample',id:'demo',permissions:['read'],minutes:30}]}]};
}
test('signed-in owner sees project approval before collapsed key management',async()=>{
  const b=browser();await tick();
  const panel=b.ctx.memoryOwnerPanel(accountState());
  assert.match(panel,/등록된 패스키 1개/);
  assert.match(panel,/claude 30분간 허용/);
  assert.ok(panel.indexOf('data-action="approve-memory"')<panel.indexOf('data-action="register"'));
  assert.match(panel,/<details><summary>패스키 추가·철회<\/summary>.*data-action="register".*data-action="revoke-passkey".*<\/details>/);
  assert.ok(!panel.includes('첫 패스키 등록'));
  assert.ok(!b.requests.some(p=>/register|approve/.test(p)));
});
test('first enrollment remains visible only when needed and never unlocks approval by itself',async()=>{
  const b=browser();await tick();
  const panel=b.ctx.memoryOwnerPanel(accountState(0));
  assert.match(panel,/첫 패스키 등록/);
  assert.match(panel,/data-action="approve-memory" data-id="demo" disabled/);
  assert.doesNotMatch(b.ctx.memoryOwnerPanel(accountState(1,'passkey')),/data-action="(register|revoke-passkey)"/);
});
test('aborted additional registration leaves owner session and existing key alone',async()=>{
  for(const [error,code] of [['NotAllowedError','not_allowed'],['InvalidStateError','already_registered'],['AbortError','interrupted']]){
    const b=browser({phone:false,fragment:'#phone'});await tick();
    b.ctx.showRegistrationState(accountState().passkeys);
    b.ctx.window.SimpleWebAuthnBrowser.startRegistration=async({optionsJSON})=>{
      assert.equal(optionsJSON.hints[0],'hybrid');
      throw Object.assign(Error('no details'),{name:error});
    };
    await b.ctx.enroll();
    assert.match(b.notice.textContent,/기존 패스키/);
    assert.ok(b.requests.includes('passkey-event/register/desktop-hybrid/'+code));
    assert.ok(!b.requests.some(p=>/verify|revoke|logout|approve/.test(p)));
    assert.equal(b.navigations.length,0);
  }
});

test('desktop defaults to a security key for registration, login and project grants',async()=>{
  const b=browser({phone:false});await tick();
  assert.equal(b.picker.value,'key');
  assert.match(b.button.textContent,/보안키/);
  assert.equal(b.calls.length,0);
  const options={challenge:'original',rp:{id:'example.test'},excludeCredentials:[{id:'first'}]};
  const create=b.ctx.deviceOptions(options,{register:true});
  assert.equal(create.authenticatorSelection.authenticatorAttachment,'cross-platform');
  assert.equal(create.authenticatorSelection.residentKey,'required');
  assert.equal(create.authenticatorSelection.userVerification,'required');
  assert.equal(create.excludeCredentials[0].id,'first');
  assert.equal(options.authenticatorSelection,undefined);
  await b.button.click();
  await b.ctx.memoryCeremony('approve',{memory_id:'first'});
  for(const request of [create,...b.calls])assert.deepEqual([...request.hints],['security-key']);
  for(const request of b.calls){
    assert.equal(request.rpId,'example.test');
    assert.equal(request.challenge,'opaque');
    assert.equal(request.userVerification,'required');
    assert.equal(request.allowCredentials[0].id,'test-only');
  }
  assert.equal(b.calls.length,2);
  assert.equal(b.requests.filter(x=>x==='approve/verify').length,1);
});
test('a local desktop choice survives reload without storing an assertion or grant',async()=>{
  const stores=new Map(),localStorage={getItem:key=>stores.get(key),setItem:(k,v)=>stores.set(k,v)};
  const b=browser({phone:false,localStorage});await tick();
  b.picker.value='local';b.picker.change();
  assert.deepEqual([...stores],[['rian-owner-picker-v2','local']]);
  const c=browser({phone:false,localStorage});await tick();
  assert.equal(c.picker.value,'local');
  assert.equal(c.calls.length,0);
  await c.button.click();
  assert.deepEqual([...c.calls[0].hints],['client-device']);
  assert.equal(c.ctx.deviceOptions({},{register:true}).authenticatorSelection.authenticatorAttachment,'platform');
  assert.equal(c.requests.some(x=>x.startsWith('approve/')),false);
  assert.equal(stores.size,1);
  const d=browser({phone:false,localStorage:{getItem(){throw Error();},setItem(){throw Error();}}});await tick();
  assert.equal(d.picker.value,'key');
  d.picker.value='local';d.picker.change();
  assert.equal(d.ctx.selectedRoute(),'desktop-local');
});
test('phone enrollment and approvals use platform verification despite a desktop key preference',async()=>{
  for(const ua of ['Android','iPhone']){
    const b=browser({phone:true,ua,platform:ua,fragment:'',localStorage:{getItem:()=>'key'}});await tick();
    assert.equal(b.desktop.hidden,true);
    assert.match(b.button.textContent,/지문/);
    const create=b.ctx.deviceOptions({authenticatorSelection:{userVerification:'discouraged'}},{register:true});
    assert.equal(create.authenticatorSelection.authenticatorAttachment,'platform');
    assert.equal(create.authenticatorSelection.userVerification,'required');
    assert.deepEqual([...create.hints],['client-device']);
    await b.ctx.memoryCeremony('approve',{memory_id:'test'});
    assert.deepEqual([...b.calls[0].hints],['client-device']);
    assert.equal(b.calls[0].userVerification,'required');
    assert.equal(b.requests.filter(x=>x==='approve/verify').length,1);
  }
});
test('device choice applies to job and file approvals and cancellation never grants or retries',async()=>{
  for(const phone of [false,true]){
    const b=browser({phone,sign:async()=>{throw Object.assign(Error('opaque'),{name:'NotAllowedError'});}});
    await tick();
    await b.ctx.approveJob('one');
    await b.ctx.approveTransfer('two');
    await tick();
    assert.equal(b.calls.length,2);
    assert.equal(b.requests.filter(x=>x==='approve/options').length,2);
    assert.equal(b.requests.includes('approve/verify'),false);
    assert.match(b.notice.textContent,/취소/);
    assert.equal(b.picker.disabled,false);
    for(const call of b.calls)assert.deepEqual([...call.hints],[phone?'client-device':'security-key']);
  }
});
