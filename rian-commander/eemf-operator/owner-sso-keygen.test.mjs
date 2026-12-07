// The owner's sign-in-once key tool: one new key pair per service, settings that every service accepts from
// every other, files outside the repository only, and no private key on screen.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,readFileSync,statSync,rmSync,readdirSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {main,readPlan} from './owner-sso-keygen.mjs';
import {loadOwnerSso,issueOwnerAssertion,verifyOwnerAssertion} from './owner-sso.mjs';

const PLAN={services:[
  {name:'gateway',kind:'gateway',origin:'https://gw.example.test',label:'EEM Gateway'},
  {name:'mac',kind:'v2',origin:'https://mac.example.test',label:'Mac 권한 관리센터',sub:'MAC/owner-1'},
  {name:'eem',kind:'v2',origin:'https://eem.example.test',label:'EEM V2 관리센터',sub:'EEM/owner-1'}]};

function temp(t){const d=mkdtempSync(join(tmpdir(),'rian-sso-keygen-'));t.after(()=>rmSync(d,{recursive:true,force:true}));return d;}

test('one file per service, accepted by the real code in both directions, nothing secret printed',async t=>{
  const d=temp(t),plan=join(d,'plan.json'),out=join(d,'keys'),lines=[];
  writeFileSync(plan,JSON.stringify(PLAN));
  assert.deepEqual(await main(plan,out,{log:x=>lines.push(x)}),['gateway','mac','eem']);
  assert.deepEqual(readdirSync(out).sort(),['eem.json','gateway.json','mac.json']);
  const value=n=>JSON.parse(readFileSync(join(out,n+'.json'),'utf8'));
  if(process.platform!=='win32')assert.equal(statSync(join(out,'mac.json')).mode&0o777,0o600);
  const printed=lines.join('\n');
  for(const n of ['gateway','mac','eem'])assert.ok(!printed.includes(value(n).signingKey),'never a private key on screen');
  assert.match(printed,/gateway \(EEM Gateway\): set RIAN_OWNER_SSO_JSON/);
  assert.match(printed,/mac \(Mac 권한 관리센터\): set RIAN_STAGE_OWNER_SSO_JSON/);
  // The gateway trusts the Mac center for its owner identifier and opens it at its sign-in path.
  const gw=value('gateway');
  assert.deepEqual(gw.audiences.map(a=>a.accept),['https://mac.example.test/v2/permissions/sso','https://eem.example.test/v2/permissions/sso']);
  assert.deepEqual(gw.trust.map(x=>[x.iss,x.sub]),[['https://mac.example.test','MAC/owner-1'],['https://eem.example.test','EEM/owner-1']]);
  assert.equal(value('mac').trust.find(x=>x.iss==='https://gw.example.test').sub,'eem-gateway-owner');
  // Mac -> gateway with the written files.
  const mac=await loadOwnerSso(value('mac'),'https://mac.example.test'),gateway=await loadOwnerSso(gw,'https://gw.example.test');
  const now=Math.floor(Date.now()/1000);
  const a=await issueOwnerAssertion({sso:mac,iss:'https://mac.example.test',aud:'https://gw.example.test',sub:'MAC/owner-1',sessionExpires:now+600,amr:'passkey',now});
  assert.equal((await verifyOwnerAssertion({sso:gateway,assertion:a,aud:'https://gw.example.test',now})).iss,'https://mac.example.test');
  // A second run never mixes keys into an old folder.
  await assert.rejects(main(plan,out,{log:()=>{}}),/OUTPUT_FOLDER_NOT_EMPTY/);
});

test('private keys are never written inside the repository, and the plan is strict',async t=>{
  const d=temp(t),plan=join(d,'plan.json');
  writeFileSync(plan,JSON.stringify(PLAN));
  await assert.rejects(main(plan,join(import.meta.dirname,'sso-keys-must-not-exist'),{log:()=>{}}),/OUTPUT_INSIDE_REPOSITORY/);
  rmSync(join(import.meta.dirname,'sso-keys-must-not-exist'),{recursive:true,force:true});
  const s=PLAN.services;
  for(const [bad,code] of [[{services:[s[0]]},/PLAN_NEEDS_2_TO_8/],[{services:[s[0],{...s[1],sub:undefined}]},/V2_SERVICE_NEEDS_SUB/],
    [{services:[s[0],{...s[1],origin:'http://mac.example.test'}]},/INVALID_PLAN_ENTRY/],[{services:[s[0],{...s[1],name:'gateway'}]},/DUPLICATE_SERVICE/],
    [{services:[{...s[0],sub:'other'},s[1]]},/GATEWAY_SUB_IS_FIXED/],[{services:[s[0],{...s[1],extra:1}]},/INVALID_PLAN_ENTRY/]])
    assert.throws(()=>readPlan(bad),code);
});
