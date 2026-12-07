/**
 * Makes the sign-in-once settings for every RIAN service in one plan, on the owner's own PC.
 *
 *   node owner-sso-keygen.mjs <plan.json> <output folder outside this repository>
 *
 * plan.json: {"services":[
 *   {"name":"gateway","kind":"gateway","origin":"https://…","label":"EEM Gateway"},
 *   {"name":"mac","kind":"v2","origin":"https://…","label":"Mac 권한 관리센터","sub":"<tenantId>/<ownerId>"}]}
 * (a V2 center shows its "소유자 식별자" to the logged-in owner; the gateway's is fixed: eem-gateway-owner)
 *
 * Each service gets its own new Ed25519 key pair. For each service one file <name>.json is written (mode 0600)
 * holding the whole value of its variable: RIAN_OWNER_SSO_JSON (gateway) or RIAN_STAGE_OWNER_SSO_JSON (V2 stage).
 * Every file holds that service's private key, so the folder must stay outside the repository and be deleted
 * once the values are in Railway. Nothing secret is printed: only file names and public-key fingerprints.
 * Before writing, every pair of services signs in to each other once with the generated settings.
 */
import {generateKeyPairSync,createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync,existsSync,realpathSync,readdirSync} from 'node:fs';
import {join,resolve,dirname,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {loadOwnerSso,issueOwnerAssertion,verifyOwnerAssertion} from './owner-sso.mjs';

const ORIGIN=/^https:\/\/[a-z0-9.-]+(:\d{1,5})?$/;
const ACCEPT={gateway:'/operator/sso',v2:'/v2/permissions/sso'};
const VARIABLE={gateway:'RIAN_OWNER_SSO_JSON',v2:'RIAN_STAGE_OWNER_SSO_JSON'};
const GATEWAY_SUB='eem-gateway-owner';

function repositoryRoot(start){
  for(let d=start;;d=dirname(d)){if(existsSync(join(d,'.git')))return d;if(dirname(d)===d)return null;}
}
export function readPlan(plan){
  const services=plan?.services;
  if(!Array.isArray(services)||services.length<2||services.length>8)throw Error('PLAN_NEEDS_2_TO_8_SERVICES');
  const seen=new Set();
  for(const s of services){
    if(!s||typeof s!=='object'||Object.keys(s).some(k=>!['name','kind','origin','label','sub'].includes(k)))throw Error('INVALID_PLAN_ENTRY');
    if(!/^[a-z][a-z0-9-]{0,30}$/.test(s.name||'')||!ACCEPT[s.kind]||!ORIGIN.test(s.origin||'')||typeof s.label!=='string'||!s.label||s.label.length>40)throw Error('INVALID_PLAN_ENTRY:'+(s.name??'?'));
    if(s.kind==='v2'&&!/^[^/\s]{1,80}\/[^/\s]{1,80}$/.test(s.sub||''))throw Error('V2_SERVICE_NEEDS_SUB:'+s.name);
    if(s.kind==='gateway'&&s.sub!==undefined&&s.sub!==GATEWAY_SUB)throw Error('GATEWAY_SUB_IS_FIXED');
    if(seen.has(s.name)||seen.has(s.origin))throw Error('DUPLICATE_SERVICE:'+s.name);
    seen.add(s.name);seen.add(s.origin);
  }
  return services.map(s=>({...s,sub:s.kind==='gateway'?GATEWAY_SUB:s.sub}));
}
export async function makeSettings(services){
  const keys=new Map(services.map(s=>{const k=generateKeyPairSync('ed25519');
    return [s.name,{pub:k.publicKey.export({type:'spki',format:'der'}).toString('base64url'),key:k.privateKey.export({type:'pkcs8',format:'der'}).toString('base64url')}];}));
  const settings=services.map(s=>{const others=services.filter(o=>o.name!==s.name);
    return {service:s,value:{signingKey:keys.get(s.name).key,
      audiences:others.map(o=>({origin:o.origin,accept:o.origin+ACCEPT[o.kind],label:o.label})),
      trust:others.map(o=>({iss:o.origin,publicKey:keys.get(o.name).pub,sub:o.sub}))}};});
  // Every service signs in to every other once with exactly these settings.
  const loaded=new Map();
  for(const x of settings)loaded.set(x.service.name,await loadOwnerSso(x.value,x.service.origin));
  const now=Math.floor(Date.now()/1000);
  for(const a of services)for(const b of services){
    if(a.name===b.name)continue;
    const assertion=await issueOwnerAssertion({sso:loaded.get(a.name),iss:a.origin,aud:b.origin,sub:a.sub,sessionExpires:now+3600,amr:'password',now});
    await verifyOwnerAssertion({sso:loaded.get(b.name),assertion,aud:b.origin,now,origin:a.origin});
  }
  return settings.map(x=>({...x,fingerprint:createHash('sha256').update(Buffer.from(keys.get(x.service.name).pub,'base64url')).digest('hex').slice(0,16)}));
}
export async function main(planFile,outDir,{log=console.log}={}){
  if(!planFile||!outDir)throw Error('usage: node owner-sso-keygen.mjs <plan.json> <output folder outside the repository>');
  const services=readPlan(JSON.parse(readFileSync(planFile,'utf8')));
  const out=resolve(outDir),repo=repositoryRoot(realpathSync(dirname(fileURLToPath(import.meta.url))));
  const inside=p=>!!repo&&(p===repo||p.startsWith(repo+sep));
  if(inside(out))throw Error('OUTPUT_INSIDE_REPOSITORY: private keys must never be written into the repository');
  mkdirSync(out,{recursive:true,mode:0o700});
  const real=realpathSync(out);
  if(inside(real))throw Error('OUTPUT_INSIDE_REPOSITORY: private keys must never be written into the repository');
  if(readdirSync(real).some(f=>f.endsWith('.json')))throw Error('OUTPUT_FOLDER_NOT_EMPTY: use a new folder so no old key is mixed in');
  const settings=await makeSettings(services);
  for(const x of settings){
    const file=join(real,x.service.name+'.json');
    writeFileSync(file,JSON.stringify(x.value),{mode:0o600,flag:'wx'});
    log(x.service.name+' ('+x.service.label+'): set '+VARIABLE[x.service.kind]+' to the whole content of '+file+' · public key fingerprint '+x.fingerprint);
  }
  log('OWNER_SSO_SETTINGS_READY services='+settings.length+' (all pairs signed in to each other). Delete the folder after the values are in Railway.');
  return settings.map(x=>x.service.name);
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  main(process.argv[2],process.argv[3]).catch(e=>{console.error(String(e?.message||e));process.exit(1);});
}
