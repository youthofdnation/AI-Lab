// CI check for compact-pack.mjs under the real runtime: starts the plain bundle and the packed loader as Bun servers
// with the same throwaway configuration, compares their public pages (random CSRF tickets masked), then imports both
// in test mode and compares their exports. It also signs in to the packed gateway with an owner assertion from a
// "V2 center" and has it issue one back (sign-in once), so Ed25519 in Bun's WebCrypto is checked on the real runtime.
// Usage: node compact-pack-check.mjs <plain.js> <packed.js>
import {spawn,execFileSync} from "node:child_process";
import {randomBytes,generateKeyPairSync} from "node:crypto";
import {loadOwnerSso,issueOwnerAssertion,verifyOwnerAssertion} from "./owner-sso.mjs";

const [plain,packed]=process.argv.slice(2);
if(!plain||!packed)throw Error("usage: node compact-pack-check.mjs <plain.js> <packed.js>");
const env={...process.env,RIAN_GATEWAY_PUBLIC_URL:"https://gw.example.test",RIAN_OAUTH_SIGNING_SECRET:randomBytes(40).toString("base64url"),
  RIAN_OWNER_PASSWORD:randomBytes(24).toString("base64url"),RIAN_EEMF_BACKEND_URL:"https://rian-commander-relay-production.up.railway.app/mcp/eemf-owner",
  RIAN_EEMF_GATEWAY_TOKEN:randomBytes(40).toString("base64url"),RIAN_EEMF_APPROVAL_SECRET:randomBytes(40).toString("base64url")};
delete env.RIAN_TEST_MODE;
const GW="https://gw.example.test",STAGE="https://stage.example.test";
const ed=()=>{const k=generateKeyPairSync("ed25519");return {pub:k.publicKey.export({type:"spki",format:"der"}).toString("base64url"),key:k.privateKey.export({type:"pkcs8",format:"der"}).toString("base64url")};};
const gwKeys=ed(),stageKeys=ed();
env.RIAN_OWNER_SSO_JSON=JSON.stringify({signingKey:gwKeys.key,audiences:[{origin:STAGE,accept:STAGE+"/v2/permissions/sso",label:"Mac"}],trust:[{iss:STAGE,publicKey:stageKeys.pub,sub:"A/oa"}]});
async function ssoCheck(base){
  const n=()=>Math.floor(Date.now()/1000);
  const stage=await loadOwnerSso({signingKey:stageKeys.key,audiences:[{origin:GW,accept:GW+"/operator/sso",label:"GW"}]},STAGE);
  const a=await issueOwnerAssertion({sso:stage,iss:STAGE,aud:GW,sub:"A/oa",sessionExpires:n()+3600,amr:"passkey",now:n()});
  const post=(path,body,headers={})=>fetch(base+path,{method:"POST",redirect:"manual",headers:{"content-type":"application/x-www-form-urlencoded",...headers},body:new URLSearchParams(body)});
  const r=await post("/operator/sso",{assertion:a},{origin:STAGE});
  if(r.status!==303)throw Error("bun gateway refused a valid owner assertion: "+r.status);
  if((await post("/operator/sso",{assertion:a},{origin:STAGE})).status!==401)throw Error("bun gateway accepted a replayed owner assertion");
  const cookie=r.headers.getSetCookie().find(c=>c.startsWith("__Host-rian_owner_portal=")).split(";")[0];
  const html=await (await fetch(base+"/operator",{headers:{cookie}})).text();
  const csrf=/name="csrf" value="([^"]+)"/.exec(html)?.[1];
  if(!csrf)throw Error("bun gateway did not open the owner center for the assertion session");
  const issued=await (await post("/operator/sso/issue",{csrf,audience:"0"},{cookie,origin:GW})).text();
  const assertion=/name="assertion" value="([^"]+)"/.exec(issued)?.[1];
  const trust=await loadOwnerSso({trust:[{iss:GW,publicKey:gwKeys.pub,sub:"eem-gateway-owner"}]},STAGE);
  await verifyOwnerAssertion({sso:trust,assertion,aud:STAGE,now:n(),origin:GW});
}
const norm=s=>s.replace(/value="[\w-]{20,}\.[\w-]{20,}"/g,'value="<TICKET>"');
const pages=["/health","/","/operator","/.well-known/oauth-authorization-server","/.well-known/oauth-protected-resource"];

async function serve(file,port){
  const p=spawn("bun",[file],{env:{...env,PORT:String(port)},stdio:["ignore","pipe","pipe"]});
  let err="";p.stderr.on("data",d=>err+=d);
  try{
    for(let i=0;i<100;i++){
      try{const r=await fetch("http://127.0.0.1:"+port+"/health");if(r.ok)break;}catch{}
      if(p.exitCode!==null)throw Error(file+" exited: "+err.slice(0,400));
      await new Promise(r=>setTimeout(r,100));
    }
    const out={};
    for(const path of pages){const r=await fetch("http://127.0.0.1:"+port+path);out[path]=r.status+" "+norm(await r.text());}
    await ssoCheck("http://127.0.0.1:"+port);
    return out;
  }finally{p.kill();}
}
const a=await serve(plain,39181),b=await serve(packed,39182);
const differ=pages.filter(p=>a[p]!==b[p]);
if(differ.length)throw Error("packed gateway serves different pages: "+differ.join(", "));
if(!a["/health"].startsWith("200 ")||!a["/operator"].includes("소유자 로그인"))throw Error("plain gateway did not serve the expected pages");
const keys=f=>execFileSync("bun",["-e","const m=await import("+JSON.stringify(f)+");console.log(Object.keys(m).sort().join(','),m.eemfFailureGuidance('EXECUTABLE_NOT_FOUND'))"],
  {env:{...env,RIAN_TEST_MODE:"1"},encoding:"utf8"}).trim();
const [ka,kb]=[keys(plain),keys(packed)];
if(ka!==kb)throw Error("exports differ:\n"+ka+"\n"+kb);
console.log("::notice::RIAN_PACKED_GATEWAY_SAME_AS_PLAIN pages="+pages.length+" exports="+ka.split(",").length+" owner_sso=both_directions");
