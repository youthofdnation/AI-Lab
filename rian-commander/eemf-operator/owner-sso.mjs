/**
 * Owner sign-in once across RIAN services (unified approval, step 2).
 *
 * A service where the owner is logged in issues a short-lived owner assertion for one other configured RIAN
 * service (its audience). The assertion is signed with that issuer's own Ed25519 key; the other service holds
 * only the issuer's public key. Nothing secret is copied between services: no password, passkey, Google
 * credential or session token leaves the service that has it.
 *
 *   v1 assertion  = base64url(JSON payload) "." base64url(Ed25519 signature over "rian-owner-sso-v1." + payload)
 *   payload       = {v:1, iss, aud, sub, iat, exp (iat + 60 s), sx (issuer session end), jti, amr}
 *
 * The receiving service checks issuer, key, owner (sub), audience (its own origin), time, and that the id was
 * never used before; it then opens its own session that ends with the issuer's session (at most 8 hours).
 * That session approves ordinary work with a click but is not a fresh login: widening anything (Auto mode,
 * a standing grant, a passkey) still needs the owner's own password or passkey on the receiving service.
 * The gateway (gateway.ts) carries the same format inline, because it is deployed as one file.
 */
import {randomBytes,webcrypto} from 'node:crypto';

const subtle=webcrypto.subtle;
const PREFIX='rian-owner-sso-v1.';
const B64=/^[A-Za-z0-9_-]+$/;
const ORIGIN=/^(https:\/\/[a-z0-9.-]+(:\d{1,5})?|http:\/\/(localhost|127\.0\.0\.1)(:\d{1,5})?)$/;
export const SSO_TTL_SECONDS=60;
export const SSO_MAX_SESSION_SECONDS=8*3600;
const bytes=v=>Buffer.from(v,'base64url');

/**
 * raw: {signingKey?: base64url PKCS#8 Ed25519 private key,
 *       audiences?: [{origin, accept (full URL on that origin), label}],
 *       trust?: [{iss (origin), publicKey: base64url SPKI Ed25519 public key, sub}]}
 */
export async function loadOwnerSso(raw,publicOrigin){
  if(raw===null||raw===undefined)return null;
  if(typeof raw!=='object'||Array.isArray(raw)||Object.keys(raw).some(k=>!['signingKey','audiences','trust'].includes(k)))throw Error('INVALID_OWNER_SSO');
  const audiences=raw.audiences??[],trustList=raw.trust??[];
  if(!Array.isArray(audiences)||!Array.isArray(trustList)||audiences.length>8||trustList.length>8)throw Error('INVALID_OWNER_SSO');
  if(audiences.length&&typeof raw.signingKey!=='string')throw Error('INVALID_OWNER_SSO');
  for(const a of audiences){
    if(!a||typeof a!=='object'||Object.keys(a).some(k=>!['origin','accept','label'].includes(k))||!ORIGIN.test(a.origin)||a.origin===publicOrigin||
      typeof a.accept!=='string'||new URL(a.accept).origin!==a.origin||typeof a.label!=='string'||!a.label||a.label.length>40)throw Error('INVALID_OWNER_SSO');
  }
  const trust=new Map();
  for(const x of trustList){
    if(!x||typeof x!=='object'||Object.keys(x).some(k=>!['iss','publicKey','sub'].includes(k))||!ORIGIN.test(x.iss)||x.iss===publicOrigin||
      typeof x.sub!=='string'||!x.sub||x.sub.length>200||typeof x.publicKey!=='string'||!B64.test(x.publicKey)||trust.has(x.iss))throw Error('INVALID_OWNER_SSO');
    trust.set(x.iss,{sub:x.sub,key:await subtle.importKey('spki',bytes(x.publicKey),{name:'Ed25519'},false,['verify'])});
  }
  const key=typeof raw.signingKey==='string'?await subtle.importKey('pkcs8',bytes(raw.signingKey),{name:'Ed25519'},false,['sign']):null;
  return {key,audiences:audiences.map(a=>({origin:a.origin,accept:a.accept,label:a.label})),trust};
}

export async function issueOwnerAssertion({sso,iss,aud,sub,sessionExpires,amr,now}){
  if(!sso?.key)throw Error('OWNER_SSO_NOT_CONFIGURED');
  const payload={v:1,iss,aud,sub,iat:now,exp:now+SSO_TTL_SECONDS,sx:sessionExpires,jti:randomBytes(18).toString('base64url'),amr};
  const p=Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature=Buffer.from(await subtle.sign({name:'Ed25519'},sso.key,new TextEncoder().encode(PREFIX+p))).toString('base64url');
  return p+'.'+signature;
}

/** Returns {iss, jti, exp, sessionExpires, amr}; throws OWNER_SSO_REJECTED for anything else. */
export async function verifyOwnerAssertion({sso,assertion,aud,now,origin=null}){
  const no=()=>{throw Error('OWNER_SSO_REJECTED');};
  if(!sso?.trust?.size||typeof assertion!=='string'||assertion.length>1500)no();
  const parts=assertion.split('.');
  if(parts.length!==2||!B64.test(parts[0])||!B64.test(parts[1]))no();
  let x;try{x=JSON.parse(bytes(parts[0]).toString('utf8'));}catch{no();}
  const t=x&&typeof x==='object'?sso.trust.get(x.iss):null;
  if(!t||x.v!==1||x.aud!==aud||x.sub!==t.sub||(origin!==null&&origin!=='null'&&origin!==x.iss)||
    ![x.iat,x.exp,x.sx].every(Number.isSafeInteger)||x.iat>now+30||x.exp<=now||x.exp-x.iat>2*SSO_TTL_SECONDS||x.sx<=now+60||
    typeof x.jti!=='string'||!/^[A-Za-z0-9_-]{22,64}$/.test(x.jti)||typeof x.amr!=='string'||!/^[a-z]{2,16}$/.test(x.amr))no();
  let ok=false;
  try{ok=await subtle.verify({name:'Ed25519'},t.key,bytes(parts[1]),new TextEncoder().encode(PREFIX+parts[0]));}catch{ok=false;}
  if(!ok)no();
  return {iss:x.iss,jti:x.jti,exp:x.exp,sessionExpires:Math.min(x.sx,now+SSO_MAX_SESSION_SECONDS),amr:x.amr};
}

/** The page that carries an assertion to the other service: one button, a form POST, nothing in the URL. */
export function handoffPage({accept,label,assertion}){
  const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  return new Response('<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RIAN Commander 로그인 이동</title>'+
    '<style>body{margin:0;background:#0b1423;color:#edf3ff;font:16px system-ui}main{max-width:560px;margin:8vh auto;padding:24px;background:#172840;border:1px solid #344b67;border-radius:12px}p{color:#c4d0e3;line-height:1.6}button{font:inherit;padding:12px;border-radius:8px;border:0;background:#367afa;color:#fff;width:100%}</style>'+
    '<main><h1>'+esc(label)+'(으)로 이동</h1><p>이 관리센터의 로그인으로 '+esc(label)+'에 다시 인증 없이 들어갑니다. 1분 안에 한 번만 쓸 수 있고, 들어간 뒤의 권한 확대(Auto 모드, 반복 승인)는 그 서비스에서 다시 인증해야 합니다.</p>'+
    '<form method="POST" action="'+esc(accept)+'"><input type="hidden" name="assertion" value="'+esc(assertion)+'"><button type="submit">'+esc(label)+' 열기</button></form></main></html>',
    {headers:{'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff',
      // strict-origin: the other service sees this origin in the Origin header of the form POST.
      'referrer-policy':'strict-origin','content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; form-action "+new URL(accept).origin+"; base-uri 'none'; frame-ancestors 'none'"}});
}
