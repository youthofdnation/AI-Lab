import {origin} from './handoff.js';

export async function request(token,query,base=origin){
  const res=await fetch(base+'/v2/rooms/api/web-live',{
    method:'POST',redirect:'error',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',
    signal:AbortSignal.timeout(12000),
    headers:{'content-type':'application/json',authorization:'Bearer '+token},
    body:JSON.stringify(query)
  });
  const obj=await res.json();
  if(!res.ok)throw Object.assign(Error(obj.error||'LIVE_NETWORK'),{status:res.status});
  return obj;
}
export async function pair(code,mode,target,base){
  if(!/^rp1_[A-Za-z0-9_-]{43}$/.test(code))throw Error('LIVE_UNAUTHORIZED');
  const result=await request(code,{action:'pair',mode,target},base);
  return {...result,target};
}
export function exchange(session,action,payload={},base){
  const {provider,mode,stream,room_id,project_id,target,token}=session;
  return request(token,{...payload,action,provider,mode,stream,room_id,project_id,target},base);
}
