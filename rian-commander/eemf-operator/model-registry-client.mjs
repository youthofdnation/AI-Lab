/** Headless client for SALPION and other project consumers. Only control metadata travels here. */
export class CommanderModelClient {
  #endpoint; #token; #project; #id=0;
  constructor({endpoint,token,project,allowLoopbackTest=false}){
    const url=new URL(endpoint);
    const local=allowLoopbackTest&&url.protocol==='http:'&&url.hostname==='127.0.0.1';
    if((!local&&url.protocol!=='https:')||url.pathname!=='/v2/registry/mcp'||url.search||url.hash||url.username||url.password||
      !/^[A-Za-z0-9_-]{40,256}$/.test(token)||!/^[A-Za-z0-9_-]{1,64}$/.test(project))throw Error('INVALID_REGISTRY_CLIENT');
    this.#endpoint=url;this.#token=token;this.#project=project;
  }
  async #call(op,args){
    const id=++this.#id,response=await fetch(this.#endpoint,{method:'POST',redirect:'error',signal:AbortSignal.timeout(30000),
      headers:{authorization:'Bearer '+this.#token,'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id,method:'tools/call',params:{name:'rian_v2_registry_'+op,arguments:{...args,project:this.#project}}})});
    if(!response.ok)throw Error('REGISTRY_HTTP_'+response.status);
    const rpc=await response.json();
    if(rpc.id!==id||rpc.error||!rpc.result?.content?.[0])throw Error('INVALID_REGISTRY_RESPONSE');
    const payload=rpc.result.content[0].text;
    if(rpc.result.isError)throw Error(payload);
    return JSON.parse(payload);
  }
  devices(){return this.#call('devices',{});}
  models(filter={}){return this.#call('models',filter);}
  sync({model_id,version,source,target,request_key}){return this.#call('sync',{model_id,version,source,target,request_key});}
  status(request_id){return this.#call('status',{request_id});}
  cancel(request_id){return this.#call('cancel',{request_id});}
}
