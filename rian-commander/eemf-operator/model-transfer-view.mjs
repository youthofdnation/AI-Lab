/** Common metadata adapter for existing model registries (SALPION AI Center,
 * RIAN projects). This is not another model store, installer or job runner. */
import {DirectTransferControl} from './direct-transfer-control.mjs';

const SHA=/^[a-f0-9]{64}$/;
const text=(v,max)=>typeof v==='string'&&v.length>0&&v.length<=max&&!/[\x00-\x1f\x7f]/.test(v);

export function readModelTransfer({control,actor,requestId,clientRef,model}) {
  if(!(control instanceof DirectTransferControl))throw Error('DIRECT_CONTROL_REQUIRED');
  // Authenticate tenant, owner and the originating client before returning any
  // device, route or model location. Do not trust a browser-supplied ack object.
  const transfer=control.status({actor,id:requestId,clientRef});
  if(!model||!text(model.name,200)||!text(model.version,100)||
     !SHA.test(model.sha256)||!Number.isSafeInteger(model.size_bytes)||model.size_bytes<1)
    throw Error('INVALID_MODEL_METADATA');
  const matches=transfer.sha256===model.sha256&&transfer.size_bytes===model.size_bytes;
  const received=matches&&transfer.state==='DELIVERED';
  return {
    schema:'rian.model-transfer.v1',
    model:{name:model.name,version:model.version,sha256:model.sha256,size_bytes:model.size_bytes},
    transfer:{request_id:transfer.request_id,state:transfer.state,transport:transfer.transport,
      source_device:transfer.source_device,target_device:transfer.target_device,
      source_root_id:transfer.source_root_id,target_root_id:transfer.target_root_id,
      progress_bytes:transfer.progress_bytes,expires_at:transfer.expires_at,error:transfer.error},
    manifest_matches_registry:matches,
    destination:{device:transfer.target_device,root_id:transfer.target_root_id,
      state:received?'RECEIVED_HASH_VERIFIED':matches?'TRANSFER_NOT_COMPLETE':'MANIFEST_MISMATCH',
      // Receipt is historical, not a live filesystem inventory or install claim.
      current_presence:'NOT_RECHECKED'},
    installation:{state:'NOT_AUTHORIZED_BY_TRANSFER',requires_separate_approval:true},
    execution:{state:'NOT_AUTHORIZED_BY_TRANSFER',requires_separate_approval:true}
  };
}
