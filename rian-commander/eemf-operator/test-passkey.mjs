import {createHash,randomBytes,generateKeyPairSync,sign} from 'node:crypto';
import {encodeCBOR} from '@levischuck/tiny-cbor';

const origin='https://center.example.test';
const b64=x=>Buffer.from(x).toString('base64url');
export function syntheticPasskey(){
  const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const jwk=publicKey.export({format:'jwk'}),id=randomBytes(32),rpHash=createHash('sha256').update('center.example.test').digest();
  const cose=Buffer.from(encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]])));
  const clientData=(type,challenge,clientOrigin=origin)=>Buffer.from(JSON.stringify({type,challenge,origin:clientOrigin,crossOrigin:false}));
  return {
    id:b64(id),
    registration(challenge){
      const length=Buffer.alloc(2);length.writeUInt16BE(id.length);
      const authData=Buffer.concat([rpHash,Buffer.from([0x45]),Buffer.alloc(4),Buffer.alloc(16),length,id,cose]);
      const attestation=encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',new Uint8Array(authData)]]));
      return {id:b64(id),rawId:b64(id),type:'public-key',authenticatorAttachment:'platform',
        response:{clientDataJSON:b64(clientData('webauthn.create',challenge)),attestationObject:b64(attestation),transports:['internal']},
        clientExtensionResults:{}};
    },
    assertion(challenge,counter=1,{uv=true,clientOrigin=origin}={}){
      const count=Buffer.alloc(4);count.writeUInt32BE(counter);
      const authData=Buffer.concat([rpHash,Buffer.from([uv?0x05:0x01]),count]);
      const client=clientData('webauthn.get',challenge,clientOrigin);
      const signature=sign('sha256',Buffer.concat([authData,createHash('sha256').update(client).digest()]),privateKey);
      return {id:b64(id),rawId:b64(id),type:'public-key',response:{authenticatorData:b64(authData),
        clientDataJSON:b64(client),signature:b64(signature),userHandle:null},clientExtensionResults:{}};
    }
  };
}
