// One-time, in-volume restore point for the existing synthetic lab only.
// The image remains compatible with the previous service (additive schema).
import {DatabaseSync, backup} from 'node:sqlite';
import {chmodSync, existsSync, lstatSync, mkdtempSync, renameSync, rmSync, statfsSync} from 'node:fs';
import {join} from 'node:path';

const hasTable=(db,name)=>!!db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?").get(name);
const migrated=(db,table)=>table==='mobile_worker' ?
  db.prepare('PRAGMA table_info(agent_rooms)').all().some(c=>c.name==='mobile_worker') : hasTable(db,table);
function verify(path,table) {
  const info=lstatSync(path);
  if(!info.isFile() || (info.mode&0o077)!==0)throw Error('WEB_CHAT_SNAPSHOT_PERMISSIONS');
  const copy=new DatabaseSync(path,{readOnly:true});
  try {
    if(copy.prepare('PRAGMA integrity_check').get().integrity_check!=='ok' ||
       !hasTable(copy,'agent_room_messages') || migrated(copy,table))
      throw Error('WEB_CHAT_SNAPSHOT_INVALID');
    return copy.prepare('SELECT COUNT(*) AS n FROM agent_room_messages').get().n;
  } finally {copy.close();}
}

export async function beforeWebChatMigration(filename,live=false) {
  const table=live==='mobile'?'mobile_worker':live?'agent_web_live':'agent_web_links';
  // Do not initialize a blank database if an existing lab volume is missing.
  if(!lstatSync(filename).isFile())throw Error('WEB_CHAT_LAB_DB_REQUIRED');
  const source=new DatabaseSync(filename,{readOnly:true});
  const target=filename+(live==='mobile'?'.before-mobile-v3':live?'.before-web-live-v2':'.before-web-chat-v1');
  try {
    if(migrated(source,table))return 'already-migrated';
    if(!hasTable(source,'agent_room_messages'))throw Error('WEB_CHAT_LAB_ROOMS_REQUIRED');
    if(existsSync(target)){
      verify(target,table);
      return 'retained';
    }
    const {bavail,bsize}=statfsSync(filename);
    const pages=source.prepare('PRAGMA page_count').get().page_count;
    const size=source.prepare('PRAGMA page_size').get().page_size;
    if(bavail*bsize < pages*size + 16*1024*1024)throw Error('WEB_CHAT_SNAPSHOT_SPACE');
    const temp=mkdtempSync(target+'.tmp-');
    try {
      const dest=join(temp,'copy');
      await backup(source,dest);
      chmodSync(dest,0o600);
      if(verify(dest,table)!==source.prepare('SELECT COUNT(*) AS n FROM agent_room_messages').get().n)
        throw Error('WEB_CHAT_SNAPSHOT_COUNT');
      renameSync(dest,target);
    } finally {rmSync(temp,{recursive:true,force:true});}
    return 'created';
  } finally {source.close();}
}
