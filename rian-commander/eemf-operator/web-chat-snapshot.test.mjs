import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {beforeWebChatMigration} from './web-chat-snapshot.mjs';

function example(t){
  const dir=mkdtempSync(join(tmpdir(),'web-chat-snapshot-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const db=join(dir,'lab.db');
  return {db,copy:db+'.before-web-chat-v1'};
}

test('Recover an existing WAL transcript, keep restore point across retries and skip after migration',async t=>{
  const {db,copy}=example(t);
  const live=new DatabaseSync(db);
  t.after(()=>live.close());
  live.exec("PRAGMA journal_mode=WAL; CREATE TABLE agent_room_messages(seq INTEGER, body TEXT); INSERT INTO agent_room_messages VALUES(1,'한글 🙂');");
  assert.equal(await beforeWebChatMigration(db),'created');
  assert.equal(statSync(copy).mode&0o777,0o600);
  const original=readFileSync(copy);
  live.exec("INSERT INTO agent_room_messages VALUES(2,'새 기록')");
  assert.equal(await beforeWebChatMigration(db),'retained');
  live.exec('CREATE TABLE agent_web_links(id TEXT)');
  assert.equal(await beforeWebChatMigration(db),'already-migrated');
  assert.deepEqual(readFileSync(copy),original);
  const restored=new DatabaseSync(copy,{readOnly:true});
  try {
    assert.equal(restored.prepare('SELECT body FROM agent_room_messages').get().body,'한글 🙂');
    assert.equal(restored.prepare('SELECT COUNT(*) n FROM agent_room_messages').get().n,1);
  } finally {restored.close();}
});

test('Refuse a missing lab DB, wrong schema and corrupted restore point before migration',async t=>{
  const {db,copy}=example(t);
  await assert.rejects(beforeWebChatMigration(db),/ENOENT/);
  const live=new DatabaseSync(db);
  t.after(()=>live.close());
  await assert.rejects(beforeWebChatMigration(db),/ROOMS_REQUIRED/);
  live.exec('CREATE TABLE agent_room_messages(seq INTEGER)');
  writeFileSync(copy,'broken',{mode:0o600});
  await assert.rejects(beforeWebChatMigration(db));
  assert.equal(readFileSync(copy,'utf8'),'broken');
  assert.equal(live.prepare("SELECT 1 FROM sqlite_schema WHERE name='agent_web_links'").get(),undefined);
});

test('Existing link schema gets an independent v2 restore point before creating live grants',async t=>{
  const {db}=example(t);
  const live=new DatabaseSync(db);
  t.after(()=>live.close());
  live.exec('CREATE TABLE agent_room_messages(seq INTEGER); CREATE TABLE agent_web_links(id TEXT)');
  assert.equal(await beforeWebChatMigration(db),'already-migrated');
  assert.equal(await beforeWebChatMigration(db,true),'created');
  assert.equal(await beforeWebChatMigration(db,true),'retained');
  assert.equal(statSync(db+'.before-web-live-v2').mode&0o777,0o600);
  live.exec('CREATE TABLE agent_web_live(id TEXT)');
  assert.equal(await beforeWebChatMigration(db,true),'already-migrated');
});

test('Snapshot before phone column is private, repeatable and skipped once migrated',async t=>{
  const {db}=example(t);
  const live=new DatabaseSync(db);
  t.after(()=>live.close());
  live.exec('CREATE TABLE agent_room_messages(seq INTEGER); CREATE TABLE agent_rooms(id TEXT)');
  assert.equal(await beforeWebChatMigration(db,'mobile'),'created');
  assert.equal(await beforeWebChatMigration(db,'mobile'),'retained');
  assert.equal(statSync(db+'.before-mobile-v3').mode&0o777,0o600);
  live.exec('ALTER TABLE agent_rooms ADD COLUMN mobile_worker TEXT');
  assert.equal(await beforeWebChatMigration(db,'mobile'),'already-migrated');
});
