/**
 * Comprehensive unit + synthetic E2E tests for P0 AI Web Conversation Integration
 * & 4-Mode Auto Cross-Review (reusing PR #33 + Web Live 0.2.x/0.3.0).
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {fixture} from './web-chat-fixture.mjs';
import {parseNaturalReviewCommand, buildRelayPrompt, contentSha256} from './cross-review-modes.mjs';
import {callRoomTool, roomToolDefinitions} from './agent-rooms-mcp.mjs';
import {canonical, fingerprint, buildWebRelayDraft} from './web-chat-extension/handoff.js';
import {pair, exchange} from './web-chat-extension/live-api.mjs';

test('Natural language command parser maps Korean directives to 4 modes and enforces self-relay guard', () => {
  assert.equal(parseNaturalReviewCommand('이 내용을 클로드와 제미나이에게 검토시켜.').mode, 'independent_3');
  assert.equal(parseNaturalReviewCommand('세 AI가 서로 반박하고 최종안을 만들어.').mode, 'synthesize');
  assert.equal(parseNaturalReviewCommand('세 AI가 서로 반박하게 해 줘.').mode, 'cross_review');
  const onlyClaude = parseNaturalReviewCommand('클로드 의견만 반영해서 다시 작성해.');
  assert.equal(onlyClaude.mode, 'apply_selected');
  assert.equal(onlyClaude.focusProvider, 'claude-code');
  assert.equal(parseNaturalReviewCommand('이 프로젝트의 이전 검토 결과를 불러와.').mode, 'recall_history');

  assert.throws(
    () => buildRelayPrompt({sourceProvider: 'claude-web', targetProvider: 'claude-web', draftText: 'test'}),
    /SELF_RELAY_FORBIDDEN/,
  );
  const relay = buildWebRelayDraft({mode: 'cross_review', sourceText: '| 항목 | 상태 |\n|---|---|\n| 점검 | 완료 |', sourceLabel: 'Claude 웹'});
  assert.match(relay, /상호 반박 요청/);
  assert.match(relay, /\| 점검 \| 완료 \|/);
});

test('Multi-title web chat binding, project isolation, 22K+ lossless sync, dedup, pause/resume & restart recovery', async t => {
  const f = await fixture(t);
  const base = f.base;
  const hdrs = {authorization: 'Bearer ' + f.own, 'content-type': 'application/json'};

  // Create two strictly separate projects: "laptop-check" (project-a) and "youngmin-ai" (project-b)
  const roomA = (await (await fetch(base + '/v2/rooms/api/rooms', {
    method: 'POST', headers: hdrs,
    body: JSON.stringify({project_id: 'project-a', name: '노트북 반출시스템 점검', goal: '3개 AI 웹 대화 통합 및 교차검토'}),
  })).json()).room;
  const roomB = (await (await fetch(base + '/v2/rooms/api/rooms', {
    method: 'POST', headers: hdrs,
    body: JSON.stringify({project_id: 'project-b', name: '영민 AI', goal: '독립 프로젝트 격리 검증'}),
  })).json()).room;

  const urls = {
    'chatgpt-web': {url: 'https://chatgpt.com/c/laptopcheck210000', title: '노트북 반출시스템 점검21'},
    'claude-web': {url: 'https://claude.ai/chat/laptopcheck030000', title: '노트북 반출시스템 점검3'},
    'gemini-web': {url: 'https://gemini.google.com/app/laptopcheck000000', title: '노트북 반출시스템 점검'},
  };

  // Bind all 3 real website conversations under different titles to project-a
  const paired = {};
  for (const [prov, meta] of Object.entries(urls)) {
    const bindRes = await fetch(base + '/v2/rooms/api/rooms/' + roomA.room_id + '/web-chats', {
      method: 'POST', headers: hdrs,
      body: JSON.stringify({project_id: 'project-a', provider: prov, action: 'bind', url: meta.url, title: meta.title, start_after: 0}),
    });
    assert.equal(bindRes.status, 200);
    const listed = await bindRes.json();
    const link = listed.links.find(l => l.provider === prov);
    assert.equal(link.title, meta.title);
    assert.ok(link.conversation_id);

    // Pair live panel stream for each website conversation
    const startRes = await fetch(base + '/v2/rooms/api/rooms/' + roomA.room_id + '/web-chats', {
      method: 'POST', headers: hdrs,
      body: JSON.stringify({project_id: 'project-a', provider: prov, link_id: link.link_id, action: 'live_start', mode: 'panel', scope: 'room', confirm: true, dedicated_room: true}),
    });
    const {code} = await startRes.json();
    const target = await fingerprint([canonical(meta.url)]);
    paired[prov] = await pair(code, 'panel', target, base);
  }

  // Project isolation: project-b MUST NOT be able to bind any conversation belonging to project-a!
  const crossBind = await fetch(base + '/v2/rooms/api/rooms/' + roomB.room_id + '/web-chats', {
    method: 'POST', headers: hdrs,
    body: JSON.stringify({project_id: 'project-b', provider: 'chatgpt-web', action: 'bind', url: urls['chatgpt-web'].url, start_after: 0}),
  });
  assert.equal(crossBind.status >= 400, true);

  // Publish long Markdown table + code message (>22,000 chars) with attachment metadata from ChatGPT web
  const longMarkdown = '# 노트북 반출시스템 점검표\n| 항목 | 결과 |\n|---|---|\n| BitLocker | 확인 |\n```js\nconsole.log("ok");\n```\n' + '가'.repeat(22000) + '-TAIL-MARKER';
  const evId = 'webturn-' + contentSha256(longMarkdown).slice(0, 32);
  const pub1 = await exchange(paired['chatgpt-web'], 'publish', {
    event_id: evId, body: longMarkdown, role: 'assistant', title: '노트북 반출시스템 점검21',
    attachments: [{name: 'laptop-policy.pdf', kind: 'attachment'}], auto: true,
  }, base);
  assert.equal(pub1.duplicate, false);
  assert.equal(pub1.content_sha256.length, 64);

  // Network retry with same event_id -> ZERO duplicates!
  const pub1Retry = await exchange(paired['chatgpt-web'], 'publish', {
    event_id: evId, body: longMarkdown, role: 'assistant', title: '노트북 반출시스템 점검21',
    attachments: [{name: 'laptop-policy.pdf', kind: 'attachment'}], auto: true,
  }, base);
  assert.equal(pub1Retry.duplicate, true);
  assert.equal(pub1Retry.seq, pub1.seq);

  // Claude & Gemini panels pull the exact full 22K+ message with zero truncation and publish reciprocal reviews!
  const claudeFeed = await exchange(paired['claude-web'], 'feed', {after: 0}, base);
  assert.equal(claudeFeed.events.length, 1);
  assert.ok(claudeFeed.events[0].body.includes('-TAIL-MARKER'), 'Long message must never be truncated');
  assert.ok(claudeFeed.events[0].body.includes('laptop-policy.pdf'), 'Attachment metadata must be preserved');
  assert.equal(claudeFeed.events[0].own, false);

  await exchange(paired['claude-web'], 'publish', {
    event_id: 'webturn-claude-rev-0001', body: 'Claude 독립 검토: 반출 승인 만료 로그 보강 필요', role: 'assistant', review_round: 1,
  }, base);
  await exchange(paired['gemini-web'], 'publish', {
    event_id: 'webturn-gemini-rev-0001', body: 'Gemini 상호 반박: 로그 보강에 동의하며 오프라인 예외 절차도 추가 필요', role: 'assistant', review_round: 2,
  }, base);

  // Max review rounds guard (>5 blocked!)
  await assert.rejects(
    () => exchange(paired['gemini-web'], 'publish', {event_id: 'webturn-loop-99', body: 'infinite loop', review_round: 6}, base),
    /MAX_REVIEW_ROUNDS_REACHED|LIVE_INVALID/,
  );

  // Auto-sync pause toggle from Hub UI blocks auto-collect while preserving manual recovery
  const pauseRes = await fetch(base + '/v2/rooms/api/hub/sync-toggle', {
    method: 'POST', headers: hdrs,
    body: JSON.stringify({project_id: 'project-a', auto_sync: false, paused: true}),
  });
  assert.equal(pauseRes.status, 200);
  await assert.rejects(
    () => exchange(paired['chatgpt-web'], 'publish', {event_id: 'webturn-paused-01', body: 'should pause', auto: true}, base),
    /LIVE_PAUSED/,
  );

  // Resume auto-sync & simulate full server/browser restart recovery!
  await fetch(base + '/v2/rooms/api/hub/sync-toggle', {
    method: 'POST', headers: hdrs,
    body: JSON.stringify({project_id: 'project-a', auto_sync: true, paused: false}),
  });
  await f.stop();
  await f.start();

  // After restart, existing paired panel sessions resume cleanly with durable cursor & titles!
  const syncState = await exchange(paired['chatgpt-web'], 'sync_state', {}, f.base);
  assert.equal(syncState.auto_sync, true);
  assert.equal(syncState.sync_paused, false);
  assert.equal(syncState.head, 3);
  const gptFeedAfterRestart = await exchange(paired['chatgpt-web'], 'feed', {after: pub1.seq}, f.base);
  assert.equal(gptFeedAfterRestart.events.length, 2);
  assert.ok(gptFeedAfterRestart.events.some(e => e.body.includes('Claude 독립 검토')));
  assert.ok(gptFeedAfterRestart.events.some(e => e.body.includes('Gemini 상호 반박')));

  // Hub snapshot clearly distinguishes web_live vs local_cli vs official_api and isolates project-b!
  const hubA = await (await fetch(f.base + '/v2/rooms/api/hub?project_id=project-a', {headers: hdrs})).json();
  assert.equal(hubA.execution_paths.web_live.services.filter(s => s.connected).length, 3);
  assert.equal(hubA.execution_paths.official_api.enabled, false);
  const hubB = await (await fetch(f.base + '/v2/rooms/api/hub?project_id=project-b', {headers: hdrs})).json();
  assert.equal(hubB.execution_paths.web_live.services.filter(s => s.connected).length, 0);
});

test('MCP rian_v2_collab_command runs 4-mode cross-review on EEM PC and keeps execution_path distinct', async t => {
  const f = await fixture(t);
  const providers = ['claude-code', 'antigravity', 'codex'];
  f.rooms.registerBridgeHeartbeat(f.actor, {
    workerId: 'bridge-DESKTOP-EEMFO3L', hostname: 'DESKTOP-EEMFO3L',
    providers: Object.fromEntries(providers.map(p => [p, {authOk: true, installed: true, executable_verified: true}])),
    workspaceHints: ['clean'],
  });

  const names = roomToolDefinitions().map(d => d.tool.name);
  assert.ok(names.includes('rian_v2_project_hub'));
  assert.ok(names.includes('rian_v2_collab_command'));

  // Natural-language synthesize command via MCP (simulating ChatGPT / mobile voice -> EEM PC!)
  const res = await callRoomTool({
    rooms: f.rooms, actor: f.actor, scopedProjectId: 'project-a', callerProvider: 'chatgpt-web',
    name: 'rian_v2_collab_command',
    args: {
      command: '세 AI가 서로 반박하고 최종안을 만들어.',
      draft_text: '노트북 반출시스템 점검 체크리스트 초안 v1',
      fleet_device_id: 'bridge-DESKTOP-EEMFO3L',
      workspace_path: 'clean',
      idempotency_key: randomUUID(),
    },
  });
  assert.equal(res.mode, 'synthesize');
  assert.equal(res.execution_path, 'local_cli');
  assert.equal(res.steps.length, 5);

  // Execute all 5 waves on EEM PC bridge
  for (let i = 0; i < 5; i++) {
    const c = f.rooms.claimNextPendingTask(f.actor, {workerId: 'bridge-DESKTOP-EEMFO3L', providers});
    assert.ok(c, `expected wave task ${i + 1}`);
    f.rooms.bridgeComplete(f.actor, c.room.room_id, c.task.task_id, {
      workerId: 'bridge-DESKTOP-EEMFO3L', ok: true,
      text: `Wave ${c.task.wave} (${c.participant.provider}) 완료 결과`,
    });
  }

  // Recall history from project-a succeeds; project-b gets 0 (strict isolation!)
  const recA = await callRoomTool({
    rooms: f.rooms, actor: f.actor, scopedProjectId: 'project-a', callerProvider: 'chatgpt-web',
    name: 'rian_v2_collab_command',
    args: {command: '이 프로젝트의 이전 검토 결과를 불러와.'},
  });
  assert.equal(recA.mode, 'recall_history');
  assert.equal(recA.count, 1);
  assert.match(recA.reviews[0].final_text, /Wave 3/);

  const recB = await callRoomTool({
    rooms: f.rooms, actor: f.actor, scopedProjectId: 'project-b', callerProvider: 'chatgpt-web',
    name: 'rian_v2_collab_command',
    args: {command: '이 프로젝트의 이전 검토 결과를 불러와.'},
  });
  assert.equal(recB.count, 0);

  // Paid API path remains blocked by default
  await assert.rejects(
    () => callRoomTool({
      rooms: f.rooms, actor: f.actor, scopedProjectId: 'project-a', callerProvider: 'chatgpt-web',
      name: 'rian_v2_collab_command',
      args: {command: '검토해줘', execution_path: 'official_api'},
    }),
    /PAID_API_DISABLED/,
  );
});

test('Hub to panel delivery is room-scoped, receiver-specific, idempotent and separate from API connectors',async t=>{
  const f=await fixture(t);
  const project_id='project-a';
  const room_id=f.room;
  const sessions=[],links=[];
  for(const [provider,url,scope] of [
    ['chatgpt-web','https://chatgpt.com/c/testing12345678','shared'],
    ['claude-web','https://claude.ai/chat/testing12345678','room'],
    ['gemini-web','https://gemini.google.com/app/testing12345678','shared']
  ]){
    const link=f.act('bind',{provider,url,start_after:0}).links.find(l=>l.provider===provider);
    const info={provider,link_id:link.link_id};
    links.push(info);
    const {code}=f.act('live_start',{...info,scope,confirm:true,dedicated_room:true,mode:'panel'});
    sessions.push(await pair(code,'panel',await fingerprint([url]),f.base));
  }
  const c=f.act('live_start',{...links[2],scope:'shared',confirm:true,mode:'connector'});
  const connector=await pair(c.code,'connector',sessions[2].target,f.base);
  const send=(s,action,params={})=>exchange(s,action,params,f.base);
  const post=async (extra={})=>{
    const res=await fetch(f.base+'/v2/rooms/api/hub/command',{method:'POST',
      headers:{authorization:'Bearer '+f.own,'content-type':'application/json'},
      body:JSON.stringify({project_id,room_id,command:'서로 반박해 주세요',mode:'cross_review',
        draft_text:'WEB-REQUEST',idempotency_key:'hub-key-001',execution_path:'web_live',...extra})});
    return res.json();
  };
  assert.equal((await post()).delivery_state,'panel_queued');
  assert.equal((await post()).deduplicated,true);
  assert.equal((await post({draft_text:'changed'})).error,'WEB_REPLY_CONFLICT');
  assert.equal((await post({focus_provider:'claude-code'})).error,'WEB_REPLY_CONFLICT');
  f.rooms.postMessage(f.actor,room_id,{kind:'assignment',body:'PRIVATE-IGNORE',fromId:'owner:ann'});
  for(const s of sessions){
    const feed=await send(s,'feed');
    assert.deepEqual(feed.events.map(e=>e.seq),[1]);
    assert.equal(feed.events[0].origin,'directive');
    assert.match(feed.events[0].body,/WEB-REQUEST/);
  }
  assert.equal((await post({mode:'single',focus_provider:'claude-code',idempotency_key:'hub-key-002'})).message_seq,3);
  for(const s of sessions){
    const feed=await send(s,'feed',{after:2});
    assert.equal(feed.events.length,Number(s.provider==='claude-web'));
  }
  const body='가'.repeat(36000)+'END';
  const saved=await send(sessions[0],'publish',{event_id:'long-test-id',role:'assistant',body,auto:true});
  assert.equal(saved.seq,4);
  assert.ok((await send(sessions[1],'feed',{after:3})).events[0].body.endsWith(body));
  await assert.rejects(send(sessions[0],'publish',{event_id:'huge-test-id',role:'assistant',body:'x'.repeat(64001),auto:true}),/INVALID/);
  assert.ok(!(await send(connector,'take')).item);
  const preview=f.act('preview',{...links[0],after:0,through:4});
  assert.deepEqual(preview.omitted,[3,4]);
  f.act('sync_toggle',{...links[1],paused:true});
  assert.equal((await post({idempotency_key:'hub-key-003'})).error,'WEB_PANEL_REQUIRED');
  f.act('sync_toggle',{...links[1],paused:false});
  await send(sessions[2],'disconnect');
  assert.equal((await post({idempotency_key:'hub-key-004'})).error,'WEB_PANEL_REQUIRED');
  assert.equal(f.list().head,4);
});
