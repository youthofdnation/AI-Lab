/**
 * RIAN Commander — Agent Rooms HTTP API, SSE real-time stream, and Messenger-First Web UI.
 *
 * Reuses existing OwnerCenterStore cookie sessions (__Host-rian_owner) and
 * TenantDirectory owner bearer tokens. Never implements a separate auth system.
 */
import {createHash} from 'node:crypto';
import {callRoomTool} from './agent-rooms-mcp.mjs';
import {buildProjectHubSnapshot, runCollabMode} from './cross-review-modes.mjs';
import {readFileSync} from 'node:fs';
import {OwnerCenterStore} from './owner-center-store.mjs';
import {chromeControl} from './chrome-control.mjs';
import {ownerAssertions} from './owner-center.mjs';
import {probeAllAdapters} from './agent-room-adapters.mjs';
import {MAX_MESSAGE_CHARS, UI_CATEGORIES} from './agent-rooms.mjs';

const CLIENT_JS = Buffer.concat([
  readFileSync(new URL('./owner-device.js', import.meta.url)),
  readFileSync(new URL('./agent-rooms-view.js', import.meta.url)),
  Buffer.from('\n'),
  readFileSync(new URL('./web-chat-panel.js', import.meta.url)),
  Buffer.from('\n'),
  readFileSync(new URL('./agent-rooms-client.js', import.meta.url)),
]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
};
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {status, headers: {...JSON_HEADERS, ...headers}});
const fail = (code, status = 400) => json({error: code}, status);

function cookie(request, name) {
  const header = request.headers.get('cookie') || '';
  if (header.length > 4096) return null;
  return header.split(';').map(x => x.trim()).find(x => x.startsWith(name + '='))?.slice(name.length + 1) || null;
}

async function readJson(request) {
  const ct = request.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (ct && ct !== 'application/json') throw Error('INVALID_BODY');
  const raw = await request.text();
  if (!raw.trim()) return {};
  if (raw.length > 1_000_000) throw Error('BODY_TOO_LARGE');
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw Error('INVALID_BODY');
  return parsed;
}

function uiHtml() {
  return new Response(`<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RIAN Commander — Agent Rooms | AI 협업 및 원격 실행</title>
<style>
:root{color-scheme:light;--ink:#16202c;--muted:#5b6978;--line:#e2e8ee;--surface:#fff;--bg:#f4f7f9;--accent:#1d6454;--accent-soft:#e7f2ef;--danger:#b02839;--danger-soft:#fdecef;--warn:#8c5812;--warn-soft:#fff3dc;--info:#215b9c;--info-soft:#e8f0fc;--radius:14px;font:15px/1.6 "Pretendard","Noto Sans KR","Malgun Gothic",system-ui,sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink)}
button,input,select,textarea{font:inherit}
button,a,summary,input,select,textarea{touch-action:manipulation}
button:focus-visible,a:focus-visible,summary:focus-visible,input:focus-visible,textarea:focus-visible,select:focus-visible{outline:3px solid #3fa38d;outline-offset:2px}
a{color:var(--accent);text-decoration:none}
button{border:1px solid transparent;border-radius:10px;padding:8px 13px;background:var(--accent);color:#fff;cursor:pointer;font-weight:600;transition:filter .12s}
button:hover{filter:brightness(.95)}
button:disabled{opacity:.5;cursor:not-allowed}
button.secondary{background:#fff;color:var(--ink);border-color:#d3dde6}
button.danger{background:#fff;color:var(--danger);border-color:#ebb4bc}
button.warn{background:#fff;color:var(--warn);border-color:#e8d0a3}
button.ghost{background:transparent;color:var(--muted);padding:6px 10px}
button.ghost:hover{background:#edf2f5;color:var(--ink)}
input,select,textarea{width:100%;border:1px solid #cfd9e2;border-radius:10px;background:#fff;color:var(--ink);padding:9px 11px}
textarea{resize:vertical;min-height:74px}
label{display:block;font-size:13px;font-weight:600;color:var(--muted);margin:10px 0 4px}
label input,label select,label textarea{display:block;margin-top:4px;font-weight:400;color:var(--ink)}
h1,h2,h3,p{margin:0}
small,.muted{font-size:12px;color:var(--muted)}
.row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.row-between{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.stack{display:grid;gap:12px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap}

/* Top header & 6-menu main navigation */
.app-header{position:sticky;top:0;z-index:30;min-height:62px;padding:8px 20px;display:flex;align-items:center;justify-content:space-between;gap:14px;background:#fff;border-bottom:1px solid var(--line);flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px}
.mark{display:grid;place-items:center;width:34px;height:34px;background:#173f35;color:#fff;font-size:17px;font-weight:800;border-radius:10px}
.brand h1{font-size:16px;letter-spacing:-.3px}
.main-nav{display:flex;align-items:center;gap:4px;flex-wrap:wrap}
.nav-tab{background:transparent;color:var(--muted);border:1px solid transparent;border-radius:10px;padding:7px 12px;font-size:13px;font-weight:650}
.nav-tab:hover{background:#eff3f6;color:var(--ink)}
.nav-tab[aria-current="page"]{background:var(--accent-soft);color:var(--accent);border-color:#c4ded6}
.header-meta{display:flex;align-items:center;gap:10px;font-size:13px}
.status-pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;background:#f0f4f7;font-size:12px;font-weight:600;color:var(--ink)}

/* Main shell */
.shell{max-width:1840px;margin:0 auto;padding:16px 20px 28px}
.notice{min-height:0;padding:10px 14px;border-radius:10px;background:var(--accent-soft);color:#185244;font-size:13px;font-weight:600;margin-bottom:12px;border:1px solid #c3dfd6}
.notice:empty{display:none}
.notice.error{background:var(--danger-soft);color:var(--danger);border-color:#f0bcc3}
.view{display:none}
.view.active{display:block}

/* Badges & dots */
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#9ba8b4;flex:none}
.dot.ready{background:#238b6d}
.dot.error{background:var(--danger)}
.badge{display:inline-flex;align-items:center;gap:4px;border-radius:999px;padding:2px 9px;background:#edf1f5;color:#475666;font-size:11px;font-weight:700;white-space:nowrap}
.badge.ok{background:#e5f4ed;color:#14644b}
.badge.running{background:var(--info-soft);color:var(--info)}
.badge.auth{background:var(--danger-soft);color:var(--danger)}
.badge.quota{background:var(--warn-soft);color:var(--warn)}
.badge.coord{background:#ece9ff;color:#4a35a6}

/* Collaboration Room Messenger Layout */
.rooms-shell{display:grid;grid-template-columns:260px minmax(0,1fr);gap:16px;align-items:start}
.sidebar{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:14px}
.side-title{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.side-title h2{font-size:15px}
.create-box{margin-bottom:12px}
.create-box summary{list-style:none;cursor:pointer;text-align:center;color:#fff;background:var(--accent);border-radius:10px;font-weight:650;padding:9px;font-size:13px}
.create-box[open] summary{background:var(--accent-soft);color:var(--accent)}
.create-box form{padding:10px 2px 4px}
.create-box form button{width:100%;margin-top:8px}
.rooms-list{display:grid;gap:6px}
.room-link{width:100%;text-align:left;background:transparent;color:var(--ink);font-weight:500;padding:10px 11px;border:1px solid transparent;border-radius:10px;overflow-wrap:anywhere}
.room-link:hover{background:#f2f6f8}
.room-link[aria-current="true"]{background:var(--accent-soft);border-color:#c1dcd4;color:#154a3d}
.room-link strong{font-size:14px;display:block;margin-bottom:3px}

.room-main{display:grid;grid-template-columns:minmax(0,1fr) 292px;gap:16px;align-items:start}
.chat-card{background:#fff;border:1px solid var(--line);border-radius:var(--radius);display:flex;flex-direction:column;min-height:600px;min-width:0;overflow:hidden}
.chat-top{padding:14px 18px;border-bottom:1px solid var(--line);display:grid;gap:10px;background:#fcfdfd}
.chat-top h2{font-size:19px;letter-spacing:-.4px;overflow-wrap:anywhere}
.roster-strip{display:flex;gap:8px;flex-wrap:wrap}
.roster-chip{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;border:1px solid var(--line);background:#fff;font-size:12px;font-weight:600}
.roster-chip.coord{border-color:#c9c1f5;background:#f7f5ff}
.timeline{flex:1;min-height:300px;max-height:58vh;overflow:auto;padding:18px 20px;display:flex;flex-direction:column;gap:18px;background:#f9fbfc}
.message{display:flex;gap:10px;align-items:flex-start;min-width:0}
.message.own{flex-direction:row-reverse}
.avatar{width:34px;height:34px;flex:none;display:grid;place-items:center;background:#e7edf2;color:#344a59;border-radius:11px;font-size:11px;font-weight:800}
.avatar.gpt{background:#e4f4ec;color:#146247}
.avatar.claude{background:#fff0e2;color:#985218}
.avatar.gemini{background:#e7effe;color:#2459a8}
.avatar.local{background:#efe8fb;color:#5c339c}
.avatar.other{background:#eef1f5;color:#4f5e70}
.message.own .avatar{background:#1d6454;color:#fff}
.message-main{min-width:0;max-width:86%}
.message-meta{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px}
.message.own .message-meta{justify-content:flex-end}
.message-body{font-size:14.5px;line-height:1.72;background:#fff;border:1px solid var(--line);border-radius:4px 14px 14px 14px;padding:11px 14px;overflow-wrap:anywhere}
.message.own .message-body{background:#e7f3ee;border-color:#c6e2d8;border-radius:14px 4px 14px 14px}
.message.system .message-body{background:var(--danger-soft);border-color:#f0c2c9;color:var(--danger)}
.message-body p{margin:0 0 .55em}
.message-body p:last-child{margin-bottom:0}
.message-body h4{font-size:14.5px;margin:10px 0 4px;color:#1d352e}
.message-body ul,.message-body ol{padding-left:20px;margin:4px 0 8px}
.message-body code{background:#eef2f5;border-radius:4px;padding:1px 5px;font-size:12.5px}
.message-body pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:11px;background:#f4f7f9;border:1px solid var(--line);border-radius:8px;font-size:12.5px;max-height:320px;overflow:auto}
.message-body pre code{background:transparent;padding:0}
.table-scroll{overflow:auto;margin:8px 0;border:1px solid var(--line);border-radius:8px}
.message-body table{border-collapse:collapse;width:100%;font-size:13px}
.message-body th,.message-body td{padding:7px 9px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line);min-width:72px}
.message-body th{background:#f3f6f8;font-weight:700}
.long-report{border:1px solid #dbe4ec;border-radius:10px;padding:9px 11px;background:#fafcfd}
.long-report>summary{cursor:pointer;list-style:none;display:grid;gap:4px}
.long-report>summary strong{font-size:12px;color:var(--accent)}
.long-report>summary span{font-size:13px;color:var(--muted)}
.long-report[open]>summary{padding-bottom:8px;border-bottom:1px solid var(--line);margin-bottom:10px}
.long-report[open]>summary span{display:none}
.artifact-inline{margin-top:8px;padding:8px 10px;border:1px dashed #c8d7e2;border-radius:8px;background:#f8fbfd;font-size:12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}

/* Composer */
.composer{padding:12px 16px;border-top:1px solid var(--line);background:#fff;display:grid;gap:8px}
.mention-bar{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.mention-chip{background:#f1f5f8;color:#274254;border:1px solid #d7e2eb;border-radius:999px;padding:3px 9px;font-size:12px;font-weight:600}
.mention-chip:hover{background:#e4eef4}
.composer-controls{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.composer-controls select{width:auto;min-width:170px;max-width:100%;font-size:13px;padding:7px 10px}
.composer textarea{min-height:76px;line-height:1.55}
.composer button[type="submit"]{min-height:42px;min-width:96px}

/* Side panels */
.panel{border:1px solid var(--line);background:#fff;border-radius:var(--radius);margin-bottom:10px;min-width:0}
.panel>summary{list-style:none;cursor:pointer;display:flex;justify-content:space-between;align-items:center;font-size:13px;font-weight:700;padding:12px 14px}
.panel>summary::after{content:'+';font-size:16px;color:var(--muted)}
.panel[open]>summary::after{content:'−'}
.panel-body{padding:0 13px 13px}
.list-item{border-bottom:1px solid var(--line);padding:10px 0;overflow-wrap:anywhere}
.list-item:last-child{border-bottom:none}
.list-item strong{font-size:13.5px;display:block;margin:3px 0}
.list-item button{font-size:12px;padding:6px 9px}
.progress{height:6px;background:#e9eef2;border-radius:999px;overflow:hidden;margin:6px 0}
.progress>div{height:100%;background:#2d7cb8}
.progress.done>div{background:#238b6d}
.progress.failed>div{background:var(--danger)}
.task-error{color:var(--danger);font-size:12px;font-weight:600;margin:4px 0}
.task-success{color:#1b6d54;font-size:12px;font-weight:600}
.task-neutral{color:var(--muted);font-size:12px}

/* Cards & Grids for Execution, Providers/Invite, Devices, Memory, Settings */
.card{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:16px}
.card-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px}
.filter-bar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.filter-bar input{max-width:280px}
.cat-tab{background:#fff;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:6px 12px;font-size:12.5px;font-weight:650}
.cat-tab[aria-pressed="true"]{background:var(--accent);color:#fff;border-color:var(--accent)}
.provider-card{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:14px;display:grid;gap:8px;align-content:start;min-width:0}
.provider-card strong{display:block;line-height:1.3}
.provider-card.unsupported{background:#fafbfc}
.provider-card.paid-blocked{border-style:dashed;background:#fcfbf8}
.meta-tags{display:flex;gap:6px;flex-wrap:wrap;min-width:0}
.invite-box{background:#f5faf8;border:1px solid #c3dfd6;border-radius:12px;padding:14px;margin-top:12px}
.invite-box pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#fff;border:1px solid var(--line);border-radius:8px;padding:10px;font-size:12.5px;margin:8px 0}
.metric-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-bottom:14px}
.metric{background:#fff;border:1px solid var(--line);border-radius:12px;padding:12px 14px;min-width:0}
.metric strong{font-size:20px;display:block;margin-top:2px}
.exec-row{border:1px solid var(--line);border-radius:12px;padding:14px;background:#fff;display:grid;gap:8px;min-width:0;max-width:100%;overflow-wrap:anywhere}
.exec-row .badge{white-space:normal;max-width:100%;overflow-wrap:anywhere;line-height:1.35}
.exec-row.failed{border-color:#efb8c0;background:#fffafb}
.empty{color:var(--muted);font-size:14px;padding:24px 8px;text-align:center}

@media(max-width:1120px){
  .rooms-shell{grid-template-columns:220px minmax(0,1fr)}
  .room-main{grid-template-columns:minmax(0,1fr)}
}
@media(max-width:740px){
  .app-header{padding:8px 12px}
  .shell{padding:12px}
  .rooms-shell{display:block}
  .sidebar{margin-bottom:12px;padding:10px}
  .rooms-list{display:flex;overflow:auto;gap:8px}
  .room-link{width:210px;flex:none}
  .chat-card{min-height:460px}
  .timeline{padding:12px;max-height:52vh}
  .message-main{max-width:92%}
  .card-grid{grid-template-columns:1fr}
  .metric-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
  .filter-bar input,.filter-bar select{max-width:100%}
  .badge{white-space:normal;max-width:100%;overflow-wrap:anywhere}
  .nav-tab{padding:6px 9px;font-size:12px}
}
@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important}}
/* Owner-only web chat continuity */
.web-chat-dialog{width:min(630px,calc(100vw - 24px));max-height:90dvh;border:1px solid var(--line);border-radius:18px;color:var(--ink);padding:clamp(14px,3vw,24px);overflow:auto;box-shadow:0 18px 62px #122a3640}
.web-chat-dialog::backdrop{background:#152a3a59}
.web-chat-dialog h2{font-size:19px}
.web-chat-dialog h3{font-size:16px}
.web-chat-dialog a{font-weight:650;text-decoration:underline;text-underline-offset:3px}
.web-sites{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;margin:18px 0 14px}
.web-sites button{display:grid;gap:2px;background:#fff;color:var(--ink);border:1px solid var(--line);padding:9px 3px}
.web-sites button[aria-pressed=true]{background:var(--accent-soft);border-color:var(--accent);color:var(--accent)}
.web-body,.web-step{display:grid;gap:12px;grid-template-columns:minmax(0,1fr);font-size:14px}
.web-step{padding:14px;background:#f4f8f9;border-radius:12px;gap:6px}
.web-body summary{cursor:pointer;color:var(--accent);font-weight:650}
.web-body details{padding:10px 0;border-block:1px solid var(--line)}
.web-chat-dialog :is(label,p,small){overflow-wrap:anywhere;line-height:1.55;margin:0}
.web-body label{margin-block:6px}
.web-url{font-size:12px;color:var(--muted)}
.web-check{display:flex;align-items:center;gap:10px;flex-wrap:wrap;justify-content:space-between}
.web-live[open]{display:grid;grid-template-columns:minmax(0,1fr);gap:10px}
.web-live .web-step{gap:9px}
.web-live input[type=checkbox],.web-check input{display:inline-block;width:auto;vertical-align:middle;margin:0 4px 2px 0}
.web-feedback:not(:empty){margin-top:12px;color:var(--accent);font-size:13px}
.web-feedback.web-error{color:var(--danger)}
#web-transcript{min-height:clamp(145px,26vh,290px);font-size:13px;line-height:1.6}
#web-instruction{min-height:105px;font-size:12px}
@media(max-width:530px){.web-chat-dialog button{font-size:13px}.web-chat-dialog .row{gap:7px}.web-body{gap:10px}}
#phone-form{margin:auto;max-width:620px;gap:14px;min-width:0}
#phone-form label{display:grid;grid-template-columns:minmax(0,1fr);gap:6px}
#phone-form :is(input,select,textarea){width:100%;min-width:0;max-width:100%;font-size:16px}
#phone-form :is(select,button){min-height:44px}
#phone-form textarea{min-height:128px}
#phone-status{white-space:pre-wrap;overflow-wrap:anywhere}
#phone-form [hidden],#ask-form[hidden]{display:none}
#review-flow{background:var(--surface,#f4f8f7);padding:14px;border:1px solid #c2dfd6;color:#123d34;border-radius:12px}
#review-flow strong{font-size:15px}
#review-flow p{margin:6px 0 0;font-size:14px;line-height:1.6}
#review-import{border:1px solid #bad7cf;border-radius:10px;padding:12px;min-width:0}
#review-import summary{cursor:pointer;font-weight:600}
#review-import label{margin-top:10px}
#review-preview{max-height:180px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}
#phone-review{max-height:155px;overflow:auto}
#phone-form.review #phone-text{min-height:165px}
#phone-form.review #phone-mode{pointer-events:none}
.review-next{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
</style>
</head>
<body>
<header class="app-header">
  <div class="brand">
    <span class="mark" aria-hidden="true">R</span>
    <div><h1>RIAN AI 협업</h1><div class="muted">AI 협업방 · 원격 실행 통합 플랫폼</div></div>
  </div>
  <nav class="main-nav" aria-label="메인 메뉴">
    <button class="nav-tab" data-view="rooms" aria-current="page">AI 협업방</button>
    <button class="nav-tab" data-view="hub">AI 통합 제어</button>
    <button class="nav-tab" data-view="review">AI 교차검토</button>
    <button class="nav-tab" data-view="mobile">휴대폰 명령</button>
    <button class="nav-tab" data-view="executions">원격 실행</button>
    <button class="nav-tab" data-view="providers">연결된 AI</button>
    <button class="nav-tab" data-view="devices">등록 장치</button>
    <a class="nav-tab" href="/v2/ipad" style="text-decoration:none;display:inline-flex;align-items:center">iPad M1 노드</a>
    <button class="nav-tab" data-view="memory">공동 기억 및 결과물</button>
    <button class="nav-tab" data-view="settings">설정</button>
  </nav>
  <div class="header-meta">
    <span class="status-pill"><span class="dot" id="header-dot"></span><span id="connection-summary">AI 연결 확인 중</span></span>
    <a href="/v2/permissions">연결 및 권한 설정</a>
  </div>
</header>

<main class="shell">
  <div id="notice" class="notice" role="status" aria-live="polite"></div>

  <!-- 0. AI 통합 제어 (웹 대화 통합 + 4모드 교차검토 + 실행 경로 분리) -->
  <section id="view-hub" class="view" aria-label="AI 통합 제어">
    <div class="stack">
      <div class="card stack">
        <div class="row-between">
          <div>
            <h2>AI 통합 제어 허브</h2>
            <div class="muted">실제 웹사이트 대화 연동(web_live), 로컬 PC CLI(local_cli), 공식 API(기본 비활성)를 명확히 분리해 관리합니다.</div>
          </div>
          <div class="row">
            <select id="hub-project" aria-label="프로젝트 선택" style="min-width:220px"></select>
            <button type="button" id="hub-refresh" class="secondary">상태 갱신</button>
          </div>
        </div>
        <div id="hub-status-grid" class="metric-grid"></div>
        <div class="row">
          <button type="button" id="hub-autosync-btn" class="secondary">자동 동기화 ON/OFF</button>
          <button type="button" data-hub-mode="single" class="secondary">개별 질문</button>
          <button type="button" data-hub-mode="independent_3">3개 AI 동시 검토</button>
          <button type="button" data-hub-mode="cross_review">상호 반박</button>
          <button type="button" data-hub-mode="synthesize">최종안 작성</button>
          <button type="button" data-hub-mode="recall_history" class="secondary">이전 검토 불러오기</button>
          <button type="button" id="hub-stop-btn" class="danger">작업 중지</button>
        </div>
      </div>

      <div class="card stack">
        <div class="row-between">
          <h3>자연어 명령 · 교차검토 지시</h3>
          <div class="row">
            <select id="hub-exec-path" aria-label="실행 경로 선택" style="width:auto">
              <option value="local_cli">실행 경로: ② 로컬 PC CLI (EEM)</option>
              <option value="web_live">실행 경로: ① 실제 웹사이트 대화 연동 (Chrome 패널)</option>
            </select>
            <select id="hub-panel-room" hidden aria-label="웹 패널 작업방"></select>
            <select id="hub-focus-ai" aria-label="특정 AI 선택" style="width:auto">
              <option value="">자동 / 전체 AI</option>
              <option value="claude-code">Claude만 지정</option>
              <option value="antigravity">Gemini만 지정</option>
              <option value="codex">Codex만 지정</option>
              <option value="chatgpt-web" hidden>ChatGPT 웹만 지정</option>
            </select>
          </div>
        </div>
        <textarea id="hub-command" rows="3" placeholder="예: &quot;이 내용을 클로드와 제미나이에게 검토시켜.&quot; / &quot;세 AI가 서로 반박하고 최종안을 만들어.&quot; / &quot;클로드 의견만 반영해서 다시 작성해.&quot;"></textarea>
        <textarea id="hub-draft" rows="4" placeholder="검토할 자료를 입력하세요. 다른 대화의 내용은 자동으로 추가되지 않습니다."></textarea>
        <div class="row-between">
          <small class="muted">공식 API 종량 과금 기능은 기본 비활성화되어 있으며 브라우저 로그인 정보·쿠키는 절대 추출하지 않습니다.</small>
          <button type="button" id="hub-run-nl">자연어 명령 실행</button>
        </div>
        <div id="hub-output" class="stack"></div>
      </div>

      <div class="card stack">
        <h3>프로젝트별 최근 교차검토 · 연결된 대화 이력</h3>
        <div id="hub-history" class="stack"></div>
      </div>
    </div>
  </section>

  <section id="view-mobile" class="view" aria-label="휴대폰 명령">
    <form id="phone-form" class="card stack">
      <div id="review-flow" hidden><strong>Claude와 Gemini가 서로 검토하고 Codex가 최종안을 씁니다</strong>
        <p>독립 의견 2건 → 상호 검토 2건 → 최종안 1건</p>
        <p>아래 요청과 추가한 자료를 세 AI가 공유합니다. 선택한 PC에서 읽기 전용으로 5회 실행합니다. 다른 방의 대화는 포함하지 않으며 메일은 발송하지 않습니다.</p></div>
      <div id="single-heading"><h2>휴대폰에서 PC에 작업 요청</h2><p class="muted">작업할 PC와 폴더를 직접 선택하세요. 이전 대화와 공동 기억은 전송하지 않습니다.</p></div>
      <label>프로젝트<select id="phone-project" name="project_id" required></select></label>
      <label>실행 PC<select id="phone-worker" name="fleet_device_id" required></select></label>
      <label>작업 폴더<select id="phone-folder" name="workspace_path" required></select></label>
      <label id="provider-label">실행 AI<select id="phone-provider" name="target_provider" required></select></label>
      <label id="mode-label">권한<select name="sandbox" id="phone-mode"><option value="read-only">읽기 전용</option><option value="workspace-write">작업 폴더 수정 허용</option></select></label>
      <details id="review-import" hidden><summary>기존 대화나 초안 가져오기</summary>
        <small>내보낸 TXT, MD 또는 대화 JSON에서 한 건씩 선택하세요. 파일은 브라우저에서만 읽습니다. 첨부 이미지와 파일은 포함하지 않습니다.</small>
        <label>파일 선택<input type="file" id="review-file" accept=".txt,.md,.json"></label>
        <label>가져올 대화<select id="review-choice"><option value="">대화 선택</option></select></label>
        <pre id="review-preview"></pre>
        <button type="button" class="secondary" id="review-add">선택한 내용을 요청에 추가</button>
        <p role="status" id="review-feedback"></p>
      </details>
      <label>작업 내용<textarea id="phone-text" name="prompt" required maxlength="4000" placeholder="예) 이 폴더의 프로젝트 이름과 실행 방법을 확인해 줘"></textarea></label>
      <small id="review-count" hidden></small>
      <small>휴대폰 키보드의 마이크로 입력할 수 있습니다. 아래 음성 입력은 브라우저의 음성 인식 서비스를 사용합니다. 전송 전에 내용을 확인하세요.</small>
      <div id="memory-desktop" hidden><label>인증 방법<select id="memory-auth-device">
        <option value="key">USB 보안키</option><option value="local">Windows Hello · Touch ID</option>
        <option value="hybrid">연결된 휴대전화</option><option value="auto">브라우저에서 선택</option>
      </select></label></div>
      <small id="memory-auth-info"></small>
      <small id="phone-review" aria-live="polite" style="white-space:pre-wrap;overflow-wrap:anywhere"></small>
      <div class="row"><button type="button" class="secondary" id="phone-mic">음성 입력</button>
        <button type="submit" id="phone-submit"><span data-method-label>패스키</span> 인증 후 <span id="run-label">1회 실행</span></button>
        <a href="/v2/permissions" target="_blank" rel="noopener">패스키 등록·관리</a></div>
      <p id="phone-status" role="status"></p>
      <button type="button" id="phone-result" hidden>실행 결과 보기</button>
    </form>
  </section>
  <!-- 1. AI 협업방 -->
  <section id="view-rooms" class="view active" aria-label="AI 협업방">
    <div class="rooms-shell">
      <aside class="sidebar" aria-label="작업방 목록">
        <div class="side-title"><h2>작업방</h2></div>
        <details class="create-box" id="create-room-panel"><summary>+ 새 작업방</summary>
          <form id="create-room-form">
            <label>작업방 이름 <input name="name" required maxlength="120" placeholder="예: RIAN P0 통합 협업"></label>
            <label>목표 <textarea name="goal" rows="3" required placeholder="함께 해결할 업무 목표를 입력하세요"></textarea></label>
            <label>프로젝트 ID <input name="project_id" required maxlength="80" pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,79}" placeholder="예: project-alpha"></label><small>같은 프로젝트 ID의 작업방은 공동 기억을 공유합니다. 분리하려면 다른 ID를 사용하세요.</small>
            <label>작업공간 경로 (선택) <input name="workspace_path" placeholder="예: C:\\DEV\\AI\\..."></label>
            <button type="submit">작업방 만들기</button>
          </form>
        </details>
        <div id="rooms-list" class="rooms-list">작업방 불러오는 중...</div>
      </aside>
      <div id="room-detail"><div class="empty">작업방을 선택하거나 새 작업방을 만들어 AI와 협업하세요.</div></div>
    </div>
  </section>

  <!-- 2. 원격 실행 -->
  <section id="view-executions" class="view" aria-label="원격 실행">
    <div class="stack">
      <div class="row-between">
        <div><h2>원격 AI 실행 관리</h2><div class="muted">장치별 실행 상태·진행률·자원·오류·취소·인계를 실시간으로 관리합니다. 실패 작업은 완료로 표시하지 않습니다.</div></div>
        <button id="refresh-executions" class="secondary">새로고침</button>
      </div>
      <div id="exec-metrics" class="metric-grid"></div>
      <div class="filter-bar">
        <select id="exec-filter-device" style="max-width:220px"><option value="">전체 장치</option></select>
        <select id="exec-filter-state" style="max-width:180px">
          <option value="">전체 상태</option>
          <option value="RUNNING">실행 중</option>
          <option value="PENDING">대기</option>
          <option value="COMPLETED">완료</option>
          <option value="FAILED">실패</option>
          <option value="CANCELLED">취소</option>
        </select>
      </div>
      <div id="executions-list" class="stack"></div>
    </div>
  </section>

  <!-- 3. 연결된 AI & AI 초대 화면 -->
  <section id="view-providers" class="view" aria-label="연결된 AI 및 초대">
    <div class="stack">
      <div class="row-between">
        <div><h2>연결된 AI 및 AI 초대</h2><div class="muted">연결 방식·API 비용·PC 연결 필요 여부를 투명하게 표시합니다. 미지원 AI는 연결 완료로 표시하지 않습니다.</div></div>
        <button id="refresh-providers" class="secondary">상태 다시 확인</button>
      </div>
      <div class="filter-bar">
        <input id="provider-search" type="search" placeholder="AI 이름·연결 방식 검색 (예: ChatGPT, Claude, Codex, Ollama, Dots...)">
        <div id="provider-categories" class="row"></div>
      </div>
      <div id="provider-invite-drawer"></div>
      <div id="provider-catalog" class="card-grid"></div>
      <div class="card">
        <h3>현재 작업방 초대 목록 (만료·철회 관리)</h3>
        <div id="active-invites-list" class="stack" style="margin-top:10px"></div>
      </div>
    </div>
  </section>

  <!-- 4. 등록 장치 -->
  <section id="view-devices" class="view" aria-label="등록 장치">
    <div class="stack">
      <div class="row-between">
        <div><h2>등록 장치 및 로컬 실행 브리지</h2><div class="muted">Windows / Mac 원격 실행 장치의 온라인 상태, CPU·RAM·GPU 자원, 연결된 CLI 및 세션 재개 바인딩을 확인합니다.</div></div>
        <button id="refresh-devices" class="secondary">장치 상태 갱신</button>
      </div>
      <div id="devices-list" class="card-grid"></div>
    </div>
  </section>

  <!-- 5. 공동 기억 및 결과물 -->
  <section id="view-memory" class="view" aria-label="공동 기억 및 결과물">
    <div class="stack">
      <div><h2>공동 기억 및 버전 산출물</h2><div class="muted">현재 작업방과 연동된 ProjectMemory 기록, 버전별 산출물 전문 및 AI 작업 인계 이력을 확인합니다.</div></div>
      <div id="memory-view-body" class="stack"></div>
    </div>
  </section>

  <!-- 6. 설정 -->
  <section id="view-settings" class="view" aria-label="설정">
    <div class="card-grid">
      <div class="card stack">
        <h3>통합 인증 및 승인 센터</h3>
        <p class="muted">기존 RIAN Commander 통합 로그인(패스키·소유자 인증)과 권한 경계를 그대로 사용합니다.</p>
        <div><a href="/v2/permissions"><button type="button">연결 및 권한 설정 열기</button></a></div>
      </div>
      <div class="card stack">
        <h3>유료 API 보호 정책</h3>
        <div id="paid-api-status"></div>
        <p class="muted">유료 API는 기본 비활성화되어 있습니다. 구독 CLI 및 무료/로컬 연결을 우선 사용합니다.</p>
      </div>
      <div class="card stack">
        <h3>작업방 협업 vs 원격 실행 권한 분리</h3>
        <p class="muted">초대 코드로 작업방에 참여한 외부 AI는 승인된 메시지 읽기·답변만 가능하며, PC 명령 실행·파일 접근·자료 전송·GPU 실행 권한을 상속받지 않습니다.</p>
      </div>
      <div class="card stack">
        <h3>공식 세션 재개 원칙</h3>
        <p class="muted">네이티브 세션 연속성은 명시적 로컬 소유자 바인딩·동일 작업공간·공식 세션 ID로만 재개하며, 임의 최신 세션 선택이나 조용한 새 세션 대체를 금지합니다.</p>
      </div>
    </div>
  </section>
</main>
<script src="/v2/permissions/vendor.js" defer></script>
<script src="/v2/rooms/app.js" defer></script>
</body>
</html>`, {
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'same-origin',
      'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  });
}

export function createAgentRoomsHandler({store, directory, rooms, runner, memory = null, approvers = [], publicOrigin, clock = () => Date.now()}) {
  const rpID = new URL(publicOrigin).hostname;
  const authStore = new OwnerCenterStore({store, clock, rpID});
  const {authenticationOptions,verifyAssertion}=ownerAssertions(authStore,publicOrigin);
  const chrome=chromeControl({store,rooms,directory,authStore,authenticationOptions,verifyAssertion,clock});
  const sameOrigin = req => req.headers.get('origin') === publicOrigin
    || (req.headers.get('origin') === 'null' && req.headers.get('sec-fetch-site') === 'same-origin');

  function authenticate(request, {allowBridgeAgent = false} = {}) {
    const authHeader = request.headers.get('authorization');
    if (authHeader) {
      try {
        const actor = directory.authenticate(authHeader);
        if (actor.kind === 'owner') return {actor, via: 'bearer', scopedProjectId: null};
        if (allowBridgeAgent && actor.kind === 'agent') {
          const tenantOwners = (approvers || []).filter(a => a.tenantId === actor.tenantId);
          if (tenantOwners.length === 1) {
            const ownerActor = directory.ownerFromVerifiedSession(actor.tenantId, tenantOwners[0].ownerId);
            return {actor: ownerActor, via: 'bridge-agent', deviceId: actor.deviceId, scopedProjectId: null};
          }
        }
      } catch { /* fall through */ }
      if (allowBridgeAgent && memory) {
        try {
          const client = memory.authenticateClient(authHeader);
          if (client.permissions.includes('append')) {
            return {actor: client.actor, via: 'memory-bearer', scopedProjectId: client.target.projectId, client};
          }
        } catch { /* fall through */ }
      }
      return null;
    }
    const s = authStore.session(cookie(request, '__Host-rian_owner'));
    if (!s) return null;
    try {
      return {actor: directory.ownerFromVerifiedSession(s.tenant, s.owner), via: 'cookie', session: s, scopedProjectId: null};
    } catch {
      return null;
    }
  }

  return async function handle(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'GET' && path === '/v2/rooms/app.js') {
      return new Response(CLIENT_JS, {
        status: 200,
        headers: {'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff'},
      });
    }

    // One-use pairing and per-link sessions only. Neither an owner cookie nor a
    // bridge token is usable here. The extension sends no ambient credentials.
    if (path==='/v2/rooms/api/web-live') {
      if (method!=='POST') return fail('METHOD_NOT_ALLOWED',405);
      const m=/^Bearer (r[ps]1_[A-Za-z0-9_-]{43})$/.exec(request.headers.get('authorization')||'');
      if(!m)return fail('LIVE_UNAUTHORIZED',401);
      try { return json(rooms.webChats.live.handle(directory,m[1],await readJson(request))); }
      catch(e){
        const code=String(e.message);
        if(!/^(LIVE_[A-Z_]+|WEB_REPLY_CONFLICT|WEB_HISTORY_GAP|SENSITIVE_INPUT)$/.test(code))return fail('LIVE_INVALID',400);
        return fail(code,code==='LIVE_UNAUTHORIZED'?401:code==='SENSITIVE_INPUT'||code==='LIVE_INVALID'?400:409);
      }
    }

    const authorization=request.headers.get('authorization')||'';
    if (path==='/v2/rooms/api/bridge/chrome' && authorization.startsWith('Bearer rcv1_')) {
      if(method!=='POST')return fail('METHOD_NOT_ALLOWED',405);
      try{
        const data=await readJson(request);
        const principal=chrome.enrollment.authenticate(authorization,data);
        if(!principal)return json({idle:true,device:'PAIR_REQUIRED'});
        return json(chrome.worker(principal,data));
      }catch{return fail('CHROME_DEVICE_REQUIRED',403);}
    }
    const isBridgePath = path.startsWith('/v2/rooms/api/bridge/');
    const auth = authenticate(request, {allowBridgeAgent: isBridgePath});
    if (method === 'GET' && path === '/v2/rooms') {
      if (!auth) {
        return new Response(null, {status: 303, headers: {location: '/v2/permissions', 'cache-control': 'no-store'}});
      }
      return uiHtml();
    }

    if (!auth) return fail('UNAUTHENTICATED', 401);
    if (auth.via === 'cookie' && method !== 'GET' && !sameOrigin(request)) {
      return fail('CROSS_ORIGIN_BLOCKED', 403);
    }

    const chromePath=/^\/v2\/rooms\/api\/chrome\/(list|stop|options|approve|pair-info|pair-options|pair|unpair|sync-options|sync-approve|sync-submit|sync-stop|sync-recheck)$/.exec(path);
    if(chromePath || path==='/v2/rooms/api/bridge/chrome'){
      if(method!=='POST')return fail('METHOD_NOT_ALLOWED',405);
      try {
        const data=await readJson(request);
        if(!chromePath)return json(chrome.worker(auth,data));
        return json(await chrome.owner(auth,chromePath[1],data,
          ()=>authStore.session(cookie(request,'__Host-rian_owner'))?.sha===auth.session.sha));
      }catch(e){
        const code=/^CHROME_[A-Z_]+$/.test(e.message)?e.message:'CHROME_BLOCKED';
        return fail(code,403);
      }
    }
    const {actor} = auth;
    try {
      if (method === 'POST' && path === '/v2/rooms/api/bridge/heartbeat') {
        const body = await readJson(request);
        const hb = rooms.registerBridgeHeartbeat(actor, {
          workerId: body.worker_id,
          hostname: body.hostname,
          providers: body.providers || {},
          workspaceHints: body.workspace_hints || [],
          telemetry: body.telemetry || null,
        });
        return json({ok: true, bridge: hb});
      }
      if (method === 'POST' && path === '/v2/rooms/api/bridge/claim') {
        const body = await readJson(request);
        if (auth.scopedProjectId && body.project_id && body.project_id !== auth.scopedProjectId) return fail('PROJECT_SCOPE_MISMATCH', 403);
        const claimed = rooms.claimNextPendingTask(actor, {
          workerId: body.worker_id,
          providers: body.providers || [],
          projectId: auth.scopedProjectId || body.project_id || null,
        });
        return json({claimed});
      }
      if (method === 'POST' && path === '/v2/rooms/api/bridge/progress') {
        const body = await readJson(request);
        rooms.assertRoomProject(actor, body.room_id, auth.scopedProjectId);
        const out = rooms.bridgeProgress(actor, body.room_id, body.task_id, {
          workerId: body.worker_id,
          progressPct: body.progress_pct ?? null,
          progressStage: body.progress_stage ?? null,
        });
        return json(out);
      }
      if (method === 'POST' && path === '/v2/rooms/api/bridge/complete') {
        const body = await readJson(request);
        rooms.assertRoomProject(actor, body.room_id, auth.scopedProjectId);
        const out = rooms.bridgeComplete(actor, body.room_id, body.task_id, {
          workerId: body.worker_id,
          ok: body.ok === true,
          text: body.text || '',
          summary: body.summary || '',
          modelUsed: body.model_used || '',
          durationMs: Number(body.duration_ms || 0),
          errorCode: body.error_code || null,
          errorDetail: body.error_detail || null,
          artifactKey: body.artifact_key || null,
          artifactTitle: body.artifact_title || null,
        });
        return json(out);
      }
      if (method === 'GET' && path === '/v2/rooms/api/providers') {
        const providers = probeAllAdapters(runner.adapters);
        const bridges = rooms.listBridgeWorkers(actor);
        for (const b of bridges.filter(x => x.online)) {
          for (const [k, info] of Object.entries(b.providers || {})) {
            if (info && info.authOk) {
              providers[k] = {
                ...(providers[k] || {provider: k}),
                ...info,
                viaBridge: b.hostname,
                healthCode: 'OK',
                message: `${info.message || k} (로컬 브리지: ${b.hostname})`,
              };
            }
          }
        }
        const catalog = rooms.registry.describeCatalog({probeMap: providers, bridges, paidApiEnabled: rooms.paidApiEnabled});
        return json({providers, bridges, catalog, categories: UI_CATEGORIES, paid_api_enabled: rooms.paidApiEnabled});
      }
      if (method === 'GET' && path === '/v2/rooms/api/executions') {
        const roomId = url.searchParams.get('room_id') || null;
        const deviceId = url.searchParams.get('device_id') || null;
        const state = url.searchParams.get('state') || null;
        return json(rooms.listExecutions(actor, {roomId, deviceId, state}));
      }
      if (method === 'GET' && path === '/v2/rooms/api/hub') {
        const projectId = url.searchParams.get('project_id') || null;
        return json(buildProjectHubSnapshot({rooms, webLinks: rooms.webChats, actor, projectId}));
      }
      if (method === 'POST' && path === '/v2/rooms/api/hub/command') {
        const body = await readJson(request);
        const out = runCollabMode({
          rooms,
          webLinks: rooms.webChats,
          actor,
          projectId: body.project_id || 'lab-sample',
          roomId: body.room_id || null,
          command: body.command || '',
          draftText: body.draft_text || '',
          mode: body.mode || null,
          focusProvider: body.focus_provider || null,
          maxRounds: body.max_rounds,
          worker: body.fleet_device_id || null,
          workspace: body.workspace_path || null,
          executionPath: body.execution_path || 'local_cli',
          idempotencyKey: body.idempotency_key || null,
        });
        return json(out, 201);
      }
      if (method === 'POST' && path === '/v2/rooms/api/hub/sync-toggle') {
        const body = await readJson(request);
        const projectId = String(body.project_id || '').trim();
        if (!projectId) return fail('INVALID_PROJECT_ID', 400);
        const projectRooms = rooms.listRooms(actor, {projectId, limit: 30});
        let updated = 0;
        for (const r of projectRooms) {
          let listed;
          try { listed = rooms.webChats.list(actor, r.room_id, projectId); } catch { continue; }
          for (const l of listed.links || []) {
            if (body.provider && l.provider !== body.provider) continue;
            rooms.webChats.owner(actor, r.room_id, {
              project_id: projectId,
              provider: l.provider,
              link_id: l.link_id,
              action: 'sync_toggle',
              auto_sync: body.auto_sync,
              paused: body.paused,
            });
            updated++;
          }
        }
        return json({project_id: projectId, updated, hub: buildProjectHubSnapshot({rooms, webLinks: rooms.webChats, actor, projectId})});
      }
      if (method === 'POST' && path === '/v2/rooms/api/hub/stop') {
        const body = await readJson(request);
        const projectId = String(body.project_id || '').trim();
        if (!projectId) return fail('INVALID_PROJECT_ID', 400);
        const projectRooms = rooms.listRooms(actor, {projectId, limit: 30});
        const stopped = [];
        for (const r of projectRooms) {
          if (body.room_id && r.room_id !== body.room_id) continue;
          if (['RUNNING', 'AGGREGATING', 'IDLE'].includes(r.state) && (r.counts?.tasks_running > 0 || body.room_id === r.room_id)) {
            runner.interveneLive(actor, r.room_id, {action: 'stop', note: '통합 허브에서 작업 중지 요청'});
            stopped.push(r.room_id);
          }
        }
        return json({project_id: projectId, stopped});
      }
      if (method === 'POST' && path === '/v2/rooms/api/invites/join') {
        const body = await readJson(request);
        const joined = rooms.joinByInvite(actor, {
          inviteCode: body.invite_code,
          roomId: body.room_id || null,
          externalSessionLabel: body.external_session_label || '',
          displayName: body.display_name || null,
        });
        return json(joined, 201);
      }
      if (method === 'POST' && (path === '/v2/rooms/api/mobile' || path === '/v2/rooms/api/mobile/options')) {
        const body=await readJson(request);
        const {project_id,fleet_device_id,workspace_path,target_provider,prompt,idempotency_key,sandbox}=body;
        const team=target_provider==='review-team-v1';
        if(body.confirm!==true || !['read-only','workspace-write'].includes(sandbox) ||
          typeof prompt!=='string'||!prompt.trim()||prompt.length>(team?24000:4000) ||
          !UUID.test(idempotency_key||'') || (team?sandbox!=='read-only':!['codex','claude-code','antigravity','ollama-local'].includes(target_provider)))
          return fail('MOBILE_CONFIRM_REQUIRED',400);
        if(!project_id || !rooms.listRooms(actor,{projectId:project_id,limit:1}).length)return fail('ROOM_NOT_FOUND',404);
        // Browser commands require a fresh owner assertion. Service callers retain their own
        // authenticated API. A cookie alone, a login proof, or confirm:true cannot authorize a run.
        const preparing=path.endsWith('/options');
        if(preparing&&auth.via!=='cookie')return fail('OWNER_LOGIN_REQUIRED',403);
        if(auth.via==='cookie'){
          if(![project_id,fleet_device_id,workspace_path,idempotency_key].every(v=>typeof v==='string'&&v.trim()))
            return fail('MOBILE_CONFIRM_REQUIRED',400);
          const {tenant,owner,sha:sessionSha}=auth.session;
          const binding={kind:'approve_mobile',tenant,owner,sessionSha};
          // Store only the digest. The full command remains in the normal dispatch path.
          const scopeHash=createHash('sha256').update(JSON.stringify([project_id,fleet_device_id,
            workspace_path,target_provider,sandbox,prompt,idempotency_key])).digest('hex');
          if(preparing){
            const keys=authStore.credentials(tenant,owner);
            if(!keys.length)return fail('MOBILE_KEY_REQUIRED',403);
            const options=await authenticationOptions(keys);
            const challenge=authStore.createChallenge({...binding,challenge:options.challenge,scopeHash,requestId:idempotency_key});
            return json({challenge_id:challenge.id,optionsJSON:options});
          }
          if(!body.challenge_id||!body.response)return fail('MOBILE_PROOF_REQUIRED',403);
          try{
            const proof=authStore.consumeChallenge({...binding,id:body.challenge_id});
            if(proof.scope_hash!==scopeHash)return fail('MOBILE_SCOPE_CHANGED',403);
            await verifyAssertion(body.response,proof.challenge,tenant,owner);
            if(authStore.session(cookie(request,'__Host-rian_owner'))?.sha!==sessionSha)
              return fail('UNAUTHENTICATED',401);
          }catch{return fail('MOBILE_PROOF_REJECTED',403);}
        }
        if(team)return json(rooms.startPeerReview(actor,{projectId:project_id,label:'공동검토',worker:fleet_device_id,
          workspace:workspace_path,prompt,key:idempotency_key}),201);
        const key=createHash('sha256').update(JSON.stringify([project_id,fleet_device_id,workspace_path])).digest('hex').slice(0,20);
        const result=await callRoomTool({rooms,actor,scopedProjectId:project_id,publicOrigin,
          callerProvider:'owner',callerClientId:'owner',name:'rian_v2_room_dispatch',
          args:{room_name:'mobile:'+key,project_id,fleet_device_id,workspace_path,target_provider,prompt,
            kind:sandbox==='workspace-write'?'implement':'research',sandbox,idempotency_key,
            title:'휴대폰 명령 · '+target_provider}});
        return json(result,201);
      }
      if (method === 'GET' && path === '/v2/rooms/api/rooms') {
        const projectId = url.searchParams.get('project_id') || null;
        return json({rooms: rooms.listRooms(actor, {projectId})});
      }
      if (method === 'POST' && path === '/v2/rooms/api/rooms') {
        const body = await readJson(request);
        const created = rooms.createRoom(actor, {
          projectId: body.project_id,
          name: body.name,
          goal: body.goal,
          workspacePath: body.workspace_path ?? null,
        });
        return json({room: created}, 201);
      }

      const m = /^\/v2\/rooms\/api\/rooms\/([0-9a-f-]{36})(?:\/(.*))?$/.exec(path);
      if (!m) return fail('NOT_FOUND', 404);
      const roomId = m[1];
      const sub = m[2] || '';
      if (!UUID.test(roomId)) return fail('ROOM_NOT_FOUND', 404);

      if (method === 'GET' && sub === '') {
        const includeContent = url.searchParams.get('include_content') === '1';
        const room=rooms.getRoom(actor, roomId, {includeArtifactContent: includeContent});
        if(auth.via==='cookie')room.chrome_sync=chrome.roomSync(actor,roomId);
        return json({room});
      }

      // No links on room summaries, bridge claims, public events or generic MCP tools.
      if (sub === 'web-chats') {
        if (method === 'GET') return json(rooms.webChats.list(actor,roomId,url.searchParams.get('project_id')));
        if (method === 'POST') return json(rooms.webChats.owner(actor,roomId,await readJson(request)));
        return fail('METHOD_NOT_ALLOWED',405);
      }

      if (method === 'GET' && sub === 'invites') {
        return json({invites: rooms.listInvites(actor, roomId)});
      }
      if (method === 'POST' && sub === 'invites') {
        const body = await readJson(request);
        const invite = rooms.createInvite(actor, roomId, {
          provider: body.provider,
          connectionMode: body.connection_mode || null,
          displayName: body.display_name || '',
          role: body.role || 'specialist',
          model: body.model || '',
          responseMode: body.response_mode || null,
          ttlSeconds: Number.isInteger(body.ttl_seconds) ? body.ttl_seconds : 86400,
          maxUses: Number.isInteger(body.max_uses) ? body.max_uses : 1,
          publicOrigin,
        });
        return json({invite}, 201);
      }
      const invRev = /^invites\/([0-9a-f-]{36})\/revoke$/.exec(sub);
      if (method === 'POST' && invRev) {
        return json({invite: rooms.revokeInvite(actor, roomId, invRev[1])});
      }

      if (method === 'POST' && sub === 'participants') {
        const body = await readJson(request);
        const p = rooms.inviteParticipant(actor, roomId, {
          provider: body.provider,
          displayName: body.display_name || body.provider,
          role: body.role || 'specialist',
          model: body.model || '',
          effort: body.effort || '',
          sandbox: body.sandbox || 'read-only',
          connectionMode: body.connection_mode || null,
          responseMode: body.response_mode || null,
          capabilities: body.capabilities || [],
          autoJoin: body.auto_join !== false,
        });
        return json({participant: p}, 201);
      }

      const pm = /^participants\/([0-9a-f-]{36})$/.exec(sub);
      if (method === 'PATCH' && pm) {
        const body = await readJson(request);
        const p = rooms.updateParticipant(actor, roomId, pm[1], {
          displayName: body.display_name,
          role: body.role,
          model: body.model,
          effort: body.effort,
          sandbox: body.sandbox,
        });
        return json({participant: p});
      }

      if (method === 'POST' && sub === 'coordinator') {
        const body = await readJson(request);
        const updated = rooms.setCoordinator(actor, roomId, body.participant_id);
        return json({room: updated});
      }

      if (method === 'POST' && sub === 'coordinate') {
        const body = await readJson(request);
        const plan = rooms.coordinateRequest(actor, roomId, {
          prompt: body.prompt,
          targetParticipantIds: Array.isArray(body.target_participant_ids) ? body.target_participant_ids : null,
          includeReview: body.include_review !== false,
          autoAggregate: body.auto_aggregate !== false,
          fleetDeviceId: body.fleet_device_id || null,
          idempotencyKey: body.idempotency_key || null,
        });
        return json(plan, 201);
      }

      if (method === 'POST' && sub === 'probe') {
        const probes = runner.probeAndSyncParticipants(actor, roomId);
        return json({probes});
      }

      if (method === 'POST' && sub === 'tasks') {
        const body = await readJson(request);
        if (body.auto_distribute) {
          const tasks = runner.autoDistributeTasks(actor, roomId, {objective: body.objective, tasks: body.tasks || null});
          return json({tasks}, 201);
        }
        const task = rooms.createTask(actor, roomId, {
          title: body.title,
          kind: body.kind || 'custom',
          prompt: body.prompt,
          assigneeId: body.assignee_id || null,
          dependsOn: body.depends_on || [],
          wave: body.wave || 1,
          linkedJobId: body.linked_job_id || null,
          linkedTransferId: body.linked_transfer_id || null,
          fleetDeviceId: body.fleet_device_id || null,
          sandbox: body.sandbox || null,
          workspacePath: body.workspace_path || null,
          timeoutMs: body.timeout_ms || null,
          idempotencyKey: body.idempotency_key || null,
        });
        return json({task}, 201);
      }

      if (method === 'POST' && sub === 'run') {
        const body = await readJson(request);
        const opts = {
          cwd: body.cwd || null,
          timeoutMs: Number.isInteger(body.timeout_ms) ? body.timeout_ms : 180_000,
          autoAggregate: body.auto_aggregate !== false,
          fallbackParticipantId: body.fallback_participant_id || null,
          approvedRoot: body.approved_root || null,
        };
        if (body.await_completion === true) {
          const out = await runner.runAllWaves(actor, roomId, opts);
          return json(out);
        }
        runner.runAllWaves(actor, roomId, opts).catch(() => {});
        return json({started: true, room_id: roomId}, 202);
      }

      // Composer queues actual local-worker tasks (or coordinator workflow), never fake replies.
      if (method === 'POST' && sub === 'ask') {
        const body = await readJson(request);
        const room = rooms.getRoom(actor, roomId, {includeArtifactContent: false});
        if (['PAUSED', 'STOPPED'].includes(room.state)) return fail('ROOM_NOT_ACCEPTING_TASKS', 409);
        const prompt = typeof body.body === 'string' ? body.body.trim() : '';
        if (!prompt || prompt.length > MAX_MESSAGE_CHARS) return fail('INVALID_MESSAGE_BODY', 400);

        if (body.participant_id === 'coordinate') {
          const plan = rooms.coordinateRequest(actor, roomId, {
            prompt,
            includeReview: body.include_review !== false,
            autoAggregate: body.auto_aggregate !== false,
            fleetDeviceId: body.fleet_device_id || null,
            idempotencyKey: body.idempotency_key || null,
          });
          return json({
            coordinated: true,
            task: plan.wave1_tasks[0] || null,
            message: plan.directive_message,
            queued: plan.wave1_tasks.map(t => ({task: t, participant_id: t.assignee_id})),
            plan,
          }, 201);
        }

        const local = room.participants.filter(p => rooms.registry.isLocalImmediate(p.provider) && !p.capabilities?.includes('room-collab-only'));
        const eligible = p => ['JOINED', 'ACTIVE'].includes(p.invite_state) || (p.invite_state === 'ERROR' && !p.capabilities?.includes('continuity-v1'));
        const workers = rooms.listBridgeWorkers(actor).filter(b => b.online);
        const connected = p => workers.some(b => {
          if (body.fleet_device_id && b.worker_id !== body.fleet_device_id && b.hostname.toLowerCase() !== String(body.fleet_device_id).toLowerCase()) return false;
          const info = b.providers?.[p.provider];
          if (info?.authOk !== true || info?.executable_verified === false) return false;
          return !p.capabilities?.includes('continuity-v1') || info.continuity_bindings?.some(x => x.room_id === roomId && x.participant_id === p.participant_id);
        });
        let selected;
        if (body.participant_id === 'all') {
          const seen = new Set();
          selected = local.filter(p => p.sandbox === 'read-only' && eligible(p) && connected(p)).filter(p => {
            if (seen.has(p.provider)) return false;
            seen.add(p.provider);
            return true;
          });
          if (!selected.length) return fail('AI_NOT_AVAILABLE', 409);
        } else {
          const p = local.find(x => x.participant_id === body.participant_id);
          if (!p || !eligible(p)) return fail('AI_NOT_AVAILABLE', 409);
          if (!connected(p)) return fail('AI_NOT_CONNECTED', 409);
          selected = [p];
        }
        const queued = [];
        let warning = null;
        for (const p of selected) {
          try {
            const task = rooms.createTask(actor, roomId, {
              title: '[질문 응답] ' + prompt.slice(0, 80),
              kind: 'research',
              prompt,
              assigneeId: p.participant_id,
              wave: 1,
              fleetDeviceId: body.fleet_device_id || null,
              idempotencyKey: body.idempotency_key ? `${body.idempotency_key}:${p.participant_id}` : null,
            });
            const item = {task, participant_id: p.participant_id, message: null};
            queued.push(item);
            try {
              item.message = rooms.postMessage(actor, roomId, {
                fromId: `owner:${actor.id}`,
                toId: p.participant_id,
                kind: 'question',
                body: prompt,
                taskId: task.task_id,
                recordMemory: true,
                idempotencyKey: body.idempotency_key ? `${body.idempotency_key}:msg:${p.participant_id}` : null,
              });
            } catch { warning = 'TASK_QUEUED_MESSAGE_UNAVAILABLE'; }
          } catch (e) { if (!queued.length) throw e; warning = 'PARTIAL_DISPATCH'; break; }
        }
        return json({task: queued[0]?.task, message: queued[0]?.message, queued, warning}, warning ? 202 : 201);
      }

      if (method === 'GET' && sub === 'messages') {
        const afterSeq = Number(url.searchParams.get('after_seq') || '0');
        const limit = Number(url.searchParams.get('limit') || '100');
        return json(rooms.listMessages(actor, roomId, {afterSeq, limit}));
      }
      const msgM = /^messages\/([0-9a-f-]{36})$/.exec(sub);
      if (method === 'GET' && msgM) {
        return json({message: rooms.getMessage(actor, roomId, msgM[1])});
      }
      if (method === 'POST' && sub === 'messages') {
        const body = await readJson(request);
        const msg = rooms.postMessage(actor, roomId, {
          fromId: body.from_id || `owner:${actor.id}`,
          toId: body.to_id || null,
          kind: body.kind || 'chat',
          body: body.body,
          taskId: body.task_id || null,
          recordMemory: body.record_memory === true,
          idempotencyKey: body.idempotency_key || null,
          autoHopDepth: Number.isInteger(body.auto_hop_depth) ? body.auto_hop_depth : 0,
        });
        return json({message: msg}, 201);
      }

      if (method === 'POST' && sub === 'artifacts') {
        const body = await readJson(request);
        const art = rooms.publishArtifact(actor, roomId, {
          artifactKey: body.artifact_key,
          title: body.title,
          content: body.content,
          summary: body.summary || '',
          mimeType: body.mime_type || 'text/markdown',
          authorId: body.author_id || `owner:${actor.id}`,
          taskId: body.task_id || null,
        });
        return json({artifact: art}, 201);
      }

      const am = /^artifacts\/([A-Za-z0-9._-]+)$/.exec(sub);
      if (method === 'GET' && am) {
        const vParam = url.searchParams.get('version');
        const ver = vParam !== null ? Number(vParam) : null;
        const art = rooms.getArtifact(actor, roomId, am[1], ver);
        return json({artifact: art});
      }

      if (method === 'POST' && sub === 'handoff') {
        const body = await readJson(request);
        const handoff = rooms.handoffTask(actor, roomId, {
          taskId: body.task_id,
          toParticipantId: body.to_participant_id,
          trigger: body.trigger || 'MANUAL_REQUEST',
          reason: body.reason || '',
          pendingSteps: body.pending_steps || [],
          testSummary: body.test_summary || [],
          approvedRoot: body.approved_root || null,
        });
        let runResult = null;
        if (body.execute_now === true) {
          runResult = await runner.runTask(actor, roomId, body.task_id, {cwd: body.cwd || null});
        }
        return json({handoff, task: runResult}, 201);
      }

      if (method === 'POST' && sub === 'intervene') {
        const body = await readJson(request);
        const updated = runner.interveneLive(actor, roomId, {
          action: body.action,
          note: body.note || '',
          taskId: body.task_id || null,
        });
        return json({room: updated});
      }

      if (method === 'POST' && sub === 'aggregate') {
        const body = await readJson(request);
        const out = await runner.aggregateFinalResult(actor, roomId, {
          cwd: body.cwd || null,
          timeoutMs: Number.isInteger(body.timeout_ms) ? body.timeout_ms : 180_000,
        });
        return json({aggregation: out});
      }

      if (method === 'GET' && sub === 'events') {
        const afterId = Number(url.searchParams.get('after') || '0');
        const wantStream = url.searchParams.get('stream') === '1'
          || (request.headers.get('accept') || '').includes('text/event-stream');
        if (!wantStream) {
          return json({events: rooms.listEvents(actor, roomId, {afterId})});
        }
        const encoder = new TextEncoder();
        let unsub = null;
        let heartbeat = null;
        const stream = new ReadableStream({
          start(controller) {
            const send = ev => {
              controller.enqueue(encoder.encode(`id: ${ev.id}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`));
            };
            for (const ev of rooms.listEvents(actor, roomId, {afterId, limit: 100})) send(ev);
            unsub = rooms.subscribe(actor, roomId, send);
            heartbeat = setInterval(() => {
              try { controller.enqueue(encoder.encode(': heartbeat\n\n')); } catch {}
            }, 15_000);
            heartbeat.unref?.();
          },
          cancel() {
            if (unsub) unsub();
            if (heartbeat) clearInterval(heartbeat);
          },
        });
        return new Response(stream, {
          status: 200,
          headers: {
            'content-type': 'text/event-stream; charset=utf-8',
            'cache-control': 'no-store',
            'connection': 'keep-alive',
            'x-content-type-options': 'nosniff',
          },
        });
      }

      return fail('NOT_FOUND', 404);
    } catch (err) {
      const code = String(err?.message || 'INVALID_REQUEST');
      const status = code.includes('NOT_FOUND') ? 404
        : code === 'UNAUTHENTICATED' ? 401
        : code === 'CROSS_ORIGIN_BLOCKED' || code === 'PAID_API_DISABLED' ? 403
        : ['WEB_ALREADY_LINKED','WEB_LINK_STALE','WEB_REPLY_CONFLICT','WEB_GRANT_UNAVAILABLE'].includes(code) ? 409
        : code.startsWith('INVITE_') || code === 'DUPLICATE_PARTICIPANT_JOIN' || code === 'AI_LOOP_LIMIT_REACHED' ? 409
        : 400;
      return fail(code.slice(0, 80), status);
    }
  };
}
