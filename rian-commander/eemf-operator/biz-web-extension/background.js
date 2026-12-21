import {executeBizSiteAction} from './site-adapters.js';

const HOST_NAME = 'company.rian.bizweb_v2';
const ALARM_NAME = 'rian-bizweb-poll';
const LOG_KEY = 'rian_bizweb_log_v1';
const STATE_KEY = 'rian_bizweb_state_v1';

let busy = false;

async function getState() {
  const data = await chrome.storage.local.get([STATE_KEY, LOG_KEY]);
  return {
    paused: Boolean(data[STATE_KEY]?.paused),
    lastSeen: data[STATE_KEY]?.lastSeen || null,
    lastError: data[STATE_KEY]?.lastError || null,
    logs: Array.isArray(data[LOG_KEY]) ? data[LOG_KEY] : [],
  };
}

async function appendLog(entry) {
  const st = await getState();
  const next = [{at: Date.now(), ...entry}, ...st.logs].slice(0, 20);
  await chrome.storage.local.set({[LOG_KEY]: next});
}

async function setStatus(patch) {
  const data = await chrome.storage.local.get(STATE_KEY);
  await chrome.storage.local.set({[STATE_KEY]: {...(data[STATE_KEY] || {}), ...patch}});
}

function sendNative(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendNativeMessage(HOST_NAME, msg, response => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message || 'NATIVE_HOST_UNAVAILABLE'));
      } else {
        resolve(response);
      }
    });
  });
}

async function waitForTabComplete(tabId, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const tab = await chrome.tabs.get(tabId);
    if (tab.status === 'complete') return tab;
    await new Promise(r => setTimeout(r, 250));
  }
  return chrome.tabs.get(tabId);
}

async function ensureOriginTab(origin, path) {
  const hasPerm = await chrome.permissions.contains({origins: [origin + '/*']});
  if (!hasPerm) {
    throw new Error('CHROME_HOST_PERMISSION_NOT_GRANTED:' + origin);
  }
  const tabs = await chrome.tabs.query({url: origin + '/*'});
  if (tabs.length > 0) {
    const tab = tabs.find(t => t.active) || tabs[0];
    if (tab.status !== 'complete') await waitForTabComplete(tab.id);
    return tab;
  }
  const targetUrl = origin + (path && path.startsWith('/') && !path.startsWith('/api/') ? path : '/');
  const created = await chrome.tabs.create({url: targetUrl, active: false});
  return waitForTabComplete(created.id);
}

async function processRequest(req) {
  const {job_id, origin, action, path} = req;
  try {
    const tab = await ensureOriginTab(origin, path);
    const [exec] = await chrome.scripting.executeScript({
      target: {tabId: tab.id},
      func: executeBizSiteAction,
      args: [req],
    });
    const out = exec?.result || {ok: false, error: 'EMPTY_SCRIPT_RESULT', browser_verified: false};
    await sendNative({op: 'complete', job_id, response: out});
    await appendLog({job_id, origin, action, ok: Boolean(out.ok), error: out.error || null});
  } catch (e) {
    const errMsg = String(e?.message || e);
    await sendNative({op: 'complete', job_id, response: {ok: false, error: errMsg, browser_verified: false}}).catch(() => {});
    await appendLog({job_id, origin, action, ok: false, error: errMsg});
  }
}

async function pollOnce() {
  if (busy) return;
  const st = await getState();
  if (st.paused) return;
  busy = true;
  try {
    const reply = await sendNative({op: 'poll'});
    await setStatus({lastSeen: Date.now(), lastError: null});
    if (reply && reply.request && reply.request.job_id) {
      await processRequest(reply.request);
    }
  } catch (e) {
    await setStatus({lastError: String(e?.message || e)});
  } finally {
    busy = false;
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(ALARM_NAME, {periodInMinutes: 0.1});
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(ALARM_NAME, {periodInMinutes: 0.1});
});
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === ALARM_NAME) pollOnce();
});

// Fast in-memory polling while service worker is awake
setInterval(() => { pollOnce(); }, 1500);

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === 'poll_now') {
    pollOnce().then(() => getState()).then(sendResponse);
    return true;
  }
  if (msg?.type === 'toggle_pause') {
    getState().then(async st => {
      await setStatus({paused: !st.paused});
      sendResponse(await getState());
    });
    return true;
  }
  if (msg?.type === 'get_state') {
    getState().then(sendResponse);
    return true;
  }
  return false;
});
