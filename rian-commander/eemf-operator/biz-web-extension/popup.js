const $ = id => document.getElementById(id);

async function render() {
  const st = await chrome.runtime.sendMessage({type: 'get_state'});
  const hasMpole = await chrome.permissions.contains({origins: ['https://as.mpole.co.kr/*']});
  $('perm-mpole').textContent = hasMpole ? '● https://as.mpole.co.kr/ 허용됨' : '○ https://as.mpole.co.kr/ 미허용';
  $('grant-mpole').hidden = hasMpole;
  $('toggle-pause').textContent = st.paused ? '제어 재개' : '일시정지';
  $('status').innerHTML = st.paused
    ? '<span class="err">일시정지됨</span>'
    : st.lastError
      ? '<span class="err">네이티브 호스트 대기/오류: ' + st.lastError + '</span>'
      : '<span class="ok">● PC V2 에이전트 연결 정상</span>' + (st.lastSeen ? ' (' + new Date(st.lastSeen).toLocaleTimeString('ko-KR') + ')' : '');
  const ul = $('logs');
  ul.replaceChildren();
  for (const item of (st.logs || []).slice(0, 10)) {
    const li = document.createElement('li');
    li.className = item.ok ? 'ok' : 'err';
    li.textContent = `${new Date(item.at).toLocaleTimeString('ko-KR')} · ${item.action} · ${item.origin} · ${item.ok ? '성공' : item.error}`;
    ul.append(li);
  }
}

$('grant-mpole').onclick = async () => {
  await chrome.permissions.request({origins: ['https://as.mpole.co.kr/*']});
  await render();
};
$('toggle-pause').onclick = async () => {
  await chrome.runtime.sendMessage({type: 'toggle_pause'});
  await render();
};
$('poll-now').onclick = async () => {
  await chrome.runtime.sendMessage({type: 'poll_now'});
  await render();
};

render();
