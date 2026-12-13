import test from 'node:test';
import assert from 'node:assert/strict';
import './agent-rooms-view.js';
const {formatText,presentation,preview,brand}=globalThis.RIANRoomsView;
test('safe chat formatting renders tables, fenced code, ordered lists and source labels',()=>{
 const md='| AI | 결과 |\n| --- | --- |\n| GPT | **완료** |\n\n1. 첫 단계\n\n\x60\x60\x60js\nconst a = "<script>";\n\x60\x60\x60\n[소스](file:///C:/synthetic/source.js) <img src=x onerror=alert(1)>';
 const html=formatText(md);
 assert.match(html,/<table>/);assert.match(html,/<th scope="col">AI<\/th>/);assert.match(html,/<td><strong>완료<\/strong><\/td>/);
 assert.match(html,/<ol>/);assert.match(html,/<pre><code>/);assert.match(html,/&lt;script&gt;/);assert.match(html,/source-label/);
 assert.doesNotMatch(html,/<script>|<img|href=/);
 assert.doesNotMatch(formatText('[x](javascript:alert(1))'),/href=/);
 assert.equal(preview('[source](file:///tmp/a) **hello**',200),'source hello');
});
test('mixed completed and failed work is never displayed as all-success',()=>{
 const r=presentation({state:'COMPLETED',tasks:[{state:'COMPLETED'},{state:'FAILED'}]});
 assert.equal(r.state,'FAILED');assert.equal(r.label,'일부 실패');assert.equal(r.done,1);assert.equal(r.failed,1);
 assert.equal(presentation({state:'RUNNING',tasks:[{state:'FAILED'},{state:'RUNNING'}]}).label,null);
 assert.equal(brand('codex').css,'gpt');assert.equal(brand('claude-code').css,'claude');assert.equal(brand('antigravity').css,'gemini');
});