(function(){
 'use strict';
 const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 function inline(s){
   const input=String(s??''),re=/(\x60[^\x60\n]+\x60|\[[^\]\n]+\]\([^\)\n]+\)|\*\*[^*\n]+\*\*)/g;
   let at=0,out='',m;
   while((m=re.exec(input))){
     out+=esc(input.slice(at,m.index));const t=m[0];
     if(t[0]==='\x60')out+='<code>'+esc(t.slice(1,-1))+'</code>';
     else if(t[0]==='['){const split=t.indexOf('](');out+='<span class="source-label" title="'+esc(t.slice(split+2,-1))+'">'+esc(t.slice(1,split))+'</span>';}
     else out+='<strong>'+esc(t.slice(2,-2))+'</strong>';
     at=re.lastIndex;
   }
   return out+esc(input.slice(at));
 }
 const cells=l=>l.trim().replace(/^\|/,'').replace(/\|$/,'').split(/(?<!\\)\|/).map(s=>s.trim().replace(/\\\|/g,'|'));
 const delimiter=l=>{const c=cells(l);return c.length>1&&c.every(v=>/^:?-{3,}:?$/.test(v));};
 const tableLine=l=>l.includes('|')&&l.trim().startsWith('|');
 function formatText(text){
   const lines=String(text??'').split(/\r?\n/),out=[];let list=null,code=false,buf=[];
   const endList=()=>{if(list){out.push('</'+list+'>');list=null;}};
   for(let i=0;i<lines.length;i++){
     const line=lines[i];
     if(/^\s*\x60{3}/.test(line)){endList();if(code){out.push('<pre><code>'+esc(buf.join('\n'))+'</code></pre>');buf=[];}code=!code;continue;}
     if(code){buf.push(line);continue;}
     if(tableLine(line)&&i+1<lines.length&&delimiter(lines[i+1])){
       endList();const head=cells(line);i++;
       out.push('<div class="table-scroll"><table><thead><tr>'+head.map(c=>'<th scope="col">'+inline(c)+'</th>').join('')+'</tr></thead><tbody>');
       while(i+1<lines.length&&tableLine(lines[i+1])&&cells(lines[i+1]).length===head.length){const row=cells(lines[++i]);out.push('<tr>'+row.map(c=>'<td>'+inline(c)+'</td>').join('')+'</tr>');}
       out.push('</tbody></table></div>');continue;
     }
     const bullet=/^\s*([-*]|\d+[.)])\s+(.+)$/.exec(line);
     if(bullet){const type=/^\d/.test(bullet[1])?'ol':'ul';if(list!==type){endList();list=type;out.push('<'+type+'>');}out.push('<li>'+inline(bullet[2])+'</li>');continue;}
     endList();
     if(/^#{1,6}\s/.test(line))out.push('<h4>'+inline(line.replace(/^#{1,6}\s+/,''))+'</h4>');
     else if(/^\s*-{3,}\s*$/.test(line))out.push('<hr>');
     else if(line.trim())out.push('<p>'+inline(line)+'</p>');
   }
   endList();if(code)out.push('<pre><code>'+esc(buf.join('\n'))+'</code></pre>');
   return out.join('');
 }
 function presentation(room){
   const tasks=Array.isArray(room.tasks)?room.tasks:null;
   const count=s=>tasks?tasks.filter(t=>t.state===s).length:0;
   const total=tasks?tasks.length:Number(room.counts?.tasks_total||0),done=tasks?count('COMPLETED'):Number(room.counts?.tasks_done||0),failed=tasks?count('FAILED'):Number(room.counts?.tasks_failed||0),cancelled=tasks?count('CANCELLED'):Number(room.counts?.tasks_cancelled||0);
   const active=tasks?tasks.filter(t=>['PENDING','RUNNING','DISPATCHED','HANDED_OFF','PAUSED'].includes(t.state)).length:Math.max(0,total-done-failed-cancelled);
   const terminal=total>0&&!active,partial=terminal&&done>0&&done<total;
   if(['PAUSED','STOPPED','AGGREGATING'].includes(room.state))return {total,done,failed,cancelled,active,label:null,state:room.state};
   return {total,done,failed,cancelled,active,label:partial?(failed?'일부 실패':'일부 취소'):terminal&&failed?'실패':terminal&&cancelled?'취소됨':null,state:partial||terminal&&failed?'FAILED':room.state};
 }
 function preview(text,max=180){
   const s=String(text??'').replace(/\[([^\]\n]+)\]\([^\)\n]+\)/g,'$1').replace(/[\x60*#]/g,'').replace(/\s+/g,' ').trim();
   return s.length>max?s.slice(0,max)+'…':s;
 }
 function brand(provider){
   if(provider==='chatgpt-web'||provider==='codex'||provider==='openai-api')return {css:'gpt',mark:provider==='codex'?'CX':'GPT'};
   if(provider==='claude-code'||provider==='claude-web'||provider==='anthropic-api')return {css:'claude',mark:provider==='claude-code'?'CC':'C'};
   if(provider==='antigravity'||provider==='gemini-web'||provider==='gemini-free-api')return {css:'gemini',mark:provider==='antigravity'?'AG':'G'};
   if(provider==='ollama-local'||provider==='custom-local')return {css:'local',mark:'LOC'};
   return {css:'other',mark:'AI'};
 }
 function extractMentions(text){
   const matches=[];const re=/@([A-Za-z0-9가-힣._-]{1,40})/g;let m;
   while((m=re.exec(String(text||''))))matches.push(m[1].toLowerCase());
   return [...new Set(matches)];
 }
 globalThis.RIANRoomsView=Object.freeze({esc,formatText,presentation,preview,brand,extractMentions});
})();