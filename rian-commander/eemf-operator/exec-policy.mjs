/**
 * RIAN Commander V2 remote execution policy (server side).
 *
 * - classify(command): 'normal' | 'dangerous' (separate per-command passkey approval, never through
 *   a session) | 'blocked' (never). The same rule table is in rian_exec.py on every PC; both are
 *   checked against exec-policy-cases.json.
 * - Session scopes: device, roots, capabilities, command policy, 15/30/60 minutes, max runs.
 *   scopeCovers() decides whether one request may run under an approved session without another
 *   approval. The PC checks the same scope again with real paths (symlinks resolved).
 */
const CMD=String.raw`(?:^|[;&|\n(){}\x60]|\$\()\s*`;
export const RULES=Object.freeze([
  ['blocked','PRIVILEGE_ELEVATION',CMD+String.raw`(?:sudo|doas|pkexec|su|runas)(?:\s|$)|start-process\b[^\n]*-verb\s+runas|with\s+administrator\s+privileges`],
  ['blocked','DISK_FORMAT_OR_PARTITION',String.raw`\bdiskpart\b|\bformat(?:\.com)?\s+[a-z]:|\bmkfs(?:\.\w+)?\b|\b(?:fdisk|gdisk|parted)\b|\bdiskutil\s+(?:erase\w*|partition\w*|zerodisk|secureerase|reformat|apfs\s+delete\w*)|\bdd\b[^\n]*\bof=/dev/|\b(?:clear|initialize)-disk\b|\bformat-volume\b`],
  ['blocked','POWER_STATE',CMD+String.raw`(?:shutdown|reboot|halt|poweroff)\b|\b(?:stop|restart)-computer\b|`+CMD+String.raw`init\s+[06]\b|\bsystemctl\s+(?:reboot|poweroff|halt|suspend|hibernate)\b`],
  ['blocked','SECURITY_CONTROL_OFF',String.raw`\bset-mppreference\b[^\n]*-disable|\bcsrutil\s+disable|\bspctl\s+--master-disable|\bnetsh\s+advfirewall\s+set\b[^\n]*\bstate\s+off|\bsystemsetup\s+-setremotelogin`],
  ['blocked','CREDENTIAL_STORE',String.raw`\bsecurity\s+(?:find|dump)-(?:generic|internet)-password|\bsecurity\s+dump-keychain|mimikatz|\breg\s+save\s+hklm\\(?:sam|security|system)\b|\bcmdkey\s+/list|\bvaultcmd\b`],
  ['blocked','ACCOUNT_CHANGE',String.raw`\bnet\s+(?:user|localgroup)\b|\bdscl\b|\bsysadminctl\b|\b(?:new|remove|set)-localuser\b|\badd-localgroupmember\b|`+CMD+String.raw`(?:useradd|usermod|userdel|passwd|chpasswd)\b`],
  ['dangerous','RECURSIVE_DELETE',String.raw`\brm\s+(?:-[a-z]*r[a-z]*\b|-[a-z]+\s+-[a-z]*r|--recursive)|\b(?:rmdir|rd)\s+/s\b|\bdel\b[^\n]*\s/s\b|\bremove-item\b[^\n]*-recurse|\bfind\b[^\n]*\s-delete\b`],
  ['dangerous','PERMISSION_CHANGE',String.raw`\bch(?:mod|own)\s+(?:-[a-z]*r[a-z]*\b|--recursive)|\bchflags\b|\bicacls\b[^\n]*/(?:grant|reset|setowner|remove)|\btakeown\b|\bset-acl\b`],
  ['dangerous','REGISTRY_WRITE',String.raw`\breg\s+(?:add|delete|import|load|unload)\b|\b(?:set|new|remove)-itemproperty\b[^\n]*hk(?:lm|cu|cr|u)|\bremove-item\b[^\n]*hk(?:lm|cu|cr)`],
  ['dangerous','SERVICE_OR_SCHEDULE_CHANGE',String.raw`\bsc(?:\.exe)?\s+(?:create|delete|config|stop|start)\b|\b(?:stop|start|set|new|remove|restart)-service\b|\bschtasks\b[^\n]*/(?:create|delete|change|run|end)\b|\b(?:register|unregister|set|disable|enable)-scheduledtask\b|\blaunchctl\s+(?:load|unload|bootstrap|bootout|remove|disable|enable|kickstart|kill)\b|\bsystemctl\b[^\n]*\b(?:stop|disable|mask|enable|restart|start)\b|\bcrontab\s+(?:-[eri]\b|[^-\s])`],
  ['dangerous','BROAD_PROCESS_KILL',String.raw`\bkillall\b|\bpkill\b|\bkill\s+-(?:9|kill)\b|\btaskkill\b|\bstop-process\b`],
  ['dangerous','REMOTE_CODE_EXECUTION',String.raw`\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python\d?|iex|invoke-expression|pwsh|powershell)\b|\biex\b|\binvoke-expression\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-e(?:nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}|\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sh|bash|zsh)\b`],
  ['dangerous','DESTRUCTIVE_GIT',String.raw`\bgit\s+push\b[^\n]*(?:--force|\s-f\b)|\bgit\s+reset\s+--hard\b|\bgit\s+clean\b[^\n]*\s-[a-z]*f|\bgit\s+branch\s+-d\b|\bgit\s+filter-(?:branch|repo)\b`],
  ['dangerous','SYSTEM_PACKAGE_CHANGE',String.raw`\bbrew\s+(?:install|uninstall|upgrade|remove|reinstall)\b|\bnpm\s+(?:i|install|uninstall|update)\b[^\n]*\s(?:-g|--global)\b|\b(?:winget|choco|scoop)\s+(?:install|uninstall|upgrade)\b|\b(?:apt|apt-get|dnf|yum|pacman|zypper)\s+(?:install|remove|purge|upgrade|-s)\b|\bsoftwareupdate\b`],
  ['dangerous','NETWORK_CONFIG_CHANGE',String.raw`\bnetsh\b|\bpfctl\b|\biptables\b|\bufw\b|\broute\s+(?:add|delete|change)\b|\bnetworksetup\s+-set|\bscutil\s+--set\b|\bset-netfirewall\w*\b|\bnew-netfirewallrule\b`],
  ['dangerous','PERSISTENT_ENVIRONMENT',String.raw`\bsetx\b|>>?\s*[^\s]*\.(?:zshrc|bashrc|bash_profile|zprofile|profile)\b|\[environment\]::setenvironmentvariable`],
  // A command touching the agent's own install, configuration or device token never runs through a session.
  ['dangerous','AGENT_STATE_ACCESS',String.raw`rian-commander-v2|\bagent\.json\b|\bdevice[-_]?token\b|\.rian[-_]?token`]
].map(([level,code,source])=>Object.freeze([level,code,source])));
const COMPILED=RULES.map(([level,code,source])=>[level,code,new RegExp(source,'i')]);

/** Same contract as rian_exec.classify. */
export function classify(command){
  const blocked=[],dangerous=[];
  for(const [level,code,rx] of COMPILED)if(rx.test(command))(level==='blocked'?blocked:dangerous).push(code);
  if(blocked.length)return {level:'blocked',reasons:blocked};
  if(dangerous.length)return {level:'dangerous',reasons:dangerous};
  return {level:'normal',reasons:[]};
}

export const EXEC_CAPABILITY=Object.freeze({'exec.run':'run','exec.processes':'processes','file.read':'read','file.list':'read',
  'file.info':'read','file.search':'search','file.write':'write','file.edit':'edit','file.mkdir':'write','file.move':'write'});
export const CAPABILITIES=Object.freeze(['run','input','processes','read','search','write','edit']);
export const SESSION_MINUTES=Object.freeze([15,30,60]);
export const SESSION_MAX_RUNS=200;
export const SHELLS=Object.freeze(['zsh','bash','sh','powershell','cmd']);
export const MAX_COMMAND=8000,MAX_TIMEOUT=43200,MAX_PATH=1024;
const CHAIN=/[;&|`$<>\r\n]/;   // in prefix mode one command only: no chaining, substitution or redirection

const isWin=p=>/^[a-zA-Z]:[\\/]/.test(p)||p.startsWith('\\\\');
export function absolutePath(p){
  return typeof p==='string'&&p.length>0&&p.length<=MAX_PATH&&!/[\0\r\n]/.test(p)&&(p.startsWith('/')||isWin(p));
}
/** Lexical path normal form for containment checks: '.'/'..' resolved, Windows case-folded. */
export function normalPath(p){
  if(!absolutePath(p))throw Error('PATH_NOT_ABSOLUTE');
  const win=isWin(p),sep=win?'\\':'/';
  const head=win?(p.startsWith('\\\\')?'\\\\':p.slice(0,2)):'';
  const parts=[];
  for(const part of (win?p.slice(head.length):p).split(/[\\/]+/)){
    if(!part||part==='.')continue;
    if(part==='..'){parts.pop();continue;}
    parts.push(part);
  }
  const out=(win?head+sep:'/')+parts.join(sep);
  return win?out.toLowerCase():out;
}
export function pathWithin(path,root){
  const p=normalPath(path),r=normalPath(root),sep=isWin(root)?'\\':'/';
  return p===r||p.startsWith(r.endsWith(sep)?r:r+sep);
}

export function validateSessionScope(p){
  const keys=['minutes','max_runs','roots','capabilities','command_policy'];
  if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).some(k=>!keys.includes(k))||keys.some(k=>!Object.hasOwn(p,k)))throw Error('INVALID_PARAMS');
  if(!SESSION_MINUTES.includes(p.minutes))throw Error('INVALID_SESSION_MINUTES');
  if(!Number.isInteger(p.max_runs)||p.max_runs<1||p.max_runs>SESSION_MAX_RUNS)throw Error('INVALID_SESSION_RUNS');
  if(!Array.isArray(p.roots)||p.roots.length<1||p.roots.length>8||!p.roots.every(absolutePath))throw Error('INVALID_SESSION_ROOTS');
  if(!Array.isArray(p.capabilities)||!p.capabilities.length||new Set(p.capabilities).size!==p.capabilities.length||
    !p.capabilities.every(c=>CAPABILITIES.includes(c)))throw Error('INVALID_SESSION_CAPABILITIES');
  if(p.capabilities.includes('input')&&!p.capabilities.includes('run'))throw Error('INVALID_SESSION_CAPABILITIES');
  const c=p.command_policy;
  if(!c||typeof c!=='object'||Array.isArray(c)||!['any_normal','prefixes'].includes(c.mode))throw Error('INVALID_COMMAND_POLICY');
  if(c.mode==='any_normal'&&Object.keys(c).length!==1)throw Error('INVALID_COMMAND_POLICY');
  if(c.mode==='prefixes'&&(Object.keys(c).length!==2||!Array.isArray(c.prefixes)||c.prefixes.length<1||c.prefixes.length>20||
    !c.prefixes.every(x=>typeof x==='string'&&x.trim().length>0&&x.length<=200&&!CHAIN.test(x)&&classify(x).level==='normal')))throw Error('INVALID_COMMAND_POLICY');
  return {minutes:p.minutes,max_runs:p.max_runs,roots:[...p.roots],capabilities:CAPABILITIES.filter(x=>p.capabilities.includes(x)),
    command_policy:c.mode==='prefixes'?{mode:'prefixes',prefixes:c.prefixes.map(x=>x.trim())}:{mode:'any_normal'}};
}

/** Paths a request touches, for the scope check. */
function requestPaths(kind,params){
  if(kind==='exec.run')return [params.cwd];
  if(kind==='file.search')return [params.root];
  if(kind==='file.move')return [params.from,params.to];
  if(kind==='exec.processes')return [];
  return [params.path];
}

/** Whether one canonical request may run under this session scope without another approval. */
export function scopeCovers(scope,kind,params){
  const capability=EXEC_CAPABILITY[kind];
  if(!capability||!scope.capabilities.includes(capability))return {covered:false,reason:'CAPABILITY'};
  if(!requestPaths(kind,params).every(p=>scope.roots.some(r=>{try{return pathWithin(p,r);}catch{return false;}})))return {covered:false,reason:'OUTSIDE_ROOTS'};
  if(kind==='exec.run'){
    if(params.stdin&&!scope.capabilities.includes('input'))return {covered:false,reason:'INPUT'};
    const risk=classify(params.command);
    if(risk.level!=='normal')return {covered:false,reason:'RISK_'+risk.level.toUpperCase()};
    if(scope.command_policy.mode==='prefixes'){
      const cmd=params.command.trim();
      if(CHAIN.test(cmd))return {covered:false,reason:'COMMAND_CHAINING'};
      if(!scope.command_policy.prefixes.some(x=>cmd===x||cmd.startsWith(x+' ')))return {covered:false,reason:'COMMAND_PREFIX'};
    }
  }
  return {covered:true,reason:null};
}
