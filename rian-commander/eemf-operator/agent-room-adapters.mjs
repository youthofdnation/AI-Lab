/**
 * RIAN Commander — Agent Rooms provider adapters.
 *
 * Connects to Claude Code, Codex, and Antigravity via their official locally
 * installed CLIs using existing user subscriptions (never sets paid API keys,
 * never scrapes web cookies, never asks the user to install tools or run commands).
 * Also provides an extensible ExternalBridgeAdapter protocol for ChatGPT web,
 * Claude web, and external MCP clients.
 */
import {spawn, execFileSync} from 'node:child_process';
import {existsSync, readdirSync, readFileSync, rmSync, mkdtempSync, writeFileSync} from 'node:fs';
import {homedir, tmpdir} from 'node:os';
import {join} from 'node:path';
import {classifyProviderError} from './agent-rooms.mjs';
import {sessionArgs,validateSessionSpec} from './agent-room-sessions.mjs';

const PAID_API_ENV_KEYS = [
  'ANTHROPIC_API_KEY',
  'OPENAI_API_KEY',
  'GEMINI_API_KEY',
  'GOOGLE_API_KEY',
];

function subscriptionEnv(baseEnv = process.env) {
  const env = {...baseEnv};
  for (const key of PAID_API_ENV_KEYS) {
    delete env[key];
  }
  for(const key of Object.keys(env))if(key.startsWith('RIAN_ROOMS_'))delete env[key];
  return env;
}

function killProcessTree(child) {
  if (!child || !child.pid) return;
  try {
    if (process.platform === 'win32') {
      execFileSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], {stdio: 'ignore', timeout: 5000});
    } else {
      child.kill('SIGTERM');
      setTimeout(() => { try { child.kill('SIGKILL'); } catch {} }, 1500).unref();
    }
  } catch {
    try { child.kill('SIGKILL'); } catch {}
  }
}

function isWindowsScript(cmd) {
  return process.platform === 'win32' && /\.(cmd|bat)$/i.test(String(cmd || ''));
}

function classifyBinarySource(binary) {
  if (!binary) return 'missing';
  const low = String(binary).toLowerCase();
  if (low.includes('windowsapps')) return 'windows-store-appx';
  if (low.includes('.vscode')) return 'vscode-extension';
  if (low.includes('\\npm\\') || low.includes('/npm/')) return 'npm-global';
  if (low.includes('/homebrew/') || low.includes('/usr/local/')) return 'homebrew-or-usr-local';
  return 'local-binary';
}

function findInPath(names) {
  const cmd = process.platform === 'win32' ? 'where' : 'which';
  for (const name of names) {
    try {
      const out = execFileSync(cmd, [name], {encoding: 'utf8', timeout: 4000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true});
      const candidates = out.split(/\r?\n/).map(s => s.trim()).filter(s => s && existsSync(s));
      // On Windows prefer .exe over .cmd/.bat shims when both exist
      const preferred = candidates.find(c => /\.exe$/i.test(c)) || candidates[0];
      if (preferred) return preferred;
    } catch { /* try next */ }
  }
  return null;
}

function findNewestVscodeExtensionBinary(prefix, relativePath) {
  const home = homedir();
  const extRoots = [join(home, '.vscode', 'extensions'), join(home, '.vscode-shared', 'extensions')];
  const matches = [];
  for (const root of extRoots) {
    if (!existsSync(root)) continue;
    try {
      for (const entry of readdirSync(root)) {
        if (!entry.toLowerCase().startsWith(prefix.toLowerCase())) continue;
        const full = join(root, entry, ...relativePath);
        if (existsSync(full)) matches.push({entry, full});
      }
    } catch { /* ignore unreadable dirs */ }
  }
  matches.sort((a, b) => b.entry.localeCompare(a.entry, undefined, {numeric: true}));
  return matches[0]?.full || null;
}

function findWindowsAppxBinary(packageName, relativePath) {
  if (process.platform !== 'win32') return null;
  try {
    const loc = execFileSync(
      'powershell',
      ['-NoProfile', '-Command', `(Get-AppxPackage -Name '${packageName}' -ErrorAction SilentlyContinue | Select-Object -First 1).InstallLocation`],
      {encoding: 'utf8', timeout: 6000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true},
    ).trim();
    if (loc) {
      const full = join(loc, ...relativePath);
      if (existsSync(full)) return full;
    }
  } catch { /* ignore */ }
  return null;
}

export function discoverCliBinaries() {
  const home = homedir();
  const isWin = process.platform === 'win32';
  const appData = process.env.APPDATA || join(home, 'AppData', 'Roaming');
  const localAppData = process.env.LOCALAPPDATA || join(home, 'AppData', 'Local');

  const claude =
    findInPath(isWin ? ['claude.exe', 'claude.cmd', 'claude'] : ['claude']) ||
    findNewestVscodeExtensionBinary('anthropic.claude-code-', isWin ? ['resources', 'native-binary', 'claude.exe'] : ['resources', 'native-binary', 'claude']) ||
    (isWin
      ? [
          join(home, '.local', 'bin', 'claude.exe'),
          join(localAppData, 'Programs', 'claude', 'claude.exe'),
          join(appData, 'npm', 'claude.cmd'),
        ].find(existsSync)
      : ['/opt/homebrew/bin/claude', '/usr/local/bin/claude', join(home, '.local', 'bin', 'claude')].find(existsSync)) ||
    null;

  const codex =
    findWindowsAppxBinary('OpenAI.Codex', ['app', 'resources', 'codex.exe']) ||
    findInPath(isWin ? ['codex.exe', 'codex.cmd', 'codex'] : ['codex']) ||
    findNewestVscodeExtensionBinary('openai.chatgpt-', isWin ? ['bin', 'windows-x86_64', 'codex.exe'] : ['bin', 'codex']) ||
    (isWin
      ? [
          join(appData, 'npm', 'codex.cmd'),
          join(home, '.local', 'bin', 'codex.exe'),
        ].find(existsSync)
      : ['/opt/homebrew/bin/codex', '/usr/local/bin/codex', join(home, '.local', 'bin', 'codex')].find(existsSync)) ||
    null;

  const agy =
    findInPath(isWin ? ['agy.exe', 'agy.cmd', 'agy'] : ['agy']) ||
    (isWin
      ? [
          join(localAppData, 'agy', 'bin', 'agy.exe'),
          join(localAppData, 'Programs', 'antigravity', 'bin', 'agy.exe'),
        ].find(existsSync)
      : ['/opt/homebrew/bin/agy', '/usr/local/bin/agy', join(home, '.local', 'bin', 'agy')].find(existsSync)) ||
    null;

  const ollama =
    findInPath(isWin ? ['ollama.exe', 'ollama'] : ['ollama']) ||
    (isWin
      ? [join(localAppData, 'Programs', 'Ollama', 'ollama.exe')].find(existsSync)
      : ['/opt/homebrew/bin/ollama', '/usr/local/bin/ollama'].find(existsSync)) ||
    null;

  return {
    'claude-code': claude,
    'codex': codex,
    'antigravity': agy,
    'ollama-local': ollama,
  };
}

function runSubprocess({command, args, cwd, stdinText, timeoutMs = 180_000, signal = null, onChunk = null}) {
  return new Promise(resolve => {
    const startedAt = Date.now();
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;
    let aborted = false;

    const child = spawn(command, args, {
      cwd,
      env: subscriptionEnv(),
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      shell: isWindowsScript(command),
    });

    const finish = (exitCode, spawnError = null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      if (spawnError) stderr += `\n${spawnError.code ? `[${spawnError.code}] ` : ''}${spawnError.message}`;
      resolve({
        exitCode: typeof exitCode === 'number' ? exitCode : 1,
        spawnErrorCode: spawnError?.code || null,
        stdout,
        stderr,
        timedOut,
        aborted,
        durationMs: Date.now() - startedAt,
      });
    };

    const timer = timeoutMs > 0 ? setTimeout(() => {
      timedOut = true;
      killProcessTree(child);
    }, timeoutMs) : null;

    const onAbort = () => {
      aborted = true;
      killProcessTree(child);
    };
    if (signal) {
      if (signal.aborted) {
        aborted = true;
        killProcessTree(child);
      } else {
        signal.addEventListener('abort', onAbort, {once: true});
      }
    }

    child.stdout.on('data', chunk => {
      const s = chunk.toString('utf8');
      stdout += s;
      if (onChunk) try { onChunk('stdout', s); } catch {}
    });
    child.stderr.on('data', chunk => {
      const s = chunk.toString('utf8');
      stderr += s;
      if (onChunk) try { onChunk('stderr', s); } catch {}
    });
    child.on('error', err => finish(1, err));
    child.on('close', code => finish(code));

    try {
      if (stdinText !== undefined && stdinText !== null) {
        child.stdin.write(stdinText, 'utf8');
      }
      child.stdin.end();
    } catch { /* child may have closed early */ }
  });
}

function probeBinaryVersion(binary, args = ['--version']) {
  if (!binary || !existsSync(binary)) return {installed: false, version: null, error: 'CLI_UNAVAILABLE'};
  try {
    const out = execFileSync(binary, args, {
      encoding: 'utf8',
      timeout: 8000,
      env: subscriptionEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      shell: isWindowsScript(binary),
    }).trim();
    return {installed: true, version: out.split(/\r?\n/)[0].slice(0, 80), error: null};
  } catch (err) {
    return {installed: false, version: null, error: String(err?.message || 'CLI_UNAVAILABLE').slice(0, 180)};
  }
}

export class ClaudeCodeAdapter {
  constructor({binary = null} = {}) {
    this.provider = 'claude-code';
    this.fixedBinary = binary || null;
    this.binary = this.fixedBinary || discoverCliBinaries()['claude-code'];
  }

  resolveBinary(forceRefresh = false) {
    if (this.fixedBinary) return this.fixedBinary;
    if (forceRefresh || !this.binary || !existsSync(this.binary)) {
      this.binary = discoverCliBinaries()['claude-code'];
    }
    return this.binary;
  }

  probe() {
    const bin = this.resolveBinary(true);
    const base = probeBinaryVersion(bin, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, executableVerified: false, binarySource: classifyBinarySource(bin), binary: bin, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    let raw = '';
    try {
      raw = execFileSync(bin, ['auth', 'status'], {
        encoding: 'utf8',
        timeout: 10_000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        shell: isWindowsScript(bin),
      });
    } catch (err) {
      raw = String(err?.stdout || '');
      if (!raw.trim().startsWith('{')) {
        return {
          provider: this.provider,
          installed: true,
          executableVerified: false,
          binarySource: classifyBinarySource(bin),
          binary: bin,
          version: base.version,
          authOk: false,
          healthCode: 'AUTH_ERROR',
          message: String(err?.stderr || err?.message || 'auth status failed').slice(0, 200),
        };
      }
    }
    try {
      const parsed = JSON.parse(raw);
      const expMs = parsed.loginExpiresAt ? Date.parse(parsed.loginExpiresAt) : NaN;
      const expired = Number.isFinite(expMs) && expMs < Date.now();
      const ok = parsed.loggedIn === true && !expired;
      return {
        provider: this.provider,
        installed: true,
        executableVerified: ok,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: ok,
        subscriptionMode: parsed.subscriptionType || parsed.authMethod || 'subscription',
        loginExpiresAt: parsed.loginExpiresAt || null,
        healthCode: ok ? 'OK' : 'AUTH_ERROR',
        message: ok
          ? `Claude Code (${parsed.subscriptionType || parsed.authMethod || 'logged in'})`
          : expired
            ? `Claude Code 로그인 만료됨 (${parsed.loginExpiresAt}) — 재인증 필요`
            : 'Claude Code 로그인 필요',
      };
    } catch (err) {
      return {
        provider: this.provider,
        installed: true,
        executableVerified: false,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: false,
        healthCode: 'AUTH_ERROR',
        message: String(err?.message || 'auth status parse failed').slice(0, 200),
      };
    }
  }

  async execute({prompt, cwd, model = '', effort = '', sandbox = 'read-only', timeoutMs = 240_000, signal = null, onProgress = null, session = null}) {
    const bin = this.resolveBinary(false);
    if (!bin || !existsSync(bin)) {
      const err = classifyProviderError({exitCode: 127, spawnErrorCode: 'ENOENT', stderr: 'CLI_UNAVAILABLE: claude binary missing'});
      return {ok: false, provider: this.provider, model: model || null, text: '', durationMs: 0, error: err};
    }
    validateSessionSpec(session,sandbox);
    const args = session?sessionArgs(this.provider,session,{cwd,model,effort}):['-p', '--output-format', 'json', '--no-session-persistence'];
    if(!session){
      if (model) args.push('--model', model);
      if (effort) args.push('--effort', effort);
      if (sandbox === 'workspace-write') {
        args.push('--permission-mode', 'acceptEdits', '--allowedTools', 'Read,Glob,Grep,Edit,Write,Bash');
      } else {
        args.push('--permission-mode', 'plan', '--tools', 'Read,Glob,Grep');
      }
      if (cwd) args.push('--add-dir', cwd);
    }

    if (onProgress) onProgress({pct: 15, stage: sandbox === 'workspace-write' ? 'CLAUDE_CODE_WRITE_RUNNING' : 'CLAUDE_CODE_RUNNING'});
    const res = await runSubprocess({
      command: bin,
      args,
      cwd: cwd || process.cwd(),
      stdinText: prompt,
      timeoutMs,
      signal,
      onChunk: (stream, chunk) => {
        if (onProgress && chunk.trim()) onProgress({pct: 55, stage: stream === 'stderr' ? 'CLAUDE_STDERR' : 'CLAUDE_STREAMING'});
      },
    });

    let parsed = null;
    try {
      const trimmed = res.stdout.trim();
      if (trimmed.startsWith('{')) parsed = JSON.parse(trimmed);
    } catch { /* fallback to raw stdout */ }

    const isError = res.exitCode !== 0 || res.timedOut || res.aborted || parsed?.is_error === true;
    const text = parsed?.result ?? res.stdout.trim();
    if (isError) {
      const err = classifyProviderError({
        exitCode: res.exitCode || 1,
        spawnErrorCode: res.spawnErrorCode,
        stderr: res.stderr,
        stdout: typeof text === 'string' ? text : res.stdout,
        timedOut: res.timedOut,
        aborted: res.aborted,
      });
      return {
        ok: false,
        provider: this.provider,
        model: model || parsed?.model || null,
        text: typeof text === 'string' ? text : '',
        durationMs: res.durationMs,
        rawMeta: parsed ? {session_id: parsed.session_id, subtype: parsed.subtype} : null,
        error: err,
      };
    }
    if (onProgress) onProgress({pct: 95, stage: 'CLAUDE_CODE_COMPLETED'});
    return {
      ok: true,
      provider: this.provider,
      model: model || (parsed?.modelUsage ? Object.keys(parsed.modelUsage)[0] : null) || 'claude-code-default',
      text: String(text || '').trim(),
      durationMs: res.durationMs,
      rawMeta: parsed ? {session_id: parsed.session_id, num_turns: parsed.num_turns, usage: parsed.usage} : null,
      error: null,
    };
  }
}

export class CodexAdapter {
  constructor({binary = null} = {}) {
    this.provider = 'codex';
    this.fixedBinary = binary || null;
    this.binary = this.fixedBinary || discoverCliBinaries()['codex'];
  }

  resolveBinary(forceRefresh = false) {
    if (this.fixedBinary) return this.fixedBinary;
    if (forceRefresh || !this.binary || !existsSync(this.binary)) {
      this.binary = discoverCliBinaries()['codex'];
    }
    return this.binary;
  }

  probe() {
    const bin = this.resolveBinary(true);
    const base = probeBinaryVersion(bin, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, executableVerified: false, binarySource: classifyBinarySource(bin), binary: bin, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    try {
      // codex login status writes "Logged in using ChatGPT" to stderr or stdout with exit 0
      const out = execFileSync(bin, ['login', 'status'], {
        encoding: 'utf8',
        timeout: 10_000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        shell: isWindowsScript(bin),
      });
      const ok = !/not logged in|login required/i.test(out);
      return {
        provider: this.provider,
        installed: true,
        executableVerified: ok,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: ok,
        subscriptionMode: 'chatgpt',
        healthCode: ok ? 'OK' : 'AUTH_ERROR',
        message: (out.trim() || 'Codex ChatGPT 구독 로그인 확인됨').slice(0, 120),
      };
    } catch (err) {
      const combined = `${err?.stdout || ''}\n${err?.stderr || ''}`;
      if (/logged in/i.test(combined) && !/not logged in/i.test(combined)) {
        return {
          provider: this.provider,
          installed: true,
          executableVerified: true,
          binarySource: classifyBinarySource(bin),
          binary: bin,
          version: base.version,
          authOk: true,
          subscriptionMode: 'chatgpt',
          healthCode: 'OK',
          message: combined.trim().slice(0, 120),
        };
      }
      return {
        provider: this.provider,
        installed: true,
        executableVerified: false,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: false,
        healthCode: 'AUTH_ERROR',
        message: combined.trim().slice(0, 200) || 'Codex 로그인 필요',
      };
    }
  }

  async execute({prompt, cwd, model = '', sandbox = 'read-only', timeoutMs = 240_000, signal = null, onProgress = null, session = null}) {
    const bin = this.resolveBinary(false);
    if (!bin || !existsSync(bin)) {
      const err = classifyProviderError({exitCode: 127, spawnErrorCode: 'ENOENT', stderr: 'CLI_UNAVAILABLE: codex binary missing'});
      return {ok: false, provider: this.provider, model: model || null, text: '', durationMs: 0, error: err};
    }
    validateSessionSpec(session,sandbox);
    const tmpDir = mkdtempSync(join(tmpdir(), 'rian-codex-room-'));
    const outFile = join(tmpDir, 'last-message.txt');
    const args = session?sessionArgs(this.provider,session,{cwd,model,outFile}):['exec', '--json', '--sandbox', sandbox === 'workspace-write' ? 'workspace-write' : 'read-only', '-c', 'approval_policy="never"', '--skip-git-repo-check', '--ephemeral', '-o', outFile];
    if(!session){
      if (cwd) args.push('-C', cwd);
      if (model) args.push('-m', model);
      args.push('-');
    }

    let threadId = null;
    let lastAgentText = '';
    let usage = null;
    let eventCount = 0;

    if (onProgress) onProgress({pct: 15, stage: sandbox === 'workspace-write' ? 'CODEX_WRITE_RUNNING' : 'CODEX_RUNNING'});
    try {
      const res = await runSubprocess({
        command: bin,
        args,
        cwd: cwd || process.cwd(),
        stdinText: prompt,
        timeoutMs,
        signal,
        onChunk: (stream, chunk) => {
          if (stream !== 'stdout') return;
          for (const line of chunk.split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed.startsWith('{')) continue;
            try {
              const ev = JSON.parse(trimmed);
              eventCount++;
              if (ev.type === 'thread.started' && ev.thread_id) threadId = ev.thread_id;
              if (ev.type === 'turn.completed' && ev.usage) usage = ev.usage;
              if (ev.item?.type === 'agent_message' && typeof ev.item.text === 'string') {
                lastAgentText = ev.item.text;
              }
              if (onProgress) {
                const pct = Math.min(90, 20 + eventCount * 8);
                onProgress({pct, stage: `CODEX_${String(ev.type || 'EVENT').toUpperCase().slice(0, 40)}`});
              }
            } catch { /* partial JSONL line */ }
          }
        },
      });

      let fileText = '';
      if (existsSync(outFile)) {
        try { fileText = readFileSync(outFile, 'utf8').trim(); } catch {}
      }
      // Session identity must be parsed from complete JSONL even when output-file exists.
      {
        for (const line of res.stdout.split(/\r?\n/)) {
          const t = line.trim();
          if (!t.startsWith('{')) continue;
          try {
            const ev = JSON.parse(t);
            if (ev.type === 'thread.started' && ev.thread_id) threadId = ev.thread_id;
            if (ev.type === 'turn.completed' && ev.usage) usage = ev.usage;
            if (ev.item?.type === 'agent_message' && typeof ev.item.text === 'string') lastAgentText = ev.item.text;
          } catch {}
        }
      }
      const finalText = fileText || lastAgentText;

      if (res.exitCode !== 0 || res.timedOut || res.aborted || !finalText) {
        const err = classifyProviderError({
          exitCode: res.exitCode || 1,
          spawnErrorCode: res.spawnErrorCode,
          stderr: res.stderr,
          stdout: res.stdout,
          timedOut: res.timedOut,
          aborted: res.aborted,
        });
        return {
          ok: false,
          provider: this.provider,
          model: model || 'codex-default',
          text: finalText,
          durationMs: res.durationMs,
          rawMeta: {thread_id: threadId, usage},
          error: err,
        };
      }
      if (onProgress) onProgress({pct: 95, stage: 'CODEX_COMPLETED'});
      return {
        ok: true,
        provider: this.provider,
        model: model || 'codex-default',
        text: finalText,
        durationMs: res.durationMs,
        rawMeta: {thread_id: threadId, usage},
        error: null,
      };
    } finally {
      try { rmSync(tmpDir, {recursive: true, force: true}); } catch {}
    }
  }
}

export class AntigravityAdapter {
  constructor({binary = null} = {}) {
    this.provider = 'antigravity';
    this.fixedBinary = binary || null;
    this.binary = this.fixedBinary || discoverCliBinaries()['antigravity'];
  }

  resolveBinary(forceRefresh = false) {
    if (this.fixedBinary) return this.fixedBinary;
    if (forceRefresh || !this.binary || !existsSync(this.binary)) {
      this.binary = discoverCliBinaries()['antigravity'];
    }
    return this.binary;
  }

  probe() {
    const bin = this.resolveBinary(true);
    const base = probeBinaryVersion(bin, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, executableVerified: false, binarySource: classifyBinarySource(bin), binary: bin, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    try {
      const out = execFileSync(bin, ['models'], {
        encoding: 'utf8',
        timeout: 15_000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        shell: isWindowsScript(bin),
      });
      const models = out.split(/\r?\n/).map(l => l.trim().split('\t')[0]).filter(Boolean);
      const ok = models.length > 0;
      return {
        provider: this.provider,
        installed: true,
        executableVerified: ok,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: ok,
        subscriptionMode: 'antigravity',
        availableModels: models.slice(0, 12),
        healthCode: ok ? 'OK' : 'AUTH_ERROR',
        message: ok ? `Antigravity (${models.length}개 모델 사용 가능)` : 'Antigravity 인증 필요',
      };
    } catch (err) {
      return {
        provider: this.provider,
        installed: true,
        executableVerified: false,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: false,
        healthCode: 'AUTH_ERROR',
        message: String(err?.stderr || err?.message || 'agy models failed').slice(0, 200),
      };
    }
  }

  async execute({prompt, cwd, model = '', effort = '', sandbox = 'read-only', timeoutMs = 240_000, signal = null, onProgress = null}) {
    const bin = this.resolveBinary(false);
    if (!bin || !existsSync(bin)) {
      const err = classifyProviderError({exitCode: 127, spawnErrorCode: 'ENOENT', stderr: 'CLI_UNAVAILABLE: agy binary missing'});
      return {ok: false, provider: this.provider, model: model || null, text: '', durationMs: 0, error: err};
    }
    const timeoutSec = Math.max(15, Math.ceil(timeoutMs / 1000));
    const args = [
      '--output-format', 'json',
      '--print-timeout', `${timeoutSec}s`,
      '--mode', sandbox === 'workspace-write' ? 'accept-edits' : 'auto',
    ];
    if (sandbox !== 'workspace-write') args.push('--sandbox');
    if (model) args.push('--model', model);
    if (effort) args.push('--effort', effort);
    if (cwd) args.push('--add-dir', cwd);

    // Avoid Windows CreateProcess 32KB CLI argument limit (ENAMETOOLONG) by staging large prompts to an isolated temp file
    let promptTmpDir = null;
    let printPrompt = String(prompt || '');
    if (printPrompt.length > 6000) {
      promptTmpDir = mkdtempSync(join(tmpdir(), 'rian-agy-prompt-'));
      const promptFile = join(promptTmpDir, 'task-prompt.md');
      writeFileSync(promptFile, printPrompt, 'utf8');
      args.push('--add-dir', promptTmpDir);
      printPrompt = `Read the complete task instructions from "${promptFile}" and execute them strictly within the workspace (${cwd || process.cwd()}).`;
    }
    args.push('--print', printPrompt);

    if (onProgress) onProgress({pct: 15, stage: sandbox === 'workspace-write' ? 'ANTIGRAVITY_WRITE_RUNNING' : 'ANTIGRAVITY_RUNNING'});
    try {
      const res = await runSubprocess({
        command: bin,
        args,
        cwd: cwd || process.cwd(),
        stdinText: null,
        timeoutMs: timeoutMs + 10_000,
        signal,
        onChunk: (stream, chunk) => {
          if (onProgress && chunk.trim()) onProgress({pct: 55, stage: stream === 'stderr' ? 'AGY_PROGRESS' : 'AGY_STREAMING'});
        },
      });

      let parsed = null;
      let text = res.stdout.trim();
      try {
        const trimmed = res.stdout.trim();
        if (trimmed.startsWith('{')) {
          parsed = JSON.parse(trimmed);
          text = parsed.result ?? parsed.response ?? parsed.text ?? parsed.output ?? parsed.content ?? text;
          if (typeof text !== 'string') text = JSON.stringify(text);
        }
      } catch { /* raw stdout fallback */ }

      const isError = res.exitCode !== 0 || res.timedOut || res.aborted || parsed?.is_error === true || !String(text || '').trim();
      if (isError) {
        const err = classifyProviderError({
          exitCode: res.exitCode || 1,
          spawnErrorCode: res.spawnErrorCode,
          stderr: res.stderr,
          stdout: res.stdout,
          timedOut: res.timedOut,
          aborted: res.aborted,
        });
        return {
          ok: false,
          provider: this.provider,
          model: model || parsed?.model || 'antigravity-default',
          text: String(text || '').trim(),
          durationMs: res.durationMs,
          rawMeta: parsed ? {conversation_id: parsed.conversation_id || parsed.session_id} : null,
          error: err,
        };
      }
      if (onProgress) onProgress({pct: 95, stage: 'ANTIGRAVITY_COMPLETED'});
      return {
        ok: true,
        provider: this.provider,
        model: model || parsed?.model || 'antigravity-default',
        text: String(text || '').trim(),
        durationMs: res.durationMs,
        rawMeta: parsed ? {conversation_id: parsed.conversation_id || parsed.session_id} : null,
        error: null,
      };
    } finally {
      if (promptTmpDir) {
        try { rmSync(promptTmpDir, {recursive: true, force: true}); } catch {}
      }
    }
  }
}

/**
 * Extensible bridge adapter for ChatGPT web, Claude web, and external MCP clients.
 * Posts a task ticket to the room/ProjectMemory and resolves when the external
 * client submits its result via the authenticated Room API or Collaboration MCP.
 */
export class ExternalBridgeAdapter {
  constructor({provider}) {
    this.provider = provider;
  }

  probe() {
    return {
      provider: this.provider,
      installed: true,
      binary: null,
      authOk: true,
      subscriptionMode: 'external-mcp-or-web-bridge',
      healthCode: 'OK',
      message: `${this.provider} 외부 연결 어댑터 준비됨 (Owner Center / MCP 승인 연동)`,
    };
  }

  async execute({onProgress = null}) {
    if (onProgress) onProgress({pct: 10, stage: 'AWAITING_EXTERNAL_SUBMISSION'});
    return {
      ok: false,
      provider: this.provider,
      model: this.provider,
      text: '',
      durationMs: 0,
      pendingExternal: true,
      error: {
        code: 'AWAITING_EXTERNAL_CLIENT',
        category: 'external_wait',
        retryable: true,
        handoffSuggested: false,
        summary: `${this.provider} 외부 클라이언트 응답 대기 중`,
      },
    };
  }
}

export class OllamaLocalAdapter {
  constructor({binary = null} = {}) {
    this.provider = 'ollama-local';
    this.fixedBinary = binary || null;
    this.binary = this.fixedBinary || discoverCliBinaries()['ollama-local'];
  }

  resolveBinary(forceRefresh = false) {
    if (this.fixedBinary) return this.fixedBinary;
    if (forceRefresh || !this.binary || !existsSync(this.binary)) {
      this.binary = discoverCliBinaries()['ollama-local'];
    }
    return this.binary;
  }

  probe() {
    const bin = this.resolveBinary(true);
    const base = probeBinaryVersion(bin, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, executableVerified: false, binarySource: classifyBinarySource(bin), binary: bin, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    try {
      const out = execFileSync(bin, ['list'], {
        encoding: 'utf8',
        timeout: 6000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        shell: isWindowsScript(bin),
      });
      const models = out.split(/\r?\n/).slice(1).map(l => l.trim().split(/\s+/)[0]).filter(Boolean);
      return {
        provider: this.provider,
        installed: true,
        executableVerified: models.length > 0,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: models.length > 0,
        subscriptionMode: 'local-ollama',
        availableModels: models.slice(0, 12),
        healthCode: models.length > 0 ? 'OK' : 'CLI_UNAVAILABLE',
        message: models.length > 0 ? `Ollama 로컬 (${models.length}개 모델 보유)` : 'Ollama 설치됨 · 승인된 로컬 모델 없음',
      };
    } catch (err) {
      return {
        provider: this.provider,
        installed: true,
        executableVerified: false,
        binarySource: classifyBinarySource(bin),
        binary: bin,
        version: base.version,
        authOk: false,
        healthCode: 'CLI_UNAVAILABLE',
        message: String(err?.stderr || err?.message || 'Ollama 데몬 미실행').slice(0, 180),
      };
    }
  }

  async execute({prompt, model = '', timeoutMs = 120_000, signal = null, onProgress = null}) {
    const bin = this.resolveBinary(false);
    if (!bin || !existsSync(bin)) {
      return {ok: false, provider: this.provider, model: model || null, text: '', durationMs: 0, error: classifyProviderError({exitCode: 127, spawnErrorCode: 'ENOENT', stderr: 'CLI_UNAVAILABLE: ollama binary missing'})};
    }
    if (!model) {
      return {ok: false, provider: this.provider, model: null, text: '', durationMs: 0, error: {code: 'MODEL_REQUIRED', category: 'error', retryable: false, handoffSuggested: true, summary: 'Ollama 로컬 실행에는 승인된 모델 지정이 필요합니다'}};
    }
    if (onProgress) onProgress({pct: 15, stage: 'OLLAMA_RUNNING'});
    const res = await runSubprocess({
      command: bin,
      args: ['run', model],
      cwd: process.cwd(),
      stdinText: prompt,
      timeoutMs,
      signal,
    });
    const text = res.stdout.trim();
    if (res.exitCode !== 0 || res.timedOut || res.aborted || !text) {
      return {ok: false, provider: this.provider, model, text, durationMs: res.durationMs, error: classifyProviderError(res)};
    }
    if (onProgress) onProgress({pct: 95, stage: 'OLLAMA_COMPLETED'});
    return {ok: true, provider: this.provider, model, text, durationMs: res.durationMs, rawMeta: null, error: null};
  }
}

export function createDefaultAdapterRegistry(overrides = {}) {
  const registry = new Map([
    ['claude-code', new ClaudeCodeAdapter()],
    ['codex', new CodexAdapter()],
    ['antigravity', new AntigravityAdapter()],
    ['ollama-local', new OllamaLocalAdapter()],
    ['chatgpt-web', new ExternalBridgeAdapter({provider: 'chatgpt-web'})],
    ['claude-web', new ExternalBridgeAdapter({provider: 'claude-web'})],
    ['gemini-web', new ExternalBridgeAdapter({provider: 'gemini-web'})],
    ['mcp-external', new ExternalBridgeAdapter({provider: 'mcp-external'})],
  ]);
  for (const [k, v] of Object.entries(overrides)) {
    registry.set(k, v);
  }
  return registry;
}

export function probeAllAdapters(registry = createDefaultAdapterRegistry()) {
  const out = {};
  for (const [provider, adapter] of registry.entries()) {
    out[provider] = adapter.probe();
  }
  return out;
}
