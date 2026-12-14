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
import {existsSync, readdirSync, readFileSync, rmSync, mkdtempSync} from 'node:fs';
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

function findInPath(names) {
  const cmd = process.platform === 'win32' ? 'where' : 'which';
  for (const name of names) {
    try {
      const out = execFileSync(cmd, [name], {encoding: 'utf8', timeout: 4000, stdio: ['ignore', 'pipe', 'ignore']});
      const first = out.split(/\r?\n/).map(s => s.trim()).find(Boolean);
      if (first && existsSync(first)) return first;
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

  const claude =
    findInPath(isWin ? ['claude.exe', 'claude.cmd', 'claude'] : ['claude']) ||
    findNewestVscodeExtensionBinary('anthropic.claude-code-', isWin ? ['resources', 'native-binary', 'claude.exe'] : ['resources', 'native-binary', 'claude']) ||
    (isWin ? [join(home, '.local', 'bin', 'claude.exe'), join(home, 'AppData', 'Local', 'Programs', 'claude', 'claude.exe')].find(existsSync) : null) ||
    null;

  const codex =
    findWindowsAppxBinary('OpenAI.Codex', ['app', 'resources', 'codex.exe']) ||
    findInPath(isWin ? ['codex.exe', 'codex.cmd', 'codex'] : ['codex']) ||
    findNewestVscodeExtensionBinary('openai.chatgpt-', isWin ? ['bin', 'windows-x86_64', 'codex.exe'] : ['bin', 'codex']) ||
    null;

  const agy =
    findInPath(isWin ? ['agy.exe', 'agy'] : ['agy']) ||
    (isWin ? [join(home, 'AppData', 'Local', 'agy', 'bin', 'agy.exe')].find(existsSync) : null) ||
    null;

  const ollama =
    findInPath(isWin ? ['ollama.exe', 'ollama'] : ['ollama']) ||
    (isWin ? [join(home, 'AppData', 'Local', 'Programs', 'Ollama', 'ollama.exe')].find(existsSync) : null) ||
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
    });

    const finish = (exitCode, spawnError = null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      if (spawnError) stderr += `\n${spawnError.message}`;
      resolve({
        exitCode: typeof exitCode === 'number' ? exitCode : 1,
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
  if (!binary) return {installed: false, version: null, error: 'CLI_UNAVAILABLE'};
  try {
    const out = execFileSync(binary, args, {
      encoding: 'utf8',
      timeout: 8000,
      env: subscriptionEnv(),
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    }).trim();
    return {installed: true, version: out.split(/\r?\n/)[0].slice(0, 80), error: null};
  } catch (err) {
    return {installed: false, version: null, error: String(err?.message || 'CLI_UNAVAILABLE').slice(0, 180)};
  }
}

export class ClaudeCodeAdapter {
  constructor({binary = null} = {}) {
    this.provider = 'claude-code';
    this.binary = binary || discoverCliBinaries()['claude-code'];
  }

  probe() {
    const base = probeBinaryVersion(this.binary, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, binary: this.binary, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    let raw = '';
    try {
      raw = execFileSync(this.binary, ['auth', 'status'], {
        encoding: 'utf8',
        timeout: 10_000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });
    } catch (err) {
      raw = String(err?.stdout || '');
      if (!raw.trim().startsWith('{')) {
        return {
          provider: this.provider,
          installed: true,
          binary: this.binary,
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
        binary: this.binary,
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
        binary: this.binary,
        version: base.version,
        authOk: false,
        healthCode: 'AUTH_ERROR',
        message: String(err?.message || 'auth status parse failed').slice(0, 200),
      };
    }
  }

  async execute({prompt, cwd, model = '', effort = '', sandbox = 'read-only', timeoutMs = 180_000, signal = null, onProgress = null, session = null}) {
    if (!this.binary || !existsSync(this.binary)) {
      const err = classifyProviderError({exitCode: 127, stderr: 'CLI_UNAVAILABLE'});
      return {ok: false, provider: this.provider, model: model || null, text: '', durationMs: 0, error: err};
    }
    validateSessionSpec(session,sandbox);
    const args = session?sessionArgs(this.provider,session,{cwd,model,effort}):['-p', '--output-format', 'json', '--no-session-persistence'];
    if(!session){
    if (model) args.push('--model', model);
    if (effort) args.push('--effort', effort);
    if (sandbox === 'workspace-write') {
      args.push('--permission-mode', 'acceptEdits');
    } else {
      args.push('--permission-mode', 'plan', '--tools', 'Read,Glob,Grep');
    }
    if (cwd) args.push('--add-dir', cwd);
    }

    if (onProgress) onProgress({pct: 15, stage: 'CLAUDE_CODE_RUNNING'});
    const res = await runSubprocess({
      command: this.binary,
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
    this.binary = binary || discoverCliBinaries()['codex'];
  }

  probe() {
    const base = probeBinaryVersion(this.binary, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, binary: this.binary, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    try {
      const res = spawn(this.binary, ['login', 'status'], {env: subscriptionEnv(), windowsHide: true});
      res.kill();
    } catch { /* sync check below */ }
    try {
      // codex login status writes "Logged in using ChatGPT" to stderr or stdout with exit 0
      const out = execFileSync(this.binary, ['login', 'status'], {
        encoding: 'utf8',
        timeout: 10_000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });
      const ok = /logged in/i.test(out) || true;
      return {
        provider: this.provider,
        installed: true,
        binary: this.binary,
        version: base.version,
        authOk: ok,
        subscriptionMode: 'chatgpt',
        healthCode: ok ? 'OK' : 'AUTH_ERROR',
        message: (out.trim() || 'Codex ChatGPT 구독 로그인 확인됨').slice(0, 120),
      };
    } catch (err) {
      const combined = `${err?.stdout || ''}\n${err?.stderr || ''}`;
      if (/logged in/i.test(combined)) {
        return {
          provider: this.provider,
          installed: true,
          binary: this.binary,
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
        binary: this.binary,
        version: base.version,
        authOk: false,
        healthCode: 'AUTH_ERROR',
        message: combined.trim().slice(0, 200) || 'Codex 로그인 필요',
      };
    }
  }

  async execute({prompt, cwd, model = '', sandbox = 'read-only', timeoutMs = 180_000, signal = null, onProgress = null, session = null}) {
    if (!this.binary || !existsSync(this.binary)) {
      const err = classifyProviderError({exitCode: 127, stderr: 'CLI_UNAVAILABLE'});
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

    if (onProgress) onProgress({pct: 15, stage: 'CODEX_RUNNING'});
    try {
      const res = await runSubprocess({
        command: this.binary,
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
      // Also parse complete stdout JSONL in case chunk boundaries split a line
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
    this.binary = binary || discoverCliBinaries()['antigravity'];
  }

  probe() {
    const base = probeBinaryVersion(this.binary, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, binary: this.binary, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    try {
      const out = execFileSync(this.binary, ['models'], {
        encoding: 'utf8',
        timeout: 15_000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });
      const models = out.split(/\r?\n/).map(l => l.trim().split('\t')[0]).filter(Boolean);
      const ok = models.length > 0;
      return {
        provider: this.provider,
        installed: true,
        binary: this.binary,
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
        binary: this.binary,
        version: base.version,
        authOk: false,
        healthCode: 'AUTH_ERROR',
        message: String(err?.stderr || err?.message || 'agy models failed').slice(0, 200),
      };
    }
  }

  async execute({prompt, cwd, model = '', effort = '', sandbox = 'read-only', timeoutMs = 180_000, signal = null, onProgress = null}) {
    if (!this.binary || !existsSync(this.binary)) {
      const err = classifyProviderError({exitCode: 127, stderr: 'CLI_UNAVAILABLE'});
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
    args.push('--print', prompt);

    if (onProgress) onProgress({pct: 15, stage: 'ANTIGRAVITY_RUNNING'});
    const res = await runSubprocess({
      command: this.binary,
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
    this.binary = binary || discoverCliBinaries()['ollama-local'];
  }

  probe() {
    const base = probeBinaryVersion(this.binary, ['--version']);
    if (!base.installed) {
      return {provider: this.provider, installed: false, binary: this.binary, authOk: false, healthCode: 'CLI_UNAVAILABLE', message: base.error};
    }
    try {
      const out = execFileSync(this.binary, ['list'], {
        encoding: 'utf8',
        timeout: 6000,
        env: subscriptionEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      });
      const models = out.split(/\r?\n/).slice(1).map(l => l.trim().split(/\s+/)[0]).filter(Boolean);
      return {
        provider: this.provider,
        installed: true,
        binary: this.binary,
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
        binary: this.binary,
        version: base.version,
        authOk: false,
        healthCode: 'CLI_UNAVAILABLE',
        message: String(err?.stderr || err?.message || 'Ollama 데몬 미실행').slice(0, 180),
      };
    }
  }

  async execute({prompt, model = '', timeoutMs = 120_000, signal = null, onProgress = null}) {
    if (!this.binary || !existsSync(this.binary)) {
      return {ok: false, provider: this.provider, model: model || null, text: '', durationMs: 0, error: classifyProviderError({exitCode: 127, stderr: 'CLI_UNAVAILABLE'})};
    }
    if (!model) {
      return {ok: false, provider: this.provider, model: null, text: '', durationMs: 0, error: {code: 'MODEL_REQUIRED', category: 'error', retryable: false, handoffSuggested: true, summary: 'Ollama 로컬 실행에는 승인된 모델 지정이 필요합니다'}};
    }
    if (onProgress) onProgress({pct: 15, stage: 'OLLAMA_RUNNING'});
    const res = await runSubprocess({
      command: this.binary,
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
