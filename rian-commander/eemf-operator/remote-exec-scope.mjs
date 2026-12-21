/**
 * RIAN Commander V2 — Remote Execution, File Write, Program Launch & Business Website Control Scope.
 *
 * Defense-in-depth policy validator shared by LongJobKinds, LongJobQueue, and OwnerCenter.
 * Never revives legacy gateway approvals: every operation is strictly bounded, audited,
 * and requires V2 Permission Center approval (or an owner-approved Scoped Execution Grant).
 *
 * Hard-blocked business-site operations (never approvable via this scope):
 *   - Customer / reporter / inspector signatures
 *   - Sending emails (/mail/send, /mail/manual)
 *   - Deleting existing reports (DELETE / action=delete)
 *   - Arbitrary completion / closing status changes (status=completed|closed)
 */
import {createHash} from 'node:crypto';

export const REMOTE_EXEC_KINDS = Object.freeze([
  'exec.command',
  'file.write',
  'app.launch',
  'web.site',
]);

export const WEB_SITE_ACTIONS = Object.freeze([
  'open',
  'list',
  'read',
  'inspect_form',
  'fill_draft',
  'preview',
  'submit',
  'verify',
]);

export const WEB_SITE_READ_ACTIONS = Object.freeze([
  'open',
  'list',
  'read',
  'inspect_form',
  'preview',
  'verify',
]);

export const REMOTE_EXEC_LIMITS = Object.freeze({
  maxArgv: 25,
  maxArgLen: 500,
  maxTimeoutSeconds: 300,
  maxFileBytes: 64 * 1024,
  maxPurposeLen: 240,
  maxAllowedPaths: 16,
  maxAllowedOrigins: 16,
  maxGrantMinutes: 1440,
  maxGrantRuns: 50,
  maxAttachments: 5,
  maxPayloadBytes: 48 * 1024,
});

const sha = v => createHash('sha256').update(typeof v === 'string' ? v : JSON.stringify(v)).digest('hex');

const SENSITIVE_PATH_PATTERNS = [
  /(?:^|[\\/])\.ssh(?:[\\/]|$)/i,
  /(?:^|[\\/])\.gnupg(?:[\\/]|$)/i,
  /(?:^|[\\/])\.aws(?:[\\/]|$)/i,
  /(?:^|[\\/])\.rian(?:[\\/]|$)/i,
  /(?:^|[\\/])\.railway(?:[\\/]|$)/i,
  /(?:^|[\\/])google[\\/]chrome[\\/]user data(?:[\\/]|$)/i,
  /(?:^|[\\/])microsoft[\\/]edge[\\/]user data(?:[\\/]|$)/i,
  /^c:[\\/]windows(?:[\\/]|$)/i,
  /^c:[\\/]program files(?: \(x86\))?(?:[\\/]|$)/i,
  /^\/(?:etc|proc|sys|dev|boot|root)(?:\/|$)/i,
  /(?:^|[\\/])(?:cookies|login data|web data|local state|id_rsa|id_ed25519|\.env(?:\.[^\\/]+)?)$/i,
];

const FORBIDDEN_WEB_PATH_PATTERNS = [
  /\/mail\/(?:send|manual)\b/i,
  /\/inspection\/(?:sign|inspector-sign|invite|reporter-invite|external-signed-copy|reopen)\b/i,
  /\/inspection-(?:reporter-)?sign\b/i,
  /\/auth\/(?:change-password|recover|register)\b/i,
  /\/delete\b/i,
];

const FORBIDDEN_STATUS_VALUES = new Set(['completed', 'closed', 'deleted', 'signed']);

const SHELL_INTERPRETER_BLOCK = new Set([
  'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe',
  'bash', 'sh', 'zsh', 'wscript', 'wscript.exe', 'cscript', 'cscript.exe',
  'mshta', 'mshta.exe', 'rundll32', 'rundll32.exe', 'reg', 'reg.exe',
  'regedit', 'regedit.exe', 'schtasks', 'schtasks.exe', 'sc', 'sc.exe',
]);

function check(ok, code = 'INVALID_PARAMS') {
  if (!ok) throw Error(code);
}

function cleanString(value, {min = 1, max = 500, allowNewlines = false, code = 'INVALID_PARAMS'} = {}) {
  check(typeof value === 'string', code);
  if (!allowNewlines) check(!/[\x00-\x1f\x7f]/.test(value), code);
  else check(!value.includes('\0'), code);
  const trimmed = allowNewlines ? value : value.trim();
  check(trimmed.length >= min && trimmed.length <= max, code);
  return trimmed;
}

export function canonicalizeFsPath(rawPath, code = 'INVALID_PATH') {
  const text = cleanString(rawPath, {min: 2, max: 320, code});
  check(!text.includes('..'), 'PATH_TRAVERSAL_DENIED');
  check(!/[<>"|?*]/.test(text), code);
  // Normalize Windows drive letter & separators for canonical comparison
  const isWin = /^[A-Za-z]:[\\/]/.test(text);
  const isPosix = text.startsWith('/');
  check(isWin || isPosix, 'ABSOLUTE_PATH_REQUIRED');
  let norm;
  if (isWin) {
    norm = text.replace(/\//g, '\\').replace(/\\+/g, '\\');
    norm = norm[0].toUpperCase() + norm.slice(1);
    if (norm.length > 3) norm = norm.replace(/\\+$/, '');
  } else {
    norm = text.replace(/\/+/g, '/');
    if (norm.length > 1) norm = norm.replace(/\/+$/, '');
  }
  const segments = norm.split(/[\\/]/);
  check(!segments.some(s => s === '.' || s === '..'), 'PATH_TRAVERSAL_DENIED');
  for (const pat of SENSITIVE_PATH_PATTERNS) {
    check(!pat.test(norm), 'SENSITIVE_PATH_DENIED');
  }
  return norm;
}

export function pathWithinAllowed(targetPath, allowedPaths = []) {
  if (!Array.isArray(allowedPaths) || !allowedPaths.length) return false;
  const target = canonicalizeFsPath(targetPath);
  const win = /^[A-Za-z]:\\/.test(target);
  const cmpTarget = win ? target.toLowerCase() : target;
  for (const rootRaw of allowedPaths) {
    let root;
    try { root = canonicalizeFsPath(rootRaw); } catch { continue; }
    const cmpRoot = win ? root.toLowerCase() : root;
    const sep = win ? '\\' : '/';
    if (cmpTarget === cmpRoot || cmpTarget.startsWith(cmpRoot.endsWith(sep) ? cmpRoot : cmpRoot + sep)) {
      return true;
    }
  }
  return false;
}

export function canonicalizeOrigin(rawOrigin, {allowLoopback = false} = {}) {
  const text = cleanString(rawOrigin, {min: 8, max: 160, code: 'INVALID_ORIGIN'});
  let u;
  try { u = new URL(text); } catch { throw Error('INVALID_ORIGIN'); }
  check(!u.username && !u.password, 'INVALID_ORIGIN');
  check(u.pathname === '/' && !u.search && !u.hash, 'ORIGIN_ONLY_REQUIRED');
  const isHttps = u.protocol === 'https:';
  const isLoopback = allowLoopback && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost');
  check(isHttps || isLoopback, 'HTTPS_ORIGIN_REQUIRED');
  check(!/^(169\.254\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(u.hostname), 'PRIVATE_ORIGIN_DENIED');
  return u.origin;
}

function assertNoForbiddenWebPayload(value, depth = 0) {
  check(depth <= 10, 'WEB_PAYLOAD_TOO_DEEP');
  if (value === null || value === undefined || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoForbiddenWebPayload(item, depth + 1);
    return;
  }
  for (const [k, v] of Object.entries(value)) {
    const lowKey = k.toLowerCase();
    if (lowKey === 'method' && typeof v === 'string' && v.toUpperCase() === 'DELETE') {
      throw Error('WEB_FORBIDDEN_DELETE');
    }
    if (lowKey === 'status' && typeof v === 'string' && FORBIDDEN_STATUS_VALUES.has(v.toLowerCase())) {
      throw Error('WEB_FORBIDDEN_STATUS_TRANSITION');
    }
    if (/^(?:signature|customer_?sign|inspector_?sign|send_?mail|delete_?report)$/i.test(lowKey) && v) {
      throw Error('WEB_FORBIDDEN_ACTION');
    }
    assertNoForbiddenWebPayload(v, depth + 1);
  }
}

export function validateExecCommandParams(p) {
  check(p && typeof p === 'object' && !Array.isArray(p), 'INVALID_PARAMS');
  const allowed = ['argv', 'cwd', 'timeoutSeconds', 'purpose'];
  check(!Object.keys(p).some(k => !allowed.includes(k)), 'INVALID_PARAMS');
  check(Array.isArray(p.argv) && p.argv.length >= 1 && p.argv.length <= REMOTE_EXEC_LIMITS.maxArgv, 'INVALID_ARGV');
  const argv = p.argv.map(x => cleanString(x, {min: 1, max: REMOTE_EXEC_LIMITS.maxArgLen, code: 'INVALID_ARGV'}));
  const exe = argv[0].split(/[\\/]/).pop().toLowerCase();
  check(!SHELL_INTERPRETER_BLOCK.has(exe), 'SHELL_INTERPRETER_BLOCKED');
  const cwd = canonicalizeFsPath(p.cwd, 'INVALID_CWD');
  const timeoutSeconds = p.timeoutSeconds === undefined ? 60 : p.timeoutSeconds;
  check(Number.isInteger(timeoutSeconds) && timeoutSeconds >= 1 && timeoutSeconds <= REMOTE_EXEC_LIMITS.maxTimeoutSeconds, 'INVALID_TIMEOUT');
  const purpose = cleanString(p.purpose, {min: 2, max: REMOTE_EXEC_LIMITS.maxPurposeLen, code: 'INVALID_PURPOSE'});
  return {argv, cwd, timeoutSeconds, purpose};
}

export function validateFileWriteParams(p) {
  check(p && typeof p === 'object' && !Array.isArray(p), 'INVALID_PARAMS');
  const allowed = ['path', 'content', 'overwrite', 'createParents', 'expectedSha256', 'purpose'];
  check(!Object.keys(p).some(k => !allowed.includes(k)), 'INVALID_PARAMS');
  const path = canonicalizeFsPath(p.path, 'INVALID_PATH');
  check(typeof p.content === 'string' && !p.content.includes('\0'), 'INVALID_CONTENT');
  check(Buffer.byteLength(p.content, 'utf8') <= REMOTE_EXEC_LIMITS.maxFileBytes, 'CONTENT_TOO_LARGE');
  const overwrite = p.overwrite === true;
  const createParents = p.createParents === true;
  if (p.expectedSha256 !== undefined && p.expectedSha256 !== null) {
    check(typeof p.expectedSha256 === 'string' && /^[a-f0-9]{64}$/i.test(p.expectedSha256), 'INVALID_SHA256');
  }
  const purpose = cleanString(p.purpose, {min: 2, max: REMOTE_EXEC_LIMITS.maxPurposeLen, code: 'INVALID_PURPOSE'});
  return {
    path,
    content: p.content,
    overwrite,
    createParents,
    ...(p.expectedSha256 ? {expectedSha256: p.expectedSha256.toLowerCase()} : {}),
    purpose,
  };
}

export function validateAppLaunchParams(p) {
  check(p && typeof p === 'object' && !Array.isArray(p), 'INVALID_PARAMS');
  const allowed = ['program', 'args', 'cwd', 'wait', 'timeoutSeconds', 'purpose'];
  check(!Object.keys(p).some(k => !allowed.includes(k)), 'INVALID_PARAMS');
  const program = cleanString(p.program, {min: 1, max: 64, code: 'INVALID_PROGRAM'});
  check(/^[A-Za-z0-9._-]+$/.test(program), 'INVALID_PROGRAM');
  check(!SHELL_INTERPRETER_BLOCK.has(program.toLowerCase()), 'SHELL_INTERPRETER_BLOCKED');
  const rawArgs = p.args === undefined ? [] : p.args;
  check(Array.isArray(rawArgs) && rawArgs.length <= REMOTE_EXEC_LIMITS.maxArgv, 'INVALID_ARGS');
  const args = rawArgs.map(x => cleanString(x, {min: 0, max: REMOTE_EXEC_LIMITS.maxArgLen, code: 'INVALID_ARGS'}));
  const cwd = p.cwd !== undefined && p.cwd !== null && p.cwd !== '' ? canonicalizeFsPath(p.cwd, 'INVALID_CWD') : undefined;
  const wait = p.wait !== false;
  const timeoutSeconds = p.timeoutSeconds === undefined ? 60 : p.timeoutSeconds;
  check(Number.isInteger(timeoutSeconds) && timeoutSeconds >= 1 && timeoutSeconds <= REMOTE_EXEC_LIMITS.maxTimeoutSeconds, 'INVALID_TIMEOUT');
  const purpose = cleanString(p.purpose, {min: 2, max: REMOTE_EXEC_LIMITS.maxPurposeLen, code: 'INVALID_PURPOSE'});
  return {program, args, ...(cwd ? {cwd} : {}), wait, timeoutSeconds, purpose};
}

export function validateWebSiteParams(p, {allowLoopbackOrigins = false} = {}) {
  check(p && typeof p === 'object' && !Array.isArray(p), 'INVALID_PARAMS');
  const allowed = ['origin', 'action', 'path', 'query', 'payload', 'previewPlanHash', 'attachmentPaths', 'purpose'];
  check(!Object.keys(p).some(k => !allowed.includes(k)), 'INVALID_PARAMS');
  const origin = canonicalizeOrigin(p.origin, {allowLoopback: allowLoopbackOrigins});
  const action = cleanString(p.action, {min: 2, max: 32, code: 'INVALID_WEB_ACTION'});
  check(WEB_SITE_ACTIONS.includes(action), 'WEB_ACTION_NOT_ALLOWED');
  let path = '/';
  if (p.path !== undefined && p.path !== null && p.path !== '') {
    path = cleanString(p.path, {min: 1, max: 240, code: 'INVALID_WEB_PATH'});
    check(path.startsWith('/') && !path.startsWith('//') && !path.includes('..'), 'INVALID_WEB_PATH');
    for (const pat of FORBIDDEN_WEB_PATH_PATTERNS) {
      check(!pat.test(path), 'WEB_FORBIDDEN_PATH');
    }
  }
  let query;
  if (p.query !== undefined && p.query !== null) {
    check(typeof p.query === 'object' && !Array.isArray(p.query), 'INVALID_WEB_QUERY');
    const keys = Object.keys(p.query);
    check(keys.length <= 20, 'INVALID_WEB_QUERY');
    query = {};
    for (const k of keys) {
      check(/^[A-Za-z0-9_.-]{1,48}$/.test(k), 'INVALID_WEB_QUERY');
      const v = p.query[k];
      check(typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean', 'INVALID_WEB_QUERY');
      query[k] = String(v).slice(0, 200);
    }
  }
  let payload;
  if (p.payload !== undefined && p.payload !== null) {
    check(typeof p.payload === 'object' && !Array.isArray(p.payload), 'INVALID_WEB_PAYLOAD');
    const raw = JSON.stringify(p.payload);
    check(Buffer.byteLength(raw, 'utf8') <= REMOTE_EXEC_LIMITS.maxPayloadBytes, 'WEB_PAYLOAD_TOO_LARGE');
    assertNoForbiddenWebPayload(p.payload);
    payload = p.payload;
  }
  let previewPlanHash;
  if (p.previewPlanHash !== undefined && p.previewPlanHash !== null && p.previewPlanHash !== '') {
    previewPlanHash = cleanString(p.previewPlanHash, {min: 8, max: 128, code: 'INVALID_PLAN_HASH'});
    check(/^[A-Za-z0-9_.:-]+$/.test(previewPlanHash), 'INVALID_PLAN_HASH');
  }
  if (action === 'submit') {
    check(Boolean(previewPlanHash || payload), 'WEB_SUBMIT_REQUIRES_PREVIEW_OR_PAYLOAD');
  }
  const isReadOnlyAction = WEB_SITE_READ_ACTIONS.includes(action);
  if (payload && payload.uploadViaApi === true) {
    check(action === 'submit', 'WEB_UPLOAD_NOT_ALLOWED_IN_ACTION');
  }
  let attachmentPaths;
  if (p.attachmentPaths !== undefined && p.attachmentPaths !== null) {
    check(Array.isArray(p.attachmentPaths) && p.attachmentPaths.length <= REMOTE_EXEC_LIMITS.maxAttachments, 'INVALID_ATTACHMENTS');
    if (p.attachmentPaths.length > 0) {
      check(!isReadOnlyAction, 'WEB_READONLY_ATTACHMENTS_FORBIDDEN');
    }
    attachmentPaths = p.attachmentPaths.map(ap => canonicalizeFsPath(ap, 'INVALID_ATTACHMENT_PATH'));
  }
  const purpose = cleanString(p.purpose, {min: 2, max: REMOTE_EXEC_LIMITS.maxPurposeLen, code: 'INVALID_PURPOSE'});
  return {
    origin,
    action,
    path,
    ...(query ? {query} : {}),
    ...(payload ? {payload} : {}),
    ...(previewPlanHash ? {previewPlanHash} : {}),
    ...(attachmentPaths && attachmentPaths.length ? {attachmentPaths} : {}),
    purpose,
  };
}

export function validateScopedGrantScope(scope, {allowLoopbackOrigins = false} = {}) {
  check(scope && typeof scope === 'object' && !Array.isArray(scope), 'INVALID_SCOPED_GRANT');
  const allowedKeys = ['allowedKinds', 'allowedPaths', 'allowedOrigins', 'allowSubmit', 'allowUpload', 'ttlMinutes', 'maxRuns', 'label'];
  check(!Object.keys(scope).some(k => !allowedKeys.includes(k)), 'INVALID_SCOPED_GRANT');
  check(Array.isArray(scope.allowedKinds) && scope.allowedKinds.length >= 1 && scope.allowedKinds.length <= REMOTE_EXEC_KINDS.length, 'INVALID_SCOPED_KINDS');
  const allowedKinds = [...new Set(scope.allowedKinds)];
  check(allowedKinds.every(k => REMOTE_EXEC_KINDS.includes(k)), 'INVALID_SCOPED_KINDS');

  const rawPaths = scope.allowedPaths ?? [];
  check(Array.isArray(rawPaths) && rawPaths.length <= REMOTE_EXEC_LIMITS.maxAllowedPaths, 'INVALID_SCOPED_PATHS');
  const allowedPaths = [...new Set(rawPaths.map(p => canonicalizeFsPath(p, 'INVALID_SCOPED_PATHS')))];

  const rawOrigins = scope.allowedOrigins ?? [];
  check(Array.isArray(rawOrigins) && rawOrigins.length <= REMOTE_EXEC_LIMITS.maxAllowedOrigins, 'INVALID_SCOPED_ORIGINS');
  const allowedOrigins = [...new Set(rawOrigins.map(o => canonicalizeOrigin(o, {allowLoopback: allowLoopbackOrigins})))];

  const needsPath = allowedKinds.some(k => k === 'exec.command' || k === 'file.write' || k === 'app.launch') || scope.allowUpload === true;
  if (needsPath) check(allowedPaths.length >= 1, 'SCOPED_PATHS_REQUIRED');
  if (allowedKinds.includes('web.site')) check(allowedOrigins.length >= 1, 'SCOPED_ORIGINS_REQUIRED');

  const allowSubmit = scope.allowSubmit === true;
  const allowUpload = scope.allowUpload === true;
  const ttlMinutes = scope.ttlMinutes;
  const maxRuns = scope.maxRuns;
  check(Number.isInteger(ttlMinutes) && ttlMinutes >= 1 && ttlMinutes <= REMOTE_EXEC_LIMITS.maxGrantMinutes, 'INVALID_SCOPED_TTL');
  check(Number.isInteger(maxRuns) && maxRuns >= 1 && maxRuns <= REMOTE_EXEC_LIMITS.maxGrantRuns, 'INVALID_SCOPED_RUNS');
  const label = scope.label ? cleanString(scope.label, {min: 1, max: 120, code: 'INVALID_SCOPED_LABEL'}) : 'V2 범위 승인';

  return {
    allowedKinds: allowedKinds.sort(),
    allowedPaths: allowedPaths.sort(),
    allowedOrigins: allowedOrigins.sort(),
    allowSubmit,
    allowUpload,
    ttlMinutes,
    maxRuns,
    label,
  };
}

export function scopedGrantAllows(grant, {deviceId, kind, params}) {
  if (!grant || grant.state !== 'ACTIVE') return false;
  if (grant.device !== deviceId) return false;
  if (!Number.isInteger(grant.runs_left) || grant.runs_left <= 0) return false;
  const kinds = Array.isArray(grant.allowed_kinds) ? grant.allowed_kinds : JSON.parse(grant.allowed_kinds || '[]');
  if (!kinds.includes(kind)) return false;
  const paths = Array.isArray(grant.allowed_paths) ? grant.allowed_paths : JSON.parse(grant.allowed_paths || '[]');
  const origins = Array.isArray(grant.allowed_origins) ? grant.allowed_origins : JSON.parse(grant.allowed_origins || '[]');

  if (kind === 'exec.command') {
    return pathWithinAllowed(params.cwd, paths);
  }
  if (kind === 'file.write') {
    return pathWithinAllowed(params.path, paths);
  }
  if (kind === 'app.launch') {
    return params.cwd ? pathWithinAllowed(params.cwd, paths) : paths.length > 0;
  }
  if (kind === 'web.site') {
    if (!origins.includes(params.origin)) return false;
    if (params.action === 'submit' && !grant.allow_submit) return false;
    if (Array.isArray(params.attachmentPaths) && params.attachmentPaths.length) {
      if (!grant.allow_upload) return false;
      if (!params.attachmentPaths.every(ap => pathWithinAllowed(ap, paths))) return false;
    }
    if (params.payload?.uploadViaApi === true && !grant.allow_upload) return false;
    return true;
  }
  return false;
}

export function scopedGrantDigest(req, chosenScope) {
  return sha(JSON.stringify({
    kind: 'rian-scoped-exec-grant-v1',
    id: req.request_id,
    tenant: req.tenant,
    owner: req.owner,
    device: req.device,
    client_ref: req.client_ref,
    scope: chosenScope,
  }));
}
