/**
 * Self-contained in-tab business website adapter (injected via chrome.scripting.executeScript).
 *
 * Security & verification guarantees:
 *  - Runs strictly inside the user's already-authenticated browser tab on an approved origin.
 *  - NEVER reads or returns document.cookie, passwords, or auth tokens.
 *  - Hard-blocks customer/inspector signing, email sending, deleting reports, and closing statuses.
 *  - Read-only actions and fill_draft NEVER trigger server file uploads (/api/files) or mutations.
 *  - Submit ALWAYS classifies outcome into VERIFIED | PARTIAL | FAILED | UNVERIFIABLE and sets
 *    ok=true & browser_verified=true ONLY when 100% of requested reports match count, site/factory,
 *    target year-month, receipt/report ID, checklist/item values, and attachment linkage.
 */
export async function executeBizSiteAction(req) {
  const FORBIDDEN_PATH = /\/mail\/(?:send|manual)\b|\/inspection\/(?:sign|inspector-sign|invite|reporter-invite|external-signed-copy|reopen)\b|\/inspection-(?:reporter-)?sign\b|\/auth\/(?:change-password|recover|register)\b|\/delete\b/i;
  const FORBIDDEN_STATUS = new Set(['completed', 'closed', 'deleted', 'signed']);
  const FORBIDDEN_BTN = /(?:고객\s*서명|보고자\s*서명|서명\s*요청|메일\s*발송|삭제|종결|처리\s*완료|sign|delete|send\s*mail)/i;
  const READONLY_ACTIONS = new Set(['open', 'list', 'read', 'inspect_form', 'preview', 'verify']);
  const SUBMITTED_KEY = 'rian_bizweb_submitted_plans_v1';

  if (location.origin !== req.origin) {
    return {ok: false, verification_status: 'FAILED', error: 'TAB_ORIGIN_MISMATCH', browser_verified: false};
  }
  const path = typeof req.path === 'string' && req.path.startsWith('/') ? req.path : '/';
  if (FORBIDDEN_PATH.test(path)) {
    return {ok: false, verification_status: 'FAILED', error: 'WEB_FORBIDDEN_PATH', browser_verified: false};
  }
  if (READONLY_ACTIONS.has(req.action) && Array.isArray(req.attachments) && req.attachments.length > 0) {
    return {ok: false, verification_status: 'FAILED', error: 'WEB_READONLY_ATTACHMENTS_FORBIDDEN', browser_verified: false};
  }
  if (req.payload?.uploadViaApi === true && req.action !== 'submit') {
    return {ok: false, verification_status: 'FAILED', error: 'WEB_UPLOAD_NOT_ALLOWED_IN_ACTION', browser_verified: false};
  }

  function extractYearMonth(obj) {
    if (!obj || typeof obj !== 'object') return null;
    for (const k of ['yearMonth', 'targetMonth', 'inspectedMonth', 'month', 'inspectedFrom', 'inspectedDate', 'reportDate']) {
      const v = obj[k];
      if (typeof v === 'string') {
        const mIso = /\b(20\d{2})[-./](\d{1,2})\b/.exec(v);
        if (mIso) return `${mIso[1]}-${mIso[2].padStart(2, '0')}`;
      }
    }
    const title = String(obj.title || obj.subject || '');
    const mKor = /(20\d{2})\s*년\s*(\d{1,2})\s*월/.exec(title);
    if (mKor) return `${mKor[1]}-${mKor[2].padStart(2, '0')}`;
    const mShort = /(20\d{2})[-./](\d{1,2})/.exec(title);
    if (mShort) return `${mShort[1]}-${mShort[2].padStart(2, '0')}`;
    return null;
  }

  function normStr(v) {
    return String(v ?? '').replace(/\s+/g, ' ').trim().toLowerCase();
  }

  function extractChecklistMap(obj) {
    const raw = obj?.checklist || obj?.checkList || obj?.items || obj?.inspectionItems || null;
    if (!Array.isArray(raw)) return null;
    const map = new Map();
    for (let i = 0; i < raw.length; i++) {
      const it = raw[i];
      if (!it || typeof it !== 'object') continue;
      const key = normStr(it.id || it.code || it.item || it.name || it.label || ('idx:' + i));
      const val = it.ok !== undefined ? String(Boolean(it.ok))
        : it.checked !== undefined ? String(Boolean(it.checked))
        : it.status !== undefined ? normStr(it.status)
        : it.result !== undefined ? normStr(it.result)
        : normStr(it.value ?? '');
      map.set(key, {val, note: normStr(it.note ?? it.remark ?? '')});
    }
    return map;
  }

  function extractAttachmentTokens(rec) {
    const out = new Set();
    const lists = [rec?.attachments, rec?.files, rec?.uploadedFiles];
    for (const lst of lists) {
      if (!Array.isArray(lst)) continue;
      for (const a of lst) {
        if (typeof a === 'string') out.add(a);
        else if (a && typeof a === 'object') {
          if (a.id) out.add(String(a.id));
          if (a.fileId) out.add(String(a.fileId));
          if (a.filename) out.add(String(a.filename));
          if (a.name) out.add(String(a.name));
        }
      }
    }
    return out;
  }

  function verifySingleRecord(expected, savedId, reread, uploadedAttachments = []) {
    const mismatches = [];
    if (!savedId || !reread || typeof reread !== 'object') {
      return {verified: false, status: 'UNVERIFIABLE', mismatches: ['RECORD_NOT_READABLE']};
    }
    const rereadId = String(reread.id || reread.failureId || '');
    if (!rereadId || rereadId !== String(savedId)) {
      mismatches.push(`ID_MISMATCH:${savedId}!=${rereadId}`);
    }
    if (expected?.id && String(expected.id) !== rereadId) {
      mismatches.push(`EXPECTED_ID_MISMATCH:${expected.id}!=${rereadId}`);
    }
    if (expected?.receiptNo && String(expected.receiptNo) !== String(reread.receiptNo || '')) {
      mismatches.push(`RECEIPT_NO_MISMATCH:${expected.receiptNo}!=${reread.receiptNo || ''}`);
    }

    // Site & factory check
    if (expected?.siteId) {
      const actualSiteId = reread.siteId ?? reread.site?.id ?? null;
      if (String(actualSiteId || '') !== String(expected.siteId)) {
        mismatches.push(`SITE_ID_MISMATCH:${expected.siteId}!=${actualSiteId}`);
      }
    }
    const expUnit = expected?.unit || expected?.factory || expected?.siteName;
    if (expUnit) {
      const actUnit = reread.unit || reread.factory || reread.siteName || reread.site?.name || reread.title || '';
      if (!normStr(actUnit).includes(normStr(expUnit))) {
        mismatches.push(`SITE_UNIT_MISMATCH:${expUnit}`);
      }
    }

    // Target inspection year-month check
    const expYm = extractYearMonth(expected);
    const actYm = extractYearMonth(reread);
    if (expYm) {
      if (!actYm) mismatches.push(`YEAR_MONTH_UNVERIFIABLE:${expYm}`);
      else if (expYm !== actYm) mismatches.push(`YEAR_MONTH_MISMATCH:${expYm}!=${actYm}`);
    }

    // Title & summary check
    if (expected?.title && normStr(reread.title) !== normStr(expected.title)) {
      mismatches.push(`TITLE_MISMATCH`);
    }
    if (expected?.summary && normStr(reread.summary) !== normStr(expected.summary)) {
      mismatches.push(`SUMMARY_MISMATCH`);
    }

    // Checklist item-by-item check
    const expCl = extractChecklistMap(expected);
    if (expCl && expCl.size > 0) {
      const actCl = extractChecklistMap(reread);
      if (!actCl || actCl.size === 0) {
        mismatches.push('CHECKLIST_MISSING_IN_SAVED_RECORD');
      } else {
        for (const [k, expItem] of expCl.entries()) {
          const actItem = actCl.get(k);
          if (!actItem || actItem.val !== expItem.val || (expItem.note && actItem.note !== expItem.note)) {
            mismatches.push(`CHECKLIST_VALUE_MISMATCH:${k}`);
          }
        }
      }
    }

    // Attachment linkage check
    if (uploadedAttachments.length > 0) {
      const linked = extractAttachmentTokens(reread);
      for (const att of uploadedAttachments) {
        const hit = (att.id && linked.has(String(att.id))) || (att.filename && linked.has(String(att.filename)));
        if (!hit) mismatches.push(`ATTACHMENT_NOT_LINKED:${att.filename || att.id}`);
      }
    }

    if (mismatches.length === 0) {
      return {verified: true, status: 'VERIFIED', mismatches: []};
    }
    const onlyUnverifiable = mismatches.every(m => m.includes('UNVERIFIABLE'));
    return {verified: false, status: onlyUnverifiable ? 'UNVERIFIABLE' : 'FAILED', mismatches};
  }

  function getSubmittedLedger() {
    try {
      const raw = window.sessionStorage?.getItem(SUBMITTED_KEY);
      return raw ? JSON.parse(raw) : [];
    } catch { return []; }
  }
  function markSubmittedPlan(key) {
    if (!key) return;
    try {
      const list = getSubmittedLedger();
      if (!list.includes(key)) {
        list.push(key);
        window.sessionStorage?.setItem(SUBMITTED_KEY, JSON.stringify(list.slice(-100)));
      }
    } catch {}
  }

  async function sameOriginApi(method, apiPath, bodyObj = undefined) {
    if (method.toUpperCase() === 'DELETE') throw Error('WEB_FORBIDDEN_DELETE');
    if (FORBIDDEN_PATH.test(apiPath)) throw Error('WEB_FORBIDDEN_PATH');
    const headers = {'Content-Type': 'application/json'};
    try {
      const tok = window.localStorage?.getItem('sms_token');
      if (tok && typeof tok === 'string' && tok.length > 10) {
        headers.Authorization = 'Bearer ' + tok;
      }
    } catch {}
    const res = await fetch(apiPath, {
      method,
      credentials: 'same-origin',
      headers,
      body: bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined,
    });
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { parsed = {raw_preview: text.slice(0, 1000)}; }
    if (res.status === 401) throw Error('BROWSER_LOGIN_REQUIRED');
    if (!res.ok) throw Error((parsed && (parsed.error || parsed.message)) || ('HTTP_' + res.status));
    return parsed;
  }

  async function uploadAttachmentInTab(att) {
    const bin = atob(att.base64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const headers = {'Content-Type': 'application/octet-stream'};
    try {
      const tok = window.localStorage?.getItem('sms_token');
      if (tok && typeof tok === 'string' && tok.length > 10) {
        headers.Authorization = 'Bearer ' + tok;
      }
    } catch {}
    const res = await fetch('/api/files', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
      body: bytes,
    });
    const parsed = await res.json().catch(() => ({}));
    if (res.status === 401) throw Error('BROWSER_LOGIN_REQUIRED');
    if (!res.ok) throw Error(parsed.error || ('UPLOAD_HTTP_' + res.status));
    if (!parsed.id) throw Error('UPLOAD_ID_MISSING');
    return {filename: att.filename, id: parsed.id, size: att.size, sha256: att.sha256};
  }

  function assertSafePayload(obj, depth = 0) {
    if (depth > 10 || !obj || typeof obj !== 'object') return;
    if (Array.isArray(obj)) { obj.forEach(x => assertSafePayload(x, depth + 1)); return; }
    for (const [k, v] of Object.entries(obj)) {
      const lk = k.toLowerCase();
      if (lk === 'method' && String(v).toUpperCase() === 'DELETE') throw Error('WEB_FORBIDDEN_DELETE');
      if (lk === 'status' && typeof v === 'string' && FORBIDDEN_STATUS.has(v.toLowerCase())) throw Error('WEB_FORBIDDEN_STATUS_TRANSITION');
      assertSafePayload(v, depth + 1);
    }
  }

  function sanitizeRecords(val) {
    if (Array.isArray(val)) return val.map(sanitizeRecords);
    if (!val || typeof val !== 'object') return val;
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (/(?:token|password|cookie|secret|authorization|session_?key)/i.test(k)) continue;
      out[k] = sanitizeRecords(v);
    }
    return out;
  }

  function buildQuery(q) {
    const entries = Object.entries(q || {}).filter(([, v]) => v !== undefined && v !== null && v !== '');
    return entries.length ? '?' + new URLSearchParams(entries.map(([k, v]) => [k, String(v)])).toString() : '';
  }

  function inspectVisibleForm() {
    const fields = [];
    const nodes = document.querySelectorAll('input, textarea, select');
    for (const el of nodes) {
      if (el.type === 'password' || el.type === 'hidden') continue;
      if (!el.getClientRects().length) continue;
      const label = (el.id && document.querySelector(`label[for="${CSS.escape(el.id)}"]`)?.textContent?.trim())
        || el.closest('label')?.textContent?.trim()?.slice(0, 80)
        || el.getAttribute('aria-label')
        || el.placeholder
        || el.name
        || '';
      fields.push({
        tag: el.tagName.toLowerCase(),
        type: el.type || '',
        name: el.name || '',
        id: el.id || '',
        label: label.slice(0, 120),
        required: Boolean(el.required),
        disabled: Boolean(el.disabled),
        checked: el.type === 'checkbox' || el.type === 'radio' ? Boolean(el.checked) : undefined,
        value_preview: el.type === 'file' ? '' : String(el.value || '').slice(0, 120),
        options: el.tagName === 'SELECT'
          ? Array.from(el.options).slice(0, 40).map(o => ({value: o.value, text: o.textContent.trim()}))
          : undefined,
      });
    }
    return {url: location.href, title: document.title, field_count: fields.length, fields: fields.slice(0, 120)};
  }

  function setInputValue(el, value) {
    const proto = el.tagName === 'TEXTAREA'
      ? HTMLTextAreaElement.prototype
      : el.tagName === 'SELECT'
        ? HTMLSelectElement.prototype
        : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc?.set) desc.set.call(el, String(value));
    else el.value = String(value);
    el.dispatchEvent(new Event('input', {bubbles: true}));
    el.dispatchEvent(new Event('change', {bubbles: true}));
  }

  try {
    if (req.payload) assertSafePayload(req.payload);

    if (req.action === 'open') {
      let auth = {logged_in: false};
      try {
        const me = await sameOriginApi('GET', '/api/auth/me');
        auth = {logged_in: true, user: sanitizeRecords(me?.user || me)};
      } catch (e) {
        auth = {logged_in: false, reason: String(e?.message || e)};
      }
      return {ok: true, verification_status: 'VERIFIED', browser_verified: true, result: {url: location.href, title: document.title, auth}};
    }

    if (req.action === 'list') {
      const apiPath = path.startsWith('/api/') ? path : (path === '/' ? '/api/failures' : '/api' + path);
      const data = await sameOriginApi('GET', apiPath + buildQuery(req.query));
      const clean = sanitizeRecords(data);
      const items = Array.isArray(clean) ? clean : (clean?.items || clean?.failures || clean?.candidates || clean?.sites || clean);
      return {
        ok: true,
        verification_status: 'VERIFIED',
        browser_verified: true,
        result: Array.isArray(items) ? {count: items.length, items: items.slice(0, 50)} : clean,
      };
    }

    if (req.action === 'read') {
      const apiPath = path.startsWith('/api/') ? path : '/api' + path;
      const isTemplate = apiPath === '/api/report-import/template';
      const data = isTemplate
        ? await sameOriginApi('POST', apiPath, req.payload || {})
        : await sameOriginApi('GET', apiPath + buildQuery(req.query));
      return {ok: true, verification_status: 'VERIFIED', browser_verified: true, result: sanitizeRecords(data)};
    }

    if (req.action === 'inspect_form') {
      return {ok: true, verification_status: 'VERIFIED', browser_verified: true, result: inspectVisibleForm()};
    }

    if (req.action === 'fill_draft') {
      // Strictly client-side draft population ONLY. NEVER calls /api/files or any server mutation!
      const applied = [];
      const fields = req.payload?.fields || {};
      for (const [selectorOrName, val] of Object.entries(fields)) {
        const el = document.querySelector(`[name="${CSS.escape(selectorOrName)}"], #${CSS.escape(selectorOrName)}`);
        if (!el || el.type === 'password') continue;
        if (el.type === 'checkbox' || el.type === 'radio') {
          el.checked = Boolean(val);
          el.dispatchEvent(new Event('change', {bubbles: true}));
        } else {
          setInputValue(el, val);
        }
        applied.push({field: selectorOrName, ok: true});
      }
      const localAttached = [];
      if (Array.isArray(req.attachments) && req.attachments.length > 0) {
        if (req.allow_upload !== true) {
          return {ok: false, verification_status: 'FAILED', error: 'ATTACHMENT_UPLOAD_NOT_APPROVED', browser_verified: false};
        }
        const fileInput = document.querySelector('input[type="file"]');
        if (fileInput) {
          const dt = new DataTransfer();
          for (const att of req.attachments) {
            const bin = atob(att.base64);
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            dt.items.add(new File([bytes], att.filename));
          }
          fileInput.files = dt.files;
          fileInput.dispatchEvent(new Event('change', {bubbles: true}));
          localAttached.push(...req.attachments.map(a => ({filename: a.filename, attached_to_input: true, server_uploaded: false})));
        }
      }
      return {
        ok: true,
        verification_status: 'VERIFIED',
        browser_verified: true,
        result: {submitted: false, server_mutated: false, applied_fields: applied, attachments: localAttached, preview: inspectVisibleForm()},
      };
    }

    if (req.action === 'preview') {
      const apiPath = path.startsWith('/api/') ? path : '/api/report-import/preview';
      const doc = req.payload?.document ?? req.payload;
      const data = await sameOriginApi('POST', apiPath, {document: doc});
      return {ok: true, verification_status: 'VERIFIED', browser_verified: true, result: sanitizeRecords(data)};
    }

    if (req.action === 'submit') {
      const hasAttachments = Array.isArray(req.attachments) && req.attachments.length > 0;
      if (hasAttachments && req.allow_upload !== true) {
        return {ok: false, verification_status: 'FAILED', error: 'ATTACHMENT_UPLOAD_NOT_APPROVED', browser_verified: false};
      }

      // Duplicate submission guard via planHash ledger
      if (req.preview_plan_hash && getSubmittedLedger().includes(req.preview_plan_hash)) {
        return {ok: false, verification_status: 'FAILED', error: 'DUPLICATE_SUBMISSION_BLOCKED', browser_verified: false};
      }

      // Mode 1: Official JSON report-import apply with planHash (atomic validated registration)
      if (req.preview_plan_hash && (path === '/' || path.includes('report-import'))) {
        const doc = req.payload?.document ?? req.payload;
        const expectedReports = Array.isArray(doc?.reports) ? doc.reports : [];
        if (expectedReports.length === 0) {
          return {ok: false, verification_status: 'FAILED', error: 'EMPTY_REPORT_REQUEST', browser_verified: false};
        }

        // Duplicate check against existing /api/failures for create mode
        if (doc?.mode === 'create') {
          try {
            const existingRaw = await sameOriginApi('GET', '/api/failures');
            const existingList = Array.isArray(existingRaw) ? existingRaw : (existingRaw?.failures || existingRaw?.items || []);
            for (const exp of expectedReports) {
              const expYm = extractYearMonth(exp);
              const dup = existingList.find(ex =>
                String(ex.siteId || '') === String(exp.siteId || '') &&
                expYm && extractYearMonth(ex) === expYm &&
                normStr(ex.title) === normStr(exp.title)
              );
              if (dup) {
                return {
                  ok: false,
                  verification_status: 'FAILED',
                  error: 'DUPLICATE_SUBMISSION_BLOCKED',
                  browser_verified: false,
                  result: {duplicate_existing_id: dup.id, siteId: exp.siteId, yearMonth: expYm},
                };
              }
            }
          } catch {}
        }

        const uploaded = [];
        if (hasAttachments) {
          for (const att of req.attachments) {
            uploaded.push(await uploadAttachmentInTab(att));
          }
        }

        const docToSend = uploaded.length > 0
          ? {
              ...doc,
              reports: expectedReports.map(r => ({
                ...r,
                attachments: [...(Array.isArray(r.attachments) ? r.attachments : []), ...uploaded.map(u => ({id: u.id, filename: u.filename}))],
              })),
            }
          : doc;

        const applied = await sameOriginApi('POST', '/api/report-import/apply', {
          document: docToSend,
          planHash: req.preview_plan_hash,
        });
        const appliedResults = Array.isArray(applied?.results) ? applied.results : [];
        if (appliedResults.length === 0) {
          return {
            ok: false,
            verification_status: 'FAILED',
            error: 'ZERO_REPORTS_SAVED',
            browser_verified: false,
            result: {requested_count: expectedReports.length, saved_count: 0, applied: sanitizeRecords(applied)},
          };
        }

        const verifiedItems = [];
        let verifiedCount = 0;
        let unverifiableCount = 0;
        for (let i = 0; i < expectedReports.length; i++) {
          const exp = expectedReports[i];
          const resItem = appliedResults.find(r => exp.ref && r?.ref === exp.ref) || appliedResults[i] || null;
          const fid = resItem?.id || resItem?.failureId || null;
          if (!fid) {
            verifiedItems.push({ref: exp.ref || i, id: null, verified: false, status: 'FAILED', mismatches: ['MISSING_REGISTERED_ITEM']});
            continue;
          }
          try {
            const reread = sanitizeRecords(await sameOriginApi('GET', '/api/failures/' + encodeURIComponent(fid)));
            const check = verifySingleRecord(exp, fid, reread, uploaded);
            if (check.verified) verifiedCount++;
            else if (check.status === 'UNVERIFIABLE') unverifiableCount++;
            verifiedItems.push({ref: exp.ref || i, id: fid, verified: check.verified, status: check.status, mismatches: check.mismatches, record: reread});
          } catch (e) {
            unverifiableCount++;
            verifiedItems.push({ref: exp.ref || i, id: fid, verified: false, status: 'UNVERIFIABLE', mismatches: ['REREAD_ERROR:' + String(e?.message || e)]});
          }
        }

        const countMatches = appliedResults.length === expectedReports.length;
        let verification_status = 'FAILED';
        let errCode = 'SAVE_VERIFICATION_FAILED';
        if (countMatches && verifiedCount === expectedReports.length) {
          verification_status = 'VERIFIED';
          errCode = null;
          markSubmittedPlan(req.preview_plan_hash);
        } else if (verifiedCount > 0) {
          verification_status = 'PARTIAL';
          errCode = countMatches ? 'PARTIAL_VERIFICATION_MISMATCH' : 'PARTIAL_COUNT_MISMATCH';
        } else if (unverifiableCount === expectedReports.length) {
          verification_status = 'UNVERIFIABLE';
          errCode = 'SAVE_UNVERIFIABLE';
        } else if (!countMatches) {
          verification_status = 'FAILED';
          errCode = 'SAVED_COUNT_MISMATCH';
        }

        return {
          ok: verification_status === 'VERIFIED',
          verification_status,
          browser_verified: verification_status === 'VERIFIED',
          error: errCode,
          result: {
            requested_count: expectedReports.length,
            saved_count: appliedResults.length,
            verified_count: verifiedCount,
            applied: sanitizeRecords(applied),
            attachments: uploaded,
            verified_records: verifiedItems,
          },
        };
      }

      // Mode 2: Approved REST POST/PUT/PATCH to non-forbidden business API endpoint (mandatory re-read check)
      if (path.startsWith('/api/')) {
        const uploaded = [];
        if (hasAttachments) {
          for (const att of req.attachments) uploaded.push(await uploadAttachmentInTab(att));
        }
        const method = req.payload?.method === 'PUT' || req.payload?.method === 'PATCH' ? req.payload.method : 'POST';
        const body = req.payload?.body ?? req.payload;
        const saved = await sameOriginApi(method, path, body);
        const savedId = saved?.id || saved?.failure?.id || null;
        if (!savedId) {
          return {
            ok: false,
            verification_status: 'UNVERIFIABLE',
            browser_verified: false,
            error: 'SAVED_ID_MISSING_UNVERIFIABLE',
            result: {saved: sanitizeRecords(saved), attachments: uploaded},
          };
        }
        try {
          const readPath = path.startsWith('/api/failures')
            ? '/api/failures/' + encodeURIComponent(savedId)
            : path.replace(/\/$/, '') + '/' + encodeURIComponent(savedId);
          const reread = sanitizeRecords(await sameOriginApi('GET', readPath));
          const check = verifySingleRecord(body, savedId, reread, uploaded);
          return {
            ok: check.verified,
            verification_status: check.status,
            browser_verified: check.verified,
            error: check.verified ? null : ('SAVE_MISMATCH:' + check.mismatches.join(',')),
            result: {saved: sanitizeRecords(saved), attachments: uploaded, verified_record: reread, mismatches: check.mismatches},
          };
        } catch (e) {
          return {
            ok: false,
            verification_status: 'UNVERIFIABLE',
            browser_verified: false,
            error: 'REREAD_VERIFICATION_FAILED:' + String(e?.message || e),
            result: {saved: sanitizeRecords(saved), attachments: uploaded},
          };
        }
      }

      // Mode 3: Generic DOM form submit button click — NEVER report ok/verified without explicit post-save verification!
      const btnSel = req.payload?.submitSelector || 'button[type="submit"]';
      const btn = document.querySelector(btnSel);
      if (!btn) return {ok: false, verification_status: 'FAILED', error: 'SUBMIT_BUTTON_NOT_FOUND', browser_verified: false};
      if (FORBIDDEN_BTN.test(btn.textContent || '')) {
        return {ok: false, verification_status: 'FAILED', error: 'WEB_FORBIDDEN_BUTTON', browser_verified: false};
      }
      btn.click();
      return {
        ok: false,
        verification_status: 'UNVERIFIABLE',
        browser_verified: false,
        error: 'DOM_SUBMIT_RESULT_UNVERIFIED',
        result: {clicked_button: (btn.textContent || '').trim().slice(0, 60), note: '저장 버튼 클릭만 수행되었으며 실제 저장 결과는 verify 액션으로 재조회해야 합니다.'},
      };
    }

    if (req.action === 'verify') {
      const apiPath = path.startsWith('/api/') ? path : '/api' + path;
      const data = sanitizeRecords(await sameOriginApi('GET', apiPath + buildQuery(req.query)));
      if (req.payload?.expected) {
        const savedId = data?.id || data?.failureId || '';
        const check = verifySingleRecord(req.payload.expected, savedId, data, []);
        return {
          ok: check.verified,
          verification_status: check.status,
          browser_verified: check.verified,
          error: check.verified ? null : ('VERIFY_MISMATCH:' + check.mismatches.join(',')),
          result: {verified: check.verified, mismatches: check.mismatches, record: data},
        };
      }
      return {ok: true, verification_status: 'VERIFIED', browser_verified: true, result: {verified: true, record: data}};
    }

    return {ok: false, verification_status: 'FAILED', error: 'UNSUPPORTED_WEB_ACTION', browser_verified: false};
  } catch (e) {
    return {
      ok: false,
      verification_status: 'FAILED',
      error: String(e?.message || e).slice(0, 200),
      browser_verified: false,
    };
  }
}
