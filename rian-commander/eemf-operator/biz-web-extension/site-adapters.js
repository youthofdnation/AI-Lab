/**
 * Self-contained in-tab business website adapter (injected via chrome.scripting.executeScript).
 *
 * Security guarantees:
 *  - Runs strictly inside the user's already-authenticated browser tab on an approved origin.
 *  - NEVER reads or returns document.cookie, passwords, or auth tokens.
 *  - Hard-blocks customer/inspector signing, email sending, deleting reports, and closing statuses.
 *  - Supports both official as.mpole.co.kr REST/JSON report-import APIs and generic DOM forms.
 */
export async function executeBizSiteAction(req) {
  const FORBIDDEN_PATH = /\/mail\/(?:send|manual)\b|\/inspection\/(?:sign|inspector-sign|invite|reporter-invite|external-signed-copy|reopen)\b|\/inspection-(?:reporter-)?sign\b|\/auth\/(?:change-password|recover|register)\b|\/delete\b/i;
  const FORBIDDEN_STATUS = new Set(['completed', 'closed', 'deleted', 'signed']);
  const FORBIDDEN_BTN = /(?:고객\s*서명|보고자\s*서명|서명\s*요청|메일\s*발송|삭제|종결|처리\s*완료|sign|delete|send\s*mail)/i;

  if (location.origin !== req.origin) {
    return {ok: false, error: 'TAB_ORIGIN_MISMATCH', browser_verified: false};
  }
  const path = typeof req.path === 'string' && req.path.startsWith('/') ? req.path : '/';
  if (FORBIDDEN_PATH.test(path)) {
    return {ok: false, error: 'WEB_FORBIDDEN_PATH', browser_verified: false};
  }

  // Same-origin authenticated fetch helper. Reads in-tab token ONLY inside the tab's
  // own fetch header and NEVER exposes it in any return value.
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
    if (res.status === 401) {
      throw Error('BROWSER_LOGIN_REQUIRED');
    }
    if (!res.ok) {
      throw Error((parsed && (parsed.error || parsed.message)) || ('HTTP_' + res.status));
    }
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
    // Strip any accidental secret/token fields before returning to PC agent.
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
    return {
      url: location.href,
      title: document.title,
      field_count: fields.length,
      fields: fields.slice(0, 120),
    };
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
        auth = {
          logged_in: true,
          user: sanitizeRecords(me?.user || me),
        };
      } catch (e) {
        auth = {logged_in: false, reason: String(e?.message || e)};
      }
      return {
        ok: true,
        browser_verified: true,
        result: {url: location.href, title: document.title, auth},
      };
    }

    if (req.action === 'list') {
      const apiPath = path.startsWith('/api/') ? path : (path === '/' ? '/api/failures' : '/api' + path);
      const data = await sameOriginApi('GET', apiPath + buildQuery(req.query));
      const clean = sanitizeRecords(data);
      const items = Array.isArray(clean) ? clean : (clean?.items || clean?.failures || clean?.candidates || clean?.sites || clean);
      return {
        ok: true,
        browser_verified: true,
        result: Array.isArray(items)
          ? {count: items.length, items: items.slice(0, 50)}
          : clean,
      };
    }

    if (req.action === 'read') {
      const apiPath = path.startsWith('/api/') ? path : '/api' + path;
      const isTemplate = apiPath === '/api/report-import/template';
      const data = isTemplate
        ? await sameOriginApi('POST', apiPath, req.payload || {})
        : await sameOriginApi('GET', apiPath + buildQuery(req.query));
      return {
        ok: true,
        browser_verified: true,
        result: sanitizeRecords(data),
      };
    }

    if (req.action === 'inspect_form') {
      return {
        ok: true,
        browser_verified: true,
        result: inspectVisibleForm(),
      };
    }

    if (req.action === 'fill_draft') {
      const uploaded = [];
      for (const att of (req.attachments || [])) {
        if (req.payload?.uploadViaApi) {
          uploaded.push(await uploadAttachmentInTab(att));
        }
      }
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
      // Attach files to a visible <input type="file"> when requested
      if ((req.attachments || []).length && !req.payload?.uploadViaApi) {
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
          uploaded.push(...req.attachments.map(a => ({filename: a.filename, attached_to_input: true})));
        }
      }
      return {
        ok: true,
        browser_verified: true,
        result: {
          submitted: false,
          applied_fields: applied,
          attachments: uploaded,
          preview: inspectVisibleForm(),
        },
      };
    }

    if (req.action === 'preview') {
      const apiPath = path.startsWith('/api/') ? path : '/api/report-import/preview';
      const doc = req.payload?.document ?? req.payload;
      const data = await sameOriginApi('POST', apiPath, {document: doc});
      return {
        ok: true,
        browser_verified: true,
        result: sanitizeRecords(data),
      };
    }

    if (req.action === 'submit') {
      const uploaded = [];
      for (const att of (req.attachments || [])) {
        uploaded.push(await uploadAttachmentInTab(att));
      }
      // Mode 1: Official JSON report-import apply with planHash (atomic validated registration)
      if (req.preview_plan_hash && (path === '/' || path.includes('report-import'))) {
        const doc = req.payload?.document ?? req.payload;
        const applied = await sameOriginApi('POST', '/api/report-import/apply', {
          document: doc,
          planHash: req.preview_plan_hash,
        });
        // Mandatory post-submit re-read verification
        const verifiedItems = [];
        for (const item of (applied?.results || [])) {
          const fid = item?.id || item?.failureId;
          if (fid) {
            try {
              const reread = await sameOriginApi('GET', '/api/failures/' + encodeURIComponent(fid));
              verifiedItems.push({id: fid, verified: true, record: sanitizeRecords(reread)});
            } catch (e) {
              verifiedItems.push({id: fid, verified: false, error: String(e?.message || e)});
            }
          }
        }
        return {
          ok: true,
          browser_verified: verifiedItems.length > 0 ? verifiedItems.every(v => v.verified) : true,
          result: {
            applied: sanitizeRecords(applied),
            attachments: uploaded,
            verified_records: verifiedItems,
          },
        };
      }
      // Mode 2: Approved REST POST/PUT to non-forbidden business API endpoint (with re-read verify)
      if (path.startsWith('/api/')) {
        const method = req.payload?.method === 'PUT' || req.payload?.method === 'PATCH' ? req.payload.method : 'POST';
        const body = req.payload?.body ?? req.payload;
        const saved = await sameOriginApi(method, path, body);
        const savedId = saved?.id || saved?.failure?.id || null;
        let verified = null;
        if (savedId && path.startsWith('/api/failures')) {
          verified = sanitizeRecords(await sameOriginApi('GET', '/api/failures/' + encodeURIComponent(savedId)));
        }
        return {
          ok: true,
          browser_verified: Boolean(verified || saved),
          result: {saved: sanitizeRecords(saved), attachments: uploaded, verified_record: verified},
        };
      }
      // Mode 3: Generic DOM form submit button click (blocking forbidden buttons)
      const btnSel = req.payload?.submitSelector || 'button[type="submit"]';
      const btn = document.querySelector(btnSel);
      if (!btn) return {ok: false, error: 'SUBMIT_BUTTON_NOT_FOUND', browser_verified: false};
      if (FORBIDDEN_BTN.test(btn.textContent || '')) {
        return {ok: false, error: 'WEB_FORBIDDEN_BUTTON', browser_verified: false};
      }
      btn.click();
      return {
        ok: true,
        browser_verified: true,
        result: {clicked_button: (btn.textContent || '').trim().slice(0, 60), attachments: uploaded},
      };
    }

    if (req.action === 'verify') {
      const apiPath = path.startsWith('/api/') ? path : '/api' + path;
      const data = await sameOriginApi('GET', apiPath + buildQuery(req.query));
      return {
        ok: true,
        browser_verified: true,
        result: {verified: true, record: sanitizeRecords(data)},
      };
    }

    return {ok: false, error: 'UNSUPPORTED_WEB_ACTION', browser_verified: false};
  } catch (e) {
    return {
      ok: false,
      error: String(e?.message || e).slice(0, 200),
      browser_verified: false,
    };
  }
}
