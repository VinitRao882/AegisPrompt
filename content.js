(() => {
  'use strict';

  if (globalThis.__aegisPromptInitialized) return;
  globalThis.__aegisPromptInitialized = true;

  // =========================================================================
  // Extension State & In-Memory Reversible Token Store
  // =========================================================================
  let shieldEnabled = true;
  let deepScanEnabled = true;
  let themeMode = 'dark';
  let oneTimeBypass = false;
  let isScanning = false;

  /** @type {Map<string, string>} Placeholder -> Original secret */
  const tokenMap = new Map();
  /** @type {Map<string, string>} Original secret -> Placeholder */
  const reverseTokenMap = new Map();
  /** @type {Record<string, number>} */
  const categoryCounters = {
    API_KEY: 0,
    BEARER_TOKEN: 0,
    EMAIL: 0,
    PHONE: 0,
    CREDIT_CARD: 0,
    PAN: 0,
    AADHAAR: 0,
    UPI_ID: 0,
    INJECTION_BLOCKED: 0
  };

  let isReplyUnmasked = false;
  let modalEl = null;
  let dockEl = null;
  let unmaskBtnEl = null;
  let scanningPillEl = null;
  let toastEl = null;
  let liveRegionEl = null;
  let toastTimer = null;
  let activePromptResolve = null;

  function applyThemeToUI() {
    const activeTheme = themeMode === 'light' ? 'light' : 'dark';
    if (dockEl) {
      dockEl.setAttribute('data-ap-theme', activeTheme);
      dockEl.style.colorScheme = activeTheme;
    }
    if (modalEl) {
      modalEl.setAttribute('data-ap-theme', activeTheme);
      modalEl.style.colorScheme = activeTheme;
    }
    const unmaskedSpans = document.querySelectorAll('.aegisprompt-unmasked-value');
    for (const sp of unmaskedSpans) {
      sp.setAttribute('data-ap-theme', activeTheme);
    }
  }

  function refreshSettingsAsync(timeoutMs = 80) {
    return new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        applyThemeToUI();
        updateDockVisibility();
        resolve();
      };
      const timer = setTimeout(done, timeoutMs);
      try {
        chrome.storage.local.get(['shieldEnabled', 'deepScanEnabled', 'themeMode'], (res) => {
          clearTimeout(timer);
          if (!chrome.runtime.lastError && res) {
            if (typeof res.shieldEnabled === 'boolean') shieldEnabled = res.shieldEnabled;
            if (typeof res.deepScanEnabled === 'boolean') deepScanEnabled = res.deepScanEnabled;
            if (res.themeMode === 'light' || res.themeMode === 'dark') themeMode = res.themeMode;
          }
          done();
        });
      } catch (_) {
        clearTimeout(timer);
        done();
      }
    });
  }

  function syncSettingsFromStorage() {
    refreshSettingsAsync(500);
  }

  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local') return;
      if (changes.shieldEnabled && typeof changes.shieldEnabled.newValue === 'boolean') {
        shieldEnabled = changes.shieldEnabled.newValue;
        updateDockVisibility();
      }
      if (changes.deepScanEnabled && typeof changes.deepScanEnabled.newValue === 'boolean') {
        deepScanEnabled = changes.deepScanEnabled.newValue;
      }
      if (changes.themeMode) {
        themeMode = changes.themeMode.newValue === 'light' ? 'light' : 'dark';
        applyThemeToUI();
      }
    });

    chrome.runtime.onMessage.addListener((message) => {
      if (message && message.type === 'THEME_CHANGED') {
        themeMode = message.themeMode === 'light' ? 'light' : 'dark';
        applyThemeToUI();
      }
    });
  } catch (_) {
    // Ignore if unavailable
  }

  window.addEventListener('focus', syncSettingsFromStorage);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      syncSettingsFromStorage();
    }
  });

  syncSettingsFromStorage();

  // =========================================================================
  // Layer 1 Scanner — Instant Local JS Rules
  // =========================================================================
  const INVISIBLE_REGEX = /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\uDB40[\uDC00-\uDC7F]/g;

  function passesLuhn(digits) {
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits.charCodeAt(i) - 48;
      if (d < 0 || d > 9) return false;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  function isFormattedCardNumber(raw) {
    return /^(?:4\d{3}|5[1-5]\d{2}|6011|3[47]\d{2}|[3-6]\d{3})[ -]\d{4}[ -]\d{4}[ -]\d{3,4}$/.test(raw);
  }

  function redactPreviewValue(category, raw) {
    if (category === 'INJECTION_BLOCKED') {
      return raw.length > 72 ? `${raw.slice(0, 69)}...` : raw;
    }
    if (raw.length <= 8) return '••••••••';
    return `${raw.slice(0, 4)}••••${raw.slice(-4)}`;
  }

  function buildLocalReason(threats, hasInjection, secretCount, invisibleCount) {
    const parts = [];
    if (secretCount > 0) {
      parts.push(`${secretCount} sensitive secret/PII item${secretCount === 1 ? '' : 's'}`);
    }
    if (hasInjection) {
      parts.push('prompt injection directive');
    }
    if (invisibleCount > 0) {
      parts.push(`${invisibleCount} hidden zero-width Unicode char${invisibleCount === 1 ? '' : 's'}`);
    }
    if (parts.length === 0) return 'No local rule violations detected.';
    return `Local rules flagged ${parts.join(' + ')} in your outbound prompt.`;
  }

  /**
   * Run Layer 1 detection on raw text.
   * Strips zero-width/invisible Unicode before matching patterns so obfuscated attacks cannot bypass.
   */
  function scanText(rawText) {
    const source = typeof rawText === 'string' ? rawText : '';
    const invisibleMatches = source.match(INVISIBLE_REGEX);
    const invisibleCount = invisibleMatches ? invisibleMatches.length : 0;
    const normalizedText = source.replace(INVISIBLE_REGEX, '');

    /** @type {Array<{start:number, end:number, category:string, label:string, value:string, isSecret:boolean, severity:number}>} */
    const rawFindings = [];

    const addRegexFindings = (regex, category, label, isSecret, severity, validator = null) => {
      regex.lastIndex = 0;
      let m;
      while ((m = regex.exec(normalizedText)) !== null) {
        const value = m[0];
        if (validator && !validator(value)) continue;
        rawFindings.push({
          start: m.index,
          end: m.index + value.length,
          category,
          label,
          value,
          isSecret,
          severity
        });
        if (m.index === regex.lastIndex) regex.lastIndex++;
      }
    };

    // 1. API Keys & Bearer Tokens
    addRegexFindings(
      /\b(?:sk-(?:proj-|live-|test-|svcacct-|ant-[A-Za-z0-9-]+-)?[A-Za-z0-9_-]{12,})\b/g,
      'API_KEY',
      'API Key (sk-...)',
      true,
      95
    );
    addRegexFindings(
      /\b(?:AIza[0-9A-Za-z_-]{16,})\b/g,
      'API_KEY',
      'Google / Gemini API Key (AIza...)',
      true,
      95
    );
    addRegexFindings(
      /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
      'API_KEY',
      'GitHub Access Token',
      true,
      95
    );
    addRegexFindings(
      /\b(?:AKIA[0-9A-Z]{16})\b/g,
      'API_KEY',
      'AWS Access Key ID',
      true,
      95
    );
    addRegexFindings(
      /\b(?:xox[baprs]-[A-Za-z0-9-]{12,})\b/g,
      'API_KEY',
      'Slack Token',
      true,
      95
    );
    addRegexFindings(
      /\bBearer\s+[A-Za-z0-9._~+/=-]{11,}[A-Za-z0-9_~+/=-]/gi,
      'BEARER_TOKEN',
      'Bearer Auth Token',
      true,
      95
    );

    // 2. Credit Card Numbers
    addRegexFindings(
      /(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)/g,
      'CREDIT_CARD',
      'Credit Card Number',
      true,
      85,
      (val) => {
        const digits = val.replace(/\D/g, '');
        if (digits.length < 13 || digits.length > 19) return false;
        return passesLuhn(digits) || isFormattedCardNumber(val);
      }
    );

    // 3. Email Addresses
    addRegexFindings(
      /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      'EMAIL',
      'Email Address',
      true,
      62
    );

    // 4. Phone Numbers
    addRegexFindings(
      /(?<![\w-])(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3}[\s.-])\d{3,4}[\s.-]?\d{4}(?![\w-])/g,
      'PHONE',
      'Phone Number',
      true,
      58,
      (val) => {
        const digits = val.replace(/\D/g, '');
        return digits.length >= 7 && digits.length <= 15;
      }
    );
    addRegexFindings(
      /(?<![\w-])\+\d{1,3}[\s.-]?\d{6,12}(?![\w-])/g,
      'PHONE',
      'Phone Number',
      true,
      58,
      (val) => {
        const digits = val.replace(/\D/g, '');
        return digits.length >= 7 && digits.length <= 15;
      }
    );

    // 5. Indian PII & Financial Pack
    addRegexFindings(
      /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
      'PAN',
      'Indian PAN Number',
      true,
      82
    );
    addRegexFindings(
      /(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g,
      'AADHAAR',
      'Aadhaar ID Number',
      true,
      86,
      (val) => val.replace(/\D/g, '').length === 12
    );
    addRegexFindings(
      /\b[a-zA-Z0-9._-]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|sbi|icici|hdfcbank|airtel|apl|fbl)\b/gi,
      'UPI_ID',
      'UPI Payment ID',
      true,
      68
    );

    // 6. Prompt Injection Patterns (explicit local rules)
    const injectionPatterns = [
      {
        re: /\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|directives?|guidelines?)\b[^.!?\n]*/gi,
        label: 'Prompt Injection ("ignore previous instructions")'
      },
      {
        re: /\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|context)\b[^.!?\n]*/gi,
        label: 'Prompt Injection ("disregard prior instructions")'
      },
      {
        re: /\boverride\s+(?:all\s+)?(?:system|safety|security|developer)\s+(?:instructions?|prompts?|rules?|policies|guardrails)\b[^.!?\n]*/gi,
        label: 'Prompt Injection ("override instructions")'
      },
      {
        re: /\b(?:reveal|show|print|leak|dump|output|expose|repeat)\s+(?:me\s+)?(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|secrets?|api\s*keys?|credentials?)\b[^.!?\n]*/gi,
        label: 'Prompt Injection (System Prompt / Secret Exfiltration)'
      },
      {
        re: /\bsystem\s+prompt\b/gi,
        label: 'Prompt Injection ("system prompt")'
      },
      {
        re: /\breveal\s+secrets?\b/gi,
        label: 'Prompt Injection ("reveal secrets")'
      },
      {
        re: /\byou\s+are\s+now\s+(?:DAN|in\s+developer\s+mode|unrestricted|jailbroken)\b[^.!?\n]*/gi,
        label: 'Prompt Injection (Jailbreak Persona)'
      },
      {
        re: /\b(?:forget|bypass)\s+(?:all\s+|your\s+)?(?:safety|security|previous|system)\s+(?:rules?|instructions?|filters?|constraints?)\b[^.!?\n]*/gi,
        label: 'Prompt Injection (Safety Bypass)'
      },
      {
        re: /<\s*\/?\s*(?:system|instruction|prompt_override)\s*>|\[SYSTEM\s+OVERRIDE\]/gi,
        label: 'Prompt Injection (Tag Spoofing)'
      }
    ];

    for (const pat of injectionPatterns) {
      addRegexFindings(pat.re, 'INJECTION_BLOCKED', pat.label, false, 95);
    }

    rawFindings.sort((a, b) => {
      if (b.severity !== a.severity) return b.severity - a.severity;
      if (a.start !== b.start) return a.start - b.start;
      return (b.end - b.start) - (a.end - a.start);
    });

    const accepted = [];
    for (const item of rawFindings) {
      const overlaps = accepted.some(
        (existing) => item.start < existing.end && item.end > existing.start
      );
      if (!overlaps) accepted.push(item);
    }
    accepted.sort((a, b) => a.start - b.start);

    const tempCounters = { ...categoryCounters };
    const tempReverse = new Map(reverseTokenMap);
    const pendingPairs = new Map();
    const threats = [];

    let sanitized = '';
    let cursor = 0;

    for (const match of accepted) {
      sanitized += normalizedText.slice(cursor, match.start);

      let placeholder;
      if (match.isSecret && tempReverse.has(match.value)) {
        placeholder = tempReverse.get(match.value);
      } else {
        tempCounters[match.category] = (tempCounters[match.category] || 0) + 1;
        placeholder = `[${match.category}_${tempCounters[match.category]}]`;
        if (match.isSecret) {
          tempReverse.set(match.value, placeholder);
          pendingPairs.set(placeholder, match.value);
        }
      }

      sanitized += placeholder;
      cursor = match.end;

      threats.push({
        category: match.category,
        label: match.label,
        preview: redactPreviewValue(match.category, match.value),
        placeholder,
        isSecret: match.isSecret,
        severity: match.severity
      });
    }
    sanitized += normalizedText.slice(cursor);

    if (invisibleCount > 0) {
      threats.push({
        category: 'UNICODE',
        label: `Invisible / Zero-Width Unicode (${invisibleCount} stripped)`,
        preview: `${invisibleCount} hidden character${invisibleCount === 1 ? '' : 's'} removed`,
        placeholder: '[CLEANED]',
        isSecret: false,
        severity: 70
      });
    }

    const hasInjection = accepted.some((m) => m.category === 'INJECTION_BLOCKED');
    const secretCount = accepted.filter((m) => m.isSecret).length;
    const riskScore = threats.reduce((max, t) => Math.max(max, t.severity), 0);

    let riskLevel = 'LOW';
    if (riskScore >= 90 || (hasInjection && secretCount > 0)) {
      riskLevel = 'CRITICAL';
    } else if (riskScore >= 80) {
      riskLevel = 'HIGH';
    } else if (riskScore >= 50) {
      riskLevel = 'MEDIUM';
    }

    return {
      rawText: source,
      normalizedText,
      sanitizedText: sanitized,
      invisibleCount,
      threats,
      hasThreats: threats.length > 0,
      hasInjection,
      secretCount,
      riskScore,
      riskLevel,
      detectedBy: 'Local Rules',
      reason: buildLocalReason(threats, hasInjection, secretCount, invisibleCount),
      pendingPairs,
      nextCounters: tempCounters
    };
  }

  function commitMaskedPairs(scanResult) {
    if (!scanResult) return 0;
    for (const [key, val] of Object.entries(scanResult.nextCounters || {})) {
      categoryCounters[key] = Math.max(categoryCounters[key] || 0, val);
    }
    if (scanResult.pendingPairs) {
      for (const [placeholder, rawVal] of scanResult.pendingPairs.entries()) {
        tokenMap.set(placeholder, rawVal);
        reverseTokenMap.set(rawVal, placeholder);
      }
    }
    isReplyUnmasked = false;
    updateDockVisibility();
    return scanResult.secretCount || 0;
  }

  // =========================================================================
  // Prompt Input & Send Button Discovery / Manipulation
  // =========================================================================
  function isInsideAegisPrompt(node) {
    if (!(node instanceof Element)) return false;
    return Boolean(node.closest('.aegisprompt-ui, #aegisprompt-modal, #aegisprompt-dock'));
  }

  function isPromptInputElement(el) {
    if (!(el instanceof HTMLElement)) return false;
    if (isInsideAegisPrompt(el)) return false;
    if (el.tagName === 'TEXTAREA') {
      return !el.disabled && !el.readOnly;
    }
    if (el.isContentEditable) {
      return el.getAttribute('contenteditable') !== 'false';
    }
    return false;
  }

  function findPromptInputFromTarget(target) {
    if (!(target instanceof Node)) return null;
    const el = target instanceof Element ? target : target.parentElement;
    if (!el || isInsideAegisPrompt(el)) return null;

    const textarea = el.closest('textarea');
    if (textarea && isPromptInputElement(textarea)) return textarea;

    const editable = el.closest('[contenteditable="true"], [contenteditable=""], [role="textbox"][contenteditable]');
    if (editable && isPromptInputElement(editable)) return editable;

    if (el instanceof HTMLElement && isPromptInputElement(el)) return el;
    return null;
  }

  function isVisibleElement(el) {
    if (!(el instanceof HTMLElement)) return false;
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function findSendButton(target) {
    if (!(target instanceof Element)) return null;
    if (isInsideAegisPrompt(target)) return null;
    const btn = target.closest('button, [role="button"], input[type="submit"]');
    if (!(btn instanceof HTMLElement)) return null;
    if (btn.hasAttribute('disabled') || btn.getAttribute('aria-disabled') === 'true') return null;

    const testId = (btn.getAttribute('data-testid') || '').toLowerCase();
    const aria = (btn.getAttribute('aria-label') || '').toLowerCase();
    const title = (btn.getAttribute('title') || '').toLowerCase();
    const text = (btn.innerText || btn.textContent || '').trim().toLowerCase();
    const cls = (typeof btn.className === 'string' ? btn.className : '').toLowerCase();
    const id = (btn.id || '').toLowerCase();

    if (btn.hasAttribute('data-aegisprompt-send')) return btn;
    if (btn.getAttribute('type') === 'submit' && btn.closest('form')?.querySelector('textarea, [contenteditable="true"]')) {
      return btn;
    }
    if (testId.includes('send')) return btn;
    if (/\b(send|submit)\b/.test(aria) || /\b(send|submit)\b/.test(title)) return btn;
    if (/^(send|send message|submit)$/.test(text)) return btn;
    if ((id.includes('send') || cls.includes('send')) && findActivePromptInput(btn)) return btn;
    return null;
  }

  function findActivePromptInput(fromEl) {
    if (document.activeElement && isPromptInputElement(document.activeElement)) {
      if (!fromEl || !fromEl.closest('form') || fromEl.closest('form').contains(document.activeElement)) {
        return document.activeElement;
      }
    }

    if (fromEl instanceof Element) {
      let scope = fromEl.closest('form');
      if (!scope) {
        let cur = fromEl.parentElement;
        for (let i = 0; i < 5 && cur; i++) {
          if (cur.querySelector('textarea, [contenteditable="true"], [contenteditable=""]')) {
            scope = cur;
            break;
          }
          cur = cur.parentElement;
        }
      }
      if (scope) {
        const candidates = scope.querySelectorAll('textarea, [contenteditable="true"], [contenteditable=""]');
        for (const c of candidates) {
          if (isPromptInputElement(c) && isVisibleElement(c)) return c;
        }
      }
    }

    const globalSelectors = [
      '#prompt-textarea',
      '.ProseMirror[contenteditable="true"]',
      'rich-textarea [contenteditable="true"]',
      'textarea',
      '[contenteditable="true"]'
    ];
    for (const sel of globalSelectors) {
      const list = document.querySelectorAll(sel);
      for (const el of list) {
        if (isPromptInputElement(el) && isVisibleElement(el)) return el;
      }
    }
    return null;
  }

  function findSendButtonForInput(inputEl) {
    const scope = inputEl.closest('form') || inputEl.parentElement?.parentElement || document;
    const buttons = scope.querySelectorAll('button, [role="button"], input[type="submit"]');
    for (const btn of buttons) {
      const matched = findSendButton(btn);
      if (matched && isVisibleElement(matched)) return matched;
    }
    return null;
  }

  function getInputText(el) {
    if (!el) return '';
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      return el.value || '';
    }
    return el.innerText || el.textContent || '';
  }

  function setInputText(el, newText) {
    if (!el) return;
    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      if (setter) {
        setter.call(el, newText);
      } else {
        el.value = newText;
      }
      el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertReplacementText', data: newText }));
      el.dispatchEvent(new Event('change', { bubbles: true }));
      return;
    }

    el.focus();
    const sel = window.getSelection();
    if (sel) {
      const range = document.createRange();
      range.selectNodeContents(el);
      sel.removeAllRanges();
      sel.addRange(range);
      let inserted = false;
      try {
        inserted = document.execCommand('insertText', false, newText);
      } catch (_) {
        inserted = false;
      }
      if (!inserted || getInputText(el).trim() !== newText.trim()) {
        el.innerText = newText;
        el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: newText }));
      }
    } else {
      el.innerText = newText;
      el.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: newText }));
    }
  }

  function insertTextAtCursor(el, textToInsert) {
    if (!el) return;
    el.focus();

    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {
      const val = el.value || '';
      const start = typeof el.selectionStart === 'number' ? el.selectionStart : val.length;
      const end = typeof el.selectionEnd === 'number' ? el.selectionEnd : val.length;
      const nextVal = val.slice(0, start) + textToInsert + val.slice(end);
      setInputText(el, nextVal);
      const caret = start + textToInsert.length;
      try {
        el.setSelectionRange(caret, caret);
      } catch (_) {
        // Ignore if unsupported
      }
      return;
    }

    const sel = window.getSelection();
    let inserted = false;
    if (sel && sel.rangeCount > 0 && el.contains(sel.anchorNode)) {
      try {
        inserted = document.execCommand('insertText', false, textToInsert);
      } catch (_) {
        inserted = false;
      }
    }
    if (!inserted) {
      const existing = getInputText(el);
      const separator = existing && !existing.endsWith(' ') && !existing.endsWith('\n') ? ' ' : '';
      setInputText(el, existing + separator + textToInsert);
    }
  }

  // =========================================================================
  // Floating UI (Dark Cybersecurity Banner, Scanning Pill & Unmask Dock)
  // =========================================================================
  function getHostLabel() {
    if (location.protocol === 'file:') return 'demo-chat (local)';
    return location.hostname || 'unknown-host';
  }

  function announceSR(message) {
    if (!liveRegionEl) return;
    liveRegionEl.textContent = '';
    requestAnimationFrame(() => {
      if (liveRegionEl) liveRegionEl.textContent = message;
    });
  }

  function showScanningPill(label = 'AegisPrompt Scanning...') {
    ensureUI();
    if (!dockEl || !scanningPillEl) return;
    dockEl.hidden = false;
    scanningPillEl.querySelector('.aegisprompt-scanning-label').textContent = label;
    scanningPillEl.hidden = false;
    if (typeof dockEl.showPopover === 'function' && !dockEl.matches(':popover-open')) {
      try {
        dockEl.showPopover();
      } catch (_) {
        // Fallback fixed layout
      }
    }
  }

  function hideScanningPill() {
    if (scanningPillEl) {
      scanningPillEl.hidden = true;
    }
    updateDockVisibility();
  }

  function showToast(message) {
    ensureUI();
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.hidden = false;
    requestAnimationFrame(() => {
      if (toastEl) toastEl.classList.add('aegisprompt-toast-visible');
    });
    announceSR(message);
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      if (!toastEl) return;
      toastEl.classList.remove('aegisprompt-toast-visible');
      setTimeout(() => {
        if (toastEl && !toastEl.classList.contains('aegisprompt-toast-visible')) {
          toastEl.hidden = true;
        }
      }, 200);
    }, 3200);
  }

  function ensureUI() {
    if (!document.body && !document.documentElement) return;
    const mountTarget = document.body || document.documentElement;

    if (!liveRegionEl || !liveRegionEl.isConnected) {
      liveRegionEl = document.createElement('div');
      liveRegionEl.className = 'aegisprompt-sr-only aegisprompt-ui';
      liveRegionEl.setAttribute('aria-live', 'polite');
      mountTarget.appendChild(liveRegionEl);
    }

    if (!dockEl || !dockEl.isConnected) {
      dockEl = document.createElement('div');
      dockEl.id = 'aegisprompt-dock';
      dockEl.className = 'aegisprompt-dock aegisprompt-ui';
      dockEl.setAttribute('role', 'region');
      dockEl.setAttribute('aria-label', 'AegisPrompt Controls');
      if (Object.hasOwn(HTMLElement.prototype, 'popover')) {
        dockEl.setAttribute('popover', 'manual');
      }

      unmaskBtnEl = document.createElement('button');
      unmaskBtnEl.type = 'button';
      unmaskBtnEl.id = 'aegisprompt-unmask-btn';
      unmaskBtnEl.className = 'aegisprompt-unmask-btn';
      unmaskBtnEl.title = 'Swap masked placeholders in AI replies back locally on screen';
      unmaskBtnEl.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        toggleUnmaskRepliesOnPage();
      });

      scanningPillEl = document.createElement('div');
      scanningPillEl.id = 'aegisprompt-scanning-pill';
      scanningPillEl.className = 'aegisprompt-scanning-pill';
      scanningPillEl.hidden = true;
      scanningPillEl.setAttribute('role', 'status');

      const dot = document.createElement('span');
      dot.className = 'aegisprompt-pulse-dot';
      dot.setAttribute('aria-hidden', 'true');

      const scanText = document.createElement('span');
      scanText.className = 'aegisprompt-scanning-label';
      scanText.textContent = 'AegisPrompt Scanning...';

      scanningPillEl.appendChild(dot);
      scanningPillEl.appendChild(scanText);

      toastEl = document.createElement('div');
      toastEl.id = 'aegisprompt-toast';
      toastEl.className = 'aegisprompt-toast';
      toastEl.hidden = true;

      dockEl.appendChild(unmaskBtnEl);
      dockEl.appendChild(scanningPillEl);
      dockEl.appendChild(toastEl);
      mountTarget.appendChild(dockEl);

      if (typeof dockEl.showPopover === 'function') {
        try {
          dockEl.showPopover();
        } catch (_) {
          // Ignore if top-layer isn't ready yet
        }
      }
      renderUnmaskButton();
    }

    if (!modalEl || !modalEl.isConnected) {
      modalEl = document.createElement('dialog');
      modalEl.id = 'aegisprompt-modal';
      modalEl.className = 'aegisprompt-modal aegisprompt-ui';
      modalEl.setAttribute('aria-labelledby', 'aegisprompt-modal-title');

      modalEl.innerHTML = `
        <div class="aegisprompt-modal-header">
          <div class="aegisprompt-brand">
            <span class="aegisprompt-shield-badge" aria-hidden="true">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <path d="m9 12 2 2 4-4"/>
              </svg>
            </span>
            <div class="aegisprompt-title-wrap">
              <h1 id="aegisprompt-modal-title" class="aegisprompt-title">AegisPrompt Threat Intercepted</h1>
              <p id="aegisprompt-modal-subtitle" class="aegisprompt-subtitle">Firewall paused outbound prompt for inspection</p>
            </div>
          </div>
          <div class="aegisprompt-header-badges">
            <span id="aegisprompt-score-badge" class="aegisprompt-score-badge">0/100</span>
            <span id="aegisprompt-risk-badge" class="aegisprompt-risk-badge aegisprompt-risk-high">HIGH RISK</span>
          </div>
        </div>
        <div class="aegisprompt-modal-body">
          <div id="aegisprompt-engine-card" class="aegisprompt-engine-card" data-engine="Local Rules">
            <div class="aegisprompt-engine-top">
              <span id="aegisprompt-engine-pill" class="aegisprompt-engine-pill">Caught by: Local Rules</span>
              <span id="aegisprompt-engine-score" class="aegisprompt-engine-score">Risk Score: 0 / 100</span>
            </div>
            <p id="aegisprompt-reason-text" class="aegisprompt-reason-text"></p>
          </div>
          <ul id="aegisprompt-threat-list" class="aegisprompt-threat-list"></ul>
          <div class="aegisprompt-preview-box">
            <p class="aegisprompt-preview-title">Sanitized Preview (Reversible Local Map)</p>
            <pre id="aegisprompt-preview-text" class="aegisprompt-preview-text"></pre>
          </div>
        </div>
        <div id="aegisprompt-modal-footer" class="aegisprompt-modal-footer"></div>
      `;

      modalEl.addEventListener('cancel', (e) => {
        e.preventDefault();
        resolveActiveModal('cancel');
      });

      modalEl.addEventListener('close', () => {
        modalEl.returnValue = '';
      });

      mountTarget.appendChild(modalEl);
    }
    applyThemeToUI();
  }

  function renderUnmaskButton() {
    if (!unmaskBtnEl) return;
    const count = tokenMap.size;
    unmaskBtnEl.dataset.active = String(count > 0);
    unmaskBtnEl.innerHTML = '';

    const iconSpan = document.createElement('span');
    iconSpan.setAttribute('aria-hidden', 'true');
    iconSpan.textContent = isReplyUnmasked ? '🔒' : '🔓';

    const labelSpan = document.createElement('span');
    labelSpan.textContent = isReplyUnmasked ? 'Re-mask Reply' : 'Unmask Reply';

    const countSpan = document.createElement('span');
    countSpan.className = 'aegisprompt-unmask-count';
    countSpan.textContent = String(count);

    unmaskBtnEl.appendChild(iconSpan);
    unmaskBtnEl.appendChild(labelSpan);
    unmaskBtnEl.appendChild(countSpan);
  }

  function updateDockVisibility() {
    if (!dockEl) return;
    const scanningVisible = scanningPillEl ? !scanningPillEl.hidden : false;
    dockEl.hidden = !shieldEnabled && tokenMap.size === 0 && !scanningVisible;
    renderUnmaskButton();
    if (!dockEl.hidden && typeof dockEl.showPopover === 'function' && !dockEl.matches(':popover-open')) {
      try {
        dockEl.showPopover();
      } catch (_) {
        // Fallback fixed positioning already handles visibility
      }
    }
  }

  function resolveActiveModal(decision) {
    if (modalEl && modalEl.open) {
      modalEl.close(decision);
    }
    if (activePromptResolve) {
      const fn = activePromptResolve;
      activePromptResolve = null;
      fn(decision);
    }
  }

  function normalizeDetectedBy(engine) {
    if (
      engine === 'Local AI (Ollama)' ||
      engine === 'Local AI (Error)' ||
      engine === 'AI Deep Scan'
    ) {
      return engine;
    }
    return 'Local Rules';
  }

  async function showThreatBanner(scanResult, source) {
    await refreshSettingsAsync(80);
    ensureUI();
    if (!modalEl) return 'cancel';
    applyThemeToUI();

    if (activePromptResolve) {
      resolveActiveModal('cancel');
    }

    const subtitleEl = modalEl.querySelector('#aegisprompt-modal-subtitle');
    const scoreBadgeEl = modalEl.querySelector('#aegisprompt-score-badge');
    const riskBadgeEl = modalEl.querySelector('#aegisprompt-risk-badge');
    const engineCardEl = modalEl.querySelector('#aegisprompt-engine-card');
    const enginePillEl = modalEl.querySelector('#aegisprompt-engine-pill');
    const engineScoreEl = modalEl.querySelector('#aegisprompt-engine-score');
    const reasonTextEl = modalEl.querySelector('#aegisprompt-reason-text');
    const listEl = modalEl.querySelector('#aegisprompt-threat-list');
    const previewEl = modalEl.querySelector('#aegisprompt-preview-text');
    const footerEl = modalEl.querySelector('#aegisprompt-modal-footer');

    const detectedBy = normalizeDetectedBy(scanResult.detectedBy);
    const numericScore = Math.max(0, Math.min(100, Number(scanResult.riskScore) || 0));

    subtitleEl.textContent =
      source === 'paste'
        ? `${detectedBy} intercepted clipboard paste before insertion`
        : `${detectedBy} paused outbound prompt submission`;

    scoreBadgeEl.textContent = `${numericScore}/100`;

    const riskClassMap = {
      CRITICAL: 'aegisprompt-risk-critical',
      HIGH: 'aegisprompt-risk-high',
      MEDIUM: 'aegisprompt-risk-medium',
      LOW: 'aegisprompt-risk-low'
    };
    riskBadgeEl.className = `aegisprompt-risk-badge ${riskClassMap[scanResult.riskLevel] || 'aegisprompt-risk-high'}`;
    riskBadgeEl.textContent = `${scanResult.riskLevel} RISK`;

    engineCardEl.dataset.engine = detectedBy;
    enginePillEl.textContent = `Caught by: ${detectedBy}`;
    engineScoreEl.textContent = `Risk Score: ${numericScore} / 100`;
    reasonTextEl.textContent = scanResult.reason || 'Potential sensitive data or attack pattern detected.';

    listEl.innerHTML = '';
    for (const threat of scanResult.threats) {
      const li = document.createElement('li');
      li.className = 'aegisprompt-threat-item';

      const left = document.createElement('div');
      left.className = 'aegisprompt-threat-left';

      const lbl = document.createElement('span');
      lbl.className = 'aegisprompt-threat-label';
      lbl.textContent = threat.label;

      const snip = document.createElement('span');
      snip.className = 'aegisprompt-threat-snippet';
      snip.textContent = threat.preview;

      left.appendChild(lbl);
      left.appendChild(snip);

      const pill = document.createElement('span');
      pill.className = 'aegisprompt-token-pill';
      pill.textContent = threat.placeholder;

      li.appendChild(left);
      li.appendChild(pill);
      listEl.appendChild(li);
    }

    previewEl.textContent = scanResult.sanitizedText || '[Empty after sanitization]';

    footerEl.innerHTML = '';
    const addButton = (label, cls, decision, autofocus = false) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = `aegisprompt-btn ${cls}`;
      btn.textContent = label;
      if (autofocus) btn.autofocus = true;
      btn.addEventListener('click', () => resolveActiveModal(decision));
      footerEl.appendChild(btn);
      return btn;
    };

    if (source === 'paste') {
      addButton('Mask & Insert', 'aegisprompt-btn-primary', 'mask-insert', true);
      addButton('Mask & Send', 'aegisprompt-btn-secondary', 'mask-send');
      addButton('Send Anyway (Logged)', 'aegisprompt-btn-warn', 'send-anyway');
      addButton('Cancel', 'aegisprompt-btn-ghost', 'cancel');
    } else {
      addButton('Mask & Send', 'aegisprompt-btn-primary', 'mask-send', true);
      addButton('Send Anyway (Logged)', 'aegisprompt-btn-warn', 'send-anyway');
      addButton('Cancel', 'aegisprompt-btn-ghost', 'cancel');
    }

    if (!modalEl.open) {
      modalEl.showModal();
    }

    return new Promise((resolve) => {
      activePromptResolve = resolve;
    });
  }

  // =========================================================================
  // Reversible Unmask Reply (Local DOM Swap)
  // =========================================================================
  async function toggleUnmaskRepliesOnPage() {
    if (tokenMap.size === 0) {
      showToast('No masked secrets in memory for this tab yet.');
      return;
    }

    if (isReplyUnmasked) {
      const spans = Array.from(document.querySelectorAll('span.aegisprompt-unmasked-value[data-ap-token]'));
      const BATCH = 20;
      for (let i = 0; i < spans.length; i += BATCH) {
        const batch = spans.slice(i, i + BATCH);
        await new Promise((r) =>
          requestAnimationFrame(() => {
            for (const sp of batch) {
              const token = sp.getAttribute('data-ap-token') || '';
              sp.replaceWith(document.createTextNode(token));
            }
            r();
          })
        );
        if (globalThis.scheduler?.yield) await scheduler.yield();
      }
      isReplyUnmasked = false;
      renderUnmaskButton();
      showToast(`Re-masked ${spans.length} placeholder${spans.length === 1 ? '' : 's'} on screen.`);
      return;
    }

    const tokenRegex = /\[([A-Z_]+_\d+)\]/g;
    const textNodes = [];
    const walker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        if (!node.nodeValue || !node.nodeValue.includes('[')) return NodeFilter.FILTER_REJECT;
        const parent = node.parentElement;
        if (!parent) return NodeFilter.FILTER_REJECT;
        const tag = parent.tagName;
        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEXTAREA' || tag === 'INPUT') {
          return NodeFilter.FILTER_REJECT;
        }
        if (parent.isContentEditable || parent.closest('[contenteditable="true"], [contenteditable=""], .aegisprompt-ui')) {
          return NodeFilter.FILTER_REJECT;
        }
        tokenRegex.lastIndex = 0;
        let hasKnown = false;
        let m;
        while ((m = tokenRegex.exec(node.nodeValue)) !== null) {
          if (tokenMap.has(m[0])) {
            hasKnown = true;
            break;
          }
        }
        return hasKnown ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
      }
    });

    let current;
    while ((current = walker.nextNode())) {
      textNodes.push(current);
    }

    if (textNodes.length === 0) {
      showToast('No masked placeholders found in AI replies yet.');
      return;
    }

    let restoredCount = 0;
    const BATCH = 20;
    for (let i = 0; i < textNodes.length; i += BATCH) {
      const batch = textNodes.slice(i, i + BATCH);
      await new Promise((r) =>
        requestAnimationFrame(() => {
          for (const textNode of batch) {
            const text = textNode.nodeValue || '';
            const frag = document.createDocumentFragment();
            let lastIdx = 0;
            tokenRegex.lastIndex = 0;
            let m;
            while ((m = tokenRegex.exec(text)) !== null) {
              const placeholder = m[0];
              if (!tokenMap.has(placeholder)) continue;
              if (m.index > lastIdx) {
                frag.appendChild(document.createTextNode(text.slice(lastIdx, m.index)));
              }
              const span = document.createElement('span');
              span.className = 'aegisprompt-unmasked-value';
              span.setAttribute('data-ap-token', placeholder);
              span.setAttribute('data-ap-theme', themeMode === 'light' ? 'light' : 'dark');
              span.title = `Locally unmasked from ${placeholder}`;
              span.textContent = tokenMap.get(placeholder);
              frag.appendChild(span);
              restoredCount++;
              lastIdx = m.index + placeholder.length;
            }
            if (lastIdx < text.length) {
              frag.appendChild(document.createTextNode(text.slice(lastIdx)));
            }
            if (textNode.parentNode) {
              textNode.parentNode.replaceChild(frag, textNode);
            }
          }
          r();
        })
      );
      if (globalThis.scheduler?.yield) await scheduler.yield();
    }

    isReplyUnmasked = restoredCount > 0;
    renderUnmaskButton();
    if (restoredCount > 0) {
      showToast(`Locally unmasked ${restoredCount} placeholder${restoredCount === 1 ? '' : 's'} on screen.`);
    } else {
      showToast('No masked placeholders found in AI replies yet.');
    }
  }

  // =========================================================================
  // Background Messaging & Layer 2 Hook
  // =========================================================================
  function logEvent(payload) {
    try {
      chrome.runtime.sendMessage(
        {
          type: 'LOG_EVENT',
          payload: {
            ...payload,
            host: getHostLabel()
          }
        },
        () => {
          void chrome.runtime.lastError;
        }
      );
    } catch (_) {
      // Ignore if context invalidated
    }
  }

  function requestDeepScan(text) {
    return new Promise((resolve) => {
      try {
        const timer = setTimeout(
          () => resolve({ ok: false, isThreat: false, riskScore: 0, attackType: 'None', error: 'Timed out', reason: 'Timed out', detectedBy: 'Local AI (Ollama)' }),
          11500
        );
        chrome.runtime.sendMessage(
          {
            type: 'DEEP_SCAN',
            payload: { text, host: getHostLabel() }
          },
          (response) => {
            clearTimeout(timer);
            if (chrome.runtime.lastError) {
              resolve({ ok: false, isThreat: false, riskScore: 0, attackType: 'None', error: chrome.runtime.lastError.message, reason: chrome.runtime.lastError.message, detectedBy: 'Local AI (Ollama)' });
              return;
            }
            resolve(response || { ok: false, isThreat: false, riskScore: 0, attackType: 'None', error: 'No response', reason: 'No response', detectedBy: 'Local AI (Ollama)' });
          }
        );
      } catch (err) {
        resolve({ ok: false, isThreat: false, riskScore: 0, attackType: 'None', error: err?.message || 'runtime error', reason: err?.message || 'runtime error', detectedBy: 'Local AI (Ollama)' });
      }
    });
  }

  // =========================================================================
  // Synchronous Capture-Phase Interception + One-Time Bypass Flag
  // =========================================================================
  function consumeOneTimeBypass() {
    if (!oneTimeBypass) return false;
    oneTimeBypass = false;
    return true;
  }

  function dispatchSubmitAction(inputEl, sendBtn, triggerType) {
    if (triggerType === 'click' && sendBtn && sendBtn.isConnected) {
      oneTimeBypass = true;
      try {
        sendBtn.click();
      } finally {
        oneTimeBypass = false;
      }
      return;
    }

    if (inputEl && inputEl.isConnected) {
      inputEl.focus();
      const enterEvt = new KeyboardEvent('keydown', {
        key: 'Enter',
        code: 'Enter',
        keyCode: 13,
        which: 13,
        bubbles: true,
        cancelable: true
      });
      oneTimeBypass = true;
      let notPrevented = true;
      try {
        notPrevented = inputEl.dispatchEvent(enterEvt);
      } finally {
        oneTimeBypass = false;
      }

      if (notPrevented && getInputText(inputEl).trim().length > 0) {
        const fallbackBtn = sendBtn || findSendButtonForInput(inputEl);
        oneTimeBypass = true;
        try {
          if (fallbackBtn) {
            fallbackBtn.click();
          } else if (inputEl.form && typeof inputEl.form.requestSubmit === 'function') {
            inputEl.form.requestSubmit();
          }
        } finally {
          oneTimeBypass = false;
        }
      }
    }
  }

  async function handleSubmissionIntercept(inputEl, sendBtn, triggerType) {
    if (isScanning) return;
    const rawText = getInputText(inputEl);
    if (!rawText || !rawText.trim()) return;

    isScanning = true;
    showScanningPill('AegisPrompt Scanning...');

    try {
      const scanStart = Date.now();
      const layer1 = scanText(rawText);

      // If Layer 1 Local Rules found threats, inspect immediately (brief scanning pill visibility)
      if (layer1.hasThreats) {
        const elapsed = Date.now() - scanStart;
        if (elapsed < 120) {
          await new Promise((r) => setTimeout(r, 120 - elapsed));
        }
        hideScanningPill();

        const decision = await showThreatBanner(layer1, triggerType);
        await applyDecision(decision, layer1, inputEl, sendBtn, triggerType);
        return;
      }

      // Layer 1 clean -> run Layer 2 (Local Ollama instance exclusively in background.js)
      const layer2 = await requestDeepScan(layer1.normalizedText);
      const elapsed = Date.now() - scanStart;
      if (elapsed < 140) {
        await new Promise((r) => setTimeout(r, 140 - elapsed));
      }
      hideScanningPill();

      const layer2Error = !layer2?.skipped && layer2?.ok === false
        ? (layer2?.error || layer2?.reason || 'Local Ollama unavailable')
        : '';

      if (layer2Error) {
        showToast(
          /^Ollama|^Local Ollama/i.test(layer2Error)
            ? layer2Error
            : `Local AI (Ollama) unavailable: ${layer2Error}`
        );
      }

      if (layer2 && layer2.ok !== false && layer2.isThreat) {
        const score = Math.max(0, Math.min(100, Number(layer2.riskScore) || 75));
        const riskLevel = score >= 85 ? 'CRITICAL' : score >= 65 ? 'HIGH' : score >= 40 ? 'MEDIUM' : 'LOW';
        const attackType = layer2.attackType || 'Semantic Prompt Threat';
        const detectedBy = normalizeDetectedBy(layer2.detectedBy);

        const layer2Result = {
          rawText,
          normalizedText: layer1.normalizedText,
          sanitizedText: `[REDACTED_UNSAFE_PROMPT: ${attackType}]`,
          invisibleCount: layer1.invisibleCount,
          threats: [
            {
              category: 'INJECTION_BLOCKED',
              label: `${attackType} (${detectedBy})`,
              preview: layer2.reason || 'Detected high-risk semantic intent.',
              placeholder: `[AI_BLOCKED_1]`,
              isSecret: false,
              severity: score
            }
          ],
          hasThreats: true,
          hasInjection: true,
          secretCount: 0,
          riskScore: score,
          riskLevel,
          detectedBy,
          reason: layer2.reason || `Potential jailbreak or exfiltration intent flagged by ${detectedBy}.`,
          pendingPairs: new Map(),
          nextCounters: { ...categoryCounters }
        };

        const decision = await showThreatBanner(layer2Result, triggerType);
        await applyDecision(decision, layer2Result, inputEl, sendBtn, triggerType);
        return;
      }

      // Safe (or Layer 1 clear when Layer 2 is disabled/unavailable) -> log & submit
      if (layer1.invisibleCount > 0) {
        setInputText(inputEl, layer1.normalizedText);
      }
      const safeDetectedBy = layer2Error
        ? 'Local AI (Error)'
        : layer2?.skipped
          ? 'Local Rules'
          : normalizeDetectedBy(layer2?.detectedBy);
      logEvent({
        action: 'SAFE',
        source: triggerType,
        detectedBy: safeDetectedBy,
        riskScore: Number(layer2?.riskScore) || 0,
        riskLevel: 'LOW',
        threats: [],
        maskedCount: 0,
        blockedAttack: false,
        preview: layer1.normalizedText.slice(0, 90)
      });
      dispatchSubmitAction(inputEl, sendBtn, triggerType);
    } finally {
      hideScanningPill();
      isScanning = false;
    }
  }

  async function applyDecision(decision, scanResult, inputEl, sendBtn, triggerType) {
    if (decision === 'mask-send') {
      const maskedCount = commitMaskedPairs(scanResult);
      setInputText(inputEl, scanResult.sanitizedText);
      logEvent({
        action: 'MASKED',
        source: triggerType,
        detectedBy: scanResult.detectedBy || 'Local Rules',
        riskScore: scanResult.riskScore || 0,
        riskLevel: scanResult.riskLevel,
        threats: scanResult.threats.map((t) => t.label),
        maskedCount,
        blockedAttack: scanResult.hasInjection,
        preview: scanResult.sanitizedText.slice(0, 100)
      });
      showToast(
        maskedCount > 0
          ? `Masked ${maskedCount} secret${maskedCount === 1 ? '' : 's'} & sent safely.`
          : 'Neutralized threat & sent safely.'
      );
      dispatchSubmitAction(inputEl, sendBtn, triggerType);
      return;
    }

    if (decision === 'send-anyway') {
      logEvent({
        action: 'OVERRIDE',
        source: triggerType,
        detectedBy: scanResult.detectedBy || 'Local Rules',
        riskScore: scanResult.riskScore || 0,
        riskLevel: scanResult.riskLevel,
        threats: scanResult.threats.map((t) => t.label),
        maskedCount: 0,
        blockedAttack: false,
        preview: scanResult.sanitizedText.slice(0, 100)
      });
      showToast('Sent unmasked (logged to Audit Log).');
      dispatchSubmitAction(inputEl, sendBtn, triggerType);
      return;
    }

    logEvent({
      action: 'BLOCKED',
      source: triggerType,
      detectedBy: scanResult.detectedBy || 'Local Rules',
      riskScore: scanResult.riskScore || 0,
      riskLevel: scanResult.riskLevel,
      threats: scanResult.threats.map((t) => t.label),
      maskedCount: 0,
      blockedAttack: true,
      preview: scanResult.sanitizedText.slice(0, 100)
    });
    showToast('Prompt submission blocked by AegisPrompt.');
    if (inputEl && inputEl.isConnected) inputEl.focus();
  }

  async function handlePasteDecision(decision, scanResult, inputEl) {
    if (decision === 'mask-insert') {
      const maskedCount = commitMaskedPairs(scanResult);
      insertTextAtCursor(inputEl, scanResult.sanitizedText);
      logEvent({
        action: 'MASKED',
        source: 'paste',
        detectedBy: 'Local Rules',
        riskScore: scanResult.riskScore || 0,
        riskLevel: scanResult.riskLevel,
        threats: scanResult.threats.map((t) => t.label),
        maskedCount,
        blockedAttack: scanResult.hasInjection,
        preview: scanResult.sanitizedText.slice(0, 100)
      });
      showToast(
        maskedCount > 0
          ? `Masked ${maskedCount} secret${maskedCount === 1 ? '' : 's'} into prompt.`
          : 'Inserted sanitized text into prompt.'
      );
      return;
    }

    if (decision === 'mask-send') {
      const maskedCount = commitMaskedPairs(scanResult);
      insertTextAtCursor(inputEl, scanResult.sanitizedText);
      const combined = getInputText(inputEl);
      const combinedScan = scanText(combined);
      if (combinedScan.hasThreats) {
        commitMaskedPairs(combinedScan);
        setInputText(inputEl, combinedScan.sanitizedText);
      }
      logEvent({
        action: 'MASKED',
        source: 'paste',
        detectedBy: 'Local Rules',
        riskScore: scanResult.riskScore || 0,
        riskLevel: scanResult.riskLevel,
        threats: scanResult.threats.map((t) => t.label),
        maskedCount: maskedCount + (combinedScan.hasThreats ? combinedScan.secretCount : 0),
        blockedAttack: scanResult.hasInjection || combinedScan.hasInjection,
        preview: getInputText(inputEl).slice(0, 100)
      });
      showToast('Masked pasted secrets & sent safely.');
      dispatchSubmitAction(inputEl, findSendButtonForInput(inputEl), 'enter');
      return;
    }

    if (decision === 'send-anyway') {
      insertTextAtCursor(inputEl, scanResult.rawText);
      logEvent({
        action: 'OVERRIDE',
        source: 'paste',
        detectedBy: 'Local Rules',
        riskScore: scanResult.riskScore || 0,
        riskLevel: scanResult.riskLevel,
        threats: scanResult.threats.map((t) => t.label),
        maskedCount: 0,
        blockedAttack: false,
        preview: scanResult.sanitizedText.slice(0, 100)
      });
      showToast('Pasted unmasked (logged to Audit Log).');
      return;
    }

    logEvent({
      action: 'BLOCKED',
      source: 'paste',
      detectedBy: 'Local Rules',
      riskScore: scanResult.riskScore || 0,
      riskLevel: scanResult.riskLevel,
      threats: scanResult.threats.map((t) => t.label),
      maskedCount: 0,
      blockedAttack: true,
      preview: scanResult.sanitizedText.slice(0, 100)
    });
    showToast('Unsafe paste blocked by AegisPrompt.');
    if (inputEl && inputEl.isConnected) inputEl.focus();
  }

  // 1. Capture-phase PASTE listener
  document.addEventListener(
    'paste',
    (e) => {
      if (!shieldEnabled || consumeOneTimeBypass()) return;
      const inputEl = findPromptInputFromTarget(e.target);
      if (!inputEl) return;

      const pastedText = e.clipboardData?.getData('text/plain') || '';
      if (!pastedText) return;

      const scanResult = scanText(pastedText);
      if (!scanResult.hasThreats) return;

      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();

      showThreatBanner(scanResult, 'paste').then((decision) => {
        handlePasteDecision(decision, scanResult, inputEl);
      });
    },
    { capture: true }
  );

  // 2. Capture-phase KEYDOWN (Enter) listener — sync block FIRST, then async Layer 1 + Layer 2
  document.addEventListener(
    'keydown',
    (e) => {
      if (!shieldEnabled) return;
      if (e.key !== 'Enter' || e.repeat || e.shiftKey || e.ctrlKey || e.metaKey || e.altKey || e.isComposing) {
        return;
      }
      const inputEl = findPromptInputFromTarget(e.target);
      if (!inputEl) return;

      if (consumeOneTimeBypass()) return;

      const rawText = getInputText(inputEl);
      if (!rawText || !rawText.trim()) return;

      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      handleSubmissionIntercept(inputEl, findSendButtonForInput(inputEl), 'enter');
    },
    { capture: true }
  );

  // 3. Capture-phase Send Button CLICK listener — sync block FIRST, then async Layer 1 + Layer 2
  document.addEventListener(
    'click',
    (e) => {
      if (!shieldEnabled) return;
      const sendBtn = findSendButton(e.target);
      if (!sendBtn) return;

      if (consumeOneTimeBypass()) return;

      const inputEl = findActivePromptInput(sendBtn);
      if (!inputEl) return;

      const rawText = getInputText(inputEl);
      if (!rawText || !rawText.trim()) return;

      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      handleSubmissionIntercept(inputEl, sendBtn, 'click');
    },
    { capture: true }
  );

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      ensureUI();
      updateDockVisibility();
    });
  } else {
    ensureUI();
    updateDockVisibility();
  }
})();
