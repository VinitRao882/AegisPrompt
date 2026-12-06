'use strict';

document.addEventListener('DOMContentLoaded', async () => {
  const shieldToggle = document.getElementById('shieldToggle');
  const shieldStatusPill = document.getElementById('shieldStatusPill');
  const shieldStatusText = document.getElementById('shieldStatusText');
  const toggleStateLabel = document.getElementById('toggleStateLabel');
  const themeToggleBtn = document.getElementById('themeToggleBtn');

  const statScanned = document.getElementById('statScanned');
  const statMasked = document.getElementById('statMasked');
  const statBlocked = document.getElementById('statBlocked');
  const postureSummary = document.getElementById('postureSummary');
  const postureGradeBadge = document.getElementById('postureGradeBadge');

  const deepScanToggle = document.getElementById('deepScanToggle');
  const deepScanToggleLabel = document.getElementById('deepScanToggleLabel');
  const deepScanChip = document.getElementById('deepScanChip');
  const ollamaStatusRow = document.getElementById('ollamaStatusRow');
  const ollamaStatusText = document.getElementById('ollamaStatusText');

  const auditList = document.getElementById('auditList');
  const clearLogsBtn = document.getElementById('clearLogsBtn');

  const SUN_SVG =
    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>';
  const MOON_SVG =
    '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>';

  function formatTime(iso) {
    try {
      const d = new Date(iso);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch (_) {
      return '';
    }
  }

  function renderTheme(mode) {
    const isLight = mode === 'light';
    const nextTheme = isLight ? 'light' : 'dark';
    document.documentElement.dataset.theme = nextTheme;
    themeToggleBtn.setAttribute('aria-pressed', String(isLight));
    themeToggleBtn.title = isLight ? 'Switch to Dark mode' : 'Switch to Light mode';
    themeToggleBtn.setAttribute('aria-label', isLight ? 'Switch to Dark mode' : 'Switch to Light mode');
    themeToggleBtn.innerHTML = isLight ? MOON_SVG : SUN_SVG;
  }

  function renderShieldState(enabled) {
    const isOn = Boolean(enabled);
    shieldToggle.checked = isOn;
    shieldStatusPill.dataset.enabled = String(isOn);
    shieldStatusText.textContent = isOn ? 'SHIELD ACTIVE' : 'SHIELD PAUSED';
    toggleStateLabel.textContent = isOn ? 'ON' : 'OFF';
  }

  function computeSecurityPosture(stats) {
    const scanned = Math.max(0, Number(stats?.scanned) || 0);
    const overridden = Math.max(0, Number(stats?.overridden) || 0);

    if (scanned === 0) {
      return {
        grade: 'A+',
        tone: 'emerald',
        summary: 'Ready — No leaks detected'
      };
    }

    if (overridden === 0) {
      return {
        grade: 'A+',
        tone: 'emerald',
        summary: 'Zero risky overrides — Strong protection'
      };
    }

    const safetyRate = ((scanned - overridden) / scanned) * 100;
    let grade = 'F';
    let tone = 'red';
    if (safetyRate >= 90) {
      grade = 'A';
      tone = 'emerald';
    } else if (safetyRate >= 75) {
      grade = 'B';
      tone = 'cyan';
    } else if (safetyRate >= 60) {
      grade = 'C';
      tone = 'amber';
    } else if (safetyRate >= 40) {
      grade = 'D';
      tone = 'orange';
    }

    return {
      grade,
      tone,
      summary: `${overridden} unmasked ${overridden === 1 ? 'override' : 'overrides'} logged`
    };
  }

  function renderPosture(stats) {
    const posture = computeSecurityPosture(stats);
    postureGradeBadge.textContent = posture.grade;
    postureGradeBadge.dataset.tone = posture.tone;
    postureGradeBadge.setAttribute('aria-label', `Security Posture Grade ${posture.grade}`);
    postureSummary.textContent = posture.summary;
  }

  function renderStats(stats) {
    statScanned.textContent = String(stats?.scanned ?? 0);
    statMasked.textContent = String(stats?.masked ?? 0);
    statBlocked.textContent = String(stats?.blocked ?? 0);
    renderPosture(stats);
  }

  let cachedOllamaStatus = { ok: false, model: null, models: [], error: '' };

  function renderDeepScanState(deepEnabled, ollamaStatus = cachedOllamaStatus) {
    const isOn = Boolean(deepEnabled);
    deepScanToggle.checked = isOn;
    deepScanToggleLabel.textContent = isOn ? 'ON' : 'OFF';

    if (!isOn) {
      deepScanChip.dataset.state = 'paused';
      deepScanChip.textContent = 'AI Scan OFF';
      ollamaStatusRow.dataset.status = 'paused';
      ollamaStatusText.textContent = 'Deep AI Scan is OFF — Layer 1 Local Rules active.';
      return;
    }

    if (ollamaStatus?.pending) {
      deepScanChip.dataset.state = 'checking';
      deepScanChip.textContent = 'Checking...';
      ollamaStatusRow.dataset.status = 'checking';
      ollamaStatusText.textContent = 'Checking local Ollama (127.0.0.1:11434)...';
      return;
    }

    if (ollamaStatus?.ok && ollamaStatus?.model) {
      deepScanChip.dataset.state = 'active';
      deepScanChip.textContent = 'Ollama Ready';
      ollamaStatusRow.dataset.status = 'ready';
      ollamaStatusText.textContent = `Connected • Model: ${ollamaStatus.model}`;
      return;
    }

    if (ollamaStatus?.ok && !ollamaStatus?.model) {
      deepScanChip.dataset.state = 'warn';
      deepScanChip.textContent = 'No Model';
      ollamaStatusRow.dataset.status = 'warn';
      ollamaStatusText.textContent = 'Ollama running, no model installed (run: ollama pull qwen2.5:3b)';
      return;
    }

    const errText = String(ollamaStatus?.error || '');
    if (/403|OLLAMA_ORIGINS/i.test(errText)) {
      deepScanChip.dataset.state = 'error';
      deepScanChip.textContent = '403 Blocked';
      ollamaStatusRow.dataset.status = 'error';
      ollamaStatusText.textContent = 'Ollama 403 blocked — set OLLAMA_ORIGINS=chrome-extension://*';
      return;
    }

    deepScanChip.dataset.state = 'error';
    deepScanChip.textContent = 'Ollama Offline';
    ollamaStatusRow.dataset.status = 'error';
    ollamaStatusText.textContent = errText
      ? `Ollama offline (${errText})`
      : 'Ollama unreachable at 127.0.0.1:11434.';
  }

  async function refreshOllamaStatus() {
    if (!deepScanToggle.checked) {
      renderDeepScanState(false, cachedOllamaStatus);
      return;
    }
    renderDeepScanState(true, { pending: true });
    try {
      const status = await chrome.runtime.sendMessage({ type: 'GET_OLLAMA_STATUS' });
      cachedOllamaStatus = {
        ok: Boolean(status?.ok),
        model: status?.model || null,
        models: Array.isArray(status?.models) ? status.models : [],
        error: String(status?.error || '')
      };
    } catch (err) {
      cachedOllamaStatus = {
        ok: false,
        model: null,
        models: [],
        error: err?.message || 'Cannot reach extension worker'
      };
    }
    renderDeepScanState(deepScanToggle.checked, cachedOllamaStatus);
  }

  function renderAuditLogs(logs) {
    auditList.innerHTML = '';
    if (!Array.isArray(logs) || logs.length === 0) {
      const empty = document.createElement('li');
      empty.className = 'ap-audit-empty';
      empty.textContent = 'No scan events recorded yet.';
      auditList.appendChild(empty);
      return;
    }

    for (const item of logs) {
      const li = document.createElement('li');
      li.className = 'ap-audit-item';

      const top = document.createElement('div');
      top.className = 'ap-audit-top';

      const badges = document.createElement('div');
      badges.className = 'ap-audit-badges';

      const badge = document.createElement('span');
      const action = String(item.action || 'SAFE').toUpperCase();
      badge.className = `ap-badge ap-badge-${action}`;
      badge.textContent = action;
      badges.appendChild(badge);

      if (item.detectedBy) {
        const eng = document.createElement('span');
        eng.className = 'ap-engine-tag';
        eng.dataset.engine = item.detectedBy;
        eng.textContent = item.riskScore > 0 ? `${item.detectedBy} • ${item.riskScore}/100` : item.detectedBy;
        badges.appendChild(eng);
      }

      const meta = document.createElement('span');
      meta.className = 'ap-audit-meta';
      meta.textContent = `${item.host || 'local'} • ${formatTime(item.timestamp)}`;

      top.appendChild(badges);
      top.appendChild(meta);
      li.appendChild(top);

      if (Array.isArray(item.threats) && item.threats.length > 0) {
        const threatsEl = document.createElement('div');
        threatsEl.className = 'ap-audit-threats';
        threatsEl.textContent = item.threats.join(' • ');
        li.appendChild(threatsEl);
      }

      if (item.preview) {
        const previewEl = document.createElement('div');
        previewEl.className = 'ap-audit-preview';
        previewEl.textContent = item.preview;
        li.appendChild(previewEl);
      }

      auditList.appendChild(li);
    }
  }

  async function loadDashboard() {
    const data = await chrome.storage.local.get({
      shieldEnabled: true,
      deepScanEnabled: true,
      themeMode: 'dark',
      stats: { scanned: 0, masked: 0, blocked: 0, overridden: 0 },
      auditLogs: []
    });
    renderTheme(data.themeMode);
    renderShieldState(data.shieldEnabled);
    renderStats(data.stats);
    renderAuditLogs(data.auditLogs);
    renderDeepScanState(data.deepScanEnabled, { pending: true });
    await refreshOllamaStatus();
  }

  themeToggleBtn.addEventListener('click', async () => {
    const current = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
    const nextTheme = current === 'light' ? 'dark' : 'light';
    renderTheme(nextTheme);
    try {
      await chrome.storage.local.set({ themeMode: nextTheme });
    } catch (_) {
      // Fallback to service worker
    }
    try {
      await chrome.runtime.sendMessage({ type: 'SET_THEME_MODE', themeMode: nextTheme });
    } catch (_) {
      // Ignore if SW is waking
    }
  });

  shieldToggle.addEventListener('change', async () => {
    const enabled = shieldToggle.checked;
    renderShieldState(enabled);
    await chrome.runtime.sendMessage({ type: 'SET_SHIELD_ENABLED', enabled });
  });

  deepScanToggle.addEventListener('change', async () => {
    const deepScanEnabled = deepScanToggle.checked;
    renderDeepScanState(deepScanEnabled, cachedOllamaStatus);
    await chrome.runtime.sendMessage({
      type: 'SET_DEEP_SCAN_SETTINGS',
      deepScanEnabled
    });
    if (deepScanEnabled) {
      await refreshOllamaStatus();
    }
  });

  clearLogsBtn.addEventListener('click', async () => {
    await chrome.runtime.sendMessage({ type: 'CLEAR_LOGS' });
    renderAuditLogs([]);
  });

  chrome.storage.onChanged.addListener(async (changes, areaName) => {
    if (areaName !== 'local') return;
    if (changes.themeMode) renderTheme(changes.themeMode.newValue);
    if (changes.shieldEnabled) renderShieldState(changes.shieldEnabled.newValue);
    if (changes.stats) renderStats(changes.stats.newValue);
    if (changes.deepScanEnabled) {
      renderDeepScanState(Boolean(changes.deepScanEnabled.newValue), cachedOllamaStatus);
      if (changes.deepScanEnabled.newValue) {
        await refreshOllamaStatus();
      }
    }
    if (changes.auditLogs) renderAuditLogs(changes.auditLogs.newValue);
  });

  try {
    await loadDashboard();
  } catch (err) {
    console.error('AegisPrompt popup initialization error:', err);
  }
});
