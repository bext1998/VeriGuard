(() => {
  'use strict';

  const token = document.querySelector('meta[name="veriguard-token"]')?.content || '';
  const state = {
    defaults: null,
    recommendedKeyFile: '~/.config/veriguard/judge.key',
    contractTemplate: '',
    dirty: false,
    currentConfig: null,
    // Whether the loaded veriguard.toml explicitly wrote
    // `[immutable] paths = ...` (an explicit empty list opts OUT of the
    // generic confirm defaults and must survive a UI save verbatim).
    immutablePathsExplicit: false,
    grants: [],
    selectedGrantId: null,
    scanSuggestions: [],
  };

  const PRESETS = {
    'gemini-pro': {
      provider: 'google',
      model: 'gemini-2.5-pro',
      endpoint_override: '',
    },
    'gemini-flash': {
      provider: 'google',
      model: 'gemini-2.5-flash',
      endpoint_override: '',
    },
    openai: {
      provider: 'openai',
      model: 'gpt-4.1',
      endpoint_override: '',
    },
    anthropic: {
      provider: 'anthropic',
      model: 'claude-sonnet-4-5',
      endpoint_override: '',
    },
    deepseek: {
      provider: 'openai_compatible',
      model: 'deepseek-chat',
      endpoint_override: 'https://api.deepseek.com/v1/chat/completions',
    },
    openrouter: {
      provider: 'openai_compatible',
      model: 'google/gemini-2.5-pro',
      endpoint_override: 'https://openrouter.ai/api/v1/chat/completions',
    },
    ollama: {
      provider: 'openai_compatible',
      model: 'qwen2.5-coder:32b',
      endpoint_override: 'http://127.0.0.1:11434/v1/chat/completions',
    },
  };

  const $ = (id) => document.getElementById(id);

  function readIntegerField(id, { min, max, fallback, label }) {
    const field = $(id);
    const raw = field.value.trim();
    if (raw === '') {
      field.classList.remove('user-invalid-fallback');
      field.removeAttribute('aria-invalid');
      return fallback;
    }
    const value = field.valueAsNumber;
    if (!Number.isInteger(value) || value < min || value > max) {
      field.classList.add('user-invalid-fallback');
      field.setAttribute('aria-invalid', 'true');
      throw new Error(
        `${label} 必須是 ${min}–${max} 的整數（留空使用預設 ${fallback}）`
      );
    }
    field.classList.remove('user-invalid-fallback');
    field.removeAttribute('aria-invalid');
    return value;
  }

  function setConfigFeedback(message, ok) {
    const feedback = $('config-feedback');
    if (!feedback) return;
    feedback.className = `inline-feedback ${ok ? 'is-ok' : 'is-err'}`;
    feedback.textContent = message;
  }

  function setContractFeedback(message, ok) {
    const feedback = $('contract-feedback');
    if (!feedback) return;
    feedback.className = `inline-feedback ${ok ? 'is-ok' : 'is-err'}`;
    feedback.textContent = message;
  }

  async function api(path, options = {}) {
    const headers = {
      'X-VeriGuard-Token': token,
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    };
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { error: text || `HTTP ${res.status}` };
    }
    if (!res.ok) {
      throw new Error(data.error || data.message || `HTTP ${res.status}`);
    }
    return data;
  }

  const TOAST_DURATION_MS = 4000;
  const TOAST_LIMIT = 3;
  const toastState = { visible: [], queue: [] };

  function clearToastTimer(entry) {
    if (entry.timer !== null) {
      window.clearTimeout(entry.timer);
      entry.timer = null;
    }
  }

  function scheduleToastTimer(entry) {
    if (entry.dismissed || entry.timer !== null) return;
    if (entry.remaining <= 0) {
      dismissToast(entry, { restoreFocus: true });
      return;
    }
    entry.startedAt = Date.now();
    entry.timer = window.setTimeout(() => {
      entry.timer = null;
      if (entry.hovered || entry.focused) {
        // Paused at the boundary: resume() will dismiss immediately.
        entry.remaining = 0;
        return;
      }
      dismissToast(entry);
    }, entry.remaining);
  }

  function pauseToast(entry) {
    if (entry.timer === null) return;
    entry.remaining = Math.max(0, entry.remaining - (Date.now() - entry.startedAt));
    clearToastTimer(entry);
  }

  function resumeToast(entry) {
    if (entry.dismissed || entry.timer !== null) return;
    if (entry.hovered || entry.focused) return;
    if (entry.remaining <= 0) {
      dismissToast(entry, { restoreFocus: true });
      return;
    }
    scheduleToastTimer(entry);
  }

  function promoteQueuedToast() {
    while (toastState.visible.length < TOAST_LIMIT && toastState.queue.length > 0) {
      const entry = toastState.queue.shift();
      if (entry && !entry.dismissed) mountToast(entry);
    }
  }

  function removeToastEntry(entry) {
    const index = toastState.visible.indexOf(entry);
    if (index >= 0) toastState.visible.splice(index, 1);
    entry.element.remove();
    if (
      entry.restoreFocus &&
      entry.previousFocus &&
      entry.previousFocus.isConnected
    ) {
      entry.previousFocus.focus({ preventScroll: true });
    }
    promoteQueuedToast();
  }

  function dismissToast(entry, { restoreFocus = false } = {}) {
    if (!entry || entry.dismissed) return;
    entry.dismissed = true;
    clearToastTimer(entry);
    entry.restoreFocus =
      restoreFocus || entry.element.contains(document.activeElement);
    entry.element.classList.add('is-leaving');
    const reduced = window.matchMedia
      ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
      : false;
    if (reduced) {
      removeToastEntry(entry);
      return;
    }
    let removed = false;
    const done = () => {
      if (removed) return;
      removed = true;
      removeToastEntry(entry);
    };
    entry.element.addEventListener('animationend', done, { once: true });
    window.setTimeout(done, 260);
  }

  function mountToast(entry) {
    const region = $('global-toast');
    if (!region) return;
    entry.remaining = TOAST_DURATION_MS;
    region.appendChild(entry.element);
    toastState.visible.push(entry);
    scheduleToastTimer(entry);
  }

  function showToast(message, ok = true) {
    const region = $('global-toast');
    if (!region) return;

    const toast = document.createElement('div');
    toast.className = `toast ${ok ? 'is-ok' : 'is-err'}`;

    const text = document.createElement('span');
    text.className = 'toast-message';
    text.textContent = message;

    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'toast-close';
    close.setAttribute('aria-label', '關閉提示');
    close.textContent = '×';

    toast.append(text, close);
    const entry = {
      element: toast,
      remaining: TOAST_DURATION_MS,
      startedAt: 0,
      timer: null,
      hovered: false,
      focused: false,
      dismissed: false,
      restoreFocus: false,
      previousFocus:
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null,
    };

    close.addEventListener('click', () => {
      dismissToast(entry, { restoreFocus: true });
    });
    // WCAG 2.2.1: hovering or focusing the message pauses the auto-dismiss timer.
    toast.addEventListener('mouseenter', () => {
      entry.hovered = true;
      pauseToast(entry);
    });
    toast.addEventListener('mouseleave', () => {
      entry.hovered = false;
      resumeToast(entry);
    });
    toast.addEventListener('focusin', () => {
      entry.focused = true;
      pauseToast(entry);
    });
    toast.addEventListener('focusout', (event) => {
      if (!toast.contains(event.relatedTarget)) {
        entry.focused = false;
        resumeToast(entry);
      }
    });

    // Fourth and later messages wait in the queue instead of evicting a toast
    // that may be hovered or focused.
    if (toastState.visible.length < TOAST_LIMIT) {
      mountToast(entry);
    } else {
      toastState.queue.push(entry);
    }
  }

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    const focused = toastState.visible.find((entry) =>
      entry.element.contains(document.activeElement)
    );
    const entry = focused || toastState.visible[toastState.visible.length - 1];
    if (entry) {
      event.preventDefault();
      // Only move focus back when it was inside the toast; otherwise Esc would
      // steal focus from whatever the user is doing elsewhere.
      dismissToast(entry, { restoreFocus: Boolean(focused) });
      return;
    }
    hideTooltip();
  });

  // ---------------------------------------------------------------------------
  // Real role=tooltip node with viewport-aware placement (hover + keyboard)
  // ---------------------------------------------------------------------------
  const tooltipState = { element: null, target: null, hideTimer: null };

  function ensureTooltipElement() {
    if (tooltipState.element) return tooltipState.element;
    let element = document.getElementById('vg-tooltip');
    if (!element) {
      element = document.createElement('div');
      element.id = 'vg-tooltip';
      element.className = 'vg-tooltip';
      element.setAttribute('role', 'tooltip');
      element.hidden = true;
      document.body.append(element);
      element.addEventListener('mouseenter', () => {
        if (tooltipState.hideTimer !== null) {
          window.clearTimeout(tooltipState.hideTimer);
          tooltipState.hideTimer = null;
        }
      });
      element.addEventListener('mouseleave', scheduleTooltipHide);
    }
    tooltipState.element = element;
    return element;
  }

  function positionTooltip(target) {
    const element = ensureTooltipElement();
    const rect = target.getBoundingClientRect();
    const tip = element.getBoundingClientRect();
    const margin = 8;
    let left = rect.left + rect.width / 2 - tip.width / 2;
    left = Math.max(margin, Math.min(left, window.innerWidth - tip.width - margin));
    let top = rect.top - tip.height - margin;
    let placement = 'top';
    if (top < margin) {
      top = rect.bottom + margin;
      placement = 'bottom';
    }
    if (top + tip.height > window.innerHeight - margin) {
      top = Math.max(margin, window.innerHeight - tip.height - margin);
    }
    element.style.left = `${Math.round(left)}px`;
    element.style.top = `${Math.round(top)}px`;
    element.dataset.placement = placement;
  }

  function showTooltip(target) {
    const text = target.getAttribute('data-tooltip');
    if (!text) return;
    const element = ensureTooltipElement();
    if (tooltipState.hideTimer !== null) {
      window.clearTimeout(tooltipState.hideTimer);
      tooltipState.hideTimer = null;
    }
    tooltipState.target = target;
    const describedBy = target.getAttribute('aria-describedby');
    const ids = describedBy ? describedBy.split(/\s+/) : [];
    if (!ids.includes('vg-tooltip')) {
      target.setAttribute(
        'aria-describedby',
        describedBy ? `${describedBy} vg-tooltip` : 'vg-tooltip'
      );
    }
    element.textContent = text;
    element.hidden = false;
    positionTooltip(target);
  }

  function hideTooltip() {
    if (tooltipState.hideTimer !== null) {
      window.clearTimeout(tooltipState.hideTimer);
      tooltipState.hideTimer = null;
    }
    tooltipState.target = null;
    if (tooltipState.element) {
      tooltipState.element.hidden = true;
      tooltipState.element.textContent = '';
    }
  }

  function scheduleTooltipHide() {
    if (tooltipState.hideTimer !== null) window.clearTimeout(tooltipState.hideTimer);
    tooltipState.hideTimer = window.setTimeout(() => hideTooltip(), 120);
  }

  function bindTooltips(root = document) {
    root.querySelectorAll('[data-tooltip]').forEach((target) => {
      if (target.dataset.tooltipBound === 'true') return;
      target.dataset.tooltipBound = 'true';
      target.addEventListener('mouseenter', () => showTooltip(target));
      target.addEventListener('mouseleave', scheduleTooltipHide);
      target.addEventListener('focusin', (event) => {
        showTooltip(target);
        if (event.target instanceof HTMLElement) {
          const describedBy = event.target.getAttribute('aria-describedby');
          const ids = describedBy ? describedBy.split(/\s+/) : [];
          if (!ids.includes('vg-tooltip')) {
            event.target.setAttribute(
              'aria-describedby',
              describedBy ? `${describedBy} vg-tooltip` : 'vg-tooltip'
            );
          }
        }
      });
      target.addEventListener('focusout', scheduleTooltipHide);
      target.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') hideTooltip();
      });
    });
  }

  // Disabled buttons cannot receive focus, so wrap them in a focusable anchor
  // that exposes the same explanation to keyboard users. Keep the wrapper state
  // in sync when the button is enabled/disabled at runtime.
  function ensureTooltipWrapper(button) {
    let wrapper = button.closest('.tooltip-anchor');
    if (!wrapper) {
      wrapper = document.createElement('span');
      wrapper.className = 'tooltip-anchor';
      button.before(wrapper);
      wrapper.append(button);
    }
    return wrapper;
  }

  function syncDisabledTooltipWrapper(button) {
    const existingWrapper = button.closest('.tooltip-anchor');
    const tooltipText =
      button.getAttribute('data-tooltip') ||
      existingWrapper?.getAttribute('data-tooltip') ||
      '';
    if (!tooltipText) return;

    if (button.disabled) {
      const wrapper = ensureTooltipWrapper(button);
      wrapper.classList.add('is-disabled-tooltip');
      wrapper.tabIndex = 0;
      wrapper.setAttribute('role', 'note');
      wrapper.setAttribute('data-tooltip', tooltipText);
      wrapper.setAttribute(
        'aria-label',
        `${button.textContent.trim()}（目前停用）：${tooltipText}`
      );
      button.removeAttribute('data-tooltip');
      bindTooltips(wrapper);
    } else {
      if (existingWrapper) {
        existingWrapper.classList.remove('is-disabled-tooltip');
        existingWrapper.removeAttribute('tabindex');
        existingWrapper.removeAttribute('role');
        existingWrapper.removeAttribute('aria-label');
        existingWrapper.removeAttribute('data-tooltip');
        if (
          tooltipState.target === existingWrapper ||
          existingWrapper.contains(tooltipState.target)
        ) {
          hideTooltip();
        }
      }
      button.setAttribute('data-tooltip', tooltipText);
      bindTooltips(button);
    }
  }

  function enhanceDisabledTooltips() {
    // Snapshot the buttons before wrapping so the observer stays attached to
    // the same element even after its data-tooltip moves to the wrapper.
    const buttons = Array.from(
      document.querySelectorAll('button[data-tooltip], .tooltip-anchor > button')
    );
    buttons.forEach((button) => syncDisabledTooltipWrapper(button));

    // Future `disabled` toggles (e.g. apply-scan, save buttons) must update the
    // wrapper's focusability and "currently disabled" announcement too.
    if (typeof MutationObserver === 'function') {
      const observer = new MutationObserver((mutations) => {
        for (const mutation of mutations) {
          if (
            mutation.attributeName === 'disabled' &&
            mutation.target instanceof HTMLButtonElement
          ) {
            syncDisabledTooltipWrapper(mutation.target);
          }
        }
      });
      buttons.forEach((button) => {
        observer.observe(button, {
          attributes: true,
          attributeFilter: ['disabled'],
        });
      });
    }
  }

  window.addEventListener('resize', hideTooltip);
  window.addEventListener('scroll', () => {
    if (tooltipState.target) positionTooltip(tooltipState.target);
  }, true);

  function setDirty(isDirty) {
    state.dirty = isDirty;
    const el = $('dirty-indicator');
    el.textContent = isDirty ? '尚有未儲存的變更' : '已與磁碟上的設定同步';
  }

  function splitLines(text) {
    return text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
  }

  function selectedProvider() {
    const checked = document.querySelector('input[name="provider"]:checked');
    return checked ? checked.value : 'google';
  }

  function computeAuditorDestinationFromForm() {
    const endpoint = $('auditor-endpoint').value.trim();
    const model = $('auditor-model').value.trim() || '<model>';
    if (endpoint) return endpoint;
    switch (selectedProvider()) {
      case 'openai':
        return 'https://api.openai.com/v1/chat/completions';
      case 'anthropic':
        return 'https://api.anthropic.com/v1/messages';
      case 'openai_compatible':
        return '(missing endpoint_override)';
      case 'google':
      default:
        return `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`;
    }
  }

  function updateAuditorDestination() {
    const target = $('auditor-destination');
    if (!target) return;
    if (state.auditorEnvEndpointOverride) {
      target.textContent = state.auditorEnvEndpointOverride;
      return;
    }
    if (state.auditorDestinationOverride) {
      target.textContent = state.auditorDestinationOverride;
      return;
    }
    target.textContent = computeAuditorDestinationFromForm();
  }

  function updateEndpointRequirement() {
    const enabled = $('auditor-enabled').checked;
    for (const id of [
      'auditor-model',
      'auditor-timeout',
      'auditor-contract-file',
      'auditor-key-env',
    ]) {
      const field = $(id);
      if (field) {
        field.required = enabled;
        syncAria(field);
      }
    }
    const endpoint = $('auditor-endpoint');
    const isCompat = selectedProvider() === 'openai_compatible' && enabled;
    endpoint.required = isCompat;
    syncAria(endpoint);
    updateAuditorDestination();
  }

  function collectConfigFromForm() {
    const keyFileRaw = $('auditor-key-file').value.trim();
    const protectionRules = parseProtectionJson('protection-rules-json', 'rules');
    const protectionDelegated = parseProtectionJson('protection-delegated-json', 'delegated');
    const endpointRaw = $('auditor-endpoint').value.trim();
    const sessionLogRaw = $('general-session-log-dir').value.trim();
    const grantTtl = readIntegerField('protection-grant-ttl', {
      min: 30,
      max: 86400,
      fallback: 900,
      label: '放行有效時間',
    });
    const retentionDays = readIntegerField('general-vault-retention-days', {
      min: 0,
      max: 36500,
      fallback: 30,
      label: '快照保留天數',
    });
    const maxSnapshots = readIntegerField('general-vault-max-snapshots', {
      min: 0,
      max: 1000000,
      fallback: 500,
      label: '最多保留快照數',
    });
    const timeoutParsed = readIntegerField('auditor-timeout', {
      min: 1,
      max: 600,
      fallback: 30,
      label: '審查逾時秒數',
    });

    return {
      general: {
        fail_closed: $('general-fail-closed').checked,
        desktop_alert: $('general-desktop-alert').checked,
        vault_dir: $('general-vault-dir').value.trim(),
        session_log_dir: sessionLogRaw === '' ? null : sessionLogRaw,
        vault_retention_days: retentionDays,
        vault_max_snapshots: maxSnapshots,
        audit_log: state.currentConfig?.general?.audit_log ?? true,
      },
      immutable: {
        // Preserve the omitted-vs-explicit contract: send `paths` when the
        // config explicitly wrote it (even as `[]`) or when the user typed
        // entries; omit it when the config omitted it and the list is empty.
        ...(state.immutablePathsExplicit ||
        splitLines($('immutable-paths').value).length
          ? { paths: splitLines($('immutable-paths').value) }
          : {}),
        allow_paths: splitLines($('immutable-allow-paths').value),
      },
      protection: {
        locked_grant_mode: $('protection-locked-grant-mode').value || 'allowed',
        grant_ttl_secs: grantTtl,
        default_tier: $('protection-default-tier').value || 'none',
        rules: protectionRules,
        delegated: protectionDelegated,
      },
      bash_guard: {
        block_force_git: $('bash-force-git').checked,
        block_inline_interpreters_on_immutable: $('bash-inline-interpreters').checked,
        blocked_commands: splitLines($('bash-blocked-commands').value),
      },
      ml_linter: {
        enabled: $('ml-enabled').checked,
        detect_silent_detach: $('ml-silent-detach').checked,
        detect_inner_loop_heavy_ops: $('ml-inner-loop').checked,
        detect_dataset_slicing: $('ml-dataset-slicing').checked,
        detect_bare_except: $('ml-bare-except').checked,
        detect_quantization_bypass: $('ml-quant-bypass').checked,
        detect_vram_offload_cheating: $('ml-vram-offload').checked,
        detect_benchmark_gaming: $('ml-benchmark-gaming').checked,
      },
      cross_auditor: {
        enabled: $('auditor-enabled').checked,
        contract_file: $('auditor-contract-file').value.trim(),
        provider: selectedProvider(),
        model: $('auditor-model').value.trim(),
        api_key_env: $('auditor-key-env').value.trim() || 'VERIGUARD_JUDGE_KEY',
        api_key_file: keyFileRaw === '' ? null : keyFileRaw,
        endpoint_override: endpointRaw === '' ? null : endpointRaw,
        timeout_secs: timeoutParsed,
        include_task_prompt: $('auditor-include-task-prompt').checked,
        include_untracked_content: $('auditor-include-untracked-content').checked,
      },
    };
  }

  function applyConfigToForm(cfg, backendDestination = null) {
    $('general-fail-closed').checked = Boolean(cfg.general.fail_closed);
    $('general-desktop-alert').checked = Boolean(cfg.general.desktop_alert);
    $('general-vault-dir').value = cfg.general.vault_dir || '';
    $('general-session-log-dir').value = cfg.general.session_log_dir || '';
    $('general-vault-retention-days').value = String(
      cfg.general.vault_retention_days ?? 30
    );
    $('general-vault-max-snapshots').value = String(
      cfg.general.vault_max_snapshots ?? 500
    );

    // `Array.isArray` distinguishes an explicit `paths = []` from an omitted
    // key (the backend skips None on serialization), so a UI save keeps the
    // exact same semantics the file had.
    state.immutablePathsExplicit = Array.isArray(cfg.immutable?.paths);
    $('immutable-paths').value = (cfg.immutable?.paths || []).join('\n');
    $('immutable-allow-paths').value = (cfg.immutable?.allow_paths || []).join('\n');

    $('bash-force-git').checked = Boolean(cfg.bash_guard.block_force_git);
    $('bash-inline-interpreters').checked = Boolean(
      cfg.bash_guard.block_inline_interpreters_on_immutable
    );
    $('bash-blocked-commands').value = (cfg.bash_guard.blocked_commands || []).join('\n');

    $('ml-enabled').checked = Boolean(cfg.ml_linter.enabled);
    $('ml-silent-detach').checked = Boolean(cfg.ml_linter.detect_silent_detach);
    $('ml-inner-loop').checked = Boolean(cfg.ml_linter.detect_inner_loop_heavy_ops);
    $('ml-dataset-slicing').checked = Boolean(cfg.ml_linter.detect_dataset_slicing);
    $('ml-bare-except').checked = Boolean(cfg.ml_linter.detect_bare_except);
    $('ml-quant-bypass').checked = Boolean(cfg.ml_linter.detect_quantization_bypass);
    $('ml-vram-offload').checked = Boolean(cfg.ml_linter.detect_vram_offload_cheating);
    $('ml-benchmark-gaming').checked = Boolean(cfg.ml_linter.detect_benchmark_gaming);

    $('auditor-enabled').checked = Boolean(cfg.cross_auditor.enabled);
    const prov = cfg.cross_auditor.provider || 'google';
    const radio = document.querySelector(`input[name="provider"][value="${prov}"]`);
    if (radio) radio.checked = true;
    $('auditor-model').value = cfg.cross_auditor.model || '';
    $('auditor-timeout').value = String(cfg.cross_auditor.timeout_secs ?? 30);
    $('auditor-endpoint').value = cfg.cross_auditor.endpoint_override || '';
    $('auditor-contract-file').value = cfg.cross_auditor.contract_file || 'RESEARCH_CONTRACT.md';
    $('auditor-key-file').value = cfg.cross_auditor.api_key_file || '';
    $('auditor-key-env').value = cfg.cross_auditor.api_key_env || 'VERIGUARD_JUDGE_KEY';
    $('auditor-include-task-prompt').checked = Boolean(
      cfg.cross_auditor.include_task_prompt
    );
    $('auditor-include-untracked-content').checked = Boolean(
      cfg.cross_auditor.include_untracked_content
    );

    const protection = cfg.protection || {};
    $('protection-locked-grant-mode').value = protection.locked_grant_mode || 'allowed';
    $('protection-grant-ttl').value = String(protection.grant_ttl_secs ?? 900);
    $('protection-default-tier').value = protection.default_tier || 'none';
    $('protection-rules-json').value = JSON.stringify(protection.rules || [], null, 2);
    $('protection-delegated-json').value = JSON.stringify(protection.delegated || [], null, 2);

    state.auditorDestinationOverride = null;
    if (backendDestination && backendDestination !== computeAuditorDestinationFromForm()) {
      state.auditorDestinationOverride = backendDestination;
    }
    updateEndpointRequirement();
    if (backendDestination) {
      const target = $('auditor-destination');
      if (target) {
        target.textContent =
          state.auditorEnvEndpointOverride || state.auditorDestinationOverride || backendDestination;
      }
    }
  }

  function parseProtectionJson(id, label) {
    const raw = $(id).value.trim();
    if (raw === '') return [];
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`[protection] ${label} 不是有效的 JSON：${err.message}`);
    }
    if (!Array.isArray(parsed)) {
      throw new Error(`[protection] ${label} 必須是 JSON 陣列`);
    }
    return parsed;
  }

  function renderKeyStatus(keyStatus) {
    const badge = $('sidebar-key-badge');
    const detail = $('sidebar-key-detail');
    if (keyStatus.ready) {
      badge.className = keyStatus.source === 'api_key_env' ? 'pill pill-warn' : 'pill pill-ok';
      badge.textContent =
        keyStatus.source === 'api_key_file'
          ? '金鑰檔就緒'
          : keyStatus.source === 'localhost_keyless'
            ? '本機免金鑰'
            : '環境變數就緒';
    } else {
      badge.className = 'pill pill-err';
      badge.textContent = '尚未就緒';
    }
    detail.textContent = keyStatus.detail || '';
  }

  function renderSnippets(data) {
    const binPath = (data.binary_path || 'veriguard').replace(/\\/g, '/');
    $('dsh-patch-snippet').textContent = [
      '- id: veriguard-dsh',
      '  name: "@local/veriguard-dsh"',
      '  config:',
      `    binary: '${binPath}'`,
      '    maxAuditSteers: 2',
    ].join('\n');

    $('cli-ui-snippet').textContent = [
      '# 在專案目錄啟動圖形設定頁（自動開啟瀏覽器）',
      `veriguard ui --project-root "${data.project_root}"`,
      '',
      '# 若在純終端 / SSH / dsh-TUI 環境，可加上 --no-open',
      'veriguard ui --port 8765 --no-open',
    ].join('\n');
  }

  function renderVault(snapshots, usage, usageError, snapshotsError) {
    const usageEl = $('vault-usage');
    if (usageEl) {
      usageEl.classList.toggle('is-err', Boolean(usageError));
      if (usageError) {
        usageEl.textContent = `Vault 用量不完整：${usageError}（下列快照清單可能也不完整）`;
      } else if (usage) {
        usageEl.textContent =
          `Vault 用量（邏輯位元組）：快照 ${usage.snapshot_count} 份 / ${usage.snapshot_bytes} bytes、` +
          `CAS ${usage.object_count} 個 / ${usage.object_bytes} bytes、總計 ${usage.total_bytes} bytes。`;
      } else {
        usageEl.textContent = 'Vault 用量目前無法取得。';
      }
    }

    const container = $('vault-list');
    container.textContent = '';
    if (snapshotsError) {
      const failed = document.createElement('p');
      failed.className = 'inline-feedback is-err';
      failed.setAttribute('role', 'alert');
      failed.textContent = `快照清單讀取失敗：${snapshotsError}`;
      container.append(failed);
      return;
    }
    if (!snapshots || snapshots.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted-text';
      empty.textContent = '目前專案尚無 Vault 預寫快照紀錄。';
      container.append(empty);
      return;
    }

    for (const snap of snapshots) {
      const item = document.createElement('div');
      item.className = 'vault-item';

      const meta = document.createElement('div');
      meta.className = 'vault-meta';
      const title = document.createElement('strong');
      title.textContent = `${snap.id}  (${snap.tool_name})`;
      const sub = document.createElement('span');
      sub.className = 'muted-text';
      const totalBytes = (snap.files || []).reduce((acc, f) => acc + (f.size_bytes || 0), 0);
      sub.textContent = `${snap.timestamp} · ${snap.files.length} 個檔案 · ${totalBytes} bytes`;
      meta.append(title, sub);

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn btn-outline btn-sm';
      copyBtn.textContent = '複製還原指令';
      copyBtn.addEventListener('click', () => {
        copyText(`veriguard vault restore ${snap.id}`, copyBtn);
      });

      item.append(meta, copyBtn);
      container.append(item);
    }
  }

  // ---------------------------------------------------------------------------
  // tiered protection + single-shot grants + project scan
  // ---------------------------------------------------------------------------

  function grantStateLabel(stateKey) {
    const map = {
      pending: '待核准',
      approved: '已核准',
      consumed: '已消耗（待收斂）',
      consumed_no_effect: '已消耗（無變更）',
      finalized: '已完成（基準已更新）',
      rejected: '已拒絕/撤銷',
      expired: '已過期',
    };
    return map[stateKey] || stateKey || '';
  }

  function renderProtectionPanel(data) {
    renderGrantsList(data.grants || []);
    renderAuditTail(data.audit_tail || []);
    renderProtectionEntries(data.protection_entries || []);
  }

  function renderAuditTail(lines) {
    const pre = $('audit-tail');
    pre.textContent = lines.length === 0 ? '（無）' : lines.join('\n');
  }

  function renderProtectionEntries(entries) {
    const container = $('protection-entries');
    container.textContent = '';
    if (entries.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted-text';
      empty.textContent = '（無規則；核心信任邊界仍由 mandatory floor 保護）';
      container.append(empty);
      return;
    }
    const list = document.createElement('ul');
    list.className = 'protection-entry-list';
    for (const entry of entries) {
      const item = document.createElement('li');
      const tier = entry.tier || '';
      const grantNote = entry.allow_single_grant ? '放行：可' : '放行：否';
      item.textContent = '[' + tier + '] ' + entry.patterns.join(', ') + '（' + grantNote + '；來源: ' + entry.source + '）';
      item.dataset.tier = tier;
      list.append(item);
    }
    container.append(list);
  }

  function renderGrantsList(records) {
    state.grants = records || [];
    const container = $('grants-list');
    container.textContent = '';
    if (state.grants.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted-text';
      empty.textContent = '目前沒有任何放行請求。被擋下的受保護修改會自動出現在這裡。';
      container.append(empty);
      return;
    }

    for (const grant of state.grants) {
      const card = document.createElement('div');
      card.className = 'vault-item grant-item';
      card.dataset.requestId = grant.request_id;
      card.tabIndex = 0;
      if (state.selectedGrantId === grant.request_id) card.classList.add('is-selected');

      const meta = document.createElement('div');
      meta.className = 'vault-meta';
      const title = document.createElement('strong');
      title.textContent = grantStateLabel(grant.state) + ' · ' + grant.request_id;
      const sub = document.createElement('span');
      sub.className = 'muted-text';
      const display = grant.rel_path || grant.path || '';
      sub.textContent = display + ' ｜ tier=' + grant.tier + ' ｜ 規則=' + grant.rule + ' ｜ 工具=' + grant.tool;
      meta.append(title, sub);

      if (grant.reason) {
        const reason = document.createElement('div');
        reason.className = 'muted-text';
        reason.textContent = '核准原因：' + grant.reason + '（核准人：' + (grant.approver || '-') + '）';
        meta.append(reason);
      }

      const select = () => {
        state.selectedGrantId = grant.request_id;
        container.querySelectorAll('.grant-item').forEach((el) => el.classList.remove('is-selected'));
        card.classList.add('is-selected');
      };
      card.addEventListener('click', select);

      const actions = document.createElement('div');
      actions.className = 'action-row';
      if (grant.state === 'pending' || grant.state === 'expired') {
        const approveBtn = document.createElement('button');
        approveBtn.type = 'button';
        approveBtn.className = 'btn btn-primary btn-sm';
        approveBtn.textContent = '核准';
        approveBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          select();
          await approveSelectedGrant();
        });
        actions.append(approveBtn);
      }
      if (grant.state === 'pending' || grant.state === 'approved') {
        const revokeBtn = document.createElement('button');
        revokeBtn.type = 'button';
        revokeBtn.className = 'btn btn-outline btn-sm';
        revokeBtn.textContent = '撤銷';
        revokeBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          select();
          await revokeSelectedGrant();
        });
        actions.append(revokeBtn);
      }

      card.append(meta, actions);
      container.append(card);
    }
  }

  async function refreshGrants() {
    try {
      const data = await api('/api/grants');
      renderGrantsList(data.grants || []);
      renderAuditTail(data.audit_tail || []);
    } catch (err) {
      showToast('重新整理放行請求失敗：' + err.message, false);
    }
  }

  async function approveSelectedGrant() {
    const id = state.selectedGrantId;
    if (!id) {
      showToast('請先在清單中點選一筆放行請求。', false);
      return;
    }
    try {
      const res = await api('/api/grants/approve', {
        method: 'POST',
        body: {
          request_id: id,
          reason: $('grant-approve-reason').value.trim() || null,
        },
      });
      showToast(res.message || '已核准單次放行。', true);
      await refreshGrants();
    } catch (err) {
      showToast('核准失敗：' + err.message, false);
      await refreshGrants();
    }
  }

  async function revokeSelectedGrant() {
    const id = state.selectedGrantId;
    if (!id) {
      showToast('請先在清單中點選一筆放行請求。', false);
      return;
    }
    try {
      const res = await api('/api/grants/revoke', { method: 'POST', body: { request_id: id } });
      showToast(res.message || '已撤銷。', true);
      await refreshGrants();
    } catch (err) {
      showToast('撤銷失敗：' + err.message, false);
    }
  }

  function renderScanResults(suggestions) {
    state.scanSuggestions = suggestions || [];
    const container = $('scan-results');
    container.textContent = '';
    const applyScanBtn = $('btn-apply-scan');
    applyScanBtn.disabled = state.scanSuggestions.length === 0;
    syncDisabledTooltipWrapper(applyScanBtn);
    if (state.scanSuggestions.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted-text';
      empty.textContent = '未偵測到需要保護的專案檔案（核心信任邊界仍由 mandatory floor 保護）。';
      container.append(empty);
      return;
    }
    const tierMap = { locked: 'locked（封死）', confirm: 'confirm（需確認）', audit: 'audit（只記錄）' };
    for (let i = 0; i < state.scanSuggestions.length; i += 1) {
      const suggestion = state.scanSuggestions[i];
      const row = document.createElement('div');
      row.className = 'vault-item';
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.checked = true;
      checkbox.id = 'scan-suggestion-' + i;
      const label = document.createElement('label');
      label.htmlFor = checkbox.id;
      label.textContent = '[' + (tierMap[suggestion.recommended_tier] || suggestion.recommended_tier) + '] '
        + suggestion.paths.join(', ') + ' — ' + suggestion.reason + '（證據：' + suggestion.kind + '）';
      row.append(checkbox, label);
      container.append(row);
    }
  }

  async function runScan() {
    try {
      const data = await api('/api/scan');
      renderScanResults(data.suggestions || []);
      showToast('掃描完成：' + (data.suggestions || []).length + ' 項建議。', true);
    } catch (err) {
      showToast('掃描失敗：' + err.message, false);
    }
  }

  async function applyScanSelection() {
    const indices = [];
    for (let i = 0; i < state.scanSuggestions.length; i += 1) {
      const box = $('scan-suggestion-' + i);
      if (box && box.checked) indices.push(i);
    }
    if (indices.length === 0) {
      showToast('請先勾選要套用的建議。', false);
      return;
    }
    try {
      const res = await api('/api/scan/apply', { method: 'POST', body: { indices } });
      showToast(res.message || '已套用掃描建議。', true);
      await loadState();
    } catch (err) {
      showToast('套用建議失敗：' + err.message, false);
    }
  }

  async function copyText(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
      const old = btn.textContent;
      btn.textContent = '已複製';
      setTimeout(() => {
        btn.textContent = old;
      }, 1400);
    } catch {
      showToast('瀏覽器無法存取剪貼簿，請手動複製。', false);
    }
  }

  async function loadState() {
    try {
      const data = await api('/api/state');
      state.defaults = data.defaults;
      state.recommendedKeyFile = data.recommended_key_file || '~/.config/veriguard/judge.key';
      state.contractTemplate = data.contract?.template || '';

      $('project-meta').textContent = `專案：${data.project_root} ｜ 設定檔：${data.config_path}`;
      const pill = $('config-status-pill');
      state.currentConfig = data.config;
      state.auditorEnvEndpointOverride = data.auditor_env_endpoint_override || '';
      if (data.config_exists) {
        pill.className = 'pill pill-ok';
        pill.textContent = '已載入 veriguard.toml';
      } else {
        pill.className = 'pill pill-warn';
        pill.textContent = '尚未建立 veriguard.toml（使用預設值）';
      }

      applyConfigToForm(data.config, data.auditor_destination);
      renderKeyStatus(data.key_status);
      renderSnippets(data);
      renderVault(
        data.snapshots,
        data.vault_usage,
        data.vault_usage_error,
        data.snapshots_error
      );
      const selfCounts = $('agent-self-counts');
      if (selfCounts) {
        const entries = Object.entries(data.self_grant_counts || {});
        selfCounts.textContent = entries.length
          ? `Agent 自助放行次數（依 session）：${entries
              .map(([session, count]) => `${session}: ${count}`)
              .join('、')}`
          : 'Agent 自助放行次數：0';
      }

      $('contract-path-label').textContent = data.contract?.exists
        ? `目前契約檔：${data.contract.path}`
        : `尚未建立 ${data.contract?.path || 'RESEARCH_CONTRACT.md'}，可點擊「載入內建範本」後儲存。`;
      $('contract-editor').value = data.contract?.content || '';

      renderProtectionPanel(data);

      setDirty(false);
    } catch (err) {
      showToast(`載入狀態失敗：${err.message}`, false);
    }
  }

  // Accessible validation sync (matches :user-invalid + fallback)
  const linkError = (el, shown) => {
    const errorId = el.dataset?.error;
    if (!errorId) return;
    const ids = (el.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  };

  const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
  const syncAria = (el) => {
    if (!el.matches?.('input, select, textarea')) return;
    const isInvalid = supportsUserInvalid
      ? el.matches(':user-invalid')
      : el.classList.contains('user-invalid-fallback');
    el.setAttribute('aria-invalid', isInvalid ? 'true' : 'false');
    linkError(el, isInvalid);
  };

  document.querySelectorAll('input, select, textarea').forEach((el) => {
    el.setAttribute('aria-invalid', 'false');
  });

  document.addEventListener(
    'blur',
    (e) => {
      const el = e.target;
      if (!el.matches?.('input, select, textarea')) return;
      if (!supportsUserInvalid && el.checkValidity) {
        el.classList.toggle('user-invalid-fallback', !el.validity.valid);
      }
      syncAria(el);
    },
    true
  );

  document.addEventListener('input', (e) => {
    const el = e.target;
    if (!el.matches?.('input, select, textarea')) return;
    if (!supportsUserInvalid && el.checkValidity && el.validity.valid) {
      el.classList.remove('user-invalid-fallback');
    }
    syncAria(el);
  });

  // Tab switching
  const tabs = [...document.querySelectorAll('.nav-btn[role="tab"]')];
  const panels = {
    auditor: $('panel-auditor'),
    guards: $('panel-guards'),
    protection: $('panel-protection'),
    contract: $('panel-contract'),
    integrations: $('panel-integrations'),
  };

  function activateTab(name) {
    for (const tab of tabs) {
      const active = tab.dataset.tab === name;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    }
    for (const [key, panel] of Object.entries(panels)) {
      panel.hidden = key !== name;
    }
    $('save-bar').hidden = name !== 'auditor' && name !== 'guards' && name !== 'protection';
  }

  for (const tab of tabs) {
    tab.addEventListener('click', () => activateTab(tab.dataset.tab));
  }

  // Presets
  $('preset-grid').addEventListener('click', (e) => {
    const btn = e.target.closest('.preset-btn');
    if (!btn) return;
    const preset = PRESETS[btn.dataset.preset];
    if (!preset) return;
    const radio = document.querySelector(`input[name="provider"][value="${preset.provider}"]`);
    if (radio) radio.checked = true;
    $('auditor-model').value = preset.model;
    $('auditor-endpoint').value = preset.endpoint_override;
    updateEndpointRequirement();
    setDirty(true);
    showToast(`已套用範本：${btn.textContent}（請確認金鑰後儲存或測試連線）`, true);
  });

  // Form dirty tracking & provider change
  const configForm = $('config-form');
  configForm.addEventListener('input', () => {
    updateAuditorDestination();
    setDirty(true);
  });
  configForm.addEventListener('change', (e) => {
    if (e.target.name === 'provider' || e.target.id === 'auditor-enabled') {
      updateEndpointRequirement();
    } else {
      updateAuditorDestination();
    }
    setDirty(true);
  });

  // Save config
  configForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    updateEndpointRequirement();
    if (!configForm.checkValidity()) {
      const firstInvalid = configForm.querySelector(':invalid');
      if (firstInvalid) {
        if (!supportsUserInvalid) firstInvalid.classList.add('user-invalid-fallback');
        syncAria(firstInvalid);
        firstInvalid.focus();
      }
      setConfigFeedback(
        '表單有必填或格式錯誤的欄位，請修正後再儲存。',
        false
      );
      showToast('表單有必填或格式錯誤的欄位，請修正後再儲存。', false);
      return;
    }

    const saveBtn = $('btn-save-config');
    saveBtn.disabled = true;
    setConfigFeedback('正在儲存 veriguard.toml…', true);
    try {
      const payload = collectConfigFromForm();
      const res = await api('/api/config', { method: 'POST', body: payload });
      renderKeyStatus(res.key_status);
      const pill = $('config-status-pill');
      pill.className = 'pill pill-ok';
      pill.textContent = '已儲存 veriguard.toml';
      setDirty(false);
      setConfigFeedback(res.message || '設定已成功儲存。', true);
      showToast(res.message || '設定已成功儲存。', true);
    } catch (err) {
      setConfigFeedback(`儲存失敗：${err.message}`, false);
      showToast(`儲存失敗：${err.message}`, false);
    } finally {
      saveBtn.disabled = false;
    }
  });

  // Password visibility toggle
  $('btn-toggle-key-visibility').addEventListener('click', () => {
    const input = $('new-api-key');
    const btn = $('btn-toggle-key-visibility');
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    btn.setAttribute('aria-pressed', showing ? 'false' : 'true');
    btn.setAttribute('aria-label', showing ? '顯示 API Key' : '隱藏 API Key');
    btn.textContent = showing ? '顯示' : '隱藏';
  });

  // Write secure key file
  $('btn-write-key-file').addEventListener('click', async () => {
    const keyInput = $('new-api-key');
    const pathInput = $('auditor-key-file');
    const feedback = $('key-write-result');
    const apiKey = keyInput.value.trim();
    if (!apiKey) {
      feedback.className = 'inline-feedback is-err';
      feedback.textContent = '請先輸入 API Key 再寫入。';
      keyInput.focus();
      return;
    }
    const targetPath = pathInput.value.trim() || state.recommendedKeyFile;
    const btn = $('btn-write-key-file');
    btn.disabled = true;
    try {
      const res = await api('/api/key-file', {
        method: 'POST',
        body: { path: targetPath, api_key: apiKey },
      });
      pathInput.value = targetPath;
      keyInput.value = '';
      setDirty(true);
      feedback.className = 'inline-feedback is-ok';
      feedback.textContent = res.message || `金鑰已寫入 ${targetPath}，記得點擊下方「儲存 veriguard.toml」。`;
      if (res.key_status) renderKeyStatus(res.key_status);
    } catch (err) {
      feedback.className = 'inline-feedback is-err';
      feedback.textContent = `寫入金鑰檔失敗：${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  // Test connection
  $('btn-test-connection').addEventListener('click', async () => {
    const btn = $('btn-test-connection');
    const box = $('test-result-box');
    btn.disabled = true;
    box.hidden = false;
    box.className = 'result-box';
    box.textContent = '正在向審查模型發送連線測試請求…';
    try {
      const draft = collectConfigFromForm();
      const res = await api('/api/test-connection', { method: 'POST', body: draft });
      box.className = `result-box ${res.ok ? 'is-ok' : 'is-err'}`;
      box.textContent = `${res.message}（端點：${res.endpoint}｜金鑰來源：${res.key_source}）`;
    } catch (err) {
      box.className = 'result-box is-err';
      box.textContent = `測試執行失敗：${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  // Reset defaults
  $('btn-reset-defaults').addEventListener('click', () => {
    if (!state.defaults) return;
    applyConfigToForm(state.defaults);
    setDirty(true);
    showToast('已套用安全預設值（尚未寫入磁碟，請點擊「儲存 veriguard.toml」）。', true);
  });

  // Contract template & save
  $('btn-load-contract-template').addEventListener('click', () => {
    $('contract-editor').value = state.contractTemplate;
    showToast('已載入內建契約範本，可依專案需求微調後點擊「儲存契約檔」。', true);
  });

  $('contract-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = $('btn-save-contract');
    btn.disabled = true;
    setContractFeedback('正在儲存契約檔…', true);
    try {
      const res = await api('/api/contract', {
        method: 'POST',
        body: {
          contract_file: $('auditor-contract-file').value.trim() || 'RESEARCH_CONTRACT.md',
          content: $('contract-editor').value,
        },
      });
      $('contract-path-label').textContent = `目前契約檔：${res.path}`;
      setContractFeedback(res.message || '契約檔已儲存。', true);
      showToast(res.message || '契約檔已儲存。', true);
    } catch (err) {
      setContractFeedback(`儲存契約檔失敗：${err.message}`, false);
      showToast(`儲存契約檔失敗：${err.message}`, false);
    } finally {
      btn.disabled = false;
    }
  });

  // Copy snippet buttons
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = $(btn.dataset.copyTarget);
      if (target) copyText(target.textContent, btn);
    });
  });

  // Protection & grants
  $('btn-refresh-grants').addEventListener('click', () => refreshGrants());
  $('btn-approve-grant').addEventListener('click', () => approveSelectedGrant());
  $('btn-revoke-grant').addEventListener('click', () => revokeSelectedGrant());
  $('btn-run-scan').addEventListener('click', () => runScan());
  $('btn-apply-scan').addEventListener('click', () => applyScanSelection());

  // Topbar actions
  $('btn-reload').addEventListener('click', () => loadState());
  $('btn-refresh-vault').addEventListener('click', () => loadState());
  $('btn-shutdown').addEventListener('click', async () => {
    try {
      await api('/api/shutdown', { method: 'POST', body: {} });
      showToast('設定介面伺服器已安全關閉，你可以關閉此瀏覽器分頁。', true);
    } catch (err) {
      showToast(`關閉失敗：${err.message}`, false);
    }
  });

  // ---------------------------------------------------------------------------
  // Textarea height controls (keyboard/touch; Firefox has no native resizer)
  // ---------------------------------------------------------------------------
  function enhanceTextareaResize() {
    document.querySelectorAll('textarea').forEach((textarea, index) => {
      if (textarea.dataset.resizeEnhanced === 'true') return;
      textarea.dataset.resizeEnhanced = 'true';
      const field = textarea.closest('.field') || textarea.parentElement;
      const label =
        field?.querySelector('label')?.textContent?.trim() ||
        `文字欄位 ${index + 1}`;
      const hintId = `${textarea.id || `textarea-${index}`}-resize-hint`;

      const controls = document.createElement('div');
      controls.className = 'textarea-resize-controls';

      const hint = document.createElement('span');
      hint.className = 'resize-hint muted-text';
      hint.id = hintId;
      hint.textContent =
        '可用按鈕展開或重設高度；支援的瀏覽器也可拖曳右下角。';

      const expand = document.createElement('button');
      expand.type = 'button';
      expand.className = 'btn btn-outline btn-sm';
      expand.textContent = '展開高度';
      expand.setAttribute('aria-label', `展開${label}高度`);
      expand.addEventListener('click', () => {
        textarea.classList.add('is-expanded');
        textarea.focus();
      });

      const reset = document.createElement('button');
      reset.type = 'button';
      reset.className = 'btn btn-outline btn-sm';
      reset.textContent = '重設高度';
      reset.setAttribute('aria-label', `重設${label}高度`);
      reset.addEventListener('click', () => {
        textarea.classList.remove('is-expanded');
        textarea.style.height = '';
        textarea.focus();
      });

      const describedBy = textarea.getAttribute('aria-describedby');
      textarea.setAttribute(
        'aria-describedby',
        describedBy ? `${describedBy} ${hintId}` : hintId
      );
      controls.append(hint, expand, reset);
      if (field) field.append(controls);
      else textarea.after(controls);
    });
  }

  enhanceDisabledTooltips();
  bindTooltips();
  enhanceTextareaResize();
  loadState();
})();
