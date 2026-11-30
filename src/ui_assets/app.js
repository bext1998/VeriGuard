(() => {
  'use strict';

  const token = document.querySelector('meta[name="veriguard-token"]')?.content || '';
  const state = {
    defaults: null,
    recommendedKeyFile: '~/.config/veriguard/judge.key',
    contractTemplate: '',
    dirty: false,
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

  function showToast(message, ok = true) {
    const toast = $('global-toast');
    toast.hidden = false;
    toast.className = `toast ${ok ? 'is-ok' : 'is-err'}`;
    toast.textContent = message;
  }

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
  }

  function collectConfigFromForm() {
    const keyFileRaw = $('auditor-key-file').value.trim();
    const endpointRaw = $('auditor-endpoint').value.trim();
    const sessionLogRaw = $('general-session-log-dir').value.trim();
    const timeoutParsed = Number.parseInt($('auditor-timeout').value, 10);

    return {
      general: {
        fail_closed: $('general-fail-closed').checked,
        desktop_alert: $('general-desktop-alert').checked,
        vault_dir: $('general-vault-dir').value.trim(),
        session_log_dir: sessionLogRaw === '' ? null : sessionLogRaw,
      },
      immutable: {
        paths: splitLines($('immutable-paths').value),
        allow_paths: splitLines($('immutable-allow-paths').value),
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
        timeout_secs: Number.isFinite(timeoutParsed) ? timeoutParsed : 30,
      },
    };
  }

  function applyConfigToForm(cfg) {
    $('general-fail-closed').checked = Boolean(cfg.general.fail_closed);
    $('general-desktop-alert').checked = Boolean(cfg.general.desktop_alert);
    $('general-vault-dir').value = cfg.general.vault_dir || '';
    $('general-session-log-dir').value = cfg.general.session_log_dir || '';

    $('immutable-paths').value = (cfg.immutable.paths || []).join('\n');
    $('immutable-allow-paths').value = (cfg.immutable.allow_paths || []).join('\n');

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

    updateEndpointRequirement();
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

  function renderVault(snapshots) {
    const container = $('vault-list');
    container.textContent = '';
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
      if (data.config_exists) {
        pill.className = 'pill pill-ok';
        pill.textContent = '已載入 veriguard.toml';
      } else {
        pill.className = 'pill pill-warn';
        pill.textContent = '尚未建立 veriguard.toml（使用預設值）';
      }

      applyConfigToForm(data.config);
      renderKeyStatus(data.key_status);
      renderSnippets(data);
      renderVault(data.snapshots);

      $('contract-path-label').textContent = data.contract?.exists
        ? `目前契約檔：${data.contract.path}`
        : `尚未建立 ${data.contract?.path || 'RESEARCH_CONTRACT.md'}，可點擊「載入內建範本」後儲存。`;
      $('contract-editor').value = data.contract?.content || '';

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
    $('save-bar').hidden = name !== 'auditor' && name !== 'guards';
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
  configForm.addEventListener('input', () => setDirty(true));
  configForm.addEventListener('change', (e) => {
    if (e.target.name === 'provider' || e.target.id === 'auditor-enabled') {
      updateEndpointRequirement();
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
      showToast('表單有必填或格式錯誤的欄位，請修正後再儲存。', false);
      return;
    }

    const saveBtn = $('btn-save-config');
    saveBtn.disabled = true;
    try {
      const payload = collectConfigFromForm();
      const res = await api('/api/config', { method: 'POST', body: payload });
      renderKeyStatus(res.key_status);
      const pill = $('config-status-pill');
      pill.className = 'pill pill-ok';
      pill.textContent = '已儲存 veriguard.toml';
      setDirty(false);
      showToast(res.message || '設定已成功儲存。', true);
    } catch (err) {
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
    try {
      const res = await api('/api/contract', {
        method: 'POST',
        body: {
          contract_file: $('auditor-contract-file').value.trim() || 'RESEARCH_CONTRACT.md',
          content: $('contract-editor').value,
        },
      });
      $('contract-path-label').textContent = `目前契約檔：${res.path}`;
      showToast(res.message || '契約檔已儲存。', true);
    } catch (err) {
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

  loadState();
})();
