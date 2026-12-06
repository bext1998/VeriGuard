(() => {
  'use strict';

  const token = document.querySelector('meta[name="veriguard-token"]')?.content || '';
  const $ = (id) => document.getElementById(id);
  let pollTimer = null;
  let shutdownState = false;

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

  function showToast(msg, ok = true) {
    const toast = $('global-toast');
    toast.hidden = false;
    toast.className = `toast ${ok ? 'is-ok' : 'is-err'}`;
    toast.textContent = msg;
  }

  function setBadge(id, text, variant) {
    const el = $(id);
    el.textContent = text;
    el.className = `badge badge-${variant}`;
  }

  let dshPluginDir = '';

  function updateDshSnippet(installDir) {
    const binPath = `${installDir.replace(/[\\/]+$/, '')}\\veriguard.exe`.replace(/\\/g, '/');
    const pluginPath = (dshPluginDir || 'plugins/dsh-veriguard').replace(/\\/g, '/');
    $('dsh-snippet').textContent = [
      `# 1. DSH Web GUI「Plugins -> Add plugin」選擇外掛目錄，或在 dsh-TUI 執行：`,
      `plugin_manager action=install_bundle target=${pluginPath}`,
      '',
      '# 2. Profile 的 cordis.patch.yml 範例：',
      '- id: veriguard-dsh',
      '  name: "@local/veriguard-dsh"',
      '  config:',
      `    binary: '${binPath}'`,
      '    maxAuditSteers: 2',
    ].join('\n');
  }

  async function loadEnv() {
    try {
      const env = await api('/api/env');
      dshPluginDir = env.dsh_plugin_dir || '';
      $('install-dir').value = env.default_install_dir || '';
      updateDshSnippet(env.default_install_dir || '');

      if (env.embedded_binary) {
        setBadge('bundle-badge', '全功能獨立版（免 Rust / 免原始碼）', 'ok');
        setBadge('env-source', '內嵌執行檔 + 全平台外掛', 'ok');
      } else if (env.sibling_binary || env.repo_release_binary) {
        setBadge('bundle-badge', '本機二進位 + 內嵌外掛', 'ok');
        setBadge('env-source', '本機執行檔 + 內嵌外掛', 'ok');
      } else if (env.has_cargo) {
        setBadge('bundle-badge', '自動編譯模式', 'warn');
        setBadge('env-source', '將呼叫 cargo 建置', 'warn');
      } else {
        setBadge('bundle-badge', '缺少執行檔來源', 'err');
        setBadge('env-source', '需內嵌版或安裝 Rust', 'err');
      }

      setBadge('env-claude', env.has_claude ? '已偵測' : '未安裝', env.has_claude ? 'ok' : 'neutral');
      setBadge('env-codex', env.has_codex ? '已偵測' : '未安裝', env.has_codex ? 'ok' : 'neutral');
      setBadge(
        'env-existing',
        env.existing_installed ? '已安裝（將更新）' : '尚未安裝',
        env.existing_installed ? 'warn' : 'neutral'
      );

      if (!env.has_claude) $('install-claude').checked = false;
      if (!env.has_codex) $('install-codex').checked = false;
      $('claude-hint').textContent = '已內嵌外掛套件；勾選後自動釋放並背景註冊 veriguard@veriguard。';
      $('codex-hint').textContent = '已內嵌外掛套件；勾選後自動釋放並背景註冊 veriguard@veriguard。';

      const profiles = Array.isArray(env.dsh_profiles) ? env.dsh_profiles : [];
      if (!env.has_dsh || !env.has_npm) $('install-dsh').checked = false;
      setBadge(
        'env-dsh',
        env.has_dsh ? (env.has_npm ? '已偵測' : '缺少 npm') : '未安裝',
        env.has_dsh && env.has_npm ? 'ok' : 'neutral'
      );
      if (profiles.length) {
        $('dsh-profiles').placeholder = `留空 = 預設 dsh-tui；已找到：${profiles.join(' ')}`;
      }
      if (!env.has_dsh) {
        $('dsh-hint').textContent = '未偵測到 dsh CLI：此步驟會自動略過，可改用下方片段手動安裝。';
      } else if (!env.has_npm) {
        $('dsh-hint').textContent = '未偵測到 npm CLI：無法打包外掛，請改用下方片段手動安裝。';
      } else {
        $('dsh-hint').textContent = `DSH home：${env.dsh_home || '（未偵測）'}；已找到 profile：${profiles.length ? profiles.join(' ') : '（無）'}。profile 不會自動建立；未指定時預設安裝到 dsh-tui。`;
      }
    } catch (err) {
      showToast(`環境偵測失敗：${err.message}`, false);
    }
  }

  function renderJob(job) {
    if (shutdownState) return;
    $('progress-card').hidden = false;

    const list = $('step-list');
    list.textContent = '';
    for (const step of job.steps || []) {
      const li = document.createElement('li');
      li.className = 'step-item';
      const name = document.createElement('span');
      name.textContent = step.label;
      const badge = document.createElement('span');
      const map = {
        pending: ['等待中', 'neutral'],
        running: ['執行中…', 'warn'],
        done: ['完成', 'ok'],
        skipped: ['已略過', 'neutral'],
        failed: ['失敗', 'err'],
      };
      const [label, variant] = map[step.status] || [step.status, 'neutral'];
      badge.className = `badge badge-${variant}`;
      badge.textContent = label;
      li.append(name, badge);
      list.append(li);
    }

    const logsEl = $('install-logs');
    logsEl.textContent = (job.logs || []).join('\n');
    logsEl.parentElement.scrollTop = logsEl.parentElement.scrollHeight;

    if (job.done) {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      $('btn-start-install').disabled = false;
      if (job.success) {
        setBadge('progress-badge', '安裝成功', 'ok');
        $('progress-summary').textContent = '所有選定的安裝步驟皆已完成。';
        $('post-install-actions').hidden = false;
        showToast('VeriGuard 安裝完成！現在可開啟設定控制台配置審查模型 API。', true);
      } else {
        setBadge('progress-badge', '發生錯誤', 'err');
        $('progress-summary').textContent = job.error || '安裝過程發生錯誤，請檢視下方日誌。';
        showToast(`安裝失敗：${job.error || '請檢視執行日誌'}`, false);
      }
    } else {
      setBadge('progress-badge', '背景執行中', 'warn');
      $('progress-summary').textContent = '正在背景靜默執行終端指令，請稍候…';
    }
  }

  async function pollStatus() {
    if (shutdownState) return;
    try {
      const job = await api('/api/status');
      renderJob(job);
    } catch (err) {
      if (shutdownState) return;
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      showToast(`查詢進度失敗：${err.message}`, false);
    }
  }

  async function pickFolder(targetInputId, title) {
    const btn = targetInputId === 'install-dir' ? $('btn-pick-install-dir') : $('btn-pick-project-dir');
    btn.disabled = true;
    try {
      const res = await api('/api/pick-folder', { method: 'POST', body: { title } });
      if (res.path) {
        $(targetInputId).value = res.path;
        if (targetInputId === 'install-dir') updateDshSnippet(res.path);
      }
    } catch (err) {
      showToast(`開啟資料夾選擇器失敗：${err.message}`, false);
    } finally {
      btn.disabled = false;
    }
  }

  $('install-dir').addEventListener('input', (e) => updateDshSnippet(e.target.value));
  $('btn-pick-install-dir').addEventListener('click', () =>
    pickFolder('install-dir', '選擇 VeriGuard 執行檔安裝目錄')
  );
  $('btn-pick-project-dir').addEventListener('click', () =>
    pickFolder('project-dir', '選擇要受 VeriGuard 保護的專案資料夾')
  );

  $('btn-copy-dsh').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($('dsh-snippet').textContent);
      $('btn-copy-dsh').textContent = '已複製';
      setTimeout(() => {
        $('btn-copy-dsh').textContent = '複製設定片段';
      }, 1400);
    } catch {
      showToast('無法寫入剪貼簿，請手動複製。', false);
    }
  });

  $('install-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const installDir = $('install-dir').value.trim();
    if (!installDir) {
      showToast('請填寫安裝目錄。', false);
      $('install-dir').focus();
      return;
    }

    $('btn-start-install').disabled = true;
    $('post-install-actions').hidden = true;
    try {
      const res = await api('/api/install', {
        method: 'POST',
        body: {
          install_dir: installDir,
          add_to_path: $('add-to-path').checked,
          install_claude: $('install-claude').checked,
          install_codex: $('install-codex').checked,
          install_dsh: $('install-dsh').checked,
          dsh_profiles: $('dsh-profiles').value.trim().split(/\s+/).filter(Boolean),
          project_dir: $('project-dir').value.trim() || null,
          close_running: $('close-running').checked,
        },
      });
      renderJob(res);
      if (!res.done && !pollTimer) {
        pollTimer = setInterval(pollStatus, 400);
      }
    } catch (err) {
      $('btn-start-install').disabled = false;
      showToast(`無法啟動安裝：${err.message}`, false);
    }
  });

  $('btn-launch-ui').addEventListener('click', async () => {
    const btn = $('btn-launch-ui');
    btn.disabled = true;
    try {
      const res = await api('/api/launch-ui', { method: 'POST', body: {} });
      showToast(res.message || '已啟動 VeriGuard 設定控制台，瀏覽器即將開啟新分頁。', true);
    } catch (err) {
      showToast(`啟動設定控制台失敗：${err.message}`, false);
    } finally {
      btn.disabled = false;
    }
  });

  function enterShutdownState(completed) {
    if (shutdownState) return;
    shutdownState = true;
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }

    document.querySelectorAll('button, input, select, textarea').forEach((el) => {
      if (el.id !== 'btn-close-tab') el.disabled = true;
    });
    $('global-toast').hidden = true;

    const title = $('shutdown-title');
    const message = $('shutdown-message');
    if (completed) {
      title.textContent = '安裝完成，安裝精靈已關閉';
      message.textContent = '所有選定的安裝步驟已完成，背景安裝精靈程序也已結束。';
      setBadge('progress-badge', '安裝完成', 'ok');
      $('progress-summary').textContent = '安裝完成，安裝精靈已關閉。';
    } else {
      title.textContent = '安裝精靈已關閉';
      message.textContent = '背景安裝精靈程序已結束。你可以關閉此瀏覽器分頁。';
    }

    const overlay = $('shutdown-overlay');
    overlay.hidden = false;
    const closeBtn = $('btn-close-tab');
    closeBtn.disabled = false;
    closeBtn.focus();

    // Browsers only allow window.close() for script-opened tabs; keep the
    // terminal panel visible when this is blocked.
    try {
      window.close();
    } catch {
      // Ignore: the panel and manual-close hint remain available.
    }
  }

  async function shutdownWizard(completed = false) {
    if (shutdownState) return;
    const finishBtn = completed ? $('btn-finish-close') : $('btn-shutdown');
    finishBtn.disabled = true;
    if (completed) {
      setBadge('progress-badge', '安裝完成', 'ok');
      $('progress-summary').textContent = '安裝完成，正在關閉安裝精靈…';
    }
    try {
      await api('/api/shutdown', { method: 'POST', body: {} });
      enterShutdownState(completed);
    } catch (err) {
      finishBtn.disabled = false;
      if (completed) {
        $('progress-summary').textContent = '所有選定的安裝步驟皆已完成。';
      }
      showToast(`關閉失敗：${err.message}`, false);
    }
  }

  $('btn-close-tab').addEventListener('click', () => {
    try {
      window.close();
    } catch {
      // Fall through to the visible manual-close hint.
    }
    $('shutdown-hint').textContent = '瀏覽器阻擋自動關閉，請手動關閉此分頁。';
  });

  $('btn-shutdown').addEventListener('click', () => shutdownWizard(false));
  $('btn-finish-close').addEventListener('click', () => shutdownWizard(true));

  loadEnv();
})();
