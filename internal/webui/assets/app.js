(() => {
  const token = new URLSearchParams(window.location.search).get("k") || "";
  let authMode = "password";
  let verifiedFingerprint = "";
  let detectedPanelPort = 8443;
  let detectedInstalledVersion = "";
  let eventSource = null;
  let jobTimer = null;
  let jobStartedAt = 0;
  let logLineCount = 0;

  const dict = {
    en: {
      subtitle: "Zero-Trust VDS Companion",
      ram_pill: "RAM-only",
      step_1: "Connect",
      step_2: "Install",
      step_3: "Ready",
      s1_title: "Connect to your server",
      s1_desc: "Direct SSH from your device. Credentials stay in RAM only and are wiped on exit.",
      lbl_host: "Server IP or hostname",
      lbl_user: "User",
      lbl_port: "Port",
      auth_pass: "Password",
      auth_key: "SSH Key",
      lbl_pass: "SSH password",
      key_drop: "Drop private key file here or click to browse",
      lbl_key: "Or paste private key (OpenSSH / PEM)",
      lbl_passphrase: "Passphrase (optional)",
      adv_title: "Additional settings",
      theme_toggle: "Toggle theme",
      lang_toggle: "Switch language",
      lbl_domain: "HTTPS domain (optional)",
      lbl_nodename: "Node name (optional)",
      lbl_lite: "Nezia Lite mode (Safe-Merge over existing AmneziaVPN)",
      legacy_warn: "Legacy AWG < 3.1 detected (IP/VDS blocking risk). Nezia will adopt safely and guide you to AWG 3.1+ inside the panel.",
      lbl_fp: "SSH fingerprint (TOFU)",
      btn_probe: "Check Server",
      btn_probing: "Checking...",
      btn_install: "Install Nezia",
      btn_tunnel: "Open Panel (SSH Tunnel)",
      btn_tunneling: "Opening tunnel...",
      btn_update: "Update Nezia",
      btn_reinstall: "Re-run Nezia bootstrap",
      s2_title: "Installing Nezia",
      s2_desc: "Single binary + SQLite (~20 MB RAM). Usually takes 1–3 minutes on a fresh VDS (including AWG DKMS).",
      s2_upd_title: "Updating Nezia",
      s2_upd_desc: "Downloading verified release, checking SHA-256, and restarting safely.",
      st_ssh: "Pinned SSH handshake & credential wipe",
      st_download: "Download & SHA-256 verify Nezia",
      st_bootstrap: "Configure services, SQLite & Safe-Merge",
      st_ready: "Start encrypted local tunnel to panel",
      show_log: "Live server output",
      live_connecting: "Connecting to server…",
      live_failed: "Operation failed",
      live_disconnected: "Connection to local helper interrupted. Go back and retry.",
      btn_back: "← Back to server settings",
      reenter_creds: "Credentials were wiped from RAM after the previous attempt — re-enter your password or SSH key to retry.",
      s3_title: "Nezia is ready",
      s3_desc: "An encrypted local tunnel is active. Click below to set your admin password and start issuing VPN keys.",
      btn_open_panel: "Open Nezia Panel",
      btn_open_https: "Open Public HTTPS URL",
      apps_title: "Recommended VPN Client Apps",
      app_rec: "Recommended · RU App Store",
      app_avpn: "vpn:// & Multi-QR (blocked in RU App Store)",
      app_awg: ".conf files only",
      btn_finish: "Finish & Wipe RAM",
      done_title: "Zero traces left",
      done_desc: "The temporary SSH tunnel is closed and all credentials have been wiped from memory. You can close this tab.",
      mode_lite: "Nezia Lite · Safe-Merge",
      mode_native: "Native Standalone",
      mode_installed: "Installed",
      err_probe_first: "Please check the server first.",
      key_loaded: "Loaded key:",
    },
    ru: {
      subtitle: "Zero-Trust помощник для VDS",
      ram_pill: "Только RAM",
      step_1: "Сервер",
      step_2: "Установка",
      step_3: "Готово",
      s1_title: "Подключитесь к серверу",
      s1_desc: "Прямое SSH-подключение с вашего устройства. Пароль и ключ хранятся только в RAM и стираются при закрытии.",
      lbl_host: "IP или домен сервера",
      lbl_user: "Логин",
      lbl_port: "Порт",
      auth_pass: "Пароль",
      auth_key: "SSH-ключ",
      lbl_pass: "Пароль SSH",
      key_drop: "Перетащите файл ключа сюда или выберите",
      lbl_key: "Или вставьте приватный ключ (OpenSSH / PEM)",
      lbl_passphrase: "Парольная фраза (опционально)",
      adv_title: "Дополнительные настройки",
      theme_toggle: "Сменить тему",
      lang_toggle: "Сменить язык",
      lbl_domain: "HTTPS-домен (опционально)",
      lbl_nodename: "Имя узла (опционально)",
      lbl_lite: "Режим Nezia Lite (Safe-Merge поверх AmneziaVPN)",
      legacy_warn: "Найден старый AWG < 3.1 (риск блокировки IP и VDS). Nezia бережно подхватит клиентов и поможет без обрыва перейти на AWG 3.1+.",
      lbl_fp: "Отпечаток SSH (TOFU)",
      btn_probe: "Проверить сервер",
      btn_probing: "Проверяем...",
      btn_install: "Установить Nezia",
      btn_tunnel: "Открыть панель (SSH-туннель)",
      btn_tunneling: "Открываем туннель...",
      btn_update: "Обновить Nezia",
      btn_reinstall: "Переустановить Nezia",
      s2_title: "Устанавливаем Nezia",
      s2_desc: "Один бинарник + SQLite (~20 МБ RAM). На чистом VDS обычно занимает 1–3 минуты (со сборкой модуля ядра AWG).",
      s2_upd_title: "Обновляем Nezia",
      s2_upd_desc: "Загружаем релиз, проверяем SHA-256 и безопасно перезапускаем сервис.",
      st_ssh: "Защищённое SSH-подключение и очистка пароля",
      st_download: "Загрузка и проверка SHA-256 Nezia",
      st_bootstrap: "Настройка сервисов, SQLite и Safe-Merge",
      st_ready: "Запуск зашифрованного туннеля к панели",
      show_log: "Вывод сервера (live)",
      live_connecting: "Подключаемся к серверу…",
      live_failed: "Ошибка выполнения",
      live_disconnected: "Связь с локальным помощником прервана. Вернитесь назад и повторите.",
      btn_back: "← Назад к настройкам сервера",
      reenter_creds: "Пароль/ключ были стёрты из RAM после предыдущей попытки — введите их снова для повтора.",
      s3_title: "Nezia готова к работе",
      s3_desc: "Зашифрованный локальный туннель уже открыт. Нажмите кнопку ниже, чтобы задать пароль администратора.",
      btn_open_panel: "Открыть панель Nezia",
      btn_open_https: "Открыть публичный HTTPS",
      apps_title: "Рекомендуемые VPN-клиенты",
      app_rec: "Рекомендуемый · РФ App Store",
      app_avpn: "vpn:// и Multi-QR (на iOS заблокирован в РФ)",
      app_awg: "Только файлы .conf",
      btn_finish: "Завершить и очистить память",
      done_title: "Следов не осталось",
      done_desc: "Временный SSH-туннель закрыт, все данные стёрты из памяти. Вкладку можно спокойно закрыть.",
      mode_lite: "Nezia Lite · Safe-Merge",
      mode_native: "Native Standalone",
      mode_installed: "Установлена",
      err_probe_first: "Сначала нажмите «Проверить сервер».",
      key_loaded: "Загружен ключ:",
    },
  };

  let lang = (navigator.language || "").toLowerCase().startsWith("ru") ? "ru" : "en";
  const $ = (id) => document.getElementById(id);
  const t = (k) => (dict[lang] && dict[lang][k]) || dict.en[k] || k;
  const stageOrder = ["ssh", "download", "bootstrap", "ready"];
  const stagePct = { ssh: 18, download: 48, bootstrap: 78, ready: 95, done: 100 };

  function applyLang() {
    document.documentElement.lang = lang;
    $("lang-btn").textContent = lang === "ru" ? "EN" : "RU";
    $("lang-btn").title = t("lang_toggle");
    $("theme-btn").title = t("theme_toggle");
    $("theme-btn").setAttribute("aria-label", t("theme_toggle"));
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = t(key);
    });
  }

  function syncThemeIcons() {
    const isLight = document.documentElement.dataset.theme === "light";
    $("ico-sun").classList.toggle("hidden", isLight);
    $("ico-moon").classList.toggle("hidden", !isLight);
  }

  function showAlert(msg) {
    const el = $("alert");
    if (!msg) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.textContent = msg;
    el.classList.remove("hidden");
  }

  function setStep(step) {
    [1, 2, 3].forEach((n) => {
      $("panel-" + n).classList.toggle("hidden", n !== step);
      const st = $("st-" + n);
      st.classList.toggle("active", n === step);
      st.classList.toggle("done", n < step);
    });
  }

  function markStage(stage) {
    const fill = $("progress-fill");
    if (stagePct[stage]) fill.style.width = stagePct[stage] + "%";
    if (stage === "done") {
      stageOrder.forEach((s) => {
        const li = document.querySelector(`#stage-list li[data-stage="${s}"]`);
        if (li) { li.classList.remove("active", "err"); li.classList.add("done"); }
      });
      return;
    }
    const idx = stageOrder.indexOf(stage);
    if (idx < 0) return;
    stageOrder.forEach((s, i) => {
      const li = document.querySelector(`#stage-list li[data-stage="${s}"]`);
      if (!li) return;
      li.classList.remove("err");
      li.classList.toggle("done", i < idx);
      li.classList.toggle("active", i === idx);
    });
  }

  function formatElapsed(sec) {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  function stopJobTimer() {
    if (jobTimer) {
      clearInterval(jobTimer);
      jobTimer = null;
    }
  }

  function startJobTimer() {
    stopJobTimer();
    jobStartedAt = Date.now();
    $("live-timer").textContent = "00:00";
    jobTimer = setInterval(() => {
      const sec = Math.max(0, Math.floor((Date.now() - jobStartedAt) / 1000));
      $("live-timer").textContent = formatElapsed(sec);
    }, 1000);
  }

  function setLiveStatus(state, text) {
    const box = $("live-status");
    const fill = $("progress-fill");
    box.classList.toggle("ok", state === "ok");
    box.classList.toggle("err", state === "err");
    fill.classList.toggle("running", state === "running");
    fill.classList.toggle("ok", state === "ok");
    fill.classList.toggle("err", state === "err");
    if (text) {
      $("live-current").textContent = text;
    }
  }

  function collectPayload() {
    return {
      host: $("f-host").value.trim(),
      port: parseInt($("f-port").value, 10) || 22,
      user: $("f-user").value.trim() || "root",
      password: authMode === "password" ? $("f-pass").value : "",
      private_key: authMode === "key" ? $("f-key").value : "",
      passphrase: authMode === "key" ? $("f-passphrase").value : "",
      expected_fingerprint: verifiedFingerprint,
      domain: $("f-domain").value.trim(),
      node_name: $("f-nodename").value.trim(),
      lite: $("f-lite").checked,
      panel_port: detectedPanelPort,
    };
  }

  async function apiPost(path, body) {
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Installer-Token": token },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function setAuthMode(mode) {
    authMode = mode;
    const isPass = mode === "password";
    $("tab-pass").classList.toggle("active", isPass);
    $("tab-key").classList.toggle("active", !isPass);
    $("tab-pass").setAttribute("aria-selected", String(isPass));
    $("tab-key").setAttribute("aria-selected", String(!isPass));
    $("auth-pass").classList.toggle("hidden", !isPass);
    $("auth-key").classList.toggle("hidden", isPass);
  }

  function loadKeyFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      $("f-key").value = String(reader.result || "");
      $("drop-label").textContent = `${t("key_loaded")} ${file.name}`;
    };
    reader.readAsText(file);
  }

  $("lang-btn").addEventListener("click", () => {
    lang = lang === "ru" ? "en" : "ru";
    applyLang();
  });

  $("theme-btn").addEventListener("click", () => {
    const cur = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = cur;
    syncThemeIcons();
  });

  $("tab-pass").addEventListener("click", () => setAuthMode("password"));
  $("tab-key").addEventListener("click", () => setAuthMode("key"));

  const drop = $("key-drop");
  const fileIn = $("f-key-file");
  drop.addEventListener("click", () => fileIn.click());
  fileIn.addEventListener("change", () => loadKeyFile(fileIn.files && fileIn.files[0]));
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("drag"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("drag"));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    drop.classList.remove("drag");
    loadKeyFile(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]);
  });

  function clearSecretInputs() {
    $("f-pass").value = "";
    $("f-key").value = "";
    $("f-passphrase").value = "";
  }

  function resetProbeActions() {
    $("btn-install").classList.add("hidden");
    $("btn-tunnel").classList.add("hidden");
    $("btn-update").classList.add("hidden");
    $("reinstall-row").classList.add("hidden");
    $("btn-probe").classList.remove("btn-secondary");
    $("btn-probe").classList.add("btn-primary");
  }

  $("btn-probe").addEventListener("click", async () => {
    showAlert("");
    verifiedFingerprint = "";
    detectedInstalledVersion = "";
    detectedPanelPort = 8443;
    resetProbeActions();
    $("btn-probe").disabled = true;
    $("btn-probe").textContent = t("btn_probing");
    try {
      const info = await apiPost("/api/probe", collectPayload());
      verifiedFingerprint = info.fingerprint || "";
      detectedPanelPort = info.panel_port || 8443;
      detectedInstalledVersion = info.installed_version || "";
      $("p-os").textContent = info.os_pretty || "Linux";
      const meta = [info.kernel, info.ram_mb ? `${info.ram_mb} MB RAM` : ""].filter(Boolean).join(" · ");
      $("p-meta").textContent = meta || "—";
      $("p-fp").textContent = `${info.key_type || "ssh"} ${verifiedFingerprint}`;

      const isLite = info.recommended_mode === "lite";
      $("f-lite").checked = isLite;
      const badge = $("p-mode-badge");
      if (detectedInstalledVersion) {
        badge.className = "badge badge-ok";
        badge.textContent = detectedInstalledVersion === "installed"
          ? `Nezia · ${t("mode_installed")}`
          : `Nezia ${detectedInstalledVersion}`;
      } else {
        badge.className = "badge badge-gold";
        badge.textContent = isLite ? t("mode_lite") : t("mode_native");
      }

      const vpnsEl = $("p-vpns");
      vpnsEl.innerHTML = "";
      if (Array.isArray(info.detected_vpns) && info.detected_vpns.length > 0) {
        info.detected_vpns.forEach((name) => {
          const chip = document.createElement("span");
          chip.className = "badge badge-chip";
          chip.textContent = name;
          vpnsEl.appendChild(chip);
        });
        vpnsEl.classList.remove("hidden");
      } else {
        vpnsEl.classList.add("hidden");
      }

      $("p-legacy-warn").classList.toggle("hidden", !info.has_legacy_awg);
      $("probe-box").classList.remove("hidden");
      $("btn-probe").classList.remove("btn-primary");
      $("btn-probe").classList.add("btn-secondary");

      if (detectedInstalledVersion) {
        $("btn-tunnel").classList.remove("hidden");
        $("btn-update").classList.remove("hidden");
        $("reinstall-row").classList.remove("hidden");
      } else {
        $("btn-install").classList.remove("hidden");
      }
    } catch (err) {
      showAlert(err.message);
    } finally {
      $("btn-probe").disabled = false;
      $("btn-probe").textContent = t("btn_probe");
    }
  });

  async function startJob(endpoint, isUpdate) {
    showAlert("");
    const payload = collectPayload();
    if (!payload.expected_fingerprint) {
      showAlert(t("err_probe_first"));
      return;
    }
    $("s2-heading").textContent = t(isUpdate ? "s2_upd_title" : "s2_title");
    $("s2-sub").textContent = t(isUpdate ? "s2_upd_desc" : "s2_desc");
    $("live-log").textContent = "";
    logLineCount = 0;
    $("log-lines").textContent = "0";
    $("log-accordion").open = true;
    $("step2-error-actions").classList.add("hidden");
    setLiveStatus("running", t("live_connecting"));
    startJobTimer();
    setStep(2);
    markStage("ssh");
    clearSecretInputs();

    try {
      await apiPost(endpoint, payload);
      startStream();
    } catch (err) {
      stopJobTimer();
      setLiveStatus("err", err.message || t("live_failed"));
      showAlert(err.message);
      setStep(1);
    }
  }

  $("btn-install").addEventListener("click", () => startJob("/api/install", false));
  $("btn-reinstall").addEventListener("click", () => startJob("/api/install", false));
  $("btn-update").addEventListener("click", () => startJob("/api/update", true));

  $("btn-tunnel").addEventListener("click", async () => {
    showAlert("");
    const payload = collectPayload();
    if (!payload.expected_fingerprint) {
      showAlert(t("err_probe_first"));
      return;
    }
    $("btn-tunnel").disabled = true;
    $("btn-tunnel").textContent = t("btn_tunneling");
    try {
      const res = await apiPost("/api/tunnel", payload);
      clearSecretInputs();
      renderHandoff(res);
    } catch (err) {
      showAlert(err.message);
    } finally {
      $("btn-tunnel").disabled = false;
      $("btn-tunnel").textContent = t("btn_tunnel");
    }
  });

  $("btn-step2-back").addEventListener("click", () => {
    stopJobTimer();
    if (eventSource) {
      eventSource.close();
      eventSource = null;
    }
    showAlert(t("reenter_creds"));
    setStep(1);
  });

  function startStream() {
    if (eventSource) eventSource.close();
    let streamFinished = false;
    eventSource = new EventSource(`/api/events?k=${encodeURIComponent(token)}`);
    eventSource.onerror = () => {
      if (streamFinished) return;
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }
      stopJobTimer();
      setLiveStatus("err", t("live_disconnected"));
      $("step2-error-actions").classList.remove("hidden");
      showAlert(t("live_disconnected"));
    };
    eventSource.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.stage) markStage(msg.stage);
      if (msg.message) {
        const cleanLine = String(msg.message).trim();
        if (cleanLine) {
          $("live-current").textContent = cleanLine;
        }
        const logEl = $("live-log");
        logEl.textContent += msg.message + "\n";
        logEl.scrollTop = logEl.scrollHeight;
        logLineCount += 1;
        $("log-lines").textContent = String(logLineCount);
      }
      if (msg.type === "error") {
        streamFinished = true;
        eventSource.close();
        stopJobTimer();
        const activeLi = document.querySelector("#stage-list li.active");
        if (activeLi) {
          activeLi.classList.remove("active");
          activeLi.classList.add("err");
        }
        setLiveStatus("err", msg.message || t("live_failed"));
        $("log-accordion").open = true;
        $("step2-error-actions").classList.remove("hidden");
        showAlert(msg.message || "Installation failed");
      } else if (msg.type === "complete" && msg.result) {
        streamFinished = true;
        eventSource.close();
        stopJobTimer();
        setLiveStatus("ok", t("s3_title"));
        markStage("done");
        renderHandoff(msg.result);
      }
    };
  }

  function renderHandoff(res) {
    setStep(3);
    if (res.tunnel_url) {
      $("btn-open-tunnel").href = res.tunnel_url;
      $("btn-open-tunnel").classList.remove("hidden");
    } else {
      $("btn-open-tunnel").classList.add("hidden");
    }
    if (res.panel_url) {
      $("btn-open-public").href = res.panel_url;
      $("btn-open-public").classList.remove("hidden");
    } else {
      $("btn-open-public").classList.add("hidden");
    }
  }

  $("btn-finish").addEventListener("click", async () => {
    $("btn-finish").disabled = true;
    try {
      await apiPost("/api/shutdown", {});
    } catch {
      // Server exits immediately after responding.
    }
    [1, 2, 3].forEach((n) => $("panel-" + n).classList.add("hidden"));
    $("panel-done").classList.remove("hidden");
  });

  setInterval(() => {
    fetch("/api/ping", {
      method: "POST",
      headers: { "X-Installer-Token": token },
    }).catch(() => {});
  }, 15000);

  applyLang();
  syncThemeIcons();
})();
