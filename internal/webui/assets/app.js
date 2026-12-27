(() => {
  const token = new URLSearchParams(window.location.search).get("k") || "";
  let authMode = "password";
  let targetType = "full"; // "full" | "agent"
  let selectedRole = "standalone";
  let selectedMode = "native"; // "lite" | "host-merge" | "userspace" | "native"
  let lastProbe = null;
  let lastVpnURI = "";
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
      legacy_warn: "Legacy AWG < 3.1 detected (IP/VDS blocking risk). Nezia will adopt safely and guide you to AWG 3.1+ inside the panel.",
      lbl_fp: "SSH fingerprint (TOFU)",
      lbl_target_type: "Installation type",
      tgt_full: "Full Server (Panel + VPN)",
      tgt_agent: "Agent-Only (Existing Panel)",
      agent_only_hint: "Connect this server to an existing Nezia Control Plane (get token in WebUI → Servers → + Add Server → Manual).",
      lbl_cp_url: "Control Plane URL",
      lbl_agent_tok: "Agent Token (NEZIA_AGENT_TOKEN)",
      lbl_role: "Server role",
      role_standalone: "Standard VPN Server",
      role_standalone_desc: "One server for all devices. Simplest option.",
      role_exit: "Foreign Exit (RU→NL bridge)",
      role_exit_desc: "Put Control Plane here; add RU bridge later in WebUI.",
      role_entry: "Smart Entry (RU split)",
      role_entry_desc: "Local traffic direct, foreign via Exit added in WebUI.",
      role_relay: "L4 Bridge (Relay)",
      role_relay_desc: "Transparent UDP forward to your Exit (no VPN engine here).",
      lbl_mode: "Available VPN modes on this server",
      reboot_consent: "I confirm upgrading the Linux kernel and rebooting this VDS (~30–60s downtime) so DKMS can compile.",
      lbl_setup_awg: "Deploy AmneziaWG 3.1+ Mode A right away",
      lbl_awg_port: "AWG UDP Port (random)",
      lbl_awg_i1: "CPS I1 Mimicry (RFC)",
      i1_auto: "Auto (443 → QUIC 1200+ B, Random → DTLS)",
      i1_quic: "QUIC v1 (UDP 443)",
      i1_none: "None",
      lbl_harden: "Enable baseline D-47 host hardening (BBR, Swap, Fail2Ban)",
      btn_probe: "Check Server",
      btn_probing: "Checking...",
      btn_install: "Install Nezia",
      btn_install_agent: "Install Agent Only",
      btn_tunnel: "Open Panel (SSH Tunnel)",
      btn_tunneling: "Opening tunnel...",
      btn_update: "Update Nezia",
      btn_reinstall: "Re-run Nezia bootstrap",
      s2_title: "Installing Nezia",
      s2_desc: "Single binary + SQLite (~20 MB RAM). Usually takes 15–60 seconds.",
      s2_upd_title: "Updating Nezia",
      s2_upd_desc: "Downloading verified release, checking SHA-256, and restarting safely.",
      st_ssh: "Pinned SSH handshake & credential wipe",
      st_download: "Download & SHA-256 verify Nezia",
      st_bootstrap: "Configure services, SQLite & VPN",
      st_ready: "Start encrypted local tunnel to panel",
      show_log: "Live server output",
      live_connecting: "Connecting to server…",
      live_failed: "Operation failed",
      live_disconnected: "Connection to local helper interrupted. Go back and retry.",
      btn_back: "← Back to server settings",
      reenter_creds: "Credentials were wiped from RAM after the previous attempt — re-enter your password or SSH key to retry.",
      s3_title: "Nezia is ready",
      s3_desc: "An encrypted local tunnel is active. Click below to set your admin password and start issuing VPN keys.",
      ready_agent_title: "Agent connected",
      ready_agent_desc: "nezia-agent is installed and running. Open your main Control Plane WebUI → Servers to verify it is online.",
      ready_reboot_title: "Kernel upgraded — VDS rebooting",
      ready_reboot_desc: "Wait 30–60 seconds for the server to boot the new kernel. nezia-agent will automatically finish building DKMS and start AWG 3.1+.",
      ready_lite_notice: "Safe-Merge / Nezia Lite: 1. Connect to your existing VPN on this server first to reach the panel by VPN IP. 2. Or use the active local SSH tunnel button below right now.",
      ready_xray_notice: "Xray-only mode: there is no local VPN gateway IP on this host. Open the panel right now via the active local SSH tunnel button below (or configure an HTTPS domain / add AWG 3.1+ inside the panel).",
      btn_open_panel: "Open Nezia Panel",
      btn_open_https: "Open Public HTTPS URL",
      btn_copy_vpn: "Copy Admin vpn:// Key",
      copied: "Copied!",
      apps_title: "Recommended VPN Client Apps",
      app_rec: "Recommended · RU App Store",
      app_avpn: "vpn:// & Multi-QR (RU mirror available)",
      app_mirror: "Mirror (RU)",
      app_awg: ".conf files only",
      btn_finish: "Finish & Wipe RAM",
      done_title: "Zero traces left",
      done_desc: "The temporary SSH tunnel is closed and all credentials have been wiped from memory. You can close this tab.",
      mode_lite: "Nezia Lite · Docker Safe-Merge",
      mode_lite_desc: "Adopts existing AmneziaVPN Docker containers without breaking current clients.",
      mode_host_merge: "Host AWG Safe-Merge",
      mode_host_merge_desc: "Adopts existing native WireGuard / AmneziaWG configs on this server.",
      mode_userspace: "Userspace (amneziawg-go)",
      mode_userspace_desc: "Zero kernel headers, zero reboot (~30s). Full AWG 3.1+ Mode A.",
      mode_native: "Native Kernel (DKMS)",
      mode_native_desc: "In-kernel AmneziaWG module (highest speed, builds in 2–4 min).",
      mode_native_reboot: "Requires kernel upgrade & reboot (~30–60s) because headers are missing.",
      mode_installed: "Installed",
      rec_tag: "Recommended",
      headers_missing_warn: "Kernel headers for running kernel are missing in apt mirrors. Choose Userspace (no reboot, recommended) or confirm kernel upgrade & reboot below.",
      err_probe_first: "Please check the server first.",
      err_agent_fields: "Enter Control Plane URL and Agent Token.",
      err_reboot_consent: "Confirm kernel upgrade & reboot or switch to Userspace (no reboot).",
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
      legacy_warn: "Найден старый AWG < 3.1 (риск блокировки IP и VDS). Nezia бережно подхватит клиентов и поможет без обрыва перейти на AWG 3.1+.",
      lbl_fp: "Отпечаток SSH (TOFU)",
      lbl_target_type: "Что устанавливаем на этот сервер",
      tgt_full: "Полный сервер (Панель + VPN)",
      tgt_agent: "Только агент (к существующей панели)",
      agent_only_hint: "Подключает этот сервер к уже существующей панели Nezia (токен: WebUI → Серверы → + Добавить сервер → Вручную).",
      lbl_cp_url: "URL панели Control Plane",
      lbl_agent_tok: "Токен агента (NEZIA_AGENT_TOKEN)",
      lbl_role: "Роль этого сервера",
      role_standalone: "Обычный VPN-сервер",
      role_standalone_desc: "Один сервер для всех устройств. Проще всего.",
      role_exit: "Зарубежный выход (связка RU→NL)",
      role_exit_desc: "Ставьте панель сюда; RU-мост добавите потом в WebUI.",
      role_entry: "Входной сервер (RU-сплит)",
      role_entry_desc: "RU-сайты напрямую, остальное через Exit из WebUI.",
      role_relay: "L4-мост (Relay)",
      role_relay_desc: "Простая пересылка UDP на ваш Exit (без VPN на хосте).",
      lbl_mode: "Доступные режимы VPN на этом сервере",
      reboot_consent: "Я подтверждаю обновление ядра Linux и перезагрузку этого VDS (~30–60с простоя) для сборки DKMS.",
      lbl_setup_awg: "Сразу развернуть AmneziaWG 3.1+ Mode A",
      lbl_awg_port: "UDP-порт AWG (случайный)",
      lbl_awg_i1: "CPS I1 мимикрия (RFC)",
      i1_auto: "Авто (443 → QUIC 1200+ Б, случайный → DTLS)",
      i1_quic: "QUIC v1 (UDP 443)",
      i1_none: "Без I1",
      lbl_harden: "Включить базовую защиту хоста D-47 (BBR, Swap, Fail2Ban)",
      btn_probe: "Проверить сервер",
      btn_probing: "Проверяем...",
      btn_install: "Установить Nezia",
      btn_install_agent: "Установить только агента",
      btn_tunnel: "Открыть панель (SSH-туннель)",
      btn_tunneling: "Открываем туннель...",
      btn_update: "Обновить Nezia",
      btn_reinstall: "Переустановить Nezia",
      s2_title: "Устанавливаем Nezia",
      s2_desc: "Один бинарник + SQLite (~20 МБ RAM). Обычно занимает 15–60 секунд.",
      s2_upd_title: "Обновляем Nezia",
      s2_upd_desc: "Загружаем релиз, проверяем SHA-256 и безопасно перезапускаем сервис.",
      st_ssh: "Защищённое SSH-подключение и очистка пароля",
      st_download: "Загрузка и проверка SHA-256 Nezia",
      st_bootstrap: "Настройка сервисов, SQLite и VPN",
      st_ready: "Запуск зашифрованного туннеля к панели",
      show_log: "Вывод сервера (live)",
      live_connecting: "Подключаемся к серверу…",
      live_failed: "Ошибка выполнения",
      live_disconnected: "Связь с локальным помощником прервана. Вернитесь назад и повторите.",
      btn_back: "← Назад к настройкам сервера",
      reenter_creds: "Пароль/ключ были стёрты из RAM после предыдущей попытки — введите их снова для повтора.",
      s3_title: "Nezia готова к работе",
      s3_desc: "Зашифрованный локальный туннель уже открыт. Нажмите кнопку ниже, чтобы задать пароль администратора.",
      ready_agent_title: "Агент подключён",
      ready_agent_desc: "nezia-agent установлен и запущен. Откройте вашу основную панель Nezia → Серверы, чтобы убедиться, что он онлайн.",
      ready_reboot_title: "Ядро обновлено — сервер перезагружается",
      ready_reboot_desc: "Подождите 30–60 секунд до загрузки нового ядра. После старта nezia-agent сам соберёт DKMS и поднимет AWG 3.1+.",
      ready_lite_notice: "Режим Safe-Merge / Nezia Lite: 1. Сначала подключитесь к вашему существующему VPN на этот сервер, чтобы открывать панель по VPN-адресу. 2. Либо откройте панель прямо сейчас через активный локальный SSH-туннель ниже.",
      ready_xray_notice: "Режим Xray-only: у Xray нет локального VPN-шлюза на хосте. Открывайте панель через активный локальный SSH-туннель кнопкой ниже (или настройте HTTPS-домен / добавьте AWG 3.1+ внутри панели).",
      btn_open_panel: "Открыть панель Nezia",
      btn_open_https: "Открыть публичный HTTPS",
      btn_copy_vpn: "Скопировать vpn:// ключ админа",
      copied: "Скопировано!",
      apps_title: "Рекомендуемые VPN-клиенты",
      app_rec: "Рекомендуемый · РФ App Store",
      app_avpn: "vpn:// и Multi-QR (есть зеркало для РФ)",
      app_mirror: "Зеркало (РФ)",
      app_awg: "Только файлы .conf",
      btn_finish: "Завершить и очистить память",
      done_title: "Следов не осталось",
      done_desc: "Временный SSH-туннель закрыт, все данные стёрты из памяти. Вкладку можно спокойно закрыть.",
      mode_lite: "Nezia Lite · Docker Safe-Merge",
      mode_lite_desc: "Подхватит существующие контейнеры AmneziaVPN без обрыва у текущих клиентов.",
      mode_host_merge: "Host AWG Safe-Merge",
      mode_host_merge_desc: "Подхватит уже настроенные конфиги WireGuard / AmneziaWG на хосте.",
      mode_userspace: "Userspace (amneziawg-go)",
      mode_userspace_desc: "Без заголовков ядра и без перезагрузки (~30с). Полный AWG 3.1+ Mode A.",
      mode_native: "Native Kernel (DKMS)",
      mode_native_desc: "Модуль ядра Linux (максимальная скорость, сборка 2–4 мин).",
      mode_native_reboot: "Потребует обновления ядра и перезагрузки (~30–60с), т.к. заголовки отсутствуют.",
      mode_installed: "Установлена",
      rec_tag: "Рекомендуется",
      headers_missing_warn: "Заголовки для текущего ядра отсутствуют в репозиториях ОС. Выберите Userspace (без перезагрузки, рекомендуется) или подтвердите обновление ядра и перезагрузку ниже.",
      err_probe_first: "Сначала нажмите «Проверить сервер».",
      err_agent_fields: "Укажите URL панели Control Plane и токен агента.",
      err_reboot_consent: "Подтвердите обновление ядра с перезагрузкой или выберите Userspace (без ребута).",
      key_loaded: "Загружен ключ:",
    },
  };

  let lang = (navigator.language || "").toLowerCase().startsWith("ru") ? "ru" : "en";
  const $ = (id) => document.getElementById(id);
  const t = (k) => (dict[lang] && dict[lang][k]) || dict.en[k] || k;
  const stageOrder = ["ssh", "download", "bootstrap", "ready"];
  const stagePct = { ssh: 18, download: 48, bootstrap: 78, ready: 95, done: 100 };

  function randomAWGPort() {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return 30000 + (buf[0] % 30001);
  }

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
    if (lastProbe) renderMatrix();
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
    if (text) $("live-current").textContent = text;
  }

  function headersMissing() {
    return Boolean(lastProbe && lastProbe.kernel_headers_available === false && !lastProbe.has_awg_kmod);
  }

  function availableModes() {
    if (!lastProbe || selectedRole === "relay") return [];
    const modes = [];
    const dockerVPNs = lastProbe.detected_docker_vpns || [];
    const hostVPNs = lastProbe.detected_host_vpns || [];
    if (selectedRole === "standalone" && (dockerVPNs.length > 0 || lastProbe.has_docker)) {
      modes.push({ id: "lite", title: t("mode_lite"), desc: t("mode_lite_desc") });
    }
    if (hostVPNs.length > 0) {
      modes.push({ id: "host-merge", title: t("mode_host_merge"), desc: t("mode_host_merge_desc") });
    }
    modes.push({ id: "userspace", title: t("mode_userspace"), desc: t("mode_userspace_desc") });
    modes.push({
      id: "native",
      title: t("mode_native"),
      desc: headersMissing() ? t("mode_native_reboot") : t("mode_native_desc"),
    });
    return modes;
  }

  function renderMatrix() {
    if (!lastProbe) return;
    const isAgent = targetType === "agent";
    $("tgt-full").classList.toggle("active", !isAgent);
    $("tgt-agent").classList.toggle("active", isAgent);
    $("tgt-full").setAttribute("aria-selected", String(!isAgent));
    $("tgt-agent").setAttribute("aria-selected", String(isAgent));
    $("agent-only-box").classList.toggle("hidden", !isAgent);
    $("full-server-box").classList.toggle("hidden", isAgent);
    $("btn-install").textContent = isAgent ? t("btn_install_agent") : t("btn_install");

    const warnEl = $("p-headers-warn");
    if (headersMissing()) {
      warnEl.textContent = t("headers_missing_warn");
      warnEl.classList.remove("hidden");
    } else {
      warnEl.classList.add("hidden");
    }

    document.querySelectorAll("#role-grid .choice-card").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-role") === selectedRole);
    });

    const modes = availableModes();
    $("engine-section").classList.toggle("hidden", selectedRole === "relay");
    if (modes.length > 0 && !modes.some((m) => m.id === selectedMode)) {
      selectedMode = modes[0].id;
    }

    const grid = $("engine-grid");
    grid.innerHTML = "";
    modes.forEach((m) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "choice-card" + (m.id === selectedMode ? " active" : "");
      const head = document.createElement("div");
      head.className = "choice-head";
      const st = document.createElement("strong");
      st.textContent = m.title;
      head.appendChild(st);
      if (m.id === lastProbe.recommended_mode) {
        const b = document.createElement("span");
        b.className = "badge badge-gold";
        b.textContent = t("rec_tag");
        head.appendChild(b);
      }
      const desc = document.createElement("span");
      desc.className = "muted small";
      desc.textContent = m.desc;
      btn.appendChild(head);
      btn.appendChild(desc);
      btn.addEventListener("click", () => {
        selectedMode = m.id;
        $("f-upgrade-kernel").checked = false;
        renderMatrix();
      });
      grid.appendChild(btn);
    });

    const isFreshVPN = !isAgent && selectedRole !== "relay" && (selectedMode === "userspace" || selectedMode === "native");
    $("turnkey-box").classList.toggle("hidden", !isFreshVPN);
    $("turnkey-fields").classList.toggle("hidden", !$("f-setup-awg").checked);

    const needConsent = isFreshVPN && selectedMode === "native" && headersMissing() && $("f-setup-awg").checked;
    $("reboot-consent-box").classList.toggle("hidden", !needConsent);
  }

  function collectPayload() {
    const isAgent = targetType === "agent";
    const isFreshVPN = !isAgent && selectedRole !== "relay" && (selectedMode === "userspace" || selectedMode === "native");
    const setupAWG = isFreshVPN && $("f-setup-awg").checked;
    let engine = "auto";
    if (selectedMode === "lite") engine = "docker";
    else if (selectedMode === "userspace") engine = "userspace";
    else if (selectedMode === "native") engine = "kernel";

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
      role: selectedRole,
      engine,
      lite: !isAgent && selectedMode === "lite",
      safe_merge: !isAgent && (selectedMode === "lite" || selectedMode === "host-merge"),
      setup_awg: setupAWG,
      awg_port: setupAWG ? parseInt($("f-awg-port").value, 10) || 0 : 0,
      awg_i1: setupAWG ? $("f-awg-i1").value : "",
      harden: !isAgent && $("f-harden").checked,
      upgrade_kernel: setupAWG && selectedMode === "native" && headersMissing() && $("f-upgrade-kernel").checked,
      agent_only: isAgent,
      cp_url: isAgent ? $("f-cp-url").value.trim() : "",
      agent_token: isAgent ? $("f-agent-tok").value.trim() : "",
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
  $("tgt-full").addEventListener("click", () => { targetType = "full"; renderMatrix(); });
  $("tgt-agent").addEventListener("click", () => { targetType = "agent"; renderMatrix(); });
  $("f-setup-awg").addEventListener("change", () => renderMatrix());
  $("btn-roll-port").addEventListener("click", () => { $("f-awg-port").value = String(randomAWGPort()); });

  document.querySelectorAll("#role-grid .choice-card").forEach((btn) => {
    btn.addEventListener("click", () => {
      selectedRole = btn.getAttribute("data-role") || "standalone";
      renderMatrix();
    });
  });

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
    $("setup-matrix").classList.add("hidden");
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
    lastProbe = null;
    resetProbeActions();
    $("btn-probe").disabled = true;
    $("btn-probe").textContent = t("btn_probing");
    try {
      const info = await apiPost("/api/probe", collectPayload());
      lastProbe = info;
      verifiedFingerprint = info.fingerprint || "";
      detectedPanelPort = info.panel_port || 8443;
      detectedInstalledVersion = info.installed_version || "";
      $("p-os").textContent = info.os_pretty || "Linux";
      const meta = [info.kernel, info.ram_mb ? `${info.ram_mb} MB RAM` : ""].filter(Boolean).join(" · ");
      $("p-meta").textContent = meta || "—";
      $("p-fp").textContent = `${info.key_type || "ssh"} ${verifiedFingerprint}`;

      targetType = "full";
      selectedRole = "standalone";
      selectedMode = info.recommended_mode || "native";
      $("f-awg-port").value = String(randomAWGPort());
      $("f-upgrade-kernel").checked = false;

      const badge = $("p-mode-badge");
      if (detectedInstalledVersion) {
        badge.className = "badge badge-ok";
        badge.textContent = detectedInstalledVersion === "installed"
          ? `Nezia · ${t("mode_installed")}`
          : `Nezia ${detectedInstalledVersion}`;
      } else {
        badge.className = "badge badge-gold";
        const modeMap = { lite: "mode_lite", "host-merge": "mode_host_merge", userspace: "mode_userspace", native: "mode_native" };
        badge.textContent = t(modeMap[selectedMode] || "mode_native");
      }

      const vpnsEl = $("p-vpns");
      vpnsEl.innerHTML = "";
      const dockerVPNs = info.detected_docker_vpns || [];
      const hostVPNs = info.detected_host_vpns || [];
      dockerVPNs.forEach((name) => {
        const chip = document.createElement("span");
        chip.className = "badge badge-chip";
        chip.textContent = "Docker: " + name;
        vpnsEl.appendChild(chip);
      });
      hostVPNs.forEach((name) => {
        const chip = document.createElement("span");
        chip.className = "badge badge-chip";
        chip.textContent = "Host: " + name;
        vpnsEl.appendChild(chip);
      });
      vpnsEl.classList.toggle("hidden", dockerVPNs.length === 0 && hostVPNs.length === 0);

      $("p-legacy-warn").classList.toggle("hidden", !info.has_legacy_awg);
      $("probe-box").classList.remove("hidden");
      $("btn-probe").classList.remove("btn-primary");
      $("btn-probe").classList.add("btn-secondary");

      if (detectedInstalledVersion) {
        $("btn-tunnel").classList.remove("hidden");
        $("btn-update").classList.remove("hidden");
        $("reinstall-row").classList.remove("hidden");
      } else {
        $("setup-matrix").classList.remove("hidden");
        renderMatrix();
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
    if (!isUpdate && payload.agent_only && (!payload.cp_url || !payload.agent_token)) {
      showAlert(t("err_agent_fields"));
      return;
    }
    if (!isUpdate && payload.setup_awg && selectedMode === "native" && headersMissing() && !payload.upgrade_kernel) {
      showAlert(t("err_reboot_consent"));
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
  $("btn-reinstall").addEventListener("click", () => {
    if ($("setup-matrix").classList.contains("hidden")) {
      $("setup-matrix").classList.remove("hidden");
      renderMatrix();
      $("btn-install").classList.remove("hidden");
      return;
    }
    startJob("/api/install", false);
  });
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
        if (cleanLine) $("live-current").textContent = cleanLine;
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
    lastVpnURI = res.vpn_uri || "";
    const liteNotice = $("ready-lite-notice");
    if (res.agent_only) {
      $("ready-title").textContent = t("ready_agent_title");
      $("ready-meta").textContent = t("ready_agent_desc");
      liteNotice.classList.add("hidden");
    } else if (res.reboot_queued) {
      $("ready-title").textContent = t("ready_reboot_title");
      $("ready-meta").textContent = t("ready_reboot_desc");
      liteNotice.classList.add("hidden");
    } else {
      $("ready-title").textContent = t("s3_title");
      $("ready-meta").textContent = t("s3_desc");
      if (res.adopted_mode) {
        liteNotice.textContent = lastProbe && lastProbe.xray_only ? t("ready_xray_notice") : t("ready_lite_notice");
        liteNotice.classList.remove("hidden");
      } else {
        liteNotice.classList.add("hidden");
      }
    }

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
    $("btn-copy-vpn").classList.toggle("hidden", !lastVpnURI);
  }

  $("btn-copy-vpn").addEventListener("click", async () => {
    if (!lastVpnURI) return;
    try {
      await navigator.clipboard.writeText(lastVpnURI);
      const prev = $("btn-copy-vpn").textContent;
      $("btn-copy-vpn").textContent = t("copied");
      setTimeout(() => { $("btn-copy-vpn").textContent = prev; }, 1500);
    } catch {
      // clipboard blocked
    }
  });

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
