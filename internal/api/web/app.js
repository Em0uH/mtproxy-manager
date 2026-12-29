(() => {
  'use strict';

  const i18n = {
    fa: {
      app_title: 'MTProto Manager',
      login_subtitle: 'ورود به پنل مدیریت پروکسی تلگرام',
      username: 'نام کاربری',
      password: 'رمز عبور',
      sign_in: 'ورود به پنل',
      logout: 'خروج',
      tab_proxies: 'پروکسی‌ها',
      tab_tgcore: 'هسته تلگرام',
      tab_logs: 'گزارش‌ها',
      tab_settings: 'تنظیمات',
      page_proxies_title: 'مدیریت پروکسی‌ها',
      page_proxies_sub: 'ساخت، پیکربندی اسپانسر، مسیریابی خروجی و محدودیت‌ها',
      page_tgcore_title: 'هسته تلگرام و اسپانسر',
      page_tgcore_sub: 'وضعیت MiddleProxy و راهنمای @MTProxybot',
      page_logs_title: 'گزارش‌های زنده',
      page_logs_sub: 'رویدادهای لحظه‌ای پروکسی‌ها و ارتباط با تلگرام',
      page_settings_title: 'تنظیمات سیستم',
      page_settings_sub: 'آدرس عمومی سرور، دریافت تنظیمات و امنیت پنل',
      refresh: 'بروزرسانی',
      new_proxy: 'پروکسی جدید',
      edit_proxy: 'ویرایش پروکسی',
      uptime: 'آپتایم',
      memory: 'حافظه',
      cpu_load: 'بار پردازنده',
      kpi_active: 'پروکسی‌های فعال',
      kpi_with_sponsor: 'دارای کانال اسپانسر',
      kpi_conns: 'اتصالات زنده',
      kpi_routed_proxy: 'از طریق پروکسی محلی',
      kpi_traffic: 'ترافیک کل',
      kpi_speed: 'سرعت لحظه‌ای',
      live_throughput: 'نمودار پهنای باند لحظه‌ای',
      download: 'دانلود',
      upload: 'آپلود',
      search_placeholder: 'جستجو بر اساس نام، پورت یا دامنه...',
      filter_all: 'همه وضعیت‌ها',
      filter_sponsor: 'دارای اسپانسر',
      filter_proxied: 'عبور از SOCKS5/HTTP',
      status_running: 'فعال',
      status_stopped: 'متوقف',
      status_quota_exceeded: 'پایان حجم',
      status_expired: 'منقضی‌شده',
      status_error: 'خطا',
      empty_title: 'هنوز پروکسی ساخته نشده است',
      empty_desc: 'اولین پروکسی MTProto خود را بسازید و در صورت نیاز کانال اسپانسری یا پروکسی خروجی SOCKS5/HTTP را تنظیم کنید.',
      tgcore_title: 'وضعیت MiddleProxy و فایل‌های تلگرام',
      tgcore_desc: 'برای نمایش کانال اسپانسری (AD Tag) روی پروکسی‌ها، فایل‌های proxy-secret و proxy-multi.conf از تلگرام دریافت می‌شوند.',
      tg_refresh: 'دریافت از تلگرام',
      tg_secret_status: 'وضعیت proxy-secret',
      tg_key_select: 'شناسه کلید (Key Select)',
      tg_default_dc: 'دیتاسنتر پیش‌فرض',
      tg_last_update: 'آخرین بروزرسانی',
      tg_dc_endpoints: 'سرورهای MiddleProxy کشف‌شده',
      sponsor_guide_title: 'راهنمای ثبت کانال اسپانسری در @MTProxybot',
      guide_s1: 'در تلگرام به ربات @MTProxybot پیام دهید و دستور /newproxy را بزنید.',
      guide_s2: 'آدرس سرور و پورت پروکسی را به شکل IP:PORT ارسال کنید (مثلاً 1.2.3.4:443).',
      guide_s3: 'وقتی ربات Secret خواست، فقط کلید خام ۳۲ کاراکتری (بدون پیشوند ee/dd و دامنه) را از دکمه «لینک / ربات» کپی کنید و بفرستید.',
      guide_s4: 'تگ ۳۲ کاراکتری (AD Tag) را که ربات برمی‌گرداند در فرم ویرایش پروکسی قرار دهید و در ربات با /myproxies کانال اسپانسر عمومی را ست کنید.',
      socks_note: 'توجه مهم درباره SOCKS5 و کانال اسپانسری: در پروتکل رسمی تلگرام، آدرس و پورت خروجی (BND.ADDR/BND.PORT) داخل کلید رمزنگاری MiddleProxy ترکیب می‌شود. سرورهای SOCKS5 مثل danted و 3proxy این مقدار را ارسال می‌کنند و با اسپانسر سازگارند؛ اما xray-core معمولاً 0.0.0.0:0 برمی‌گرداند و برای HTTP CONNECT نیز این مقدار وجود ندارد — در آن حالت پروکسی به صورت خودکار از Direct DC استفاده می‌کند تا کاربران قطع نشوند.',
      logs_title: 'گزارش‌های زنده سرویس',
      clear_logs: 'پاک کردن',
      settings_general: 'تنظیمات عمومی سرور',
      server_public_ip: 'IP یا دامنه عمومی سرور (برای لینک‌های tg://)',
      nat_public_ip: 'IP عمومی NAT برای MiddleProxy (اختیاری)',
      default_sni: 'دامنه پیش‌فرض Fake-TLS',
      mask_fronting: 'انتقال درخواست‌های نامعتبر TLS به سایت واقعی (Fronting)',
      auto_refresh_tg: 'بروزرسانی خودکار ساعتی فایل‌های تلگرام',
      tg_fetch_upstream: 'پروکسی دریافت فایل‌های core.telegram.org (اختیاری)',
      upstream_type: 'نوع',
      up_direct: 'مستقیم از سرور',
      host: 'آدرس',
      port: 'پورت',
      save_settings: 'ذخیره تنظیمات',
      security_title: 'امنیت و رمز عبور پنل',
      current_password: 'رمز عبور فعلی',
      new_username: 'نام کاربری جدید',
      new_password: 'رمز عبور جدید (حداقل ۶ کاراکتر)',
      update_password: 'تغییر مشخصات ورود',
      sec_basic: 'مشخصات اصلی',
      proxy_name: 'نام پروکسی',
      listen_port: 'پورت',
      listen_host: 'آدرس Listen',
      public_host_opt: 'دامنه/IP عمومی (اختیاری)',
      enable_immediately: 'پروکسی فعال باشد',
      sec_secret: 'امنیت و Secret',
      secret_type: 'نوع Secret',
      type_faketls: 'Fake-TLS (ee) — پیشنهادی ضد فیلتر',
      type_secure: 'Secure Padding (dd)',
      type_classic: 'Classic (ساده)',
      tls_domain: 'دامنه SNI (Fake-TLS)',
      secret_key_label: 'کلید خام ۳۲ کاراکتری (خالی = ساخت خودکار)',
      generate: 'تولید',
      sec_sponsor: 'کانال اسپانسری (AD Tag)',
      ad_tag_label: 'تگ اسپانسری ۳۲ کاراکتری (از @MTProxybot)',
      relay_mode: 'حالت ارتباط با تلگرام',
      relay_auto: 'خودکار (MiddleProxy وقتی AD Tag دارد)',
      relay_middle: 'MiddleProxy اجباری',
      relay_direct: 'Direct DC (بدون اسپانسر)',
      sec_upstream: 'مسیریابی ترافیک خروجی',
      up_host: 'آدرس پروکسی محلی',
      up_port: 'پورت پروکسی محلی',
      up_user: 'نام کاربری (اختیاری)',
      up_pass: 'رمز عبور (اختیاری)',
      test_upstream: 'تست اتصال پروکسی خروجی',
      sec_limits: 'محدودیت حجم، سرعت و اتصال (اختیاری — ۰ = نامحدود)',
      quota_gb: 'حجم (GB)',
      up_limit_kbps: 'آپلود (KB/s)',
      down_limit_kbps: 'دانلود (KB/s)',
      max_conns: 'حداکثر اتصال',
      expires_at: 'تاریخ انقضا (اختیاری)',
      note: 'یادداشت',
      cancel: 'انصراف',
      save: 'ذخیره پروکسی',
      share_title: 'لینک اتصال و اطلاعات ربات',
      tg_deep_link: 'لینک اتصال تلگرام (tg://)',
      tg_web_link: 'لینک وب (t.me)',
      bot_host_port: 'آدرس برای @MTProxybot (/newproxy)',
      bot_raw_secret: 'کلید خام ۳۲ کاراکتری برای @MTProxybot',
      copy: 'کپی',
      open_in_tg: 'باز کردن در تلگرام',
      copied: 'کپی شد',
      saved: 'با موفقیت ذخیره شد',
      deleted: 'پروکسی حذف شد',
      confirm_delete: 'آیا از حذف این پروکسی مطمئن هستید؟',
      confirm_reset: 'ترافیک مصرفی این پروکسی صفر شود؟',
      btn_link: 'لینک / ربات',
      btn_edit: 'ویرایش',
      btn_stop: 'توقف',
      btn_start: 'شروع',
      btn_reset: 'صفر کردن حجم',
      btn_delete: 'حذف',
      lbl_usage: 'حجم مصرفی',
      lbl_speed: 'سرعت',
      lbl_conns: 'اتصالات',
      lbl_limits: 'محدودیت سرعت',
      unlimited: 'نامحدود',
      sponsor_active: 'اسپانسر فعال',
      direct_exit: 'خروج مستقیم',
      testing: 'در حال تست...',
      ok: 'موفق',
      missing: 'دریافت نشده',
    },
    en: {
      app_title: 'MTProto Manager',
      login_subtitle: 'Sign in to manage Telegram MTProto proxies',
      username: 'Username',
      password: 'Password',
      sign_in: 'Sign In',
      logout: 'Log Out',
      tab_proxies: 'Proxies',
      tab_tgcore: 'Telegram Core',
      tab_logs: 'Logs',
      tab_settings: 'Settings',
      page_proxies_title: 'Proxy Management',
      page_proxies_sub: 'Create proxies, configure sponsor channels, egress routing, and limits',
      page_tgcore_title: 'Telegram Core & Sponsor',
      page_tgcore_sub: 'MiddleProxy configuration and @MTProxybot guide',
      page_logs_title: 'Live Logs',
      page_logs_sub: 'Real-time service and relay events',
      page_settings_title: 'System Settings',
      page_settings_sub: 'Server address, config fetching, and admin security',
      refresh: 'Refresh',
      new_proxy: 'New Proxy',
      edit_proxy: 'Edit Proxy',
      uptime: 'Uptime',
      memory: 'Memory',
      cpu_load: 'Load Avg',
      kpi_active: 'Active Proxies',
      kpi_with_sponsor: 'with Sponsor AD Tag',
      kpi_conns: 'Live Connections',
      kpi_routed_proxy: 'via SOCKS5/HTTP',
      kpi_traffic: 'Total Traffic',
      kpi_speed: 'Live Speed',
      live_throughput: 'Live Throughput',
      download: 'Download',
      upload: 'Upload',
      search_placeholder: 'Search by name, port, or domain...',
      filter_all: 'All Statuses',
      filter_sponsor: 'With Sponsor Tag',
      filter_proxied: 'SOCKS5/HTTP Egress',
      status_running: 'Running',
      status_stopped: 'Stopped',
      status_quota_exceeded: 'Quota Exceeded',
      status_expired: 'Expired',
      status_error: 'Error',
      empty_title: 'No proxies yet',
      empty_desc: 'Create your first MTProto proxy with optional sponsor AD tag and SOCKS5/HTTP upstream routing.',
      tgcore_title: 'MiddleProxy & Telegram Config',
      tgcore_desc: 'proxy-secret and proxy-multi.conf are required for Sponsor Channels (AD Tag).',
      tg_refresh: 'Fetch from Telegram',
      tg_secret_status: 'proxy-secret Status',
      tg_key_select: 'Key Select ID',
      tg_default_dc: 'Default DC',
      tg_last_update: 'Last Updated',
      tg_dc_endpoints: 'Discovered MiddleProxy Endpoints',
      sponsor_guide_title: 'How to register a Sponsor Channel via @MTProxybot',
      guide_s1: 'Open @MTProxybot on Telegram and send /newproxy.',
      guide_s2: 'Send your server IP:PORT (e.g. 1.2.3.4:443).',
      guide_s3: 'When asked for the secret, paste ONLY the bare 32-hex key (without ee/dd prefix or domain) from the Link / Bot button.',
      guide_s4: 'Paste the returned 32-hex AD Tag into the proxy editor, then run /myproxies in @MTProxybot to set your public sponsor channel.',
      socks_note: 'Note on SOCKS5 & Sponsor Channel: Telegram MiddleProxy mixes the outbound IP and port (BND.ADDR/BND.PORT) into its AES key schedule. SOCKS5 servers like danted/3proxy return real bound addresses and work with AD Tags. Xray default socks inbound returns 0.0.0.0:0 and HTTP CONNECT provides no bound address, so those fall back to Direct DC mode automatically.',
      logs_title: 'Live Service Logs',
      clear_logs: 'Clear',
      settings_general: 'General Server Settings',
      server_public_ip: 'Public Server IP or Domain (for tg:// links)',
      nat_public_ip: 'NAT Public IP for MiddleProxy (optional)',
      default_sni: 'Default Fake-TLS Domain',
      mask_fronting: 'Forward invalid TLS probes to real SNI host (Fronting)',
      auto_refresh_tg: 'Auto-refresh Telegram config hourly',
      tg_fetch_upstream: 'Upstream Proxy for core.telegram.org (optional)',
      upstream_type: 'Type',
      up_direct: 'Direct (Server)',
      host: 'Host',
      port: 'Port',
      save_settings: 'Save Settings',
      security_title: 'Panel Security & Password',
      current_password: 'Current Password',
      new_username: 'New Username',
      new_password: 'New Password (min 6 chars)',
      update_password: 'Update Credentials',
      sec_basic: 'Basic Settings',
      proxy_name: 'Proxy Name',
      listen_port: 'Port',
      listen_host: 'Listen Host',
      public_host_opt: 'Public IP/Domain (optional)',
      enable_immediately: 'Enable proxy',
      sec_secret: 'Security & Secret',
      secret_type: 'Secret Type',
      type_faketls: 'Fake-TLS (ee) — Recommended',
      type_secure: 'Secure Padding (dd)',
      type_classic: 'Classic',
      tls_domain: 'SNI Domain (Fake-TLS)',
      secret_key_label: 'Bare 32-hex Key (empty = auto generate)',
      generate: 'Generate',
      sec_sponsor: 'Sponsor Channel (AD Tag)',
      ad_tag_label: '32-hex AD Tag (from @MTProxybot)',
      relay_mode: 'Telegram Relay Mode',
      relay_auto: 'Auto (MiddleProxy when AD Tag set)',
      relay_middle: 'Force MiddleProxy',
      relay_direct: 'Direct DC (no sponsor)',
      sec_upstream: 'Outbound Egress Routing',
      up_host: 'Upstream Proxy Host',
      up_port: 'Upstream Proxy Port',
      up_user: 'Username (optional)',
      up_pass: 'Password (optional)',
      test_upstream: 'Test Upstream Connection',
      sec_limits: 'Optional Quota, Speed & Connection Limits (0 = unlimited)',
      quota_gb: 'Quota (GB)',
      up_limit_kbps: 'Upload (KB/s)',
      down_limit_kbps: 'Download (KB/s)',
      max_conns: 'Max Conns',
      expires_at: 'Expiry Date (optional)',
      note: 'Note',
      cancel: 'Cancel',
      save: 'Save Proxy',
      share_title: 'Connection Link & @MTProxybot Info',
      tg_deep_link: 'Telegram Link (tg://)',
      tg_web_link: 'Web Link (t.me)',
      bot_host_port: 'Host:Port for @MTProxybot (/newproxy)',
      bot_raw_secret: 'Bare 32-hex Secret for @MTProxybot',
      copy: 'Copy',
      open_in_tg: 'Open in Telegram',
      copied: 'Copied',
      saved: 'Saved successfully',
      deleted: 'Proxy deleted',
      confirm_delete: 'Are you sure you want to delete this proxy?',
      confirm_reset: 'Reset traffic usage for this proxy to zero?',
      btn_link: 'Link / Bot',
      btn_edit: 'Edit',
      btn_stop: 'Stop',
      btn_start: 'Start',
      btn_reset: 'Reset Traffic',
      btn_delete: 'Delete',
      lbl_usage: 'Traffic Used',
      lbl_speed: 'Speed',
      lbl_conns: 'Connections',
      lbl_limits: 'Speed Limit',
      unlimited: 'Unlimited',
      sponsor_active: 'Sponsor Tag',
      direct_exit: 'Direct',
      testing: 'Testing...',
      ok: 'OK',
      missing: 'Not fetched',
    }
  };

  const state = {
    lang: localStorage.getItem('mt_lang') || 'fa',
    theme: localStorage.getItem('mt_theme') || 'dark',
    tab: 'proxies',
    dashboard: null,
    pollTimer: null,
    speedHistory: { down: Array(60).fill(0), up: Array(60).fill(0) },
  };

  const $ = (id) => document.getElementById(id);
  const t = (k) => (i18n[state.lang] && i18n[state.lang][k]) || i18n.en[k] || k;

  function applyLocale() {
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === 'fa' ? 'rtl' : 'ltr';
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      el.textContent = t(el.dataset.i18n);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      el.placeholder = t(el.dataset.i18nPlaceholder);
    });
    document.querySelectorAll('[data-i18n-title]').forEach((el) => {
      el.title = t(el.dataset.i18nTitle);
    });
    updatePageTitle();
    if (state.dashboard) renderProxies();
  }

  function applyTheme() {
    document.documentElement.setAttribute('data-theme', state.theme);
    drawChart();
  }

  function toggleLang() {
    state.lang = state.lang === 'fa' ? 'en' : 'fa';
    localStorage.setItem('mt_lang', state.lang);
    applyLocale();
  }

  function toggleTheme() {
    state.theme = state.theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem('mt_theme', state.theme);
    applyTheme();
  }

  function toast(msg, kind = 'ok') {
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $('toast-container').appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function apiFetch(path, opts = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401 && path !== '/api/login') {
      showLogin();
      throw new Error('unauthorized');
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function fmtBytes(b) {
    if (!b || b <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(Math.floor(Math.log(b) / Math.log(1024)), units.length - 1);
    return `${(b / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
  }

  function fmtSpeed(bps) {
    return `${fmtBytes(bps)}/s`;
  }

  function fmtUptime(sec) {
    if (!sec) return '0s';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${m}m ${sec % 60}s`;
  }

  function esc(str) {
    return String(str ?? '').replace(/[&<>"']/g, (c) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  function showLogin() {
    if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
    $('app-view').classList.add('hidden');
    $('login-view').classList.remove('hidden');
  }

  function showApp() {
    $('login-view').classList.add('hidden');
    $('app-view').classList.remove('hidden');
    loadDashboard();
    if (!state.pollTimer) {
      state.pollTimer = setInterval(() => {
        if (state.tab === 'proxies' || state.tab === 'tgcore') loadDashboard(true);
        if (state.tab === 'logs') loadLogs();
      }, 3000);
    }
  }

  function updatePageTitle() {
    const map = {
      proxies: ['page_proxies_title', 'page_proxies_sub'],
      tgcore: ['page_tgcore_title', 'page_tgcore_sub'],
      logs: ['page_logs_title', 'page_logs_sub'],
      settings: ['page_settings_title', 'page_settings_sub'],
    };
    const [tk, sk] = map[state.tab] || map.proxies;
    $('page-title').textContent = t(tk);
    $('page-subtitle').textContent = t(sk);
  }

  function switchTab(tab) {
    state.tab = tab;
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab}`));
    updatePageTitle();
    if (tab === 'logs') loadLogs();
    if (tab === 'settings' && state.dashboard) fillSettings(state.dashboard.settings);
    if (tab === 'proxies') drawChart();
  }

  async function loadDashboard(silent = false) {
    try {
      const data = await apiFetch('/api/dashboard');
      state.dashboard = data;
      $('app-version').textContent = `v${data.version}`;

      const s = data.summary;
      $('kpi-running').textContent = s.running_proxies;
      $('kpi-total').textContent = s.total_proxies;
      $('kpi-sponsor').textContent = s.with_sponsor;
      $('kpi-conns').textContent = s.active_conns;
      $('kpi-upstream').textContent = s.with_upstream;
      $('kpi-traffic').textContent = fmtBytes(s.upload_bytes + s.download_bytes);
      $('kpi-up-total').textContent = fmtBytes(s.upload_bytes);
      $('kpi-down-total').textContent = fmtBytes(s.download_bytes);
      $('kpi-speed').textContent = fmtSpeed(s.up_bps + s.down_bps);
      $('kpi-up-speed').textContent = fmtSpeed(s.up_bps);
      $('kpi-down-speed').textContent = fmtSpeed(s.down_bps);

      state.speedHistory.down.push(s.down_bps || 0);
      state.speedHistory.down.shift();
      state.speedHistory.up.push(s.up_bps || 0);
      state.speedHistory.up.shift();
      if (state.tab === 'proxies') drawChart();

      const si = data.sysinfo;
      $('sys-uptime').textContent = fmtUptime(si.uptime_seconds);
      $('sys-mem').textContent = si.sys_mem_total_mb ? `${si.sys_mem_used_mb}/${si.sys_mem_total_mb}M` : `${si.app_mem_mb.toFixed(1)}M`;
      $('sys-load').textContent = si.load_avg_1 || '—';

      renderProxies();
      renderTGCore(data.tgconfig);
      if (!silent && state.tab === 'settings') fillSettings(data.settings);
    } catch (err) {
      if (!silent && err.message !== 'unauthorized') toast(err.message, 'err');
    }
  }

  function statusBadgeLabel(st) {
    return t(`status_${st}`) || st;
  }

  function renderProxies() {
    if (!state.dashboard) return;
    const q = $('search-input').value.trim().toLowerCase();
    const flt = $('filter-status').value;
    const all = state.dashboard.proxies || [];
    const list = all.filter((p) => {
      if (flt === 'sponsor' && !p.ad_tag) return false;
      else if (flt === 'proxied' && (!p.upstream || p.upstream.type === 'direct')) return false;
      else if (['running', 'stopped', 'quota_exceeded', 'expired'].includes(flt) && p.runtime.status !== flt) return false;
      if (q) {
        const hay = `${p.name} ${p.port} ${p.tls_domain || ''} ${p.public_host || ''} ${p.upstream?.host || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const container = $('proxies-list');
    $('proxies-empty').classList.toggle('hidden', all.length > 0);
    if (all.length > 0 && list.length === 0) {
      container.innerHTML = `<div class="empty-state"><p class="muted">—</p></div>`;
      return;
    }

    container.innerHTML = list.map((p) => {
      const rt = p.runtime;
      const used = (rt.upload_bytes || 0) + (rt.download_bytes || 0);
      const quota = (p.limits && p.limits.quota_bytes) || 0;
      const pct = quota > 0 ? Math.min(100, (used / quota) * 100) : 0;
      const barCls = pct >= 99 ? 'full' : pct >= 80 ? 'warn' : '';

      const upLabel = p.upstream && p.upstream.type !== 'direct'
        ? `${p.upstream.type.toUpperCase()} ${p.upstream.host}:${p.upstream.port}`
        : t('direct_exit');

      const secLabel = p.secret_type === 'faketls'
        ? `Fake-TLS (${p.tls_domain || 'cloudflare.com'})`
        : p.secret_type === 'secure' ? 'Secure (dd)' : 'Classic';

      const limParts = [];
      if (p.limits?.upload_limit_kbps > 0) limParts.push(`↑${p.limits.upload_limit_kbps}K`);
      if (p.limits?.download_limit_kbps > 0) limParts.push(`↓${p.limits.download_limit_kbps}K`);
      const speedLimText = limParts.length ? limParts.join(' · ') : t('unlimited');

      return `
        <article class="proxy-item" data-id="${esc(p.id)}">
          <div class="proxy-top">
            <div>
              <div class="proxy-title-row">
                <span class="proxy-name">${esc(p.name)}</span>
                <span class="badge badge-${esc(rt.status)}">${esc(statusBadgeLabel(rt.status))}</span>
                <span class="mono muted" dir="ltr">:${p.port}</span>
              </div>
              <div class="badges">
                <span class="badge badge-neutral" dir="ltr">${esc(secLabel)}</span>
                ${p.ad_tag ? `<span class="badge badge-sponsor">★ ${esc(t('sponsor_active'))} <span class="mono" dir="ltr">(${esc(p.ad_tag.slice(0, 8))}…)</span></span>` : ''}
                <span class="badge ${p.upstream?.type !== 'direct' ? 'badge-upstream' : 'badge-neutral'}" ${p.upstream?.type !== 'direct' ? 'dir="ltr"' : ''}>${esc(upLabel)}</span>
                ${p.limits?.expires_at ? `<span class="badge badge-neutral mono" dir="ltr">${esc(p.limits.expires_at)}</span>` : ''}
              </div>
            </div>
            <div class="proxy-actions">
              <button type="button" class="btn btn-secondary btn-sm act-share" data-id="${esc(p.id)}">${esc(t('btn_link'))}</button>
              <button type="button" class="btn btn-secondary btn-sm act-toggle" data-id="${esc(p.id)}">${esc(p.enabled ? t('btn_stop') : t('btn_start'))}</button>
              <button type="button" class="btn btn-secondary btn-sm act-edit" data-id="${esc(p.id)}">${esc(t('btn_edit'))}</button>
              <button type="button" class="btn btn-secondary btn-sm act-reset" data-id="${esc(p.id)}">${esc(t('btn_reset'))}</button>
              <button type="button" class="btn btn-danger-outline btn-sm act-delete" data-id="${esc(p.id)}">${esc(t('btn_delete'))}</button>
            </div>
          </div>

          <div class="proxy-stats">
            <div class="stat-cell">
              <span class="stat-label">${esc(t('lbl_usage'))}</span>
              <span class="mono">${fmtBytes(used)}${quota > 0 ? ` / ${fmtBytes(quota)}` : ''}</span>
            </div>
            <div class="stat-cell">
              <span class="stat-label">${esc(t('lbl_speed'))}</span>
              <span class="mono">↑ ${fmtSpeed(rt.up_bps)} · ↓ ${fmtSpeed(rt.down_bps)}</span>
            </div>
            <div class="stat-cell">
              <span class="stat-label">${esc(t('lbl_conns'))}</span>
              <span class="mono">${rt.active_conns}${p.limits?.max_connections > 0 ? ` / ${p.limits.max_connections}` : ''}</span>
            </div>
            <div class="stat-cell">
              <span class="stat-label">${esc(t('lbl_limits'))}</span>
              <span class="mono">${esc(speedLimText)}</span>
            </div>
          </div>

          ${quota > 0 ? `<div class="quota-bar"><div class="quota-fill ${barCls}" style="width:${pct.toFixed(1)}%"></div></div>` : ''}
          ${rt.error ? `<div class="proxy-warning">⚠ ${esc(rt.error)}</div>` : ''}
          ${rt.warning ? `<div class="proxy-warning">ℹ ${esc(rt.warning)}</div>` : ''}
        </article>
      `;
    }).join('');
  }

  function renderTGCore(tg) {
    if (!tg) return;
    $('tg-secret-status').textContent = tg.has_secret ? `${t('ok')} (${tg.secret_bytes} B)` : t('missing');
    $('tg-key-select').textContent = tg.key_select_hex || '—';
    $('tg-default-dc').textContent = tg.default_dc ? `DC${tg.default_dc}` : '—';
    $('tg-last-update').textContent = tg.last_updated ? tg.last_updated.replace('T', ' ').slice(0, 19) : '—';
    const errBox = $('tg-error-box');
    if (tg.last_error) {
      errBox.textContent = tg.last_error;
      errBox.classList.remove('hidden');
    } else {
      errBox.classList.add('hidden');
    }
    const dcs = tg.dcs || {};
    const keys = Object.keys(dcs).sort((a, b) => Number(a) - Number(b));
    $('tg-dc-chips').innerHTML = keys.length
      ? keys.map((dc) => `<span class="dc-chip mono">DC${esc(dc)}: ${dcs[dc]} nodes</span>`).join('')
      : `<span class="muted">${esc(t('missing'))}</span>`;
  }

  async function loadLogs() {
    try {
      const level = $('log-level').value;
      const data = await apiFetch(`/api/logs?level=${encodeURIComponent(level)}&limit=200`);
      const logs = data.logs || [];
      $('logs-box').innerHTML = logs.map((e) => `
        <div class="log-line">
          <span class="log-time">${esc(e.time.slice(11, 19))}</span>
          <span class="log-lvl-${esc(e.level)}">${esc(e.level.toUpperCase())}</span>
          <span class="log-scope">[${esc(e.scope)}]</span>
          <span>${esc(e.message)}</span>
        </div>
      `).join('') || '<span class="muted">—</span>';
    } catch (_) {}
  }

  function fillSettings(st) {
    if (!st) return;
    $('set-public-ip').value = st.server_public_ip || '';
    $('set-nat-ip').value = st.nat_public_ip || '';
    $('set-default-sni').value = st.default_tls_domain || 'cloudflare.com';
    $('set-mask-fronting').checked = !!st.enable_mask_fronting;
    $('set-auto-refresh').checked = !!st.auto_refresh_config;
    const up = st.tg_config_upstream || { type: 'direct' };
    $('set-tg-up-type').value = up.type || 'direct';
    $('set-tg-up-host').value = up.host || '';
    $('set-tg-up-port').value = up.port || '';
    $('set-tg-up-user').value = up.username || '';
    $('set-tg-up-pass').value = up.password || '';
    toggleTGUpstreamExtras();
  }

  function toggleTGUpstreamExtras() {
    const show = $('set-tg-up-type').value !== 'direct';
    document.querySelectorAll('.tg-up-extra').forEach((el) => el.classList.toggle('hidden', !show));
  }

  function setModalUpstream(type) {
    $('px-upstream-type').value = type;
    document.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.upstream === type));
    $('upstream-fields').classList.toggle('hidden', type === 'direct');
    $('upstream-test-result').textContent = '';
  }

  function openProxyModal(px = null) {
    $('modal-error').classList.add('hidden');
    $('upstream-test-result').textContent = '';
    const defDomain = state.dashboard?.settings?.default_tls_domain || 'cloudflare.com';
    if (px) {
      $('modal-title').textContent = t('edit_proxy');
      $('px-id').value = px.id;
      $('px-name').value = px.name;
      $('px-port').value = px.port;
      $('px-listen-host').value = px.listen_host || '0.0.0.0';
      $('px-public-host').value = px.public_host || '';
      $('px-enabled').checked = !!px.enabled;
      $('px-secret-type').value = px.secret_type || 'faketls';
      $('px-tls-domain').value = px.tls_domain || defDomain;
      $('px-secret-key').value = px.secret_key || '';
      $('px-ad-tag').value = px.ad_tag || '';
      $('px-relay-mode').value = px.relay_mode || 'auto';
      const up = px.upstream || { type: 'direct' };
      setModalUpstream(up.type || 'direct');
      $('px-up-host').value = up.host || '';
      $('px-up-port').value = up.port || '';
      $('px-up-user').value = up.username || '';
      $('px-up-pass').value = up.password || '';
      const qGB = px.limits?.quota_bytes ? +(px.limits.quota_bytes / (1024 ** 3)).toFixed(2) : 0;
      $('px-quota-gb').value = qGB;
      $('px-up-limit').value = px.limits?.upload_limit_kbps || 0;
      $('px-down-limit').value = px.limits?.download_limit_kbps || 0;
      $('px-max-conns').value = px.limits?.max_connections || 0;
      $('px-expires').value = px.limits?.expires_at || '';
      $('px-note').value = px.note || '';
    } else {
      $('modal-title').textContent = t('new_proxy');
      $('px-id').value = '';
      $('px-name').value = '';
      $('px-port').value = suggestPort();
      $('px-listen-host').value = '0.0.0.0';
      $('px-public-host').value = '';
      $('px-enabled').checked = true;
      $('px-secret-type').value = 'faketls';
      $('px-tls-domain').value = defDomain;
      $('px-secret-key').value = '';
      $('px-ad-tag').value = '';
      $('px-relay-mode').value = 'auto';
      setModalUpstream('direct');
      $('px-up-host').value = '127.0.0.1';
      $('px-up-port').value = '1080';
      $('px-up-user').value = '';
      $('px-up-pass').value = '';
      $('px-quota-gb').value = '0';
      $('px-up-limit').value = '0';
      $('px-down-limit').value = '0';
      $('px-max-conns').value = '0';
      $('px-expires').value = '';
      $('px-note').value = '';
    }
    $('tls-domain-field').classList.toggle('hidden', $('px-secret-type').value !== 'faketls');
    $('proxy-modal').classList.remove('hidden');
  }

  function suggestPort() {
    const used = new Set((state.dashboard?.proxies || []).map((p) => p.port));
    const candidates = [443, 8443, 9443, 10443, 11443];
    for (const c of candidates) if (!used.has(c)) return c;
    let p = 12443;
    while (used.has(p) && p < 60000) p++;
    return p;
  }

  function openShareModal(px) {
    const host = px.public_host || state.dashboard?.settings?.server_public_ip || window.location.hostname;
    $('share-title').textContent = `${t('share_title')} — ${px.name}`;
    $('share-tg-link').value = px.runtime.tg_link;
    $('share-web-link').value = px.runtime.web_link;
    $('share-host-port').value = `${host}:${px.port}`;
    $('share-raw-secret').value = px.secret_key;
    $('share-open-tg').href = px.runtime.tg_link;
    $('share-modal').classList.remove('hidden');
  }

  function drawChart() {
    const canvas = $('speed-chart');
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const padY = 14;
    const down = state.speedHistory.down;
    const up = state.speedHistory.up;
    const maxVal = Math.max(1024, ...down, ...up) * 1.15;

    const cs = getComputedStyle(document.documentElement);
    const gridColor = cs.getPropertyValue('--border').trim() || '#2a3441';
    const textColor = cs.getPropertyValue('--text-muted').trim() || '#8a99ad';
    const downColor = cs.getPropertyValue('--accent').trim() || '#1eb08c';
    const upColor = cs.getPropertyValue('--accent-2').trim() || '#2ea8e6';

    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = gridColor;
    ctx.lineWidth = 1;
    for (let i = 0; i <= 3; i++) {
      const y = padY + ((h - padY * 2) * i) / 3;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    const drawLine = (arr, color, fillAlpha) => {
      const step = w / (arr.length - 1);
      ctx.beginPath();
      arr.forEach((v, idx) => {
        const x = idx * step;
        const y = h - padY - (v / maxVal) * (h - padY * 2);
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.lineTo(w, h - padY);
      ctx.lineTo(0, h - padY);
      ctx.closePath();
      ctx.globalAlpha = fillAlpha;
      ctx.fillStyle = color;
      ctx.fill();
      ctx.globalAlpha = 1;
    };

    drawLine(down, downColor, 0.14);
    drawLine(up, upColor, 0.10);

    ctx.fillStyle = textColor;
    ctx.font = '11px monospace';
    ctx.fillText(fmtSpeed(maxVal), 6, 12);
  }

  // Event Wiring
  document.addEventListener('DOMContentLoaded', async () => {
    applyLocale();
    applyTheme();

    $('login-lang-btn').onclick = toggleLang;
    $('login-theme-btn').onclick = toggleTheme;
    $('lang-toggle-btn').onclick = toggleLang;
    $('theme-toggle-btn').onclick = toggleTheme;

    $('logout-btn').onclick = async () => {
      await apiFetch('/api/logout', { method: 'POST' }).catch(() => {});
      showLogin();
    };

    $('login-form').onsubmit = async (e) => {
      e.preventDefault();
      $('login-error').classList.add('hidden');
      try {
        await apiFetch('/api/login', {
          method: 'POST',
          body: JSON.stringify({
            username: $('login-user').value.trim(),
            password: $('login-pass').value,
          }),
        });
        $('login-pass').value = '';
        showApp();
      } catch (err) {
        $('login-error').textContent = err.message;
        $('login-error').classList.remove('hidden');
      }
    };

    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.onclick = () => switchTab(btn.dataset.tab);
    });

    $('refresh-btn').onclick = () => {
      loadDashboard();
      if (state.tab === 'logs') loadLogs();
    };
    $('new-proxy-btn').onclick = () => openProxyModal(null);
    $('empty-create-btn').onclick = () => openProxyModal(null);
    $('modal-close-btn').onclick = () => $('proxy-modal').classList.add('hidden');
    $('modal-cancel-btn').onclick = () => $('proxy-modal').classList.add('hidden');
    $('share-close-btn').onclick = () => $('share-modal').classList.add('hidden');

    $('search-input').oninput = renderProxies;
    $('filter-status').onchange = renderProxies;

    $('px-secret-type').onchange = () => {
      $('tls-domain-field').classList.toggle('hidden', $('px-secret-type').value !== 'faketls');
    };

    document.querySelectorAll('.seg-btn').forEach((b) => {
      b.onclick = () => setModalUpstream(b.dataset.upstream);
    });

    $('gen-secret-btn').onclick = async () => {
      try {
        const res = await apiFetch('/api/generate-secret', {
          method: 'POST',
          body: JSON.stringify({
            secret_type: $('px-secret-type').value,
            tls_domain: $('px-tls-domain').value.trim(),
          }),
        });
        $('px-secret-key').value = res.secret_key;
      } catch (err) {
        toast(err.message, 'err');
      }
    };

    $('test-upstream-btn').onclick = async () => {
      const out = $('upstream-test-result');
      out.className = 'test-result';
      out.textContent = t('testing');
      try {
        const res = await apiFetch('/api/upstream/test', {
          method: 'POST',
          body: JSON.stringify({
            upstream: {
              type: $('px-upstream-type').value,
              host: $('px-up-host').value.trim(),
              port: Number($('px-up-port').value) || 0,
              username: $('px-up-user').value.trim(),
              password: $('px-up-pass').value,
            },
          }),
        });
        if (!res.ok) {
          out.className = 'test-result err';
          out.textContent = `✕ ${res.error}`;
        } else if (res.warning) {
          out.className = 'test-result warn';
          out.textContent = `✓ ${res.latency_ms}ms — ${res.warning}`;
        } else {
          out.className = 'test-result ok';
          out.textContent = `✓ ${res.latency_ms}ms (${res.bound_addr || 'ok'})`;
        }
      } catch (err) {
        out.className = 'test-result err';
        out.textContent = `✕ ${err.message}`;
      }
    };

    $('proxy-form').onsubmit = async (e) => {
      e.preventDefault();
      $('modal-error').classList.add('hidden');
      const id = $('px-id').value;
      const quotaGB = parseFloat($('px-quota-gb').value) || 0;
      const payload = {
        name: $('px-name').value.trim(),
        enabled: $('px-enabled').checked,
        listen_host: $('px-listen-host').value.trim() || '0.0.0.0',
        port: Number($('px-port').value),
        public_host: $('px-public-host').value.trim(),
        secret_type: $('px-secret-type').value,
        secret_key: $('px-secret-key').value.trim(),
        tls_domain: $('px-tls-domain').value.trim(),
        ad_tag: $('px-ad-tag').value.trim(),
        relay_mode: $('px-relay-mode').value,
        upstream: {
          type: $('px-upstream-type').value,
          host: $('px-up-host').value.trim(),
          port: Number($('px-up-port').value) || 0,
          username: $('px-up-user').value.trim(),
          password: $('px-up-pass').value,
        },
        limits: {
          quota_bytes: Math.round(quotaGB * 1024 * 1024 * 1024),
          upload_limit_kbps: Number($('px-up-limit').value) || 0,
          download_limit_kbps: Number($('px-down-limit').value) || 0,
          max_connections: Number($('px-max-conns').value) || 0,
          expires_at: $('px-expires').value.trim(),
        },
        note: $('px-note').value.trim(),
      };
      try {
        const res = await apiFetch(id ? `/api/proxies/${encodeURIComponent(id)}` : '/api/proxies', {
          method: id ? 'PUT' : 'POST',
          body: JSON.stringify(payload),
        });
        $('proxy-modal').classList.add('hidden');
        toast(res.warning ? `${t('saved')} — ${res.warning}` : t('saved'), res.warning ? 'err' : 'ok');
        loadDashboard();
      } catch (err) {
        $('modal-error').textContent = err.message;
        $('modal-error').classList.remove('hidden');
      }
    };

    $('proxies-list').onclick = async (e) => {
      const btn = e.target.closest('button');
      if (!btn || !btn.dataset.id) return;
      const id = btn.dataset.id;
      const px = (state.dashboard?.proxies || []).find((x) => x.id === id);
      if (!px) return;

      if (btn.classList.contains('act-share')) {
        openShareModal(px);
      } else if (btn.classList.contains('act-edit')) {
        openProxyModal(px);
      } else if (btn.classList.contains('act-toggle')) {
        try {
          await apiFetch(`/api/proxies/${encodeURIComponent(id)}/toggle`, { method: 'POST' });
          loadDashboard();
        } catch (err) { toast(err.message, 'err'); }
      } else if (btn.classList.contains('act-reset')) {
        if (!confirm(t('confirm_reset'))) return;
        try {
          await apiFetch(`/api/proxies/${encodeURIComponent(id)}/reset-traffic`, { method: 'POST' });
          toast(t('saved'));
          loadDashboard();
        } catch (err) { toast(err.message, 'err'); }
      } else if (btn.classList.contains('act-delete')) {
        if (!confirm(t('confirm_delete'))) return;
        try {
          await apiFetch(`/api/proxies/${encodeURIComponent(id)}`, { method: 'DELETE' });
          toast(t('deleted'));
          loadDashboard();
        } catch (err) { toast(err.message, 'err'); }
      }
    };

    document.querySelectorAll('.copy-btn').forEach((b) => {
      b.onclick = async () => {
        const inp = $(b.dataset.target);
        try {
          await navigator.clipboard.writeText(inp.value);
          toast(t('copied'));
        } catch (_) {
          inp.select();
          document.execCommand('copy');
          toast(t('copied'));
        }
      };
    });

    $('tg-refresh-btn').onclick = async () => {
      const btn = $('tg-refresh-btn');
      btn.disabled = true;
      try {
        const res = await apiFetch('/api/tgconfig/refresh', { method: 'POST' });
        renderTGCore(res.tgconfig);
        toast(t('ok'));
      } catch (err) {
        toast(err.message, 'err');
        loadDashboard(true);
      } finally {
        btn.disabled = false;
      }
    };

    $('logs-refresh-btn').onclick = loadLogs;
    $('log-level').onchange = loadLogs;
    $('logs-clear-btn').onclick = async () => {
      await apiFetch('/api/logs', { method: 'DELETE' }).catch(() => {});
      loadLogs();
    };

    $('set-tg-up-type').onchange = toggleTGUpstreamExtras;
    $('settings-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await apiFetch('/api/settings', {
          method: 'PUT',
          body: JSON.stringify({
            server_public_ip: $('set-public-ip').value.trim(),
            nat_public_ip: $('set-nat-ip').value.trim(),
            default_tls_domain: $('set-default-sni').value.trim() || 'cloudflare.com',
            language: state.lang,
            theme: state.theme,
            enable_mask_fronting: $('set-mask-fronting').checked,
            auto_refresh_config: $('set-auto-refresh').checked,
            proxy_secret_url: state.dashboard?.settings?.proxy_secret_url || '',
            proxy_config_url: state.dashboard?.settings?.proxy_config_url || '',
            tg_config_upstream: {
              type: $('set-tg-up-type').value,
              host: $('set-tg-up-host').value.trim(),
              port: Number($('set-tg-up-port').value) || 0,
              username: $('set-tg-up-user').value.trim(),
              password: $('set-tg-up-pass').value,
            },
          }),
        });
        toast(t('saved'));
        loadDashboard();
      } catch (err) { toast(err.message, 'err'); }
    };

    $('password-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await apiFetch('/api/settings/password', {
          method: 'POST',
          body: JSON.stringify({
            current_password: $('pwd-current').value,
            new_username: $('pwd-username').value.trim(),
            new_password: $('pwd-new').value,
          }),
        });
        $('pwd-current').value = '';
        $('pwd-new').value = '';
        toast(t('saved'));
      } catch (err) { toast(err.message, 'err'); }
    };

    window.addEventListener('resize', drawChart);

    // Check existing session
    try {
      const me = await apiFetch('/api/me');
      if (me.authenticated) showApp();
      else showLogin();
    } catch (_) {
      showLogin();
    }
  });
})();
