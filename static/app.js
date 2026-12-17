(function () {
  'use strict';

  function meta(name) {
    var el = document.querySelector('meta[name="' + name + '"]');
    return el ? el.content : '';
  }

  function storageGet(key) {
    try { return window.localStorage.getItem(key) || ''; } catch (e) { return ''; }
  }

  function storageSet(key, value) {
    try { window.localStorage.setItem(key, String(value)); } catch (e) {}
  }

  var TOKEN = meta('tinc-token');
  var REFRESH_MS = Math.max(1500, parseInt(meta('refresh-ms'), 10) || 3000);
  var DEFAULT_NET = meta('default-net') || 'example_vpn';
  var NET_KEY = 'tinc-net';
  var THEME_KEY = 'tinc-theme';
  var LOG_OPEN_KEY = 'tinc-log-open';
  var ONBOARD_OPEN_KEY = 'tinc-onboard-open';
  var ERROR_RE = /error|fail|closed|timeout|reset|cannot|unable/i;
  var settingsState = { busy: false, currentPort: 0, configuredPort: 0 };
  var state = {
    net: storageGet(NET_KEY) || DEFAULT_NET,
    busy: false,
    timer: null,
    reqSeq: 0,
    data: null,
    pollCount: 0,
    paused: false,
    theme: 'light',
    deviceQuery: '',
    deviceStatus: 'all',
    sortKey: '',
    sortDir: 'asc',
    logQuery: '',
    logErrorsOnly: false,
    logOpen: false,
    onboardOpen: false
  };

  function $(id) { return document.getElementById(id); }

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + ' MB';
    return (n / 1024 / 1024 / 1024).toFixed(1) + ' GB';
  }

  function fmtRate(n) {
    n = Number(n) || 0;
    if (n < 1024) return Math.round(n) + ' B/s';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB/s';
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(2) + ' MB/s';
    return (n / 1024 / 1024 / 1024).toFixed(2) + ' GB/s';
  }

  function rgbaFromHex(hex, alpha) {
    var m = /^#?([0-9a-f]{6})$/i.exec(String(hex || '').trim());
    if (!m) return 'rgba(13, 148, 136, ' + alpha + ')';
    var n = parseInt(m[1], 16);
    return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + alpha + ')';
  }

  function setText(id, text) { $(id).textContent = text == null ? '—' : String(text); }

  function setPill(id, text, cls) {
    var el = $(id);
    el.textContent = text;
    el.className = 'pill' + (cls ? ' ' + cls : '');
  }

  function showBanner(text) {
    var el = $('conn-banner');
    el.textContent = text;
    el.classList.remove('hidden');
  }

  function hideBanner() { $('conn-banner').classList.add('hidden'); }

  var toastTimer = null;
  function showToast(text, kind, duration) {
    var el = $('action-toast');
    el.textContent = text;
    el.className = 'toast ' + (kind || 'info');
    clearTimeout(toastTimer);
    if (duration !== 0) {
      toastTimer = setTimeout(function () { el.classList.add('hidden'); }, duration || 4000);
    }
  }

  /* ---------- 主题（浅色 / 深色） ---------- */

  function systemTheme() {
    return (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
  }

  function applyTheme(theme) {
    state.theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', state.theme);
    var btn = $('theme-btn');
    if (btn) {
      btn.textContent = state.theme === 'dark' ? '浅色模式' : '深色模式';
      btn.title = state.theme === 'dark' ? '切换到浅色主题' : '切换到深色主题';
    }
    if (state.data) renderTraffic(state.data);
  }

  function initTheme() {
    var theme = '';
    try {
      var qp = new URLSearchParams(window.location.search).get('theme');
      if (qp === 'dark' || qp === 'light') theme = qp;
    } catch (e) {}
    if (!theme) theme = storageGet(THEME_KEY);
    if (theme !== 'dark' && theme !== 'light') theme = systemTheme();
    applyTheme(theme);
  }

  function toggleTheme() {
    var next = state.theme === 'dark' ? 'light' : 'dark';
    storageSet(THEME_KEY, next);
    applyTheme(next);
  }

  /* ---------- 渲染 ---------- */

  function renderNetworks(data) {
    var nets = data.networks || [];
    var sel = $('net-select');
    var sig = nets.map(function (n) { return n.id; }).join('|');
    if (sel.getAttribute('data-sig') !== sig) {
      var html = '';
      nets.forEach(function (n) {
        html += '<option value="' + esc(n.id) + '">' + esc(n.label) + '</option>';
      });
      sel.innerHTML = html;
      sel.setAttribute('data-sig', sig);
    }
    if (nets.some(function (n) { return n.id === state.net; })) {
      sel.value = state.net;
    }
    var label = (data.config && data.config.label) ? data.config.label : state.net;
    $('net-label').textContent = label;
    document.title = 'tinc控制台win版 · ' + label;
  }

  function renderHealth(data) {
    var h = data.health || {};
    var svc = data.service || {};
    var tinc = data.tinc || {};
    var running = svc.exists && String(svc.state).toLowerCase() === 'running';
    var svcText = running ? '运行中' : (svc.exists ? '未运行' : '未注册');
    var dot = $('health-dot');
    dot.className = 'status-dot big ' + (h.level || 'stopped');
    $('health-label').textContent = h.label || '未知';
    var gwOk = data.ping && data.ping.ok;
    $('health-sub').textContent = (data.config ? data.config.label : data.net) +
      ' · 服务 ' + svcText + ' · 节点在线 ' + (tinc.online || 0) + '/' + (tinc.total || 0) +
      ' · 网关 ' + (gwOk ? '可达' : '不可达');
  }

  function renderService(data) {
    var svc = data.service || {};
    var cfg = data.config || {};
    var stateText = { Running: '运行中', Stopped: '已停止', StartPending: '启动中', StopPending: '停止中', Paused: '已暂停' };
    var startText = { Auto: '自动', Manual: '手动', Disabled: '已禁用' };
    var exists = !!svc.exists;
    var st = String(svc.state || '');
    var pillText = exists ? (stateText[st] || st || '未知') : '未注册';
    var pillCls = st.toLowerCase() === 'running' ? 'ok' : (exists ? 'bad' : 'idle');
    setPill('svc-pill', pillText, pillCls);

    setText('svc-name', cfg.service || '—');
    setText('svc-state', exists ? (stateText[st] || st) + '（' + st + '）' : '未注册');
    setText('svc-start', startText[svc.start_mode] || svc.start_mode || '—');
    setText('svc-pid', svc.pid && svc.pid > 0 ? svc.pid : '—');

    var ver = (data.tinc && data.tinc.version) ? data.tinc.version : {};
    setText('tinc-version', ver.short || '—');
    $('tinc-version').title = ver.full || '';

    var ad = data.adapter || {};
    var drv = ad.driver_version ? ad.driver_version + (ad.description ? ' · ' + ad.description : '') : '—';
    setText('tap-driver', drv);
    var note = $('tap-note');
    if (data.tap_ndis6) {
      note.textContent = 'NDIS6 系列 TAP 驱动（>= 9.0.0.21）：tinc 日志提示可能影响性能。';
      note.classList.remove('hidden');
    } else {
      note.classList.add('hidden');
    }
  }

  function renderNetwork(data) {
    var ad = data.adapter || {};
    var cfg = data.config || {};
    var ping = data.ping || {};
    var ipv4 = data.ipv4 || [];

    var up = !!ad.exists && String(ad.status || '').toLowerCase() === 'up';
    var nicText = !ad.exists ? '未找到' : (up ? '已连接' : (ad.status || '未连接'));
    setPill('nic-pill', nicText, up ? 'ok' : 'bad');
    setText('nic-name', ad.name || cfg.interface || 'TAP 网卡');
    setText('nic-status', ad.exists ? (ad.status + (ad.description ? ' · ' + ad.description : '')) : '未找到网卡');
    var ips = ipv4.filter(function (x) { return x.ip; }).map(function (x) {
      return x.ip + '/' + x.prefix + (x.state ? ' (' + x.state + ')' : '');
    });
    setText('nic-ip', ips.length ? ips.join(', ') : '无 IPv4 地址');
    setText('gw-ip', cfg.gateway || (ping && ping.target) || '—');

    var pingOk = !!ping.ok && Number(ping.received || 0) > 0;
    var pingEl = $('gw-ping');
    pingEl.textContent = pingOk ? '可达' : '不可达';
    pingEl.className = pingOk ? 'ok-text' : 'bad-text';
    var rttText = (ping.rtt_avg_ms != null) ? ping.rtt_avg_ms + ' ms' : '—';
    var pingAge = Number(ping.age_seconds || 0);
    setText('gw-stats', Number(ping.loss || 0) + '% / ' + rttText + (pingAge >= 5 ? ' · ' + pingAge + ' 秒前' : ''));
  }

  function renderChecks(data) {
    var checks = (data.health && data.health.checks) || [];
    var passed = 0;
    var html = '';
    checks.forEach(function (c) {
      if (c.ok) passed++;
      html += '<li class="' + (c.ok ? 'ok' : 'bad') + '">' +
        '<span class="check-dot"></span>' +
        '<div><div class="check-label">' + esc(c.label) + '</div>' +
        '<div class="check-detail">' + esc(c.detail) + '</div></div></li>';
    });
    $('checks').innerHTML = html || '<li class="muted">暂无检查项</li>';
    var allOk = checks.length > 0 && passed === checks.length;
    setPill('check-pill', passed + ' / ' + checks.length, allOk ? 'ok' : 'warn');
  }

  /* ---------- 设备表：搜索 / 状态筛选 / 排序 ---------- */

  function sortValue(node, key) {
    if (key === 'name') return String(node.name || '').toLowerCase();
    if (key === 'rtt') {
      if (node.rtt == null || node.rtt === '') return null;
      var r = Number(node.rtt);
      return isFinite(r) ? r : null;
    }
    if (key === 'traffic') return (Number(node.rx_bytes) || 0) + (Number(node.tx_bytes) || 0);
    if (key === 'status') return node.online ? 0 : 1;
    return 0;
  }

  function sortNodes(nodes) {
    if (!state.sortKey) return nodes.slice();
    var key = state.sortKey;
    var dir = state.sortDir === 'desc' ? -1 : 1;
    return nodes.slice().sort(function (a, b) {
      if (key === 'name') {
        return String(a.name || '').localeCompare(String(b.name || '')) * dir;
      }
      var va = sortValue(a, key);
      var vb = sortValue(b, key);
      if (va == null && vb == null) return String(a.name || '').localeCompare(String(b.name || ''));
      if (va == null) return 1;
      if (vb == null) return -1;
      if (va === vb) return String(a.name || '').localeCompare(String(b.name || ''));
      return (va < vb ? -1 : 1) * dir;
    });
  }

  function updateSortButtons() {
    var btns = document.querySelectorAll('.sort-btn');
    for (var i = 0; i < btns.length; i++) {
      var b = btns[i];
      var active = b.getAttribute('data-sort') === state.sortKey;
      b.classList.toggle('active', active);
      var mark = b.querySelector('.sort-mark');
      if (mark) mark.textContent = active ? (state.sortDir === 'desc' ? '↓' : '↑') : '↕';
      b.title = active
        ? ('当前按此列' + (state.sortDir === 'desc' ? '降序' : '升序') + '，点击切换')
        : '点击按此列排序';
    }
  }

  function renderDevices(data) {
    var tinc = data.tinc || {};
    var nodes = tinc.nodes || [];
    var errEl = $('tinc-error');
    if (!tinc.ok) {
      errEl.textContent = 'tinc 状态读取异常：' + ((tinc.errors || []).join('; ') || '未知错误');
      errEl.classList.remove('hidden');
    } else {
      errEl.classList.add('hidden');
    }

    var q = state.deviceQuery.trim().toLowerCase();
    var statusFilter = state.deviceStatus;
    var filtering = !!q || statusFilter !== 'all';
    var filtered = nodes.filter(function (n) {
      if (statusFilter === 'online' && !n.online) return false;
      if (statusFilter === 'offline' && n.online) return false;
      if (!q) return true;
      var hay = [
        n.name, n.address, (n.vpn_subnets || []).join(' '), n.via,
        n.is_gateway ? '网关' : '', n.is_self ? '本机' : ''
      ].join(' ').toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    var sorted = sortNodes(filtered);
    updateSortButtons();

    var onlineCount = nodes.filter(function (n) { return n.online; }).length;
    setPill('devices-pill', '在线 ' + onlineCount + ' / 共 ' + nodes.length, onlineCount > 0 ? 'ok' : 'warn');
    $('device-filter-note').textContent = filtering ? ('筛选后显示 ' + sorted.length + ' / ' + nodes.length + ' 个节点') : '';

    if (!nodes.length) {
      $('devices-body').innerHTML = '<tr><td colspan="7" class="muted">没有节点数据</td></tr>';
      return;
    }
    if (!sorted.length) {
      $('devices-body').innerHTML = '<tr><td colspan="7" class="muted">没有匹配当前搜索与筛选条件的节点</td></tr>';
      return;
    }
    var html = '';
    sorted.forEach(function (n) {
      var badges = '';
      if (n.is_self) badges += '<span class="tag tag-self">本机</span>';
      if (n.is_gateway) badges += '<span class="tag tag-gw">网关</span>';
      var nameCell = '<div class="node-cell"><span class="node-name">' + esc(n.name) + '</span>' + badges + '</div>';
      var vpnAddrs = (n.vpn_subnets && n.vpn_subnets.length) ? n.vpn_subnets.join(', ') : '—';
      var conn = '—';
      if (n.is_self) conn = '本机';
      else if (n.online) conn = n.address + (n.port && n.port !== 'unknown' ? ':' + n.port : '');
      var path = '—';
      if (n.is_self) {
        path = '本机';
      } else if (n.online) {
        if (n.distance <= 1) path = '直连';
        else path = '中转 ' + n.distance + ' 跳' + (n.via && n.via !== '-' ? ' via ' + n.via : '');
      }
      var rtt = (n.rtt != null) ? Number(n.rtt).toFixed(1) + ' ms' : '—';
      var traffic = (n.rx_bytes || n.tx_bytes)
        ? ('收 ' + fmtBytes(n.rx_bytes) + '<br>发 ' + fmtBytes(n.tx_bytes))
        : '—';
      var statusBadge = n.online ? '<span class="tag tag-online">在线</span>' : '<span class="tag tag-offline">离线</span>';
      html += '<tr class="' + (n.online ? '' : 'offline-row') + '">' +
        '<td>' + nameCell + '</td>' +
        '<td>' + esc(vpnAddrs) + '</td>' +
        '<td>' + esc(conn) + '</td>' +
        '<td>' + esc(path) + '</td>' +
        '<td>' + rtt + '</td>' +
        '<td>' + traffic + '</td>' +
        '<td>' + statusBadge + '</td></tr>';
    });
    $('devices-body').innerHTML = html;
  }

  /* ---------- 流量趋势 ---------- */

  function drawTrafficChart(history) {
    var canvas = $('traffic-canvas');
    if (!canvas || !canvas.getContext) return;
    var pts = history || [];
    var css = getComputedStyle(document.documentElement);
    var rect = canvas.getBoundingClientRect();
    var w = Math.max(240, Math.floor(rect.width || 480));
    var h = 96;
    var dpr = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    var lineColor = css.getPropertyValue('--line').trim() || '#e3e8f0';
    var mutedColor = css.getPropertyValue('--muted').trim() || '#6b7890';
    var rxColor = css.getPropertyValue('--chart-rx').trim() || '#10b981';
    var txColor = css.getPropertyValue('--chart-tx').trim() || '#3b82f6';

    var padTop = 6;
    var padBottom = 16;
    var plotH = h - padTop - padBottom;
    ctx.strokeStyle = lineColor;
    ctx.lineWidth = 1;
    for (var i = 0; i <= 3; i++) {
      var gy = Math.round(padTop + plotH * i / 3) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(w, gy);
      ctx.stroke();
    }

    if (pts.length < 2) {
      ctx.fillStyle = mutedColor;
      ctx.font = '12px system-ui, -apple-system, "Segoe UI", "Microsoft YaHei", sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('正在采样，稍候显示趋势曲线…', w / 2, padTop + plotH / 2);
      return;
    }

    var maxV = 0;
    pts.forEach(function (p) {
      maxV = Math.max(maxV, Number(p.rx) || 0, Number(p.tx) || 0);
    });
    if (maxV <= 0) maxV = 1024;
    maxV = maxV * 1.15;
    var baseY = padTop + plotH;

    function drawSeries(key, color, alpha) {
      ctx.beginPath();
      pts.forEach(function (p, idx) {
        var x = pts.length <= 1 ? 0 : (idx / (pts.length - 1)) * w;
        var val = Math.min(1, (Number(p[key]) || 0) / maxV);
        var y = padTop + plotH - val * plotH;
        if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.lineJoin = 'round';
      ctx.stroke();
      ctx.lineTo(w, baseY);
      ctx.lineTo(0, baseY);
      ctx.closePath();
      ctx.fillStyle = rgbaFromHex(color, alpha);
      ctx.fill();
    }

    drawSeries('tx', txColor, 0.12);
    drawSeries('rx', rxColor, 0.16);

    ctx.fillStyle = mutedColor;
    ctx.font = '11px Consolas, "SFMono-Regular", Menlo, monospace';
    ctx.textBaseline = 'bottom';
    ctx.textAlign = 'left';
    ctx.fillText('量程 ≈ ' + fmtRate(maxV), 2, h - 1);
    ctx.textAlign = 'right';
    ctx.fillText('最近 ' + pts.length + ' 个采样点', w - 2, h - 1);
  }

  function renderTraffic(data) {
    var tr = data.traffic || {};
    var svc = data.service || {};
    var running = !!svc.exists && String(svc.state || '').toLowerCase() === 'running';
    var hist = Array.isArray(tr.history) ? tr.history : [];
    setText('traffic-rx-rate', fmtRate(tr.rx_rate));
    setText('traffic-tx-rate', fmtRate(tr.tx_rate));
    $('traffic-total').textContent = '收 ' + fmtBytes(tr.rx_bytes) + ' · 发 ' + fmtBytes(tr.tx_bytes);
    if (!running) {
      setPill('traffic-pill', '服务未运行', 'idle');
    } else if (hist.length >= 2) {
      setPill('traffic-pill', '已采样 ' + hist.length + ' 点', 'ok');
    } else {
      setPill('traffic-pill', '采样中', 'warn');
    }
    drawTrafficChart(hist);
  }

  function renderRoutes(data) {
    var routes = data.routes || [];
    setPill('route-pill', routes.length + ' 条', routes.length ? 'ok' : 'warn');
    if (!routes.length) {
      $('routes-body').innerHTML = '<tr><td colspan="3" class="muted">无路由</td></tr>';
      return;
    }
    var html = '';
    routes.forEach(function (r) {
      html += '<tr><td class="mono">' + esc(r.destination) + '</td><td class="mono">' + esc(r.next_hop) + '</td><td>' + esc(r.metric) + '</td></tr>';
    });
    $('routes-body').innerHTML = html;
  }

  function renderConnections(data) {
    var tinc = data.tinc || {};
    var conns = tinc.connections || [];
    var encrypted = 0;
    var html = '';
    conns.forEach(function (c) {
      if (c.handshake === 'encrypted') encrypted++;
      var badges = '';
      if (c.is_gateway) badges += '<span class="tag tag-gw">网关</span>';
      var nameCell = '<div class="node-cell"><span class="node-name">' + esc(c.name) + '</span>' + badges + '</div>';
      var hs = '';
      if (c.handshake === 'encrypted') {
        hs = '<span class="tag tag-online">已握手 · 加密</span>' +
          '<div class="sub-detail">cipher ' + esc(c.cipher) + ' · digest ' + esc(c.digest) + ' · MAC ' + esc(c.maclength) + ' B</div>';
      } else if (c.handshake === 'linked') {
        hs = '<span class="tag tag-warn">已连接 · 握手中</span>' +
          '<div class="sub-detail">cipher ' + esc(c.cipher || '0') + ' · digest ' + esc(c.digest || '0') + '</div>';
      } else {
        hs = '<span class="tag tag-offline">离线</span>';
      }
      var rttPmtu = '—';
      if (c.online) {
        var rr = (c.rtt != null) ? Number(c.rtt).toFixed(1) + ' ms' : '—';
        var pp = (c.pmtu != null) ? ('PMTU ' + c.pmtu) : 'PMTU —';
        rttPmtu = rr + ' · ' + pp;
      }
      html += '<tr><td>' + nameCell + '</td>' +
        '<td class="mono">' + esc(c.address) + '</td>' +
        '<td class="mono">' + esc(c.port) + '</td>' +
        '<td class="mono">' + esc(c.options) + '</td>' +
        '<td class="mono">' + esc(c.socket) + '</td>' +
        '<td class="mono">' + esc(c.status) + '</td>' +
        '<td>' + hs + '</td>' +
        '<td class="mono">' + esc(rttPmtu) + '</td></tr>';
    });
    if (!conns.length) {
      $('conns-body').innerHTML = '<tr><td colspan="8" class="muted">暂无连接详情</td></tr>';
      setPill('conn-pill', '0 条', 'warn');
    } else {
      $('conns-body').innerHTML = html;
      setPill('conn-pill', conns.length + ' 条 · ' + encrypted + ' 已握手', encrypted > 0 ? 'ok' : 'warn');
    }
  }

  /* ---------- 日志：关键字过滤 / 仅看异常 ---------- */

  function renderTincLog(data) {
    var lg = (data.tinc && data.tinc.log) || { path: '', exists: false, lines: [], error: '' };
    var lines = lg.lines || [];
    setText('logfile-path', lg.path ? ('日志文件：' + lg.path) : '日志文件：—');
    var el = $('tinc-log');
    var note = $('log-filter-note');
    var all = lines.slice().reverse();
    if (!all.length) {
      var msg = lg.error ? lg.error : '暂无日志输出';
      el.innerHTML = '<div class="muted">' + esc(msg) + '</div>';
      setPill('logfile-pill', lg.exists ? '0 行' : '不可用', 'warn');
      note.textContent = '';
      return;
    }
    var q = state.logQuery.trim().toLowerCase();
    var filtering = !!q || state.logErrorsOnly;
    var filtered = all.filter(function (ln) {
      if (state.logErrorsOnly && !ERROR_RE.test(ln)) return false;
      if (q && ln.toLowerCase().indexOf(q) === -1) return false;
      return true;
    });
    note.textContent = filtering ? ('匹配 ' + filtered.length + ' / ' + all.length + ' 行') : '';
    if (!filtered.length) {
      el.innerHTML = '<div class="muted">没有匹配当前过滤条件的日志行</div>';
      setPill('logfile-pill', '显示 0 / ' + all.length + ' 行', 'warn');
      return;
    }
    var html = '';
    filtered.forEach(function (ln) {
      var cls = 'log-line' + (ERROR_RE.test(ln) ? ' warn' : '');
      html += '<div class="' + cls + '">' + esc(ln) + '</div>';
    });
    el.innerHTML = html;
    el.scrollTop = 0;
    setPill('logfile-pill', filtering ? ('显示 ' + filtered.length + ' / ' + all.length + ' 行') : ('最近 ' + all.length + ' 行 · 最新在上'), 'ok');
  }

  /* ---------- 日志卡片折叠 ---------- */

  function setLogOpen(open) {
    state.logOpen = !!open;
    var body = $('log-body');
    var btn = $('log-toggle');
    var card = $('log-card');
    if (body) body.classList.toggle('hidden', !state.logOpen);
    if (card) card.classList.toggle('collapsed', !state.logOpen);
    if (btn) {
      btn.textContent = state.logOpen ? '▾ 收起日志' : '▸ 展开日志';
      btn.setAttribute('aria-expanded', state.logOpen ? 'true' : 'false');
      btn.title = state.logOpen ? '折叠最近日志与事件' : '展开最近日志与事件';
    }
  }

  function toggleLogOpen() {
    var next = !state.logOpen;
    storageSet(LOG_OPEN_KEY, next ? '1' : '0');
    setLogOpen(next);
  }

  /* ---------- 节点入网卡片折叠 ---------- */

  function setOnboardOpen(open) {
    state.onboardOpen = !!open;
    var body = $('onboard-body');
    var btn = $('onboard-toggle');
    var card = $('onboard-card');
    if (body) body.classList.toggle('hidden', !state.onboardOpen);
    if (card) card.classList.toggle('collapsed', !state.onboardOpen);
    if (btn) {
      btn.textContent = state.onboardOpen ? '▾ 收起节点入网' : '▸ 展开节点入网';
      btn.setAttribute('aria-expanded', state.onboardOpen ? 'true' : 'false');
      btn.title = state.onboardOpen ? '折叠节点入网' : '展开节点入网';
    }
  }

  function toggleOnboardOpen() {
    var next = !state.onboardOpen;
    storageSet(ONBOARD_OPEN_KEY, next ? '1' : '0');
    setOnboardOpen(next);
  }

  function renderAdmin(data) {
    var note = $('admin-note');
    if (data.admin) note.classList.add('hidden');
    else note.classList.remove('hidden');
  }

  function renderButtons() {
    var data = state.data;
    if (!data) return;
    var svc = data.service || {};
    var running = !!svc.exists && String(svc.state || '').toLowerCase() === 'running';
    var can = !!data.admin && !state.busy && !!svc.exists;
    $('btn-start').disabled = !can || running;
    $('btn-stop').disabled = !can || !running;
    $('btn-restart').disabled = !can || !running;
    $('refresh-btn').disabled = state.busy;
    $('btn-start').title = !data.admin ? '后端需要管理员权限' : (!svc.exists ? '服务未注册' : (running ? 'VPN 已在运行' : '启动 VPN'));
    $('btn-stop').title = !data.admin ? '后端需要管理员权限' : (!running ? 'VPN 未运行' : '停止 VPN');
    $('btn-restart').title = !data.admin ? '后端需要管理员权限' : (!running ? 'VPN 未运行' : '重启 VPN');
  }

  function renderPause() {
    var btn = $('pause-btn');
    if (!btn) return;
    btn.textContent = state.paused ? '继续刷新' : '暂停刷新';
    btn.classList.toggle('active', state.paused);
    btn.title = state.paused
      ? '恢复更新在线设备、tinc 连接与流量趋势'
      : '暂停更新在线设备、tinc 连接与流量趋势（本机运行状态仍继续刷新）';
    var tag = $('paused-tag');
    if (tag) {
      tag.classList.toggle('hidden', !state.paused);
      tag.title = '在线设备、tinc 连接与流量趋势已暂停自动更新；本机运行状态与节点心跳仍在更新';
    }
    var rb = $('refresh-btn');
    if (rb) rb.title = state.paused
      ? '手动刷新一次全部数据（含在线设备与流量）；之后仍保持暂停在线/流量自动更新'
      : '立即刷新状态';
  }

  function togglePause() {
    state.paused = !state.paused;
    clearTimeout(state.timer);
    renderPause();
    if (state.paused) {
      showToast('已暂停在线设备与流量更新，本机状态继续刷新', 'info', 2600);
      fetchStatus(true);
    } else {
      showToast('已恢复全部自动刷新', 'info', 2200);
      fetchStatus(false);
    }
  }

  function exportStatus() {
    window.location.href = '/api/export?net=' + encodeURIComponent(state.net);
    showToast('正在导出 ' + state.net + ' 状态 JSON…', 'info', 2600);
  }

  function fmtClock(value) {
    var s = String(value || '');
    return s.length >= 19 ? s.substring(11, 19) : (s || '—');
  }

  function fmtInterval(seconds) {
    var n = Number(seconds);
    if (!isFinite(n) || n <= 0) return '—';
    if (n % 60 === 0) return Math.round(n / 60) + ' 分钟';
    return Math.round(n) + ' 秒';
  }

  function heartbeatPillClass(hb) {
    var st = String(hb.status || '');
    if (hb.ok || st === 'healthy') return 'ok';
    if (st === 'pending' || st === 'manual_stopped') return 'idle';
    if (st === 'stopped') return 'warn';
    return 'bad';
  }

  function renderHeartbeat(data) {
    var hb = (data && data.heartbeat) || {};
    var pill = $('heartbeat-pill');
    if (!pill) return;
    setPill('heartbeat-pill', hb.label || '等待检查', heartbeatPillClass(hb));

    var last = hb.checked_at || '';
    setText('hb-last', last ? fmtClock(last) : '—');
    $('hb-last').title = last;

    var next = hb.next_check_at || '';
    setText('hb-next', next ? fmtClock(next) : '—');
    $('hb-next').title = next;

    var intv = fmtInterval(hb.interval_seconds);
    setText('hb-interval', intv === '—' ? '5 分钟' : intv);

    var conn = hb.detail || hb.label || '—';
    setText('hb-conn', conn);
    $('hb-conn').title = conn;

    var autoText = '—';
    if (hb.network_enabled === false) autoText = '仅检测（该网络未启用自动处理）';
    else if (hb.auto_recover) autoText = '已启用（确认断线后自动重启/启动）';
    else if (hb.auto_recover === false) autoText = '已关闭（仅检测）';
    setText('hb-auto', autoText);

    var la = hb.last_action;
    if (la && la.message) {
      var laTime = la.time ? fmtClock(la.time) + ' ' : '';
      setText('hb-last-action', laTime + la.message);
      $('hb-last-action').title = (la.time || '') + ' ' + la.message;
    } else {
      setText('hb-last-action', '暂无');
      $('hb-last-action').title = '';
    }

    var note = '后台每 ' + (intv === '—' ? '5 分钟' : intv) +
      '检查一次本机与主机连接，独立于页面暂停刷新；仅在确认断线后执行有冷却与次数限制的自动处理。';
    if (last) note += ' 上次检查：' + last + '。';
    $('hb-detail').textContent = note;
    $('hb-detail').classList.toggle('warn',
      !hb.ok && !!hb.status && hb.status !== 'pending' && hb.status !== 'manual_stopped');
  }

  function render(data) {
    renderNetworks(data);
    var t = data.time || '';
    setText('updated-at', t.length >= 19 ? t.substring(11, 19) : '--:--:--');
    renderHealth(data);
    renderService(data);
    renderNetwork(data);
    renderChecks(data);
    renderHeartbeat(data);
    renderDevices(data);
    renderTraffic(data);
    renderRoutes(data);
    renderConnections(data);
    renderTincLog(data);
    renderAdmin(data);
    renderButtons();
  }

  function renderLocal(data) {
    renderNetworks(data);
    var t = data.time || '';
    setText('updated-at', t.length >= 19 ? t.substring(11, 19) : '--:--:--');
    renderHealth(data);
    renderService(data);
    renderNetwork(data);
    renderChecks(data);
    renderHeartbeat(data);
    renderRoutes(data);
    renderTincLog(data);
    renderAdmin(data);
    renderButtons();
  }

  function mergeLocalStatus(prev, local) {
    var merged = {};
    Object.keys(local || {}).forEach(function (k) { merged[k] = local[k]; });
    if (prev) {
      merged.traffic = prev.traffic;
      var pt = prev.tinc || {};
      var lt = local.tinc || {};
      var tinc = {};
      Object.keys(pt).forEach(function (k) { tinc[k] = pt[k]; });
      Object.keys(lt).forEach(function (k) { tinc[k] = lt[k]; });
      merged.tinc = tinc;
    }
    return merged;
  }

  function urlForPort(port) {
    var host = window.location.hostname || '127.0.0.1';
    return window.location.protocol + '//' + host + ':' + port + '/';
  }

  function showSettingsBox(kind, text, showRestart) {
    var box = $('settings-result');
    box.className = 'result-box ' + (kind || 'warn');
    $('settings-result-text').textContent = text;
    var actions = $('settings-restart-actions');
    if (showRestart) actions.classList.remove('hidden');
    else actions.classList.add('hidden');
  }

  function hideSettingsBox() {
    $('settings-result').classList.add('hidden');
  }

  function renderSettings(data) {
    settingsState.currentPort = data.current_port || 0;
    settingsState.configuredPort = data.configured_port || data.current_port || 0;
    if (data.version) $('settings-version').textContent = 'v' + data.version;
    $('settings-port').value = settingsState.configuredPort;
    $('settings-current').textContent = '当前运行端口：' + settingsState.currentPort;
    $('settings-note').textContent = '修改端口后需要重启控制台才能生效；当前访问地址：' + urlForPort(settingsState.currentPort);
    if (data.restart_required) {
      showSettingsBox('warn', '端口已保存为 ' + settingsState.configuredPort + '，需要重启控制台才能生效。新地址：' + urlForPort(settingsState.configuredPort), true);
    } else {
      hideSettingsBox();
    }
  }

  function loadSettings() {
    fetch('/api/settings', { cache: 'no-store' })
      .then(function (res) { return res.ok ? res.json() : null; })
      .then(function (data) { if (data && data.ok) renderSettings(data); })
      .catch(function () {});
  }

  function saveSettings() {
    if (settingsState.busy) return;
    var raw = String($('settings-port').value || '').trim();
    if (!/^[0-9]+$/.test(raw)) {
      showSettingsBox('error', '端口必须是 1–65535 的整数', false);
      return;
    }
    var port = parseInt(raw, 10);
    if (port < 1 || port > 65535) {
      showSettingsBox('error', '端口必须在 1–65535 之间', false);
      return;
    }
    settingsState.busy = true;
    $('settings-save').disabled = true;
    fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Tinc-Token': TOKEN },
      body: JSON.stringify({ port: port })
    })
      .then(function (res) {
        return res.json().catch(function () { return null; }).then(function (body) {
          if (!res.ok || !body || !body.ok) throw new Error((body && body.message) || ('HTTP ' + res.status));
          return body;
        });
      })
      .then(function (body) {
        settingsState.busy = false;
        $('settings-save').disabled = false;
        settingsState.currentPort = body.current_port || settingsState.currentPort;
        settingsState.configuredPort = body.configured_port || port;
        if (body.version) $('settings-version').textContent = 'v' + body.version;
        $('settings-port').value = settingsState.configuredPort;
        $('settings-current').textContent = '当前运行端口：' + settingsState.currentPort;
        if (body.restart_required) {
          $('settings-note').textContent = '已保存端口 ' + settingsState.configuredPort + '，重启控制台后生效。当前访问地址：' + urlForPort(settingsState.currentPort);
          showSettingsBox('warn', '端口已保存为 ' + settingsState.configuredPort + '，需要重启控制台才能生效。新地址：' + urlForPort(settingsState.configuredPort), true);
          showToast('端口已保存，需要重启后生效', 'info', 4000);
        } else {
          $('settings-note').textContent = '修改端口后需要重启控制台才能生效；当前访问地址：' + urlForPort(settingsState.currentPort);
          showSettingsBox('ok', body.message || ('当前已使用端口 ' + settingsState.configuredPort), false);
          showToast(body.message || '端口已保存', 'ok', 3500);
        }
        loadLogs();
      })
      .catch(function (err) {
        settingsState.busy = false;
        $('settings-save').disabled = false;
        showSettingsBox('error', '保存失败：' + err.message, false);
        showToast('保存端口失败：' + err.message, 'error', 6000);
      });
  }

  function restartSettings() {
    if (settingsState.busy) return;
    settingsState.busy = true;
    $('settings-save').disabled = true;
    $('settings-restart').disabled = true;
    $('settings-later').disabled = true;
    clearTimeout(state.timer);
    showSettingsBox('warn', '正在重启控制台，请稍候…', true);
    showToast('正在重启控制台…', 'info', 0);
    fetch('/api/settings/restart', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Tinc-Token': TOKEN },
      body: '{}'
    })
      .then(function (res) {
        return res.json().catch(function () { return null; }).then(function (body) {
          if (!res.ok || !body || !body.ok) throw new Error((body && body.message) || ('HTTP ' + res.status));
          return body;
        });
      })
      .then(function (body) {
        var target = body.url || urlForPort(body.current_port || settingsState.configuredPort);
        showSettingsBox('ok', '重启成功，正在跳转到新地址：' + target, false);
        showToast('重启成功，正在打开新地址…', 'ok', 3000);
        setTimeout(function () { window.location.href = target; }, 700);
      })
      .catch(function (err) {
        settingsState.busy = false;
        $('settings-save').disabled = false;
        $('settings-restart').disabled = false;
        $('settings-later').disabled = false;
        showSettingsBox('error', '重启失败：' + err.message + '（当前服务仍在运行）', true);
        showToast('重启失败：' + err.message, 'error', 6000);
        if (!state.paused) scheduleNext();
      });
  }

  function laterSettings() {
    hideSettingsBox();
    $('settings-note').textContent = '端口已保存为 ' + settingsState.configuredPort + '，重启控制台后生效。当前访问地址：' + urlForPort(settingsState.currentPort);
    showToast('已保存，稍后重启后生效', 'info', 3500);
  }

  function loadLogs() {
    fetch('/api/logs', { cache: 'no-store' })
      .then(function (res) { return res.ok ? res.json() : null; })
      .then(function (data) {
        if (!data) return;
        var logs = data.logs || [];
        if (!logs.length) {
          $('logs-list').innerHTML = '<li class="muted">暂无操作记录</li>';
          return;
        }
        var labels = { start: '启动', stop: '停止', restart: '重启', invite: '生成凭证', join: '加入 VPN', heartbeat: '节点心跳', settings: '控制台设置' };
        var html = '';
        logs.forEach(function (l) {
          html += '<li class="log-item ' + (l.ok ? 'ok' : 'bad') + '">' +
            '<span class="log-time">' + esc(l.time) + '</span>' +
            '<span class="log-action">' + esc((labels[l.action] || l.action || '') + ' ' + (l.net || '')) + '</span>' +
            '<span class="log-msg">' + esc(l.message || '') + '</span></li>';
        });
        $('logs-list').innerHTML = html;
      })
      .catch(function () {});
  }

  function scheduleNext() {
    clearTimeout(state.timer);
    state.timer = setTimeout(function () {
      if (document.hidden) { scheduleNext(); return; }
      fetchStatus(state.paused);
    }, REFRESH_MS);
  }

  function fetchStatus(localOnly) {
    var local = !!localOnly;
    var seq = ++state.reqSeq;
    var net = state.net;
    var url = '/api/status?net=' + encodeURIComponent(net) + (local ? '&local=1' : '');
    fetch(url, { cache: 'no-store' })
      .then(function (res) {
        if (!res.ok) {
          return res.json().catch(function () { return null; }).then(function (body) {
            throw new Error((body && body.error) || ('HTTP ' + res.status));
          });
        }
        return res.json();
      })
      .then(function (data) {
        if (seq !== state.reqSeq || net !== state.net) return;
        state.data = local ? mergeLocalStatus(state.data, data) : data;
        hideBanner();
        if (local) renderLocal(state.data); else render(state.data);
        state.pollCount++;
        if (state.pollCount === 1 || state.pollCount % 4 === 0) loadLogs();
      })
      .catch(function (err) {
        if (seq !== state.reqSeq) return;
        if (/unknown network/i.test(err.message)) {
          return fetch('/api/onboard/info', { cache: 'no-store' })
            .then(function (res) { return res.ok ? res.json() : null; })
            .then(function (info) {
              if (seq !== state.reqSeq) return;
              var fallback = (info && info.net) ? info.net : DEFAULT_NET;
              if (fallback && fallback !== state.net) {
                state.net = fallback;
                storageSet(NET_KEY, state.net);
                state.reqSeq++;
                fetchStatus(local);
                return;
              }
              showBanner('无法获取状态：' + err.message + '（后端是否在运行？）');
            })
            .catch(function () {
              if (seq !== state.reqSeq) return;
              showBanner('无法获取状态：' + err.message + '（后端是否在运行？）');
            });
        }
        showBanner('无法获取状态：' + err.message + '（后端是否在运行？）');
      })
      .then(function () {
        if (seq === state.reqSeq) scheduleNext();
      });
  }

  function control(action) {
    if (state.busy) return;
    var net = state.net;
    var labels = { start: '启动', stop: '停止', restart: '重启' };
    if (action === 'stop' && !window.confirm('停止 ' + net + ' 将断开 VPN 连接，确认停止？')) return;
    if (action === 'restart' && !window.confirm('重启 ' + net + ' 会短暂断开并重新连接，确认继续？')) return;
    state.busy = true;
    renderButtons();
    showToast((labels[action] || action) + '中…', 'info', 0);
    fetch('/api/control', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Tinc-Token': TOKEN },
      body: JSON.stringify({ net: net, action: action })
    })
      .then(function (res) {
        return res.json().catch(function () { return null; }).then(function (body) {
          if (!res.ok || !body || !body.ok) {
            throw new Error((body && body.message) || ('HTTP ' + res.status));
          }
          return body;
        });
      })
      .then(function (body) {
        showToast(body.message || ((labels[action] || action) + '成功'), 'ok', 3500);
      })
      .catch(function (err) {
        showToast((labels[action] || action) + '失败：' + err.message, 'error', 6000);
      })
      .then(function () {
        state.busy = false;
        renderButtons();
        return new Promise(function (resolve) { setTimeout(resolve, 700); });
      })
      .then(function () {
        fetchStatus();
        loadLogs();
      });
  }

  var resizeTimer = null;
  function onResize() {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () {
      if (state.data) renderTraffic(state.data);
    }, 120);
  }

  function init() {
    initTheme();
    renderPause();
    setLogOpen(storageGet(LOG_OPEN_KEY) === '1');
    setOnboardOpen(storageGet(ONBOARD_OPEN_KEY) === '1');

    $('log-toggle').addEventListener('click', toggleLogOpen);
    $('onboard-toggle').addEventListener('click', toggleOnboardOpen);
    $('theme-btn').addEventListener('click', toggleTheme);
    $('pause-btn').addEventListener('click', togglePause);
    $('export-btn').addEventListener('click', exportStatus);
    $('refresh-btn').addEventListener('click', function () { fetchStatus(false); loadLogs(); });
    $('settings-save').addEventListener('click', saveSettings);
    $('settings-restart').addEventListener('click', restartSettings);
    $('settings-later').addEventListener('click', laterSettings);
    $('settings-port').addEventListener('keydown', function (e) {
      if (e.key === 'Enter') { e.preventDefault(); saveSettings(); }
    });

    $('device-search').addEventListener('input', function () {
      state.deviceQuery = this.value;
      if (state.data) renderDevices(state.data);
    });
    $('device-status').addEventListener('change', function () {
      state.deviceStatus = this.value;
      if (state.data) renderDevices(state.data);
    });
    $('log-filter').addEventListener('input', function () {
      state.logQuery = this.value;
      if (state.data) renderTincLog(state.data);
    });
    $('log-errors-only').addEventListener('change', function () {
      state.logErrorsOnly = !!this.checked;
      if (state.data) renderTincLog(state.data);
    });

    var sortBtns = document.querySelectorAll('.sort-btn');
    for (var i = 0; i < sortBtns.length; i++) {
      sortBtns[i].addEventListener('click', function () {
        var key = this.getAttribute('data-sort');
        if (state.sortKey === key) state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
        else { state.sortKey = key; state.sortDir = 'asc'; }
        if (state.data) renderDevices(state.data);
      });
    }

    $('net-select').addEventListener('change', function () {
      state.net = $('net-select').value;
      storageSet(NET_KEY, state.net);
      state.data = null;
      $('devices-body').innerHTML = '<tr><td colspan="7" class="muted">加载中…</td></tr>';
      fetchStatus();
    });
    $('btn-start').addEventListener('click', function () { control('start'); });
    $('btn-stop').addEventListener('click', function () { control('stop'); });
    $('btn-restart').addEventListener('click', function () { control('restart'); });
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) fetchStatus(state.paused);
    });
    window.addEventListener('resize', onResize);

    if (window.matchMedia) {
      var mq = window.matchMedia('(prefers-color-scheme: dark)');
      var onSchemeChange = function (e) {
        if (!storageGet(THEME_KEY)) applyTheme(e.matches ? 'dark' : 'light');
      };
      if (mq.addEventListener) mq.addEventListener('change', onSchemeChange);
      else if (mq.addListener) mq.addListener(onSchemeChange);
    }

    fetchStatus(false);
    loadLogs();
    loadSettings();
  }

  window.TincApp = {
    refreshLogs: function () { loadLogs(); },
    refreshStatus: function () { fetchStatus(); },
    refreshAll: function () { fetchStatus(); loadLogs(); }
  };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
