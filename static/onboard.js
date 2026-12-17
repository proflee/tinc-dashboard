(function () {
  'use strict';

  function $(id) { return document.getElementById(id); }

  function meta(name) {
    var el = document.querySelector('meta[name="' + name + '"]');
    return el ? el.content : '';
  }

  function trimVal(id) {
    var el = $(id);
    return el ? String(el.value || '').trim() : '';
  }

  function setHidden(id, hidden) {
    var el = $(id);
    if (el) el.classList.toggle('hidden', !!hidden);
  }

  function showMsg(id, text) {
    var el = $(id);
    if (!el) return;
    el.textContent = text || '';
    el.classList.toggle('hidden', !text);
  }

  function setPill(id, text, cls) {
    var el = $(id);
    if (!el) return;
    el.textContent = text;
    el.className = 'pill ' + (cls || 'idle');
  }

  function refreshLogs() {
    if (window.TincApp && window.TincApp.refreshLogs) window.TincApp.refreshLogs();
  }

  function refreshAll() {
    if (window.TincApp && window.TincApp.refreshAll) window.TincApp.refreshAll();
  }

  var TOKEN = meta('tinc-token');
  var state = {
    info: null,
    defaultsApplied: false,
    infoBusy: false,
    inviteBusy: false,
    joinBusy: false,
    joined: false,
    pendingTrust: null,
    lastUrl: ''
  };

  function postJson(path, payload) {
    return fetch(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Tinc-Token': TOKEN },
      body: JSON.stringify(payload)
    }).then(function (res) {
      return res.json().catch(function () { return null; }).then(function (body) {
        if (!res.ok || !body) {
          throw new Error((body && body.message) || ('HTTP ' + res.status));
        }
        return body;
      });
    });
  }

  /* ---------- 生成入网凭证 ---------- */

  function inviteAuth() {
    var checked = document.querySelector('input[name="invite-auth"]:checked');
    return checked ? checked.value : 'password';
  }

  function updateAuthRows(clearOther) {
    var auth = inviteAuth();
    setHidden('invite-password-row', auth !== 'password');
    setHidden('invite-key-row', auth !== 'key');
    if (clearOther) {
      if (auth === 'password') $('invite-passphrase').value = '';
      else $('invite-password').value = '';
    }
  }

  function buildInvitePayload(trustFp) {
    var auth = inviteAuth();
    var expireRaw = trimVal('invite-expire');
    var payload = {
      host: trimVal('invite-host'),
      port: parseInt(trimVal('invite-port'), 10),
      user: trimVal('invite-user'),
      auth: auth,
      net: trimVal('invite-net'),
      node: trimVal('invite-node'),
      ip: trimVal('invite-ip'),
      expire_hours: expireRaw === '' ? '' : Number(expireRaw)
    };
    if (auth === 'password') {
      payload.password = $('invite-password').value;
    } else {
      payload.key_path = trimVal('invite-key-path');
      payload.passphrase = $('invite-passphrase').value;
    }
    if (trustFp) payload.trust_fingerprint = trustFp;
    return payload;
  }

  function isIPv4(s) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s || '');
    if (!m) return false;
    for (var i = 1; i <= 4; i++) {
      if (m[i].length > 1 && m[i].charAt(0) === '0') return false;
      if (Number(m[i]) > 255) return false;
    }
    return true;
  }

  function validateInvite(p) {
    if (!p.host) return '请填写 hub 地址';
    if (!isFinite(p.port) || p.port < 1 || p.port > 65535) return 'SSH 端口不合法';
    if (!p.user) return '请填写 SSH 用户名';
    if (p.auth === 'password' && !p.password) return '请填写 SSH 密码';
    if (p.net && !/^[A-Za-z0-9_]{1,32}$/.test(p.net)) return '网络名不合法';
    if (p.node && !/^[A-Za-z0-9_]{1,32}$/.test(p.node)) {
      return '节点名只能包含字母、数字、下划线（最长 32 位，tinc 不支持连字符）';
    }
    if (p.ip && !isIPv4(p.ip)) {
      return '节点 IP 格式不正确，请填写 IPv4 地址（如 10.0.0.50）';
    }
    if (p.expire_hours === '' || !isFinite(p.expire_hours) || p.expire_hours <= 0) {
      return '请填写有效期（小时）';
    }
    if (p.expire_hours < 0.1 || p.expire_hours > 24) return '有效期需在 0.1 到 24 小时之间';
    return '';
  }

  function clearInviteDisplay() {
    state.lastUrl = '';
    $('invite-url').value = '';
    $('invite-result-meta').textContent = '';
    $('invite-copy-note').textContent = '';
    setHidden('invite-result', true);
  }

  function submitInvite(trustFp) {
    if (state.inviteBusy) return;
    var payload = buildInvitePayload(trustFp);
    var err = validateInvite(payload);
    if (err) {
      showMsg('invite-error', err);
      return;
    }
    showMsg('invite-error', '');
    setHidden('invite-result', true);
    setHidden('invite-hostkey', true);
    state.pendingTrust = null;
    state.inviteBusy = true;
    var btn = $('invite-submit');
    btn.disabled = true;
    btn.textContent = '正在连接 hub…';
    setPill('invite-pill', trustFp ? '确认指纹中…' : '连接中…', 'warn');

    postJson('/api/onboard/invite', payload)
      .then(function (body) {
        if (body.ok) {
          state.pendingTrust = null;
          state.lastUrl = body.url || '';
          $('invite-url').value = state.lastUrl;
          var metaText = '节点 ' + (body.node || '—') + ' · VPN 地址 ' + (body.ip || '—') +
            ' · 有效期 ' + (body.expire_hours != null ? body.expire_hours : '—') + ' 小时 · ' +
            (body.expire_mode === 'unchanged' ? 'hub InvitationExpire 已是该值' : 'hub InvitationExpire 已更新并 reload');
          $('invite-result-meta').textContent = metaText;
          $('invite-password').value = '';
          $('invite-passphrase').value = '';
          $('invite-copy-note').textContent = '';
          setHidden('invite-result', false);
          setPill('invite-pill', '已生成', 'ok');
        } else if (body.code === 'unknown_host_key') {
          state.pendingTrust = {
            fingerprint: body.fingerprint || '',
            host: body.host || payload.host,
            port: body.port || payload.port
          };
          $('hostkey-target').textContent = (body.host || payload.host) + ':' + (body.port || payload.port);
          $('hostkey-type').textContent = body.key_type || '未知';
          $('hostkey-fp').textContent = body.fingerprint || '—';
          $('hostkey-md5').textContent = body.fingerprint_md5 || '—';
          setHidden('invite-hostkey', false);
          setPill('invite-pill', '待确认指纹', 'warn');
        } else {
          showMsg('invite-error', body.message || '生成入网凭证失败');
          setPill('invite-pill', '失败', 'bad');
        }
      })
      .catch(function (err) {
        showMsg('invite-error', '生成入网凭证失败：' + (err && err.message ? err.message : '网络错误'));
        setPill('invite-pill', '失败', 'bad');
      })
      .then(function () {
        state.inviteBusy = false;
        btn.disabled = false;
        btn.textContent = '生成入网凭证';
        if (!state.pendingTrust) {
          $('invite-password').value = '';
          $('invite-passphrase').value = '';
        }
        refreshLogs();
      });
  }

  function resetInviteSecrets() {
    $('invite-password').value = '';
    $('invite-passphrase').value = '';
    state.pendingTrust = null;
    setHidden('invite-hostkey', true);
    showMsg('invite-error', '');
    clearInviteDisplay();
    setPill('invite-pill', '未生成', 'idle');
  }

  function copyInviteUrl() {
    var text = state.lastUrl || $('invite-url').value;
    if (!text) return;
    function ok() {
      $('invite-copy-note').textContent = '已复制到剪贴板，请尽快使用并清理剪贴板';
    }
    function fail() {
      $('invite-copy-note').textContent = '复制失败，请手动选中 URL 复制';
    }
    function fallback() {
      var ta = $('invite-url');
      ta.focus();
      ta.select();
      var done = false;
      try { done = document.execCommand('copy'); } catch (e) { done = false; }
      if (done) ok(); else fail();
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(ok).catch(fallback);
    } else {
      fallback();
    }
  }

  /* ---------- 本机状态与加入 ---------- */

  function fillSelect(id, nets, preferred) {
    var sel = $(id);
    if (!sel) return;
    var current = sel.value;
    sel.innerHTML = '';
    nets.forEach(function (n) {
      var opt = document.createElement('option');
      opt.value = n.id;
      var label = n.label || n.id;
      opt.textContent = label;
      opt.title = n.expected_subnet ? (label + ' · ' + n.expected_subnet) : label;
      sel.appendChild(opt);
    });
    var want = preferred || current;
    var found = nets.some(function (n) { return n.id === want; });
    if (found) sel.value = want;
    else if (nets.length) sel.value = nets[0].id;
  }

  function formatExpireHours(v) {
    var n = Number(v);
    if (!isFinite(n) || n <= 0) return '3';
    return String(Math.round(n * 100) / 100);
  }

  function renderLocalStatus(info) {
    var local = info.local || {};
    var adminEl = $('join-st-admin');
    adminEl.textContent = info.admin ? '是（可加入与启停服务）' : '否（仅可查看状态）';
    adminEl.className = info.admin ? 'ok-text' : 'bad-text';

    var tincEl = $('join-st-tinc');
    if (local.tinc_found) {
      var tincSafe = local.tinc_dir_safe !== false;
      tincEl.textContent = (local.tinc_version ? local.tinc_version + ' · ' : '') + (local.tinc_dir || '') +
        (tincSafe ? '' : '（目录权限不安全）');
      tincEl.className = tincSafe ? '' : 'bad-text';
    } else {
      tincEl.textContent = '未找到 tinc.exe / tincd.exe';
      tincEl.className = 'bad-text';
    }

    var tapEl = $('join-st-tap');
    if (local.tap_found) {
      var names = (local.taps || []).map(function (t) { return t.name; }).join(', ');
      tapEl.textContent = (local.taps || []).length + ' 个（' + names + '）';
      tapEl.className = '';
    } else {
      tapEl.textContent = '未找到 TAP-Windows 网卡' + (local.tap_error ? '：' + local.tap_error : '');
      tapEl.className = 'bad-text';
    }

    var cfgEl = $('join-st-config');
    var net = info.net || '';
    if (local.network_exists) {
      cfgEl.textContent = '已存在 ' + net + ' 配置（不会覆盖）';
      cfgEl.className = 'warn-text';
    } else {
      cfgEl.textContent = '未发现 ' + net + ' 配置（可加入）';
      cfgEl.className = 'ok-text';
    }
  }

  function updateJoinAvailability() {
    var info = state.info;
    var btn = $('join-submit');
    var note = $('join-disabled-note');
    if (!info) {
      btn.disabled = true;
      return;
    }
    var local = info.local || {};
    var localJoined = !!(state.joined || local.network_exists);
    var reason = '';
    var pillText = '可加入';
    var pillCls = 'ok';

    if (localJoined) {
      pillText = '本机已加入';
      pillCls = 'ok';
      if (!local.network_exists) {
        reason = '已成功加入，正在刷新状态…';
      } else {
        reason = '本机已存在 ' + (info.net || '') + ' 的配置，为避免覆盖密钥已禁用加入；如需重新加入，请先备份并手动移除该配置目录。';
      }
    } else if (!info.admin) {
      reason = '当前后端未以管理员权限运行，无法加入 VPN。请关闭本程序后双击 TincDashboard.exe，并在 UAC 提示中选择“是”。';
      pillText = '需要管理员';
      pillCls = 'warn';
    } else if (!local.tinc_found) {
      reason = '未找到 tinc.exe / tincd.exe：请先在本机安装 tinc，或在“tinc 目录”中填写安装路径后重试。';
      pillText = '未找到 tinc';
      pillCls = 'warn';
    } else if (local.tinc_dir_safe === false) {
      reason = 'tinc 目录对普通用户可写，存在被替换程序或读取私钥的风险，已禁用加入。请由管理员把 tinc 安装到管理员专用目录或收紧该目录 ACL（仅 SYSTEM 与 Administrators 可写）后重试。';
      pillText = '目录权限不安全';
      pillCls = 'bad';
    } else if (!local.tap_found) {
      reason = '未找到 TAP-Windows 网卡：请先安装 tinc 的 TAP 驱动并创建 TAP 网卡，再重试加入。';
      pillText = '未找到 TAP 网卡';
      pillCls = 'bad';
    }

    if (reason) {
      note.textContent = reason;
      setHidden('join-disabled-note', false);
    } else {
      note.textContent = '';
      setHidden('join-disabled-note', true);
    }
    btn.disabled = state.joinBusy || (!info.admin) || localJoined;
    btn.title = btn.disabled && reason ? reason : '';
    setPill('join-pill', state.joinBusy ? '加入中…' : pillText, state.joinBusy ? 'warn' : pillCls);
  }

  function loadInfo() {
    if (state.infoBusy) return;
    state.infoBusy = true;
    fetch('/api/onboard/info', { cache: 'no-store' })
      .then(function (res) {
        if (!res.ok) {
          return res.json().catch(function () { return null; }).then(function (body) {
            throw new Error((body && body.error) || ('HTTP ' + res.status));
          });
        }
        return res.json();
      })
      .then(function (info) {
        state.info = info;
        var nets = info.networks || [];
        var invitePref = null;
        var joinPref = null;
        if (!state.defaultsApplied) {
          invitePref = (info.hub && info.hub.net) || info.net;
          joinPref = info.net;
        }
        fillSelect('invite-net', nets, invitePref);
        fillSelect('join-net', nets, joinPref);
        if (!state.defaultsApplied) {
          var hub = info.hub || {};
          var defs = info.defaults || {};
          if (!$('invite-host').value) $('invite-host').value = hub.host || '';
          if (!$('invite-port').value) $('invite-port').value = hub.port || 22;
          if (!$('invite-user').value) $('invite-user').value = hub.user || 'root';
          $('invite-expire').value = formatExpireHours(defs.expire_hours);
          state.defaultsApplied = true;
        }
        renderLocalStatus(info);
        updateJoinAvailability();
      })
      .catch(function (err) {
        showMsg('join-error', '读取本机入网信息失败：' + (err && err.message ? err.message : '网络错误'));
        setPill('join-pill', '读取失败', 'bad');
      })
      .then(function () {
        state.infoBusy = false;
      });
  }

  function addResultRow(dl, label, value) {
    if (value === null || value === undefined || value === '') return;
    var row = document.createElement('div');
    var dt = document.createElement('dt');
    dt.textContent = label;
    var dd = document.createElement('dd');
    dd.textContent = String(value);
    row.appendChild(dt);
    row.appendChild(dd);
    dl.appendChild(row);
  }

  function renderJoinSuccess(body) {
    var box = $('join-result');
    box.innerHTML = '';
    var head = document.createElement('div');
    head.className = 'result-head';
    var strong = document.createElement('strong');
    strong.textContent = '已加入 VPN';
    head.appendChild(strong);
    box.appendChild(head);

    var msg = document.createElement('div');
    msg.className = 'result-msg';
    msg.textContent = body.message || '';
    box.appendChild(msg);

    var dl = document.createElement('dl');
    dl.className = 'kv compact';
    addResultRow(dl, '节点名', body.node);
    addResultRow(dl, 'VPN 地址', body.ip ? (body.ip + '/' + body.prefix) : '');
    addResultRow(dl, '虚拟网卡', body.adapter);
    addResultRow(dl, 'Windows 服务', body.service);
    addResultRow(dl, '网关', body.gateway);
    addResultRow(dl, 'tinc 目录', body.tinc_dir);
    addResultRow(dl, '日志文件', body.log_file);
    box.appendChild(dl);

    if (body.warning) {
      var warn = document.createElement('div');
      warn.className = 'onboard-note warn';
      warn.textContent = '提示：' + body.warning;
      box.appendChild(warn);
    }
    var note = document.createElement('div');
    note.className = 'onboard-note';
    note.textContent = '入网 URL 已从输入框清除，不会写入配置或日志。仪表盘正在切换到加入后的配置…';
    box.appendChild(note);
    setHidden('join-result', false);
  }

  function submitJoin(evt) {
    if (evt) evt.preventDefault();
    if (state.joinBusy) return;
    var payload = {
      url: $('join-url').value.trim(),
      net: trimVal('join-net'),
      tinc_dir: trimVal('join-tinc-dir')
    };
    if (!payload.url) {
      showMsg('join-error', '请粘贴入网 URL');
      return;
    }
    if (/\s/.test(payload.url)) {
      showMsg('join-error', '入网 URL 不能包含空白字符或换行，请检查是否粘贴完整');
      return;
    }
    showMsg('join-error', '');
    setHidden('join-result', true);
    state.joinBusy = true;
    var btn = $('join-submit');
    btn.disabled = true;
    btn.textContent = '正在加入并注册服务…';
    setPill('join-pill', '加入中…', 'warn');

    postJson('/api/onboard/join', payload)
      .then(function (body) {
        if (body.ok) {
          state.joined = true;
          $('join-url').value = '';
          renderJoinSuccess(body);
          setPill('join-pill', '已加入', 'ok');
          window.setTimeout(function () {
            loadInfo();
            refreshAll();
          }, 180);
        } else {
          showMsg('join-error', body.message || '加入 VPN 失败');
          setPill('join-pill', '加入失败', 'bad');
        }
      })
      .catch(function (err) {
        showMsg('join-error', '加入 VPN 失败：' + (err && err.message ? err.message : '网络错误'));
        setPill('join-pill', '加入失败', 'bad');
      })
      .then(function () {
        state.joinBusy = false;
        btn.textContent = '在这台电脑加入 VPN';
        var hadError = !$('join-error').classList.contains('hidden');
        updateJoinAvailability();
        if (hadError) setPill('join-pill', '加入失败', 'bad');
      });
  }

  function initOnboard() {
    if (!$('invite-form')) return;
    var radios = document.querySelectorAll('input[name="invite-auth"]');
    for (var i = 0; i < radios.length; i++) {
      radios[i].addEventListener('change', function () { updateAuthRows(true); });
    }
    updateAuthRows(false);

    $('invite-form').addEventListener('submit', function (evt) {
      evt.preventDefault();
      if (state.pendingTrust) {
        showMsg('invite-error', '请先确认或取消上方的 hub 主机密钥指纹');
        return;
      }
      submitInvite('');
    });
    $('invite-trust').addEventListener('click', function () {
      if (!state.pendingTrust) return;
      submitInvite(state.pendingTrust.fingerprint);
    });
    $('invite-untrust').addEventListener('click', function () {
      state.pendingTrust = null;
      $('invite-password').value = '';
      $('invite-passphrase').value = '';
      setHidden('invite-hostkey', true);
      setPill('invite-pill', '未生成', 'idle');
    });
    $('invite-copy').addEventListener('click', copyInviteUrl);
    $('invite-clear').addEventListener('click', clearInviteDisplay);
    $('invite-reset').addEventListener('click', resetInviteSecrets);

    $('join-form').addEventListener('submit', submitJoin);
    $('join-clear').addEventListener('click', function () {
      $('join-url').value = '';
      showMsg('join-error', '');
      if (state.info) updateJoinAvailability();
    });

    loadInfo();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initOnboard);
  else initOnboard();
})();
