# -*- coding: utf-8 -*-
"""Background node-to-hub heartbeat with bounded auto-recovery."""
import copy
import json
import os
import threading
import time

import collector
import control

DEFAULT_INTERVAL_SECONDS = 300
MIN_INTERVAL_SECONDS = 30
DEFAULT_RECOVER_COOLDOWN_SECONDS = 600
DEFAULT_MAX_RECOVER_ATTEMPTS = 3
ATTEMPT_WINDOW_SECONDS = 3600
CONFIRM_DELAY_SECONDS = 2.0
POST_ACTION_WAIT_SECONDS = 8.0
INITIAL_DELAY_SECONDS = 2.0


def _fmt_time(ts):
    try:
        return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(ts)))
    except Exception:
        return ''


def _cfg_bool(value, default=True):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    s = str(value).strip().lower()
    if s in ('1', 'true', 'yes', 'on'):
        return True
    if s in ('0', 'false', 'no', 'off'):
        return False
    return default


def _cfg_interval(config):
    try:
        value = int((config or {}).get('heartbeat_interval_seconds', DEFAULT_INTERVAL_SECONDS))
    except Exception:
        value = DEFAULT_INTERVAL_SECONDS
    if value < MIN_INTERVAL_SECONDS:
        value = DEFAULT_INTERVAL_SECONDS
    return value


def _cfg_auto_recover(config, net_cfg):
    raw = None
    if isinstance(net_cfg, dict) and 'heartbeat_auto_recover' in net_cfg:
        raw = net_cfg.get('heartbeat_auto_recover')
    elif isinstance(config, dict) and 'heartbeat_auto_recover' in config:
        raw = config.get('heartbeat_auto_recover')
    return _cfg_bool(raw, True)


def _cfg_network_enabled(config, net_id, net_cfg):
    if isinstance(net_cfg, dict) and 'heartbeat_enabled' in net_cfg:
        return _cfg_bool(net_cfg.get('heartbeat_enabled'), False)
    default_net = str((config or {}).get('default_net') or 'example_vpn')
    return net_id == default_net


def _evaluate_probe(net_cfg, probe, err):
    probe = probe if isinstance(probe, dict) else {}
    admin = bool(probe.get('admin', False))
    svc = probe.get('service') if isinstance(probe.get('service'), dict) else {}
    svc_exists = bool(svc.get('exists'))
    svc_running = svc_exists and str(svc.get('state', '')).lower() == 'running'
    adapter = probe.get('adapter') if isinstance(probe.get('adapter'), dict) else {}
    adapter_up = bool(adapter.get('exists')) and str(adapter.get('status', '')).lower() == 'up'

    ipv4 = probe.get('ipv4') if isinstance(probe.get('ipv4'), list) else []
    exp_ip = str(net_cfg.get('expected_ip') or '')
    exp_prefix = net_cfg.get('expected_prefix')
    ip_ok = False
    try:
        ip_ok = any(
            isinstance(x, dict) and str(x.get('ip')) == exp_ip and int(x.get('prefix', 0) or 0) == int(exp_prefix)
            for x in ipv4
        )
    except Exception:
        ip_ok = False

    routes = probe.get('routes') if isinstance(probe.get('routes'), list) else []
    exp_subnet = str(net_cfg.get('expected_subnet') or '')
    route_ok = any(
        isinstance(r, dict) and str(r.get('destination', '')).lower() == exp_subnet.lower()
        for r in routes
    )

    ping_raw = probe.get('ping') if isinstance(probe.get('ping'), dict) else {}
    ping_ok = bool(ping_raw.get('ok')) and int(ping_raw.get('received', 0) or 0) > 0
    gateway = str(net_cfg.get('gateway') or '')
    if str(ping_raw.get('target') or '') == '':
        ping = {
            'target': gateway, 'ok': False, 'sent': 0, 'received': 0,
            'loss': 100, 'rtt_avg_ms': None, 'error': '',
        }
    else:
        ping = dict(ping_raw)

    svc_name = str(net_cfg.get('service') or '')
    interface = str(net_cfg.get('interface') or 'tinc_vpn')
    if svc_running:
        svc_detail = '%s 正在运行' % svc_name
    elif not svc_exists:
        svc_detail = '服务 %s 未注册' % svc_name
    else:
        svc_detail = '服务状态：%s' % (svc.get('state') or '未知')

    if not adapter.get('exists'):
        adapter_detail = '未找到网卡 %s' % interface
    else:
        adapter_detail = '%s：%s' % (adapter.get('name') or interface, adapter.get('status') or '未知')

    addr_text = ', '.join(
        '%s/%s' % (x.get('ip'), x.get('prefix'))
        for x in ipv4
        if isinstance(x, dict) and x.get('ip')
    ) or '无 IPv4 地址'

    if ping_ok:
        rtt = ping.get('rtt_avg_ms')
        gw_detail = '可达，平均 %s ms，丢包 %s%%' % (
            rtt if rtt is not None else '—', ping.get('loss', 0))
    else:
        gw_detail = '不可达' + ('：' + str(ping.get('error')) if ping.get('error') else '')

    checks = [
        {'key': 'service', 'label': 'tinc 服务运行中', 'ok': svc_running, 'detail': svc_detail},
        {'key': 'adapter', 'label': '虚拟网卡 %s 已连接' % interface, 'ok': adapter_up, 'detail': adapter_detail},
        {'key': 'ip', 'label': 'VPN 地址为 %s/%s' % (exp_ip, exp_prefix), 'ok': ip_ok, 'detail': addr_text},
        {'key': 'route', 'label': '路由 %s 存在' % exp_subnet, 'ok': route_ok,
         'detail': ('路由表含 %s' % exp_subnet) if route_ok else '未找到目标网段路由'},
        {'key': 'gateway', 'label': '主机 %s 可达' % gateway, 'ok': ping_ok, 'detail': gw_detail},
    ]
    connected = bool(svc_running and adapter_up and ip_ok and route_ok and ping_ok and not err)
    return {
        'admin': admin,
        'exists': svc_exists,
        'running': svc_running,
        'adapter_up': adapter_up,
        'ip_ok': ip_ok,
        'route_ok': route_ok,
        'ping_ok': ping_ok,
        'connected': connected,
        'checks': checks,
        'ping': ping,
        'error': str(err or ''),
    }


def _failure_summary(info, gateway):
    failed = [c for c in (info.get('checks') or []) if not c.get('ok')]
    if not failed:
        return '主机 %s 连接异常' % gateway
    parts = []
    for c in failed[:3]:
        if c.get('key') == 'gateway':
            parts.append('主机 %s 不可达' % gateway)
        else:
            parts.append(str(c.get('label') or '') + '：' + str(c.get('detail') or ''))
    return '；'.join(parts)


class HeartbeatMonitor(object):
    def __init__(self, config_getter, log_callback=None, state_path='', probe_fn=None,
                 action_fn=None, sleep_fn=time.sleep, clock=time.time):
        self._config_getter = config_getter
        self._log_callback = log_callback
        self._state_path = state_path
        self._probe_fn = probe_fn or self._default_probe
        self._action_fn = action_fn or control.perform_action
        self._sleep = sleep_fn
        self._clock = clock
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._snapshots = {}
        self._last_actions = {}
        self._manual_stop = {}
        self._attempt_times = {}
        self._control_seq = {}
        self._load_state()

    def _default_probe(self, net_cfg):
        return collector._probe_network(net_cfg, do_ping=True)

    def _config(self):
        try:
            cfg = self._config_getter()
            return cfg if isinstance(cfg, dict) else {}
        except Exception:
            return {}

    def _load_state(self):
        if not self._state_path:
            return
        try:
            with open(self._state_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            ms = data.get('manual_stop') if isinstance(data, dict) else None
            if isinstance(ms, list):
                for k in ms:
                    if isinstance(k, str) and k:
                        self._manual_stop[k] = True
            elif isinstance(ms, dict):
                for k, v in ms.items():
                    if isinstance(k, str) and v:
                        self._manual_stop[k] = True
        except Exception:
            pass

    def _save_state_locked(self):
        if not self._state_path:
            return
        try:
            folder = os.path.dirname(self._state_path)
            if folder:
                os.makedirs(folder, exist_ok=True)
            tmp = self._state_path + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump({'manual_stop': sorted(self._manual_stop.keys())}, f, ensure_ascii=False)
            os.replace(tmp, self._state_path)
        except Exception:
            pass

    def note_control_result(self, net_id, action, ok):
        if not ok or not isinstance(net_id, str):
            return
        changed = False
        with self._lock:
            self._control_seq[net_id] = self._control_seq.get(net_id, 0) + 1
            if action == 'stop':
                if not self._manual_stop.get(net_id):
                    self._manual_stop[net_id] = True
                    changed = True
            elif action in ('start', 'restart'):
                if net_id in self._manual_stop:
                    self._manual_stop.pop(net_id, None)
                    changed = True
                self._attempt_times.pop(net_id, None)
            if changed:
                self._save_state_locked()

    def _base_snapshot(self, net_cfg, interval, auto_recover, network_enabled=True):
        now = self._clock()
        return {
            'enabled': True,
            'network_enabled': bool(network_enabled),
            'interval_seconds': interval,
            'auto_recover': bool(auto_recover),
            'status': 'pending',
            'ok': False,
            'label': '等待检查',
            'detail': '后台心跳尚未完成首次检查',
            'checked_at': '',
            'checked_ts': 0,
            'next_check_at': _fmt_time(now + INITIAL_DELAY_SECONDS),
            'next_check_ts': now + INITIAL_DELAY_SECONDS,
            'gateway': str(net_cfg.get('gateway') or ''),
            'expected_ip': str(net_cfg.get('expected_ip') or ''),
            'service': str(net_cfg.get('service') or ''),
            'checks': [],
            'ping': {},
            'last_action': None,
            'attempts_recent': 0,
        }

    def snapshot(self, net_id):
        config = self._config()
        nets = config.get('networks') if isinstance(config.get('networks'), dict) else {}
        net_cfg = nets.get(net_id) if isinstance(nets, dict) else None
        if not isinstance(net_cfg, dict):
            net_cfg = {}
        interval = _cfg_interval(config)
        network_enabled = _cfg_network_enabled(config, net_id, net_cfg)
        auto_recover = _cfg_auto_recover(config, net_cfg) and network_enabled
        with self._lock:
            snap = self._snapshots.get(net_id)
            if snap:
                return copy.deepcopy(snap)
            out = self._base_snapshot(net_cfg, interval, auto_recover, network_enabled)
            out['last_action'] = copy.deepcopy(self._last_actions.get(net_id))
            out['attempts_recent'] = self._recent_attempts_locked(net_id, self._clock())
            return out

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name='tinc-heartbeat', daemon=True)
            self._thread.start()

    def stop(self):
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def _run(self):
        if self._stop.wait(INITIAL_DELAY_SECONDS):
            return
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception as exc:
                self._record_error_snapshots(exc)
            config = self._config()
            interval = _cfg_interval(config)
            if self._stop.wait(interval):
                break

    def _record_error_snapshots(self, exc):
        config = self._config()
        interval = _cfg_interval(config)
        nets = config.get('networks') if isinstance(config.get('networks'), dict) else {}
        now = self._clock()
        for net_id, net_cfg in nets.items():
            if not isinstance(net_cfg, dict):
                continue
            network_enabled = _cfg_network_enabled(config, net_id, net_cfg)
            auto_recover = _cfg_auto_recover(config, net_cfg) and network_enabled
            snap = self._base_snapshot(net_cfg, interval, auto_recover, network_enabled)
            snap.update({
                'status': 'error', 'ok': False, 'label': '心跳检查失败',
                'detail': '心跳检查异常：%s' % (str(exc)[:200] or '未知错误'),
                'checked_at': _fmt_time(now), 'checked_ts': now,
                'next_check_at': _fmt_time(now + interval), 'next_check_ts': now + interval,
            })
            with self._lock:
                snap['last_action'] = copy.deepcopy(self._last_actions.get(net_id))
                snap['attempts_recent'] = self._recent_attempts_locked(net_id, now)
                self._snapshots[net_id] = snap

    def _recent_attempts_locked(self, net_id, now):
        times = [t for t in self._attempt_times.get(net_id, []) if now - t < ATTEMPT_WINDOW_SECONDS]
        self._attempt_times[net_id] = times
        return len(times)

    def _can_attempt(self, net_id, now):
        with self._lock:
            times = [t for t in self._attempt_times.get(net_id, []) if now - t < ATTEMPT_WINDOW_SECONDS]
            self._attempt_times[net_id] = times
            if len(times) >= DEFAULT_MAX_RECOVER_ATTEMPTS:
                return False, '近 1 小时自动处理已达 %d 次上限' % DEFAULT_MAX_RECOVER_ATTEMPTS
            if times:
                remain = DEFAULT_RECOVER_COOLDOWN_SECONDS - (now - times[-1])
                if remain > 0:
                    return False, '自动处理冷却中（约 %d 秒后可再次尝试）' % int(remain + 0.999)
            return True, ''

    def _record_attempt(self, net_id, now):
        with self._lock:
            times = [t for t in self._attempt_times.get(net_id, []) if now - t < ATTEMPT_WINDOW_SECONDS]
            times.append(now)
            self._attempt_times[net_id] = times

    def _guarded_action(self, config, net_id, kind, now, seq_before):
        with control.ACTION_LOCK:
            with self._lock:
                if self._manual_stop.get(net_id, False):
                    return {'ok': False, 'cancelled': True, 'manual': True,
                            'message': '控制台已手动停止服务，取消本次自动处理'}
                if self._control_seq.get(net_id, 0) != seq_before:
                    return {'ok': False, 'cancelled': True, 'manual': False,
                            'message': '控制台刚执行过手动操作，取消本次自动处理'}
            self._record_attempt(net_id, now)
            return self._do_action(config, net_id, kind)

    def _record_action(self, net_id, kind, ok, message, ts):
        action = {
            'time': _fmt_time(ts),
            'kind': kind,
            'ok': bool(ok),
            'message': str(message or '')[:400],
        }
        with self._lock:
            self._last_actions[net_id] = action
        return action

    def _log_heartbeat(self, net_id, ok, message, ts):
        if not self._log_callback:
            return
        try:
            self._log_callback({
                'time': _fmt_time(ts),
                'net': net_id,
                'action': 'heartbeat',
                'ok': bool(ok),
                'message': str(message or '')[:600],
            })
        except Exception:
            pass

    def _probe(self, net_cfg):
        try:
            result = self._probe_fn(net_cfg)
            if isinstance(result, tuple) and len(result) >= 2:
                probe, err = result[0], result[1]
            else:
                probe, err = result, ''
            return probe, str(err or '')
        except Exception as exc:
            return None, str(exc)

    def _do_action(self, config, net_id, kind):
        try:
            res = self._action_fn(config, net_id, kind)
            if not isinstance(res, dict):
                res = {'ok': False, 'message': '返回格式错误'}
            return res
        except Exception as exc:
            return {'ok': False, 'message': '执行异常：%s' % exc}

    def _finalize(self, base, status, ok, label, detail, info, interval):
        now = self._clock()
        snap = dict(base)
        snap.update({
            'status': status,
            'ok': bool(ok),
            'label': label,
            'detail': detail,
            'checked_at': _fmt_time(now),
            'checked_ts': now,
            'next_check_at': _fmt_time(now + interval),
            'next_check_ts': now + interval,
            'checks': copy.deepcopy(info.get('checks') or []),
            'ping': copy.deepcopy(info.get('ping') or {}),
        })
        return snap

    def _handle_stopped(self, config, net_id, net_cfg, info, base, interval, auto_recover, seq_before):
        svc_name = str(net_cfg.get('service') or '')
        gateway = str(net_cfg.get('gateway') or '')
        with self._lock:
            manual = bool(self._manual_stop.get(net_id, False))
        if manual:
            return self._finalize(base, 'manual_stopped', False, '已手动停止',
                                  '服务已停止；由控制台手动停止，心跳不会自动启动', info, interval)
        if not auto_recover:
            detail = ('服务已停止；该网络未启用周期心跳自动处理，仅记录状态'
                      if not base.get('network_enabled')
                      else '服务已停止；自动处理已关闭，未自动启动')
            return self._finalize(base, 'stopped', False, '服务已停止', detail, info, interval)
        now = self._clock()
        allowed, reason = self._can_attempt(net_id, now)
        if not allowed:
            return self._finalize(base, 'stopped', False, '服务已停止',
                                  '未自动启动：%s' % reason, info, interval)
        res = self._guarded_action(config, net_id, 'start', now, seq_before)
        if res.get('cancelled'):
            if res.get('manual'):
                return self._finalize(base, 'manual_stopped', False, '已手动停止',
                                      res.get('message') or '控制台已手动停止服务', info, interval)
            return self._finalize(base, 'stopped', False, '服务已停止',
                                  res.get('message') or '控制台刚执行过手动操作', info, interval)
        if not res.get('ok'):
            msg = '自动启动 %s 失败：%s' % (svc_name, res.get('message') or '未知错误')
            self._record_action(net_id, 'start', False, msg, self._clock())
            self._log_heartbeat(net_id, False, msg, self._clock())
            return self._finalize(base, 'stopped', False, '服务已停止', msg, info, interval)
        self._sleep(POST_ACTION_WAIT_SECONDS)
        probe2, err2 = self._probe(net_cfg)
        info2 = _evaluate_probe(net_cfg, probe2, err2)
        if info2['running'] and info2['connected']:
            msg = '检测到服务未运行，已自动启动 %s，与主机 %s 的连接已恢复' % (svc_name, gateway)
            self._record_action(net_id, 'start', True, msg, self._clock())
            self._log_heartbeat(net_id, True, msg, self._clock())
            return self._finalize(base, 'healthy', True, '连接正常', msg, info2, interval)
        msg = '已自动启动 %s，但仍无法确认与主机 %s 的连接' % (svc_name, gateway)
        self._record_action(net_id, 'start', False, msg, self._clock())
        self._log_heartbeat(net_id, False, msg, self._clock())
        return self._finalize(base, 'unhealthy', False, '连接异常', msg, info2, interval)

    def _handle_unhealthy(self, config, net_id, net_cfg, info, base, interval, auto_recover, seq_before):
        svc_name = str(net_cfg.get('service') or '')
        gateway = str(net_cfg.get('gateway') or '')
        summary = _failure_summary(info, gateway)
        if not auto_recover:
            suffix = ('该网络未启用周期心跳自动处理，仅记录状态'
                      if not base.get('network_enabled')
                      else '自动处理已关闭')
            return self._finalize(base, 'unhealthy', False, '连接异常',
                                  '%s；%s' % (summary, suffix), info, interval)
        now = self._clock()
        allowed, reason = self._can_attempt(net_id, now)
        if not allowed:
            return self._finalize(base, 'unhealthy', False, '连接异常',
                                  '%s；%s' % (summary, reason), info, interval)
        res = self._guarded_action(config, net_id, 'restart', now, seq_before)
        if res.get('cancelled'):
            if res.get('manual'):
                return self._finalize(base, 'manual_stopped', False, '已手动停止',
                                      res.get('message') or '控制台已手动停止服务', info, interval)
            return self._finalize(base, 'unhealthy', False, '连接异常',
                                  res.get('message') or '控制台刚执行过手动操作', info, interval)
        if not res.get('ok'):
            msg = '自动重启 %s 失败：%s（%s）' % (svc_name, res.get('message') or '未知错误', summary)
            self._record_action(net_id, 'restart', False, msg, self._clock())
            self._log_heartbeat(net_id, False, msg, self._clock())
            return self._finalize(base, 'unhealthy', False, '连接异常', msg, info, interval)
        self._sleep(POST_ACTION_WAIT_SECONDS)
        probe3, err3 = self._probe(net_cfg)
        info3 = _evaluate_probe(net_cfg, probe3, err3)
        if info3['running'] and info3['connected']:
            msg = '检测到与主机 %s 连接中断，已自动重启 %s 并恢复连接' % (gateway, svc_name)
            self._record_action(net_id, 'restart', True, msg, self._clock())
            self._log_heartbeat(net_id, True, msg, self._clock())
            return self._finalize(base, 'healthy', True, '连接正常', msg, info3, interval)
        msg = '已自动重启 %s，但仍无法连接主机 %s（%s）' % (
            svc_name, gateway, _failure_summary(info3, gateway) if not info3['connected'] else '连接尚未恢复')
        self._record_action(net_id, 'restart', False, msg, self._clock())
        self._log_heartbeat(net_id, False, msg, self._clock())
        return self._finalize(base, 'unhealthy', False, '连接异常', msg, info3, interval)

    def _check_net(self, config, net_id, net_cfg, interval):
        gateway = str(net_cfg.get('gateway') or '')
        network_enabled = _cfg_network_enabled(config, net_id, net_cfg)
        auto_recover = _cfg_auto_recover(config, net_cfg) and network_enabled
        base = self._base_snapshot(net_cfg, interval, auto_recover, network_enabled)
        with self._lock:
            seq_before = self._control_seq.get(net_id, 0)
        probe, err = self._probe(net_cfg)
        info = _evaluate_probe(net_cfg, probe, err)
        if err or probe is None:
            return self._finalize(base, 'error', False, '心跳检查失败',
                                  '网络探测失败：%s' % (err or '无返回'), info, interval)
        if not info['exists']:
            return self._finalize(base, 'unregistered', False, '服务未注册',
                                  '服务 %s 未注册，无法自动处理' % (net_cfg.get('service') or ''), info, interval)
        if info['running']:
            # A stop via the console is only recorded after the service has reached
            # Stopped, so observing it Running again means it was started elsewhere.
            with self._lock:
                if self._manual_stop.pop(net_id, None):
                    self._save_state_locked()
        if not info['running']:
            return self._handle_stopped(config, net_id, net_cfg, info, base, interval, auto_recover, seq_before)
        if info['connected']:
            return self._finalize(base, 'healthy', True, '连接正常',
                                  '本机节点与主机 %s 连接正常' % gateway, info, interval)

        # Confirm a failed probe once after a short delay to avoid reacting to a transient blip.
        self._sleep(CONFIRM_DELAY_SECONDS)
        probe2, err2 = self._probe(net_cfg)
        info2 = _evaluate_probe(net_cfg, probe2, err2)
        if info2['running'] and info2['connected']:
            return self._finalize(base, 'healthy', True, '连接正常',
                                  '短暂波动后已恢复与主机 %s 的连接' % gateway, info2, interval)
        if not info2['running']:
            return self._handle_stopped(config, net_id, net_cfg, info2, base, interval, auto_recover, seq_before)
        return self._handle_unhealthy(config, net_id, net_cfg, info2, base, interval, auto_recover, seq_before)

    def run_once(self):
        config = self._config()
        nets = config.get('networks') if isinstance(config.get('networks'), dict) else {}
        interval = _cfg_interval(config)
        result = {}
        for net_id, net_cfg in nets.items():
            if not isinstance(net_cfg, dict):
                continue
            try:
                snap = self._check_net(config, net_id, net_cfg, interval)
            except Exception as exc:
                network_enabled = _cfg_network_enabled(config, net_id, net_cfg)
                auto_recover = _cfg_auto_recover(config, net_cfg) and network_enabled
                snap = self._base_snapshot(net_cfg, interval, auto_recover, network_enabled)
                now = self._clock()
                snap.update({
                    'status': 'error', 'ok': False, 'label': '心跳检查失败',
                    'detail': '心跳检查异常：%s' % (str(exc)[:200] or '未知错误'),
                    'checked_at': _fmt_time(now), 'checked_ts': now,
                    'next_check_at': _fmt_time(now + interval), 'next_check_ts': now + interval,
                })
            with self._lock:
                snap['last_action'] = copy.deepcopy(self._last_actions.get(net_id))
                snap['attempts_recent'] = self._recent_attempts_locked(net_id, self._clock())
                self._snapshots[net_id] = snap
            result[net_id] = copy.deepcopy(snap)
        return result
