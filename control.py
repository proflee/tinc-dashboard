# -*- coding: utf-8 -*-
"""Whitelisted Windows service control for tinc networks."""
import ctypes
import re
import subprocess
import threading
import time

PS_PREFIX = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
SERVICE_RE = re.compile(r'^tinc\.[A-Za-z0-9_]+$')
ACTION_LOCK = threading.RLock()


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run_ps(command, timeout=30):
    try:
        p = subprocess.run(
            ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', PS_PREFIX + command],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout
        )
        out = p.stdout.decode('utf-8', errors='replace').strip()
        err = p.stderr.decode('utf-8', errors='replace').strip()
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        return -1, '', 'timeout after %ss' % timeout
    except Exception as exc:
        return -1, '', str(exc)


def _service_state(service):
    cmd = "$s = Get-Service -Name '%s' -ErrorAction SilentlyContinue; if ($s) { [string]$s.Status }" % service
    code, out, err = _run_ps(cmd, timeout=15)
    return out.strip()


def _wait_state(service, expected, timeout=15):
    deadline = time.time() + timeout
    state = _service_state(service)
    while time.time() < deadline:
        if state.lower() == expected.lower():
            return state
        time.sleep(0.5)
        state = _service_state(service)
    return state


def perform_action(config, net_id, action):
    with ACTION_LOCK:
        return _perform_action_locked(config, net_id, action)


def _perform_action_locked(config, net_id, action):
    nets = config.get('networks', {})
    if net_id not in nets:
        return {'ok': False, 'message': '未知网络：%s' % net_id}
    if action not in ('start', 'stop', 'restart'):
        return {'ok': False, 'message': '不支持的操作：%s' % action}
    if not is_admin():
        return {'ok': False, 'message': '后端未以管理员权限运行，无法启停服务；请用管理员方式启动 start-dashboard.bat'}
    service = str(nets[net_id].get('service', ''))
    if not SERVICE_RE.match(service):
        return {'ok': False, 'message': '服务名不合法'}
    cur = _service_state(service)
    if not cur:
        return {'ok': False, 'message': '服务 %s 未注册；请先在 tinc 目录手动启动一次该网络' % service}

    if action == 'start':
        for other_id, other in nets.items():
            if other_id == net_id:
                continue
            other_svc = str(other.get('service', ''))
            if SERVICE_RE.match(other_svc):
                st = _service_state(other_svc)
                if st.lower() == 'running':
                    return {
                        'ok': False,
                        'message': '%s 正在运行（共用 %s），请先停止它再启动 %s' % (
                            other_id, nets[net_id].get('interface', 'TAP 网卡'), net_id),
                    }
        if cur.lower() == 'running':
            return {'ok': True, 'message': '%s 已经在运行' % service}
        code, out, err = _run_ps("Start-Service -Name '%s' -ErrorAction Stop" % service, timeout=30)
        if code != 0:
            return {'ok': False, 'message': '启动失败：' + (err or out or ('exit %s' % code))}
        final = _wait_state(service, 'Running', 15)
        if final.lower() != 'running':
            return {'ok': False, 'message': '启动命令已执行，但服务当前状态为：%s' % (final or '未知')}
        return {'ok': True, 'message': '%s 已启动' % service}

    if action == 'stop':
        if cur.lower() == 'stopped':
            return {'ok': True, 'message': '%s 本来就已停止' % service}
        code, out, err = _run_ps("Stop-Service -Name '%s' -ErrorAction Stop" % service, timeout=30)
        if code != 0:
            return {'ok': False, 'message': '停止失败：' + (err or out or ('exit %s' % code))}
        final = _wait_state(service, 'Stopped', 15)
        if final.lower() != 'stopped':
            return {'ok': False, 'message': '停止命令已执行，但服务当前状态为：%s' % (final or '未知')}
        return {'ok': True, 'message': '%s 已停止' % service}

    if cur.lower() != 'running':
        return {'ok': False, 'message': '服务未运行，无法重启；请使用“启动”按钮'}
    code, out, err = _run_ps("Restart-Service -Name '%s' -ErrorAction Stop" % service, timeout=40)
    if code != 0:
        return {'ok': False, 'message': '重启失败：' + (err or out or ('exit %s' % code))}
    final = _wait_state(service, 'Running', 20)
    if final.lower() != 'running':
        return {'ok': False, 'message': '重启命令已执行，但服务当前状态为：%s' % (final or '未知')}
    return {'ok': True, 'message': '%s 已重启' % service}
