#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local-only web dashboard for tinc on Windows (bound to 127.0.0.1)."""
import ctypes
import http.client
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from collector import (APP_DIR, CONFIG_PATH, DATA_DIR, RESOURCE_DIR, load_config,
                       collect_status, collect_local_status, clear_tinc_cache)
from control import perform_action, is_admin, ACTION_LOCK
from heartbeat import HeartbeatMonitor
from appsettings import (APP_VERSION, DEFAULT_PORT, configured_port, port_available,
                         save_config_port, validate_port)


def _elevate_if_needed():
    """Restart the frozen exe with admin rights before touching config or ports."""
    if os.name != 'nt' or not getattr(sys, 'frozen', False):
        return
    argv = sys.argv[1:]
    if '--elevated' in argv or '--no-elevate' in argv or is_admin():
        return
    rest = [a for a in argv if a != '--elevated']
    params = subprocess.list2cmdline(['--elevated'] + rest)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, 'runas', sys.executable, params, APP_DIR, 1)
    except Exception:
        return
    if int(rc) > 32:
        sys.exit(0)


if __name__ == '__main__':
    _elevate_if_needed()

EXTERNAL_CONFIG_EXISTED = os.path.isfile(CONFIG_PATH)
CONFIG = load_config()
HOST = str(CONFIG.get('host', '127.0.0.1'))
PORT = configured_port(CONFIG, DEFAULT_PORT)
TOKEN = secrets.token_urlsafe(24)
ALLOWED_ORIGINS = {'http://127.0.0.1:%d' % PORT, 'http://localhost:%d' % PORT}
def _is_loopback_host(host):
    h = str(host or '').strip().lower()
    if h == 'localhost':
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except Exception:
        return False


def _allowed_host_headers(host, port):
    names = {'127.0.0.1', 'localhost', '[::1]'}
    h = str(host or '').strip().lower()
    if h in ('127.0.0.1', 'localhost'):
        names.add(h)
    elif h == '::1':
        names.add('[::1]')
    elif _is_loopback_host(h):
        names.add(h)
    allowed = {'%s:%d' % (n, port) for n in names}
    if port == 80:
        allowed |= set(names)
    return allowed


ALLOWED_HOSTS = _allowed_host_headers(HOST, PORT)
STATIC_DIR = os.path.join(RESOURCE_DIR, 'static')
LOG_DIR = os.path.join(DATA_DIR, 'logs')
ACTION_LOG = os.path.join(LOG_DIR, 'actions.log')
KNOWN_HOSTS = os.path.join(LOG_DIR, 'ssh_known_hosts')
CSP = ("default-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'")
MAX_POST_LEN = 16384
URL_TOKEN_RE = re.compile(r'[A-Za-z0-9._\-\[\]:]+:\d+/[A-Za-z0-9_-]{48}')
NET_ID_RE = re.compile(r'^[A-Za-z0-9_]{1,32}$')

_cache = {}
_cache_lock = threading.Lock()
CACHE_TTL = 1.0
_onboard_lock = threading.Lock()
_log_lock = threading.Lock()
_settings_lock = threading.Lock()
_HTTP_SERVER = None


def _redact_error(value, limit=600):
    s = URL_TOKEN_RE.sub('<invitation-url>', str(value or ''))
    s = s.replace('\r', ' ').replace('\n', ' ').strip()
    if len(s) > limit:
        s = s[:limit] + '…'
    return s


def reload_config():
    global CONFIG
    CONFIG = load_config()
    with _cache_lock:
        _cache.clear()
    clear_tinc_cache()


def _url_for_port(port):
    h = str(HOST or '127.0.0.1').strip()
    if h in ('', '0.0.0.0', 'localhost'):
        h = '127.0.0.1'
    elif ':' in h and not h.startswith('['):
        h = '[%s]' % h
    return 'http://%s:%d/' % (h, int(port))


def _settings_payload(changed=None, message=''):
    configured = configured_port(CONFIG, PORT)
    payload = {
        'ok': True,
        'version': APP_VERSION,
        'current_port': PORT,
        'configured_port': configured,
        'current_url': _url_for_port(PORT),
        'url': _url_for_port(configured),
        'restart_required': configured != PORT,
        'restart_supported': True,
    }
    if changed is not None:
        payload['changed'] = bool(changed)
    if message:
        payload['message'] = message
    return payload


def _spawn_new_server():
    if getattr(sys, 'frozen', False):
        args = [a for a in sys.argv[1:] if a not in ('--elevated', '--no-open')]
        cmd = [sys.executable] + args + ['--no-open']
    else:
        cmd = [sys.executable, os.path.abspath(__file__)]
    os.makedirs(LOG_DIR, exist_ok=True)
    out_fp = open(os.path.join(LOG_DIR, 'server.out.log'), 'ab')
    err_fp = open(os.path.join(LOG_DIR, 'server.err.log'), 'ab')
    flags = 0
    if os.name == 'nt':
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    env = None
    if getattr(sys, 'frozen', False):
        # Start a fresh bootloader/extraction instead of inheriting this process's _MEI environment.
        env = os.environ.copy()
        env['PYINSTALLER_RESET_ENVIRONMENT'] = '1'
    try:
        proc = subprocess.Popen(
            cmd, cwd=APP_DIR, stdin=subprocess.DEVNULL, stdout=out_fp, stderr=err_fp,
            creationflags=flags, close_fds=True, env=env)
    finally:
        out_fp.close()
        err_fp.close()
    try:
        with open(os.path.join(LOG_DIR, 'server.pid'), 'w', encoding='ascii') as f:
            f.write(str(proc.pid))
    except Exception:
        pass
    return proc


def _probe_new_server(port):
    h = str(HOST or '127.0.0.1').strip()
    if h.startswith('[') and h.endswith(']'):
        h = h[1:-1]
    if h in ('', 'localhost'):
        h = '127.0.0.1'
    conn = None
    try:
        conn = http.client.HTTPConnection(h, int(port), timeout=1.2)
        conn.request('GET', '/api/settings')
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            return False
        data = json.loads(raw.decode('utf-8'))
        return bool(data.get('ok')) and int(data.get('current_port', -1)) == int(port)
    except Exception:
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _wait_for_new_server(port, proc=None, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        if _probe_new_server(port):
            return True
        time.sleep(0.25)
    return False


def _kill_spawned(proc):
    if proc is None:
        return
    try:
        if proc.poll() is None:
            subprocess.run(['taskkill', '/PID', str(proc.pid), '/T', '/F'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    except Exception:
        pass
    try:
        if proc.poll() is None:
            proc.kill()
    except Exception:
        pass


def _schedule_self_shutdown():
    def _stop():
        srv = _HTTP_SERVER
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
        else:
            os._exit(0)
    timer = threading.Timer(0.7, _stop)
    timer.daemon = True
    timer.start()
    def _hard_exit():
        os._exit(0)
    guard = threading.Timer(4.0, _hard_exit)
    guard.daemon = True
    guard.start()


def get_status(net_id, local=False):
    now = time.time()
    local = bool(local)
    cache_key = (net_id, local)
    with _cache_lock:
        hit = _cache.get(cache_key)
        if hit and now - hit[0] < CACHE_TTL:
            return hit[1]
    heartbeat = HEARTBEAT.snapshot(net_id)
    if local:
        data = collect_local_status(net_id, CONFIG, heartbeat_snapshot=heartbeat)
        data['heartbeat'] = heartbeat
    else:
        data = collect_status(net_id, CONFIG)
        data['heartbeat'] = heartbeat
    with _cache_lock:
        _cache[cache_key] = (time.time(), data)
    return data


def append_log(entry):
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with _log_lock:
            with open(ACTION_LOG, 'a', encoding='utf-8') as f:
                f.write(json.dumps(entry, ensure_ascii=False) + '\n')
    except Exception:
        pass


def read_logs(limit=20):
    entries = []
    try:
        with open(ACTION_LOG, 'r', encoding='utf-8', errors='replace') as f:
            lines = f.readlines()[-limit:]
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except Exception:
                pass
    except FileNotFoundError:
        pass
    except Exception:
        pass
    entries.reverse()
    return entries


HEARTBEAT = HeartbeatMonitor(
    config_getter=lambda: CONFIG,
    log_callback=append_log,
    state_path=os.path.join(LOG_DIR, 'heartbeat-state.json'),
)


class Handler(BaseHTTPRequestHandler):
    server_version = 'TincDashboard/' + APP_VERSION
    timeout = 30

    def _host_ok(self):
        hosts = self.headers.get_all('Host') or []
        if len(hosts) != 1 or hosts[0].strip().lower() not in ALLOWED_HOSTS:
            self._send_json(403, {'ok': False, 'message': 'forbidden host'})
            return False
        return True

    def log_message(self, fmt, *args):
        sys.stdout.write('[%s] %s - %s\n' % (time.strftime('%H:%M:%S'), self.address_string(), fmt % args))
        sys.stdout.flush()

    def _send(self, code, body, content_type, extra_headers=None):
        if isinstance(body, str):
            body = body.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        self.send_header('Content-Security-Policy', CSP)
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _send_json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False), 'application/json; charset=utf-8')

    def do_GET(self):
        if not self._host_ok():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ('/', '/index.html'):
            try:
                with open(os.path.join(STATIC_DIR, 'index.html'), 'r', encoding='utf-8') as f:
                    html = f.read()
                html = html.replace('__TOKEN__', TOKEN)
                html = html.replace('__REFRESH_MS__', str(int(CONFIG.get('refresh_interval_ms', 3000))))
                html = html.replace('__DEFAULT_NET__', str(CONFIG.get('default_net', 'example_vpn')))
                html = html.replace('__APP_VERSION__', APP_VERSION)
                self._send(200, html, 'text/html; charset=utf-8')
            except Exception as exc:
                self._send(500, 'template error: %s' % exc, 'text/plain; charset=utf-8')
            return

        if path.startswith('/static/'):
            fname = os.path.basename(path)
            fp = os.path.join(STATIC_DIR, fname)
            ctypes_map = {
                '.js': 'application/javascript; charset=utf-8',
                '.css': 'text/css; charset=utf-8',
                '.svg': 'image/svg+xml',
                '.html': 'text/html; charset=utf-8',
            }
            ext = os.path.splitext(fname)[1].lower()
            if ext not in ctypes_map or not os.path.isfile(fp):
                self._send(404, 'not found', 'text/plain; charset=utf-8')
                return
            try:
                with open(fp, 'rb') as f:
                    data = f.read()
                self._send(200, data, ctypes_map[ext])
            except Exception:
                self._send(404, 'not found', 'text/plain; charset=utf-8')
            return

        if path == '/api/status':
            qs = urllib.parse.parse_qs(parsed.query)
            net = (qs.get('net') or [CONFIG.get('default_net', 'example_vpn')])[0]
            if net not in CONFIG.get('networks', {}):
                self._send_json(400, {'error': 'unknown network'})
                return
            local_raw = str((qs.get('local') or ['0'])[0]).strip().lower()
            local = local_raw in ('1', 'true', 'yes', 'on')
            try:
                self._send_json(200, get_status(net, local=local))
            except Exception as exc:
                self._send_json(500, {'error': str(exc)})
            return

        if path == '/api/export':
            qs = urllib.parse.parse_qs(parsed.query)
            net = (qs.get('net') or [CONFIG.get('default_net', 'example_vpn')])[0]
            if net not in CONFIG.get('networks', {}):
                self._send_json(400, {'error': 'unknown network'})
                return
            try:
                data = get_status(net)
            except Exception as exc:
                self._send_json(500, {'error': str(exc)})
                return
            safe_net = re.sub(r'[^A-Za-z0-9_.-]', '_', net)
            fname = 'tinc-%s-%s.json' % (safe_net, time.strftime('%Y%m%d-%H%M%S'))
            self._send(200, json.dumps(data, ensure_ascii=False, indent=2), 'application/json; charset=utf-8', {
                'Content-Disposition': 'attachment; filename="%s"' % fname,
            })
            return

        if path == '/api/logs':
            self._send_json(200, {'logs': read_logs()})
            return

        if path == '/api/settings':
            self._send_json(200, _settings_payload())
            return

        if path == '/api/onboard/info':
            try:
                import onboard
                info = onboard.local_info(CONFIG)
                nets = []
                for nid, ncfg in (CONFIG.get('networks') or {}).items():
                    if not isinstance(ncfg, dict):
                        continue
                    nets.append({
                        'id': nid,
                        'label': str(ncfg.get('label') or nid),
                        'expected_subnet': str(ncfg.get('expected_subnet') or ''),
                        'gateway': str(ncfg.get('gateway') or ''),
                    })
                info['networks'] = nets
                self._send_json(200, info)
            except Exception as exc:
                self._send_json(500, {'error': '读取入网信息失败：' + _redact_error(exc)})
            return

        self._send(404, 'not found', 'text/plain; charset=utf-8')

    def do_POST(self):
        if not self._host_ok():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path not in ('/api/control', '/api/onboard/invite', '/api/onboard/join', '/api/settings', '/api/settings/restart'):
            self._send_json(404, {'ok': False, 'message': 'not found'})
            return

        origin = self.headers.get('Origin', '')
        if origin not in ALLOWED_ORIGINS:
            self._send_json(403, {'ok': False, 'message': 'forbidden origin'})
            return
        token = self.headers.get('X-Tinc-Token', '')
        if not secrets.compare_digest(token, TOKEN):
            self._send_json(403, {'ok': False, 'message': 'invalid token'})
            return
        ctype = (self.headers.get('Content-Type') or '').split(';')[0].strip().lower()
        if ctype != 'application/json':
            self._send_json(415, {'ok': False, 'message': 'unsupported media type'})
            return

        try:
            length = int(self.headers.get('Content-Length', '0') or 0)
            limit = 4096 if path in ('/api/control', '/api/settings', '/api/settings/restart') else MAX_POST_LEN
            if length <= 0 or length > limit:
                raise ValueError('bad length')
            body = self.rfile.read(length).decode('utf-8')
            req = json.loads(body)
            if not isinstance(req, dict):
                raise ValueError('invalid body')
        except Exception:
            self._send_json(400, {'ok': False, 'message': 'invalid request'})
            return

        if path == '/api/control':
            self._handle_control(req)
        elif path == '/api/settings':
            self._handle_settings(req)
        elif path == '/api/settings/restart':
            self._handle_restart(req)
        elif path == '/api/onboard/invite':
            self._handle_invite(req)
        else:
            self._handle_join(req)

    def _handle_control(self, req):
        net = req.get('net')
        action = req.get('action')
        if (not isinstance(net, str) or not isinstance(action, str) or
                net not in CONFIG.get('networks', {}) or action not in ('start', 'stop', 'restart')):
            self._send_json(400, {'ok': False, 'message': 'invalid parameters'})
            return

        try:
            with ACTION_LOCK:
                result = perform_action(CONFIG, net, action)
                if result.get('ok'):
                    try:
                        HEARTBEAT.note_control_result(net, action, True)
                    except Exception:
                        pass
        except Exception as exc:
            result = {'ok': False, 'message': '执行异常: %s' % exc}

        append_log({
            'time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'net': net,
            'action': action,
            'ok': bool(result.get('ok')),
            'message': result.get('message', ''),
        })
        with _cache_lock:
            _cache.pop((net, False), None)
            _cache.pop((net, True), None)
        clear_tinc_cache()
        self._send_json(200, result)

    def _handle_settings(self, req):
        try:
            new_port = validate_port(req.get('port'))
        except ValueError as exc:
            self._send_json(400, {'ok': False, 'message': str(exc)})
            return
        current_port = PORT
        configured = configured_port(CONFIG, current_port)
        if new_port == configured:
            self._send_json(200, _settings_payload(False, '端口未变化'))
            return
        if new_port != current_port:
            ok, _reason = port_available(HOST, new_port)
            if not ok:
                self._send_json(400, {'ok': False, 'message': '端口 %d 已被占用或不可用，请换一个端口' % new_port})
                return
        try:
            with _settings_lock:
                save_config_port(CONFIG_PATH, CONFIG, new_port)
                reload_config()
        except Exception as exc:
            self._send_json(500, {'ok': False, 'message': '保存端口失败：' + _redact_error(exc, 200)})
            return
        restart_required = new_port != current_port
        msg = '端口已保存为 %d%s' % (new_port, '，重启控制台后生效' if restart_required else '')
        append_log({
            'time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'net': '',
            'action': 'settings',
            'ok': True,
            'message': msg,
        })
        self._send_json(200, _settings_payload(True, msg))

    def _handle_restart(self, req):
        configured = configured_port(CONFIG, PORT)
        if configured == PORT:
            self._send_json(200, _settings_payload(False, '当前已使用端口 %d，无需重启' % PORT))
            return
        ok, _reason = port_available(HOST, configured)
        if not ok:
            self._send_json(409, {'ok': False, 'message': '端口 %d 已被占用或不可用，无法重启' % configured})
            return
        try:
            proc = _spawn_new_server()
        except Exception as exc:
            self._send_json(500, {'ok': False, 'message': '启动新进程失败：' + _redact_error(exc, 200)})
            return
        if not _wait_for_new_server(configured, proc, timeout=20.0):
            _kill_spawned(proc)
            self._send_json(500, {'ok': False, 'message': '新端口 %d 启动失败或超时，当前服务仍在端口 %d 运行' % (configured, PORT)})
            return
        msg = '控制台已在端口 %d 重启' % configured
        append_log({
            'time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'net': '',
            'action': 'settings',
            'ok': True,
            'message': msg,
        })
        self._send_json(200, {
            'ok': True,
            'changed': True,
            'version': APP_VERSION,
            'current_port': configured,
            'configured_port': configured,
            'current_url': _url_for_port(configured),
            'url': _url_for_port(configured),
            'restart_required': False,
            'message': msg,
        })
        _schedule_self_shutdown()

    def _handle_invite(self, req):
        try:
            import onboard
        except Exception as exc:
            self._send_json(200, {'ok': False, 'message': '入网组件不可用：' + _redact_error(exc)})
            return
        try:
            with _onboard_lock:
                result = onboard.generate_invite(req, CONFIG, known_hosts_path=KNOWN_HOSTS)
        except Exception as exc:
            result = {'ok': False, 'message': '执行异常：' + _redact_error(exc)}
        if not isinstance(result, dict):
            result = {'ok': False, 'message': '执行异常：返回格式错误'}

        ok = bool(result.get('ok'))
        net = ''
        if ok:
            net = str(result.get('net') or '')
        else:
            maybe = req.get('net')
            if isinstance(maybe, str) and NET_ID_RE.match(maybe):
                net = maybe
        append_log({
            'time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'net': net,
            'action': 'invite',
            'ok': ok,
            'message': onboard.redact(str(result.get('message') or ''), limit=600),
        })
        self._send_json(200, result)

    def _handle_join(self, req):
        try:
            import onboard
        except Exception as exc:
            self._send_json(200, {'ok': False, 'message': '入网组件不可用：' + _redact_error(exc)})
            return
        try:
            with _onboard_lock:
                result = onboard.join_vpn(req, CONFIG)
        except Exception as exc:
            result = {'ok': False, 'message': '执行异常：' + _redact_error(exc)}
        if not isinstance(result, dict):
            result = {'ok': False, 'message': '执行异常：返回格式错误'}

        ok = bool(result.get('ok'))
        net = result.get('net') if ok else req.get('net')
        if not isinstance(net, str) or not NET_ID_RE.match(net):
            net = str(CONFIG.get('default_net') or '') if ok else ''
        if ok:
            try:
                reload_config()
            except Exception as exc:
                extra = '已加入但重新加载配置失败：' + _redact_error(exc)
                result['warning'] = (str(result.get('warning') or '') + '；' if result.get('warning') else '') + extra
            with _cache_lock:
                _cache.clear()
            clear_tinc_cache()
        append_log({
            'time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'net': net,
            'action': 'join',
            'ok': ok,
            'message': onboard.redact(str(result.get('message') or ''), limit=600),
        })
        self._send_json(200, result)


def main():
    global _HTTP_SERVER
    if not _is_loopback_host(HOST):
        sys.stdout.write('refusing to bind non-loopback address %s: dashboard must listen on 127.0.0.1 only\n' % HOST)
        sys.stdout.flush()
        sys.exit(1)
    os.makedirs(LOG_DIR, exist_ok=True)
    try:
        server = ThreadingHTTPServer((HOST, PORT), Handler)
        _HTTP_SERVER = server
    except OSError as exc:
        sys.stdout.write('failed to bind %s:%d: %s\n' % (HOST, PORT, exc))
        sys.stdout.flush()
        sys.exit(1)
    server.daemon_threads = True
    sys.stdout.write('tinc dashboard listening on http://%s:%d (admin=%s)\n' % (HOST, PORT, is_admin()))
    sys.stdout.flush()
    if getattr(sys, 'frozen', False) and '--no-open' not in sys.argv:
        url = _url_for_port(PORT)
        timer = threading.Timer(0.6, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()
    HEARTBEAT.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        HEARTBEAT.stop()
        server.server_close()
        _HTTP_SERVER = None


if __name__ == '__main__':
    main()
