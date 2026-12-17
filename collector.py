# -*- coding: utf-8 -*-
"""Data collection for the local tinc dashboard."""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

from winsec import detect_tinc_dir

FROZEN = bool(getattr(sys, 'frozen', False))
RESOURCE_DIR = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
APP_DIR = os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get('TINC_DASHBOARD_DATA') or APP_DIR
BASE_DIR = DATA_DIR
CONFIG_PATH = os.path.join(DATA_DIR, 'config.json')
DEFAULT_CONFIG_PATH = os.path.join(RESOURCE_DIR, 'config.json')
EXAMPLE_CONFIG_PATH = os.path.join(RESOURCE_DIR, 'config.example.json')
_version_cache = {}
_version_lock = threading.Lock()
_tinc_cache = {}
_tinc_lock = threading.Lock()
TINC_CACHE_TTL = 2.0
TRAFFIC_HISTORY_MAX = 60
_traffic_state = {}
_ping_cache = {}


def clear_tinc_cache():
    with _tinc_lock:
        _tinc_cache.clear()
        _traffic_state.clear()
        _ping_cache.clear()


def load_config():
    if os.path.isfile(CONFIG_PATH):
        path = CONFIG_PATH
    elif os.path.isfile(DEFAULT_CONFIG_PATH):
        path = DEFAULT_CONFIG_PATH
    else:
        path = EXAMPLE_CONFIG_PATH
    if path != CONFIG_PATH and FROZEN:
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            shutil.copyfile(path, CONFIG_PATH)
            path = CONFIG_PATH
        except Exception:
            pass
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


def _run(args, timeout=8, cwd=None):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, cwd=cwd)
        out = p.stdout.decode('utf-8', errors='replace')
        err = p.stderr.decode('utf-8', errors='replace')
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        return -1, '', 'timeout after %ss' % timeout
    except Exception as exc:
        return -1, '', str(exc)


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _tinc_dump(tinc_dir, net, what):
    if not tinc_dir:
        return False, '', '未找到 tinc.exe/tincd.exe（请安装 tinc 或在 config.json 配置 tinc_dir）'
    tinc = os.path.join(tinc_dir, 'tinc.exe')
    code, out, err = _run([tinc, '-n', net, 'dump', what], timeout=6, cwd=tinc_dir)
    if code != 0:
        msg = (err or out).strip() or ('exit %s' % code)
        return False, '', msg
    return True, out, ''


def _probe_network(net_cfg, do_ping=True):
    script = os.path.join(RESOURCE_DIR, 'collect_net.ps1')
    args = [
        'powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', script,
        '-Interface', str(net_cfg['interface']),
        '-Gateway', str(net_cfg['gateway']),
        '-Service', str(net_cfg['service']),
    ]
    if not do_ping:
        args.append('-SkipPing')
    code, out, err = _run(args, timeout=12)
    text = out.lstrip('\ufeff').strip()
    if '{' in text:
        start = text.find('{')
        end = text.rfind('}')
        try:
            return json.loads(text[start:end + 1]), ''
        except Exception as exc:
            return None, 'parse error: %s' % exc
    return None, (err or out or 'no output').strip()


def get_tinc_version(tinc_dir):
    if not tinc_dir:
        return {'short': '', 'full': ''}
    with _version_lock:
        if tinc_dir in _version_cache:
            return _version_cache[tinc_dir]
    tinc = os.path.join(tinc_dir, 'tinc.exe')
    code, out, err = _run([tinc, '--version'], timeout=5, cwd=tinc_dir)
    short = ''
    full = ''
    if code == 0 and out.strip():
        full = out.strip().splitlines()[0].strip()
        m = re.search(r'tinc version\s+([^\s]+)', full)
        if m:
            short = m.group(1)
    result = {'short': short, 'full': full}
    with _version_lock:
        _version_cache[tinc_dir] = result
    return result


NODE_RE = re.compile(
    r'^(?P<name>\S+)\s+id\s+(?P<id>\S+)\s+at\s+(?P<address>\S+)\s+port\s+(?P<port>\S+)'
    r'\s+cipher\s+(?P<cipher>\S+)\s+digest\s+(?P<digest>\S+)\s+maclength\s+(?P<maclength>\S+)'
    r'\s+compression\s+(?P<compression>\S+)\s+options\s+(?P<options>\S+)\s+status\s+(?P<status>\S+)'
    r'\s+nexthop\s+(?P<nexthop>\S+)\s+via\s+(?P<via>\S+)\s+distance\s+(?P<distance>-?\d+)'
    r'\s+pmtu\s+(?P<pmtu>\d+)\s+\(min\s+(?P<pmtu_min>\d+)\s+max\s+(?P<pmtu_max>\d+)\)'
    r'\s+rx\s+(?P<rx_packets>\d+)\s+(?P<rx_bytes>\d+)\s+tx\s+(?P<tx_packets>\d+)\s+(?P<tx_bytes>\d+)'
    r'(?:\s+rtt\s+(?P<rtt>[\d.]+))?'
)


def parse_nodes(text):
    nodes = []
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line:
            continue
        m = NODE_RE.match(line)
        if not m:
            continue
        g = m.groupdict()
        distance = int(g['distance'])
        address = g['address']
        is_self = (address == 'MYSELF') or (
            distance == 0 and g['nexthop'] == g['name'] and g['via'] == g['name'] and address in ('unknown', 'MYSELF')
        )
        online = True if is_self else (address not in ('unknown', '') and distance >= 0)
        port = int(g['port']) if str(g['port']).isdigit() else g['port']
        rtt = None
        if g.get('rtt'):
            try:
                rtt = float(g['rtt'])
            except Exception:
                rtt = None
        nodes.append({
            'name': g['name'],
            'id': g['id'],
            'address': address,
            'port': port,
            'cipher': g['cipher'],
            'digest': g['digest'],
            'maclength': g['maclength'],
            'options': g['options'],
            'status': g['status'],
            'nexthop': g['nexthop'],
            'via': g['via'],
            'distance': distance,
            'pmtu': int(g['pmtu']),
            'rx_packets': int(g['rx_packets']),
            'rx_bytes': int(g['rx_bytes']),
            'tx_packets': int(g['tx_packets']),
            'tx_bytes': int(g['tx_bytes']),
            'rtt': rtt,
            'is_self': is_self,
            'online': online,
            'vpn_subnets': [],
            'is_gateway': False,
        })
    return nodes


def parse_subnets(text):
    result = {}
    for raw in (text or '').splitlines():
        line = raw.strip()
        m = re.match(r'^(\S+)\s+owner\s+(\S+)', line)
        if not m:
            continue
        subnet, owner = m.group(1), m.group(2)
        if owner == '(broadcast)':
            continue
        if '.' not in subnet or ':' in subnet:
            continue
        result.setdefault(owner, []).append(subnet)
    return result


def parse_connections(text):
    edges = []
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line.startswith('<'):
            continue
        m = re.match(r'^(\S+)\s+at\s+(\S+)\s+port\s+(\S+)\s+options\s+(\S+)\s+socket\s+(\S+)\s+status\s+(\S+)', line)
        if not m:
            continue
        edges.append({
            'name': m.group(1),
            'address': m.group(2),
            'port': m.group(3),
            'options': m.group(4),
            'socket': m.group(5),
            'status': m.group(6),
        })
    return edges


def _norm_subnet(subnet):
    s = str(subnet)
    if s.endswith('/32'):
        return s[:-3]
    return s


def _is_ndis6(version_str):
    parts = []
    for p in str(version_str or '').split('.'):
        try:
            parts.append(int(p))
        except Exception:
            parts.append(0)
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4]) >= (9, 0, 0, 21)


def _resolve_log_path(net_cfg, svc):
    explicit = net_cfg.get('log_file')
    if explicit:
        return str(explicit)
    path_name = str(svc.get('path_name') or '')
    m = re.search(r'--logfile(?:=|\s+)(?:"([^"]+)"|(\S+))', path_name)
    if m:
        return m.group(1) or m.group(2)
    return ''


def read_log_tail(path, max_lines=60, max_bytes=65536):
    info = {'path': path or '', 'exists': False, 'lines': [], 'error': ''}
    if not path:
        info['error'] = '未在服务启动参数中找到 --logfile'
        return info
    if not os.path.isfile(path):
        info['error'] = '日志文件不存在'
        return info
    info['exists'] = True
    try:
        size = os.path.getsize(path)
        with open(path, 'rb') as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            data = f.read()
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError:
            text = data.decode('gb18030', errors='replace')
        lines = []
        for ln in text.split('\n'):
            ln = ln.rstrip('\r')
            if not ln.strip():
                continue
            if '<control>' in ln:
                continue
            lines.append(ln)
        if size > max_bytes and lines:
            lines = lines[1:]
        info['lines'] = lines[-max_lines:]
    except Exception as exc:
        info['error'] = str(exc)
    return info


def _update_traffic(net_id, nodes, fresh):
    # Aggregate counters of online remote peers; counters are cumulative per tinc node.
    rx_total = sum(int(n.get('rx_bytes') or 0) for n in nodes if n.get('online') and not n.get('is_self'))
    tx_total = sum(int(n.get('tx_bytes') or 0) for n in nodes if n.get('online') and not n.get('is_self'))
    now = time.time()
    with _tinc_lock:
        st = _traffic_state.get(net_id)
        if st is None:
            st = {
                'rx': rx_total,
                'tx': tx_total,
                't': now,
                'history': [{'t': int(now), 'rx': 0.0, 'tx': 0.0}],
            }
            _traffic_state[net_id] = st
        elif fresh and now - st['t'] >= 0.5:
            dt = max(now - st['t'], 0.001)
            drx = rx_total - st['rx']
            dtx = tx_total - st['tx']
            if drx < 0 or dtx < 0:
                # Counters reset (service restarted outside the console): start a new baseline.
                drx = 0
                dtx = 0
            st['rx'] = rx_total
            st['tx'] = tx_total
            st['t'] = now
            st['history'].append({'t': int(now), 'rx': round(drx / dt, 1), 'tx': round(dtx / dt, 1)})
            if len(st['history']) > TRAFFIC_HISTORY_MAX:
                del st['history'][:-TRAFFIC_HISTORY_MAX]
        history = list(st['history'])
        last = history[-1] if history else {'rx': 0.0, 'tx': 0.0}
        return {
            'rx_bytes': rx_total,
            'tx_bytes': tx_total,
            'rx_rate': last['rx'],
            'tx_rate': last['tx'],
            'history': history,
        }


def collect_status(net_id, config):
    nets = config.get('networks', {})
    if net_id not in nets:
        raise KeyError(net_id)
    net_cfg = nets[net_id]
    tinc_dir = detect_tinc_dir(config)
    errors = []

    with _tinc_lock:
        ping_hit = _ping_cache.get(net_id)
    try:
        ping_ttl = max(5.0, float(config.get('ping_interval_seconds', 30) or 30))
    except Exception:
        ping_ttl = 30.0
    ping_due = (not ping_hit) or (time.time() - ping_hit[0] >= ping_ttl)
    probe, probe_err = _probe_network(net_cfg, do_ping=ping_due)
    if probe_err:
        errors.append('网络探测失败: ' + probe_err)
    probe_missing = probe is None
    probe = probe or {}

    svc = probe.get('service') or {
        'exists': False, 'state': 'Unknown', 'start_mode': '', 'pid': 0,
        'display_name': '', 'path_name': '', 'error': '',
    }
    adapter = probe.get('adapter') or {
        'exists': False, 'name': net_cfg['interface'], 'status': '', 'description': '',
        'driver_version': '', 'if_index': 0, 'mac': '',
    }
    ipv4 = _as_list(probe.get('ipv4'))
    routes = _as_list(probe.get('routes'))
    ping = probe.get('ping')
    if ping_due and isinstance(ping, dict) and not ping.get('skipped'):
        ping = dict(ping)
        ping['age_seconds'] = 0
        cached_ping = {k: v for k, v in ping.items() if k != 'age_seconds'}
        with _tinc_lock:
            _ping_cache[net_id] = (time.time(), cached_ping)
    elif ping_hit:
        ping = dict(ping_hit[1])
        ping['age_seconds'] = int(max(0, time.time() - ping_hit[0]))
    else:
        ping = {
            'target': net_cfg.get('gateway', ''), 'ok': False, 'sent': 0,
            'received': 0, 'loss': 100, 'rtt_avg_ms': None, 'error': '',
            'age_seconds': None,
        }
    admin = bool(probe.get('admin', False))

    tinc_errs = []
    now = time.time()
    raw_fresh = False
    with _tinc_lock:
        cached = _tinc_cache.get(net_id)
    if cached and now - cached[0] < TINC_CACHE_TTL:
        raw_dumps = cached[1]
    else:
        raw_dumps = (
            _tinc_dump(tinc_dir, net_id, 'nodes'),
            _tinc_dump(tinc_dir, net_id, 'subnets'),
            _tinc_dump(tinc_dir, net_id, 'connections'),
        )
        raw_fresh = True
        with _tinc_lock:
            _tinc_cache[net_id] = (time.time(), raw_dumps)
    (ok_nodes, out_nodes, err_nodes), (ok_sub, out_sub, err_sub), (ok_conn, out_conn, err_conn) = raw_dumps
    nodes = parse_nodes(out_nodes) if ok_nodes else []
    if not ok_nodes:
        tinc_errs.append('dump nodes: ' + err_nodes)
    subnets = parse_subnets(out_sub) if ok_sub else {}
    if not ok_sub:
        tinc_errs.append('dump subnets: ' + err_sub)
    connections = parse_connections(out_conn) if ok_conn else []
    if not ok_conn:
        tinc_errs.append('dump connections: ' + err_conn)
    tinc_ok = ok_nodes and ok_sub

    gateway_norm = str(net_cfg.get('gateway', ''))
    for n in nodes:
        subs = subnets.get(n['name'], [])
        n['vpn_subnets'] = subs
        n['is_gateway'] = any(_norm_subnet(s) == gateway_norm for s in subs) or (
            bool(gateway_norm) and n['address'] == gateway_norm
        )
    nodes.sort(key=lambda n: (0 if n['is_self'] else 1, 0 if n['online'] else 1, n['name'].lower()))
    online_count = sum(1 for n in nodes if n['online'])
    traffic = _update_traffic(net_id, nodes, raw_fresh)

    nodes_by_name = {}
    for n in nodes:
        nodes_by_name[n['name']] = n
    for c in connections:
        nd = nodes_by_name.get(c['name'])
        if nd:
            c['online'] = bool(nd['online'])
            c['cipher'] = nd.get('cipher', '0')
            c['digest'] = nd.get('digest', '0')
            c['maclength'] = nd.get('maclength', '0')
            c['rtt'] = nd.get('rtt')
            c['pmtu'] = nd.get('pmtu')
            encrypted = (nd['online'] and str(nd.get('cipher', '0')) not in ('0', '') and
                         str(nd.get('digest', '0')) not in ('0', ''))
            c['handshake'] = 'encrypted' if encrypted else ('linked' if nd['online'] else 'offline')
            c['is_gateway'] = bool(nd.get('is_gateway'))
        else:
            c['online'] = False
            c['cipher'] = ''
            c['digest'] = ''
            c['maclength'] = ''
            c['rtt'] = None
            c['pmtu'] = None
            c['handshake'] = 'unknown'
            c['is_gateway'] = False

    log_path = _resolve_log_path(net_cfg, svc)
    tinc_log = read_log_tail(log_path, max_lines=60)

    checks = []
    svc_running = bool(svc.get('exists')) and str(svc.get('state', '')).lower() == 'running'
    if svc_running:
        svc_detail = '%s 正在运行' % net_cfg['service']
    elif not svc.get('exists'):
        svc_detail = '服务 %s 未注册' % net_cfg['service']
    else:
        svc_detail = '服务状态：%s' % svc.get('state', '未知')
    checks.append({'key': 'service', 'label': 'tinc 服务运行中', 'ok': svc_running, 'detail': svc_detail})

    adapter_up = bool(adapter.get('exists')) and str(adapter.get('status', '')).lower() == 'up'
    adapter_detail = ('%s：%s' % (adapter.get('name', net_cfg['interface']), adapter.get('status'))) if adapter.get('exists') else '未找到网卡 %s' % net_cfg['interface']
    checks.append({'key': 'adapter', 'label': '虚拟网卡 %s 已连接' % net_cfg['interface'], 'ok': adapter_up, 'detail': adapter_detail})

    exp_ip = net_cfg.get('expected_ip')
    exp_prefix = net_cfg.get('expected_prefix')
    ip_ok = False
    try:
        ip_ok = any(str(x.get('ip')) == str(exp_ip) and int(x.get('prefix', 0) or 0) == int(exp_prefix) for x in ipv4)
    except Exception:
        ip_ok = False
    addr_text = ', '.join(['%s/%s' % (x.get('ip'), x.get('prefix')) for x in ipv4 if x.get('ip')]) or '无 IPv4 地址'
    checks.append({'key': 'ip', 'label': 'VPN 地址为 %s/%s' % (exp_ip, exp_prefix), 'ok': ip_ok, 'detail': addr_text})

    exp_subnet = net_cfg.get('expected_subnet')
    route_ok = any(str(r.get('destination', '')).lower() == str(exp_subnet).lower() for r in routes)
    checks.append({'key': 'route', 'label': '路由 %s 存在' % exp_subnet, 'ok': route_ok,
                   'detail': ('路由表含 %s' % exp_subnet) if route_ok else '未找到目标网段路由'})

    ping_ok = bool(ping.get('ok')) and int(ping.get('received', 0) or 0) > 0
    ping_age = ping.get('age_seconds')
    if ping_ok:
        rtt_text = ping.get('rtt_avg_ms')
        ping_detail = '可达，平均 %s ms，丢包 %s%%' % (rtt_text if rtt_text is not None else '—', ping.get('loss', 0))
    else:
        ping_detail = '不可达' + ('：' + str(ping.get('error')) if ping.get('error') else '')
    if isinstance(ping_age, int) and ping_age >= 5:
        ping_detail += '（%d 秒前检测）' % ping_age
    checks.append({'key': 'gateway', 'label': '网关 %s 可达' % net_cfg.get('gateway'), 'ok': ping_ok, 'detail': ping_detail})

    if tinc_ok:
        gw_node = next((n for n in nodes if n.get('is_gateway')), None)
        gw_online = bool(gw_node and gw_node.get('online'))
        if gw_online:
            gw_detail = '%s 在线' % gw_node['name']
        elif gw_node:
            gw_detail = '%s 离线' % gw_node['name']
        else:
            gw_detail = '未找到网关节点'
        checks.append({'key': 'gateway_node', 'label': '网关节点在线', 'ok': gw_online, 'detail': gw_detail})
    else:
        checks.append({'key': 'tinc_control', 'label': 'tinc 控制接口可用', 'ok': False,
                       'detail': '; '.join(tinc_errs) or '无法读取 tinc 状态'})

    all_ok = all(c['ok'] for c in checks)
    if probe_missing:
        level, label = 'error', '探测失败'
    elif not svc.get('exists'):
        level, label = 'stopped', '服务未注册'
    elif not svc_running:
        level, label = 'stopped', '已停止'
    elif all_ok:
        level, label = 'healthy', '正常'
    else:
        level, label = 'degraded', '部分异常'

    return {
        'time': time.strftime('%Y-%m-%d %H:%M:%S'),
        'net': net_id,
        'networks': [{'id': k, 'label': v.get('label', k)} for k, v in nets.items()],
        'config': {
            'interface': net_cfg.get('interface'),
            'expected_ip': net_cfg.get('expected_ip'),
            'expected_prefix': net_cfg.get('expected_prefix'),
            'expected_subnet': net_cfg.get('expected_subnet'),
            'gateway': net_cfg.get('gateway'),
            'service': net_cfg.get('service'),
            'label': net_cfg.get('label', net_id),
        },
        'admin': admin,
        'service': svc,
        'adapter': adapter,
        'ipv4': ipv4,
        'routes': routes,
        'ping': ping,
        'tap_ndis6': _is_ndis6(adapter.get('driver_version', '')),
        'traffic': traffic,
        'tinc': {
            'ok': bool(tinc_ok),
            'errors': tinc_errs,
            'version': get_tinc_version(tinc_dir),
            'nodes': nodes,
            'connections': connections,
            'log': tinc_log,
            'online': online_count,
            'total': len(nodes),
        },
        'health': {'level': level, 'label': label, 'ok': all_ok, 'checks': checks},
        'errors': errors,
    }


def collect_local_status(net_id, config, heartbeat_snapshot=None):
    """Collect only local state (no tinc peer dumps and no active gateway ping).

    Used while the UI is paused: online devices, connections and traffic stay
    frozen while service/adapter/IP/route and background heartbeat state update.
    """
    nets = config.get('networks', {})
    if net_id not in nets:
        raise KeyError(net_id)
    net_cfg = nets[net_id]
    tinc_dir = detect_tinc_dir(config)
    errors = []

    probe, probe_err = _probe_network(net_cfg, do_ping=False)
    if probe_err:
        errors.append('网络探测失败: ' + probe_err)
    probe_missing = probe is None
    probe = probe or {}

    svc = probe.get('service') or {
        'exists': False, 'state': 'Unknown', 'start_mode': '', 'pid': 0,
        'display_name': '', 'path_name': '', 'error': '',
    }
    adapter = probe.get('adapter') or {
        'exists': False, 'name': net_cfg['interface'], 'status': '', 'description': '',
        'driver_version': '', 'if_index': 0, 'mac': '',
    }
    ipv4 = _as_list(probe.get('ipv4'))
    routes = _as_list(probe.get('routes'))
    hb = heartbeat_snapshot if isinstance(heartbeat_snapshot, dict) else {}

    ping = None
    hb_ping = hb.get('ping') if isinstance(hb.get('ping'), dict) else None
    if hb_ping and str(hb_ping.get('target') or ''):
        ping = dict(hb_ping)
        age = None
        try:
            if hb.get('checked_ts'):
                age = max(0, int(time.time() - float(hb.get('checked_ts'))))
        except Exception:
            age = None
        ping['age_seconds'] = age
    if ping is None:
        with _tinc_lock:
            ping_hit = _ping_cache.get(net_id)
        if ping_hit:
            ping = dict(ping_hit[1])
            ping['age_seconds'] = int(max(0, time.time() - ping_hit[0]))
        else:
            ping = {
                'target': net_cfg.get('gateway', ''), 'ok': False, 'sent': 0,
                'received': 0, 'loss': 100, 'rtt_avg_ms': None,
                'error': '等待后台心跳检查', 'age_seconds': None,
            }
    admin = bool(probe.get('admin', False))

    checks = []
    svc_running = bool(svc.get('exists')) and str(svc.get('state', '')).lower() == 'running'
    if svc_running:
        svc_detail = '%s 正在运行' % net_cfg['service']
    elif not svc.get('exists'):
        svc_detail = '服务 %s 未注册' % net_cfg['service']
    else:
        svc_detail = '服务状态：%s' % svc.get('state', '未知')
    checks.append({'key': 'service', 'label': 'tinc 服务运行中', 'ok': svc_running, 'detail': svc_detail})

    adapter_up = bool(adapter.get('exists')) and str(adapter.get('status', '')).lower() == 'up'
    adapter_detail = ('%s：%s' % (adapter.get('name', net_cfg['interface']), adapter.get('status'))) if adapter.get('exists') else '未找到网卡 %s' % net_cfg['interface']
    checks.append({'key': 'adapter', 'label': '虚拟网卡 %s 已连接' % net_cfg['interface'], 'ok': adapter_up, 'detail': adapter_detail})

    exp_ip = net_cfg.get('expected_ip')
    exp_prefix = net_cfg.get('expected_prefix')
    ip_ok = False
    try:
        ip_ok = any(str(x.get('ip')) == str(exp_ip) and int(x.get('prefix', 0) or 0) == int(exp_prefix) for x in ipv4)
    except Exception:
        ip_ok = False
    addr_text = ', '.join(['%s/%s' % (x.get('ip'), x.get('prefix')) for x in ipv4 if x.get('ip')]) or '无 IPv4 地址'
    checks.append({'key': 'ip', 'label': 'VPN 地址为 %s/%s' % (exp_ip, exp_prefix), 'ok': ip_ok, 'detail': addr_text})

    exp_subnet = net_cfg.get('expected_subnet')
    route_ok = any(str(r.get('destination', '')).lower() == str(exp_subnet).lower() for r in routes)
    checks.append({'key': 'route', 'label': '路由 %s 存在' % exp_subnet, 'ok': route_ok,
                   'detail': ('路由表含 %s' % exp_subnet) if route_ok else '未找到目标网段路由'})

    hb_ok = bool(hb.get('ok'))
    hb_detail = str(hb.get('detail') or hb.get('label') or '等待后台心跳首次检查')
    if hb.get('checked_at'):
        hb_detail += '（心跳时间 %s）' % hb.get('checked_at')
    checks.append({'key': 'heartbeat', 'label': '与主机连接（后台心跳）', 'ok': hb_ok, 'detail': hb_detail})

    all_ok = all(c['ok'] for c in checks)
    if probe_missing:
        level, label = 'error', '探测失败'
    elif not svc.get('exists'):
        level, label = 'stopped', '服务未注册'
    elif not svc_running:
        level, label = 'stopped', '已停止'
    elif all_ok:
        level, label = 'healthy', '正常'
    else:
        level, label = 'degraded', '部分异常'

    log_path = _resolve_log_path(net_cfg, svc)
    tinc_log = read_log_tail(log_path, max_lines=60)

    return {
        'time': time.strftime('%Y-%m-%d %H:%M:%S'),
        'net': net_id,
        'networks': [{'id': k, 'label': v.get('label', k)} for k, v in nets.items()],
        'config': {
            'interface': net_cfg.get('interface'),
            'expected_ip': net_cfg.get('expected_ip'),
            'expected_prefix': net_cfg.get('expected_prefix'),
            'expected_subnet': net_cfg.get('expected_subnet'),
            'gateway': net_cfg.get('gateway'),
            'service': net_cfg.get('service'),
            'label': net_cfg.get('label', net_id),
        },
        'admin': admin,
        'service': svc,
        'adapter': adapter,
        'ipv4': ipv4,
        'routes': routes,
        'ping': ping,
        'tap_ndis6': _is_ndis6(adapter.get('driver_version', '')),
        'local_only': True,
        'tinc': {
            'remote_skipped': True,
            'version': get_tinc_version(tinc_dir),
            'log': tinc_log,
        },
        'health': {'level': level, 'label': label, 'ok': all_ok, 'checks': checks},
        'heartbeat': hb,
        'errors': errors,
    }
