# -*- coding: utf-8 -*-
"""Onboarding helpers: generate tinc invitations on a Linux hub via SSH and
join a Windows machine to the VPN using an invitation URL."""
import base64
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import time

import paramiko

import collector
from control import is_admin

DEFAULT_HUB_HOST = ''
DEFAULT_HUB_PORT = 22
DEFAULT_HUB_USER = 'root'
DEFAULT_EXPIRE_SECONDS = 10800  # 3 hours (hub-wide InvitationExpire)
MIN_EXPIRE_SECONDS = 300
MAX_EXPIRE_SECONDS = 86400
DEFAULT_IP_START = 10
DEFAULT_IP_END = 240
INVITATION_URL_RE = re.compile(
    r'^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9._-]*):(\d{1,5})/([A-Za-z0-9_-]{48})$')
URL_IN_TEXT_RE = re.compile(r'[A-Za-z0-9._\-\[\]:]+:\d+/[A-Za-z0-9_=-]{16,}')
TOKEN_IN_TEXT_RE = re.compile(r'(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{48}(?![A-Za-z0-9_-])')
WRITE_ACE_MASK = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
TRUSTED_ACL_SIDS = {
    'S-1-5-18',  # NT AUTHORITY\SYSTEM
    'S-1-5-32-544',  # BUILTIN\Administrators
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',  # TrustedInstaller
}
NODE_RE = re.compile(r'^[A-Za-z0-9_]{1,32}$')
NET_RE = re.compile(r'^[A-Za-z0-9_]{1,32}$')
HOST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$')
USER_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
FP_RE = re.compile(r'^SHA256:[A-Za-z0-9+/]{43}$')
PS_PREFIX = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
RSA_BLOCK_PRIV_BEGIN = '#TINC-ONBOARD-RSA-PRIV-BEGIN'
RSA_BLOCK_PRIV_END = '#TINC-ONBOARD-RSA-PRIV-END'
RSA_BLOCK_PUB_BEGIN = '#TINC-ONBOARD-RSA-PUB-BEGIN'
RSA_BLOCK_PUB_END = '#TINC-ONBOARD-RSA-PUB-END'
ONBOARD_PENDING_DIR = 'onboard-pending'
HUB_HOOK_NAME = 'invitation-accepted'
HUB_HOOK_SCRIPT = (
    '#!/bin/sh\n'
    '# TincDashboard onboarding hook v1: install the staged per-node RSA public key\n'
    '# into the newly created hosts/<node> file during tinc invitation acceptance.\n'
    '\n'
    'NODE="${NODE:-}"\n'
    'case "$NODE" in\n'
    "  ''|*[!A-Za-z0-9_]*) exit 1 ;;\n"
    'esac\n'
    '[ "${#NODE}" -le 32 ] || exit 1\n'
    '\n'
    'CONF=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) || exit 1\n'
    'PENDING="$CONF/onboard-pending"\n'
    'PUB="$PENDING/$NODE.pub"\n'
    'HOSTFILE="$CONF/hosts/$NODE"\n'
    '\n'
    '[ -d "$PENDING" ] || exit 0\n'
    '[ -f "$PUB" ] && [ ! -L "$PUB" ] || exit 0\n'
    '[ -d "$CONF/hosts" ] && [ ! -L "$CONF/hosts" ] || exit 1\n'
    '[ -f "$HOSTFILE" ] && [ ! -L "$HOSTFILE" ] || exit 1\n'
    '\n'
    "if ! grep -q 'BEGIN RSA PUBLIC KEY' \"$HOSTFILE\" 2>/dev/null; then\n"
    '  TMP="$CONF/hosts/.onboard-rsa.$NODE.$$"\n'
    '  trap \'rm -f "$TMP"\' EXIT HUP INT TERM\n'
    '  umask 077\n'
    '  cat "$HOSTFILE" > "$TMP" || exit 1\n'
    '  printf "\\n" >> "$TMP" || exit 1\n'
    '  cat "$PUB" >> "$TMP" || exit 1\n'
    '  chmod 644 "$TMP" || exit 1\n'
    '  mv -f "$TMP" "$HOSTFILE" || exit 1\n'
    '  trap - EXIT HUP INT TERM\n'
    'fi\n'
    'rm -f "$PUB"\n'
    'exit 0\n'
)
HUB_HOOK_SHA256 = hashlib.sha256(HUB_HOOK_SCRIPT.encode('utf-8')).hexdigest()


def redact(text, limit=1200):
    s = str(text or '')
    s = URL_IN_TEXT_RE.sub('<invitation-url>', s)
    s = TOKEN_IN_TEXT_RE.sub('<invitation-token>', s)
    s = s.replace('\r\n', '\n').replace('\r', '\n').strip()
    if len(s) > limit:
        s = s[:limit] + '…'
    return s


def _is_local_windows_path(path):
    p = str(path or '').strip().strip('"')
    if not p or any(ord(ch) < 32 for ch in p):
        return False
    if p.startswith('\\\\') or p.startswith('//'):
        return False
    drive, rest = os.path.splitdrive(p)
    if not drive or not rest or not os.path.isabs(p):
        return False
    return True


def _int_or(value, default):
    try:
        return int(value)
    except Exception:
        return default


def onboarding_defaults(config):
    ob = config.get('onboarding') if isinstance(config.get('onboarding'), dict) else {}

    def sval(key, default):
        v = ob.get(key)
        return str(v).strip() if v is not None and str(v).strip() else default

    expire = _int_or(ob.get('invite_expire_seconds'), DEFAULT_EXPIRE_SECONDS)
    if not (MIN_EXPIRE_SECONDS <= expire <= MAX_EXPIRE_SECONDS):
        expire = DEFAULT_EXPIRE_SECONDS
    port = _int_or(ob.get('hub_port'), DEFAULT_HUB_PORT)
    if not (1 <= port <= 65535):
        port = DEFAULT_HUB_PORT
    ip_start = _int_or(ob.get('ip_start'), DEFAULT_IP_START)
    ip_end = _int_or(ob.get('ip_end'), DEFAULT_IP_END)
    if not (2 <= ip_start <= 254):
        ip_start = DEFAULT_IP_START
    if not (2 <= ip_end <= 254) or ip_end < ip_start:
        ip_end = max(ip_start, DEFAULT_IP_END)
    return {
        'hub_host': sval('hub_host', DEFAULT_HUB_HOST),
        'hub_port': port,
        'hub_user': sval('hub_user', DEFAULT_HUB_USER),
        'remote_net': sval('remote_net', str(config.get('default_net') or 'example_vpn')),
        'remote_confdir': sval('remote_confdir', ''),
        'invite_expire_seconds': expire,
        'ip_start': ip_start,
        'ip_end': ip_end,
    }


def _network_meta(config, net):
    if not isinstance(net, str) or not NET_RE.match(net):
        raise ValueError('网络名不合法')
    nets = config.get('networks') if isinstance(config.get('networks'), dict) else {}
    net_cfg = nets.get(net)
    if not isinstance(net_cfg, dict):
        raise ValueError('配置中没有网络：%s' % net)
    subnet_text = str(net_cfg.get('expected_subnet') or '10.0.0.0/24')
    try:
        network = ipaddress.ip_network(subnet_text, strict=False)
    except Exception:
        raise ValueError('配置的 VPN 网段不合法：%s' % subnet_text)
    if network.version != 4 or network.prefixlen != 24:
        raise ValueError('当前入网流程仅支持 /24 IPv4 网段，配置为 %s' % subnet_text)
    gateway = str(net_cfg.get('gateway') or '').strip()
    try:
        gw_ip = ipaddress.ip_address(gateway)
    except Exception:
        gw_ip = None
    prefix = int(net_cfg.get('expected_prefix') or 24)
    if not (1 <= prefix <= 32):
        prefix = 24
    mask = str(ipaddress.IPv4Network('0.0.0.0/%d' % prefix).netmask)
    octets = str(network.network_address).split('.')
    dotted_prefix = '.'.join(octets[:3]) + '.'
    return {
        'net': net,
        'network': network,
        'gateway': str(gw_ip) if gw_ip is not None else '',
        'gateway_ip': gw_ip,
        'prefix': prefix,
        'mask': mask,
        'dotted_prefix': dotted_prefix,
        'net_cfg': net_cfg,
    }


def detect_tinc_dir(config, override=''):
    def valid(path):
        if not path:
            return ''
        try:
            raw = str(path).strip().strip('"')
            if not _is_local_windows_path(raw):
                return ''
            p = os.path.abspath(os.path.expanduser(raw))
        except Exception:
            return ''
        if (os.path.isfile(os.path.join(p, 'tinc.exe')) and
                os.path.isfile(os.path.join(p, 'tincd.exe'))):
            return p
        return ''

    v = valid(override)
    if v:
        return v
    v = valid(config.get('tinc_dir') if isinstance(config, dict) else '')
    if v:
        return v
    candidates = []
    for env_name in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432'):
        base = os.environ.get(env_name)
        if base:
            candidates.append(os.path.join(base, 'tinc'))
    for drive in ('C', 'D', 'E', 'F'):
        candidates.append('%s:\\Program Files\\tinc' % drive)
        candidates.append('%s:\\tinc' % drive)
    for exe_name in ('tinc.exe', 'tincd.exe'):
        found = shutil.which(exe_name)
        if found:
            candidates.append(os.path.dirname(found))
    seen = set()
    for c in candidates:
        key = os.path.normcase(os.path.abspath(c))
        if key in seen:
            continue
        seen.add(key)
        v = valid(c)
        if v:
            return v
    return ''


def _run_ps(script, timeout=25, env_extra=None):
    env = os.environ.copy()
    if env_extra:
        for k, v in env_extra.items():
            env[str(k)] = str(v)
    try:
        p = subprocess.run(
            ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
             '-Command', PS_PREFIX + script],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, env=env)
        out = p.stdout.decode('utf-8', errors='replace').lstrip('\ufeff').strip()
        err = p.stderr.decode('utf-8', errors='replace').strip()
        return p.returncode, out, err
    except subprocess.TimeoutExpired:
        return -1, '', 'timeout after %ss' % timeout
    except Exception as exc:
        return -1, '', str(exc)


def _path_tree_admin_only(tinc_dir):
    """Check that tinc_dir and its exe files cannot be modified by non-admin users."""
    if not _is_local_windows_path(tinc_dir):
        return False, '不是本机绝对路径'
    script = (
        "$ErrorActionPreference='Stop'; "
        "$root = $env:TINC_ACL_DIR; "
        "$targets = @($root); "
        "foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\\.(exe|dll)$' })) { $targets += [string]$f.FullName }; "
        "$out = @(); "
        "$cur = ''; try { $cur = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch {}; "
        "$out += [pscustomobject]@{ kind='me'; sid=$cur }; "
        "foreach ($t in $targets) { "
        "  if (-not (Test-Path -LiteralPath $t)) { continue }; "
        "  $acl = Get-Acl -LiteralPath $t; "
        "  $ownerSid = ''; try { $ownerSid = ([System.Security.Principal.NTAccount]$acl.Owner).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $ownerSid = [string]$acl.Owner }; "
        "  $rules = @(); "
        "  foreach ($r in $acl.Access) { "
        "    $sid = ''; try { $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = [string]$r.IdentityReference }; "
        "    $rules += [pscustomobject]@{ sid=$sid; type=[string]$r.AccessControlType; rights=[long]$r.FileSystemRights; propagation=[int]$r.PropagationFlags } "
        "  }; "
        "  $out += [pscustomobject]@{ kind='path'; path=[string]$t; owner=$ownerSid; rules=$rules } "
        "}; "
        "$out | ConvertTo-Json -Depth 6 -Compress"
    )
    code, out, err = _run_ps(script, timeout=20, env_extra={'TINC_ACL_DIR': tinc_dir})
    if code != 0 or not out:
        return False, '无法检查目录权限：' + redact(err or out or ('exit %s' % code), limit=200)
    try:
        data = json.loads(out)
    except Exception:
        return False, '无法解析目录权限信息'
    if not isinstance(data, list):
        data = [data]
    trusted = set(TRUSTED_ACL_SIDS)
    entries = []
    for item in data:
        if not isinstance(item, dict):
            continue
        if item.get('kind') == 'me' and item.get('sid'):
            trusted.add(str(item['sid']))
        elif item.get('kind') == 'path':
            entries.append(item)
    checked = set()
    for e in entries:
        try:
            checked.add(os.path.normcase(os.path.abspath(str(e.get('path') or ''))))
        except Exception:
            pass
    for req in (tinc_dir, os.path.join(tinc_dir, 'tinc.exe'), os.path.join(tinc_dir, 'tincd.exe')):
        if os.path.normcase(os.path.abspath(req)) not in checked:
            return False, '缺少 tinc.exe/tincd.exe 或无法读取其权限'
    for e in entries:
        name = str(e.get('path') or '') or tinc_dir
        owner = str(e.get('owner') or '')
        if owner not in trusted:
            return False, '%s 的所有者不是受信任的管理员或 SYSTEM' % name
        rules = e.get('rules') or []
        if isinstance(rules, dict):
            rules = [rules]
        for rule in rules:
            if not isinstance(rule, dict) or str(rule.get('type')) != 'Allow':
                continue
            try:
                rights = int(rule.get('rights') or 0)
                propagation = int(rule.get('propagation') or 0)
            except Exception:
                continue
            if propagation & 2:  # InheritOnly ACE not effective on this object
                continue
            if (rights & WRITE_ACE_MASK) == 0:
                continue
            sid = str(rule.get('sid') or '')
            if sid not in trusted:
                return False, '%s 向非管理员主体（%s）授予了写权限' % (name, sid)
    return True, ''


def _tap_inventory():
    script = (
        "$ErrorActionPreference = 'SilentlyContinue'; "
        "$all = @(Get-NetAdapter -IncludeHidden | ForEach-Object { [string]$_.Name }); "
        "$taps = @(Get-NetAdapter -IncludeHidden | "
        "Where-Object { $_.InterfaceDescription -match 'TAP-Windows|TAP-Win32|TAP-Win' } | "
        "ForEach-Object { [pscustomobject]@{ name=[string]$_.Name; description=[string]$_.InterfaceDescription; "
        "status=[string]$_.Status; if_index=[int]$_.ifIndex } }); "
        "[pscustomobject]@{ names=$all; taps=$taps } | ConvertTo-Json -Depth 4 -Compress"
    )
    code, out, err = _run_ps(script, timeout=20)
    if code != 0 or not out:
        raise RuntimeError('检测 TAP 网卡失败：' + redact(err or out or ('exit %s' % code)))
    try:
        data = json.loads(out)
    except Exception as exc:
        raise RuntimeError('解析 TAP 网卡信息失败：%s' % exc)

    def as_list(x):
        if x is None:
            return []
        if isinstance(x, list):
            return x
        return [x]

    names = [str(x) for x in as_list(data.get('names')) if x]
    taps = []
    for t in as_list(data.get('taps')):
        if isinstance(t, dict) and t.get('name'):
            taps.append({
                'name': str(t.get('name')),
                'description': str(t.get('description') or ''),
                'status': str(t.get('status') or ''),
                'if_index': _int_or(t.get('if_index'), 0),
            })
    return {'names': names, 'taps': taps}


def _rename_adapter(old_name, new_name):
    script = (
        "$ErrorActionPreference = 'Stop'; "
        "Rename-NetAdapter -Name $env:TINC_OLD_NAME -NewName $env:TINC_NEW_NAME -Confirm:$false -ErrorAction Stop; "
        "Write-Output 'RENAMED'"
    )
    code, out, err = _run_ps(script, timeout=20,
                             env_extra={'TINC_OLD_NAME': old_name, 'TINC_NEW_NAME': new_name})
    if code != 0 or 'RENAMED' not in out:
        raise RuntimeError('重命名 TAP 网卡失败：' + redact(err or out or ('exit %s' % code)))


def _service_state(service):
    script = (
        "$s = Get-Service -Name $env:TINC_SVC -ErrorAction SilentlyContinue; "
        "if ($s) { [string]$s.Status } else { '' }"
    )
    code, out, err = _run_ps(script, timeout=15, env_extra={'TINC_SVC': service})
    return out.strip()


def _wait_service_state(service, expected, timeout=20):
    deadline = time.time() + timeout
    state = _service_state(service)
    while time.time() < deadline:
        if state.lower() == expected.lower():
            return state
        time.sleep(0.7)
        state = _service_state(service)
    return state


def _wait_adapter_ip(adapter, ip, timeout=15):
    script = (
        "$ip = @(Get-NetIPAddress -InterfaceAlias $env:TINC_ADAPTER -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.IPAddress -eq $env:TINC_IP }); "
        "if ($ip.Count -gt 0) { 'IP_OK' } else { 'IP_WAIT' }"
    )
    deadline = time.time() + timeout
    while True:
        code, out, err = _run_ps(script, timeout=10,
                                 env_extra={'TINC_ADAPTER': adapter, 'TINC_IP': str(ip)})
        if out.strip() == 'IP_OK':
            return True
        if time.time() >= deadline:
            return False
        time.sleep(0.8)


def local_info(config):
    net = str(config.get('default_net') or 'example_vpn')
    tinc_dir = detect_tinc_dir(config)
    tinc_version = ''
    if tinc_dir:
        try:
            ver = collector.get_tinc_version(tinc_dir)
            tinc_version = ver.get('short') or ver.get('full') or ''
        except Exception:
            tinc_version = ''
    network_exists = bool(tinc_dir and os.path.isfile(os.path.join(tinc_dir, net, 'tinc.conf')))
    tinc_dir_safe = False
    tinc_dir_safe_reason = ''
    if tinc_dir:
        try:
            tinc_dir_safe, tinc_dir_safe_reason = _path_tree_admin_only(tinc_dir)
        except Exception as exc:
            tinc_dir_safe = False
            tinc_dir_safe_reason = redact(str(exc), limit=200)
    tap_error = ''
    taps = []
    adapter_names = []
    try:
        inv = _tap_inventory()
        taps = inv['taps']
        adapter_names = inv['names']
    except Exception as exc:
        tap_error = redact(str(exc))
    defaults = onboarding_defaults(config)
    return {
        'admin': bool(is_admin()),
        'frozen': bool(getattr(sys, 'frozen', False)),
        'net': net,
        'hub': {
            'host': defaults['hub_host'],
            'port': defaults['hub_port'],
            'user': defaults['hub_user'],
            'net': defaults['remote_net'],
        },
        'defaults': {
            'expire_seconds': defaults['invite_expire_seconds'],
            'expire_hours': round(defaults['invite_expire_seconds'] / 3600.0, 2),
            'ip_start': defaults['ip_start'],
            'ip_end': defaults['ip_end'],
        },
        'local': {
            'tinc_found': bool(tinc_dir),
            'tinc_dir': tinc_dir,
            'tinc_dir_safe': bool(tinc_dir_safe),
            'tinc_dir_safe_reason': tinc_dir_safe_reason,
            'tinc_version': tinc_version,
            'network_exists': network_exists,
            'tap_found': bool(taps),
            'taps': taps,
            'adapter_names': adapter_names,
            'tap_error': tap_error,
        },
    }


class UnknownHostKeyError(Exception):
    def __init__(self, host, key):
        self.host = host
        self.key_type = key.get_name()
        raw = key.asbytes()
        self.fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode('ascii').rstrip('=')
        self.fingerprint_md5 = ':'.join('%02x' % b for b in key.get_fingerprint())
        super().__init__('unknown host key')


class _HostKeyPolicy(paramiko.MissingHostKeyPolicy):
    def __init__(self, trust_fp=''):
        self.trust_fp = trust_fp or ''
        self.accepted = None

    def missing_host_key(self, client, hostname, key):
        raw = key.asbytes()
        fp = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode('ascii').rstrip('=')
        if self.trust_fp and secrets.compare_digest(fp, self.trust_fp):
            client.get_host_keys().add(hostname, key.get_name(), key)
            self.accepted = (hostname, key)
            return
        raise UnknownHostKeyError(hostname, key)


def _load_private_key(key_path, passphrase):
    path = os.path.expanduser(str(key_path or '').strip().strip('"'))
    if not path:
        raise ValueError('私钥文件不存在：%s' % '（未填写）')
    if not _is_local_windows_path(path):
        raise ValueError('私钥路径必须是本机绝对路径（不支持网络共享路径或相对路径）')
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise ValueError('无法读取私钥文件（不存在或无权限）')
    pw_bytes = passphrase.encode('utf-8') if passphrase else None
    try:
        loader = getattr(paramiko.PKey, 'from_path', None)
        if loader is not None:
            try:
                return loader(path, password=pw_bytes)
            except TypeError as exc:
                if 'password' in str(exc).lower() and 'bytes' in str(exc).lower():
                    return loader(path, password=passphrase)
                raise
        for cls_name in ('Ed25519Key', 'RSAKey', 'ECDSAKey', 'DSSKey'):
            cls = getattr(paramiko, cls_name, None)
            if not cls:
                continue
            try:
                return cls.from_private_key_file(path, password=(passphrase if passphrase else None))
            except Exception:
                continue
        raise ValueError('不支持的私钥格式')
    except Exception as exc:
        msg = redact(str(exc), limit=300)
        low = msg.lower()
        if msg == '不支持的私钥格式':
            raise ValueError('不支持的私钥格式')
        if 'password' in low or 'decrypt' in low or 'encrypted' in low or 'passphrase' in low:
            raise ValueError('无法读取私钥：私钥口令错误或未填写口令')
        raise ValueError('无法读取私钥（格式不支持或文件损坏）：%s' % msg)


def _save_known_host(known_hosts_path, accepted):
    if not known_hosts_path or not accepted:
        return
    hostname, key = accepted
    tmp = known_hosts_path + '.tmp'
    try:
        os.makedirs(os.path.dirname(known_hosts_path), exist_ok=True)
        hk = paramiko.HostKeys()
        if os.path.isfile(known_hosts_path):
            try:
                hk.load(known_hosts_path)
            except Exception:
                pass
        hk.add(hostname, key.get_name(), key)
        hk.save(tmp)
        os.replace(tmp, known_hosts_path)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass


def _default_ssh_key_paths():
    """Existing standard local SSH private keys, in auto-try order."""
    try:
        home = os.path.expanduser('~')
    except Exception:
        home = ''
    if not home:
        return []
    ssh_dir = os.path.join(home, '.ssh')
    out = []
    for name in ('id_ed25519', 'id_ecdsa', 'id_rsa'):
        p = os.path.join(ssh_dir, name)
        try:
            if os.path.islink(p):
                continue
            if os.path.isfile(p) and _is_local_windows_path(p):
                out.append(os.path.abspath(p))
        except Exception:
            continue
    return out


def _connect_ssh_once(host, port, user, password=None, pkey=None,
                      known_hosts_path='', trust_fp=''):
    client = paramiko.SSHClient()
    try:
        client.load_system_host_keys()
    except Exception:
        pass
    if known_hosts_path and os.path.isfile(known_hosts_path):
        try:
            client.get_host_keys().load(known_hosts_path)
        except Exception:
            pass
    policy = _HostKeyPolicy(trust_fp)
    client.set_missing_host_key_policy(policy)
    try:
        client.connect(
            hostname=host, port=port, username=user, password=password, pkey=pkey,
            timeout=10, banner_timeout=15, auth_timeout=15,
            look_for_keys=False, allow_agent=False)
    except UnknownHostKeyError:
        try:
            client.close()
        except Exception:
            pass
        raise
    except paramiko.BadHostKeyException:
        try:
            client.close()
        except Exception:
            pass
        raise RuntimeError('hub 主机密钥与已保存的记录不一致，可能存在中间人攻击或主机已重装；确认无误后删除 known_hosts 中对应记录再重试')
    except paramiko.AuthenticationException:
        try:
            client.close()
        except Exception:
            pass
        raise
    except paramiko.PasswordRequiredException:
        try:
            client.close()
        except Exception:
            pass
        raise RuntimeError('私钥已加密，需要填写私钥口令')
    except (socket.timeout, TimeoutError):
        try:
            client.close()
        except Exception:
            pass
        raise RuntimeError('连接 hub 超时，请检查地址、端口和网络')
    except Exception as exc:
        try:
            client.close()
        except Exception:
            pass
        msg = redact(str(exc))
        if 'encrypted' in msg.lower() or 'password' in msg.lower():
            raise RuntimeError('SSH 登录失败：私钥口令错误或需要口令')
        raise RuntimeError('SSH 连接失败：' + msg)
    if policy.accepted:
        _save_known_host(known_hosts_path, policy.accepted)
    return client


def _connect_ssh(host, port, user, auth, password='', key_path='', passphrase='',
                 known_hosts_path='', trust_fp=''):
    if auth == 'password':
        if not password:
            raise ValueError('请输入 SSH 密码')
        try:
            return _connect_ssh_once(host, port, user, password=password,
                                     known_hosts_path=known_hosts_path, trust_fp=trust_fp)
        except paramiko.AuthenticationException:
            raise RuntimeError('SSH 登录失败：账号、密码或私钥不正确')
    if auth != 'key':
        raise ValueError('不支持的登录方式')

    entered = str(key_path or '').strip().strip('"')
    if entered:
        pkey = _load_private_key(entered, passphrase)
        try:
            return _connect_ssh_once(host, port, user, pkey=pkey,
                                     known_hosts_path=known_hosts_path, trust_fp=trust_fp)
        except paramiko.AuthenticationException:
            raise RuntimeError('SSH 登录失败：账号、密码或私钥不正确')

    candidates = _default_ssh_key_paths()
    if not candidates:
        ssh_dir = os.path.join(os.path.expanduser('~'), '.ssh')
        raise ValueError('未找到本机默认 SSH 私钥（%s 下的 id_ed25519、id_ecdsa、id_rsa）；请填写私钥文件路径或改用密码登录' % ssh_dir)
    auth_failed = []
    load_errors = []
    for path in candidates:
        try:
            pkey = _load_private_key(path, passphrase)
        except Exception as exc:
            load_errors.append('%s：%s' % (os.path.basename(path), redact(str(exc), limit=120)))
            continue
        try:
            return _connect_ssh_once(host, port, user, pkey=pkey,
                                     known_hosts_path=known_hosts_path, trust_fp=trust_fp)
        except paramiko.AuthenticationException:
            auth_failed.append(os.path.basename(path))
            continue
    tried = '、'.join(os.path.basename(p) for p in candidates)
    if auth_failed:
        extra = ('；' + '；'.join(load_errors)) if load_errors else ''
        raise RuntimeError('SSH 登录失败：已自动尝试本机默认私钥（%s），但 hub 均未接受%s；请填写正确的私钥文件路径或改用密码登录' % (tried, extra))
    raise ValueError('无法读取本机默认私钥（%s）：%s' % (tried, '；'.join(load_errors)))


def _exec_sh(client, script, timeout=25):
    channel = None
    try:
        channel = client.get_transport().open_session(timeout=timeout)
        channel.settimeout(timeout)
        channel.exec_command('/bin/sh -c ' + shlex.quote(script))
        stdout = channel.makefile('rb')
        stderr = channel.makefile_stderr('rb')
        out = stdout.read()
        err = stderr.read()
        rc = channel.recv_exit_status()
        return rc, out.decode('utf-8', errors='replace'), err.decode('utf-8', errors='replace')
    except Exception as exc:
        return -1, '', str(exc)
    finally:
        if channel is not None:
            try:
                channel.close()
            except Exception:
                pass


def _probe_hub(client, net, conf_override=''):
    script = (
        'NET=' + shlex.quote(net) + '\n'
        'CONF_OVERRIDE=' + shlex.quote(conf_override or '') + '\n'
        'OS=$(uname -s 2>/dev/null || echo unknown)\n'
        'UID=$(id -u 2>/dev/null || echo -1)\n'
        'T=""\n'
        'if command -v tinc >/dev/null 2>&1; then\n'
        '  T=$(command -v tinc)\n'
        'else\n'
        '  for p in /usr/sbin/tinc /usr/local/sbin/tinc /sbin/tinc /usr/bin/tinc /usr/local/bin/tinc; do\n'
        '    if [ -x "$p" ]; then T="$p"; break; fi\n'
        '  done\n'
        'fi\n'
        'VERSION=""\n'
        'INVITE="no"\n'
        'if [ -n "$T" ]; then\n'
        '  VERSION=$("$T" --version 2>&1 | head -n 1)\n'
        '  if "$T" --help 2>&1 | grep -q "invite"; then INVITE="yes"; fi\n'
        'fi\n'
        'CONF=""\n'
        'if [ -n "$CONF_OVERRIDE" ] && [ -f "$CONF_OVERRIDE/tinc.conf" ]; then\n'
        '  CONF="$CONF_OVERRIDE"\n'
        'else\n'
        '  for base in /etc/tinc /usr/local/etc/tinc /opt/tinc/etc/tinc /opt/tinc/etc; do\n'
        '    if [ -f "$base/$NET/tinc.conf" ]; then CONF="$base/$NET"; break; fi\n'
        '  done\n'
        'fi\n'
        'STRICT=""\n'
        'TUNNEL=""\n'
        'if [ -n "$T" ] && [ -n "$CONF" ]; then\n'
        '  STRICT=$("$T" -n "$NET" get StrictSubnets 2>/dev/null | head -n 1 || true)\n'
        '  TUNNEL=$("$T" -n "$NET" get TunnelServer 2>/dev/null | head -n 1 || true)\n'
        'fi\n'
        'printf "OS=%s\\n" "$OS"\n'
        'printf "UID=%s\\n" "$UID"\n'
        'printf "TINC=%s\\n" "$T"\n'
        'printf "VERSION=%s\\n" "$VERSION"\n'
        'printf "INVITE=%s\\n" "$INVITE"\n'
        'printf "CONF=%s\\n" "$CONF"\n'
        'printf "STRICT=%s\\n" "$STRICT"\n'
        'printf "TUNNEL=%s\\n" "$TUNNEL"\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=25)
    if rc != 0 and not out:
        raise RuntimeError('探测 hub 环境失败：' + redact(err or out or ('exit %s' % rc)))
    info = {}
    for line in out.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            info[k.strip()] = v.strip()
    return info


def _hub_cmd_check(client, tinc, net):
    script = 'T=' + shlex.quote(tinc) + '\nNET=' + shlex.quote(net) + '\n"$T" -n "$NET" pid\n'
    rc, out, err = _exec_sh(client, script, timeout=15)
    if rc != 0:
        raise RuntimeError('hub 上 tinc 控制接口不可用：' + redact(err or out or ('exit %s' % rc)))
    return True


def _ensure_hub_onboard_hook(client, conf):
    b64 = base64.b64encode(HUB_HOOK_SCRIPT.encode('utf-8')).decode('ascii')
    script = (
        'set -e\n'
        'CONF=' + shlex.quote(conf) + '\n'
        'HOOK="$CONF/' + HUB_HOOK_NAME + '"\n'
        'PENDING="$CONF/' + ONBOARD_PENDING_DIR + '"\n'
        'EXPECT=' + shlex.quote(HUB_HOOK_SHA256) + '\n'
        'if [ -L "$HOOK" ] || { [ -e "$HOOK" ] && [ ! -f "$HOOK" ]; }; then echo "HOOK=conflict"; exit 0; fi\n'
        'if [ -f "$HOOK" ]; then\n'
        '  C=$(sha256sum "$HOOK" 2>/dev/null | awk \'{print $1}\')\n'
        '  if [ "$C" != "$EXPECT" ]; then echo "HOOK=conflict"; exit 0; fi\n'
        '  chmod 700 "$HOOK" || exit 1\n'
        '  STATE=ok\n'
        'else\n'
        '  TMP=$(mktemp "$CONF/.invitation-accepted.XXXXXX") || exit 1\n'
        '  trap \'rm -f "$TMP"\' EXIT HUP INT TERM\n'
        '  printf %s ' + shlex.quote(b64) + ' | base64 -d > "$TMP" || exit 1\n'
        '  chmod 700 "$TMP" || exit 1\n'
        '  mv -f "$TMP" "$HOOK" || exit 1\n'
        '  trap - EXIT HUP INT TERM\n'
        '  STATE=installed\n'
        'fi\n'
        'if [ -L "$PENDING" ] || { [ -e "$PENDING" ] && [ ! -d "$PENDING" ]; }; then echo "HOOK=conflict"; exit 0; fi\n'
        'if [ ! -d "$PENDING" ]; then mkdir "$PENDING" || exit 1; fi\n'
        'chmod 700 "$PENDING" || exit 1\n'
        'printf "HOOK=%s\\n" "$STATE"\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=20)
    if rc != 0:
        raise RuntimeError('在 hub 上安装入网兼容脚本失败：' + redact(err or out or ('exit %s' % rc)))
    state = ''
    for line in (out or '').splitlines():
        if line.startswith('HOOK='):
            state = line.split('=', 1)[1].strip()
    if state == 'conflict':
        raise RuntimeError('hub 上已存在不同的 invitation-accepted 脚本或同名路径，为避免覆盖已停止；请管理员检查后再试')
    if state not in ('ok', 'installed'):
        raise RuntimeError('无法确认 hub 入网兼容脚本已就绪：' + redact(err or out or '未知错误'))
    return state


def _set_invitation_expire(client, tinc, net, seconds):
    q_t = shlex.quote(tinc)
    q_n = shlex.quote(net)
    script_get = 'T=' + q_t + '\nNET=' + q_n + '\n"$T" -n "$NET" get InvitationExpire 2>/dev/null || true\n'
    rc, out, err = _exec_sh(client, script_get, timeout=15)
    current = ''
    for line in out.splitlines():
        if line.strip():
            current = line.strip()
    if current == str(int(seconds)):
        return 'unchanged'
    script_set = (
        'T=' + q_t + '\nNET=' + q_n + '\n'
        '"$T" -n "$NET" set InvitationExpire ' + str(int(seconds)) + '\n'
    )
    rc, out, err = _exec_sh(client, script_set, timeout=20)
    if rc != 0:
        raise RuntimeError('设置 hub InvitationExpire 失败：' + redact(err or out or ('exit %s' % rc)))
    script_reload = (
        'T=' + q_t + '\nNET=' + q_n + '\n'
        '"$T" -n "$NET" reload\n'
    )
    rc, out, err = _exec_sh(client, script_reload, timeout=25)
    if rc != 0:
        raise RuntimeError('hub tinc reload 失败：' + redact(err or out or ('exit %s' % rc)))
    return 'set+reload'


def _collect_used_ips(client, tinc, net, conf, dotted_prefix):
    script = (
        'T=' + shlex.quote(tinc) + '\n'
        'NET=' + shlex.quote(net) + '\n'
        'CONF=' + shlex.quote(conf) + '\n'
        '"$T" -n "$NET" dump subnets 2>/dev/null || true\n'
        'for f in "$CONF"/hosts/* "$CONF"/invitations/*; do\n'
        '  [ -f "$f" ] || continue\n'
        '  grep -iE "^[[:space:]]*Subnet[[:space:]]*=" "$f" 2>/dev/null || true\n'
        'done\n'
        'if [ -f "$CONF/onboard-allocations" ]; then\n'
        '  cat "$CONF/onboard-allocations" 2>/dev/null || true\n'
        'fi\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=20)
    used = set()
    if dotted_prefix:
        for m in re.finditer(re.escape(dotted_prefix) + r'(\d{1,3})(?!\d)', out or ''):
            n = int(m.group(1))
            if 0 <= n <= 255:
                used.add(n)
    return used


def _choose_node_ip(requested_ip, meta, used, defaults):
    network = meta['network']
    dotted_prefix = meta['dotted_prefix']
    gateway_ip = meta.get('gateway_ip')
    if requested_ip:
        ip_obj = ipaddress.IPv4Address(requested_ip)
        if ip_obj not in network:
            return '', '节点 IP %s 不在 VPN 网段 %s 内' % (ip_obj, network)
        if ip_obj == network.network_address or ip_obj == network.broadcast_address:
            return '', '节点 IP %s 不能是网络地址或广播地址' % ip_obj
        if gateway_ip is not None and ip_obj == gateway_ip:
            return '', '节点 IP %s 是 hub 网关地址，不能分配给节点' % ip_obj
        if int(str(ip_obj).split('.')[-1]) in used:
            return '', '节点 IP %s 已被占用，请更换一个地址或留空自动分配' % ip_obj
        return str(ip_obj), ''
    for last in range(defaults['ip_start'], defaults['ip_end'] + 1):
        if last in used:
            continue
        ip_obj = ipaddress.IPv4Address(dotted_prefix + str(last))
        if gateway_ip is not None and ip_obj == gateway_ip:
            continue
        if ip_obj == network.network_address or ip_obj == network.broadcast_address:
            continue
        return str(ip_obj), ''
    return '', 'VPN 地址池 %d-%d 已无可用地址' % (defaults['ip_start'], defaults['ip_end'])


def _collect_nodes(client, conf):
    script = (
        'CONF=' + shlex.quote(conf) + '\n'
        'for f in "$CONF"/hosts/*; do\n'
        '  [ -f "$f" ] || continue\n'
        '  b=${f##*/}\n'
        '  printf "%s\\n" "$b"\n'
        'done\n'
        'for f in "$CONF"/invitations/*; do\n'
        '  [ -f "$f" ] || continue\n'
        '  b=${f##*/}\n'
        '  [ ${#b} -eq 24 ] || continue\n'
        '  l=""\n'
        '  IFS= read -r l < "$f" || true\n'
        '  case "$l" in\n'
        '    "Name = "*) printf "PENDING:%s\\n" "${l#Name = }" ;;\n'
        '  esac\n'
        'done\n'
        'if [ -f "$CONF/onboard-allocations" ]; then\n'
        '  while IFS= read -r l || [ -n "$l" ]; do\n'
        '    case "$l" in ""|"#"*) continue ;; esac\n'
        '    n=${l%% *}\n'
        '    [ -n "$n" ] && printf "ALLOCATED:%s\\n" "$n"\n'
        '  done < "$CONF/onboard-allocations"\n'
        'fi\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=20)
    hosts = set()
    pending = set()
    allocated = set()
    for line in (out or '').splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith('PENDING:'):
            pending.add(line[len('PENDING:'):].strip())
        elif line.startswith('ALLOCATED:'):
            allocated.add(line[len('ALLOCATED:'):].strip())
        else:
            hosts.add(line)
    return hosts, pending, allocated


def _remove_pending_pub(client, conf, node):
    if not node or not NODE_RE.match(node):
        return False
    script = (
        'P=' + shlex.quote(conf + '/' + ONBOARD_PENDING_DIR + '/' + node + '.pub') + '\n'
        'rm -f "$P" && echo "PENDING_REMOVED=yes"\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=15)
    return rc == 0 and 'PENDING_REMOVED=yes' in out


def _prepare_invitation_file(client, tinc, conf, node, ip):
    script = (
        'set -e\n'
        'umask 077\n'
        'TINC=' + shlex.quote(tinc) + '\n'
        'CONF=' + shlex.quote(conf) + '\n'
        'NODE=' + shlex.quote(node) + '\n'
        'IP=' + shlex.quote(ip) + '\n'
        'INV_DIR="$CONF/invitations"\n'
        'PENDING="$CONF/' + ONBOARD_PENDING_DIR + '"\n'
        'PUB="$PENDING/$NODE.pub"\n'
        'TMP=""\n'
        'PUBTMP=""\n'
        'NEW=""\n'
        'SUCCESS=0\n'
        'cleanup() {\n'
        '  [ -n "$TMP" ] && rm -rf "$TMP"\n'
        '  [ -n "$PUBTMP" ] && rm -f "$PUBTMP"\n'
        '  [ -n "$NEW" ] && rm -f "$NEW"\n'
        '  if [ "$SUCCESS" != 1 ]; then rm -f "$PUB"; fi\n'
        '}\n'
        'trap cleanup EXIT HUP INT TERM\n'
        'F=""\n'
        'for name in $(ls -t "$INV_DIR" 2>/dev/null); do\n'
        '  [ "${#name}" -eq 24 ] || continue\n'
        '  p="$INV_DIR/$name"\n'
        '  [ -f "$p" ] || continue\n'
        '  [ ! -L "$p" ] || continue\n'
        '  first=""\n'
        '  IFS= read -r first < "$p" || true\n'
        '  if [ "$first" = "Name = $NODE" ]; then F="$p"; break; fi\n'
        'done\n'
        '[ -n "$F" ] || { echo "NO_INVITE_FILE"; exit 11; }\n'
        'chmod 700 "$INV_DIR"\n'
        'chmod 600 "$F"\n'
        'if [ -L "$PENDING" ] || { [ -e "$PENDING" ] && [ ! -d "$PENDING" ]; }; then echo "BAD_PENDING_DIR"; exit 21; fi\n'
        'if [ ! -d "$PENDING" ]; then mkdir "$PENDING" || exit 22; fi\n'
        'chmod 700 "$PENDING" || exit 23\n'
        'find "$PENDING" -maxdepth 1 -type f -name "*.pub" -mtime +3 -delete 2>/dev/null || true\n'
        'find "$PENDING" -maxdepth 1 -type d -name ".gen.*" -mtime +1 -exec rm -rf {} + 2>/dev/null || true\n'
        'TMP=$(mktemp -d "$PENDING/.gen.XXXXXX") || exit 31\n'
        'chmod 700 "$TMP"\n'
        'mkdir "$TMP/hosts" || exit 32\n'
        'chmod 700 "$TMP/hosts" || exit 32\n'
        'printf "Name = %s\\n" "$NODE" > "$TMP/tinc.conf" || exit 33\n'
        'chmod 600 "$TMP/tinc.conf"\n'
        '"$TINC" -c "$TMP" generate-rsa-keys >/dev/null 2>&1 || { echo "RSA_GEN_FAILED"; exit 34; }\n'
        '[ -s "$TMP/rsa_key.priv" ] || { echo "RSA_PRIV_MISSING"; exit 35; }\n'
        '[ -s "$TMP/hosts/$NODE" ] || { echo "RSA_PUB_MISSING"; exit 36; }\n'
        'grep -qx -- "-----BEGIN RSA PRIVATE KEY-----" "$TMP/rsa_key.priv" || { echo "RSA_PRIV_FORMAT"; exit 37; }\n'
        'grep -qx -- "-----END RSA PRIVATE KEY-----" "$TMP/rsa_key.priv" || { echo "RSA_PRIV_FORMAT"; exit 38; }\n'
        'grep -qx -- "-----BEGIN RSA PUBLIC KEY-----" "$TMP/hosts/$NODE" || { echo "RSA_PUB_FORMAT"; exit 39; }\n'
        'grep -qx -- "-----END RSA PUBLIC KEY-----" "$TMP/hosts/$NODE" || { echo "RSA_PUB_FORMAT"; exit 40; }\n'
        'PUBTMP=$(mktemp "$PENDING/.pub.XXXXXX") || exit 41\n'
        'cat "$TMP/hosts/$NODE" > "$PUBTMP" || exit 42\n'
        'chmod 600 "$PUBTMP"\n'
        'mv -f "$PUBTMP" "$PUB" || exit 43\n'
        'PUBTMP=""\n'
        'NEW=$(mktemp "$INV_DIR/.new.XXXXXX") || exit 51\n'
        'chmod 600 "$NEW"\n'
        'if grep -qxF "Subnet = $IP/32" "$F"; then\n'
        '  cat "$F" > "$NEW" || exit 52\n'
        '  SUBNET_STATE=already\n'
        'else\n'
        '  awk -v s="Subnet = $IP/32" \'NR==1 { print; print s; next } { print }\' "$F" > "$NEW" || exit 53\n'
        '  SUBNET_STATE=added\n'
        'fi\n'
        'printf "\\n" >> "$NEW" || exit 54\n'
        'printf "#TINC-ONBOARD-RSA-PRIV-BEGIN\\n" >> "$NEW" || exit 55\n'
        'base64 "$TMP/rsa_key.priv" | sed "/^$/d; s/^/#/" >> "$NEW" || exit 56\n'
        'printf "#TINC-ONBOARD-RSA-PRIV-END\\n" >> "$NEW" || exit 57\n'
        'printf "#TINC-ONBOARD-RSA-PUB-BEGIN\\n" >> "$NEW" || exit 58\n'
        'base64 "$TMP/hosts/$NODE" | sed "/^$/d; s/^/#/" >> "$NEW" || exit 59\n'
        'printf "#TINC-ONBOARD-RSA-PUB-END\\n" >> "$NEW" || exit 60\n'
        'chmod 600 "$NEW"\n'
        'mv -f "$NEW" "$F" || exit 61\n'
        'NEW=""\n'
        'grep -qxF "Subnet = $IP/32" "$F" || exit 62\n'
        'grep -qx "#TINC-ONBOARD-RSA-PRIV-END" "$F" || exit 63\n'
        'grep -qx "#TINC-ONBOARD-RSA-PUB-END" "$F" || exit 64\n'
        'SUCCESS=1\n'
        'echo "INVITE_FILE_UPDATED=yes"\n'
        'printf "SUBNET_STATE=%s\\n" "$SUBNET_STATE"\n'
        'printf "INVITE_FILE=%s\\n" "$F"\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=60)
    if rc != 0 or 'INVITE_FILE_UPDATED=yes' not in out:
        raise RuntimeError('准备入网凭证失败（退出码 %s）：%s' % (rc, redact(err or out)))
    fname = ''
    subnet_state = ''
    for line in (out or '').splitlines():
        if line.startswith('INVITE_FILE='):
            fname = os.path.basename(line[len('INVITE_FILE='):].strip())
        elif line.startswith('SUBNET_STATE='):
            subnet_state = line.split('=', 1)[1].strip()
    if subnet_state not in ('added', 'already'):
        raise RuntimeError('无法确认 hub 邀请文件的 Subnet 写入状态，已取消返回凭证')
    if not re.match(r'^[A-Za-z0-9_-]{24}$', fname):
        raise RuntimeError('无法确认 hub 邀请文件名，已取消返回凭证')
    return fname


ALLOCATION_FILE = 'onboard-allocations'


def _persist_allocation(client, conf, node, ip):
    script = (
        'set -e\n'
        'umask 077\n'
        'ALLOC=' + shlex.quote(conf + '/' + ALLOCATION_FILE) + '\n'
        'NODE=' + shlex.quote(node) + '\n'
        'ENTRY="$NODE ' + str(ip) + '/32"\n'
        'if [ ! -f "$ALLOC" ]; then : > "$ALLOC"; fi\n'
        'chmod 600 "$ALLOC" 2>/dev/null || true\n'
        'if grep -q "^$NODE " "$ALLOC" 2>/dev/null; then\n'
        '  if grep -qxF "$ENTRY" "$ALLOC"; then echo "ALLOCATION_SAVED=yes"; exit 0; fi\n'
        '  echo "NODE_ALREADY_ALLOCATED"; exit 33\n'
        'fi\n'
        'printf "%s\\n" "$ENTRY" >> "$ALLOC" || exit 31\n'
        'grep -qxF "$ENTRY" "$ALLOC" || exit 32\n'
        'echo "ALLOCATION_SAVED=yes"\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=20)
    if rc != 0 or 'ALLOCATION_SAVED=yes' not in out:
        raise RuntimeError('保存 hub 地址分配记录失败（退出码 %s）：%s' % (rc, redact(err or out)))
    return True


def _remove_invitations_for_node(client, conf, node):
    if not node or not NODE_RE.match(node):
        return 0
    script = (
        'INV_DIR=' + shlex.quote(conf + '/invitations') + '\n'
        'NODE=' + shlex.quote(node) + '\n'
        'REMOVED=0\n'
        'for name in $(ls "$INV_DIR" 2>/dev/null); do\n'
        '  [ "${#name}" -eq 24 ] || continue\n'
        '  p="$INV_DIR/$name"\n'
        '  [ -f "$p" ] && [ ! -L "$p" ] || continue\n'
        '  first=""\n'
        '  IFS= read -r first < "$p" || true\n'
        '  if [ "$first" = "Name = $NODE" ]; then rm -f "$p" && REMOVED=$((REMOVED+1)); fi\n'
        'done\n'
        'printf "REMOVED=%s\\n" "$REMOVED"\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=15)
    m = re.search(r'^REMOVED=(\d+)$', out or '', re.M)
    return int(m.group(1)) if m else 0


def _remove_invitation_file(client, conf, filename):
    if not filename or not re.match(r'^[A-Za-z0-9_-]{24}$', filename):
        return False
    script = (
        'F=' + shlex.quote(conf + '/invitations/' + filename) + '\n'
        'rm -f "$F" && echo "INVITE_REMOVED=yes"\n'
    )
    rc, out, err = _exec_sh(client, script, timeout=15)
    return rc == 0 and 'INVITE_REMOVED=yes' in out


def _validate_invite_payload(payload, config):
    if not isinstance(payload, dict):
        raise ValueError('请求格式不正确')
    defaults = onboarding_defaults(config)
    host = str(payload.get('host') or defaults['hub_host']).strip()
    if not HOST_RE.match(host):
        raise ValueError('hub 主机地址不合法')
    port = _int_or(payload.get('port'), defaults['hub_port'])
    if not (1 <= port <= 65535):
        raise ValueError('SSH 端口不合法')
    user = str(payload.get('user') or defaults['hub_user']).strip()
    if not USER_RE.match(user):
        raise ValueError('SSH 用户名不合法')
    auth = str(payload.get('auth') or 'password').strip().lower()
    if auth not in ('password', 'key'):
        raise ValueError('登录方式只能是密码或私钥')
    password = str(payload.get('password') or '')
    if len(password) > 1024:
        raise ValueError('SSH 密码过长')
    key_path = str(payload.get('key_path') or '').strip()
    passphrase = str(payload.get('passphrase') or '')
    if len(key_path) > 1000:
        raise ValueError('私钥路径过长')
    if len(passphrase) > 1024:
        raise ValueError('私钥口令过长')
    trust_fp = str(payload.get('trust_fingerprint') or '').strip()
    if trust_fp and not FP_RE.match(trust_fp):
        raise ValueError('主机密钥指纹格式不正确')
    net = str(payload.get('net') or defaults['remote_net'] or config.get('default_net') or 'example_vpn').strip()
    if not NET_RE.match(net):
        raise ValueError('网络名不合法')
    known_nets = config.get('networks') if isinstance(config.get('networks'), dict) else {}
    if net not in known_nets:
        raise ValueError('配置中没有网络：%s' % net)
    node = str(payload.get('node') or '').strip()
    if node and not NODE_RE.match(node):
        raise ValueError('节点名只能包含字母、数字和下划线（tinc 不支持连字符），最长 32 个字符')
    ip = str(payload.get('ip') or '').strip()
    if ip:
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except Exception:
            raise ValueError('节点 IP 格式不正确，请填写 IPv4 地址（如 10.0.0.50）')
    expire_raw = payload.get('expire_hours')
    if expire_raw is None or str(expire_raw).strip() == '':
        seconds = int(defaults['invite_expire_seconds'])
    else:
        try:
            hours = float(expire_raw)
        except Exception:
            raise ValueError('有效期小时数不合法')
        if not math.isfinite(hours) or hours <= 0:
            raise ValueError('有效期小时数不合法')
        seconds = int(round(hours * 3600))
    if not (MIN_EXPIRE_SECONDS <= seconds <= MAX_EXPIRE_SECONDS):
        raise ValueError('有效期需在 %d 分钟到 %d 小时之间' % (MIN_EXPIRE_SECONDS // 60, MAX_EXPIRE_SECONDS // 3600))
    return {
        'host': host, 'port': port, 'user': user, 'auth': auth, 'password': password,
        'key_path': key_path, 'passphrase': passphrase, 'trust_fp': trust_fp,
        'net': net, 'node': node, 'ip': ip, 'expire_seconds': seconds,
    }


def generate_invite(payload, config, known_hosts_path=''):
    try:
        req = _validate_invite_payload(payload, config)
    except Exception as exc:
        return {'ok': False, 'message': redact(str(exc))}
    try:
        meta = _network_meta(config, req['net'])
    except Exception as exc:
        return {'ok': False, 'message': redact(str(exc))}
    client = None
    try:
        client = _connect_ssh(
            req['host'], req['port'], req['user'], req['auth'],
            password=req['password'], key_path=req['key_path'], passphrase=req['passphrase'],
            known_hosts_path=known_hosts_path, trust_fp=req['trust_fp'])
        defaults = onboarding_defaults(config)
        probe = _probe_hub(client, req['net'], defaults['remote_confdir'])
        if probe.get('OS') != 'Linux':
            return {'ok': False, 'message': 'hub 系统不是 Linux（检测到 %s），当前仅支持 Linux hub' % probe.get('OS', '未知')}
        if probe.get('UID') != '0':
            return {'ok': False, 'message': 'SSH 登录账号不是 root（uid=%s），需要 root 权限生成邀请并 reload hub' % probe.get('UID', '未知')}
        tinc = probe.get('TINC') or ''
        version = probe.get('VERSION') or ''
        if not tinc:
            return {'ok': False, 'message': 'hub 上未找到 tinc 可执行文件'}
        if probe.get('INVITE') != 'yes':
            return {'ok': False, 'message': 'hub 上的 tinc 不支持 invite 命令（%s），需要 1.1pre 系列' % (version or '版本未知')}
        conf = probe.get('CONF') or ''
        if not conf:
            return {'ok': False, 'message': 'hub 上未找到 tinc 配置目录（尝试 /etc/tinc/%s 等）' % req['net']}
        strict = str(probe.get('STRICT') or '').strip().lower()
        tunnel = str(probe.get('TUNNEL') or '').strip().lower()
        if strict in ('yes', 'true', '1') or tunnel in ('yes', 'true', '1'):
            return {'ok': False, 'message': 'hub 启用了 StrictSubnets 或 TunnelServer（安全加固项，建议保持开启）。自动注入 Subnet 的便捷入网与之不兼容，本工具不会自动关闭它们；请由管理员在 hub 上为该节点人工配置 Subnet 后再加入。'}
        _hub_cmd_check(client, tinc, req['net'])
        _ensure_hub_onboard_hook(client, conf)

        hosts, pending, allocated = _collect_nodes(client, conf)
        node = req['node']
        if node:
            if node in hosts or node in pending or node in allocated:
                return {'ok': False, 'message': '节点名 %s 已被占用（已有节点、未使用邀请或入网分配记录），请换一个节点名' % node}
        else:
            for _ in range(20):
                cand = 'win_' + secrets.token_hex(3)
                if cand not in hosts and cand not in pending and cand not in allocated:
                    node = cand
                    break
            if not node:
                return {'ok': False, 'message': '无法生成不冲突的节点名，请手动填写'}

        expire_mode = _set_invitation_expire(client, tinc, req['net'], req['expire_seconds'])

        used = _collect_used_ips(client, tinc, req['net'], conf, meta['dotted_prefix'])
        chosen_ip, ip_error = _choose_node_ip(req['ip'], meta, used, defaults)
        if not chosen_ip:
            return {'ok': False, 'message': ip_error}

        script_invite = (
            'T=' + shlex.quote(tinc) + '\n'
            'NET=' + shlex.quote(req['net']) + '\n'
            '"$T" -n "$NET" invite ' + shlex.quote(node) + '\n'
        )
        rc, out, err = _exec_sh(client, script_invite, timeout=30)
        if rc != 0:
            msg = redact(err or out or ('exit %s' % rc))
            if 'already exists' in msg.lower() or 'already known' in msg.lower():
                return {'ok': False, 'message': '节点名 %s 已存在，请更换节点名' % node}
            return {'ok': False, 'message': 'hub 生成邀请失败：' + msg}
        url = ''
        for token in re.findall(r'\S+', out or ''):
            token = token.strip()
            if INVITATION_URL_RE.match(token):
                url = token
                break
        if not url:
            try:
                _remove_invitations_for_node(client, conf, node)
            except Exception:
                pass
            return {'ok': False, 'message': 'hub 未返回有效的邀请 URL：' + redact(err or out)}
        invite_file = None
        try:
            invite_file = _prepare_invitation_file(client, tinc, conf, node, chosen_ip)
            _persist_allocation(client, conf, node, chosen_ip)
        except Exception as exc:
            try:
                if invite_file:
                    _remove_invitation_file(client, conf, invite_file)
                else:
                    _remove_invitations_for_node(client, conf, node)
                _remove_pending_pub(client, conf, node)
            except Exception:
                pass
            return {'ok': False, 'message': redact(str(exc))}
        return {
            'ok': True,
            'url': url,
            'node': node,
            'ip': chosen_ip,
            'net': req['net'],
            'expire_seconds': req['expire_seconds'],
            'expire_hours': round(req['expire_seconds'] / 3600.0, 2),
            'hub_host': req['host'],
            'expire_mode': expire_mode,
            'message': '入网凭证已生成（节点 %s，IP %s，有效期 %s 小时）' % (
                node, chosen_ip, round(req['expire_seconds'] / 3600.0, 2)),
        }
    except UnknownHostKeyError as exc:
        return {
            'ok': False,
            'code': 'unknown_host_key',
            'message': '首次连接该 hub，需要确认 SSH 主机密钥指纹',
            'host': req['host'],
            'port': req['port'],
            'key_type': exc.key_type,
            'fingerprint': exc.fingerprint,
            'fingerprint_md5': exc.fingerprint_md5,
        }
    except Exception as exc:
        return {'ok': False, 'message': redact(str(exc))}
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def _upsert_conf(text, key, value):
    lines = (text or '').replace('\r\n', '\n').replace('\r', '\n').split('\n')
    out = []
    found = False
    for ln in lines:
        m = re.match(r'^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$', ln)
        if m and m.group(1).lower() == key.lower():
            if not found:
                out.append('%s = %s' % (key, value))
                found = True
            continue
        out.append(ln)
    while out and out[-1] == '':
        out.pop()
    if not found:
        out.append('%s = %s' % (key, value))
    return '\n'.join(out) + '\n'


def _write_text(path, text):
    with open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def _harden_conf_acl(conf_dir):
    try:
        p = subprocess.run(
            ['icacls.exe', conf_dir, '/inheritance:r', '/grant:r',
             '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
        return p.returncode == 0
    except Exception:
        return False


def _save_joined_config(config, net, tinc_dir, adapter, ip, meta):
    path = collector.CONFIG_PATH
    existing = config if isinstance(config, dict) else {}
    new_cfg = {}
    for key in ('host', 'port', 'refresh_interval_ms', 'ping_interval_seconds', 'onboarding'):
        if key in existing:
            new_cfg[key] = existing[key]
    new_cfg.setdefault('host', '127.0.0.1')
    new_cfg.setdefault('port', 8787)
    new_cfg.setdefault('refresh_interval_ms', 3000)
    new_cfg.setdefault('ping_interval_seconds', 30)
    new_cfg['tinc_dir'] = tinc_dir
    new_cfg['default_net'] = net
    net_cfg = {}
    old_nets = existing.get('networks') if isinstance(existing.get('networks'), dict) else {}
    if isinstance(old_nets.get(net), dict):
        net_cfg.update(old_nets[net])
    net_cfg.update({
        'label': net_cfg.get('label') or net,
        'service': 'tinc.' + net,
        'interface': adapter,
        'expected_ip': str(ip),
        'expected_prefix': int(meta['prefix']),
        'expected_subnet': str(meta['network']),
        'gateway': meta['gateway'],
    })
    new_cfg['networks'] = {net: net_cfg}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(new_cfg, f, ensure_ascii=False, indent=2)
        f.write('\n')
    os.replace(tmp, path)
    return new_cfg


def _remove_dir_quiet(path):
    try:
        if os.path.isdir(path):
            shutil.rmtree(path)
    except Exception:
        pass


def _remove_service_quiet(name):
    if not name:
        return True
    try:
        subprocess.run(['sc.exe', 'stop', name], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=15)
    except Exception:
        pass
    time.sleep(0.4)
    try:
        p = subprocess.run(['sc.exe', 'delete', name], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=15)
        if p.returncode == 0:
            return True
    except Exception:
        pass
    return _service_state(name) == ''


def _cleanup_failed_join(service_name, conf_dir, conf_existed_before):
    ok = _remove_service_quiet(service_name)
    if not conf_existed_before:
        _remove_dir_quiet(conf_dir)
    return ok


def _read_log_tail(path, max_bytes=4096):
    try:
        with open(path, 'rb') as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read()
    except Exception:
        return ''
    text = data.decode('utf-8', errors='replace')
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return ''
    return redact('\n'.join(lines[-6:]), limit=700)


def _extract_onboard_rsa_material(text):
    """Extract the per-node RSA key material embedded in an invitation payload.

    The hub appends marker lines to the invitation file; tinc join copies the
    second chunk verbatim into hosts/<hub>. Returns None when no markers exist,
    otherwise {'priv': bytes, 'pub': bytes, 'cleaned': str}.
    """
    text = (text or '').replace('\r\n', '\n').replace('\r', '\n')
    lines = text.split('\n')
    markers = {
        RSA_BLOCK_PRIV_BEGIN: 'priv_begin',
        RSA_BLOCK_PRIV_END: 'priv_end',
        RSA_BLOCK_PUB_BEGIN: 'pub_begin',
        RSA_BLOCK_PUB_END: 'pub_end',
    }
    if not any(ln.strip() in markers for ln in lines):
        return None
    seen = {'priv_begin': 0, 'priv_end': 0, 'pub_begin': 0, 'pub_end': 0}
    chunks = {'priv': [], 'pub': []}
    state = None
    out = []
    for raw in lines:
        s = raw.strip()
        if s in markers:
            kind = markers[s]
            seen[kind] += 1
            if kind == 'priv_begin':
                if state is not None:
                    raise ValueError('入网凭证中的 RSA 密钥块嵌套')
                state = 'priv'
            elif kind == 'priv_end':
                if state != 'priv':
                    raise ValueError('入网凭证中的 RSA 密钥块结束标记不匹配')
                state = None
            elif kind == 'pub_begin':
                if state is not None:
                    raise ValueError('入网凭证中的 RSA 密钥块嵌套')
                state = 'pub'
            else:
                if state != 'pub':
                    raise ValueError('入网凭证中的 RSA 密钥块结束标记不匹配')
                state = None
            continue
        if state is not None:
            if not s:
                continue
            if not s.startswith('#'):
                raise ValueError('入网凭证中的 RSA 密钥块数据格式不正确')
            data = s[1:].strip()
            if not data or not re.match(r'^[A-Za-z0-9+/=]+$', data):
                raise ValueError('入网凭证中的 RSA 密钥块编码不正确')
            chunks[state].append(data)
            continue
        out.append(raw)
    if state is not None or any(v != 1 for v in seen.values()):
        raise ValueError('入网凭证中的 RSA 密钥块标记不完整或重复')
    try:
        priv = base64.b64decode(''.join(chunks['priv']), validate=True)
        pub = base64.b64decode(''.join(chunks['pub']), validate=True)
    except Exception:
        raise ValueError('入网凭证中的 RSA 密钥块编码无效')

    def valid_pem(data, kind):
        if not data or len(data) > 16384 or b'\x00' in data:
            return False
        try:
            t = data.decode('ascii')
        except Exception:
            return False
        begin = '-----BEGIN RSA %s KEY-----' % kind
        end = '-----END RSA %s KEY-----' % kind
        return (t.startswith(begin + '\n') and t.rstrip().endswith(end) and
                t.count(begin) == 1 and t.count(end) == 1)

    if not valid_pem(priv, 'PRIVATE') or not valid_pem(pub, 'PUBLIC'):
        raise ValueError('入网凭证中的 RSA 密钥块内容不合法')
    cleaned = '\n'.join(out).rstrip('\n') + '\n'
    return {'priv': priv, 'pub': pub, 'cleaned': cleaned}


def _replace_rsa_public_block(host_text, pub_pem):
    pub = pub_pem.decode('ascii', errors='strict').strip()
    pattern = re.compile(r'-----BEGIN RSA PUBLIC KEY-----.*?-----END RSA PUBLIC KEY-----', re.S)
    matches = pattern.findall(host_text or '')
    if len(matches) > 1:
        raise ValueError('本机 host 文件中存在多个 RSA 公钥块')
    if len(matches) == 1:
        new_text = pattern.sub(lambda m: pub, host_text, count=1)
    else:
        new_text = (host_text or '').rstrip() + '\n' + pub + '\n'
    if new_text.count('-----BEGIN RSA PUBLIC KEY-----') != 1 or pub not in new_text:
        raise ValueError('写入本机 RSA 公钥失败')
    return new_text


class OnboardMissingRsaError(ValueError):
    pass


def _apply_joined_rsa_material(conf_dir, host_path, host_text):
    hosts_dir = os.path.join(conf_dir, 'hosts')
    rsa_mat = None
    rsa_host_path = ''
    for fname in sorted(os.listdir(hosts_dir)):
        fp = os.path.join(hosts_dir, fname)
        if not os.path.isfile(fp) or os.path.islink(fp):
            continue
        with open(fp, 'r', encoding='utf-8', errors='replace') as f:
            htext = f.read()
        parsed = _extract_onboard_rsa_material(htext)
        if parsed is None:
            continue
        if rsa_mat is not None:
            raise ValueError('入网凭证中存在重复的 RSA 密钥材料块')
        rsa_mat = parsed
        rsa_host_path = fp
    if rsa_mat is None:
        raise OnboardMissingRsaError('入网凭证缺少兼容模式所需的密钥材料（可能由旧版工具生成），请在 hub 上重新生成凭证后再试。')
    same_host = bool(rsa_host_path) and os.path.normcase(os.path.abspath(rsa_host_path)) == os.path.normcase(os.path.abspath(host_path))
    base_self_text = rsa_mat['cleaned'] if same_host else host_text
    new_host_text = _replace_rsa_public_block(base_self_text, rsa_mat['pub'])
    _write_text(host_path, new_host_text.replace('\n', '\r\n'))
    if rsa_host_path and not same_host:
        _write_text(rsa_host_path, rsa_mat['cleaned'].replace('\n', '\r\n'))
    priv_path = os.path.join(conf_dir, 'rsa_key.priv')
    with open(priv_path, 'wb') as f:
        f.write(rsa_mat['priv'])
    inv_data = os.path.join(conf_dir, 'invitation-data')
    if os.path.exists(inv_data):
        os.remove(inv_data)
    priv_norm = os.path.normcase(os.path.abspath(priv_path))
    for root, dirs, files in os.walk(conf_dir):
        for fname in files:
            fp = os.path.join(root, fname)
            if os.path.islink(fp) or not os.path.isfile(fp):
                continue
            if os.path.normcase(os.path.abspath(fp)) == priv_norm:
                continue
            try:
                if os.path.getsize(fp) > 2 * 1024 * 1024:
                    continue
                with open(fp, 'rb') as f:
                    raw = f.read()
            except Exception:
                continue
            if b'#TINC-ONBOARD-RSA-' in raw or b'BEGIN RSA PRIVATE KEY' in raw:
                raise ValueError('清理入网私钥材料失败：%s 中仍残留敏感内容' % os.path.relpath(fp, conf_dir))
    return True


def _join_result_ok(returncode, combined_output, conf_exists):
    """tinc 1.1pre17 on Windows returns exit code 1 after a successful join."""
    if not conf_exists:
        return False
    if returncode not in (0, 1):
        return False
    return 'Invitation successfully accepted.' in (combined_output or '')


def _conf_dir_in_use(conf_dir):
    if not os.path.exists(conf_dir):
        return False
    if not os.path.isdir(conf_dir):
        return True
    if os.path.isfile(os.path.join(conf_dir, 'tinc.conf')):
        return True
    try:
        return len(os.listdir(conf_dir)) > 0
    except Exception:
        return True


def join_vpn(payload, config):
    if not isinstance(payload, dict):
        return {'ok': False, 'message': '请求格式不正确'}
    url = str(payload.get('url') or '').strip()
    if not url or len(url) > 300 or any(ch.isspace() for ch in url):
        return {'ok': False, 'code': 'invalid_invite', 'message': '入网凭证格式不正确（应为一整串不含空格的 URL）'}
    m = INVITATION_URL_RE.match(url)
    if not m:
        return {'ok': False, 'code': 'invalid_invite', 'message': '入网凭证格式不正确（应类似 host:port/keyhashcookie）'}
    try:
        port = int(m.group(1))
    except Exception:
        port = 0
    if not (1 <= port <= 65535):
        return {'ok': False, 'code': 'invalid_invite', 'message': '入网凭证端口不合法'}
    net = str(payload.get('net') or config.get('default_net') or 'example_vpn').strip()
    try:
        meta = _network_meta(config, net)
    except Exception as exc:
        return {'ok': False, 'message': redact(str(exc))}
    if not is_admin():
        return {
            'ok': False,
            'code': 'need_admin',
            'message': '加入 VPN 需要管理员权限：请关闭本程序后右键 TincDashboard.exe 选择“以管理员身份运行”，或双击 exe 后允许 UAC 提权。',
        }
    override = str(payload.get('tinc_dir') or '').strip()
    tinc_dir = detect_tinc_dir(config, override)
    if not tinc_dir:
        return {
            'ok': False,
            'code': 'tinc_not_found',
            'message': '未找到 tinc.exe 和 tincd.exe。请先在本机安装 tinc，或在“tinc 目录”中填写安装路径（例如 C:\\Program Files\\tinc）。',
        }
    dir_safe, dir_reason = _path_tree_admin_only(tinc_dir)
    if not dir_safe:
        return {
            'ok': False,
            'code': 'unsafe_tinc_dir',
            'message': 'tinc 目录权限不安全（%s）。普通用户可能替换 tinc.exe/tincd.exe 或读取私钥，已拒绝执行；请由管理员将 tinc 移到受保护的 Program Files 目录，或收紧该目录 ACL（仅 SYSTEM 与 Administrators 可写）后重试。' % dir_reason,
        }
    tinc_exe = os.path.join(tinc_dir, 'tinc.exe')
    tincd_exe = os.path.join(tinc_dir, 'tincd.exe')
    conf_dir = os.path.join(tinc_dir, net)
    if _conf_dir_in_use(conf_dir):
        return {
            'ok': False,
            'code': 'already_joined',
            'message': '本机已存在 %s 的配置目录或文件（%s）。为避免覆盖密钥，本次不会继续；如需重新加入，请先手动备份并移除该目录。' % (net, conf_dir),
        }
    service_name = 'tinc.' + net
    existing_state = _service_state(service_name)
    if existing_state:
        return {
            'ok': False,
            'code': 'service_exists',
            'message': '本机已存在服务 %s（状态：%s），本次不会覆盖；请先手动处理该服务。' % (service_name, existing_state),
        }
    stage = 'detect_tap'
    conf_existed_before = os.path.exists(conf_dir)
    try:
        inv = _tap_inventory()
        taps = inv['taps']
        names = inv['names']
        if not taps:
            return {
                'ok': False,
                'code': 'no_tap',
                'message': '未找到 TAP-Windows 网卡。请先手动安装 tinc 的 TAP 驱动并创建 TAP 网卡，再重试加入。',
            }
        name_set = set(names)
        tap_by_name = {t['name']: t for t in taps}
        nets_cfg = config.get('networks') if isinstance(config.get('networks'), dict) else {}
        net_cfg = nets_cfg.get(net) if isinstance(nets_cfg.get(net), dict) else {}
        preferred = str(net_cfg.get('interface') or '').strip()
        if not re.match(r'^[A-Za-z0-9_]{1,32}$', preferred):
            preferred = 'tinc_vpn'
        adapter = ''
        if preferred in tap_by_name:
            adapter = preferred
        elif preferred not in name_set:
            _rename_adapter(taps[0]['name'], preferred)
            adapter = preferred
        else:
            for cand in (preferred + '_adrs', preferred + '_tinc', 'tinc_adrs', 'tinc_vpn'):
                if cand not in name_set:
                    adapter = cand
                    break
            if not adapter:
                return {'ok': False, 'code': 'no_tap', 'message': 'TAP 网卡名称冲突，无法分配可用的网卡名'}
            _rename_adapter(taps[0]['name'], adapter)
        if not re.match(r'^[A-Za-z0-9_]+$', adapter):
            return {'ok': False, 'code': 'no_tap', 'message': 'TAP 网卡名包含不支持的字符：%s' % adapter}
        stage = 'join'
        try:
            proc = subprocess.run(
                [tinc_exe, '-n', net, 'join'], cwd=tinc_dir,
                input=(url + '\n').encode('utf-8'),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
        except subprocess.TimeoutExpired:
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': 'tinc join 超时（请检查 hub 的 UDP 12350 是否可达）'}
        stage = 'configure'
        conf_path = os.path.join(conf_dir, 'tinc.conf')
        combined_text = (proc.stdout.decode('utf-8', errors='replace') + '\n' +
                         proc.stderr.decode('utf-8', errors='replace'))
        if not _join_result_ok(proc.returncode, combined_text, os.path.isfile(conf_path)):
            out = redact(proc.stdout.decode('utf-8', errors='replace'))
            err = redact(proc.stderr.decode('utf-8', errors='replace'))
            if not conf_existed_before:
                _remove_dir_quiet(conf_dir)
            detail = err or out or ('exit %s' % proc.returncode)
            return {'ok': False, 'code': 'join_failed', 'message': 'tinc join 失败：' + detail}
        with open(conf_path, 'r', encoding='utf-8', errors='replace') as f:
            conf_text = f.read()
        nm = re.search(r'^\s*Name\s*=\s*(\S+)\s*$', conf_text, re.M | re.I)
        if not nm or not NODE_RE.match(nm.group(1)):
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': '加入后的配置缺少合法节点名，已回滚新生成的配置目录'}
        node_name = nm.group(1)
        host_path = os.path.join(conf_dir, 'hosts', node_name)
        if not os.path.isfile(host_path):
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': '加入后的配置缺少本机 host 文件，已回滚新生成的配置目录'}
        with open(host_path, 'r', encoding='utf-8', errors='replace') as f:
            host_text = f.read()
        subnet_match = re.search(r'^\s*Subnet\s*=\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/(\d{1,2})\s*$', host_text, re.M | re.I)
        if not subnet_match:
            _remove_dir_quiet(conf_dir)
            return {
                'ok': False,
                'code': 'invalid_invite',
                'message': '入网凭证中没有包含 VPN 地址（Subnet）信息；请用本 exe 在 hub 上重新生成凭证后再试。',
            }
        try:
            ip_obj = ipaddress.IPv4Address(subnet_match.group(1))
        except Exception:
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': '入网凭证里的 VPN 地址不合法'}
        if ip_obj not in meta['network']:
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': '入网凭证里的 VPN 地址 %s 不在网段 %s 内' % (ip_obj, meta['network'])}
        if meta['gateway'] and str(ip_obj) == meta['gateway']:
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': '入网凭证里的 VPN 地址与网关冲突'}
        if ip_obj in (meta['network'].network_address, meta['network'].broadcast_address):
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': '入网凭证里的 VPN 地址为网络/广播地址'}
        try:
            _apply_joined_rsa_material(conf_dir, host_path, host_text)
        except OnboardMissingRsaError as exc:
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'invalid_invite', 'message': redact(str(exc))}
        except Exception as exc:
            _remove_dir_quiet(conf_dir)
            return {'ok': False, 'code': 'join_failed', 'message': redact(str(exc))}
        acl_ok = _harden_conf_acl(conf_dir)
        conf_text = _upsert_conf(conf_text, 'Interface', adapter)
        conf_text = _upsert_conf(conf_text, 'Port', '12350')
        conf_text = _upsert_conf(conf_text, 'LocalDiscovery', 'yes')
        conf_text = _upsert_conf(conf_text, 'AddressFamily', 'ipv4')
        conf_text = _upsert_conf(conf_text, 'Mode', 'switch')
        _write_text(conf_path, conf_text.replace('\n', '\r\n'))
        up_text = '@echo off\r\nnetsh interface ip set address %s static %s %s\r\nexit /b 0\r\n' % (adapter, ip_obj, meta['mask'])
        down_text = '@echo off\r\nnetsh interface ip set address %s source=dhcp\r\nexit /b 0\r\n' % (adapter,)
        _write_text(os.path.join(conf_dir, 'tinc-up.bat'), up_text)
        _write_text(os.path.join(conf_dir, 'tinc-down.bat'), down_text)
        for placeholder in ('tinc-up.invitation', 'tinc-up'):
            try:
                os.remove(os.path.join(conf_dir, placeholder))
            except Exception:
                pass
        logs_dir = os.path.join(tinc_dir, 'logs')
        os.makedirs(logs_dir, exist_ok=True)
        log_path = os.path.join(logs_dir, net + '.log')
        stage = 'service'
        proc = None
        try:
            proc = subprocess.run(
                [tincd_exe, '-n', net, '--logfile', log_path], cwd=tinc_dir,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        except subprocess.TimeoutExpired:
            proc = None
        state = _wait_service_state(service_name, 'Running', timeout=20)
        if state.lower() != 'running':
            err_text = ''
            if proc is not None:
                err_text = redact(proc.stderr.decode('utf-8', errors='replace') or proc.stdout.decode('utf-8', errors='replace'))
            log_text = _read_log_tail(log_path)
            cleanup_ok = _cleanup_failed_join(service_name, conf_dir, conf_existed_before)
            parts = ['tinc 服务注册/启动未成功（当前状态：%s）。' % (state or '未注册')]
            if err_text:
                parts.append('命令输出：' + err_text)
            if log_text:
                parts.append('日志末尾：' + log_text)
            parts.append('已清理本次创建的服务与配置目录。' if cleanup_ok else '自动清理未完全成功，请手动检查服务 %s 和目录 %s。' % (service_name, conf_dir))
            parts.append('日志文件：' + log_path)
            return {
                'ok': False,
                'code': 'service_failed',
                'message': ' '.join(parts),
            }
        ip_ok = _wait_adapter_ip(adapter, ip_obj, timeout=15)
        warning = ''
        if not ip_ok:
            warning = '服务已运行，但暂未检测到网卡 %s 上的地址 %s（可能仍在初始化或 tinc-up.bat 执行失败）' % (adapter, ip_obj)
        if not acl_ok:
            warning = (warning + '；' if warning else '') + '未能收紧配置目录 ACL，请手动检查权限'
        try:
            _save_joined_config(config, net, tinc_dir, adapter, ip_obj, meta)
        except Exception as exc:
            warning = (warning + '；' if warning else '') + '已启动 VPN，但写入 config.json 失败：' + redact(str(exc))
        return {
            'ok': True,
            'net': net,
            'node': node_name,
            'ip': str(ip_obj),
            'prefix': meta['prefix'],
            'adapter': adapter,
            'tinc_dir': tinc_dir,
            'service': service_name,
            'gateway': meta['gateway'],
            'log_file': log_path,
            'warning': warning,
            'message': '已加入 %s：节点 %s，地址 %s/%s，服务 %s 已运行' % (net, node_name, ip_obj, meta['prefix'], service_name),
        }
    except Exception as exc:
        if stage in ('configure', 'service'):
            _cleanup_failed_join(service_name, conf_dir, conf_existed_before)
        elif stage == 'join' and not conf_existed_before:
            _remove_dir_quiet(conf_dir)
        return {'ok': False, 'code': 'join_failed', 'message': redact(str(exc))}
