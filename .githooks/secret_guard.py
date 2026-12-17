# -*- coding: utf-8 -*-
"""Git hook guard: block committing or pushing local VPN secrets/keys/host addresses.

No secret values are stored in this file. Local values are read at hook time from
config.json and .git/info/secret-denylist.txt (both local-only).
"""
import ipaddress
import json
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CFG_PATH = os.path.join(REPO, 'config.json')
DENYLIST_PATH = os.path.join(REPO, '.git', 'info', 'secret-denylist.txt')

SENSITIVE_PATH_PATTERNS = [
    (re.compile(r'(^|/)config\.json$', re.I), '本地 config.json'),
    (re.compile(r'(^|/)config\.local\.json$', re.I), '本地配置文件'),
    (re.compile(r'(^|/)config\.[^/]*\.local\.json$', re.I), '本地配置文件'),
    (re.compile(r'(^|/)\.env(\.[^/]*)?$', re.I), '环境变量文件'),
    (re.compile(r'\.(priv|pem|key|p12|pfx)$', re.I), '私钥/证书文件'),
    (re.compile(r'(^|/)[^/]*_key$', re.I), '私钥文件'),
    (re.compile(r'(^|/)(id_rsa|id_ed25519|id_ecdsa)(\.[^/]*)?$', re.I), 'SSH 密钥文件'),
    (re.compile(r'(^|/)known_hosts$', re.I), 'SSH known_hosts'),
    (re.compile(r'(^|/)authorized_keys$', re.I), 'SSH authorized_keys'),
    (re.compile(r'(^|/)onboard-allocations$', re.I), '入网分配记录'),
    (re.compile(r'(^|/)(invitations|onboard-pending)(/|$)', re.I), '入网邀请/待处理密钥目录'),
    (re.compile(r'(^|/)logs(/|$)', re.I), '本地日志目录'),
    (re.compile(r'\.(log|pid)$', re.I), '日志/进程文件'),
    (re.compile(r'\.(exe|dll)$', re.I), '可执行文件/动态库（可能内嵌本地配置）'),
]

PRIVATE_KEY_RE = re.compile(r'(?m)^-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----\r?$')
INVITE_RE = re.compile(r'(?<![A-Za-z0-9._-])(?:[A-Za-z0-9][A-Za-z0-9._-]*|\[[0-9A-Fa-f:.]+\]):\d{1,5}/[A-Za-z0-9_-]{48}(?![A-Za-z0-9_-])')
IPV4_RE = re.compile(r'(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])')
ALLOWED_PUBLIC_IPS = {'9.0.0.21'}  # TAP-Windows NDIS6 驱动版本号常量，非主机地址
GENERIC_TOKENS = {
    '127.0.0.1', 'localhost', '0.0.0.0', '::1', 'example_vpn', 'example.net',
    '10.0.0.1', '10.0.0.2', '10.0.0.0', '10.0.0.0/24', '10.0.0.',
    'vpn', 'tinc', 'tap', 'vpn2', 'tinc_vpn', 'tinc.example_vpn',
}


def git(args, input_bytes=None):
    return subprocess.run(['git'] + list(args), cwd=REPO, input=input_bytes,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def git_text(args):
    p = git(args)
    if p.returncode != 0:
        return ''
    return p.stdout.decode('utf-8', 'replace')


def load_tokens():
    tokens = {}

    def add(category, value):
        s = str(value or '').strip()
        low = s.lower()
        if len(s) < 4 or low in GENERIC_TOKENS:
            return
        if low not in tokens:
            tokens[low] = category

    def add_network_tokens(net_value):
        if not isinstance(net_value, str):
            return
        txt = net_value.strip()
        try:
            net = ipaddress.ip_network(txt, strict=False)
            if net.version == 4 and net.prefixlen == 24:
                octets = str(net.network_address).split('.')
                add('config.vpn_subnet_prefix', '.'.join(octets[:3]) + '.')
        except Exception:
            pass

    try:
        with open(CFG_PATH, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
    except Exception:
        cfg = {}
    if isinstance(cfg, dict):
        host = str(cfg.get('host') or '').strip()
        if host.lower() not in ('', '127.0.0.1', 'localhost', '::1'):
            add('config.host', host)
        add('config.default_net', cfg.get('default_net'))
        nets = cfg.get('networks')
        if isinstance(nets, dict):
            for net_name, net in nets.items():
                add('config.network_name', net_name)
                if isinstance(net, dict):
                    for field in ('label', 'service', 'expected_ip', 'expected_subnet', 'gateway'):
                        add('config.' + field, net.get(field))
                    add_network_tokens(net.get('expected_subnet'))
                    add_network_tokens(net.get('expected_ip'))
                    iface = str(net.get('interface') or '').strip()
                    if iface and iface.lower() not in ('vpn2', 'tinc_vpn', 'tap', 'tinc', 'vpn'):
                        add('config.interface', iface)
        ob = cfg.get('onboarding')
        if isinstance(ob, dict):
            add('config.onboarding.hub_host', ob.get('hub_host'))
            add('config.onboarding.remote_net', ob.get('remote_net'))
    try:
        with open(DENYLIST_PATH, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                add('history_denylist', line)
    except Exception:
        pass
    return tokens


def ipv4_class(ip):
    try:
        addr = ipaddress.IPv4Address(ip)
    except Exception:
        return 'ignore'
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        return 'private'
    nets = (
        ipaddress.ip_network('192.0.2.0/24'),
        ipaddress.ip_network('198.51.100.0/24'),
        ipaddress.ip_network('203.0.113.0/24'),
        ipaddress.ip_network('198.18.0.0/15'),
    )
    for net in nets:
        if addr in net:
            return 'doc'
    return 'public'


def check_path(path, violations):
    for rx, label in SENSITIVE_PATH_PATTERNS:
        if rx.search(path):
            violations.append((path, '命中受保护文件名/路径（' + label + '）'))
            return


def check_content(path, data, tokens, violations):
    if b'\0' in data:
        return
    text = data.decode('utf-8', 'replace')
    low = text.lower()
    for token_low, category in tokens.items():
        if token_low in low:
            violations.append((path, '命中本地敏感值保护项（' + category + '）'))
            break
    if PRIVATE_KEY_RE.search(text):
        violations.append((path, '包含私钥 PEM 块'))
    if INVITE_RE.search(text):
        violations.append((path, '包含疑似入网邀请 URL/令牌'))
    for m in IPV4_RE.finditer(text):
        ip = m.group(0)
        if ip in ALLOWED_PUBLIC_IPS:
            continue
        if ipv4_class(ip) == 'public':
            violations.append((path, '包含公网主机 IPv4 地址'))
            break


def report(violations):
    if not violations:
        return 0
    seen = set()
    print('[secret-guard] 已阻止：检测到可能泄露本地密钥、VPN 信息或主机地址的内容', file=sys.stderr)
    for path, reason in violations:
        key = (path, reason)
        if key in seen:
            continue
        seen.add(key)
        print('  - %s: %s' % (path, reason), file=sys.stderr)
    print('  请移除敏感内容后重试；如为误报，请在 .githooks/secret_guard.py 中调整规则。', file=sys.stderr)
    return 1


def run_pre_commit(tokens):
    violations = []
    raw = git(['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'])
    names = [p for p in raw.stdout.decode('utf-8', 'replace').split('\0') if p]
    for path in names:
        check_path(path, violations)
        blob = git(['show', ':' + path])
        if blob.returncode == 0:
            check_content(path, blob.stdout, tokens, violations)
    return report(violations)


def resolve_commit(rev):
    p = git(['rev-parse', '--verify', rev + '^{commit}'])
    if p.returncode != 0:
        return ''
    return p.stdout.decode('ascii', 'replace').strip()


def commits_to_scan():
    commits = []
    zero = '0' * 40
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = parts[:4]
        if local_sha == zero:
            continue
        local_commit = resolve_commit(local_sha)
        if not local_commit:
            continue
        args = ['rev-list', local_commit]
        if remote_sha and remote_sha != zero:
            remote_commit = resolve_commit(remote_sha)
            if remote_commit:
                args += ['--not', remote_commit]
            else:
                args += ['--not', '--remotes']
        else:
            args += ['--not', '--remotes']
        out = git_text(args)
        commits.extend([x for x in out.splitlines() if x])
    result = []
    seen = set()
    for c in commits:
        if c not in seen:
            seen.add(c)
            result.append(c)
    return result


def run_pre_push(tokens):
    violations = []
    for commit in commits_to_scan():
        short = commit[:7]
        raw_files = git(['ls-tree', '-r', '--name-only', '-z', commit])
        files = [p for p in raw_files.stdout.decode('utf-8', 'replace').split('\0') if p]
        for path in files:
            before = len(violations)
            check_path(path, violations)
            blob = git(['show', commit + ':' + path])
            if blob.returncode == 0:
                check_content(path, blob.stdout, tokens, violations)
            if len(violations) > before:
                violations[-1] = (short + ':' + violations[-1][0], violations[-1][1])
    return report(violations)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ''
    tokens = load_tokens()
    if mode == 'pre-commit':
        return run_pre_commit(tokens)
    if mode == 'pre-push':
        return run_pre_push(tokens)
    print('usage: secret_guard.py pre-commit|pre-push', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main())
