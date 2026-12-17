# -*- coding: utf-8 -*-
"""Safe tinc directory detection and ACL checks (shared by collector and onboarding)."""
import json
import os
import shutil
import subprocess
import threading
import time

PS_PREFIX = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
WRITE_ACE_MASK = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
TRUSTED_ACL_SIDS = {
    'S-1-5-18',  # NT AUTHORITY\SYSTEM
    'S-1-5-32-544',  # BUILTIN\Administrators
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',  # TrustedInstaller
}

_auto_lock = threading.Lock()
_auto_cache = {}
AUTO_RECHECK_SECONDS = 15.0
AUTO_POSITIVE_RECHECK_SECONDS = 60.0


def is_local_windows_path(path):
    p = str(path or '').strip().strip('"')
    if not p or any(ord(ch) < 32 for ch in p):
        return False
    if p.startswith('\\\\') or p.startswith('//'):
        return False
    drive, rest = os.path.splitdrive(p)
    if not drive or not rest or not os.path.isabs(p):
        return False
    return True


def valid_tinc_dir(path):
    if not path:
        return ''
    try:
        raw = str(path).strip().strip('"')
        if not is_local_windows_path(raw):
            return ''
        p = os.path.abspath(os.path.expanduser(raw))
    except Exception:
        return ''
    if (os.path.isfile(os.path.join(p, 'tinc.exe')) and
            os.path.isfile(os.path.join(p, 'tincd.exe'))):
        return p
    return ''


def _clean_error(value, limit=200):
    s = str(value or '').replace('\r', ' ').replace('\n', ' ').strip()
    if len(s) > limit:
        s = s[:limit] + '…'
    return s


def _run_ps(script, timeout=20, env_extra=None):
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


def path_tree_admin_only(tinc_dir):
    """Check that tinc_dir and its exe/dll files cannot be modified by non-admin users."""
    if not is_local_windows_path(tinc_dir):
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
        return False, '无法检查目录权限：' + _clean_error(err or out or ('exit %s' % code))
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


def _auto_candidates():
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
    return candidates


def detect_tinc_dir(config, override='', require_safe_auto=True):
    """Resolve tinc dir: override > config.tinc_dir > safe auto-detected candidates."""
    v = valid_tinc_dir(override)
    if v:
        return v
    configured = config.get('tinc_dir') if isinstance(config, dict) else ''
    v = valid_tinc_dir(configured)
    if v:
        return v
    mode = bool(require_safe_auto)
    now = time.time()
    with _auto_lock:
        entry = _auto_cache.get(mode)
        if entry:
            cached = entry.get('path') or ''
            age = now - float(entry.get('checked_ts') or 0)
            if cached:
                if age < AUTO_POSITIVE_RECHECK_SECONDS and valid_tinc_dir(cached):
                    return cached
                if age < AUTO_POSITIVE_RECHECK_SECONDS:
                    _auto_cache.pop(mode, None)
            elif age < AUTO_RECHECK_SECONDS:
                return ''
    seen = set()
    for candidate in _auto_candidates():
        try:
            key = os.path.normcase(os.path.abspath(candidate))
        except Exception:
            continue
        if key in seen:
            continue
        seen.add(key)
        v = valid_tinc_dir(candidate)
        if not v:
            continue
        if require_safe_auto:
            ok, _reason = path_tree_admin_only(v)
            if not ok:
                continue
        with _auto_lock:
            _auto_cache[mode] = {'path': v, 'checked_ts': now}
        return v
    with _auto_lock:
        _auto_cache[mode] = {'path': '', 'checked_ts': now}
    return ''
