# -*- coding: utf-8 -*-
"""Application-level settings for the local tinc dashboard."""
import json
import os
import socket

APP_VERSION = '0.2.0'
DEFAULT_PORT = 8787
MIN_PORT = 1
MAX_PORT = 65535


def configured_port(config, fallback=DEFAULT_PORT):
    raw = config.get('port', fallback) if isinstance(config, dict) else fallback
    try:
        port = int(raw)
    except Exception:
        return int(fallback)
    if MIN_PORT <= port <= MAX_PORT:
        return port
    return int(fallback)


def validate_port(value):
    if isinstance(value, bool):
        raise ValueError('端口必须是 1–65535 的整数')
    if isinstance(value, int):
        port = value
    elif isinstance(value, str) and value.strip().isdigit():
        port = int(value.strip())
    else:
        raise ValueError('端口必须是 1–65535 的整数')
    if not (MIN_PORT <= port <= MAX_PORT):
        raise ValueError('端口必须在 1–65535 之间')
    return port


def port_available(host, port):
    h = str(host or '127.0.0.1').strip()
    if h.startswith('[') and h.endswith(']'):
        h = h[1:-1]
    if h in ('', 'localhost'):
        h = '127.0.0.1'
    family = socket.AF_INET6 if ':' in h else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if os.name == 'nt' and hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((h, int(port)))
        return True, ''
    except OSError as exc:
        return False, str(exc)
    finally:
        sock.close()


def save_config_port(config_path, config, port):
    port = validate_port(port)
    data = dict(config) if isinstance(config, dict) else {}
    data['port'] = port
    path = os.path.abspath(config_path)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write('\n')
    os.replace(tmp, path)
    return data
