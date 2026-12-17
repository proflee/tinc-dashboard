# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_all

PROJECT_DIR = SPECPATH

datas = [
    (os.path.join(PROJECT_DIR, 'static'), 'static'),
    (os.path.join(PROJECT_DIR, 'collect_net.ps1'), '.'),
    (os.path.join(PROJECT_DIR, 'config.example.json'), '.'),
]
local_config = os.path.join(PROJECT_DIR, 'config.json')
if os.path.isfile(local_config):
    datas.append((local_config, '.'))

binaries = []
hiddenimports = ['onboard']
for name in ('paramiko', 'cryptography', 'bcrypt', 'nacl', 'cffi'):
    tmp_ret = collect_all(name)
    datas += tmp_ret[0]
    binaries += tmp_ret[1]
    hiddenimports += tmp_ret[2]

a = Analysis(
    [os.path.join(PROJECT_DIR, 'server.py')],
    pathex=[PROJECT_DIR],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='TincDashboard',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
