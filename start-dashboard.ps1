$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File', ('"' + $MyInvocation.MyCommand.Path + '"')) -Verb RunAs
  exit 0
}
$port = 8787
$cfgPath = Join-Path $dir 'config.json'
if (Test-Path -LiteralPath $cfgPath) {
  try {
    $cfg = Get-Content -LiteralPath $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($cfg.port) {
      $candidate = [int]$cfg.port
      if ($candidate -ge 1 -and $candidate -le 65535) { $port = $candidate }
    }
  } catch {}
}
& (Join-Path $dir 'run-server.ps1')
Start-Process ('http://127.0.0.1:' + $port + '/')
