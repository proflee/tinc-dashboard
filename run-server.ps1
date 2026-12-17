$ErrorActionPreference = 'Stop'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$server = Join-Path $dir 'server.py'
$logs = Join-Path $dir 'logs'
New-Item -ItemType Directory -Path $logs -Force | Out-Null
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
$url = 'http://127.0.0.1:' + $port + '/api/logs'
try {
  $probe = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2
  if ($probe.StatusCode -eq 200) {
    Write-Output 'tinc dashboard already running'
    exit 0
  }
} catch {}

$pyCmd = Get-Command py.exe -ErrorAction SilentlyContinue
if ($pyCmd) {
  $file = $pyCmd.Source
  $argList = @('-3', ('"' + $server + '"'))
} else {
  $pyCmd = Get-Command python.exe -ErrorAction Stop
  $file = $pyCmd.Source
  $argList = @(('"' + $server + '"'))
}

$outLog = Join-Path $logs 'server.out.log'
$errLog = Join-Path $logs 'server.err.log'
$p = Start-Process -FilePath $file -ArgumentList $argList -WorkingDirectory $dir -WindowStyle Hidden -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru
Set-Content -LiteralPath (Join-Path $logs 'server.pid') -Value $p.Id -Encoding Ascii

$deadline = (Get-Date).AddSeconds(12)
$ok = $false
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Milliseconds 400
  try {
    $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2
    if ($r.StatusCode -eq 200) { $ok = $true; break }
  } catch {}
}
if ($ok) {
  Write-Output ('tinc dashboard started (pid=' + $p.Id + ') at http://127.0.0.1:' + $port + '/')
} else {
  Write-Output 'ERROR: server failed to start; see logs\server.err.log'
  exit 1
}
