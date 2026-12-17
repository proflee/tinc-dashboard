param(
  [string]$Interface = 'tinc_vpn',
  [string]$Gateway = '10.0.0.1',
  [string]$Service = 'tinc.example_vpn',
  [switch]$SkipPing
)

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---- Windows service: registry(start/path) + .NET ServiceController(state) + sc queryex(pid) ----
$svc = @{ exists = $false; state = 'NotFound'; start_mode = ''; pid = 0; display_name = ''; path_name = ''; error = '' }
try {
  $reg = $null
  try {
    $reg = Get-ItemProperty -LiteralPath ('Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\' + $Service) -ErrorAction Stop
  } catch { $reg = $null }
  if ($reg) {
    $svc.exists = $true
    $svc.state = 'Unknown'
    $startMap = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
    $startCode = -1
    try { $startCode = [int]$reg.Start } catch {}
    if ($startMap.ContainsKey($startCode)) { $svc.start_mode = $startMap[$startCode] }
    try { $svc.path_name = [Environment]::ExpandEnvironmentVariables([string]$reg.ImagePath) } catch {}
    Add-Type -AssemblyName System.ServiceProcess
    $sc = New-Object System.ServiceProcess.ServiceController($Service)
    $svc.state = [string]$sc.Status
    if ($sc.DisplayName) { $svc.display_name = [string]$sc.DisplayName }
    $sc.Dispose()
    try {
      $q = (& sc.exe queryex $Service 2>$null) -join "`n"
      $m = [regex]::Match($q, 'PID\s*:\s*(\d+)')
      if ($m.Success) { $svc.pid = [int]$m.Groups[1].Value }
    } catch {}
  }
} catch {
  $svc.error = [string]$_.Exception.Message
}

# ---- Adapter + IPv4: .NET NetworkInterface (no NetAdapter/NetTCPIP module import) ----
$adapter = @{ exists = $false; name = $Interface; status = ''; description = ''; driver_version = ''; if_index = 0; mac = '' }
$ips = @()
try {
  $nic = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -eq $Interface } | Select-Object -First 1
  if ($nic) {
    $adapter.exists = $true
    $adapter.name = [string]$nic.Name
    $adapter.status = [string]$nic.OperationalStatus
    $adapter.description = [string]$nic.Description
    $rawMac = [string]$nic.GetPhysicalAddress()
    if ($rawMac.Length -eq 12) { $rawMac = ($rawMac -replace '(..)(?=.)', '$1-') }
    $adapter.mac = $rawMac
    $props = $nic.GetIPProperties()
    try { $adapter.if_index = [int]$props.GetIPv4Properties().Index } catch {}
    foreach ($ua in $props.UnicastAddresses) {
      if ($ua.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $stateText = 'Preferred'
        try { if ($ua.DuplicateAddressDetectionState) { $stateText = [string]$ua.DuplicateAddressDetectionState } } catch {}
        $ips += @{ ip = $ua.Address.IPAddressToString; prefix = [int]$ua.PrefixLength; state = $stateText }
      }
    }
    try {
      $classKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}')
      if ($classKey) {
        foreach ($sub in $classKey.GetSubKeyNames()) {
          $k = $classKey.OpenSubKey($sub)
          if ($k -and ([string]$k.GetValue('NetCfgInstanceId') -eq [string]$nic.Id)) {
            $adapter.driver_version = [string]$k.GetValue('DriverVersion')
            break
          }
        }
      }
    } catch {}
  }
} catch {}

# ---- Routes: route.exe print -4 (fast), filtered to this interface's IPv4 ----
$routes = @()
try {
  $myIps = @($ips | ForEach-Object { [string]$_.ip })
  if ($myIps.Count -gt 0) {
    $seen = @{}
    $rowSeen = $false
    $routeLines = @(& route.exe print -4 2>$null)
    foreach ($line in $routeLines) {
      $trim = $line.Trim()
      if ($rowSeen -and $trim -match '^=+$') { break }
      $m = [regex]::Match($line, '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s*$')
      if (-not $m.Success) { continue }
      $rowSeen = $true
      $dest = $m.Groups[1].Value
      $mask = $m.Groups[2].Value
      $gw = $m.Groups[3].Value
      $iface = $m.Groups[4].Value
      $metric = [int]$m.Groups[5].Value
      if ($myIps -notcontains $iface) { continue }
      $maskBytes = [System.Net.IPAddress]::Parse($mask).GetAddressBytes()
      $prefix = 0
      $zeroSeen = $false
      $validMask = $true
      foreach ($b in $maskBytes) {
        for ($i = 7; $i -ge 0; $i--) {
          if (($b -band (1 -shl $i)) -ne 0) {
            if ($zeroSeen) { $validMask = $false }
            $prefix++
          } else {
            $zeroSeen = $true
          }
        }
      }
      if (-not $validMask) { continue }
      $nextHop = '0.0.0.0'
      if ($gw -match '^\d{1,3}(?:\.\d{1,3}){3}$') { $nextHop = $gw }
      $destPrefix = $dest + '/' + $prefix
      $key = $destPrefix + '|' + $nextHop + '|' + $metric
      if ($seen.ContainsKey($key)) { continue }
      $seen[$key] = $true
      $routes += @{ destination = $destPrefix; next_hop = $nextHop; metric = $metric }
    }
    $routes = @($routes | Sort-Object { $_.destination })
  }
} catch {}

# ---- Gateway ping (optional; collector caches the result to limit probe traffic) ----
if ($SkipPing) {
  $pingResult = @{ target = $Gateway; skipped = $true; ok = $false; sent = 0; received = 0; loss = 100; rtt_avg_ms = $null; error = '' }
} else {
  $pingResult = @{ target = $Gateway; ok = $false; sent = 0; received = 0; loss = 100; rtt_avg_ms = $null; error = '' }
  try {
    $p = New-Object System.Net.NetworkInformation.Ping
    $rtts = @()
    $sent = 0
    $recv = 0
    for ($i = 0; $i -lt 3; $i++) {
      $sent++
      try {
        $r = $p.Send($Gateway, 1000)
        if ($r -and $r.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
          $recv++
          $rtts += [double]$r.RoundtripTime
        }
      } catch {}
      if ($i -lt 2) { Start-Sleep -Milliseconds 150 }
    }
    $p.Dispose()
    $avg = $null
    if ($rtts.Count -gt 0) { $avg = [Math]::Round(($rtts | Measure-Object -Average).Average, 1) }
    $loss = 100
    if ($sent -gt 0) { $loss = [int][Math]::Round((($sent - $recv) * 100.0) / $sent) }
    $pingResult = @{ target = $Gateway; ok = ($recv -gt 0); sent = $sent; received = $recv; loss = $loss; rtt_avg_ms = $avg; error = '' }
  } catch {
    $pingResult.error = [string]$_.Exception.Message
  }
}

$out = @{
  admin = $admin
  service = $svc
  adapter = $adapter
  ipv4 = $ips
  routes = $routes
  ping = $pingResult
  collected_at = (Get-Date).ToString('o')
}
$out | ConvertTo-Json -Depth 5 -Compress
