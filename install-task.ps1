$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File', ('"' + $MyInvocation.MyCommand.Path + '"')) -Verb RunAs
  exit 0
}
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$run = Join-Path $dir 'run-server.ps1'
$cmdArg = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $run + '"'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $cmdArg -WorkingDirectory $dir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId ($env:USERDOMAIN + '\' + $env:USERNAME) -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'TincDashboard' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Output 'Scheduled task TincDashboard installed (runs at logon with highest privileges).'
