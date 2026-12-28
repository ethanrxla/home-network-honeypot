$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if (!(Test-Path "$root\hnh.exe")) { throw 'Build hnh.exe first' }
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -WorkingDirectory $root `
    -Argument ('-NoProfile -NonInteractive -File "{0}\run.ps1"' -f $PSScriptRoot)
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
Register-ScheduledTask -TaskName HomeNetworkHoneypot -Action $action -Settings $settings `
    -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) -User $user
Start-ScheduledTask -TaskName HomeNetworkHoneypot
