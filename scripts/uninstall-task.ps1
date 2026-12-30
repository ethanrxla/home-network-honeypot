$ErrorActionPreference = 'Stop'
Stop-ScheduledTask -TaskName HomeNetworkHoneypot
Unregister-ScheduledTask -TaskName HomeNetworkHoneypot -Confirm:$false
