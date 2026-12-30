$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
if (Test-Path -LiteralPath .env) {
    foreach ($line in Get-Content -LiteralPath .env) {
        if ($line -match '^(DRY_RUN|DISCORD_WEBHOOK_(URL|SSH|LAN|MALWARE|STATUS))=(.*)$') {
            [Environment]::SetEnvironmentVariable($Matches[1], $Matches[3].Trim(), 'Process')
        }
    }
}
& .\hnh.exe run
exit $LASTEXITCODE
