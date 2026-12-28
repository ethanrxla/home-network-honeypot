$ErrorActionPreference = 'Stop'
if ($env:VIRTUAL_ENV) {
    & "$env:VIRTUAL_ENV\Scripts\python.exe" "$PSScriptRoot/stack.py" start
} else {
    py -3 "$PSScriptRoot/stack.py" start
}
exit $LASTEXITCODE
