$ErrorActionPreference = 'Stop'
if ($env:VIRTUAL_ENV) {
    & "$env:VIRTUAL_ENV\Scripts\python.exe" "$PSScriptRoot/stack.py" selftest
} else {
    py -3 "$PSScriptRoot/stack.py" selftest
}
exit $LASTEXITCODE
