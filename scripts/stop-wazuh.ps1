$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..\backend')
try {
    wsl.exe -d Ubuntu-24.04 --exec bash -c 'exec "$HOME/.venvs/traceguard-ai/bin/python" -m wazuh_lab stop'
    if ($LASTEXITCODE -ne 0) { throw 'Unable to confirm project shutdown' }
} finally { Pop-Location }
