[CmdletBinding()]
param([switch]$Approved)
$ErrorActionPreference = 'Stop'
$docker = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin\docker.exe'
$memory = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB
$space = (Get-PSDrive C).Free
$engine = & $docker --context desktop-linux info --format '{{.MemTotal}} {{.NCPU}} {{.ContainersRunning}}'
if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop unavailable' }
$ram, $cores, $running = $engine.Split(' ')
Write-Output ("Windows available {0:N2} GiB, C free {1:N2} GiB, Docker limit {2:N2} GiB" -f ($memory/1GB), ($space/1GB), ([long]$ram/1GB))
if ($memory -lt 12GB -or $space -lt 60GB -or [long]$ram -lt 8GB -or [int]$cores -lt 4 -or [int]$running -ne 0) {
    throw 'Deferred. Need 12 GiB free RAM, 60 GiB disk, 8 GiB Docker RAM, four CPUs and idle Docker.'
}
$free = wsl.exe -d docker-desktop --exec df -Pk /mnt/docker-desktop-disk
if ($LASTEXITCODE -ne 0 -or [long](($free[-1] -split '\s+')[3]) -lt 62914560) { throw 'Docker storage unverified or insufficient' }
$maps = wsl.exe -d docker-desktop --exec cat /proc/sys/vm/max_map_count
if ($LASTEXITCODE -ne 0 -or [long]$maps -lt 262144) { throw 'Docker mapping limit insufficient' }
if (-not $Approved) { Write-Output 'Preflight only. Deployment requires explicit approval.'; return }
Push-Location (Join-Path $PSScriptRoot '..\backend')
try {
    wsl.exe -d Ubuntu-24.04 --exec bash -c 'exec "$HOME/.venvs/traceguard-ai/bin/python" -m wazuh_lab start --approved'
    if ($LASTEXITCODE -ne 0) { throw 'Wazuh startup did not verify. Inspect the private state before retrying.' }
} finally { Pop-Location }
