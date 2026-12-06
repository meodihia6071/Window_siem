param(
    [string]$Interface = '192.168.56.1',
    [string]$HomeNet = '192.168.56.0/24',
    [string]$SuricataPath = 'C:\Program Files\Suricata\suricata.exe'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$configPath = Join-Path $projectRoot 'config\suricata.yaml'
$logDir = Join-Path $projectRoot 'logs'

$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Suricata live capture needs an elevated PowerShell in this setup. Reopen PowerShell as Administrator, then run this script again.'
}
if (-not (Test-Path -LiteralPath $SuricataPath -PathType Leaf)) {
    throw "Suricata executable not found: $SuricataPath"
}
if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "Project config not found: $configPath"
}

$npcapDll = 'C:\Windows\System32\Npcap\wpcap.dll'
if (-not (Test-Path -LiteralPath $npcapDll -PathType Leaf)) {
    throw "Npcap wpcap.dll not found: $npcapDll"
}
$env:Path = 'C:\Windows\System32\Npcap;' + $env:Path
New-Item -ItemType Directory -Path $logDir -Force | Out-Null

Push-Location $projectRoot
try {
    Write-Host "Starting Suricata on $Interface. EVE output: $logDir\eve.json"
    & $SuricataPath -c $configPath -i $Interface -l $logDir --set "vars.address-groups.HOME_NET=[$HomeNet]" --runmode single -v
    if ($LASTEXITCODE -ne 0) {
        throw "Suricata exited with code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}
