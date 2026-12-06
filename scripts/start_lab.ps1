param(
    [switch]$Preview
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$pythonPath = Join-Path $projectRoot '.venv\Scripts\python.exe'
$sensorScript = Join-Path $PSScriptRoot 'run_windows_sensor.ps1'
$suricataPath = 'C:\Program Files\Suricata\suricata.exe'

foreach ($requiredPath in @($pythonPath, $sensorScript, $suricataPath)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required project component not found: $requiredPath"
    }
}

function Get-HomeNetCidr {
    param(
        [Parameter(Mandatory)] [string]$Address,
        [Parameter(Mandatory)] [int]$PrefixLength
    )

    $octets = @($Address.Split('.') | ForEach-Object { [int]$_ })
    if ($octets.Count -ne 4 -or $PrefixLength -lt 1 -or $PrefixLength -gt 32) {
        throw "Cannot derive IPv4 subnet from $Address/$PrefixLength"
    }

    $networkOctets = for ($index = 0; $index -lt 4; $index++) {
        $bitsInOctet = [Math]::Max(0, [Math]::Min(8, $PrefixLength - (8 * $index)))
        $mask = 0
        for ($bit = 0; $bit -lt $bitsInOctet; $bit++) {
            $mask = $mask -bor (1 -shl (7 - $bit))
        }
        $octets[$index] -band $mask
    }

    return "{0}/{1}" -f ($networkOctets -join '.'), $PrefixLength
}

$physicalAdapters = @(Get-NetAdapter | Where-Object {
    $_.Status -eq 'Up' -and
    $_.InterfaceDescription -notmatch 'VirtualBox|Radmin|Bluetooth|Loopback|Npcap'
})

$candidateAddresses = @(
    Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred |
        Where-Object {
            $_.IPAddress -notlike '127.*' -and
            $_.IPAddress -notlike '169.254.*' -and
            ($_.IPAddress -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') -and
            ($physicalAdapters.InterfaceIndex -contains $_.InterfaceIndex)
        }
)

$defaultRoute = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object RouteMetric, InterfaceMetric |
    Select-Object -First 1

$selection = $null
if ($defaultRoute) {
    $selection = $candidateAddresses |
        Where-Object { $_.InterfaceIndex -eq $defaultRoute.InterfaceIndex } |
        Select-Object -First 1
}
if (-not $selection) {
    $selection = $candidateAddresses | Select-Object -First 1
}

if ($selection) {
    $interfaceIp = $selection.IPAddress
    $homeNet = Get-HomeNetCidr -Address $selection.IPAddress -PrefixLength $selection.PrefixLength
    $adapter = $physicalAdapters | Where-Object { $_.InterfaceIndex -eq $selection.InterfaceIndex } | Select-Object -First 1
    $adapterName = $adapter.Name
} else {
    $hostOnly = Get-NetIPAddress -AddressFamily IPv4 -IPAddress '192.168.56.1' -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if (-not $hostOnly) {
        throw 'No active private Ethernet/Wi-Fi adapter or default VirtualBox Host-only address was found. Check the adapter and IP, then retry.'
    }
    $interfaceIp = $hostOnly.IPAddress
    $homeNet = Get-HomeNetCidr -Address $hostOnly.IPAddress -PrefixLength $hostOnly.PrefixLength
    $adapterName = $hostOnly.InterfaceAlias
}

Write-Host "Selected adapter: $adapterName"
Write-Host "Interface IPv4:   $interfaceIp"
Write-Host "HOME_NET:         $homeNet"
Write-Host 'The sensor observes network traffic on this one adapter, not Windows Event Logs.'

if ($Preview) {
    Write-Host '[Preview] No process started and no network traffic captured.'
    exit 0
}

$dashboardUrl = 'http://127.0.0.1:8501'
$dashboardProbe = [System.Net.Sockets.TcpClient]::new()
$dashboardPortInUse = $false
try {
    $dashboardProbe.Connect('127.0.0.1', 8501)
    $dashboardPortInUse = $true
} catch {
    $dashboardPortInUse = $false
} finally {
    $dashboardProbe.Dispose()
}

function Open-DashboardBrowser {
    try {
        Start-Process $dashboardUrl
    } catch {
        Write-Warning "Could not launch a browser automatically. Open $dashboardUrl manually."
    }
}

if ($dashboardPortInUse) {
    Write-Host 'Streamlit port 8501 is already in use; opening the existing dashboard.'
    Open-DashboardBrowser
} else {
    Write-Host 'Starting Streamlit dashboard in a separate, non-elevated window...'
    $dashboardCommand = "/k `"$pythonPath`" -m streamlit run dashboard\app.py --server.headless true --server.address 127.0.0.1"
    Start-Process -FilePath $env:ComSpec `
        -ArgumentList $dashboardCommand `
        -WorkingDirectory $projectRoot `
        -WindowStyle Normal | Out-Null

    $dashboardReady = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $client = [System.Net.Sockets.TcpClient]::new()
        try {
            $client.Connect('127.0.0.1', 8501)
            $dashboardReady = $true
            break
        } catch {
            Start-Sleep -Seconds 1
        } finally {
            $client.Dispose()
        }
    }

    if ($dashboardReady) {
        Write-Host "Dashboard is ready at $dashboardUrl"
        Open-DashboardBrowser
    } else {
        Write-Warning 'Dashboard did not open port 8501 within 30 seconds. Check the SOC Dashboard command window for the startup error.'
    }
}

Write-Host 'Requesting Administrator permission for Suricata capture...'
$arguments = "-NoExit -ExecutionPolicy Bypass -File `"$sensorScript`" -Interface $interfaceIp -HomeNet $homeNet"
try {
    Start-Process -FilePath 'powershell.exe' `
        -Verb RunAs `
        -WorkingDirectory $projectRoot `
        -ArgumentList $arguments | Out-Null
} catch {
    Write-Warning 'Administrator request was cancelled or failed. The dashboard may still be running; Suricata did not start.'
    throw
}

Write-Host 'Suricata is starting in the elevated PowerShell window. Confirm the UAC prompt if shown.'
