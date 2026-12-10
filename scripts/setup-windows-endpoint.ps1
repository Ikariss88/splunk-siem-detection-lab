#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Automates Phase 1 Windows Endpoint Telemetry & Adversary Emulation setup (Steps 2, 4, 5).

.DESCRIPTION
    Configures the Windows 10/11 lab endpoint (192.168.56.101) for the Splunk SIEM Detection Lab:
      1. Configures the Host-Only network adapter with static IP 192.168.56.101/24.
      2. Downloads and installs Sysmon64 using SwiftOnSecurity's sysmon-config.xml and verifies Sysmon64 service.
      3. Installs Splunk Universal Forwarder (from local MSI path or URL) pointing to 192.168.56.102:9997,
         deploys inputs.conf (index=sysmon with renderXml=true, index=wineventlog for Security & System),
         and restarts SplunkForwarder.
      4. Installs powershell-yaml, Invoke-AtomicRedTeam, and the Atomic Red Team atomics folder,
         then verifies Invoke-AtomicTest T1059.001 -ShowDetails.

.PARAMETER AdapterName
    Optional name of the VirtualBox Host-Only network adapter (e.g., "Ethernet 2").
    If omitted, the script auto-detects an adapter on 192.168.56.0/24 or a secondary active Ethernet adapter.

.PARAMETER IpAddress
    Static IPv4 address for the Windows endpoint on the Host-Only network. Default: 192.168.56.101.

.PARAMETER PrefixLength
    Subnet prefix length for the Host-Only IPv4 address. Default: 24.

.PARAMETER SplunkServerIp
    IPv4 address of the Splunk Enterprise SIEM server. Default: 192.168.56.102.

.PARAMETER SplunkReceiverPort
    Splunk receiving port configured on the indexer. Default: 9997.

.PARAMETER SplunkForwarderMsi
    Local file path or HTTP/HTTPS URL to the Splunk Universal Forwarder Windows x64 MSI installer.
    Defaults to Splunk Universal Forwarder 9.2.1 x64 official download URL.

.PARAMETER SysmonConfigPath
    Path to sysmon-config.xml. Defaults to ..\configs\sysmon-config.xml relative to this script,
    with fallback download from SwiftOnSecurity's GitHub repository if not found locally.

.PARAMETER InputsConfPath
    Path to inputs.conf. Defaults to ..\configs\inputs.conf relative to this script,
    with inline generation if not found locally.

.PARAMETER AtomicsInstallPath
    Target directory for Invoke-AtomicRedTeam and the atomics folder. Default: C:\AtomicRedTeam.

.PARAMETER AddDefenderExclusion
    Optional switch to add a Windows Defender exclusion for AtomicsInstallPath so Atomic Red Team
    payloads are not quarantined before Phase 2 execution.

.PARAMETER SkipNetworkConfig
    Skip Host-Only static IP configuration.

.PARAMETER SkipSysmon
    Skip Sysmon64 installation and configuration.

.PARAMETER SkipSplunkUF
    Skip Splunk Universal Forwarder installation and inputs.conf deployment.

.PARAMETER SkipAtomicRedTeam
    Skip Invoke-AtomicRedTeam and atomics installation.

.EXAMPLE
    .\setup-windows-endpoint.ps1

.EXAMPLE
    .\setup-windows-endpoint.ps1 -AdapterName "Ethernet 2" -SplunkForwarderMsi "C:\Installers\splunkforwarder-9.2.1-78803f08aabb-x64-release.msi" -AddDefenderExclusion
#>
[CmdletBinding()]
param(
    [string]$AdapterName,
    [string]$IpAddress = '192.168.56.101',
    [int]$PrefixLength = 24,
    [string]$SplunkServerIp = '192.168.56.102',
    [int]$SplunkReceiverPort = 9997,
    [string]$SplunkForwarderMsi = 'https://download.splunk.com/products/universalforwarder/releases/9.2.1/windows/splunkforwarder-9.2.1-78803f08aabb-x64-release.msi',
    [string]$SysmonConfigPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'configs\sysmon-config.xml'),
    [string]$InputsConfPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'configs\inputs.conf'),
    [string]$AtomicsInstallPath = 'C:\AtomicRedTeam',
    [switch]$AddDefenderExclusion,
    [switch]$SkipNetworkConfig,
    [switch]$SkipSysmon,
    [switch]$SkipSplunkUF,
    [switch]$SkipAtomicRedTeam
)

# Note: Avoid Set-StrictMode -Version Latest so Red Canary's install-atomicredteam.ps1 ($IsLinux) works on PS 5.1
$ErrorActionPreference = 'Stop'
# Suppress PowerShell 5.1 progress bar UI overhead so Invoke-WebRequest downloads at full speed
$ProgressPreference = 'SilentlyContinue'

# Ensure TLS 1.2+ for GitHub, PSGallery, Sysinternals, and Splunk downloads on Windows 10/11
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Write-Step {
    param([string]$Message)
    Write-Host "`n[$(Get-Date -Format 'HH:mm:ss')] === $Message ===" -ForegroundColor Cyan
}

function Resolve-HostOnlyAdapter {
    param([string]$PreferredName)

    if ($PreferredName) {
        return Get-NetAdapter -Name $PreferredName -ErrorAction Stop
    }

    # Prefer an adapter already holding a 192.168.56.x address (VirtualBox Host-Only DHCP)
    $hostOnlyIp = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -like '192.168.56.*' } |
        Select-Object -First 1
    if ($hostOnlyIp) {
        return Get-NetAdapter -InterfaceIndex $hostOnlyIp.InterfaceIndex -ErrorAction Stop
    }

    # Fallback: look for an active secondary Ethernet adapter not carrying a default gateway
    $candidates = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback' }
    foreach ($nic in $candidates) {
        $hasGateway = Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
        if (-not $hasGateway) {
            return $nic
        }
    }

    $available = ($candidates | ForEach-Object { "$($_.Name) ($($_.InterfaceDescription))" }) -join '; '
    throw "Could not auto-detect the Host-Only adapter. Re-run with -AdapterName. Active adapters: $available"
}

function Set-HostOnlyStaticIp {
    param(
        [string]$PreferredAdapterName,
        [string]$TargetIp,
        [int]$Prefix
    )

    Write-Step "Configuring Host-Only static IP ($TargetIp/$Prefix)"
    $adapter = Resolve-HostOnlyAdapter -PreferredName $PreferredAdapterName
    Write-Host "Using adapter: $($adapter.Name) [$($adapter.InterfaceDescription)]" -ForegroundColor Gray

    $existing = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $alreadyConfigured = $existing | Where-Object { $_.IPAddress -eq $TargetIp -and $_.PrefixLength -eq $Prefix }

    if ($alreadyConfigured) {
        Write-Host "Static IP $TargetIp/$Prefix is already assigned on '$($adapter.Name)'." -ForegroundColor Green
    } else {
        if ($existing) {
            $existing | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop
        }
        Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -Dhcp Disabled -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $TargetIp -PrefixLength $Prefix -AddressFamily IPv4 -ErrorAction Stop | Out-Null
        Write-Host "Assigned $TargetIp/$Prefix to '$($adapter.Name)'." -ForegroundColor Green
    }

    $tcpCheck = Test-NetConnection -ComputerName $SplunkServerIp -Port $SplunkReceiverPort -WarningAction SilentlyContinue
    if ($tcpCheck.TcpTestSucceeded) {
        Write-Host "Connectivity check passed: ${SplunkServerIp}:${SplunkReceiverPort} is reachable." -ForegroundColor Green
    } else {
        Write-Warning "Splunk receiver ${SplunkServerIp}:${SplunkReceiverPort} is not reachable yet. Ensure splunk-server VM is running on Host-Only."
    }
}

function Install-SysmonWithConfig {
    param([string]$ConfigSourcePath)

    Write-Step 'Downloading and installing Sysmon64'
    $sysmonDir = 'C:\Tools\Sysmon'
    New-Item -Path $sysmonDir -ItemType Directory -Force | Out-Null

    $localConfig = Join-Path $sysmonDir 'sysmon-config.xml'
    if (Test-Path -Path $ConfigSourcePath) {
        Copy-Item -Path $ConfigSourcePath -Destination $localConfig -Force
        Write-Host "Copied local Sysmon config from $ConfigSourcePath" -ForegroundColor Gray
    } else {
        $swiftUrl = 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml'
        Write-Host "Local config not found at $ConfigSourcePath; downloading SwiftOnSecurity config..." -ForegroundColor Yellow
        Invoke-WebRequest -Uri $swiftUrl -OutFile $localConfig -UseBasicParsing
    }

    # Validate XML well-formedness before applying
    [void][xml](Get-Content -Path $localConfig -Raw)

    $sysmonExe = Join-Path $sysmonDir 'Sysmon64.exe'
    if (-not (Test-Path -Path $sysmonExe)) {
        $zipPath = Join-Path $env:TEMP 'Sysmon.zip'
        Write-Host 'Downloading Sysmon archive from Sysinternals...' -ForegroundColor Gray
        Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zipPath -UseBasicParsing
        Expand-Archive -Path $zipPath -DestinationPath $sysmonDir -Force
        Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue
    }

    $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Host 'Sysmon64 service already exists; updating configuration...' -ForegroundColor Gray
        & $sysmonExe -c $localConfig
    } else {
        Write-Host 'Installing Sysmon64 driver and service...' -ForegroundColor Gray
        & $sysmonExe -accepteula -i $localConfig
    }

    if ($LASTEXITCODE -ne 0) {
        throw "Sysmon64 exited with code $LASTEXITCODE."
    }

    $verifiedSvc = Get-Service -Name 'Sysmon64' -ErrorAction Stop
    if ($verifiedSvc.Status -ne 'Running') {
        Start-Service -Name 'Sysmon64'
        $verifiedSvc.Refresh()
    }
    Write-Host "Sysmon64 verified: Status=$($verifiedSvc.Status)" -ForegroundColor Green
}

function Install-SplunkUniversalForwarder {
    param(
        [string]$MsiSource,
        [string]$ReceiverIp,
        [int]$ReceiverPort,
        [string]$LocalInputsPath
    )

    Write-Step 'Installing Splunk Universal Forwarder and deploying inputs.conf'
    $ufHome = Join-Path $env:ProgramFiles 'SplunkUniversalForwarder'
    $ufSvc = Get-Service -Name 'SplunkForwarder' -ErrorAction SilentlyContinue

    if (-not $ufSvc) {
        $msiPath = $MsiSource
        if ($MsiSource -match '^https?://') {
            $msiPath = Join-Path $env:TEMP 'splunkforwarder-x64.msi'
            Write-Host "Downloading Splunk Universal Forwarder from $MsiSource ..." -ForegroundColor Gray
            Invoke-WebRequest -Uri $MsiSource -OutFile $msiPath -UseBasicParsing
        } elseif (-not (Test-Path -Path $msiPath)) {
            throw "Splunk Universal Forwarder MSI not found at '$MsiSource'."
        }

        $receivingIndexer = "${ReceiverIp}:${ReceiverPort}"
        $msiLog = Join-Path $env:TEMP 'splunk-uf-install.log'
        $msiArgs = @(
            '/i', "`"$msiPath`"",
            'AGREETOLICENSE=Yes',
            "RECEIVING_INDEXER=`"$receivingIndexer`"",
            'GENRANDOMPASSWORD=1',
            'LAUNCHSPLUNK=1',
            '/quiet',
            '/norestart',
            '/l*v', "`"$msiLog`""
        )

        Write-Host "Running msiexec for Splunk Universal Forwarder (RECEIVING_INDEXER=$receivingIndexer)..." -ForegroundColor Gray
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru
        if ($proc.ExitCode -notin @(0, 3010)) {
            throw "Splunk Universal Forwarder MSI installation failed with exit code $($proc.ExitCode). See $msiLog."
        }
    } else {
        Write-Host 'SplunkForwarder service is already installed; updating inputs.conf and outputs.conf...' -ForegroundColor Gray
    }

    $localConfDir = Join-Path $ufHome 'etc\system\local'
    if (-not (Test-Path -Path $localConfDir)) {
        throw "Splunk Universal Forwarder local config directory not found at $localConfDir"
    }

    $targetInputs = Join-Path $localConfDir 'inputs.conf'
    if (Test-Path -Path $LocalInputsPath) {
        Copy-Item -Path $LocalInputsPath -Destination $targetInputs -Force
        Write-Host "Deployed inputs.conf from $LocalInputsPath to $targetInputs" -ForegroundColor Gray
    } else {
        $inputsContent = @"
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index = sysmon
sourcetype = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
renderXml = true
disabled = false

[WinEventLog://Security]
index = wineventlog
sourcetype = WinEventLog:Security
disabled = false

[WinEventLog://System]
index = wineventlog
sourcetype = WinEventLog:System
disabled = false
"@
        Set-Content -Path $targetInputs -Value $inputsContent -Encoding UTF8 -Force
        Write-Host "Generated inputs.conf at $targetInputs" -ForegroundColor Gray
    }

    # Ensure outputs.conf explicitly points to the Splunk receiver
    $targetOutputs = Join-Path $localConfDir 'outputs.conf'
    $outputsContent = @"
[tcpout]
defaultGroup = default-autolb-group

[tcpout:default-autolb-group]
server = ${ReceiverIp}:${ReceiverPort}

[tcpout-server://${ReceiverIp}:${ReceiverPort}]
"@
    Set-Content -Path $targetOutputs -Value $outputsContent -Encoding UTF8 -Force

    # Splunk UF 9.x runs as virtual service account NT SERVICE\SplunkForwarder, which needs
    # Event Log Readers membership (S-1-5-32-573) to read Microsoft-Windows-Sysmon/Operational.
    $svcAccount = (Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'" -ErrorAction SilentlyContinue).StartName
    if ($svcAccount -eq 'NT SERVICE\SplunkForwarder') {
        $existingMembers = & net localgroup "Event Log Readers" 2>$null
        if (-not ($existingMembers -match 'SplunkForwarder')) {
            Write-Host 'Adding NT SERVICE\SplunkForwarder to Event Log Readers group...' -ForegroundColor Gray
            & net localgroup "Event Log Readers" "NT SERVICE\SplunkForwarder" /add | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to add NT SERVICE\SplunkForwarder to Event Log Readers (exit $LASTEXITCODE)."
            }
        }
    }

    Restart-Service -Name 'SplunkForwarder' -Force
    $verifiedUf = Get-Service -Name 'SplunkForwarder' -ErrorAction Stop
    Write-Host "SplunkForwarder verified: Status=$($verifiedUf.Status)" -ForegroundColor Green
}

function Install-AtomicRedTeamFramework {
    param(
        [string]$InstallPath,
        [switch]$ExcludeDefender
    )

    Write-Step 'Installing Invoke-AtomicRedTeam, powershell-yaml, and atomics'

    if ($ExcludeDefender) {
        if (Get-Command -Name 'Add-MpPreference' -ErrorAction SilentlyContinue) {
            Write-Host "Adding Windows Defender exclusion for $InstallPath ..." -ForegroundColor Yellow
            Add-MpPreference -ExclusionPath $InstallPath -ErrorAction SilentlyContinue
        }
    }

    if (-not (Get-PackageProvider -Name 'NuGet' -ListAvailable -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name 'NuGet' -MinimumVersion '2.8.5.201' -Force | Out-Null
    }

    $psGallery = Get-PSRepository -Name 'PSGallery' -ErrorAction SilentlyContinue
    if ($psGallery -and $psGallery.InstallationPolicy -ne 'Trusted') {
        Set-PSRepository -Name 'PSGallery' -InstallationPolicy Trusted
    }

    if (-not (Get-Module -ListAvailable -Name 'powershell-yaml')) {
        Write-Host 'Installing powershell-yaml module...' -ForegroundColor Gray
        Install-Module -Name 'powershell-yaml' -Scope AllUsers -Force -AllowClobber
    } else {
        Write-Host 'powershell-yaml is already installed.' -ForegroundColor Gray
    }

    $installerScript = Invoke-RestMethod -Uri 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1'
    Invoke-Expression $installerScript
    Install-AtomicRedTeam -getAtomics -Force -InstallPath $InstallPath

    $moduleManifest = Join-Path $InstallPath 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1'
    if (-not (Test-Path -Path $moduleManifest)) {
        throw "Invoke-AtomicRedTeam manifest not found at $moduleManifest"
    }

    Import-Module -Name $moduleManifest -Force
    Write-Host 'Verifying Atomic Red Team installation with T1059.001 -ShowDetails...' -ForegroundColor Gray
    Invoke-AtomicTest T1059.001 -ShowDetails
    Write-Host 'Invoke-AtomicRedTeam and atomics verified.' -ForegroundColor Green
}

# --- Main Execution ---
if (-not $SkipNetworkConfig) {
    Set-HostOnlyStaticIp -PreferredAdapterName $AdapterName -TargetIp $IpAddress -Prefix $PrefixLength
}

if (-not $SkipSysmon) {
    Install-SysmonWithConfig -ConfigSourcePath $SysmonConfigPath
}

if (-not $SkipSplunkUF) {
    Install-SplunkUniversalForwarder -MsiSource $SplunkForwarderMsi -ReceiverIp $SplunkServerIp -ReceiverPort $SplunkReceiverPort -LocalInputsPath $InputsConfPath
}

if (-not $SkipAtomicRedTeam) {
    Install-AtomicRedTeamFramework -InstallPath $AtomicsInstallPath -ExcludeDefender:$AddDefenderExclusion
}

Write-Step 'Windows endpoint setup complete'
Write-Host "Endpoint IP: $IpAddress/$PrefixLength | Splunk Receiver: ${SplunkServerIp}:${SplunkReceiverPort} | Atomics: $AtomicsInstallPath" -ForegroundColor Green
