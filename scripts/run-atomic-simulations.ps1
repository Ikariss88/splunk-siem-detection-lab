#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Executes or cleans up the 5 Phase 2 Atomic Red Team adversary simulation tests.

.DESCRIPTION
    Runs the five MITRE ATT&CK techniques covered by the Splunk SIEM Detection Lab:
      - T1059.001 (PowerShell Execution)          -TestNumbers 1,2
      - T1055.001 (Process Injection)             -TestNumbers 1
      - T1003.001 (LSASS Credential Dumping)      -TestNumbers 1
      - T1082     (System Information Discovery)  -TestNumbers 1,2,3
      - T1547.001 (Registry Run Key Persistence)  -TestNumbers 1

    Logs exact local and UTC timestamps for each technique to support Splunk telemetry correlation
    and Phase 3 incident reporting.

.PARAMETER PauseSeconds
    Seconds to wait between executing each technique so telemetry batches cleanly into Splunk.
    Default: 30.

.PARAMETER AtomicsPath
    Root path where Invoke-AtomicRedTeam and the atomics folder are installed.
    Default: C:\AtomicRedTeam.

.PARAMETER Cleanup
    When specified, runs Invoke-AtomicTest -Cleanup for all 5 techniques instead of executing them.

.PARAMETER AutoCleanup
    When specified during normal execution, automatically cleans up each technique after its run
    and pause window.

.PARAMETER GetPrereqs
    When specified, runs -GetPrereqs for each technique before execution.

.EXAMPLE
    .\run-atomic-simulations.ps1

.EXAMPLE
    .\run-atomic-simulations.ps1 -PauseSeconds 45 -GetPrereqs

.EXAMPLE
    .\run-atomic-simulations.ps1 -Cleanup
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 3600)]
    [int]$PauseSeconds = 30,
    [string]$AtomicsPath = 'C:\AtomicRedTeam',
    [switch]$Cleanup,
    [switch]$AutoCleanup,
    [switch]$GetPrereqs
)

# Note: Avoid Set-StrictMode -Version Latest so Invoke-AtomicRedTeam works cleanly on Windows PowerShell 5.1
$ErrorActionPreference = 'Stop'

function Import-AtomicModule {
    param([string]$RootPath)

    if (Get-Command -Name 'Invoke-AtomicTest' -ErrorAction SilentlyContinue) {
        return
    }

    $manifest = Join-Path $RootPath 'invoke-atomicredteam\Invoke-AtomicRedTeam.psd1'
    if (Test-Path -Path $manifest) {
        Import-Module -Name $manifest -Force
        return
    }

    $available = Get-Module -ListAvailable -Name 'Invoke-AtomicRedTeam' | Select-Object -First 1
    if ($available) {
        Import-Module -Name $available.Path -Force
        return
    }

    throw "Invoke-AtomicRedTeam module not found. Run setup-windows-endpoint.ps1 first or pass -AtomicsPath."
}

$simulationPlan = @(
    [pscustomobject]@{
        Technique   = 'T1059.001'
        Name        = 'PowerShell Execution'
        TestNumbers = @(1, 2)
    },
    [pscustomobject]@{
        Technique   = 'T1055.001'
        Name        = 'Process Injection (DLL / Remote Thread)'
        TestNumbers = @(1)
    },
    [pscustomobject]@{
        Technique   = 'T1003.001'
        Name        = 'OS Credential Dumping: LSASS Memory'
        TestNumbers = @(1)
    },
    [pscustomobject]@{
        Technique   = 'T1082'
        Name        = 'System Information Discovery'
        TestNumbers = @(1, 2, 3)
    },
    [pscustomobject]@{
        Technique   = 'T1547.001'
        Name        = 'Boot or Logon Autostart: Registry Run Keys'
        TestNumbers = @(1)
    }
)

Import-AtomicModule -RootPath $AtomicsPath

$atomicsFolder = Join-Path $AtomicsPath 'atomics'
$results = [System.Collections.Generic.List[object]]::new()
$total = $simulationPlan.Count

for ($i = 0; $i -lt $total; $i++) {
    $item = $simulationPlan[$i]
    $testList = $item.TestNumbers -join ','
    $startUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $status = 'Succeeded'

    Write-Host "`n[$($i + 1)/$total] $($item.Technique) - $($item.Name) (Tests: $testList) | Start UTC: $startUtc" -ForegroundColor Cyan

    $commonArgs = @{
        AtomicTechnique = $item.Technique
        TestNumbers     = $item.TestNumbers
    }
    if (Test-Path -Path $atomicsFolder) {
        $commonArgs['PathToAtomicsFolder'] = $atomicsFolder
    }

    try {
        if ($Cleanup) {
            Write-Host "Running cleanup for $($item.Technique)..." -ForegroundColor Yellow
            Invoke-AtomicTest @commonArgs -Cleanup
            $status = 'CleanedUp'
        } else {
            if ($GetPrereqs) {
                Write-Host "Checking/installing prerequisites for $($item.Technique)..." -ForegroundColor Gray
                Invoke-AtomicTest @commonArgs -GetPrereqs
            }

            Invoke-AtomicTest @commonArgs

            if ($AutoCleanup) {
                if ($PauseSeconds -gt 0) {
                    Write-Host "Waiting $PauseSeconds seconds before auto-cleanup..." -ForegroundColor Gray
                    Start-Sleep -Seconds $PauseSeconds
                }
                Write-Host "Running auto-cleanup for $($item.Technique)..." -ForegroundColor Yellow
                Invoke-AtomicTest @commonArgs -Cleanup
                $status = 'Succeeded+CleanedUp'
            }
        }
    } catch {
        $status = "Failed: $($_.Exception.Message)"
        Write-Warning "$($item.Technique) encountered an error: $($_.Exception.Message)"
    }

    $endUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $results.Add([pscustomobject]@{
        Technique   = $item.Technique
        Tests       = $testList
        StartUTC    = $startUtc
        EndUTC      = $endUtc
        Status      = $status
    })

    if (-not $Cleanup -and -not $AutoCleanup -and $PauseSeconds -gt 0 -and $i -lt ($total - 1)) {
        Write-Host "Pausing $PauseSeconds seconds before next technique..." -ForegroundColor Gray
        Start-Sleep -Seconds $PauseSeconds
    }
}

Write-Host "`n=== Phase 2 Atomic Simulation Summary ===" -ForegroundColor Green
$results | Format-Table -AutoSize
