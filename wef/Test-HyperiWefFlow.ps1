<#
.SYNOPSIS
Prove events reach a collector before the WEF client GPO is linked, using one pilot host.

.DESCRIPTION
Run from an admin host. Over WinRM, it gives the pilot host a temporary
subscription manager value (HyperI-FlowTest) and restarts WinRM so the
forwarding client reads it. It waits for the pilot to reach the collector
(Forwarding event 104 or 100), writes a marker event, and looks for that marker
in the collector's ForwardedEvents. Whatever happens, it then removes the value
and the marker's event source and restarts WinRM again, so the pilot ends as it
started. No GPO is created, linked or changed.

The marker is in the urgent subscription, which a split collector delivers
within 5 minutes. Under -DeliveryMode MinLatency it arrives within 30 seconds.

.PARAMETER PilotHost
The domain host to test from. It needs WinRM reachable from here.

.PARAMETER SubscriptionManager
The value the WEF client GPO will set, for example
Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60.

.PARAMETER Collector
The Windows collector to read ForwardedEvents from. Defaults to the server in
-SubscriptionManager. For a Linux collector, pass -SkipCollectorCheck and look
for the marker there.

.PARAMETER SkipCollectorCheck
Stop once the marker is written, for a collector this host cannot query.

.PARAMETER WaitMinutes
How long to wait for the pilot to connect, then for the marker to arrive.

.EXAMPLE
.\Test-HyperiWefFlow.ps1 -PilotHost pc01.example.com -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$PilotHost,

    [Parameter(Mandatory)]
    [ValidatePattern('^Server=https?://')]
    [string]$SubscriptionManager,

    [string]$Collector,

    [switch]$SkipCollectorCheck,

    [ValidateRange(1, 180)]
    [int]$WaitMinutes = 10
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$PolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
$ValueName = 'HyperI-FlowTest'
$Source = 'HyperI-WEF-Test'
if (-not $Collector) { $Collector = ([regex]::Match($SubscriptionManager, '^Server=https?://(?<host>[^:/,]+)')).Groups['host'].Value }
$marker = "HyperI WEF flow test $([guid]::NewGuid().ToString('N'))"

function Format-Result {
    param([string]$Step, [ValidateSet('Pass', 'Warn', 'Fail', 'Info')][string]$Result, [string]$Detail)
    [pscustomobject]@{ Step = $Step; Result = $Result; Detail = $Detail }
}

function Invoke-PilotWinRMRestart {
    # Restarting WinRM drops the session that asks for it, so a detached process does it and this waits for WinRM to answer again.
    Invoke-Command -ComputerName $PilotHost -ScriptBlock {
        Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 2; Restart-Service -Name WinRM -Force'
    }
    Start-Sleep -Seconds 5
    for ($try = 0; $try -lt 30; $try++) {
        try { Test-WSMan -ComputerName $PilotHost -ErrorAction Stop | Out-Null; return }
        catch { Start-Sleep -Seconds 2 }
    }
    throw "WinRM on $PilotHost did not come back after the restart."
}

try { $pilotName = Invoke-Command -ComputerName $PilotHost -ScriptBlock { $env:COMPUTERNAME } }
catch { return Format-Result 'Reach pilot' Fail "$PilotHost over WinRM: $($_.Exception.Message)" }
Format-Result 'Reach pilot' Pass "$PilotHost answers as $pilotName"

if (-not $PSCmdlet.ShouldProcess($PilotHost, "Point WEF at $Collector for a flow test, then restore")) {
    Format-Result 'Plan' Info "Would add $ValueName to $PolicyKey on $PilotHost, restart WinRM, write '$marker' to Application, look for it in ForwardedEvents on $Collector, then remove both and restart WinRM."
    return
}

$started = Get-Date
$keyExisted = $false
try {
    $keyExisted = Invoke-Command -ComputerName $PilotHost -ArgumentList $PolicyKey, $ValueName, $SubscriptionManager -ScriptBlock {
        param($Key, $Name, $Value)
        $existed = Test-Path -LiteralPath $Key
        if (-not $existed) { New-Item -Path $Key -Force | Out-Null }
        New-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -PropertyType String -Force | Out-Null
        $existed
    }
    Format-Result 'Pilot policy' Pass "$ValueName set to $SubscriptionManager"
    Invoke-PilotWinRMRestart

    $connected = $null
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    while (-not $connected -and (Get-Date) -lt $deadline) {
        $connected = Invoke-Command -ComputerName $PilotHost -ArgumentList $started -ScriptBlock {
            param($Since)
            Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 50 -ErrorAction SilentlyContinue |
                Where-Object { $_.TimeCreated -ge $Since -and $_.Id -in 100, 104, 105 } | Select-Object -First 1 Id, Message
        }
        if (-not $connected) { Start-Sleep -Seconds 10 }
    }
    if (-not $connected) { return Format-Result 'Pilot connects' Fail "No forwarding event on $PilotHost within $WaitMinutes minutes." }
    if ($connected.Id -eq 105) { return Format-Result 'Pilot connects' Fail "Event 105: $($connected.Message)" }
    Format-Result 'Pilot connects' Pass "Event $($connected.Id): the pilot reached the collector"

    Invoke-Command -ComputerName $PilotHost -ArgumentList $Source, $marker -ScriptBlock {
        param($Name, $Text)
        & eventcreate.exe /L APPLICATION /T INFORMATION /ID 900 /SO $Name /D $Text | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "eventcreate exited $LASTEXITCODE" }
    }
    Format-Result 'Marker' Pass "Written on $PilotHost`: $marker"

    if ($SkipCollectorCheck) { return Format-Result 'Collector' Info "Look for '$marker' on the collector." }
    $found = $null
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    while (-not $found -and (Get-Date) -lt $deadline) {
        # Unfiltered and matched here: a filtered query against ForwardedEvents has stopped the Event Log service on some Server 2025 collectors.
        $found = Invoke-Command -ComputerName $Collector -ArgumentList $marker -ScriptBlock {
            param($Text)
            Get-WinEvent -LogName ForwardedEvents -MaxEvents 500 -ErrorAction SilentlyContinue | Where-Object { $_.Message -like "*$Text*" } | Select-Object -First 1 TimeCreated, MachineName
        }
        if (-not $found) { Start-Sleep -Seconds 15 }
    }
    if ($found) { Format-Result 'Collector' Pass "Marker arrived on $Collector from $($found.MachineName) at $($found.TimeCreated)" }
    else { Format-Result 'Collector' Fail "Marker not in ForwardedEvents on $Collector within $WaitMinutes minutes. Check the subscription with Test-HyperiWefSetup.ps1 -Stage Collector." }
}
catch { Format-Result 'Flow test' Fail $_.Exception.Message }
finally {
    try {
        Invoke-Command -ComputerName $PilotHost -ArgumentList $PolicyKey, $ValueName, $keyExisted, $Source -ScriptBlock {
            param($Key, $Name, $KeyExisted, $EventSource)
            Remove-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue
            if (-not $KeyExisted) { Remove-Item -LiteralPath $Key -Force -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$EventSource" -Recurse -Force -ErrorAction SilentlyContinue
        }
        Invoke-PilotWinRMRestart
        Format-Result 'Restore pilot' Pass "$ValueName and the $Source event source removed, WinRM restarted"
    }
    catch { Format-Result 'Restore pilot' Fail "Remove $ValueName from $PolicyKey on $PilotHost by hand: $($_.Exception.Message)" }
}
