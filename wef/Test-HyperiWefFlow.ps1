<#
.SYNOPSIS
Prove events reach a collector before the WEF client GPO is linked, using one pilot host.

.DESCRIPTION
Run from an admin host. Over WinRM, it gives the pilot host a temporary
subscription manager value (HyperI-FlowTest-...) and restarts WinRM so the
forwarding client reads it. It waits for the pilot to reach the collector
(Forwarding event 104 or 100, a Warn on 101 and a Fail on 105, or on 107 where
the value has an IssuerCA). Events 100 and 101 don't say which collector they are
about, so on a pilot with others the test warns and leaves the answer to the
marker, unless a 104 or 105 names this one. A 107 doesn't say either, so it is a
Fail only where no other value has an IssuerCA. It then writes a marker event and
looks for that marker in the collector's ForwardedEvents. Whatever happens, it
then removes the value and the marker's event source and restarts WinRM again, so
the pilot ends as it started. No GPO is created, linked or changed.

It changes nothing on a pilot whose policy already names the same collector in
another value, as neither the log nor the marker can tell the two apart.

The marker is in the urgent subscription, which a split collector delivers
within 5 minutes. Under -DeliveryMode MinLatency it arrives within 30 seconds.
With the defaults the test takes up to 20 minutes: 10 for the pilot to connect
and 10 for the marker.

.PARAMETER PilotHost
The domain host to test from. localhost runs every pilot step on this computer,
for a workstation with WinRM off as Windows clients ship: start the test on the
pilot itself. Any other name is reached over WinRM.

.PARAMETER SubscriptionManager
The value the WEF client GPO will set, for example
Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60.

.PARAMETER Collector
The Windows collector to read ForwardedEvents from. Defaults to the server in
-SubscriptionManager. For a Linux collector, pass -SkipCollectorCheck and search
for the marker wherever it stores events.

.PARAMETER SkipCollectorCheck
Stop once the marker is written, for a collector this host cannot query.

.PARAMETER WaitMinutes
How long to wait for the pilot to connect, then for the marker to arrive. The
pilot gets at least the value's Refresh time and 2 minutes to connect, 3 hours at most.
Set it above the collector's delivery time where that is 10 minutes or more.

.EXAMPLE
.\Test-HyperiWefFlow.ps1 -PilotHost pc01.example.com -SubscriptionManager 'Server=http://wec.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$PilotHost,

    [Parameter(Mandatory)]
    [ValidatePattern('^Server=https?://[^:/,]')]
    [string]$SubscriptionManager,

    [string]$Collector,

    [switch]$SkipCollectorCheck,

    [ValidateRange(1, 180)]
    [int]$WaitMinutes = 10
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$PolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
# Its own name, so a test never removes another's value.
$ValueName = "HyperI-FlowTest-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
$Source = 'HyperI-WEF-Test'
$address = [regex]::Match($SubscriptionManager, '^Server=https?://(?<host>[^:/,]+)', 'IgnoreCase').Groups['host'].Value
if (-not $Collector) { $Collector = $address }
$marker = "HyperI WEF flow test $([guid]::NewGuid().ToString('N'))"

function Format-Result {
    param([string]$Step, [ValidateSet('Pass', 'Warn', 'Fail', 'Info')][string]$Result, [string]$Detail)
    [pscustomobject]@{ Step = $Step; Result = $Result; Detail = $Detail }
}

$local = $PilotHost -in 'localhost', '.', $env:COMPUTERNAME -or $PilotHost -like "$env:COMPUTERNAME.*"

function Invoke-Pilot {
    # Runs a step on the pilot: here when the pilot is this computer, otherwise over WinRM.
    param([scriptblock]$Step, [object[]]$Arguments = @())
    if ($local) { & $Step @Arguments }
    else { Invoke-Command -ComputerName $PilotHost -ScriptBlock $Step -ArgumentList $Arguments }
}

function Get-PilotWinRMStart {
    # When the pilot's WinRM process started, or null where WinRM shares its process and the time says nothing about a restart.
    Invoke-Pilot {
        $id = (Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'").ProcessId
        if (@(Get-CimInstance -ClassName Win32_Service -Filter "ProcessId=$id").Count -eq 1) { (Get-Process -Id $id).StartTime }
    }
}

function Invoke-PilotWinRMRestart {
    # The forwarding client reads its policy when WinRM starts. Restarting WinRM drops a remote session, and WinRM ends the
    # session's child processes with it, so WMI starts the restart outside the session.
    if ($local) { Restart-Service -Name WinRM -Force; return }
    $before = Get-PilotWinRMStart
    Invoke-Pilot { Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Restart-Service -Name WinRM -Force"' } | Out-Null }
    Start-Sleep -Seconds 5
    for ($try = 0; $try -lt 30; $try++) {
        try {
            Test-WSMan -ComputerName $PilotHost -ErrorAction Stop | Out-Null
            $after = Get-PilotWinRMStart
        }
        catch { Start-Sleep -Seconds 2; continue }
        if (-not $before -or $after -gt $before) { return }
        Start-Sleep -Seconds 2
    }
    throw "WinRM on $PilotHost did not restart."
}

try { $pilotName = Invoke-Pilot { [Environment]::MachineName } }
catch { return Format-Result 'Reach pilot' Fail "$PilotHost over WinRM: $($_.Exception.Message). On a workstation with WinRM off, run this on the pilot with -PilotHost localhost." }
Format-Result 'Reach pilot' Pass $(if ($local) { "Running on the pilot, $pilotName" } else { "$PilotHost answers as $pilotName" })

if (-not $PSCmdlet.ShouldProcess($PilotHost, "Point WEF at $Collector for a flow test, then restore")) {
    Format-Result 'Plan' Info "Would add $ValueName to $PolicyKey on $PilotHost, start WinRM if stopped, write '$marker' to Application, look for it in ForwardedEvents on $Collector, then restore WinRM and remove both. It stops without a change where the pilot's policy already names this collector in another value."
    return
}

$before = $null
try {
    # The forwarding client runs inside WinRM, which Windows clients ship stopped.
    # Read before anything changes, so a step that fails part way is undone too.
    $before = Invoke-Pilot {
        param($Key)
        $service = Get-Service -Name WinRM
        $existing = Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue
        $named = @(Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -ErrorAction SilentlyContinue | Where-Object { $_.Id -in 100, 101, 102, 103 -and $_.Properties.Count } | ForEach-Object { "$($_.Properties[0].Value)" } | Sort-Object -Unique)
        [pscustomobject]@{ KeyExisted = [bool]$existing; Values = @(if ($existing) { $existing.GetValueNames() | ForEach-Object { "$($existing.GetValue($_))" } }); Subscriptions = $named; Time = Get-Date; Status = "$($service.Status)"; StartType = "$($service.StartType)" }
    } -Arguments $PolicyKey
    $others = @($before.Values | Where-Object { $_ -ne $SubscriptionManager })
    $same = @($others | Where-Object {
            $name = [regex]::Match($_, 'Server=https?://(?<host>[^:/,]+)', 'IgnoreCase').Groups['host'].Value
            # A short name is any host of that name, and a full one is itself alone.
            $name -eq $address -or ($address -notlike '*.*' -and $name -like "$address.*") -or ($name -notlike '*.*' -and $address -like "$name.*")
        })
    if ($same) {
        # Nothing has changed, so there is nothing to restore.
        $before = $null
        return Format-Result 'Same collector' Warn "Nothing was tested or changed. The pilot's policy already names $address in another value, and neither the log nor the marker can tell the two apart. Test on a pilot without it: $($same -join '; ')"
    }
    Invoke-Pilot {
        param($Key, $Name, $Value)
        if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
        New-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -PropertyType String -Force | Out-Null
        if ((Get-Service -Name WinRM).Status -ne 'Running') { Set-Service -Name WinRM -StartupType Manual; Start-Service -Name WinRM }
    } -Arguments $PolicyKey, $ValueName, $SubscriptionManager
    # A start that Windows ignores is made good at the next refresh.
    $refresh = [regex]::Match($SubscriptionManager, ',\s*Refresh=(?<seconds>\d{1,9})', 'IgnoreCase').Groups['seconds'].Value
    $connectMinutes = [Math]::Max($WaitMinutes, [Math]::Min(180, [Math]::Ceiling([int]"0$refresh" / 60) + 2))
    Format-Result 'Pilot policy' Pass "$ValueName set to $SubscriptionManager. WinRM was $($before.Status), $($before.StartType)"
    Format-Result 'Wait' Info "Up to $connectMinutes minutes for the pilot to connect, then up to $WaitMinutes for the marker"
    $wanted = "(?<![\w.-])$([regex]::Escape($address))(?!\.?[\w-])"
    Invoke-PilotWinRMRestart

    $connected = $null
    $deadline = (Get-Date).AddMinutes($connectMinutes)
    # Events 104 and 105 give the collector's address, 100 and 101 the subscription's name, and 107 neither.
    $mayTurnDown = $SubscriptionManager -match ',\s*IssuerCA=' -and -not ($others -match ',\s*IssuerCA=')
    while (-not $connected -and (Get-Date) -lt $deadline) {
        $connected = Invoke-Pilot {
            param($Since, $Wanted, $MayTurnDown, $HasOthers, $Subscriptions)
            $new = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Forwarding/Operational'; Id = 100, 101, 104, 105, 107 } -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -ge $Since })
            $ours = @($new | Where-Object { ($_.Id -in 100, 101 -and -not $HasOthers) -or ($_.Id -in 104, 105 -and $_.Properties[0].Value -match $Wanted) -or ($_.Id -eq 107 -and $MayTurnDown) })
            $maybe = @($new | Where-Object { $_.Id -in 100, 101 -and $HasOthers -and "$($_.Properties[0].Value)" -notin $Subscriptions })
            $ours + $maybe | Select-Object -First 1 Id, Message
        } -Arguments $before.Time, $wanted, $mayTurnDown, ([bool]$others), $before.Subscriptions
        if (-not $connected) { Start-Sleep -Seconds 10 }
    }
    if (-not $connected -and -not $others) { return Format-Result 'Pilot connects' Fail "No forwarding event on $PilotHost within $connectMinutes minutes." }
    if ($connected -and $connected.Id -in 105, 107) { return Format-Result 'Pilot connects' Fail "Event $($connected.Id): $($connected.Message)" }
    # 101: created, but with channels it can't read. The event's own text names the subscription.
    if (-not $connected) { Format-Result 'Pilot connects' Warn "$PilotHost has other collectors, and within $connectMinutes minutes no event named this one or a new subscription. The marker shows whether it connected." }
    elseif ($connected.Id -in 100, 101 -and $others) { Format-Result 'Pilot connects' Warn "$PilotHost has other collectors, and event $($connected.Id) doesn't say whose subscription this is. The marker shows whether it connected. $($connected.Message)" }
    elseif ($connected.Id -eq 101) { Format-Result 'Pilot connects' Warn "The pilot reached the collector, but some channels can't be read. Before the WEF client GPO and a restart that is expected, as NETWORK SERVICE isn't in Event Log Readers yet. After that, check that Sysmon is installed there and that the host has restarted since the GPO set the logs' access. Event 101: $($connected.Message)" }
    else { Format-Result 'Pilot connects' Pass "Event $($connected.Id): the pilot reached the collector" }

    Invoke-Pilot {
        param($Name, $Text)
        $ErrorActionPreference = 'Continue'
        $said = & eventcreate.exe /L APPLICATION /T INFORMATION /ID 900 /SO $Name /D $Text 2>&1
        if ($LASTEXITCODE -ne 0) { throw "eventcreate exited $LASTEXITCODE. $(($said | ForEach-Object { "$_" }) -join ' ')" }
    } -Arguments $Source, $marker
    Format-Result 'Marker' Pass "Written on $PilotHost`: $marker"

    if ($SkipCollectorCheck) {
        # The urgent subscription batches for up to 5 minutes, and the marker only leaves while WinRM runs.
        Start-Sleep -Seconds ($WaitMinutes * 60)
        return Format-Result 'Collector' Info "WinRM kept running $WaitMinutes minutes for delivery. Search for '$marker' wherever the collector stores events. A collector that takes delivery less often than that needs a longer -WaitMinutes."
    }
    $found = $null
    $deadline = (Get-Date).AddMinutes($WaitMinutes)
    $read = {
        param($Text)
        # Unfiltered and matched here: a filtered query against ForwardedEvents has stopped the Event Log service on some Server 2025 collectors.
        # The collector can't render the marker's message, so match its provider and raw XML instead.
        Get-WinEvent -LogName ForwardedEvents -MaxEvents 5000 -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -eq 'HyperI-WEF-Test' -and $_.ToXml() -like "*$Text*" } | Select-Object -First 1 TimeCreated, MachineName
    }
    while (-not $found -and (Get-Date) -lt $deadline) {
        $found = Invoke-Command -ComputerName $Collector -ScriptBlock $read -ArgumentList $marker
        if (-not $found) { Start-Sleep -Seconds 15 }
    }
    if ($found) { Format-Result 'Collector' Pass "Marker arrived on $Collector from $($found.MachineName) at $($found.TimeCreated)" }
    else { Format-Result 'Collector' Fail "Marker not in ForwardedEvents on $Collector within $WaitMinutes minutes. This reads its newest 5,000 events every 15 seconds, so on a busier collector search for the marker by hand. Check the subscription with Test-HyperiWefSetup.ps1 -Stage Collector." }
}
catch { Format-Result 'Flow test' Fail $_.Exception.Message }
finally {
    if ($before) {
        try {
            Invoke-Pilot {
                param($Key, $Name, $KeyExisted, $EventSource)
                Remove-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue
                # Another value there is another test's.
                if (-not $KeyExisted) { Get-Item -LiteralPath $Key -ErrorAction SilentlyContinue | Where-Object { -not $_.ValueCount } | Remove-Item -Force -ErrorAction SilentlyContinue }
                Remove-Item -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$EventSource" -Recurse -Force -ErrorAction SilentlyContinue
            } -Arguments $PolicyKey, $ValueName, $before.KeyExisted, $Source
            if ($before.Status -ne 'Running') {
                Invoke-Pilot { param($Type) Stop-Service -Name WinRM -Force; Set-Service -Name WinRM -StartupType $Type } -Arguments $before.StartType
                Format-Result 'Restore pilot' Pass "$ValueName and the $Source event source removed, WinRM stopped and set back to $($before.StartType)"
            }
            else {
                Invoke-PilotWinRMRestart
                Format-Result 'Restore pilot' Pass "$ValueName and the $Source event source removed, WinRM restarted"
            }
        }
        catch { Format-Result 'Restore pilot' Fail "Remove $ValueName from $PolicyKey on $PilotHost by hand: $($_.Exception.Message)" }
    }
}
