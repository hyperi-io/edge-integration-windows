<#
.SYNOPSIS
Turn on and open the event logs this host is to forward, or put them back with -Uninstall.

.DESCRIPTION
Windows ships some of the logs a HyperI subscription reads switched off, and others closed to Event Log
Readers, the group the forwarding service reads with. This turns the first on and lets that group read the
second. It adds to a log's access list and takes nothing off it.

What each setting was before the first change goes in HKLM\SOFTWARE\HyperI\WefHost, and a second run changes
nothing. The WEF client GPO runs this at startup. It needs administrator rights.

.PARAMETER SecurityLogSizeMB
The least the Security log may hold while the collector is away. A larger log stays as it is.

.PARAMETER PowerShellLogSizeMB
The least PowerShell's log may hold, for a host that logs every script block. A larger log stays as it is.

.PARAMETER Uninstall
Put each log back as it was, but for one somebody has changed since, and undo what the WEF client GPO leaves
on a host it no longer applies to: NETWORK SERVICE's place in Event Log Readers, and on Windows 10 and 11 the
automatic start of WinRM. It changes nothing while a policy still has this host forward, and nothing on a
host that never had that GPO and never ran this script.

.EXAMPLE
.\Set-HyperiWefHost.ps1

.EXAMPLE
.\Set-HyperiWefHost.ps1 -Uninstall -WhatIf
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [ValidateRange(0, 2097151)]
    [int]$SecurityLogSizeMB = 0,

    [Parameter(ParameterSetName = 'Install')]
    [ValidateRange(0, 4095)]
    [int]$PowerShellLogSizeMB = 0,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# A 32-bit PowerShell sees other keys in place of some of these.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run this from the 64-bit PowerShell.' }

$StateKey = 'SOFTWARE\HyperI\WefHost'
# The WEF client GPO sets it, as its preferences change a host before this script first runs.
$PolicyKey = 'SOFTWARE\HyperI\WefPolicy'
$TurnedOn = 'Microsoft-Windows-DriverFrameworks-UserMode/Operational', 'Microsoft-Windows-LSA/Operational', 'Microsoft-Windows-TaskScheduler/Operational'
$Opened = 'Microsoft-Windows-SMBClient/Operational', 'Microsoft-Windows-SMBServer/Audit'
$Readers = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-573')

function Format-Step {
    param([string]$Step, [string]$Action, [string]$Detail = '')
    [pscustomobject]@{ Step = $Step; Action = $Action; Detail = $Detail }
}

function Get-Log {
    # Nothing where this Windows has no such log. One that can't be read throws, so its note stays for the next run.
    param([string]$Name)
    try { return Get-WinEvent -ListLog $Name -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingLogsFound*') { throw } }
}

function Set-LogValue {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The caller checks ShouldProcess.')]
    param([Diagnostics.Eventing.Reader.EventLogConfiguration]$Log, [string]$Setting, [string]$Value)
    switch ($Setting) {
        'IsEnabled' { $Log.IsEnabled = $Value -eq 'True' }
        'MaximumSizeInBytes' { $Log.MaximumSizeInBytes = [long]$Value }
        'SecurityDescriptor' { $Log.SecurityDescriptor = $Value }
    }
    $Log.SaveChanges()
}

function Add-Reader {
    # The access list with read for Event Log Readers, or as it was where they have it.
    param([string]$Sddl)
    $list = (New-Object Security.AccessControl.RawSecurityDescriptor($Sddl)).DiscretionaryAcl
    $reads = @($list | Where-Object { $_ -is [Security.AccessControl.CommonAce] -and $_.AceQualifier -eq 'AccessAllowed' -and $_.SecurityIdentifier -eq $Readers -and ($_.AccessMask -band 1) })
    if ($reads) { return $Sddl }
    # Before the audit entries, which can have flags of their own (S:AI).
    $audit = [regex]::Match($Sddl, 'S:[A-Z]*\(')
    return $Sddl.Insert($(if ($audit.Success) { $audit.Index } else { $Sddl.Length }), "(A;;0x1;;;$Readers)")
}

function Restore-Value {
    # Puts one noted value back, unless it is no longer what this script set.
    [CmdletBinding(SupportsShouldProcess)]
    param([Microsoft.Win32.RegistryKey]$Notes, [string]$Name)
    $logName, $setting = $Name -split ' ', 2
    $before, $after = $Notes.GetValue($Name)
    $log = Get-Log $logName
    $now = if ($log) { "$($log.$setting)" }
    if (-not $PSCmdlet.ShouldProcess($Name, 'Put back')) { return }
    if (-not $log) { Format-Step $Name 'Forgotten' 'This host has no such log now' }
    elseif ($now -cne $after) { Format-Step $Name 'Forgotten' "Somebody has changed it since, so it stays $now" }
    # Windows makes a log's file no smaller until somebody clears it.
    elseif ($setting -eq 'MaximumSizeInBytes' -and $log.FileSize -gt [long]$before + 64KB) { Format-Step $Name 'Forgotten' "It holds more than its old size, so it stays $now. Clear it to set $before" }
    else {
        Set-LogValue -Log $log -Setting $setting -Value $before
        Format-Step $Name 'Restored' "From $after to $before"
    }
    $Notes.DeleteValue($Name)
}

function Test-Forwarding {
    $policy = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction SilentlyContinue
    return [bool]($policy -and $policy.ValueCount)
}

function Remove-Reader {
    # Takes NETWORK SERVICE out of Event Log Readers. A domain controller has no local groups.
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4) { return }
    # ADSI, because Get-LocalGroupMember throws in 5.1 when the group holds a deleted account.
    $name = $Readers.Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $group = [ADSI]"WinNT://./$name,group"
    $members = @($group.psbase.Invoke('Members') | ForEach-Object {
            $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
            (New-Object Security.Principal.SecurityIdentifier($bytes, 0)).Value
        })
    if ($members -notcontains 'S-1-5-20' -or -not $PSCmdlet.ShouldProcess($name, 'Take NETWORK SERVICE out')) { return }
    Remove-LocalGroupMember -SID $Readers -Member 'S-1-5-20'
    Format-Step $name 'Restored' 'NETWORK SERVICE is out, and WinRM sees that when it next starts'
}

function Reset-WinRm {
    # Windows 10 and 11 ship it manual, and Windows Server automatic. One with a listener is used for more.
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if ((Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -ne 1 -or (Get-Service -Name WinRM).StartType -ne 'Automatic') { return }
    if (Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue) { return }
    if (-not $PSCmdlet.ShouldProcess('WinRM', 'Set to manual')) { return }
    Set-Service -Name WinRM -StartupType Manual
    Format-Step 'WinRM' 'Restored' 'From automatic to manual'
}

$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$notes = $machine.OpenSubKey($StateKey, $true)
try {
    if ($Uninstall) {
        if (-not $notes -and -not (Test-Path -LiteralPath "HKLM:\$PolicyKey")) { return Format-Step 'Event logs' 'NotInstalled' }
        if (Test-Forwarding) { return Format-Step 'Forwarding' 'Unchanged' 'A policy still has this host forward, so its logs, WinRM and Event Log Readers stay as they are. Take the policy off, then run this again.' }
        foreach ($name in @(if ($notes) { $notes.GetValueNames() })) { Restore-Value -Notes $notes -Name $name }
        Remove-Reader
        Reset-WinRm
        # A declined log keeps its note.
        if (-not ($notes -and $notes.ValueCount) -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Remove')) {
            if ($notes) { $notes.Dispose() }
            foreach ($key in $StateKey, $PolicyKey) { $machine.DeleteSubKeyTree($key, $false) }
            # The HyperI key goes with the last thing in it.
            $shared = $machine.OpenSubKey('SOFTWARE\HyperI')
            $empty = $shared -and -not ($shared.SubKeyCount + $shared.ValueCount)
            if ($shared) { $shared.Dispose() }
            if ($empty) { $machine.DeleteSubKey('SOFTWARE\HyperI', $false) }
        }
        return
    }

    # The key also says that this host was set up, where nothing had to change.
    if (-not $notes -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Create')) { $notes = $machine.CreateSubKey($StateKey) }
    if (-not $notes -and -not $WhatIfPreference) { return }
    $wanted = [ordered]@{}
    foreach ($name in $TurnedOn) { $wanted["$name IsEnabled"] = { 'True' } }
    foreach ($name in $Opened) { $wanted["$name SecurityDescriptor"] = { Add-Reader $args[0] } }
    if ($SecurityLogSizeMB) { $wanted['Security MaximumSizeInBytes'] = { [Math]::Max([long]$args[0], $SecurityLogSizeMB * 1MB) } }
    if ($PowerShellLogSizeMB) { $wanted['Microsoft-Windows-PowerShell/Operational MaximumSizeInBytes'] = { [Math]::Max([long]$args[0], $PowerShellLogSizeMB * 1MB) } }
    # A setting an earlier run made and this one doesn't ask for.
    foreach ($name in @(if ($notes) { $notes.GetValueNames() | Where-Object { -not $wanted.Contains($_) } })) { Restore-Value -Notes $notes -Name $name }

    foreach ($name in $wanted.Keys) {
        $logName, $setting = $name -split ' ', 2
        $log = Get-Log $logName
        if (-not $log) { Format-Step $name 'Unchanged' 'This Windows has no such log'; continue }
        $now = "$($log.$setting)"
        $note = @(if ($notes) { $notes.GetValue($name) })
        # From the value before this script's, so a smaller size than last time shrinks the log again.
        $before = if ($note -and $note[1] -ceq $now) { $note[0] } else { $now }
        $target = "$(& $wanted[$name] $before)"
        if ($target -ceq $now) { Format-Step $name 'Unchanged'; continue }
        if (-not $PSCmdlet.ShouldProcess($name, "Set to $target")) { continue }
        # Noted first, so a run that stops halfway can still be undone.
        $notes.SetValue($name, [string[]]@($before, $target), 'MultiString')
        Set-LogValue -Log $log -Setting $setting -Value $target
        # As Windows gives it back, which can be the same list in other words.
        $notes.SetValue($name, [string[]]@($before, "$((Get-Log $logName).$setting)"), 'MultiString')
        Format-Step $name 'Updated' "From $now to $target"
    }
}
finally {
    if ($notes) { $notes.Dispose() }
    $machine.Dispose()
}
