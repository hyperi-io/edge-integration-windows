<#
.SYNOPSIS
Run one fixed workload with Sysmon off, then at each level, and report what it cost.

.DESCRIPTION
For each run: the workload's elapsed time, the CPU time the Sysmon service used
during it, and the events Sysmon logged, by event ID. Sysmon is uninstalled at
the end. Run elevated, on a host you can spare: it installs and removes Sysmon.

.PARAMETER Count
How many of each operation the workload does.

.PARAMETER Levels
The levels to measure, after a run with Sysmon off.

.PARAMETER Repeat
How many rounds of off and every level, so the spread across rounds shows how far one figure can be trusted.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [int]$Count = 200,
    [ValidateSet('low', 'medium', 'high')]
    [string[]]$Levels = @('low', 'medium', 'high'),
    [ValidateRange(1, 20)]
    [int]$Repeat = 1
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$sysmon = Join-Path $PSScriptRoot '..\sysmon'
$installer = Join-Path $sysmon 'Install-HyperiSysmon.ps1'
$log = 'Microsoft-Windows-Sysmon/Operational'
$registry = 'HKCU:\Software\HyperIBench'
$scratch = Join-Path $env:TEMP ('hyperi-bench-' + [IO.Path]::GetRandomFileName())

function Invoke-Workload {
    # Process starts, file writes, registry writes, DNS lookups and TCP connections, $Count of each bar the network.
    param([int]$Count)

    New-Item -ItemType Directory -Path $scratch -Force | Out-Null
    New-Item -Path $registry -Force | Out-Null
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    for ($i = 0; $i -lt $Count; $i++) {
        & $cmd /c exit
        Set-Content -LiteralPath (Join-Path $scratch "$i.txt") -Value $i
        Set-ItemProperty -LiteralPath $registry -Name "v$i" -Value $i
    }
    for ($i = 0; $i -lt [Math]::Max(1, [int]($Count / 4)); $i++) {
        Resolve-DnsName -Name "hp$i-$([guid]::NewGuid().ToString('N').Substring(0, 8)).example.com" -ErrorAction SilentlyContinue | Out-Null
        $client = New-Object Net.Sockets.TcpClient
        try { $client.Connect('1.1.1.1', 443) } catch { Write-Verbose "connect failed: $_" } finally { $client.Close() }
    }
    Remove-Item -LiteralPath $scratch -Recurse -Force
    Remove-Item -LiteralPath $registry -Recurse -Force
}

function Get-SysmonCpu {
    $process = Get-Process -Name 'Sysmon64', 'Sysmon64a', 'Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($process) { return $process.TotalProcessorTime.TotalMilliseconds }
    return 0
}

function Wait-SysmonIdle {
    # A fresh install keeps Sysmon busy for seconds, which would be counted against the first level.
    $deadline = (Get-Date).AddSeconds(60)
    $last = Get-SysmonCpu
    do {
        Start-Sleep -Seconds 2
        $now = Get-SysmonCpu
        $busy = ($now - $last) -gt 50
        $last = $now
    } while ($busy -and (Get-Date) -lt $deadline)
}

function Measure-Run {
    param([string]$Name, [int]$Count, [int]$Round)

    if (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue) { & wevtutil.exe cl $log }
    Wait-SysmonIdle
    $cpu = Get-SysmonCpu
    $since = Get-Date
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Invoke-Workload -Count $Count
    $clock.Stop()
    $elapsed = $clock.Elapsed
    Start-Sleep -Seconds 5
    # Read in a job: reading Sysmon events maps Sysmon64.exe as the message file, and that lock outlives the
    # read for the life of the process, so the next round's install could not replace the binary.
    $events = @(Start-Job -ScriptBlock {
            try { Get-WinEvent -FilterHashtable @{ LogName = $using:log; StartTime = $using:since } -ErrorAction Stop | Select-Object -Property Id }
            # With Sysmon off there is no channel to read.
            catch { if ($using:Name -ne 'off') { throw } }
        } | Receive-Job -Wait -AutoRemoveJob)
    $byId = $events | Group-Object -Property Id | Sort-Object { [int]$_.Name } | ForEach-Object { "$($_.Name):$($_.Count)" }
    [pscustomobject]@{
        Run          = $Name
        Round        = $Round
        WorkloadMs   = [int]$elapsed.TotalMilliseconds
        SysmonCpuMs  = [int]((Get-SysmonCpu) - $cpu)
        Events       = $events.Count
        EventsByType = $byId -join ' '
    }
}

$results = @()
for ($round = 1; $round -le $Repeat; $round++) {
    & $installer -Uninstall | Out-Null
    $results += Measure-Run -Name 'off' -Count $Count -Round $round
    foreach ($level in $Levels) {
        & $installer -ConfigPath (Join-Path $sysmon "hyperi-sysmon-$level.xml") -AcceptEula | Out-Null
        $results += Measure-Run -Name $level -Count $Count -Round $round
    }
}
& $installer -Uninstall | Out-Null
$results
