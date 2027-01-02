<#
.SYNOPSIS
Causes the event each rule of a Sysmon config needs, and saves what Sysmon logged.

.DESCRIPTION
Runs on a disposable Windows host as administrator: a CI runner or a lab VM. It
reads config.xml and plan.json, which sysmon_fire.py writes, and writes events.txt and
failed.txt. It leaves its programs, its Sysmon and the changes they made.

A program of ours, Fire.cs, does one harmless thing at a time under the name a rule
looks for. Nothing here runs the program a rule is about.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$Folder,
    [Parameter(Mandatory)][string]$Sysmon
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$Fire = Join-Path $env:SystemDrive 'hyperi-fire'
$Stub = "$Fire\stub.exe"
$Log = 'Microsoft-Windows-Sysmon/Operational'
$Patience = 60000
$Protected = '^c:\\windows\\system32\\(lsass|winlogon|csrss|wininit|services)\.exe$'
$plan = Get-Content -LiteralPath (Join-Path $Folder 'plan.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$failed = New-Object Collections.Generic.List[string]
$again = New-Object Collections.Generic.List[string]
$made = @{}
# Windows' own, before ours run under the same names.
$real = @{}
foreach ($name in 'lsass', 'winlogon', 'csrss', 'wininit', 'services') { $real[$name] = (Get-Process -Name $name | Sort-Object Id | Select-Object -First 1).Id }

$null = New-Item -ItemType Directory -Path $Fire -Force
$source = Join-Path $PSScriptRoot 'Fire.cs'
$compiler = Join-Path ([Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()) 'csc.exe'
& $compiler /nologo "/out:$Stub" $source
# A 64-bit program can't load a 32-bit library.
& $compiler /nologo /platform:x86 "/out:$Fire\stub32.exe" $source
# A library of Windows' own, whose signature a byte more at its end breaks.
[IO.File]::WriteAllBytes("$Fire\stub.dll", [IO.File]::ReadAllBytes("$env:SystemRoot\System32\version.dll") + [byte]0)
Add-Type -Path $source

$address = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254)\.' } | Select-Object -First 1).IPAddress
$account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

function Get-Program {
    # Our program, with the stored name and product a rule asks for.
    param([string]$Name, [string]$Product)
    if ($Name -in '', 'stub.exe' -and $Product -in '', 'stub') { return $Stub }
    $key = "$Name|$Product"
    if (-not $made.ContainsKey($key)) {
        $at = "$Fire\made\$($made.Count)"
        $null = New-Item -ItemType Directory -Path $at -Force
        Set-Content -LiteralPath "$at\product.cs" -Value "[assembly: System.Reflection.AssemblyProduct(@`"$Product`")]"
        & $compiler /nologo "/out:$at\$Name" $source "$at\product.cs" | Out-Null
        $made[$key] = "$at\$Name"
    }
    return $made[$key]
}

function Add-Copy {
    param([string]$From, [string]$To)
    if (Test-Path -LiteralPath $To) {
        if ($To -notlike "$Fire\*") { throw "$To is there already" }
        return
    }
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($To))
    [IO.File]::Copy($From, $To)
}

function Get-Place {
    # Where our program has to run from to show as an image, and it is there when this returns.
    param([string]$Image, [string]$From)
    if ($Image -like '\*') { return "\\localhost\$($env:SystemDrive[0])`$\hyperi-fire\stub.exe" }
    Add-Copy $From $Image
    return $Image
}

function Get-Action {
    # What our program does for an event, and the folder it needs.
    param([string]$Kind, $Fields)
    if ($Fields.PSObject.Properties['TargetFilename']) {
        $file, $stream = $Fields.TargetFilename.Substring(2) -split ':', 2
        $file = $Fields.TargetFilename.Substring(0, 2) + $file
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
    }
    switch ($Kind) {
        'FileCreate' { "file`t$file" }
        'FileDeleteDetected' { "file`t$file" }
        'FileExecutableDetected' { "program`t$file`t$Stub" }
        'FileCreateTime' { "time`t$file" }
        # A file that gets a stream is logged as well as the stream.
        'FileCreateStreamHash' { "stream`t$file`t$(if ($stream) { $stream } else { 'hyperi' })`t$($Fields.Contents)" }
        'RegistryEvent' {
            $key = $Fields.TargetObject.Replace('S-1-5-21-0', $account)
            if ($Fields.EventType -like '*Key') { "key`t$key" } else { "value`t$key`t$($Fields.Details)" }
        }
        'DnsQuery' { "dns`t$($Fields.QueryName)" }
        'NetworkConnect' { "connect`t$address`t$($Fields.DestinationPort)`t$($Fields.SourcePort)`t$($Fields.Protocol)" }
        'PipeEvent' { "pipe`t$($Fields.PipeName)`t$($Fields.EventType)" }
        'ImageLoad' {
            $library = $Fields.ImageLoaded
            if ($library -like '\\*') { $library = "\\localhost\$($env:SystemDrive[0])`$\hyperi-fire\stub.dll" }
            elseif (-not (Test-Path -LiteralPath $library)) { Add-Copy "$Fire\stub.dll" $library }
            "load`t$library"
        }
        default { '' }
    }
}

function Invoke-Event {
    # Causes one event and returns our program's exit code.
    param($Row)
    $f = $Row.Fields
    switch ($Row.Event) {
        'ProcessCreate' {
            if ($f.ParentImage -eq $Stub -and $f.ParentCommandLine -eq 'stub.exe') { return [Fire]::Start($Row.Image, $f.CommandLine, $null, $Patience) }
            return [Fire]::Start($f.ParentImage, $f.ParentCommandLine, "start`t$($Row.Image)`t$($f.CommandLine)", $Patience)
        }
        'WmiEvent' {
            $filter = @{ Name = 'hyperi'; EventNamespace = 'root\cimv2'; QueryLanguage = 'WQL'; Query = "SELECT * FROM __InstanceCreationEvent WITHIN 9999 WHERE TargetInstance ISA 'Win32_NTDomain'" }
            New-CimInstance -Namespace root/subscription -ClassName __EventFilter -Property $filter | Remove-CimInstance
            return 0
        }
        { $_ -in 'CreateRemoteThread', 'ProcessAccess' } {
            $ours = $f.TargetImage -notmatch $Protected
            $target = if ($ours) { [Fire]::Start($f.TargetImage, 'stub.exe', "sleep`t$Patience", 0) } else { $real[[IO.Path]::GetFileNameWithoutExtension($f.TargetImage)] }
            $action = if ($Row.Event -eq 'CreateRemoteThread') { "break`t$target" } elseif ($f.CallTrace -match '^(dbghelp|dbgcore)') { "dump`t$target`t$Fire\child.dmp" } else { "open`t$target`t$($f.GrantedAccess)" }
            return [Fire]::Start($Row.Image, 'stub.exe', $action, $Patience)
        }
        default { return [Fire]::Start($Row.Image, 'stub.exe', $Row.Action, $Patience) }
    }
}

$ready = foreach ($row in $plan) {
    $f = $row.fields
    if (-not $f.PSObject.Properties['Image']) { continue }
    try {
        $image = if ($row.event -in 'ProcessAccess', 'CreateRemoteThread') { $f.SourceImage } else { $f.Image }
        $program = if ($row.event -eq 'ProcessCreate') { Get-Program $f.OriginalFileName $f.Product }
        elseif ($row.event -eq 'ImageLoad' -and $f.ImageLoaded -like '*\SysWOW64\*') { "$Fire\stub32.exe" }
        else { $Stub }
        foreach ($other in 'ParentImage', 'TargetImage') {
            if ($f.PSObject.Properties[$other] -and $f.$other -notmatch $Protected) { Add-Copy $Stub $f.$other }
        }
        [pscustomobject]@{ Number = $row.number; Event = $row.event; Fields = $f; Image = Get-Place $image $program; Action = Get-Action $row.event $f }
    }
    catch { $failed.Add("$($row.number) $($row.event): $($_.Exception.Message)") }
}
"$(@($ready).Count) of $(@($plan).Count) events ready, from $($made.Count + 1) programs"

# Sysmon prints its banner on stderr, which PowerShell would stop at.
cmd.exe /c "`"$Sysmon`" -accepteula -i `"$Folder\config.xml`" 2>&1" | Select-Object -Last 1
if ($LASTEXITCODE) { throw "Sysmon ended with $LASTEXITCODE" }
wevtutil.exe set-log $Log /maxsize:1073741824
# Its pipe is logged only where Windows makes it after Sysmon has started.
Get-Service RemoteRegistry | Where-Object { $_.StartType -ne 'Disabled' } | Restart-Service -Force
# Sysmon can run without its rules for some seconds after it loads them.
$last = (Get-Date).AddMinutes(1)
do {
    if ((Get-Date) -gt $last) { throw 'Sysmon logged nothing by its rules in a minute' }
    $null = [Fire]::Start($Stub, 'stub.exe hyperi-mark-0', $null, $Patience)
    Start-Sleep -Seconds 1
    $marked = @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = 1 } -ErrorAction SilentlyContinue | Where-Object { $_.Properties[0].Value -eq 'mark' })
} until ($marked)

$clock = [Diagnostics.Stopwatch]::StartNew()
foreach ($row in $ready) {
    $null = [Fire]::Start($Stub, "stub.exe hyperi-mark-$($row.Number)", $null, $Patience)
    try { $code = Invoke-Event $row } catch { $code = $_.Exception.GetBaseException().Message }
    if ($code -eq 0) { continue }
    $failed.Add("$($row.Number) $($row.Event): ended with $code")
    if ($row.Event -in 'FileCreate', 'PipeEvent', 'RegistryEvent') { $again.Add($row.Action) }
}
"Caused in $([int]$clock.Elapsed.TotalSeconds) s, $($again.Count) of them again as the system"

# Windows lets its own account write where it stops an administrator.
[IO.File]::WriteAllLines("$Fire\again.txt", $again)
$action = New-ScheduledTaskAction -Execute $Stub -Argument "--all $Fire\again.txt"
$null = Register-ScheduledTask -TaskName hyperi-fire -Action $action -User SYSTEM -RunLevel Highest -Force
Start-ScheduledTask -TaskName hyperi-fire
$last = (Get-Date).AddMinutes(5)
do {
    if ((Get-Date) -gt $last) { throw 'The part that runs as the system is still going after 5 minutes' }
    Start-Sleep -Seconds 2
    # 267011 is a task that has never run.
} while ((Get-ScheduledTask -TaskName hyperi-fire).State -ne 'Ready' -or (Get-ScheduledTaskInfo -TaskName hyperi-fire).LastTaskResult -eq 267011)
# The time a log takes to write an event.
Start-Sleep -Seconds 10
Unregister-ScheduledTask -TaskName hyperi-fire -Confirm:$false

$reader = New-Object Diagnostics.Eventing.Reader.EventLogReader($Log, 'LogName')
$writer = New-Object IO.StreamWriter((Join-Path $Folder 'events.txt'), $false, (New-Object Text.UTF8Encoding($false)))
while ($null -ne ($record = $reader.ReadEvent())) {
    $writer.WriteLine($record.ToXml())
    $record.Dispose()
}
$writer.Close()
$reader.Dispose()
if (Test-Path -LiteralPath "$Fire\errors.txt") { $failed.AddRange([IO.File]::ReadAllLines("$Fire\errors.txt")) }
[IO.File]::WriteAllLines((Join-Path $Folder 'failed.txt'), $failed)
