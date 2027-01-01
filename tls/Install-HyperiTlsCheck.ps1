<#
.SYNOPSIS
Install, update or remove the hourly TLS check on this host.

.DESCRIPTION
Copies Invoke-HyperiTlsCheck.ps1 and its lists to C:\Program Files\HyperI\TlsCheck and books it at
startup and hourly as NT SERVICE\HyperITlsCheck, an account with no password that nothing else uses.
A disabled service of that name holds the account and never starts. The check writes to a log of its own,
HyperI-Compliance, that its account and administrators alone can write and Event Log Readers can read.

A second run changes only what differs, so a startup script or a deployment tool can run it each time.
It fails when the check it booked can't run, and warns when Windows hasn't finished the first run after a minute.
Needs administrator rights.

.PARAMETER TlsCheckProfile
A built-in profile, cnsa2 or cnsa2-strict.

.PARAMETER TlsCheckProfilePath
A profile of your own as JSON, which takes the place of -TlsCheckProfile.

.PARAMETER IntervalMinutes
How often the check runs, up to an hour. The first run after 24 hours sends every result, so a longer interval would send them late.

.PARAMETER Uninstall
Remove the task, the service, the files and the saved results. The log stays while it has records, as it can hold the only copy, and
the output's Kept says how many. Windows holds the account's user folder until a restart, so run it again after one to delete that too.

.PARAMETER Purge
With -Uninstall, remove the log and its records too. Windows holds the empty log file until a restart as well.

.EXAMPLE
.\Install-HyperiTlsCheck.ps1

.EXAMPLE
.\Install-HyperiTlsCheck.ps1 -TlsCheckProfilePath .\our-tls-profile.json
#>
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,62}$')]
    [string]$TlsCheckProfile = 'cnsa2',

    [Parameter(ParameterSetName = 'Install')]
    [string]$TlsCheckProfilePath,

    [Parameter(ParameterSetName = 'Install')]
    [ValidateRange(5, 60)]
    [int]$IntervalMinutes = 60,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall,

    [Parameter(ParameterSetName = 'Uninstall')]
    [switch]$Purge
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$ServiceName = 'HyperITlsCheck'
$LogName = 'HyperI-Compliance'
$ProgramFolder = 'C:\Program Files\HyperI\TlsCheck'
$ScriptName = 'Invoke-HyperiTlsCheck.ps1'
$StateKey = 'SOFTWARE\HyperI\TlsCheck'
$LogKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$LogName"
# A value of the log's own key, so it goes when the log does.
$KeptName = 'HyperIKept'
$TaskFolder = '\HyperI'
$TaskName = 'TlsCheck'
$System32 = [Environment]::SystemDirectory
$MessageFile = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll'
$LogBytes = 4MB
# Task Scheduler's own numbers: create or update, log on as a service account, and a task's states and results.
$CreateOrUpdate = 6
$LogonServiceAccount = 5
$Queued = 2
$Running = 4
$NotRunYet = 0x41303
$StillRunning = 0x41301
$NotThere = 0x80070002, 0x80070003
$RunSeconds = 60

$changes = New-Object 'Collections.Generic.List[string]'
# The 64-bit view, so a 32-bit PowerShell, as some deployment agents start, writes where the check reads.
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)

function Invoke-ServiceControl {
    param([string[]]$Arguments)
    $said = & "$System32\sc.exe" @Arguments
    if ($LASTEXITCODE) { throw "sc.exe $($Arguments[0]) failed with $LASTEXITCODE`: $($said -join ' ')" }
}

function Get-JobTask {
    # The booked task, or nothing.
    param($Scheduler)
    try { return $Scheduler.GetFolder($TaskFolder).GetTask($TaskName) }
    catch {
        if ($_.Exception.GetBaseException().HResult -in $NotThere) { return }
        $problem = "The task $TaskFolder\$TaskName is there and can't be read: $($_.Exception.Message)"
        if ($Uninstall) { throw "Nothing was removed. $problem Delete $System32\Tasks$TaskFolder and run this again." }
        Write-Warning $problem
    }
}

function Get-RecordCount {
    # How many records a log or a log's file has, none where Windows has no such log. One Windows can't count reads as some.
    param([string]$Path, [Diagnostics.Eventing.Reader.PathType]$Kind)
    try {
        $count = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation($Path, $Kind).RecordCount
        return $(if ($null -eq $count) { 'unread' } else { [long]$count })
    }
    catch [Diagnostics.Eventing.Reader.EventLogNotFoundException] { return 0 }
}

function Get-AccessText {
    # An access list as text. Windows adds the AI flag to one it has stored.
    param($Security)
    return $Security.GetSecurityDescriptorSddlForm('Access') -replace '\AD:PAI', 'D:P'
}

function Set-FolderAccess {
    # The check's account can read, and no other account that is not an administrator can even open a file: one held open would stop every run.
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Sid)
    $wanted = New-Object Security.AccessControl.DirectorySecurity
    $wanted.SetSecurityDescriptorSddlForm("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;$Sid)", [Security.AccessControl.AccessControlSections]'Owner, Group, Access')
    if ((Test-Path -LiteralPath $ProgramFolder) -and (Get-AccessText -Security (Get-Acl -LiteralPath $ProgramFolder)) -eq (Get-AccessText -Security $wanted)) { return }
    if ($PSCmdlet.ShouldProcess($ProgramFolder, 'Create folder and limit who can open it')) {
        New-Item -ItemType Directory -Path $ProgramFolder -Force | Out-Null
        Set-Acl -LiteralPath $ProgramFolder -AclObject $wanted
        $changes.Add('folder')
    }
}

function Get-Sha256 {
    # Get-FileHash returns nothing under -WhatIf in Windows PowerShell 5.1.
    param([string]$Path)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Test-Current {
    # Whether an installed file is the one to install, with no access of its own and no mark of a download, which the task's execution policy rejects.
    param([string]$Source, [string]$Target)
    if (-not (Test-Path -LiteralPath $Target)) { return $false }
    if (Get-Item -LiteralPath $Target -Stream Zone.Identifier -ErrorAction SilentlyContinue) { return $false }
    if ((Get-Acl -LiteralPath $Target).Access | Where-Object { -not $_.IsInherited }) { return $false }
    return (Get-Sha256 -Path $Target) -eq (Get-Sha256 -Path $Source)
}

function Set-RegistryText {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path, [string]$Name, $Value, [string]$Type)
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($key -and $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') -eq $Value) { return }
    if ($PSCmdlet.ShouldProcess("$Path $Name", 'Set')) {
        if (-not $key) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
        $changes.Add("$LogName log")
    }
}

function Set-LogAccess {
    # Windows 11 ignores a CustomSD that comes after it registers the log, and its default lets any signed-in user write there.
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Access)
    if ($WhatIfPreference -and -not (Test-Path -LiteralPath $LogKey)) { return }
    $deadline = [datetime]::Now.AddSeconds(30)
    $log = $null
    while (-not $log) {
        try { $log = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration($LogName) }
        catch {
            if ([datetime]::Now -gt $deadline) { throw }
            Start-Sleep -Milliseconds 200
        }
    }
    try {
        $was = $log.SecurityDescriptor
        if ($was -eq $Access -or -not $PSCmdlet.ShouldProcess("$LogName log", 'Limit who can write to it, and clear it where there are no saved results')) { return }
        $log.SecurityDescriptor = $Access
        $log.SaveChanges()
        $changes.Add("$LogName log")
        # Another account could write there until now, and with no saved results nothing there is the check's. Clearing an empty log would send event 104, which reads as tampering.
        # What an earlier removal kept stays, whoever has changed the access list since.
        if ($machine.OpenSubKey($StateKey) -or (Get-Item -LiteralPath $LogKey).GetValue($KeptName) -or -not (Get-RecordCount -Path $LogName -Kind LogName)) { return }
        try { [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.ClearLog($LogName) }
        catch {
            # So that the next install tries again.
            $log.SecurityDescriptor = $was
            $log.SaveChanges()
            throw
        }
    }
    finally { $log.Dispose() }
}

function Invoke-PolicyRefresh {
    # Windows never forwards from a log made after it subscribed, and a forced refresh of its policies has it subscribe again.
    # A 32-bit PowerShell sees the same Policies key.
    $managers = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction SilentlyContinue
    if (-not $managers -or -not $managers.ValueCount) { return }
    # Windows drops a refresh asked for while its start-up scripts run, and then a restart of WinRM does the same.
    if (Get-Process -Name gpscript -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq 0 }) {
        try { Restart-Service -Name WinRM -Force -WarningAction SilentlyContinue }
        catch { Write-Warning "WinRM didn't restart. Restart this host, or its forwarding never reads the new log. $($_.Exception.Message)" }
        return
    }
    & "$([Environment]::SystemDirectory)\gpupdate.exe" /target:computer /force /wait:0 | Out-Null
    if ($LASTEXITCODE) { Write-Warning "gpupdate.exe failed with $LASTEXITCODE. Restart this host, or its forwarding never reads the new log." }
}

function Test-Booked {
    # Whether the booked task is the one to book and its last run ended well. Anything it can't read, such as a task another account made, is not.
    param($Task, [string]$Sid, [string]$Command, [string]$Arguments)
    if (-not $Task) { return $false }
    try {
        $booked = ([xml]$Task.Xml).Task
        $action = $booked.Actions.Exec
        $minutes = [Xml.XmlConvert]::ToTimeSpan($booked.Triggers.TimeTrigger.Repetition.Interval).TotalMinutes
        $triggers = @($Task.Definition.Triggers | Where-Object { $_.Enabled }).Count
        return $Task.Enabled -and $triggers -eq 2 -and $minutes -eq $IntervalMinutes -and $Task.LastTaskResult -in 0, $NotRunYet, $StillRunning -and
        $booked.Principals.Principal.UserId -eq $Sid -and $action.Command -eq $Command -and $action.Arguments -eq $Arguments
    }
    catch { return $false }
}

$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()

if ($Uninstall) {
    $task = Get-JobTask -Scheduler $scheduler
    # First, as the check still runs where this fails.
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -and $PSCmdlet.ShouldProcess($ServiceName, 'Delete service')) {
        Invoke-ServiceControl -Arguments 'delete', $ServiceName
        $changes.Add('service')
    }
    if ($task -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Delete task')) {
        $task.Stop(0)
        $scheduler.GetFolder($TaskFolder).DeleteTask($TaskName, 0)
        # Other HyperI tasks keep the folder.
        try { $scheduler.GetFolder('\').DeleteFolder($TaskFolder.TrimStart('\'), 0) } catch { Write-Verbose "Kept the task folder: $_" }
        $changes.Add('task')
    }
    # Windows made the account a user folder at its first run, and holds it until a restart.
    $userFolder = Get-CimInstance -ClassName Win32_UserProfile -Filter "LocalPath LIKE '%$ServiceName'" | Where-Object { $_.LocalPath -eq (Join-Path $env:SystemRoot "ServiceProfiles\$ServiceName") }
    if ($userFolder -and $PSCmdlet.ShouldProcess($userFolder.LocalPath, 'Delete user folder')) {
        try {
            Remove-CimInstance -InputObject $userFolder
            $changes.Add('user folder')
        }
        catch { Write-Warning "$($userFolder.LocalPath) stays until you run this again after a restart: $($_.Exception.Message)" }
    }
    if ((Test-Path -LiteralPath $ProgramFolder) -and $PSCmdlet.ShouldProcess($ProgramFolder, 'Delete')) {
        Remove-Item -LiteralPath $ProgramFolder -Recurse -Force
        $shared = Split-Path -Path $ProgramFolder
        if (-not (Get-ChildItem -LiteralPath $shared -Force)) { Remove-Item -LiteralPath $shared }
        $changes.Add('folder')
    }
    if ($machine.OpenSubKey($StateKey) -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Delete')) {
        $machine.DeleteSubKeyTree($StateKey)
        # The HyperI key goes with the last thing in it.
        $shared = $machine.OpenSubKey('SOFTWARE\HyperI')
        $empty = $shared -and -not ($shared.SubKeyCount + $shared.ValueCount)
        if ($shared) { $shared.Dispose() }
        if ($empty) { $machine.DeleteSubKey('SOFTWARE\HyperI', $false) }
        $changes.Add('saved results')
    }
    $records = 0
    $place = "the $LogName log"
    if (Test-Path -LiteralPath $LogKey) {
        if (-not $Purge) { $records = Get-RecordCount -Path $LogName -Kind LogName }
        if (-not $records -and $PSCmdlet.ShouldProcess($LogName, 'Delete log')) {
            Remove-EventLog -LogName $LogName
            $changes.Add("$LogName log")
        }
        elseif ($records -and $PSCmdlet.ShouldProcess($LogName, 'Mark its records as kept')) { New-ItemProperty -LiteralPath $LogKey -Name $KeptName -Value 1 -PropertyType DWord -Force | Out-Null }
    }
    # A 32-bit PowerShell sees the 64-bit System32 as Sysnative.
    $logFile = @('Sysnative', 'System32' | ForEach-Object { Join-Path $env:SystemRoot "$_\winevt\Logs\$LogName.evtx" } | Where-Object { Test-Path -LiteralPath $_ }) | Select-Object -First 1
    if ($logFile -and -not $records -and -not $Purge) {
        # A log somebody deleted by hand can leave its records in the file.
        $place = $logFile
        try { $records = Get-RecordCount -Path $logFile -Kind FilePath } catch { $records = "unread, $($_.Exception.Message)" }
    }
    if ($logFile -and -not $records -and $PSCmdlet.ShouldProcess($logFile, 'Delete')) {
        try {
            [IO.File]::Delete($logFile)
            $changes.Add('log file')
        }
        catch {
            $why = $_.Exception.Message
            $held = try { Get-RecordCount -Path $logFile -Kind FilePath } catch { 'unread' }
            Write-Warning "$logFile stays until you run this again after a restart. Records in it: $held. $why"
        }
    }
    return [pscustomobject]@{ Action = $(if ($changes.Count) { 'Uninstalled' } else { 'NotInstalled' }); Changed = @($changes); Kept = $(if ($records) { "$place, which -Purge removes. Records: $records" }); LastResult = $null }
}

if (-not $System32.StartsWith('C:\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Windows is not on C:, where the check has its files.' }

$sources = [ordered]@{ $ScriptName = Join-Path $PSScriptRoot $ScriptName }
# The lists sit beside this script in a GPO, and in their own folder in the download.
$sources['compliance.json'] = @("$PSScriptRoot\compliance.json", "$PSScriptRoot\..\shared\compliance\compliance.json") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $sources['compliance.json']) { throw "compliance.json is not beside $PSCommandPath or in ..\shared\compliance." }
$hash = Get-Sha256 -Path $sources['compliance.json']
if (-not [IO.File]::ReadAllText($sources[$ScriptName]).Contains("'$hash'")) { throw "$($sources['compliance.json']) is not the one $ScriptName was built with. Take both from one release." }
if ($TlsCheckProfilePath) { $sources['profile.json'] = (Resolve-Path -LiteralPath $TlsCheckProfilePath).ProviderPath }
else {
    $builtIn = @((ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($sources['compliance.json']))).profiles.PSObject.Properties | ForEach-Object { $_.Name })
    if ($builtIn -cnotcontains $TlsCheckProfile) { throw "No built-in profile is named $TlsCheckProfile. There is $($builtIn -join ' and ')." }
}

$account = [Security.Principal.NTAccount]"NT SERVICE\$ServiceName"
$installed = $false
if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Create the disabled service that holds the account')) {
        Invoke-ServiceControl -Arguments 'create', $ServiceName, 'binPath=', "$System32\svchost.exe -k $ServiceName", 'start=', 'disabled', 'obj=', $account.Value, 'DisplayName=', 'HyperI TLS check account'
        Invoke-ServiceControl -Arguments 'description', $ServiceName, 'Holds the account the hourly HyperI TLS check runs as. It never starts.'
        $installed = $true
        $changes.Add('service')
    }
    elseif (-not $WhatIfPreference) { throw 'Nothing was installed, as the check has no account without that service.' }
}
# With -WhatIf on a new host the account isn't there to look up, and nothing is given to this one.
$sid = if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { $account.Translate([Security.Principal.SecurityIdentifier]).Value } else { 'S-1-5-80-0' }

Set-FolderAccess -Sid $sid
$stale = @($sources.Keys | Where-Object { -not (Test-Current -Source $sources[$_] -Target (Join-Path $ProgramFolder $_)) })
$oldProfile = Join-Path $ProgramFolder 'profile.json'
$dropProfile = -not $TlsCheckProfilePath -and (Test-Path -LiteralPath $oldProfile)
$task = Get-JobTask -Scheduler $scheduler
# A run in the middle of an update would find files from two versions.
$paused = $task -and $task.Enabled -and ($stale.Count -or $dropProfile) -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Pause while files change')
if ($paused) {
    $task.Enabled = $false
    $task.Stop(0)
}
try {
    foreach ($name in $stale) {
        $target = Join-Path $ProgramFolder $name
        if ($PSCmdlet.ShouldProcess($target, 'Copy')) {
            # Read first, so a source out of reach leaves the old file. Written as a new one, it has no mark of a download and no access of its own.
            $bytes = [IO.File]::ReadAllBytes($sources[$name])
            if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
            [IO.File]::WriteAllBytes($target, $bytes)
            $changes.Add($name)
        }
    }
    if ($dropProfile -and $PSCmdlet.ShouldProcess($oldProfile, 'Delete')) {
        Remove-Item -LiteralPath $oldProfile
        $changes.Add('profile.json')
    }
}
# After an update that failed the check still runs, and it reports files that don't match.
finally { if ($paused) { $task.Enabled = $true } }

$newLog = -not (Test-Path -LiteralPath $LogKey)
# The access list goes in before the source, or anyone could write to the log at first.
$access = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x2;;;$sid)(A;;0x1;;;S-1-5-32-573)"
Set-RegistryText -Path $LogKey -Name 'CustomSD' -Value $access -Type String
Set-RegistryText -Path $LogKey -Name 'MaxSize' -Value $LogBytes -Type DWord
Set-RegistryText -Path $LogKey -Name 'Retention' -Value 0 -Type DWord
Set-RegistryText -Path "$LogKey\$LogName" -Name 'EventMessageFile' -Value $MessageFile -Type ExpandString
try { Set-LogAccess -Access $access }
catch {
    # So that the next run makes the log again, and has the host subscribe again.
    if ($newLog) { Remove-Item -LiteralPath $LogKey -Recurse -ErrorAction SilentlyContinue }
    throw
}
# Before the steps that can fail, as the next run finds the log there.
if ($newLog -and (Test-Path -LiteralPath $LogKey)) { Invoke-PolicyRefresh }

$stateAccess = New-Object Security.AccessControl.RegistrySecurity
$stateAccess.SetSecurityDescriptorSddlForm("O:BAG:SYD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;0x2001b;;;$sid)", [Security.AccessControl.AccessControlSections]'Owner, Group, Access')
$there = $machine.OpenSubKey($StateKey)
if (-not $there -or (Get-AccessText -Security $there.GetAccessControl('Access')) -ne (Get-AccessText -Security $stateAccess)) {
    if ($PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Create the key for saved results')) {
        $machine.CreateSubKey($StateKey).Dispose()
        $full = [Security.AccessControl.RegistryRights]::FullControl
        $key = $machine.OpenSubKey($StateKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $full)
        try { $key.SetAccessControl($stateAccess) } finally { $key.Dispose() }
        $changes.Add('saved results')
    }
}

$command = "$System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$ProgramFolder\$ScriptName`" -TlsCheckProfile $TlsCheckProfile -IntervalSeconds $($IntervalMinutes * 60)"
$definition = @"
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>HyperI</Author>
    <Description>Reports how this host's TLS settings compare with a profile, to the $LogName log.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Delay>PT1M</Delay></BootTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT${IntervalMinutes}M</Interval></Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <RandomDelay>PT$([int][Math]::Ceiling($IntervalMinutes / 6))M</RandomDelay>
    </TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>$sid</UserId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$command</Command>
      <Arguments>$([Security.SecurityElement]::Escape($arguments))</Arguments>
      <WorkingDirectory>$System32</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
if (-not (Test-Booked -Task $task -Sid $sid -Command $command -Arguments $arguments) -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Book the check')) {
    # The check's account can read its own task, and administrators alone can change it or add one beside it.
    $folderAccess = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;$sid)"
    $taskAccess = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;$sid)"
    try {
        try { $folder = $scheduler.GetFolder($TaskFolder) }
        catch { $folder = $scheduler.GetFolder('\').CreateFolder($TaskFolder.TrimStart('\'), $folderAccess) }
        $folder.SetSecurityDescriptor($folderAccess, 0)
        # Any account can add a task to a folder it finds open, and an update would keep parts of one planted there.
        try { $folder.DeleteTask($TaskName, 0) }
        catch { if ($_.Exception.GetBaseException().HResult -notin $NotThere) { throw } }
        $task = $folder.RegisterTask($TaskName, $definition, $CreateOrUpdate, $account.Value, [Type]::Missing, $LogonServiceAccount, $taskAccess)
    }
    catch { throw "The check could not be booked: $($_.Exception.Message) Another account may have made $TaskFolder in Task Scheduler. Delete $System32\Tasks$TaskFolder and run this again." }
    $changes.Add('task')
}

$result = $null
$problem = ''
if ($changes.Count -and $task) {
    $task.Stop(0)
    $before = $task.LastRunTime
    $deadline = [datetime]::Now.AddSeconds($RunSeconds)
    [void]$task.Run($null)
    do {
        Start-Sleep -Milliseconds 500
        $task = Get-JobTask -Scheduler $scheduler
        # Read once: each read asks Task Scheduler again.
        $state = $task.State
        $result = $task.LastTaskResult
        $ended = $task.LastRunTime -gt $before -and $state -notin $Queued, $Running -and $result -notin $NotRunYet, $StillRunning
    } while (-not $ended -and [datetime]::Now -lt $deadline)
    if (-not $ended) {
        # The task still holds the last run's result, or 0.
        $result = $null
        # Windows can hold a task back for minutes after a slow start.
        if ($state -in $Queued, $Running) { Write-Warning "The check is booked and its first run has not finished after $RunSeconds seconds. Its results go to the $LogName log when it does." }
        else { $problem = "The check is booked and did not finish a run in $RunSeconds seconds. NT SERVICE\ALL SERVICES needs the Log on as a service right, which a group policy can take away." }
    }
    elseif ($result) { $problem = "The check is booked and its run ended with $result. The newest event in the $LogName log says why, and so does running $ScriptName -Show." }
}
$action = if ($installed) { 'Installed' } elseif ($changes.Count) { 'Updated' } else { 'Unchanged' }
[pscustomobject]@{ Action = $action; Changed = @($changes | Select-Object -Unique); LastResult = $result }
if ($problem) { throw $problem }
