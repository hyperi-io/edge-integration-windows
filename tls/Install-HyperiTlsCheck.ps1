<#
.SYNOPSIS
Install, update or remove the hourly TLS check on this host.

.DESCRIPTION
Copies Invoke-HyperiTlsCheck.ps1 and its lists to C:\Program Files\HyperI\TlsCheck and books it at
startup and hourly as NT SERVICE\HyperITlsCheck, an account with no password that nothing else uses.
A disabled service of that name holds the account and never starts. The check writes to a log of its own,
HyperI-Compliance, that its account and administrators alone can write and Event Log Readers can read.

A second run changes only what differs, so a startup script or a deployment tool can run it each time.
Needs administrator rights.

.PARAMETER ProfileName
A built-in profile, cnsa2 or cnsa2-strict.

.PARAMETER ProfilePath
A profile of your own as JSON, which takes the place of -ProfileName. A profile.json beside this script
is used when this is left out.

.PARAMETER IntervalMinutes
How often the check runs.

.PARAMETER Uninstall
Remove the task, the service, the files, the saved results and the log with its records.

.EXAMPLE
.\Install-HyperiTlsCheck.ps1

.EXAMPLE
.\Install-HyperiTlsCheck.ps1 -ProfilePath .\our-tls-profile.json
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,62}$')]
    [string]$ProfileName = 'cnsa2',

    [Parameter(ParameterSetName = 'Install')]
    [string]$ProfilePath,

    [Parameter(ParameterSetName = 'Install')]
    [ValidateRange(5, 1440)]
    [int]$IntervalMinutes = 60,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$ServiceName = 'HyperITlsCheck'
$LogName = 'HyperI-Compliance'
$ProgramFolder = 'C:\Program Files\HyperI\TlsCheck'
$ScriptName = 'Invoke-HyperiTlsCheck.ps1'
$StateKey = 'HKLM:\SOFTWARE\HyperI\TlsCheck'
$LogKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$LogName"
$TaskFolder = '\HyperI'
$TaskName = 'TlsCheck'
$System32 = [Environment]::SystemDirectory
$MessageFile = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll'
$LogBytes = 4MB
# Task Scheduler's own numbers: create or update, and log on as a service account.
$CreateOrUpdate = 6
$LogonServiceAccount = 5
$NotRunYet = 0x41303
$StillRunning = 0x41301

$changes = New-Object 'Collections.Generic.List[string]'

function Invoke-ServiceControl {
    param([string[]]$Arguments)
    $said = & "$System32\sc.exe" @Arguments
    if ($LASTEXITCODE) { throw "sc.exe $($Arguments[0]) failed with $LASTEXITCODE`: $($said -join ' ')" }
}

function Get-JobTask {
    # The booked task, or nothing.
    param($Scheduler)
    try { return $Scheduler.GetFolder($TaskFolder).GetTask($TaskName) }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException], [Runtime.InteropServices.COMException] { return $null }
}

function Update-File {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Source, [string]$Name)
    $target = Join-Path $ProgramFolder $Name
    # A copy keeps the mark of a download, and the task's execution policy rejects a marked script.
    $marked = (Test-Path -LiteralPath $target) -and (Get-Item -LiteralPath $target -Stream Zone.Identifier -ErrorAction SilentlyContinue)
    if ((Test-Path -LiteralPath $target) -and -not $marked -and (Get-FileHash -LiteralPath $target).Hash -eq (Get-FileHash -LiteralPath $Source).Hash) { return }
    if ($PSCmdlet.ShouldProcess($target, 'Copy')) {
        Copy-Item -LiteralPath $Source -Destination $target -Force
        Unblock-File -LiteralPath $target
        $changes.Add($Name)
    }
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

$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()

if ($Uninstall) {
    $task = Get-JobTask -Scheduler $scheduler
    if ($task -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Delete task')) {
        $task.Stop(0)
        $scheduler.GetFolder($TaskFolder).DeleteTask($TaskName, 0)
        # Other HyperI tasks keep the folder.
        try { $scheduler.GetFolder('\').DeleteFolder($TaskFolder.TrimStart('\'), 0) } catch { Write-Verbose "Kept the task folder: $_" }
        $changes.Add('task')
    }
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -and $PSCmdlet.ShouldProcess($ServiceName, 'Delete service')) {
        Invoke-ServiceControl -Arguments 'delete', $ServiceName
        $changes.Add('service')
    }
    foreach ($path in $ProgramFolder, $StateKey) {
        if ((Test-Path -LiteralPath $path) -and $PSCmdlet.ShouldProcess($path, 'Delete')) {
            Remove-Item -LiteralPath $path -Recurse -Force
            $changes.Add($path)
        }
    }
    if ((Test-Path -LiteralPath $LogKey) -and $PSCmdlet.ShouldProcess($LogName, 'Delete log')) {
        Remove-EventLog -LogName $LogName
        $changes.Add("$LogName log")
    }
    return [pscustomobject]@{ Action = $(if ($changes.Count) { 'Uninstalled' } else { 'NotInstalled' }); Changed = @($changes); LastResult = $null }
}

$sources = [ordered]@{ $ScriptName = Join-Path $PSScriptRoot $ScriptName }
# The lists sit beside this script in a GPO, and in their own folder in the download.
$sources['compliance.json'] = @("$PSScriptRoot\compliance.json", "$PSScriptRoot\..\compliance\compliance.json") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $sources['compliance.json']) { throw "compliance.json is not beside $PSCommandPath or in ..\compliance." }
if (-not $ProfilePath -and (Test-Path -LiteralPath "$PSScriptRoot\profile.json")) { $ProfilePath = "$PSScriptRoot\profile.json" }
if ($ProfilePath) { $sources['profile.json'] = (Resolve-Path -LiteralPath $ProfilePath).ProviderPath }

if (-not (Test-Path -LiteralPath $ProgramFolder) -and $PSCmdlet.ShouldProcess($ProgramFolder, 'Create folder')) {
    New-Item -ItemType Directory -Path $ProgramFolder -Force | Out-Null
}
foreach ($name in $sources.Keys) { Update-File -Source $sources[$name] -Name $name }
$oldProfile = Join-Path $ProgramFolder 'profile.json'
if (-not $ProfilePath -and (Test-Path -LiteralPath $oldProfile) -and $PSCmdlet.ShouldProcess($oldProfile, 'Delete')) {
    Remove-Item -LiteralPath $oldProfile
    $changes.Add('profile.json')
}

if (-not (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    if (-not $PSCmdlet.ShouldProcess($ServiceName, 'Create the disabled service that holds the account')) { return }
    Invoke-ServiceControl -Arguments 'create', $ServiceName, 'binPath=', "$System32\svchost.exe -k $ServiceName", 'start=', 'disabled', 'obj=', "NT SERVICE\$ServiceName", 'DisplayName=', 'HyperI TLS check account'
    Invoke-ServiceControl -Arguments 'description', $ServiceName, 'Holds the account the hourly HyperI TLS check runs as. It never starts.'
    $changes.Add('service')
}
$account = [Security.Principal.NTAccount]"NT SERVICE\$ServiceName"
$sid = $account.Translate([Security.Principal.SecurityIdentifier])

# The access list goes in before the source, or anyone could write to the log until the next restart.
$access = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x2;;;$sid)(A;;0x1;;;S-1-5-32-573)"
Set-RegistryText -Path $LogKey -Name 'CustomSD' -Value $access -Type String
Set-RegistryText -Path $LogKey -Name 'MaxSize' -Value $LogBytes -Type DWord
Set-RegistryText -Path $LogKey -Name 'Retention' -Value 0 -Type DWord
Set-RegistryText -Path "$LogKey\$LogName" -Name 'EventMessageFile' -Value $MessageFile -Type ExpandString

$wanted = "O:BAG:SYD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;0x2001b;;;$sid)"
$stateAcl = New-Object Security.AccessControl.RegistrySecurity
$stateAcl.SetSecurityDescriptorSddlForm($wanted, [Security.AccessControl.AccessControlSections]'Owner, Group, Access')
$there = Test-Path -LiteralPath $StateKey
# Windows adds the AI flag to a list it has stored. Get-Acl -LiteralPath can't find a registry key in 5.1.
$now = if ($there) { (Get-Acl -Path $StateKey).GetSecurityDescriptorSddlForm('Access') -replace '\AD:PAI', 'D:P' }
if ($now -ne $stateAcl.GetSecurityDescriptorSddlForm('Access')) {
    if ($PSCmdlet.ShouldProcess($StateKey, 'Create the key for saved results')) {
        if (-not $there) { New-Item -Path $StateKey -Force | Out-Null }
        Set-Acl -Path $StateKey -AclObject $stateAcl
        $changes.Add('saved results')
    }
}

$command = "$System32\WindowsPowerShell\v1.0\powershell.exe"
$arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$ProgramFolder\$ScriptName`" -ProfileName $ProfileName -IntervalSeconds $($IntervalMinutes * 60)"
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
$task = Get-JobTask -Scheduler $scheduler
$same = $false
if ($task) {
    $booked = ([xml]$task.Xml).Task
    $action = $booked.Actions.Exec
    $repeat = $booked.Triggers.TimeTrigger.Repetition.Interval
    $sameRepeat = $repeat -and [Xml.XmlConvert]::ToTimeSpan($repeat).TotalMinutes -eq $IntervalMinutes
    $same = $task.Enabled -and $sameRepeat -and $booked.Principals.Principal.UserId -eq $sid.Value -and $action.Command -eq $command -and $action.Arguments -eq $arguments
}
if (-not $same -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Book the check')) {
    try { $folder = $scheduler.GetFolder($TaskFolder) }
    catch { $folder = $scheduler.GetFolder('\').CreateFolder($TaskFolder.TrimStart('\'), [Type]::Missing) }
    # The check's account can read its own task, and administrators alone can change it or add one beside it.
    $folder.SetSecurityDescriptor("O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;$sid)", 0)
    $taskAccess = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;$sid)"
    $task = $folder.RegisterTask($TaskName, $definition, $CreateOrUpdate, $account.Value, [Type]::Missing, $LogonServiceAccount, $taskAccess)
    $changes.Add('task')
}

$result = $null
if ($changes.Count -and $task) {
    $started = [datetime]::Now
    [void]$task.Run($null)
    # Until the run is under way the task still says how the last one ended.
    Start-Sleep -Seconds 2
    do {
        Start-Sleep -Milliseconds 500
        $task = Get-JobTask -Scheduler $scheduler
        $result = $task.LastTaskResult
    } while (($task.State -eq 4 -or $result -eq $NotRunYet -or $result -eq $StillRunning) -and ([datetime]::Now - $started).TotalSeconds -lt 60)
    if ($result -eq $NotRunYet) { Write-Warning "The check has not started. NT SERVICE\ALL SERVICES needs the Log on as a service right, which a group policy can take away." }
    elseif ($result) { Write-Warning "The check ended with $result. The newest event in the $LogName log says why." }
}
$action = if ($changes -contains 'service') { 'Installed' } elseif ($changes.Count) { 'Updated' } else { 'Unchanged' }
[pscustomobject]@{ Action = $action; Changed = @($changes | Select-Object -Unique); LastResult = $result }
