<#
.SYNOPSIS
Have Windows log each read of the login files in people's profiles.

.DESCRIPTION
Tools keep logins in files such as .aws\credentials and .npmrc. This adds an audit entry to each one it finds,
so that Security event 4663 names the program that read it once the audit policy turns on File System auditing.
Only the audit entry changes, never who can open the file.

It books itself daily as the system, for new people and files, from C:\Program Files\HyperI\LoginFileAudit.
The audit policy GPO made with -LoginFileReads runs it at startup. A second run changes only what differs.
HKLM\SOFTWARE\HyperI\LoginFileAudit notes each file it changed. Needs administrator rights.

People control these folders, so each file is opened once and everything is done by that handle. A link, a file
with a second name and anything that isn't where it was asked for are left out, and the output names them.

.PARAMETER FilesOnly
Look at the files and book nothing, which is what the daily task does.

.PARAMETER Uninstall
Take the audit entries off again, with the task, the copy and the notes. An entry that was there before stays.

.EXAMPLE
.\Set-HyperiLoginFileAudit.ps1
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Files')]
    [switch]$FilesOnly,

    [Parameter(Mandatory, ParameterSetName = 'Uninstall')]
    [switch]$Uninstall
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# A 32-bit PowerShell sees another SOFTWARE key and another Program Files.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run this from the 64-bit PowerShell.' }

# Where each tool keeps its logins, below the person's profile. hyperi-agent counts the same ones on Linux and macOS.
# NuGet's and the editors' own settings are left out, as those programs read them all day.
$LoginFiles = @(
    '.aws\credentials'
    '.azure\msal_token_cache.bin'
    '.azure\service_principal_entries.bin'
    '.cache\huggingface\token'
    '.cargo\credentials.toml'
    '.claude\.credentials.json'
    '.codex\auth.json'
    '.config\git\credentials'
    '.databrickscfg'
    '.docker\config.json'
    '.git-credentials'
    '.gradle\gradle.properties'
    '.kube\config'
    '.m2\settings.xml'
    '.netrc'
    '_netrc'
    '.npmrc'
    '.pypirc'
    '.vault-token'
    'AppData\Roaming\gcloud\application_default_credentials.json'
    'AppData\Roaming\gcloud\credentials.db'
    'AppData\Roaming\GitHub CLI\hosts.yml'
    'AppData\Roaming\postgresql\pgpass.conf'
    'AppData\Roaming\terraform.d\credentials.tfrc.json'
)
$StateKey = 'SOFTWARE\HyperI\LoginFileAudit'
$ProgramFolder = Join-Path $env:ProgramFiles 'HyperI\LoginFileAudit'
$ScriptName = 'Set-HyperiLoginFileAudit.ps1'
$TaskFolder = '\HyperI'
$TaskName = 'LoginFileAudit'
# Task Scheduler's own numbers: create or update, and log on as the system.
$CreateOrUpdate = 6
$LogonServiceAccount = 5
$NotThere = 0x80070002, 0x80070003
# Windows' own: a file, or a folder on the way to it, isn't there.
$FileNotFound = 2, 3

$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$rule = New-Object Security.AccessControl.FileSystemAuditRule($everyone, 'ReadData', 'None', 'None', 'Success')

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HyperI
{
    // .NET can only reach a file's audit list by its path, which can lead elsewhere a moment later.
    public sealed class AuditedFile : IDisposable
    {
        const uint AccessSystemSecurity = 0x01000000, ShareAll = 7, OpenExisting = 3, SaclInformation = 8;
        const uint BackupSemantics = 0x02000000, OpenReparsePoint = 0x00200000;
        const uint DirectoryOrLink = 0x10 | 0x400;
        const int InsufficientBuffer = 122;

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        struct FileInformation
        {
            public uint Attributes;
            public long Created, Accessed, Written;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        struct Privilege { public uint Count; public long Id; public uint Attributes; }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint how, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetKernelObjectSecurity(SafeFileHandle file, uint what, byte[] descriptor, uint size, out uint needed);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool SetKernelObjectSecurity(SafeFileHandle file, uint what, byte[] descriptor);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        static extern bool LookupPrivilegeValueW(string system, string name, out long id);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref Privilege wanted, uint size, IntPtr before, IntPtr needed);

        readonly SafeFileHandle handle;
        public readonly string Path;
        public readonly uint Links;
        public readonly bool IsPlain;

        // With `follow` a link in the path is followed, for a folder that administrators alone can replace.
        public AuditedFile(string path, bool follow)
        {
            uint flags = BackupSemantics | (follow ? 0 : OpenReparsePoint);
            handle = CreateFileW(path, AccessSystemSecurity, ShareAll, IntPtr.Zero, OpenExisting, flags, IntPtr.Zero);
            if (handle.IsInvalid) throw new Win32Exception();
            try
            {
                FileInformation information;
                if (!GetFileInformationByHandle(handle, out information)) throw new Win32Exception();
                Links = information.Links;
                IsPlain = (information.Attributes & DirectoryOrLink) == 0;
                var text = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandleW(handle, text, (uint)text.Capacity, 0);
                if (length == 0 || length >= text.Capacity) throw new Win32Exception();
                Path = text.ToString();
            }
            catch { handle.Dispose(); throw; }
        }

        public byte[] Read()
        {
            uint needed;
            if (GetKernelObjectSecurity(handle, SaclInformation, null, 0, out needed)) return new byte[0];
            if (Marshal.GetLastWin32Error() != InsufficientBuffer) throw new Win32Exception();
            var descriptor = new byte[needed];
            if (!GetKernelObjectSecurity(handle, SaclInformation, descriptor, needed, out needed)) throw new Win32Exception();
            return descriptor;
        }

        public void Write(byte[] descriptor)
        {
            if (!SetKernelObjectSecurity(handle, SaclInformation, descriptor)) throw new Win32Exception();
        }

        public void Dispose() { handle.Dispose(); }

        public static void TakePrivilege(string name)
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception();
            try
            {
                var wanted = new Privilege { Count = 1, Attributes = 2 };
                if (!LookupPrivilegeValueW(null, name, out wanted.Id)) throw new Win32Exception();
                // It succeeds without giving a privilege the account doesn't have.
                bool done = AdjustTokenPrivileges(token, false, ref wanted, 0, IntPtr.Zero, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!done || error != 0) throw new Win32Exception(error);
            }
            finally { CloseHandle(token); }
        }
    }
}
'@

# The first lets this process read and write audit lists, the second open a file its owner keeps others out of.
foreach ($name in 'SeSecurityPrivilege', 'SeBackupPrivilege') { [HyperI.AuditedFile]::TakePrivilege($name) }
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')

function New-Result {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'It makes an object alone.')]
    param([string]$Step, [string]$Action, [string]$Detail = '')
    [pscustomobject]@{ Step = $Step; Action = $Action; Detail = $Detail }
}

function Get-ProfileFolder {
    # Each person's profile, as Windows itself names it. Only an administrator can put a link in its place.
    $list = $machine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
    try {
        foreach ($sid in $list.GetSubKeyNames() -match '^S-1-(5-21|12-1)-[\d-]+$') {
            $key = $list.OpenSubKey($sid)
            try { $path = [string]$key.GetValue('ProfileImagePath') } finally { $key.Dispose() }
            if (-not $path) { continue }
            try { $folder = New-Object HyperI.AuditedFile($path, $true) } catch { continue }
            $real = $folder.Path
            $folder.Dispose()
            if ($real -match '^\\\\\?\\([A-Za-z]:)\\' -and (New-Object IO.DriveInfo($Matches[1])).DriveType -eq 'Fixed') { $real }
        }
    }
    finally { $list.Dispose() }
}

function Edit-AuditEntry {
    # Adds the audit entry to a file or takes it off, and returns what was done, or nothing where there is no file.
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path, [switch]$Remove)
    $shown = $Path.Substring(4)
    try { $file = New-Object HyperI.AuditedFile($Path, $false) }
    catch {
        $why = $_.Exception.GetBaseException()
        if ($why -is [ComponentModel.Win32Exception] -and $FileNotFound -contains $why.NativeErrorCode) { return }
        return New-Result $shown 'Skipped' $why.Message
    }
    try {
        if ($file.Path -ne $Path) { return New-Result $shown 'LeftOut' "A link leads to $($file.Path.Substring(4))" }
        if (-not $file.IsPlain) { return New-Result $shown 'LeftOut' 'It is a link or a folder' }
        if ($file.Links -ne 1) { return New-Result $shown 'LeftOut' 'It has a second name on this disk' }
        $security = New-Object Security.AccessControl.FileSecurity
        $held = $file.Read()
        if ($held.Count) { $security.SetSecurityDescriptorBinaryForm($held, 'Audit') }
        $there = @($security.GetAuditRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.IdentityReference -eq $everyone -and ($_.FileSystemRights -band $rule.FileSystemRights) -eq $rule.FileSystemRights -and
                ($_.AuditFlags -band $rule.AuditFlags)
            })
        if ([bool]$there.Count -ne [bool]$Remove) { return New-Result $shown 'Unchanged' }
        if (-not $PSCmdlet.ShouldProcess($shown, $(if ($Remove) { 'Take its audit entry off' } else { 'Audit each read' }))) { return }
        if ($Remove) { [void]$security.RemoveAuditRule($rule) } else { $security.AddAuditRule($rule) }
        $file.Write($security.GetSecurityDescriptorBinaryForm())
        return New-Result $shown $(if ($Remove) { 'Removed' } else { 'Added' })
    }
    catch { return New-Result $shown 'Skipped' $_.Exception.GetBaseException().Message }
    finally { $file.Dispose() }
}

function Get-JobTask {
    param($Scheduler)
    try { return $Scheduler.GetFolder($TaskFolder).GetTask($TaskName) }
    catch { if ($_.Exception.GetBaseException().HResult -notin $NotThere) { throw } }
}

if ($Uninstall) {
    $failed = $false
    $notes = $machine.OpenSubKey($StateKey, $true)
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    # First, or a run of it could put the entries back.
    if ((Get-JobTask $scheduler) -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Delete task')) {
        $scheduler.GetFolder($TaskFolder).DeleteTask($TaskName, 0)
        # Other HyperI tasks keep the folder.
        try { $scheduler.GetFolder('\').DeleteFolder($TaskFolder.TrimStart('\'), 0) } catch { Write-Verbose "Kept the task folder: $_" }
        New-Result 'Daily task' 'Removed'
    }
    if ($notes) {
        try {
            foreach ($path in $notes.GetValueNames()) {
                $done = Edit-AuditEntry "\\?\$path" -Remove
                # One left out has become a link or the like, and the file it was is gone.
                $stays = $done -and $done.Action -eq 'Skipped'
                if ($stays) { $done.Action = 'Failed'; $failed = $true }
                $done
                if (-not $stays -and -not $WhatIfPreference) { $notes.DeleteValue($path) }
            }
        }
        finally { $notes.Dispose() }
    }
    if ((Test-Path -LiteralPath $ProgramFolder) -and $PSCmdlet.ShouldProcess($ProgramFolder, 'Delete')) {
        Remove-Item -LiteralPath $ProgramFolder -Recurse -Force
        $shared = Split-Path -Path $ProgramFolder
        if (-not (Get-ChildItem -LiteralPath $shared -Force)) { Remove-Item -LiteralPath $shared }
        New-Result $ProgramFolder 'Removed'
    }
    # With a file left the notes stay, for the next removal.
    if ($notes -and -not $failed -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Delete')) {
        $machine.DeleteSubKeyTree($StateKey, $false)
        # The HyperI key goes with the last thing in it.
        $shared = $machine.OpenSubKey('SOFTWARE\HyperI')
        $empty = $shared -and -not ($shared.SubKeyCount + $shared.ValueCount)
        if ($shared) { $shared.Dispose() }
        if ($empty) { $machine.DeleteSubKey('SOFTWARE\HyperI', $false) }
    }
    return
}

if (-not $FilesOnly) {
    $target = Join-Path $ProgramFolder $ScriptName
    $text = [IO.File]::ReadAllText($PSCommandPath)
    if (-not (Test-Path -LiteralPath $target) -or [IO.File]::ReadAllText($target) -cne $text) {
        if ($PSCmdlet.ShouldProcess($target, 'Copy')) {
            New-Item -ItemType Directory -Path $ProgramFolder -Force | Out-Null
            # Written as a new file, it has no mark of a download and no access of its own.
            if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
            [IO.File]::WriteAllText($target, $text, (New-Object Text.UTF8Encoding($false)))
            New-Result $target 'Copied'
        }
    }
    $command = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$target`" -FilesOnly"
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $task = Get-JobTask $scheduler
    $action = if ($task) { ([xml]$task.Xml).Task.Actions.Exec }
    if (-not $task -or -not $task.Enabled -or $action.Command -ne $command -or $action.Arguments -ne $arguments) {
        if ($PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Book it daily')) {
            $definition = @"
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>HyperI</Author>
    <Description>Has Windows log each read of the login files in people's profiles, new ones included.</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T12:00:00</StartBoundary>
      <RandomDelay>PT1H</RandomDelay>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$command</Command>
      <Arguments>$([Security.SecurityElement]::Escape($arguments))</Arguments>
    </Exec>
  </Actions>
</Task>
"@
            # Administrators alone, as any account can add a task to a folder it finds open.
            $access = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
            try { $folder = $scheduler.GetFolder($TaskFolder) }
            catch { $folder = $scheduler.GetFolder('\').CreateFolder($TaskFolder.TrimStart('\'), $access) }
            # The TLS check gives its own account a place in this list.
            if ($folder.GetSecurityDescriptor(7) -notmatch '^O:BAG:SYD:P') { $folder.SetSecurityDescriptor($access, 0) }
            try { $folder.DeleteTask($TaskName, 0) }
            catch { if ($_.Exception.GetBaseException().HResult -notin $NotThere) { throw } }
            [void]$folder.RegisterTask($TaskName, $definition, $CreateOrUpdate, 'SYSTEM', [Type]::Missing, $LogonServiceAccount, 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)')
            New-Result 'Daily task' $(if ($task) { 'Updated' } else { 'Added' })
        }
    }
}

# The key also says that this script ran here, where nobody has a login file yet.
if (-not $machine.OpenSubKey($StateKey) -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Create')) { $machine.CreateSubKey($StateKey).Dispose() }
$notes = $machine.OpenSubKey($StateKey, $true)
try {
    foreach ($folder in Get-ProfileFolder) {
        foreach ($one in $LoginFiles) {
            $path = "$folder\$one"
            $note = $path.Substring(4)
            $noted = $notes -and $null -ne $notes.GetValue($note)
            # Noted first, so a run that ends between the two leaves nothing a removal would miss.
            if ($notes -and -not $noted -and -not $WhatIfPreference) { $notes.SetValue($note, 1, 'DWord') }
            $done = Edit-AuditEntry $path
            if ($notes -and -not $WhatIfPreference -and (-not $done -or ($done.Action -ne 'Added' -and -not $noted))) { $notes.DeleteValue($note, $false) }
            $done
        }
    }
}
finally { if ($notes) { $notes.Dispose() } }
