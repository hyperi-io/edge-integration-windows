<#
.SYNOPSIS
Have Windows log each read of the login files in people's profiles, and each change to a few files of the computer.

.DESCRIPTION
Tools keep logins in files such as .aws\credentials and .npmrc. This adds an audit entry to each one it finds,
so that Security event 4663 names the program that read it once the audit policy turns on File System auditing.
It adds one for writes to the hosts file, OpenSSH's administrators_authorized_keys and PowerShell's profiles for
all users, as Sysmon logs a file that is made or replaced and not a line added to one.
Only the audit entry changes, never who can open the file.

It books itself daily as the system, for new people and files, from C:\Program Files\HyperI\FileAudit.
The audit policy GPO made with -FileAudit runs it at startup. Once that policy is gone, the daily run takes
everything off again, and tries a file that fails again the next day. A second run changes only what differs.
HKLM\SOFTWARE\HyperI\FileAudit notes each file it changed. Needs administrator rights.

People control these folders, so each file is opened once and everything is done by that handle. Windows is told to
follow no link on the way, as one to another computer would have this host sign in there. A link and a file with a
second name are left out, and the output names them.

.PARAMETER FilesOnly
Look at the files and book nothing, which is what the daily task does.

.PARAMETER ByPolicy
Have the daily run take everything off once the audit policy GPO no longer asks for this. That policy gives it
at startup, and the daily task with -FilesOnly.

.PARAMETER Uninstall
Take the audit entries off again, with the task, the copy and the notes. An entry that was there before stays, and
so does one that somebody has changed since or whose file has been renamed or replaced.

.EXAMPLE
.\Set-HyperiFileAudit.ps1
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Files')]
    [switch]$FilesOnly,

    [Parameter(ParameterSetName = 'Files')]
    [Parameter(ParameterSetName = 'Install')]
    [switch]$ByPolicy,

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
# Files of the whole computer, the hosts file first.
$ComputerFiles = @(
    "$([Environment]::SystemDirectory)\drivers\etc\hosts"
    "$([Environment]::GetFolderPath('CommonApplicationData'))\ssh\administrators_authorized_keys"
    foreach ($folder in "$([Environment]::SystemDirectory)\WindowsPowerShell\v1.0", "$([Environment]::GetFolderPath('SystemX86'))\WindowsPowerShell\v1.0", "$env:ProgramFiles\PowerShell\7") {
        "$folder\profile.ps1"
        "$folder\Microsoft.PowerShell_profile.ps1"
    }
)
$StateKey = 'SOFTWARE\HyperI\FileAudit'
# The audit policy GPO asks for this here.
$PolicyKey = 'SOFTWARE\Policies\HyperI\FileAudit'
$ProgramFolder = Join-Path $env:ProgramFiles 'HyperI\FileAudit'
$ScriptName = 'Set-HyperiFileAudit.ps1'
$TaskFolder = '\HyperI'
$TaskName = 'FileAudit'
# Task Scheduler's own numbers: create or update, log on as the system, and a daily trigger.
$CreateOrUpdate = 6
$LogonServiceAccount = 5
$DailyTrigger = 2
$NotThere = 0x80070002, 0x80070003
# Windows' own: a file, or a folder on the way to it, isn't there, and a link is on the way.
$FileNotFound = 2, 3
$LinkOnTheWay = 4395
$access = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

if ($Uninstall -and -not (Test-Path -LiteralPath "HKLM:\$StateKey") -and -not (Test-Path -LiteralPath $ProgramFolder)) { return }

$everyone = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
$reads, $writes = foreach ($rights in 'ReadData', 'WriteData, AppendData, Delete') {
    New-Object Security.AccessControl.CommonAce('SuccessfulAccess', 'SystemAudit', [int][Security.AccessControl.FileSystemRights]$rights, $everyone, $false, $null)
}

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
        const uint AccessSystemSecurity = 0x01000000, Synchronize = 0x00100000, ReadAttributes = 0x80;
        const uint ShareAll = 7, OpenExisting = 3, SaclInformation = 8, BackupSemantics = 0x02000000;
        // For NtOpenFile: wait for each call, don't wait for a lock's owner, and open a link itself.
        const uint OpenOptions = 0x20 | 0x100 | 0x4000 | 0x00200000;
        const uint CaseInsensitive = 0x40, DontReparse = 0x1000;
        const uint DirectoryOrLink = 0x10 | 0x400;
        const int InsufficientBuffer = 122, LinkOnTheWay = 4395;
        const uint ReparsePointEncountered = 0xC000050B;

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        struct FileInformation
        {
            public uint Attributes;
            public long Created, Accessed, Written;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        struct Privilege { public uint Count; public long Id; public uint Attributes; }

        [StructLayout(LayoutKind.Sequential)]
        struct Name { public ushort Length, Size; public IntPtr Text; }

        [StructLayout(LayoutKind.Sequential)]
        struct Place { public int Length; public IntPtr Folder, Name; public uint Attributes; public IntPtr Security, Quality; }

        [StructLayout(LayoutKind.Sequential)]
        struct Outcome { public IntPtr Status, Information; }

        [DllImport("ntdll.dll")]
        static extern uint NtOpenFile(out SafeFileHandle file, uint access, ref Place place, out Outcome outcome, uint share, uint options);
        [DllImport("ntdll.dll")]
        static extern int RtlNtStatusToDosError(uint status);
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
        // Which file on which disk, whatever its name.
        public readonly string Id;
        public readonly uint Links;
        public readonly bool IsPlain, IsFolder;

        // With `follow` a link in the path is followed, for a folder that administrators alone can replace.
        public AuditedFile(string path, bool follow)
        {
            handle = follow ? Follow(path) : Open(path);
            try
            {
                FileInformation information;
                if (!GetFileInformationByHandle(handle, out information)) throw new Win32Exception();
                Id = String.Format("{0:x8}:{1:x8}{2:x8}", information.Volume, information.IndexHigh, information.IndexLow);
                Links = information.Links;
                IsPlain = (information.Attributes & DirectoryOrLink) == 0;
                IsFolder = (information.Attributes & DirectoryOrLink) == 0x10;
                var text = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandleW(handle, text, (uint)text.Capacity, 0);
                if (length == 0 || length >= text.Capacity) throw new Win32Exception();
                Path = text.ToString();
            }
            catch { handle.Dispose(); throw; }
        }

        static SafeFileHandle Follow(string path)
        {
            SafeFileHandle found = CreateFileW(path, ReadAttributes, ShareAll, IntPtr.Zero, OpenExisting, BackupSemantics, IntPtr.Zero);
            if (found.IsInvalid) throw new Win32Exception();
            return found;
        }

        // From the disk's own folder, \\?\C:\, as Windows refuses links only below a folder it was given.
        static SafeFileHandle Open(string path)
        {
            string below = path.Substring(7);
            IntPtr text = Marshal.StringToHGlobalUni(below), name = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Name)));
            try
            {
                var size = (ushort)(below.Length * 2);
                Marshal.StructureToPtr(new Name { Length = size, Size = size, Text = text }, name, false);
                using (SafeFileHandle disk = Follow(path.Substring(0, 7)))
                {
                    var place = new Place { Length = Marshal.SizeOf(typeof(Place)), Folder = disk.DangerousGetHandle(), Name = name, Attributes = CaseInsensitive | DontReparse };
                    SafeFileHandle found;
                    Outcome outcome;
                    uint status = NtOpenFile(out found, AccessSystemSecurity | Synchronize | ReadAttributes, ref place, out outcome, ShareAll, OpenOptions);
                    if (status == ReparsePointEncountered) throw new Win32Exception(LinkOnTheWay);
                    if (status >= 0x80000000) throw new Win32Exception(RtlNtStatusToDosError(status));
                    return found;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(name);
                Marshal.FreeHGlobal(text);
            }
        }

        public byte[] Read()
        {
            uint needed;
            if (!GetKernelObjectSecurity(handle, SaclInformation, null, 0, out needed) && Marshal.GetLastWin32Error() != InsufficientBuffer) throw new Win32Exception();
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

    // Windows deletes its policies and writes them again when one of them changes, and not while somebody holds this.
    public static class Policies
    {
        [DllImport("userenv.dll", SetLastError = true)]
        static extern IntPtr EnterCriticalPolicySection(bool machine);
        [DllImport("userenv.dll")]
        static extern bool LeaveCriticalPolicySection(IntPtr section);

        public static IntPtr Hold()
        {
            IntPtr section = EnterCriticalPolicySection(true);
            if (section == IntPtr.Zero) throw new Win32Exception();
            return section;
        }

        public static void Release(IntPtr section) { LeaveCriticalPolicySection(section); }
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

function Test-FixedDisk {
    param([string]$Path)
    $Path -match '^[A-Za-z]:\\' -and (New-Object IO.DriveInfo($Path.Substring(0, 1))).DriveType -eq 'Fixed'
}

function Get-ProfileFolder {
    # Each person's profile, or a result that says why one is left out.
    $list = $machine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
    try {
        foreach ($sid in $list.GetSubKeyNames() -match '^S-1-(5-21|12-1)-[\d-]+$') {
            $key = $list.OpenSubKey($sid)
            try { $path = ([string]$key.GetValue('ProfileImagePath')).TrimEnd('\') } finally { $key.Dispose() }
            if (-not $path) { continue }
            if (-not (Test-FixedDisk $path)) { New-Result $path 'LeftOut' 'It is not on a disk of this computer'; continue }
            try {
                # An administrator can have moved the folder that holds the profiles.
                $above = New-Object HyperI.AuditedFile("\\?\$([IO.Path]::GetDirectoryName($path))", $true)
                $above.Dispose()
                $real = Join-Path $above.Path.Substring(4) ([IO.Path]::GetFileName($path))
                if (-not (Test-FixedDisk $real)) { New-Result $path 'LeftOut' 'It is not on a disk of this computer'; continue }
                $folder = New-Object HyperI.AuditedFile("\\?\$real", $false)
                $folder.Dispose()
                if ($folder.IsFolder) { $real } else { New-Result $real 'LeftOut' 'It is a link' }
            }
            catch {
                $why = $_.Exception.GetBaseException()
                # Windows keeps the entry of a profile whose folder somebody deleted.
                if ($why -is [ComponentModel.Win32Exception] -and $FileNotFound -contains $why.NativeErrorCode) { continue }
                New-Result $path 'Skipped' $why.Message
            }
        }
    }
    finally { $list.Dispose() }
}

function Open-AuditedFile {
    # The file, or a result that says why not, or nothing where there is none.
    param([string]$Path)
    try { return New-Object HyperI.AuditedFile("\\?\$Path", $false) }
    catch {
        $why = $_.Exception.GetBaseException()
        $code = if ($why -is [ComponentModel.Win32Exception]) { $why.NativeErrorCode }
        if ($FileNotFound -contains $code) { return }
        if ($code -eq $LinkOnTheWay) { return New-Result $Path 'LeftOut' 'A link is on the way to it' }
        return New-Result $Path 'Skipped' $why.Message
    }
}

function Get-AuditList {
    # As Windows holds it, because FileSecurity.AddAuditRule would join our entry to one of the site's.
    param([HyperI.AuditedFile]$File)
    $security = New-Object Security.AccessControl.RawSecurityDescriptor($File.Read(), 0)
    if ($null -eq $security.SystemAcl) {
        $security.SystemAcl = New-Object Security.AccessControl.RawAcl(2, 1)
        # .NET leaves the list out of what it writes without this.
        $security.SetFlags($security.ControlFlags -bor [Security.AccessControl.ControlFlags]::SystemAclPresent)
    }
    return $security
}

function Write-AuditList {
    param([HyperI.AuditedFile]$File, [Security.AccessControl.RawSecurityDescriptor]$Security)
    $bytes = New-Object byte[] $Security.BinaryLength
    $Security.GetBinaryForm($bytes, 0)
    $File.Write($bytes)
}

function Test-Audit {
    # Whether an entry has Windows log all that ours would, whoever added it. PowerShell can't compare AceFlags until it is a number.
    param($Ace, $Entry)
    $Ace -is [Security.AccessControl.CommonAce] -and -not $Ace.IsCallback -and $Ace.AceQualifier -eq 'SystemAudit' -and $Ace.SecurityIdentifier -eq $everyone -and
    ($Ace.AccessMask -band $Entry.AccessMask) -eq $Entry.AccessMask -and ([int]$Ace.AceFlags -band [int]$Entry.AceFlags) -and -not ([int]$Ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly)
}

function Add-AuditEntry {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path, [Microsoft.Win32.RegistryKey]$Notes)
    $ofComputer = $ComputerFiles -contains $Path
    $entry = if ($ofComputer) { $writes } else { $reads }
    $file = Open-AuditedFile $Path
    if (-not $file) { return }
    if ($file -isnot [HyperI.AuditedFile]) { return $file }
    try {
        if (-not $file.IsPlain) { return New-Result $Path 'LeftOut' 'It is a link or a folder' }
        # Windows gives files of its own a second name. OpenSSH's folder isn't Windows' own, and anyone can make it first.
        if ($file.Links -ne 1 -and $Path -ne $ComputerFiles[0]) { return New-Result $Path 'LeftOut' 'It has a second name on this disk' }
        $security = Get-AuditList $file
        if (@($security.SystemAcl | Where-Object { Test-Audit $_ $entry }).Count) { return New-Result $Path 'Unchanged' }
        if (-not $PSCmdlet.ShouldProcess($Path, "Audit each $(if ($ofComputer) { 'write' } else { 'read' })")) { return }
        $security.SystemAcl.InsertAce(0, $entry)
        # Noted first, so a run that ends between the two leaves nothing a removal would miss.
        $Notes.SetValue($Path, $file.Id)
        try { Write-AuditList $file $security }
        catch {
            # Another run of this can have put it on.
            if (@((Get-AuditList $file).SystemAcl) -notcontains $entry) { $Notes.DeleteValue($Path) }
            throw
        }
        return New-Result $Path 'Added'
    }
    catch { return New-Result $Path 'Skipped' $_.Exception.GetBaseException().Message }
    finally { $file.Dispose() }
}

function Remove-AuditEntry {
    # Undoes one note and deletes it. One that couldn't be undone stays for the next removal.
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path, [Microsoft.Win32.RegistryKey]$Notes)
    if (-not $PSCmdlet.ShouldProcess($Path, 'Take its audit entry off')) { return }
    $entry = if ($ComputerFiles -contains $Path) { $writes } else { $reads }
    $file = Open-AuditedFile $Path
    if (-not $file) {
        $Notes.DeleteValue($Path)
        return
    }
    if ($file -isnot [HyperI.AuditedFile]) {
        if ($file.Action -eq 'Skipped') { $file.Action = 'Failed' } else { $Notes.DeleteValue($Path) }
        return $file
    }
    try {
        if ($file.Id -ne $Notes.GetValue($Path)) {
            $Notes.DeleteValue($Path)
            return New-Result $Path 'LeftOut' 'Another file has taken its place'
        }
        $security = Get-AuditList $file
        $list = $security.SystemAcl
        $at = 0
        while ($at -lt $list.Count -and $list[$at] -ne $entry) { $at++ }
        if ($at -eq $list.Count) {
            $Notes.DeleteValue($Path)
            return New-Result $Path 'Forgotten' 'Somebody has changed its audit entries since, so they stay'
        }
        $list.RemoveAce($at)
        Write-AuditList $file $security
        $Notes.DeleteValue($Path)
        return New-Result $Path 'Removed'
    }
    catch { return New-Result $Path 'Failed' $_.Exception.GetBaseException().Message }
    finally { $file.Dispose() }
}

function Get-JobTask {
    param($Scheduler)
    try { return $Scheduler.GetFolder($TaskFolder).GetTask($TaskName) }
    catch { if ($_.Exception.GetBaseException().HResult -notin $NotThere) { throw } }
}

function Test-JobTask {
    # Whether it is the one this script books. An ordinary account can add a task to a folder it finds open.
    param($Scheduler, $Task, [string]$Command, [string]$Arguments)
    if (-not $Task -or -not $Task.Enabled) { return $false }
    # One somebody has changed can lack any of these.
    try {
        if ($Scheduler.GetFolder($TaskFolder).GetSecurityDescriptor(7) -notmatch '^O:BAG:SYD:P') { return $false }
        # Windows adds the task's own account to the list, and keeps no mark that it is closed to the folder's.
        if ($Task.GetSecurityDescriptor(7) -notmatch '^O:BAG:SYD:[A-Z]*(\(A;[^;]*;[^;]*;;;(SY|BA)\))+$') { return $false }
        if (([xml]$Task.Xml).Task.Principals.Principal.UserId -ne 'S-1-5-18') { return $false }
        $triggers, $actions = $Task.Definition.Triggers, $Task.Definition.Actions
        if ($triggers.Count -ne 1 -or $actions.Count -ne 1) { return $false }
        $when, $what = $triggers.Item(1), $actions.Item(1)
        return $when.Type -eq $DailyTrigger -and $when.Enabled -and $when.DaysInterval -eq 1 -and -not $when.EndBoundary -and
        [datetime]$when.StartBoundary -le (Get-Date) -and $what.Path -eq $Command -and $what.Arguments -eq $Arguments
    }
    catch { return $false }
}

function Remove-Everything {
    [CmdletBinding(SupportsShouldProcess)]
    param([switch]$FromTask)
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $task = Get-JobTask $scheduler
    # A run of it could put entries back.
    if ($task -and -not $FromTask -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Stop task')) {
        $task.Enabled = $false
        $running = @(foreach ($id in @($task.GetInstances(0) | ForEach-Object { $_.EnginePID }) -ne 0) { Get-Process -Id $id -ErrorAction SilentlyContinue })
        $task.Stop(0)
        $deadline = (Get-Date).AddMinutes(1)
        # Windows drops the instance a few milliseconds before its process ends.
        while ($task.GetInstances(0).Count -or @($running | Where-Object { -not $_.HasExited }).Count) {
            if ((Get-Date) -gt $deadline) { throw "The task $TaskFolder\$TaskName doesn't stop. Run this again." }
            Start-Sleep -Milliseconds 200
        }
    }
    $left = 0
    $notes = $machine.OpenSubKey($StateKey, $true)
    if ($notes) {
        try {
            foreach ($path in $notes.GetValueNames()) { Remove-AuditEntry $path $notes }
            $left = $notes.ValueCount
        }
        finally { $notes.Dispose() }
    }
    # Nothing else starts this again, so the daily task stays while a file is left.
    if ($FromTask -and $left) { return }
    if ($task -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Delete task')) {
        $scheduler.GetFolder($TaskFolder).DeleteTask($TaskName, 0)
        # Other HyperI tasks keep the folder.
        try { $scheduler.GetFolder('\').DeleteFolder($TaskFolder.TrimStart('\'), 0) } catch { Write-Verbose "Kept the task folder: $_" }
        New-Result 'Daily task' 'Removed'
    }
    if ((Test-Path -LiteralPath $ProgramFolder) -and $PSCmdlet.ShouldProcess($ProgramFolder, 'Delete')) {
        Remove-Item -LiteralPath $ProgramFolder -Recurse -Force
        $shared = Split-Path -Path $ProgramFolder
        if (-not (Get-ChildItem -LiteralPath $shared -Force)) { Remove-Item -LiteralPath $shared }
        New-Result $ProgramFolder 'Removed'
    }
    # With a file left the notes stay, for the next removal.
    if ($notes -and -not $left -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Delete')) {
        $machine.DeleteSubKeyTree($StateKey, $false)
        # The HyperI key goes with the last thing in it.
        $shared = $machine.OpenSubKey('SOFTWARE\HyperI')
        $empty = $shared -and -not ($shared.SubKeyCount + $shared.ValueCount)
        if ($shared) { $shared.Dispose() }
        if ($empty) { $machine.DeleteSubKey('SOFTWARE\HyperI', $false) }
    }
}

function Test-Policy {
    # Windows takes this value away with the policy that set it.
    $held = [HyperI.Policies]::Hold()
    try {
        $policy = $machine.OpenSubKey($PolicyKey)
        if (-not $policy) { return $false }
        try { return $policy.GetValue('Enabled') -eq 1 } finally { $policy.Dispose() }
    }
    finally { [HyperI.Policies]::Release($held) }
}

if ($Uninstall) { return Remove-Everything }

if ($FilesOnly) {
    if ($ByPolicy -and -not (Test-Policy)) { return Remove-Everything -FromTask }
}
else {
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
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$target`" -FilesOnly$(if ($ByPolicy) { ' -ByPolicy' })"
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $task = Get-JobTask $scheduler
    if (-not (Test-JobTask $scheduler $task $command $arguments) -and $PSCmdlet.ShouldProcess("$TaskFolder\$TaskName", 'Book it daily')) {
        $definition = @"
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>HyperI</Author>
    <Description>Has Windows log each read of the login files in people's profiles and each change to a few files of the computer, new ones included.</Description>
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
        # Administrators alone.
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

# The key also says that this script ran here, where nobody has a login file yet.
if (-not (Test-Path -LiteralPath "HKLM:\$StateKey") -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Create')) { $machine.CreateSubKey($StateKey).Dispose() }
$notes = $machine.OpenSubKey($StateKey, $true)
try {
    foreach ($one in $ComputerFiles) { Add-AuditEntry $one $notes }
    foreach ($folder in Get-ProfileFolder) {
        # A result, for a profile that is left out.
        if ($folder -isnot [string]) { $folder; continue }
        foreach ($one in $LoginFiles) { Add-AuditEntry "$folder\$one" $notes }
    }
}
finally {
    if ($notes) { $notes.Dispose() }
    $machine.Dispose()
}
