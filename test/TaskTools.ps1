# Shared helpers: register a task from XML, run it, return what it wrote.

# The runner sets Stop, and a native program writing to stderr then ends the script.
$ErrorActionPreference = 'Continue'
$script:Root = 'C:\proof'
$script:Out = "$script:Root\out"

$script:NativeSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class Native {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr RegisterEventSourceW(string server, string source);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool ReportEventW(IntPtr log, ushort type, ushort category, uint id, IntPtr sid,
        ushort strings, uint size, string[] text, IntPtr data);
    [DllImport("advapi32.dll")]
    static extern bool DeregisterEventSource(IntPtr log);

    public static string Open(int pid, uint access) {
        IntPtr handle = OpenProcess(access, false, pid);
        if (handle == IntPtr.Zero) return "refused (" + Marshal.GetLastWin32Error() + ")";
        CloseHandle(handle);
        return "OPENED";
    }
    public static string Report(string source, uint id, string text) {
        IntPtr log = RegisterEventSourceW(null, source);
        if (log == IntPtr.Zero) return "refused at open (" + Marshal.GetLastWin32Error() + ")";
        bool written = ReportEventW(log, 4, 0, id, IntPtr.Zero, 1, 0, new string[] { text }, IntPtr.Zero);
        int error = Marshal.GetLastWin32Error();
        DeregisterEventSource(log);
        return written ? "WRITTEN" : "refused at write (" + error + ")";
    }
}
'@

function Initialize-Proof {
    New-Item -ItemType Directory -Force $script:Out | Out-Null
    & icacls.exe $script:Root /grant '*S-1-1-0:(OI)(CI)M' | Out-Null
    Add-Type -TypeDefinition $script:NativeSource -OutputAssembly "$script:Root\Native.dll"
    Add-Type -Path "$script:Root\Native.dll"
    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    "HOST: $($os.ProductName) build $($os.CurrentBuild).$($os.UBR), PowerShell $($PSVersionTable.PSVersion)"
    $script:Scheduler = New-Object -ComObject Schedule.Service
    $script:Scheduler.Connect()
}

function Write-Section([string]$Title) { ''; "=== $Title" }

function New-Password { -join ((1..40 | ForEach-Object { [char](Get-Random -Minimum 65 -Maximum 90) }) + 'a1!z') }

function New-ProofUser([string]$Name) {
    $password = New-Password
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    New-LocalUser -Name $Name -Password $secure -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
    Add-LocalGroupMember -SID S-1-5-32-545 -Member $Name
    [pscustomobject]@{ Name = $Name; Password = $password; Secure = $secure; Sid = (Get-LocalUser $Name).SID.Value }
}

function New-TaskXml {
    param([string]$User, [string]$Logon, [string]$SidType, [string]$Command, [string]$Arguments, [string[]]$Privilege)
    $escape = { param($Text) [Security.SecurityElement]::Escape($Text) }
    $principal = "<UserId>$(& $escape $User)</UserId>"
    if ($Logon) { $principal += "<LogonType>$Logon</LogonType>" }
    $principal += '<RunLevel>LeastPrivilege</RunLevel>'
    if ($SidType) { $principal += "<ProcessTokenSidType>$SidType</ProcessTokenSidType>" }
    if ($Privilege) {
        $principal += '<RequiredPrivileges>' + (($Privilege | ForEach-Object { "<Privilege>$_</Privilege>" }) -join '') + '</RequiredPrivileges>'
    }
    @"
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Author">$principal</Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>$(& $escape $Command)</Command><Arguments>$(& $escape $Arguments)</Arguments></Exec></Actions>
</Task>
"@
}

# LogonType numbers: 0 none, 1 password, 2 S4U, 3 interactive token, 5 service account, 6 either.
function Register-Proof {
    param([string]$Path, [string]$Xml, [string]$User, $Password, [int]$LogonType)
    $passwordArgument = if ($null -eq $Password) { [Type]::Missing } else { $Password }
    $userArgument = if ($User) { $User } else { [Type]::Missing }
    $script:Scheduler.GetFolder('\').RegisterTask($Path, $Xml, 6, $userArgument, $passwordArgument, $LogonType, [Type]::Missing)
}

function Wait-Proof($Task, [int]$Seconds = 40) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        Start-Sleep -Milliseconds 300
        $result = $Task.LastTaskResult
    } while (($Task.State -eq 4 -or $Task.State -eq 2 -or $result -eq 0x41303 -or $result -eq 0x41301) -and (Get-Date) -lt $deadline)
    '0x{0:X}' -f $Task.LastTaskResult
}

function Get-Reason($Record) {
    $exception = $Record.Exception
    while ($exception.InnerException) { $exception = $exception.InnerException }
    '0x{0:X8} {1}' -f $exception.HResult, ($exception.Message -replace '\s+', ' ').Trim()
}

# Run a PowerShell script block's text as the given principal and return its output.
function Invoke-As {
    param([string]$User, [string]$Logon, $Password, [int]$LogonType, [string]$SidType, [string]$Code,
        [string]$Path, [string[]]$Privilege, [switch]$NoWait)
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    if (-not $Path) { $Path = "\proof$id" }
    $file = "$script:Root\$id.ps1"
    $output = "$script:Out\$id.txt"
    "Add-Type -Path '$script:Root\Native.dll'`r`n& {`r`n$Code`r`n} *>&1 | Out-File -Encoding utf8 -Width 300 '$output'" |
        Set-Content -Encoding UTF8 $file
    $xml = New-TaskXml -User $User -Logon $Logon -SidType $SidType -Privilege $Privilege `
        -Command 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -Arguments "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file"
    try { $task = Register-Proof -Path $Path -Xml $xml -User $User -Password $Password -LogonType $LogonType }
    catch { return "NOT REGISTERED: $(Get-Reason $_)" }
    try { $task.Run($null) | Out-Null } catch { return "NOT STARTED: $(Get-Reason $_)" }
    if ($NoWait) { return $output }
    $result = Wait-Proof $task
    if (Test-Path $output) { Get-Content -Encoding UTF8 $output } else { "NO OUTPUT, LastTaskResult $result" }
}

function Invoke-AsLocalService([string]$Code, [string]$SidType, [string]$Path, [switch]$NoWait) {
    Invoke-As -User 'S-1-5-19' -LogonType 5 -Code $Code -SidType $SidType -Path $Path -NoWait:$NoWait
}
function Invoke-AsNetworkService([string]$Code) { Invoke-As -User 'S-1-5-20' -LogonType 5 -Code $Code }
function Invoke-AsUser($Account, [string]$Code, [string]$SidType, [string]$Path) {
    Invoke-As -User $Account.Name -Logon Password -Password $Account.Password -LogonType 1 -Code $Code -SidType $SidType -Path $Path
}

# Same, as an interactive logon rather than a batch one.
function Invoke-Interactive($Account, [string]$Code) {
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    "Add-Type -Path '$script:Root\Native.dll'`r`n& {`r`n$Code`r`n} *>&1 | Out-File -Encoding utf8 -Width 300 '$script:Out\$id.txt'" |
        Set-Content -Encoding UTF8 "$script:Root\$id.ps1"
    $credential = New-Object Management.Automation.PSCredential $Account.Name, $Account.Secure
    try {
        Start-Process -Wait -Credential $credential -WorkingDirectory $script:Root -FilePath powershell.exe `
            -ArgumentList '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "$script:Root\$id.ps1"
    }
    catch { return "NOT STARTED: $(Get-Reason $_)" }
    if (Test-Path "$script:Out\$id.txt") { Get-Content -Encoding UTF8 "$script:Out\$id.txt" } else { 'NO OUTPUT' }
}
