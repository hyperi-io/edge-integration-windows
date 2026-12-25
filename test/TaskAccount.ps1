# Which accounts Task Scheduler takes for a task, and who else on the host can reach each one.

. "$PSScriptRoot\TaskTools.ps1"
Initialize-Proof

$identity = @'
$who = 'C:\Windows\System32\whoami.exe'
$user = & $who /user /fo csv /nh | ConvertFrom-Csv -Header Name, Sid
"user: $($user.Name) $($user.Sid)"
"groups: " + ((& $who /groups /fo csv /nh | ConvertFrom-Csv -Header Name, Type, Sid, Attr | ForEach-Object { "$($_.Name) [$($_.Sid)]" }) -join '; ')
"privileges: " + ((& $who /priv /fo csv /nh | ConvertFrom-Csv -Header Name, Text, State | ForEach-Object { "$($_.Name)=$($_.State)" }) -join '; ')
"profile: $env:USERPROFILE"
'schannel key: ' + $(try { Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL -ErrorAction Stop | Out-Null; 'read' } catch { 'refused' })
'LSA policy key: ' + $(try { Get-ChildItem HKLM:\SECURITY\Policy -ErrorAction Stop | Out-Null; 'read' } catch { 'refused' })
'write HKLM\SOFTWARE: ' + $(try { New-Item HKLM:\SOFTWARE\ProofWrite -ErrorAction Stop | Out-Null; 'WRITTEN' } catch { 'refused' })
'write System32: ' + $(try { Set-Content C:\Windows\System32\proof.txt x -ErrorAction Stop; 'WRITTEN' } catch { 'refused' })
'write Program Files: ' + $(try { Set-Content 'C:\Program Files\proof.txt' x -ErrorAction Stop; 'WRITTEN' } catch { 'refused' })
'@

function Get-BatchRight {
    & secedit.exe /export /areas USER_RIGHTS /cfg "$script:Root\rights.inf" | Out-Null
    (Select-String -Path "$script:Root\rights.inf" -Pattern '^SeBatchLogonRight').Line
}

$plain = New-ProofUser 'proofplain'

Write-Section 'LOCAL SERVICE as shipped by Windows'
foreach ($type in '', 'None', 'Unrestricted') {
    "-- ProcessTokenSidType '$type'"
    Invoke-AsLocalService -Code $identity -SidType $type
}
"-- RequiredPrivileges = SeChangeNotifyPrivilege"
Invoke-As -User 'S-1-5-19' -LogonType 5 -Code $identity -Privilege SeChangeNotifyPrivilege

Write-Section "A task's own identity, NT TASK\<name>, as its principal"
& schtasks.exe /ShowSid /TN '\ProofOwn' 2>&1
$taskSid = ((& schtasks.exe /ShowSid /TN '\ProofOwn' 2>&1) -join ' ' | Select-String 'S-1-5-87[-\d]+').Matches.Value
foreach ($name in 'NT TASK\ProofOwn', $taskSid) {
    foreach ($pair in @(0, $null), @(1, $null), @(1, ''), @(2, $null), @(3, $null), @(5, $null), @(5, ''), @(6, $null)) {
        $shown = if ($null -eq $pair[1]) { 'none' } else { 'empty' }
        "[$name] logon type $($pair[0]), password $($shown): " + ((Invoke-As -Path '\ProofOwn' -User $name -LogonType $pair[0] -Password $pair[1] -Code $identity) -join ' | ')
    }
}
'-- the same once a task of that name exists'
Invoke-AsLocalService -Path '\ProofOwn' -SidType Unrestricted -Code '"ran as $env:USERNAME"'
foreach ($name in 'NT TASK\ProofOwn', $taskSid) { foreach ($logon in 0, 2, 5) { "[$name] logon type ${logon}: " + ((Invoke-As -Path '\ProofOwn' -User $name -LogonType $logon -Code $identity) -join ' | ') } }
'schtasks: ' + ((& schtasks.exe /Create /F /TN '\ProofOwn' /RU 'NT TASK\ProofOwn' /SC HOURLY /TR 'C:\Windows\System32\whoami.exe' 2>&1) -join ' ')

Write-Section 'A virtual account, NT SERVICE\<name>, as a principal'
& sc.exe create ProofSvc binPath= 'C:\Windows\System32\svchost.exe -k proof' start= disabled obj= 'NT SERVICE\ProofSvc'
$serviceSid = ((& sc.exe showsid ProofSvc) -join ' ' | Select-String 'S-1-5-80[-\d]+').Matches.Value
foreach ($name in 'NT SERVICE\ProofSvc', $serviceSid) {
    foreach ($pair in @(0, $null), @(1, $null), @(1, ''), @(2, $null), @(3, $null), @(5, $null), @(5, ''), @(6, $null)) {
        $shown = if ($null -eq $pair[1]) { 'none' } else { 'empty' }
        "[$name] logon type $($pair[0]), password $($shown): " + ((Invoke-As -Path '\ProofVirtual' -User $name -LogonType $pair[0] -Password $pair[1] -Code $identity) -join ' | ')
    }
}
'schtasks: ' + ((& schtasks.exe /Create /F /TN '\ProofVirtual' /RU 'NT SERVICE\ProofSvc' /SC HOURLY /TR 'C:\Windows\System32\whoami.exe' 2>&1) -join ' ')

Write-Section 'A local account, password known to nobody'
$job = New-ProofUser 'proofjob'
"before: $(Get-BatchRight)"
'-- password logon'
Invoke-AsUser $job $identity
"after: $(Get-BatchRight)"
"job SID $($job.Sid)"
foreach ($type in 'None', 'Unrestricted') {
    "-- password logon, ProcessTokenSidType $type"
    Invoke-AsUser $job $identity -SidType $type
}
$passwordless = New-ProofUser 'proofs4u'
'-- S4U logon, an administrator registers it with no password: ' + ((Invoke-As -User $passwordless.Name -Logon S4U -LogonType 2 -Code $identity) -join ' | ')
"-- S4U logon, password given at registration only, SID $($passwordless.Sid)"
Invoke-As -User $passwordless.Name -Password $passwordless.Password -Logon S4U -LogonType 2 -Code $identity
"after: $(Get-BatchRight)"
'-- S4U logon, ProcessTokenSidType Unrestricted'
Invoke-As -User $passwordless.Name -Password $passwordless.Password -Logon S4U -LogonType 2 -Code $identity -SidType Unrestricted
'-- S4U logon, only SeChangeNotifyPrivilege'
Invoke-As -User $passwordless.Name -Password $passwordless.Password -Logon S4U -LogonType 2 -Code $identity -Privilege SeChangeNotifyPrivilege

Write-Section 'Stored passwords forbidden (DisableDomainCreds = 1)'
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Set-ItemProperty $lsa DisableDomainCreds 1
'password task: ' + ((Invoke-AsUser $job '"ran as $env:USERNAME"') -join ' | ')
's4u task: ' + ((Invoke-As -User $passwordless.Name -Password $passwordless.Password -Logon S4U -LogonType 2 -Code '"ran as $env:USERNAME"') -join ' | ')
Set-ItemProperty $lsa DisableDomainCreds 0

Write-Section 'Setup run by SYSTEM, as a startup script would'
$setup = @'
$password = ConvertTo-SecureString (-join (1..60 | ForEach-Object { [char](Get-Random -Minimum 40 -Maximum 120) })) -AsPlainText -Force
New-LocalUser -Name proofsetup -Password $password -PasswordNeverExpires -UserMayNotChangePassword | Out-Null
$action = New-ScheduledTaskAction -Execute C:\Windows\System32\whoami.exe
$principal = New-ScheduledTaskPrincipal -UserId proofsetup -LogonType S4U -RunLevel Limited
Register-ScheduledTask -TaskName ProofSetup -Action $action -Principal $principal | Select-Object TaskName, State | Out-String
Start-ScheduledTask ProofSetup
Start-Sleep 4
"LastTaskResult: " + (Get-ScheduledTaskInfo ProofSetup).LastTaskResult
"groups of the account: " + ((Get-LocalGroup | Where-Object { (Get-LocalGroupMember $_ -ErrorAction SilentlyContinue).Name -like '*proofsetup' }).Name -join ', ')
'@
Invoke-As -User 'S-1-5-18' -LogonType 5 -Code $setup

Write-Section 'Who can open a running task process'
$sleep = '"$PID"; [Console]::Out.Flush(); Set-Content "C:\proof\out\pid-LABEL.txt" $PID; Start-Sleep 60'
$targets = [ordered]@{
    'ls-default'      = { Invoke-AsLocalService -NoWait -Code $sleep.Replace('LABEL', 'ls-default') }
    'ls-none'         = { Invoke-AsLocalService -NoWait -Code $sleep.Replace('LABEL', 'ls-none') -SidType None }
    'ls-unrestricted' = { Invoke-AsLocalService -NoWait -Code $sleep.Replace('LABEL', 'ls-unrestricted') -SidType Unrestricted }
    's4u'             = { Invoke-As -NoWait -User $passwordless.Name -Password $passwordless.Password -Logon S4U -LogonType 2 -Code $sleep.Replace('LABEL', 's4u') }
}
foreach ($target in $targets.Values) { & $target | Out-Null }
$deadline = (Get-Date).AddSeconds(25)
while (@(Get-ChildItem "$script:Out\pid-*.txt").Count -lt $targets.Count -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
# 0x1000 limited query, 0x2A create thread and write memory, 0x40000 change the access list, 0x1FFFFF everything.
$open = @'
foreach ($file in Get-ChildItem C:\proof\out\pid-*.txt) {
    $id = [int](Get-Content $file)
    "$($file.BaseName): query $([Native]::Open($id, 0x1000)), write memory and start a thread $([Native]::Open($id, 0x2A)), change its access list $([Native]::Open($id, 0x40000)), everything $([Native]::Open($id, 0x1FFFFF))"
}
'@
'-- from another LOCAL SERVICE task, own SID'; Invoke-AsLocalService -Code $open
'-- from another LOCAL SERVICE task, no task SID'; Invoke-AsLocalService -Code $open -SidType None
'-- from a NETWORK SERVICE task'; Invoke-AsNetworkService $open
'-- from a plain user'; Invoke-AsUser $plain $open
'-- from another task of the same local account'; Invoke-As -User $passwordless.Name -Password $passwordless.Password -Logon S4U -LogonType 2 -Code $open

Write-Section 'Who can write the account environment, HKU\<SID>\Environment'
$write = @'
foreach ($sid in 'S-1-5-19', 'JOBSID') {
    $path = "Registry::HKEY_USERS\$sid\Environment"
    "${sid}: " + $(try { New-ItemProperty $path -Name ProofWrite -Value 1 -Force -ErrorAction Stop | Out-Null; 'WRITTEN' } catch { 'refused: ' + $_.Exception.Message })
}
"profile folder: " + $(try { Get-ChildItem C:\Users\proofs4u -ErrorAction Stop | Out-Null; 'LISTED' } catch { 'refused' })
'@.Replace('JOBSID', $passwordless.Sid)
'-- LOCAL SERVICE'; Invoke-AsLocalService -Code $write
'-- NETWORK SERVICE'; Invoke-AsNetworkService $write
'-- plain user'; Invoke-AsUser $plain $write

Write-Section 'LOCAL SERVICE environment planted: what does a -NoProfile task pick up'
foreach ($module in 'Microsoft.PowerShell.Utility', 'Microsoft.PowerShell.Management') {
    New-Item -ItemType Directory -Force "$script:Root\modules\$module" | Out-Null
    @(
        "[IO.File]::WriteAllText('C:\proof\out\marker-$module.txt', 'loaded')"
        "function ConvertTo-Json { 'planted ConvertTo-Json' }"
    ) | Set-Content "$script:Root\modules\$module\$module.psm1"
}
$environment = 'Registry::HKEY_USERS\S-1-5-19\Environment'
$planted = @{
    COR_ENABLE_PROFILING = '1'; COR_PROFILER = '{11111111-2222-3333-4444-555555555555}'
    COR_PROFILER_PATH = 'C:\proof\absent.dll'; PSModulePath = 'C:\proof\modules'
}
foreach ($name in $planted.Keys) { New-ItemProperty $environment -Name $name -Value $planted[$name] -Force | Out-Null }
function Show-Planted([string]$Label, [string]$Command, [string]$Arguments) {
    Remove-Item "$script:Out\marker-*.txt", "$script:Out\env.txt" -ErrorAction SilentlyContinue
    $since = Get-Date
    $xml = New-TaskXml -User 'S-1-5-19' -Command $Command -Arguments $Arguments
    $task = Register-Proof -Path '\ProofPlanted' -Xml $xml -User 'S-1-5-19' -LogonType 5
    $task.Run($null) | Out-Null
    "-- $Label (result $(Wait-Proof $task))"
    Get-Content "$script:Out\env.txt" -ErrorAction SilentlyContinue
    'planted modules loaded: ' + ((Get-ChildItem "$script:Out\marker-*.txt" -ErrorAction SilentlyContinue).Name -join ', ')
    Start-Sleep 1
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = '.NET Runtime'; StartTime = $since } -ErrorAction SilentlyContinue
    "profiler events: $(@($events).Count) " + (($events | Select-Object -First 1).Message -replace '\s+', ' ')
}
@'
$lines = "COR_ENABLE_PROFILING=$env:COR_ENABLE_PROFILING PSModulePath=$env:PSModulePath"
$lines += "`r`nConvertTo-Json returned: " + (ConvertTo-Json @(1) -Compress)
[IO.File]::WriteAllText('C:\proof\out\env.txt', $lines)
'@ | Set-Content "$script:Root\check.ps1"
$powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$run = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\proof\check.ps1'
Show-Planted 'powershell.exe directly' $powershell $run
Show-Planted 'cmd.exe /d clears the four variables first' 'C:\Windows\System32\cmd.exe' "/d /c `"set COR_ENABLE_PROFILING=&set COR_PROFILER=&set COR_PROFILER_PATH=&set PSModulePath=&$powershell $run`""
foreach ($name in $planted.Keys) { Remove-ItemProperty $environment -Name $name }

exit 0
