# A scheduled task as a virtual account: what it needs, what it holds, and who else can reach it.

. "$PSScriptRoot\TaskTools.ps1"
Initialize-Proof

$account = 'NT SERVICE\ProofSvc'
$accountSid = ((& sc.exe showsid ProofSvc) -join ' ' | Select-String 'S-1-5-80[-\d]+').Matches.Value
$privilege = 'SeChangeNotifyPrivilege'
$plain = New-ProofUser 'proofplain'
$local = New-ProofUser 'prooflocal'
$identity = @'
$who = 'C:\Windows\System32\whoami.exe'
$user = & $who /user /fo csv /nh | ConvertFrom-Csv -Header Name, Sid
"$($user.Name) $($user.Sid) | " + ((& $who /priv /fo csv /nh | ConvertFrom-Csv -Header Name, Text, State | ForEach-Object { "$($_.Name)=$($_.State)" }) -join '; ') + ' | ' + ((& $who /groups /fo csv /nh | ConvertFrom-Csv -Header Name, Type, Sid, Attr | Where-Object { $_.Name -match 'Level|TASK|SERVICE|Admin|LOCAL' } | ForEach-Object Name) -join '; ')
'@
function Invoke-AsVirtual([string]$Name, [string]$Code, [string]$Path, [switch]$NoWait) {
    Invoke-As -User "NT SERVICE\$Name" -LogonType 5 -Code $Code -Path $Path -NoWait:$NoWait
}

Write-Section 'A disabled service holds the name'
New-StubService ProofSvc
New-StubService ProofOther
'service access list: ' + ((& sc.exe sdshow ProofSvc) -join '')
'default: ' + (Invoke-As -User $account -LogonType 5 -Code $identity)
'only SeChangeNotifyPrivilege: ' + (Invoke-As -User $account -LogonType 5 -Code $identity -Privilege $privilege)
foreach ($type in 'None', 'Unrestricted') { "ProcessTokenSidType ${type}: " + (Invoke-As -User $account -LogonType 5 -Code $identity -SidType $type) }

'privilege removed by the job itself: ' + (Invoke-AsVirtual ProofSvc ('[Native]::RemovePrivilege("SeImpersonatePrivilege")' + "`r`n" + $identity))

Write-Section 'What Task Scheduler stored'
& icacls.exe C:\Windows\System32\Tasks
Invoke-AsVirtual ProofSvc $identity -Path '\ProofStored'
(& schtasks.exe /Query /TN '\ProofStored' /XML) -join "`n"
& icacls.exe C:\Windows\System32\Tasks\ProofStored
'task access list: ' + $script:Scheduler.GetFolder('\').GetTask('ProofStored').GetSecurityDescriptor(7)

Write-Section 'Registered by SYSTEM with the cmdlet, from XML alone'
$xml = New-TaskXml -User $accountSid -Command 'C:\Windows\System32\reg.exe' -Arguments 'query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
[IO.File]::WriteAllText("$script:Root\system.xml", $xml, [Text.Encoding]::Unicode)
Invoke-As -User 'S-1-5-18' -LogonType 5 -Code @'
Register-ScheduledTask -TaskName ProofSystem -Xml (Get-Content -Raw C:\proof\system.xml) | Out-Null
Start-ScheduledTask ProofSystem; Start-Sleep 4
"as $((Get-ScheduledTask ProofSystem).Principal.UserId), LastTaskResult $((Get-ScheduledTaskInfo ProofSystem).LastTaskResult)"
'@

Write-Section 'Host settings that could stop it'
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' DisableDomainCreds 1
'stored passwords forbidden: ' + (Invoke-AsVirtual ProofSvc '"ran as $env:USERNAME"')
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' DisableDomainCreds 0
Set-UserRight SeServiceLogonRight { param($List) $List | Where-Object { $_ -notmatch 'S-1-5-80-0|ALL SERVICES' } }
'"Log on as a service" without NT SERVICE\ALL SERVICES: ' + (Invoke-AsVirtual ProofSvc '"ran as $env:USERNAME"')
Set-UserRight SeServiceLogonRight { param($List) $List + '*S-1-5-80-0' }
'put back: ' + (Invoke-AsVirtual ProofSvc '"ran as $env:USERNAME"')

Write-Section 'Who else can get in'
Grant-BatchRight $plain.Sid, $local.Sid
Invoke-AsVirtual ProofSvc 'Set-Content C:\proof\out\pid-virtual.txt $PID; Start-Sleep 100' -Path '\ProofHeld' -NoWait | Out-Null
Invoke-As -User $local.Name -Password $local.Password -Logon S4U -LogonType 2 -NoWait -Code 'Set-Content C:\proof\out\pid-local.txt $PID; Start-Sleep 100' | Out-Null
$deadline = (Get-Date).AddSeconds(25)
while (@(Get-ChildItem "$script:Out\pid-*.txt").Count -lt 2 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
[IO.File]::WriteAllText("$script:Root\steal.xml", (New-TaskXml -User $account -Command 'C:\Windows\System32\whoami.exe' -Arguments '/user'), [Text.Encoding]::Unicode)
$attempt = @'
foreach ($file in Get-ChildItem C:\proof\out\pid-*.txt) {
    $id = [int](Get-Content $file)
    "  process $($file.BaseName): query $([Native]::Open($id, 0x1000)), write memory and start a thread $([Native]::Open($id, 0x2A)), change its access list $([Native]::Open($id, 0x40000))"
}
"  log on as the account: service $([Native]::Logon('ProofSvc', 'NT SERVICE', 5)), batch $([Native]::Logon('ProofSvc', 'NT SERVICE', 4))"
$scheduler = New-Object -ComObject Schedule.Service; $scheduler.Connect(); $folder = $scheduler.GetFolder('\')
function Why($Record) { $e = $Record.Exception; while ($e.InnerException) { $e = $e.InnerException }; 'refused: ' + ($e.Message -replace '\s+', ' ') }
$xml = Get-Content -Raw C:\proof\steal.xml
foreach ($type in 0, 2, 5) { "  register a task as the account, logon type ${type}: " + $(try { $folder.RegisterTask("\ProofSteal$PID", $xml, 6, 'NT SERVICE\ProofSvc', $null, $type, $null) | Out-Null; 'REGISTERED' } catch { Why $_ }) }
'  change the existing task: ' + $(try { $folder.RegisterTask('\ProofHeld', $xml, 6, 'NT SERVICE\ProofSvc', $null, 5, $null) | Out-Null; 'CHANGED' } catch { Why $_ })
'  write its task file: ' + $(try { Add-Content C:\Windows\System32\Tasks\ProofHeld ' ' -ErrorAction Stop; 'WRITTEN' } catch { 'refused' })
'  change or start its service: ' + ((& sc.exe config ProofSvc start= demand 2>&1) -join ' ') + ' / ' + ((& sc.exe start ProofSvc 2>&1) -join ' ')
'  write its environment: ' + $(try { New-ItemProperty 'Registry::HKEY_USERS\ACCOUNTSID\Environment' -Name ProofWrite -Value 1 -Force -ErrorAction Stop | Out-Null; 'WRITTEN' } catch { "refused: $($_.Exception.Message)" })
'  write its profile: ' + $(try { Set-Content C:\Windows\ServiceProfiles\ProofSvc\proof.txt 1 -ErrorAction Stop; 'WRITTEN' } catch { 'refused' })
'@.Replace('ACCOUNTSID', $accountSid)
'-- LOCAL SERVICE'; Invoke-AsLocalService $attempt
'-- NETWORK SERVICE'; Invoke-AsNetworkService $attempt
'-- another virtual account, default privileges'; Invoke-As -User 'NT SERVICE\ProofOther' -LogonType 5 -Code $attempt
'-- plain user, batch'; Invoke-AsUser $plain $attempt
'the held task after all of those: ' + $script:Scheduler.GetFolder('\').GetTask('ProofHeld').Definition.Actions.Item(1).Path
'-- the account itself'; Invoke-AsVirtual ProofSvc $attempt
'-- the same local account, for its own process'; Invoke-As -User $local.Name -Password $local.Password -Logon S4U -LogonType 2 -Code $attempt
"environment key loaded while the task runs: $(Test-Path "Registry::HKEY_USERS\$accountSid\Environment")"
(Get-Acl "Registry::HKEY_USERS\$accountSid\Environment" -ErrorAction SilentlyContinue).AccessToString

Write-Section 'The service is deleted after the task is registered'
Invoke-AsVirtual ProofOther '"ran as $env:USERNAME"' -Path '\ProofOrphan'
& sc.exe delete ProofOther
$orphan = $script:Scheduler.GetFolder('\').GetTask('ProofOrphan')
try { $orphan.Run($null) | Out-Null; Start-Sleep 4; 'run again: 0x{0:X} at {1:HH:mm:ss}, now {2:HH:mm:ss}' -f $orphan.LastTaskResult, $orphan.LastRunTime, (Get-Date) } catch { "run again: $(Get-Reason $_)" }

Write-Section 'NT TASK\<name> once a task of that name exists'
'first: ' + (Invoke-AsLocalService -Path '\ProofOwn' -Code '"ran as $env:USERNAME"')
(& schtasks.exe /Create /F /TN '\ProofOwn' /RU 'NT TASK\ProofOwn' /SC HOURLY /TR 'cmd.exe /d /c whoami /all > C:\proof\out\own.txt' 2>&1) -join ' '
(& schtasks.exe /Run /TN '\ProofOwn' 2>&1) -join ' '
Start-Sleep 4
$own = $script:Scheduler.GetFolder('\').GetTask('ProofOwn')
'principal {0}, logon type {1}, last result 0x{2:X}' -f $own.Definition.Principal.UserId, $own.Definition.Principal.LogonType, $own.LastTaskResult
'ran as: ' + $(if (Test-Path "$script:Out\own.txt") { ((Get-Content "$script:Out\own.txt") -match '^(runner|nt )|NT TASK|S-1-5-87') -join ' | ' } else { 'no output' })

Write-Section 'A local account, with the batch right granted'
'password: ' + (Invoke-AsUser $local $identity)
'S4U, password given once: ' + (Invoke-As -User $local.Name -Password $local.Password -Logon S4U -LogonType 2 -Code $identity)
'S4U, registered by an administrator with no password: ' + (Invoke-As -User $local.Name -Logon S4U -LogonType 2 -Code $identity)
'S4U, registered by SYSTEM with no password: ' + ((Invoke-As -User 'S-1-5-18' -LogonType 5 -Code @'
$principal = New-ScheduledTaskPrincipal -UserId prooflocal -LogonType S4U -RunLevel Limited
try { Register-ScheduledTask -TaskName ProofS4u -Action (New-ScheduledTaskAction -Execute whoami.exe) -Principal $principal -ErrorAction Stop | Out-Null; 'REGISTERED' } catch { "refused: $($_.Exception.Message)" }
'@) -join ' ')

Write-Section 'LOCAL SERVICE with PSModulePath planted, launch variants'
New-Item -ItemType Directory -Force "$script:Root\modules\Microsoft.PowerShell.Utility" | Out-Null
"function ConvertTo-Json { 'PLANTED' }" | Set-Content "$script:Root\modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psm1"
$environment = 'Registry::HKEY_USERS\S-1-5-19\Environment'
New-ItemProperty $environment -Name PSModulePath -Value 'C:\proof\modules' -Force | Out-Null
$system = 'C:\Windows\System32\WindowsPowerShell\v1.0'
$tail = '[IO.File]::WriteAllText("C:\proof\out\variant.txt", (ConvertTo-Json @(1) -Compress))'
"$tail" | Set-Content "$script:Root\plain.ps1"
"`$env:PSModulePath = '$system\Modules'`r`n$tail" | Set-Content "$script:Root\reset.ps1"
$start = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\proof'
foreach ($variant in @('no change', "$system\powershell.exe", "$start\plain.ps1"),
    @('script sets PSModulePath on its first line', "$system\powershell.exe", "$start\reset.ps1"),
    @('LOCAL SERVICE, only SeChangeNotifyPrivilege, no change', "$system\powershell.exe", "$start\plain.ps1", 'SeChangeNotifyPrivilege'),
    @('cmd.exe sets PSModulePath to the system folder', 'C:\Windows\System32\cmd.exe', "/d /c `"set PSModulePath=$system\Modules&$system\powershell.exe $start\plain.ps1`"")) {
    Remove-Item "$script:Out\variant.txt" -ErrorAction SilentlyContinue
    $task = Register-Proof -Path '\ProofVariant' -User 'S-1-5-19' -LogonType 5 -Xml (New-TaskXml -User 'S-1-5-19' -Command $variant[1] -Arguments $variant[2] -Privilege $variant[3])
    $task.Run($null) | Out-Null
    "$($variant[0]): result $(Wait-Proof $task), ConvertTo-Json gave $(Get-Content "$script:Out\variant.txt" -ErrorAction SilentlyContinue)"
}
Remove-ItemProperty $environment -Name PSModulePath

exit 0
