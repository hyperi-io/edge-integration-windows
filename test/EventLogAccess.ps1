# Who can write to the Application log under any source name, and to a log with its own access list.

. "$PSScriptRoot\TaskTools.ps1"
Initialize-Proof

$plain = New-ProofUser 'proofplain'
$job = New-ProofUser 'proofjob'
$reader = New-ProofUser 'proofreader'
Add-LocalGroupMember -SID S-1-5-32-573 -Member $reader.Name
Grant-BatchRight $plain.Sid, $job.Sid, $reader.Sid
New-StubService ProofWriterSvc
New-StubService ProofOtherSvc
$virtualSid = ((& sc.exe showsid ProofWriterSvc) -join ' ' | Select-String 'S-1-5-80[-\d]+').Matches.Value
function Invoke-AsVirtual([string]$Name, [string]$Code) {
    Invoke-As -User "NT SERVICE\$Name" -LogonType 5 -Privilege SeChangeNotifyPrivilege -Code $Code
}
function Invoke-AsJob([string]$Code) { Invoke-As -User $job.Name -Password $job.Password -Logon S4U -LogonType 2 -Code $Code }

$logs = 'HKLM\SYSTEM\CurrentControlSet\Services\EventLog'
$taskName = '\ProofWriter'
$taskSid = ((& schtasks.exe /ShowSid /TN $taskName 2>&1) -join ' ' | Select-String 'S-1-5-87[-\d]+').Matches.Value
"job SID $($job.Sid), task SID $taskSid"

Write-Section 'Application log: any source name, by a plain user'
(& wevtutil.exe gl Application) -match 'channelAccess'
$application = '"ProofPlain: " + [Native]::Report("ProofPlain", 1, "written by $env:USERNAME WHERE")'
'batch logon, source not registered: ' + (Invoke-AsUser $plain $application.Replace('WHERE', 'batch'))
'interactive logon, source not registered: ' + (Invoke-Interactive $plain $application.Replace('WHERE', 'interactive'))
New-EventLog -LogName Application -Source ProofPlain
'batch logon, source registered: ' + (Invoke-AsUser $plain $application.Replace('WHERE', 'registered'))
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'ProofPlain' } | ForEach-Object { "in the log: user '$($_.UserId)' data '$($_.Properties[0].Value)'" }

Write-Section 'Three ways to make a log with an access list'
$list = "O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x2;;;$($job.Sid))(A;;0x2;;;$taskSid)(A;;0x2;;;$virtualSid)(A;;0x1;;;S-1-5-32-573)"
$list
# Classic: New-EventLog, a write by the plain user before the list, then the list as a registry value.
New-EventLog -LogName ProofClassic -Source ProofClassicSrc
Write-EventLog -LogName ProofClassic -Source ProofClassicSrc -EventId 1 -Message first
'plain user before any list: ' + (Invoke-AsUser $plain '[Native]::Report("ProofClassicSrc", 2, "before the list")')
(& wevtutil.exe gl ProofClassic) -match 'channelAccess'
& reg.exe add "$logs\ProofClassic" /v CustomSD /t REG_SZ /d $list /f
# Registry only: what a Group Policy registry preference can write.
$messages = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll'
& reg.exe add "$logs\ProofRegistry" /v CustomSD /t REG_SZ /d $list /f
& reg.exe add "$logs\ProofRegistry" /v MaxSize /t REG_DWORD /d 1048576 /f
& reg.exe add "$logs\ProofRegistry\ProofRegistrySrc" /v EventMessageFile /t REG_EXPAND_SZ /d $messages /f
# wevtutil.
New-EventLog -LogName ProofWevtutil -Source ProofWevtutilSrc
& wevtutil.exe sl ProofWevtutil "/ca:$list"
Start-Sleep 3

function Show-Logs {
    foreach ($name in 'ProofClassic', 'ProofRegistry', 'ProofWevtutil') {
        "$name wevtutil: " + ((& wevtutil.exe gl $name 2>&1) -match 'channelAccess|enabled|could not|fail' -join ' ')
        "$name registry CustomSD: " + (Get-ItemProperty "Registry::$logs\$name").CustomSD
        "$name file: " + (Test-Path "C:\Windows\System32\winevt\Logs\$name.evtx")
    }
    'WINEVT channel keys: ' + ((Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels' | Where-Object PSChildName -like 'Proof*').PSChildName -join ', ')
}
$writeAll = 'foreach ($name in "ProofClassic", "ProofRegistry", "ProofWevtutil") { "$name " + [Native]::Report($name + "Src", 10, "WHO") }'
$readAll = 'foreach ($name in "ProofClassic", "ProofRegistry", "ProofWevtutil") { "$name " + $(try { "READ " + @(Get-WinEvent -LogName $name -ErrorAction Stop).Count } catch { "refused: " + $_.Exception.Message }) }'
function Show-Access([string]$Stage) {
    "-- $Stage"
    Show-Logs
    'write, administrator: ' + ((& ([scriptblock]::Create($writeAll.Replace('WHO', "admin $Stage")))) -join ', ')
    'write, the job account: ' + ((Invoke-AsJob $writeAll.Replace('WHO', "job $Stage")) -join ', ')
    'write, the virtual account named in the list: ' + ((Invoke-AsVirtual ProofWriterSvc $writeAll.Replace('WHO', "virtual $Stage")) -join ', ')
    'write, another virtual account: ' + ((Invoke-AsVirtual ProofOtherSvc $writeAll.Replace('WHO', "other virtual $Stage")) -join ', ')
    'write, LOCAL SERVICE task named in the list by its task SID: ' + ((Invoke-AsLocalService -Path $taskName -SidType Unrestricted -Code $writeAll.Replace('WHO', "task $Stage")) -join ', ')
    'write, another LOCAL SERVICE task: ' + ((Invoke-AsLocalService -Code $writeAll.Replace('WHO', "other $Stage")) -join ', ')
    'write, NETWORK SERVICE: ' + ((Invoke-AsNetworkService $writeAll.Replace('WHO', "network $Stage")) -join ', ')
    'write, plain user, batch: ' + ((Invoke-AsUser $plain $writeAll.Replace('WHO', "plain $Stage")) -join ', ')
    'write, plain user, interactive: ' + ((Invoke-Interactive $plain $writeAll.Replace('WHO', "plain $Stage")) -join ', ')
    'read, Event Log Readers member: ' + ((Invoke-AsUser $reader $readAll) -join ', ')
    'read, plain user: ' + ((Invoke-AsUser $plain $readAll) -join ', ')
    'read, NETWORK SERVICE, not in Event Log Readers: ' + ((Invoke-AsNetworkService $readAll) -join ', ')
    'read, the job account: ' + ((Invoke-AsJob $readAll) -join ', ')
}
'-- a log whose key gets its list only after the source'
& reg.exe add "$logs\ProofLate\ProofLateSrc" /v EventMessageFile /t REG_EXPAND_SZ /d $messages /f
Start-Sleep 2
'plain user before the list: ' + (Invoke-AsUser $plain '[Native]::Report("ProofLateSrc", 2, "late")')
& reg.exe add "$logs\ProofLate" /v CustomSD /t REG_SZ /d $list /f
Start-Sleep 2
'plain user after the list: ' + (Invoke-AsUser $plain '[Native]::Report("ProofLateSrc", 3, "late")')
Show-Access 'live, no restart'

Write-Section 'Getting round it, as a plain user'
Invoke-AsUser $plain @'
& reg.exe add HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\ProofClassicSrc /f 2>&1 | Out-String
& reg.exe add HKLM\SYSTEM\CurrentControlSet\Services\EventLog\ProofClassic /v CustomSD /d x /f 2>&1 | Out-String
try { New-EventLog -LogName Application -Source ProofClassicSrc -ErrorAction Stop; 'New-EventLog WORKED' } catch { "New-EventLog refused: $($_.Exception.Message)" }
& wevtutil.exe sl ProofClassic '/ca:O:BAG:SYD:(A;;0x7;;;WD)' 2>&1 | Out-String
& wevtutil.exe cl ProofClassic 2>&1 | Out-String
"source named after the log: " + [Native]::Report("ProofClassic", 11, "log name")
"source with a trailing space: " + [Native]::Report("ProofClassicSrc ", 11, "trailing space")
'@
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 11 } -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -like 'Proof*' } | ForEach-Object { "landed in Application: provider '$($_.ProviderName)'" }

Write-Section 'Two tasks whose names give one task SID'
foreach ($path in '\ProofA\Check', '\ProofA-Check', '\ProofA Check') { "$path " + ((& schtasks.exe /ShowSid /TN $path 2>&1) -join ' ') }
$taskGroups = '(& C:\Windows\System32\whoami.exe /groups /fo csv /nh | ConvertFrom-Csv -Header Name, Type, Sid, Attr | Where-Object Sid -like "S-1-5-87-*" | ForEach-Object { "$($_.Name) $($_.Sid) $($_.Attr)" }) -join "; "'
'LOCAL SERVICE task \ProofA\Check holds: ' + (Invoke-AsLocalService -Path '\ProofA\Check' -SidType Unrestricted -Code $taskGroups)
'plain user''s own task registered by an administrator, \ProofB-Check holds: ' + (Invoke-AsUser $plain $taskGroups -Path '\ProofB-Check' -SidType Unrestricted)
# The plain user registers a task itself, under the name that collides.
$own = New-TaskXml -User $plain.Name -Logon Password -SidType Unrestricted -Command 'C:\Windows\System32\cmd.exe' -Arguments '/d /c whoami /groups > C:\proof\out\collide.txt'
[IO.File]::WriteAllText("$script:Root\collide.xml", $own, [Text.Encoding]::Unicode)
'plain user registers \ProofA-Check: ' + ((Invoke-AsUser $plain "& schtasks.exe /Create /TN '\ProofA-Check' /XML C:\proof\collide.xml /RU $($plain.Name) /RP '$($plain.Password)' 2>&1 | Out-String; & schtasks.exe /Run /TN '\ProofA-Check' 2>&1 | Out-String; Start-Sleep 4") -join ' ')
'its token: ' + $(if (Test-Path "$script:Out\collide.txt") { ((Get-Content "$script:Out\collide.txt") -match 'NT TASK|S-1-5-87') -join ' ' } else { 'did not run' })

Write-Section 'One string, unnamed and whole'
$record = '{"a":"100% %1 %%5 <x> & \"q\" \\ ' + [char]0x00E9 + '","b":"line1\nline2","pad":"PAD"}'
$number = 100
foreach ($length in 200, 30000, 31000, 31500, 31700, 31800, 31839, 32000, 32700) {
    $number++
    $text = $record.Replace('PAD', 'x' * ($length - $record.Length + 3))
    $sent = [Native]::Report('ProofClassicSrc', $number, $text)
    $deadline = (Get-Date).AddSeconds(4)
    do { Start-Sleep -Milliseconds 300; $found = Get-WinEvent -FilterHashtable @{ LogName = 'ProofClassic'; Id = $number } -ErrorAction SilentlyContinue }
    while (-not $found -and (Get-Date) -lt $deadline)
    if (-not $found) { "$length characters: API says $sent, NOT IN THE LOG"; continue }
    $data = @(([xml]$found.ToXml()).Event.EventData.ChildNodes)
    "$length characters: $sent, EventData children $($data.Count), element $($data[0].LocalName), attributes $($data[0].Attributes.Count), length back $($data[0].InnerText.Length), same text $($data[0].InnerText -ceq $text)"
}
'Write-EventLog as the job account: ' + (Invoke-AsJob 'try { Write-EventLog -LogName ProofClassic -Source ProofClassicSrc -EventId 21 -Message "from the cmdlet" -ErrorAction Stop; "WRITTEN" } catch { "failed: " + $_.Exception.Message }')
$cmdlet = Get-WinEvent -FilterHashtable @{ LogName = 'ProofClassic'; Id = 21 } -ErrorAction SilentlyContinue
if ($cmdlet) { ([xml]$cmdlet.ToXml()).Event.OuterXml }

Write-Section 'After a restart of the Event Log service'
$before = (Get-CimInstance Win32_Service -Filter "Name='EventLog'").ProcessId
try { Restart-Service EventLog -Force -ErrorAction Stop } catch { "Restart-Service: $(Get-Reason $_)"; Stop-Process -Id $before -Force; Start-Sleep 3; Start-Service EventLog }
Start-Sleep 3
"service process before $before, after $((Get-CimInstance Win32_Service -Filter "Name='EventLog'").ProcessId), Schedule $((Get-Service Schedule).Status)"
$script:Scheduler = New-Object -ComObject Schedule.Service; $script:Scheduler.Connect()
Show-Access 'after the restart'

exit 0
