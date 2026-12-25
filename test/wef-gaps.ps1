# The stock state of every log the subscriptions select, and whether 4733 can be matched by the group's SID.

$ErrorActionPreference = 'Stop'

'== logs'
$logs = 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-CAPI2/Operational', 'Microsoft-Windows-DriverFrameworks-UserMode/Operational',
'Microsoft-Windows-LSA/Operational', 'Microsoft-Windows-AppLocker/EXE and DLL', 'Microsoft-Windows-AppLocker/MSI and Script',
'Microsoft-Windows-AppLocker/Packaged app-Deployment', 'Microsoft-Windows-AppLocker/Packaged app-Execution', 'Microsoft-Windows-Bits-Client/Operational',
'Microsoft-Windows-DNS-Client/Operational', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-SmartCard-Audit/Authentication',
'Microsoft-Windows-SMBClient/Operational', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
'Microsoft-Windows-TerminalServices-RDPClient/Operational', 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall', 'Windows PowerShell'
foreach ($name in $logs) {
    $log = Get-WinEvent -ListLog $name -ErrorAction SilentlyContinue
    if (-not $log) { "absent  $name"; continue }
    "$(if ($log.IsEnabled) { 'on     ' } else { 'OFF    ' }) $name  max=$($log.MaximumSizeInBytes)  $($log.SecurityDescriptor)"
}
'== channel key'
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-TaskScheduler/Operational' | Format-List Enabled, ChannelAccess, OwningPublisher

'== task events'
$channel = 'Microsoft-Windows-TaskScheduler/Operational'
wevtutil.exe sl $channel /e:true
$start = Get-Date
$action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\whoami.exe'
Register-ScheduledTask -TaskName 'WefGap' -Action $action | Out-Null
Unregister-ScheduledTask -TaskName 'WefGap' -Confirm:$false
Start-Sleep -Seconds 60
$xpath = "*[System[Provider[@Name='Microsoft-Windows-TaskScheduler'] and (EventID=106 or EventID=141 or EventID=142 )]]"
Get-WinEvent -LogName $channel -FilterXPath $xpath | ForEach-Object { "$($_.Id) $($_.Properties[0].Value)" }
'every event in that minute, by id:'
Get-WinEvent -LogName $channel | Where-Object { $_.TimeCreated -ge $start } | Group-Object Id | ForEach-Object { "$($_.Name) x$($_.Count)" }

'== 4733'
auditpol.exe /set /subcategory:'{0cce9237-69ae-11d9-bed3-505054503030}' /success:enable
$password = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'aA1!') -AsPlainText -Force
New-LocalUser -Name 'wefgap' -Password $password | Out-Null
foreach ($sid in 'S-1-5-32-544', 'S-1-5-32-545') {
    Add-LocalGroupMember -SID $sid -Member 'wefgap'
    Remove-LocalGroupMember -SID $sid -Member 'wefgap'
}
# A renamed group stands in for a host in another language.
Rename-LocalGroup -SID 'S-1-5-32-544' -NewName 'Administratoren'
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'wefgap'
Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member 'wefgap'
Rename-LocalGroup -SID 'S-1-5-32-544' -NewName 'Administrators'
Start-Sleep -Seconds 5
$queries = [ordered]@{
    'every 4733' = '*[System[(EventID=4733)]]'
    'by name'    = '*[System[(EventID=4733)]] and (*[EventData[Data[@Name="TargetUserName"]="Administrators"]])'
    'by SID'     = '*[System[(EventID=4733)]] and (*[EventData[Data[@Name="TargetSid"]="S-1-5-32-544"]])'
}
foreach ($query in $queries.Keys) {
    $found = @(Get-WinEvent -LogName Security -FilterXPath $queries[$query] -ErrorAction SilentlyContinue)
    "${query}: $($found.Count)  $(($found | ForEach-Object { "$($_.Properties[2].Value)=$($_.Properties[4].Value)" }) -join ', ')"
}
