# Which way Task Scheduler takes RequiredPrivileges for a service's virtual account, and what the job then holds.

. "$PSScriptRoot\TaskTools.ps1"
Initialize-Proof
New-StubService ProofSvc | Out-Null

$keep = 'SeChangeNotifyPrivilege'
$powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
Set-Content -LiteralPath "$script:Root\priv.ps1" -Encoding UTF8 -Value @'
param($Name)
$who = 'C:\Windows\System32\whoami.exe'
$user = & $who /user /fo csv /nh | ConvertFrom-Csv -Header Name, Sid
"$($user.Name): " + ((& $who /priv /fo csv /nh | ConvertFrom-Csv -Header Name, Text, State | ForEach-Object { "$($_.Name)=$($_.State)" }) -join '; ') | Out-File -Encoding utf8 -Width 300 "C:\proof\out\$Name.txt"
'@

function Get-Said([string]$Name, $Task) {
    [void]$Task.Run($null)
    $result = Wait-Proof $Task
    $file = "$script:Out\$Name.txt"
    if (Test-Path $file) { Get-Content -Encoding UTF8 $file } else { "NO OUTPUT, LastTaskResult $result" }
}

Write-Section "Windows' own tasks that name privileges"
Get-ChildItem -Recurse -File C:\Windows\System32\Tasks | ForEach-Object {
    $text = [IO.File]::ReadAllText($_.FullName)
    if ($text -match 'RequiredPrivileges') {
        "$($_.Name): $(([regex]::Match($text, '(?s)<Task .*?>').Value)) $(([regex]::Match($text, '(?s)<Principals>.*?</Principals>').Value -replace '\s+', ' '))"
    }
} | Select-Object -First 8

Write-Section 'With the ScheduledTasks cmdlets'
foreach ($user in 'NT AUTHORITY\SYSTEM', 'NT AUTHORITY\LOCAL SERVICE', 'NT SERVICE\ProofSvc') {
    foreach ($privileges in $null, @($keep)) {
        $name = 'cmdlet' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $given = @{ UserId = $user; LogonType = 'ServiceAccount' }
        if ($privileges) { $given['RequiredPrivilege'] = $privileges }
        "-- $user, RequiredPrivilege $($privileges -join ',')"
        try {
            $action = New-ScheduledTaskAction -Execute $powershell -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script:Root\priv.ps1 $name"
            Register-ScheduledTask -TaskName $name -Action $action -Principal (New-ScheduledTaskPrincipal @given) -ErrorAction Stop | Out-Null
            $task = $script:Scheduler.GetFolder('\').GetTask($name)
            [regex]::Match($task.Xml, '(?s)<Task .*?>').Value + ' ' + ([regex]::Match($task.Xml, '(?s)<Principals>.*?</Principals>').Value -replace '\s+', ' ')
            Get-Said -Name $name -Task $task
        }
        catch { "NOT REGISTERED: $(Get-Reason $_)" }
    }
}

Write-Section 'From XML, with RegisterTask as the installer does'
$sid = ((& sc.exe showsid ProofSvc) -join ' ' | Select-String 'S-1-5-80[-\d]+').Matches.Value
$list = "<RequiredPrivileges><Privilege>$keep</Privilege></RequiredPrivileges>"
$principals = [ordered]@{
    'after RunLevel'          = "<UserId>$sid</UserId><RunLevel>LeastPrivilege</RunLevel>$list"
    'before RunLevel'         = "<UserId>$sid</UserId>$list<RunLevel>LeastPrivilege</RunLevel>"
    'no RunLevel'             = "<UserId>$sid</UserId>$list"
    'with ProcessTokenSidType' = "<UserId>$sid</UserId><RunLevel>LeastPrivilege</RunLevel><ProcessTokenSidType>Unrestricted</ProcessTokenSidType>$list"
    'type before the user'    = "<ProcessTokenSidType>Unrestricted</ProcessTokenSidType>$list<UserId>$sid</UserId>"
    'HighestAvailable'        = "<UserId>$sid</UserId><RunLevel>HighestAvailable</RunLevel>$list"
    'LOCAL SERVICE'           = "<UserId>S-1-5-19</UserId>$list"
    'SYSTEM'                  = "<UserId>S-1-5-18</UserId>$list"
}
foreach ($version in '1.3', '1.4') {
    foreach ($key in $principals.Keys) {
        $name = 'xml' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $xml = @"
<Task version="$version" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Author">$($principals[$key])</Principal></Principals>
  <Settings><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT2M</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>$powershell</Command><Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script:Root\priv.ps1 $name</Arguments></Exec></Actions>
</Task>
"@
        $user = switch ($key) { 'LOCAL SERVICE' { 'S-1-5-19' } 'SYSTEM' { 'S-1-5-18' } default { 'NT SERVICE\ProofSvc' } }
        "-- $version, $key"
        try { Get-Said -Name $name -Task (Register-Proof -Path $name -Xml $xml -User $user -Password $null -LogonType 5) }
        catch { "NOT REGISTERED: $(Get-Reason $_) $($_.Exception.Message)" }
    }
}
exit 0
