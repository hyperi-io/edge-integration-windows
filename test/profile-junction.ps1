# Whether deleting a user profile through Win32_UserProfile follows a junction the account planted in it.

$ErrorActionPreference = 'Stop'
$name = 'proofuser'
$text = [guid]::NewGuid().ToString() + 'aA1!'
$password = New-Object Security.SecureString
foreach ($char in $text.ToCharArray()) { $password.AppendChar($char) }
New-LocalUser -Name $name -Password $password | Out-Null
$credential = New-Object Management.Automation.PSCredential(".\$name", $password)
$powershell = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

$canary = 'C:\canary'
foreach ($case in 'by-user', 'by-user-temp', 'by-admin') {
    New-Item -ItemType Directory -Path "$canary\$case\below" -Force | Out-Null
    Set-Content -LiteralPath "$canary\$case\below\file.txt" -Value 'still here'
}
$tools = New-Item -ItemType Directory -Path 'C:\proof' -Force
Set-Content -LiteralPath "$tools\plant.ps1" -Encoding UTF8 -Value @'
$home2 = [Environment]::GetFolderPath('UserProfile')
cmd.exe /c mklink /J "$home2\by-user" C:\canary\by-user | Out-Null
$temp = "$home2\AppData\Local\by-user-temp"
cmd.exe /c mklink /J $temp C:\canary\by-user-temp | Out-Null
exit 0
'@

$process = Start-Process -FilePath $powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$tools\plant.ps1" -Credential $credential -LoadUserProfile -WorkingDirectory 'C:\Windows\System32' -Wait -PassThru
"plant exit: $($process.ExitCode)"
$sid = (Get-LocalUser -Name $name).SID.Value
$userProfile = Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'"
"profile: $($userProfile.LocalPath), loaded $($userProfile.Loaded)"
New-Item -ItemType Junction -Path "$($userProfile.LocalPath)\by-admin" -Target "$canary\by-admin" | Out-Null
Get-Item "$($userProfile.LocalPath)\by-user", "$($userProfile.LocalPath)\AppData\Local\by-user-temp", "$($userProfile.LocalPath)\by-admin" -Force | ForEach-Object { "planted: $($_.FullName) $($_.LinkType) -> $($_.Target), owner $((Get-Acl -LiteralPath $_.FullName).Owner)" }

# The delete runs in Windows PowerShell 5.1, as the installer does.
$path = $userProfile.LocalPath
foreach ($try in 1..12) {
    & $powershell -NoProfile -Command "try { Get-CimInstance -ClassName Win32_UserProfile -Filter `"SID='$sid'`" | Remove-CimInstance -ErrorAction Stop; 'delete: done' } catch { 'delete: ' + `$_.Exception.Message }"
    if (-not (Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$sid'")) { break }
    Start-Sleep -Seconds 5
}
"profile folder left: $(Test-Path -LiteralPath $path)"
if (Test-Path -LiteralPath $path) { Get-ChildItem -LiteralPath $path -Force | ForEach-Object { "left: $($_.Name) $($_.LinkType)" } }
foreach ($case in 'by-user', 'by-user-temp', 'by-admin') {
    "canary ${case}: folder $(Test-Path "$canary\$case"), file $(Test-Path "$canary\$case\below\file.txt")"
}
