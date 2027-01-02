<#
.SYNOPSIS
List what this repo's installers can change on a host, one line each, to compare before an install and after a removal.
#>
#Requires -Version 5.1
[CmdletBinding()]
param()

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Invoke-Native {
    # What a program prints, or an error where it fails.
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program $Arguments ended with $LASTEXITCODE" }
}

# Windows makes a service and a task of its own for each sign-in, and switches BITS and TrustedInstaller between automatic and manual.
Get-CimInstance -ClassName Win32_Service | Where-Object { $_.Name -notmatch '_[0-9a-f]{4,}$|^(BITS|TrustedInstaller)$' } | ForEach-Object { "service $($_.Name) $($_.StartMode)" }
Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name LIKE 'Sysmon%'" | ForEach-Object { "driver $($_.Name) $($_.State)" }
Get-Service -Name Wecsvc, WinRM | ForEach-Object { "running $($_.Name) $($_.Status)" }
Invoke-Native schtasks.exe '/query', '/fo', 'csv', '/nh' | ConvertFrom-Csv -Header Name, Next, Status | Where-Object { $_.Name -like '\*' -and $_.Name -notlike '\Microsoft\*' } | ForEach-Object { "task $($_.Name)" }
Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | ForEach-Object { "log $($_.LogName) $($_.IsEnabled) $($_.MaximumSizeInBytes) $($_.SecurityDescriptor)" }
Get-WinEvent -ListLog HyperI-Compliance -ErrorAction SilentlyContinue | ForEach-Object { "records $($_.LogName) $($_.RecordCount)" }
foreach ($group in 'Event Log Readers', 'Administrators') { Invoke-Native net.exe 'localgroup', $group | Where-Object { $_ -match '\S' } | ForEach-Object { "member $group $_" } }
Get-NetFirewallRule | Where-Object { $_.Name -match 'HyperI|WINRM' } | ForEach-Object { "firewall $($_.Name) $($_.Enabled)" }
Invoke-Native auditpol.exe '/get', '/category:*', '/r' | Where-Object { $_ } | ConvertFrom-Csv | ForEach-Object { "audit $($_.Subcategory) $($_.'Inclusion Setting')" }
foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
    $granted = [regex]::Match((& netsh.exe http show urlacl "url=$url") -join "`n", 'D:\([^\r\n]*').Value.Trim()
    "url $url $granted"
}

# A domain controller's group policies. Get-GPO needs credentials, which a session opened with a key has none of.
Get-ChildItem -Path 'C:\Windows\SYSVOL\domain\Policies\{*}' -ErrorAction SilentlyContinue | ForEach-Object { "group policy $($_.Name)" }

$current = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'
foreach ($name in 'Run', 'RunOnce') { "sacl $name $((Get-Acl -Path "$current\$name" -Audit).GetSecurityDescriptorSddlForm('Audit'))" }
"audit entries hosts $(@((Get-Acl -Path 'C:\Windows\System32\drivers\etc\hosts' -Audit).Audit | ForEach-Object { "$($_.IdentityReference) $([int]$_.FileSystemRights) $($_.AuditFlags)" }) -join ', ')"
$keys = 'HKLM:\SOFTWARE\HyperI', "$current\WSMAN\Listener", "$current\EventCollector\Subscriptions", "$current\Policies\System\Audit",
'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
foreach ($key in $keys | Where-Object { Test-Path -LiteralPath $_ }) {
    foreach ($one in @(Get-Item -LiteralPath $key) + @(Get-ChildItem -LiteralPath $key -Recurse)) {
        "key $($one.Name)"
        foreach ($value in $one.GetValueNames()) { "value $($one.Name) $value=$($one.GetValue($value))" }
    }
}
"legacy audit $((Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').GetValue('SCENoApplyLegacyAuditPolicy'))"
# WinRM's quick config sets it outside a domain.
"remote administrators $((Get-Item -LiteralPath "$current\Policies\System").GetValue('LocalAccountTokenFilterPolicy'))"
foreach ($folder in 'C:\Program Files\HyperI', 'C:\ProgramData\HyperI', 'C:\Windows\ServiceProfiles') {
    if (Test-Path -LiteralPath $folder) { Get-Item -LiteralPath $folder | ForEach-Object { "file $($_.FullName)" }; Get-ChildItem -LiteralPath $folder -Directory -Force | ForEach-Object { "file $($_.FullName)" } }
}
Get-ChildItem -Path 'C:\Windows\Sysmon*', 'C:\Windows\System32\winevt\Logs\HyperI*', 'C:\Windows\Temp\hyperi*' -Force | ForEach-Object { "file $($_.FullName)" }
