<#
.SYNOPSIS
Run New-HyperiWefGpo.ps1 against a real directory, on a throwaway domain controller.

.DESCRIPTION
Creates the GPOs, runs again, updates, links, takes one by gpupdate and removes them, and
returns a line for each check. It throws at the first that isn't as it should be.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$script = Join-Path $PSScriptRoot 'wef\New-HyperiWefGpo.ps1'
$one = 'Server=http://dc1.corp.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
$two = 'Server=http://wec2.corp.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60'
$ou = 'OU=Domain Controllers,DC=corp,DC=example,DC=com'
$profiles = 'medium', 'compliance', 'tls-check'
$forwarding = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'

function Assert-Same {
    param([string]$What, $Got, $Want)
    if ("$Got" -ne "$Want") { throw "$What`: got '$Got', wanted '$Want'" }
    "$What`: $Got"
}

function Get-Text {
    # What a run throws, or nothing.
    param([scriptblock]$Run)
    try { & $Run | Out-Null } catch { return "$_" }
}

Assert-Same 'Preview' @(& $script -SubscriptionManager $one -SkipPreflight -Profiles $profiles -WhatIf).Count 0
Assert-Same 'GPOs after the preview' @(Get-GPO -All | Where-Object { $_.DisplayName -like 'HyperI *' }).Count 0
$made = & $script -SubscriptionManager $one -SkipPreflight -Profiles $profiles
Assert-Same 'First run' $made.Action 'Created Created Created'
$again = & $script -SubscriptionManager $one -SkipPreflight -Profiles $profiles
Assert-Same 'Second run' $again.Action 'Unchanged Unchanged Unchanged'
Assert-Same 'Same GPOs' $again.Id $made.Id

$changed = & $script -SubscriptionManager $two, $one -SkipPreflight -Profiles $profiles -SecurityLogSizeMB 300
Assert-Same 'Another collector, not linked' $changed.Action 'Unchanged Updated Unchanged'
$back = & $script -SubscriptionManager $one -SkipPreflight -Profiles $profiles
Assert-Same 'Back to one' $back.Action 'Unchanged Updated Unchanged'
$less = & $script -SubscriptionManager $one -SkipPreflight -Profiles medium, tls-check
Assert-Same 'Without compliance' $less.Action 'Updated Unchanged Unchanged'
$more = & $script -SubscriptionManager $one -SkipPreflight -Profiles $profiles
Assert-Same 'With it again' $more.Action 'Updated Unchanged Unchanged'
$values = @(Get-GPRegistryValue -Guid $made[1].Id -Key $forwarding)
Assert-Same 'Collectors left' $values.Count 1

foreach ($gpo in $made) { New-GPLink -Guid $gpo.Id -Target $ou | Out-Null }
$linked = & $script -SubscriptionManager $one -SkipPreflight -Profiles $profiles
Assert-Same 'Linked and the same' $linked.Action 'Unchanged Unchanged Unchanged'
$said = Get-Text { & $script -SubscriptionManager $two -SkipPreflight -Profiles $profiles }
if ($said -notlike "*'HyperI WEF client' holds other settings and is linked to $ou*") { throw "Linked and another collector: $said" }
'Linked and another collector: stopped'
$forced = & $script -SubscriptionManager $one -SkipPreflight -Profiles $profiles -SecurityLogSizeMB 300 -ScriptBlocks true -CommandLines true -PowerShellLogSizeMB 96 -UpdateLinked
Assert-Same 'With -UpdateLinked' $forced.Action 'Unchanged Updated Unchanged'

& gpupdate.exe /target:computer /force | Out-Null
$applied = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
Assert-Same 'Collector on the host' $applied.1 $one
$ini = Get-Content -LiteralPath "\\corp.example.com\SYSVOL\corp.example.com\Policies\{$($made[1].Id)}\Machine\Scripts\psscripts.ini"
Assert-Same 'Start-up script' (($ini | Where-Object { $_ -match '\A\d' }) -join ' ') '0CmdLine=Set-HyperiWefHost.ps1 0Parameters=-SecurityLogSizeMB 300 -PowerShellLogSizeMB 96'
# As this host would at its next start.
& (Join-Path $PSScriptRoot 'wef\Set-HyperiWefHost.ps1') -SecurityLogSizeMB 300 -PowerShellLogSizeMB 96 | Out-Null
Assert-Same 'Security log on the host' (Get-WinEvent -ListLog Security).MaximumSizeInBytes (300MB)
Assert-Same 'Script blocks on the host' (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging').EnableScriptBlockLogging 1
Assert-Same 'Command lines on the host' (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit').ProcessCreationIncludeCmdLine_Enabled 1
$added = @(Import-Csv -LiteralPath (Join-Path $PSScriptRoot 'wef\hyperi-windows-audit-policy-compliance.csv'))
$policy = $added + @(Import-Csv -LiteralPath (Join-Path $PSScriptRoot 'wef\hyperi-windows-audit-policy.csv') | Where-Object { $_.'Subcategory GUID' -and $added.'Subcategory GUID' -notcontains $_.'Subcategory GUID' })
$live = @(& auditpol.exe /get /category:* /r | Where-Object { $_ } | ConvertFrom-Csv)
$wrong = @(foreach ($row in $policy) {
        $host1 = $live | Where-Object { $_.'Subcategory GUID' -eq $row.'Subcategory GUID' }
        if ($host1.'Inclusion Setting' -ne $row.'Inclusion Setting') { "$($row.Subcategory): $($host1.'Inclusion Setting') for $($row.'Inclusion Setting')" }
    })
if ($wrong) { throw "Audit policy on the host: $($wrong -join '; ')" }
"Audit policy on the host: $($policy.Count) settings as in the two files"

$said = Get-Text { & $script -Uninstall }
if ($said -notlike "Nothing was deleted:*is linked to $ou*") { throw "Removal while linked: $said" }
'Removal while linked: stopped'
foreach ($gpo in $made) { Remove-GPLink -Guid $gpo.Id -Target $ou | Out-Null }

$root = 'AD:\DC=corp,DC=example,DC=com'
$before = (Get-Acl -Path $root -Audit).GetSecurityDescriptorSddlForm('Audit')
$switches = @{ AuditReplication = $true; AuditDirectoryChanges = $true; WarningAction = 'SilentlyContinue' }
Assert-Same 'Domain switches' (((& $script @switches -DomainControllerReaders).Action | Sort-Object -Unique) -join ' ') 'Updated'
Assert-Same 'Domain switches again' (((& $script @switches -DomainControllerReaders).Action | Sort-Object -Unique) -join ' ') 'Unchanged'
Assert-Same 'Domain switches previewed' (((& $script @switches -DomainControllerReaders -WhatIf).Action | Sort-Object -Unique) -join ' ') 'Unchanged'
Assert-Same 'Taken away' (((& $script @switches -RemoveDomainAudit).Action | Sort-Object -Unique) -join ' ') 'Updated'
if ((Get-Acl -Path $root -Audit).GetSecurityDescriptorSddlForm('Audit') -ne $before) { throw 'The domain root has other audit entries than before' }
'Audit entries on the domain root: as before'

$own = New-GPO -Name 'Site audit policy' -Comment 'Ours'
$said = Get-Text { & $script -SubscriptionManager $one -SkipPreflight -Prefix 'Site' }
if ($said -notlike "*'Site audit policy' wasn't made by this script*") { throw "A site's own GPO: $said" }
"A site's own GPO: left alone"
Remove-GPO -Guid $own.Id

$client = Get-GPO -Name 'HyperI WEF client'
Set-GPRegistryValue -Guid $client.Id -Key 'HKLM\Software\Policies\Example' -ValueName Test -Type DWord -Value 1 | Out-Null
$said = Get-Text { & $script -SubscriptionManager $one -SkipPreflight -SecurityLogSizeMB 300 }
if ($said -notlike "*'HyperI WEF client' wasn't made by this script, or was edited since*") { throw "Edited by hand: $said" }
'Edited by hand: left alone'

Assert-Same 'A policy for hosts to leave with' (& $script -RemoveFromHosts).Action 'Created'
& $script @switches -DomainControllerReaders | Out-Null
$gone = & $script -Uninstall @switches -DomainControllerReaders
Assert-Same 'Removal, the edited one' @($gone | Where-Object { $_.Action -like 'Unchanged. Somebody has edited it since*' }).DisplayName 'HyperI WEF client'
Assert-Same 'Removal' ((($gone | Where-Object { $_.DisplayName -ne 'HyperI WEF client' }).Action | Sort-Object -Unique) -join ' ') 'Deleted Updated'
Remove-GPO -Guid $client.Id
if ((Get-Acl -Path $root -Audit).GetSecurityDescriptorSddlForm('Audit') -ne $before) { throw 'The removal left audit entries on the domain root' }
Assert-Same 'GPOs left' @(Get-GPO -All | Where-Object { $_.DisplayName -like 'HyperI *' }).Count 0
Assert-Same 'Second removal' @(& $script -Uninstall).Count 0
