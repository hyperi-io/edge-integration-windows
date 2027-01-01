<#
.SYNOPSIS
Take Sync-HyperiWefGroup.ps1 through its whole life on a throwaway domain controller.
#>
#Requires -Version 5.1
[CmdletBinding()]
param()

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$script = Join-Path $PSScriptRoot 'wef\Sync-HyperiWefGroup.ps1'
$group = 'CORP\HyperI web'

function Assert-Same {
    param([string]$What, $Got, $Want)
    if ("$Got" -ne "$Want") { throw "$What`: got '$Got', wanted '$Want'" }
    "$What`: $Got"
}

function Get-Row {
    # Each row's computer and action, in order.
    param([object[]]$Rows)
    ($Rows | ForEach-Object { "$($_.Computer)=$($_.Action)" } | Sort-Object) -join ' '
}

function Get-Inside {
    # Who is in the group, as the directory has it.
    (Get-ADGroupMember -Identity 'HyperI web' | ForEach-Object { $_.Name } | Sort-Object) -join ' '
}

function Get-Text {
    # What a run throws, or nothing.
    param([scriptblock]$Run)
    try { & $Run | Out-Null } catch { return "$_" }
}

New-ADComputer -Name web01 -DNSHostName web01.corp.example.com
foreach ($name in 'web02', 'web-with-a-long') { New-ADComputer -Name $name }

Assert-Same 'No group' (Get-Text { & $script -Group $group -Computer web01 }) 'CORP has no group HyperI web.'
Assert-Same 'Preview' @(& $script -Group $group -Computer web01 -Fill -WhatIf).Count 0
Assert-Same 'Another domain' (Get-Text { & $script -Group 'OTHER\Web' -Computer web01 }) 'OTHER\Web is in another domain than CORP, so run this there.'

$long = 'web-with-a-long-name.corp.example.com'
Assert-Same 'Filled' (Get-Row (& $script -Group $group -Computer 'web01,web02.corp.example.com', $long -Fill)) '=Created web01=Added web02=Added web-with-a-long=Added'
Assert-Same 'Who is in' (Get-Inside) 'web01 web02 web-with-a-long'
Assert-Same 'Filled again' (Get-Row (& $script -Group $group -Computer web01, web02, $long -Fill)) '=Unchanged'
Assert-Same 'Compared' (Get-Row (& $script -Group $group -Computer web01, dc1)) '=Unchanged dc1=Unchanged web02=Unchanged web-with-a-long=Unchanged'
Assert-Same 'A name with no account' (Get-Row (& $script -Group $group -Computer web01, gone -Fill)) '=Unchanged gone=Unchanged web02=Unchanged web-with-a-long=Unchanged'
Assert-Same 'A namesake in another domain' (Get-Row (& $script -Group $group -Computer web01.other.example.com, web02, $long -Fill)) '=Unchanged web01.other.example.com=Unchanged web01=Unchanged'
Assert-Same 'Preview of a removal' (Get-Row (& $script -Group $group -Computer web01 -Fill -WhatIf)) '=Unchanged'
Assert-Same 'Two taken out' (Get-Row (& $script -Group $group -Computer web01 -Fill)) '=Unchanged web02=Removed web-with-a-long=Removed'
Assert-Same 'Who is left' (Get-Inside) 'web01'

New-ADGroup -Name 'Web hosts' -SamAccountName 'Web hosts' -GroupScope Global
Add-ADGroupMember -Identity 'Web hosts' -Members 'web02$'
Add-ADGroupMember -Identity 'HyperI web' -Members 'Web hosts', 'web02$'
Assert-Same 'Taken out, and still in through another' (Get-Row (& $script -Group $group -Computer web01 -Fill)) '=Unchanged web02=Removed web02=Unchanged'
Remove-ADGroup -Identity 'Web hosts' -Confirm:$false

New-ADGroup -Name 'Site (web)' -SamAccountName 'Site (web)' -GroupScope Global
$own = Get-ADGroup -Identity 'Site (web)'
Add-ADGroupMember -Identity $own -Members 'HyperI web'
Assert-Same "The site's own group, with one in it through another" (Get-Row (& $script -Group 'Site (web)' -Computer web01, web02 -Fill -WarningAction SilentlyContinue)) '=Unchanged web02=Unchanged'
Assert-Same 'By its SID' (Get-Row (& $script -Group "$($own.SID)" -Computer web01)) '=Unchanged'
Assert-Same 'Its members' @(Get-ADGroupMember -Identity $own).Count 1
Assert-Same "Windows' own group" (Get-Row (& $script -Group 'CORP\Domain Controllers' -Computer dc1)) '=Unchanged'

Remove-ADGroup -Identity $own -Confirm:$false
Remove-ADGroup -Identity 'HyperI web' -Confirm:$false
foreach ($name in 'web01', 'web02', 'web-with-a-long') { Remove-ADComputer -Identity $name -Confirm:$false }
