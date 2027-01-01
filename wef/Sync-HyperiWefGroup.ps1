<#
.SYNOPSIS
Compare an AD group with a list of computers, and make and fill it with -Fill.

.DESCRIPTION
Install-HyperiWecServer.ps1 takes a profile's events from the hosts of an AD group. This says which
computers of the list aren't in the group and which others are, and changes nothing.

-Fill makes the group where the domain has none of its name, and puts in and takes out computers
until it matches the list. It changes a group it made and no other, as the site's own groups also
decide who may open what. While a name in the list has no computer account in this domain it takes
none out, because the host may be in the group under another name. A computer that is in through
another group is named and stays.

A host sees a change after a restart. Run it on a host with the ActiveDirectory module, with -Fill
as a user who can create groups.

.PARAMETER Group
The AD group's name or SID, such as 'CORP\HyperI web'. It is in this computer's domain.

.PARAMETER Computer
The hosts that belong in it, by computer name or full name.

.PARAMETER Fill
Make the group and match its members to -Computer.

.EXAMPLE
.\Sync-HyperiWefGroup.ps1 -Group 'CORP\Web servers' -Computer web01, web02.corp.example.com

.EXAMPLE
.\Sync-HyperiWefGroup.ps1 -Group 'CORP\HyperI web' -Computer (Get-Content .\web.txt) -Fill -WhatIf
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Group,

    [Parameter(Mandatory)]
    [string[]]$Computer,

    [switch]$Fill
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$MadeBy = 'From edge-integration-windows.'
$names = @($Computer -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if (-not $names) { throw '-Computer names no host.' }
$domain = Get-ADDomain
# One DC for every read and write, so a member just added is there.
$server = $domain.PDCEmulator

function Format-Filter {
    param([string]$Value)
    [regex]::Replace($Value, '[\\*()\0]', { '\{0:x2}' -f [int][char]$args[0].Value })
}

function Format-Step {
    param([string]$Name, [string]$Detail, [string]$Action = 'Unchanged')
    [pscustomobject]@{ Group = $Group; Computer = $Name; Detail = $Detail; Action = $Action }
}

$scope, $name = if ($Group -match '\\') { $Group -split '\\', 2 } else { $domain.NetBIOSName, $Group }
if ($scope -ne $domain.NetBIOSName) { throw "$Group is in another domain than $($domain.NetBIOSName), so run this there." }
$bySid = $name -match '\AS-1-\d+(-\d+)+\z'
$filter = if ($bySid) { "(objectSid=$name)" } else { "(sAMAccountName=$(Format-Filter $name))" }
$found = Get-ADGroup -Server $server -LDAPFilter $filter -Properties Description

if (-not $found) {
    if ($bySid -or -not $Fill) { throw "$($domain.NetBIOSName) has no group $name." }
    if (-not $PSCmdlet.ShouldProcess($Group, 'Create AD group')) { return }
    $found = New-ADGroup -Server $server -Name $name -SamAccountName $name -GroupScope Global -GroupCategory Security -Description "$MadeBy Its members are the hosts of one of the inventory's groups." -PassThru
    Format-Step '' 'The domain had none of that name' 'Created'
}
elseif ($Fill -and "$($found.Description)" -notlike "$MadeBy*") {
    Write-Warning "$Group wasn't made by this script, so it is compared and left alone."
    $Fill = $false
}

$listed = @{}
$unknown = $false
foreach ($one in $names) {
    # An account's name is the first 15 characters of the host's.
    $short = ($one -split '\.')[0]
    $short = $short.Substring(0, [Math]::Min(15, $short.Length))
    $account = Get-ADComputer -Server $server -LDAPFilter "(sAMAccountName=$(Format-Filter $short)`$)"
    # Another host can have the same first name in another domain, or the same first 15 characters.
    $full = if ($account) { "$($account.DNSHostName)" }
    if ($full -and $full -ne $one -and ($one.Contains('.') -or $full.Split('.')[0] -ne $one)) { $unknown = $true; Format-Step $one "The account of that name is $full"; continue }
    if ($account) { $listed[$account.DistinguishedName] = $account }
    else { $unknown = $true; Format-Step $one 'It has no computer account in this domain' }
}

$same = 0
foreach ($account in $listed.Values) {
    # The account's own token, which also has the groups it is in through another group.
    $token = Get-ADObject -Server $server -SearchBase $account.DistinguishedName -SearchScope Base -LDAPFilter '(objectClass=*)' -Properties tokenGroups
    if (@($token.tokenGroups | ForEach-Object { "$_" }) -contains "$($found.SID)") { $same++; continue }
    if (-not $Fill) { Format-Step $account.Name "It is in the list and isn't in the group"; continue }
    if ($PSCmdlet.ShouldProcess($account.Name, "Add to $Group")) {
        Add-ADGroupMember -Server $server -Identity $found.SID -Members $account
        Format-Step $account.Name 'It is in the list' 'Added'
    }
}

# By the matching rule that follows a group in a group.
$inside = "(memberOf:1.2.840.113556.1.4.1941:=$(Format-Filter $found.DistinguishedName))"
$direct = @(Get-ADComputer -Server $server -LDAPFilter "(memberOf=$(Format-Filter $found.DistinguishedName))" | ForEach-Object { $_.DistinguishedName })
$removed = @()
$others = @(Get-ADComputer -Server $server -LDAPFilter $inside | Where-Object { -not $listed.ContainsKey($_.DistinguishedName) })
foreach ($account in $others) {
    if ($direct -notcontains $account.DistinguishedName) { Format-Step $account.Name "It is in through another group and isn't in the list"; continue }
    if (-not $Fill -or $unknown) { Format-Step $account.Name "It is in the group and isn't in the list"; continue }
    if ($PSCmdlet.ShouldProcess($account.Name, "Take out of $Group")) {
        Remove-ADGroupMember -Server $server -Identity $found.SID -Members $account -Confirm:$false
        $removed += $account.DistinguishedName
        Format-Step $account.Name "It isn't in the list" 'Removed'
    }
}
if ($removed) { Get-ADComputer -Server $server -LDAPFilter $inside | Where-Object { $removed -contains $_.DistinguishedName } | ForEach-Object { Format-Step $_.Name "It is still in through another group and isn't in the list" } }
if ($same) { Format-Step '' "$same of the list's computers are in the group" }
