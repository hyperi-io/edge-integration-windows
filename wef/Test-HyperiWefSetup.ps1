<#
.SYNOPSIS
Check WEF setup before anything changes, or check a host once its GPOs apply.

.DESCRIPTION
-Stage Preflight runs where the GPOs and the hub identity are created: the
modules are present, the domain answers, the subscription manager setting is
well-formed, the hub resolves and listens, its SPN is free or already the hub
account's, and the audit policy file is valid. New-HyperiWefGpo.ps1 and
New-HyperiHubIdentity.ps1 run it first unless given -SkipPreflight.

-Stage Host runs on an endpoint after rollout: WinRM is running, NETWORK
SERVICE is in Event Log Readers, both GPOs applied, and the forwarding log
shows the host reached the hub and created its subscription.

Each check returns Check, Result (Pass, Warn or Fail) and Detail.

.PARAMETER Stage
Preflight or Host.

.PARAMETER SubscriptionManager
The value the WEF client GPO will set. Checked when given.

.PARAMETER HubFqdn
The hub's name. Checked when given.

.PARAMETER AccountName
The hub's service account, which may already hold the hub SPN.

.PARAMETER Prefix
The GPO name prefix, for the host check.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Host')]
    [string]$Stage,

    [string]$SubscriptionManager,

    [string]$HubFqdn,

    [string]$AccountName = 'hyperi-wec',

    [string]$Prefix = 'HyperI'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function New-Check {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds a result object.')]
    param([string]$Check, [ValidateSet('Pass', 'Warn', 'Fail')][string]$Result, [string]$Detail)
    [pscustomobject]@{ Check = $Check; Result = $Result; Detail = $Detail }
}

function Test-Port {
    # A TCP connect with a 3 second limit, because Test-NetConnection waits far longer on a dropped port.
    param([string]$Name, [int]$Port)
    $client = New-Object Net.Sockets.TcpClient
    try { return $client.ConnectAsync($Name, $Port).Wait(3000) -and $client.Connected }
    catch { return $false }
    finally { $client.Dispose() }
}

function Test-Preflight {
    param([string]$SubscriptionManager, [string]$HubFqdn, [string]$AccountName)

    $tools = @{
        GroupPolicy     = 'Server: Install-WindowsFeature GPMC. Windows 10 or 11: Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0'
        ActiveDirectory = 'Server: Install-WindowsFeature RSAT-AD-PowerShell. Windows 10 or 11: Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'
    }
    foreach ($module in $tools.Keys) {
        if (Get-Module -ListAvailable -Name $module) { New-Check "$module module" Pass 'Installed' }
        else { New-Check "$module module" Fail "Not installed. $($tools[$module])" }
    }

    $domain = $null
    if (Get-Module -ListAvailable -Name ActiveDirectory) {
        try { $domain = Get-ADDomain; New-Check 'Domain' Pass "$($domain.DNSRoot), PDC $($domain.PDCEmulator)" }
        catch { New-Check 'Domain' Fail "No domain controller answered: $($_.Exception.Message)" }
    }

    $hub = $HubFqdn
    $port = 0
    if ($SubscriptionManager) {
        $pattern = '^Server=(?<scheme>https?)://(?<host>[^:/,]+):(?<port>\d+)/wsman/SubscriptionManager/WEC(?<rest>(,[A-Za-z]+=[^,]+)*)$'
        $match = [regex]::Match($SubscriptionManager, $pattern)
        if (-not $match.Success) {
            New-Check 'Subscription manager' Fail "Expected Server=http://<hub FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60"
        }
        elseif ($match.Groups['scheme'].Value -eq 'https' -and $match.Groups['rest'].Value -notmatch ',IssuerCA=[0-9A-Fa-f]{40}') {
            New-Check 'Subscription manager' Fail 'HTTPS needs IssuerCA=<thumbprint of the CA that issued the hosts'' client certificates>'
        }
        else {
            New-Check 'Subscription manager' Pass $SubscriptionManager
            if (-not $hub) { $hub = $match.Groups['host'].Value }
            $port = [int]$match.Groups['port'].Value
        }
    }

    if ($hub) {
        try {
            $addresses = @(Resolve-DnsName -Name $hub -Type A -ErrorAction Stop | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress })
            New-Check 'Hub name' Pass "$hub resolves to $($addresses -join ', ')"
        }
        catch { New-Check 'Hub name' Fail "$hub does not resolve. Hosts find the hub by this name, and Kerberos needs it." }
        if ($port) {
            if (Test-Port -Name $hub -Port $port) { New-Check 'Hub port' Pass "$hub accepts TCP $port" }
            else { New-Check 'Hub port' Fail "$hub does not accept TCP $port from here. Use -SkipPreflight to stage the GPOs before the hub is up." }
        }
        if ($domain) {
            foreach ($spn in "host/$($hub.ToLowerInvariant())", "http/$($hub.ToLowerInvariant())") {
                $owner = Get-ADObject -LDAPFilter "(servicePrincipalName=$spn)" -Properties sAMAccountName
                if (-not $owner) { New-Check 'Hub SPN' Warn "$spn is not registered. Run New-HyperiHubIdentity.ps1, or Kerberos to the hub fails." }
                elseif ($owner.sAMAccountName -eq $AccountName) { New-Check 'Hub SPN' Pass "$spn belongs to $AccountName" }
                else { New-Check 'Hub SPN' Fail "$spn belongs to $($owner.sAMAccountName), not $AccountName" }
            }
        }
    }

    $csv = Join-Path $PSScriptRoot 'hyperi-windows-audit-policy.csv'
    $rows = @(Import-Csv -LiteralPath $csv)
    $bad = @($rows | Where-Object { $_.'Subcategory GUID' -notmatch '^\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$' -or $_.'Setting Value' -notin '0', '1', '2', '3' })
    if ($rows.Count -and -not $bad.Count) { New-Check 'Audit policy file' Pass "$($rows.Count) subcategories" }
    else { New-Check 'Audit policy file' Fail "$($bad.Count) malformed rows in $csv" }
}

function Test-Endpoint {
    param([string]$Prefix)

    $winrm = Get-Service -Name WinRM
    if ($winrm.Status -eq 'Running' -and $winrm.StartType -eq 'Automatic') { New-Check 'WinRM' Pass 'Running, automatic' }
    else { New-Check 'WinRM' Fail "$($winrm.Status), $($winrm.StartType). The WEF client GPO sets it to start automatically." }

    # By SID: Event Log Readers is S-1-5-32-573 and NETWORK SERVICE S-1-5-20 in every language.
    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-573' -ErrorAction SilentlyContinue | ForEach-Object { $_.SID.Value })
    if ($members -contains 'S-1-5-20') { New-Check 'Event Log Readers' Pass 'NETWORK SERVICE is a member' }
    else { New-Check 'Event Log Readers' Fail 'NETWORK SERVICE is not a member, so the Security and Sysmon logs cannot be forwarded. Restart after the GPO applies.' }

    $applied = (& gpresult.exe /r /scope computer 2>$null) -join "`n"
    foreach ($name in "$Prefix audit policy", "$Prefix WEF client") {
        if ($applied -match [regex]::Escape($name)) { New-Check "GPO $name" Pass 'Applied' }
        else { New-Check "GPO $name" Fail 'Not applied. Check it is linked to this host''s OU, then run gpupdate /force.' }
    }

    $events = @(Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 50 -ErrorAction SilentlyContinue)
    $latest = $events | Where-Object { $_.Id -in 100, 104, 105 } | Select-Object -First 1
    if (-not $latest) { New-Check 'Forwarding' Fail 'No forwarding events. The WEF client GPO has not reached the host.' }
    elseif ($latest.Id -eq 105) { New-Check 'Forwarding' Fail $latest.Message }
    else { New-Check 'Forwarding' Pass "Event $($latest.Id) at $($latest.TimeCreated)" }
}

if ($Stage -eq 'Preflight') { Test-Preflight -SubscriptionManager $SubscriptionManager -HubFqdn $HubFqdn -AccountName $AccountName }
else { Test-Endpoint -Prefix $Prefix }
