<#
.SYNOPSIS
Check WEF setup before anything changes, or check a host once its GPOs apply.

.DESCRIPTION
-Stage Preflight runs where the GPOs and any Linux collector identity are created: the
modules are present, the domain answers, the subscription manager setting is
well-formed, the collector resolves and listens, its SPN is free or already the collector
account's, and the audit policy file is valid. New-HyperiWefGpo.ps1 and
New-HyperiHubIdentity.ps1 run it first unless given -SkipPreflight.

-Stage Host runs on an endpoint after rollout: WinRM is running, NETWORK
SERVICE is in Event Log Readers, both GPOs applied, and the forwarding log
shows the host reached the collector and created its subscription.

-Stage Collector runs on a Windows collector: the collector service runs, WinRM
listens on HTTP, both WinRM URL ACLs grant the collector service (needed once
the two services run in separate processes, the default on Windows Server 2019
and later with over 3.5 GB of memory), and the HyperI subscription exists with
the hosts that have connected.

Each check returns Check, Result (Pass, Warn or Fail) and Detail. -Stage Collector adds Server.

.PARAMETER Stage
Preflight, Host or Collector.

.PARAMETER SubscriptionManager
The value the WEF client GPO will set. Checked when given.

.PARAMETER HubFqdn
A Linux collector's FQDN, for the name, port and SPN checks. Checked when given.

.PARAMETER AccountName
A Linux collector's service account, which may already hold its SPNs.

.PARAMETER Prefix
The GPO name prefix, for the host check.

.PARAMETER ComputerName
For -Stage Collector: collectors to check over WinRM. Empty means this server.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Host', 'Collector')]
    [string]$Stage,

    [string]$SubscriptionManager,

    [string]$HubFqdn,

    [string]$AccountName = 'hyperi-wec',

    [string]$Prefix = 'HyperI',

    [string[]]$ComputerName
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
    # The hub identity alone, -HubFqdn with no -SubscriptionManager, creates no GPO.
    $gpoNeeded = $SubscriptionManager -or -not $HubFqdn
    foreach ($module in $tools.Keys) {
        if (Get-Module -ListAvailable -Name $module) { New-Check "$module module" Pass 'Installed' }
        elseif ($module -eq 'GroupPolicy' -and -not $gpoNeeded) { New-Check "$module module" Warn "Not installed, and New-HyperiWefGpo.ps1 needs it. $($tools[$module])" }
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
            New-Check 'Collector name' Pass "$hub resolves to $($addresses -join ', ')"
        }
        catch { New-Check 'Collector name' Fail "$hub does not resolve. Hosts find the collector by this name, and Kerberos needs it." }
        if ($port) {
            if (Test-Port -Name $hub -Port $port) { New-Check 'Collector port' Pass "$hub accepts TCP $port" }
            else { New-Check 'Collector port' Fail "$hub does not accept TCP $port from here. Use -SkipPreflight to stage the GPOs before the collector is up." }
        }
        if ($domain) {
            foreach ($spn in "host/$($hub.ToLowerInvariant())", "http/$($hub.ToLowerInvariant())") {
                $owner = Get-ADObject -LDAPFilter "(servicePrincipalName=$spn)" -Properties sAMAccountName
                if (-not $owner) { New-Check 'Collector SPN' Warn "$spn is not registered. A Linux collector needs New-HyperiHubIdentity.ps1, or Kerberos to it fails." }
                elseif ($owner.sAMAccountName -eq $AccountName) { New-Check 'Collector SPN' Pass "$spn belongs to $AccountName" }
                # A Windows collector accepts Kerberos as its own computer account.
                elseif ($owner.sAMAccountName -like '*$') { New-Check 'Collector SPN' Pass "$spn belongs to the computer account $($owner.sAMAccountName): a Windows collector" }
                else { New-Check 'Collector SPN' Fail "$spn belongs to $($owner.sAMAccountName), not $AccountName" }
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
    if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4) {
        # A DC has no local groups: it uses the domain's built-in group, where NETWORK SERVICE is a foreign security principal.
        $isMember = @(([ADSI]'LDAP://<SID=S-1-5-32-573>').Properties['member'] | Where-Object { $_ -like 'CN=S-1-5-20,*' }).Count -gt 0
        $missing = 'NETWORK SERVICE is not in the domain''s built-in Event Log Readers group, which domain controllers use, so their Security and Sysmon logs cannot be forwarded. New-HyperiWefGpo.ps1 -DomainControllerReaders adds it.'
    }
    else {
        # ADSI, because Get-LocalGroupMember throws in 5.1 when the group holds a deleted account.
        $groupName = ([Security.Principal.SecurityIdentifier]'S-1-5-32-573').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        $members = @(([ADSI]"WinNT://./$groupName,group").psbase.Invoke('Members') | ForEach-Object {
                $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
                (New-Object Security.Principal.SecurityIdentifier($bytes, 0)).Value
            })
        $isMember = $members -contains 'S-1-5-20'
        $missing = 'NETWORK SERVICE is not a member, so the Security and Sysmon logs cannot be forwarded. Restart after the GPO applies.'
    }
    if ($isMember) { New-Check 'Event Log Readers' Pass 'NETWORK SERVICE is a member' }
    else { New-Check 'Event Log Readers' Fail $missing }

    # Under Stop, Windows PowerShell 5.1 ends the script on a line a program writes to stderr.
    $ErrorActionPreference = 'Continue'
    $applied = (& gpresult.exe /r /scope computer 2>$null) -join "`n"
    $ErrorActionPreference = 'Stop'
    foreach ($name in "$Prefix audit policy", "$Prefix WEF client") {
        if ($applied -match [regex]::Escape($name)) { New-Check "GPO $name" Pass 'Applied' }
        else { New-Check "GPO $name" Fail 'Not applied. Check it is linked to this host''s OU, then run gpupdate /force.' }
    }

    $events = @(Get-WinEvent -LogName Microsoft-Windows-Forwarding/Operational -MaxEvents 50 -ErrorAction SilentlyContinue)
    $latest = $events | Where-Object { $_.Id -in 100, 104, 105 } | Select-Object -First 1
    if (-not $latest) { New-Check 'Forwarding' Fail 'No forwarding events. The WEF client GPO has not reached the host.' }
    elseif ($latest.Id -eq 105) { New-Check 'Forwarding' Fail $latest.Message }
    else { New-Check 'Forwarding' Pass "Event $($latest.Id) at $($latest.TimeCreated)" }
    # 15001 is a query Windows can't read. A host with none of a subscription's logs has a 102 with another code.
    foreach ($group in ($events | Where-Object { $_.Id -in 100, 101, 102 } | Group-Object { $_.Properties[0].Value })) {
        $newest = $group.Group[0]
        if ($newest.Id -eq 102 -and $newest.Message -match '\b15001\b') { New-Check "Subscription $($group.Name)" Fail "Event 102 at $($newest.TimeCreated): Windows can't read its query, so this host sends none of its events. Run Install-HyperiWecServer.ps1 again. $($newest.Message)" }
    }
}

# Runs on each collector, here or over WinRM, so it builds its own result objects.
$testCollector = {
    $ErrorActionPreference = 'Continue'
    function New-Check {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds a result object.')]
        param([string]$Check, [string]$Result, [string]$Detail)
        [pscustomobject]@{ Server = $env:COMPUTERNAME; Check = $Check; Result = $Result; Detail = $Detail }
    }
    $wecsvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Wecsvc'"
    $winrm = Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'"
    if ($wecsvc.State -eq 'Running') { New-Check 'Collector service' Pass "Running, $($wecsvc.StartMode)" }
    else { New-Check 'Collector service' Fail "$($wecsvc.State). Run Install-HyperiWecServer.ps1." }
    $split = $wecsvc.State -eq 'Running' -and $winrm.State -eq 'Running' -and $wecsvc.ProcessId -ne $winrm.ProcessId
    New-Check 'Service processes' Pass $(if ($split) { "Separate (WinRM $($winrm.ProcessId), Wecsvc $($wecsvc.ProcessId)), so the URL ACLs must grant Wecsvc" } else { 'Shared or stopped' })

    if (@(Get-NetFirewallRule -Group '@FirewallAPI.dll,-30267' -ErrorAction SilentlyContinue).Count) { New-Check 'WinRM firewall group' Pass 'Windows Remote Management rules present' }
    else { New-Check 'WinRM firewall group' Fail 'Missing, so subscriptions fail to activate with "Unable to check the status of the firewall". Install-HyperiWecServer.ps1 restores them.' }

    foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
        $shown = (& netsh.exe http show urlacl "url=$url" 2>$null) -join "`n"
        if ($shown -match 'Wecsvc' -or $shown -match 'S-1-5-80-4059739203') { New-Check "URL ACL $url" Pass 'Grants WinRM and Wecsvc' }
        elseif ($split) { New-Check "URL ACL $url" Fail 'Does not grant Wecsvc, so the collector receives nothing. Run Install-HyperiWecServer.ps1.' }
        else { New-Check "URL ACL $url" Warn 'Does not grant Wecsvc. Needed if WinRM and Wecsvc ever run in separate processes.' }
    }

    $subscriptions = @(& wecutil.exe es 2>$null | Where-Object { $_ -like 'hyperi-wef*' })
    if (-not $subscriptions) { New-Check 'Subscription' Fail 'No hyperi-wef subscription. Run Install-HyperiWecServer.ps1.' }
    foreach ($name in $subscriptions) {
        $status = "$(@(& wecutil.exe gr $name 2>$null | Where-Object { $_ -match 'RunTimeStatus' } | Select-Object -First 1))".Trim()
        if ($status -match 'RunTimeStatus:\s*Active') { New-Check "Subscription $name" Pass "$status. wecutil gr $name lists the hosts that connected." }
        else { New-Check "Subscription $name" Fail "$status. wecutil gr $name gives the error, and Install-HyperiWecServer.ps1 retries an inactive one." }
    }
    if ($subscriptions) {
        # The drops in the subscriptions themselves, as the setting alone doesn't show what hosts run.
        $unread = @()
        $queries = @(foreach ($name in $subscriptions) {
                & wecutil.exe gs $name /f:xml 2>$null
                if ($LASTEXITCODE) { $unread += $name }
            }) -join "`n"
        $noise = @([regex]::Matches($queries, '<!-- noise ([a-z0-9-]+) -->') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        $state = $hklm.OpenSubKey('SOFTWARE\HyperI\Wec')
        $rules = if ($state) { $state.GetValue('Rules') }
        if ($state) { $state.Dispose() }
        $hklm.Dispose()
        if ($unread) { New-Check 'Event rules' Warn "wecutil can't read $($unread -join ', '), so what hosts leave out isn't known." }
        elseif ($rules) { New-Check 'Event rules' Pass "hyperi-agent $rules. Hosts leave out as noise: $(if ($noise) { $noise -join ', ' } else { 'nothing' })." }
        else { New-Check 'Event rules' Warn 'No version recorded: the last run of Install-HyperiWecServer.ps1 failed, had no shared folder beside wef, or never happened.' }
    }
}

switch ($Stage) {
    'Preflight' { Test-Preflight -SubscriptionManager $SubscriptionManager -HubFqdn $HubFqdn -AccountName $AccountName }
    'Host' { Test-Endpoint -Prefix $Prefix }
    'Collector' {
        if (-not $ComputerName) { & $testCollector }
        foreach ($target in $ComputerName) {
            try { Invoke-Command -ComputerName $target -ScriptBlock $testCollector | Select-Object Server, Check, Result, Detail }
            catch { [pscustomobject]@{ Server = $target; Check = 'Connect'; Result = 'Fail'; Detail = $_.Exception.Message } }
        }
    }
}
