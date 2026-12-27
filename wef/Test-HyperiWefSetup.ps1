<#
.SYNOPSIS
Check WEF setup before anything changes, or check a host once its GPOs apply.

.DESCRIPTION
-Stage Preflight runs where the GPOs and any Linux collector identity are created: the
modules are present, the domain answers, the subscription manager setting is
well-formed, the collector resolves and listens, its certificate is good for an
HTTPS address, its SPN is free or already the collector account's, and the audit policy file is valid. New-HyperiWefGpo.ps1 and
New-HyperiCollectorIdentity.ps1 run it first unless given -SkipPreflight.

-Stage Host runs on an endpoint after rollout: WinRM is running, NETWORK
SERVICE is in Event Log Readers, both GPOs applied, and the forwarding log
shows the host reached the collector, created each subscription and can read its logs.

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

.PARAMETER CollectorFqdn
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

    [string]$CollectorFqdn,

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

function Get-ServerCertificate {
    # The certificate a server shows, and what this computer makes of it. The callback turns every one down, so nothing is sent.
    param([string]$Name, [int]$Port)
    $seen = @{}
    $client = New-Object Net.Sockets.TcpClient
    $tls = $null
    try {
        if (-not $client.ConnectAsync($Name, $Port).Wait(3000)) { throw 'no answer in 3 seconds' }
        $client.ReceiveTimeout = 5000
        $client.SendTimeout = 5000
        $inspect = [Net.Security.RemoteCertificateValidationCallback] {
            $seen.Certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2($args[1])
            $seen.Errors = $args[3]
            $seen.Chain = @($args[2].ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join ' '
            return $false
        }
        $tls = New-Object Net.Security.SslStream($client.GetStream(), $false, $inspect)
        # TLS 1.2, which every host this repo supports can use, with the revocation check hosts make too.
        $tls.AuthenticateAsClient($Name, (New-Object Security.Cryptography.X509Certificates.X509CertificateCollection), [Security.Authentication.SslProtocols]::Tls12, $true)
    }
    catch { $seen.Problem = $_.Exception.GetBaseException().Message }
    finally {
        if ($tls) { $tls.Dispose() }
        $client.Dispose()
    }
    return $seen
}

function Test-ServerCertificate {
    param([string]$Name, [int]$Port)
    $seen = Get-ServerCertificate -Name $Name -Port $Port
    if (-not $seen.ContainsKey('Certificate')) { return New-Check 'Collector certificate' Fail "$Name showed none on TCP $Port over TLS 1.2: $($seen.Problem)" }
    $certificate = $seen.Certificate
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
    $ecdsa = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($certificate)
    $key = if ($ecdsa) { "ECDSA P-$($ecdsa.KeySize)" } elseif ($rsa) { "RSA $($rsa.KeySize)" } else { $certificate.PublicKey.Oid.Value }
    $days = [int][Math]::Floor(($certificate.NotAfter - (Get-Date)).TotalDays)
    $about = "$($certificate.Subject), $key, $days days left"
    if ($seen.Errors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) { New-Check 'Collector certificate' Fail "$about. It isn't for $Name, so hosts won't send to it." }
    elseif ($days -lt 0) { New-Check 'Collector certificate' Fail "$about. Renew it: hosts won't send to an expired one." }
    elseif ($seen.Errors -ne [Net.Security.SslPolicyErrors]::None) { New-Check 'Collector certificate' Warn "$about. This computer doesn't trust it, and each host must: $($seen.Chain)" }
    elseif ($days -lt 30) { New-Check 'Collector certificate' Warn "$about. Renew it." }
    else { New-Check 'Collector certificate' Pass $about }
}

function Test-Preflight {
    param([string]$SubscriptionManager, [string]$CollectorFqdn, [string]$AccountName)

    $tools = @{
        GroupPolicy     = 'Server: Install-WindowsFeature GPMC. Windows 10 or 11: Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0'
        ActiveDirectory = 'Server: Install-WindowsFeature RSAT-AD-PowerShell. Windows 10 or 11: Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'
    }
    # The collector's identity alone, -CollectorFqdn with no -SubscriptionManager, creates no GPO.
    $gpoNeeded = $SubscriptionManager -or -not $CollectorFqdn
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

    $hub = $CollectorFqdn
    $port = 0
    $services = 'host', 'http'
    if ($SubscriptionManager) {
        $pattern = '^Server=(?<scheme>https?)://(?<host>[^:/,]+):(?<port>\d+)/wsman/SubscriptionManager/WEC(?<rest>(,[A-Za-z]+=[^,]+)*)$'
        $match = [regex]::Match($SubscriptionManager, $pattern)
        if (-not $match.Success) {
            New-Check 'Subscription manager' Fail "Expected Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60"
        }
        elseif ($match.Groups['rest'].Value -match ',IssuerCA=(?![0-9A-Fa-f]{40}(,|$))') {
            New-Check 'Subscription manager' Fail 'IssuerCA is the thumbprint of the CA that issued the hosts'' client certificates, 40 hex digits. Leave it out where hosts sign in with Kerberos.'
        }
        else {
            New-Check 'Subscription manager' Pass $SubscriptionManager
            # With no IssuerCA a host signs in with Kerberos inside HTTPS, and asks for http/ alone.
            if ($match.Groups['scheme'].Value -eq 'https') { $services = @(if ($match.Groups['rest'].Value -notmatch ',IssuerCA=') { 'http' }) }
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
            if (Test-Port -Name $hub -Port $port) {
                New-Check 'Collector port' Pass "$hub accepts TCP $port"
                if ($match.Groups['scheme'].Value -eq 'https') { Test-ServerCertificate -Name $match.Groups['host'].Value -Port $port }
            }
            else { New-Check 'Collector port' Fail "$hub does not accept TCP $port from here. Use -SkipPreflight to stage the GPOs before the collector is up." }
        }
        if ($domain) {
            foreach ($spn in $services | ForEach-Object { "$_/$($hub.ToLowerInvariant())" }) {
                $owner = Get-ADObject -LDAPFilter "(servicePrincipalName=$spn)" -Properties sAMAccountName
                if (-not $owner) { New-Check 'Collector SPN' Warn "$spn is not registered. A Linux collector needs New-HyperiCollectorIdentity.ps1, or Kerberos to it fails." }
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

    $applied = (& gpresult.exe /r /scope computer 2>$null) -join "`n"
    foreach ($name in "$Prefix audit policy", "$Prefix WEF client") {
        if ($applied -match [regex]::Escape($name)) { New-Check "GPO $name" Pass 'Applied' }
        else { New-Check "GPO $name" Fail 'Not applied. Check it is linked to this host''s OU, then run gpupdate /force.' }
    }

    $latest = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Forwarding/Operational'; Id = 100, 101, 102, 104, 105 } -MaxEvents 1 -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $latest) { New-Check 'Forwarding' Fail 'No forwarding events. The WEF client GPO has not reached the host.' }
    elseif ($latest.Id -eq 105) { New-Check 'Forwarding' Fail $latest.Message }
    else { New-Check 'Forwarding' Pass "Event $($latest.Id) at $($latest.TimeCreated)" }

    # Newest first, so the first of each subscription is how it stands.
    $made = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Forwarding/Operational'; Id = 100, 101, 102 } -MaxEvents 100 -ErrorAction SilentlyContinue)
    $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
    foreach ($group in ($made | Group-Object { $_.Properties[0].Value })) {
        $newest = $group.Group[0]
        switch ($newest.Id) {
            100 { New-Check "Subscription $($group.Name)" Pass "Created at $($newest.TimeCreated)" }
            101 { New-Check "Subscription $($group.Name)" Warn "At least one of its logs can't be read. The Security log can't be until a restart after the WEF client GPO applied, and this host last restarted at $boot. A log it doesn't have, such as Sysmon's, is normal." }
            102 { New-Check "Subscription $($group.Name)" Warn "Not created, usually because this host has none of its logs. It tries again by itself. $($newest.Message)" }
        }
    }
}

# Runs on each collector, here or over WinRM, so it builds its own result objects.
$testCollector = {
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
}

switch ($Stage) {
    'Preflight' { Test-Preflight -SubscriptionManager $SubscriptionManager -CollectorFqdn $CollectorFqdn -AccountName $AccountName }
    'Host' { Test-Endpoint -Prefix $Prefix }
    'Collector' {
        if (-not $ComputerName) { & $testCollector }
        foreach ($target in $ComputerName) {
            try { Invoke-Command -ComputerName $target -ScriptBlock $testCollector | Select-Object Server, Check, Result, Detail }
            catch { [pscustomobject]@{ Server = $target; Check = 'Connect'; Result = 'Fail'; Detail = $_.Exception.Message } }
        }
    }
}
