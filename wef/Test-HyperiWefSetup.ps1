<#
.SYNOPSIS
Check WEF setup before anything changes, or check a host once its GPOs apply.

.DESCRIPTION
-Stage Preflight runs where the GPOs are created: the modules are present, the
domain answers, the subscription manager setting is well-formed, the collector
resolves and listens, its certificate is good for an HTTPS address, its SPN is
free or already the collector account's, and the audit policy file is valid.
New-HyperiWefGpo.ps1 runs it first unless given -SkipPreflight.

-Stage Host runs on an endpoint after rollout: WinRM is running, NETWORK
SERVICE is in Event Log Readers, both GPOs applied, the forwarding log shows
the host reached the collector, created each subscription and can read its logs,
and Defender has logged something since its service started.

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
            $seen.Revoked = @($args[2].ChainStatus | Where-Object { $_.Status -band [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::Revoked }).Count -gt 0
            $seen.Chain = @($args[2].ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join ' '
            return $false
        }
        $tls = New-Object Net.Security.SslStream($client.GetStream(), $false, $inspect)
        # TLS 1.2, and 1.3 (12288) where Windows has it, with the revocation check hosts make too.
        $protocols = 3072
        if ([Environment]::OSVersion.Version.Build -ge 20348) { $protocols += 12288 }
        $tls.AuthenticateAsClient($Name, (New-Object Security.Cryptography.X509Certificates.X509CertificateCollection), [Security.Authentication.SslProtocols]$protocols, $true)
    }
    catch { $seen.Problem = $_.Exception.GetBaseException().Message }
    finally {
        if ($tls) { $tls.Dispose() }
        $client.Dispose()
    }
    return $seen
}

function Test-ServerCertificate {
    param([string]$Name, [int]$Port, [bool]$AsksForClient)
    $seen = Get-ServerCertificate -Name $Name -Port $Port
    # Windows offers the TLS version it last used with this name alone, so a collector just moved to TLS 1.3 fails the first try.
    if (-not $seen.ContainsKey('Certificate')) { $seen = Get-ServerCertificate -Name $Name -Port $Port }
    # .NET gives out the server's certificate once the handshake ends, and a server can end the connection before then.
    if (-not $seen.ContainsKey('Certificate') -and $AsksForClient) { return New-Check 'Collector certificate' Warn "Couldn't read it on TCP ${Port}, which is normal where $Name turns away a computer with no client certificate. Check on the collector that it is for $Name and hasn't expired. $($seen.Problem)" }
    if (-not $seen.ContainsKey('Certificate')) { return New-Check 'Collector certificate' Fail "$Name showed this computer none on TCP ${Port}: $($seen.Problem)" }
    $certificate = $seen.Certificate
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
    $ecdsa = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($certificate)
    $key = if ($ecdsa) { "ECDSA P-$($ecdsa.KeySize)" } elseif ($rsa) { "RSA $($rsa.KeySize)" } else { $certificate.PublicKey.Oid.Value }
    $days = [int][Math]::Floor(($certificate.NotAfter - (Get-Date)).TotalDays)
    $about = "$($certificate.Subject), $key, $days days left"
    if ($seen.Errors -band [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) { New-Check 'Collector certificate' Fail "$about. It isn't for $Name, so hosts won't send to it." }
    elseif ($certificate.NotBefore -gt (Get-Date)) { New-Check 'Collector certificate' Fail "$about. It isn't valid until $($certificate.NotBefore), and hosts won't send to it before then." }
    elseif ($days -lt 0) { New-Check 'Collector certificate' Fail "$about. Renew it: hosts won't send to an expired one." }
    elseif ($seen.Revoked) { New-Check 'Collector certificate' Fail "$about. Its CA has revoked it, so hosts won't send to it." }
    elseif ($seen.Errors -ne [Net.Security.SslPolicyErrors]::None) { New-Check 'Collector certificate' Warn "$about. This computer doesn't trust it, and each host must: $($seen.Chain)" }
    elseif ($days -lt 30) { New-Check 'Collector certificate' Warn "$about. Renew it." }
    else { New-Check 'Collector certificate' Pass $about }
}

function Test-Preflight {
    param([string]$SubscriptionManager, [string]$AccountName, [bool]$AccountGiven)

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

    $hub = ''
    $services = 'host', 'http'
    if ($SubscriptionManager) {
        $pattern = '^Server=(?<scheme>https?)://(?<host>[^:/,]+):(?<port>\d+)/wsman/SubscriptionManager/WEC(?<rest>(,(?!Server=)[A-Za-z]+=[^,]+)*)$'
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
            $hub = $match.Groups['host'].Value
            $port = [int]$match.Groups['port'].Value
        }
    }

    if ($hub) {
        try {
            $addresses = @(Resolve-DnsName -Name $hub -Type A -ErrorAction Stop | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress })
            if ($addresses) { New-Check 'Collector name' Pass "$hub resolves to $($addresses -join ', ')" }
            else { New-Check 'Collector name' Fail "$hub has no A record. Hosts find the collector by this name, and Kerberos needs it." }
        }
        catch { New-Check 'Collector name' Fail "$hub does not resolve. Hosts find the collector by this name, and Kerberos needs it." }
        if (Test-Port -Name $hub -Port $port) {
            New-Check 'Collector port' Pass "$hub accepts TCP $port"
            if ($match.Groups['scheme'].Value -eq 'https') { Test-ServerCertificate -Name $hub -Port $port -AsksForClient ($match.Groups['rest'].Value -match ',IssuerCA=') }
        }
        else { New-Check 'Collector port' Fail "$hub does not accept TCP $port from here. Use -SkipPreflight to stage the GPOs before the collector is up." }
        if ($domain -and $services) {
            try {
                # In the whole forest, as Active Directory gives no ticket for a name held twice.
                $catalog = "$((Get-ADDomainController -Discover -Service GlobalCatalog).HostName):3268"
                $ownersOf = {
                    param([string]$Spn)
                    $filter = "(servicePrincipalName=$Spn)"
                    $found = @(Get-ADObject -LDAPFilter $filter -Properties sAMAccountName, operatingSystem) + @(Get-ADObject -Server $catalog -SearchBase '' -LDAPFilter $filter -Properties sAMAccountName, operatingSystem)
                    # Select-Object gives every account each property, set or not.
                    $found | Group-Object -Property DistinguishedName | ForEach-Object { $_.Group[0] } | Select-Object -Property DistinguishedName, sAMAccountName, operatingSystem
                }
                foreach ($spn in $services | ForEach-Object { "$_/$($hub.ToLowerInvariant())" }) {
                    $owner = @(& $ownersOf $spn)
                    # Active Directory takes a computer's host/ name for http/ too.
                    if (-not $owner) { $owner = @(& $ownersOf ($spn -replace '^http/', 'host/') | Where-Object { $_.sAMAccountName -like '*$' }) }
                    $name = if ($owner) { $owner[0].sAMAccountName } else { '' }
                    if ($owner.Count -gt 1) { New-Check 'Collector SPN' Fail "$spn is on $(@($owner | ForEach-Object { $_.DistinguishedName }) -join ' and '), so Active Directory gives no ticket for it. Leave it on one." }
                    elseif (-not $owner) { New-Check 'Collector SPN' Warn "$spn is not registered. A Linux collector needs New-HyperiCollectorIdentity.ps1, or Kerberos to it fails." }
                    elseif ($name -eq $AccountName) { New-Check 'Collector SPN' Pass "$spn belongs to $AccountName" }
                    # Empty for a computer in another domain, as a global catalog doesn't hold it.
                    elseif ($name -like '*$' -and "$($owner[0].operatingSystem)" -notlike 'Windows*') { New-Check 'Collector SPN' Warn "$spn belongs to the computer $name. A Windows collector accepts that. A Linux collector needs that computer's key." }
                    # A Windows collector accepts Kerberos as its own computer account.
                    elseif ($name -like '*$') { New-Check 'Collector SPN' Pass "$spn belongs to the computer account ${name}: a Windows collector" }
                    elseif (-not $AccountGiven) { New-Check 'Collector SPN' Warn "$spn belongs to $name. Check that is the collector's account." }
                    else { New-Check 'Collector SPN' Fail "$spn belongs to $name, not $AccountName" }
                }
            }
            catch { New-Check 'Collector SPN' Warn "Active Directory couldn't be searched for the collector's names: $($_.Exception.Message)" }
        }
    }

    $words = @{ '0' = 'No Auditing'; '1' = 'Success'; '2' = 'Failure'; '3' = 'Success and Failure' }
    foreach ($leaf in 'hyperi-windows-audit-policy.csv', 'hyperi-windows-audit-policy-compliance.csv', 'hyperi-windows-audit-policy-files.csv') {
        $rows = @(Import-Csv -LiteralPath (Join-Path $PSScriptRoot $leaf))
        # Windows applies the number, and people read the words.
        $bad = @($rows | Where-Object { $_.'Subcategory GUID' -notmatch '^\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}$' -or $words["$($_.'Setting Value')"] -ne $_.'Inclusion Setting' })
        if ($rows.Count -and -not $bad.Count) { New-Check 'Audit policy file' Pass "$leaf`: $($rows.Count) subcategories" }
        else { New-Check 'Audit policy file' Fail "$($bad.Count) malformed rows in $leaf" }
    }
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

    # After an update of its own, Defender can run with its log dead until its service starts again.
    $defender = Get-CimInstance -ClassName Win32_Process -Filter "Name='MsMpEng.exe'" | Select-Object -First 1
    if ($defender) {
        $started = $defender.CreationDate
        $unread = $null
        $last = try { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational' } -MaxEvents 1 -ErrorAction Stop }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $unread = $_.Exception.Message } }
        if ($unread) { New-Check 'Defender log' Warn "Can't read it: $unread" }
        elseif ($last -and $last.TimeCreated -ge $started) { New-Check 'Defender log' Pass "Last event at $($last.TimeCreated)" }
        # It logs its daily scan and its updates.
        elseif ($started -gt (Get-Date).AddDays(-1)) { New-Check 'Defender log' Pass "Nothing yet since Defender started at $started, under a day ago" }
        else { New-Check 'Defender log' Warn "Nothing since Defender started at $started. After an update of its own Defender can find malware and log none of it. Restart this host." }
    }

    # Windows lists the policies it filtered out here too.
    $applied = @(Get-CimInstance -Namespace root/rsop/computer -ClassName RSOP_GPO -ErrorAction SilentlyContinue | Where-Object { $_.enabled -and $_.filterAllowed -and -not $_.accessDenied } | ForEach-Object { $_.name })
    foreach ($name in "$Prefix audit policy", "$Prefix WEF client") {
        $another = @($applied | Where-Object { $_ -like '* audit policy' }) -join ', '
        if ($applied -contains $name) { New-Check "GPO $name" Pass 'Applied' }
        elseif ($name -like '* audit policy' -and $another) { New-Check "GPO $name" Warn "Not applied, and $another is. That is right where several collectors share one audit policy." }
        else { New-Check "GPO $name" Fail 'Not applied. Check that it is linked to this host''s OU and that no filter leaves this host out, then run gpupdate /force.' }
    }

    # The whole log, as a collector with a short refresh would push the others' events out of a shorter list. Newest first.
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Forwarding/Operational'; Id = 100, 101, 102, 103, 104, 105, 107 } -ErrorAction SilentlyContinue) | Sort-Object -Property TimeCreated, RecordId -Descending
    $contact = @($events | Where-Object { $_.Id -in 104, 105 })
    $made = @($events | Where-Object { $_.Id -in 100, 101, 102, 103 })
    # A line for each collector the policy names, as the log keeps events of those it no longer does.
    $policy = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction SilentlyContinue
    # Each collector's name, and whether it takes client certificates.
    $collectors = [ordered]@{}
    $values = @{}
    foreach ($value in @(if ($policy) { $policy.GetValueNames() | ForEach-Object { "$($policy.GetValue($_))" } })) {
        $server = [regex]::Match($value, 'Server=https?://(?<host>[^:/,]+)', 'IgnoreCase')
        $name = $server.Groups['host'].Value
        if ($name) {
            $collectors[$name] = $collectors[$name] -or $value -match ',\s*IssuerCA='
            $values[$name] = 1 + $values[$name]
        }
    }
    $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
    # By host name, as the event's address can be that alone.
    $eventsOf = { param([string]$Collector) $contact | Where-Object { $_.Properties[0].Value -match "(?<![\w.-])$([regex]::Escape($Collector))(?!\.?[\w-])" } }
    # Those the host still has, as it leaves its subscriptions (event 103) when the policy names another collector.
    $joined = @($made | Group-Object { $_.Properties[0].Value } | ForEach-Object { $_.Group[0] } | Where-Object { $_.Id -in 100, 101 -and $_.TimeCreated -gt $boot } | Sort-Object -Property TimeCreated -Descending)
    if (-not $collectors.Count) { New-Check 'Forwarding' Fail 'No policy on this host names a collector, so the WEF client GPO has not reached it.' }
    foreach ($collector in $collectors.Keys) {
        $newest = & $eventsOf $collector | Select-Object -First 1
        # Windows doesn't write a 104 for every contact, and a subscription can only be the one collector's.
        $created = if ($collectors.Count -eq 1 -and -not ($newest -and $newest.TimeCreated -gt $boot)) { $joined | Select-Object -First 1 }
        # A contact since the restart is then another collector's, which can have made it.
        if ($created -and @($contact | Where-Object { $_.TimeCreated -gt $boot })) { $created = $null }
        if ($created) { New-Check 'Forwarding' Pass "Created a subscription of $collector at $($created.TimeCreated)" }
        elseif (-not $newest) { New-Check 'Forwarding' $(if (@($made | Where-Object { $_.Id -in 100, 101 })) { 'Warn' } else { 'Fail' }) "The policy names $collector, and the log has no event 104 or 105 for it, so nothing shows this host reached it." }
        else {
            # One value for this collector can work and another fail.
            $differs = if ($values[$collector] -gt 1) { & $eventsOf $collector | Where-Object { $_.Id -ne $newest.Id -and $_.TimeCreated -gt $boot } | Select-Object -First 1 }
            $reached = if ($newest.Id -eq 104) { $newest } else { $differs }
            $failed = if ($newest.Id -eq 104) { $differs } else { $newest }
            if ($differs) { New-Check 'Forwarding' Warn "Reached $collector at $($reached.TimeCreated). The policy names it $($values[$collector]) times and at least one of them may not work: $($failed.Message)" }
            elseif ($reached -and $reached.TimeCreated -lt $boot) { New-Check 'Forwarding' Warn "Last reached $collector at $($reached.TimeCreated). Nothing shows it has since this host restarted at $boot." }
            elseif ($reached) { New-Check 'Forwarding' Pass "Reached $collector at $($reached.TimeCreated)" }
            elseif ($failed.Message -match '\b2150859263\b') {
                $unmade = @($made | Group-Object { $_.Properties[0].Value } | Where-Object { $_.Group[0].Id -eq 102 -and $_.Group[0].TimeCreated -gt $boot })
                # The event doesn't say whose subscription it was.
                $named = if ($unmade.Count -eq 1 -and $collectors.Count -eq 1) { $unmade[0].Name } else { '<subscription>' }
                New-Check 'Forwarding' Fail "$collector takes nothing from this host, because the host couldn't make one of its subscriptions (event 102). On the collector, turn that one off with 'wecutil ss $named /e:false', and the others start again within a few minutes. That stops it for every host, so put it right and turn it on again with /e:true. $($failed.Message)"
            }
            else {
                # A host that starts before anything can sign it in, as a domain controller does, has an error first. Windows can leave out the 104 after it.
                $mine = @(& $eventsOf $collector)
                $elsewhere = @($contact | Where-Object { $_.TimeCreated -gt $boot -and $mine -notcontains $_ })
                $later = $joined | Where-Object { $_.TimeCreated -gt $failed.TimeCreated } | Select-Object -First 1
                if (-not $later) { New-Check 'Forwarding' Fail $failed.Message }
                elseif ($collectors.Count -eq 1 -and $values[$collector] -eq 1 -and -not $elsewhere) { New-Check 'Forwarding' Pass "Created a subscription of $collector at $($later.TimeCreated), after an error at $($failed.TimeCreated)" }
                else { New-Check 'Forwarding' Warn "Couldn't reach $collector at $($failed.TimeCreated). This host created a subscription at $($later.TimeCreated), and the log doesn't say whose. $($failed.Message)" }
            }
        }
    }
    $certificates = @($collectors.Keys | Where-Object { $collectors[$_] })
    $turnedDown = $events | Where-Object { $_.Id -eq 107 } | Select-Object -First 1
    if ($certificates -and $turnedDown) {
        # The event doesn't name the collector, so it is a Fail only where none has been reached since.
        $since = $collectors.Count -eq 1 -and ($joined | Where-Object { $_.TimeCreated -gt $turnedDown.TimeCreated })
        $unreached = @($certificates | Where-Object { -not $since -and -not (& $eventsOf $_ | Where-Object { $_.Id -eq 104 -and $_.TimeCreated -gt $turnedDown.TimeCreated }) })
        $about = if ($certificates.Count -gt 1) { " The event doesn't say which collector it is about$(if ($unreached) { ", and this host hasn't reached $($unreached -join ' or ') since" })." }
        New-Check 'Client certificate' $(if ($unreached.Count -eq $certificates.Count) { 'Fail' } else { 'Warn' }) "Event 107 at $($turnedDown.TimeCreated): $($turnedDown.Message)$about"
    }

    if ($collectors.Count -and -not $made) { New-Check 'Subscription' Warn 'The log has no event 100 to 103, so nothing shows that a collector gave this host a subscription.' }
    elseif ($collectors.Count -and -not @($made | Group-Object { $_.Properties[0].Value } | Where-Object {
                # With several collectors a 102 can be about one, and another's works.
                $_.Group[0].Id -in 100, 101 -or ($_.Group[0].Id -eq 102 -and $collectors.Count -gt 1 -and @($_.Group | Where-Object { $_.Id -in 100, 101 -and $_.TimeCreated -gt $boot }))
            })) { New-Check 'Subscription' Warn 'This host has left every subscription it had (event 103) or could not make it (event 102), so it sends nothing.' }
    $whose = if ($collectors.Count -gt 1) { ' Every collector can have a subscription of this name, and the log does not say which one this was.' } else { '' }
    foreach ($group in ($made | Group-Object { $_.Properties[0].Value })) {
        $newest = $group.Group[0]
        # With several collectors, the newest event can be about one and an earlier one about another.
        $since = @(if ($collectors.Count -gt 1) { $group.Group | Where-Object { $_.TimeCreated -gt $boot } })
        $unread = $since | Where-Object { $_.Id -eq 102 -and $_.Message -match '\b15001\b' } | Select-Object -First 1
        $created = $since | Where-Object { $_.Id -in 100, 101 } | Select-Object -First 1
        if ($unread -and $created -and $newest.Id -ne 103) {
            New-Check "Subscription $($group.Name)" Warn "Created at $($created.TimeCreated), but event 102 at $($unread.TimeCreated) says Windows can't read the query a collector sent. Unless you have fixed that since, run Install-HyperiWecServer.ps1 on each.$whose"
            continue
        }
        $partly = $since | Where-Object { $_.Id -eq 101 } | Select-Object -First 1
        switch ($newest.Id) {
            100 {
                if ($partly) { New-Check "Subscription $($group.Name)" Warn "Created at $($newest.TimeCreated), but event 101 at $($partly.TimeCreated) says at least one of its logs can't be read, unless you have fixed that since.$whose" }
                else { New-Check "Subscription $($group.Name)" Pass "Created at $($newest.TimeCreated).$whose" }
            }
            101 { New-Check "Subscription $($group.Name)" Warn "At least one of its logs can't be read. The Security log can't be until a restart after the WEF client GPO applied, and this host last restarted at $boot. A log it doesn't have, such as Sysmon's, is normal.$whose" }
            102 {
                # 15001 is a query Windows can't read. A host with none of a subscription's logs has a 102 with another code.
                if ($newest.Message -match '\b15001\b') { New-Check "Subscription $($group.Name)" Fail "Event 102 at $($newest.TimeCreated): Windows can't read its query, so this host sends none of its events. Run Install-HyperiWecServer.ps1 again.$whose $($newest.Message)" }
                else { New-Check "Subscription $($group.Name)" Warn "Not created, usually because this host has none of its logs. It tries again by itself.$whose $($newest.Message)" }
            }
            103 {
                # The host has left this one, but a fault before that can be another collector's.
                $fault = @($unread; $partly) | Where-Object { $_ } | Select-Object -First 1
                if ($fault) { New-Check "Subscription $($group.Name)" Warn "This host left one at $($newest.TimeCreated), and event $($fault.Id) at $($fault.TimeCreated) may be about another collector's.$whose $($fault.Message)" }
            }
        }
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
        # Server 2025 also calls one that couldn't start active, with its error on the next line.
        $status = (@(& wecutil.exe gr $name 2>$null | Select-Object -First 4) -match 'RunTimeStatus|LastError: [^0]' | ForEach-Object { $_.Trim() }) -join ', '
        if ($status -match '^RunTimeStatus: Active$') { New-Check "Subscription $name" Pass "$status. wecutil gr $name lists the hosts that connected." }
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
    'Preflight' { Test-Preflight -SubscriptionManager $SubscriptionManager -AccountName $AccountName -AccountGiven $PSBoundParameters.ContainsKey('AccountName') }
    'Host' { Test-Endpoint -Prefix $Prefix }
    'Collector' {
        if (-not $ComputerName) { & $testCollector }
        foreach ($target in $ComputerName) {
            try { Invoke-Command -ComputerName $target -ScriptBlock $testCollector | Select-Object Server, Check, Result, Detail }
            catch { [pscustomobject]@{ Server = $target; Check = 'Connect'; Result = 'Fail'; Detail = $_.Exception.Message } }
        }
    }
}
