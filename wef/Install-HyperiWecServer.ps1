<#
.SYNOPSIS
Set up Windows Event Collector servers for the HyperI WEF subscription.

.DESCRIPTION
Configures this server, or the servers in -ComputerName over WinRM. On each it
starts the Windows Event Collector service, makes sure WinRM listens on HTTP
5985 with its firewall rule on, lets the collector service share WinRM's URLs,
sizes the ForwardedEvents log, and creates source-initiated subscriptions from
a wef/ event selection level for Domain Computers and Domain Controllers. One
more, hyperi-wef-dc, has the dc overlay from Domain Controllers and
-DnsServerGroup alone, as a host with no DNS Server role lacks the DNS server's
logs and would report them unreadable. docs/wef-servers.md lists what it forwards.
-WebServerGroup and -SqlServerGroup add hyperi-wef-webserver and
hyperi-wef-sql, the webserver and sql overlays, for that group's hosts.
-TlsCheck adds hyperi-wef-tls, the TLS check's results. Hosts
authenticate with Kerberos through the collector's computer account, so no
keytab or SPN is needed.

The URL step is Microsoft's fix for Windows Server 2019 and later, where WinRM
and the collector service run in separate processes and the collector receives
nothing (https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/events-not-forwarded-by-windows-server-collector).
Server 2016 and earlier share one process by default, and the step does no harm there.

Point hosts at it with New-HyperiWefGpo.ps1 -SubscriptionManager
'Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60'.
A second run changes only what differs. Each result names the server it ran on.

.PARAMETER ComputerName
Collector servers to configure over WinRM. Empty means this server.

.PARAMETER Level
low, medium or high: wef/hyperi-wef-<level>.xml. Each level holds the one below.

.PARAMETER LogSizeGB
The ForwardedEvents log's maximum size.

.PARAMETER ReadExistingEvents
Have each host send the matching events it already holds, not only new ones.
Leave it off for a large rollout: every host sends its whole backlog at once.

.PARAMETER DeliveryMode
Split, the default, follows Microsoft's advice for large estates: queries marked
urgent in the selection go in a subscription delivered every 5 minutes, the rest
in one delivered every 2 hours. MinLatency delivers everything within 30 seconds,
as HyperCollector 2.x did. Normal batches for 15 minutes.

.PARAMETER ContentFormat
RenderedText sends each event's message text. Events sends the binary form,
about 60% of the size, with no message text.

.PARAMETER DnsServerGroup
An AD group, by name or SID, of DNS servers that are not domain controllers, to
join hyperi-wef-dc beside the domain controllers.

.PARAMETER WebServerGroup
An AD group, by name or SID, of IIS servers, sent the webserver overlay in
hyperi-wef-webserver. Each needs its IIS-Configuration Operational log on and
readable by Event Log Readers: docs/wef-servers.md, Web and SQL servers.

.PARAMETER SqlServerGroup
An AD group, by name or SID, of SQL Server hosts, sent the sql overlay in
hyperi-wef-sql.

.PARAMETER TlsCheck
Take the TLS check's results from every domain host, in hyperi-wef-tls. A host
that joins sends what that log already holds. One without the check can't join:
docs/tls.md.

.PARAMETER NoiseFilter
On or Off: whether hosts leave out the events hyperi-agent's shared rules call
noise. On from the first run. Without it each collector keeps its last choice.

.PARAMETER NoiseFilterExcept
Ids of noise rules to leave out of the filter, so hosts send those events. Each
id is in a comment beside its rule in wef/. Without it each collector keeps its
last list, and an empty list clears it.

.PARAMETER SubscriptionPath
Write the subscription XML files into this folder and change nothing else.

.PARAMETER Uninstall
Remove the HyperI subscriptions and this script's saved settings, and its firewall rule once no
subscription is left. Everything else stays, as other subscriptions use it: the collector service,
WinRM and its listener, the URL grants, and the ForwardedEvents log with its size and events.

.EXAMPLE
.\Install-HyperiWecServer.ps1 -ComputerName wec1.example.com, wec2.example.com -LogSizeGB 8

.NOTES
A PowerShell port of the WEC server screen of the C# WEF wizard in DFE/XDR 2.1
(https://github.com/hyperi-io/edge-wef-wizard). It runs in Windows PowerShell 5.1 with nothing to
build or install. Why: docs/architecture.md.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$ComputerName,

    [ValidateSet('low', 'medium', 'high')]
    [string]$Level = 'medium',

    [ValidateRange(1, 1024)]
    [int]$LogSizeGB = 4,

    [switch]$ReadExistingEvents,

    [ValidateSet('Split', 'MinLatency', 'Normal')]
    [string]$DeliveryMode = 'Split',

    [ValidateSet('RenderedText', 'Events')]
    [string]$ContentFormat = 'RenderedText',

    [string]$DnsServerGroup,

    [string]$WebServerGroup,

    [string]$SqlServerGroup,

    [switch]$TlsCheck,

    [ValidateSet('On', 'Off')]
    [string]$NoiseFilter,

    [string[]]$NoiseFilterExcept,

    [string]$SubscriptionPath,

    [switch]$Uninstall
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$name = 'hyperi-wef'
$file = "hyperi-wef-$($Level.ToLowerInvariant()).xml"
[xml]$selection = Get-Content -LiteralPath (Join-Path $PSScriptRoot $file) -Raw -Encoding UTF8
$latency = @{ Urgent = 300000; Bulk = 7200000 }

function Get-QueryText {
    # The QueryList holding the given queries of one selection file, for a subscription's CDATA section.
    param([xml]$Document, [object[]]$Queries)
    $list = $Document.CreateElement('QueryList')
    foreach ($query in $Queries) { [void]$list.AppendChild($query.Clone()) }
    $text = $list.OuterXml
    if ($text.Contains(']]>')) { throw "A wef/ selection holds ]]>, which ends the subscription's CDATA section" }
    return $text
}

function Get-SubscriptionXml {
    param([string]$Id, [string]$Query, [string]$Mode, [int]$Latency, [string]$Format, [bool]$Existing, [string]$Source = $file, [string]$Allowed = 'O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;DD)')
    # Custom mode sets the batch time and heartbeat, which Microsoft says should match.
    $delivery = if ($Mode -eq 'Custom') {
        "<Delivery Mode=`"Push`"><Batching><MaxLatencyTime>$Latency</MaxLatencyTime></Batching><PushSettings><Heartbeat Interval=`"$Latency`"/></PushSettings></Delivery>"
    }
    # DC is Domain Computers and DD Domain Controllers.
    @"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>$Id</SubscriptionId>
  <SubscriptionType>SourceInitiated</SubscriptionType>
  <Description>HyperI WEF event selection: $Source</Description>
  <Enabled>true</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>$Mode</ConfigurationMode>
  $delivery
  <Query><![CDATA[
$Query
]]></Query>
  <ReadExistingEvents>$($Existing.ToString().ToLowerInvariant())</ReadExistingEvents>
  <TransportName>http</TransportName>
  <ContentFormat>$Format</ContentFormat>
  <Locale Language="en-US"/>
  <LogFile>ForwardedEvents</LogFile>
  <AllowedSourceNonDomainComputers></AllowedSourceNonDomainComputers>
  <AllowedSourceDomainComputers>$Allowed</AllowedSourceDomainComputers>
</Subscription>
"@
}

$queries = @($selection.QueryList.ChildNodes | Where-Object { $_.Name -eq 'Query' })
# A query is urgent when it holds an <!-- urgent --> comment.
$urgent = @($queries | Where-Object { @($_.ChildNodes | Where-Object { $_.NodeType -eq 'Comment' -and $_.Value.Trim() -eq 'urgent' }).Count })
$bulk = @($queries | Where-Object { $urgent -notcontains $_ })
$subscriptions = [ordered]@{}
switch ($DeliveryMode) {
    'Split' {
        # A subscription with no queries fails on every host (event 102, error 15001), so an empty half is left out.
        if ($urgent) { $subscriptions["$name-urgent"] = Get-SubscriptionXml -Id "$name-urgent" -Query (Get-QueryText $selection $urgent) -Mode Custom -Latency $latency.Urgent -Format $ContentFormat -Existing $ReadExistingEvents }
        if ($bulk) { $subscriptions[$name] = Get-SubscriptionXml -Id $name -Query (Get-QueryText $selection $bulk) -Mode Custom -Latency $latency.Bulk -Format $ContentFormat -Existing $ReadExistingEvents }
    }
    default { $subscriptions[$name] = Get-SubscriptionXml -Id $name -Query (Get-QueryText $selection $queries) -Mode $DeliveryMode -Format $ContentFormat -Existing $ReadExistingEvents }
}
function Get-GroupAce {
    param([string]$Group)
    $sid = if ($Group -match '^S-1-\d+(-\d+)+$') { $Group } else { ([Security.Principal.NTAccount]$Group).Translate([Security.Principal.SecurityIdentifier]).Value }
    return "(A;;GA;;;$sid)"
}

# Each overlay goes to its own hosts only: a host without a selected log reports it unreadable (event 101), or fails to join where that is the only log (event 102).
$overlays = [ordered]@{ dc = '(A;;GA;;;DD)' }
if ($DnsServerGroup) { $overlays.dc += Get-GroupAce $DnsServerGroup }
if ($WebServerGroup) { $overlays.webserver = Get-GroupAce $WebServerGroup }
if ($SqlServerGroup) { $overlays.sql = Get-GroupAce $SqlServerGroup }
if ($TlsCheck) { $overlays.tls = '(A;;GA;;;DC)(A;;GA;;;DD)' }
foreach ($overlay in $overlays.Keys) {
    $source = "hyperi-wef-overlay-$overlay.xml"
    [xml]$document = Get-Content -LiteralPath (Join-Path $PSScriptRoot $source) -Raw -Encoding UTF8
    $overlayQueries = @($document.QueryList.ChildNodes | Where-Object { $_.Name -eq 'Query' })
    # The check writes its first results before a host can join hyperi-wef-tls, as the log is new too.
    $existing = $ReadExistingEvents -or $overlay -eq 'tls'
    $subscriptions["$name-$overlay"] = Get-SubscriptionXml -Id "$name-$overlay" -Query (Get-QueryText $document $overlayQueries) -Mode Custom -Latency $latency.Urgent -Format $ContentFormat -Existing $existing -Source $source -Allowed "O:NSG:NSD:$($overlays[$overlay])"
}

$noise = @([regex]::Matches(@($subscriptions.Values) -join '', '<!-- noise ([a-z0-9-]+) -->') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
# powershell -File passes a,b as one text.
$NoiseFilterExcept = @($NoiseFilterExcept -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
foreach ($id in $NoiseFilterExcept) { if ($noise -notcontains $id) { Write-Warning "No noise rule in these subscriptions is named $id." } }

# The subscriptions with the noise rules a site turned off taken out. Each collector runs it on its own choice.
$removeNoise = {
    param([string[]]$Xmls, [string]$Filter, [string[]]$Except)
    $ids = if ($Filter -eq 'Off') { '[a-z0-9-]+' } else { @($Except | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|' }
    if (-not $ids) { return $Xmls }
    return $Xmls -replace "<!-- noise (?:$ids) -->\s*<Suppress [^>]*>[^<]*</Suppress>", ''
}

if ($SubscriptionPath) {
    foreach ($id in @($subscriptions.Keys)) { $subscriptions[$id] = & $removeNoise -Xmls $subscriptions[$id] -Filter $NoiseFilter -Except $NoiseFilterExcept }
    foreach ($id in $subscriptions.Keys) {
        $outFile = Join-Path $SubscriptionPath "$id.xml"
        if ($PSCmdlet.ShouldProcess($outFile, 'Write subscription file')) {
            New-Item -ItemType Directory -Path $SubscriptionPath -Force | Out-Null
            [IO.File]::WriteAllText($outFile, $subscriptions[$id], (New-Object Text.UTF8Encoding($false)))
            [pscustomobject]@{ Server = $env:COMPUTERNAME; Step = 'Subscription file'; Action = "Written to $outFile" }
        }
    }
    return
}

# Runs on each collector, here or over WinRM, so it takes everything it needs as arguments.
$configure = {
    param([string[]]$Ids, [string[]]$Xmls, [string]$Prefix, [int64]$Bytes, [bool]$Preview, [string]$NoiseFilter, [string[]]$NoiseExcept, [bool]$NoiseExceptGiven, [string]$RemoveNoise, [string]$Rules)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $verb = if ($Preview) { 'Would ' } else { '' }

    function Invoke-Native {
        param([string]$FilePath, [string[]]$ArgumentList)
        $ErrorActionPreference = 'Continue'
        $output = & $FilePath @ArgumentList 2>&1 | ForEach-Object { "$_" }
        if ($LASTEXITCODE -ne 0) { throw "$FilePath $($ArgumentList -join ' ') exited $LASTEXITCODE`n$($output -join "`n")" }
        return $output
    }
    function Format-Step {
        param([string]$Step, [string]$Action)
        [pscustomobject]@{ Server = $env:COMPUTERNAME; Step = $Step; Action = $Action }
    }

    $wecsvc = Get-Service -Name Wecsvc
    if ($wecsvc.Status -eq 'Running' -and $wecsvc.StartType -eq 'Automatic') { Format-Step 'Collector service' 'Unchanged' }
    else {
        if (-not $Preview) { Invoke-Native wecutil.exe 'qc', '/q' | Out-Null }
        Format-Step 'Collector service' "${verb}Start, delayed automatic"
    }

    # Listeners are read from the registry: the WSMan: drive fails while WinRM is stopped and in ssh sessions.
    $winrm = Get-Service -Name WinRM
    $listener = @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*+HTTP' })
    if ($listener -and $winrm.Status -eq 'Running') { Format-Step 'WinRM listener' 'Unchanged' }
    else {
        if (-not $Preview) {
            # Quick config also sets LocalAccountTokenFilterPolicy to 1, giving local admins full rights remotely, so it is put back.
            $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
            $system = $machine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', $true)
            $filter = $system.GetValue('LocalAccountTokenFilterPolicy', $null)
            # Client Windows refuses quick config while any network is Public. The firewall rules below are set per profile.
            try { Set-WSManQuickConfig -Force -SkipNetworkProfileCheck | Out-Null }
            finally {
                if ($null -eq $filter) { $system.DeleteValue('LocalAccountTokenFilterPolicy', $false) }
                else { $system.SetValue('LocalAccountTokenFilterPolicy', $filter, 'DWord') }
                $system.Dispose()
                $machine.Dispose()
            }
        }
        Format-Step 'WinRM listener' "${verb}Start WinRM, automatic, and add HTTP 5985"
    }

    # WinRM's own firewall check needs Windows' "Windows Remote Management" rule group. Without it,
    # subscriptions fail to activate with "Unable to check the status of the firewall" (0x3AE8).
    $group = '@FirewallAPI.dll,-30267'
    if (@(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue).Count) { Format-Step 'WinRM firewall group' 'Unchanged' }
    else {
        if (-not $Preview) {
            New-NetFirewallRule -Name 'WINRM-HTTP-In-TCP' -DisplayName 'Windows Remote Management (HTTP-In)' -Group $group -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -Profile Domain, Private | Out-Null
            New-NetFirewallRule -Name 'WINRM-HTTP-In-TCP-PUBLIC' -DisplayName 'Windows Remote Management (HTTP-In)' -Group $group -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -Profile Public -RemoteAddress LocalSubnet | Out-Null
        }
        Format-Step 'WinRM firewall group' "${verb}Restore Windows' Windows Remote Management rules, missing from this build"
    }

    # Any enabled inbound rule for TCP 5985 will do: builds rename or replace Windows' own WinRM rule.
    $open = @(Get-NetFirewallPortFilter -Protocol TCP -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq '5985' } |
            Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Direction)" -eq 'Inbound' -and "$($_.Action)" -eq 'Allow' })
    if ($open) { Format-Step 'Firewall 5985' "Unchanged, open by $($open[0].DisplayName)" }
    else {
        if (-not $Preview) { New-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' -DisplayName 'HyperI WEF collector (TCP 5985)' -Direction Inbound -Protocol TCP -LocalPort 5985 -Action Allow -Profile Domain | Out-Null }
        Format-Step 'Firewall 5985' "${verb}Add an inbound rule for TCP 5985, domain profile"
    }

    # NT SERVICE\WinRM and NT SERVICE\Wecsvc.
    $sddl = 'D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)(A;;GX;;;S-1-5-80-4059739203-877974739-1245631912-527174227-2996563517)'
    foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
        $ErrorActionPreference = 'Continue'
        $shown = (& netsh.exe http show urlacl "url=$url" 2>&1) -join "`n"
        $ErrorActionPreference = 'Stop'
        if ($shown -match 'Wecsvc' -or $shown -match 'S-1-5-80-4059739203') { Format-Step "URL ACL $url" 'Unchanged'; continue }
        if (-not $Preview) {
            $ErrorActionPreference = 'Continue'
            & netsh.exe http delete urlacl "url=$url" 2>&1 | Out-Null
            $ErrorActionPreference = 'Stop'
            Invoke-Native netsh.exe 'http', 'add', 'urlacl', "url=$url", "sddl=$sddl" | Out-Null
        }
        Format-Step "URL ACL $url" "${verb}Grant WinRM and Wecsvc"
    }

    $log = Get-WinEvent -ListLog ForwardedEvents
    if ($log.MaximumSizeInBytes -eq $Bytes -and $log.IsEnabled) { Format-Step 'ForwardedEvents log' 'Unchanged' }
    else {
        if (-not $Preview) { Invoke-Native wevtutil.exe 'set-log', 'ForwardedEvents', '/enabled:true', "/maxsize:$Bytes" | Out-Null }
        Format-Step 'ForwardedEvents log' "${verb}Set to $([math]::Round($Bytes / 1GB)) GB"
    }

    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $sha = [Security.Cryptography.SHA256]::Create()
    $state = $null
    try {
        $state = $hklm.OpenSubKey('SOFTWARE\HyperI\Wec')
        $keptFilter = if ($state -and $state.GetValue('NoiseFilter') -eq 'Off') { 'Off' } else { 'On' }
        $keptExcept = @(if ($state) { "$($state.GetValue('NoiseFilterExcept'))" -split ',' | Where-Object { $_ } })
        if (-not $NoiseFilter) { $NoiseFilter = $keptFilter }
        $NoiseExcept = @(if ($NoiseExceptGiven) { $NoiseExcept | Where-Object { $_ } } else { $keptExcept })
        $Xmls = @(& ([scriptblock]::Create($RemoveNoise)) -Xmls $Xmls -Filter $NoiseFilter -Except $NoiseExcept)
        $shown = "$NoiseFilter$(if ($NoiseExcept) { ", without $($NoiseExcept -join ', ')" })"
        if ($NoiseFilter -eq $keptFilter -and ($NoiseExcept -join ',') -eq ($keptExcept -join ',')) { Format-Step 'Noise filter' "Unchanged, $shown" }
        else { Format-Step 'Noise filter' "${verb}Set to $shown" }
        if (-not $Preview) {
            $key = $hklm.CreateSubKey('SOFTWARE\HyperI\Wec')
            $key.SetValue('NoiseFilter', $NoiseFilter)
            $key.SetValue('NoiseFilterExcept', $NoiseExcept -join ',')
            # Written back once every subscription has these rules.
            $key.DeleteValue('Rules', $false)
            $key.Dispose()
        }
        # wecutil only answers once the collector service runs, which setup starts above.
        $present = if ((Get-Service -Name Wecsvc).Status -eq 'Running') { @(Invoke-Native wecutil.exe 'es') } else { @() }
        $failed = $false
        for ($i = 0; $i -lt $Ids.Count; $i++) {
            $id = $Ids[$i]
            $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Xmls[$i]))) -replace '-', ''
            $recorded = if ($state) { $state.GetValue($id) } else { $null }
            $existing = $present -contains $id
            if ($existing -and $recorded -eq $hash) {
                # Unchanged but inactive, as after a firewall fix: retry rather than report it fine.
                $ErrorActionPreference = 'Continue'
                $active = @(& wecutil.exe gr $id 2>$null | Select-Object -First 3) -match 'RunTimeStatus: Active'
                $ErrorActionPreference = 'Stop'
                if ($active) { Format-Step "Subscription $id" 'Unchanged, active' }
                else {
                    try {
                        if (-not $Preview) { Invoke-Native wecutil.exe 'rs', $id | Out-Null }
                        Format-Step "Subscription $id" "${verb}Retry, it was inactive"
                    }
                    catch { Format-Step "Subscription $id" "Failed: $($_.Exception.Message)" }
                }
                continue
            }
            $note = ''
            if (-not $Preview) {
                $file = [IO.Path]::GetTempFileName()
                try {
                    [IO.File]::WriteAllText($file, $Xmls[$i], (New-Object Text.UTF8Encoding($false)))
                    # Changed in place, as deleting one loses each host's place in its logs.
                    try {
                        if ($existing) { Invoke-Native wecutil.exe 'ss', "/c:$file" | Out-Null }
                        else { Invoke-Native wecutil.exe 'cs', $file | Out-Null }
                    }
                    catch {
                        # 15080: saved, and Windows couldn't start it. The next run retries it.
                        if ($LASTEXITCODE -ne 15080) { throw }
                        $note = ", saved but not active. wecutil gr $id says why, and running this again retries it"
                    }
                    $key = $hklm.CreateSubKey('SOFTWARE\HyperI\Wec')
                    $key.SetValue($id, $hash)
                    $key.Dispose()
                }
                catch {
                    # One subscription failing leaves the others to be made.
                    $failed = $true
                    Format-Step "Subscription $id" "Failed: $($_.Exception.Message)"
                    continue
                }
                finally { Remove-Item -LiteralPath $file -Force }
            }
            Format-Step "Subscription $id" "$verb$(if ($existing) { 'Change' } else { 'Create' })$note"
        }
        # A HyperI subscription left from another delivery mode would forward the same events twice.
        foreach ($stale in @($present | Where-Object { $_ -like "$Prefix*" -and $Ids -notcontains $_ })) {
            if (-not $Preview) {
                Invoke-Native wecutil.exe 'ds', $stale | Out-Null
                $key = $hklm.CreateSubKey('SOFTWARE\HyperI\Wec')
                $key.DeleteValue($stale, $false)
                $key.Dispose()
            }
            Format-Step "Subscription $stale" "${verb}Remove, not in this level and mode"
        }
        if ($Rules -and -not $Preview -and -not $failed) {
            $key = $hklm.CreateSubKey('SOFTWARE\HyperI\Wec')
            $key.SetValue('Rules', $Rules)
            $key.Dispose()
        }
    }
    finally {
        if ($state) { $state.Dispose() }
        $sha.Dispose()
        $hklm.Dispose()
    }
}

$remove = {
    param([string]$Prefix, [bool]$Preview)
    Set-StrictMode -Version 3.0
    $ErrorActionPreference = 'Stop'
    $verb = if ($Preview) { 'Would ' } else { '' }

    # Read from the registry, as wecutil only answers once the collector service runs.
    $all = @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\EventCollector\Subscriptions' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    $ours = @($all | Where-Object { $_ -like "$Prefix*" })
    if ($ours -and -not $Preview) { Start-Service -Name Wecsvc }
    $actions = [ordered]@{}
    foreach ($id in $ours) {
        if (-not $Preview) {
            $ErrorActionPreference = 'Continue'
            $output = & wecutil.exe ds $id 2>&1 | ForEach-Object { "$_" }
            $ErrorActionPreference = 'Stop'
            if ($LASTEXITCODE) { $actions["Subscription $id"] = "Failed: wecutil ds exited $LASTEXITCODE. $output"; continue }
        }
        $actions["Subscription $id"] = "${verb}Remove"
    }
    if (-not $ours) { $actions['Subscriptions'] = 'Unchanged, none there' }

    if (($all.Count -eq $ours.Count) -and (Get-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' -ErrorAction SilentlyContinue)) {
        if (-not $Preview) { Remove-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' }
        $actions['Firewall 5985'] = "${verb}Remove the rule this script added"
    }

    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $state = $hklm.OpenSubKey('SOFTWARE\HyperI\Wec')
        if ($state) {
            $state.Dispose()
            if (-not $Preview) { $hklm.DeleteSubKeyTree('SOFTWARE\HyperI\Wec') }
            $actions['Saved settings'] = "${verb}Remove"
        }
    }
    finally { $hklm.Dispose() }
    foreach ($step in $actions.Keys) { [pscustomobject]@{ Server = $env:COMPUTERNAME; Step = $step; Action = $actions[$step] } }
}

$pin = Join-Path $PSScriptRoot '..\shared\pin.json'
$rules = if (Test-Path -LiteralPath $pin) { (Get-Content -LiteralPath $pin -Raw -Encoding UTF8 | ConvertFrom-Json).version }
$targets = if ($ComputerName) { $ComputerName } else { @($env:COMPUTERNAME) }
$preview = [bool]$WhatIfPreference
foreach ($target in $targets) {
    if (-not $preview -and -not $PSCmdlet.ShouldProcess($target, $(if ($Uninstall) { 'Remove the HyperI subscriptions' } else { 'Configure the Windows Event Collector' }))) { continue }
    # Every HyperI subscription starts hyperi-wef, so switching selection or mode removes the old ones.
    $run = if ($Uninstall) { $remove } else { $configure }
    $arguments = if ($Uninstall) { @('hyperi-wef', $preview) } else { @([string[]]@($subscriptions.Keys), [string[]]@($subscriptions.Values), 'hyperi-wef', ([int64]$LogSizeGB * 1GB), $preview, $NoiseFilter, $NoiseFilterExcept, $PSBoundParameters.ContainsKey('NoiseFilterExcept'), $removeNoise.ToString(), $rules) }
    try {
        if ($ComputerName) { Invoke-Command -ComputerName $target -ScriptBlock $run -ArgumentList $arguments | Select-Object Server, Step, Action }
        else { & $run @arguments }
    }
    catch { [pscustomobject]@{ Server = $target; Step = 'Connect or configure'; Action = "Failed: $($_.Exception.Message)" } }
}
