<#
.SYNOPSIS
Set up Windows Event Collector servers for the HyperI WEF subscription.

.DESCRIPTION
Configures this server, or the servers in -ComputerName over WinRM. On each it
starts the Windows Event Collector service, makes sure WinRM listens on HTTP
5985 with its firewall rule on, lets the collector service share WinRM's URLs,
sizes the ForwardedEvents log, and creates source-initiated subscriptions from
the event lists in wef/. Every domain host is sent the level's list. The hosts
of an AD group are sent their profile's list besides, in a subscription of its own,
as a host without the service would report its logs unreadable. A query that two of
those lists have goes in one subscription open to both groups, so no host sends an
event twice. Domain controllers are a group Windows knows, so they get theirs with
nothing named. docs/wef-servers.md says what each list has. Hosts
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

.PARAMETER Profiles
What every host sends: a level (low, medium or high, and medium with none named) and
the profiles that suit any host, tls-check and developer. The list adds up in any order, and
the highest level counts. A name with no events here is skipped with a line.

.PARAMETER ProfileGroups
What the hosts of an AD group send besides, each as profile=group, with the group's name
or SID: 'iis=CORP\Web servers', 'high=CORP\Tier 0'. no-sysmon=<group> is for hosts
without Sysmon, whose program starts come from the Security log.

.PARAMETER LeaveOut
Profiles to leave out whatever brings them. ad-ds and dns-server are the lists domain
controllers get by themselves.

.PARAMETER ScriptBlocks
true or false: whether hosts send the text of every PowerShell script block (event 4104). A script
can hold a password. Left out, the hosts of high, sshd and rd-gateway do. New-HyperiWefGpo.ps1
takes the same setting and has PowerShell write them.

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

.PARAMETER NoiseFilter
true or false: whether hosts leave out the events hyperi-agent's shared rules call noise.

.PARAMETER NoiseFilterExcept
Ids of noise rules to leave out of the filter, so hosts send those events. Each id is in
a comment beside its rule in wef/.

.PARAMETER SubscriptionPath
Write the subscription XML files into this folder and change nothing else.

.PARAMETER Uninstall
Remove the subscriptions this script made, edited or not, and put back what it changed: the collector service, WinRM
with its listener, firewall rules and URL grants, and the ForwardedEvents log's size. The events in that
log stay. While somebody else's subscription is left, all of that stays as it is, and a run after it has
gone puts it back. Something changed since stays too, and the result names it.

.EXAMPLE
.\Install-HyperiWecServer.ps1 -ComputerName wec1.example.com, wec2.example.com -LogSizeGB 8

.EXAMPLE
.\Install-HyperiWecServer.ps1 -Profiles medium, tls-check -ProfileGroups 'iis=CORP\Web servers', 'mssql=CORP\SQL servers'

.NOTES
A PowerShell port of the WEC server screen of the C# WEF wizard in DFE/XDR 2.1
(https://github.com/hyperi-io/edge-wef-wizard). It runs in Windows PowerShell 5.1 with nothing to
build or install. Why: docs/architecture.md.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$ComputerName,

    [string[]]$Profiles = @(),

    [string[]]$ProfileGroups = @(),

    [string[]]$LeaveOut = @(),

    [ValidateSet('true', 'false')]
    [string]$ScriptBlocks,

    [ValidateRange(1, 1024)]
    [int]$LogSizeGB = 4,

    [switch]$ReadExistingEvents,

    [ValidateSet('Split', 'MinLatency', 'Normal')]
    [string]$DeliveryMode = 'Split',

    [ValidateSet('RenderedText', 'Events')]
    [string]$ContentFormat = 'RenderedText',

    [ValidateSet('true', 'false')]
    [string]$NoiseFilter = 'true',

    [string[]]$NoiseFilterExcept = @(),

    [string]$SubscriptionPath,

    [switch]$Uninstall
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

if ($Uninstall -and $SubscriptionPath) { throw '-SubscriptionPath writes files and changes no collector, so it goes without -Uninstall.' }
$name = 'hyperi-wef'
$latency = @{ Urgent = 300000; Bulk = 7200000 }

function Get-Name {
    # powershell -File passes a,b as one text.
    param([string[]]$Value)
    @($Value -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Get-GroupAce {
    param([string]$Group)
    if ($Group -match '^S-1-\d+(-\d+)+$') { return "(A;;GA;;;$Group)" }
    try { return "(A;;GA;;;$(([Security.Principal.NTAccount]$Group).Translate([Security.Principal.SecurityIdentifier]).Value))" }
    catch {
        if (-not $WhatIfPreference) { throw "Windows finds no group $Group`: $($_.Exception.Message)" }
        Write-Warning "Windows finds no group $Group yet, so this preview has no host in it."
    }
}

$known = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'hyperi-profiles.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$levels = @($known.levels)
$brings = @{}
foreach ($property in $known.profiles.PSObject.Properties) { $brings[$property.Name] = @($property.Value) }

$asked = @(Get-Name $Profiles | ForEach-Object { $_.ToLowerInvariant() })
$left = @(Get-Name $LeaveOut | ForEach-Object { $_.ToLowerInvariant() })
$grouped = @(foreach ($entry in Get-Name $ProfileGroups) {
        $of, $group = $entry -split '=', 2
        if (-not $of -or -not $group) { throw "-ProfileGroups takes profile=group, such as 'iis=CORP\Web servers', and got '$entry'." }
        [pscustomobject]@{ Profile = $of.Trim().ToLowerInvariant(); Ace = Get-GroupAce $group.Trim() }
    })
$groupedNames = @($grouped | ForEach-Object { $_.Profile })
foreach ($one in $asked + $left + @($groupedNames | Where-Object { $_ -ne 'no-sysmon' })) {
    if ($levels -notcontains $one -and -not $brings.ContainsKey($one)) { throw "$one is no profile. docs/wef-servers.md lists the names." }
}
foreach ($one in $left) { if ($levels -contains $one) { throw "-LeaveOut takes no level. Name a lower one in -Profiles." } }
$leftLists = @($left | ForEach-Object { $brings[$_] })
$level = @($levels | Where-Object { $asked -contains $_ }) | Select-Object -Last 1
if (-not $level) { $level = 'medium' }

# Each list and who is sent it. DC is Domain Computers and DD Domain Controllers.
$everyone = '(A;;GA;;;DC)', '(A;;GA;;;DD)'
$audience = [ordered]@{}
function Add-Audience {
    param([string]$List, [string[]]$Aces)
    if ($leftLists -contains $List) { return }
    $audience[$List] = @(@($audience[$List]) + $Aces | Where-Object { $_ } | Sort-Object -Unique)
}
foreach ($list in 'ad-ds', 'dns-server') { Add-Audience $list '(A;;GA;;;DD)' }
$top = @($levels | Where-Object { $_ -eq $level -or $groupedNames -contains $_ }) | Select-Object -Last 1
foreach ($entry in $grouped) {
    # A host without Sysmon can have every host's level or the highest one, and each one's list leaves out what that level sends.
    $lists = if ($levels -contains $entry.Profile) { $entry.Profile } elseif ($entry.Profile -eq 'no-sysmon') { "no-sysmon-$level", "no-sysmon-$top" | Select-Object -Unique } else { $brings[$entry.Profile] }
    if (-not $lists) { Write-Warning "$($entry.Profile) has no events to forward here, so its group is skipped." }
    foreach ($list in $lists) { Add-Audience $list $entry.Ace }
}
# The logs of these are on any host.
foreach ($one in 'tls-check', 'developer') { if ($asked -contains $one) { Add-Audience $one $everyone } }
if ($ScriptBlocks -eq 'true') { Add-Audience 'script-blocks' $everyone }
foreach ($one in $asked | Where-Object { $levels -notcontains $_ }) {
    $lists = @($brings[$one] | Where-Object { $leftLists -notcontains $_ })
    if (-not $lists) { Write-Warning "$one has no events to forward here, so it is skipped."; continue }
    $open = @($lists | Where-Object { -not $audience.Contains($_) })
    if ($open.Count -eq $lists.Count) { throw "$one reads logs only its own servers have, so name their AD group: -ProfileGroups '$($lists[0])=<group>', or hyperi_ad_groups in Ansible." }
    if ($open) { Write-Warning "$one also stands for $($open -join ' and '), which needs an AD group in -ProfileGroups." }
}

function Get-ListQuery {
    param([string]$List)
    [xml]$document = Get-Content -LiteralPath (Join-Path $PSScriptRoot "hyperi-wef-$List.xml") -Raw -Encoding UTF8
    @($document.QueryList.ChildNodes | Where-Object { $_.Name -eq 'Query' -and $unsent -notcontains $_.Id })
}

$unsent = @()
if ($ScriptBlocks -eq 'false') { $unsent = @((Get-ListQuery 'script-blocks').Id) }

# A query every host is sent goes in no other subscription. Each other one goes where every list that has it is sent.
$parts = [ordered]@{ '' = [pscustomobject]@{ Lists = @($level); Aces = $everyone; Queries = @(Get-ListQuery $level) } }
$sent = @{}
foreach ($query in $parts[''].Queries) { $sent[$query.Id] = $true }
$holders = [ordered]@{}
foreach ($list in $audience.Keys) {
    foreach ($query in Get-ListQuery $list) {
        if ($sent.ContainsKey($query.Id)) { continue }
        if (-not $holders.Contains($query.Id)) { $holders[$query.Id] = [pscustomobject]@{ Query = $query; Lists = @() } }
        $holders[$query.Id].Lists += $list
    }
}
foreach ($holder in $holders.Values) {
    $lists = @($holder.Lists | Sort-Object)
    $key = $lists -join '-'
    if (-not $parts.Contains($key)) { $parts[$key] = [pscustomobject]@{ Lists = $lists; Aces = @($lists | ForEach-Object { $audience[$_] } | Sort-Object -Unique); Queries = @() } }
    $parts[$key].Queries += $holder.Query
}

function Get-QueryText {
    # The QueryList holding the given queries, for a subscription's CDATA section.
    param([object[]]$Queries)
    $document = New-Object Xml.XmlDocument
    $list = $document.CreateElement('QueryList')
    foreach ($query in $Queries) { [void]$list.AppendChild($document.ImportNode($query, $true)) }
    # A host that can read none of a subscription's logs can't make it, and a Server 2025 collector then takes
    # nothing at all from that host (error 2150859263). Every host has System, and this matches no event in it.
    if (-not $list.SelectSingleNode("Query/Select[@Path='System']")) {
        $extra = $document.CreateElement('Query')
        $extra.SetAttribute('Id', '1000')
        $extra.InnerXml = "<Select Path=`"System`">*[System[Provider[@Name='HyperI-None']]]</Select>"
        [void]$list.AppendChild($extra)
    }
    $text = $list.OuterXml
    if ($text.Contains(']]>')) { throw "A wef/ selection holds ]]>, which ends the subscription's CDATA section" }
    return $text
}

function Get-SubscriptionXml {
    param([string]$Id, [string]$Query, [string]$Mode, [int]$Latency, [string]$Format, [bool]$Existing, [string]$Source, [string]$Allowed)
    # Custom mode sets the batch time and heartbeat, which Microsoft says should match.
    $delivery = if ($Mode -eq 'Custom') {
        "<Delivery Mode=`"Push`"><Batching><MaxLatencyTime>$Latency</MaxLatencyTime></Batching><PushSettings><Heartbeat Interval=`"$Latency`"/></PushSettings></Delivery>"
    }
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

$subscriptions = [ordered]@{}
foreach ($key in $parts.Keys) {
    $part = $parts[$key]
    $id = if ($key) { "$name-$key" } else { $name }
    $common = @{ Format = $ContentFormat; Source = $part.Lists -join ', '; Allowed = "O:NSG:NSD:$($part.Aces -join '')" }
    # The check writes its first results before a host can join, as the log is new too.
    $common.Existing = $ReadExistingEvents -or $key -eq 'tls-check'
    if ($DeliveryMode -ne 'Split') { $subscriptions[$id] = Get-SubscriptionXml -Id $id -Query (Get-QueryText $part.Queries) -Mode $DeliveryMode @common; continue }
    # A query is urgent when it holds an <!-- urgent --> comment.
    $urgent = @($part.Queries | Where-Object { @($_.ChildNodes | Where-Object { $_.NodeType -eq 'Comment' -and $_.Value.Trim() -eq 'urgent' }).Count })
    $bulk = @($part.Queries | Where-Object { $urgent -notcontains $_ })
    # A subscription with no queries fails on every host (event 102, error 15001), so an empty half is left out.
    if ($urgent) { $subscriptions["$id-urgent"] = Get-SubscriptionXml -Id "$id-urgent" -Query (Get-QueryText $urgent) -Mode Custom -Latency $latency.Urgent @common }
    if ($bulk) { $subscriptions[$id] = Get-SubscriptionXml -Id $id -Query (Get-QueryText $bulk) -Mode Custom -Latency $latency.Bulk @common }
}

$noise = @([regex]::Matches(@($subscriptions.Values) -join '', '<!-- noise ([a-z0-9-]+) -->') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
$NoiseFilterExcept = @(Get-Name $NoiseFilterExcept | Sort-Object -Unique)
foreach ($id in $NoiseFilterExcept) { if ($noise -notcontains $id) { Write-Warning "No noise rule in these subscriptions is named $id." } }

# The noise rules a site turned off go from every subscription.
$gone = if ($NoiseFilter -eq 'false') { '[a-z0-9-]+' } else { @($NoiseFilterExcept | ForEach-Object { [regex]::Escape($_) }) -join '|' }
if ($gone) { foreach ($id in @($subscriptions.Keys)) { $subscriptions[$id] = $subscriptions[$id] -replace "<!-- noise (?:$gone) -->\s*<Suppress [^>]*>[^<]*</Suppress>", '' } }

if ($SubscriptionPath) {
    # .NET reads a relative path from the process's folder, which PowerShell's own doesn't change.
    $SubscriptionPath = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($SubscriptionPath)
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
    param([string[]]$Ids, [string[]]$Xmls, [string]$Prefix, [int64]$Bytes, [bool]$Preview, [string]$Rules)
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
    function Save-Note {
        # For -Uninstall: what a setting was Before this script's first change to it, and After its last. Quick config
        # has what was there before that step's own latest run.
        param([ValidateSet('Before', 'After', 'Quick config')][string]$When, [string]$Name, [string[]]$Value)
        $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
        $key = $root.CreateSubKey("SOFTWARE\HyperI\Wec\$When")
        try { if ($When -ne 'Before' -or $key.GetValueNames() -notcontains $Name) { $key.SetValue($Name, $Value, 'MultiString') } }
        finally {
            $key.Dispose()
            $root.Dispose()
        }
    }

    function Get-UrlGrant {
        param([string]$Url)
        $ErrorActionPreference = 'Continue'
        return [regex]::Match((& netsh.exe http show urlacl "url=$Url" 2>&1) -join "`n", 'D:\([^\r\n]*').Value.Trim()
    }

    function Get-HttpListener {
        # A line for each HTTP listener, with its settings. From the registry: the WSMan: drive fails while WinRM is stopped and in ssh sessions.
        Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*+HTTP' } | ForEach-Object {
            $of = $_
            "$($of.PSChildName) $(($of.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($of.GetValue($_))" }) -join ' ')"
        }
    }
    function Test-Active {
        # Nothing where Windows doesn't say.
        param([string]$Id)
        $ErrorActionPreference = 'Continue'
        $said = @(& wecutil.exe gr $Id 2>$null | Select-Object -First 4) -join ' '
        if ($said -notmatch 'RunTimeStatus: \w') { return }
        # Server 2025 also calls one that couldn't start active, with its error on the next line.
        return $said -match 'RunTimeStatus: Active(?!\s+LastError: [^0])'
    }

    function Get-QueryId {
        # The queries in a subscription's text, but for the one every subscription can have.
        param([string]$Text)
        return [regex]::Matches($Text, '<Query Id="(\d+)"') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -ne '1000' }
    }

    # Read before Windows' own quick config, which grants Wecsvc too.
    $granted = [ordered]@{}
    foreach ($url in 'http://+:5985/wsman/', 'https://+:5986/wsman/') { $granted[$url] = Get-UrlGrant $url }

    # Windows marks a collector at its first subscription and leaves the mark when the last one goes.
    $made = Get-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\EventCollector\Subscriptions' -ErrorAction SilentlyContinue
    if (-not $Preview -and -not ($made -and ($made.SubKeyCount -or $made.GetValueNames() -contains 'SubscriptionWasCreated'))) { Save-Note Before 'First subscription' 'None' }

    $log = Get-WinEvent -ListLog ForwardedEvents
    if (-not $Preview) {
        # Noted before wecutil's quick config, which changes both, so a run that stops after it can be undone.
        foreach ($url in $granted.Keys) { if ($granted[$url] -notmatch 'S-1-5-80-4059739203') { Save-Note Before "URL ACL $url" $(if ($granted[$url]) { $granted[$url] } else { 'None' }) } }
        if ($log.MaximumSizeInBytes -ne $Bytes -or -not $log.IsEnabled) { Save-Note Before 'ForwardedEvents log' "$($log.IsEnabled)", "$($log.MaximumSizeInBytes)" }
    }
    $wecsvc = Get-Service -Name Wecsvc
    if ($wecsvc.Status -eq 'Running' -and $wecsvc.StartType -eq 'Automatic') { Format-Step 'Collector service' 'Unchanged' }
    else {
        if (-not $Preview) {
            Save-Note Before 'Collector service' "$($wecsvc.StartType)", "$($wecsvc.Status)"
            Invoke-Native wecutil.exe 'qc', '/q' | Out-Null
        }
        Format-Step 'Collector service' "${verb}Start, delayed automatic"
    }

    $winrm = Get-Service -Name WinRM
    $listener = @(Get-HttpListener)
    $noted = Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\Quick config' -ErrorAction SilentlyContinue
    $notes = Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\After' -ErrorAction SilentlyContinue
    # A run killed in quick config left these, the mark last.
    $halted = $noted -and $noted.GetValue('Started')
    # A listener an earlier run made stays noted as this script's.
    $mine = @(if ($notes) { $notes.GetValue('WinRM listener') })
    if ($notes) { $notes.Dispose() }
    if ($listener -and $winrm.Status -eq 'Running' -and -not $halted) { Format-Step 'WinRM listener' 'Unchanged' }
    else {
        if (-not $Preview) {
            $rulesOn = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-30267' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' } | ForEach-Object { $_.Name })
            # Quick config also sets LocalAccountTokenFilterPolicy to 1, giving local admins full rights remotely, so it is put back.
            $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
            $system = $machine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', $true)
            $filter = $system.GetValue('LocalAccountTokenFilterPolicy', $null)
            if ($halted) {
                $listener = @($noted.GetValue('Listener'))
                $rulesOn = @($noted.GetValue('Rules'))
                # A removal that has put it back leaves no note of it.
                $was = @($noted.GetValue('Filter'))[0]
                if ($was) { $filter = if ($was -ne 'None') { [int]$was } }
            }
            else {
                Save-Note Before 'WinRM' "$($winrm.StartType)", "$($winrm.Status)", "$([bool]$listener)"
                Save-Note 'Quick config' 'Listener' $listener
                Save-Note 'Quick config' 'Rules' $rulesOn
                Save-Note 'Quick config' 'Filter' $(if ($null -eq $filter) { 'None' } else { "$filter" })
                # Last, as it says the others are there.
                Save-Note 'Quick config' 'Started' 'True'
            }
            # Client Windows refuses quick config while any network is Public. The firewall rules below are set per profile.
            try { Set-WSManQuickConfig -Force -SkipNetworkProfileCheck | Out-Null }
            finally {
                if ($null -eq $filter) { $system.DeleteValue('LocalAccountTokenFilterPolicy', $false) }
                else { $system.SetValue('LocalAccountTokenFilterPolicy', $filter, 'DWord') }
                $system.Dispose()
                $machine.Dispose()
                # Here, as a quick config that fails can have done some of it.
                Get-NetFirewallRule -Group '@FirewallAPI.dll,-30267' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and $rulesOn -notcontains $_.Name } | ForEach-Object { Save-Note After "Firewall rule $($_.Name)" 'True' }
                Save-Note After 'WinRM' "$((Get-Service -Name WinRM).StartType)"
                Save-Note After 'WinRM listener' @(Get-HttpListener | Where-Object { $listener -notcontains $_ -or $mine -contains $_ })
                # Windows keeps a deleted key until its last handle closes.
                if ($noted) { $noted.Dispose() }
                Remove-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec\Quick config'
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
            Save-Note Before 'WinRM firewall group' 'None'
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
    foreach ($url in $granted.Keys) {
        $given = (Get-UrlGrant $url) -match 'S-1-5-80-4059739203'
        if ($given -and $granted[$url] -match 'S-1-5-80-4059739203') { Format-Step "URL ACL $url" 'Unchanged'; continue }
        if (-not $Preview) {
            if (-not $given) {
                # It fails where there is none to delete.
                $ErrorActionPreference = 'Continue'
                & netsh.exe http delete urlacl "url=$url" 2>&1 | Out-Null
                $ErrorActionPreference = 'Stop'
                Invoke-Native netsh.exe 'http', 'add', 'urlacl', "url=$url", "sddl=$sddl" | Out-Null
            }
            Save-Note After "URL ACL $url" (Get-UrlGrant $url)
        }
        Format-Step "URL ACL $url" "${verb}Grant WinRM and Wecsvc"
    }

    if ($log.MaximumSizeInBytes -eq $Bytes -and $log.IsEnabled) { Format-Step 'ForwardedEvents log' 'Unchanged' }
    else {
        if (-not $Preview) {
            Invoke-Native wevtutil.exe 'set-log', 'ForwardedEvents', '/enabled:true', "/maxsize:$Bytes" | Out-Null
            $log = Get-WinEvent -ListLog ForwardedEvents
            Save-Note After 'ForwardedEvents log' "$($log.MaximumSizeInBytes) $($log.IsEnabled)"
        }
        Format-Step 'ForwardedEvents log' "${verb}Set to $([math]::Round($Bytes / 1GB)) GB"
    }

    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $sha = [Security.Cryptography.SHA256]::Create()
    $state = $null
    try {
        $state = $hklm.OpenSubKey('SOFTWARE\HyperI\Wec')
        if (-not $Preview) {
            $key = $hklm.CreateSubKey('SOFTWARE\HyperI\Wec')
            # Written back once every subscription has these rules.
            $key.DeleteValue('Rules', $false)
            $key.Dispose()
        }
        # wecutil only answers once the collector service runs, which setup starts above.
        $present = if ((Get-Service -Name Wecsvc).Status -eq 'Running') { @(Invoke-Native wecutil.exe 'es') } else { @() }
        $failed = $false
        $wanted = @{}
        foreach ($i in 0..($Ids.Count - 1)) { $wanted[$Ids[$i]] = @(Get-QueryId $Xmls[$i]) }
        # The subscriptions that have what this run asks for, and work.
        $good = New-Object Collections.Generic.List[string]
        $waiting = @(0..($Ids.Count - 1))
        while ($waiting.Count) {
            $later = New-Object Collections.Generic.List[int]
            foreach ($i in $waiting) {
                $id = $Ids[$i]
                $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Xmls[$i]))) -replace '-', ''
                $recorded = if ($state) { $state.GetValue($id) } else { $null }
                $existing = $present -contains $id
                if ($existing -and $recorded -eq $hash) {
                    # Unchanged but inactive, as after a firewall fix: retry rather than report it fine.
                    if (Test-Active $id) { Format-Step "Subscription $id" 'Unchanged, active'; $good.Add($id) }
                    else {
                        try {
                            if (-not $Preview) {
                                Invoke-Native wecutil.exe 'rs', $id | Out-Null
                                if (Test-Active $id) { $good.Add($id) }
                            }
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
                        # One that may be sending gives up a query only once the one that takes it over works.
                        if ($existing -and (Test-Active $id) -ne $false) {
                            $lost = @(Get-QueryId ((Invoke-Native wecutil.exe 'gs', $id, '/f:xml') -join "`n") | Where-Object { $wanted[$id] -notcontains $_ })
                            if ($Ids | Where-Object { $_ -ne $id -and $good -notcontains $_ -and ($wanted[$_] | Where-Object { $lost -contains $_ }) }) { $later.Add($i); continue }
                        }
                        [IO.File]::WriteAllText($file, $Xmls[$i], (New-Object Text.UTF8Encoding($false)))
                        # Changed in place, as deleting one loses each host's place in its logs.
                        try {
                            if ($existing) { Invoke-Native wecutil.exe 'ss', "/c:$file" | Out-Null }
                            else { Invoke-Native wecutil.exe 'cs', $file | Out-Null }
                            $good.Add($id)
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
            # Nothing that is left can go first.
            if ($later.Count -eq $waiting.Count) {
                $failed = $true
                foreach ($i in $later) { Format-Step "Subscription $($Ids[$i])" 'Unchanged, as another one failed or is not active. Run this again.' }
                break
            }
            $waiting = @($later)
        }
        # A HyperI subscription left from another delivery mode would forward the same events twice.
        $recorded = @(if ($state) { $state.GetValueNames() })
        foreach ($stale in @($present | Where-Object { $_ -like "$Prefix*" -and $Ids -notcontains $_ -and $recorded -contains $_ })) {
            # Its events may be those of the one that failed or didn't start.
            if ($failed -or (-not $Preview -and $good.Count -lt $Ids.Count -and (Test-Active $stale) -ne $false)) { Format-Step "Subscription $stale" 'Unchanged, as another one failed or is not active. Run this again.'; continue }
            if (-not $Preview) {
                Invoke-Native wecutil.exe 'ds', $stale | Out-Null
                $key = $hklm.CreateSubKey('SOFTWARE\HyperI\Wec')
                $key.DeleteValue($stale, $false)
                $key.Dispose()
            }
            Format-Step "Subscription $stale" "${verb}Remove, not in these profiles and this mode"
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

    function Get-UrlGrant {
        param([string]$Url)
        $ErrorActionPreference = 'Continue'
        return [regex]::Match((& netsh.exe http show urlacl "url=$Url" 2>&1) -join "`n", 'D:\([^\r\n]*').Value.Trim()
    }

    function Get-HttpListener {
        # A line for each HTTP listener, with its settings. From the registry: the WSMan: drive fails while WinRM is stopped and in ssh sessions.
        Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like '*+HTTP' } | ForEach-Object {
            $of = $_
            "$($of.PSChildName) $(($of.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($of.GetValue($_))" }) -join ' ')"
        }
    }

    # Read from the registry, as wecutil only answers once the collector service runs.
    $all = @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\EventCollector\Subscriptions' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    $state = Get-Item -LiteralPath 'HKLM:\SOFTWARE\HyperI\Wec' -ErrorAction SilentlyContinue
    $recorded = @(if ($state) { $state.GetValueNames() })
    $ours = @($all | Where-Object { $_ -like "$Prefix*" -and $recorded -contains $_ })
    if ($ours -and -not $Preview) { Start-Service -Name Wecsvc }
    $actions = [ordered]@{}
    # What can end the WinRM session that asks for this, so it runs once the results are back.
    $last = New-Object Collections.Generic.List[string]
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

    $failed = @($actions.Values | Where-Object { $_ -like 'Failed*' })
    if (-not $failed -and ($all.Count -eq $ours.Count) -and (Get-NetFirewallRule -Name 'HyperI-WEC-HTTP-In' -ErrorAction SilentlyContinue)) {
        $last.Add("Remove-NetFirewallRule -Name 'HyperI-WEC-HTTP-In'")
        $actions['Firewall 5985'] = "${verb}Remove the rule this script added"
    }

    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $before = @{}
        $after = @{}
        $quick = @{}
        foreach ($noted in @{ Key = 'Before'; Into = $before }, @{ Key = 'After'; Into = $after }, @{ Key = 'Quick config'; Into = $quick }) {
            $notes = $hklm.OpenSubKey("SOFTWARE\HyperI\Wec\$($noted.Key)")
            if (-not $notes) { continue }
            foreach ($name in $notes.GetValueNames()) { $noted.Into[$name] = @($notes.GetValue($name)) }
            $notes.Dispose()
        }
        # A run that stopped halfway noted no After, and then what is there counts as ours. What an earlier removal
        # put back before it stopped is no change of somebody's.
        $changed = { param([string]$Name, [string]$Now, [string]$Was) $after.ContainsKey($Name) -and $after[$Name][0] -ne $Now -and $Now -ne $Was }
        # Put back whatever else is left here, as no subscription needs it and it gives local accounts more rights.
        if ($quick.ContainsKey('Started') -and $quick.ContainsKey('Filter')) {
            if (-not $Preview) {
                $system = $hklm.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', $true)
                try {
                    if ($quick['Filter'][0] -eq 'None') { $system.DeleteValue('LocalAccountTokenFilterPolicy', $false) }
                    else { $system.SetValue('LocalAccountTokenFilterPolicy', [int]$quick['Filter'][0], 'DWord') }
                }
                finally { $system.Dispose() }
                # Somebody can change it after this, so a repeat of the removal leaves it alone.
                $notes = $hklm.OpenSubKey('SOFTWARE\HyperI\Wec\Quick config', $true)
                try { $notes.DeleteValue('Filter') } finally { $notes.Dispose() }
            }
            $actions['Local accounts over the network'] = "${verb}Put back what quick config changed"
        }
        $others = $all.Count - $ours.Count
        if ($failed) { $actions['Collector settings'] = 'Unchanged, as a subscription is left. Run this again.' }
        elseif ($others -and $before.Count) { $actions['Collector settings'] = "Unchanged, as other subscriptions use them ($others left). Run this again once those are gone." }
        else {
            if ($before.ContainsKey('ForwardedEvents log')) {
                $enabled, $bytes = $before['ForwardedEvents log']
                $log = Get-WinEvent -ListLog ForwardedEvents
                if (& $changed 'ForwardedEvents log' "$($log.MaximumSizeInBytes) $($log.IsEnabled)" "$bytes $enabled") { $actions['ForwardedEvents log'] = "Unchanged. Somebody has changed it since, so it stays $([math]::Round($log.MaximumSizeInBytes / 1MB)) MB$(if (-not $log.IsEnabled) { ', turned off' })" }
                # Windows makes a log's file no smaller until somebody clears it.
                elseif ($log.FileSize -gt [long]$bytes + 64KB) { $actions['ForwardedEvents log'] = "Forgotten. It holds $([math]::Round($log.FileSize / 1MB)) MB of events, more than its old size, so it stays. Clear it to set $([math]::Round([long]$bytes / 1MB)) MB." }
                else {
                    if (-not $Preview) {
                        $log.IsEnabled = $enabled -eq 'True'
                        $log.MaximumSizeInBytes = [long]$bytes
                        $log.SaveChanges()
                    }
                    $actions['ForwardedEvents log'] = "${verb}Set to $([math]::Round([long]$bytes / 1MB)) MB, as before"
                }
            }
            foreach ($name in @($before.Keys | Where-Object { $_ -like 'URL ACL *' })) {
                $url = $name -replace '\AURL ACL '
                $was = "$($before[$name][0])" -replace '\ANone\z'
                $now = Get-UrlGrant $url
                # With no grant at all, an earlier removal deleted ours and Windows took no other.
                if ($now -and (& $changed $name $now $was)) {
                    $actions[$name] = 'Unchanged. Somebody has changed it since, so it stays'
                    continue
                }
                $actions[$name] = "${verb}Put back"
                if ($Preview) { continue }
                $ErrorActionPreference = 'Continue'
                $output = @(& netsh.exe http delete urlacl "url=$url" 2>&1) + @(if ($was) { & netsh.exe http add urlacl "url=$url" "sddl=$was" 2>&1 })
                $ErrorActionPreference = 'Stop'
                if ((Get-UrlGrant $url) -ne $was) { $actions[$name] = "Failed: netsh.exe said $(($output | ForEach-Object { "$_" } | Where-Object { $_ }) -join ' ')" }
            }
            if ($before.ContainsKey('Collector service')) {
                $type, $status = $before['Collector service']
                $now = (Get-Service -Name Wecsvc).StartType
                if ("$now" -ne 'Automatic' -and "$now" -ne $type) { $actions['Collector service'] = "Unchanged. Somebody has changed it since, so it stays $now" }
                else {
                    if (-not $Preview) {
                        Set-Service -Name Wecsvc -StartupType $type
                        if ($status -eq 'Stopped') { Stop-Service -Name Wecsvc }
                    }
                    $actions['Collector service'] = "${verb}Set to $type and $status, as before"
                }
            }
            if ($before.ContainsKey('First subscription') -and -not $Preview) {
                Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\EventCollector\Subscriptions' -Name SubscriptionWasCreated -ErrorAction SilentlyContinue
            }
            if ($before.ContainsKey('WinRM')) {
                $type, $status, $listened = $before['WinRM']
                if ($quick.ContainsKey('Started')) {
                    # The setup was killed in quick config, so what is new since is its own.
                    $after['WinRM listener'] = @(Get-HttpListener | Where-Object { $quick['Listener'] -notcontains $_ -or $after['WinRM listener'] -contains $_ })
                    Get-NetFirewallRule -Group '@FirewallAPI.dll,-30267' -ErrorAction SilentlyContinue | Where-Object { $quick['Rules'] -notcontains $_.Name } | ForEach-Object { $after["Firewall rule $($_.Name)"] = 'True' }
                }
                # Only what a setup noted as its own, as somebody can have added the rest.
                $off = { "$($_.Enabled)" -eq 'True' -and $after.ContainsKey("Firewall rule $($_.Name)") }
                $kept = @()
                foreach ($line in Get-HttpListener) {
                    if ($after['WinRM listener'] -notcontains $line) { $kept += $line }
                    else { $last.Add("Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener\$(($line -split ' ')[0])' -Recurse") }
                }
                if ($kept -and $listened -ne 'True') { $actions['WinRM listener'] = "Unchanged. Somebody has added or changed it since, so it stays: $($kept -join ', ')" }
                foreach ($rule in @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-30267' -ErrorAction SilentlyContinue | Where-Object $off)) { $last.Add("Disable-NetFirewallRule -Name '$($rule.Name)'") }
                $now = (Get-Service -Name WinRM).StartType
                if ($actions.Contains('WinRM listener')) { $actions['WinRM'] = 'Unchanged, as that listener needs it' }
                elseif (& $changed 'WinRM' $now $type) { $actions['WinRM'] = "Unchanged. Somebody has changed it since, so it stays $now" }
                else {
                    if (-not $Preview) { Set-Service -Name WinRM -StartupType $type }
                    if ($status -eq 'Stopped') { $last.Add('Stop-Service -Name WinRM -Force') }
                    elseif ($listened -ne 'True') { $last.Add('Restart-Service -Name WinRM -Force') }
                    $actions['WinRM'] = "${verb}Set to $type and $status, as before"
                }
            }
            if ($before.ContainsKey('WinRM firewall group')) {
                $last.Add("Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP', 'WINRM-HTTP-In-TCP-PUBLIC' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
                $actions['WinRM firewall group'] = "${verb}Remove the rules this script added"
            }
            $state = $hklm.OpenSubKey('SOFTWARE\HyperI\Wec')
            if ($state) { $state.Dispose() }
            if ($state -and @($actions.Values | Where-Object { $_ -like 'Failed*' })) { $actions['Saved settings'] = 'Unchanged, as a setting is left. Run this again.' }
            elseif ($state) {
                # Last of all, so a run whose last steps fail can be repeated. The HyperI key goes with the last thing in it.
                $last.Add("`$root = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); `$root.DeleteSubKeyTree('SOFTWARE\HyperI\Wec'); `$shared = `$root.OpenSubKey('SOFTWARE\HyperI'); if (`$shared -and -not (`$shared.SubKeyCount + `$shared.ValueCount)) { `$root.DeleteSubKey('SOFTWARE\HyperI', `$false) }")
                $actions['Saved settings'] = "${verb}Remove"
            }
        }
    }
    finally { $hklm.Dispose() }
    $kept = Get-WinEvent -ListLog ForwardedEvents
    if ($kept.RecordCount) { $actions['Forwarded events'] = "Unchanged, $($kept.RecordCount) stay in $([Environment]::ExpandEnvironmentVariables($kept.LogFilePath))" }
    foreach ($step in $actions.Keys) { [pscustomobject]@{ Server = $env:COMPUTERNAME; Step = $step; Action = $actions[$step] } }
    if ($Preview -or -not $last.Count) { return }
    # WinRM ends the session it carries, with the session's child processes, so WMI starts this outside it.
    $id = $PID
    $carried = foreach ($step in 1..10) {
        $process = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$id"
        if (-not $process) { break }
        if ($process.Name -in 'wsmprovhost.exe', 'winrshost.exe') { $true; break }
        $id = $process.ParentProcessId
    }
    if ($carried -and $last.Count -gt 1) {
        $listeners = @(Get-ChildItem -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener' -ErrorAction SilentlyContinue).Count
        $deaf = $last -contains 'Stop-Service -Name WinRM -Force' -or $listeners -eq @($last -like 'Remove-Item -LiteralPath *WSMAN\Listener*').Count
        $started = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "powershell.exe -NoProfile -WindowStyle Hidden -Command `"`$ErrorActionPreference = 'Stop'; Start-Sleep -Seconds 5; $($last -join '; ')`"" }
        if ($started.ReturnValue) { throw "Windows didn't start the last steps, error $($started.ReturnValue). Run this again." }
        [pscustomobject]@{ Server = $env:COMPUTERNAME; Step = 'This WinRM session'; Action = "Ends in 5 seconds, for the WinRM and firewall steps. $(if ($deaf) { 'WinRM then answers no more, as before the setup' } else { 'Run this again after that, and it says if anything is left' })" }
    }
    else { foreach ($command in $last) { & ([scriptblock]::Create($command)) } }
}

$pin = Join-Path $PSScriptRoot '..\shared\pin.json'
$rules = if (Test-Path -LiteralPath $pin) { (Get-Content -LiteralPath $pin -Raw -Encoding UTF8 | ConvertFrom-Json).version }
$targets = if ($ComputerName) { $ComputerName } else { @($env:COMPUTERNAME) }
$preview = [bool]$WhatIfPreference
foreach ($target in $targets) {
    if (-not $preview -and -not $PSCmdlet.ShouldProcess($target, $(if ($Uninstall) { 'Remove the HyperI subscriptions' } else { 'Configure the Windows Event Collector' }))) { continue }
    # Every HyperI subscription starts hyperi-wef, so switching selection or mode removes the old ones.
    $run = if ($Uninstall) { $remove } else { $configure }
    $arguments = if ($Uninstall) { @('hyperi-wef', $preview) } else { @([string[]]@($subscriptions.Keys), [string[]]@($subscriptions.Values), 'hyperi-wef', ([int64]$LogSizeGB * 1GB), $preview, $rules) }
    try {
        if ($ComputerName) { Invoke-Command -ComputerName $target -ScriptBlock $run -ArgumentList $arguments | Select-Object Server, Step, Action }
        else { & $run @arguments }
    }
    catch { [pscustomobject]@{ Server = $target; Step = 'Connect or configure'; Action = "Failed: $($_.Exception.Message)" } }
}
