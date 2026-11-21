<#
.SYNOPSIS
Set up a Windows Event Collector server for the HyperI WEF subscription.

.DESCRIPTION
Run on a domain member server, elevated. It starts the Windows Event Collector
service, makes sure WinRM listens on HTTP 5985 with its firewall rule on, lets
the collector service share WinRM's port, sizes the ForwardedEvents log, and
creates a source-initiated subscription from a wef/ event selection for
Domain Computers and Domain Controllers. Hosts authenticate with Kerberos
through the collector's computer account, so no keytab or SPN is needed.

Point hosts at it with New-HyperiWefGpo.ps1 -SubscriptionManager
'Server=http://<collector FQDN>:5985/wsman/SubscriptionManager/WEC,Refresh=60'.

A second run changes only what differs. A changed selection replaces the
subscription, and hosts pick it up at their next refresh.

.PARAMETER Selection
Full is wef/hyperi-wef-subscription.xml. Basic is wef/hyperi-wef-subscription-basic.xml.

.PARAMETER LogSizeGB
The ForwardedEvents log's maximum size.

.PARAMETER ReadExistingEvents
Have each host send the matching events it already holds, not only new ones.
Leave it off for a large rollout: every host sends its whole backlog at once.

.PARAMETER SubscriptionPath
Write the subscription XML here and change nothing else.

.EXAMPLE
.\Install-HyperiWecServer.ps1 -Selection Full -LogSizeGB 8
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Full', 'Basic')]
    [string]$Selection = 'Full',

    [ValidateRange(1, 1024)]
    [int]$LogSizeGB = 4,

    [switch]$ReadExistingEvents,

    [string]$SubscriptionPath
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$names = @{ Full = 'hyperi-wef'; Basic = 'hyperi-wef-basic' }
$files = @{ Full = 'hyperi-wef-subscription.xml'; Basic = 'hyperi-wef-subscription-basic.xml' }
$name = $names[$Selection]
# Domain Computers (DC) and Domain Controllers (DD) may read the subscription.
$allowedSources = 'O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;DD)'
# NT SERVICE\WinRM and NT SERVICE\Wecsvc: the collector service runs in its own process and needs WinRM's URLs too.
$urlAcl = 'D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)(A;;GX;;;S-1-5-80-4059739203-877974739-1245631912-527174227-2996563517)'
$stateKey = 'SOFTWARE\HyperI\Wec'

function Invoke-Native {
    param([string]$FilePath, [string[]]$ArgumentList)
    $ErrorActionPreference = 'Continue'
    $output = & $FilePath @ArgumentList 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "$FilePath $($ArgumentList -join ' ') exited $LASTEXITCODE`n$($output -join "`n")" }
    return $output
}

function Format-Step {
    param([string]$Step, [string]$Action)
    [pscustomobject]@{ Step = $Step; Action = $Action }
}

$text = Get-Content -LiteralPath (Join-Path $PSScriptRoot $files[$Selection]) -Raw -Encoding UTF8
$query = $text.Substring($text.IndexOf('<QueryList>')).Trim()
if ($query.Contains(']]>')) { throw "$($files[$Selection]) holds ]]>, which ends the subscription's CDATA section" }

$subscription = @"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>$name</SubscriptionId>
  <SubscriptionType>SourceInitiated</SubscriptionType>
  <Description>HyperI WEF event selection: $($files[$Selection])</Description>
  <Enabled>true</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>MinLatency</ConfigurationMode>
  <Query><![CDATA[
$query
]]></Query>
  <ReadExistingEvents>$(([bool]$ReadExistingEvents).ToString().ToLowerInvariant())</ReadExistingEvents>
  <TransportName>http</TransportName>
  <ContentFormat>RenderedText</ContentFormat>
  <Locale Language="en-US"/>
  <LogFile>ForwardedEvents</LogFile>
  <AllowedSourceNonDomainComputers></AllowedSourceNonDomainComputers>
  <AllowedSourceDomainComputers>$allowedSources</AllowedSourceDomainComputers>
</Subscription>
"@

if ($SubscriptionPath) {
    [IO.File]::WriteAllText($SubscriptionPath, $subscription, (New-Object Text.UTF8Encoding($false)))
    return Format-Step 'Subscription file' "Written to $SubscriptionPath"
}

$wecsvc = Get-Service -Name Wecsvc
if ($wecsvc.Status -ne 'Running' -or $wecsvc.StartType -ne 'Automatic') {
    if ($PSCmdlet.ShouldProcess('Wecsvc', 'Start the Windows Event Collector service, delayed automatic')) {
        Invoke-Native wecutil.exe 'qc', '/q' | Out-Null
        Format-Step 'Collector service' 'Started'
    }
}
else { Format-Step 'Collector service' 'Unchanged' }

$listener = @(Get-ChildItem -Path WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTP' })
if (-not $listener -and $PSCmdlet.ShouldProcess('WinRM', 'Add the HTTP listener on 5985')) {
    Set-WSManQuickConfig -Force | Out-Null
    Format-Step 'WinRM listener' 'Added'
}
elseif ($listener) { Format-Step 'WinRM listener' 'Unchanged' }

$rule = Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP'
if ($rule.Enabled -ne 'True' -and $PSCmdlet.ShouldProcess($rule.DisplayName, 'Enable')) {
    Enable-NetFirewallRule -Name 'WINRM-HTTP-In-TCP'
    Format-Step 'Firewall 5985' 'Enabled'
}
elseif ($rule.Enabled -eq 'True') { Format-Step 'Firewall 5985' 'Unchanged' }

$shown = (Invoke-Native netsh.exe 'http', 'show', 'urlacl', 'url=http://+:5985/wsman/') -join "`n"
if ($shown -notmatch 'S-1-5-80-4059739203' -and $shown -notmatch 'NT SERVICE\\Wecsvc') {
    if ($PSCmdlet.ShouldProcess('http://+:5985/wsman/', 'Let WinRM and Wecsvc share the URL')) {
        $ErrorActionPreference = 'Continue'
        & netsh.exe http delete urlacl url=http://+:5985/wsman/ 2>&1 | Out-Null
        $ErrorActionPreference = 'Stop'
        Invoke-Native netsh.exe 'http', 'add', 'urlacl', 'url=http://+:5985/wsman/', "sddl=$urlAcl" | Out-Null
        Format-Step 'URL ACL' 'Set'
    }
}
else { Format-Step 'URL ACL' 'Unchanged' }

$bytes = [int64]$LogSizeGB * 1GB
$log = Get-WinEvent -ListLog ForwardedEvents
if ($log.MaximumSizeInBytes -ne $bytes -or -not $log.IsEnabled) {
    if ($PSCmdlet.ShouldProcess('ForwardedEvents', "Enable, $LogSizeGB GB")) {
        Invoke-Native wevtutil.exe 'set-log', 'ForwardedEvents', '/enabled:true', "/maxsize:$bytes" | Out-Null
        Format-Step 'ForwardedEvents log' "Set to $LogSizeGB GB"
    }
}
else { Format-Step 'ForwardedEvents log' 'Unchanged' }

$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($subscription))) -replace '-', '' }
finally { $sha.Dispose() }
$hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$state = $hklm.OpenSubKey($stateKey)
$recorded = if ($state) { $state.GetValue($name) } else { $null }
$existing = @(Invoke-Native wecutil.exe 'es') -contains $name

if ($existing -and $recorded -eq $hash) { Format-Step "Subscription $name" 'Unchanged' }
elseif ($PSCmdlet.ShouldProcess($name, $(if ($existing) { 'Replace the subscription' } else { 'Create the subscription' }))) {
    $file = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllText($file, $subscription, (New-Object Text.UTF8Encoding($false)))
        if ($existing) { Invoke-Native wecutil.exe 'ds', $name | Out-Null }
        Invoke-Native wecutil.exe 'cs', $file | Out-Null
    }
    finally { Remove-Item -LiteralPath $file -Force }
    $key = $hklm.CreateSubKey($stateKey)
    $key.SetValue($name, $hash)
    $key.Dispose()
    Format-Step "Subscription $name" $(if ($existing) { 'Replaced' } else { 'Created' })
}
if ($state) { $state.Dispose() }
$hklm.Dispose()
