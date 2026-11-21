<#
.SYNOPSIS
Set up Windows Event Collector servers for the HyperI WEF subscription.

.DESCRIPTION
Configures this server, or the servers in -ComputerName over WinRM. On each it
starts the Windows Event Collector service, makes sure WinRM listens on HTTP
5985 with its firewall rule on, lets the collector service share WinRM's URLs,
sizes the ForwardedEvents log, and creates a source-initiated subscription from
a wef/ event selection for Domain Computers and Domain Controllers. Hosts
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
.\Install-HyperiWecServer.ps1 -ComputerName wec1.example.com, wec2.example.com -LogSizeGB 8
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$ComputerName,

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

$text = Get-Content -LiteralPath (Join-Path $PSScriptRoot $files[$Selection]) -Raw -Encoding UTF8
$query = $text.Substring($text.IndexOf('<QueryList>')).Trim()
if ($query.Contains(']]>')) { throw "$($files[$Selection]) holds ]]>, which ends the subscription's CDATA section" }

# Domain Computers (DC) and Domain Controllers (DD) may read the subscription.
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
  <AllowedSourceDomainComputers>O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;DD)</AllowedSourceDomainComputers>
</Subscription>
"@

if ($SubscriptionPath) {
    [IO.File]::WriteAllText($SubscriptionPath, $subscription, (New-Object Text.UTF8Encoding($false)))
    return [pscustomobject]@{ Server = $env:COMPUTERNAME; Step = 'Subscription file'; Action = "Written to $SubscriptionPath" }
}

# Runs on each collector, here or over WinRM, so it takes everything it needs as arguments.
$configure = {
    param([string]$Subscription, [string]$Name, [int64]$Bytes, [bool]$Preview)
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

    $listener = @(Get-ChildItem -Path WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTP' })
    if ($listener) { Format-Step 'WinRM listener' 'Unchanged' }
    else {
        if (-not $Preview) { Set-WSManQuickConfig -Force | Out-Null }
        Format-Step 'WinRM listener' "${verb}Add HTTP 5985"
    }

    $rule = Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP'
    if ("$($rule.Enabled)" -eq 'True') { Format-Step 'Firewall 5985' 'Unchanged' }
    else {
        if (-not $Preview) { Enable-NetFirewallRule -Name 'WINRM-HTTP-In-TCP' }
        Format-Step 'Firewall 5985' "${verb}Enable"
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

    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Subscription))) -replace '-', '' }
    finally { $sha.Dispose() }
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $state = $hklm.OpenSubKey('SOFTWARE\HyperI\Wec')
        $recorded = if ($state) { $state.GetValue($Name) } else { $null }
        # wecutil only answers once the collector service runs, which setup starts above.
        $existing = if ((Get-Service -Name Wecsvc).Status -eq 'Running') { @(Invoke-Native wecutil.exe 'es') -contains $Name } else { $false }
        if ($existing -and $recorded -eq $hash) { Format-Step "Subscription $Name" 'Unchanged' }
        else {
            if (-not $Preview) {
                $file = [IO.Path]::GetTempFileName()
                try {
                    [IO.File]::WriteAllText($file, $Subscription, (New-Object Text.UTF8Encoding($false)))
                    if ($existing) { Invoke-Native wecutil.exe 'ds', $Name | Out-Null }
                    Invoke-Native wecutil.exe 'cs', $file | Out-Null
                }
                finally { Remove-Item -LiteralPath $file -Force }
                $key = $hklm.CreateSubKey('SOFTWARE\HyperI\Wec')
                $key.SetValue($Name, $hash)
                $key.Dispose()
            }
            Format-Step "Subscription $Name" "$verb$(if ($existing) { 'Replace' } else { 'Create' })"
        }
        if ($state) { $state.Dispose() }
    }
    finally { $hklm.Dispose() }
}

$targets = if ($ComputerName) { $ComputerName } else { @($env:COMPUTERNAME) }
$preview = [bool]$WhatIfPreference
foreach ($target in $targets) {
    if (-not $preview -and -not $PSCmdlet.ShouldProcess($target, 'Configure the Windows Event Collector')) { continue }
    $arguments = @($subscription, $name, ([int64]$LogSizeGB * 1GB), $preview)
    try {
        if ($ComputerName) { Invoke-Command -ComputerName $target -ScriptBlock $configure -ArgumentList $arguments | Select-Object Server, Step, Action }
        else { & $configure @arguments }
    }
    catch { [pscustomobject]@{ Server = $target; Step = 'Connect or configure'; Action = "Failed: $($_.Exception.Message)" } }
}
