<#
.SYNOPSIS
Set up a Windows Event Collector host with a source-initiated subscription from our event selection.

.DESCRIPTION
For sites that collect on a Windows server before EdgeStream Hub. Turns on the
WinRM listener clients push to, configures the Windows Event Collector service, creates the subscription, or replaces one of the
same name, from a selection file in wef\, and sets where ForwardedEvents is stored
and how large it grows.

Clients find the collector through the WEF client GPO (New-HyperiWefGpo.ps1)
pointed at this host.

.PARAMETER Name
The subscription name.

.PARAMETER SelectionPath
The event selection, a QueryList: wef\hyperi-wef-subscription.xml by default.

.PARAMETER LogFolder
The folder for ForwardedEvents.evtx. Empty leaves the location as it is.

.PARAMETER LogSizeGB
The most ForwardedEvents may hold before it overwrites the oldest events.

.PARAMETER AllowedSources
Which computers may subscribe, as an SDDL string. The default is Domain Computers
and Domain Controllers.

.EXAMPLE
.\New-HyperiWecSubscription.ps1 -LogFolder D:\Logs -LogSizeGB 60
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Name = 'hyperi-wef',

    [string]$SelectionPath = (Join-Path $PSScriptRoot 'hyperi-wef-subscription.xml'),

    [string]$LogFolder,

    [ValidateRange(1, 1024)]
    [int]$LogSizeGB = 4,

    [string]$AllowedSources = 'O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;DD)'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# NT SERVICE\WinRM and NT SERVICE\Wecsvc, which both listen under /wsman/ on a collector.
$UrlAclSddl = 'D:(A;;GX;;;S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970)(A;;GX;;;S-1-5-80-4059739203-877974739-1245631912-527174227-2996563517)'

function Invoke-Native {
    # Runs a Windows tool and throws on a non-zero exit, with its output.
    param([string]$FilePath, [string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $output = & $FilePath @Arguments 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "$FilePath $($Arguments -join ' ') exited $LASTEXITCODE`n$($output -join "`n")" }
    return $output
}

function New-SubscriptionXml {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds a document in memory.')]
    param([string]$SubscriptionName, [string]$QueryList, [string]$Sources)

    $ns = 'http://schemas.microsoft.com/2006/03/windows/events/subscription'
    $document = New-Object Xml.XmlDocument
    $root = $document.AppendChild($document.CreateElement('Subscription', $ns))
    $values = [ordered]@{
        SubscriptionId    = $SubscriptionName
        SubscriptionType  = 'SourceInitiated'
        Description       = 'Event selection from edge-integration-windows'
        Enabled           = 'true'
        Uri               = 'http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog'
        ConfigurationMode = 'MinLatency'
    }
    foreach ($key in $values.Keys) { [void]$root.AppendChild($document.CreateElement($key, $ns)).AppendChild($document.CreateTextNode($values[$key])) }
    $query = $root.AppendChild($document.CreateElement('Query', $ns))
    [void]$query.AppendChild($document.CreateCDataSection($QueryList))
    # Events (XML) rather than RenderedText: rendered message text is localized, the XML is not.
    $tail = [ordered]@{
        ReadExistingEvents           = 'true'
        TransportName                = 'http'
        ContentFormat                = 'Events'
        LogFile                      = 'ForwardedEvents'
        AllowedSourceDomainComputers = $Sources
    }
    foreach ($key in $tail.Keys) { [void]$root.AppendChild($document.CreateElement($key, $ns)).AppendChild($document.CreateTextNode($tail[$key])) }
    return $document
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated session.'
}

$selection = New-Object Xml.XmlDocument
$selection.Load((Resolve-Path -LiteralPath $SelectionPath).Path)
if ($selection.DocumentElement.LocalName -ne 'QueryList') { throw "$SelectionPath is not a QueryList." }
$subscription = New-SubscriptionXml -SubscriptionName $Name -QueryList $selection.DocumentElement.OuterXml -Sources $AllowedSources

if ($PSCmdlet.ShouldProcess('Windows Event Collector', 'Configure')) {
    # Clients push to the collector over WinRM, so the collector needs a listener. The clients need none.
    Invoke-Native -FilePath winrm.cmd -Arguments 'quickconfig', '-quiet' | Out-Null
    Invoke-Native -FilePath wecutil.exe -Arguments 'qc', '/q' | Out-Null
    foreach ($scheme in 'http://+:5985/wsman/', 'https://+:5986/wsman/') {
        $ErrorActionPreference = 'Continue'
        & netsh.exe http delete urlacl "url=$scheme" 2>&1 | Out-Null
        $ErrorActionPreference = 'Stop'
        Invoke-Native -FilePath netsh.exe -Arguments 'http', 'add', 'urlacl', "url=$scheme", "sddl=$UrlAclSddl" | Out-Null
    }
}

if ($PSCmdlet.ShouldProcess($Name, 'Create subscription')) {
    $existing = Invoke-Native -FilePath wecutil.exe -Arguments 'es'
    if ($existing -contains $Name) { Invoke-Native -FilePath wecutil.exe -Arguments 'ds', $Name | Out-Null }
    $file = Join-Path ([IO.Path]::GetTempPath()) ("hyperi-subscription-" + [IO.Path]::GetRandomFileName() + '.xml')
    try {
        $subscription.Save($file)
        $ErrorActionPreference = 'Continue'
        $created = & wecutil.exe cs $file 2>&1 | ForEach-Object { "$_" }
        $exit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($exit -ne 0) {
            # wecutil gr says why a saved subscription is not active.
            $state = & wecutil.exe gr $Name 2>&1 | ForEach-Object { "$_" }
            throw "wecutil cs exited $exit`n$($created -join "`n")`n$($state -join "`n")"
        }
    }
    finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
}

$logArguments = @('sl', 'ForwardedEvents', "/ms:$([int64]$LogSizeGB * 1GB)")
if ($LogFolder) {
    New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
    $logArguments += "/lfn:$(Join-Path (Resolve-Path -LiteralPath $LogFolder).Path 'ForwardedEvents.evtx')"
}
if ($PSCmdlet.ShouldProcess('ForwardedEvents', 'Set location and size')) {
    Invoke-Native -FilePath wevtutil.exe -Arguments $logArguments | Out-Null
}

[pscustomobject]@{
    Subscription = $Name
    Queries      = @($selection.DocumentElement.ChildNodes | Where-Object { $_.LocalName -eq 'Query' }).Count
    LogFile      = ((Invoke-Native -FilePath wevtutil.exe -Arguments 'gl', 'ForwardedEvents') -match '^\s*(logFileName|maxSize):') -join '; '
}
