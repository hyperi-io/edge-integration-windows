<#
.SYNOPSIS
List what one host has in this collector's ForwardedEvents, a JSON line for each event.

.PARAMETER Computer
The host's full name.

.PARAMETER Marker
The text Write-Case.ps1 put in its events. The TLS check's own count without it.
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Computer,

    [Parameter(Mandatory)]
    [string]$Marker
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# Filtered here, as a filtered query against ForwardedEvents has stopped the Event Log service on Server 2025.
$events = try { Get-WinEvent -LogName ForwardedEvents } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
$events | Where-Object { $_.MachineName -eq $Computer } | ForEach-Object {
    [pscustomobject]@{ log = $_.LogName; id = $_.Id; record = $_.RecordId; marked = $_.LogName -eq 'HyperI-Compliance' -or $_.ToXml().Contains($Marker) } | ConvertTo-Json -Compress
}
