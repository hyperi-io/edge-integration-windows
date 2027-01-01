<#
.SYNOPSIS
Do what cases.json lists on this throwaway host, with a marker in each event.

.PARAMETER Marker
Letters and digits that are in no other event.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[a-z0-9]{1,16}$')]
    [string]$Marker
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Invoke-Program {
    # A program's stderr is an error to PowerShell 5.1 under Stop, and whoami.exe writes there here.
    param([string]$Path, [string[]]$Arguments)
    (Start-Process -FilePath $Path -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden).ExitCode
}

if (Invoke-Program eventcreate.exe '/L APPLICATION /T INFORMATION /ID 900 /SO HyperI-WEF-Test', "/D $Marker") { throw 'eventcreate.exe wrote no event' }
# It knows no such argument, and its start is what counts.
Invoke-Program whoami.exe $Marker | Out-Null

New-LocalUser -Name $Marker -NoPassword -Disabled | Out-Null
Remove-LocalUser -Name $Marker

$action = New-ScheduledTaskAction -Execute whoami.exe
Register-ScheduledTask -TaskName $Marker -Action $action | Out-Null
Unregister-ScheduledTask -TaskName $Marker -Confirm:$false

New-Service -Name $Marker -BinaryPathName "$env:SystemRoot\System32\whoami.exe" -StartupType Manual | Out-Null
if (Invoke-Program sc.exe "delete $Marker") { throw "sc.exe didn't delete the service" }

New-NetFirewallRule -Name $Marker -DisplayName $Marker -Direction Inbound -Action Block | Out-Null
Remove-NetFirewallRule -Name $Marker

# PowerShell logs a script block that names one of its suspicious words, with no policy set.
& ([scriptblock]::Create("'$Marker DefineEnum' | Out-Null"))
