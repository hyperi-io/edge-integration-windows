<#
.SYNOPSIS
Audit writes to the HKLM Run and RunOnce keys without changing who can use them.

.DESCRIPTION
Adds a Success audit entry for Set Value and Create Subkey by Authenticated
Users to HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run and RunOnce, so
Security event 4657 records a new autostart entry once the audit policy turns
on Registry auditing. Only the audit entry changes: each key keeps the
permissions Windows gave it. A second run changes nothing.

The audit policy GPO runs it at startup. It needs administrator rights.

.PARAMETER Uninstall
Take away the audit entries this script added. One that was there before it stays.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Uninstall)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$Keys = 'Run', 'RunOnce'
$StateKey = 'SOFTWARE\HyperI\RunKeyAudit'
$AuthenticatedUsers = New-Object Security.Principal.SecurityIdentifier('S-1-5-11')
$Rights = [Security.AccessControl.RegistryRights]'SetValue, CreateSubKey'
$Inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit
$Propagation = [Security.AccessControl.PropagationFlags]::None

$rule = New-Object Security.AccessControl.RegistryAuditRule($AuthenticatedUsers, $Rights, $Inheritance, $Propagation, [Security.AccessControl.AuditFlags]::Success)
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')

if ($Uninstall) {
    $notes = $machine.OpenSubKey($StateKey)
    if (-not $notes) { return [pscustomobject]@{ Key = $Keys -join ', '; Action = 'NotInstalled' } }
    $added = @($notes.GetValueNames())
    $notes.Dispose()
    foreach ($name in $added) {
        $path = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\$name"
        if (-not $PSCmdlet.ShouldProcess($path, 'Remove Set Value and Create Subkey auditing')) { continue }
        $acl = Get-Acl -Path $path -Audit
        $acl.RemoveAuditRuleSpecific($rule)
        Set-Acl -Path $path -AclObject $acl
        [pscustomobject]@{ Key = $name; Action = 'Removed' }
    }
    if ($PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Remove')) {
        $machine.DeleteSubKeyTree($StateKey)
        # The HyperI key goes with the last thing in it.
        $shared = $machine.OpenSubKey('SOFTWARE\HyperI')
        $empty = $shared -and -not ($shared.SubKeyCount + $shared.ValueCount)
        if ($shared) { $shared.Dispose() }
        if ($empty) { $machine.DeleteSubKey('SOFTWARE\HyperI', $false) }
    }
    return
}

foreach ($name in $Keys) {
    $path = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\$name"
    $acl = Get-Acl -Path $path -Audit
    $present = @($acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.IdentityReference -eq $AuthenticatedUsers -and ($_.RegistryRights -band $Rights) -eq $Rights -and
            ($_.AuditFlags -band [Security.AccessControl.AuditFlags]::Success)
        })
    if ($present) {
        [pscustomobject]@{ Key = $name; Action = 'Unchanged' }
        continue
    }
    $acl.AddAuditRule($rule)
    if ($PSCmdlet.ShouldProcess($path, 'Add Set Value and Create Subkey auditing')) {
        $notes = $machine.CreateSubKey($StateKey)
        $notes.SetValue($name, 'Added')
        $notes.Dispose()
        Set-Acl -Path $path -AclObject $acl
        [pscustomobject]@{ Key = $name; Action = 'Added' }
    }
}
