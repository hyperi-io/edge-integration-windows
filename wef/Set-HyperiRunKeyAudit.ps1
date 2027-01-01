<#
.SYNOPSIS
Audit writes to the HKLM Run and RunOnce keys without changing who can use them.

.DESCRIPTION
Adds a Success audit entry for Set Value and Create Subkey by Authenticated
Users to HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run and RunOnce, so
Security event 4657 records a new autostart entry once the audit policy turns
on Registry auditing. Only the audit entry changes: each key keeps the
permissions Windows gave it. A second run changes nothing.

The audit policy GPO runs it at startup. It needs administrator rights. What each key audited
before goes in HKLM\SOFTWARE\HyperI\RunKeyAudit.

.PARAMETER Uninstall
Put the keys' audit entries back as they were. Where somebody has changed them since, only this
script's own entry goes. A host audits nothing once the policy that set its audit settings is
gone, so where no setting is on it also sets the ones Windows ships with. It changes nothing on
a host that never had that policy and never ran this script.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Uninstall)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# A 32-bit PowerShell sees other keys in place of some of these.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'Run this from the 64-bit PowerShell.' }

$Keys = 'Run', 'RunOnce'
$StateKey = 'SOFTWARE\HyperI\RunKeyAudit'
# The audit policy GPO sets it, as a host audits by that policy before this script first runs.
$PolicyKey = 'SOFTWARE\HyperI\AuditPolicy'
$AuthenticatedUsers = New-Object Security.Principal.SecurityIdentifier('S-1-5-11')
$Rights = [Security.AccessControl.RegistryRights]'SetValue, CreateSubKey'
$Inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit
$Propagation = [Security.AccessControl.PropagationFlags]::None

$rule = New-Object Security.AccessControl.RegistryAuditRule($AuthenticatedUsers, $Rights, $Inheritance, $Propagation, [Security.AccessControl.AuditFlags]::Success)
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')

# What Windows audits as it ships, by subcategory. Its server editions add the last list.
$Success = '{0CCE9210-69AE-11D9-BED3-505054503030}', '{0CCE9216-69AE-11D9-BED3-505054503030}', '{0CCE9217-69AE-11D9-BED3-505054503030}',
'{0CCE921B-69AE-11D9-BED3-505054503030}', '{0CCE922F-69AE-11D9-BED3-505054503030}', '{0CCE9230-69AE-11D9-BED3-505054503030}',
'{0CCE9235-69AE-11D9-BED3-505054503030}', '{0CCE9237-69AE-11D9-BED3-505054503030}'
$Both = '{0CCE9212-69AE-11D9-BED3-505054503030}', '{0CCE9214-69AE-11D9-BED3-505054503030}', '{0CCE9215-69AE-11D9-BED3-505054503030}', '{0CCE9243-69AE-11D9-BED3-505054503030}'
$ServerSuccess = '{0CCE9236-69AE-11D9-BED3-505054503030}', '{0CCE923B-69AE-11D9-BED3-505054503030}', '{0CCE923F-69AE-11D9-BED3-505054503030}',
'{0CCE9240-69AE-11D9-BED3-505054503030}', '{0CCE9242-69AE-11D9-BED3-505054503030}'

function Invoke-AuditPol {
    param([string[]]$ArgumentList)
    $output = & auditpol.exe @ArgumentList
    if ($LASTEXITCODE) { throw "auditpol.exe $($ArgumentList[0]) exited $LASTEXITCODE. $output" }
}

function Get-Audited {
    # What this host audits, each subcategory with 1 for success, 2 for failure or 3 for both. From a backup, as
    # auditpol's words are in the host's language.
    $file = Join-Path ([IO.Path]::GetTempPath()) "hyperi-audit-$([guid]::NewGuid().ToString('N')).csv"
    try {
        Invoke-AuditPol '/backup', "/file:$file"
        return Select-String -LiteralPath $file -Pattern '(\{[0-9a-fA-F-]{36}\}),[^,]*,[^,]*,([1-3])\s*$' | ForEach-Object { "$($_.Matches[0].Groups[1].Value)=$($_.Matches[0].Groups[2].Value)" }
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue -WhatIf:$false }
}

function Reset-AuditPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param()
    # A mark says that a run stopped with some of it done.
    $mark = $machine.OpenSubKey($PolicyKey)
    $halted = $mark -and $mark.GetValue('Restoring')
    if ($mark) { $mark.Dispose() }
    $audited = @(Get-Audited)
    $unchanged = [pscustomobject]@{ Key = 'Audit policy'; Action = 'Unchanged' }
    if ($audited.Count -and -not $halted) { return $unchanged }
    $server = (Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -ne 1
    $one = @($Success) + @(if ($server) { $ServerSuccess })
    $ours = @($one | ForEach-Object { "$_=1" }) + @($Both | ForEach-Object { "$_=3" })
    # Somebody else's, where that run can't have set it.
    if (@($audited | Where-Object { $ours -notcontains $_ }).Count) { return $unchanged }
    if (-not $PSCmdlet.ShouldProcess('Audit policy', 'Set what Windows ships with, as nothing is audited')) { return }
    $mark = $machine.CreateSubKey($PolicyKey)
    try {
        $mark.SetValue('Restoring', 1)
        Invoke-AuditPol '/set', "/subcategory:$($one -join ',')", '/success:enable', '/failure:disable'
        Invoke-AuditPol '/set', "/subcategory:$($Both -join ',')", '/success:enable', '/failure:enable'
        # The audit policy GPO's security setting, which Windows leaves behind.
        $lsa = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Lsa', $true)
        try { $lsa.DeleteValue('SCENoApplyLegacyAuditPolicy', $false) }
        finally { $lsa.Dispose() }
        $mark.DeleteValue('Restoring')
    }
    finally { $mark.Dispose() }
    [pscustomobject]@{ Key = 'Audit policy'; Action = 'Restored' }
}

if ($Uninstall) {
    if (-not ($StateKey, $PolicyKey | Where-Object { Test-Path -LiteralPath "HKLM:\$_" })) { return [pscustomobject]@{ Key = $Keys -join ', '; Action = 'NotInstalled' } }
    $left = 0
    $notes = $machine.OpenSubKey($StateKey, $true)
    try {
        foreach ($name in @(if ($notes) { $notes.GetValueNames() })) {
            $path = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\$name"
            if (-not $PSCmdlet.ShouldProcess($path, 'Put its audit entries back')) { continue }
            $before, $after = $notes.GetValue($name)
            $acl = Get-Acl -Path $path -Audit
            $now = $acl.GetSecurityDescriptorSddlForm('Audit')
            $acl.RemoveAuditRuleSpecific($rule)
            # Windows joined the entry to one of the site's own, which goes back as it was.
            if ($now -ceq $after -and $before -and $acl.GetSecurityDescriptorSddlForm('Audit') -cne $before) { $acl.SetSecurityDescriptorSddlForm($before, 'Audit') }
            if ($acl.GetSecurityDescriptorSddlForm('Audit') -cne $now) {
                Set-Acl -Path $path -AclObject $acl
                [pscustomobject]@{ Key = $name; Action = 'Removed' }
            }
            else { [pscustomobject]@{ Key = $name; Action = 'Forgotten'; Step = $name; Detail = 'Somebody has changed its audit entries since, so they stay' } }
            $notes.DeleteValue($name)
        }
        if ($notes) { $left = $notes.ValueCount }
    }
    finally { if ($notes) { $notes.Dispose() } }
    Reset-AuditPolicy
    if (-not $left -and $PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Remove')) {
        foreach ($key in $StateKey, $PolicyKey) { $machine.DeleteSubKeyTree($key, $false) }
        # The HyperI key goes with the last thing in it.
        $shared = $machine.OpenSubKey('SOFTWARE\HyperI')
        $empty = $shared -and -not ($shared.SubKeyCount + $shared.ValueCount)
        if ($shared) { $shared.Dispose() }
        if ($empty) { $machine.DeleteSubKey('SOFTWARE\HyperI', $false) }
    }
    return
}

# The key also says that this script ran here, where nothing had to change.
if ($PSCmdlet.ShouldProcess("HKLM\$StateKey", 'Create')) { $machine.CreateSubKey($StateKey).Dispose() }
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
    $before = $acl.GetSecurityDescriptorSddlForm('Audit')
    $acl.AddAuditRule($rule)
    if ($PSCmdlet.ShouldProcess($path, 'Add Set Value and Create Subkey auditing')) {
        $notes = $machine.OpenSubKey($StateKey, $true)
        try {
            $notes.SetValue($name, [string[]]@($before, $acl.GetSecurityDescriptorSddlForm('Audit')), 'MultiString')
            Set-Acl -Path $path -AclObject $acl
            # As Windows gives it back, which can be the same list in other words.
            $notes.SetValue($name, [string[]]@($before, (Get-Acl -Path $path -Audit).GetSecurityDescriptorSddlForm('Audit')), 'MultiString')
        }
        finally { $notes.Dispose() }
        [pscustomobject]@{ Key = $name; Action = 'Added' }
    }
}
