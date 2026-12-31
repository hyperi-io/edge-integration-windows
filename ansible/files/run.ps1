# Runs one of this repo's scripts and says whether it changed the host.
[CmdletBinding(SupportsShouldProcess)]
param([string]$Path, [hashtable]$Settings, [string]$Mark)

# In check mode nothing was copied. Without the script here, a removal has work to do where its mark is.
if (-not (Test-Path -LiteralPath $Path)) {
    $Ansible.Changed = if ($Settings.Uninstall) { [bool]($Mark -and (Test-Path -LiteralPath $Mark)) } else { $true }
    return
}
$done = @(& $Path @Settings)
$Ansible.Result = $done
$Ansible.Changed = [bool]@($done | Where-Object { "$($_.Action)" -notmatch '\A(?:Unchanged|NotInstalled)' }).Count
$failed = @($done | Where-Object { "$($_.Action)" -like 'Failed*' } | ForEach-Object { "$($_.Step): $($_.Action)" })
if ($failed) { throw ($failed -join "`n") }
