# Runs one of this repo's scripts and says whether it changed the host.
[CmdletBinding(SupportsShouldProcess)]
param([string]$Path, [hashtable]$Settings, [string]$Mark)

# Windows words a preview in the host's language, and the roles look for the English one.
[Threading.Thread]::CurrentThread.CurrentUICulture = 'en-US'
# In check mode nothing was copied. Without the script here, a removal has work to do where its mark is.
if (-not (Test-Path -LiteralPath $Path)) {
    $Ansible.Changed = if ($Settings.Uninstall) { [bool]($Mark -and (Test-Path -LiteralPath $Mark)) } else { $true }
    return
}
# In check mode what is on the console counts as a change, so warnings go in the result.
$out = @(if ($Ansible.CheckMode) { & $Path @Settings 3>&1 } else { & $Path @Settings })
$done = @($out | Where-Object { $_ -isnot [Management.Automation.WarningRecord] })
$Ansible.Result = @($out | ForEach-Object { if ($_ -is [Management.Automation.WarningRecord]) { "Warning: $_" } else { $_ } })
$Ansible.Changed = [bool]@($done | Where-Object { "$($_.Action)" -notmatch '\A(?:Unchanged|NotInstalled)' }).Count
$failed = @($done | Where-Object { "$($_.Action)" -like 'Failed*' } | ForEach-Object { "$($_.Step): $($_.Action)" })
if ($failed) { throw ($failed -join "`n") }
