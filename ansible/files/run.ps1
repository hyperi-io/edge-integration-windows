# Runs one of this repo's scripts and says whether it changed the host.
[CmdletBinding(SupportsShouldProcess)]
param([string]$Path, [hashtable]$Settings, [string[]]$Mark, [bool]$Stale)

# Windows words a preview in the host's language, and the roles look for the English one.
[Threading.Thread]::CurrentThread.CurrentUICulture = 'en-US'
# In check mode nothing was copied, and an older script on the host can't say what the new one would do.
if ($Ansible.CheckMode -and ($Stale -or -not (Test-Path -LiteralPath $Path))) {
    # A removal has work to do where one of its marks is.
    $Ansible.Changed = if ($Settings.Uninstall) { [bool]@($Mark | Where-Object { $_ -and (Test-Path -Path ([Environment]::ExpandEnvironmentVariables($_))) }).Count } else { $true }
    if ($Settings.Uninstall -and -not $Mark) { $Ansible.Result = @("Warning: $(Split-Path -Path $Path -Leaf) isn't on this host, so a preview can't say what the removal deletes.") }
    return
}
# In check mode what is on the console counts as a change, so warnings go in the result.
$out = @(& $Path @Settings 3>&1)
$done = @($out | Where-Object { $_ -isnot [Management.Automation.WarningRecord] })
$Ansible.Result = @($out | ForEach-Object { if ($_ -is [Management.Automation.WarningRecord]) { "Warning: $_" } else { $_ } })
$Ansible.Changed = [bool]@($done | Where-Object { "$($_.Action)" -notmatch '\A(?:Unchanged|NotInstalled)' }).Count
$failed = @($done | Where-Object { "$($_.Action)" -like 'Failed*' } | ForEach-Object { "$($_.Step): $($_.Action)" })
if ($failed) { throw ($failed -join "`n") }
