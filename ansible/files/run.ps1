# Runs one of this repo's scripts and says whether it changed the host.
[CmdletBinding(SupportsShouldProcess)]
param([string]$Path, [hashtable]$Settings, [string]$Mark)

# In check mode nothing was copied. Without the script here, a removal has work to do where its mark is.
if (-not (Test-Path -LiteralPath $Path)) {
    $Ansible.Changed = if ($Settings.Uninstall) { [bool]($Mark -and (Test-Path -LiteralPath $Mark)) } else { $true }
    return
}
# The script alone previews. With the whole session in check mode, Windows' own Get-FileHash returns nothing.
foreach ($scope in 'Local', 'Global') { Set-Variable -Name WhatIfPreference -Value $false -Scope $scope -WhatIf:$false }
# In check mode what is on the console counts as a change, so warnings go in the result.
$out = @(if ($Ansible.CheckMode) { & $Path @Settings -WhatIf 3>&1 } else { & $Path @Settings })
$done = @($out | Where-Object { $_ -isnot [Management.Automation.WarningRecord] })
$Ansible.Result = @($out | ForEach-Object { if ($_ -is [Management.Automation.WarningRecord]) { "Warning: $_" } else { $_ } })
$Ansible.Changed = [bool]@($done | Where-Object { "$($_.Action)" -notmatch '\A(?:Unchanged|NotInstalled)' }).Count
$failed = @($done | Where-Object { "$($_.Action)" -like 'Failed*' } | ForEach-Object { "$($_.Step): $($_.Action)" })
if ($failed) { throw ($failed -join "`n") }
