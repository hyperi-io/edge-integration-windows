# Removes the folders a role copied its scripts to, then its own folder and the HyperI one over it where they are empty.
[CmdletBinding(SupportsShouldProcess)]
param([string]$Path, [string[]]$Folder)

# A removal copies them there first, so they say nothing about the host.
$Ansible.Changed = $false
foreach ($one in $Folder) {
    $copied = Join-Path $Path $one
    if (Test-Path -LiteralPath $copied) { Remove-Item -LiteralPath $copied -Recurse -Force }
}
$parent = Split-Path -Path $Path
foreach ($one in @($Path) + @($parent | Where-Object { (Split-Path -Path $_ -Leaf) -eq 'HyperI' })) {
    if ((Test-Path -LiteralPath $one) -and -not (Get-ChildItem -LiteralPath $one -Force)) { Remove-Item -LiteralPath $one }
}
