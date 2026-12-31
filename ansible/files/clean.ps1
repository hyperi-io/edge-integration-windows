# Removes a role's own folder of installers, and the HyperI folder over it once that is empty.
[CmdletBinding(SupportsShouldProcess)]
param([string]$Path)

# A removal copies them there first, so they say nothing about the host.
$Ansible.Changed = $false
if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force }
$parent = Split-Path -Path $Path
if ((Split-Path -Path $parent -Leaf) -eq 'HyperI' -and (Test-Path -LiteralPath $parent) -and -not (Get-ChildItem -LiteralPath $parent -Force)) { Remove-Item -LiteralPath $parent }
