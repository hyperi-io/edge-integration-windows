<#
.SYNOPSIS
Save a picture of each tab of Start-HyperiWefSetup.ps1, before and after a preview run.

.PARAMETER OutputFolder
Where the PNG files go.
#>
#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputFolder)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Save-Window {
    param($Form, [string]$Path)
    [Windows.Forms.Application]::DoEvents()
    $bitmap = New-Object Drawing.Bitmap($Form.Width, $Form.Height)
    try {
        $Form.DrawToBitmap($bitmap, (New-Object Drawing.Rectangle(0, 0, $Form.Width, $Form.Height)))
        $bitmap.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
    }
    finally { $bitmap.Dispose() }
}

New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
$form = & (Join-Path $PSScriptRoot '..\wef\Start-HyperiWefSetup.ps1') -NoShow
$form.Show()
try {
    $tabs = $form.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] }
    $preview = $form.Controls | Where-Object { $_ -is [Windows.Forms.CheckBox] }
    $preview.Checked = $true
    for ($i = 0; $i -lt $tabs.TabPages.Count; $i++) {
        $tabs.SelectedIndex = $i
        $slug = ($tabs.TabPages[$i].Text -replace '[^A-Za-z]+', '-').ToLowerInvariant()
        Save-Window -Form $form -Path (Join-Path $OutputFolder "$($i + 1)-$slug.png")
        $run = $tabs.TabPages[$i].Controls | Where-Object { $_ -is [Windows.Forms.Button] }
        $run.PerformClick()
        Save-Window -Form $form -Path (Join-Path $OutputFolder "$($i + 1)-$slug-preview.png")
    }
}
finally {
    $form.Close()
    $form.Dispose()
}
Get-ChildItem -LiteralPath $OutputFolder -Filter *.png | Select-Object Name, Length
