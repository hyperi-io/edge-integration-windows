<#
.SYNOPSIS
Save a picture of each tab of Start-HyperiWefSetup.ps1 for both collector types, before and after a preview run.

.PARAMETER OutputFolder
Where the PNG files go.
#>
#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputFolder)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Save-Window {
    # Copies the window from the screen, because DrawToBitmap leaves rich text boxes blank.
    param($Form, [string]$Path)
    $Form.Activate()
    $Form.Refresh()
    [Windows.Forms.Application]::DoEvents()
    $bounds = $Form.Bounds
    $bitmap = New-Object Drawing.Bitmap($bounds.Width, $bounds.Height)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        try { $graphics.CopyFromScreen($bounds.Location, [Drawing.Point]::Empty, $bounds.Size) }
        catch { $Form.DrawToBitmap($bitmap, (New-Object Drawing.Rectangle(0, 0, $bounds.Width, $bounds.Height))) }
        $bitmap.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
$form = & (Join-Path $PSScriptRoot '..\wef\Start-HyperiWefSetup.ps1') -NoShow
$form.TopMost = $true
$form.Show()
try {
    $tabs = $form.Controls | Where-Object { $_ -is [Windows.Forms.TabControl] }
    $shot = 0
    foreach ($mode in 'Windows', 'Linux') {
        $form.Controls.Find($mode, $true)[0].Checked = $true
        for ($i = 0; $i -lt $tabs.TabPages.Count; $i++) {
            $tabs.SelectedIndex = $i
            $page = $tabs.TabPages[$i]
            $shot += 1
            $slug = "$shot-$($mode.ToLowerInvariant())-" + ($page.Text -replace '[^A-Za-z]+', '-').ToLowerInvariant()
            foreach ($fqdn in $page.Controls.Find('Fqdn', $true)) { $fqdn.Text = 'wec.example.com' }
            Save-Window -Form $form -Path (Join-Path $OutputFolder "$slug.png")
            $page.Controls.Find('Run', $true)[0].PerformClick()
            Save-Window -Form $form -Path (Join-Path $OutputFolder "$slug-run.png")
        }
    }
}
finally {
    $form.Close()
    $form.Dispose()
}
Get-ChildItem -LiteralPath $OutputFolder -Filter *.png | Select-Object Name, Length
# A Run click can leave a native command's exit code behind. The pictures are the result.
exit 0
