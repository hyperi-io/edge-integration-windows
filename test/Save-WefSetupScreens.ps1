<#
.SYNOPSIS
Save a picture of each tab of Start-HyperiWefSetup.ps1 for both collector types, before and after a preview run.

.PARAMETER OutputFolder
Where the PNG files go. Crops for the docs go in its crops folder: the header bars,
each tab's fields, and the output after each run.
#>
#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputFolder)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Save-Window {
    # Copies the window, or the screen area of the given controls, because DrawToBitmap leaves rich text boxes blank.
    param($Form, [string]$Path, [Windows.Forms.Control[]]$Control)
    $Form.Activate()
    $Form.Refresh()
    [Windows.Forms.Application]::DoEvents()
    $bounds = $Form.Bounds
    if ($Control) {
        $bounds = $Control[0].RectangleToScreen($Control[0].ClientRectangle)
        foreach ($item in $Control) { $bounds = [Drawing.Rectangle]::Union($bounds, $item.RectangleToScreen($item.ClientRectangle)) }
    }
    $bitmap = New-Object Drawing.Bitmap($bounds.Width, $bounds.Height)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        try { $graphics.CopyFromScreen($bounds.Location, [Drawing.Point]::Empty, $bounds.Size) }
        catch { $Form.DrawToBitmap($bitmap, (New-Object Drawing.Rectangle(0, 0, $bounds.Width, $bounds.Height))) }
        if ($Control) {
            # Drop the empty rows a fixed-height panel leaves below its last control.
            $graphics.Dispose()
            $background = $bitmap.GetPixel(0, $bitmap.Height - 1)
            $last = $bitmap.Height - 1
            while ($last -gt 0 -and -not (@(0..($bitmap.Width - 1) | Where-Object { $bitmap.GetPixel($_, $last) -ne $background }).Count)) { $last-- }
            $trimmed = $bitmap.Clone((New-Object Drawing.Rectangle(0, 0, $bitmap.Width, [Math]::Min($bitmap.Height, $last + 8))), $bitmap.PixelFormat)
            $bitmap.Dispose()
            $bitmap = $trimmed
        }
        $bitmap.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
$crops = Join-Path $OutputFolder 'crops'
New-Item -ItemType Directory -Path $crops -Force | Out-Null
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
            if ($i -eq 0) { Save-Window -Form $form -Path (Join-Path $crops "$($mode.ToLowerInvariant())-header.png") -Control @($form.Controls.Find('ModeBar', $true)[0], $form.Controls.Find('Needs', $true)[0]) }
            Save-Window -Form $form -Path (Join-Path $crops "$slug-fields.png") -Control @($page.Controls.Find('Content', $true)[0])
            $page.Controls.Find('Run', $true)[0].PerformClick()
            Save-Window -Form $form -Path (Join-Path $OutputFolder "$slug-run.png")
            # The window's own pane is too low for a whole run.
            $output = $form.Controls.Find('Output', $true)[0]
            $height = $output.Height
            $output.Height = 420
            Save-Window -Form $form -Path (Join-Path $crops "$slug-output.png") -Control @($output)
            $output.Height = $height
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
