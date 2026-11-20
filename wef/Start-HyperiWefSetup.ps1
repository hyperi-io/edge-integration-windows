<#
.SYNOPSIS
A window over the WEF setup scripts, for people who would rather not type the parameters.

.DESCRIPTION
One tab per script: the group policy objects, the hub's Kerberos identity, and
the checks to run before and after. Each tab collects that script's parameters and runs it, so
the window can do nothing the scripts cannot do headless. Tick Preview to run
with -WhatIf.

.PARAMETER NoShow
Build the window and return it without showing it.
#>
#Requires -Version 5.1
[CmdletBinding()]
param([switch]$NoShow)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

$Tabs = @(
    @{
        Title  = 'Group policy'
        Script = 'New-HyperiWefGpo.ps1'
        Fields = @(
            @{ Name = 'SubscriptionManager'; Label = 'Subscription manager'; Default = 'Server=http://hub.example.com:5985/wsman/SubscriptionManager/WEC,Refresh=60' }
            @{ Name = 'Prefix'; Label = 'GPO name prefix'; Default = 'HyperI' }
            @{ Name = 'AuditReplication'; Label = 'Audit replication rights on the domain root, for DCSync'; Switch = $true }
            @{ Name = 'SkipPreflight'; Label = 'Skip the pre-flight checks, to stage before the hub is reachable'; Switch = $true }
        )
    }
    @{
        Title  = 'Hub identity'
        Script = 'New-HyperiHubIdentity.ps1'
        Fields = @(
            @{ Name = 'HubFqdn'; Label = 'Hub FQDN'; Default = '' }
            @{ Name = 'AccountName'; Label = 'Service account'; Default = 'hyperi-wec' }
            @{ Name = 'OrganizationalUnit'; Label = 'OU (empty for Users)'; Default = '' }
            @{ Name = 'KeytabPath'; Label = 'Keytab file'; Default = (Join-Path (Get-Location) 'hosts-wec.keytab') }
            @{ Name = 'SkipPreflight'; Label = 'Skip the pre-flight checks'; Switch = $true }
        )
    }
    @{
        Title  = 'Check'
        Script = 'Test-HyperiWefSetup.ps1'
        # Checks change nothing, so the script takes no -WhatIf.
        NoPreview = $true
        Fields = @(
            @{ Name = 'Stage'; Label = 'Preflight, or Host on an endpoint'; Default = 'Preflight' }
            @{ Name = 'SubscriptionManager'; Label = 'Subscription manager'; Default = '' }
            @{ Name = 'HubFqdn'; Label = 'Hub FQDN'; Default = '' }
        )
    }
)

function Invoke-Tab {
    # Runs a tab's script with the values entered, and returns what it printed or the error it threw.
    param($Tab, $Controls, [bool]$Preview, [string]$Root)

    $arguments = @{}
    foreach ($field in $Tab.Fields) {
        $control = $Controls[$field.Name]
        if ($field.ContainsKey('Switch')) { if ($control.Checked) { $arguments[$field.Name] = $true } }
        elseif ($control.Text.Trim()) { $arguments[$field.Name] = $control.Text.Trim() }
    }
    if ($Preview -and -not $Tab.ContainsKey('NoPreview')) { $arguments['WhatIf'] = $true }
    try { $text = & (Join-Path $Root $Tab.Script) @arguments *>&1 | Out-String }
    catch { $text = "Failed: $($_.Exception.Message)" }
    # A WinForms text box breaks lines on CRLF only.
    return ($text -replace "`r?`n", "`r`n")
}

# HyperI brand tokens, from https://graphics.hyperi.io/tokens/tokens.json. Segoe UI is the UI font's Windows fallback.
$Navy = [Drawing.ColorTranslator]::FromHtml('#000647')
$Blue = [Drawing.ColorTranslator]::FromHtml('#2EA4F6')
$Accent = [Drawing.ColorTranslator]::FromHtml('#2DED88')
$Font = New-Object Drawing.Font('Segoe UI', 9.75)
$LogoUrl = 'https://graphics.hyperi.io/product-esh-hyperi/navy/product-esh-hyperi_plate_400w.png'

function Get-Logo {
    # The logo stays on the graphics host, never in this repo. Offline, the banner shows text instead.
    try {
        $request = [Net.WebRequest]::Create($LogoUrl)
        $request.Timeout = 3000
        $response = $request.GetResponse()
        try { return [Drawing.Image]::FromStream($response.GetResponseStream()) } finally { $response.Close() }
    }
    catch { return $null }
}

$form = New-Object Windows.Forms.Form
$form.Text = 'HyperI WEF setup'
$form.Size = New-Object Drawing.Size(940, 600)
$form.StartPosition = 'CenterScreen'
$form.Font = $Font
$form.Tag = $Tabs

$banner = New-Object Windows.Forms.Panel
$banner.Dock = 'Top'
$banner.Height = 92
$banner.BackColor = $Navy
$logo = Get-Logo
if ($logo) {
    $picture = New-Object Windows.Forms.PictureBox
    $picture.Image = $logo
    $picture.SizeMode = 'AutoSize'
    $picture.Location = New-Object Drawing.Point(8, 4)
    $banner.Controls.Add($picture)
}
else {
    $name = New-Object Windows.Forms.Label
    $name.Text = 'HyperI'
    $name.ForeColor = [Drawing.Color]::White
    $name.Font = New-Object Drawing.Font('Segoe UI Semibold', 20)
    $name.AutoSize = $true
    $name.Location = New-Object Drawing.Point(16, 12)
    $banner.Controls.Add($name)
}
$subtitle = New-Object Windows.Forms.Label
$subtitle.Text = 'Windows Event Forwarding to EdgeStream Hub'
$subtitle.ForeColor = $Blue
$subtitle.AutoSize = $true
$subtitle.Location = New-Object Drawing.Point(18, 66)
$banner.Controls.Add($subtitle)

$output = New-Object Windows.Forms.TextBox
$output.Multiline = $true
$output.ScrollBars = 'Vertical'
$output.ReadOnly = $true
$output.Font = New-Object Drawing.Font('Consolas', 9)
$output.Dock = 'Bottom'
$output.Height = 200

$preview = New-Object Windows.Forms.CheckBox
$preview.Text = 'Preview (-WhatIf)'
$preview.Dock = 'Bottom'

$tabControl = New-Object Windows.Forms.TabControl
$tabControl.Dock = 'Fill'
foreach ($tab in $Tabs) {
    $page = New-Object Windows.Forms.TabPage($tab.Title)
    $controls = @{}
    $y = 12
    foreach ($field in $tab.Fields) {
        if ($field.ContainsKey('Switch')) {
            $box = New-Object Windows.Forms.CheckBox
            $box.Text = $field.Label
            $box.Location = New-Object Drawing.Point(12, $y)
            $box.Width = 860
            $controls[$field.Name] = $box
            $page.Controls.Add($box)
        }
        else {
            $label = New-Object Windows.Forms.Label
            $label.Text = $field.Label
            $label.Location = New-Object Drawing.Point(12, ($y + 3))
            $label.Width = 230
            $text = New-Object Windows.Forms.TextBox
            $text.Text = $field.Default
            $text.Location = New-Object Drawing.Point(250, $y)
            $text.Width = 640
            $controls[$field.Name] = $text
            $page.Controls.AddRange(@($label, $text))
        }
        $y += 32
    }
    $run = New-Object Windows.Forms.Button
    $run.Text = 'Run'
    $run.Location = New-Object Drawing.Point(12, ($y + 8))
    $run.Size = New-Object Drawing.Size(110, 32)
    $run.FlatStyle = 'Flat'
    $run.BackColor = $Accent
    $run.ForeColor = $Navy
    # The button carries all it needs, because the handler can run after this script's scope has ended.
    $run.Tag = @{ Tab = $tab; Controls = $controls; Form = $form; Output = $output; Preview = $preview; Root = $PSScriptRoot; Invoke = ${function:Invoke-Tab} }
    $run.Add_Click({
            param($button)
            $state = $button.Tag
            $state.Form.UseWaitCursor = $true
            $state.Output.Text = & $state.Invoke -Tab $state.Tab -Controls $state.Controls -Preview $state.Preview.Checked -Root $state.Root
            $state.Form.UseWaitCursor = $false
        })
    $page.Controls.Add($run)
    $tabControl.TabPages.Add($page)
}

$form.Controls.AddRange(@($tabControl, $preview, $output, $banner))
if ($NoShow) { return $form }
[void]$form.ShowDialog()
