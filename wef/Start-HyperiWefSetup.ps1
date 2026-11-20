<#
.SYNOPSIS
A window over the WEF setup scripts, for people who would rather not type the parameters.

.DESCRIPTION
One tab per script: the group policy objects, the hub's Kerberos identity and a
Windows collector. Each tab collects that script's parameters and runs it, so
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
        )
    }
    @{
        Title  = 'Windows collector'
        Script = 'New-HyperiWecSubscription.ps1'
        Fields = @(
            @{ Name = 'Name'; Label = 'Subscription name'; Default = 'hyperi-wef' }
            @{ Name = 'LogFolder'; Label = 'ForwardedEvents folder (empty to keep)'; Default = '' }
            @{ Name = 'LogSizeGB'; Label = 'ForwardedEvents size (GB)'; Default = '4' }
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
    if ($Preview) { $arguments['WhatIf'] = $true }
    try { return (& (Join-Path $Root $Tab.Script) @arguments *>&1 | Out-String) }
    catch { return "Failed: $($_.Exception.Message)" }
}

$form = New-Object Windows.Forms.Form
$form.Text = 'HyperI WEF setup'
$form.Size = New-Object Drawing.Size(760, 560)
$form.StartPosition = 'CenterScreen'
$form.Tag = $Tabs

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
            $box.Width = 680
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
            $text.Width = 460
            $controls[$field.Name] = $text
            $page.Controls.AddRange(@($label, $text))
        }
        $y += 32
    }
    $run = New-Object Windows.Forms.Button
    $run.Text = 'Run'
    $run.Location = New-Object Drawing.Point(12, ($y + 8))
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

$form.Controls.AddRange(@($tabControl, $preview, $output))
if ($NoShow) { return $form }
[void]$form.ShowDialog()
