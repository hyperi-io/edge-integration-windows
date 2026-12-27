<#
.SYNOPSIS
A window over the WEF setup scripts, for people who would rather not type the parameters.

.DESCRIPTION
Pick the collector first: a Windows Server running the Windows Event Collector
service, or a Linux collector such as EdgeStream Hub. The window then shows the
tabs that collector needs: the collector setup or the Linux collector's Kerberos
identity, the group policy objects, and the checks to run before and after.
Each tab collects one script's parameters and runs it, so the window can do
nothing the scripts cannot do headless. Where the AD module or the certificate
stores can answer, the boxes offer what they find, and anything can be typed.
Preview runs with -WhatIf and is on by default.

.PARAMETER NoShow
Build the window and return it without showing it.

.NOTES
A PowerShell port of the C# WEF wizard in DFE/XDR 2.1 (https://github.com/hyperi-io/edge-wef-wizard),
a WPF app on .NET Framework 4.6.1. This window runs in Windows PowerShell 5.1 with nothing to build
or install, and gives up the wizard's styling and its OU browser, which linked the GPOs.
Why: docs/architecture.md.
#>
#Requires -Version 5.1
[CmdletBinding()]
param([switch]$NoShow)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing

# Kinds: Text, Combo (typed or picked from Source), Servers (ticked or typed), Switch, Choice, Number, Path, Manager.
# Modes limits a tab or field to one collector type. When greys a field out unless a choice has a value.
$Tabs = @(
    @{
        Title  = 'Windows collector'
        Script = 'Install-HyperiWecServer.ps1'
        Modes  = @('Windows')
        Intro  = 'Configures the ticked servers over WinRM, or this computer when none is ticked. Needs administrator rights on each.'
        Fields = @(
            @{ Name = 'ComputerName'; Kind = 'Servers'; Label = 'Collectors'; Hint = 'Tick servers, or type more names separated by commas' }
            @{ Name = 'Level'; Kind = 'Choice'; Label = 'Event level'; Default = 'medium'
                Options = [ordered]@{ low = 'Low'; medium = 'Medium'; high = 'High' }
            }
            @{ Name = 'LogSizeGB'; Kind = 'Number'; Label = 'ForwardedEvents log size (GB)'; Default = 4; Minimum = 1; Maximum = 1024 }
            @{ Name = 'ReadExistingEvents'; Kind = 'Switch'; Label = 'Hosts also send the matching events they already hold' }
            @{ Name = 'DnsServerGroup'; Kind = 'Text'; Label = 'DNS server group'; Hint = 'DNS servers that are not domain controllers' }
            @{ Name = 'WebServerGroup'; Kind = 'Text'; Label = 'IIS server group' }
            @{ Name = 'SqlServerGroup'; Kind = 'Text'; Label = 'SQL Server group' }
            @{ Name = 'TlsCheck'; Kind = 'Switch'; Label = 'Collect the hourly TLS check''s results' }
        )
    }
    @{
        Title  = 'Linux collector identity'
        Script = 'New-HyperiCollectorIdentity.ps1'
        Modes  = @('Linux')
        Intro  = 'Creates the AD account, http/ and host/ SPNs and keytab a Linux collector needs for Kerberos.'
        Fields = @(
            @{ Name = 'CollectorFqdn'; Kind = 'Combo'; Source = 'Servers'; Label = 'Collector FQDN'; Required = $true }
            @{ Name = 'AccountName'; Kind = 'Text'; Label = 'Service account'; Default = 'hyperi-wec' }
            @{ Name = 'OrganizationalUnit'; Kind = 'Combo'; Source = 'OUs'; Label = 'OU'; Hint = 'Leave empty for the Users container' }
            @{ Name = 'KeytabPath'; Kind = 'Path'; Label = 'Keytab file'; Default = (Join-Path (Get-Location) 'hosts-wec.keytab') }
            @{ Name = 'SkipPreflight'; Kind = 'Switch'; Label = 'Skip the pre-flight checks' }
        )
    }
    @{
        Title  = 'Group policy'
        Script = 'New-HyperiWefGpo.ps1'
        Modes  = @('Windows', 'Linux')
        Intro  = 'Creates the audit policy and WEF client GPOs in {domain}, and the TLS check GPO if you tick it, unlinked. Linking them is your change-board step.'
        Fields = @(
            @{ Name = 'SubscriptionManager'; Kind = 'Manager'; Label = 'Collector'; Required = $true }
            @{ Name = 'Prefix'; Kind = 'Text'; Label = 'GPO name prefix'; Default = 'HyperI' }
            @{ Name = 'AuditReplication'; Kind = 'Switch'; Label = 'Audit replication rights on the domain at once, for DCSync' }
            @{ Name = 'AuditDirectoryChanges'; Kind = 'Switch'; Label = 'Audit user, group, computer and DNS record changes in AD at once (5136-5141)' }
            @{ Name = 'DomainControllerReaders'; Kind = 'Switch'; Label = 'Let domain controllers forward: add NETWORK SERVICE to the domain''s Event Log Readers' }
            @{ Name = 'TlsCheck'; Kind = 'Switch'; Label = 'Add a third GPO that reports each host''s TLS settings hourly' }
            @{ Name = 'SkipPreflight'; Kind = 'Switch'; Label = 'Skip the pre-flight checks, to stage before the collector is reachable' }
        )
    }
    @{
        Title  = 'Flow test'
        Script = 'Test-HyperiWefFlow.ps1'
        Modes  = @('Windows', 'Linux')
        Intro  = 'Proves events reach the collector from one pilot host before the GPO is linked. The pilot is restored afterwards.'
        Fields = @(
            @{ Name = 'PilotHost'; Kind = 'Combo'; Source = 'Computers'; Label = 'Pilot host'; Default = 'localhost'; Required = $true; Hint = 'localhost runs it on this computer, for a workstation with WinRM off' }
            @{ Name = 'SubscriptionManager'; Kind = 'Manager'; Label = 'Collector'; Required = $true }
            @{ Name = 'SkipCollectorCheck'; Kind = 'Switch'; Label = 'Stop after writing the marker: this computer cannot query the collector'; Modes = @('Linux') }
            @{ Name = 'WaitMinutes'; Kind = 'Number'; Label = 'Wait up to (minutes)'; Default = 10; Minimum = 1; Maximum = 180 }
        )
    }
    @{
        Title  = 'Check'
        Script = 'Test-HyperiWefSetup.ps1'
        Modes  = @('Windows', 'Linux')
        Intro  = 'Checks change nothing.'
        NoPreview = $true
        Fields = @(
            @{ Name = 'Stage'; Kind = 'Choice'; Label = 'Check'; Default = 'Preflight'
                Options = [ordered]@{ Preflight = 'Before rollout, from here'; Collector = 'Windows collectors'; Host = 'After rollout, on this endpoint' }
            }
            @{ Name = 'ComputerName'; Kind = 'Servers'; Label = 'Collectors'; Hint = 'None ticked checks this computer'; When = @{ Field = 'Stage'; Value = 'Collector' } }
            @{ Name = 'SubscriptionManager'; Kind = 'Manager'; Label = 'Collector'; When = @{ Field = 'Stage'; Value = 'Preflight' } }
            @{ Name = 'CollectorFqdn'; Kind = 'Combo'; Source = 'Servers'; Label = 'Linux collector FQDN'; Modes = @('Linux'); Hint = 'Checks its SPNs'; When = @{ Field = 'Stage'; Value = 'Preflight' } }
            @{ Name = 'AccountName'; Kind = 'Text'; Label = 'Linux collector account'; Default = 'hyperi-wec'; Modes = @('Linux'); When = @{ Field = 'Stage'; Value = 'Preflight' } }
            @{ Name = 'Prefix'; Kind = 'Text'; Label = 'GPO name prefix'; Default = 'HyperI'; When = @{ Field = 'Stage'; Value = 'Host' } }
        )
    }
)

function Get-Suggestion {
    # Values to offer in a combo box. Without the AD module or a domain, nothing is offered and the box takes typing.
    param([string]$Source)
    try {
        switch ($Source) {
            'Servers' {
                Import-Module ActiveDirectory -ErrorAction Stop
                return @(Get-ADComputer -Filter "OperatingSystem -like '*Server*'" -Properties DNSHostName -ResultSetSize 500 | ForEach-Object { $_.DNSHostName } | Where-Object { $_ } | Sort-Object)
            }
            'Computers' {
                Import-Module ActiveDirectory -ErrorAction Stop
                return @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties DNSHostName -ResultSetSize 1000 | ForEach-Object { $_.DNSHostName } | Where-Object { $_ } | Sort-Object)
            }
            'OUs' {
                Import-Module ActiveDirectory -ErrorAction Stop
                return @(Get-ADOrganizationalUnit -Filter * -ResultSetSize 500 | ForEach-Object { $_.DistinguishedName } | Sort-Object)
            }
            'IssuerCAs' {
                # Shown as "<subject>  <thumbprint>". The value passed on is the trailing thumbprint.
                # The domain's issuing CAs, from AD, come first. Without any, every CA this computer trusts is offered.
                $issuing = @(try {
                        $config = ([ADSI]'LDAP://RootDSE').configurationNamingContext
                        foreach ($ca in ([ADSI]"LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$config").Children) {
                            foreach ($raw in $ca.Properties['cACertificate']) {
                                $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [byte[]]$raw)
                                "$($cert.GetNameInfo('SimpleName', $false))  $($cert.Thumbprint)"
                            }
                        }
                    }
                    catch { Write-Verbose "No issuing CAs from AD: $_" })
                if ($issuing) { return @($issuing | Sort-Object -Unique) }
                return @(Get-ChildItem -Path Cert:\LocalMachine\Root, Cert:\LocalMachine\CA |
                        Where-Object { $_.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] -and $_.CertificateAuthority } } |
                        Sort-Object Subject -Unique | ForEach-Object { "$($_.GetNameInfo('SimpleName', $false))  $($_.Thumbprint)" })
            }
        }
    }
    catch { return @() }
}

function Get-ManagerValue {
    # Builds the WEF client's subscription manager value from the collector's parts.
    param($Parts)
    $fqdn = $Parts.Fqdn.Text.Trim()
    if (-not $fqdn) { return '' }
    $refresh = [int]$Parts.Refresh.Value
    if ($Parts.Https.Checked -and $Parts.Https.Visible) {
        $thumbprint = if ($Parts.IssuerCA.Text -match '([0-9A-Fa-f]{40})\s*$') { $Matches[1] } else { $Parts.IssuerCA.Text -replace '\s', '' }
        return "Server=https://${fqdn}:5986/wsman/SubscriptionManager/WEC,Refresh=$refresh$(if ($thumbprint) { ",IssuerCA=$thumbprint" })"
    }
    return "Server=http://${fqdn}:5985/wsman/SubscriptionManager/WEC,Refresh=$refresh"
}

function Invoke-Tab {
    # Runs a tab's script with the values entered, and returns what it printed or the error it threw.
    param($Tab, $Controls, [bool]$Preview, [string]$Root, $Manager, [string]$Mode)
    # Defined here because the Run handler calls this after the script's own scope has ended.
    function Get-FieldValue {
        param($Field, $Control, $Manager)
        switch ($Field.Kind) {
            'Switch' { return [bool]$Control.Checked }
            'Choice' { return ($Control.Controls | Where-Object { $_.Checked } | Select-Object -First 1).Tag }
            'Number' { return [int]$Control.Value }
            'Manager' { return & $Manager -Parts $Control }
            'Path' { return $Control.Controls['Value'].Text.Trim() }
            'Servers' {
                $typed = $Control.Controls['Extra'].Text -split '[,;\s]+' | Where-Object { $_ }
                return @(@($Control.Controls['List'].CheckedItems) + @($typed) | Select-Object -Unique)
            }
            default { return $Control.Text.Trim() }
        }
    }


    $arguments = @{}
    $missing = @()
    foreach ($field in $Tab.Fields) {
        if ($field.ContainsKey('Modes') -and $field.Modes -notcontains $Mode) { continue }
        if ($field.ContainsKey('When')) {
            $choice = @($Tab.Fields | Where-Object { $_.Name -eq $field.When.Field })[0]
            if ((Get-FieldValue -Field $choice -Control $Controls[$choice.Name]) -ne $field.When.Value) { continue }
        }
        $value = Get-FieldValue -Field $field -Control $Controls[$field.Name] -Manager $Manager
        if ($field.Kind -eq 'Switch') { if ($value) { $arguments[$field.Name] = $true } }
        elseif ("$value") { $arguments[$field.Name] = $value }
        elseif ($field.ContainsKey('Required')) { $missing += $field.Label }
    }
    if ($missing) { return "Fill in: $($missing -join ', ')" }
    if ($Preview -and -not $Tab.ContainsKey('NoPreview')) { $arguments['WhatIf'] = $true }
    try {
        $results = @(& (Join-Path $Root $Tab.Script) @arguments *>&1)
        # Result objects as a wide wrapped table, so no column is cut short. Everything else as written.
        $rows = @($results | Where-Object { $_.PSObject.TypeNames[0] -eq 'System.Management.Automation.PSCustomObject' })
        $rest = @($results | Where-Object { $_.PSObject.TypeNames[0] -ne 'System.Management.Automation.PSCustomObject' })
        $text = ($rest | Out-String -Width 200) + ($rows | Format-Table -AutoSize -Wrap | Out-String -Width 200)
    }
    catch { $text = "Failed: $($_.Exception.Message)" }
    return $text
}

function Show-Output {
    # Writes the result line by line: Fail and Failed in red, Warn in amber, Pass in green.
    param([Windows.Forms.RichTextBox]$Box, [string]$Text)
    $colours = @{ Fail = [Drawing.Color]::FromArgb(196, 30, 58); Warn = [Drawing.Color]::FromArgb(160, 96, 0); Pass = [Drawing.Color]::FromArgb(0, 120, 90) }
    $Box.Clear()
    $failing = $false
    foreach ($line in ($Text -split "`r?`n")) {
        # The lines under a Failed: heading are its reasons, so they stay red until a blank line.
        if (-not $line.Trim()) { $failing = $false }
        elseif ($line -match '^\s*Failed:') { $failing = $true }
        $Box.SelectionColor = [Drawing.Color]::Black
        if ($failing -or $line -match '\bFail(ed)?\b') { $Box.SelectionColor = $colours.Fail }
        elseif ($line -match '\bWarn\b' -or $line -match '^Fill in:') { $Box.SelectionColor = $colours.Warn }
        elseif ($line -match '\bPass\b') { $Box.SelectionColor = $colours.Pass }
        $Box.AppendText("$line`n")
    }
}

# HyperI brand tokens, from https://graphics.hyperi.io/tokens/tokens.json. Segoe UI is the UI font's Windows fallback.
$Navy = [Drawing.ColorTranslator]::FromHtml('#000647')
$Blue = [Drawing.ColorTranslator]::FromHtml('#2EA4F6')
$Accent = [Drawing.ColorTranslator]::FromHtml('#2DED88')
$Muted = [Drawing.ColorTranslator]::FromHtml('#5B6472')
$Font = New-Object Drawing.Font('Segoe UI', 9.75)
$Small = New-Object Drawing.Font('Segoe UI', 8.25)
$LogoUrl = 'https://graphics.hyperi.io/hyperi-lateral/navy/hyperi-lateral_plate_400w.png'
$IconUrl = 'https://graphics.hyperi.io/hyperi-hound/light/hyperi-hound_square.ico'

function Get-Remote {
    # Brand files stay on the graphics host, never in this repo. Offline, the window goes without them.
    param([string]$Url)
    try {
        $request = [Net.WebRequest]::Create($Url)
        $request.Timeout = 3000
        $response = $request.GetResponse()
        try {
            $buffer = New-Object IO.MemoryStream
            $response.GetResponseStream().CopyTo($buffer)
            $buffer.Position = 0
            return $buffer
        }
        finally { $response.Close() }
    }
    catch { return $null }
}

function Add-Row {
    # One label and control per table row, with an optional grey hint under the control. Returns the row's labels.
    param($Table, [string]$Label, $Control, [string]$Hint)
    $row = $Table.RowCount
    $Table.RowCount += 1
    $text = New-Object Windows.Forms.Label
    $text.Text = $Label
    $text.AutoSize = $true
    $text.Margin = New-Object Windows.Forms.Padding(0, 6, 12, 6)
    $Table.Controls.Add($text, 0, $row)
    $Control.Margin = New-Object Windows.Forms.Padding(0, 3, 0, 3)
    $Table.Controls.Add($Control, 1, $row)
    $labels = @($text)
    if ($Hint) {
        $Table.RowCount += 1
        $note = New-Object Windows.Forms.Label
        $note.Text = $Hint
        $note.AutoSize = $true
        $note.ForeColor = $Muted
        $note.Font = $Small
        $note.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 6)
        $Table.Controls.Add($note, 1, ($row + 1))
        $labels += $note
    }
    return $labels
}

function Get-ChoicePanel {
    param([Collections.IDictionary]$Options, [string]$Default)
    $panel = New-Object Windows.Forms.FlowLayoutPanel
    $panel.AutoSize = $true
    $panel.WrapContents = $false
    foreach ($key in $Options.Keys) {
        $radio = New-Object Windows.Forms.RadioButton
        $radio.Name = $key
        $radio.Text = $Options[$key]
        $radio.Tag = $key
        $radio.AutoSize = $true
        $radio.Checked = ($key -eq $Default)
        $radio.Margin = New-Object Windows.Forms.Padding(0, 3, 18, 3)
        $panel.Controls.Add($radio)
    }
    return $panel
}

function Get-ComboBox {
    param([string]$Source, [string]$Default)
    $combo = New-Object Windows.Forms.ComboBox
    $combo.DropDownStyle = 'DropDown'
    $combo.Dock = 'Fill'
    $combo.AutoCompleteMode = 'SuggestAppend'
    $combo.AutoCompleteSource = 'ListItems'
    foreach ($item in (Get-Suggestion -Source $Source)) { [void]$combo.Items.Add($item) }
    $combo.Text = $Default
    return $combo
}

function Get-ManagerPart {
    # The collector's FQDN, transport, IssuerCA and refresh, with the value they make shown underneath.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Manager', Justification = 'The update closure calls it.')]
    param([Windows.Forms.TableLayoutPanel]$Table, [string]$Label, $Manager)
    $fqdn = Get-ComboBox -Source 'Servers' -Default ''
    $fqdn.Name = 'Fqdn'
    $labels = @(Add-Row -Table $Table -Label "$Label FQDN" -Control $fqdn)
    $transport = Get-ChoicePanel -Options ([ordered]@{ Kerberos = 'Kerberos, HTTP 5985'; Https = 'HTTPS, 5986' }) -Default 'Kerberos'
    $labels += Add-Row -Table $Table -Label 'Transport' -Control $transport
    $issuer = Get-ComboBox -Source 'IssuerCAs' -Default ''
    $labels += Add-Row -Table $Table -Label 'Client certificate CA' -Control $issuer -Hint "The CA that issues the hosts' client certificates. Leave it empty where hosts sign in with Kerberos."
    $refresh = New-Object Windows.Forms.NumericUpDown
    $refresh.Minimum = 10
    $refresh.Maximum = 86400
    $refresh.Value = 60
    $refresh.Width = 90
    $labels += Add-Row -Table $Table -Label 'Refresh (seconds)' -Control $refresh
    $shown = New-Object Windows.Forms.Label
    $shown.Name = 'Sets'
    $shown.AutoSize = $true
    $shown.ForeColor = $Muted
    $shown.Font = New-Object Drawing.Font('Consolas', 8.25)
    $labels += Add-Row -Table $Table -Label 'Sets' -Control $shown

    $parts = [pscustomobject]@{ Fqdn = $fqdn; Https = $transport.Controls['Https']; Kerberos = $transport.Controls['Kerberos']; IssuerCA = $issuer; Refresh = $refresh; Shown = $shown; Inputs = @($fqdn, $transport, $issuer, $refresh); Labels = $labels; IssuerRow = @($issuer) + @($labels[2..3]) }
    $update = {
        $https = $parts.Https.Checked -and $parts.Https.Visible
        foreach ($item in $parts.IssuerRow) { $item.Enabled = $https -and $parts.Fqdn.Enabled }
        $value = & $Manager -Parts $parts
        $parts.Shown.Text = if ($value) { $value } else { '(pick or type the collector FQDN)' }
    }.GetNewClosure()
    $parts | Add-Member -NotePropertyName Update -NotePropertyValue $update
    $fqdn.Add_TextChanged($update)
    $issuer.Add_TextChanged($update)
    $refresh.Add_ValueChanged($update)
    foreach ($radio in $transport.Controls) { $radio.Add_CheckedChanged($update) }
    & $update
    return $parts
}

function Get-PathBox {
    param([string]$Default)
    $panel = New-Object Windows.Forms.TableLayoutPanel
    $panel.ColumnCount = 2
    $panel.RowCount = 1
    [void]$panel.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent', 100)))
    [void]$panel.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('AutoSize')))
    $panel.Dock = 'Fill'
    $panel.AutoSize = $true
    $text = New-Object Windows.Forms.TextBox
    $text.Name = 'Value'
    $text.Text = $Default
    $text.Dock = 'Fill'
    $text.Margin = New-Object Windows.Forms.Padding(0)
    $browse = New-Object Windows.Forms.Button
    $browse.Text = 'Browse...'
    $browse.AutoSize = $true
    $browse.Margin = New-Object Windows.Forms.Padding(6, 0, 0, 0)
    $browse.Tag = $text
    $browse.Add_Click({
            param($button)
            $dialog = New-Object Windows.Forms.SaveFileDialog
            $dialog.Filter = 'Keytab (*.keytab)|*.keytab|All files (*.*)|*.*'
            $dialog.FileName = $button.Tag.Text
            if ($dialog.ShowDialog() -eq 'OK') { $button.Tag.Text = $dialog.FileName }
            $dialog.Dispose()
        })
    $panel.Controls.Add($text, 0, 0)
    $panel.Controls.Add($browse, 1, 0)
    return $panel
}

function Get-ServerPicker {
    # AD servers to tick, plus a box for names AD doesn't list.
    $panel = New-Object Windows.Forms.TableLayoutPanel
    $panel.ColumnCount = 1
    $panel.Dock = 'Fill'
    $panel.AutoSize = $true
    $list = New-Object Windows.Forms.CheckedListBox
    $list.Name = 'List'
    $list.CheckOnClick = $true
    $list.Height = 48
    $list.Dock = 'Fill'
    $list.IntegralHeight = $false
    foreach ($item in (Get-Suggestion -Source 'Servers')) { [void]$list.Items.Add($item) }
    $extra = New-Object Windows.Forms.TextBox
    $extra.Name = 'Extra'
    $extra.Dock = 'Fill'
    $extra.Margin = New-Object Windows.Forms.Padding(0, 4, 0, 0)
    $panel.Controls.Add($list, 0, 0)
    $panel.Controls.Add($extra, 0, 1)
    return $panel
}

function Get-DomainTarget {
    # Where the GPO scripts write: the domain and its PDC emulator.
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domain = Get-ADDomain -ErrorAction Stop
        return "$($domain.DNSRoot) (through $($domain.PDCEmulator))"
    }
    catch { return 'this computer''s domain' }
}

function Get-DeployedGpo {
    # GPOs already named like ours, so the Group policy tab can say so before New-HyperiWefGpo.ps1 refuses to overwrite them.
    param([string]$Prefix)
    try {
        Import-Module GroupPolicy -ErrorAction Stop
        $found = @(Get-GPO -All -ErrorAction Stop | Where-Object { $_.DisplayName -in "$Prefix audit policy", "$Prefix WEF client", "$Prefix TLS check" } | ForEach-Object { $_.DisplayName })
        if ($found) { return "Already in AD: $($found -join ', '). The script stops rather than overwrite one it was asked to create." }
        return "No $Prefix GPOs in AD yet."
    }
    catch { return '' }
}

function Get-Prerequisite {
    # What this window's scripts need on the computer it runs on, each with how to get it.
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $server = (Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -ne 1
    $rsat = if ($server) { 'Install-WindowsFeature ' } else { 'Add-WindowsCapability -Online -Name ' }
    @(
        [pscustomobject]@{ Name = 'Windows PowerShell 5.1'; Ok = $PSVersionTable.PSVersion -ge [version]'5.1'; Hint = 'Install Windows Management Framework 5.1.' }
        [pscustomobject]@{ Name = 'Administrator'; Ok = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); Hint = 'Start PowerShell with Run as administrator.' }
        [pscustomobject]@{ Name = 'Domain member'; Ok = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain; Hint = 'Run from a computer in the domain the hosts are in.' }
        [pscustomobject]@{ Name = 'ActiveDirectory module'; Ok = [bool](Get-Module -ListAvailable -Name ActiveDirectory); Hint = $rsat + $(if ($server) { 'RSAT-AD-PowerShell' } else { 'Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0' }) }
        [pscustomobject]@{ Name = 'GroupPolicy module'; Ok = [bool](Get-Module -ListAvailable -Name GroupPolicy); Hint = $rsat + $(if ($server) { 'GPMC' } else { 'Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0' }) }
    )
}

$form = New-Object Windows.Forms.Form
$form.Text = 'HyperI WEF setup'
$form.Size = New-Object Drawing.Size(980, 970)
$form.MinimumSize = New-Object Drawing.Size(780, 640)
$form.StartPosition = 'CenterScreen'
$form.Font = $Font
$form.Tag = $Tabs
$icon = Get-Remote -Url $IconUrl
if ($icon) { $form.Icon = New-Object Drawing.Icon($icon) }

$banner = New-Object Windows.Forms.Panel
$banner.Dock = 'Top'
$banner.Height = 96
$banner.BackColor = $Navy
$logo = Get-Remote -Url $LogoUrl
if ($logo) {
    $picture = New-Object Windows.Forms.PictureBox
    $picture.Image = [Drawing.Image]::FromStream($logo)
    $picture.SizeMode = 'AutoSize'
    $picture.Location = New-Object Drawing.Point(10, 6)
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
$subtitle.Text = 'Windows Event Forwarding to EdgeStream Hub or a Windows Event Collector'
$subtitle.ForeColor = $Blue
$subtitle.AutoSize = $true
$subtitle.Location = New-Object Drawing.Point(20, 70)
$banner.Controls.Add($subtitle)

$modeBar = New-Object Windows.Forms.FlowLayoutPanel
$modeBar.Name = 'ModeBar'
$modeBar.Dock = 'Top'
$modeBar.AutoSize = $true
$modeBar.Padding = New-Object Windows.Forms.Padding(12, 10, 12, 6)
$modeLabel = New-Object Windows.Forms.Label
$modeLabel.Text = 'Collector'
$modeLabel.Font = New-Object Drawing.Font('Segoe UI Semibold', 9.75)
$modeChoice = Get-ChoicePanel -Options ([ordered]@{ Windows = 'Windows Server (Windows Event Collector)'; Linux = 'EdgeStream Hub or other' }) -Default 'Windows'
$modeChoice.Name = 'Mode'
# Same top and height as the radio buttons, text centred in both, so the baselines line up.
$firstRadio = $modeChoice.Controls[0]
$modeLabel.AutoSize = $false
$modeLabel.TextAlign = 'MiddleLeft'
$modeLabel.Size = New-Object Drawing.Size($modeLabel.PreferredWidth, $firstRadio.PreferredSize.Height)
$modeLabel.Margin = New-Object Windows.Forms.Padding(0, ($modeChoice.Margin.Top + $firstRadio.Margin.Top), 16, 0)
# A radio button draws its text 2 px below centre at 96 DPI. Top padding moves centred text half its size.
$modeLabel.Padding = New-Object Windows.Forms.Padding(0, [int][Math]::Round(4 * $form.DeviceDpi / 96), 0, 0)
$modeBar.Controls.AddRange(@($modeLabel, $modeChoice))

$needs = New-Object Windows.Forms.FlowLayoutPanel
$needs.Name = 'Needs'
$needs.Dock = 'Top'
$needs.AutoSize = $true
$needs.Padding = New-Object Windows.Forms.Padding(12, 0, 12, 6)
$needsLabel = New-Object Windows.Forms.Label
$needsLabel.Text = 'This computer'
$needsLabel.AutoSize = $true
$needsLabel.Font = New-Object Drawing.Font('Segoe UI Semibold', 9.75)
$needsLabel.Margin = New-Object Windows.Forms.Padding(0, 2, 16, 0)
$needs.Controls.Add($needsLabel)
foreach ($item in (Get-Prerequisite)) {
    $status = New-Object Windows.Forms.Label
    $status.Name = "Needs$($item.Name -replace '[^A-Za-z]', '')"
    $status.AutoSize = $true
    $status.Margin = New-Object Windows.Forms.Padding(0, 2, 14, 0)
    $status.Text = if ($item.Ok) { "$($item.Name): OK" } else { "$($item.Name): missing" }
    $status.ForeColor = if ($item.Ok) { [Drawing.Color]::FromArgb(0, 120, 90) } else { [Drawing.Color]::FromArgb(196, 30, 58) }
    if (-not $item.Ok) {
        $tip = New-Object Windows.Forms.ToolTip
        $tip.SetToolTip($status, $item.Hint)
        $status.Cursor = 'Hand'
        $status.Tag = @{ Output = $null; Text = "Fail  $($item.Name): $($item.Hint)" }
    }
    $needs.Controls.Add($status)
}

$output = New-Object Windows.Forms.RichTextBox
$output.Name = 'Output'
$output.ReadOnly = $true
$output.DetectUrls = $false
$output.BackColor = [Drawing.Color]::White
$output.Font = New-Object Drawing.Font('Consolas', 9)
$output.Dock = 'Bottom'
$output.Height = 170

$outputLabel = New-Object Windows.Forms.Label
$outputLabel.Text = 'Output'
$outputLabel.Dock = 'Bottom'
$outputLabel.Height = 24
$outputLabel.Padding = New-Object Windows.Forms.Padding(8, 4, 0, 0)

$tabControl = New-Object Windows.Forms.TabControl
$tabControl.Dock = 'Fill'
$tabControl.Padding = New-Object Drawing.Point(14, 5)
$domainTarget = Get-DomainTarget
$pages = @()
$toggles = @()
$modeParts = @()
foreach ($tab in $Tabs) {
    $page = New-Object Windows.Forms.TabPage($tab.Title)
    $page.Padding = New-Object Windows.Forms.Padding(14, 10, 14, 10)
    $content = New-Object Windows.Forms.Panel
    $content.Name = 'Content'
    $content.Dock = 'Fill'
    $content.AutoScroll = $true

    $table = New-Object Windows.Forms.TableLayoutPanel
    $table.Name = 'Fields'
    $table.Dock = 'Top'
    $table.AutoSize = $true
    $table.ColumnCount = 2
    [void]$table.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Absolute', 220)))
    [void]$table.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent', 100)))

    $intro = New-Object Windows.Forms.Label
    $intro.Text = $tab.Intro -replace '\{domain\}', $domainTarget
    if ($tab.Script -eq 'New-HyperiWefGpo.ps1') {
        $deployed = Get-DeployedGpo -Prefix 'HyperI'
        if ($deployed) { $intro.Text += "`n$deployed" }
    }
    $intro.AutoSize = $true
    $intro.ForeColor = $Muted
    $intro.Margin = New-Object Windows.Forms.Padding(0, 0, 0, 10)
    $table.RowCount = 1
    $table.Controls.Add($intro, 0, 0)
    $table.SetColumnSpan($intro, 2)

    $controls = @{}
    $dependents = @{}
    foreach ($field in $tab.Fields) {
        $kind = if ($field.ContainsKey('Kind')) { $field.Kind } else { 'Text' }
        $hint = if ($field.ContainsKey('Hint')) { $field.Hint } else { '' }
        $default = if ($field.ContainsKey('Default')) { $field.Default } else { '' }
        switch ($kind) {
            'Switch' {
                $control = New-Object Windows.Forms.CheckBox
                $control.Text = $field.Label
                $control.AutoSize = $true
                $control.Margin = New-Object Windows.Forms.Padding(0, 4, 0, 4)
                $table.RowCount += 1
                $table.Controls.Add($control, 1, ($table.RowCount - 1))
                $inputs = @($control); $labels = @()
            }
            'Manager' {
                $control = Get-ManagerPart -Table $table -Label $field.Label -Manager ${function:Get-ManagerValue}
                $inputs = $control.Inputs; $labels = $control.Labels
                $modeParts += $control
            }
            default {
                $control = switch ($kind) {
                    'Choice' { Get-ChoicePanel -Options $field.Options -Default $default }
                    'Combo' { Get-ComboBox -Source $field.Source -Default $default }
                    'Number' {
                        $number = New-Object Windows.Forms.NumericUpDown
                        $number.Minimum = $field.Minimum
                        $number.Maximum = $field.Maximum
                        $number.Value = $default
                        $number.Width = 90
                        $number
                    }
                    'Path' { Get-PathBox -Default $default }
                    'Servers' { Get-ServerPicker }
                    default {
                        $box = New-Object Windows.Forms.TextBox
                        $box.Text = $default
                        $box.Dock = 'Fill'
                        $box
                    }
                }
                $labels = @(Add-Row -Table $table -Label $field.Label -Control $control -Hint $hint)
                $inputs = @($control)
            }
        }
        $controls[$field.Name] = $control
        if ($field.ContainsKey('Modes')) { $field.Rows = @($inputs) + @($labels) }
        if ($field.ContainsKey('When')) {
            $key = $field.When.Field
            if (-not $dependents.ContainsKey($key)) { $dependents[$key] = @() }
            $dependents[$key] += , @{ Value = $field.When.Value; Inputs = $inputs; Labels = $labels; Modes = $(if ($field.ContainsKey('Modes')) { $field.Modes } else { $null }); Manager = if ($kind -eq 'Manager') { $control } else { $null } }
        }
    }

    # A field tied to a choice shows only while that choice is picked, and only for its collector type.
    foreach ($key in $dependents.Keys) {
        $group = $dependents[$key]
        $choice = $controls[$key]
        $toggle = {
            $picked = ($choice.Controls | Where-Object { $_.Checked } | Select-Object -First 1).Tag
            $mode = ($modeChoice.Controls | Where-Object { $_.Checked } | Select-Object -First 1).Tag
            foreach ($entry in $group) {
                $on = $picked -eq $entry.Value -and (-not $entry.Modes -or $entry.Modes -contains $mode)
                foreach ($item in @($entry.Inputs) + @($entry.Labels)) { $item.Visible = $on }
                if ($entry.Manager) { & $entry.Manager.Update }
            }
        }.GetNewClosure()
        foreach ($radio in $choice.Controls) { $radio.Add_CheckedChanged($toggle) }
        $toggles += $toggle
    }

    $footer = New-Object Windows.Forms.FlowLayoutPanel
    $footer.Dock = 'Bottom'
    $footer.AutoSize = $true
    $footer.Padding = New-Object Windows.Forms.Padding(220, 8, 0, 4)
    $run = New-Object Windows.Forms.Button
    $run.Name = 'Run'
    $run.Text = 'Run'
    $run.Size = New-Object Drawing.Size(110, 32)
    $run.FlatStyle = 'Flat'
    $run.FlatAppearance.BorderSize = 0
    $run.BackColor = $Accent
    $run.ForeColor = $Navy
    $run.Font = New-Object Drawing.Font('Segoe UI Semibold', 9.75)
    $preview = New-Object Windows.Forms.CheckBox
    $preview.Name = 'Preview'
    $preview.Text = 'Preview only (-WhatIf): show what would change, change nothing'
    $preview.AutoSize = $true
    $preview.Checked = $true
    $preview.Margin = New-Object Windows.Forms.Padding(14, 8, 0, 0)
    $preview.Visible = -not $tab.ContainsKey('NoPreview')
    $footer.Controls.AddRange(@($run, $preview))
    # The button carries all it needs, because the handler can run after this script's scope has ended.
    $run.Tag = @{ Tab = $tab; Controls = $controls; Form = $form; Output = $output; Preview = $preview; Root = $PSScriptRoot; Invoke = ${function:Invoke-Tab}; Show = ${function:Show-Output}; Manager = ${function:Get-ManagerValue}; Mode = $modeChoice }
    $run.Add_Click({
            param($button)
            $state = $button.Tag
            $mode = ($state.Mode.Controls | Where-Object { $_.Checked } | Select-Object -First 1).Tag
            $state.Form.UseWaitCursor = $true
            $text = & $state.Invoke -Tab $state.Tab -Controls $state.Controls -Preview $state.Preview.Checked -Root $state.Root -Manager $state.Manager -Mode $mode
            & $state.Show -Box $state.Output -Text $text
            $state.Form.UseWaitCursor = $false
        })

    # Docked controls stack in reverse order of adding.
    $content.Controls.Add($table)
    $page.Controls.Add($content)
    $page.Controls.Add($footer)
    $pages += , @{ Page = $page; Tab = $tab }
}

# The collector type decides the tabs, the fields marked for one type, and whether HTTPS is offered.
$applyMode = {
    $mode = ($modeChoice.Controls | Where-Object { $_.Checked } | Select-Object -First 1).Tag
    $tabControl.SuspendLayout()
    $tabControl.TabPages.Clear()
    foreach ($entry in $pages) {
        if ($entry.Tab.Modes -contains $mode) { $tabControl.TabPages.Add($entry.Page) }
        foreach ($field in $entry.Tab.Fields) {
            if ($field.ContainsKey('Modes') -and $field.ContainsKey('Rows')) {
                foreach ($item in $field.Rows) { $item.Visible = $field.Modes -contains $mode }
            }
        }
    }
    foreach ($parts in $modeParts) {
        $parts.Https.Visible = $mode -eq 'Linux'
        if ($mode -ne 'Linux') { $parts.Kerberos.Checked = $true }
        & $parts.Update
    }
    foreach ($toggle in $toggles) { & $toggle }
    $tabControl.ResumeLayout()
}.GetNewClosure()
foreach ($radio in $modeChoice.Controls) { $radio.Add_CheckedChanged($applyMode) }
# Output belongs to the tab that produced it.
$tabControl.Tag = $output
$tabControl.Add_SelectedIndexChanged({ param($tabs) $tabs.Tag.Clear() })
& $applyMode

# A missing prerequisite, clicked, puts its fix in the output pane.
foreach ($status in $needs.Controls) {
    if ($status.Tag -is [hashtable]) {
        $status.Tag.Output = $output
        $status.Tag.Show = ${function:Show-Output}
        $status.Add_Click({ param($label) & $label.Tag.Show -Box $label.Tag.Output -Text $label.Tag.Text })
    }
}
$form.Controls.AddRange(@($tabControl, $needs, $modeBar, $outputLabel, $output, $banner))
if ($NoShow) { return $form }
[void]$form.ShowDialog()
