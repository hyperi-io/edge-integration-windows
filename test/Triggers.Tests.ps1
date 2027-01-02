<#
.SYNOPSIS
Runs each command in triggers.json and checks that each level logs what it should.

.DESCRIPTION
Runs on a disposable Windows host as administrator: a CI runner or a lab VM. It
installs Sysmon from Microsoft, which accepts the Sysinternals licence terms for
whoever runs it, turns on the auditing the levels need and leaves Sysmon
installed.

Each event is read through the level's own query, the one hosts forward by.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester reads Cases at discovery, and the commands in triggers.json read the rest.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingInvokeExpression', '', Justification = 'The commands come from triggers.json beside this file.')]
param()

BeforeDiscovery {
    $number = 0
    $rows = foreach ($row in (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'triggers.json') -Raw -Encoding UTF8 | ConvertFrom-Json).rows) {
        @{ Number = $number; Name = "$($row.family): $(if ($row.PSObject.Properties['goal']) { $row.goal } else { 'no goal' })"; Row = $row }
        $number++
    }
    $Levels = foreach ($level in 'low', 'medium', 'high') { @{ Level = $level; Rows = $rows } }
}

BeforeAll {
    $script:Repo = Split-Path -Parent $PSScriptRoot
    $wef = Join-Path $script:Repo 'wef'
    $work = Join-Path $env:SystemDrive 'hyperi-triggers'
    $null = New-Item -ItemType Directory -Path $work -Force
    # It has to pass the host's own policy, and net.exe asks a question past 14 characters.
    $password = 'Aa1-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $sysmon = Join-Path $env:SystemRoot $(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'Sysmon64a.exe' } else { 'Sysmon64.exe' })
    $loaded = (& fltmc.exe filters) -join "`n"
    $filterDriver = 'storqosflt', 'bindflt', 'wcifs', 'luafv' | Where-Object { $loaded -match "(?m)^$_\s" } | Select-Object -First 1
    $script:Triggers = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'triggers.json') -Raw -Encoding UTF8 | ConvertFrom-Json

    function Invoke-Text {
        # Runs a command from the file and returns what it printed. Most print to stderr, which isn't a failure.
        param([string]$Text)
        $ErrorActionPreference = 'Continue'
        try { (. ([scriptblock]::Create($Text)) *>&1 | Out-String).Trim() } catch { "$_" }
    }

    function Get-Met {
        param([string]$Need)
        switch ($Need) {
            '' { $true }
            'defender' { [bool](Get-MpComputerStatus -ErrorAction SilentlyContinue | Where-Object { $_.AMServiceEnabled -and -not $_.IsTamperProtected }) }
            default { throw "triggers.json needs $Need, which nothing here looks for" }
        }
    }

    function Get-Selected {
        # The events a family's query, or for a Sysmon rule the whole Sysmon query, selects at a level.
        param([string]$Level, [string]$Family, [datetime]$Since)
        $list = [xml](Get-Content -LiteralPath (Join-Path $script:Repo "wef\hyperi-wef-$Level.xml") -Raw -Encoding UTF8)
        $named = if ($Family -like 'win-*') { $Family } else { 'win-sysmon' }
        $queries = @($list.SelectNodes('//Query') | Where-Object { $_.InnerXml -match "<!-- $named[: ]" })
        if (-not $queries) { return }
        $text = '<QueryList>' + (($queries | ForEach-Object { $_.OuterXml }) -join '') + '</QueryList>'
        $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery($null, 'LogName', $text)
        $query.TolerateQueryErrors = $true
        $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader($query)
        try {
            while ($null -ne ($record = $reader.ReadEvent())) {
                try { if ($record.TimeCreated -ge $Since) { [pscustomobject]@{ Id = $record.Id; Time = $record.TimeCreated; Text = $record.ToXml() } } } finally { $record.Dispose() }
            }
        }
        finally { $reader.Dispose() }
    }

    foreach ($command in $script:Triggers.setup) { Write-Information -InformationAction Continue (Invoke-Text $command) }
}

AfterAll {
    foreach ($command in $script:Triggers.cleanup) { Write-Information -InformationAction Continue (Invoke-Text $command) }
}

Describe 'level <Level>' -ForEach $Levels {
    BeforeAll {
        $script:Level = $Level
        $installed = & (Join-Path $script:Repo 'sysmon\Install-HyperiSysmon.ps1') -Profiles $Level -AttackLabels true -AcceptEula
        Write-Information -InformationAction Continue "Sysmon: $($installed.Action)"
        Start-Sleep -Seconds 5
        $started = Get-Date
        $script:Ran = @{}
        for ($n = 0; $n -lt $script:Triggers.rows.Count; $n++) {
            $row = $script:Triggers.rows[$n]
            $mark = 'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
            $need = if ($row.PSObject.Properties['needs']) { $row.needs } else { '' }
            if (-not (Get-Met $need)) { continue }
            $from = Get-Date
            $said = Invoke-Text $row.do
            # The time a log takes to write an event, as one with no mark of its own counts only before the undo.
            Start-Sleep -Milliseconds $(if (@($row.expect.has) -like '*{mark}*') { 700 } else { 5000 })
            $to = Get-Date
            if ($row.PSObject.Properties['undo']) { $said += "`nundo: " + (Invoke-Text $row.undo) }
            Write-Information -InformationAction Continue "RAN $([int]((Get-Date) - $from).TotalMilliseconds) ms: $($row.do)"
            $script:Ran[$n] = @{ Mark = $mark; From = $from; To = $to; Said = $said }
        }
        Start-Sleep -Seconds 10
        Write-Information -InformationAction Continue "Ran $($script:Ran.Count) rows in $([int]((Get-Date) - $started).TotalSeconds) s"
        # After an update of its own, Defender can run with its log dead. Any scan it logs is later than its start.
        $defender = Get-CimInstance -ClassName Win32_Process -Filter "Name='MsMpEng.exe'" | Select-Object -First 1
        $last = Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue
        $script:Dead = $defender -and (-not $last -or $last.TimeCreated -lt $defender.CreationDate)
        $script:Defender = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; StartTime = $started } -ErrorAction SilentlyContinue | Select-Object -Property Id, TimeCreated)
        $script:Logged = @{}
        foreach ($family in $script:Triggers.rows.family | ForEach-Object { if ($_ -like 'win-*') { $_ } else { 'sysmon' } } | Sort-Object -Unique) {
            $script:Logged[$family] = @(Get-Selected $Level $family $started)
        }
    }

    It '<Name>' -ForEach $Rows {
        if (-not $script:Ran.ContainsKey($Number)) { Set-ItResult -Skipped -Because "this host has no $($Row.needs)"; return }
        $ran = $script:Ran[$Number]
        $has = @($Row.expect.has | Where-Object { $_ } | ForEach-Object { $_.Replace('{mark}', $ran.Mark).Replace('{filterDriver}', "$filterDriver") })
        # An event with the row's own mark is its, however late Sysmon wrote it.
        $marked = @($Row.expect.has) -like '*{mark}*'
        $source = if ($Row.family -like 'win-*') { $Row.family } else { 'sysmon' }
        $near = @($script:Logged[$source] | Where-Object { $_.Id -in $Row.expect.id -and $_.Time -ge $ran.From.AddMilliseconds(-50) -and ($marked -or $_.Time -le $ran.To) })
        $found = @($near | Where-Object { $text = [Net.WebUtility]::HtmlDecode($_.Text); -not ($has | Where-Object { $text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -lt 0 }) })
        # An event the log does hold is the query's fault.
        $held = @($script:Defender | Where-Object { $_.Id -in $Row.expect.id -and $_.TimeCreated -ge $ran.From.AddMilliseconds(-50) })
        if (-not $found -and -not $held -and $script:Dead -and $Row.PSObject.Properties['needs'] -and $Row.needs -eq 'defender') {
            Set-ItResult -Skipped -Because "Defender has logged nothing since it started"
            return
        }
        if ($source -eq 'sysmon') {
            $rules = @($found | ForEach-Object { [regex]::Match($_.Text, "Name='RuleName'>([^<]*)<").Groups[1].Value } | Sort-Object -Unique)
            Write-Information -InformationAction Continue "RULE $($script:Level) $Name -> $($rules -join ' | ')"
            # Above low a broader rule can be first to match, and some events are all logged with no rule's name.
            if ($script:Level -eq 'low') { $found = @($rules | Where-Object { $_ -eq $Row.family -or $_ -like "*rule=$($Row.family)" }) }
        }
        $because = "the command said: $($ran.Said)`n$($near.Count) events $($Row.expect.id) near it: $(($near | Select-Object -First 3 | ForEach-Object { $_.Text }) -join "`n")"
        if ($script:Level -in $Row.levels) { $found | Should -Not -BeNullOrEmpty -Because $because } else { $found | Should -BeNullOrEmpty -Because $because }
    }
}
