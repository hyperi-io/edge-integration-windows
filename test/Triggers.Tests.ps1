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
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester reads Levels at discovery.')]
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
    $script:Triggers = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'triggers.json') -Raw -Encoding UTF8 | ConvertFrom-Json

    function Get-Mark {
        # Short enough for an account's name.
        'hp' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    }

    function Invoke-Program {
        # Runs each program with its arguments and returns what they printed. Most of it is on stderr, which isn't a failure.
        param([object[]]$Commands, [string]$Mark)
        $said = foreach ($command in $Commands) {
            $file, $rest = $command | ForEach-Object { $_.Replace('{marker}', $Mark) }
            # Quoted as a C program reads its command line, which PowerShell 5.1 gets wrong for a quote inside an argument.
            $line = $rest | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"' } else { $_ } }
            $start = New-Object Diagnostics.ProcessStartInfo($file, ($line -join ' '))
            $start.WorkingDirectory = $script:Repo
            $start.UseShellExecute = $false
            $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
            try {
                $process = [Diagnostics.Process]::Start($start)
                # A program that asks a question gets no answer.
                $process.StandardInput.Close()
                $output, $errors = $process.StandardOutput.ReadToEndAsync(), $process.StandardError.ReadToEndAsync()
                if (-not $process.WaitForExit(180000)) { $process.Kill(); "$file ran for 3 minutes and was stopped" }
                # A program it left running can hold these open.
                if ([Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($output, $errors), 5000)) { $output.Result + $errors.Result }
            }
            catch { "$file : $_" }
        }
        ($said -join "`n").Trim()
    }

    function Wait-Defender {
        # Defender's service stops for a while when it updates its own platform.
        $last = (Get-Date).AddMinutes(2)
        do {
            $status = Get-MpComputerStatus -ErrorAction SilentlyContinue
            $service = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
            if (($status -and $status.AMServiceEnabled) -or -not $service -or $service.StartType -eq 'Disabled') { break }
            Start-Sleep -Seconds 2
        } until ((Get-Date) -gt $last)
        $process = Get-CimInstance -ClassName Win32_Process -Filter "Name='MsMpEng.exe'" | Select-Object -First 1
        Write-Information -InformationAction Continue "DEFENDER service $($service.Status), process started $($process.CreationDate), platform $($status.AMProductVersion)"
        $status
    }

    function Test-Need {
        param([object]$Row)
        if (-not $Row.PSObject.Properties['needs']) { return $true }
        foreach ($role in $Row.needs.roles) {
            if ($role -ne 'defender') { throw "triggers.json needs $role, which nothing here looks for" }
            if (-not (Wait-Defender | Where-Object { $_.AMServiceEnabled -and -not $_.IsTamperProtected })) { return $false }
        }
        $true
    }

    function Select-Shown {
        # The events of a row's own time that hold every text it has to show.
        param([object[]]$Events, [object]$Row, [object]$Ran)
        $shows = @(if ($Row.PSObject.Properties['shows']) { $Row.shows })
        # An event with the row's own mark is its, however late Sysmon wrote it.
        $marked = @($shows) -like '*{marker}*'
        $wanted = $shows | ForEach-Object { $_.Replace('{marker}', $Ran.Mark) }
        $Events | Where-Object { $_ -and $_.Time -ge $Ran.From.AddMilliseconds(-50) -and ($marked -or $_.Time -le $Ran.To) } | Where-Object {
            $text = $_.Text
            -not ($wanted | Where-Object { $text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -lt 0 })
        }
    }

    function Read-Event {
        # The events a query selects. They come as text, because an open one keeps its provider's program from being replaced.
        param([Diagnostics.Eventing.Reader.EventLogQuery]$Query, [datetime]$Since)
        $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader($Query)
        try {
            while ($null -ne ($record = $reader.ReadEvent())) {
                try { if ($record.TimeCreated -ge $Since) { [pscustomobject]@{ Time = $record.TimeCreated; Text = [Net.WebUtility]::HtmlDecode($record.ToXml()) } } } finally { $record.Dispose() }
            }
        }
        finally { $reader.Dispose() }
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
        Read-Event $query $Since
    }

    $script:Mark = Get-Mark
    Write-Information -InformationAction Continue (Invoke-Program $script:Triggers.setup $script:Mark)
}

AfterAll {
    Write-Information -InformationAction Continue (Invoke-Program $script:Triggers.cleanup $script:Mark)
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
            if (-not (Test-Need $row)) { continue }
            $mark = Get-Mark
            $from = Get-Date
            $said = Invoke-Program $row.do $mark
            # Defender's service wasn't there to answer.
            if ($said -match '0x800106ba' -and (Test-Need $row)) { $said += "`nagain: " + (Invoke-Program $row.do $mark) }
            # The time a log takes to write an event, as one with no mark of its own counts only before the undo.
            Start-Sleep -Milliseconds $(if ($row.PSObject.Properties['shows'] -and @($row.shows) -like '*{marker}*') { 700 } else { 5000 })
            $to = Get-Date
            if ($row.PSObject.Properties['undo']) { $said += "`nundo: " + (Invoke-Program $row.undo $mark) }
            Write-Information -InformationAction Continue "RAN $([int]((Get-Date) - $from).TotalMilliseconds) ms: $($row.family) $($row.do | ForEach-Object { $_ })"
            $script:Ran[$n] = @{ Mark = $mark; From = $from; To = $to; Said = $said }
        }
        Start-Sleep -Seconds 10
        Write-Information -InformationAction Continue "Ran $($script:Ran.Count) rows in $([int]((Get-Date) - $started).TotalSeconds) s"
        # After an update of its own, Defender can run with its log dead. Any scan it logs is later than its start.
        $defender = Get-CimInstance -ClassName Win32_Process -Filter "Name='MsMpEng.exe'" | Select-Object -First 1
        $last = Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue
        $script:Dead = $defender -and (-not $last -or $last.TimeCreated -lt $defender.CreationDate)
        # A Defender platform update takes its log away for about a second.
        $script:Defender = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; StartTime = $started } -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Time = $_.TimeCreated; Text = [Net.WebUtility]::HtmlDecode($_.ToXml()) }
            })
        $script:Logged = @{}
        foreach ($family in $script:Triggers.rows.family | ForEach-Object { if ($_ -like 'win-*') { $_ } else { 'sysmon' } } | Sort-Object -Unique) {
            $script:Logged[$family] = @(Get-Selected $Level $family $started)
        }
    }

    It '<Name>' -ForEach $Rows {
        if (-not $script:Ran.ContainsKey($Number)) { Set-ItResult -Skipped -Because "this host has no $($Row.needs.roles)"; return }
        $ran = $script:Ran[$Number]
        $source = if ($Row.family -like 'win-*') { $Row.family } else { 'sysmon' }
        $found = @(Select-Shown $script:Logged[$source] $Row $ran)
        # An event the log does hold is the query's fault.
        if (-not $found -and $script:Dead -and $Row.PSObject.Properties['needs'] -and $Row.needs.roles -contains 'defender' -and -not (Select-Shown $script:Defender $Row $ran)) {
            Set-ItResult -Skipped -Because "Defender has logged nothing since it started"
            return
        }
        if ($source -eq 'sysmon') {
            $rules = @($found | ForEach-Object { [regex]::Match($_.Text, "Name='RuleName'>([^<]*)<").Groups[1].Value } | Sort-Object -Unique)
            Write-Information -InformationAction Continue "RULE $($script:Level) $Name -> $($rules -join ' | ')"
            # Above low a broader rule can be first to match, and some events are all logged with no rule's name.
            if ($script:Level -eq 'low') { $found = @($rules | Where-Object { $name = $_; $Row.expect | Where-Object { $name -eq $_ -or $name -like "*rule=$_" } }) }
        }
        $near = @($script:Logged[$source] | Where-Object { $_ -and $_.Time -ge $ran.From.AddMilliseconds(-50) -and $_.Time -le $ran.To })
        $because = "the command said: $($ran.Said)`n$($near.Count) events near it: $(($near | Select-Object -Last 3 | ForEach-Object { $_.Text }) -join "`n")"
        if ($script:Level -in $Row.levels) { $found | Should -Not -BeNullOrEmpty -Because $because } else { $found | Should -BeNullOrEmpty -Because $because }
    }
}
