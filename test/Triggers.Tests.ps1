<#
.SYNOPSIS
Runs a command for each event query and Sysmon rule, and checks that hosts log and forward it.

.DESCRIPTION
Runs on a disposable Windows host as administrator: a CI runner or a lab VM. It
installs Sysmon from Microsoft, which accepts the Sysinternals licence terms for
whoever runs it, turns on the auditing the levels need and leaves Sysmon
installed.

The commands for event queries are in shared/tests/triggers/windows.json and run once.
Those for Sysmon rules are in triggers.json and run at each level. Each event is read
through our own query, the one hosts forward by.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester reads Levels and Queries at discovery.')]
param()

BeforeDiscovery {
    $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\shared\tests\triggers\windows.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    # By name, as Windows keeps using the sign-in win-shares-opened makes, which can't open win-admin-shares-opened's share.
    $Queries = foreach ($row in $shared.rows | Sort-Object -Property family) { @{ Name = "$($row.family): $(if ($row.PSObject.Properties['goal']) { $row.goal } else { 'no goal' })"; Row = $row } }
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
            $there = switch ($role) {
                'defender' { [bool](Wait-Defender | Where-Object { $_.AMServiceEnabled }) }
                # Tamper protection lets nobody change a setting.
                'defender-unlocked' { [bool](Wait-Defender | Where-Object { $_.AMServiceEnabled -and -not $_.IsTamperProtected }) }
                # GitHub's image queues each crash report and logs no 1001.
                'crash-reports' { (Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting').GetValue('ForceQueue') -ne 1 }
                'sshd' { [bool](Get-Service -Name sshd -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }) }
                # WinRM runs with no listener on a host that only forwards.
                'winrm' { (Get-Service -Name WinRM).Status -eq 'Running' -and (Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener\*') }
                default { throw "A row needs $role, which nothing here looks for" }
            }
            if (-not $there) { return $false }
        }
        $true
    }

    function Test-DeadLog {
        # After an update of its own, Defender can run with its log dead. Any scan it logs is later than its start.
        param([object]$Row, [object]$Ran)
        # An event the log does hold is the query's fault.
        $held = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; StartTime = $Ran.From } -ErrorAction SilentlyContinue | ForEach-Object {
            [pscustomobject]@{ Time = $_.TimeCreated; Text = [Net.WebUtility]::HtmlDecode($_.ToXml()) }
        }
        if (Select-Shown $held $Row $Ran) { return $false }
        $defender = Get-CimInstance -ClassName Win32_Process -Filter "Name='MsMpEng.exe'" | Select-Object -First 1
        $last = Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue
        $defender -and (-not $last -or $last.TimeCreated -lt $defender.CreationDate)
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
        param([Diagnostics.Eventing.Reader.EventLogQuery]$Query, [datetime]$Since, [bool]$OneLog)
        $Query.ReverseDirection = $true
        $reader = New-Object Diagnostics.Eventing.Reader.EventLogReader($Query)
        try {
            while ($null -ne ($record = $reader.ReadEvent())) {
                try {
                    if ($record.TimeCreated -ge $Since) { [pscustomobject]@{ Time = $record.TimeCreated; Text = [Net.WebUtility]::HtmlDecode($record.ToXml()) } }
                    # Newest first, log by log.
                    elseif ($OneLog) { return }
                }
                finally { $record.Dispose() }
            }
        }
        finally { $reader.Dispose() }
    }

    function Get-Selected {
        # The events one of our queries selects, from the first event list that has it.
        param([string]$Family, [datetime]$Since, [string]$List = '*')
        foreach ($path in (Get-ChildItem -Path (Join-Path $script:Repo "wef\hyperi-wef-$List.xml")).FullName) {
            $queries = @(([xml](Get-Content -LiteralPath $path -Raw -Encoding UTF8)).SelectNodes('//Query') | Where-Object { $_.InnerXml -match "<!-- $Family[: ]" })
            if (-not $queries) { continue }
            $text = '<QueryList>' + (($queries | ForEach-Object { $_.OuterXml }) -join '') + '</QueryList>'
            $query = New-Object Diagnostics.Eventing.Reader.EventLogQuery($null, 'LogName', $text)
            $query.TolerateQueryErrors = $true
            return Read-Event $query $Since (@($queries | ForEach-Object { $_.SelectNodes("Select").Path } | Sort-Object -Unique).Count -eq 1)
        }
        throw "No event list has $Family"
    }

    $script:Mark = Get-Mark
    Write-Information -InformationAction Continue (Invoke-Program $script:Triggers.setup $script:Mark)
}

AfterAll {
    Write-Information -InformationAction Continue (Invoke-Program $script:Triggers.cleanup $script:Mark)
}

Describe 'each event query' {
    It '<Name>' -ForEach $Queries {
        if (-not (Test-Need $Row)) { Set-ItResult -Skipped -Because "this host has no $($Row.needs.roles)"; return }
        # GitHub's windows-11-arm runner goes away for good some minutes after Defender finds malware and the rest of these rows run.
        if ($Row.family -eq 'win-defender-detections' -and $env:RUNNER_ARCH -eq 'ARM64') { Set-ItResult -Skipped -Because 'this runner stops once Defender has found malware on it'; return }
        $mark = Get-Mark
        # An event log's times are finer than the clock's.
        Start-Sleep -Milliseconds 100
        $from = Get-Date
        $said = Invoke-Program $Row.do $mark
        # Defender's service wasn't there to answer.
        if ($said -match '0x800106ba' -and (Test-Need $Row)) { $said += "`nagain: " + (Invoke-Program $Row.do $mark) }
        try {
            $last = (Get-Date).AddSeconds(30)
            do {
                Start-Sleep -Seconds 1
                $ran = @{ Mark = $mark; From = $from; To = Get-Date }
                $missing = @($Row.expect | Where-Object { -not (Select-Shown (Get-Selected $_ $from) $Row $ran) })
            } while ($missing -and (Get-Date) -lt $last)
        }
        finally { if ($Row.PSObject.Properties['undo']) { $said += "`nundo: " + (Invoke-Program $Row.undo $mark) } }
        Write-Information -InformationAction Continue "RAN $([int]((Get-Date) - $from).TotalMilliseconds) ms: $Name"
        if ($missing -and $Row.PSObject.Properties['needs'] -and "$($Row.needs.roles)" -like '*defender*' -and (Test-DeadLog $Row $ran)) {
            Set-ItResult -Skipped -Because "Defender has logged nothing since it started"
            return
        }
        $missing | Should -BeNullOrEmpty -Because "the command said: $said"
    }
}

Describe 'level <Level>' -ForEach $Levels {
    BeforeAll {
        $script:Level = $Level
        $loading = Get-Date
        $installed = & (Join-Path $script:Repo 'sysmon\Install-HyperiSysmon.ps1') -Profiles $Level -AttackLabels true -AcceptEula
        Write-Information -InformationAction Continue "Sysmon: $($installed.Action)"
        # Sysmon logs event 16 once it has the rules, and can run without them for some seconds after. Every level names a whoami start.
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            if ($clock.Elapsed.TotalSeconds -gt 90) { throw "Sysmon ran without the rules of $Level for 90 s" }
            $asked = Get-Date
            $null = & "$env:SystemRoot\System32\whoami.exe"
            Start-Sleep -Seconds 3
            $log = @(Get-Selected 'win-sysmon' $loading $Level)
            $loaded = $installed.Action -in 'Unchanged', 'Recorded' -or ($log | Where-Object { $_.Time -lt $asked -and $_.Text -match $installed.ConfigHash })
            $named = $log | Where-Object { $_.Time -ge $asked -and $_.Text -match 'rule=' -and $_.Text -match 'whoami\.exe' }
        } until ($loaded -and $named)
        Write-Information -InformationAction Continue "Sysmon had its rules after $([int]$clock.Elapsed.TotalSeconds) s"
        $started = Get-Date
        $script:Ran = @{}
        for ($n = 0; $n -lt $script:Triggers.rows.Count; $n++) {
            $row = $script:Triggers.rows[$n]
            $mark = Get-Mark
            $from = Get-Date
            $said = Invoke-Program $row.do $mark
            # The time a log takes to write an event, as one with no mark of its own counts only before the undo.
            Start-Sleep -Milliseconds $(if ($row.PSObject.Properties['shows'] -and @($row.shows) -like '*{marker}*') { 700 } else { 5000 })
            $to = Get-Date
            if ($row.PSObject.Properties['undo']) { $said += "`nundo: " + (Invoke-Program $row.undo $mark) }
            Write-Information -InformationAction Continue "RAN $([int]((Get-Date) - $from).TotalMilliseconds) ms: $($row.family) $($row.do | ForEach-Object { $_ })"
            $script:Ran[$n] = @{ Mark = $mark; From = $from; To = $to; Said = $said }
        }
        Start-Sleep -Seconds 10
        Write-Information -InformationAction Continue "Ran $($script:Ran.Count) rows in $([int]((Get-Date) - $started).TotalSeconds) s"
        $script:Logged = @(Get-Selected 'win-sysmon' $started $Level)
    }

    It '<Name>' -ForEach $Rows {
        $ran = $script:Ran[$Number]
        $found = @(Select-Shown $script:Logged $Row $ran)
        $rules = @($found | ForEach-Object { [regex]::Match($_.Text, "Name='RuleName'>([^<]*)<").Groups[1].Value } | Sort-Object -Unique)
        Write-Information -InformationAction Continue "RULE $($script:Level) $Name -> $($rules -join ' | ')"
        # Above low a broader rule can be first to match, and some events are all logged with no rule's name.
        if ($script:Level -eq 'low') { $found = @($rules | Where-Object { $name = $_; $Row.expect | Where-Object { $name -eq $_ -or $name -like "*rule=$_" } }) }
        $near = @($script:Logged | Where-Object { $_ -and $_.Time -ge $ran.From.AddMilliseconds(-50) -and $_.Time -le $ran.To })
        $because = "the command said: $($ran.Said)`n$($near.Count) events near it: $(($near | Select-Object -First 3 | ForEach-Object { $_.Text }) -join "`n")"
        if ($script:Level -in $Row.levels) { $found | Should -Not -BeNullOrEmpty -Because $because } else { $found | Should -BeNullOrEmpty -Because $because }
    }
}
