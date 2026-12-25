<#
.SYNOPSIS
Runs the TLS check's judge over every shared test case, its reader over this host, then whole runs.

.DESCRIPTION
Loads the functions and settings of tls/Invoke-HyperiTlsCheck.ps1 without running the check, so the
script needs no test switch of its own. Run elevated on a disposable host: it makes registry keys, a folder and an event log.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester reads Cases at discovery.')]
param()

BeforeDiscovery {
    $Cases = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..\compliance\cases') -Filter *.json | ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
}

BeforeAll {
    $script:CheckPath = Join-Path $PSScriptRoot '..\tls\Invoke-HyperiTlsCheck.ps1'
    $tokens = $null
    $problems = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($script:CheckPath, [ref]$tokens, [ref]$problems)
    if ($problems) { throw "$($problems[0])" }
    $wanted = $ast.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.FunctionDefinitionAst] -or
        ($_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -cmatch '^\$[A-Z]')
    }
    . ([scriptblock]::Create((@('Set-StrictMode -Version 3.0') + @($wanted | ForEach-Object { $_.Extent.Text })) -join "`n"))

    $script:SharedDocument = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\compliance\compliance.json')))
}

Describe 'the shared test cases' {
    It 'finds them' -TestCases @{ Count = @($Cases).Count } { $Count | Should -BeGreaterThan 50 }

    It '<Name>' -TestCases $Cases {
        $case = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText($Path)) -MaxDepth 32
        $given = Invoke-Judge -Scan $case -Shared $script:SharedDocument
        for ($i = 0; $i -lt [Math]::Max($given.Records.Count, $case['records'].Count); $i++) {
            $want = if ($i -lt $case['records'].Count) { ConvertTo-JsonText -Value $case['records'][$i] -Sorted } else { 'no record' }
            $got = if ($i -lt $given.Records.Count) { ConvertTo-JsonText -Value $given.Records[$i] -Sorted } else { 'no record' }
            $got | Should -BeExactly $want -Because "record $($i + 1) of $($case['records'].Count)"
            $got.Length | Should -BeLessOrEqual 7000
        }
        ConvertTo-JsonText -Value $given.State -Sorted | Should -BeExactly (ConvertTo-JsonText -Value $case['state_after'] -Sorted) -Because 'the state it leaves'
    }
}

Describe 'who can write a key' {
    It 'finds "<Found>" in <Sddl>' -TestCases @(
        @{ Sddl = 'O:SYG:SYD:(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)'; Found = '' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;BA)(A;CIIO;KA;;;BU)'; Found = '' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;BA)(D;;KA;;;BU)'; Found = '' }
        @{ Sddl = 'O:BUG:SYD:(A;;KA;;;BA)'; Found = 'S-1-5-32-545' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;BA)(A;;KA;;;BU)'; Found = 'S-1-5-32-545' }
        @{ Sddl = 'O:BAG:SYD:(D;;KA;;;BU)(A;;DC;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;LC;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;SD;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;WD;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;WO;;;AU)'; Found = 'S-1-5-11' }
        @{ Sddl = 'O:BAG:SYD:(A;;GA;;;LS)'; Found = 'S-1-5-19' }
        @{ Sddl = 'O:BAG:SYD:(A;;GW;;;WD)'; Found = 'S-1-1-0' }
        @{ Sddl = 'O:BAG:SYD:(XA;;KA;;;BU;(Member_of {SID(BA)}))'; Found = 'S-1-5-32-545' }
        @{ Sddl = 'O:BAG:SYD:(A;;KA;;;CY)'; Found = 'S-1-5-32-569' }
        @{ Sddl = 'O:BAG:SYD:NO_ACCESS_CONTROL'; Found = 'S-1-1-0' }
        @{ Sddl = 'G:SYD:(A;;KA;;;BA)'; Found = 'no owner' }
    ) {
        @(Get-UntrustedSid -Sddl $Sddl -Mask $KeyWriteMask -Trusted $AdminSids) -join ',' | Should -BeExactly $Found
    }
}

Describe 'the versions a build uses' {
    BeforeAll {
        function Get-TestFact {
            param([int]$Build, [hashtable]$Enabled = @{}, [string]$Problem = '')
            $read = @{}
            foreach ($name in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
                $read[$name] = [pscustomobject]@{ Set = $Enabled.ContainsKey($name); Value = $Enabled[$name]; Problem = $Problem }
            }
            return , @(Get-VersionFact -Target @{ id = 'os-schannel' } -Build $Build -Enabled $read)
        }
    }

    It 'gives build <Build> with <Why> as <Want>' -TestCases @(
        @{ Why = 'nothing set'; Build = 9600; Enabled = @{}; Want = 'default: SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'nothing set'; Build = 17763; Enabled = @{}; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'TLS 1.3 set, which it lacks'; Build = 19045; Enabled = @{ 'TLS 1.3' = 1 }; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'nothing set'; Build = 20348; Enabled = @{}; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3' }
        @{ Why = 'all but TLS 1.3 off'; Build = 26100; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0; 'TLS 1.2' = 0 }; Want = 'registry: TLS 1.3' }
        @{ Why = 'SSL 3.0 on'; Build = 26100; Enabled = @{ 'SSL 3.0' = -1; 'TLS 1.0' = 0; 'TLS 1.1' = 0 }; Want = 'registry: SSL 3.0, TLS 1.2, TLS 1.3' }
        @{ Why = 'nothing set'; Build = 26200; Enabled = @{}; Want = 'default: not_set | default: TLS 1.2, TLS 1.3' }
        @{ Why = 'the older ones off'; Build = 26200; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0 }; Want = 'registry: TLS 1.2, TLS 1.3' }
        @{ Why = 'all off'; Build = 20348; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0; 'TLS 1.2' = 0; 'TLS 1.3' = 0 }; Want = 'registry: off' }
        @{ Why = 'text for a number'; Build = 20348; Enabled = @{ 'TLS 1.0' = '0' }; Want = 'default: error' }
        @{ Why = 'nothing set'; Build = 7601; Enabled = @{}; Want = 'default: not_set' }
    ) {
        $said = foreach ($fact in (Get-TestFact -Build $Build -Enabled $Enabled)) {
            $what = if ($fact.Contains('values')) { $fact['values'] -join ', ' } elseif ($fact.Contains('off')) { 'off' } else { $fact['unreadable'] }
            "$($fact['method']): $what"
        }
        $said -join ' | ' | Should -BeExactly $Want
    }

    It 'says so when others can write a key' {
        (Get-TestFact -Build 20348 -Problem 'untrusted')[0]['unreadable'] | Should -BeExactly 'untrusted'
    }
}

Describe 'this host' {
    BeforeAll {
        $script:Facts = @(Get-SchannelFact -Names $script:SharedDocument['checks']['targets'] -Windows (Get-WindowsVersion))
        function Get-HostFact {
            param([string]$Check)
            return $script:Facts | Where-Object { $_['check'] -ceq $Check }
        }
    }

    It 'has the suites and groups Windows lists' {
        (Get-HostFact -Check 'tls.ciphers')['values'] -join ',' | Should -BeExactly ((Get-TlsCipherSuite).Name -join ',')
        (Get-HostFact -Check 'tls.groups')['values'] -join ',' | Should -BeExactly ((Get-TlsEccCurve) -join ',')
    }

    It 'has signatures, and versions for each side' {
        (Get-HostFact -Check 'tls.signatures')['values'] | Should -Contain 'ECDSA/SHA384'
        Get-HostFact -Check 'tls.versions' | ForEach-Object { $_['target']['role'] } | Should -Be 'server', 'client'
    }

    It 'could be set to every suite it has' {
        $fact = Get-HostFact -Check 'tls.ciphers'
        $fact['values'] | Where-Object { $fact['available'] -cnotcontains $_ } | Should -BeNullOrEmpty
    }

    It 'has a full version, and a name with the release in it' {
        $windows = Get-WindowsVersion
        $update = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
        $windows.Version | Should -BeExactly "10.0.$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber).$update"
        $windows.Name | Should -Match '\AWindows (Server \d{4}|1[01] \w+)\z'
    }

    It 'gives no value from a key others can write, or from one below it' {
        (Read-MachineValue -Path 'SOFTWARE\HyperI-Not-There\Deeper' -Name 'x').Problem | Should -BeExactly ''
        $path = 'HKLM:\SOFTWARE\HyperI-Test-Loose'
        New-Item -Path $path -Value 'x' | Out-Null
        try {
            (Read-MachineValue -Path 'SOFTWARE\HyperI-Test-Loose' -Name '').Value | Should -BeExactly 'x'
            $acl = Get-Acl $path
            $users = [Security.Principal.SecurityIdentifier]'S-1-5-32-545'
            $acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule($users, 'SetValue', 'Allow')))
            Set-Acl $path $acl
            $read = Read-MachineValue -Path 'SOFTWARE\HyperI-Test-Loose' -Name ''
            $read.Problem | Should -BeExactly 'untrusted'
            $read.Value | Should -BeNullOrEmpty
            (Read-MachineValue -Path 'SOFTWARE\HyperI-Test-Loose\Missing' -Name 'x').Problem | Should -BeExactly 'untrusted'
        }
        finally { Remove-Item $path }
    }
}

Describe 'a run' {
    BeforeAll {
        $script:Folder = 'C:\Program Files\HyperI-Test\TlsCheck'
        $script:Log = 'HyperI-Compliance'
        New-Item -ItemType Directory -Path $script:Folder | Out-Null
        Copy-Item -LiteralPath $script:CheckPath, (Join-Path $PSScriptRoot '..\compliance\compliance.json') -Destination $script:Folder
        New-EventLog -LogName $script:Log -Source $script:Log
        New-Item -Path "HKLM:\$StateKey" -Force | Out-Null

        function Invoke-Run {
            # One run in a process of its own, with its exit code and the events it wrote, oldest first.
            param([string[]]$With = @())
            $before = @(Get-WinEvent -LogName $script:Log -ErrorAction SilentlyContinue).Count
            $said = & "$PSHOME\powershell.exe" -NoProfile -NonInteractive -File "$script:Folder\Invoke-HyperiTlsCheck.ps1" @With 2>&1
            $code = $LASTEXITCODE
            $events = @(Get-WinEvent -LogName $script:Log -ErrorAction SilentlyContinue | Sort-Object RecordId | Select-Object -Skip $before)
            return [pscustomobject]@{
                Code    = $code
                Said    = @($said | ForEach-Object { "$_" })
                Events  = $events
                Records = @($events | ForEach-Object { ConvertFrom-JsonText -Text $_.Properties[0].Value })
            }
        }
        function Get-Short {
            param($Run)
            return @($Run.Records | ForEach-Object { if ($_['class_uid'] -eq 6002) { "product $($_['activity_id'])" } else { "$($_['compliance']['control']) $($_['report']['reason'])" } }) -join ', '
        }
        $script:First = Invoke-Run
    }

    AfterAll {
        Remove-EventLog -LogName $script:Log
        Remove-Item -Path "HKLM:\$StateKey" -Recurse
        Remove-Item -LiteralPath (Split-Path $script:Folder) -Recurse -Force
    }

    It 'sends the product and every result at start' {
        $script:First.Said | Should -BeNullOrEmpty
        $script:First.Code | Should -Be 0
        Get-Short -Run $script:First | Should -BeExactly 'product 3, tls.versions start, tls.ciphers start, tls.groups start, tls.signatures start, tls.summary start'
    }

    It 'writes each record as the event''s only text' {
        foreach ($sent in $script:First.Events) {
            $data = @(([xml]$sent.ToXml()).Event.EventData.ChildNodes)
            $data.Count | Should -Be 1
            $data[0].Attributes.Count | Should -Be 0
            $data[0].InnerText | Should -Match '\A\{"activity_id":[ -~]{100,6990}\}\z'
            $sent.Id | Should -Be (ConvertFrom-JsonText -Text $data[0].InnerText)['class_uid']
        }
    }

    It 'names this host and the script it ran' {
        $record = $script:First.Records[1]
        $record['device']['uid'] | Should -BeExactly (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
        $record['device']['hostname'] | Should -Be $env:COMPUTERNAME
        $record['report']['checker_hash'] | Should -Be (Get-FileHash $script:CheckPath).Hash
    }

    It 'sends the summary alone while nothing changes' {
        Get-Short -Run (Invoke-Run) | Should -BeExactly 'tls.summary interval'
    }

    It 'sends a result that changed' {
        $path = "HKLM:\$PolicyKey\$SuiteTable"
        $before = (Get-ItemProperty $path).EccCurves
        try {
            Set-ItemProperty -Path $path -Name EccCurves -Value @('NistP384')
            $run = Invoke-Run
            Get-Short -Run $run | Should -BeExactly 'tls.groups change, tls.summary interval'
            $run.Records[0]['compliance']['status_code'] | Should -BeExactly 'allowed_until'
        }
        finally { Set-ItemProperty -Path $path -Name EccCurves -Value $before }
        Get-Short -Run (Invoke-Run) | Should -BeExactly 'tls.groups change, tls.summary interval'
    }

    It 'prints the records and writes nothing with -Show' {
        $run = Invoke-Run -With '-Show'
        $run.Events.Count | Should -Be 0
        (ConvertFrom-JsonText -Text $run.Said[-1])['compliance']['control'] | Should -BeExactly 'tls.summary'
    }

    It 'takes profile.json, and says so when it is <Why>' -TestCases @(
        @{ Why = 'one that extends a built-in'; Text = '{"schema":1,"name":"ours","version":"7","extends":"cnsa2"}'; Name = 'ours'; Detail = '' }
        @{ Why = 'not JSON'; Text = 'password: hunter2'; Name = 'profile.json'; Detail = 'is not a JSON object' }
        @{ Why = 'a list'; Text = '[1]'; Name = 'profile.json'; Detail = 'is not a JSON object' }
        @{ Why = 'one with a key nothing knows'; Text = '{"schema":1,"name":"ours","version":"7","run":"calc"}'; Name = 'ours'; Detail = 'run is not a key of a profile' }
    ) {
        $path = "$script:Folder\profile.json"
        [IO.File]::WriteAllText($path, $Text)
        try { $summary = (Invoke-Run).Records[-1] }
        finally { Remove-Item -LiteralPath $path }
        $summary['profile']['name'] | Should -BeExactly $Name
        $summary['compliance']['status_detail'] | Should -BeExactly $Detail
        $summary['compliance']['status_code'] | Should -BeExactly $(if ($Detail) { 'profile_error' } else { 'fail' })
    }

    It 'checks nothing while others can change <What>' -TestCases @(
        @{ What = 'the script'; Leaf = 'Invoke-HyperiTlsCheck.ps1' }
        @{ What = 'the lists'; Leaf = 'compliance.json' }
        @{ What = 'its folder'; Leaf = '.' }
        @{ What = 'the folder above'; Leaf = '..' }
    ) {
        $path = [IO.Path]::GetFullPath("$script:Folder\$Leaf")
        $before = Get-Acl -LiteralPath $path
        $loose = Get-Acl -LiteralPath $path
        $users = [Security.Principal.SecurityIdentifier]'S-1-5-32-545'
        $loose.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($users, 'Modify, DeleteSubdirectoriesAndFiles', 'Allow')))
        Set-Acl -LiteralPath $path -AclObject $loose
        try { $run = Invoke-Run }
        finally { Set-Acl -LiteralPath $path -AclObject $before }
        $run.Code | Should -Be 1
        $run.Records.Count | Should -Be 1
        $run.Records[0]['compliance']['status_code'] | Should -BeExactly 'untrusted'
        $run.Records[0]['severity_id'] | Should -Be 4
        $run.Records[0]['report']['checks'] | Should -Be 0
    }

    It 'checks nothing with lists from another version' {
        $path = "$script:Folder\compliance.json"
        $text = [IO.File]::ReadAllText($path)
        [IO.File]::WriteAllText($path, $text + ' ')
        try { $run = Invoke-Run }
        finally { [IO.File]::WriteAllText($path, $text) }
        $run.Code | Should -Be 1
        $run.Records[0]['compliance']['status_detail'] | Should -BeExactly 'compliance.json is not the one this version came with'
    }

    It 'starts again with state that is <Why>' -TestCases @(
        @{ Why = 'not JSON'; Value = 'x' }
        @{ Why = 'from the future'; Value = '{"schema":1,"boot":"2020-01-01T00:00:00Z","full":"2099-01-01T00:00:00Z","results":{}}' }
    ) {
        Set-ItemProperty -Path "HKLM:\$StateKey" -Name 'tls' -Value $Value
        Get-Short -Run (Invoke-Run) | Should -BeLike 'tls.versions start, *, tls.summary start'
        Get-Short -Run (Invoke-Run) | Should -BeExactly 'tls.summary interval'
    }

    It 'says it is running once a day' {
        $key = "HKLM:\$StateKey"
        $kept = ConvertFrom-JsonText -Text (Get-ItemProperty $key).product
        $kept['sent'] = [datetime]::UtcNow.AddHours(-25).ToString($TimeFormat)
        Set-ItemProperty -Path $key -Name 'product' -Value (ConvertTo-JsonText -Value $kept)
        $run = Invoke-Run
        Get-Short -Run $run | Should -BeExactly 'product 99, tls.summary interval'
        $run.Records[0]['message'] | Should -Match '\Aedge-integration-windows \S+ by HyperI is running, https://hyperi\.io/'
    }
}
