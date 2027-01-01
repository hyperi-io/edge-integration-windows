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
    # A case with a "checks" key is for a site's own checks, which are not read on Windows.
    $Cases = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..\shared\compliance\cases') -Filter *.json |
            Where-Object { -not (Select-String -LiteralPath $_.FullName -Pattern '^  "checks": ' -Quiet) } | ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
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

    $script:SharedDocument = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\shared\compliance\compliance.json')))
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

Describe 'text that only looks like a name' {
    It 'gives <Want> for <Why>' -TestCases @(
        @{ Why = 'the name itself'; Group = 'MLKEM1024'; Available = $null; Want = 'met' }
        @{ Why = 'a soft hyphen in it'; Group = "MLKEM1024$([char]0xAD)"; Available = $null; Want = 'missing' }
        @{ Why = 'a NUL in it'; Group = "MLKEM1024$([char]0)"; Available = $null; Want = 'missing' }
        @{ Why = 'one this version lacks'; Group = 'MLKEM1024'; Available = @("MLKEM1024$([char]0xAD)"); Want = 'version_limit' }
    ) {
        $case = ConvertFrom-JsonText -Text ([IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\shared\compliance\cases\met-strict.json'))) -MaxDepth 32
        $fact = $case['facts'] | Where-Object { $_['check'] -ceq 'tls.groups' }
        $fact['values'] = @($Group)
        if ($Available) { $fact['available'] = $Available }
        $given = Invoke-Judge -Scan $case -Shared $script:SharedDocument
        ($given.Records | Where-Object { $_['compliance']['control'] -ceq 'tls.groups' })['compliance']['status_code'] | Should -BeExactly $Want
    }

    It 'takes no profile key with a soft hyphen in it' {
        $document = ConvertFrom-JsonText -Text "{`"schema`":1.0,`"name`":`"ours`",`"version`":`"1`",`"extends`":`"cnsa2`",`"groups$([char]0xAD)`":`"x25519`"}"
        { Read-Profile -Document $document -BuiltIn $script:SharedDocument['profiles'] -SharedNames $script:SharedDocument['names'] } | Should -Throw 'groups[?] is not a key of a profile'
        [void]$document.Remove("groups$([char]0xAD)")
        (Read-Profile -Document $document -BuiltIn $script:SharedDocument['profiles'] -SharedNames $script:SharedDocument['names']).Name | Should -BeExactly 'ours'
    }

    It 'takes a copy of a built-in profile with schema 1.0' {
        $copy = ConvertFrom-JsonText -Text (ConvertTo-JsonText -Value $script:SharedDocument['profiles']['cnsa2'])
        $copy['schema'] = [decimal]'1.0'
        (Read-Profile -Document $copy -BuiltIn $script:SharedDocument['profiles'] -SharedNames $script:SharedDocument['names']).Name | Should -BeExactly 'cnsa2'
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
            param([int]$Build, [hashtable]$Enabled = @{}, [hashtable]$Off = @{}, [string]$Problem = '')
            $read = @{}
            foreach ($name in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
                $read["$name Enabled"] = [pscustomobject]@{ Set = $Enabled.ContainsKey($name); Value = $Enabled[$name]; Problem = $Problem }
                $read["$name DisabledByDefault"] = [pscustomobject]@{ Set = $Off.ContainsKey($name); Value = $Off[$name]; Problem = $Problem }
            }
            return , @(Get-VersionFact -Target @{ id = 'os-schannel' } -Build $Build -Settings $read)
        }
    }

    It 'gives build <Build> with <Why> as <Want>' -TestCases @(
        @{ Why = 'nothing set'; Build = 9600; Enabled = @{}; Want = 'default: SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'nothing set'; Build = 17763; Enabled = @{}; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'TLS 1.3 set, which it lacks'; Build = 19045; Enabled = @{ 'TLS 1.3' = 1 }; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2' }
        @{ Why = 'nothing set'; Build = 20348; Enabled = @{}; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3' }
        @{ Why = 'nothing set'; Build = 26100; Enabled = @{}; Want = 'default: TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3' }
        @{ Why = 'the older ones DisabledByDefault'; Build = 26100; Enabled = @{}; Off = @{ 'TLS 1.0' = 1; 'TLS 1.1' = 1 }; Want = 'registry: TLS 1.2, TLS 1.3' }
        @{ Why = 'one both Enabled and DisabledByDefault'; Build = 26100; Enabled = @{ 'TLS 1.0' = 1 }; Off = @{ 'TLS 1.0' = 1 }; Want = 'registry: TLS 1.1, TLS 1.2, TLS 1.3' }
        @{ Why = 'DisabledByDefault = 0 on one that Enabled = 0 turns off'; Build = 26100; Enabled = @{ 'TLS 1.0' = 0 }; Off = @{ 'TLS 1.0' = 0 }; Want = 'registry: TLS 1.1, TLS 1.2, TLS 1.3' }
        @{ Why = 'DisabledByDefault = 0 on one that is off when unset'; Build = 26100; Enabled = @{}; Off = @{ 'SSL 3.0' = 0 }; Want = 'registry: SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3' }
        @{ Why = 'the older ones DisabledByDefault'; Build = 26200; Enabled = @{}; Off = @{ 'TLS 1.0' = 1; 'TLS 1.1' = 1 }; Want = 'registry: TLS 1.2, TLS 1.3' }
        @{ Why = 'all but TLS 1.3 off'; Build = 26100; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0; 'TLS 1.2' = 0 }; Want = 'registry: TLS 1.3' }
        @{ Why = 'SSL 3.0 on'; Build = 26100; Enabled = @{ 'SSL 3.0' = -1; 'TLS 1.0' = 0; 'TLS 1.1' = 0 }; Want = 'registry: SSL 3.0, TLS 1.2, TLS 1.3' }
        @{ Why = 'nothing set'; Build = 26200; Enabled = @{}; Want = 'default: not_set | default: TLS 1.2, TLS 1.3' }
        @{ Why = 'the older ones off'; Build = 26200; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0 }; Want = 'registry: TLS 1.2, TLS 1.3' }
        @{ Why = 'all off'; Build = 20348; Enabled = @{ 'TLS 1.0' = 0; 'TLS 1.1' = 0; 'TLS 1.2' = 0; 'TLS 1.3' = 0 }; Want = 'registry: off' }
        @{ Why = 'text for a number'; Build = 20348; Enabled = @{ 'TLS 1.0' = '0' }; Want = 'default: error' }
        @{ Why = 'nothing set'; Build = 7601; Enabled = @{}; Want = 'default: not_set' }
    ) {
        $turnedOff = Get-Variable -Name Off -ValueOnly -ErrorAction SilentlyContinue
        if (-not $turnedOff) { $turnedOff = @{} }
        $said = foreach ($fact in (Get-TestFact -Build $Build -Enabled $Enabled -Off $turnedOff)) {
            $what = if ($fact.Contains('values')) { $fact['values'] -join ', ' } elseif ($fact.Contains('off')) { 'off' } else { $fact['unreadable'] }
            "$($fact['method']): $what"
        }
        $said -join ' | ' | Should -BeExactly $Want
    }

    It 'says so when others can write a key' {
        (Get-TestFact -Build 20348 -Problem 'untrusted')[0]['unreadable'] | Should -BeExactly 'untrusted'
    }
}

Describe 'a list in the registry' {
    It 'reads <Why>' -TestCases @(
        @{ Why = 'the one text of a policy'; Value = 'TLS_A, TLS_B,,TLS_C'; Want = 'TLS_A|TLS_B|TLS_C' }
        @{ Why = 'the texts Windows keeps'; Value = [string[]]('TLS_A', 'TLS_B'); Want = 'TLS_A|TLS_B' }
        @{ Why = 'an empty text as no names'; Value = ''; Want = '' }
    ) {
        (Split-NameList -Value $Value) -join '|' | Should -BeExactly $Want
    }

    It 'has no names for a number' { Split-NameList -Value 1 | Should -BeNullOrEmpty }

    It 'is too large before it is split' {
        Mock Read-MachineValue { [pscustomobject]@{ Set = $true; Value = 'x,' * 70000; Problem = '' } }
        Mock Split-NameList { throw 'split' }
        (Get-ListFact -Names @{ 'os-schannel' = 'Windows default' } -Version '10.0' -Check 'tls.ciphers' -Table $SuiteTable -Name 'Functions')['unreadable'] | Should -BeExactly 'too_large'
    }
}

Describe 'when a host started' {
    It 'is <What> with <Why>' -TestCases @(
        @{ Why = 'an uptime that grew with the clock'; What = 'the same'; Up = 3675; At = '2026-12-25T01:00:00Z' }
        @{ Why = 'a clock 20 seconds out'; What = 'the same'; Up = 3695; At = '2026-12-25T01:00:00Z' }
        @{ Why = 'an uptime that fell'; What = 'new'; Up = 70; At = '2026-12-25T01:00:00Z' }
        @{ Why = 'a second start soon after, with a longer uptime'; What = 'new'; Up = 80; At = '2026-12-25T00:01:40Z' }
        @{ Why = 'a saved time that is no date'; What = 'new'; Up = 3700; At = '2026-12-25T01:00:00Z'; Saved = '2026-13-01T00:00:00Z' }
    ) {
        $savedAt = Get-Variable -Name Saved -ValueOnly -ErrorAction SilentlyContinue
        if (-not $savedAt) { $savedAt = '2026-12-25T00:00:00Z' }
        $before = [ordered]@{ id = '2026-12-24T23:58:45Z'; up = 75; at = $savedAt }
        $boot = Get-Boot -Before $before -Now (ConvertTo-UtcTime -Text $At) -Up $Up
        ($boot['id'] -ceq $before['id']) | Should -Be ($What -eq 'the same')
        $boot['up'], $boot['at'] | Should -Be $Up, $At
    }
}

Describe 'a run in the same second as the last' {
    It 'waits for the next one' {
        $last = Format-Time -Time ([datetime]::UtcNow)
        Format-Time -Time (Get-RunTime -Before @{ at = $last }) | Should -BeGreaterThan $last
        Get-RunTime -Before 'not saved by us' | Should -BeOfType [datetime]
    }
}

Describe 'a run that stops with an error' {
    It 'sends one record, with none of the error in it' {
        Mock Read-TrustedFile { throw 'hunter2' }
        $run = Invoke-TlsCheck -ScriptPath $script:CheckPath -ProfileName 'cnsa2' -IntervalSeconds 3600 -WarningAction SilentlyContinue
        $run.Failed | Should -BeTrue
        $run.State.Count | Should -Be 0
        $run.Records.Count | Should -Be 1
        $run.Records[0]['severity_id'], $run.Records[0]['compliance']['status_code'], $run.Records[0]['compliance']['status_detail'] | Should -Be 4, 'error', 'the check stopped on an error (RuntimeException)'
        ConvertTo-JsonText -Value $run.Records[0] | Should -Not -Match 'hunter2'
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
        # A build with no published default for TLS 1.0 and 1.1 has a second fact for each side, which says so.
        Get-HostFact -Check 'tls.versions' | ForEach-Object { $_['target']['role'] } | Select-Object -Unique | Should -Be 'server', 'client'
    }

    It 'reads the <Role> side of a version from its own key' -TestCases @(
        @{ Role = 'Server'; Other = 'client' }
        @{ Role = 'Client'; Other = 'server' }
    ) {
        $path = "HKLM:\$SchannelKey\Protocols\TLS 1.1\$Role"
        $made = -not (Test-Path $path)
        if ($made) { New-Item $path -Force | Out-Null }
        $before = (Get-Item $path).GetValue('Enabled')
        try {
            $seen = foreach ($value in 1, 0) {
                Set-ItemProperty -Path $path -Name 'Enabled' -Value $value -Type DWord
                $read = @(Get-SchannelFact -Names $script:SharedDocument['checks']['targets'] -Windows (Get-WindowsVersion)) | Where-Object { $_['check'] -ceq 'tls.versions' -and $_.Contains('values') }
                [pscustomobject]@{
                    Own   = ($read | Where-Object { $_['target']['role'] -ceq $Role.ToLowerInvariant() })['values'] -contains 'TLS 1.1'
                    Other = ($read | Where-Object { $_['target']['role'] -ceq $Other })['values'] -join ','
                }
            }
        }
        finally {
            if ($made) { Remove-Item $path }
            elseif ($null -eq $before) { Remove-ItemProperty -Path $path -Name 'Enabled' }
            else { Set-ItemProperty -Path $path -Name 'Enabled' -Value $before -Type DWord }
        }
        $seen.Own | Should -Be $true, $false
        $seen[0].Other | Should -BeExactly $seen[1].Other
    }

    It 'could be set to every suite it has' {
        $fact = Get-HostFact -Check 'tls.ciphers'
        $fact['values'] | Where-Object { $fact['available'] -cnotcontains $_ } | Should -BeNullOrEmpty
    }

    It 'has a full version, and a name with the release in it' {
        $windows = Get-WindowsVersion
        $update = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
        $windows.Version | Should -BeExactly "10.0.$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber).$update"
        $windows.Name | Should -Match '\AWindows (Server \d{4}( R2)?|1[01] \w+|8\.1)\z'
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

    It 'gives "<Problem>" for a key two below one where others can <Right>' -TestCases @(
        @{ Right = 'CreateSubKey'; Problem = 'untrusted' }
        @{ Right = 'CreateLink'; Problem = 'untrusted' }
        @{ Right = 'ChangePermissions'; Problem = 'untrusted' }
        @{ Right = 'TakeOwnership'; Problem = 'untrusted' }
        @{ Right = 'SetValue'; Problem = '' }
    ) {
        $path = 'HKLM:\SOFTWARE\HyperI-Test-Loose'
        New-Item -Path "$path\Between\Below" -Value 'x' -Force | Out-Null
        try {
            $acl = Get-Acl $path
            $acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-32-545', $Right, 'Allow')))
            Set-Acl $path $acl
            $read = Read-MachineValue -Path 'SOFTWARE\HyperI-Test-Loose\Between\Below' -Name ''
            $read.Problem | Should -BeExactly $Problem
            $read.Value | Should -Be $(if (-not $Problem) { 'x' })
        }
        finally { Remove-Item $path -Recurse }
    }

    It 'lets Cryptographic Operators write the key above the default lists, and none above that' {
        $path = 'HKLM:\SOFTWARE\HyperI-Test-Loose'
        New-Item -Path $path | Out-Null
        try {
            $acl = Get-Acl $path
            $acl.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-32-569', 'SetValue', 'Allow')))
            Set-Acl $path $acl
            $key = Open-MachineKey -Path 'SOFTWARE\HyperI-Test-Loose'
            try {
                Test-KeyTrust -Key $key -Path $LocalKey -Mask $KeyWriteMask | Should -BeTrue
                Test-KeyTrust -Key $key -Path "$LocalKey-Beside" -Mask $KeyWriteMask | Should -BeFalse
                Test-KeyTrust -Key $key -Path (Split-Path -Path $LocalKey -Parent) -Mask $KeyWriteMask | Should -BeFalse
            }
            finally { $key.Dispose() }
        }
        finally { Remove-Item $path }
    }

    It 'has a version where the update number is text' {
        Mock Read-MachineValue { [pscustomobject]@{ Set = $true; Value = 'x'; Problem = '' } }
        (Get-WindowsVersion).Version | Should -Match '\A10\.0\.\d+\.0\z'
    }
}

Describe 'a run' {
    BeforeAll {
        $script:Folder = 'C:\Program Files\HyperI\TlsCheck'
        $script:Log = 'HyperI-Compliance'
        $script:Installer = Join-Path $PSScriptRoot '..\tls\Install-HyperiTlsCheck.ps1'
        $script:Scheduler = New-Object -ComObject Schedule.Service
        $script:Scheduler.Connect()

        function Get-Refresh {
            # The policy refreshes gpupdate asked for since a time.
            param([datetime]$Since)
            return @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = 4004; StartTime = $Since } -ErrorAction SilentlyContinue)
        }
        function Get-NewEvent {
            # The events after a record number, oldest first.
            param([long]$After)
            return @(Get-WinEvent -LogName $script:Log -ErrorAction SilentlyContinue | Where-Object { $_.RecordId -gt $After } | Sort-Object RecordId)
        }
        function Format-Run {
            param([object[]]$Events, [int]$Code)
            return [pscustomobject]@{ Code = $Code; Events = @($Events); Records = @($Events | Where-Object { $_ } | ForEach-Object { ConvertFrom-JsonText -Text $_.Properties[0].Value }) }
        }
        function Get-KeyPath {
            # Every key of a record, with the keys it is under.
            param([Collections.IDictionary]$Table, [string]$Under = '')
            foreach ($key in (Get-KeyName -Table $Table)) {
                "$Under$key"
                if ($Table[$key] -is [Collections.IDictionary]) { Get-KeyPath -Table $Table[$key] -Under "$Under$key." }
            }
        }
        function Get-ExampleKey {
            param([string]$Name)
            return Get-KeyPath -Table (ConvertFrom-JsonText -Text ([IO.File]::ReadAllText((Join-Path $PSScriptRoot "..\shared\compliance\examples\$Name.json")))) | Sort-Object
        }
        function Get-CheckSid { return ([Security.Principal.NTAccount]'NT SERVICE\HyperITlsCheck').Translate([Security.Principal.SecurityIdentifier]).Value }
        function Disable-Schedule {
            # The hourly trigger could run the check in the middle of a test. A run asked for still starts.
            $folder = $script:Scheduler.GetFolder('\HyperI')
            $definition = $folder.GetTask('TlsCheck').Definition
            foreach ($trigger in $definition.Triggers) { $trigger.Enabled = $false }
            $access = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;$(Get-CheckSid))"
            [void]$folder.RegisterTaskDefinition('TlsCheck', $definition, 6, 'NT SERVICE\HyperITlsCheck', $null, 5, $access)
        }
        function Invoke-Run {
            # One run of the booked task under its own account, with its exit code and the events it wrote.
            $last = @(Get-NewEvent -After 0)
            $after = if ($last.Count) { $last[-1].RecordId } else { 0 }
            $running = $script:Scheduler.GetFolder('\HyperI').GetTask('TlsCheck').Run($null)
            $deadline = [datetime]::Now.AddSeconds(60)
            # Refresh fails once the run is over.
            $over = $false
            while (-not $over) {
                if ([datetime]::Now -gt $deadline) { throw 'The run took over 60 seconds.' }
                try { $running.Refresh(); Start-Sleep -Milliseconds 100 } catch { $over = $true }
            }
            # Its result follows a moment later.
            while ($script:Scheduler.GetFolder('\HyperI').GetTask('TlsCheck').LastTaskResult -eq 0x41301) {
                if ([datetime]::Now -gt $deadline) { throw 'The run has no result after 60 seconds.' }
                Start-Sleep -Milliseconds 100
            }
            return Format-Run -Events (Get-NewEvent -After $after) -Code $script:Scheduler.GetFolder('\HyperI').GetTask('TlsCheck').LastTaskResult
        }
        function Get-Short {
            param($Run)
            return @($Run.Records | ForEach-Object { if ($_['class_uid'] -eq 6002) { "product $($_['activity_id'])" } else { "$($_['compliance']['control']) $($_['report']['reason'])" } }) -join ', '
        }
        # A task of another's under our name, which the installer has to replace.
        & "$env:SystemRoot\System32\schtasks.exe" /create /tn '\HyperI\TlsCheck' /tr 'whoami.exe' /sc once /st 00:00 /f | Out-Null
        foreach ($planted in "$env:SystemRoot\System32\Tasks\HyperI", "$env:SystemRoot\System32\Tasks\HyperI\TlsCheck") {
            & "$env:SystemRoot\System32\icacls.exe" $planted /grant '*S-1-5-19:F' | Out-Null
            & "$env:SystemRoot\System32\icacls.exe" $planted /setowner '*S-1-5-19' | Out-Null
        }
        $script:Preview = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script:Installer -WhatIf) -join "`n"
        $script:MadeByPreview = @($script:Folder, "HKLM:\$StateKey", 'HKLM:\SYSTEM\CurrentControlSet\Services\HyperITlsCheck' | Where-Object { Test-Path -LiteralPath $_ })
        # The first install comes from a 32-bit PowerShell, as some deployment agents start it.
        $said = & "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "& '$($script:Installer)' | ConvertTo-Json"
        $script:Installed = $said -join "`n" | ConvertFrom-Json
        $script:First = Format-Run -Events (Get-NewEvent -After 0) -Code $script:Installed.LastResult
    }

    AfterAll {
        $removed = & $script:Installer -Uninstall -Purge -WarningVariable warned
        # Windows holds the account's user folder until a restart, which a test can't do.
        $folderLeft = Test-Path -LiteralPath "$env:SystemRoot\ServiceProfiles\HyperITlsCheck"
        if ($folderLeft -and "$warned" -notlike '*HyperITlsCheck stays until you run this again after a restart*') { throw 'Uninstall left a user folder and did not say so' }
        $fileLeft = Test-Path -LiteralPath "$env:SystemRoot\System32\winevt\Logs\$($script:Log).evtx"
        if ($fileLeft -and "$warned" -notlike "*$($script:Log).evtx stays until you run this again after a restart*") { throw 'Uninstall left the log file and did not say so' }
        $left = @($script:Folder, "HKLM:\$StateKey", "$([Environment]::SystemDirectory)\Tasks\HyperI\TlsCheck", 'HKLM:\SYSTEM\CurrentControlSet\Services\HyperITlsCheck' | Where-Object { Test-Path -LiteralPath $_ })
        if ($removed.Action -ne 'Uninstalled' -or $removed.Kept -or $left -or [Diagnostics.EventLog]::Exists($script:Log)) { throw "Uninstall left $left" }
    }

    It 'installs once, and changes nothing the second time' {
        $script:Installed.Action | Should -BeExactly 'Installed'
        $script:Installed.LastResult | Should -Be 0
        $again = & $script:Installer
        $again.Action | Should -BeExactly 'Unchanged'
        $again.Changed | Should -BeNullOrEmpty
        Disable-Schedule
    }

    It 'shows every step of a first install with -WhatIf, and takes none' {
        foreach ($step in 'Create the disabled service', 'Create folder', 'Copy', 'CustomSD', 'Create the key', 'Book the check') { $script:Preview | Should -Match $step }
        $script:MadeByPreview | Should -BeNullOrEmpty
    }

    It 'saves its results where a 64-bit check reads them, from a 32-bit install' {
        (Get-Item "HKLM:\$StateKey").GetValueNames() | Sort-Object | Should -Be 'boot', 'product', 'tls'
        Test-Path 'HKLM:\SOFTWARE\WOW6432Node\HyperI\TlsCheck' | Should -BeFalse
    }

    It 'refuses <What>' -TestCases @(
        @{ What = 'a profile name it does not have'; Given = @{ TlsCheckProfile = 'cnsa-2' }; Said = 'No built-in profile is named cnsa-2*' }
        @{ What = 'a profile in the wrong case'; Given = @{ TlsCheckProfile = 'CNSA2' }; Said = 'No built-in profile is named CNSA2*' }
    ) {
        { & $script:Installer @Given } | Should -Throw $Said
        (& $script:Installer).Changed | Should -Be 'task'
        Disable-Schedule
    }

    It 'lets administrators and its account alone open its files' {
        $all = [int][Security.AccessControl.FileSystemRights]::FullControl
        foreach ($path in $script:Folder, "$script:Folder\Invoke-HyperiTlsCheck.ps1", "$script:Folder\compliance.json") {
            $given = (Get-Acl -LiteralPath $path).Access | ForEach-Object { "$($_.AccessControlType) $($_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value) $([int]$_.FileSystemRights)" } | Sort-Object
            $given | Should -Be ("Allow S-1-5-18 $all", "Allow S-1-5-32-544 $all", "Allow $(Get-CheckSid) $(0x1200a9)" | Sort-Object)
        }
    }

    It 'runs as an account of its own that has no rights' {
        $task = ([xml]$script:Scheduler.GetFolder('\HyperI').GetTask('TlsCheck').Xml).Task
        $sid = ([Security.Principal.NTAccount]'NT SERVICE\HyperITlsCheck').Translate([Security.Principal.SecurityIdentifier]).Value
        $task.Principals.Principal.UserId | Should -BeExactly $sid
        (Get-CimInstance Win32_Service -Filter "Name='HyperITlsCheck'").StartMode | Should -BeExactly 'Disabled'
        Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $sid } | Should -BeNullOrEmpty
    }

    It 'lets administrators alone change the service that holds the account' {
        # Change the config, start, delete, and write the access list or the owner.
        $change = 0x000D0012 -bor 0x50000000
        $sddl = (& "$([Environment]::SystemDirectory)\sc.exe" sdshow HyperITlsCheck) -join ''
        @(Get-UntrustedSid -Sddl "O:BA$sddl" -Mask $change -Trusted $AdminSids) | Should -BeNullOrEmpty
        $key = (Get-Acl 'HKLM:\SYSTEM\CurrentControlSet\Services\HyperITlsCheck').Sddl
        @(Get-UntrustedSid -Sddl $key -Mask $KeyWriteMask -Trusted $AdminSids) | Should -BeNullOrEmpty
    }

    It 'opens nothing another account could connect to, and starts nothing' {
        # Every command and .NET type it uses is on these lists. SECURITY.md rests on none of them taking a connection or starting a program.
        $commands = 'Add-Type', 'ForEach-Object', 'Join-Path', 'Measure-Object', 'New-Object', 'Select-Object', 'Set-StrictMode', 'Sort-Object', 'Split-Path', 'Start-Sleep', 'Where-Object', 'Write-Debug', 'Write-Warning'
        $types = 'array', 'bool', 'char', 'CmdletBinding', 'datetime', 'DateTimeOffset', 'decimal', 'double', 'guid', 'hashtable', 'int', 'long', 'object', 'ordered', 'pscustomobject', 'ref', 'regex', 'string', 'switch', 'ValidatePattern', 'ValidateRange', 'void',
        'BitConverter', 'Convert', 'Environment', 'InvalidOperationException', 'Math', 'StringComparer', 'StringComparison', 'UnauthorizedAccessException', 'ValueType', 'Net.Dns',
        'Collections.Generic.HashSet', 'Collections.Generic.List', 'Collections.IDictionary', 'Collections.IList', 'Collections.Specialized.OrderedDictionary',
        'Diagnostics.EventLog', 'Diagnostics.EventLogEntryType', 'Diagnostics.Stopwatch', 'Globalization.CultureInfo', 'Globalization.DateTimeStyles',
        'IO.DirectoryInfo', 'IO.DriveInfo', 'IO.DriveType', 'IO.File', 'IO.FileAccess', 'IO.FileAttributes', 'IO.FileMode', 'IO.FileShare', 'IO.FileStream', 'IO.StreamReader',
        'Microsoft.Win32.RegistryHive', 'Microsoft.Win32.RegistryKey', 'Microsoft.Win32.RegistryKeyPermissionCheck', 'Microsoft.Win32.RegistryValueKind', 'Microsoft.Win32.RegistryValueOptions', 'Microsoft.Win32.RegistryView',
        'Security.AccessControl.AccessControlSections', 'Security.AccessControl.AceQualifier', 'Security.AccessControl.PropagationFlags', 'Security.AccessControl.QualifiedAce', 'Security.AccessControl.RawSecurityDescriptor', 'Security.AccessControl.RegistryRights',
        'Security.Cryptography.SHA256', 'Security.Principal.NTAccount', 'Security.Principal.SecurityIdentifier', 'Security.SecurityException',
        'Text.Encoding', 'Text.StringBuilder', 'Text.UTF8Encoding', 'Web.Script.Serialization.JavaScriptSerializer'
        $ast = [Management.Automation.Language.Parser]::ParseFile($script:CheckPath, [ref]$null, [ref]$null)
        $ownNames = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name }
        $calls = $ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true)
        # A command named by a variable or a text has no name here.
        $calls | Where-Object { -not $_.GetCommandName() } | ForEach-Object { $_.Extent.Text } | Should -BeNullOrEmpty
        $calls | ForEach-Object { $_.GetCommandName() } | Sort-Object -Unique | Where-Object { $_ -notin $ownNames -and $_ -notin $commands } | Should -BeNullOrEmpty
        $made = $calls | Where-Object { $_.GetCommandName() -eq 'New-Object' } | ForEach-Object { $_.CommandElements[1].Extent.Text.Trim("'") }
        $named = $ast.FindAll({ $args[0] -is [Management.Automation.Language.TypeExpressionAst] -or $args[0] -is [Management.Automation.Language.TypeConstraintAst] }, $true) | ForEach-Object { $_.TypeName.FullName }
        @($made) + @($named) | ForEach-Object { $_ -replace '[\[(].*\z' } | Sort-Object -Unique | Where-Object { $_ -notin $types } | Should -BeNullOrEmpty
        # And no way round the lists: a member named by a value, one that loads or invokes code, or the engine's own variables.
        $members = $ast.FindAll({ $args[0] -is [Management.Automation.Language.MemberExpressionAst] }, $true)
        $members | Where-Object { $_.Member -isnot [Management.Automation.Language.StringConstantExpressionAst] } | ForEach-Object { $_.Extent.Text } | Should -BeNullOrEmpty
        $members | Where-Object { "$($_.Member)" -match '\A(Assembly|BaseType|Create(Instance|Process)|GetMethods?|Invoke.*|Load.*|Module|NewScriptBlock|Script|Start)\z' } | ForEach-Object { $_.Extent.Text } | Should -BeNullOrEmpty
        $ast.FindAll({ $args[0] -is [Management.Automation.Language.VariableExpressionAst] }, $true) | Where-Object { "$($_.VariablePath)" -in 'ExecutionContext', 'Host', 'PSCmdlet' } | Should -BeNullOrEmpty
        ($calls | Where-Object { $_.GetCommandName() -eq 'Add-Type' }).Extent.Text | Should -BeExactly 'Add-Type -AssemblyName System.Web.Extensions'
    }

    It 'puts right a log that others can write to' {
        $log = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration($script:Log)
        $ours = $log.SecurityDescriptor
        $first = (Get-NewEvent -After 0)[0].RecordId
        $log.SecurityDescriptor = "$ours(A;;0x3;;;IU)"
        $log.SaveChanges()
        (& $script:Installer).Changed | Should -Contain "$($script:Log) log"
        (Get-WinEvent -ListLog $script:Log).SecurityDescriptor | Should -BeExactly $ours
        # It has saved results, so its records stay.
        (Get-NewEvent -After 0)[0].RecordId | Should -Be $first
        Disable-Schedule
    }

    It 'lets its account and administrators alone write its log' {
        # 1 reads, 2 writes and 4 clears. Event Log Readers can read, and no other account is there.
        $list = New-Object Security.AccessControl.RawSecurityDescriptor((Get-WinEvent -ListLog $script:Log).SecurityDescriptor)
        $given = $list.DiscretionaryAcl | ForEach-Object { "$($_.AceQualifier) $($_.SecurityIdentifier.Value) $($_.AccessMask)" } | Sort-Object
        $given | Should -Be ("AccessAllowed S-1-5-18 $(0xf0007)", 'AccessAllowed S-1-5-32-544 7', "AccessAllowed $(Get-CheckSid) 2", 'AccessAllowed S-1-5-32-573 1' | Sort-Object)
    }

    It 'lets its account set saved results and make no key or link there' {
        $all = [int][Security.AccessControl.RegistryRights]::FullControl
        $acl = Get-Acl -Path "HKLM:\$StateKey"
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value | Should -BeExactly 'S-1-5-32-544'
        $given = $acl.Access | ForEach-Object { "$($_.AccessControlType) $($_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value) $([int]$_.RegistryRights)" } | Sort-Object
        $given | Should -Be ("Allow S-1-5-18 $all", "Allow S-1-5-32-544 $all", "Allow $(Get-CheckSid) $(0x2001b)" | Sort-Object)
    }

    It 'sends the product and every result at start' {
        $script:First.Code | Should -Be 0
        Get-Short -Run $script:First | Should -BeExactly 'product 3, tls.versions start, tls.ciphers start, tls.groups start, tls.signatures start, tls.summary start'
        Get-KeyPath -Table $script:First.Records[0] | Sort-Object | Should -Be (Get-ExampleKey -Name 'product-start')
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
        $record['device']['hostname'] | Should -Be ([Net.Dns]::GetHostName())
        $record['report']['checker_hash'] | Should -Be (Get-FileHash $script:CheckPath).Hash
    }

    It 'sends the summary alone while nothing changes' {
        Get-Short -Run (Invoke-Run) | Should -BeExactly 'tls.summary interval'
    }

    It 'sends a result that changed' {
        $path = "HKLM:\$PolicyKey\$SuiteTable"
        if (-not (Test-Path $path)) { New-Item $path -Force | Out-Null }
        $before = (Get-Item $path).GetValue('EccCurves')
        try {
            Set-ItemProperty -Path $path -Name EccCurves -Value ([string[]]'NistP384') -Type MultiString
            $run = Invoke-Run
            Get-Short -Run $run | Should -BeExactly 'tls.groups change, tls.summary interval'
            $run.Records[0]['compliance']['status_code'] | Should -BeIn 'allowed_until', 'expired', 'missing', 'version_limit' -Because 'cnsa2 has dates'
        }
        finally {
            if ($null -eq $before) { Remove-ItemProperty -Path $path -Name EccCurves }
            else { Set-ItemProperty -Path $path -Name EccCurves -Value $before }
        }
        Get-Short -Run (Invoke-Run) | Should -BeExactly 'tls.groups change, tls.summary interval'
    }

    It 'prints every record and writes nothing with -Show' {
        $before = @(Get-NewEvent -After 0).Count
        $saved = Get-ItemProperty "HKLM:\$StateKey" | Select-Object -Property boot, product, tls | ConvertTo-Json
        $said = @(& "$script:Folder\Invoke-HyperiTlsCheck.ps1" -Show)
        @(Get-NewEvent -After 0).Count | Should -Be $before
        Get-ItemProperty "HKLM:\$StateKey" | Select-Object -Property boot, product, tls | ConvertTo-Json | Should -BeExactly $saved
        # Every record, as a first run sends, whatever the last run found.
        $said.Count | Should -Be 6
        (ConvertFrom-JsonText -Text $said[-1])['report']['reason'] | Should -BeExactly 'start'
    }

    It 'takes profile.json, and says so when it is <Why>' -TestCases @(
        @{ Why = 'one that extends a built-in'; Text = '{"schema":1,"name":"ours","version":"7","extends":"cnsa2"}'; Name = 'ours'; Detail = '' }
        @{ Why = 'not JSON'; Text = 'password: hunter2'; Name = 'profile.json'; Detail = 'C:\Program Files\HyperI\TlsCheck\profile.json is not a JSON object' }
        @{ Why = 'a list'; Text = '[1]'; Name = 'profile.json'; Detail = 'C:\Program Files\HyperI\TlsCheck\profile.json is not a JSON object' }
        @{ Why = 'one with a key nothing knows'; Text = '{"schema":1,"name":"ours","version":"7","run":"calc"}'; Name = 'ours'; Detail = 'run is not a key of a profile' }
    ) {
        $path = "$script:Folder\profile.json"
        [IO.File]::WriteAllText($path, $Text)
        try { $run = Invoke-Run }
        finally { Remove-Item -LiteralPath $path }
        $run.Code | Should -Be $(if ($Detail) { 1 } else { 0 })
        $summary = $run.Records[-1]
        $summary['profile']['name'] | Should -BeExactly $Name
        $summary['compliance']['status_detail'] | Should -BeExactly $Detail
        $summary['compliance']['status_code'] | Should -BeExactly $(if ($Detail) { 'profile_error' } else { 'fail' })
    }

    It 'checks nothing while others can change <What>' -TestCases @(
        @{ What = 'the script'; Leaf = 'Invoke-HyperiTlsCheck.ps1' }
        @{ What = 'the lists'; Leaf = 'compliance.json' }
        @{ What = 'its folder'; Leaf = '.' }
        @{ What = 'the folder above'; Leaf = '..' }
        @{ What = 'its task'; Leaf = '..\..\..\Windows\System32\Tasks\HyperI\TlsCheck' }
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
        $run.Records[0]['compliance']['status_detail'] | Should -Be "$path can be changed by an account that is not an administrator"
        $run.Records[0]['profile']['name'], $run.Records[0]['report']['checker_hash'], $run.Records[0]['report']['reason'] | Should -Be '', '', 'interval'
    }

    It 'takes no profile.json that others can change' {
        $path = "$script:Folder\profile.json"
        [IO.File]::WriteAllText($path, '{"schema":1,"name":"ours","version":"7","extends":"cnsa2"}')
        $loose = Get-Acl -LiteralPath $path
        $loose.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]'S-1-5-32-545', 'Modify', 'Allow')))
        Set-Acl -LiteralPath $path -AclObject $loose
        try { $run = Invoke-Run }
        finally { Remove-Item -LiteralPath $path }
        $run.Code | Should -Be 1
        $run.Records.Count | Should -Be 1
        $run.Records[0]['compliance']['status_code'], $run.Records[0]['compliance']['status_detail'] | Should -Be 'untrusted', "$path can be changed by an account that is not an administrator"
        $run.Records[0]['profile']['name'] | Should -BeExactly ''
    }

    It 'checks nothing where the lists are a link' {
        $path = "$script:Folder\compliance.json"
        $moved = "$script:Folder\moved.json"
        Move-Item -LiteralPath $path -Destination $moved
        try {
            New-Item -ItemType SymbolicLink -Path $path -Target $moved | Out-Null
            $run = Invoke-Run
        }
        finally {
            Remove-Item -LiteralPath $path
            Move-Item -LiteralPath $moved -Destination $path
        }
        $run.Code | Should -Be 1
        $run.Records[0]['compliance']['status_detail'] | Should -BeExactly "$path is a link"
    }

    It 'checks nothing with lists from another version' {
        $path = "$script:Folder\compliance.json"
        $text = [IO.File]::ReadAllText($path)
        [IO.File]::WriteAllText($path, $text + ' ')
        try { $run = Invoke-Run }
        finally { [IO.File]::WriteAllText($path, $text) }
        $run.Code | Should -Be 1
        $run.Records[0]['compliance']['status_detail'] | Should -BeExactly 'C:\Program Files\HyperI\TlsCheck\compliance.json is not the one this version came with'
    }

    It 'starts again with state that is <Why>' -TestCases @(
        @{ Why = 'not JSON'; Value = 'x' }
        @{ Why = 'from the future'; Value = '{"schema":1,"boot":"2020-01-01T00:00:00Z","full":"2099-01-01T00:00:00Z","results":{}}' }
    ) {
        Set-ItemProperty -Path "HKLM:\$StateKey" -Name 'tls' -Value $Value
        Get-Short -Run (Invoke-Run) | Should -BeLike 'tls.versions start, *, tls.summary start'
        Get-Short -Run (Invoke-Run) | Should -BeExactly 'tls.summary interval'
    }

    It 'starts again after a restart' {
        # With no time added the check keeps the planted id, which the saved results don't have. An hour added reads as a restart.
        $kept = ConvertFrom-JsonText -Text (Get-ItemProperty "HKLM:\$StateKey").boot
        $kept['id'] = '2020-01-01T00:00:00Z'
        foreach ($late in 0, 3600) {
            $kept['up'] = $kept['up'] + $late
            Set-ItemProperty -Path "HKLM:\$StateKey" -Name 'boot' -Value (ConvertTo-JsonText -Value $kept)
            Get-Short -Run (Invoke-Run) | Should -BeLike 'product 3, tls.versions start, *, tls.summary start'
        }
        Get-Short -Run (Invoke-Run) | Should -BeExactly 'tls.summary interval'
    }

    It 'says it is running after <Why>' -TestCases @(
        @{ Why = 'a day'; Sent = [datetime]::UtcNow.AddHours(-25).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
        @{ Why = 'a time that is no date'; Sent = '2026-13-01T00:00:00Z' }
    ) {
        $key = "HKLM:\$StateKey"
        $kept = ConvertFrom-JsonText -Text (Get-ItemProperty $key).product
        $kept['sent'] = $Sent
        Set-ItemProperty -Path $key -Name 'product' -Value (ConvertTo-JsonText -Value $kept)
        $run = Invoke-Run
        Get-Short -Run $run | Should -BeExactly 'product 99, tls.summary interval'
        $run.Records[0]['message'] | Should -Match '\Aedge-integration-windows \S+ by HyperI is running, https://hyperi\.io/'
        Get-KeyPath -Table $run.Records[0] | Sort-Object | Should -Be (Get-ExampleKey -Name 'product-daily')
    }

    It 'does nothing where hyperi-agent runs, and <Then> where its service is <State>' -TestCases @(
        @{ State = 'on'; Start = 2; Then = 'sends nothing'; Want = '' }
        @{ State = 'disabled'; Start = 4; Then = 'reports'; Want = 'tls.summary interval' }
    ) {
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\HyperIAgent'
        New-Item -Path $key | Out-Null
        try {
            New-ItemProperty -Path $key -Name 'Start' -Value $Start -PropertyType DWord | Out-Null
            $run = Invoke-Run
        }
        finally { Remove-Item -Path $key }
        $run.Code | Should -Be 0
        Get-Short -Run $run | Should -BeExactly $Want
    }

    It 'takes a new profile and interval, then goes back' {
        $own = Join-Path $TestDrive 'ours.json'
        [IO.File]::WriteAllText($own, '{"schema":1,"name":"ours","version":"7","extends":"cnsa2"}')
        $after = @(Get-NewEvent -After 0)[-1].RecordId
        $changed = & $script:Installer -TlsCheckProfilePath $own -IntervalMinutes 30
        $changed.Action | Should -BeExactly 'Updated'
        $changed.Changed | Should -Be 'profile.json', 'task'
        $summary = (Format-Run -Events (Get-NewEvent -After $after) -Code 0).Records[-1]
        $summary['profile']['name'], $summary['report']['interval_secs'] | Should -Be 'ours', 1800
        $strict = & $script:Installer -TlsCheckProfile cnsa2-strict
        $strict.Changed | Should -Be 'profile.json', 'task'
        (Format-Run -Events (Get-NewEvent -After $after) -Code 0).Records[-1]['profile']['name'] | Should -BeExactly 'cnsa2-strict'
        [void](& $script:Installer -TlsCheckProfilePath $own -IntervalMinutes 30)
        [IO.File]::WriteAllText($own, '[1]')
        { & $script:Installer -TlsCheckProfilePath $own } | Should -Throw '*ended with 1*'
        (& $script:Installer).Changed | Should -Be 'profile.json', 'task'
        (& $script:Installer).Action | Should -BeExactly 'Unchanged'
    }

    It 'warns about a first run that is not over yet, and gives no result for it' {
        # A copy that waits no time for the run it starts.
        $hasty = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'hasty')
        foreach ($name in 'Invoke-HyperiTlsCheck.ps1', 'compliance.json') { Copy-Item -LiteralPath (Join-Path $script:Folder $name) -Destination $hasty }
        $text = [IO.File]::ReadAllText($script:Installer)
        $text | Should -Match '(?m)^\$RunSeconds = 60\r?$'
        $copy = Join-Path $hasty 'Install-HyperiTlsCheck.ps1'
        $text | Should -Match 'Start-Sleep -Milliseconds 500'
        [IO.File]::WriteAllText($copy, $text.Replace('$RunSeconds = 60', '$RunSeconds = 0').Replace('Start-Sleep -Milliseconds 500', 'for ($i = 0; $i -lt 1500 -and (Get-JobTask -Scheduler $scheduler).State -notin $Queued, $Running; $i++) { Start-Sleep -Milliseconds 20 }'))
        try {
            $changed = & $copy -IntervalMinutes 30 -WarningVariable warned -WarningAction SilentlyContinue
            $changed.Changed | Should -Be 'task'
            $changed.LastResult | Should -BeNullOrEmpty
            "$warned" | Should -BeLike '*has not finished after 0 seconds*'
        }
        finally { $again = & $script:Installer }
        $again.Changed | Should -Be 'task'
        $again.LastResult | Should -Be 0
    }

    It 'leaves the check booked where an update fails' {
        [IO.File]::AppendAllText("$script:Folder\compliance.json", ' ')
        # Open to readers alone, so the installer sees it differs and then can't replace it.
        $held = [IO.File]::Open("$script:Folder\compliance.json", 'Open', 'Read', 'Read')
        try { { & $script:Installer } | Should -Throw }
        finally { $held.Dispose() }
        $script:Scheduler.GetFolder('\HyperI').GetTask('TlsCheck').Enabled | Should -BeTrue
        (& $script:Installer).Changed | Should -Contain 'compliance.json'
        (& $script:Installer).Action | Should -BeExactly 'Unchanged'
    }

    It 'takes no profile.json it finds beside the installer' {
        $beside = Join-Path (Split-Path $script:Installer -Parent) 'profile.json'
        [IO.File]::WriteAllText($beside, '{"schema":1,"name":"planted","version":"1"}')
        try { (& $script:Installer).Action | Should -BeExactly 'Unchanged' }
        finally { Remove-Item -LiteralPath $beside }
    }

    It 'puts right <What>' -TestCases @(
        @{ What = 'a trigger that was turned off'; Break = { Disable-Schedule }; Changed = 'task' }
        @{ What = 'a folder that was opened up'; Break = { & "$env:SystemRoot\System32\icacls.exe" $script:Folder /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null }; Changed = 'folder' }
        @{ What = 'a file with access of its own'; Break = { & "$env:SystemRoot\System32\icacls.exe" "$script:Folder\compliance.json" /grant '*S-1-5-32-545:M' | Out-Null }; Changed = 'compliance.json' }
    ) {
        & $Break
        $again = & $script:Installer
        $again.Changed | Should -Be $Changed
        $again.LastResult | Should -Be 0
        (& $script:Installer).Action | Should -BeExactly 'Unchanged'
    }

    It 'clears a log others could write to, where it has no saved results' {
        Remove-Item "HKLM:\$StateKey" -Recurse
        $log = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration($script:Log)
        $log.SecurityDescriptor += '(A;;0x3;;;IU)'
        $log.SaveChanges()
        Write-EventLog -LogName $script:Log -Source $script:Log -EventId 2003 -Message 'planted'
        (Get-NewEvent -After 0)[-1].Properties[0].Value | Should -BeExactly 'planted'
        $again = & $script:Installer
        $again.Changed | Should -Be "$($script:Log) log", 'saved results'
        $again.LastResult | Should -Be 0
        Get-Short -Run (Format-Run -Events (Get-NewEvent -After 0) -Code 0) | Should -BeLike 'product 3, tls.versions start, *, tls.summary start'
        (& $script:Installer).Action | Should -BeExactly 'Unchanged'
    }

    It 'runs at least once an hour' {
        { & $script:Installer -IntervalMinutes 61 -WhatIf } | Should -Throw '*IntervalMinutes*'
    }

    It 'runs from a download, and clears its mark from <Where>' -TestCases @(
        @{ Where = 'the copy it makes'; Marked = 'source' }
        @{ Where = 'a copy it made before'; Marked = 'installed' }
    ) {
        $name = 'Invoke-HyperiTlsCheck.ps1'
        $source = Join-Path (Split-Path $script:Installer -Parent) $name
        $installed = Join-Path $script:Folder $name
        if ($Marked -eq 'source') { Remove-Item -LiteralPath $installed }
        $path = @{ source = $source; installed = $installed }[$Marked]
        Set-Content -LiteralPath $path -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
        try {
            if ($Marked -eq 'installed') { (Invoke-Run).Code | Should -Not -Be 0 -Because 'the mark stops the task' }
            $again = & $script:Installer
        }
        finally { Unblock-File -LiteralPath $source }
        # After a failed run the task goes in again too.
        $again.Changed | Should -Be $(if ($Marked -eq 'installed') { $name, 'task' } else { $name })
        $again.LastResult | Should -Be 0
        Get-Item -LiteralPath $installed -Stream Zone.Identifier -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
    }

    It 'leaves the check booked where its service will not go' {
        $broken = Join-Path $TestDrive 'broken.ps1'
        $text = [IO.File]::ReadAllText($script:Installer)
        $delete = "'delete', `$ServiceName"
        $text.Contains($delete) | Should -BeTrue
        [IO.File]::WriteAllText($broken, $text.Replace($delete, "'delete', 'HyperINotThere'"))
        { & $broken -Uninstall } | Should -Throw 'sc.exe delete failed with 1060*'
        $script:Scheduler.GetFolder('\HyperI').GetTask('TlsCheck').Enabled | Should -BeTrue
        (& $script:Installer).Action | Should -BeExactly 'Unchanged'
    }

    It 'keeps the records where it is removed, and says how many' {
        Disable-Schedule
        $before = @(Get-NewEvent -After 0)
        $removed = & $script:Installer -Uninstall -WarningAction SilentlyContinue
        $removed.Action | Should -BeExactly 'Uninstalled'
        $removed.Kept | Should -BeExactly "the $($script:Log) log, which -Purge removes. Records: $($before.Count)"
        $again = & $script:Installer -Uninstall -WarningAction SilentlyContinue
        $again.Kept | Should -BeExactly $removed.Kept
        # Somebody opens the log before the check comes back, and its records stay all the same.
        $log = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration($script:Log)
        $log.SecurityDescriptor += '(A;;0x1;;;IU)'
        $log.SaveChanges()
        (& $script:Installer).LastResult | Should -Be 0
        $after = @(Get-NewEvent -After 0)
        $after[0].RecordId | Should -Be $before[0].RecordId
        $after.Count | Should -BeGreaterThan $before.Count
    }

    It 'has a host that forwards subscribe again when it makes the log, and only then' {
        $since = Get-Date
        & $script:Installer -Uninstall -Purge -WarningAction SilentlyContinue | Out-Null
        & $script:Installer | Out-Null
        $script:Forwarding = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding'
        New-Item -Path "$script:Forwarding\SubscriptionManager" -Force | Out-Null
        New-ItemProperty -LiteralPath "$script:Forwarding\SubscriptionManager" -Name 1 -Value 'Server=http://wec.invalid:5985/wsman/SubscriptionManager/WEC,Refresh=3600' | Out-Null
        try {
            & $script:Installer -TlsCheckProfile cnsa2-strict | Out-Null
            Start-Sleep -Seconds 2
            Get-Refresh -Since $since | Should -BeNullOrEmpty -Because 'it did not forward, and then the log was there'
            & $script:Installer -Uninstall -Purge -WarningAction SilentlyContinue | Out-Null
            Start-Sleep -Seconds 2
            Get-Refresh -Since $since | Should -BeNullOrEmpty -Because 'a removal needs none'
            & $script:Installer | Out-Null
            Get-ScheduledTask -TaskPath '\HyperI\' -TaskName TlsCheck | Should -Not -BeNullOrEmpty
            $deadline = (Get-Date).AddSeconds(30)
            while (-not (Get-Refresh -Since $since) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            @(Get-Refresh -Since $since).Count | Should -Be 1
        }
        finally { Remove-Item -LiteralPath $script:Forwarding -Recurse }
    }
}
